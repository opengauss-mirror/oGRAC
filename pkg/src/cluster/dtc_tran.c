/*
 * Copyright (c) 2026 Huawei Technologies Co., Ltd.
 * oGRAC is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */
#include "knl_cluster_module.h"
#include "dtc_tran.h"
#include "dtc_database.h"
#include "dtc_reform.h"
#include "dtc_txn_hot.h"
#include "dtc_gbp_server_fault.h"

static latch_t g_standby_txn_latch = { 0 };

void dtc_standby_set_txn_ready(knl_session_t *session, bool32 ready)
{
    if (!db_dual_cluster_enabled(session)) {
        g_rc_ctx->info.standby_get_txn = ready;
        return;
    }
    /* Revoking readiness drains existing readers before any area is freed.
     * Do not hold this latch while loading pages: MES/DCS must keep running. */
    cm_latch_x(&g_standby_txn_latch, session->id, NULL);
    g_rc_ctx->info.standby_get_txn = ready;
    cm_unlatch(&g_standby_txn_latch, NULL);
}

/* The remaster deposit route is published before the local transaction area is
 * prepared. Waiters must not read the area until this flag is set, otherwise
 * they can see an uninitialized undo/transaction area. */
static atomic32_t g_deposit_area_ready[OG_MAX_INSTANCES];

bool32 dtc_deposit_area_ready(uint8 inst_id)
{
    if (inst_id >= OG_MAX_INSTANCES) {
        return OG_FALSE;
    }
    return cm_atomic32_get(&g_deposit_area_ready[inst_id]) != 0;
}

status_t dtc_get_remote_txn_info(knl_session_t *session, bool32 is_scan, xid_t xid, uint8 dst_id, txn_info_t *txn_info)
{
    msg_txn_info_t request;
    mes_message_t message;

    mes_init_send_head(&request.head, MES_CMD_TXN_INFO_REQ, sizeof(msg_txn_info_t), OG_INVALID_ID32,
                       session->kernel->id, dst_id, session->id, OG_INVALID_ID16);
    request.xid = xid;
    request.curr_scn = DB_CURR_SCN(session);
    request.is_can = is_scan;

    knl_begin_session_wait(session, TXN_REQ_INFO, OG_TRUE);
    status_t ret = OG_SUCCESS;
    SYNC_POINT_GLOBAL_START(OGRAC_TXN_INF_REQ_SEND_FAIL, &ret, OG_ERROR);
    ret = mes_send_data(&request);
    SYNC_POINT_GLOBAL_END;
    if (ret != OG_SUCCESS) {
        knl_end_session_wait(session, TXN_REQ_INFO);
        OG_LOG_DEBUG_ERR("[TXN][%u-%u-%u][request txn info failed] src_inst %u src_sid %u dst_inst %u",
                         xid.xmap.seg_id, xid.xmap.slot, xid.xnum, session->kernel->id, session->id, dst_id);
        return OG_ERROR;
    }

    if (mes_recv(session->id, &message, OG_FALSE, request.head.rsn, TXN_REQ_TIMEOUT) != OG_SUCCESS) {
        knl_end_session_wait(session, TXN_REQ_INFO);
        OG_LOG_DEBUG_ERR("[TXN][%u-%u-%u][recv txn info failed] src_inst %u src_sid %u dst_inst %u",
                         xid.xmap.seg_id, xid.xmap.slot, xid.xnum, session->kernel->id, session->id, dst_id);
        return OG_ERROR;
    }
    knl_end_session_wait(session, TXN_REQ_INFO);

    switch (message.head->cmd) {
        case MES_CMD_TXN_INFO_ACK:
            *txn_info = *(txn_info_t *)MES_MESSAGE_BODY(&message);
            mes_release_message_buf(message.buffer);
            if (DB_IS_PRIMARY(&session->kernel->db)) {
                DB_SET_CURR_SCN(session, txn_info->scn);
            }
            dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_INFO_REMOTE);
            return OG_SUCCESS;
        case MES_CMD_ERROR_MSG:
            mes_handle_error_msg(message.buffer);
            mes_release_message_buf(message.buffer);
            return OG_ERROR;
        default:
            OG_THROW_ERROR(ERR_MES_ILEGAL_MESSAGE, "invalid MES message type");
            mes_release_message_buf(message.buffer);
            return OG_ERROR;
    }
}

page_id_t dtc_get_txn_page_id(knl_session_t *session, xmap_t xmap)
{
    uint32 page_capacity = TXN_PER_PAGE(session);
    undo_set_t *undo_set = UNDO_SET(session, XMAP_INST_ID(xmap));
    undo_t *undo = &undo_set->undos[XMAP_SEG_ID(xmap)];
    txn_page_t *txn_page = undo->txn_pages[xmap.slot / page_capacity];
    page_id_t page_id = AS_PAGID(txn_page->head.id);
    return page_id;
}

void dtc_flush_log(knl_session_t *session, page_id_t page_id)
{
    buf_bucket_t *bucket = buf_find_bucket(session, page_id);
    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    buf_ctrl_t *ctrl = buf_find_from_bucket(bucket, page_id);
    bool32 need_flush = (ctrl != NULL) && (ctrl->is_dirty || ctrl->is_marked);
    cm_spin_unlock(&bucket->lock);

    if (need_flush) {
        if (log_flush_for_page(session, ctrl) != OG_SUCCESS) {
            CM_ABORT(0, "[DTC][%u-%u]: ABORT INFO: flush redo log failed", page_id.file, page_id.page);
        }
    }
}

static void dtc_process_txn_info_req_core(void *sess, mes_message_t *msg)
{
    knl_session_t *session = (knl_session_t *)sess;
    if (sizeof(msg_txn_info_t) != msg->head->size) {
        OG_LOG_RUN_ERR("txn info req is invalid, msg size %u.", msg->head->size);
        mes_send_error_msg(msg->head);
        mes_release_message_buf(msg->buffer);
        return;
    }
    msg_txn_info_t *request = (msg_txn_info_t *)msg->buffer;
    mes_message_head_t head;
    txn_info_t txn_info;
    uint8 inst_id;
    uint8 curr_id;
    bool32 is_scan = request->is_can;

    if ((request->xid.xmap.slot / TXN_PER_PAGE(session)) >= UNDO_MAX_TXN_PAGE) {
        OG_LOG_RUN_ERR("txn xmap slot is invalid, slot %u.", request->xid.xmap.slot);
        mes_send_error_msg(msg->head);
        mes_release_message_buf(msg->buffer);
        return;
    }

    /* try update local scn to keep read consistent */
    DB_SET_CURR_SCN(session, request->curr_scn);
    if (!DB_IS_PRIMARY(&session->kernel->db) && rc_is_master()) {
        if (session->kernel->db.status >= DB_STATUS_INIT_PHASE2) {
            tx_get_info(session, is_scan, request->xid, &txn_info);
        } else {
            OG_THROW_ERROR(ERR_DATABASE_NOT_OPEN, "request txn info");
            mes_send_error_msg(msg->head);
            mes_release_message_buf(msg->buffer);
            return;
        }
    } else if (!DB_IS_PRIMARY(&session->kernel->db) && !rc_is_master()) {
        mes_send_error_msg(msg->head);
        mes_release_message_buf(msg->buffer);
        return;
    } else {
        inst_id = XID_INST_ID(request->xid);
        if (inst_id == session->kernel->id) {
            if (session->kernel->db.status >= DB_STATUS_INIT_PHASE2) {
                tx_get_info(session, is_scan, request->xid, &txn_info);
            } else {
                OG_THROW_ERROR(ERR_DATABASE_NOT_OPEN, "request txn info");
                mes_send_error_msg(msg->head);
                mes_release_message_buf(msg->buffer);
                return;
            }
        } else {
            curr_id = xid_get_inst_id(session, request->xid);
            if (curr_id == session->kernel->id && rc_instance_accessible(inst_id)) {
                tx_get_info(session, is_scan, request->xid, &txn_info);
            } else {
                OG_THROW_ERROR(ERR_ACCESS_DEPOSIT_INST, inst_id, curr_id);
                mes_send_error_msg(msg->head);
                mes_release_message_buf(msg->buffer);
                return;
            }
        }
    }

    /* sync scn in info message if transaction is active */
    if (txn_info.status == XACT_BEGIN) {
        txn_info.scn = DB_CURR_SCN(session);
    } else {
        page_id_t page_id = dtc_get_txn_page_id(session, request->xid.xmap);
        dtc_flush_log(session, page_id);
    }

    mes_init_ack_head(msg->head, &head, MES_CMD_TXN_INFO_ACK, sizeof(mes_message_head_t) + sizeof(txn_info_t),
        OG_INVALID_ID16);
    mes_release_message_buf(msg->buffer);

    status_t ret = OG_SUCCESS;
    SYNC_POINT_GLOBAL_START(OGRAC_TXN_INF_ACK_SEND_FAIL, &ret, OG_ERROR);
    ret = mes_send_data2(&head, (void *)&txn_info);
    SYNC_POINT_GLOBAL_END;
    if (ret != OG_SUCCESS) {
        OG_LOG_RUN_INF("[TXN][%u-%u-%u][send request txn info ack failed]",
            txn_info.xid.xmap.seg_id, txn_info.xid.xmap.slot, txn_info.xid.xnum);
    }
}

static void dtc_process_txn_request(void *sess, mes_message_t *msg,
                                  void (*process)(void *, mes_message_t *))
{
    knl_session_t *session = (knl_session_t *)sess;
    if (!db_dual_cluster_enabled(session)) {
        process(sess, msg);
        return;
    }
    cm_latch_s(&g_standby_txn_latch, session->id, OG_FALSE, NULL);
    if (!DB_IS_PRIMARY(&session->kernel->db) && rc_is_master() && !g_rc_ctx->info.standby_get_txn) {
        cm_unlatch(&g_standby_txn_latch, NULL);
        /* The requester retries; do not block a MES worker during page load. */
        mes_send_error_msg(msg->head);
        mes_release_message_buf(msg->buffer);
        return;
    }
    /* Keep transaction-page lookup and log flushing inside the reader scope. */
    process(sess, msg);
    cm_unlatch(&g_standby_txn_latch, NULL);
}

void dtc_process_txn_info_req(void *sess, mes_message_t *msg)
{
    dtc_process_txn_request(sess, msg, dtc_process_txn_info_req_core);
}

status_t dtc_get_remote_txn_snapshot(knl_session_t *session, xmap_t xmap, uint32 dst_id, txn_snapshot_t *snapshot)
{
    msg_txn_snapshot_t request;
    mes_message_t message;

    mes_init_send_head(&request.head, MES_CMD_TXN_SNAPSHOT_REQ, sizeof(msg_txn_snapshot_t), OG_INVALID_ID32,
                       session->kernel->id, dst_id, session->id, OG_INVALID_ID16);
    request.xmap = xmap;

    knl_begin_session_wait(session, TXN_REQ_SNAPSHOT, OG_TRUE);
    status_t ret = OG_SUCCESS;
    SYNC_POINT_GLOBAL_START(OGRAC_TXN_SNAPSHOT_REQ_SEND_FAIL, &ret, OG_ERROR);
    ret = mes_send_data(&request);
    SYNC_POINT_GLOBAL_END;
    if (ret != OG_SUCCESS) {
        knl_end_session_wait(session, TXN_REQ_SNAPSHOT);
        OG_LOG_DEBUG_ERR("[TXN][%u-%u][request txn snapshot failed] src_inst %u src_sid %u dst_inst %u",
                         xmap.seg_id, xmap.slot, session->kernel->id, session->id, dst_id);
        return OG_ERROR;
    }

    if (mes_recv(session->id, &message, OG_FALSE, request.head.rsn, TXN_REQ_TIMEOUT) != OG_SUCCESS) {
        knl_end_session_wait(session, TXN_REQ_SNAPSHOT);
        OG_LOG_DEBUG_ERR("[TXN][%u-%u][recv txn snapshot failed] src_inst %u src_sid %u dst_inst %u",
                         xmap.seg_id, xmap.slot, session->kernel->id, session->id, dst_id);
        return OG_ERROR;
    }
    knl_end_session_wait(session, TXN_REQ_SNAPSHOT);

    switch (message.head->cmd) {
        case MES_CMD_TXN_SNAPSHOT_ACK:
            *snapshot = *(txn_snapshot_t *)MES_MESSAGE_BODY(&message);
            mes_release_message_buf(message.buffer);

            if (snapshot->status == XACT_END) {
                DB_SET_CURR_SCN(session, snapshot->scn);
            }
            dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_SNAPSHOT_REMOTE);
            return OG_SUCCESS;
        case MES_CMD_ERROR_MSG:
            mes_handle_error_msg(message.buffer);
            mes_release_message_buf(message.buffer);
            return OG_ERROR;
        default:
            OG_THROW_ERROR(ERR_MES_ILEGAL_MESSAGE, "invalid MES message type");
            mes_release_message_buf(message.buffer);
            return OG_ERROR;
    }
}

static void dtc_process_txn_snapshot_req_core(void *sess, mes_message_t *msg)
{
    knl_session_t *session = (knl_session_t *)sess;
    if (sizeof(msg_txn_snapshot_t) != msg->head->size) {
        OG_LOG_RUN_ERR("txn snapshot req is invalid, msg size %u.", msg->head->size);
        mes_send_error_msg(msg->head);
        mes_release_message_buf(msg->buffer);
        return;
    }
    msg_txn_snapshot_t *request = (msg_txn_snapshot_t *)msg->buffer;
    mes_message_head_t head;
    txn_snapshot_t txn_snapshot;
    uint8 inst_id;
    uint8 curr_id;

    if ((request->xmap.slot / TXN_PER_PAGE(session)) >= UNDO_MAX_TXN_PAGE) {
        OG_LOG_RUN_ERR("txn xmap slot is invalid, slot %u.", request->xmap.slot);
        mes_send_error_msg(msg->head);
        mes_release_message_buf(msg->buffer);
        return;
    }

    inst_id = XMAP_INST_ID(request->xmap);
    if (inst_id == session->kernel->id) {
        if (session->kernel->db.status >= DB_STATUS_INIT_PHASE2) {
            tx_get_local_snapshot(session, request->xmap, &txn_snapshot);
        } else {
            OG_THROW_ERROR(ERR_DATABASE_NOT_OPEN, "request txn snapshot");
            mes_send_error_msg(msg->head);
            mes_release_message_buf(msg->buffer);
            return;
        }
    } else {
        curr_id = xmap_get_inst_id(session, request->xmap);
        if (curr_id == session->kernel->id && rc_instance_accessible(inst_id)) {
            tx_get_local_snapshot(session, request->xmap, &txn_snapshot);
        } else {
            OG_THROW_ERROR(ERR_ACCESS_DEPOSIT_INST, inst_id, curr_id);
            mes_send_error_msg(msg->head);
            mes_release_message_buf(msg->buffer);
            return;
        }
    }

    mes_init_ack_head(msg->head, &head, MES_CMD_TXN_SNAPSHOT_ACK, sizeof(mes_message_head_t) + sizeof(txn_snapshot_t),
        OG_INVALID_ID16);

    mes_release_message_buf(msg->buffer);

    status_t ret = OG_SUCCESS;
    SYNC_POINT_GLOBAL_START(OGRAC_TXN_SNAPSHOT_ACK_SEND_FAIL, &ret, OG_ERROR);
    ret = mes_send_data2(&head, (void *)&txn_snapshot);
    SYNC_POINT_GLOBAL_END;
    if (ret != OG_SUCCESS) {
        OG_LOG_RUN_INF("[TXN][send request txn snapshot ack failed] snapshot rmid=%u, xnum=%u, status=%u",
            txn_snapshot.rmid, txn_snapshot.xnum, txn_snapshot.status);
    }
}

void dtc_process_txn_snapshot_req(void *sess, mes_message_t *msg)
{
    dtc_process_txn_request(sess, msg, dtc_process_txn_snapshot_req_core);
}

status_t dtc_get_local_deposit_txn_snapshot(knl_session_t *session, xmap_t xmap, txn_snapshot_t *snapshot)
{
    if (!db_dual_cluster_enabled(session)) {
        tx_get_local_snapshot(session, xmap, snapshot);
        return OG_SUCCESS;
    }
    /* The caller has already resolved the owner to this node. Protect only
     * the local deposit read; remote requests keep their original routing. */
    cm_latch_s(&g_standby_txn_latch, session->id, OG_FALSE, NULL);
    if (!DB_IS_PRIMARY(&session->kernel->db) && rc_is_master() && !g_rc_ctx->info.standby_get_txn) {
        cm_unlatch(&g_standby_txn_latch, NULL);
        return OG_ERROR;
    }
    tx_get_local_snapshot(session, xmap, snapshot);
    cm_unlatch(&g_standby_txn_latch, NULL);
    return OG_SUCCESS;
}

static status_t dtc_standby_get_txn_info(knl_session_t *session, bool32 is_scan, xid_t xid, txn_info_t *txn_info)
{
    if (rc_is_master()) {
        bool32 is_dual_cluster = db_dual_cluster_enabled(session);
        if (is_dual_cluster) {
            cm_latch_s(&g_standby_txn_latch, session->id, OG_FALSE, NULL);
        }
        if (session->kernel->db.status >= DB_STATUS_INIT_PHASE2 && g_rc_ctx->info.standby_get_txn) {
            tx_get_info(session, is_scan, xid, txn_info);
        } else {
            if (is_dual_cluster) {
                cm_unlatch(&g_standby_txn_latch, NULL);
            }
            cm_sleep(MES_MSG_RETRY_TIME);
            return OG_ERROR;
        }
        if (is_dual_cluster) {
            cm_unlatch(&g_standby_txn_latch, NULL);
        }
    } else {
        while (OG_INVALID_ID8 == g_rc_ctx->info.master_id) {
            cm_sleep(MES_MSG_RETRY_TIME);
        }
        if (dtc_get_remote_txn_info(session, is_scan, xid, g_rc_ctx->info.master_id, txn_info) != OG_SUCCESS) {
            OG_LOG_RUN_WAR("[TXN][%u-%u-%u][standby request txn info failed] src_inst %u src_sid %u master_id %u",
                           xid.xmap.seg_id, xid.xmap.slot, xid.xnum, session->kernel->id, session->id,
                           g_rc_ctx->info.master_id);
            cm_reset_error();
            cm_sleep(MES_MSG_RETRY_TIME);
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

void dtc_get_txn_info(knl_session_t *session, bool32 is_scan, xid_t xid, txn_info_t *txn_info)
{
    while (!DB_IS_PRIMARY(&session->kernel->db)) {
        if (dtc_standby_get_txn_info(session, is_scan, xid, txn_info) == OG_SUCCESS) {
            return;
        }
    }
    uint8 inst_id;
    uint8 curr_id;

    inst_id = XID_INST_ID(xid);
    if (inst_id == session->kernel->id) {
        tx_get_info(session, is_scan, xid, txn_info);
        return;
    }

    for (;;) {
        curr_id = xid_get_inst_id(session, xid);
        if (curr_id == session->kernel->id) {
            if (rc_instance_accessible(inst_id)) {
                tx_get_info(session, is_scan, xid, txn_info);
            } else if (dtc_gbp_sf_enabled() && dtc_gbp_sf_is_down(inst_id)) {
                /*
                 * Survivor-only server-fault recovery: the origin instance is
                 * gone for this epoch and never becomes accessible again.  Do
                 * not spin while the caller holds a page latch (redo replay
                 * needs that latch); report the transaction as still active so
                 * its ITL is neither reused nor treated as committed.
                 */
                txn_info->scn = 0;
                txn_info->is_owscn = OG_FALSE;
                txn_info->status = (uint8)XACT_BEGIN;
                txn_info->xid = xid;
            } else {
                cm_sleep(MES_MSG_RETRY_TIME);
                continue;
            }
        } else {
            if (curr_id >= g_dtc->profile.node_count) {
                OG_LOG_RUN_WAR("inst_id is %d, curr_id is %d, seg_id is %d", inst_id, curr_id, xid.xmap.seg_id);
                knl_panic(0);
            }
            if (dtc_txn_hot_enabled(session) &&
                dtc_get_txn_info_from_hot(session, is_scan, xid, inst_id, txn_info) == OG_SUCCESS) {
                return;
            }
            if (dtc_get_remote_txn_info(session, is_scan, xid, curr_id, txn_info) != OG_SUCCESS) {
                OG_LOG_RUN_WAR("[TXN][%u-%u-%u][remote request txn info failed] src_inst %u src_sid %u owner_inst %u curr_id %u",
                               xid.xmap.seg_id, xid.xmap.slot, xid.xnum, session->kernel->id, session->id, inst_id,
                               curr_id);
                cm_reset_error();
                cm_sleep(MES_MSG_RETRY_TIME);
                continue;
            }
        }
        return;
    }
}

status_t dtc_undo_init(knl_session_t *session, uint8 inst_id)
{
    if (inst_id == session->kernel->id) {
        return OG_SUCCESS;
    }

    OG_LOG_RUN_INF("[RC] init deposit undo for instance %u", inst_id);

    undo_set_t *undo_set = UNDO_SET(session, inst_id);
    space_t *space = spc_get_undo_space(session, inst_id);
    core_ctrl_t *core_ctrl = DB_CORE_CTRL(session);

    undo_set->space = space;
    undo_set->inst_id = inst_id;
    return undo_init_impl(session, undo_set, 0, core_ctrl->undo_segments);
}

status_t dtc_tx_area_init(knl_session_t *session, uint8 inst_id)
{
    undo_set_t *undo_set = UNDO_SET(session, inst_id);

    if (inst_id == session->kernel->id) {
        return OG_SUCCESS;
    }

    OG_LOG_RUN_INF("[RC] init deposit transaction area for instance %u", inst_id);
    if (undo_set->tx_buf == NULL) {
        undo_set->tx_buf = (char *)malloc((size_t)session->kernel->attr.tran_buf_size);
        if (undo_set->tx_buf == NULL) {
            OG_LOG_RUN_ERR("[RC] failed to malloc memory for tx_buf in undo_set");
            OG_THROW_ERROR(ERR_ALLOC_MEMORY, session->kernel->attr.tran_buf_size, "deposit transaction");
            return OG_ERROR;
        }
    }
    status_t ret = memset_s(undo_set->tx_buf, (size_t)session->kernel->attr.tran_buf_size,
                            0, (size_t)session->kernel->attr.tran_buf_size);
    knl_securec_check(ret);
    /* for deposit transaction, only assign one background session to do rollback */
    undo_set->assign_workers = 1;
    for (uint32 i = 0; i < undo_set->assign_workers; i++) {
        undo_set->rb_ctx[i].inst_id = inst_id;
        undo_set->rb_ctx[i].worker_id = i;
        undo_set->rb_ctx[i].deposit_rollback = OG_FALSE;
        undo_set->rb_ctx[i].active = OG_TRUE;
        undo_set->rb_ctx[i].rcy_item_count = 0;

        if (g_knl_callback.alloc_knl_session(OG_TRUE, (knl_handle_t *)&undo_set->rb_ctx[i].session) != OG_SUCCESS) {
            CM_FREE_PTR(undo_set->tx_buf);
            OG_LOG_RUN_ERR("[RC] failed to alloc kernel session for undo rollback");
            return OG_ERROR;
        }
    }

    return tx_area_init_impl(session, undo_set, 0, UNDO_SEGMENT_COUNT(session), OG_FALSE);
}

status_t dtc_tx_area_init_partial(knl_session_t *session, uint8 inst_id)
{
    undo_set_t *undo_set = UNDO_SET(session, inst_id);

    if (inst_id == session->kernel->id) {
        return OG_SUCCESS;
    }

    OG_LOG_RUN_INF("[RC] init partial deposit transaction area for instance %u", inst_id);
    if (undo_set->tx_buf == NULL) {
        undo_set->tx_buf = (char *)malloc((size_t)session->kernel->attr.tran_buf_size);
        if (undo_set->tx_buf == NULL) {
            OG_LOG_RUN_ERR("[RC] failed to malloc memory for partial deposit tx_buf in undo_set");
            OG_THROW_ERROR(ERR_ALLOC_MEMORY, session->kernel->attr.tran_buf_size, "partial deposit transaction");
            return OG_ERROR;
        }
    }

    undo_set->assign_workers = session->kernel->attr.tx_rollback_proc_num;
    undo_set->active_workers = 0;
    for (uint32 i = 0; i < undo_set->assign_workers; i++) {
        rollback_ctx_t *rb_ctx = &undo_set->rb_ctx[i];
        rb_ctx->inst_id = inst_id;
        rb_ctx->worker_id = i;
        rb_ctx->deposit_rollback = OG_TRUE;
        rb_ctx->active = OG_FALSE;
        rb_ctx->rcy_item_count = 0;

        if (rb_ctx->session == NULL &&
            g_knl_callback.alloc_knl_session(OG_TRUE, (knl_handle_t *)&rb_ctx->session) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[RC] failed to alloc kernel session for partial undo rollback");
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

static void dtc_close_started_deposit_rollback_workers(undo_set_t *undoSet, uint32 workerCount)
{
    for (uint32 i = 0; i < workerCount; i++) {
        rollback_ctx_t *rbCtx = &undoSet->rb_ctx[i];
        if (!rbCtx->deposit_rollback || !rbCtx->active) {
            continue;
        }
        cm_close_thread(&rbCtx->thread);
    }
}

status_t dtc_tx_rollback_start(knl_session_t *session, uint8 inst_id)
{
    undo_set_t *undo_set = UNDO_SET(session, inst_id);

    if (DB_IS_PRIMARY(&session->kernel->db) && inst_id == session->kernel->id) {
        return OG_SUCCESS;
    }

    for (uint32 i = 0; i < undo_set->assign_workers; i++) {
        rollback_ctx_t *rbCtx = &undo_set->rb_ctx[i];
        if (rbCtx->deposit_rollback && !rbCtx->active) {
            continue;
        }
        if (rbCtx->deposit_rollback) {
            (void)cm_atomic_inc(&session->kernel->undo_ctx.active_workers);
        }
        if (cm_create_thread(tx_rollback_proc, 0, rbCtx, &rbCtx->thread) == OG_SUCCESS) {
            continue;
        }
        if (rbCtx->deposit_rollback) {
            (void)cm_atomic_dec(&session->kernel->undo_ctx.active_workers);
        }
        dtc_close_started_deposit_rollback_workers(undo_set, i);
        for (uint32 j = i; j < undo_set->assign_workers; j++) {
            rollback_ctx_t *unstarted = &undo_set->rb_ctx[j];
            if (!unstarted->deposit_rollback || !unstarted->active) {
                continue;
            }
            unstarted->active = OG_FALSE;
            if (undo_set->active_workers > 0) {
                (void)cm_atomic_dec(&undo_set->active_workers);
            }
        }
        OG_LOG_RUN_ERR("failed to create tx_rollback_proc %u", i);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

status_t dtc_tx_area_load_partial(knl_session_t *session, uint8 inst_id)
{
    if (DB_IS_PRIMARY(&session->kernel->db) && inst_id == session->kernel->id) {
        return OG_SUCCESS;
    }

    OG_LOG_RUN_INF("[RC] prepare partial deposit transaction area for instance %u", inst_id);

    undo_set_t *undo_set = UNDO_SET(session, inst_id);
    tx_area_deposit_prepare(session, undo_set);
    cm_atomic32_set(&g_deposit_area_ready[inst_id], 1);
    if (dtc_tx_rollback_start(session, inst_id) != OG_SUCCESS) {
        cm_atomic32_set(&g_deposit_area_ready[inst_id], 0);
        OG_LOG_RUN_ERR("[RC] failed to start partial dtc_tx_rollback");
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[RC] start partial dtc_tx_rollback");

    return OG_SUCCESS;
}

status_t dtc_tx_area_load(knl_session_t *session, uint8 inst_id)
{
    if (DB_IS_PRIMARY(&session->kernel->db) && inst_id == session->kernel->id) {
        return OG_SUCCESS;
    }

    OG_LOG_RUN_INF("[RC] load deposit transaction area for instance %u", inst_id);

    undo_set_t *undo_set = UNDO_SET(session, inst_id);
    tx_area_release(session, undo_set);
    cm_atomic32_set(&g_deposit_area_ready[inst_id], 0);
    if (dtc_tx_rollback_start(session, inst_id) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[RC] failed to start dtc_tx_rollback");
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[RC] start dtc_tx_rollback");

    return OG_SUCCESS;
}

void dtc_tx_rollback_close(knl_session_t *session, uint8 inst_id)
{
    undo_set_t *undoSet = UNDO_SET(session, inst_id);

    if (inst_id == session->kernel->id) {
        return;
    }

    for (uint32 i = 0; i < undoSet->assign_workers; i++) {
        rollback_ctx_t *rbCtx = &undoSet->rb_ctx[i];
        if (rbCtx->deposit_rollback && !rbCtx->active) {
            continue;
        }
        if (rbCtx->session != NULL) {
            rbCtx->session->killed = OG_TRUE;
            rbCtx->session->force_kill = OG_TRUE;
        }
        cm_close_thread(&rbCtx->thread);
    }

    if (undoSet->active_workers > 0) {
        OG_LOG_RUN_WAR("[RC] incomplete deposit rollback %u", inst_id);
    }
}

void dtc_rollback_close(knl_session_t *session, uint8 inst_id)
{
    undo_set_t *undo_set = UNDO_SET(session, inst_id);

    if (inst_id == session->kernel->id) {
        return;
    }

    cm_atomic32_set(&g_deposit_area_ready[inst_id], 0);
    OG_LOG_RUN_INF("[RC] release deposit transaction area for instance %u", inst_id);

    dtc_tx_rollback_close(session, inst_id);

    for (uint32 i = 0; i < undo_set->assign_workers; i++) {
        if (undo_set->rb_ctx[i].session != NULL) {
            g_knl_callback.release_knl_session(undo_set->rb_ctx[i].session);
            undo_set->rb_ctx[i].session = NULL;
        }
        undo_set->rb_ctx[i].worker_id = 0;
        undo_set->rb_ctx[i].deposit_rollback = OG_FALSE;
        undo_set->rb_ctx[i].active = OG_FALSE;
        undo_set->rb_ctx[i].rcy_item_count = 0;
    }

    // CM_FREE_PTR(undo_set->tx_buf);
    undo_set->assign_workers = 0;
    undo_set->active_workers = 0;
}

void dtc_undo_release(knl_session_t *session, uint8 inst_id)
{
    undo_set_t *undo_set = UNDO_SET(session, inst_id);

    if (inst_id == session->kernel->id) {
        return;
    }

    OG_LOG_RUN_INF("[RC] release deposit undo for instance %u", inst_id);

    if (undo_set->used) {
        undo_set_release(session, undo_set);
    }
}
