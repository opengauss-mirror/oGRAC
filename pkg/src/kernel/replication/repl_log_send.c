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
#include "knl_replication_module.h"
#include "knl_database.h"
#include "repl_log_send.h"
#include "repl_para_channel.h"
#include "cs_protocol.h"
#include "knl_context.h"
#include "knl_abr.h"
#include "dtc_database.h"
#include "dtc_dls.h"
#include "dtc_switchover.h"
#include "rc_reform.h"
#include "knl_redo_mailbox.h"

#define LSND_TID(ogx)           ((ogx)->thread.id)
#define LOGIN_CS_RETRY_COUNT    10 // login cascaded standby retry count
/*
 * Upper bound of redo bytes sent in one lsnd_send_log_sync call.  The sender
 * yields to the outer loop at this boundary so heartbeat, ABR, backup and
 * switch responses are not starved when the redo ring stays continuously full.
 */
#define LSND_MAX_SEND_BYTES_PER_ROUND (uint32)SIZE_M(256)

/* Capacity of one normal send ring slot (runtime-tunable for tests). */
uint32 g_lsnd_send_slot_size = LSND_SEND_SLOT_SIZE_DEFAULT;

/* Check whether LOG_ARCHIVE_DEST_n is set both SYNC and AFFIRM */
#define LSND_SYNC_AFFIRM(ogx)   ((ogx)->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC && \
    (ogx)->dest_info.affirm_mode == LOG_ARCH_AFFIRM)

/* Check whether LOG_ARCHIVE_DEST_n is in temp async state */
#define LSND_IS_TMP_ASYNC(ogx)  ((ogx)->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC && (ogx)->tmp_async)

/*
 * There are three scenes that do not need to wait for log synced on SYNC standby:
 * 1) If database is not primary;
 * 2) If database is set MAX_PERFORMANCE mode;
 * 3) If database is set AVAILABILITY mode and no established SYNC standby
 */
#define LSND_NO_NEED_WAIT_SYNC(db, ogx) \
    (!DB_IS_PRIMARY((db)) || MODE_MAX_PERFORMANCE((db)) || \
    (MODE_MAX_AVAILABILITY(db) && (ogx)->est_sync_standby_num == 0))

/*
 * There are three scenes that do not need to wait for log synced on ALL TYPE standby:
 * 1) If database is not primary;
 * 2) If database is set MAX_PERFORMANCE mode;
 * 3) If database is set AVAILABILITY mode and no established standby
 */
#define LSND_NO_NEED_WAIT_ALL(db, ogx) \
    (!DB_IS_PRIMARY((db)) || MODE_MAX_PERFORMANCE((db)) || (MODE_MAX_AVAILABILITY(db) && (ogx)->est_standby_num == 0))
/*
 * 1) If the standby is set ASYNC, no need to wait;
 * 2) If all standbys are set NOAFFIRM, log sender just wait for only one standby's ack.
 */
#define STANDBY_NO_NEED_WAIT(db, ogx, lsnd) \
    ((lsnd)->status < LSND_LOG_SHIFTING || \
    (lsnd)->dest_info.sync_mode != LOG_NET_TRANS_MODE_SYNC || \
    (MODE_MAX_PROTECTION(db) && (ogx)->affirm_standy_num > 0 && (lsnd)->dest_info.affirm_mode != LOG_ARCH_AFFIRM) || \
    (MODE_MAX_AVAILABILITY(db) && (ogx)->est_affirm_standy_num > 0 && (lsnd)->dest_info.affirm_mode != LOG_ARCH_AFFIRM))

typedef enum en_degrade_type {
    DEGRADE_FLUSH_LOG = 0,
    DEGRADE_WAIT_RESP = 1,
    DEGRADE_WAIT_SWITCH = 2,
    DEGRADE_SESSION_KILL = 3,
} degrade_type_t;

static void lsnd_set_tmp_async(lsnd_t *lsnd, degrade_type_t type);
static bool32 lsnd_flush_need_exit(knl_session_t *session);
static void lsnd_ack_recv_proc(thread_t *thread);
static void lsnd_ack_report_error(lsnd_t *lsnd);
static void lsnd_start_recv_thread(knl_session_t *session);
static void lsnd_stop_recv_thread(knl_session_t *session);
static bool32 lsnd_recv_busy(lsnd_t *lsnd);
static inline bool32 lsnd_is_running(lsnd_context_t *ogx, arch_attr_t *arch_attr);

/* Slot 0 is the legacy single buffer, or the dual-cluster async/oversized buffer. */
static inline rep_buffer_t *lsnd_io_buf(lsnd_t *lsnd)
{
    return &lsnd->send_bufs[0];
}

static inline void lsnd_ring_reset_unlocked(lsnd_t *lsnd)
{
    /* A zero ring size selects the legacy single buffer at slot 0. */
    for (uint32 i = 0; i <= lsnd->send_slot_num; i++) {
        lsnd->send_bufs[i].read_pos = 0;
        lsnd->send_bufs[i].write_pos = 0;
        lsnd->send_bufs[i].illusion_count = 0;
    }
    lsnd->send_prod = 0;
    lsnd->send_cons = 0;
    lsnd->big_len = 0;
}

static inline void lsnd_ring_reset(lsnd_t *lsnd)
{
    if (!db_dual_cluster_enabled(lsnd->session)) {
        lsnd_ring_reset_unlocked(lsnd);
        return;
    }
    cm_spin_lock(&lsnd->lock, NULL);
    lsnd_ring_reset_unlocked(lsnd);
    cm_spin_unlock(&lsnd->lock);
}

static inline rep_buffer_t *lsnd_prod_slot(lsnd_t *lsnd)
{
    return &lsnd->send_bufs[lsnd->send_slot_num == 0 ? 0 : lsnd->send_prod + 1];
}

static inline rep_buffer_t *lsnd_cons_slot(lsnd_t *lsnd)
{
    return &lsnd->send_bufs[lsnd->send_slot_num == 0 ? 0 : lsnd->send_cons + 1];
}

/*
 * Move producer to the next empty slot.  Returns OG_FALSE if every other slot
 * still holds unsent data (ring full).
 */
static bool32 lsnd_ring_advance_prod(lsnd_t *lsnd)
{
    if (lsnd->send_slot_num == 0) {
        return OG_FALSE;
    }
    uint32 next = (lsnd->send_prod + 1) % lsnd->send_slot_num;
    rep_buffer_t *slot = NULL;

    if (next == lsnd->send_cons) {
        slot = &lsnd->send_bufs[next + 1];
        if (slot->write_pos != slot->read_pos) {
            return OG_FALSE;
        }
        /*
         * Consumer is parked exactly on the next slot while it is empty.  This
         * should not happen under the ring invariants (consumer only stays on a
         * slot that holds data or equals send_prod); keep the recycling for
         * robustness and surface the anomaly instead of silently hiding it.
         */
        OG_LOG_RUN_WAR("[Log Sender] ring advance hit empty consumer slot (prod=%u cons=%u)",
                       lsnd->send_prod, lsnd->send_cons);
        slot->write_pos = 0;
        slot->read_pos = 0;
        lsnd->send_prod = next;
        return OG_TRUE;
    }

    slot = &lsnd->send_bufs[next + 1];
    if (slot->write_pos != slot->read_pos) {
        return OG_FALSE;
    }
    slot->write_pos = 0;
    slot->read_pos = 0;
    lsnd->send_prod = next;
    return OG_TRUE;
}

/* After a slot is fully drained, advance consumer to the next occupied slot. */
static void lsnd_ring_advance_cons(lsnd_t *lsnd)
{
    rep_buffer_t *slot = lsnd_cons_slot(lsnd);

    slot->write_pos = 0;
    slot->read_pos = 0;

    if (lsnd->send_cons == lsnd->send_prod) {
        return;
    }

    uint32 next = (lsnd->send_cons + 1) % lsnd->send_slot_num;
    lsnd->send_cons = next;
}

static void lsnd_free_send_bufs(lsnd_t *lsnd)
{
    for (uint32 i = 0; i <= lsnd->send_slot_num; i++) {
        cm_aligned_free(&lsnd->send_bufs[i].read_buf);
    }
}

static void lsnd_close_single_thread(lsnd_t *lsnd)
{
    if (lsnd->para_group != NULL) {
        para_repl_sender_stop(lsnd);
        return;
    }
    knl_instance_t *kernel = lsnd->session->kernel;
    lsnd_context_t *ogx = &kernel->lsnd_ctx;
    log_file_t *logfile = NULL;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(lsnd->session);

    cm_close_thread(&lsnd->thread);
    cm_close_device(cm_device_type(lsnd->arch_file.file_name), &lsnd->arch_file.handle);

    for (uint32 i = 0; i < logfile_set->logfile_hwm; i++) {
        logfile = &logfile_set->items[i];
        if (LOG_IS_DROPPED(logfile->ctrl->flg)) {
            continue;
        }

        cm_close_device(logfile->ctrl->type, &lsnd->log_handle[i]);
    }

    if (LSND_SYNC_AFFIRM(lsnd) && ogx->affirm_standy_num > 0) {
        ogx->affirm_standy_num--;
    }

    if (lsnd->status >= LSND_LOG_SHIFTING) {
        ogx->est_standby_num--;
        if (lsnd->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC && !lsnd->tmp_async) {
            knl_panic(ogx->est_sync_standby_num > 0);
            ogx->est_sync_standby_num--;

            if (LSND_SYNC_AFFIRM(lsnd) && ogx->est_affirm_standy_num > 0) {
                ogx->est_affirm_standy_num--;
            }
        }
    }
    lsnd_free_send_bufs(lsnd);
    cm_aligned_free(&lsnd->recv_buf.read_buf);
    if (lsnd->dest_info.compress_alg != COMPRESS_NONE) {
        cm_aligned_free(&lsnd->c_ctx.compress_buf);
        if (lsnd->dest_info.compress_alg == COMPRESS_ZSTD) {
            (void)ZSTD_freeCCtx(lsnd->c_ctx.zstd_cctx);
        }
    }
    CM_FREE_PTR(lsnd->extra_head);
    lsnd->is_disable = OG_TRUE;
}

static void lsnd_free_single_proc_context(lsnd_t *lsnd)
{
    if (lsnd == NULL || lsnd->is_disable) {
        return;
    }

    knl_session_t *session = lsnd->session;
    log_file_t *logfile = NULL;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);

    lsnd_free_send_bufs(lsnd);
    cm_aligned_free(&lsnd->recv_buf.read_buf);
    if (lsnd->dest_info.compress_alg != COMPRESS_NONE) {
        cm_aligned_free(&lsnd->c_ctx.compress_buf);
        if (lsnd->dest_info.compress_alg == COMPRESS_ZSTD) {
            (void)ZSTD_freeCCtx(lsnd->c_ctx.zstd_cctx);
        }
    }
    CM_FREE_PTR(lsnd->extra_head);

    for (uint32 i = 0; i < logfile_set->logfile_hwm; i++) {
        logfile = &logfile_set->items[i];
        if (LOG_IS_DROPPED(logfile->ctrl->flg)) {
            continue;
        }

        cm_close_device(logfile->ctrl->type, &lsnd->log_handle[i]);
    }

    lsnd->is_disable = OG_TRUE;
}

static bool32 lsnd_connecting_primary(knl_session_t *session, const char *host, uint16 port)
{
    database_t *db = &session->kernel->db;
    lrcv_context_t *lrcv = lrcv_get_local_stream(session);
    char pri_host[OG_HOST_NAME_BUFFER_SIZE];
    uint16 pri_port;

    if (DB_IS_PRIMARY(db) || lrcv == NULL || lrcv->pipe == NULL) {
        return OG_FALSE;
    }

    if (lrcv_get_primary_server(session, 0, pri_host, OG_HOST_NAME_BUFFER_SIZE, &pri_port) != OG_SUCCESS) {
        return OG_FALSE;
    }

    if (strcmp(host, pri_host) == 0 && port == pri_port) {
        return OG_TRUE;
    }

    return OG_FALSE;
}

static inline bool32 lsnd_cluster_route_enabled(knl_session_t *session)
{
    return db_dual_cluster_primary(session) && DB_IS_CLUSTER(session);
}

bool32 lsnd_para_destination_valid(lsnd_t *sender)
{
    if (!para_log_dual_cluster_enabled(sender->session) || sender->para_group == NULL || sender->is_disable) {
        return OG_FALSE;
    }
    knl_instance_t *kernel = sender->session->kernel;
    cm_spin_lock(&sender->lock, NULL);
    uint32 preferred = sender->dest_info.attr_idx;
    uint32 active = sender->active_dest_idx;
    bool32 valid = preferred < OG_MAX_ARCH_DEST && active < OG_MAX_ARCH_DEST;
    if (valid) {
        const arch_attr_t *owner = &kernel->attr.arch_attr[preferred];
        const arch_attr_t *target = &kernel->attr.arch_attr[active];
        uint32 state = kernel->arch_ctx.arch_proc[active].dest_status;
        /* A routed group keeps its preferred configuration and commit policy.
         * Its socket addresses belong to the active destination, as in serial. */
        valid = owner->enable && owner->dest_mode == LOG_ARCH_DEST_SERVICE &&
            owner->net_mode == sender->dest_info.sync_mode && owner->affirm_mode == sender->dest_info.affirm_mode &&
            owner->compress_alg == sender->dest_info.compress_alg &&
            target->dest_mode == LOG_ARCH_DEST_SERVICE &&
            (active == preferred || (target->used && (state == STATE_ALTERNATE || state == STATE_ENABLE))) &&
            strcmp(target->service.host, sender->dest_info.peer_host) == 0 &&
            target->service.port == sender->dest_info.peer_port &&
            (target->local_host[0] == '\0' || strcmp(target->local_host, sender->dest_info.local_host) == 0) &&
            target->net_mode == sender->dest_info.sync_mode && target->affirm_mode == sender->dest_info.affirm_mode &&
            target->compress_alg == sender->dest_info.compress_alg;
    }
    cm_spin_unlock(&sender->lock);
    return valid;
}

/*
 * A routed sender still belongs to its preferred slot. Its current slot must
 * also permit the connection, even when it is an ALTERNATE without enable set.
 */
static bool32 lsnd_stream_is_unused(knl_session_t *session, lsnd_t *lsnd)
{
    if (lsnd == NULL || lsnd->is_disable) {
        return OG_FALSE;
    }

    if (para_log_dual_cluster_enabled(session) && lsnd->para_group != NULL) {
        return !lsnd_para_destination_valid(lsnd);
    }

    if (lsnd_connecting_primary(session, lsnd->dest_info.peer_host, lsnd->dest_info.peer_port) ||
        arch_dest_state_disabled(session, lsnd->dest_info.attr_idx) ||
        DB_IS_CASCADED_PHYSICAL_STANDBY(&session->kernel->db)) {
        return OG_TRUE;
    }
    if (!lsnd_cluster_route_enabled(session)) {
        return OG_FALSE;
    }

    cm_spin_lock(&lsnd->lock, NULL);
    uint32 active_idx = lsnd->active_dest_idx;
    arch_attr_t *active = &session->kernel->attr.arch_attr[active_idx];
    uint32 state = session->kernel->arch_ctx.arch_proc[active_idx].dest_status;
    bool32 unused = active_idx != lsnd->dest_info.attr_idx &&
        (!active->used || active->dest_mode != LOG_ARCH_DEST_SERVICE ||
         (state != STATE_ALTERNATE && state != STATE_ENABLE) ||
         strcmp(active->service.host, lsnd->dest_info.peer_host) != 0 ||
         active->service.port != lsnd->dest_info.peer_port);
    cm_spin_unlock(&lsnd->lock);
    return unused;
}

void lsnd_close_all_thread(knl_session_t *session)
{
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;

    /*
     * Stop the global ACK receiver before taking the exclusive latch: the
     * receiver takes the shared latch in every poll cycle, so joining it while
     * holding the exclusive latch would self-deadlock.
     */
    lsnd_stop_recv_thread(session);

    cm_latch_x(&ogx->latch, session->id, NULL);
    for (uint16 i = 0; i < ogx->standby_num; i++) {
        if (ogx->lsnd[i] == NULL || ogx->lsnd[i]->is_disable) {
            continue;
        }

        lsnd_close_single_thread(ogx->lsnd[i]);
    }

    cm_release_eventfd(&ogx->eventfd);
    errno_t err = memset_sp(ogx, (uint32)OFFSET_OF(lsnd_context_t, lsnd), 0, (uint32)OFFSET_OF(lsnd_context_t, lsnd));
    knl_securec_check(err);

    cm_unlatch(&ogx->latch, NULL);
    OG_LOG_RUN_INF("[Log Sender] close all log sender thread.");
}

void lsnd_close_disabled_thread(knl_session_t *session)
{
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    bool32 need_close = OG_FALSE;

    /*
     * lsnd_close_disabled_thread is polled by the instance loop every few
     * milliseconds.  Stopping and re-creating the global ACK receiver on every
     * poll would tear down and respawn the thread dozens of times per second
     * even when no stream actually needs closing, so first check whether any
     * stream is unused and only touch the receiver when one is found.
     */
    cm_latch_s(&ogx->latch, session->id, OG_FALSE, NULL);
    for (uint16 i = 0; i < ogx->standby_num; i++) {
        if (lsnd_stream_is_unused(session, ogx->lsnd[i])) {
            need_close = OG_TRUE;
            break;
        }
    }
    cm_unlatch(&ogx->latch, NULL);

    if (!need_close) {
        return;
    }

    lsnd_stop_recv_thread(session);

    cm_latch_x(&ogx->latch, session->id, NULL);
    for (uint16 i = 0; i < ogx->standby_num; i++) {
        if (!lsnd_stream_is_unused(session, ogx->lsnd[i])) {
            continue;
        }

        OG_LOG_RUN_INF("[Log Sender] close unused log sender thread");
        ogx->lsnd[i]->is_deferred = OG_TRUE;

        lsnd_close_single_thread(ogx->lsnd[i]);
    }

    cm_unlatch(&ogx->latch, NULL);
    lsnd_start_recv_thread(session);
}

void lsnd_mark_reconnect(knl_session_t *session, bool32 resetid_changed, bool32 host_changed)
{
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;

    cm_latch_s(&ogx->latch, session->id, OG_FALSE, NULL);

    for (uint16 i = 0; i < ogx->standby_num; i++) {
        if (ogx->lsnd[i] != NULL && ogx->lsnd[i]->para_group != NULL) {
            para_repl_sender_reconnect(ogx->lsnd[i]);
            continue;
        }
        if (ogx->lsnd[i] != NULL && !ogx->lsnd[i]->is_disable && ogx->lsnd[i]->status > LSND_DISCONNECTED) {
            ogx->lsnd[i]->resetid_changed_reconnect = resetid_changed;
            ogx->lsnd[i]->host_changed_reconnect = host_changed;
        }
    }

    cm_unlatch(&ogx->latch, NULL);
}

void lsnd_schedule_rebalance(knl_session_t *session)
{
    if (session == NULL || session->kernel == NULL || !lsnd_cluster_route_enabled(session) ||
        !DB_IS_OPEN(session)) {
        return;
    }

    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    cm_latch_s(&ogx->latch, session->id, OG_FALSE, NULL);
    for (uint16 i = 0; i < ogx->standby_num; i++) {
        lsnd_t *lsnd = ogx->lsnd[i];
        if (lsnd == NULL || lsnd->is_disable) {
            continue;
        }

        cm_spin_lock(&lsnd->lock, NULL);
        lsnd->rebalance_pending = OG_TRUE;
        lsnd->last_rebalance_check_time = 0;
        cm_spin_unlock(&lsnd->lock);
    }
    cm_unlatch(&ogx->latch, NULL);
}

static bool32 lsnd_rcv_msg_is_valid(lsnd_t *lsnd, uint32 type)
{
    switch (type) {
        case REP_BATCH_RESP: {
            rep_batch_resp_t *batch_resp = (rep_batch_resp_t *)lsnd->recv_buf.read_buf.aligned_buf;
            if (log_point_is_invalid(&batch_resp->flush_point) || log_point_is_invalid(&batch_resp->rcy_point)) {
                return OG_FALSE;
            }
            break;
        }

        case REP_HEART_BEAT_RESP: {
            rep_hb_resp_t *hb_resp = (rep_hb_resp_t *)lsnd->recv_buf.read_buf.aligned_buf;
            if (lsnd->status < LSND_LOG_SHIFTING) {
                break;
            }
            if (log_point_is_invalid(&hb_resp->flush_point) || log_point_is_invalid(&hb_resp->rcy_point)) {
                return OG_FALSE;
            }
            break;
        }

        case REP_LOG_SWITCH_WAIT_REQ:
        case REP_QUERY_STATUS_RESP:
        case REP_SWITCH_REQ:
        case REP_ABR_RESP: {
            break;
        }

        case REP_CLUSTER_SWITCH_REQ:
        case REP_CLUSTER_SWITCH_CANCEL: {
            return db_dual_cluster_enabled(lsnd->session);
        }

        case REP_RECORD_BACKUPSET_REQ: {
            bak_record_t *rec = (bak_record_t *)lsnd->recv_buf.read_buf.aligned_buf;
            if (rec->attr.tag[0] == '\0' || rec->path[0] == '\0' ||
                rec->attr.backup_type < BACKUP_MODE_INVALID || rec->attr.backup_type > BACKUP_MODE_TABLESPACE ||
                rec->attr.compress < COMPRESS_NONE || rec->attr.compress > COMPRESS_LZ4 ||
                rec->status < BACKUP_SUCCESS || rec->status > BACKUP_FAILED ||
                rec->device < DEVICE_DISK || rec->device > DEVICE_UDS ||
                log_point_is_invalid(&rec->ctrlinfo.rcy_point) ||
                log_point_is_invalid(&rec->ctrlinfo.lrp_point)) {
                return OG_FALSE;
            }
            break;
        }

        default: {
            return OG_FALSE;
        }
    }

    return OG_TRUE;
}

static status_t lsnd_receive(lsnd_t *lsnd, uint32 timeout, uint32 *type, int32 *recv_size)
{
    rep_msg_header_t message_header;

    if (cs_read_stream(&lsnd->pipe, (char *)&message_header, timeout, sizeof(rep_msg_header_t),
                       recv_size) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to receive message from standby");
        return OG_ERROR;
    }

    if (*recv_size == 0) {
        return OG_SUCCESS;
    }

    *type = message_header.type;
    lsnd->last_recv_msg_size = message_header.size;
    uint32 remain_size = message_header.size - (uint32)*recv_size;

    if (*type == REP_QUERY_STATUS_RESP && remain_size != REP_QUERY_STATUS_RESP_V2_SIZE &&
        remain_size != REP_QUERY_STATUS_RESP_V3_SIZE && remain_size != sizeof(rep_query_status_resp_t)) {
        OG_LOG_RUN_ERR("[Log Sender] invalid query status response size %u", remain_size);
        return OG_ERROR;
    }

    if ((*type == REP_CLUSTER_SWITCH_REQ &&
         message_header.size != sizeof(rep_msg_header_t) + sizeof(rep_cluster_switch_req_t)) ||
        (*type == REP_CLUSTER_SWITCH_CANCEL &&
         message_header.size != sizeof(rep_msg_header_t) + sizeof(rep_cluster_switch_cancel_t))) {
        OG_LOG_RUN_ERR("[Log Sender] invalid cluster switch message size %u", message_header.size);
        return OG_ERROR;
    }

    if (message_header.size < (uint32)*recv_size || remain_size > lsnd->recv_buf.read_buf.buf_size) {
        OG_LOG_RUN_ERR("[Log Sender] invalid message_header size %u received, buf_size is %u, recv_size is %u",
                       message_header.size, (uint32)lsnd->recv_buf.read_buf.buf_size, (uint32)*recv_size);
        return OG_ERROR;
    }

    if (*type == REP_BATCH_RESP) {
        uint32 expected = db_dual_cluster_enabled(lsnd->session) ?
            (uint32)sizeof(rep_batch_resp_t) : REP_BATCH_RESP_V1_SIZE;
        if (remain_size != expected) {
            OG_LOG_RUN_ERR("[Log Sender] invalid batch response size %u, expected %u", remain_size, expected);
            return OG_ERROR;
        }
        errno_t cleared = memset_sp(lsnd->recv_buf.read_buf.aligned_buf, sizeof(rep_batch_resp_t), 0,
            sizeof(rep_batch_resp_t));
        knl_securec_check(cleared);
    }
    if (remain_size > 0) {
        if (cs_read_stream(&lsnd->pipe, lsnd->recv_buf.read_buf.aligned_buf, REPL_RECV_TIMEOUT, remain_size,
                           recv_size) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Sender] failed to receive message from standby");
            return OG_ERROR;
        }

        remain_size -= (uint32)*recv_size;
    }

    if (remain_size != 0) {
        OG_LOG_RUN_ERR("[Log Sender] receive abnormal message from standby, expected size is %u, but actual size is %d",
            (uint32)(message_header.size - sizeof(rep_msg_header_t)), *recv_size);
        return OG_ERROR;
    }

    if (*type == REP_QUERY_STATUS_RESP && message_header.size == sizeof(rep_msg_header_t) +
        REP_QUERY_STATUS_RESP_V2_SIZE) {
        rep_query_status_resp_t *resp = (rep_query_status_resp_t *)lsnd->recv_buf.read_buf.aligned_buf;
        resp->redo_build_id = 0;
    }
    if (!lsnd_rcv_msg_is_valid(lsnd, *type)) {
        OG_LOG_RUN_ERR("[Log Sender] invalid message %u received", *type);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t lsnd_send_switch_response(lsnd_t *lsnd)
{
    rep_msg_header_t rep_msg_header;
    rep_switch_resp_t req_switch_resp;

    if (lsnd->cluster_switch) {
        rep_msg_header_t cluster_hdr;
        rep_cluster_switch_resp_t cluster_resp;

        cluster_hdr.size = sizeof(rep_msg_header_t) + sizeof(rep_cluster_switch_resp_t);
        cluster_hdr.type = REP_CLUSTER_SWITCH_RESP;
        cluster_resp.state = REP_STATE_PROMOTE_APPROVE;
        cluster_resp.reserved = 0;
        dtc_switch_fill_resp(&cluster_resp);
        cluster_resp.request_id = lsnd->cluster_switch_remote_id;
        cluster_resp.epoch = lsnd->cluster_switch_epoch;

        if (cs_write_stream(&lsnd->pipe, (char *)&cluster_hdr, sizeof(rep_msg_header_t),
            (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Sender] failed to send cluster switchover response message to standby");
            return OG_ERROR;
        }
        if (cs_write_stream(&lsnd->pipe, (char *)&cluster_resp, sizeof(rep_cluster_switch_resp_t),
            (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Sender] failed to send cluster switchover response body to standby");
            return OG_ERROR;
        }

        lsnd->state = REP_STATE_NORMAL;
        lsnd->cluster_switch = OG_FALSE;
        lsnd->cluster_switch_id = 0;
        lsnd->cluster_switch_remote_id = 0;
        OG_LOG_RUN_INF("[Log Sender] send cluster switchover response to standby, demoted=%llx",
            cluster_resp.demoted_nodes);
        return OG_SUCCESS;
    }

    rep_msg_header.size = sizeof(rep_msg_header_t) + sizeof(rep_switch_resp_t);
    rep_msg_header.type = REP_SWITCH_RESP;
    req_switch_resp.state = lsnd->state;

    if (cs_write_stream(&lsnd->pipe, (char *)&rep_msg_header, sizeof(rep_msg_header_t),
        (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to send switchover response message to standby");
        return OG_ERROR;
    }

    if (cs_write_stream(&lsnd->pipe, (char *)&req_switch_resp, sizeof(rep_switch_resp_t),
        (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to send log sender state response message to standby");
        return OG_ERROR;
    }

    lsnd->state = REP_STATE_NORMAL;

    OG_LOG_RUN_INF("[Log Sender] send switchover response to standby");

    return OG_SUCCESS;
}

static status_t lsnd_send_cluster_switch_response(lsnd_t *lsnd, rep_state_t state)
{
    rep_msg_header_t rep_msg_header;
    rep_cluster_switch_resp_t cluster_resp;

    rep_msg_header.size = sizeof(rep_msg_header_t) + sizeof(rep_cluster_switch_resp_t);
    rep_msg_header.type = REP_CLUSTER_SWITCH_RESP;
    cluster_resp.state = state;
    cluster_resp.reserved = 0;
    dtc_switch_fill_resp(&cluster_resp);
    cluster_resp.request_id = lsnd->cluster_switch_remote_id;
    cluster_resp.epoch = lsnd->cluster_switch_epoch;

    if (cs_write_stream(&lsnd->pipe, (char *)&rep_msg_header, sizeof(rep_msg_header_t),
        (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to send cluster switchover response message to standby");
        return OG_ERROR;
    }
    if (cs_write_stream(&lsnd->pipe, (char *)&cluster_resp, sizeof(rep_cluster_switch_resp_t),
        (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to send cluster switchover response body to standby");
        return OG_ERROR;
    }

    lsnd->state = REP_STATE_NORMAL;
    lsnd->cluster_switch = OG_FALSE;
    dtc_switch_finish_forwarded_request(lsnd->cluster_switch_id);
    lsnd->cluster_switch_id = 0;
    lsnd->cluster_switch_remote_id = 0;
    OG_LOG_RUN_INF("[Log Sender] send cluster switchover response to standby, state=%d", (int)state);
    return OG_SUCCESS;
}

static status_t lsnd_process_switch_request(lsnd_t *lsnd)
{
    switch_ctrl_t *ctrl = &lsnd->session->kernel->switch_ctrl;

    cm_spin_lock(&ctrl->lock, NULL);

    if (ctrl->request != SWITCH_REQ_NONE) {
        cm_spin_unlock(&ctrl->lock);

        OG_LOG_RUN_INF("[Log Sender] primary may doing switchover");

        return lsnd_send_switch_response(lsnd);
    }
    ctrl->request = SWITCH_REQ_DEMOTE;
    lsnd->state = REP_STATE_DEMOTE_REQUEST;

    cm_spin_unlock(&ctrl->lock);

    OG_LOG_RUN_INF("[Log Sender] received switchover request from standby");

    return OG_SUCCESS;
}

static status_t lsnd_process_cluster_switch_request(lsnd_t *lsnd)
{
    knl_instance_t *kernel = lsnd->session->kernel;
    switch_ctrl_t *ctrl = &kernel->switch_ctrl;
    rep_cluster_switch_req_t *req = (rep_cluster_switch_req_t *)lsnd->recv_buf.read_buf.aligned_buf;

    if (req->request_id == 0 || lsnd->cluster_switch) {
        return OG_ERROR;
    }
    lsnd->cluster_switch_remote_id = req->request_id;
    lsnd->cluster_switch_epoch = req->epoch;

    if (req->epoch != kernel->db.ctrl.core.cluster_epoch) {
        OG_LOG_RUN_ERR("[Log Sender] cluster switchover epoch mismatch: local=%u peer=%u",
            kernel->db.ctrl.core.cluster_epoch, req->epoch);
        return OG_ERROR;
    }

    cm_spin_lock(&ctrl->lock, NULL);
    if (ctrl->request != SWITCH_REQ_NONE) {
        cm_spin_unlock(&ctrl->lock);
        OG_LOG_RUN_INF("[Log Sender] primary may doing switchover, reject cluster switch request");
        return lsnd_send_cluster_switch_response(lsnd, REP_STATE_REJECTED);
    }
    lsnd->state = REP_STATE_DEMOTE_REQUEST;
    lsnd->cluster_switch = OG_TRUE;
    cm_spin_unlock(&ctrl->lock);

    OG_LOG_RUN_INF("[Log Sender] received cluster switchover request from standby, epoch=%u nodes=%u",
        req->epoch, req->node_count);
    /* The primary reformer chooses the demote set from its own membership.
     * Publish SWITCH_REQ_DEMOTE only after the cluster context is installed. */
    if (dtc_switch_start_primary_demote(lsnd->session, req->epoch, &lsnd->cluster_switch_id) != OG_SUCCESS) {
        return lsnd_send_cluster_switch_response(lsnd, REP_STATE_REJECTED);
    }

    return OG_SUCCESS;
}

static inline void lsnd_trigger_record_backup(knl_session_t *session, uint32 client_id)
{
    knl_panic(!session->kernel->record_backup_trigger[client_id]);
    session->kernel->record_backup_trigger[client_id] = OG_TRUE;
}

static status_t lsnd_record_bak_request(lsnd_t *lsnd, const void *record)
{
    lsnd_bak_task_t *bak_task = &lsnd->bak_task;
    if (bak_task->task.status != BAK_TASK_DONE) {
        OG_LOG_RUN_ERR("[Log Sender] another backup record request is in progress");
        return OG_ERROR;
    }

    errno_t err = memcpy_s(&bak_task->record, sizeof(bak_record_t),
                           record, sizeof(bak_record_t));
    knl_securec_check(err);
    lsnd_trigger_record_backup(lsnd->session, lsnd->id);
    bak_task->task.failed = OG_FALSE;
    bak_task->task.status = BAK_TASK_WAIT_PROCESS;
    return OG_SUCCESS;
}

static status_t lsnd_process_record_bak_request(lsnd_t *lsnd)
{
    return lsnd_record_bak_request(lsnd, lsnd->recv_buf.read_buf.aligned_buf);
}

static void lsnd_process_abr_resp(lsnd_t *lsnd)
{
    rep_abr_resp_t *abr_resp = (rep_abr_resp_t *)lsnd->recv_buf.read_buf.aligned_buf;
    lsnd_abr_task_t *task = &lsnd->abr_task;
    if (task == NULL) {
        OG_LOG_RUN_ERR("[ABR] failed to process response, error log sender id %u", abr_resp->lsnd_id);
        return;
    }

    char *page = ((char *)abr_resp + sizeof(rep_abr_resp_t));
    abr_finish_task(task, OG_TRUE, page, task->buf_size);
}

static void lsnd_finish_build_handoff(lsnd_t *lsnd)
{
    if (lsnd->peer_redo_build_id == 0 || lsnd->status != LSND_LOG_SHIFTING ||
        !DB_IS_PRIMARY(&lsnd->session->kernel->db) ||
        lsnd->peer_contflush_point.rst_id != lsnd->peer_build_flush_point.rst_id ||
        lsnd->peer_contflush_point.asn < lsnd->peer_build_flush_point.asn ||
        lsnd->peer_flush_point.lfn < lsnd->peer_build_flush_point.lfn) {
        return;
    }
    if (lsnd->session->kernel->attr.arch_ignore_standby &&
        LOG_POINT_FILE_LT(lsnd->peer_contflush_point, dtc_my_ctrl(lsnd->session)->rcy_point)) {
        return;
    }
    if (arch_build_handoff(lsnd->session, lsnd->peer_redo_build_id)) {
        lsnd->peer_redo_build_id = 0;
    }
}

static void lsnd_update_peer_contflush_point(lsnd_t *lsnd, const log_point_t *contflush_point)
{
    if (!lsnd_cluster_route_enabled(lsnd->session)) {
        lsnd->peer_contflush_point = *contflush_point;
        return;
    }
    cm_spin_lock(&lsnd->lock, NULL);
    /* Ignore an ACK already in flight after the sender has paused this pipe. */
    if (!lsnd->recv_paused) {
        lsnd->peer_contflush_point = *contflush_point;
    }
    cm_spin_unlock(&lsnd->lock);
}

static inline void lsnd_wakeup_waiters(knl_session_t *session, cm_thread_eventfd_t *eventfd)
{
    if (db_dual_cluster_enabled(session) && DB_IS_CLUSTER(session)) {
        /* ACK can arrive after the commit waiter checks progress but before
         * it enters epoll_wait. Preserve this notification for dual clusters. */
        cm_notify_eventfd(eventfd);
    } else {
        cm_wakeup_eventfd(eventfd);
    }
}

static inline void lsnd_process_batch_resp(lsnd_t *lsnd)
{
    rep_batch_resp_t *batch_resp = (rep_batch_resp_t *)lsnd->recv_buf.read_buf.aligned_buf;

    lsnd->peer_flush_point = batch_resp->flush_point;

    cm_thread_eventfd_t *eventfd = &lsnd->session->kernel->lsnd_ctx.eventfd;
    lsnd_wakeup_waiters(lsnd->session, eventfd);

    lsnd->peer_rcy_point = batch_resp->rcy_point;
    lsnd->peer_replay_lsn = batch_resp->replay_lsn;
    lsnd->peer_flush_scn = batch_resp->flush_scn;
    lsnd->peer_current_scn = batch_resp->current_scn;
    if (lsnd->pipe.version >= CS_VERSION_13) {
        lsnd_update_peer_contflush_point(lsnd, &batch_resp->contflush_point);
        lsnd_finish_build_handoff(lsnd);
    }


    OG_LOG_DEBUG_INF("[Log Sender] peer flush point [%u-%u/%u/%llu], peer rcy point [%u-%u/%u/%llu]",
                     lsnd->peer_flush_point.rst_id, lsnd->peer_flush_point.asn,
                     lsnd->peer_flush_point.block_id, (uint64)lsnd->peer_flush_point.lfn,
                     lsnd->peer_rcy_point.rst_id, lsnd->peer_rcy_point.asn,
                     lsnd->peer_rcy_point.block_id, (uint64)lsnd->peer_rcy_point.lfn);
}

#define LSND_ROUTE_FAILURE_RETRY_SECS 30

static bool32 lsnd_route_view_matches(uint32 left_epoch, uint64 left_bitmap, uint64 left_version,
                                      uint32 right_epoch, uint64 right_bitmap, uint64 right_version)
{
    return left_epoch == right_epoch && left_bitmap == right_bitmap &&
        (left_version == OG_INVALID_ID64 || right_version == OG_INVALID_ID64 || left_version == right_version);
}

static uint64 lsnd_get_route_failed_bitmap(lsnd_t *lsnd, uint32 cluster_epoch, uint64 alive_bitmap,
                                           uint64 view_version, time_t now)
{
    uint64 failed_bitmap = 0;
    cm_spin_lock(&lsnd->lock, NULL);
    if (lsnd->route_failed_expire_time > now &&
        lsnd_route_view_matches(lsnd->route_failed_cluster_epoch, lsnd->route_failed_alive_bitmap,
                                lsnd->route_failed_view_version, cluster_epoch, alive_bitmap, view_version)) {
        failed_bitmap = lsnd->route_failed_node_bitmap;
    }
    cm_spin_unlock(&lsnd->lock);
    return failed_bitmap;
}

static void lsnd_refresh_route_failure_view(lsnd_t *lsnd, uint32 cluster_epoch, uint64 alive_bitmap,
                                            uint64 view_version, time_t now)
{
    cm_spin_lock(&lsnd->lock, NULL);
    if (lsnd->route_failed_expire_time <= now ||
        !lsnd_route_view_matches(lsnd->route_failed_cluster_epoch, lsnd->route_failed_alive_bitmap,
                                 lsnd->route_failed_view_version, cluster_epoch, alive_bitmap, view_version)) {
        lsnd->route_failed_node_bitmap = 0;
        lsnd->route_failed_cluster_epoch = cluster_epoch;
        lsnd->route_failed_alive_bitmap = alive_bitmap;
        lsnd->route_failed_view_version = view_version;
        lsnd->route_failed_expire_time = 0;
    }
    cm_spin_unlock(&lsnd->lock);
}

static void lsnd_mark_route_failed(lsnd_t *lsnd)
{
    if (!DB_IS_PRIMARY(&lsnd->session->kernel->db)) {
        return;
    }

    time_t now = cm_current_time();
    uint32 failed_node_id;
    uint32 cluster_epoch;
    uint64 alive_bitmap;
    uint64 view_version;
    cm_spin_lock(&lsnd->lock, NULL);
    failed_node_id = lsnd->route_target_node_id;
    cluster_epoch = lsnd->route_target_cluster_epoch;
    alive_bitmap = lsnd->route_target_alive_bitmap;
    view_version = lsnd->route_target_view_version;
    if (failed_node_id >= 64 || alive_bitmap == 0 ||
        (alive_bitmap & ((uint64)1 << failed_node_id)) == 0) {
        failed_node_id = lsnd->peer_node_id;
        cluster_epoch = lsnd->peer_cluster_epoch;
        alive_bitmap = lsnd->peer_stable_bitmap;
        view_version = lsnd->peer_view_version;
    }
    if (failed_node_id < 64 && alive_bitmap != 0 &&
        (alive_bitmap & ((uint64)1 << failed_node_id)) != 0) {
        if (lsnd->route_failed_expire_time <= now ||
            !lsnd_route_view_matches(lsnd->route_failed_cluster_epoch, lsnd->route_failed_alive_bitmap,
                                     lsnd->route_failed_view_version, cluster_epoch, alive_bitmap, view_version)) {
            lsnd->route_failed_node_bitmap = 0;
            lsnd->route_failed_cluster_epoch = cluster_epoch;
            lsnd->route_failed_alive_bitmap = alive_bitmap;
            lsnd->route_failed_view_version = view_version;
        }
        lsnd->route_failed_node_bitmap |= ((uint64)1 << failed_node_id);
        lsnd->route_failed_expire_time = now + LSND_ROUTE_FAILURE_RETRY_SECS;
    } else {
        failed_node_id = OG_INVALID_ID32;
    }
    cm_spin_unlock(&lsnd->lock);

    if (failed_node_id < 64) {
        OG_LOG_RUN_WAR("[Log Sender] exclude failed standby node %u from this route view for %u seconds "
                       "(epoch %u, view version %llu, bitmap %llx)", failed_node_id,
                       LSND_ROUTE_FAILURE_RETRY_SECS, cluster_epoch, view_version, alive_bitmap);
    }
}

static bool32 lsnd_current_route_is_temporarily_failed(lsnd_t *lsnd, time_t now)
{
    bool32 is_failed = OG_FALSE;
    cm_spin_lock(&lsnd->lock, NULL);
    if (lsnd->route_target_node_id < 64 && lsnd->route_failed_expire_time > now &&
        lsnd_route_view_matches(lsnd->route_failed_cluster_epoch, lsnd->route_failed_alive_bitmap,
                                lsnd->route_failed_view_version, lsnd->route_target_cluster_epoch,
                                lsnd->route_target_alive_bitmap, lsnd->route_target_view_version)) {
        is_failed = (lsnd->route_failed_node_bitmap & ((uint64)1 << lsnd->route_target_node_id)) != 0;
    }
    cm_spin_unlock(&lsnd->lock);
    return is_failed;
}

static inline void lsnd_process_hb_resp(lsnd_t *lsnd)
{
    rep_hb_resp_t *hb_resp = (rep_hb_resp_t *)lsnd->recv_buf.read_buf.aligned_buf;

    lsnd->peer_flush_point = hb_resp->flush_point;
    lsnd->peer_rcy_point = hb_resp->rcy_point;
    lsnd->peer_replay_lsn = hb_resp->replay_lsn;
    lsnd->peer_flush_scn = hb_resp->flush_scn;
    lsnd->peer_current_scn = hb_resp->current_scn;
    if (lsnd->pipe.version >= CS_VERSION_13) {
        lsnd_update_peer_contflush_point(lsnd, &hb_resp->contflush_point);
        lsnd_finish_build_handoff(lsnd);
    }

    /* Membership metadata is appended to the heartbeat for old-peer safety. */
    uint32 legacy_size = sizeof(rep_msg_header_t) + OFFSET_OF(rep_hb_resp_t, view_version);
    if (lsnd_cluster_route_enabled(lsnd->session) && lsnd->peer_node_id < 64 &&
        lsnd->last_recv_msg_size >= legacy_size) {
        bool32 schedule_rebalance = OG_FALSE;
        bool32 peer_not_member = OG_FALSE;
        uint32 connected_node_id;
        uint64 view_version = (lsnd->last_recv_msg_size >= sizeof(rep_msg_header_t) +
            OFFSET_OF(rep_hb_resp_t, view_version) + sizeof(hb_resp->view_version)) ?
            hb_resp->view_version : OG_INVALID_ID64;
        cm_spin_lock(&lsnd->lock, NULL);
        bool32 view_changed = hb_resp->view_stable &&
            (!lsnd->peer_view_stable || lsnd->peer_stable_bitmap != hb_resp->alive_bitmap ||
             lsnd->peer_cluster_epoch == OG_INVALID_ID32 ||
             lsnd->peer_cluster_epoch != hb_resp->cluster_epoch ||
             (view_version != OG_INVALID_ID64 && lsnd->peer_view_version != view_version));
        bool32 view_became_unstable = lsnd->peer_view_stable && !hb_resp->view_stable;
        if (view_changed || view_became_unstable) {
            lsnd->peer_view_generation++;
        }
        lsnd->peer_view_stable = hb_resp->view_stable;
        connected_node_id = lsnd->peer_node_id;
        if (hb_resp->view_stable) {
            peer_not_member = connected_node_id < 64 &&
                (hb_resp->alive_bitmap & ((uint64)1 << connected_node_id)) == 0;
            if (view_changed) {
                lsnd->route_failed_node_bitmap = 0;
                lsnd->route_failed_cluster_epoch = hb_resp->cluster_epoch;
                lsnd->route_failed_alive_bitmap = hb_resp->alive_bitmap;
                lsnd->route_failed_view_version = view_version;
                lsnd->route_failed_expire_time = 0;
            }
            lsnd->peer_cluster_epoch = hb_resp->cluster_epoch;
            lsnd->peer_stable_bitmap = hb_resp->alive_bitmap;
            lsnd->peer_view_version = view_version;
            if (lsnd->peer_node_id < 64 &&
                (hb_resp->alive_bitmap & ((uint64)1 << lsnd->peer_node_id)) != 0) {
                lsnd->route_target_node_id = lsnd->peer_node_id;
                lsnd->route_target_cluster_epoch = hb_resp->cluster_epoch;
                lsnd->route_target_alive_bitmap = hb_resp->alive_bitmap;
                lsnd->route_target_view_version = view_version;
                lsnd->route_failed_node_bitmap &= ~((uint64)1 << lsnd->peer_node_id);
            }
            if (view_changed && DB_IS_PRIMARY(&lsnd->session->kernel->db)) {
                lsnd->rebalance_pending = OG_TRUE;
                lsnd->last_rebalance_check_time = 0;
                schedule_rebalance = OG_TRUE;
            }
        }
        cm_spin_unlock(&lsnd->lock);
        if (schedule_rebalance) {
            OG_LOG_RUN_INF("[Log Sender] standby membership changed (epoch %u, view version %llu, bitmap %llx), "
                           "schedule stream rebalancing", hb_resp->cluster_epoch, view_version,
                           hb_resp->alive_bitmap);
        }
        if (peer_not_member) {
            OG_LOG_RUN_WAR("[Log Sender] connected standby node %u is absent from its stable membership view "
                           "(epoch %u, view version %llu, bitmap %llx), reconnect through a live endpoint",
                           connected_node_id, hb_resp->cluster_epoch, view_version, hb_resp->alive_bitmap);
            lsnd_ack_report_error(lsnd);
        }
    }
}

static void lsnd_try_exit_catchup(lsnd_t *lsnd)
{
    if (!db_dual_cluster_enabled(lsnd->session)) {
        return;
    }
    knl_instance_t *knl = lsnd->session->kernel;
    log_point_t current;

    cm_spin_lock(&lsnd->lock, NULL);
    if (!lsnd->catchup_mode) {
        cm_spin_unlock(&lsnd->lock);
        return;
    }
    current = knl->redo_ctx.curr_point;
    if (log_cmp_point(&lsnd->send_point, &current) < 0) {
        cm_spin_unlock(&lsnd->lock);
        return;
    }

    /*
     * lgwr checks catchup_mode while enqueueing a batch.  Keep the final
     * current-point comparison and the mode transition under the same lock,
     * otherwise a batch can be produced between the check and this store and
     * be discarded by lsnd_copy_batch(), leaving the receiver with an LFN
     * hole when the ring resumes at the next batch.
     */
    lsnd->catchup_mode = OG_FALSE;
    cm_spin_unlock(&lsnd->lock);
    OG_LOG_RUN_INF("[Log Sender] catch-up complete for %s, send_point [%u-%u/%u/%llu] reached curr_point "
                   "[%u-%u/%u/%llu], ARCHIVE_DEST mode now effective",
                   lsnd->dest_info.peer_host, lsnd->send_point.rst_id, lsnd->send_point.asn,
                   lsnd->send_point.block_id, (uint64)lsnd->send_point.lfn, current.rst_id,
                   current.asn, current.block_id, (uint64)current.lfn);
}

static void lsnd_process_query_status_ready(lsnd_t *lsnd)
{
    reset_log_t rst_log = lsnd->session->kernel->db.ctrl.core.resetlogs;
    lsnd_context_t *lsnd_ctx = &lsnd->session->kernel->lsnd_ctx;
    rep_query_status_resp_t *query_resp = (rep_query_status_resp_t *)lsnd->recv_buf.read_buf.aligned_buf;

    lsnd->peer_flush_point = query_resp->flush_point;
    lsnd->peer_rcy_point = query_resp->rcy_point;
    lsnd->peer_replay_lsn = query_resp->replay_lsn;
    lsnd->send_point = lsnd->peer_flush_point;
    /*
     * Flush is the receiver's durable watermark, not its applied point.
     * After a standby restart the local online files that covered
     * [replay, flush] may already have been recycled; starting the resend at
     * flush then leaves replay permanently behind its LRP.  Rewind to the
     * earlier replay point in the same reset stream so the sender can serve
     * the missing range from its archive.  A zero/foreign-rst replay point is
     * not a usable cursor and keeps the original flush semantics.
     */
    if (db_dual_cluster_enabled(lsnd->session) && !query_resp->local_replay_covered &&
        query_resp->rcy_point.lfn != 0 && query_resp->rcy_point.rst_id == query_resp->flush_point.rst_id &&
        log_cmp_point(&query_resp->rcy_point, &query_resp->flush_point) < 0) {
        lsnd->send_point = query_resp->rcy_point;
        OG_LOG_RUN_INF("[Log Sender] rewind send point from peer flush [%u-%u/%u/%llu] to peer replay "
                       "[%u-%u/%u/%llu] for standby catch-up",
                       query_resp->flush_point.rst_id, query_resp->flush_point.asn,
                       query_resp->flush_point.block_id, (uint64)query_resp->flush_point.lfn,
                       query_resp->rcy_point.rst_id, query_resp->rcy_point.asn,
                       query_resp->rcy_point.block_id, (uint64)query_resp->rcy_point.lfn);
    }
    OG_LOG_RUN_INF("[Log Sender] received message REP_QUERY_STATUS_RESP, peer flush point "
                   "[%u-%u/%u/%llu], peer rcy point [%u-%u/%u/%llu]",
                   lsnd->peer_flush_point.rst_id, lsnd->peer_flush_point.asn,
                   lsnd->peer_flush_point.block_id, (uint64)lsnd->peer_flush_point.lfn,
                   lsnd->peer_rcy_point.rst_id, lsnd->peer_rcy_point.asn,
                   lsnd->peer_rcy_point.block_id, (uint64)lsnd->peer_rcy_point.lfn);

    if (lsnd->send_point.lfn == rst_log.last_lfn) {
        lsnd->send_point.rst_id = rst_log.rst_id;
        lsnd->send_point.asn = rst_log.last_asn + 1;
        lsnd->send_point.block_id = 0;
        OG_LOG_RUN_INF("[Log Sender] Peer flush point equals to last restlog[%u-%u/%llu], "
                       "so move send point to next [%u-%u/%u/%llu]",
                       rst_log.rst_id, rst_log.last_asn, rst_log.last_lfn,
                       lsnd->send_point.rst_id, lsnd->send_point.asn,
                       lsnd->send_point.block_id, (uint64)lsnd->send_point.lfn);
    }

    lsnd->catchup_mode = db_dual_cluster_enabled(lsnd->session) &&
        log_cmp_point(&lsnd->send_point, &lsnd->session->kernel->redo_ctx.curr_point) < 0;
    if (lsnd->catchup_mode) {
        OG_LOG_RUN_INF("[Log Sender] enter catch-up mode for %s until send_point reaches curr_point "
                       "(peer flush [%u-%u/%u/%llu], curr [%u-%u/%u/%llu])",
                       lsnd->dest_info.peer_host, lsnd->send_point.rst_id, lsnd->send_point.asn,
                       lsnd->send_point.block_id, (uint64)lsnd->send_point.lfn,
                       lsnd->session->kernel->redo_ctx.curr_point.rst_id,
                       lsnd->session->kernel->redo_ctx.curr_point.asn,
                       lsnd->session->kernel->redo_ctx.curr_point.block_id,
                       (uint64)lsnd->session->kernel->redo_ctx.curr_point.lfn);
    }

    /* Query-status handler runs on the lsnd thread; take the lock in case the
     * flush path is concurrently touching the ring (e.g., during reconnect). */
    lsnd_ring_reset(lsnd);
    lsnd->status = LSND_LOG_SHIFTING;

    lsnd_ctx->est_standby_num++;
    if (lsnd->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC && !lsnd->tmp_async) {
        lsnd_ctx->est_sync_standby_num++;
        if (lsnd->dest_info.affirm_mode == LOG_ARCH_AFFIRM) {
            lsnd_ctx->est_affirm_standy_num++;
        }
    }
}

static status_t lsnd_process_query_route(lsnd_t *lsnd)
{
    rep_query_status_resp_t *query_resp = (rep_query_status_resp_t *)lsnd->recv_buf.read_buf.aligned_buf;
    bool32 standby_view_stable = OG_FALSE;
    uint64 standby_alive_bitmap = 0;
    uint64 standby_view_version = OG_INVALID_ID64;
    uint32 standby_cluster_epoch = OG_INVALID_ID32;
    uint32 standby_node_id = OG_INVALID_ID32;
    bool32 standby_node_not_member = OG_FALSE;

    uint32 legacy_size = sizeof(rep_msg_header_t) + OFFSET_OF(rep_query_status_resp_t, standby_view_version);
    if (lsnd->last_recv_msg_size >= legacy_size) {
        standby_view_stable = query_resp->standby_view_stable;
        standby_alive_bitmap = query_resp->standby_alive_bitmap;
        if (lsnd->last_recv_msg_size >= sizeof(rep_msg_header_t) +
            OFFSET_OF(rep_query_status_resp_t, standby_view_version) + sizeof(query_resp->standby_view_version)) {
            standby_view_version = query_resp->standby_view_version;
        }
        if (lsnd->last_recv_msg_size >= sizeof(rep_msg_header_t) +
            OFFSET_OF(rep_query_status_resp_t, standby_cluster_epoch) + sizeof(query_resp->standby_cluster_epoch)) {
            standby_cluster_epoch = query_resp->standby_cluster_epoch;
        }
        standby_node_id = query_resp->standby_node_id;
    }

    cm_spin_lock(&lsnd->lock, NULL);
    if (lsnd->rebalance_previous_dest != OG_INVALID_ID32 &&
        (!standby_view_stable || standby_node_id != lsnd->route_target_node_id ||
         standby_cluster_epoch != lsnd->route_target_cluster_epoch ||
         standby_alive_bitmap != lsnd->route_target_alive_bitmap ||
         standby_view_version != lsnd->route_target_view_version)) {
        cm_spin_unlock(&lsnd->lock);
        OG_LOG_RUN_WAR("[Log Sender] standby view changed before completing stream rebalancing");
        return OG_ERROR;
    }
    lsnd->peer_node_id = standby_node_id;
    standby_node_not_member = standby_view_stable &&
        (standby_node_id >= 64 || (standby_alive_bitmap & ((uint64)1 << standby_node_id)) == 0);
    bool32 view_changed = standby_view_stable &&
        (!lsnd->peer_view_stable || lsnd->peer_stable_bitmap != standby_alive_bitmap ||
         (standby_cluster_epoch != OG_INVALID_ID32 && lsnd->peer_cluster_epoch != standby_cluster_epoch) ||
         (standby_view_version != OG_INVALID_ID64 && lsnd->peer_view_version != standby_view_version));
    bool32 view_became_unstable = lsnd->peer_view_stable && !standby_view_stable;
    if (view_changed || view_became_unstable) {
        lsnd->peer_view_generation++;
    }
    lsnd->peer_view_stable = standby_view_stable;
    if (standby_view_stable) {
        if (view_changed) {
            lsnd->route_failed_node_bitmap = 0;
            lsnd->route_failed_cluster_epoch = standby_cluster_epoch;
            lsnd->route_failed_alive_bitmap = standby_alive_bitmap;
            lsnd->route_failed_view_version = standby_view_version;
            lsnd->route_failed_expire_time = 0;
        }
        lsnd->peer_stable_bitmap = standby_alive_bitmap;
        lsnd->peer_view_version = standby_view_version;
        if (standby_cluster_epoch != OG_INVALID_ID32) {
            lsnd->peer_cluster_epoch = standby_cluster_epoch;
        }
        if (standby_node_id < 64 && (standby_alive_bitmap & ((uint64)1 << standby_node_id)) != 0) {
            lsnd->route_target_node_id = standby_node_id;
            lsnd->route_target_cluster_epoch = standby_cluster_epoch;
            lsnd->route_target_alive_bitmap = standby_alive_bitmap;
            lsnd->route_target_view_version = standby_view_version;
            lsnd->route_failed_node_bitmap &= ~((uint64)1 << standby_node_id);
        }
    }
    if (standby_cluster_epoch == OG_INVALID_ID32) {
        lsnd->peer_cluster_epoch = OG_INVALID_ID32; // learned from heartbeat metadata on legacy peers
    }
    if (DB_IS_PRIMARY(&lsnd->session->kernel->db) && lsnd->peer_view_stable &&
        lsnd->active_dest_idx != lsnd->dest_info.attr_idx) {
        lsnd->rebalance_pending = OG_TRUE;
        lsnd->last_rebalance_check_time = 0;
    }
    cm_spin_unlock(&lsnd->lock);

    if (standby_node_not_member) {
        OG_LOG_RUN_WAR("[Log Sender] reject standby node %u because it is absent from its stable membership view "
                       "(epoch %u, view version %llu, bitmap %llx)", standby_node_id, standby_cluster_epoch,
                       standby_view_version, standby_alive_bitmap);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t lsnd_process_query_status_resp(lsnd_t *lsnd)
{
    rep_query_status_resp_t *query_resp = (rep_query_status_resp_t *)lsnd->recv_buf.read_buf.aligned_buf;
    if (lsnd_cluster_route_enabled(lsnd->session)) {
        OG_RETURN_IFERR(lsnd_process_query_route(lsnd));
        if (lsnd->rebalance_previous_dest != OG_INVALID_ID32 && !query_resp->is_ready) {
            return OG_ERROR;
        }
        lsnd->rebalance_previous_dest = OG_INVALID_ID32;
    }
    if (query_resp->is_ready) {
        lsnd->peer_redo_build_id = db_dual_cluster_enabled(lsnd->session) ? query_resp->redo_build_id : 0;
        lsnd->peer_build_flush_point = query_resp->flush_point;
        lsnd_process_query_status_ready(lsnd);
    } else {
        OG_LOG_DEBUG_INF("[Log Sender] Receive message REP_QUERY_STATUS_RESP, standby is not ready.");
    }

    lsnd->peer_is_building = query_resp->is_building;

    if (DB_IS_PRIMARY(&lsnd->session->kernel->db) && query_resp->is_building_cascaded) {
        lsnd->is_deferred = OG_TRUE;
        arch_set_deststate_disabled(lsnd->session, lsnd->dest_info.attr_idx);
        OG_LOG_RUN_INF("[Log Sender] query standby status, local is primary, "
                       "peer is building cascaded physical standby, should disconnect with it");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static void lsnd_process_switch_wait(lsnd_t *lsnd)
{
    rep_log_switch_wait_t *switch_wait = (rep_log_switch_wait_t *)lsnd->recv_buf.read_buf.aligned_buf;

    if (switch_wait->wait_point.asn != OG_INVALID_ASN) {
        lsnd->wait_point = switch_wait->wait_point;
        if (lsnd->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC) {
            lsnd_set_tmp_async(lsnd, DEGRADE_WAIT_SWITCH);
        }
    } else {
        lsnd->send_point = lsnd->wait_point;
        lsnd->wait_point = switch_wait->wait_point;
        OG_LOG_RUN_INF("[Log Sender] standby log switch will go ahead");
    }
}

static status_t lsnd_process_message(lsnd_t *lsnd, uint32 type)
{
    lsnd->last_recv_time = cm_current_time();

    switch (type) {
        case REP_BATCH_RESP: {
            lsnd_process_batch_resp(lsnd);
            break;
        }
        case REP_QUERY_STATUS_RESP: {
            if (lsnd_process_query_status_resp(lsnd) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        }
        case REP_HEART_BEAT_RESP: {
            lsnd_process_hb_resp(lsnd);
            break;
        }
        case REP_SWITCH_REQ: {
            if (lsnd_process_switch_request(lsnd) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        }
        case REP_CLUSTER_SWITCH_REQ: {
            if (lsnd_process_cluster_switch_request(lsnd) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        }
        case REP_CLUSTER_SWITCH_CANCEL: {
            rep_cluster_switch_cancel_t *cancel = (rep_cluster_switch_cancel_t *)lsnd->recv_buf.read_buf.aligned_buf;
            if (lsnd->cluster_switch && cancel->request_id == lsnd->cluster_switch_remote_id &&
                cancel->epoch == lsnd->cluster_switch_epoch &&
                dtc_switch_cancel_primary_demote(lsnd->session, cancel->epoch,
                    lsnd->cluster_switch_id) != OG_SUCCESS) {
                /* LRCV retries cancellation; keep the handshake alive for its final decision. */
                OG_LOG_RUN_WAR("[Log Sender] could not forward cluster switch cancellation");
            }
            break;
        }
        case REP_ABR_RESP: {
            lsnd_process_abr_resp(lsnd);
            break;
        }
        case REP_RECORD_BACKUPSET_REQ: {
            if (lsnd_process_record_bak_request(lsnd) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        }
        case REP_LOG_SWITCH_WAIT_REQ: {
            lsnd_process_switch_wait(lsnd);
            break;
        }
        default: {
            OG_LOG_RUN_ERR("[Log Sender] invalid replication message type %u", type);
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

/* Ordinary replication owns receive processing in the sender thread. Drain
 * queued responses before applying its original no-response timeout check. */
static status_t lsnd_process_message_if_any(lsnd_t *lsnd)
{
    int32 recv_size;
    uint32 type;

    for (;;) {
        if (lsnd_receive(lsnd, 0, &type, &recv_size) != OG_SUCCESS) {
            return OG_ERROR;
        }
        if (recv_size == 0) {
            break;
        }
        if (lsnd_process_message(lsnd, type) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Sender] failed to process message from standby");
            return OG_ERROR;
        }
    }

    if (lsnd->state == REP_STATE_NORMAL &&
        (cm_current_time() - lsnd->last_recv_time) >= lsnd->timeout) {
        OG_LOG_RUN_ERR("[Log Sender] %lu has not received response more than %u s", LSND_TID(lsnd), lsnd->timeout);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t lsnd_record_backup_response_to(lsnd_t *lsnd, cs_pipe_t *pipe)
{
    rep_bak_task_t *task = &lsnd->bak_task.task;
    rep_msg_header_t rep_msg_header;

    if (task->status != BAK_TASK_WAIT_RESPONSE) {
        return OG_SUCCESS;
    }

    rep_msg_header.size = sizeof(rep_msg_header_t) + sizeof(bool32);
    rep_msg_header.type = REP_RECORD_BACKUPSET_RESP;

    if (cs_write_stream(pipe, (char *)&rep_msg_header, sizeof(rep_msg_header_t),
                        (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to send record backupset response message to standby");
        return OG_ERROR;
    }

    if (cs_write_stream(pipe, (char *)&task->failed, sizeof(bool32),
                        (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to send record backupset status to standby");
        return OG_ERROR;
    }

    OG_LOG_RUN_INF("[Log Sender] send record backupset response to standby");

    task->status = BAK_TASK_DONE;
    return OG_SUCCESS;
}

static status_t lsnd_process_record_backup_response(lsnd_t *lsnd)
{
    return lsnd_record_backup_response_to(lsnd, &lsnd->pipe);
}

// Process ABR message to standby if any ABR task is triggered
static void lsnd_process_abr_task(lsnd_t *lsnd)
{
    lsnd_abr_task_t *task = &lsnd->abr_task;

    cm_spin_lock(&task->lock, NULL);
    if (task->running && !task->executing) {
        task->executing = OG_TRUE;
        // send ABR message to standby
        if (abr_send_page_fetch_req(lsnd, task) != OG_SUCCESS) {
            /*
             * if send ABR failed, just continue and retry at next time.
             * no need to return failure. When send timeout, task will been reset at abr_wait_task_done
             */
            task->executing = OG_FALSE;
            OG_LOG_RUN_WAR("[ABR] failed to send ABR task to standby for page[%u-%u] with lsnd id %u",
                           task->file, task->page, task->lsnd_id);
        } else {
            OG_LOG_RUN_INF("[ABR] succeed to send ABR task to standby for file %u page %u with lsnd id %u",
                           task->file, task->page, task->lsnd_id);
        }
    }

    cm_spin_unlock(&task->lock);
}

/* Only the parallel channel-zero sender writes these frames. The existing
 * serial sender keeps its pipe, scheduling and task helpers. */
status_t lsnd_para_send_control(lsnd_t *sender, cs_pipe_t *pipe, bool32 backup_current, uint64 applied_lsn)
{
    if (!para_log_dual_cluster_enabled(sender->session)) {
        return OG_ERROR;
    }
    /* A completed request from a disconnected generation must not complete
     * a newer backup that happens to use the replacement channel. */
    if (!backup_current && sender->bak_task.task.status == BAK_TASK_WAIT_RESPONSE) {
        sender->bak_task.task.status = BAK_TASK_DONE;
    }
    OG_RETURN_IFERR(lsnd_record_backup_response_to(sender, pipe));
    lsnd_abr_task_t *task = &sender->abr_task;
    cm_spin_lock(&task->lock, NULL);
    status_t status = OG_SUCCESS;
    /* Channel zero owns this pipe. A replacement peer must catch up to the
     * original page request before either an initial send or a resend. */
    if (task->running && !task->executing && applied_lsn >= task->required_lsn) {
        if (sender->para_abr_sequence == OG_MAX_UINT16) {
            cm_spin_unlock(&task->lock);
            return OG_ERROR;
        }
        /* Legacy ABR echoes this field without interpreting it. Channel zero
         * uses a task tag so a late same-page reply cannot complete a new task. */
        task->lsnd_id = (uint16)++sender->para_abr_sequence;
        task->executing = OG_TRUE;
        status = abr_send_page_fetch_req_to(sender, task, pipe);
        if (status != OG_SUCCESS) {
            task->executing = OG_FALSE;
        }
    }
    cm_spin_unlock(&task->lock);
    return status;
}

status_t lsnd_para_receive_control(lsnd_t *sender, uint32 type, const char *body, uint32 size)
{
    if (!para_log_dual_cluster_enabled(sender->session)) {
        return OG_ERROR;
    }
    if (type == REP_RECORD_BACKUPSET_REQ && size == sizeof(bak_record_t)) {
        return lsnd_record_bak_request(sender, body);
    }
    if (type != REP_ABR_RESP || size < sizeof(rep_abr_resp_t)) {
        return OG_ERROR;
    }
    rep_abr_resp_t response;
    knl_securec_check(memcpy_sp(&response, sizeof(response), body, sizeof(response)));
    lsnd_abr_task_t *task = &sender->abr_task;
    cm_spin_lock(&task->lock, NULL);
    /* A timed-out task may already have been replaced. Never copy a response
     * for a different page, sender or buffer size into the new task. */
    if (task->running && task->executing && response.lsnd_id == task->lsnd_id &&
        response.file == task->file && response.page == task->page && size - sizeof(response) == task->buf_size) {
        knl_securec_check(memcpy_sp(task->buf, task->buf_size, body + sizeof(response), task->buf_size));
        task->succeeded = OG_TRUE;
        task->executing = OG_FALSE;
        task->running = OG_FALSE;
    }
    cm_spin_unlock(&task->lock);
    return OG_SUCCESS;
}

static inline bool32 lsnd_need_notify_repair(lsnd_t *lsnd)
{
    lrcv_context_t *lrcv = lrcv_get_local_stream(lsnd->session);
    database_t *db = &lsnd->session->kernel->db;

    if (DB_IS_PRIMARY(db) ||
        (DB_IS_PHYSICAL_STANDBY(db) && lrcv != NULL && lrcv->status == LRCV_READY)) {
        return OG_TRUE;
    }

    return OG_FALSE;
}

static status_t lsnd_put_batch_message(lsnd_t *lsnd, log_point_t *point, uint32 file_id, uint64 size)
{
    rep_msg_header_t *rep_msg_header = NULL;
    rep_batch_req_t *rep_batch_req = NULL;
    log_batch_t *batch = NULL;
    log_batch_tail_t *tail = NULL;
    uint32 left_size = (uint32)size;
    log_context_t *redo_ctx = &lsnd->session->kernel->redo_ctx;
    uint32 block_size;
    log_file_t *file = NULL;
    uint32 new_compress_buf_size = 0;


    if (file_id < redo_ctx->logfile_hwm) {
        file = &redo_ctx->files[file_id];
        block_size = file->ctrl->block_size;
    } else {
        file = NULL;
        block_size = lsnd->arch_file.block_size;
    }
    if (block_size == 0) {
        OG_LOG_RUN_ERR("[Log Sender] invalid block size for source point [%u-%u/%u/%llu]",
                       point->rst_id, point->asn, point->block_id, (uint64)point->lfn);
        return OG_ERROR;
    }

    lsnd_ring_reset(lsnd);

    rep_msg_header = (rep_msg_header_t *)(lsnd->extra_head);
    rep_msg_header->size = (uint32)size + lsnd->header_size;
    rep_msg_header->type = REP_BATCH_REQ;

    rep_batch_req = (rep_batch_req_t *)(lsnd->extra_head + sizeof(rep_msg_header_t));
    rep_batch_req->log_point = *point;
    rep_batch_req->log_file_id = file_id;
    rep_batch_req->curr_point = redo_ctx->curr_point;
    rep_batch_req->compress_alg = lsnd->dest_info.compress_alg;
    rep_batch_req->src_dbid = lsnd->session->kernel->db.ctrl.core.dbid;
    rep_batch_req->src_node_id = lsnd->session->kernel->id;
    rep_batch_req->reserved_perf_seq = 0;

    batch = (log_batch_t *)lsnd->send_bufs[0].read_buf.aligned_buf;
    if (log_need_realloc_buf(batch, &lsnd->send_bufs[0].read_buf, "lsnd batch buffer", OG_MAX_BATCH_SIZE + SIZE_K(4))) {
        if (lsnd->dest_info.compress_alg == COMPRESS_NONE) {
            return OG_SUCCESS;
        } else if (lsnd->dest_info.compress_alg == COMPRESS_ZSTD) {
            new_compress_buf_size = (uint32)ZSTD_compressBound((uint32)OG_MAX_BATCH_SIZE) + SIZE_K(4);
        } else if (lsnd->dest_info.compress_alg == COMPRESS_LZ4) {
            new_compress_buf_size = (uint32)LZ4_compressBound((int32)OG_MAX_BATCH_SIZE) + SIZE_K(4);
        } else {
            OG_LOG_RUN_ERR("[Log Sender] unsupported compress algorithm.");
            return OG_ERROR;
        }

        if (cm_aligned_realloc((int64)new_compress_buf_size, "lsnd compress buffer",
                               &lsnd->c_ctx.compress_buf) != OG_SUCCESS) {
            CM_ABORT(0, "ABORT INFO: malloc lsnd compress buffer fail.");
        }
        lsnd->c_ctx.compress_buf.buf_size = new_compress_buf_size;
        return OG_SUCCESS;
    }
    tail = (log_batch_tail_t *)((char *)batch + batch->size - sizeof(log_batch_tail_t));
    lsnd->last_put_point = *point;

    if (size < batch->space_size) {
        lsnd->notify_repair = lsnd_need_notify_repair(lsnd);
        OG_LOG_RUN_ERR("[Log Sender] found invalid batch at point [%u-%u/%u/%llu], batch size is %u, "
                       "larger than read size %llu",
                       point->rst_id, point->asn, point->block_id, (uint64)point->lfn, batch->space_size, size);
        return OG_ERROR;
    }

    if (db_dual_cluster_enabled(lsnd->session) &&
        (batch->head.point.rst_id != point->rst_id || batch->head.point.asn != point->asn ||
         batch->head.point.block_id != point->block_id)) {
        lsnd->notify_repair = lsnd_need_notify_repair(lsnd);
        OG_LOG_RUN_ERR("[Log Sender] source cursor [%u-%u/%u] does not match batch [%u-%u/%u, lfn %llu]; "
                       "refusing to scan or reposition the send point",
                       point->rst_id, point->asn, point->block_id,
                       batch->head.point.rst_id, batch->head.point.asn, batch->head.point.block_id,
                       (uint64)batch->head.point.lfn);
        return OG_ERROR;
    }

    while (left_size >= sizeof(log_batch_t)) {
        if (!rcy_validate_batch(batch, tail)) {
            lsnd->notify_repair = lsnd_need_notify_repair(lsnd);
            OG_LOG_RUN_ERR("[Log Sender] Invalid batch with lfn %llu read, size is [%u/%llu]",
                           (uint64)batch->head.point.lfn, left_size, size);
            return OG_ERROR;
        }

        if (db_dual_cluster_enabled(lsnd->session) && (uint64)left_size == size &&
            lsnd->catchup_mode && lsnd->peer_flush_point.lfn != 0 &&
            lsnd->send_point.lfn <= lsnd->peer_flush_point.lfn &&
            batch->head.point.lfn > lsnd->peer_flush_point.lfn + 1) {
            lsnd->notify_repair = lsnd_need_notify_repair(lsnd);
            OG_LOG_RUN_ERR("[Log Sender] source point [%u-%u/%u] has a logical gap: peer flush lfn %llu, "
                           "next batch lfn %llu; refusing to rewind to another file, standby must be re-synced",
                           point->rst_id, point->asn, point->block_id,
                           (uint64)lsnd->peer_flush_point.lfn, (uint64)batch->head.point.lfn);
            return OG_ERROR;
        }

        if (rcy_verify_checksum(lsnd->session, batch) != OG_SUCCESS) {
            return OG_ERROR;
        }

        OG_LOG_DEBUG_INF("[Log Sender] Put batch [%u-%u/%u/%llu] space size %u",
                         lsnd->last_put_point.rst_id, lsnd->last_put_point.asn,
                         lsnd->last_put_point.block_id, (uint64)batch->head.point.lfn, batch->space_size);

        rep_batch_req->log_point.lfn = batch->head.point.lfn;
        rep_batch_req->scn = batch->scn;
        lsnd->last_put_point.lfn = batch->head.point.lfn;
        lsnd->last_put_point.block_id += batch->space_size / block_size;

        left_size -= batch->space_size;

        batch = (log_batch_t *)((char *)batch + batch->space_size);
        tail = (log_batch_tail_t *)((char *)batch + batch->size - sizeof(log_batch_tail_t));

        if (left_size < batch->space_size) {
            rep_msg_header->size -= left_size;
            break;
        }
    }

    lsnd->send_bufs[0].write_pos = (uint32)(size - left_size);
    return OG_SUCCESS;
}

static status_t lsnd_read_online_logfile(lsnd_t *lsnd, uint32 file_id)
{
    knl_session_t *session = lsnd->session;
    log_context_t *ogx = &session->kernel->redo_ctx;
    log_point_t *point = &lsnd->send_point;
    log_file_t *file = NULL;
    uint64 size;
    int64 offset;

    file = &ogx->files[file_id];
    if (point->block_id == 0) {
        point->block_id = 1;
    }

    offset = (int64)file->head.block_size * point->block_id;
    if (file->head.write_pos < (uint64)offset) {
        log_unlatch_file(session, file_id);
        OG_LOG_RUN_ERR("[Log Sender] found corrupted file[%u] %s, write pos is %llu, expected read offset is %llu",
                       file_id, file->ctrl->name, file->head.write_pos, (uint64)offset);
        return OG_ERROR;
    }

    size = file->head.write_pos - (uint64)offset;
    if (size == 0) {
        cm_unlatch(&file->latch, NULL);
        return OG_SUCCESS;
    }
    size = (size > (uint64)lsnd->send_bufs[0].read_buf.buf_size) ? (uint64)lsnd->send_bufs[0].read_buf.buf_size : size;
    if (cm_read_device(file->ctrl->type, lsnd->log_handle[file_id], offset, lsnd->send_bufs[0].read_buf.aligned_buf,
                       (uint32)size) != OG_SUCCESS) {
        log_unlatch_file(session, file_id);
        OG_LOG_RUN_ERR("[Log Sender] failed to read %s ", file->ctrl->name);
        return OG_ERROR;
    }

    lsnd->last_read_asn = file->head.asn;
    lsnd->last_read_file_id = file_id;
    log_unlatch_file(session, file_id);

    return lsnd_put_batch_message(lsnd, point, file_id, size);
}

static bool32 lsnd_legacy_arch_matches(const log_file_head_t *head, const log_file_head_t *online)
{
    return online->rst_id == head->rst_id && online->asn == head->asn &&
           online->block_size == head->block_size && online->write_pos == head->write_pos &&
           online->first == head->first && online->last == head->last &&
           online->first_lsn == head->first_lsn && online->last_lsn == head->last_lsn;
}

static uint32 lsnd_legacy_arch_file_id(knl_session_t *session, const log_file_head_t *head)
{
    /* Only the zero-filled legacy identity is eligible. Never reinterpret an
     * unknown format version or a damaged identity as a legacy archive. */
    if (!log_head_file_id_is_legacy(head)) {
        return OG_INVALID_ID32;
    }

    /* Restart may invalidate inactive heads in memory without overwriting their
     * on-disk copies. Inspect those copies as well, under the file latch. Never
     * infer a historical slot from ASN modulo the current ring size. */
    aligned_buf_t buf;
    if (cm_aligned_malloc(CM_CALC_ALIGN(sizeof(log_file_head_t), head->block_size),
                          "legacy archive identity", &buf) != OG_SUCCESS) {
        return OG_INVALID_ID32;
    }
    log_lock_logfile(session);
    uint32 result = OG_INVALID_ID32;
    for (uint32 id = 0; id < session->kernel->redo_ctx.logfile_hwm; id++) {
        log_file_t *online = &session->kernel->redo_ctx.files[id];
        if (LOG_IS_DROPPED(online->ctrl->flg) || online->ctrl->file_id != id ||
            online->ctrl->node_id != session->kernel->id || online->ctrl->block_size != head->block_size ||
            (uint64)online->ctrl->size < head->write_pos) {
            continue;
        }
        cm_latch_s(&online->latch, session->id, OG_FALSE, NULL);
        int32 handle = OG_INVALID_HANDLE;
        bool32 matches = OG_FALSE;
        bool32 readable = OG_FALSE;
        if (cm_open_device(online->ctrl->name, online->ctrl->type, knl_redo_io_flag(session), &handle) == OG_SUCCESS) {
            uint32 size = CM_CALC_ALIGN(sizeof(log_file_head_t), online->ctrl->block_size);
            log_file_head_t *disk = (log_file_head_t *)buf.aligned_buf;
            if (cm_read_device(online->ctrl->type, handle, 0, disk, size) == OG_SUCCESS &&
                log_verify_head_checksum(session, disk, online->ctrl->name) == OG_SUCCESS) {
                readable = OG_TRUE;
                uint32 disk_id = log_head_file_id(disk);
                matches = lsnd_legacy_arch_matches(head, disk) &&
                          (disk_id == id || log_head_file_id_is_legacy(disk));
            }
            cm_close_device(online->ctrl->type, &handle);
        }
        log_unlatch_file(session, id);
        if (!readable) {
            result = OG_INVALID_ID32;
            OG_LOG_RUN_ERR("[Log Sender] cannot verify legacy archive identity against %s", online->ctrl->name);
            break;
        }
        if (matches) {
            /* Duplicate matching heads are ambiguous, even if they look valid. */
            if (result != OG_INVALID_ID32) {
                result = OG_INVALID_ID32;
                break;
            }
            result = id;
        }
    }
    log_unlock_logfile(session);
    cm_aligned_free(&buf);
    return result;
}

static status_t lsnd_read_arch_logfile(lsnd_t *lsnd)
{
    knl_session_t *session = lsnd->session;
    log_point_t *point = &lsnd->send_point;
    lsnd_arch_file_t *file = &lsnd->arch_file;
    bool32 read_end = OG_FALSE;
    uint64 size;
    device_type_t type = cm_device_type(file->file_name);

    if (file->asn > point->asn) {
        /*
         * A standby switch-wait release may rewind send_point to the batch
         * that could not be appended while the receiver rotated its file.
         * The currently open archive can therefore be ahead of the requested
         * ASN.  This is a valid archive cursor move, not a corrupt send
         * point: close the current archive and let the normal != branch below
         * reopen the requested ASN and validate its header and identity.
         */
        OG_LOG_RUN_INF("[Log Sender] archive rewind from asn=%u to asn=%u send_point=%u/%u/%llu file=%s",
                       file->asn, point->asn, point->rst_id, point->block_id,
                       (uint64)point->lfn, file->file_name);
        if (file->handle != OG_INVALID_HANDLE) {
            cm_close_device(type, &file->handle);
        }
        file->handle = OG_INVALID_HANDLE;
        file->asn = OG_INVALID_ASN;
    }

    if (file->asn != point->asn) {
        arch_ctrl_t *arch_ctrl = arch_get_archived_log_info(session, (uint32)point->rst_id, point->asn, 1,
                                                            session->kernel->id);
        if (arch_ctrl == NULL) {
            OG_LOG_RUN_ERR("[Log Sender] failed to get archived log file [%u-%u]", point->rst_id, point->asn);
            return OG_ERROR;
        }

        bool32 compressed = arch_is_compressed(arch_ctrl);
        errno_t ret = strcpy_sp(file->file_name, OG_FILE_NAME_BUFFER_SIZE, arch_ctrl->name);
        knl_securec_check(ret);
        /* device type must be derived from the actual archived file name;
         * deriving it before updating file->file_name would open a DSS file
         * with a wrong device type and fail with ENOENT. */
        type = cm_device_type(file->file_name);

        /* file is closed in lsnd_set_conn_error, or when file is read end in this function */
        if (cm_open_device(file->file_name, type,
                           knl_arch_io_flag(session, compressed), &file->handle) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Sender] failed to open %s, handle %d", file->file_name, file->handle);
            return OG_ERROR;
        }

        file->asn = point->asn;
        file->block_size = (uint32)arch_ctrl->block_size;
        if ((file->block_size != FILE_BLOCK_SIZE_512 && file->block_size != FILE_BLOCK_SIZE_4096) ||
            CM_CALC_ALIGN(sizeof(log_file_head_t), file->block_size) > lsnd->send_bufs[0].read_buf.buf_size) {
            lsnd->notify_repair = OG_TRUE;
            OG_LOG_RUN_ERR("[Log Sender] invalid archive block size %u: %s", file->block_size, file->file_name);
            return OG_ERROR;
        }

        log_file_head_t *head = (log_file_head_t *)lsnd->send_bufs[0].read_buf.aligned_buf;
        size = CM_CALC_ALIGN(sizeof(log_file_head_t), file->block_size);
        if (cm_read_device(type, file->handle, 0, head, size) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Sender] failed to read %s, handle %d", file->file_name, file->handle);
            return OG_ERROR;
        }

        if (log_verify_head_checksum(session, head, file->file_name) != OG_SUCCESS) {
            return OG_ERROR;
        }

        file->write_pos = head->write_pos;
        file->source_file_id = log_head_file_id(head);
        if (db_dual_cluster_enabled(session) && DB_IS_CLUSTER(session)) {
            /* Validate identity and physical bounds before either compatibility
             * resolution or the exhausted-archive fast path below. */
            if (head->rst_id != point->rst_id || head->asn != point->asn ||
                head->dbid != session->kernel->db.ctrl.core.dbid ||
                head->block_size != file->block_size || file->block_size == 0 ||
                (file->source_file_id == OG_INVALID_ID32 && !log_head_file_id_is_legacy(head)) ||
                file->write_pos < (uint64)file->block_size ||
                file->write_pos % file->block_size != 0 ||
                (uint64)point->block_id * file->block_size > file->write_pos) {
                lsnd->notify_repair = OG_TRUE;
                OG_LOG_RUN_ERR("[Log Sender] invalid archive identity or bounds: %s", file->file_name);
                return OG_ERROR;
            }
            if (file->source_file_id == OG_INVALID_ID32 &&
                (uint64)point->block_id * file->block_size < file->write_pos) {
                file->source_file_id = lsnd_legacy_arch_file_id(session, head);
                if (file->source_file_id == OG_INVALID_ID32) {
                    lsnd->notify_repair = OG_TRUE;
                    OG_LOG_RUN_ERR("[Log Sender] archive %s has no supported source file identity and no "
                                   "matching online source; refusing to guess its historical slot", file->file_name);
                    return OG_ERROR;
                }
                OG_LOG_RUN_WAR("[Log Sender] legacy archive %s verified against online source file %u; "
                               "using identity in memory only", file->file_name, file->source_file_id);
            }
        }
        OG_LOG_RUN_INF(
            "[Log Sender] archive source selected asn=%u rst=%u file=%s source_file_id=%d write_pos=%llu "
            "send_point=%u/%u/%llu",
            point->asn, point->rst_id, file->file_name,
            (file->source_file_id == OG_INVALID_ID32) ? -1 : (int32)file->source_file_id,
            (uint64)file->write_pos, point->asn, point->block_id, (uint64)point->lfn);
        /*
         * Older archives may have been written before the source file id was
         * copied into the archived header.  If the peer's flush point is
         * already at the archive end there is no body left to send, so the
         * missing id cannot select data and the sender can safely advance to
         * the next asn.  Never skip when unread body remains.
         */
        if (db_dual_cluster_enabled(session) && file->source_file_id == OG_INVALID_ID32 &&
            (uint64)point->block_id * file->block_size >= file->write_pos) {
            cm_close_device(type, &file->handle);
            file->handle = OG_INVALID_HANDLE;
            lsnd->last_read_asn = point->asn;
            lsnd->last_read_file_id = (int32)OG_INVALID_ID32;
            OG_LOG_RUN_WAR("[Log Sender] archive asn %u has no source file id but has no unread body; "
                           "advance to the next asn", point->asn);
            return OG_SUCCESS;
        }
        if (db_dual_cluster_enabled(session) && DB_IS_CLUSTER(session) && (file->source_file_id >= session->kernel->redo_ctx.logfile_hwm ||
            LOG_IS_DROPPED(session->kernel->redo_ctx.files[file->source_file_id].ctrl->flg) ||
            (uint32)head->rst_id != (uint32)point->rst_id || head->asn != point->asn)) {
            lsnd->notify_repair = OG_TRUE;
            return OG_ERROR;
        }
    }

    if (point->block_id == 0) {
        point->block_id = 1;
    }

    if (file->write_pos < (uint64)point->block_id * file->block_size) {
        cm_close_device(type, &file->handle);
        file->handle = OG_INVALID_HANDLE;
        lsnd->notify_repair = lsnd_need_notify_repair(lsnd);
        OG_LOG_RUN_ERR("[Log Sender] found corrupted archive %s, write pos is %llu, expected read offset is %llu",
                       file->file_name, file->write_pos, (uint64)point->block_id * file->block_size);
        return OG_ERROR;
    }

    size = file->write_pos - (uint64)point->block_id * file->block_size;
    if (size == 0) {
        cm_close_device(type, &file->handle);
        file->handle = OG_INVALID_HANDLE;
        return OG_SUCCESS;
    }

    if (size <= (uint64)lsnd->send_bufs[0].read_buf.buf_size) {
        read_end = OG_TRUE;
    } else {
        size = (uint64)lsnd->send_bufs[0].read_buf.buf_size;
    }

    if (cm_open_device(file->file_name, type, knl_redo_io_flag(session),
                       &file->handle) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to open %s ", file->file_name);
        return OG_ERROR;
    }

    if (cm_read_device(type, file->handle, (int64)point->block_id * file->block_size,
                       lsnd->send_bufs[0].read_buf.aligned_buf, (int32)size) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to read %s ", file->file_name);
        return OG_ERROR;
    }

    if (read_end) {
        cm_close_device(type, &file->handle);
        file->handle = OG_INVALID_HANDLE;
    }

    if (db_dual_cluster_enabled(session)) {
        lsnd->last_read_asn = point->asn;
        lsnd->last_read_file_id = (int32)file->source_file_id;
    }

    return lsnd_put_batch_message(lsnd, point, (uint32)lsnd->last_read_file_id, size);
}

static bool32 lsnd_read_log_precheck(lsnd_t *lsnd, log_point_t *target_point)
{
    log_point_t *send_point = &lsnd->send_point;
    lrcv_context_t *lrcv = lrcv_get_local_stream(lsnd->session);
    log_point_t flush_point;
    database_t *db = &lsnd->session->kernel->db;

    if (lrcv == NULL) {
        return OG_FALSE;
    }
    flush_point = lrcv->flush_point;

    /*
     * The primary does not send logs to the standby temporarily,
     * when the standby is waiting for log switch.
     */
    if (SECUREC_UNLIKELY(lsnd->wait_point.asn != OG_INVALID_ASN)) {
        return OG_FALSE;
    }

    // Sync standby no need to read batch from log file, except during gap catch-up.
    if (DB_IS_PRIMARY(db) && lsnd->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC && !lsnd->tmp_async &&
        !lsnd->catchup_mode) {
        return OG_FALSE;
    }

    if (DB_IS_PHYSICAL_STANDBY(db)) {
        if (log_cmp_point(&flush_point, target_point) > 0) {
            *target_point = flush_point;
        }
    }

    /*
     * Use the full source cursor to decide whether the peer reached the target.
     * LFN is the logical continuity watermark; by itself it does not identify
     * the source batch boundary. If the physical cursor is inconsistent, the
     * exact source-point check in lsnd_put_batch_message reports it instead of
     * relocating the sender by scanning local redo files.
     */
    if (log_cmp_point(send_point, target_point) >= 0 ||
        (!db_dual_cluster_enabled(lsnd->session) && LOG_POINT_LFN_EQUAL(send_point, target_point))) {
        return OG_FALSE;
    }

    cm_spin_lock(&lsnd->lock, NULL);
    if ((DB_IS_PRIMARY(db) && lsnd->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC && !lsnd->tmp_async &&
         !lsnd->catchup_mode) ||
        (send_point->lfn == target_point->lfn + 1)) {
        cm_spin_unlock(&lsnd->lock);
        return OG_FALSE;
    }
    lsnd->in_async = OG_TRUE;
    cm_spin_unlock(&lsnd->lock);

    return OG_TRUE;
}

static bool32 lsnd_need_reconnect_cs(lsnd_t *lsnd)
{
    knl_instance_t *knl = lsnd->session->kernel;
    lrcv_context_t *lrcv = lrcv_get_local_stream(lsnd->session);
    database_t *db = &knl->db;

    if (!DB_IS_PHYSICAL_STANDBY(db) || !lsnd->host_changed_reconnect || lrcv == NULL ||
        lrcv->status != LRCV_READY) {
        return OG_FALSE;
    }

    if (lrcv->reset_asn == OG_INVALID_ASN) {
        lsnd->host_changed_reconnect = OG_FALSE;
        return OG_FALSE;
    }

    if (lsnd->send_point.asn >= lrcv->reset_asn) {
        lsnd->host_changed_reconnect = OG_FALSE;
        OG_LOG_RUN_INF("[LSND] Reconnect to cascaded standby, for host of primary has changed");
        return OG_TRUE;
    }

    return OG_FALSE;
}

static inline bool32 lsnd_read_log_should_suspend(knl_session_t *session, uint32 fileid, bool32 loading_curr)
{
    lrcv_context_t *lrcv;

    if (!DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
        return OG_FALSE;
    }

    if (fileid == OG_INVALID_ID32 || !loading_curr) {
        return OG_FALSE;
    }

    lrcv = lrcv_get_local_stream(session);
    if (lrcv == NULL || lrcv->status < LRCV_READY) {
        return OG_TRUE;
    }

    return OG_FALSE;
}

static status_t lsnd_read_log(lsnd_t *lsnd)
{
    log_point_t *send_point = &lsnd->send_point;
    log_point_t target_point = lsnd->session->kernel->redo_ctx.curr_point;
    database_t *db = &lsnd->session->kernel->db;
    uint32 file_id;
    reset_log_t *reset_log = &db->ctrl.core.resetlogs;
    bool32 loading_curr_file = OG_FALSE;

    if (!lsnd_read_log_precheck(lsnd, &target_point)) {
        return OG_SUCCESS;
    }

    if (lsnd_need_reconnect_cs(lsnd)) {
        return OG_ERROR;
    }

    // Read log data from log file to send_buf
    if (!log_try_lock_logfile(lsnd->session)) {
        return OG_SUCCESS;
    }
    file_id = log_get_id_by_asn(lsnd->session, (uint32)send_point->rst_id, send_point->asn, &loading_curr_file);
    log_unlock_logfile(lsnd->session);

    if (lsnd_read_log_should_suspend(lsnd->session, file_id, loading_curr_file)) {
        log_unlatch_file(lsnd->session, file_id);
        return OG_SUCCESS;
    }

    if (file_id == OG_INVALID_ID32) {
        if (lsnd->last_read_asn == send_point->asn && lsnd->last_read_file_id != -1) {
            // read the archive log file
            // NOTICE: Only the online file is archived after we start to read it CAN we read
            // the corresponding archived file so that the log file id(last_read_file_id) can be used.
            if (lsnd_read_arch_logfile(lsnd) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[Log Sender] failed to read archived log file with asn %u id %u ", send_point->asn,
                               lsnd->last_read_file_id);
                return OG_ERROR;
            }
        } else {
            /*
             * The requested asn has no online log file.  It may have been
             * recycled already (head.asn is OG_INVALID_ASN in memory while the
             * archived file still contains the complete redo).  A standby that
             * just (re)connected reports a flush point inside such an asn, so
             * try the archive first and only skip to the next online file when
             * no archived file exists for this asn.
             */
            arch_ctrl_t *arch_ctrl = NULL;
            if (db_dual_cluster_enabled(lsnd->session)) {
                arch_ctrl = arch_get_archived_log_info(lsnd->session, (uint32)send_point->rst_id,
                    send_point->asn, 1, lsnd->session->kernel->id);
            }
            if (arch_ctrl != NULL) {
                if (lsnd_read_arch_logfile(lsnd) != OG_SUCCESS) {
                    OG_LOG_RUN_ERR("[Log Sender] failed to read archived log file with asn %u id %u ",
                                   send_point->asn, lsnd->last_read_file_id);
                    return OG_ERROR;
                }
            } else {
                log_file_t *file = lsnd->session->kernel->redo_ctx.files + lsnd->session->kernel->redo_ctx.active_file;
                /*
                 * The asn is in neither an online file nor the archive, and
                 * send_point is the peer's flush point -- precisely the redo
                 * the standby still needs next.  Advancing past it (the skip
                 * loop below) resumes the stream beyond a range that can never
                 * be shipped, which punches a permanent hole into the standby's
                 * log files: its flush/rcy point moves past redo it never
                 * received, replay can no longer reconstruct those pages, and
                 * the standby aborts on every restart.  Observed after a
                 * send-timeout disconnect under replay lag, where the online
                 * file holding the range was recycled before being archived.
                 * Only a resetlog boundary legitimately renumbers asn; anything
                 * else is a real gap, so fail loudly and let the standby be
                 * rebuilt instead of silently corrupting it.
                 */
                if (db_dual_cluster_enabled(lsnd->session) && send_point->asn < file->head.asn &&
                    !(send_point->rst_id < reset_log->rst_id && send_point->asn == reset_log->last_asn)) {
                    log_point_t *curr = &lsnd->session->kernel->redo_ctx.curr_point;
                    /*
                     * The peer can be caught up even if this primary has
                     * already recycled the asn named by its applied point.  If
                     * the primary rotated without generating redo (lfn
                     * unchanged, asn + 1), the peer's point still names the
                     * previous asn.  Avoid looping on that stale file name
                     * when its LFN has reached the current point.
                     *
                     * lfn is the authoritative watermark: a peer whose flush
                     * lfn has reached our current point has nothing left to
                     * receive, whatever asn it named.  Park the send point on
                     * the current point (the same state the caught-up path
                     * reaches) instead of failing, and let the stream resume
                     * normally as soon as new redo is generated.
                     */
                    if (lsnd->peer_flush_point.lfn >= curr->lfn) {
                        OG_LOG_RUN_WAR("[Log Sender] peer flush point [%u-%u/%u/%llu] names an asn this primary "
                                       "no longer has (active file asn %u), but the peer's flush lfn has reached "
                                       "curr_point [%u-%u/%u/%llu]: peer is caught up, parking the send point",
                                       lsnd->peer_flush_point.rst_id, lsnd->peer_flush_point.asn,
                                       lsnd->peer_flush_point.block_id, (uint64)lsnd->peer_flush_point.lfn,
                                       file->head.asn, curr->rst_id, curr->asn, curr->block_id, (uint64)curr->lfn);
                        lsnd->send_point = *curr;
                        lsnd->send_bufs[0].write_pos = 0;
                        return OG_SUCCESS;
                    }
                    lsnd->notify_repair = lsnd_need_notify_repair(lsnd);
                    OG_LOG_RUN_ERR("[Log Sender] redo at peer point [%u-%u/%u/%llu] is missing: no online file "
                                   "holds asn %u (active file asn %u) and it is not archived. The standby cannot "
                                   "be caught up and must be re-synced (rebuild).",
                                   send_point->rst_id, send_point->asn, send_point->block_id,
                                   (uint64)send_point->lfn, send_point->asn, file->head.asn);
                    return OG_ERROR;
                }
                // skip archive log file
                while (file_id == OG_INVALID_ID32 && send_point->asn < file->head.asn) {
                    // If is archive log file, just move to next asn until it is an online log file.
                    if (send_point->rst_id < reset_log->rst_id && send_point->asn == reset_log->last_asn) {
                        send_point->rst_id++;
                    }
                    send_point->asn++;
                    send_point->block_id = 0;

                    if (!log_try_lock_logfile(lsnd->session)) {
                        return OG_SUCCESS;
                    }
                    file_id = log_get_id_by_asn(lsnd->session, (uint32)send_point->rst_id,
                                                send_point->asn, &loading_curr_file);
                    log_unlock_logfile(lsnd->session);
                }

                if (file_id != OG_INVALID_ID32 && lsnd_read_online_logfile(lsnd, file_id) != OG_SUCCESS) {
                    OG_LOG_RUN_ERR("[Log Sender] failed to read online log file with id %u ", file_id);
                    return OG_ERROR;
                }
            }
        }
    } else {
        if (lsnd_read_online_logfile(lsnd, file_id) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Sender] failed to read online log file with id %u ", file_id);
            return OG_ERROR;
        }
    }

    // If there is no more log in this file, just return and try to read next time.
    if (lsnd->send_bufs[0].write_pos == 0) {
        if (file_id == OG_INVALID_ID32 || !loading_curr_file) {
            OG_LOG_DEBUG_INF("[Log Sender] send point [%u-%u/%u/%llu], target point [%u-%u/%u/%llu], "
                             "resetlog [%u-%u/%llu], asn will move next",
                             send_point->rst_id, send_point->asn, send_point->block_id, (uint64)send_point->lfn,
                             target_point.rst_id, target_point.asn, target_point.block_id, (uint64)target_point.lfn,
                             reset_log->rst_id, reset_log->last_asn, reset_log->last_lfn);

            if (send_point->rst_id < reset_log->rst_id && send_point->asn == reset_log->last_asn) {
                send_point->rst_id++;
            }
            send_point->asn++;
            send_point->block_id = 0;
        }
        return OG_SUCCESS;
    }

    return OG_SUCCESS;
}

static bool32 lsnd_need_send_batch(lsnd_t *lsnd, uint32 *read_pos, uint32 *write_pos)
{
    cm_spin_lock(&lsnd->lock, NULL);

    for (;;) {
        rep_buffer_t *slot = lsnd_cons_slot(lsnd);
        if (slot->write_pos > slot->read_pos) {
            *read_pos = slot->read_pos;
            *write_pos = slot->write_pos;
            cm_spin_unlock(&lsnd->lock);
            return OG_TRUE;
        }

        if (lsnd->send_cons == lsnd->send_prod) {
            cm_spin_unlock(&lsnd->lock);
            return OG_FALSE;
        }

        /*
         * Consumer slot is empty while producer has moved on.  This should not
         * happen under the ring invariants; advancing keeps the stream moving
         * and the warning makes a state corruption visible.
         */
        OG_LOG_RUN_WAR("[Log Sender] send scan hit empty consumer slot (prod=%u cons=%u)",
                       lsnd->send_prod, lsnd->send_cons);
        lsnd_ring_advance_cons(lsnd);
    }
}

static inline status_t lsnd_zstd_compress(lsnd_t *lsnd, const char *buf, uint32 data_size)
{
    lsnd->c_ctx.data_size = (uint32)ZSTD_compressCCtx(lsnd->c_ctx.zstd_cctx, lsnd->c_ctx.compress_buf.aligned_buf,
        lsnd->c_ctx.buf_size, buf, data_size, 1);
    if (ZSTD_isError(lsnd->c_ctx.data_size)) {
        OG_LOG_RUN_ERR("[Log Sender] failed to compress(zstd) log batch message");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static inline status_t lsnd_lz4_compress(lsnd_t *lsnd, const char *buf, uint32 data_size)
{
    lsnd->c_ctx.data_size = (uint32)LZ4_compress_default(buf, lsnd->c_ctx.compress_buf.aligned_buf, (int32)data_size,
        (int32)lsnd->c_ctx.buf_size);
    if (lsnd->c_ctx.data_size == 0) {
        OG_LOG_RUN_ERR("[Log Sender] failed to compress(lz4) log batch message");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}


/* Internal buffers retain the extended layout; serialize V1 at the pipe boundary. */
static status_t lsnd_write_batch_header(lsnd_t *lsnd, const rep_msg_header_t *header)
{
    int32 pkg_size = (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size);
    if (db_dual_cluster_enabled(lsnd->session)) {
        return cs_write_stream(&lsnd->pipe, (char *)header, lsnd->header_size, pkg_size);
    }
    const rep_batch_req_t *request = (const rep_batch_req_t *)((const char *)header + sizeof(*header));
    struct {
        rep_msg_header_t header;
        rep_batch_req_v1_t request;
    } legacy = {0};
    legacy.header = *header;
    legacy.header.size -= (uint32)(sizeof(rep_batch_req_t) - sizeof(rep_batch_req_v1_t));
    legacy.request.log_file_id = request->log_file_id;
    legacy.request.log_point = request->log_point;
    legacy.request.curr_point = request->curr_point;
    legacy.request.scn = request->scn;
    legacy.request.compress_alg = request->compress_alg;
    return cs_write_stream(&lsnd->pipe, (char *)&legacy, sizeof(legacy), pkg_size);
}

static status_t lsnd_write_batch_messages(lsnd_t *lsnd, char *buffer, uint32 size)
{
    int32 pkg_size = (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size);
    if (db_dual_cluster_enabled(lsnd->session)) {
        return cs_write_stream(&lsnd->pipe, buffer, size, pkg_size);
    }
    uint32 offset = 0;
    while (offset < size) {
        if (size - offset < lsnd->header_size) {
            return OG_ERROR;
        }
        rep_msg_header_t *header = (rep_msg_header_t *)(buffer + offset);
        if (header->size <= lsnd->header_size || header->size > size - offset) {
            return OG_ERROR;
        }
        OG_RETURN_IFERR(lsnd_write_batch_header(lsnd, header));
        OG_RETURN_IFERR(cs_write_stream(&lsnd->pipe, buffer + offset + lsnd->header_size,
            header->size - lsnd->header_size, pkg_size));
        offset += header->size;
    }
    return OG_SUCCESS;
}

static status_t lsnd_compress_send_log(lsnd_t *lsnd, bool32 is_sync)
{
    rep_buffer_t *slot = is_sync ? lsnd_cons_slot(lsnd) : lsnd_io_buf(lsnd);
    char *buf = slot->read_buf.aligned_buf;
    rep_msg_header_t *rep_msg_header = NULL;
    char *batches = NULL;

    if (is_sync) {
        rep_msg_header = (rep_msg_header_t *)(buf + slot->read_pos);
        batches = buf + slot->read_pos + sizeof(rep_msg_header_t) + sizeof(rep_batch_req_t);
    } else {
        rep_msg_header = (rep_msg_header_t *)lsnd->extra_head;
        batches = buf;
    }

    switch (lsnd->dest_info.compress_alg) {
        case COMPRESS_ZSTD:
            if (lsnd_zstd_compress(lsnd, batches, rep_msg_header->size - lsnd->header_size) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        case COMPRESS_LZ4:
            if (lsnd_lz4_compress(lsnd, batches, rep_msg_header->size - lsnd->header_size) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        default:
            break;
    }

    // modify the value of rep_msg_header->size to the sum of lsnd->header_size and the compressed data size
    rep_msg_header->size = lsnd->header_size + lsnd->c_ctx.data_size;
    if (lsnd_write_batch_header(lsnd, rep_msg_header) == OG_SUCCESS) {
        if (cs_write_stream(&lsnd->pipe, lsnd->c_ctx.compress_buf.aligned_buf, lsnd->c_ctx.data_size,
                            (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Sender] failed to send log batch message to standby sync");
            return OG_ERROR;
        }
    } else {
        OG_LOG_RUN_ERR("[Log Sender] failed to send log batch header message to standby");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static inline bool32 lsnd_read_pos_updated(lsnd_t *lsnd, uint32 read_pos)
{
    cm_spin_lock(&lsnd->lock, NULL);
    if (lsnd->tmp_async) {
        cm_spin_unlock(&lsnd->lock);
        return OG_FALSE;
    }

    rep_buffer_t *slot = lsnd_cons_slot(lsnd);
    slot->read_pos = read_pos;
    /* The single-buffer producer may be appending outside the lock. Only
     * that producer resets a drained buffer, before starting its next copy. */
    if (lsnd->send_slot_num != 0 && slot->read_pos >= slot->write_pos) {
        lsnd_ring_advance_cons(lsnd);
    }
    cm_spin_unlock(&lsnd->lock);
    return OG_TRUE;
}

/*
 * True when the global ACK receiver has parked a non-ACK message for the
 * sender thread or hit an error on this stream.  The sender checks this
 * between ring writes so rare control messages (switch/backup/ABR requests)
 * are answered promptly instead of after the whole ring has been drained.
 */
static inline bool32 lsnd_recv_busy(lsnd_t *lsnd)
{
    bool32 busy;

    cm_spin_lock(&lsnd->lock, NULL);
    busy = lsnd->pending_ready || lsnd->recv_error;
    cm_spin_unlock(&lsnd->lock);
    return busy;
}

/* Merge multiple batch messages together for send performance; return the
 * offset of the last complete message so the slot is sent in one write while
 * the send point is advanced to the last batch. */
static inline uint32 lsnd_merge_multiple_batches(char *buf, uint32 read_pos, uint32 write_pos)
{
    rep_msg_header_t *rep_msg_header = NULL;
    uint32 offset = 0;

    while (write_pos > (offset + read_pos)) {
        rep_msg_header = (rep_msg_header_t *)(buf + offset + read_pos);
        offset += rep_msg_header->size;
    }
    knl_panic(write_pos == (offset + read_pos));
    return (offset - rep_msg_header->size);
}

/*
 * +----------------------+----------------------+----------------------+-------------------+
 * |        batch1        |        batch2        |        batch3        |        ...        |
 * +----------------------+----------------------+----------------------+-------------------+
 * 0                   offset1                offset2                offset3             offsetn
 *
 * In synchronous mode, the offset in send point is updated to 'offset2' after batch3 is sent,
 * if it is changed to temporary asynchronous mode, primary will read batches from 'offset2',
 * this leads to the batch3 is sent repeatly, and redo free size on standby would be subtracted
 * repeatly too.
 *
 * So we should update send point to 'offset3' before reading batches from online logfile.
 */
static inline void lsnd_update_send_point(lsnd_t *lsnd, log_batch_t *batch, uint32 file_id)
{
    log_context_t *ogx = &lsnd->session->kernel->redo_ctx;
    log_file_t *file = &ogx->files[file_id];

    lsnd->send_point.block_id += (uint32)(batch->space_size / file->ctrl->block_size);
}

/* Send the single oversized batch staged in send_bufs[0].  The caller must
 * hold no lsnd lock; big_len stays set for the whole send so the producer
 * cannot overwrite the buffer, and is cleared only after the TCP write. */
static status_t lsnd_send_big_log(lsnd_t *lsnd, bool32 *sent)
{
    char *buf;
    rep_msg_header_t *rep_msg_header;
    rep_batch_req_t *rep_batch_req;
    log_point_t sent_point;
    uint32 big_len;

    cm_spin_lock(&lsnd->lock, NULL);
    if (lsnd->big_len == 0 || lsnd->tmp_async) {
        cm_spin_unlock(&lsnd->lock);
        return OG_SUCCESS;
    }
    big_len = lsnd->big_len;
    cm_spin_unlock(&lsnd->lock);

    buf = lsnd->send_bufs[0].read_buf.aligned_buf;
    rep_msg_header = (rep_msg_header_t *)buf;
    rep_batch_req = (rep_batch_req_t *)(buf + sizeof(rep_msg_header_t));


    if (lsnd->dest_info.compress_alg == COMPRESS_NONE) {
        if (lsnd_write_batch_messages(lsnd, buf, big_len) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Sender] failed to send oversized log batch to standby sync");
            return OG_ERROR;
        }
    } else {
        uint32 data_size = big_len - lsnd->header_size;
        status_t st = OG_SUCCESS;
        if (lsnd->dest_info.compress_alg == COMPRESS_ZSTD) {
            lsnd->c_ctx.data_size = (uint32)ZSTD_compressCCtx(lsnd->c_ctx.zstd_cctx,
                lsnd->c_ctx.compress_buf.aligned_buf, lsnd->c_ctx.buf_size, buf + lsnd->header_size,
                data_size, 1);
            if (ZSTD_isError(lsnd->c_ctx.data_size)) {
                st = OG_ERROR;
            }
        } else {
            lsnd->c_ctx.data_size = (uint32)LZ4_compress_default(buf + lsnd->header_size,
                lsnd->c_ctx.compress_buf.aligned_buf, (int32)data_size, (int32)lsnd->c_ctx.buf_size);
            if (lsnd->c_ctx.data_size == 0) {
                st = OG_ERROR;
            }
        }
        if (st == OG_ERROR) {
            OG_LOG_RUN_ERR("[Log Sender] failed to compress oversized log batch");
            return OG_ERROR;
        }
        rep_msg_header->size = lsnd->header_size + lsnd->c_ctx.data_size;
        if (lsnd_write_batch_header(lsnd, rep_msg_header) != OG_SUCCESS ||
            cs_write_stream(&lsnd->pipe, lsnd->c_ctx.compress_buf.aligned_buf, (int32)lsnd->c_ctx.data_size,
                            (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Sender] failed to send compressed oversized log batch to standby");
            return OG_ERROR;
        }
    }

    cm_spin_lock(&lsnd->lock, NULL);
    sent_point = rep_batch_req->log_point;
    lsnd->send_point = sent_point;
    /* Publish the buffer as reusable only after its send point is saved. */
    lsnd->big_len = 0;
    cm_spin_unlock(&lsnd->lock);

    lsnd->last_send_time = cm_current_time();
    *sent = OG_TRUE;
    OG_LOG_DEBUG_INF("[Log Sender] Send oversized batch size %u at log point [%u-%u/%u/%llu]",
                     big_len, sent_point.rst_id, sent_point.asn,
                     sent_point.block_id, (uint64)sent_point.lfn);
    return OG_SUCCESS;
}

static status_t lsnd_send_log_sync(lsnd_t *lsnd, bool32 *sent)
{
    rep_msg_header_t *rep_msg_header = NULL;
    rep_batch_req_t *rep_batch_req = NULL;
    log_batch_t *batch = NULL;
    log_batch_tail_t *tail = NULL;
    uint32 ori_size;
    uint32 offset;
    uint32 read_pos;
    uint32 write_pos;
    uint64 sent_bytes = 0;

    bool32 is_dual_cluster = db_dual_cluster_enabled(lsnd->session);
    *sent = OG_FALSE;

    while (lsnd_need_send_batch(lsnd, &read_pos, &write_pos)) {
        if (lsnd->tmp_async) {
            break;
        }
        if (is_dual_cluster && lsnd_recv_busy(lsnd)) {
            /* Let the sender loop handle a parked message / error first. */
            break;
        }
        rep_buffer_t *slot = lsnd_cons_slot(lsnd);
        char *buf = slot->read_buf.aligned_buf;

        /*
         * ACKs are drained concurrently by the global receiver thread, so the
         * sender can pipeline: send every complete message in the slot with
         * one write (no compression) without waiting for the standby reply.
         */
        offset = 0;
        if (lsnd->dest_info.compress_alg == COMPRESS_NONE) {
            offset = lsnd_merge_multiple_batches(buf, read_pos, write_pos);
        }
        rep_msg_header = (rep_msg_header_t *)(buf + offset + read_pos);
        rep_batch_req = (rep_batch_req_t *)(buf + offset + read_pos + sizeof(rep_msg_header_t));

        batch = (log_batch_t *)(buf + offset + read_pos + sizeof(rep_msg_header_t) + sizeof(rep_batch_req_t));
        tail = (log_batch_tail_t *)((char *)batch + batch->size - sizeof(log_batch_tail_t));
        OG_LOG_DEBUG_INF("[Log Sender] Ready to Send batch SYNC slot %u from read pos %u write pos %u with size %u "
                         "on log file[%d] at log point [%u-%u/%u/%llu] size %u head [%llu/%llu/%llu] tail [%llu/%llu]",
                         lsnd->send_cons, read_pos, write_pos, rep_msg_header->size,
                         rep_batch_req->log_file_id, rep_batch_req->log_point.rst_id, rep_batch_req->log_point.asn,
                         rep_batch_req->log_point.block_id, (uint64)rep_batch_req->log_point.lfn,
                         batch->size, batch->head.magic_num, (uint64)batch->head.point.lfn, batch->raft_index,
                         tail->magic_num, (uint64)tail->point.lfn);

        if (lsnd->dest_info.compress_alg == COMPRESS_NONE) {
            ori_size = write_pos - read_pos;
        } else {
            ori_size = rep_msg_header->size;
        }

        /*
         * Yield back to lsnd_proc periodically.  Do not send a package that
         * would cross the byte budget: the remaining ring data is sent in the
         * next call after heartbeat/ABR/backup/switch work has had a chance to
         * run.
         */
        if (is_dual_cluster && sent_bytes + ori_size > LSND_MAX_SEND_BYTES_PER_ROUND) {
            break;
        }


        if (lsnd->dest_info.compress_alg == COMPRESS_NONE) {
            if (lsnd_write_batch_messages(lsnd, buf + read_pos, ori_size) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[Log Sender] failed to send log batch message to standby sync");
                return OG_ERROR;
            }
        } else {
            if (lsnd_compress_send_log(lsnd, OG_TRUE) != OG_SUCCESS) {
                return OG_ERROR;
            }
        }

        if (is_dual_cluster) {
            sent_bytes += ori_size;
        }
        *sent = OG_TRUE;
        lsnd->last_send_time = cm_current_time();

        OG_LOG_DEBUG_INF("[Log Sender] Send batch SYNC from read pos %u with size %u on log file[%d] "
                         "at log point [%u-%u/%u/%llu]",
                         read_pos, rep_msg_header->size, rep_batch_req->log_file_id,
                         rep_batch_req->log_point.rst_id, rep_batch_req->log_point.asn,
                         rep_batch_req->log_point.block_id, (uint64)rep_batch_req->log_point.lfn);

        // Update send point
        lsnd->send_point = rep_batch_req->log_point;
        read_pos += ori_size;
        if (!lsnd_read_pos_updated(lsnd, read_pos)) {
            lsnd_update_send_point(lsnd, batch, rep_batch_req->log_file_id);
        }
        if (!is_dual_cluster) {
            /* Ordinary replication has no ACK receiver thread. Poll after each send. */
            uint32 type = 0;
            int32 recv_size = 0;
            if (lsnd_receive(lsnd, 0, &type, &recv_size) != OG_SUCCESS ||
                (recv_size > 0 && lsnd_process_message(lsnd, type) != OG_SUCCESS)) {
                return OG_ERROR;
            }
        }
    }

    /* Oversized batch staged while the ring was empty: drain it in order. */
    if (is_dual_cluster && !lsnd->tmp_async) {
        uint32 ring_read_pos;
        uint32 ring_write_pos;
        if (!lsnd_need_send_batch(lsnd, &ring_read_pos, &ring_write_pos) && !lsnd_recv_busy(lsnd)) {
            if (lsnd_send_big_log(lsnd, sent) != OG_SUCCESS) {
                return OG_ERROR;
            }
        }
    }

    return OG_SUCCESS;
}

static status_t lsnd_send_log_async(lsnd_t *lsnd, bool32 *sent)
{
    rep_msg_header_t *rep_msg_header = NULL;
    uint32 ori_size;

    *sent = OG_FALSE;
    if (lsnd->send_bufs[0].write_pos > lsnd->send_bufs[0].read_pos && lsnd->in_async) {
        rep_msg_header = (rep_msg_header_t *)lsnd->extra_head;
        ori_size = rep_msg_header->size;
        if (lsnd->dest_info.compress_alg == COMPRESS_NONE) {
            if (lsnd_write_batch_header(lsnd, rep_msg_header) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[Log Sender] failed to send log batch header message to standby");
                return OG_ERROR;
            }
            if (cs_write_stream(&lsnd->pipe, lsnd->send_bufs[0].read_buf.aligned_buf,
                                rep_msg_header->size - lsnd->header_size,
                                (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[Log Sender] failed to send log batch message to standby async");
                return OG_ERROR;
            }
        } else {
            if (lsnd_compress_send_log(lsnd, OG_FALSE) != OG_SUCCESS) {
                return OG_ERROR;
            }
        }

        lsnd->last_send_time = cm_current_time();
        lsnd->send_bufs[0].read_pos += ori_size - lsnd->header_size;
        lsnd->send_bufs[0].write_pos = 0;
        lsnd->send_bufs[0].read_pos = 0;
        cm_spin_lock(&lsnd->lock, NULL);
        lsnd->in_async = OG_FALSE;
        cm_spin_unlock(&lsnd->lock);
        *sent = OG_TRUE;

        // Update send point
        lsnd->send_point.asn = lsnd->last_put_point.asn;
        lsnd->send_point.lfn = lsnd->last_put_point.lfn;
        lsnd->send_point.block_id = lsnd->last_put_point.block_id;
        OG_LOG_DEBUG_INF("[Log Sender] Send batch ASYNC from read pos %u with size %u at log point [%u-%u/%u/%llu]",
                         lsnd->send_bufs[0].read_pos, rep_msg_header->size,
                         lsnd->send_point.rst_id, lsnd->send_point.asn,
                         lsnd->send_point.block_id, (uint64)lsnd->send_point.lfn);
    }

    return OG_SUCCESS;
}

static status_t lsnd_send_log(lsnd_t *lsnd, bool32 *sent)
{
    /*
     * The primary does not send logs to the standby temporarily,
     * when the standby is waiting for log switch.
     */
    if (SECUREC_UNLIKELY(lsnd->wait_point.asn != OG_INVALID_ASN)) {
        return OG_SUCCESS;
    }

    if (lsnd->dest_info.sync_mode == LOG_NET_TRANS_MODE_ASYNC ||
        lsnd->tmp_async ||
        DB_IS_PHYSICAL_STANDBY(&lsnd->session->kernel->db)) {
        return lsnd_send_log_async(lsnd, sent);
    } else {
        return lsnd_send_log_sync(lsnd, sent);
    }
}

static status_t lsnd_connect(lsnd_t *lsnd, uint32 *cs_fail_cnt)
{
    int32 login_err = 0;
    char url[OG_HOST_NAME_BUFFER_SIZE + OG_TCP_PORT_MAX_LENGTH];
    errno_t print_num;
    dest_info_t *info = &lsnd->dest_info;

    print_num = snprintf_s(url, sizeof(url), sizeof(url) - 1, "%s:%u", info->peer_host, info->peer_port);
    if (print_num == -1 || print_num >= (int32)sizeof(url)) {
        OG_LOG_RUN_ERR("[Log Sender] Url %s is truncated", url);
        return OG_ERROR;
    }

    lsnd->pipe.options = 0;
    lsnd->pipe.connect_timeout = REPL_CONNECT_TIMEOUT;
    lsnd->pipe.socket_timeout = REPL_SOCKET_TIMEOUT;
    if (cs_connect((const char *)url, &lsnd->pipe, info->local_host, NULL, NULL) != OG_SUCCESS) {
        OG_LOG_DEBUG_ERR("[Log Sender] failed to connect %s", url);
        return OG_ERROR;
    }
    OG_LOG_DEBUG_INF("[Log Sender] connected to %s, local host : %s", url, info->local_host);

    if (knl_login(lsnd->session, &lsnd->pipe, REP_LOGIN_REPL,
        (const char *)info->local_host, &login_err) != OG_SUCCESS) {
        if (lsnd_cluster_route_enabled(lsnd->session)) {
            knl_disconnect(&lsnd->pipe);
        }
        if (DB_IS_PRIMARY(&lsnd->session->kernel->db) && login_err == ERR_CASCADED_STANDBY_CONNECTED) {
            if ((*cs_fail_cnt)++ >= LOGIN_CS_RETRY_COUNT) {
                lsnd->is_deferred = OG_TRUE;
                arch_set_deststate_disabled(lsnd->session, info->attr_idx);
                OG_LOG_RUN_INF("lsnd[%lu] login failed, local is primary, peer is cascaded physical standby, "
                               "should disconnect with it", LSND_TID(lsnd));
                return OG_ERROR;
            }
        }

        OG_LOG_DEBUG_ERR("lsnd[%lu] login failed, errcode %d", LSND_TID(lsnd), login_err);
        return OG_ERROR;
    }

    *cs_fail_cnt = 0;
    lsnd->status = LSND_STATUS_QUERYING;
    lsnd->last_heartbeat_us = 0;
    lsnd->last_recv_time = cm_current_time();
    cm_reset_error();
    OG_LOG_RUN_INF("[Log Sender] Standby[%s] connected", url);

    return OG_SUCCESS;
}

static status_t lsnd_wait_query_resp(lsnd_t *lsnd)
{
    uint32 type;
    int32 recv_size;

    while (!lsnd->thread.closed) {
        if (lsnd_receive(lsnd, lsnd->timeout, &type, &recv_size) != OG_SUCCESS) {
            return OG_ERROR;
        }

        if (recv_size == 0) {
            continue;
        }

        if (lsnd_process_message(lsnd, type) != OG_SUCCESS) {
            return OG_ERROR;
        }

        if (type == REP_QUERY_STATUS_RESP) {
            lsnd->notify_repair = OG_FALSE;
            break;
        }
    }

    return OG_SUCCESS;
}

static status_t lsnd_query_standby_status(lsnd_t *lsnd)
{
    log_context_t *log_ctx = &lsnd->session->kernel->redo_ctx;
    char *buf = lsnd->send_bufs[0].read_buf.aligned_buf;
    log_file_t *logfile = NULL;

    lsnd_ring_reset(lsnd);

    rep_msg_header_t *msg_hdr = (rep_msg_header_t *)buf;
    msg_hdr->type = REP_QUERY_STATUS_REQ;

    rep_query_status_req_t *req = (rep_query_status_req_t *)(buf + sizeof(rep_msg_header_t));
    req->rst_log = lsnd->session->kernel->db.ctrl.core.resetlogs;
    req->curr_point.lfn = log_ctx->curr_point.lfn;
    req->curr_point.asn = log_ctx->files[log_ctx->curr_file].head.asn;
    req->curr_point.rst_id = log_ctx->files[log_ctx->curr_file].head.rst_id;
    req->curr_point.block_id = (uint32)(log_ctx->files[log_ctx->curr_file].head.write_pos /
                                        log_ctx->files[log_ctx->curr_file].ctrl->block_size);
    req->is_standby = DB_IS_PHYSICAL_STANDBY(&lsnd->session->kernel->db);
    req->repl_port = lsnd->session->kernel->attr.repl_port;
    bool32 cluster_repl = db_dual_cluster_enabled(lsnd->session);
    req->version = cluster_repl ?
        (DB_IS_PRIMARY(&lsnd->session->kernel->db) ? ST_VERSION_3 : ST_VERSION_2) : ST_VERSION_1;
    if (lsnd_cluster_route_enabled(lsnd->session)) {
        req->version = ST_VERSION_4;
    }
    /* V1 uses its frozen legacy size, independent of cluster-only fields. */
    uint32 request_size = cluster_repl ? (uint32)sizeof(rep_query_status_req_t) :
        REP_QUERY_STATUS_REQ_V1_SIZE;
    req->dbid = lsnd->session->kernel->db.ctrl.core.dbid;
    req->notify_repair = lsnd->notify_repair;
    req->reserved_field = 0;
    req->reset_log_scn = lsnd->session->kernel->db.ctrl.core.reset_log_scn;
    /* These fields occupy the first legacy reserved word. Keep it zero for V1. */
    req->src_dbid = cluster_repl ? lsnd->session->kernel->db.ctrl.core.dbid : 0;
    req->src_node_id = cluster_repl ? lsnd->session->kernel->id : 0;
    errno_t err = memset_s(req->reserved, sizeof(req->reserved), 0, sizeof(req->reserved));
    knl_securec_check(err);
    if (cluster_repl) {
        req->reserved[0] = lsnd->session->kernel->db.ctrl.core.cluster_epoch;
    }
    if (db_dual_cluster_enabled(lsnd->session) && DB_IS_CLUSTER(lsnd->session)) {
        redo_mb_identity_t identity;
        redo_mailbox_stream_identity(lsnd->session, req->src_node_id, &identity);
        req->reserved[2] = identity.configuration;
        req->reserved[3] = identity.history;
    }
    if (cluster_repl) {
        cluster_view_t view;
        uint32 view_retry = 0;
        /*
         * The online-node bitmap is only meaningful once the cluster view is
         * stable; right after startup the view may still report 0.  Retry
         * briefly (the reform settles within ~1s) so the standby learns the
         * real source set instead of treating every stream as absent.
         */
        do {
            rc_get_cluster_view(&view, OG_TRUE);
            if (view.is_stable) {
                break;
            }
            cm_sleep(100);
        } while (++view_retry < 50);
        req->reserved[1] = view.bitmap;
    }

    req->log_num = log_ctx->logfile_hwm;
    uint32 offset = sizeof(rep_msg_header_t) + request_size;
    for (uint32 i = 0; i < log_ctx->logfile_hwm; i++) {
        logfile = &log_ctx->files[i];
        err = memcpy_sp(buf + offset, (uint32)lsnd->send_bufs[0].read_buf.buf_size - offset, (char *)logfile->ctrl,
                        sizeof(log_file_ctrl_t));
        knl_securec_check(err);
        offset += sizeof(log_file_ctrl_t);
    }

    msg_hdr->size = offset;
    OG_LOG_DEBUG_INF("[Log Sender] Query standby status with current log point [%u-%u/%u], port : %u",
                     req->curr_point.rst_id, req->curr_point.asn, req->curr_point.block_id, req->repl_port);

    if (cs_write_stream(&lsnd->pipe, buf, msg_hdr->size,
                        (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to send query status message to standby");
        return OG_ERROR;
    }

    return lsnd_wait_query_resp(lsnd);
}

/* Only cluster senders arm tracking. It stays armed across disconnect, DEFER
 * and role changes until shutdown, so in-flight redo is never forgotten.
 * Lock order matches log_flush: flush_lock -> buffer locks (ascending).
 * Writers release their buffer lock before ever acquiring flush_lock. */
static void lsnd_enable_drain_tracking(knl_session_t *session)
{
    log_context_t *redo = &session->kernel->redo_ctx;
    if (!db_dual_cluster_enabled(session) || !DB_IS_CLUSTER(session) ||
        cm_atomic32_get(&redo->drain_tracking) || ENABLE_PARA_LOG_FLUSH(session)) {
        return;
    }
    cm_spin_lock(&redo->flush_lock, NULL);
    if (!cm_atomic32_get(&redo->drain_tracking)) {
        for (uint32 i = 0; i < redo->buf_count; i++) {
            for (uint32 area = 0; area < OG_LOG_AREA_COUNT; area++) {
                cm_spin_lock(&redo->bufs[i].members[area].lock, NULL);
            }
        }
        /* Buffered maxima include writers whose slots are still copying.
         * Seed from redo, not the Lamport clock: idle/nologging clock advances
         * have nothing to flush and must not pin an idle stream forever. */
        uint64 written = (uint64)cm_atomic_get((atomic_t *)&redo->flushed_lsn);
        for (uint32 i = 0; i < redo->buf_count; i++) {
            for (uint32 area = 0; area < OG_LOG_AREA_COUNT; area++) {
                written = MAX(written, redo->bufs[i].members[area].lsn);
            }
        }
        redo->write_lsn = written;
        cm_atomic32_set(&redo->drain_tracking, OG_TRUE);
        for (uint32 i = redo->buf_count; i > 0; i--) {
            for (uint32 area = OG_LOG_AREA_COUNT; area > 0; area--) {
                cm_spin_unlock(&redo->bufs[i - 1].members[area - 1].lock);
            }
        }
    }
    cm_spin_unlock(&redo->flush_lock);
}

static status_t lsnd_send_heart_beat(lsnd_t *lsnd)
{
    rep_msg_header_t rep_msg_header;
    time_t now = cm_current_time();
    /*
     * If the system time is adjusted forward, then current time will be smaller than the last sending time,
     * and the difference will be negative for 'time_t' is signed long type. In order to prevent the primary
     * disconnected with the standby, make sure current time is greater than or equal to last sending time.
     */
    bool32 routed_peer = lsnd_cluster_route_enabled(lsnd->session) && lsnd->peer_node_id < 64;
    /* Redo traffic must not postpone membership updates for routed peers. */
    if (routed_peer) {
        date_t heartbeat_now = cm_monotonic_now();
        if (lsnd->last_heartbeat_us != 0 &&
            heartbeat_now - lsnd->last_heartbeat_us < (date_t)REPL_HEART_BEAT_CHECK * MICROSECS_PER_SECOND) {
            return OG_SUCCESS;
        }
    } else if (now >= lsnd->last_send_time && (now - lsnd->last_send_time) < REPL_HEART_BEAT_CHECK) {
        return OG_SUCCESS;
    }

    knl_instance_t *knl = lsnd->session->kernel;
    if (!(db_dual_cluster_enabled(lsnd->session) && DB_IS_CLUSTER(lsnd->session))) {
        /* Preserve the original heartbeat outside dual-cluster replication. */
        rep_msg_header.size = sizeof(rep_msg_header_t);
        rep_msg_header.type = REP_HEART_BEAT_REQ;
        lsnd->last_send_time = now;
        return cs_write_stream(&lsnd->pipe, (char *)&rep_msg_header, rep_msg_header.size,
            (int32)cm_atomic_get(&knl->attr.repl_pkg_size));
    }
    lsnd_enable_drain_tracking(lsnd->session);
    rep_msg_header.size = sizeof(rep_msg_header_t) + sizeof(rep_hb_req_t);
    rep_msg_header.type = REP_HEART_BEAT_REQ;
    lsnd->last_send_time = now;

    rep_hb_req_t rep_hb_req;
    rep_hb_req.reserved = 0;
    /*
     * Drain certificate (redo replay ordering barrier).
     *
     * The certificate is the pair (C=curr_lsn, drained) promising that no
     * redo with LSN <= C will ever be produced any more and that every redo
     * with LSN <= C has already been flushed and sent on this stream; the
     * standby uses it to push the per-stream LSN frontier that gates
     * cross-node replay ordering.
     *
     * Construction (red line 1: take C first, then verify drainage):
     *   1. Snapshot the consistent pair (C, write_lsn) under the plain
     *      spinlock redo_ctx.drain_lock.  While lsnd holds it, no redo writer
     *      can be between its DB_INC_LSN and write_lsn update, so the snapshot
     *      never describes a half-born redo group.  This closes the
     *      "in-flight redo" race: any redo born after the snapshot gets
     *      LSN > C (the Lamport clock is strictly increasing), and every redo
     *      with LSN <= C was allocated before the snapshot, hence its LSN is
     *      covered by write_lsn.  Writers hold the same spinlock only across
     *      the two-instruction LSN allocation step (see log_write in
     *      knl_log.c), so the serialization cost on the write path is
     *      negligible; lock order is strictly buf->lock -> drain_lock for
     *      writers and drain_lock only for lsnd, so there is no lock cycle.
     *   2. Drainage = "redo buffer flushed up to the latest write" AND
     *      "everything flushed has been sent", all evaluated on monotonic
     *      watermarks:
     *        - write_lsn <= flushed_lsn: flushed_lsn is the LSN watermark of
     *          the last flushed batch; combined with the next condition it
     *          means no redo group is still in flight (allocated an LSN but
     *          not yet durable).  In DBStor mode, where batch max LSNs are
     *          guaranteed to strictly increase across flush generations
     *          (enforced by the switch-time buffer locks and the
     *          knl_panic in log_flush), this single comparison already
     *          implies every redo with LSN <= write_lsn is durable; the
     *          next guard additionally covers non-DBStor builds where that
     *          invariant is not enforced.
     *        - flushed_lfn >= redo_ctx.lfn: every allocated batch has been
     *          flushed (redo_ctx.lfn is the latest allocated batch lfn, and
     *          lfns are handed out only when a batch is assembled, i.e. after
     *          all of its groups have been copied into the redo buffer).  This
     *          guard is what makes the check independent of the DBStor-mode
     *          "batch max LSN strictly increases" invariant (knl_log.c
     *          log_flush): even if a later generation's batch lsn were lower
     *          than an earlier flushed one, an unflushed batch still fails
     *          this watermark.
     *        - send_point.lfn >= flushed_lfn: everything flushed has been
     *          written to this standby's socket.  The heartbeat is sent after
     *          the redo batches on the same TCP stream, so the standby
     *          processes the certificate only after those batches are
     *          received and flushed on its side (see lrcv_update_frontier).
     *   3. An idle node generates no redo: write_lsn stays put while dmon
     *      keeps advancing the Lamport clock, so the flush/send conditions
     *      hold vacuously, drained stays true and C keeps climbing -- exactly
     *      what lets an idle stream's frontier advance instead of stalling
     *      the whole standby replay.  (The old curr_point.lsn >= curr_lsn
     *      check compared the flushed point against the clock and pinned an
     *      idle node at drained=false forever.)
     *
     * Memory ordering (aarch64): write_lsn is always read/written inside the
     * drain_lock critical section, whose cm_spin_lock/cm_spin_unlock are a
     * seq_cst CAS (acquire) and seq_cst store (release), so the (C, write_lsn)
     * snapshot is strictly ordered.  The remaining cross-thread fields here
     * are read with seq_cst atomics: lgwr publishes flushed_lsn/flushed_lfn
     * with seq_cst stores only after the disk write completes, and redo_ctx.lfn
     * is published with a seq_cst RMW when a batch is assembled.  This keeps
     * the whole certificate strictly ordered without taking redo_ctx.flush_lock.
     * flushed_lsn/flushed_lfn/redo_ctx.lfn/send_point are monotonic watermarks,
     * so reading them after releasing the spinlock is safe: the promise is
     * evaluated at this point in time and a later-read watermark can only be
     * larger (more flushed/sent), never smaller.
     */
    cm_spin_lock(&knl->redo_ctx.drain_lock, NULL);
    rep_hb_req.curr_lsn = DB_CURR_LSN(lsnd->session);
    uint64 write_lsn = knl->redo_ctx.write_lsn;
    cm_spin_unlock(&knl->redo_ctx.drain_lock);

    uint64 flushed_lsn = (uint64)cm_atomic_get((atomic_t *)&knl->redo_ctx.flushed_lsn);
    uint64 flushed_lfn = (uint64)cm_atomic_get((atomic_t *)&knl->redo_ctx.flushed_lfn);
    uint64 alloc_lfn = (uint64)cm_atomic_get((atomic_t *)&knl->redo_ctx.lfn);
    rep_hb_req.drained = (write_lsn <= flushed_lsn && flushed_lfn >= alloc_lfn &&
                          lsnd->send_point.lfn >= flushed_lfn) ? OG_TRUE : OG_FALSE;

    /* send the 8-byte header, then the 16-byte drain-certificate payload */
    status_t status = cs_write_stream(&lsnd->pipe, (char *)&rep_msg_header, sizeof(rep_msg_header_t),
        (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size));
    if (status == OG_SUCCESS) {
        status = cs_write_stream(&lsnd->pipe, (char *)&rep_hb_req, sizeof(rep_hb_req_t),
            (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size));
    }
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to send heart beat message to standby");
    } else if (routed_peer) {
        lsnd->last_heartbeat_us = cm_monotonic_now();
    }
    return status;
}

static void lsnd_reset_bak_task(lsnd_t *ogx)
{
    lsnd_bak_task_t *bak_task = &ogx->bak_task;

    cm_spin_lock(&bak_task->lock, NULL);
    if (bak_task->task.status != BAK_TASK_DONE) {
        bak_task->task.status = BAK_TASK_DONE;
    }
    cm_spin_unlock(&bak_task->lock);
}

static void lsnd_set_conn_error_impl(lsnd_t *ogx, const log_point_t *contflush_floor, bool32 mark_route_failed)
{
    knl_session_t *session = ogx->session;
    lsnd_context_t *lsnd_ctx = &session->kernel->lsnd_ctx;
    bool32 is_dual_cluster = db_dual_cluster_enabled(session);

    bool32 cluster_route = lsnd_cluster_route_enabled(session);
    if (cluster_route && mark_route_failed) {
        lsnd_mark_route_failed(ogx);
    }

    /*
     * Pause the global ACK receiver before tearing the pipe down so it never
     * reads a socket that is being disconnected (it would otherwise keep
     * hammering the closing fd until the sender reconnects).
     */
    if (is_dual_cluster) {
        cm_spin_lock(&ogx->lock, NULL);
        ogx->recv_paused = OG_TRUE;
        ogx->recv_error = OG_FALSE;
        ogx->pending_ready = OG_FALSE;
        if (contflush_floor != NULL &&
            (log_point_is_invalid(&ogx->peer_contflush_point) ||
             contflush_floor->rst_id < ogx->peer_contflush_point.rst_id ||
             contflush_floor->asn < ogx->peer_contflush_point.asn)) {
            ogx->peer_contflush_point = *contflush_floor;
        }
        cm_spin_unlock(&ogx->lock);
    }

    knl_disconnect(&(ogx)->pipe);
    lsnd_reset_bak_task(ogx);
    errno_t err = memset_sp(&ogx->wait_point, sizeof(log_point_t), 0, sizeof(log_point_t));
    knl_securec_check(err);
    OG_LOG_RUN_INF("[Log Sender] Standby [%s:%u] disconnected", ogx->dest_info.peer_host, ogx->dest_info.peer_port);
    if (lsnd_ctx->est_standby_num > 0 && ogx->status >= LSND_LOG_SHIFTING) {
        lsnd_ctx->est_standby_num--;
        if (ogx->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC && !ogx->tmp_async) {
            knl_panic(lsnd_ctx->est_sync_standby_num > 0);
            lsnd_ctx->est_sync_standby_num--;

            if (ogx->dest_info.affirm_mode == LOG_ARCH_AFFIRM) {
                CM_ASSERT(lsnd_ctx->est_affirm_standy_num > 0);
                lsnd_ctx->est_affirm_standy_num--;
            }
        }
    }

    ogx->status = LSND_DISCONNECTED;
    ogx->tmp_async = OG_TRUE;
    ogx->peer_is_building = OG_FALSE;
    if (cluster_route) {
        ogx->route_retry_pending = OG_TRUE;
    }

    /* Resume the receiver only after status is DISCONNECTED so it skips the
     * stream until the sender has reconnected and shifted again. */
    if (is_dual_cluster) {
        cm_spin_lock(&ogx->lock, NULL);
        ogx->recv_paused = OG_FALSE;
        ogx->recv_error = OG_FALSE;
        cm_spin_unlock(&ogx->lock);
    }

    ogx->last_read_file_id = -1;
    ogx->last_read_asn = OG_INVALID_ASN;
    ogx->arch_file.asn = OG_INVALID_ASN;
    cm_close_device(cm_device_type(ogx->arch_file.file_name), &ogx->arch_file.handle);

    if (ogx->state != REP_STATE_NORMAL) {
        ogx->state = REP_STATE_DEMOTE_FAILED;
    }

    cm_sleep(1000);
}

static void lsnd_set_conn_error(lsnd_t *ogx)
{
    lsnd_set_conn_error_impl(ogx, NULL, OG_TRUE);
}

static bool32 lsnd_need_terminate(lsnd_t *lsnd)
{
    if (lsnd->is_deferred) {
        return OG_TRUE;
    }

    if (lsnd_connecting_primary(lsnd->session, lsnd->dest_info.peer_host, lsnd->dest_info.peer_port)) {
        return OG_TRUE;
    }

    return OG_FALSE;
}

static bool32 lsnd_probe_route_candidate(lsnd_t *lsnd, uint32 dest_idx, uint32 *active_stream_count,
                                         uint32 *standby_node_id, uint32 *cluster_epoch,
                                         uint64 *alive_bitmap, uint64 *view_version, bool32 rebalance_probe,
                                         uint64 *source_stream_bitmap, log_point_t *contflush_point,
                                         bool32 *full_restart)
{
    knl_session_t *session = lsnd->session;
    arch_attr_t *candidate = &session->kernel->attr.arch_attr[dest_idx];
    cs_pipe_t pipe;
    char url[OG_HOST_NAME_BUFFER_SIZE + OG_TCP_PORT_MAX_LENGTH];
    char local_host[OG_HOST_NAME_BUFFER_SIZE];
    struct st_rep_route_probe_msg {
        rep_msg_header_t header;
        rep_route_probe_req_t request;
    } request_msg = { 0 };
    rep_msg_header_t *request_hdr = &request_msg.header;
    rep_route_probe_req_t *request = &request_msg.request;
    rep_msg_header_t response_hdr;
    rep_route_recovery_probe_resp_t response;
    rep_route_rebalance_probe_resp_t rebalance_response;
    rep_route_probe_resp_t *route_response = rebalance_probe ? &rebalance_response.route : &response.route;
    uint32 timeout = 2000;
    int32 login_err = 0;
    int32 recv_size = 0;
    errno_t err;

    err = memset_sp(&response, sizeof(response), 0, sizeof(response));
    knl_securec_check(err);
    err = memset_sp(&rebalance_response, sizeof(rebalance_response), 0, sizeof(rebalance_response));
    knl_securec_check(err);
    rebalance_response.view_version = OG_INVALID_ID64;

    *active_stream_count = OG_INVALID_ID32;
    *standby_node_id = OG_INVALID_ID32;
    *cluster_epoch = OG_INVALID_ID32;
    *alive_bitmap = 0;
    if (full_restart != NULL) {
        *full_restart = OG_FALSE;
    }
    if (view_version != NULL) {
        *view_version = OG_INVALID_ID64;
    }
    if (source_stream_bitmap != NULL) {
        *source_stream_bitmap = 0;
    }
    if (contflush_point != NULL) {
        err = memset_sp(contflush_point, sizeof(log_point_t), 0, sizeof(log_point_t));
        knl_securec_check(err);
    }
    if (!candidate->used || candidate->dest_mode != LOG_ARCH_DEST_SERVICE ||
        (dest_idx != lsnd->dest_info.attr_idx &&
         session->kernel->arch_ctx.arch_proc[dest_idx].dest_status != STATE_ALTERNATE)) {
        return OG_FALSE;
    }

    arch_attr_t *preferred = &session->kernel->attr.arch_attr[lsnd->dest_info.attr_idx];
    if (candidate->net_mode != preferred->net_mode || candidate->affirm_mode != preferred->affirm_mode ||
        candidate->compress_alg != preferred->compress_alg) {
        OG_LOG_RUN_WAR("[Log Sender] skip alternate destination %u because transfer properties differ from the "
                       "preferred destination", dest_idx + 1);
        return OG_FALSE;
    }

    if (!rebalance_probe && strcmp(candidate->service.host, lsnd->dest_info.peer_host) == 0 &&
        candidate->service.port == lsnd->dest_info.peer_port) {
        return OG_FALSE;
    }

    int32 print_num = snprintf_s(url, sizeof(url), sizeof(url) - 1, "%s:%u",
                                 candidate->service.host, candidate->service.port);
    if (print_num == -1 || print_num >= (int32)sizeof(url)) {
        return OG_FALSE;
    }

    err = memset_sp(&pipe, sizeof(pipe), 0, sizeof(pipe));
    knl_securec_check(err);
    pipe.options = 0;
    pipe.connect_timeout = rebalance_probe ? REPL_CONNECT_TIMEOUT : MIN(REPL_CONNECT_TIMEOUT, timeout);
    pipe.socket_timeout = timeout;
    if (candidate->local_host[0] != '\0') {
        err = strncpy_s(local_host, sizeof(local_host), candidate->local_host, strlen(candidate->local_host));
    } else {
        err = strncpy_s(local_host, sizeof(local_host), lsnd->dest_info.local_host,
                        strlen(lsnd->dest_info.local_host));
    }
    knl_securec_check(err);

    if (cs_connect(url, &pipe, local_host, NULL, NULL) != OG_SUCCESS) {
        OG_LOG_DEBUG_INF("[Log Sender] alternate standby %s is unreachable", url);
        return OG_FALSE;
    }

    if (knl_login(session, &pipe, REP_LOGIN_REPL, local_host, &login_err) != OG_SUCCESS) {
        OG_LOG_DEBUG_INF("[Log Sender] alternate standby %s rejected route probe, errcode %d", url, login_err);
        knl_disconnect(&pipe);
        cm_reset_error();
        return OG_FALSE;
    }

    request_hdr->size = sizeof(request_msg);
    request_hdr->type = rebalance_probe ? REP_ROUTE_REBALANCE_PROBE_REQ : REP_ROUTE_PROBE_REQ;
    request->src_dbid = session->kernel->db.ctrl.core.dbid;
    request->src_node_id = session->kernel->id;
    if (cs_write_stream(&pipe, (char *)&request_msg, sizeof(request_msg), timeout) != OG_SUCCESS ||
        cs_read_stream(&pipe, (char *)&response_hdr, timeout, sizeof(response_hdr), &recv_size) !=
            OG_SUCCESS || recv_size != (int32)sizeof(response_hdr) ||
        response_hdr.type != (rebalance_probe ? REP_ROUTE_REBALANCE_PROBE_RESP : REP_ROUTE_PROBE_RESP) ||
        response_hdr.size < sizeof(rep_msg_header_t) ||
        (rebalance_probe && response_hdr.size != sizeof(rep_msg_header_t) + sizeof(rep_route_rebalance_probe_resp_t) &&
         response_hdr.size != sizeof(rep_msg_header_t) + OFFSET_OF(rep_route_rebalance_probe_resp_t, view_version)) ||
        (!rebalance_probe && response_hdr.size != sizeof(rep_msg_header_t) + sizeof(rep_route_probe_resp_t) &&
         response_hdr.size != sizeof(rep_msg_header_t) + sizeof(rep_route_recovery_probe_resp_t))) {
        OG_LOG_DEBUG_INF("[Log Sender] alternate standby %s returned an invalid route probe response", url);
        knl_disconnect(&pipe);
        cm_reset_error();
        return OG_FALSE;
    }

    uint32 response_size = response_hdr.size - sizeof(rep_msg_header_t);
    if (response_size > (rebalance_probe ? sizeof(rebalance_response) : sizeof(response)) ||
        cs_read_stream(&pipe, (char *)route_response, timeout, response_size, &recv_size) != OG_SUCCESS ||
        recv_size != (int32)response_size) {
        OG_LOG_DEBUG_INF("[Log Sender] alternate standby %s route probe response was incomplete", url);
        knl_disconnect(&pipe);
        cm_reset_error();
        return OG_FALSE;
    }

    knl_disconnect(&pipe);
    cm_reset_error();
    bool32 recovery_ready = !rebalance_probe && response_size == sizeof(response) && response.recovery_ready &&
        response.view_version != OG_INVALID_ID64;
    if (full_restart != NULL) {
        *full_restart = recovery_ready && response.full_restart;
    }
    if (!route_response->is_ready || (!route_response->view_stable && !recovery_ready) ||
        !route_response->is_physical_standby ||
        route_response->standby_dbid != session->kernel->db.ctrl.core.dbid ||
        route_response->standby_node_id >= 64 ||
        (route_response->alive_bitmap & ((uint64)1 << route_response->standby_node_id)) == 0) {
        return OG_FALSE;
    }
    *active_stream_count = route_response->active_stream_count;
    *standby_node_id = route_response->standby_node_id;
    *cluster_epoch = route_response->cluster_epoch;
    *alive_bitmap = route_response->alive_bitmap;
    if (view_version != NULL && recovery_ready) {
        *view_version = response.view_version;
    }
    if (view_version != NULL && rebalance_probe) {
        if (response_hdr.size >= sizeof(rep_msg_header_t) +
            OFFSET_OF(rep_route_rebalance_probe_resp_t, view_version) + sizeof(rebalance_response.view_version)) {
            *view_version = rebalance_response.view_version;
        }
    }
    if (source_stream_bitmap != NULL && rebalance_probe) {
        *source_stream_bitmap = rebalance_response.source_stream_bitmap;
    }
    if (contflush_point != NULL && rebalance_probe) {
        *contflush_point = rebalance_response.contflush_point;
    }
    return OG_TRUE;
}

/* On a failed primary route, inspect configured ALTERNATE services and choose
 * the ready standby with the fewest currently bound redo streams. */
static bool32 lsnd_select_alternate_target(lsnd_t *lsnd)
{
    bool32 parallel_route = para_log_dual_cluster_enabled(lsnd->session) && lsnd->para_group != NULL;
    knl_instance_t *kernel = lsnd->session->kernel;
    lsnd_context_t *ogx = &kernel->lsnd_ctx;
    knl_attr_t *attr = &kernel->attr;
    uint32 selected_idx = OG_INVALID_ID32;
    uint32 selected_load = OG_INVALID_ID32;
    uint32 selected_node_id = OG_INVALID_ID32;
    uint32 selected_tie_rank = OG_INVALID_ID32;
    uint32 candidate_cluster_epoch = OG_INVALID_ID32;
    uint64 candidate_view_bitmap = 0;
    uint64 candidate_view_version = OG_INVALID_ID64;
    /* Per-attempt routable subset; never modify the standby's stable view copy. */
    uint64 route_candidate_bitmap = 0;
    bool32 candidate_view_found = OG_FALSE;
    bool32 candidate_views_consistent = OG_TRUE;
    bool32 has_alternate = OG_FALSE;
    time_t now = cm_current_time();

    if (!DB_IS_PRIMARY(&kernel->db) || (now >= lsnd->last_route_probe_time &&
        now - lsnd->last_route_probe_time < 2)) {
        return OG_FALSE;
    }
    lsnd->last_route_probe_time = now;

    for (uint32 i = 1; i < OG_MAX_ARCH_DEST; i++) {
        arch_attr_t *candidate = &attr->arch_attr[i];
        if (!candidate->used || candidate->dest_mode != LOG_ARCH_DEST_SERVICE ||
            (i != lsnd->dest_info.attr_idx && kernel->arch_ctx.arch_proc[i].dest_status != STATE_ALTERNATE)) {
            continue;
        }
        if (i != lsnd->dest_info.attr_idx) {
            has_alternate = OG_TRUE;
        }
        if (i == lsnd->active_dest_idx || lsnd_is_running(ogx, candidate)) {
            continue;
        }

        uint32 load = OG_INVALID_ID32;
        uint32 standby_node_id = OG_INVALID_ID32;
        uint32 cluster_epoch = OG_INVALID_ID32;
        uint64 alive_bitmap = 0;
        uint64 view_version = OG_INVALID_ID64;
        bool32 full_restart = OG_FALSE;
        if (!lsnd_probe_route_candidate(lsnd, i, &load, &standby_node_id, &cluster_epoch, &alive_bitmap,
                                        &view_version, OG_FALSE, NULL, NULL, &full_restart)) {
            continue;
        }
        uint64 node_bit = ((uint64)1 << standby_node_id);
        if ((alive_bitmap & node_bit) == 0) {
            continue;
        }
        if ((lsnd->peer_node_id >= 64 && !full_restart && !parallel_route) || (lsnd->peer_node_id < 64 &&
            (alive_bitmap & ((uint64)1 << lsnd->peer_node_id)) != 0)) {
            continue; /* Do not move a stream away from a live owner without fencing it. */
        }
        /* A restarted parallel sender may not know its former receiver. The
         * new group still cannot ACK a QUERY/DATA until it owns the source's
         * distributed writer reservation. Keep serial discovery unchanged. */
        if (!candidate_view_found) {
            candidate_view_bitmap = alive_bitmap;
            candidate_cluster_epoch = cluster_epoch;
            candidate_view_version = view_version;
            candidate_view_found = OG_TRUE;
        } else if (candidate_view_bitmap != alive_bitmap || candidate_cluster_epoch != cluster_epoch ||
                   candidate_view_version != view_version) {
            candidate_views_consistent = OG_FALSE;
        }
        uint64 failed_bitmap = lsnd_get_route_failed_bitmap(lsnd, cluster_epoch, alive_bitmap, view_version, now);
        if ((failed_bitmap & node_bit) != 0) {
            OG_LOG_DEBUG_INF("[Log Sender] skip standby node %u because its route failed in the current view",
                             standby_node_id);
            continue;
        }
        route_candidate_bitmap |= node_bit;
        uint32 tie_rank = (standby_node_id + OG_MAX_INSTANCES -
                           (kernel->id % OG_MAX_INSTANCES)) % OG_MAX_INSTANCES;
        if (selected_idx == OG_INVALID_ID32 || load < selected_load ||
            (load == selected_load && tie_rank < selected_tie_rank)) {
            selected_idx = i;
            selected_load = load;
            selected_node_id = standby_node_id;
            selected_tie_rank = tie_rank;
        }
    }

    if (candidate_view_found && candidate_views_consistent) {
        lsnd_refresh_route_failure_view(lsnd, candidate_cluster_epoch, candidate_view_bitmap,
                                        candidate_view_version, now);
    }
    if (!has_alternate || selected_idx == OG_INVALID_ID32 || route_candidate_bitmap == 0 || !candidate_view_found ||
        !candidate_views_consistent) {
        return OG_FALSE;
    }

    arch_attr_t *selected = &attr->arch_attr[selected_idx];
    cm_spin_lock(&lsnd->lock, NULL);
    errno_t err = strncpy_s(lsnd->dest_info.peer_host, sizeof(lsnd->dest_info.peer_host),
                            selected->service.host, strlen(selected->service.host));
    knl_securec_check(err);
    lsnd->dest_info.peer_port = selected->service.port;
    if (selected->local_host[0] != '\0') {
        err = strncpy_s(lsnd->dest_info.local_host, sizeof(lsnd->dest_info.local_host),
                        selected->local_host, strlen(selected->local_host));
        knl_securec_check(err);
    }
    lsnd->active_dest_idx = selected_idx;
    lsnd->route_target_node_id = selected_node_id;
    lsnd->route_target_cluster_epoch = candidate_cluster_epoch;
    lsnd->route_target_alive_bitmap = candidate_view_bitmap;
    lsnd->route_target_view_version = candidate_view_version;
    cm_spin_unlock(&lsnd->lock);
    lsnd->route_failover_count++;
    OG_LOG_RUN_WAR("[Log Sender] route failover: source node %u switches to standby node slot %u (%s:%u), "
                   "active streams %u, failover count %u",
                   kernel->id, selected_node_id, selected->service.host, selected->service.port,
                   selected_load, lsnd->route_failover_count);
    return OG_TRUE;
}

#define LSND_REBALANCE_RETRY_SECS 30

typedef struct st_lsnd_rebalance_candidate {
    uint32 dest_idx;
    uint32 standby_node_id;
    uint32 active_stream_count;
    log_point_t contflush_point;
} lsnd_rebalance_candidate_t;

static uint32 lsnd_rebalance_bitmap_count(uint64 bitmap)
{
    uint32 count = 0;
    while (bitmap != 0) {
        count += (uint32)(bitmap & 1);
        bitmap >>= 1;
    }
    return count;
}

static void lsnd_set_rebalance_destination(lsnd_t *lsnd, uint32 dest_idx, uint32 node_id)
{
    arch_attr_t *target = &lsnd->session->kernel->attr.arch_attr[dest_idx];
    errno_t err = strncpy_s(lsnd->dest_info.peer_host, sizeof(lsnd->dest_info.peer_host),
                            target->service.host, strlen(target->service.host));
    knl_securec_check(err);
    lsnd->dest_info.peer_port = target->service.port;
    err = strncpy_s(lsnd->dest_info.local_host, sizeof(lsnd->dest_info.local_host),
                    target->local_host, strlen(target->local_host));
    knl_securec_check(err);
    lsnd->active_dest_idx = dest_idx;
    lsnd->route_retry_pending = OG_FALSE;
    lsnd->peer_node_id = node_id;
    lsnd->route_target_node_id = node_id;
}

static void lsnd_rebalance_restore_previous_destination(lsnd_t *lsnd)
{
    if (lsnd->rebalance_previous_dest == OG_INVALID_ID32) {
        return;
    }
    cm_spin_lock(&lsnd->lock, NULL);
    lsnd_set_rebalance_destination(lsnd, lsnd->rebalance_previous_dest, lsnd->rebalance_previous_node);
    lsnd->rebalance_previous_dest = OG_INVALID_ID32;
    cm_spin_unlock(&lsnd->lock);
    OG_LOG_RUN_WAR("[Log Sender] stream rebalancing could not connect or bind, reconnect to standby node %u",
                   lsnd->peer_node_id);
}

static bool32 lsnd_rebalance_disconnect_to_target(lsnd_t *lsnd, lsnd_rebalance_candidate_t *target,
                                                  uint32 epoch, uint64 bitmap, uint64 version)
{
    if (para_log_dual_cluster_enabled(lsnd->session) && lsnd->para_group != NULL) {
        para_repl_route_t route = {target->dest_idx, target->standby_node_id, epoch, bitmap, version};
        return para_repl_sender_route_to(lsnd, &route);
    }
    /* Close the old connection. The new receiver acquires the writer reservation before it replies. */
    const log_point_t *retention_floor = log_point_is_invalid(&target->contflush_point) ?
        NULL : &target->contflush_point;
    lsnd_set_conn_error_impl(lsnd, retention_floor, OG_FALSE);
    cm_spin_lock(&lsnd->lock, NULL);
    lsnd->rebalance_previous_dest = lsnd->active_dest_idx;
    lsnd->rebalance_previous_node = lsnd->peer_node_id;
    lsnd_set_rebalance_destination(lsnd, target->dest_idx, target->standby_node_id);
    lsnd->route_target_cluster_epoch = epoch;
    lsnd->route_target_alive_bitmap = bitmap;
    lsnd->route_target_view_version = version;
    lsnd->rebalance_pending = OG_TRUE;
    lsnd->last_rebalance_check_time = cm_current_time();
    cm_spin_unlock(&lsnd->lock);
    lsnd->route_rebalance_count++;
    OG_LOG_RUN_INF("[Log Sender] rebalancing reconnect started for source %u to standby node %u "
                   "at %s:%u (count %u)", lsnd->session->kernel->id, target->standby_node_id,
                   lsnd->dest_info.peer_host, lsnd->dest_info.peer_port, lsnd->route_rebalance_count);
    return OG_TRUE;
}

/*
 * Rebalance one stream at a time. Every primary LSND builds the same plan
 * from the receiver-reported ownership bitmap and picks the same source stream
 * (the target's matching source if present, otherwise the lowest source ID
 * on the most loaded standby). Only that source LSND migrates,
 * so independent primary nodes cannot all race toward the same empty target.
 */
static bool32 lsnd_try_rebalance(lsnd_t *lsnd)
{
    knl_session_t *session = lsnd->session;
    knl_instance_t *kernel = session->kernel;
    lsnd_rebalance_candidate_t candidates[OG_MAX_ARCH_DEST];
    uint32 owner_by_source[64];
    uint32 candidate_count = 0;
    uint32 view_epoch = OG_INVALID_ID32;
    uint64 standby_view_version = OG_INVALID_ID64;
    uint64 standby_alive_bitmap = 0;
    uint64 probed_endpoint_bitmap = 0;
    bool32 have_standby_view = OG_FALSE;
    cluster_view_t source_view = { 0 };
    time_t now = cm_current_time();
    uint32 peer_view_generation;
    uint32 peer_cluster_epoch;
    uint64 peer_view_version;
    uint64 peer_alive_bitmap;
    bool32 peer_view_stable;
    bool32 rebalance_pending;
    bool32 should_probe = OG_FALSE;
    time_t last_rebalance_check_time;

    if (dtc_switch_in_progress() || lsnd->state != REP_STATE_NORMAL) {
        return OG_FALSE;
    }

    if (!DB_IS_PRIMARY(&kernel->db) || lsnd->status != LSND_LOG_SHIFTING || lsnd->peer_node_id >= 64 ||
        lsnd->peer_is_building) {
        return OG_FALSE;
    }

    cm_spin_lock(&lsnd->lock, NULL);
    last_rebalance_check_time = lsnd->last_rebalance_check_time;
    peer_view_generation = lsnd->peer_view_generation;
    peer_cluster_epoch = lsnd->peer_cluster_epoch;
    peer_view_version = lsnd->peer_view_version;
    peer_alive_bitmap = lsnd->peer_stable_bitmap;
    peer_view_stable = lsnd->peer_view_stable;
    rebalance_pending = lsnd->rebalance_pending;
    if (rebalance_pending && peer_view_stable && peer_cluster_epoch != OG_INVALID_ID32 &&
        (last_rebalance_check_time == 0 || now < last_rebalance_check_time ||
         now - last_rebalance_check_time >= LSND_REBALANCE_RETRY_SECS)) {
        lsnd->last_rebalance_check_time = now;
        should_probe = OG_TRUE;
    }
    cm_spin_unlock(&lsnd->lock);

    if (!should_probe) {
        return OG_FALSE;
    }

    rc_get_cluster_view(&source_view, OG_FALSE);
    if (!source_view.is_stable || source_view.bitmap == 0 || kernel->id >= 64 ||
        (source_view.bitmap & ((uint64)1 << kernel->id)) == 0) {
        return OG_FALSE;
    }

    for (uint32 i = 0; i < 64; i++) {
        owner_by_source[i] = OG_INVALID_ID32;
    }

    for (uint32 i = 1; i < OG_MAX_ARCH_DEST; i++) {
        arch_attr_t *candidate = &kernel->attr.arch_attr[i];
        uint32 active_stream_count = 0;
        uint32 standby_node_id = OG_INVALID_ID32;
        uint32 cluster_epoch = OG_INVALID_ID32;
        uint64 alive_bitmap = 0;
        uint64 view_version = OG_INVALID_ID64;
        uint64 source_stream_bitmap = 0;
        log_point_t contflush_point = { 0 };

        if (!candidate->used || candidate->dest_mode != LOG_ARCH_DEST_SERVICE ||
            (i != lsnd->dest_info.attr_idx && kernel->arch_ctx.arch_proc[i].dest_status != STATE_ALTERNATE)) {
            continue;
        }

        if (!lsnd_probe_route_candidate(lsnd, i, &active_stream_count, &standby_node_id, &cluster_epoch,
                                        &alive_bitmap, &view_version, OG_TRUE,
                                        &source_stream_bitmap, &contflush_point, NULL)) {
            if (i == lsnd->active_dest_idx) {
                /* The live route must be part of a complete ownership snapshot. */
                return OG_FALSE;
            }
            continue;
        }

        if (have_standby_view) {
            if (view_epoch != cluster_epoch || standby_alive_bitmap != alive_bitmap ||
                standby_view_version != view_version) {
                OG_LOG_DEBUG_INF("[Log Sender] skip rebalancing because standby views differ across probe targets");
                return OG_FALSE;
            }
        } else {
            view_epoch = cluster_epoch;
            standby_alive_bitmap = alive_bitmap;
            standby_view_version = view_version;
            have_standby_view = OG_TRUE;
        }

        if (cluster_epoch != peer_cluster_epoch || alive_bitmap != peer_alive_bitmap ||
            view_version != peer_view_version) {
            /* Wait for a heartbeat from the active peer to confirm this view. */
            return OG_FALSE;
        }

        if ((probed_endpoint_bitmap & ((uint64)1 << standby_node_id)) != 0) {
            OG_LOG_RUN_WAR("[Log Sender] skip rebalancing because standby node %u has multiple configured "
                           "service endpoints", standby_node_id);
            return OG_FALSE;
        }
        probed_endpoint_bitmap |= ((uint64)1 << standby_node_id);

        if (lsnd_rebalance_bitmap_count(source_stream_bitmap) != active_stream_count) {
            OG_LOG_RUN_WAR("[Log Sender] skip rebalancing for destination %u because stream count and ownership "
                           "bitmap disagree (%u vs %u)", i + 1, active_stream_count,
                           lsnd_rebalance_bitmap_count(source_stream_bitmap));
            return OG_FALSE;
        }

        for (uint32 src = 0; src < 64; src++) {
            if ((source_stream_bitmap & ((uint64)1 << src)) == 0) {
                continue;
            }
            if (owner_by_source[src] != OG_INVALID_ID32) {
                OG_LOG_RUN_WAR("[Log Sender] skip rebalancing because source stream %u appears on multiple "
                               "standby nodes", src);
                return OG_FALSE;
            }
            owner_by_source[src] = i;
        }

        candidates[candidate_count].dest_idx = i;
        candidates[candidate_count].standby_node_id = standby_node_id;
        candidates[candidate_count].active_stream_count = active_stream_count;
        candidates[candidate_count].contflush_point = contflush_point;
        candidate_count++;
    }

    if (!have_standby_view || probed_endpoint_bitmap != standby_alive_bitmap) {
        /* The configured, ready endpoints do not cover the stable live view yet. */
        return OG_FALSE;
    }
    if (candidate_count < 2) {
        cm_spin_lock(&lsnd->lock, NULL);
        if (lsnd->peer_view_generation == peer_view_generation) {
            lsnd->rebalance_pending = OG_FALSE;
        }
        cm_spin_unlock(&lsnd->lock);
        return OG_FALSE;
    }

    /* Do not plan from a partial snapshot: every live primary stream must have one owner. */
    for (uint32 src = 0; src < 64; src++) {
        bool32 source_is_online = (source_view.bitmap & ((uint64)1 << src)) != 0;
        bool32 source_has_owner = owner_by_source[src] != OG_INVALID_ID32;
        if (source_is_online != source_has_owner) {
            OG_LOG_DEBUG_INF("[Log Sender] defer rebalancing: source stream %u ownership is incomplete", src);
            return OG_FALSE;
        }
    }

    uint32 min_idx = 0;
    uint32 max_idx = 0;
    for (uint32 i = 1; i < candidate_count; i++) {
        if (candidates[i].active_stream_count < candidates[min_idx].active_stream_count ||
            (candidates[i].active_stream_count == candidates[min_idx].active_stream_count &&
             candidates[i].standby_node_id < candidates[min_idx].standby_node_id)) {
            min_idx = i;
        }
        if (candidates[i].active_stream_count > candidates[max_idx].active_stream_count ||
            (candidates[i].active_stream_count == candidates[max_idx].active_stream_count &&
             candidates[i].standby_node_id < candidates[max_idx].standby_node_id)) {
            max_idx = i;
        }
    }

    if (candidates[max_idx].active_stream_count <= candidates[min_idx].active_stream_count + 1) {
        cm_spin_lock(&lsnd->lock, NULL);
        if (lsnd->peer_view_generation == peer_view_generation) {
            lsnd->rebalance_pending = OG_FALSE;
        }
        cm_spin_unlock(&lsnd->lock);
        OG_LOG_RUN_INF("[Log Sender] standby redo streams are balanced; no rebalancing is needed");
        return OG_FALSE;
    }

    uint32 selected_source = OG_INVALID_ID32;
    for (uint32 src = 0; src < 64; src++) {
        if (owner_by_source[src] == candidates[max_idx].dest_idx &&
            (source_view.bitmap & ((uint64)1 << src)) != 0) {
            if (selected_source == OG_INVALID_ID32) {
                selected_source = src;
            }
            if (src == candidates[min_idx].standby_node_id) {
                selected_source = src;
                break;
            }
        }
    }
    if (selected_source == OG_INVALID_ID32) {
        return OG_FALSE;
    }

    /* Other primary LSNDs see the same snapshot and keep the request pending. */
    if (selected_source != kernel->id) {
        return OG_FALSE;
    }

    cm_spin_lock(&lsnd->lock, NULL);
    bool32 view_unchanged = lsnd->peer_view_stable &&
        lsnd->peer_view_generation == peer_view_generation &&
        lsnd->peer_cluster_epoch == peer_cluster_epoch && lsnd->peer_stable_bitmap == peer_alive_bitmap &&
        lsnd->peer_view_version == peer_view_version;
    cm_spin_unlock(&lsnd->lock);
    if (!view_unchanged || !lsnd_cluster_route_enabled(session) || dtc_switch_in_progress() ||
        lsnd->state != REP_STATE_NORMAL) {
        return OG_FALSE;
    }

    uint32 current_owner_idx = owner_by_source[kernel->id];
    uint32 target_idx = candidates[min_idx].dest_idx;
    if (current_owner_idx != lsnd->active_dest_idx || current_owner_idx == target_idx) {
        OG_LOG_RUN_WAR("[Log Sender] skip rebalancing source %u because runtime route does not match the "
                       "receiver ownership snapshot", kernel->id);
        return OG_FALSE;
    }
    uint64 failed_bitmap = lsnd_get_route_failed_bitmap(lsnd, peer_cluster_epoch, peer_alive_bitmap,
                                                       peer_view_version, now);
    if ((failed_bitmap & ((uint64)1 << candidates[min_idx].standby_node_id)) != 0) {
        return OG_FALSE;
    }

    return lsnd_rebalance_disconnect_to_target(lsnd, &candidates[min_idx], peer_cluster_epoch,
                                               peer_alive_bitmap, peer_view_version);
}

void lsnd_para_route_apply(lsnd_t *sender, const para_repl_route_t *route)
{
    cm_spin_lock(&sender->lock, NULL);
    sender->rebalance_previous_dest = sender->active_dest_idx;
    sender->rebalance_previous_node = sender->peer_node_id;
    lsnd_set_rebalance_destination(sender, route->destination, route->node);
    sender->route_target_cluster_epoch = route->epoch;
    sender->route_target_alive_bitmap = route->bitmap;
    sender->route_target_view_version = route->version;
    cm_spin_unlock(&sender->lock);
    sender->route_rebalance_count++;
    OG_LOG_RUN_INF("[PARA REPL] migrate source=%u all channels to destination=%u node=%u count=%u",
        sender->session->kernel->id, route->destination, route->node, sender->route_rebalance_count);
}

bool32 lsnd_para_primary_view(knl_session_t *session, uint64 *bitmap, uint64 *version)
{
    if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db))
        return para_repl_cascade_view(session, bitmap, version);
    if (!DB_IS_PRIMARY(&session->kernel->db) || dtc_switch_in_progress() || dtc_failover_active()) {
        *bitmap = *version = 0;
        return OG_FALSE;
    }
    if (DB_CLUSTER_NO_CMS || !DB_IS_CLUSTER(session)) {
        *bitmap = para_repl_all_lanes(session->kernel->db.ctrl.core.node_count);
        *version = 1;
        return OG_TRUE; /* With no membership authority, never declare a source dead. */
    }
    cluster_view_t view = {0};
    rc_get_cluster_view(&view, OG_FALSE);
    *bitmap = view.bitmap;
    *version = view.version;
    return DB_IS_OPEN(session) && view.is_stable && view.bitmap != 0 &&
        (view.bitmap & (UINT64_C(1) << session->kernel->id)) && g_rc_ctx->status == REFORM_DONE;
}

void lsnd_para_route_retry(lsnd_t *sender)
{
    if (!para_log_dual_cluster_enabled(sender->session) || !lsnd_cluster_route_enabled(sender->session)) {
        return;
    }
    /* The caller has joined every old connection before changing this endpoint.
     * NEED_REPAIR fences data admission, not route discovery. An unavailable
     * former receiver must not prevent reconnection after a verified BUILD. */
    lsnd_mark_route_failed(sender);
    lsnd_rebalance_restore_previous_destination(sender);
    (void)lsnd_select_alternate_target(sender);
}

bool32 lsnd_para_rebalance(lsnd_t *sender)
{
    return para_log_dual_cluster_enabled(sender->session) && lsnd_cluster_route_enabled(sender->session) &&
        lsnd_try_rebalance(sender);
}

status_t lsnd_para_peer_view(lsnd_t *sender, const para_repl_channel_resp_t *response)
{
    uint32 node = response->receiver_node_id;
    if (node >= OG_MAX_INSTANCES || response->receiver_complete_frontier == OG_INVALID_ID64 ||
        response->applied_lsn == OG_INVALID_ID64 || response->checkpoint_lsn == OG_INVALID_ID64 ||
        response->receiver_epoch != sender->session->kernel->db.ctrl.core.cluster_epoch ||
        response->receiver_view_stable > OG_TRUE ||
        (response->receiver_view_stable && !(response->receiver_bitmap & (UINT64_C(1) << node)))) {
        return OG_ERROR;
    }
    cm_spin_lock(&sender->lock, NULL);
    if (sender->route_target_node_id != OG_INVALID_ID32 && sender->route_target_node_id != node) {
        cm_spin_unlock(&sender->lock);
        return OG_ERROR;
    }
    if (sender->peer_node_id == node && sender->peer_cluster_epoch == response->receiver_epoch &&
        response->receiver_view_version < sender->peer_view_version) {
        /* Channels are independent: an older valid ACK must not roll back the
         * membership snapshot already received on another channel. */
        cm_spin_unlock(&sender->lock);
        return OG_SUCCESS;
    }
    bool32 changed = sender->peer_node_id != node || sender->peer_cluster_epoch != response->receiver_epoch ||
        sender->peer_stable_bitmap != response->receiver_bitmap ||
        sender->peer_view_version != response->receiver_view_version ||
        sender->peer_view_stable != response->receiver_view_stable;
    sender->peer_node_id = node;
    sender->route_target_node_id = node;
    sender->peer_cluster_epoch = response->receiver_epoch;
    sender->peer_stable_bitmap = response->receiver_bitmap;
    sender->peer_view_version = response->receiver_view_version;
    sender->peer_view_stable = response->receiver_view_stable;
    sender->route_target_cluster_epoch = response->receiver_epoch;
    sender->route_target_alive_bitmap = response->receiver_bitmap;
    sender->route_target_view_version = response->receiver_view_version;
    sender->status = LSND_LOG_SHIFTING;
    if (changed) {
        sender->peer_view_generation++;
        sender->rebalance_pending = OG_TRUE;
        sender->last_rebalance_check_time = 0;
    }
    if (response->data_ready && response->request.operation == PARA_REPL_QUERY) {
        sender->rebalance_previous_dest = OG_INVALID_ID32;
    }
    cm_spin_unlock(&sender->lock);
    return OG_SUCCESS;
}

static void lsnd_proc(thread_t *thread)
{
    lsnd_t *lsnd = (lsnd_t *)thread->argument;
    knl_instance_t *knl = lsnd->session->kernel;
    bool32 sent = OG_FALSE;
    uint32 cs_fail_cnt = 0;

    cm_set_thread_name("log_sender");
    OG_LOG_RUN_INF("[Log Sender] Thread started");

    for (;;) {
        if (lsnd->thread.closed && lsnd->state != REP_STATE_PROMOTE_APPROVE) {
            OG_LOG_RUN_INF("[Log Sender] Thread closed");
            break;
        }

        if (lsnd->resetid_changed_reconnect && knl->redo_ctx.curr_point.lfn >= knl->db.ctrl.core.resetlogs.last_lfn) {
            lsnd_set_conn_error_impl(lsnd, NULL, OG_FALSE);
            lsnd->resetid_changed_reconnect = OG_FALSE;
            OG_LOG_RUN_INF("[Log Sender] Reconnect to cascaded standby, for peer(primary) has failover");
        }

        switch (lsnd->status) {
            // Try to connect standby
            case LSND_DISCONNECTED: {
                if (lsnd_need_terminate(lsnd)) {
                    cm_sleep(1000);
                    continue;
                }
                bool32 cluster_route = lsnd_cluster_route_enabled(lsnd->session);
                if (cluster_route && lsnd->route_retry_pending) {
                    bool32 switched = lsnd_select_alternate_target(lsnd);
                    lsnd->route_retry_pending = OG_FALSE;
                    if (!switched && lsnd_current_route_is_temporarily_failed(lsnd, cm_current_time())) {
                        cm_sleep(1000);
                        lsnd->route_retry_pending = OG_TRUE;
                        continue;
                    }
                }
                if (lsnd_connect(lsnd, &cs_fail_cnt) != OG_SUCCESS) {
                    if (cluster_route) {
                        lsnd_mark_route_failed(lsnd);
                        lsnd->route_retry_pending = OG_TRUE;
                        lsnd_rebalance_restore_previous_destination(lsnd);
                    }
                    cm_sleep(1000);
                    continue;
                }
                break;
            }
            // Query standby status
            case LSND_STATUS_QUERYING: {
                cm_reset_error();
                if (lsnd_query_standby_status(lsnd) != OG_SUCCESS) {
                    lsnd_set_conn_error(lsnd);
                    if (lsnd_cluster_route_enabled(lsnd->session)) {
                        lsnd_rebalance_restore_previous_destination(lsnd);
                    }
                    continue;
                }

                if (lsnd->status == LSND_STATUS_QUERYING) {
                    cm_sleep(1000);
                    continue;
                }
                break;
            }
            // Once connected with standby, loop reading and sending messages
            default: {
                bool32 is_dual_cluster = db_dual_cluster_enabled(lsnd->session);
                bool32 has_error = OG_FALSE;
                bool32 has_pending = OG_FALSE;
                uint32 pending_type = 0;

                if (!is_dual_cluster && lsnd_process_message_if_any(lsnd) != OG_SUCCESS) {
                    lsnd_set_conn_error(lsnd);
                    continue;
                }

                /*
                 * The global ACK receiver owns all reads on this stream once
                 * it is shifting.  Pure ACKs are applied there; non-ACK
                 * messages are parked per stream (pending_*) and handled here
                 * so the sender thread stays the only writer of the pipe.
                 */
                if (is_dual_cluster) {
                    cm_spin_lock(&lsnd->lock, NULL);
                    if (lsnd->recv_error) {
                        has_error = OG_TRUE;
                        lsnd->recv_error = OG_FALSE;
                    } else if (lsnd->pending_ready) {
                        pending_type = lsnd->pending_type;
                        lsnd->pending_ready = OG_FALSE;
                        has_pending = OG_TRUE;
                    }
                    cm_spin_unlock(&lsnd->lock);
                }

                if (has_error) {
                    lsnd_set_conn_error(lsnd);
                    continue;
                }

                if (has_pending) {
                    if (lsnd_process_message(lsnd, pending_type) != OG_SUCCESS) {
                        lsnd_set_conn_error(lsnd);
                        continue;
                    }
                    cm_spin_lock(&lsnd->lock, NULL);
                    lsnd->recv_paused = OG_FALSE;
                    cm_spin_unlock(&lsnd->lock);
                }

                if (lsnd->cluster_switch && lsnd->state == REP_STATE_DEMOTE_REQUEST &&
                    dtc_switch_forwarding_failed(lsnd->cluster_switch_id)) {
                    lsnd->state = REP_STATE_REJECTED;
                }
                if (lsnd->cluster_switch && lsnd->state == REP_STATE_REJECTED) {
                    if (lsnd_send_cluster_switch_response(lsnd, REP_STATE_REJECTED) != OG_SUCCESS) {
                        lsnd_set_conn_error(lsnd);
                        continue;
                    }
                }
                if (lsnd_cluster_route_enabled(lsnd->session) && lsnd_try_rebalance(lsnd)) {
                    continue;
                }

                lsnd_process_abr_task(lsnd);
                if (lsnd_process_record_backup_response(lsnd) != OG_SUCCESS) {
                    lsnd_set_conn_error(lsnd);
                    continue;
                }

                if (lsnd->state == REP_STATE_PROMOTE_APPROVE) {
                    if (lsnd_send_switch_response(lsnd) != OG_SUCCESS) {
                        lsnd_set_conn_error(lsnd);
                        continue;
                    }
                }

                // Read log from log file if async.
                if (lsnd_read_log(lsnd) != OG_SUCCESS) {
                    /* A local archive/log read error says nothing about the standby route. */
                    lsnd_set_conn_error_impl(lsnd, NULL, OG_FALSE);
                    continue;
                }

                lsnd_try_exit_catchup(lsnd);

                // Send log to standby
                if (lsnd_send_log(lsnd, &sent) != OG_SUCCESS) {
                    lsnd_set_conn_error(lsnd);
                    continue;
                }

                // Heart beat check
                if (lsnd_send_heart_beat(lsnd) != OG_SUCCESS) {
                    lsnd_set_conn_error(lsnd);
                    continue;
                }

                /* Dual-cluster ACKs are drained by a separate thread. Ordinary
                 * replication keeps polling until the peer flush point catches up. */
                if (!sent && (is_dual_cluster ?
                    log_cmp_point(&lsnd->send_point, &knl->redo_ctx.curr_point) >= 0 :
                    ((uint64)knl->lfn == lsnd->peer_flush_point.lfn ||
                     knl->redo_ctx.curr_point.lfn == lsnd->peer_flush_point.lfn))) {
                    (void)cm_wait_cond(&lsnd->cond, knl->attr.lsnd_wait_time);
                }
            }
        }
    }

    knl_disconnect(&lsnd->pipe);
    lsnd_reset_bak_task(lsnd);

    OG_LOG_RUN_INF("[Log Sender] Thread closed");
}

/*
 * Global ACK receiver (one per instance).  It owns all reads on the standby
 * connections once a stream reaches LSND_LOG_SHIFTING: pure ACK messages
 * (batch/heart-beat responses) are applied here so the sender never has to
 * block on recv while it is writing (which used to deadlock once the TCP send
 * path filled).  Rare non-ACK messages are parked per stream (pending_*) and
 * handed back to the sender thread, which stays the only writer.
 */
static bool32 lsnd_ack_type(uint32 type)
{
    return (type == REP_BATCH_RESP || type == REP_HEART_BEAT_RESP);
}

/*
 * Park this stream: the receiver stops reading it and wakes the sender so the
 * parked message / connection error is handled promptly.  All flag updates are
 * guarded by lsnd->lock; the sender clears recv_paused only after it has
 * finished using recv_buf (or after the pipe has been torn down).
 */
static void lsnd_ack_pause_stream(lsnd_t *lsnd, uint32 type)
{
    cm_spin_lock(&lsnd->lock, NULL);
    if (!lsnd->pending_ready) {
        lsnd->pending_type = type;
        lsnd->pending_ready = OG_TRUE;
    }
    lsnd->recv_paused = OG_TRUE;
    cm_spin_unlock(&lsnd->lock);
    cm_release_cond_signal(&lsnd->cond);
}

static void lsnd_ack_report_error(lsnd_t *lsnd)
{
    cm_spin_lock(&lsnd->lock, NULL);
    lsnd->recv_error = OG_TRUE;
    lsnd->recv_paused = OG_TRUE;
    cm_spin_unlock(&lsnd->lock);
    cm_release_cond_signal(&lsnd->cond);
}

static void lsnd_ack_recv_proc(thread_t *thread)
{
    lsnd_context_t *ogx = (lsnd_context_t *)thread->argument;
    cm_set_thread_name("lsnd_ack_recv");
    OG_LOG_RUN_INF("[Log Sender] ACK receiver thread started");

    while (!thread->closed) {
        bool32 worked = OG_FALSE;
        para_repl_ack_wait_t ack_wait;
        ack_wait.count = 0;

        cm_latch_s(&ogx->latch, SESSION_ID_LSND, OG_FALSE, NULL);
        for (uint16 i = 0; i < ogx->standby_num; i++) {
            lsnd_t *lsnd = ogx->lsnd[i];
            uint32 type;
            int32 recv_size;
            bool32 paused;
            bool32 pending;

            if (lsnd != NULL && !lsnd->is_disable && lsnd->para_group != NULL) {
                if (para_log_dual_cluster_enabled(lsnd->session)) {
                    worked |= para_repl_sender_poll(lsnd, &ack_wait);
                }
                continue;
            }
            if (lsnd == NULL || lsnd->is_disable || lsnd->status < LSND_LOG_SHIFTING) {
                continue;
            }

            cm_spin_lock(&lsnd->lock, NULL);
            paused = lsnd->recv_paused;
            pending = lsnd->pending_ready;
            cm_spin_unlock(&lsnd->lock);
            if (paused || pending) {
                continue;
            }

            /* No response for lsnd->timeout: same detection as the old
             * sender-side poll, now enforced by the receiver thread. */
            if (lsnd->state == REP_STATE_NORMAL &&
                (cm_current_time() - lsnd->last_recv_time) >= lsnd->timeout) {
                OG_LOG_RUN_ERR("[Log Sender] %lu has not received response more than %u s", LSND_TID(lsnd),
                               lsnd->timeout);
                lsnd_ack_report_error(lsnd);
                continue;
            }

            for (;;) {
                if (thread->closed) {
                    break;
                }

                cm_spin_lock(&lsnd->lock, NULL);
                paused = lsnd->recv_paused;
                pending = lsnd->pending_ready;
                cm_spin_unlock(&lsnd->lock);
                if (paused || pending) {
                    break;
                }

                if (lsnd_receive(lsnd, 0, &type, &recv_size) != OG_SUCCESS) {
                    lsnd_ack_report_error(lsnd);
                    break;
                }
                if (recv_size == 0) {
                    break;
                }

                worked = OG_TRUE;
                if (lsnd_ack_type(type)) {
                    if (lsnd_process_message(lsnd, type) != OG_SUCCESS) {
                        lsnd_ack_report_error(lsnd);
                        break;
                    }
                } else {
                    lsnd_ack_pause_stream(lsnd, type);
                    break;
                }
            }
        }
        cm_unlatch(&ogx->latch, NULL);

        if (!worked && !thread->closed) {
            if (ack_wait.count != 0) {
                para_repl_wait_readable(&ack_wait);
            } else {
                cm_sleep(1);
            }
        }
    }

    OG_LOG_RUN_INF("[Log Sender] ACK receiver thread stopped");
}

static void lsnd_start_recv_thread(knl_session_t *session)
{
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;

    if (!db_dual_cluster_enabled(session) || ogx->standby_num == 0 || ogx->recv_thread_started) {
        return;
    }

    if (cm_create_thread(lsnd_ack_recv_proc, 0, ogx, &ogx->recv_thread) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to start ACK receiver thread");
        return;
    }
    ogx->recv_thread_started = OG_TRUE;
}

static void lsnd_stop_recv_thread(knl_session_t *session)
{
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;

    if (!ogx->recv_thread_started) {
        return;
    }

    cm_close_thread(&ogx->recv_thread);
    ogx->recv_thread_started = OG_FALSE;
}

static status_t lsnd_init_log_files(knl_session_t *session, lsnd_t *lsnd)
{
    log_file_t *logfile = NULL;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);

    for (uint32 i = 0; i < OG_MAX_LOG_FILES; i++) {
        lsnd->log_handle[i] = INVALID_FILE_HANDLE;
    }

    for (uint32 i = 0; i < logfile_set->logfile_hwm; i++) {
        logfile = &logfile_set->items[i];
        if (LOG_IS_DROPPED(logfile->ctrl->flg)) {
            continue;
        }

        /* closed in lsnd_close_specified_logfile */
        if (cm_open_device(logfile->ctrl->name, logfile->ctrl->type, knl_redo_io_flag(session),
                           &lsnd->log_handle[i]) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Sender] failed to open %s when initializing log file handles for standby %s",
                           logfile->ctrl->name, lsnd->dest_info.peer_host);
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

static status_t lsnd_init_proc_context(knl_session_t *session, uint32 idx, arch_attr_t *arch_attr, lsnd_t **lsnd)
{
    size_t host_len;
    uint32 log_size = (uint32)LOG_LGWR_BUF_SIZE(session);  /* LOG_LGWR_BUF_SIZE(session) <= 64M, cannot oveflow */

    if ((*lsnd) == NULL) {
        /* reserve lsnd until oGRACd instance exit */
        (*lsnd) = (lsnd_t *)malloc(sizeof(lsnd_t));
        if ((*lsnd) == NULL) {
            OG_LOG_RUN_ERR("[Log Sender] failed to allocate %llu bytes for %s",
                (uint64)sizeof(lsnd_t), "lsnd_proc context");
            return OG_ERROR;
        }
    }

    errno_t err = memset_sp((*lsnd), sizeof(lsnd_t), 0, sizeof(lsnd_t));
    knl_securec_check(err);
    (*lsnd)->is_disable = OG_TRUE;
    /* Ordinary replication reuses slot 0 for sync and async, as before the ring. */
    if (db_dual_cluster_enabled(session)) {
        (*lsnd)->send_slot_num = session->kernel->attr.lsnd_send_slot_num;
        if ((*lsnd)->send_slot_num < 1 || (*lsnd)->send_slot_num > LSND_SEND_SLOT_MAX) {
            (*lsnd)->send_slot_num = LSND_SEND_SLOT_DEFAULT;
        }
    }

    uint32 big_buf_size = log_size + SIZE_K(4);
    uint32 slot_size = (g_lsnd_send_slot_size != 0) ? g_lsnd_send_slot_size
                                                    : (uint32)LSND_SEND_SLOT_SIZE_DEFAULT;
    if (slot_size > log_size) {
        slot_size = log_size;
    }
    lsnd_ring_reset_unlocked(*lsnd);

    OG_LOG_RUN_INF("[Log Sender] alloc send ring slots %u, per-slot size %u, big/async buffer size %u",
                   (*lsnd)->send_slot_num, slot_size, big_buf_size);

    /* The single buffer is sufficient when send_slot_num is zero. */
    if (cm_aligned_malloc((int64)big_buf_size, "lsnd big/async buffer",
                          &(*lsnd)->send_bufs[0].read_buf) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to alloc big/async send buffer with size %u", big_buf_size);
        lsnd_free_send_bufs(*lsnd);
        return OG_ERROR;
    }
    for (uint32 i = 1; i <= (*lsnd)->send_slot_num; i++) {
        if (cm_aligned_malloc((int64)slot_size, "lsnd batch buffer", &(*lsnd)->send_bufs[i].read_buf) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Sender] failed to alloc send buffer slot %u with size %u", i, slot_size);
            lsnd_free_send_bufs(*lsnd);
            return OG_ERROR;
        }
    }

    if (arch_attr->compress_alg != COMPRESS_NONE) {
        if (arch_attr->compress_alg == COMPRESS_ZSTD) {
            (*lsnd)->c_ctx.zstd_cctx = ZSTD_createCCtx();
            (*lsnd)->c_ctx.buf_size = (uint32)ZSTD_compressBound(log_size) + SIZE_K(4);
        } else if (arch_attr->compress_alg == COMPRESS_LZ4) {
            (*lsnd)->c_ctx.buf_size = (uint32)LZ4_compressBound((int32)log_size) + SIZE_K(4);
        }
        (*lsnd)->c_ctx.data_size = 0;

        if (cm_aligned_malloc((int64)(*lsnd)->c_ctx.buf_size, "lsnd compress buffer",
            &(*lsnd)->c_ctx.compress_buf) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Sender] failed to alloc compress buffer with size %u", (*lsnd)->c_ctx.buf_size);
            lsnd_free_send_bufs(*lsnd);
            return OG_ERROR;
        }
    }

    uint32 buf_size = SIZE_K(64);
    (*lsnd)->recv_buf.illusion_count = 0;
    (*lsnd)->recv_buf.read_pos = 0;
    (*lsnd)->recv_buf.write_pos = 0;

    if (cm_aligned_malloc((int64)buf_size, "lsnd batch buffer", &(*lsnd)->recv_buf.read_buf) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to alloc recv buffer with size %u", buf_size);
        lsnd_free_send_bufs(*lsnd);
        cm_aligned_free(&(*lsnd)->c_ctx.compress_buf);
        return OG_ERROR;
    }

    (*lsnd)->header_size = sizeof(rep_msg_header_t) + sizeof(rep_batch_req_t);
    (*lsnd)->extra_head = (char *)malloc((*lsnd)->header_size);
    if ((*lsnd)->extra_head == NULL) {
        OG_LOG_RUN_ERR("[Log Sender] failed to malloc lsnd extra_head with size %u", (*lsnd)->header_size);
        lsnd_free_send_bufs(*lsnd);
        cm_aligned_free(&(*lsnd)->recv_buf.read_buf);
        cm_aligned_free(&(*lsnd)->c_ctx.compress_buf);
        return OG_ERROR;
    }

    (*lsnd)->dest_info.attr_idx = idx;
    (*lsnd)->active_dest_idx = idx;
    (*lsnd)->route_target_node_id = OG_INVALID_ID32;
    (*lsnd)->route_target_cluster_epoch = OG_INVALID_ID32;
    (*lsnd)->route_target_view_version = OG_INVALID_ID64;
    (*lsnd)->route_failed_cluster_epoch = OG_INVALID_ID32;
    (*lsnd)->route_failed_view_version = OG_INVALID_ID64;
    (*lsnd)->peer_node_id = OG_INVALID_ID32;
    (*lsnd)->peer_cluster_epoch = OG_INVALID_ID32;
    (*lsnd)->peer_view_version = OG_INVALID_ID64;
    (*lsnd)->rebalance_previous_dest = OG_INVALID_ID32;
    host_len = strlen(arch_attr->service.host);
    err = strncpy_s((*lsnd)->dest_info.peer_host, OG_HOST_NAME_BUFFER_SIZE, arch_attr->service.host, host_len);
    knl_securec_check(err);
    host_len = strlen(arch_attr->local_host);
    err = strncpy_s((*lsnd)->dest_info.local_host, OG_HOST_NAME_BUFFER_SIZE, arch_attr->local_host, host_len);
    knl_securec_check(err);
    (*lsnd)->session = session;
    (*lsnd)->dest_info.peer_port = arch_attr->service.port;
    (*lsnd)->dest_info.sync_mode = arch_attr->net_mode;
    (*lsnd)->dest_info.affirm_mode = arch_attr->affirm_mode;
    (*lsnd)->dest_info.compress_alg = arch_attr->compress_alg;
    (*lsnd)->tmp_async = OG_TRUE;
    (*lsnd)->last_read_file_id = -1;
    (*lsnd)->last_read_asn = OG_INVALID_ASN;
    (*lsnd)->timeout = session->kernel->attr.repl_wait_timeout;
    (*lsnd)->in_async = OG_FALSE;
    (*lsnd)->arch_file.handle = OG_INVALID_HANDLE;

    (*lsnd)->abr_task.lsnd_id = (uint16)idx; /* MAX(inx) == 9, will not overflow */
    (*lsnd)->abr_task.running = OG_FALSE;
    (*lsnd)->abr_task.executing = OG_FALSE;
    (*lsnd)->abr_task.succeeded = OG_FALSE;
    (*lsnd)->is_disable = OG_FALSE;

    return OG_SUCCESS;
}

static inline bool32 lsnd_is_running(lsnd_context_t *ogx, arch_attr_t *arch_attr)
{
    uint32 i;
    lsnd_t *lsnd = NULL;

    for (i = 0; i < OG_MAX_PHYSICAL_STANDBY; i++) {
        lsnd = ogx->lsnd[i];
        if (lsnd == NULL || lsnd->is_disable) {
            continue;
        }

        if (strcmp(lsnd->dest_info.peer_host, arch_attr->service.host) == 0 &&
            lsnd->dest_info.peer_port == arch_attr->service.port) {
            return OG_TRUE;
        }
    }

    return OG_FALSE;
}

static inline uint32 lsnd_get_free_slot(lsnd_context_t *ogx)
{
    for (uint32 i = 0; i < OG_MAX_PHYSICAL_STANDBY; i++) {
        if (ogx->lsnd[i] == NULL || ogx->lsnd[i]->is_disable) {
            return i;
        }
    }

    return OG_MAX_PHYSICAL_STANDBY;
}

static inline uint16 lsnd_get_sync_count(lsnd_context_t *ogx)
{
    lsnd_t *lsnd = NULL;
    uint16 sync_cnt = 0;

    for (uint16 i = 0; i < ogx->standby_num; i++) {
        lsnd = ogx->lsnd[i];
        if (lsnd == NULL || lsnd->is_disable) {
            continue;
        }

        if (lsnd->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC) {
            sync_cnt++;
        }
    }

    return sync_cnt;
}

static bool32 lsnd_start_precheck(knl_session_t *session, uint32 dest_idx)
{
    if (para_log_dual_cluster_enabled(session) && para_repl_cascade_terminal(session)) return OG_FALSE;
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    database_t *db = &session->kernel->db;
    arch_attr_t *arch_attr = &session->kernel->attr.arch_attr[dest_idx];

    /* An existing primary-role/ALL_ROLES SYNC configuration on the standby
     * must not turn enabling cascade support into a startup failure. Only
     * explicitly asynchronous destinations participate in the new relay. */
    if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(db) &&
        arch_attr->net_mode != LOG_NET_TRANS_MODE_ASYNC) return OG_FALSE;

    if (arch_attr->dest_mode != LOG_ARCH_DEST_SERVICE || !arch_attr->enable) {
        return OG_FALSE;
    }

    if ((DB_IS_PRIMARY(db) && arch_attr->role_valid == VALID_FOR_STANDBY_ROLE) ||
        (DB_IS_PHYSICAL_STANDBY(db) && arch_attr->role_valid == VALID_FOR_PRIMARY_ROLE) ||
        DB_IS_CASCADED_PHYSICAL_STANDBY(db)) {
        return OG_FALSE;
    }

    if (lsnd_connecting_primary(session, arch_attr->service.host, arch_attr->service.port)) {
        return OG_FALSE;
    }

    if (lsnd_is_running(ogx, arch_attr)) {
        return OG_FALSE;
    }

    if (lsnd_cluster_route_enabled(session)) {
        for (uint16 i = 0; i < ogx->standby_num; i++) {
            lsnd_t *lsnd = ogx->lsnd[i];
            if (lsnd != NULL && !lsnd->is_disable && lsnd->dest_info.attr_idx == dest_idx) {
                return OG_FALSE;
            }
        }
    }

    return OG_TRUE;
}

static status_t lsnd_init_each_proc(knl_session_t *session, uint32 idx)
{
    lsnd_t *lsnd = NULL;
    arch_attr_t *arch_attr = NULL;
    knl_attr_t *attr = &session->kernel->attr;
    arch_context_t *arch_ctx = &session->kernel->arch_ctx;
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    uint32 free_slot;

    arch_attr = &attr->arch_attr[idx + 1];
    if (!lsnd_start_precheck(session, idx + 1)) {
        return OG_SUCCESS;
    }

    if (para_log_dual_cluster_enabled(session)) {
        free_slot = lsnd_get_free_slot(ogx);
        if (free_slot >= OG_MAX_PHYSICAL_STANDBY) {
            OG_LOG_RUN_ERR("[PARA REPL] no free replication destination slot");
            return OG_ERROR;
        }
        OG_RETURN_IFERR(para_repl_sender_start(session, idx + 1, &ogx->lsnd[free_slot]));
        ogx->lsnd[free_slot]->id = free_slot;
        ogx->standby_num = MAX(ogx->standby_num, free_slot + 1);
        /* Channels are not replicas and a bound channel is not a synchronous durable replica. */
        return OG_SUCCESS;
    }

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "physical standby (lsnd) with parallel log flush");
        OG_LOG_RUN_ERR("[Log Sender] parallel log flush does not support lsnd");
        return OG_ERROR;
    }

    free_slot = lsnd_get_free_slot(ogx);
    if (free_slot >= OG_MAX_PHYSICAL_STANDBY) {
        OG_LOG_RUN_ERR("standby number larger than %u", OG_MAX_PHYSICAL_STANDBY);
        return OG_ERROR;
    }

    lsnd = ogx->lsnd[free_slot];

    // 1. Init proc context
    if (lsnd_init_proc_context(session, idx + 1, arch_attr, &lsnd) != OG_SUCCESS) {
        return OG_ERROR;
    }

    // 2. Open log file
    if (lsnd_init_log_files(session, lsnd) != OG_SUCCESS) {
        lsnd_free_single_proc_context(lsnd);
        return OG_ERROR;
    }

    // 3. Start log sender thread
    if (cm_create_thread(lsnd_proc, 0, lsnd, &lsnd->thread) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Sender] failed to start log sender thread for standby %s", lsnd->dest_info.peer_host);
        lsnd_free_single_proc_context(lsnd);
        return OG_ERROR;
    }

    cm_init_cond(&lsnd->cond);

    lsnd->id = free_slot;
    ogx->lsnd[free_slot] = lsnd;
    if (free_slot >= ogx->standby_num) {
        ogx->standby_num++;
    }

    if (LSND_SYNC_AFFIRM(lsnd)) {
        ogx->affirm_standy_num++;
    }

    if (arch_ctx->arch_dest_state_changed) {
        OG_LOG_RUN_INF("[Log Sender] start new lsnd thread in free slot %u for archive dest state enabled",
                       free_slot);
    }

    return OG_SUCCESS;
}

status_t lsnd_init(knl_session_t *session)
{
    knl_session_t *lsnd_session = session->kernel->sessions[SESSION_ID_LSND];
    knl_attr_t *attr = &session->kernel->attr;
    lsnd_context_t *ogx = &lsnd_session->kernel->lsnd_ctx;
    lrcv_context_t *lrcv = NULL;

    if (DB_IS_RAFT_ENABLED(session->kernel)) {
        OG_LOG_RUN_WAR("RAFT: skip init log sender thread when raft is enabled.");
        return OG_SUCCESS;
    }

    if (ENABLE_PARA_LOG_FLUSH(session) && para_log_check_unsupported(session) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (para_log_dual_cluster_enabled(session) && !DB_IS_PRIMARY(&session->kernel->db) &&
        !DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
        return OG_SUCCESS;
    }

    // For physical standby, waits for primary's connection in switchover
    if (DB_IS_PHYSICAL_STANDBY(&session->kernel->db) && session->kernel->switch_ctrl.request == SWITCH_REQ_DEMOTE) {
        uint32 begin_time = attr->timer->systime;
        uint32 timeout = attr->repl_wait_timeout * REPL_WAIT_MULTI;

        while ((lrcv = lrcv_get_local_stream(session)) == NULL || lrcv->session == NULL) {
            if (attr->timer->systime - begin_time >= timeout) {
                OG_LOG_RUN_WAR("primary has not connected here in %us, promote failed probably", timeout);
                break;
            }
            cm_sleep(100);
        }
    }

    cm_latch_x(&ogx->latch, session->id, NULL);

    for (uint32 i = 0; i < OG_MAX_PHYSICAL_STANDBY; i++) {
        if (lsnd_init_each_proc(lsnd_session, i) != OG_SUCCESS) {
            cm_unlatch(&ogx->latch, NULL);
            lsnd_close_all_thread(session);
            return OG_ERROR;
        }
    }

    cm_init_eventfd(&ogx->eventfd);

    ogx->quorum_any = attr->quorum_any;
    cm_unlatch(&ogx->latch, NULL);

    /* A parallel database can reopen with dual-cluster replication disabled.
     * Retain its stored mode for reactivation without requiring a sender here. */
    if (DB_IS_PRIMARY(&session->kernel->db) && MODE_MAX_PROTECTION(&session->kernel->db) &&
        (!ENABLE_PARA_LOG_FLUSH(session) || para_log_dual_cluster_enabled(session))) {
        if (ogx->quorum_any == 0 && lsnd_get_sync_count(ogx) == 0) {
            OG_LOG_RUN_ERR("[Log Sender] at least one standby should be set sync when "
                           "primary runs in max protection mode");
            lsnd_close_all_thread(session);
            return OG_ERROR;
        }

        if (ogx->quorum_any > ogx->standby_num) {
            OG_LOG_RUN_ERR("[Log Sender] Quorum Any requires at least %u standbys, but only %u configured",
                           ogx->quorum_any, ogx->standby_num);
            lsnd_close_all_thread(session);
            return OG_ERROR;
        }
    }

    if (ogx->standby_num > 0 && !session->kernel->arch_ctx.is_archive) {
        OG_THROW_ERROR(ERR_DATABASE_NOT_ARCHIVE, "primary database must run in archive mode when it has standby");
        lsnd_close_all_thread(session);
        return OG_ERROR;
    }

    if (ogx->standby_num > 0 && session->kernel->attr.enable_arch_compress) {
        OG_THROW_ERROR(ERR_DATABASE_NOT_ARCHIVE,
            "primary database can not config ENABLE_ARCH_COMPRESS to TRUE when it has standby");
        lsnd_close_all_thread(session);
        return OG_ERROR;
    }

    if (ogx->standby_num == 0) {
        OG_LOG_RUN_INF("no valid standby configuration");
    } else {
        lsnd_start_recv_thread(session);
        if (para_log_dual_cluster_enabled(session) && !ogx->recv_thread_started) {
            lsnd_close_all_thread(session);
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

static void lsnd_try_clear_tmp_async(lsnd_t *lsnd, log_point_t *point)
{
    lsnd_context_t *ogx = &lsnd->session->kernel->lsnd_ctx;

    if (!lsnd->tmp_async) {
        return;
    }

    cm_spin_lock(&lsnd->lock, NULL);

    if (!lsnd->tmp_async || lsnd->in_async) {
        cm_spin_unlock(&lsnd->lock);
        return;
    }

    if (point->lfn != lsnd->peer_flush_point.lfn && point->lfn != lsnd->peer_flush_point.lfn + 1 &&
        log_cmp_point(point, &lsnd->peer_flush_point) != 0) {
        cm_spin_unlock(&lsnd->lock);
        return;
    }

    lsnd->tmp_async = OG_FALSE;
    ogx->est_sync_standby_num++;
    if (lsnd->dest_info.affirm_mode == LOG_ARCH_AFFIRM) {
        ogx->est_affirm_standy_num++;
    }
    cm_spin_unlock(&lsnd->lock);

    OG_LOG_ALARM_RECOVER(WARN_DEGRADE, "'peer-host':'%s', 'peer-port':'%u', 'status':'%s'}",
                         lsnd->dest_info.peer_host, lsnd->dest_info.peer_port, "flush log");
    OG_LOG_RUN_INF("[Log Sender] %lu read log from send buffer", LSND_TID(lsnd));
}

static void lsnd_record_alarm_log(lsnd_t *lsnd, degrade_type_t type)
{
    switch (type) {
        case DEGRADE_FLUSH_LOG:
            OG_LOG_RUN_INF("[Log Sender] LSND(%lu) send buffer is full, need to read log from file directly "
                "during flushing log", LSND_TID(lsnd));
            OG_LOG_ALARM(WARN_DEGRADE, "'peer-host':'%s', 'peer-port':'%u', 'status':'%s'}",
                lsnd->dest_info.peer_host, lsnd->dest_info.peer_port, "flush log");
            break;

        case DEGRADE_WAIT_RESP:
            OG_LOG_RUN_INF("[Log Sender] LSND(%lu) is changed to temporary asynchronous in waiting", LSND_TID(lsnd));
            OG_LOG_ALARM(WARN_DEGRADE, "'peer-host':'%s', 'peer-port':'%u', 'status':'%s'}",
                lsnd->dest_info.peer_host, lsnd->dest_info.peer_port, "waiting");
            break;

        case DEGRADE_WAIT_SWITCH:
            OG_LOG_RUN_INF("[Log Sender] LSND(%lu) standby log switch waiting at [%u-%u/%u/%llu]", LSND_TID(lsnd),
                lsnd->wait_point.rst_id, lsnd->wait_point.asn, lsnd->wait_point.block_id, (uint64)lsnd->wait_point.lfn);
            OG_LOG_ALARM(WARN_DEGRADE, "'peer-host':'%s', 'peer-port':'%u', 'status':'%s'}",
                lsnd->dest_info.peer_host, lsnd->dest_info.peer_port, "switch log waiting");
            break;

        default:
            OG_LOG_RUN_INF("[Log Sender] LSND(%lu) flush log should stop for session kill", LSND_TID(lsnd));
            OG_LOG_ALARM(WARN_DEGRADE, "'peer-host':'%s', 'peer-port':'%u', 'status':'%s'}",
                lsnd->dest_info.peer_host, lsnd->dest_info.peer_port, "session kill");
            break;
    }
}

static void lsnd_set_tmp_async(lsnd_t *lsnd, degrade_type_t type)
{
    lsnd_context_t *ogx = &lsnd->session->kernel->lsnd_ctx;

    if (lsnd->tmp_async) {
        return;
    }

    cm_spin_lock(&lsnd->lock, NULL);
    if (lsnd->tmp_async) {
        cm_spin_unlock(&lsnd->lock);
        return;
    }

    lsnd->tmp_async = OG_TRUE;
    knl_panic(ogx->est_sync_standby_num > 0);
    ogx->est_sync_standby_num--;
    if (lsnd->dest_info.affirm_mode == LOG_ARCH_AFFIRM) {
        CM_ASSERT(ogx->est_affirm_standy_num > 0);
        ogx->est_affirm_standy_num--;
    }

    uint32 discard_cnt = 0;
    for (uint32 i = 1; i <= lsnd->send_slot_num; i++) {
        if (lsnd->send_bufs[i].write_pos > lsnd->send_bufs[i].read_pos) {
            discard_cnt++;
        }
    }
    if (lsnd->big_len != 0) {
        discard_cnt++;
    }
    if (discard_cnt != 0) {
        OG_LOG_RUN_WAR("[Log Sender] degrade discards %u unsent ring slot(s), resume from send point "
                       "[%u-%u/%u/%llu] through log files",
                       discard_cnt, lsnd->send_point.rst_id, lsnd->send_point.asn,
                       lsnd->send_point.block_id, (uint64)lsnd->send_point.lfn);
    }
    lsnd_ring_reset_unlocked(lsnd);

    cm_spin_unlock(&lsnd->lock);

    lsnd_record_alarm_log(lsnd, type);
}

static inline bool32 lsnd_need_flush(lsnd_t *lsnd)
{
    return (bool32)(!lsnd->catchup_mode &&
                    !lsnd->flush_completed &&
                    lsnd->status > LSND_STATUS_QUERYING &&
                    lsnd->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC);
}

/* Assemble one REP_BATCH_REQ message ([header][req][batch]) at buf+offset.
 * Returns the total package size. */
static uint32 lsnd_fill_batch_msg(lsnd_t *lsnd, char *buf, uint32 buf_size, uint32 offset,
                                  log_batch_t *batch, log_file_t *file, log_point_t *point)
{
    rep_msg_header_t *rep_msg_header = (rep_msg_header_t *)(buf + offset);
    rep_batch_req_t *rep_batch_req = (rep_batch_req_t *)(buf + offset + sizeof(rep_msg_header_t));
    log_context_t *redo_ctx = &lsnd->session->kernel->redo_ctx;
    uint32 pkg_size = batch->size + lsnd->header_size;
    errno_t err;

    rep_msg_header->size = pkg_size;
    rep_msg_header->type = REP_BATCH_REQ;

    rep_batch_req->log_file_id = (uint32)file->ctrl->file_id;
    rep_batch_req->log_point = *point;
    rep_batch_req->curr_point = redo_ctx->curr_point;
    rep_batch_req->scn = batch->scn;
    rep_batch_req->compress_alg = lsnd->dest_info.compress_alg;
    rep_batch_req->src_dbid = lsnd->session->kernel->db.ctrl.core.dbid;
    rep_batch_req->src_node_id = lsnd->session->kernel->id;
    rep_batch_req->reserved_perf_seq = 0;

    err = memcpy_sp(buf + offset + lsnd->header_size, buf_size - offset - lsnd->header_size,
                    (char *)batch, batch->size);
    knl_securec_check(err);
    return pkg_size;
}

static bool32 lsnd_copy_batch_single(lsnd_t *lsnd, log_batch_t *batch, log_file_t *file, log_point_t *point)
{
    rep_buffer_t *buffer = &lsnd->send_bufs[0];
    uint32 pkg_size = batch->size + lsnd->header_size;
    uint32 offset;

    /* log_flush serializes producers. Keep the legacy single-buffer copy
     * outside lsnd->lock; the sender sees only the published write_pos. */
    cm_spin_lock(&lsnd->lock, NULL);
    if (lsnd->tmp_async || lsnd->catchup_mode) {
        cm_spin_unlock(&lsnd->lock);
        return OG_FALSE;
    }
    if (buffer->write_pos == buffer->read_pos) {
        buffer->write_pos = 0;
        buffer->read_pos = 0;
    }
    offset = buffer->write_pos;
    cm_spin_unlock(&lsnd->lock);

    if (pkg_size > (uint32)buffer->read_buf.buf_size - offset) {
        if (buffer->read_pos >= pkg_size) {
            buffer->illusion_count++;
        }
        return OG_FALSE;
    }

    if (lsnd->session->kernel->attr.lsnd_wait_time != 0) {
        cm_release_cond_signal(&lsnd->cond);
    }
    (void)lsnd_fill_batch_msg(lsnd, buffer->read_buf.aligned_buf, (uint32)buffer->read_buf.buf_size,
                              offset, batch, file, point);

    cm_spin_lock(&lsnd->lock, NULL);
    /* A switch-wait response can degrade the stream while the copy runs.
     * Leave the discarded batch for file-based resend rather than publishing
     * it into a buffer already reset for asynchronous sending. */
    if (lsnd->tmp_async) {
        cm_spin_unlock(&lsnd->lock);
        return OG_FALSE;
    }
    lsnd->last_read_asn = file->head.asn;
    lsnd->last_read_file_id = file->ctrl->file_id;
    buffer->write_pos = offset + pkg_size;
    cm_spin_unlock(&lsnd->lock);
    lsnd->flush_completed = OG_TRUE;
    return OG_TRUE;
}

static bool32 lsnd_copy_batch(lsnd_t *lsnd, log_batch_t *batch, log_file_t *file, log_point_t *point)
{
    if (!db_dual_cluster_enabled(lsnd->session)) {
        return lsnd_copy_batch_single(lsnd, batch, file, point);
    }

    uint32 offset;
    uint32 pkg_size = batch->size + lsnd->header_size;
    log_batch_tail_t *tail = (log_batch_tail_t *)((char *)batch + batch->size - sizeof(log_batch_tail_t));
    rep_buffer_t *slot = NULL;

    cm_spin_lock(&lsnd->lock, NULL);
    if (lsnd->catchup_mode) {
        cm_spin_unlock(&lsnd->lock);
        return OG_FALSE;
    }

    /*
     * Oversized batch: stage it in send_bufs[0] (the dedicated big buffer)
     * only while the ring is empty, and only when no big message is already
     * pending, so the sender drains it in order before any later batch.
     */
    if (lsnd->send_slot_num != 0 && pkg_size > lsnd->send_bufs[1].read_buf.buf_size) {
        if (lsnd->big_len != 0) {
            cm_spin_unlock(&lsnd->lock);
            return OG_FALSE;
        }
        rep_buffer_t *check = lsnd_cons_slot(lsnd);
        if (lsnd->send_prod != lsnd->send_cons || check->write_pos != check->read_pos) {
            cm_spin_unlock(&lsnd->lock);
            return OG_FALSE;
        }
        if (pkg_size > lsnd->send_bufs[0].read_buf.buf_size) {
            cm_spin_unlock(&lsnd->lock);
            return OG_FALSE;
        }
        (void)lsnd_fill_batch_msg(lsnd, lsnd->send_bufs[0].read_buf.aligned_buf,
                                  (uint32)lsnd->send_bufs[0].read_buf.buf_size, 0, batch, file, point);
        lsnd->big_len = pkg_size;
        lsnd->last_read_asn = file->head.asn;
        lsnd->last_read_file_id = file->ctrl->file_id;
        if (lsnd->session->kernel->attr.lsnd_wait_time != 0) {
            cm_release_cond_signal(&lsnd->cond);
        }
        cm_spin_unlock(&lsnd->lock);
        lsnd->flush_completed = OG_TRUE;
        return OG_TRUE;
    }

    /*
     * A staged oversized batch must leave before any later batch enters the
     * ring.  The sender drains the ring first and only then sends the staged
     * big batch (see lsnd_send_log_sync), so enqueueing a later batch here
     * delivers a higher lfn before the staged one: the receiver's continuity
     * check (lfn == flush + 1) then sees a hole it cannot repair and parks the
     * stream permanently (observed as `non-continuous batch ... must be
     * re-synced` during TPCC load).  Same retry contract as the ring-full
     * case: the caller retries, and the redo is re-read from the log file.
     */
    if (lsnd->big_len != 0) {
        cm_spin_unlock(&lsnd->lock);
        return OG_FALSE;
    }

    slot = lsnd_prod_slot(lsnd);
    if (slot->write_pos == slot->read_pos) {
        slot->write_pos = 0;
        slot->read_pos = 0;
    }

    /*
     * Current producer slot cannot hold this package: seal it and move to the
     * next free ring slot so lgwr can keep enqueueing while log_sender drains
     * earlier slots.  If the ring is full, return FALSE and let the caller wait
     * / degrade (same as the old single-buffer full path).
     */
    if (pkg_size > REMAIN_BUFSZ(slot)) {
        if (slot->write_pos == slot->read_pos) {
            /* Empty but still too small for one package — should not happen. */
            cm_spin_unlock(&lsnd->lock);
            return OG_FALSE;
        }
        if (!lsnd_ring_advance_prod(lsnd)) {
            cm_spin_unlock(&lsnd->lock);
            return OG_FALSE;
        }
        slot = lsnd_prod_slot(lsnd);
        if (pkg_size > REMAIN_BUFSZ(slot)) {
            cm_spin_unlock(&lsnd->lock);
            return OG_FALSE;
        }
    }

    /* Wake log_sender when it may be cond-waiting (same condition as the legacy path). */
    if (lsnd->session->kernel->attr.lsnd_wait_time != 0) {
        cm_release_cond_signal(&lsnd->cond);
    }

    offset = slot->write_pos;
    (void)lsnd_fill_batch_msg(lsnd, slot->read_buf.aligned_buf, (uint32)slot->read_buf.buf_size,
                              offset, batch, file, point);

    OG_LOG_DEBUG_INF("[Log Sender] copy batch to slot %u write pos %u with size %u on log file[%u] at log point "
                     "[%u-%u/%u/%llu] with peer flush point [%u-%u/%u/%llu] size %u "
                     "head [%llu/%llu/%llu] tail [%llu/%llu]",
                     lsnd->send_prod, slot->write_pos, pkg_size, file->ctrl->file_id, point->rst_id,
                     point->asn, point->block_id, (uint64)point->lfn, lsnd->peer_flush_point.rst_id,
                     lsnd->peer_flush_point.asn, lsnd->peer_flush_point.block_id,
                     (uint64)lsnd->peer_flush_point.lfn, batch->size, batch->head.magic_num,
                     (uint64)batch->head.point.lfn, batch->raft_index,
                     tail->magic_num, (uint64)tail->point.lfn);

    lsnd->last_read_asn = file->head.asn;
    lsnd->last_read_file_id = file->ctrl->file_id;
    slot->write_pos += pkg_size;
    cm_spin_unlock(&lsnd->lock);
    lsnd->flush_completed = OG_TRUE;

    return OG_TRUE;
}

static void lsnd_set_async_flush_exit(lsnd_context_t *ogx, const uint16 *lsnd_index, uint16 need_flush_num)
{
    for (uint16 i = 0; i < need_flush_num; i++) {
        uint16 idx = lsnd_index[i];
        lsnd_t *lsnd = ogx->lsnd[idx];

        if (lsnd_need_flush(lsnd)) {
            lsnd_set_tmp_async(lsnd, DEGRADE_SESSION_KILL);
        }
    }
}

static void lsnd_try_set_tmp_async(knl_session_t *session, log_batch_t *batch, log_point_t *point, log_file_t *file,
    const uint16 *lsnd_index, uint16 need_flush_num)
{
    knl_attr_t *attr = &session->kernel->attr;
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    uint32 begin_time = attr->timer->systime;
    bool32 is_timeout = OG_FALSE;

    for (;;) {
        uint16 copy_cnt = 0;
        if (lsnd_flush_need_exit(session)) {
            lsnd_set_async_flush_exit(ogx, lsnd_index, need_flush_num);
            return;
        }

        for (uint16 i = 0; i < need_flush_num; i++) {
            uint16 idx = lsnd_index[i];
            lsnd_t *lsnd = ogx->lsnd[idx];

            if (!lsnd_need_flush(lsnd)) {
                copy_cnt++;
                continue;
            }

            lsnd_try_clear_tmp_async(lsnd, point);
            if (lsnd->tmp_async) {
                copy_cnt++;
                continue;
            }

            if (lsnd->flush_completed || lsnd_copy_batch(lsnd, batch, file, point)) {
                copy_cnt++;
                continue;
            }

            if (attr->timer->systime - begin_time >= lsnd->timeout * REPL_WAIT_MULTI) {
                is_timeout = OG_TRUE;
                lsnd_set_tmp_async(lsnd, DEGRADE_FLUSH_LOG);
            }
        }

        if (copy_cnt >= need_flush_num || is_timeout) {
            return;
        }

        cm_sleep(1);
    }
}

static inline bool32 lsnd_flush_need_exit(knl_session_t *session)
{
    if (session->killed) {
        OG_LOG_RUN_WAR("session killed");
        return OG_TRUE;
    }

    if (session->kernel->ckpt_ctx.thread.closed) {
        OG_LOG_RUN_WAR("ckpt thread will exit");
        return OG_TRUE;
    }

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        uint32 cluster_count = SYS_NUMA_GROUP_COUNT;
        for (int i = 0; i < cluster_count; i++) {
            if (session->kernel->para_log_ctx[i]->thread.closed) {
                OG_LOG_RUN_WAR("log thread will exit");
                return OG_TRUE;
            }
        }
    } else {
        if (session->kernel->redo_ctx.thread.closed) {
            OG_LOG_RUN_WAR("log thread will exit");
            return OG_TRUE;
        }
    }

    if (session->kernel->stats_ctx.thread.closed) {
        OG_LOG_RUN_WAR("stats thread will exit");
        return OG_TRUE;
    }

    return OG_FALSE;
}

/*
 * There is no need to wait for system reserved session when instance
 * is building or state switching.
 */
static inline bool32 lsnd_sys_session_no_wait(knl_session_t *session)
{
    return (bool32)(IS_SYS_SESSION(session) &&
        (session->kernel->switch_ctrl.request != SWITCH_REQ_NONE ||
        session->kernel->backup_ctx.bak.is_building));
}

bool32 lsnd_para_wait_should_exit(knl_session_t *session)
{
    return lsnd_flush_need_exit(session) || lsnd_sys_session_no_wait(session);
}

static inline uint16 lsnd_wait_count(knl_session_t *session)
{
    database_t *db = &session->kernel->db;
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;

    if (MODE_MAX_PROTECTION(db)) {
        return (ogx->affirm_standy_num > 0 ? ogx->affirm_standy_num : 1);
    } else {
        return (ogx->est_affirm_standy_num > 0 ? ogx->est_affirm_standy_num : 1);
    }
}

// protection mode
static void lsnd_wait_without_quorum(knl_session_t *session, uint64 curr_lfn, uint64 *quorum_lfn)
{
    database_t *db = &session->kernel->db;
    knl_attr_t *attr = &session->kernel->attr;
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    uint32 begin_time = attr->timer->systime;
    uint16 affirm_cnt;

    for (;;) {
        if (lsnd_flush_need_exit(session) || SECUREC_UNLIKELY(lsnd_sys_session_no_wait(session))) {
            return;
        }

        if (LSND_NO_NEED_WAIT_SYNC(db, ogx)) {
            if (quorum_lfn != NULL) {
                *quorum_lfn = OG_INVALID_INT64;
            }
            return;
        }

        affirm_cnt = 0;

        for (uint32 i = 0; i < ogx->standby_num; i++) {
            lsnd_t *lsnd = ogx->lsnd[i];

            if (lsnd == NULL || lsnd->is_disable || STANDBY_NO_NEED_WAIT(db, ogx, lsnd)) {
                continue;
            }

            if (curr_lfn <= lsnd->peer_flush_point.lfn) {
                affirm_cnt++;
                continue;
            }

            uint32 end_time = attr->timer->systime;
            if (MODE_MAX_AVAILABILITY(db) &&
                (end_time - begin_time >= lsnd->timeout * REPL_WAIT_MULTI &&
                    lsnd->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC)) {
                lsnd_set_tmp_async(lsnd, DEGRADE_WAIT_RESP);
            }
        }
        
        if (affirm_cnt >= lsnd_wait_count(session)) {
            if (quorum_lfn != NULL) {
                *quorum_lfn = curr_lfn;
            }
            return;
        }
        cm_timedwait_eventfd(&ogx->eventfd, 1);
    }
}

static void lsnd_wait_with_quorum(knl_session_t *session, uint64 curr_lfn, uint64 *quorum_lfn)
{
    database_t *db = &session->kernel->db;
    knl_attr_t *attr = &session->kernel->attr;
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    uint32 sync_needed = attr->quorum_any;
    uint32 begin_time = attr->timer->systime;
    uint32 flushed;
    uint32 tmp_async_cnt;

    for (;;) {
        if (lsnd_flush_need_exit(session) || SECUREC_UNLIKELY(lsnd_sys_session_no_wait(session))) {
            return;
        }

        if (LSND_NO_NEED_WAIT_ALL(db, ogx)) {
            if (quorum_lfn != NULL) {
                *quorum_lfn = OG_INVALID_INT64;
            }
            return;
        }

        flushed = 0;
        tmp_async_cnt = 0;

        for (uint32 i = 0; i < ogx->standby_num; i++) {
            lsnd_t *lsnd = ogx->lsnd[i];

            if (lsnd == NULL || lsnd->is_disable || lsnd->status < LSND_LOG_SHIFTING) {
                // if standby is not enabled or not normal, just continue
                continue;
            }

            if (curr_lfn <= lsnd->peer_flush_point.lfn) {
                flushed++;
                continue;
            }

            uint32 end_time = attr->timer->systime;
            if (MODE_MAX_AVAILABILITY(db) &&
                (end_time - begin_time >= lsnd->timeout * REPL_WAIT_MULTI &&
                    lsnd->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC)) {
                lsnd_set_tmp_async(lsnd, DEGRADE_WAIT_RESP);
            }

            if (LSND_IS_TMP_ASYNC(lsnd)) {
                tmp_async_cnt++;
            }
        }

        if (MODE_MAX_AVAILABILITY(db)) {
            sync_needed = MIN(ogx->est_standby_num - tmp_async_cnt, attr->quorum_any);
        }

        if (flushed >= sync_needed) {
            if (quorum_lfn != NULL) {
                *quorum_lfn = curr_lfn;
            }
            return;
        }
        cm_timedwait_eventfd(&ogx->eventfd, 1);
    }
}

void lsnd_wait(knl_session_t *session, uint64 curr_lfn, uint64 *quorum_lfn)
{
    if (session->kernel->attr.quorum_any > 0) {
        lsnd_wait_with_quorum(session, curr_lfn, quorum_lfn);
    } else {
        lsnd_wait_without_quorum(session, curr_lfn, quorum_lfn);
    }
}

void lsnd_flush_log(knl_session_t *session, log_context_t *redo_ctx, log_file_t *file, log_batch_t *batch)
{
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    log_point_t *point = &batch->head.point;
    uint16 need_flush_num = 0;

    OG_LOG_DEBUG_INF("[Log Sender] Try to flush batch %llu(%llu) in log %u asn %u offset %u",
                     (uint64)point->lfn, (uint64)batch->head.point.lfn,
                     file->ctrl->file_id, point->asn, point->block_id);

    cm_latch_s(&ogx->latch, SESSION_ID_LSND, OG_FALSE, NULL);

    uint16 lsnd_index[OG_MAX_PHYSICAL_STANDBY];

    for (uint16 i = 0; i < ogx->standby_num; i++) {
        if (ogx->lsnd[i] == NULL || ogx->lsnd[i]->is_disable || ogx->lsnd[i]->status < LSND_STATUS_QUERYING) {
            continue;
        }
        ogx->lsnd[i]->flush_completed = OG_FALSE;
    }

    for (uint16 i = 0; i < ogx->standby_num; i++) {
        lsnd_t *lsnd = ogx->lsnd[i];

        if (lsnd == NULL || lsnd->is_disable || !lsnd_need_flush(lsnd)) {
            continue;
        }

        lsnd_try_clear_tmp_async(lsnd, point);
        if (lsnd->tmp_async) {
            lsnd->flush_completed = OG_TRUE;
            continue;
        }

        if (lsnd_copy_batch(lsnd, batch, file, point)) {
            continue;
        }

        /* Ring full: keep the legacy wait/degrade behavior. */
        lsnd_index[need_flush_num++] = i;
    }

    if (need_flush_num == 0) {
        cm_unlatch(&ogx->latch, NULL);
        return;
    }

    lsnd_try_set_tmp_async(session, batch, point, file, lsnd_index, need_flush_num);

    cm_unlatch(&ogx->latch, NULL);
}

status_t lsnd_open_specified_logfile(knl_session_t *session, uint32 slot)
{
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);
    log_file_t *logfile = &logfile_set->items[slot];
    lsnd_t *lsnd = NULL;

    cm_latch_s(&ogx->latch, session->id, OG_FALSE, NULL);

    for (uint16 i = 0; i < ogx->standby_num; i++) {
        lsnd = ogx->lsnd[i];
        if (lsnd == NULL || lsnd->is_disable || lsnd->para_group != NULL) {
            continue;
        }

        /* closed in lsnd_close_specified_logfile */
        if (cm_open_device(logfile->ctrl->name, logfile->ctrl->type, knl_redo_io_flag(session),
                           &lsnd->log_handle[slot]) != OG_SUCCESS) {
            cm_unlatch(&ogx->latch, NULL);
            OG_LOG_RUN_ERR("[Log Sender] failed to open %s", logfile->ctrl->name);
            return OG_ERROR;
        }
    }

    cm_unlatch(&ogx->latch, NULL);
    return OG_SUCCESS;
}

void lsnd_close_specified_logfile(knl_session_t *session, uint32 slot)
{
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);
    log_file_t *logfile = &logfile_set->items[slot];
    lsnd_t *lsnd = NULL;

    cm_latch_s(&ogx->latch, session->id, OG_FALSE, NULL);

    for (uint16 i = 0; i < ogx->standby_num; i++) {
        lsnd = ogx->lsnd[i];
        if (lsnd == NULL || lsnd->is_disable || lsnd->status < LSND_STATUS_QUERYING) {
            continue;
        }

        cm_close_device(logfile->ctrl->type, &lsnd->log_handle[slot]);
    }

    cm_unlatch(&ogx->latch, NULL);
}

void lsnd_get_min_contflush_point(lsnd_context_t *ogx, log_point_t *cont_point)
{
    lsnd_t *lsnd = NULL;

    cm_latch_s(&ogx->latch, SESSION_ID_ARCH, OG_FALSE, NULL);

    for (uint32 i = 0; i < ogx->standby_num; i++) {
        lsnd = ogx->lsnd[i];

        if (lsnd == NULL || lsnd->is_disable || lsnd->para_group != NULL) {
            continue;
        }

        log_point_t peer_contflush_point;
        if (lsnd_cluster_route_enabled(lsnd->session)) {
            cm_spin_lock(&lsnd->lock, NULL);
            peer_contflush_point = lsnd->peer_contflush_point;
            cm_spin_unlock(&lsnd->lock);
        } else {
            peer_contflush_point = lsnd->peer_contflush_point;
        }

        if (peer_contflush_point.rst_id < cont_point->rst_id ||
            peer_contflush_point.asn < cont_point->asn) {
            cont_point->rst_id = peer_contflush_point.rst_id;
            cont_point->asn = peer_contflush_point.asn;
        }
    }

    cm_unlatch(&ogx->latch, NULL);
}

/* get standby max log flush point */
void lsnd_get_max_flush_point(knl_session_t *session, log_point_t *max_flush_point, bool32 need_lock)
{
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    lsnd_t *lsnd = NULL;
    log_point_t peer_flush_point;

    if (need_lock) {
        cm_latch_s(&ogx->latch, session->id, OG_FALSE, NULL);
    }
    for (uint32 i = 0; i < ogx->standby_num; i++) {
        lsnd = ogx->lsnd[i];
        if (lsnd == NULL || lsnd->is_disable || lsnd->para_group != NULL) {
            continue;
        }
        peer_flush_point = lsnd->peer_flush_point;

        if (log_cmp_point(max_flush_point, &peer_flush_point) < 0) {
            *max_flush_point = peer_flush_point;
        }
    }
    if (need_lock) {
        cm_unlatch(&ogx->latch, NULL);
    }
}

static char *lsnd_get_role_valid(arch_attr_t *arch_attr)
{
    switch (arch_attr->role_valid) {
        case VALID_FOR_PRIMARY_ROLE:
            return "PRIMARY_ROLE";
        case VALID_FOR_STANDBY_ROLE:
            return "STANDBY_ROLE";
        case VALID_FOR_ALL_ROLES:
            return "ALL_ROLES";
        default:
            return "NULL";
    }
}

static char *lsnd_get_net_mode(arch_attr_t *arch_attr)
{
    switch (arch_attr->net_mode) {
        case LOG_NET_TRANS_MODE_SYNC:
            return "SYNC";
        case LOG_NET_TRANS_MODE_ASYNC:
            return "ASYNC";
        default:
            return "NULL";
    }
}
static void lsnd_set_lag_info(lsnd_t *lsnd, sync_info_t *sync_info, uint64 curr_lfn)
{
    timeval_t peer_current_time;
    timeval_t peer_flush_time;
    timeval_t local_time;
    uint64 quorum_lfn = (uint64)cm_atomic_get((atomic_t *)&lsnd->session->kernel->redo_ctx.quorum_lfn);

    knl_scn_to_timeval(lsnd->session, lsnd->peer_flush_scn, &peer_flush_time);
    knl_scn_to_timeval(lsnd->session, lsnd->peer_current_scn, &peer_current_time);
    knl_scn_to_timeval(lsnd->session, DB_CURR_SCN(lsnd->session), &local_time);

    /* Before the primary sending log to the standby, lsnd->peer_flush_scn = 0 */
    if (lsnd->peer_flush_scn == 0) {
        sync_info->flush_lag = INVALID_FLUSH_LAG;
    } else if (cm_timeval2date(local_time) < cm_timeval2date(peer_flush_time) ||
        (quorum_lfn != OG_INVALID_INT64 && quorum_lfn <= lsnd->peer_flush_point.lfn) ||
        (quorum_lfn == OG_INVALID_INT64 && curr_lfn == lsnd->peer_flush_point.lfn)) {
        sync_info->flush_lag = 0;   /* There is no lag in primary/standby log flush. */
    } else {
        sync_info->flush_lag = (uint64)(cm_timeval2date(local_time) - cm_timeval2date(peer_flush_time)) /
            MICROSECS_PER_MILLISEC;
    }

    if (curr_lfn == lsnd->peer_rcy_point.lfn) {
        sync_info->replay_lag = 0;
    } else if (cm_timeval2date(local_time) < cm_timeval2date(peer_current_time)) {
        sync_info->replay_lag = 0;
        OG_LOG_RUN_INF("[Log Sender] Primary scn is smaller than standby, peer_flush_scn: %llu, "
            "peer_current_scn: %llu, local_scn: %llu, peer_flush_lfn: %llu, peer_rcy_lfn: %llu, "
            "local_curr_lfn: %llu, local_quorum_lfn: %llu",
            lsnd->peer_flush_scn, lsnd->peer_current_scn, DB_CURR_SCN(lsnd->session),
            (uint64)lsnd->peer_flush_point.lfn, (uint64)lsnd->peer_rcy_point.lfn, curr_lfn, quorum_lfn);
    } else {
        sync_info->replay_lag = (uint64)(cm_timeval2date(local_time) - cm_timeval2date(peer_current_time)) /
            MICROSECS_PER_MILLISEC;
    }
}

static char* lsnd_set_build_stage(bak_stage_t *stage)
{
    uint32 build_stage = bak_get_build_stage(stage);
    switch (build_stage) {
        case BUILD_START:
            return "BUILD START";
        case BUILD_PARAM_STAGE:
            return "BUILD PARAMETER";
        case BUILD_CTRL_STAGE:
            return "BUILD CTRL FILE";
        case BUILD_DATA_STAGE:
            return "BUILD DATA FILES";
        case BUILD_LOG_STAGE:
            return "BUILD LOG FILES";
        case BUILD_HEAD_STAGE:
            return "BUILD SUMMARY";
        case BUILD_SYNC_FINISHED:
            return "BUILD SYNC END";
        default:
            return "INVALID";
    }
}

static void lsnd_set_build_info(knl_session_t *session, sync_info_t *sync_info, bool32 peer_building)
{
    bak_context_t *backup_ctx = &session->kernel->backup_ctx;
    bak_t *bak = &backup_ctx->bak;
    bak_progress_t *ctrl = &bak->progress;
    errno_t err;

    if (!peer_building || !PRIMARY_IS_BUILDING(backup_ctx) ||
        strncmp(bak->peer_host, sync_info->peer_host, OG_HOST_NAME_BUFFER_SIZE) != 0) {
        return;
    }

    if (bak->record.is_repair) {
        err = strcpy_sp(sync_info->build_type, OG_DYNVIEW_NORMAL_LEN, "REPAIR BUILD");
        knl_securec_check(err);
        return;
    } else if (bak->record.is_increment) {
        err = strcpy_sp(sync_info->build_type, OG_DYNVIEW_NORMAL_LEN, "INCREMENTAL BUILD");
        knl_securec_check(err);
        return;
    } else {
        err = strcpy_sp(sync_info->build_type, OG_DYNVIEW_NORMAL_LEN, "FULL BUILD");
        knl_securec_check(err);
    }

    err = strcpy_sp(sync_info->build_stage, OG_DYNVIEW_NORMAL_LEN, lsnd_set_build_stage(&ctrl->stage));
    knl_securec_check(err);
    sync_info->build_total_stage_size = ctrl->data_size / SIZE_K(1);
    sync_info->build_synced_stage_size = ctrl->processed_size / SIZE_K(1);

    if (ctrl->processed_size > 0) {
        double complete_rate = ctrl->processed_size * 1.0 / ctrl->data_size;
        if (complete_rate >= 1) {
            complete_rate = 1;
        }
        sync_info->build_progress = ctrl->base_rate + (uint32)(int32)(ctrl->weight * complete_rate);
    } else {
        sync_info->build_progress = ctrl->base_rate;
    }

    if ((uint64)cm_now() >= bak->record.start_time) {
        sync_info->build_time = ((uint64)cm_now() - bak->record.start_time) / MICROSECS_PER_MILLISEC;
    }
}

static void lsnd_set_sync_info(knl_session_t *session, lsnd_t *lsnd, sync_info_t *sync_info, uint64 lfn, uint64 lsn)
{
    errno_t err;
    bool32 is_building = OG_FALSE;

    sync_info->local_lfn = lfn;
    sync_info->local_lsn = lsn;
    if (sync_info->parallel.enabled) {
        /* No scalar physical point represents the parallel lane vector. */
        sync_info->local_lfn = 0;
        sync_info->flush_lag = -1;
        sync_info->replay_lag = OG_INVALID_ID64;
    }

    if (lsnd == NULL || lsnd->is_disable) {
        err = strcpy_sp(sync_info->status, sizeof(sync_info->status), "NOT RUNNING");
        knl_securec_check(err);
    } else if (para_log_dual_cluster_enabled(session) && lsnd->para_group != NULL) {
        (void)para_repl_sender_summary(lsnd, &sync_info->parallel);
        int64 flush_lag, replay_lag;
        para_repl_sender_lag(lsnd, &flush_lag, &replay_lag);
        sync_info->flush_lag = flush_lag;
        sync_info->replay_lag = (uint64)replay_lag;
        err = strcpy_sp(sync_info->status, sizeof(sync_info->status), para_repl_summary_status(&sync_info->parallel));
        knl_securec_check(err);
        cm_spin_lock(&lsnd->lock, NULL);
        knl_securec_check(strcpy_sp(sync_info->peer_host, sizeof(sync_info->peer_host), lsnd->dest_info.peer_host));
        knl_securec_check(strcpy_sp(sync_info->local_host, sizeof(sync_info->local_host), lsnd->dest_info.local_host));
        sync_info->peer_port = lsnd->dest_info.peer_port;
        cm_spin_unlock(&lsnd->lock);
    } else if (lsnd->status == LSND_DISCONNECTED) {
        err = strcpy_sp(sync_info->status, sizeof(sync_info->status), "DISCONNECTED");
        knl_securec_check(err);
    } else if (lsnd->status == LSND_STATUS_QUERYING) {
        is_building = lsnd->peer_is_building;
        err = strcpy_sp(sync_info->status, sizeof(sync_info->status), "CONNECTED");
        knl_securec_check(err);
    } else {
        err = strcpy_sp(sync_info->status, sizeof(sync_info->status), "SHIFTING");
        knl_securec_check(err);

        sync_info->peer_lfn = lsnd->peer_rcy_point.lfn;
        sync_info->peer_lsn = lsnd->peer_replay_lsn;

        err = snprintf_s(sync_info->local_point, sizeof(sync_info->local_point), sizeof(sync_info->local_point) - 1,
            "%llu-%u/%u", lsnd->send_point.rst_id, lsnd->send_point.asn, lsnd->send_point.block_id);
        knl_securec_check_ss(err);

        err = snprintf_s(sync_info->peer_point, sizeof(sync_info->peer_point), sizeof(sync_info->peer_point) - 1,
            "%llu-%u/%u", lsnd->peer_flush_point.rst_id, lsnd->peer_flush_point.asn, lsnd->peer_flush_point.block_id);
        knl_securec_check_ss(err);

        err = snprintf_s(sync_info->peer_cont_point, sizeof(sync_info->peer_cont_point),
            sizeof(sync_info->peer_cont_point) - 1, "%llu-%u", lsnd->peer_contflush_point.rst_id,
            lsnd->peer_contflush_point.asn);
        knl_securec_check_ss(err);

        lsnd_set_lag_info(lsnd, sync_info, lfn);
    }

    /* BUILD uses its own connection, including while the redo destination is deferred. */
    if (sync_info->parallel.enabled) {
        bak_t *bak = &session->kernel->backup_ctx.bak;
        is_building = bak->is_building && !bak->restore && bak->peer_host[0] != '\0' &&
            strncmp(bak->peer_host, sync_info->peer_host, OG_HOST_NAME_BUFFER_SIZE) == 0;
    }
    err = strncpy_s(sync_info->peer_building, sizeof(sync_info->peer_building), is_building ? "TRUE" : "FALSE",
                    OG_MAX_BOOL_STRLEN);
    knl_securec_check(err);
    lsnd_set_build_info(session, sync_info, is_building);
}

static lsnd_t *lsnd_get_match_thread(lsnd_context_t *ogx, arch_attr_t *arch_attr)
{
    lsnd_t *lsnd = NULL;

    for (uint32 i = 0; i < OG_MAX_PHYSICAL_STANDBY; i++) {
        lsnd = ogx->lsnd[i];

        if (lsnd == NULL || lsnd->is_disable) {
            continue;
        }

        if (para_log_dual_cluster_enabled(lsnd->session) && lsnd->para_group != NULL) {
            if (&lsnd->session->kernel->attr.arch_attr[lsnd->dest_info.attr_idx] == arch_attr) {
                return lsnd;
            }
            lsnd = NULL;
            continue;
        }
        if (strcmp(arch_attr->service.host, lsnd->dest_info.peer_host) == 0 &&
            arch_attr->service.port == lsnd->dest_info.peer_port &&
            (arch_attr->enable || (lsnd_cluster_route_enabled(lsnd->session) &&
            lsnd->active_dest_idx != lsnd->dest_info.attr_idx))) {
            return lsnd;
        }
    }

    return lsnd;
}

void lsnd_get_sync_info(knl_session_t *session, ha_sync_info_t *ha_sync_info)
{
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    log_context_t *redo_ctx = &session->kernel->redo_ctx;
    knl_attr_t *attr = &session->kernel->attr;
    sync_info_t *sync_info = NULL;
    arch_attr_t *arch_attr = NULL;
    lsnd_t *lsnd = NULL;
    size_t host_len;
    char *role_valid = NULL;
    char *net_mode = NULL;
    errno_t err;

    err = memset_sp(ha_sync_info, sizeof(ha_sync_info_t), 0, sizeof(ha_sync_info_t));
    knl_securec_check(err);

    bool32 parallel = para_log_dual_cluster_enabled(session);
    if (parallel) cm_latch_s(&ogx->latch, session->id, OG_FALSE, NULL);
    for (uint32 i = 1; i < OG_MAX_ARCH_DEST; i++) {
        arch_attr = &attr->arch_attr[i];

        if (arch_attr->dest_mode != LOG_ARCH_DEST_SERVICE || !arch_attr->used) {
            continue;
        }

        if (arch_dest_state_match_role(session, arch_attr)) {
            sync_info = &ha_sync_info->sync_info[ha_sync_info->count++];

            host_len = strlen(arch_attr->local_host);
            err = strncpy_s(sync_info->local_host, sizeof(sync_info->local_host), arch_attr->local_host, host_len);
            knl_securec_check(err);

            role_valid = lsnd_get_role_valid(arch_attr);
            err = strcpy_sp(sync_info->role_valid, sizeof(sync_info->role_valid), role_valid);
            knl_securec_check(err);

            net_mode = lsnd_get_net_mode(arch_attr);
            err = strcpy_sp(sync_info->net_mode, sizeof(sync_info->net_mode), net_mode);
            knl_securec_check(err);

            host_len = strlen(arch_attr->service.host);
            err = strncpy_s(sync_info->peer_host, sizeof(sync_info->peer_host), arch_attr->service.host, host_len);
            knl_securec_check(err);

            sync_info->peer_port = arch_attr->service.port;

            if (parallel) {
                sync_info->parallel.enabled = sync_info->parallel.sending = OG_TRUE;
                sync_info->parallel.source = session->kernel->id;
                sync_info->parallel.destination = sync_info->parallel.active_destination = i;
                sync_info->parallel.peer_node = OG_INVALID_ID32;
                sync_info->parallel.lanes = session->kernel->db.ctrl.core.para_log_groups;
                sync_info->parallel.channels = para_log_dual_cluster_channel_count(session, sync_info->parallel.lanes);
            }
            lsnd = lsnd_get_match_thread(ogx, arch_attr);
            lsnd_set_sync_info(session, lsnd, sync_info, redo_ctx->lfn, (uint64)session->kernel->lsn);
        }
    }
    if (parallel) cm_unlatch(&ogx->latch, NULL);
}

void lsnd_reset_state(knl_session_t *session)
{
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;

    cm_latch_x(&ogx->latch, session->id, NULL);

    for (uint16 i = 0; i < ogx->standby_num; i++) {
        if (ogx->lsnd[i] == NULL || ogx->lsnd[i]->is_disable || ogx->lsnd[i]->state == REP_STATE_NORMAL) {
            continue;
        }

        ogx->lsnd[i]->state = REP_STATE_NORMAL;
    }

    cm_unlatch(&ogx->latch, NULL);
}

status_t lsnd_reject_cluster_switch(knl_session_t *session, uint64 request_id)
{
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    lsnd_t *target = NULL;

    cm_latch_x(&ogx->latch, session->id, NULL);
    for (uint16 i = 0; i < ogx->standby_num; i++) {
        lsnd_t *lsnd = ogx->lsnd[i];
        if (lsnd == NULL || !lsnd->cluster_switch || lsnd->cluster_switch_id != request_id ||
            lsnd->state == REP_STATE_NORMAL) {
            continue;
        }
        lsnd->state = REP_STATE_REJECTED;
        target = lsnd;
        break;
    }
    cm_unlatch(&ogx->latch, NULL);
    if (target == NULL) {
        return OG_ERROR;
    }

    /* The sender thread is the only writer of the replication socket. Wait
     * for it to deliver the rejection before the coordinator state is reset,
     * because the response carries the current epoch and demoted bitmap. */
    for (;;) {
        if (!__atomic_load_n(&target->cluster_switch, __ATOMIC_ACQUIRE)) {
            return OG_SUCCESS;
        }
        if (target->status < LSND_STATUS_QUERYING) {
            return OG_ERROR;
        }
        cm_sleep(10);
    }
}

void lsnd_trigger_task_response(knl_session_t *session, uint32 lsnd_id, bool32 failed)
{
    lsnd_context_t *ogx = &session->kernel->lsnd_ctx;
    lsnd_bak_task_t *bak_task = &ogx->lsnd[lsnd_id]->bak_task;
    rep_bak_task_t *task = &bak_task->task;

    if (task->status != BAK_TASK_WAIT_PROCESS) {
        return;
    }

    cm_spin_lock(&bak_task->lock, NULL);
    if (task->status == BAK_TASK_WAIT_PROCESS) {
        task->failed = failed;
        task->status = BAK_TASK_WAIT_RESPONSE;
    }
    cm_spin_unlock(&bak_task->lock);
}

static uint32 lsnd_standby_config_num(knl_session_t *session)
{
    uint32 standby_num = 0;
    knl_attr_t *attr = &session->kernel->attr;
    arch_attr_t *arch_attr = NULL;

    for (uint32 i = 1; i < OG_MAX_PHYSICAL_STANDBY; i++) {
        arch_attr = &attr->arch_attr[i];
        if (arch_attr->dest_mode != LOG_ARCH_DEST_SERVICE || !arch_attr->enable) {
            continue;
        }

        if (arch_attr->role_valid == VALID_FOR_STANDBY_ROLE) {
            continue;
        }
        standby_num++;
    }
    return standby_num;
}

status_t lsnd_check_protection_standby_num(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    bool32 has_sync = OG_FALSE;
    uint32 quorum_any;
    uint32 standby_num;
    lsnd_context_t *ogx = &kernel->lsnd_ctx;

    cm_latch_x(&ogx->latch, session->id, NULL);

    quorum_any = kernel->attr.quorum_any;
    if (para_log_dual_cluster_enabled(session)) {
        uint32 affirm;
        standby_num = para_repl_protection_destinations(session, quorum_any, &affirm);
        cm_unlatch(&ogx->latch, NULL);
        if (quorum_any > standby_num) {
            OG_THROW_ERROR(ERR_STANDBY_LESS_QUORUM, standby_num, quorum_any);
            return OG_ERROR;
        }
        if (standby_num == 0) {
            OG_THROW_ERROR(ERR_NO_SYNC_STANDBY);
            return OG_ERROR;
        }
        return OG_SUCCESS;
    }
    standby_num = lsnd_standby_config_num(session);

    for (uint32 i = 1; i <= OG_MAX_PHYSICAL_STANDBY; i++) {
        if (kernel->attr.arch_attr[i].net_mode == LOG_NET_TRANS_MODE_SYNC &&
            kernel->attr.arch_attr[i].role_valid != VALID_FOR_STANDBY_ROLE &&
            kernel->attr.arch_attr[i].enable) {
            has_sync = OG_TRUE;
            break;
        }
    }

    if (quorum_any > 0) {
        OG_LOG_RUN_INF("[Log Sender] config standby num is %d, ogx->standby_num is %d",
                       standby_num, ogx->standby_num);
        if (quorum_any > standby_num) {
            OG_THROW_ERROR(ERR_STANDBY_LESS_QUORUM, standby_num, quorum_any);
            cm_unlatch(&ogx->latch, NULL);
            return OG_ERROR;
        }

        cm_unlatch(&ogx->latch, NULL);
        return OG_SUCCESS;
    }
    if (!has_sync) {
        OG_THROW_ERROR(ERR_NO_SYNC_STANDBY);
        cm_unlatch(&ogx->latch, NULL);
        return OG_ERROR;
    }

    cm_unlatch(&ogx->latch, NULL);
    return OG_SUCCESS;
}
