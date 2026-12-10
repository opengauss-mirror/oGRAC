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
#include "dtc_gbp_recovery.h"
#include "ub_pool_lifecycle.h"
#include "knl_temp_space.h"
#include "dtc_ckpt.h"
#include "dtc_dcs.h"
#include "dtc_buffer.h"
#include "dtc_recovery.h"
#include "dtc_trace.h"
#include "knl_ckpt.h"
#include "knl_rbp.h"
#include "knl_database.h"
#include "knl_session.h"
#include "repl_log_recv.h"
#include "knl_parallel_log.h"
#include "cm_device.h"

static int32 cmp_page_id(const void *pa, const void *pb)
{
    const page_id_t *a = (const page_id_t *) pa;
    const page_id_t *b = (const page_id_t *) pb;
    int32 result;

    result = a->file > b->file ? 1 : (a->file < b->file ? -1 : 0);
    if (result != 0) {
        return result;
    }

    result = a->page > b->page ? 1 : (a->page < b->page ? -1 : 0);
    return result;
}

static int32 cmp_edp_page_info_t(const void* pa, const void* pb)
{
    const edp_page_info_t* a = (const edp_page_info_t*)pa;
    const edp_page_info_t* b = (const edp_page_info_t*)pb;

    return cmp_page_id(&a->page, &b->page);
}

static inline void sanity_check_sorted_page_id_array(edp_page_info_t* pages, uint32 count)
{
#ifdef LOG_DIAG
    for (uint32 i = 0; i < count - 1; i++) {
        knl_panic(!(pages[i].page.page == 0 && pages[i].page.file == 0));
        knl_panic(pages[i].page.file != INVALID_FILE_ID);
        knl_panic(cmp_edp_page_info_t(&pages[i], &pages[i + 1]) <= 0);
    }
#endif
}

void ckpt_sort_page_id_array(edp_page_info_t *pages, uint32 count)
{
    if (count <= 1) {
        return;
    }

    qsort(pages, count, sizeof(edp_page_info_t), cmp_edp_page_info_t);
    sanity_check_sorted_page_id_array(pages, count);
}

uint32 ckpt_merge_to_array(edp_page_info_t* src_pages, uint32 start, uint32 src_count, edp_page_info_t *dst_pages,
    uint32 * dst_count, uint32 dst_capacity)
{
    uint32 i = start;
    uint32 j = 0;
    uint32 tmp_dst_count = *dst_count;
    errno_t ret;
    int32 result;
    uint32 is_same = 0;

    ckpt_sort_page_id_array(dst_pages, tmp_dst_count);
    while (i - start < src_count && j < tmp_dst_count && tmp_dst_count < dst_capacity) {
        if ((src_pages[i].page.page == 0 && src_pages[i].page.file == 0) || src_pages[i].page.file >= INVALID_FILE_ID) {
            OG_LOG_RUN_ERR("[%u-%u][dcs] dcs clean edp pageid is invalid", src_pages[i].page.page,
                src_pages[i].page.file);
            return (start + src_count);
        }
        result = cmp_edp_page_info_t(&src_pages[i], &dst_pages[j]);
        if (result == 0) {
            i++;
            j++;
            is_same++;
        } else if (result < 0) {
            ret = memmove_s((char*)dst_pages + (j + 1) * sizeof(edp_page_info_t), (tmp_dst_count - j) *
                sizeof(edp_page_info_t),
                (char*)dst_pages + j * sizeof(edp_page_info_t), (tmp_dst_count - j) * sizeof(edp_page_info_t));
            knl_securec_check(ret);
            dst_pages[j] = src_pages[i];
            tmp_dst_count++;
            i++;
            j++;
        } else {
            j++;
        }
    }
    if (i - start >= src_count || j >= dst_capacity - 1 || tmp_dst_count >= dst_capacity) {
        OG_LOG_DEBUG_INF("[CKPT] merge src array(%d) to dst array(%d), found duplicated (%d), new dst size(%d)", src_count, *dst_count, is_same, tmp_dst_count);
        *dst_count = tmp_dst_count;
        sanity_check_sorted_page_id_array(dst_pages, tmp_dst_count);
        return i;
    }

    uint32 left = MIN(dst_capacity - j, src_count - (i - start));
    left = MIN(left, dst_capacity - tmp_dst_count);
    ret = memmove_s((char*)dst_pages + j * sizeof(edp_page_info_t), left * sizeof(edp_page_info_t),
        (char*)src_pages + i * sizeof(edp_page_info_t), left * sizeof(edp_page_info_t));
    knl_securec_check(ret);
    i += left;
    tmp_dst_count += left;
    OG_LOG_DEBUG_INF("[CKPT] merge src array(%d) to dst array(%d), found duplicated (%d), new dst size(%d)", src_count, *dst_count, is_same, tmp_dst_count);
    *dst_count = tmp_dst_count;
    sanity_check_sorted_page_id_array(dst_pages, tmp_dst_count);
    return i;
}

bool32 dtc_need_empty_ckpt(knl_session_t* session)
{
    if (!DB_IS_CLUSTER(session)) {
        return OG_FALSE;
    }

    /* The ckpt queue may be cleared by clean edp msg from edp page's owner node. */
    ckpt_context_t* ckpt_ctx = &session->kernel->ckpt_ctx;
    dtc_node_ctrl_t *node_ctrl = dtc_my_ctrl(session);
    return log_cmp_point(&node_ctrl->rcy_point, &ckpt_ctx->lrp_point) < 0;
}

static status_t dtc_get_disk_page_lsn(knl_session_t *session, page_id_t page_id, uint64 *disk_lsn)
{
    char *alloc_buffer = (char *)cm_push(session->stack, (uint32)(DEFAULT_PAGE_SIZE(session) + OG_MAX_ALIGN_SIZE_4K));
    char *buffer = (char *)cm_aligned_buf(alloc_buffer);
    page_head_t *page_head = (page_head_t *)buffer;
    if (OG_SUCCESS != spc_load_temp_page_header(session, page_id, page_head)) {
        cm_pop(session->stack);
        *disk_lsn = 0;
        return OG_ERROR;
    }

    *disk_lsn = page_head->lsn;
    cm_pop(session->stack);
    return OG_SUCCESS;
}

bool32 dtc_add_to_edp_group(knl_session_t *session, ckpt_edp_group_t *dst, uint32 count, page_id_t page, uint64 lsn)
{
    OG_LOG_DEBUG_INF("[CKPT]add edp [%u-%u], count(%u), max count(%u)", page.file, page.page, dst->count, count);
    if (dst->count >= count) {
        return OG_FALSE;
    }

    dst->pages[dst->count].page = page;
    dst->pages[dst->count].lsn = lsn;
    dst->count++;
    return OG_TRUE;
}

status_t dtc_ckpt_trigger(knl_session_t *session, msg_ckpt_trigger_point_t *point, bool32 wait,
                          ckpt_mode_t trigger, uint32 target_id, bool32 update, bool32 force_switch)
{
    knl_instance_t *kernel = session->kernel;
    bak_context_t *ogx = &kernel->backup_ctx;
    bak_t *bak = &ogx->bak;
    mes_message_head_t head;
    mes_message_t  msg;

    mes_init_send_head(&head, MES_CMD_CKPT_TRIGGER, sizeof(mes_message_head_t) + sizeof(msg_ckpt_trigger_t),
                       OG_INVALID_ID32, session->kernel->dtc_attr.inst_id, target_id, session->id, OG_INVALID_ID16);

    msg_ckpt_trigger_t ckpt;
    ckpt.wait = wait;
    ckpt.update = update;
    ckpt.force_switch = (BAK_IS_DBSOTR(bak) && force_switch);
    ckpt.trigger = trigger;
    ckpt.lsn = DB_CURR_LSN(session);

    if (mes_send_data2(&head, &ckpt) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BACKUP] %s failed", "send ckpt trigger mes ");
        return OG_ERROR;
    }

    if (mes_recv(session->id, &msg, OG_FALSE, OG_INVALID_ID32, MES_WAIT_MAX_TIME) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BACKUP] %s failed", "receive ckpt trigger mes ");
        return OG_ERROR;
    }

    if (SECUREC_UNLIKELY(msg.head->cmd != MES_CMD_CKPT_TRIGGER_ACK)) {
        mes_release_message_buf(msg.buffer);
        return OG_ERROR;
    }

    msg_ckpt_trigger_point_t *trigger_info = (msg_ckpt_trigger_point_t *)(msg.buffer + sizeof(mes_message_head_t));
    uint32 ret = trigger_info->result;
    if (point != NULL) {
        *point = *trigger_info;
    }
    mes_release_message_buf(msg.buffer);
    if (ret != DTC_BAK_SUCCESS) {
        OG_LOG_RUN_ERR("[BACKUP] ckpt trigger failed, instid %u, result %u", target_id, ret);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

void dtc_process_ckpt_trigger(void *sess, mes_message_t * receive_msg)
{
    mes_message_head_t head;
    if (sizeof(mes_message_head_t) + sizeof(msg_ckpt_trigger_t) != receive_msg->head->size) {
        OG_LOG_RUN_ERR("process ckpt trigger msg size is invalid, msg size %u.", receive_msg->head->size);
        mes_release_message_buf(receive_msg->buffer);
        return;
    }
    msg_ckpt_trigger_t *ckpt = (msg_ckpt_trigger_t *)(receive_msg->buffer + sizeof(mes_message_head_t));
    knl_session_t *session = (knl_session_t *)sess;
    status_t s = OG_SUCCESS;
    uint32 ret = DTC_BAK_SUCCESS;
    dtc_update_lsn(session, ckpt->lsn);
    if ((cm_dbs_is_enable_dbs() == OG_TRUE) && ckpt->force_switch) {
        SYNC_POINT_GLOBAL_START(OGRAC_BACKUP_TRIGGER_FORCH_ARCH_ABORT, NULL, 0);
        SYNC_POINT_GLOBAL_END;
        s = arch_switch_archfile_trigger(session, OG_FALSE);
        if (s != OG_SUCCESS) {
            ret = DTC_BAK_ERROR;
        }
    }
    SYNC_POINT_GLOBAL_START(OGRAC_BACKUP_TRIGGER_CKPT_ABORT, NULL, 0);
    SYNC_POINT_GLOBAL_END;
    msg_ckpt_trigger_point_t return_info;
    if (CKPT_IS_TRIGGER(ckpt->trigger) == OG_TRUE) {
        ckpt_trigger(session, ckpt->wait, ckpt->trigger);
        if (!ckpt->update) {
            SYNC_POINT_GLOBAL_START(OGRAC_BACKUP_REV_RCY_REQ_ABORT, NULL, 0);
            SYNC_POINT_GLOBAL_END;
            return_info.rcy_point = dtc_my_ctrl(session)->rcy_point;
            OG_LOG_DEBUG_INF("[BACKUP] set rcy log point: [%llu/%llu/%llu/%u]",
                             (uint64)return_info.rcy_point.rst_id, return_info.rcy_point.lsn,
                             (uint64)return_info.rcy_point.lfn, return_info.rcy_point.asn);
        } else {
            SYNC_POINT_GLOBAL_START(OGRAC_BACKUP_REV_LRP_REQ_ABORT, NULL, 0);
            SYNC_POINT_GLOBAL_END;
            return_info.rcy_point = dtc_my_ctrl(session)->rcy_point;
            return_info.lrp_point = dtc_my_ctrl(session)->lrp_point;
        }
    } else {
        ret = DTC_BAK_ERROR;
    }
    SYNC_POINT_GLOBAL_START(OGRAC_BACKUP_REV_CKPT_REQ_FAIL, (int32*)&ret, DTC_BAK_ERROR);
    return_info.result = ret;
    SYNC_POINT_GLOBAL_END;
    return_info.lsn = DB_CURR_LSN(session);
    mes_init_ack_head(receive_msg->head, &head, MES_CMD_CKPT_TRIGGER_ACK,
                      sizeof(mes_message_head_t) + sizeof(msg_ckpt_trigger_point_t), session->id);
    mes_release_message_buf(receive_msg->buffer);
    if (mes_send_data2((void*)&head, &return_info) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BACKUP] %s failed", "send ckpt trigger mes ack ");
        return;
    }
}

void dcs_process_ckpt_edp_local(knl_session_t *session, edp_page_info_t *pages, uint32 page_count, bool32 wait)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    uint32 i = 0;
    uint32 times = 0;
    ckpt_clean_edp_group_t *group = &ogx->remote_edp_group;

    if (page_count == 0) {
        return;
    }

    OG_LOG_DEBUG_INF("[CKPT] process remote request to write (%d) edp pages", page_count);

    ckpt_sort_page_id_array(pages, page_count);
    cm_spin_lock(&group->lock, NULL);
    while (i < page_count && !CKPT_CLOSED(session)) {
        i = ckpt_merge_to_array(pages, i, page_count - i, group->pages, &group->count, OG_CLEAN_EDP_GROUP_SIZE);
        if (i == page_count || OGRAC_CKPT_SESSION(session)) {
            break;
        }
        cm_spin_unlock(&group->lock);
        ckpt_trigger(session, wait, CKPT_TRIGGER_INC);
        if (times++ > CKPT_TRY_ADD_TO_GROUP_TIMES || !ogx->ckpt_enabled) {
            OG_LOG_DEBUG_WAR("[CKPT] remote edp group is full when process remote request to write (%d) edp pages"
                             "or ckpt is disabled %d", page_count, ogx->ckpt_enabled);
            return;
        }
        cm_sleep(300);
        cm_spin_lock(&group->lock, NULL);
    }
    cm_spin_unlock(&group->lock);
    ckpt_trigger(session, wait, CKPT_TRIGGER_INC);
}

status_t dcs_notify_owner_for_ckpt_l(knl_session_t *session, edp_page_info_t *pages, uint32 start, uint32 end)
{
    ckpt_edp_group_t edp_group;
    uint32 page_left;
    uint32 page_sent;
    errno_t ret;
    status_t status;

    uint8 cur_owner_id;
    cluster_view_t view;

    OG_LOG_DEBUG_INF("[CKPT][master try to notify page owner to write edp pages]: master src_id=%u, count=%d", DCS_SELF_INSTID(session), end - start);

    if (start >= end) {
        return OG_SUCCESS;
    }
    msg_ckpt_edp_request_t *msg = (msg_ckpt_edp_request_t *)cm_push(session->stack, OG_MSG_EDP_REQ_SIZE(session));
    if (msg == NULL) {
        OG_LOG_RUN_ERR("msg failed to malloc memory");
        return OG_ERROR;
    }

    for (uint32 i = 0; i < g_dtc->profile.node_count; i++) {
        rc_get_cluster_view(&view, OG_FALSE);
        if (!rc_bitmap64_exist(&view.bitmap, i)) {
            OG_LOG_RUN_INF("[CKPT] inst id (%u) is not alive, alive bitmap: %llu", i, view.bitmap);
            continue;
        }
        edp_group.count = 0;
        for (uint32 j = start; j < end; j++) {
            page_id_t page_id = pages[j].page;
            drc_res_action_e action;

            if (SECUREC_UNLIKELY(drc_get_page_owner_id(session, page_id, &cur_owner_id, &action) != OG_SUCCESS)) {
                OG_LOG_DEBUG_WAR(
                    "[CKPT][%u-%u][notify page owner for ckpt page]: master src_id=%u, get owner failed, clean edp msg may be lost, node id=%d, index=%d, start=%d, end=%d, curr owner=%d",
                    page_id.file, page_id.page, DCS_SELF_INSTID(session), i, j, start, end, cur_owner_id);
                action = DRC_RES_CLEAN_EDP_ACTION;
                cur_owner_id = i; /* broadcast to all node to clean edp from ckpt because buf res is null and local
                                     clean edp msg may be lost. */
            }

            if ((cur_owner_id == OG_INVALID_ID8) || (cur_owner_id != i)) {
                continue;
            }
            pages[j].action = action;
            edp_group.pages[edp_group.count++] = pages[j];
        }

        if (i == DCS_SELF_INSTID(session)) {
            if (edp_group.count > 0) {
                dcs_process_ckpt_edp_local(session, edp_group.pages, edp_group.count, OG_FALSE);
            }
            continue;
        }
        page_sent = 0;
        page_left = edp_group.count;

        while (page_left > 0) {
            msg->count = MIN(OG_CKPT_EDP_GROUP_SIZE(session), page_left);
            ret = memcpy_sp((char*)msg->edp_pages, msg->count * sizeof(edp_page_info_t),
                            (char*)edp_group.pages + page_sent * sizeof(edp_page_info_t), msg->count *
                                sizeof(edp_page_info_t));
            knl_securec_check(ret);

            mes_init_send_head(&msg->head, MES_CMD_CKPT_EDP_BROADCAST_TO_OWNER, OG_MSG_EDP_REQ_SEND_SIZE(msg->count),
                               OG_INVALID_ID32, DCS_SELF_INSTID(session), i, DCS_SELF_SID(session), OG_INVALID_ID16);
            status = dcs_send_data_retry((void *)msg);
            if (status != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[CKPT][notify page owner for ckpt page]: master src_id=%u, send message failed, dest node id=%d, start=%d, end=%d",
                    DCS_SELF_INSTID(session), i, start, end);
                break;
            }

            page_sent += msg->count;
            page_left -= msg->count;
        }
        OG_LOG_DEBUG_INF("[CKPT] broadcast request to write (%d) edp pages to page owner %d", edp_group.count, i);
    }
    cm_pop(session->stack);
    return OG_SUCCESS;
}

status_t dcs_master_process_ckpt_request(knl_session_t *session, edp_page_info_t *pages, uint32 count, bool32
    broadcast_to_others)
{
    uint64 success_inst;
    uint32 page_left;
    uint32 page_sent;
    uint8 master_id;
    uint32 notify_master_idx = 0;
    errno_t ret;
    status_t status;

    OG_LOG_DEBUG_INF("[CKPT] master start to process request to write (%d) edp pages", count);

    for (uint32 i = 0; i < count; i++) {
        if (drc_get_page_master_id(pages[i].page, &master_id) != OG_SUCCESS) {
            return OG_ERROR;
        }

        // move page whose master is on current node to the end of the array
        if (master_id != DCS_SELF_INSTID(session)) {
            SWAP(edp_page_info_t, pages[i], pages[notify_master_idx]);
            notify_master_idx++;
        }
    }

    status = dcs_notify_owner_for_ckpt_l(session, pages, notify_master_idx, count);
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CKPT] master process local owner ckpt failed, notify_master_idx=%d, count=%d", notify_master_idx, count);
        return OG_ERROR;
    }

    if (!broadcast_to_others || notify_master_idx == 0) {
        return OG_SUCCESS;
    }
    msg_ckpt_edp_request_t *msg = (msg_ckpt_edp_request_t *)cm_push(session->stack, OG_MSG_EDP_REQ_SIZE(session));
    if (msg == NULL) {
        OG_LOG_RUN_ERR("msg failed to malloc memory");
        return OG_ERROR;
    }

    page_left = notify_master_idx;
    page_sent = 0;

    while (page_left > 0) {
        msg->count = MIN(OG_CKPT_EDP_GROUP_SIZE(session), page_left);
        ret = memcpy_sp((char*)msg->edp_pages, msg->count * sizeof(edp_page_info_t),
                        (char*)pages + page_sent * sizeof(edp_page_info_t), msg->count * sizeof(edp_page_info_t));
        knl_securec_check(ret);

        mes_init_send_head(&msg->head, MES_CMD_CKPT_EDP_BROADCAST_TO_MASTER, OG_MSG_EDP_REQ_SEND_SIZE(msg->count),
                           OG_INVALID_ID32, g_dtc->profile.inst_id, OG_INVALID_ID8, session->id, OG_INVALID_ID16);
        mes_broadcast(session->id, MES_BROADCAST_ALL_INST, msg, &success_inst);

        page_sent += msg->count;
        page_left -= msg->count;
    }

    OG_LOG_DEBUG_INF("[CKPT] broadcast request to write (%d) edp pages to master", notify_master_idx);

    cm_pop(session->stack);
    return OG_SUCCESS;
}

status_t dcs_notify_owner_for_ckpt(knl_session_t * session, ckpt_context_t *ogx)
{
    if (!DB_IS_CLUSTER(session) || ogx->edp_group.count == 0) {
        return OG_SUCCESS;
    }

    knl_panic(ogx->edp_group.count <= OG_CKPT_GROUP_SIZE(session));
    return dcs_master_process_ckpt_request(session, ogx->edp_group.pages, ogx->edp_group.count, OG_TRUE);
}

static status_t dcs_check_ckpt_edp_broadcast_msg(mes_message_t * msg)
{
    if (sizeof(msg_ckpt_edp_request_t) > msg->head->size) {
        return OG_ERROR;
    }
    msg_ckpt_edp_request_t *request = (msg_ckpt_edp_request_t *)msg->buffer;
    if (OG_MSG_EDP_REQ_SEND_SIZE(request->count) != msg->head->size) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

void dcs_process_ckpt_edp_broadcast_to_master_req(void *sess, mes_message_t * msg)
{
    if (dcs_check_ckpt_edp_broadcast_msg(msg) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("msg is invalid, msg size %u.", msg->head->size);
        mes_release_message_buf(msg->buffer);
        return;
    }
    msg_ckpt_edp_request_t *request = (msg_ckpt_edp_request_t *)msg->buffer;
    knl_session_t *session = (knl_session_t *)sess;
    uint32 page_count = request->count;

    if (page_count > OG_CKPT_EDP_GROUP_SIZE(session)) {
        OG_LOG_RUN_ERR("[%u] edp request page count invalid,", page_count);
        mes_release_message_buf(msg->buffer);
        return;
    }

    (void)dcs_master_process_ckpt_request(session, request->edp_pages, page_count, OG_FALSE);

    OG_LOG_DEBUG_INF("[CKPT] master process request to write (%d) edp pages", page_count);
    mes_release_message_buf(msg->buffer);
}

void dcs_process_ckpt_edp_broadcast_to_owner_req(void *sess, mes_message_t * msg)
{
    if (dcs_check_ckpt_edp_broadcast_msg(msg) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("msg is invalid, msg size %u.", msg->head->size);
        mes_release_message_buf(msg->buffer);
        return;
    }
    msg_ckpt_edp_request_t *request = (msg_ckpt_edp_request_t *)msg->buffer;
    knl_session_t *session = (knl_session_t *)sess;
    uint32 page_count = request->count;
    if (page_count > OG_CKPT_EDP_GROUP_SIZE(session)) {
        OG_LOG_RUN_ERR("[%u] edp request page count invalid,", page_count);
        mes_release_message_buf(msg->buffer);
        return;
    }

    OG_LOG_DEBUG_INF("[CKPT] owner process request to write (%d) edp pages", page_count);
    dcs_process_ckpt_edp_local(session, request->edp_pages, page_count, OG_FALSE);
    mes_release_message_buf(msg->buffer);
}

status_t dcs_ckpt_remote_edp_prepare(knl_session_t *session, ckpt_context_t *ogx)
{
    buf_ctrl_t *ctrl = NULL;
    uint32 i;
    page_id_t page_id;
    uint8 action;
    uint64 clean_lsn;
    uint64 gbp_ckpt_lsn = 0;
    uint64 gbp_claimed_state = 0;
    uint64 gbp_old_state = 0;
    bool32 latched;
    ckpt_gbp_prepare_result_t gbp_result = CKPT_GBP_PREPARE_FLUSHABLE;
    errno_t ret;
    uint32 count;

    ogx->remote_edp_clean_group.count = 0;
    ckpt_clean_edp_group_t *group = &ogx->remote_edp_group;
    ckpt_group_t *w_group = &ogx->group[ogx->wid];
    cm_spin_lock(&group->lock, NULL);
    if (group->count == 0) {
        cm_spin_unlock(&group->lock);
        return OG_SUCCESS;
    }

    knl_panic(group->count <= OG_CLEAN_EDP_GROUP_SIZE);
    i = 0;
    count = group->count;

    while (i < count) {
        page_id = group->pages[i].page;
        action = group->pages[i].action;
        clean_lsn = group->pages[i].lsn;

        ctrl = buf_try_latch_ckpt_page(session, page_id, &latched);
        if (ctrl == NULL) {
            /* if it's local clean shared copy from remote dirty page, it may be swapped out of memory. Notify requester
               with invalid lsn, and requester need to load from disk and check.
            */
            uint64 disk_lsn = 0;
            i++;
            (void)dtc_get_disk_page_lsn(session, page_id, &disk_lsn);
            if (!dtc_add_to_edp_group(session, &ogx->remote_edp_clean_group, OG_CKPT_GROUP_SIZE(session), page_id,
                disk_lsn)) {
                break;
            }

            continue;
        }

        if (!latched) {
            buf_dec_ref(session, ctrl);
            SWAP(edp_page_info_t, group->pages[i], group->pages[count - 1]);
            count--;
            OG_LOG_DEBUG_WAR("[CKPT][%u-%u][ckpt remote prepare]: can't latch page", page_id.file, page_id.page);
            continue;
        }

        i++;

        DTC_DCS_DEBUG_INF(
            "[CKPT][%u-%u][ckpt write page]:ctrl_dirty=%u, ctrl_remote_dirty=%u, ctrl_readonly=%u, ctrl_marked=%u, ctrl_lock_mode=%u, edp=%d",
            ctrl->page_id.file, ctrl->page_id.page, ctrl->is_dirty, ctrl->is_remote_dirty, ctrl->is_readonly,
            ctrl->is_marked, ctrl->lock_mode, ctrl->is_edp);

        if (action != DRC_RES_INVALID_ACTION && ctrl->is_edp && g_rc_ctx->status >= REFORM_RECOVER_DONE) {
            dcs_clean_local_ctrl(session, ctrl, action, clean_lsn);
        }

        if (ctrl->is_marked || ctrl->is_readonly || ctrl->is_edp || !DCS_BUF_CTRL_IS_OWNER(session, ctrl) ||
            !IS_SAME_PAGID(page_id, ctrl->page_id)) {
            buf_unlatch_page(session, ctrl);
            DTC_DCS_DEBUG_INF("[CKPT][%u-%u][ckpt remote prepare]: not edp owner page", page_id.file, page_id.page);
            continue;
        }

        if (session->kernel->attr.enable_gbp) {
            knl_begin_session_wait(session, CKPT_GBP_PREPARE_FLUSH, OG_TRUE);
            gbp_result = ckpt_gbp_prepare_flush(session, ogx, ctrl, &gbp_ckpt_lsn, &gbp_claimed_state,
                &gbp_old_state);
            knl_end_session_wait(session, CKPT_GBP_PREPARE_FLUSH);
            if (gbp_result == CKPT_GBP_PREPARE_RETRY) {
                i--;
                buf_unlatch_page(session, ctrl);
                SWAP(edp_page_info_t, group->pages[i], group->pages[count - 1]);
                count--;
                continue;
            }
            if (gbp_result == CKPT_GBP_PREPARE_SKIP) {
                /* Retired generation already dropped from local ckpt; do not flush or clean as EDP. */
                buf_unlatch_page(session, ctrl);
                i--;
                SWAP(edp_page_info_t, group->pages[i], group->pages[count - 1]);
                count--;
                continue;
            }
            if (gbp_result == CKPT_GBP_PREPARE_ERROR) {
                buf_unlatch_page(session, ctrl);
                cm_spin_unlock(&group->lock);
                return OG_ERROR;
            }
        }

        if (clean_lsn > ctrl->page->lsn && g_rc_ctx->status >= REFORM_RECOVER_DONE) {
            if (gbp_result == CKPT_GBP_PREPARE_CLAIMED) {
                /* group->lock is held: never longjmp over it.  With the recovery
                 * switch on, a pool that died after the claim has an unreachable
                 * CAS target; release the local ckpt pin and let cleanup detach
                 * the ctrl.  With the switch off this is the upstream rollback
                 * (dtc_gbp_ckpt_end is inert when the switch is off). */
                remote_page_info_t *meta = ctrl->shmem_page_meta;
                uint32 home = (meta != NULL && session->kernel->attr.enable_gbp_rc) ?
                    dtc_ub_address_node(meta) : DTC_UB_POOL_NODES;
                if (session->kernel->attr.enable_gbp_rc && meta != NULL &&
                    home < DTC_UB_POOL_NODES && dtc_ub_pool_is_down(home)) {
                    dtc_gbp_ckpt_end(meta);
                } else {
                    (void)gbp_ckpt_cas_state(meta, gbp_claimed_state, gbp_old_state);
                    dtc_gbp_ckpt_end(meta);
                }
            }
            buf_unlatch_page(session, ctrl);
            OG_LOG_RUN_ERR(
                "[CKPT][%u-%u][ckpt remote prepare]: invalid edp request, clean lsn %llu, ctrl page lsn %llu",
                page_id.file, page_id.page, clean_lsn, ctrl->page->lsn);
            continue;
        }

        /* Both ctrl->is_remote_dirty and ctrl->is_dirty may be 0. It has to flush page to disk and send ack again, in
           case: 1) previous clean edp msg is lost, and other edp ctrl resends ckpt request. Or ctrl ownership changed
           after this request. 2) this ctrl is a local clean shared copy from remote dirty ctrl owner, it's newer than
           page on disk.
        */
        knl_panic_log(clean_lsn <= ctrl->page->lsn || g_rc_ctx->status < REFORM_RECOVER_DONE, "page_id %u-%u, i %u",
            ctrl->page_id.file, ctrl->page_id.page, i);
        (void)dtc_add_to_edp_group(session, &ogx->remote_edp_clean_group, OG_CKPT_GROUP_SIZE(session), ctrl->page_id,
                                   ctrl->page->lsn);
        knl_panic_log(!ctrl->is_edp, "page_id %u-%u, i %u", ctrl->page_id.file, ctrl->page_id.page, i);
        knl_panic_log(DCS_BUF_CTRL_IS_OWNER(session, ctrl) || ctrl->gbp_sf_detached,
            "page_id %u-%u, i %u", ctrl->page_id.file, ctrl->page_id.page, i);
        knl_panic_log(CHECK_PAGE_PCN(ctrl->page), "page_id %u-%u, i %u", ctrl->page_id.file, ctrl->page_id.page, i);
        knl_panic_log(IS_SAME_PAGID(ctrl->page_id, AS_PAGID(ctrl->page->id)),
                      "ctrl's page_id and ctrl page's id are not same, panic info: page_id %u-%u type %u, "
                      "page id %u-%u type %u",
                      ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type, AS_PAGID(ctrl->page->id).file,
                      AS_PAGID(ctrl->page->id).page, ctrl->page->type);

        /* DEFAULT_PAGE_SIZE is 8192,  ogx->group.count <= OG_CKPT_GROUP_SIZE(4096), integers cannot cross bounds */
        ret = memcpy_sp(w_group->buf + DEFAULT_PAGE_SIZE(session) * w_group->count,
                        DEFAULT_PAGE_SIZE(session), ctrl->page, DEFAULT_PAGE_SIZE(session));
        knl_securec_check(ret);

        if (ctrl == ogx->batch_end) {
            ogx->batch_end = ogx->batch_end->ckpt_prev;
        }
        if (ctrl->in_ckpt) {
            ckpt_pop_page(session, ogx, ctrl);
        }

        if (w_group->consistent_lfn < ctrl->lastest_lfn) {
            w_group->consistent_lfn = ctrl->lastest_lfn;
        }

        ctrl->is_marked = 1;
        CM_MFENCE;
        ctrl->is_dirty = 0;
        ctrl->is_remote_dirty = 0;

        buf_unlatch_page(session, ctrl);
        w_group->items[w_group->count].ctrl = ctrl;
        w_group->items[w_group->count].buf_id = w_group->count;
        w_group->items[w_group->count].need_punch = OG_FALSE;
        w_group->items[w_group->count].gbp_ckpt_mark = (bool8)(gbp_result == CKPT_GBP_PREPARE_CLAIMED);
        w_group->items[w_group->count].gbp_ckpt_meta =
            (gbp_result == CKPT_GBP_PREPARE_CLAIMED && dtc_gbp_rc_enabled()) ? ctrl->shmem_page_meta : NULL;
        w_group->items[w_group->count].gbp_ckpt_lsn = gbp_ckpt_lsn;
        w_group->items[w_group->count].gbp_claimed_state = gbp_claimed_state;
        w_group->items[w_group->count].gbp_old_state = gbp_old_state;
        w_group->items[w_group->count].reserved[0] = 0;
        w_group->items[w_group->count].reserved[1] = 0;

        if (ckpt_encrypt(session, ogx, w_group) != OG_SUCCESS) {
            cm_spin_unlock(&group->lock);
            return OG_ERROR;
        }
        if (ckpt_checksum(session, ogx, w_group) != OG_SUCCESS) {
            cm_spin_unlock(&group->lock);
            return OG_ERROR;
        }
        ckpt_put_to_part_group(session, ogx, ctrl);
        w_group->count++;

        if (w_group->count >= OG_CKPT_GROUP_SIZE(session)) {
            break;
        }
    }

    group->count -= count;
    if (group->count > 0) {
        ret = memmove_s((char*)group->pages, group->count * sizeof(edp_page_info_t),
                        (char*)group->pages + count * sizeof(edp_page_info_t), group->count * sizeof(edp_page_info_t));
        knl_securec_check(ret);
    }

    cm_spin_unlock(&group->lock);
    return OG_SUCCESS;
}

/* The caller holds group->lock; remove only the snapshot item, never a newer request for the same page. */
static bool32 dcs_ckpt_remove_local_edp_item(ckpt_clean_edp_group_t *group, edp_page_info_t page)
{
    for (uint32 i = 0; i < group->count; i++) {
        if (!IS_SAME_PAGID(group->pages[i].page, page.page) || group->pages[i].lsn != page.lsn) {
            continue;
        }

        group->count--;
        if (i < group->count) {
            errno_t ret = memmove_s((char *)group->pages + i * sizeof(edp_page_info_t),
                                    group->count * sizeof(edp_page_info_t),
                                    (char *)group->pages + (i + 1) * sizeof(edp_page_info_t),
                                    (group->count - i) * sizeof(edp_page_info_t));
            if (ret != EOK) {
                knl_securec_check(ret);
            }
        }
        return OG_TRUE;
    }
    return OG_FALSE;
}

static status_t dcs_ckpt_clean_local_edp_without_guard(knl_session_t *session, ckpt_context_t *ogx,
                                                       ckpt_stat_items_t *stat)
{
    uint32 i = 0;
    edp_page_info_t page;
    bool32 succeed;
    uint32 count;
    errno_t ret;
    ckpt_clean_edp_group_t *group = &ogx->local_edp_clean_group;
    cm_spin_lock(&group->lock, NULL);
    if (group->count == 0) {
        cm_spin_unlock(&group->lock);
        return OG_SUCCESS;
    }

    count = group->count;
    OG_LOG_DEBUG_INF("[CKPT] ckpt clean local (%d) edp pages", count);
    knl_panic(count <= OG_CLEAN_EDP_GROUP_SIZE);
    while (i < count) {
        page = group->pages[i];
        succeed = buf_clean_edp(session, page);
        if (!succeed) {
            SWAP(edp_page_info_t, group->pages[i], group->pages[count - 1]);
            count--;
            continue;
        }
        i++;
    }
    stat->clean_edp_count += count;
    group->count -= count;
    if (group->count > 0) {
        ret = memmove_s((char*)group->pages, group->count * sizeof(edp_page_info_t),
                        (char*)group->pages + count * sizeof(edp_page_info_t),
                        group->count * sizeof(edp_page_info_t));
        if (ret != EOK) {
            knl_securec_check(ret);
        }
    }
    cm_spin_unlock(&group->lock);
    return OG_SUCCESS;
}

static status_t dcs_ckpt_clean_local_edp_with_guard(knl_session_t *session, ckpt_context_t *ogx,
                                                    ckpt_stat_items_t *stat)
{
    uint32 i;
    uint32 count;
    uint32 cleaned_count = 0;
    uint32 guard_count = 0;
    bool32 succeed;
    ckpt_clean_edp_group_t *group = &ogx->local_edp_clean_group;
    errno_t ret;

    CM_SAVE_STACK(session->stack);
    cm_spin_lock(&group->lock, NULL);
    if (group->count == 0) {
        cm_spin_unlock(&group->lock);
        CM_RESTORE_STACK(session->stack);
        return OG_SUCCESS;
    }

    count = group->count;
    OG_LOG_DEBUG_INF("[CKPT] ckpt clean local (%d) edp pages", count);
    knl_panic(count <= OG_CLEAN_EDP_GROUP_SIZE);

    edp_page_info_t *snapshot = (edp_page_info_t *)cm_push(session->stack, count * sizeof(edp_page_info_t));
    rbp_disk_guard_item_t *guard_items =
        (rbp_disk_guard_item_t *)cm_push(session->stack, count * sizeof(rbp_disk_guard_item_t));
    if (snapshot == NULL || guard_items == NULL) {
        cm_spin_unlock(&group->lock);
        CM_RESTORE_STACK(session->stack);
        OG_LOG_RUN_ERR("[CKPT] failed to allocate RBP EDP guard snapshot, count=%u", count);
        return OG_ERROR;
    }
    ret = memcpy_sp(snapshot, count * sizeof(edp_page_info_t), group->pages, count * sizeof(edp_page_info_t));
    if (ret != EOK) {
        knl_securec_check(ret);
    }
    cm_spin_unlock(&group->lock);

    /* Guard the remote durable versions without holding the local group spinlock over UDS I/O. */
    for (uint32 j = 0; j < count; j++) {
        /* No valid LSN means no guard can be constructed; preserve the original CKPT fallback below. */
        if (snapshot[j].lsn == 0 || snapshot[j].lsn == OG_INVALID_ID64) {
            continue;
        }
        guard_items[guard_count].page_id = snapshot[j].page;
        guard_items[guard_count].disk_lsn = snapshot[j].lsn;
        guard_items[guard_count].disk_pcn = 0;
        guard_count++;
    }
    if (guard_count != 0 && rbp_knl_notify_disk_guard_pages(session, guard_items, guard_count) != OG_SUCCESS) {
        /* Keep all requests queued; the next checkpoint retries after the guard channel recovers. */
        CM_RESTORE_STACK(session->stack);
        return OG_ERROR;
    }

    cm_spin_lock(&group->lock, NULL);
    for (i = 0; i < count; i++) {
        succeed = buf_clean_edp(session, snapshot[i]);
        if (!succeed) {
            continue;
        }
        if (dcs_ckpt_remove_local_edp_item(group, snapshot[i])) {
            cleaned_count++;
        }
    }
    stat->clean_edp_count += cleaned_count;
    cm_spin_unlock(&group->lock);
    CM_RESTORE_STACK(session->stack);
    return OG_SUCCESS;
}

status_t dcs_ckpt_clean_local_edp(knl_session_t *session, ckpt_context_t *ogx, ckpt_stat_items_t *stat)
{
    if (!(KNL_RBP_ENABLE(session->kernel) && !rbp_knl_recovery_local_guard_active(session))) {
        return dcs_ckpt_clean_local_edp_without_guard(session, ogx, stat);
    }
    return dcs_ckpt_clean_local_edp_with_guard(session, ogx, stat);
}


void dcs_ckpt_trigger(knl_session_t *session, bool32 wait, ckpt_mode_t trigger)
{
    if (DB_NOT_READY(session)) {
        return;
    }

    if (DB_IS_PRIMARY(&session->kernel->db) || rc_is_master()) {
        ckpt_trigger(session, wait, trigger);
    }
    if (!DB_IS_CLUSTER(session) || (!DB_IS_PRIMARY(&session->kernel->db) && rc_is_master())) {
        return;
    }

    msg_ckpt_request_t req;
    req.trigger = trigger;
    req.wait = wait;

    mes_init_send_head(&req.head, MES_CMD_CKPT_REQ, sizeof(msg_ckpt_request_t), OG_INVALID_ID32,
        DCS_SELF_INSTID(session), 0, session->id, OG_INVALID_ID16);
    mes_broadcast_and_wait(session->id, MES_BROADCAST_ALL_INST, (void *)&req, MES_WAIT_MAX_TIME, NULL);
}

// called by drop tablespace or drop file
#define MAX_DCS_CHECKPOINT_TIMEOUT 300000
#define DCS_CHECKPOINT_SLEEP_TIME 2000
#define DCS_CHECKPOINT_RETRY_SLEEP_TIME 1000
static void dcs_broadcast_retry(knl_session_t *session, cluster_view_t *view, msg_ckpt_request_t *req)
{
    uint64 bitmap = 0;
    uint64 suc_inst = 0;
    status_t ret;

    bitmap = view->bitmap;
    for (;;) {
        OG_LOG_DEBUG_INF("[CKPT] broadcast , bitmap = %llu.", bitmap);
        ret = mes_broadcast_and_wait(session->id, bitmap, (void *)req, MAX_DCS_CHECKPOINT_TIMEOUT, &suc_inst);
        if (ret != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[CKPT] failed to broadcast cluster, ret = %d, bitmap = %llu, success instance = %llu.", ret,
                           bitmap, suc_inst);
            if (rc_is_cluster_changed(view)) {
                OG_LOG_DEBUG_INF("[CKPT] cluster is changed.");
                break;
            }
            bitmap = bitmap & (~suc_inst);
            cm_sleep(DCS_CHECKPOINT_RETRY_SLEEP_TIME);
            continue;
        }
        break;
    }
}

void dcs_ckpt_trigger4drop(knl_session_t *session, bool32 wait, ckpt_mode_t trigger)
{
    if (DB_NOT_READY(session)) {
        return;
    }
    
    if (!DB_IS_CLUSTER(session)) {
        ckpt_trigger(session, wait, trigger);
        return;
    }

    cluster_view_t view;
    do {
        rc_get_cluster_view(&view, OG_FALSE);
        if (!view.is_stable) {
            OG_LOG_RUN_INF("[CKPT] failed to get stable cluster view, is_stable = %d.", view.is_stable);
            cm_sleep(DCS_CHECKPOINT_SLEEP_TIME);
            continue;
        }
        OG_LOG_RUN_INF("[CKPT] begin to checkpoint once.");
        ckpt_trigger(session, wait, trigger);

        msg_ckpt_request_t req;
        req.trigger = trigger;
        req.wait = wait;

        mes_init_send_head(&req.head, MES_CMD_CKPT_REQ, sizeof(msg_ckpt_request_t), OG_INVALID_ID32,
            DCS_SELF_INSTID(session), 0, session->id, OG_INVALID_ID16);
        dcs_broadcast_retry(session, &view, &req);

        OG_LOG_RUN_INF("[CKPT] succeed to finish checkpoint once.");
    } while (rc_is_cluster_changed(&view));
}

void dcs_process_ckpt_request(void *sess, mes_message_t * msg)
{
    knl_session_t *session = (knl_session_t*)sess;
    if (sizeof(msg_ckpt_request_t) != msg->head->size) {
        OG_LOG_RUN_ERR("msg is invalid, msg size %u.", msg->head->size);
        mes_release_message_buf(msg->buffer);
        return;
    }
    msg_ckpt_request_t *req = (msg_ckpt_request_t*)msg->buffer;
    mes_message_head_t head = {0};

    OG_LOG_DEBUG_INF("[CKPT] process request to trigger checkpoint, type = %d, wait=%d", req->trigger, req->wait);
    if (req->trigger < CKPT_TRIGGER_INC || req->trigger > CKPT_TRIGGER_CLEAN) {
        OG_LOG_RUN_ERR("[%u] ckpt request trigger invalid,", req->trigger);
        mes_release_message_buf(msg->buffer);
        return;
    }
    ckpt_trigger(session, req->wait, req->trigger);

    mes_init_ack_head(msg->head, &head, MES_CMD_BROADCAST_ACK, sizeof(mes_message_head_t), OG_INVALID_ID16);
    mes_release_message_buf(msg->buffer);
    if (mes_send_data(&head) != OG_SUCCESS) {
        CM_ASSERT(0);
    }
    OG_LOG_RUN_INF("[CKPT] done request to trigger checkpoint, type = %d", req->trigger);

    return;
}

static status_t dtc_cal_para_redo_size(knl_session_t *session, rc_redo_stat_list_t *redo_stat_list)
{
    /* Caller holds redo_stat->lock. Baselines stay with this stat row, not with log points. */
    static uint64 prev_flushed = 0;
    static uint64 prev_pending = 0;
    uint64 flushed = para_log_stat_flushed_bytes(session);
    uint64 pending = para_log_stat_pending_bytes(session);
    uint64 gen_bytes = (flushed >= prev_flushed) ? (flushed - prev_flushed) : 0;
    int64 backlog = (int64)pending - (int64)prev_pending;
    int64 recy_bytes = (int64)gen_bytes - backlog;

    if (recy_bytes < 0) {
        recy_bytes = 0;
    }

    /*
     * Parallel log points keep asn and block_id at 0, so the serial file-span formula is 0.
     * Recovery is the on-disk bytes still after rcy_point. Generate is new flush since the
     * previous sample. Recycle is the part of that flush the checkpoint has since covered.
     */
    redo_stat_list->redo_recovery_size = pending / SIZE_M(1);
    redo_stat_list->redo_generate_size = gen_bytes / SIZE_M(1);
    redo_stat_list->redo_recycle_size = (uint64)recy_bytes / SIZE_M(1);
    prev_flushed = flushed;
    prev_pending = pending;
    return OG_SUCCESS;
}

status_t dtc_cal_redo_size(knl_session_t *session, log_point_t pre_lrp_point, log_point_t pre_rcy_point,
                           rc_redo_stat_list_t *redo_stat_list)
{
    log_context_t *log_ctx = &session->kernel->redo_ctx;
    log_file_t *log_file = &log_ctx->files[log_ctx->curr_file];
    dtc_node_ctrl_t *node_ctrl = dtc_my_ctrl(session);
    uint64 recovery_log_size = 0;
    uint64 io_generate_log_size = 0;
    uint64 recycle_log_size = 0;
    uint32 rcy_log_size = 0;

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        return dtc_cal_para_redo_size(session, redo_stat_list);
    }

    if (cm_dbs_is_enable_dbs() == OG_TRUE) {
        if (cm_device_get_used_cap(log_file->ctrl->type, log_file->handle, node_ctrl->rcy_point.lsn, &rcy_log_size) !=
            OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC CKPT] failed to fetch rcy redo log size of rcy point lsn(%llu) from DBStor",
                           node_ctrl->lrp_point.lsn);
            return OG_ERROR;
        }
        redo_stat_list->redo_recovery_size = ((uint64)rcy_log_size * SIZE_K(1)) / SIZE_M(1);
    } else {
        recovery_log_size = log_file->ctrl->size * (node_ctrl->lrp_point.asn - node_ctrl->rcy_point.asn) +
                            1ULL * node_ctrl->lrp_point.block_id * log_file->ctrl->block_size -
                            1ULL * node_ctrl->rcy_point.block_id * log_file->ctrl->block_size;
        redo_stat_list->redo_recovery_size = recovery_log_size / SIZE_M(1);
    }

    io_generate_log_size = log_file->ctrl->size * (node_ctrl->lrp_point.asn - pre_lrp_point.asn) +
                           1ULL * node_ctrl->lrp_point.block_id * log_file->ctrl->block_size -
                           1ULL * pre_lrp_point.block_id * log_file->ctrl->block_size;
    redo_stat_list->redo_generate_size = io_generate_log_size / SIZE_M(1);

    recycle_log_size = log_file->ctrl->size * (node_ctrl->rcy_point.asn - pre_rcy_point.asn) +
                       1ULL * node_ctrl->rcy_point.block_id * log_file->ctrl->block_size -
                       1ULL * pre_rcy_point.block_id * log_file->ctrl->block_size;
    redo_stat_list->redo_recycle_size = recycle_log_size / SIZE_M(1);

    return OG_SUCCESS;
}

/*
 * Byte distance between two log points of the same redo stream.
 *
 * The redo file sequence of one source node is treated as a contiguous
 * address space: file_size * asn + block_id * block_size.  Only points with
 * the same resetlogs id are comparable: after a resetlog / failover the
 * source renumbers its redo files, so a delta across rst_id has no meaning
 * and is reported as 0 for this interval.
 */
static uint64 dtc_calc_log_size_between(const log_file_t *log_file, const log_point_t *begin, const log_point_t *end)
{
    uint64 begin_off;
    uint64 end_off;
    uint64 file_blocks;
    uint64 begin_block;
    uint64 end_block;

    if (begin->rst_id != end->rst_id || end->asn < begin->asn ||
        (end->asn == begin->asn && end->block_id < begin->block_id)) {
        return 0;
    }

    /*
     * Clamp each point's block position to the nominal file capacity: after
     * a receiver crash the file head write_pos can exceed ctrl->size, which
     * makes a raw byte comparison wrap into a huge delta (or, with the
     * underflow guard below, suppresses a valid interval).  The overflowed
     * bytes logically belong to the next file, so clamping keeps the
     * measured volume monotonic and sane.
     */
    file_blocks = log_file->ctrl->size / log_file->ctrl->block_size;
    begin_block = MIN((uint64)begin->block_id, file_blocks);
    end_block = MIN((uint64)end->block_id, file_blocks);

    begin_off = (uint64)begin->asn * log_file->ctrl->size + begin_block * log_file->ctrl->block_size;
    end_off = (uint64)end->asn * log_file->ctrl->size + end_block * log_file->ctrl->block_size;
    /*
     * A stream whose local file has been over-written past its nominal size
     * (e.g. after a receiver crash the file head write_pos can exceed
     * ctrl->size) can make the byte offset of the "ahead" point smaller than
     * the baseline even though asn is larger.  Never report a wrapped,
     * negative delta for that interval; 0 keeps the sample sane and the next
     * sample resumes from the refreshed baseline.
     */
    if (end_off < begin_off) {
        return 0;
    }
    return end_off - begin_off;
}

/*
 * Cluster (DTC/RAC) standby: aggregate the redo volume across every bound
 * source stream.
 *
 * The receive frontier is the RFS flush point (redo durably written into the
 * standby's per-node redo files) and the replay frontier is the per-source
 * rcy point maintained by the DTC replayer.  These live structures advance
 * with every batch/cycle, unlike the local node ctrl points used by the
 * primary path (on a standby those are only refreshed at the end of a
 * full-recovery cycle), so the sampled deltas stay meaningful under
 * continuous replication.
 */
static status_t dtc_cal_standby_redo_size(knl_session_t *session, const log_point_t *pre_lrp_points,
                                          const log_point_t *pre_rcy_points, rc_redo_stat_list_t *redo_stat_list)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    lrcv_mgr_t *lrcv_mgr = &session->kernel->lrcv_mgr;
    uint64 generate_size = 0;
    uint64 recycle_size = 0;
    uint64 recovery_size = 0;

    redo_stat_list->redo_generate_size = 0;
    redo_stat_list->redo_recycle_size = 0;
    redo_stat_list->redo_recovery_size = 0;

    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        lrcv_context_t *lrcv = &lrcv_mgr->streams[i];
        log_file_t *log_file = NULL;
        const log_point_t *curr_lrp = NULL;
        const log_point_t *curr_rcy = NULL;
        uint32 node_id;

        if (!lrcv->stream_bound) {
            continue;
        }

        node_id = lrcv->src_node_id;
        if (node_id >= OG_MAX_INSTANCES) {
            continue;
        }

        log_file = &LOGFILE_SET(session, node_id)->items[0];
        curr_lrp = &lrcv->flush_point;
        curr_rcy = &dtc_rcy->rcy_log_points[node_id].rcy_point;

        generate_size += dtc_calc_log_size_between(log_file, &pre_lrp_points[node_id], curr_lrp);
        recycle_size += dtc_calc_log_size_between(log_file, &pre_rcy_points[node_id], curr_rcy);
        recovery_size += dtc_calc_log_size_between(log_file, curr_rcy, curr_lrp);
    }

    redo_stat_list->redo_generate_size = generate_size / SIZE_M(1);
    redo_stat_list->redo_recycle_size = recycle_size / SIZE_M(1);
    redo_stat_list->redo_recovery_size = recovery_size / SIZE_M(1);

    return OG_SUCCESS;
}

/* Snapshot the current per-stream frontiers as the baseline for the next sample. */
static void dtc_save_standby_redo_points(knl_session_t *session, log_point_t *pre_lrp_points,
                                         log_point_t *pre_rcy_points)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    lrcv_mgr_t *lrcv_mgr = &session->kernel->lrcv_mgr;

    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        lrcv_context_t *lrcv = &lrcv_mgr->streams[i];
        uint32 node_id;

        if (!lrcv->stream_bound) {
            continue;
        }

        node_id = lrcv->src_node_id;
        if (node_id >= OG_MAX_INSTANCES) {
            continue;
        }

        pre_lrp_points[node_id] = lrcv->flush_point;
        pre_rcy_points[node_id] = dtc_rcy->rcy_log_points[node_id].rcy_point;
    }
}

void dtc_calculate_rcy_redo_size(knl_session_t *session, buf_ctrl_t *ckpt_first_ctrl)
{
    rc_redo_stat_t *redo_stat = &g_rc_ctx->redo_stat;
    static timeval_t update_time = { 0 };
    static log_point_t pre_rcy_point = { 0 };
    static log_point_t pre_lrp_point = { 0 };
    static log_point_t pre_stdby_lrp_points[OG_MAX_INSTANCES] = { 0 };
    static log_point_t pre_stdby_rcy_points[OG_MAX_INSTANCES] = { 0 };
    static bool32 first_sample = OG_TRUE;
    static bool32 last_standby = OG_FALSE;
    page_id_t page_id_tmp = { 0 };
    bool32 is_standby;
    
    cm_spin_lock(&redo_stat->lock, NULL);
    redo_stat->ckpt_num++;
    if (redo_stat->ckpt_num == CKPT_CAL_REDO_TIMES) {
        dtc_node_ctrl_t *node_ctrl = dtc_my_ctrl(session);
        timeval_t now_time;
        rc_redo_stat_list_t redo_stat_list = { 0 };
        uint32 redo_stat_insert_ind = 0;

        is_standby = db_dual_cluster_enabled(session) && !DB_IS_PRIMARY(&session->kernel->db);
        if (is_standby != last_standby) {
            /* role changed (switchover/failover): restart sampling from scratch */
            first_sample = OG_TRUE;
            last_standby = is_standby;
        }

        (void)cm_gettimeofday(&now_time);

        if (is_standby) {
            if (dtc_cal_standby_redo_size(session, pre_stdby_lrp_points, pre_stdby_rcy_points,
                                          &redo_stat_list) != OG_SUCCESS) {
                redo_stat->ckpt_num--;
                cm_spin_unlock(&redo_stat->lock);
                OG_LOG_RUN_WAR("[DTC] update dtc rcy redo stat failed, try next time");
                return;
            }
        } else if (dtc_cal_redo_size(session, pre_lrp_point, pre_rcy_point, &redo_stat_list) != OG_SUCCESS) {
            redo_stat->ckpt_num--;
            cm_spin_unlock(&redo_stat->lock);
            OG_LOG_RUN_WAR("[DTC] update dtc rcy redo stat failed, try next time");
            return;
        }

        if (db_dual_cluster_enabled(session) && first_sample) {
            /* first sample in this role: only establish the baseline */
            if (is_standby) {
                dtc_save_standby_redo_points(session, pre_stdby_lrp_points, pre_stdby_rcy_points);
            } else {
                pre_lrp_point = node_ctrl->lrp_point;
                pre_rcy_point = node_ctrl->rcy_point;
            }
            update_time = now_time;
            redo_stat->ckpt_num = 0;
            first_sample = OG_FALSE;
            cm_spin_unlock(&redo_stat->lock);
            return;
        }

        redo_stat_insert_ind = redo_stat->redo_stat_cnt < CKPT_LOG_REDO_STAT_COUNT ?
                               redo_stat->redo_stat_cnt : redo_stat->redo_stat_start_ind;

        uint64 time_interval = TIMEVAL_DIFF_S(&update_time, &now_time);
        if (time_interval == 0) {
            time_interval = 1;
        }
        redo_stat_list.time_interval = time_interval;
        redo_stat_list.redo_generate_speed = (double)redo_stat_list.redo_generate_size / (double)time_interval;
        redo_stat_list.redo_recycle_speed = (double)redo_stat_list.redo_recycle_size / (double)time_interval;
        redo_stat_list.ckpt_queue_first_page = ckpt_first_ctrl == NULL ? page_id_tmp : ckpt_first_ctrl->page_id;
        redo_stat_list.end_time = cm_now();

        redo_stat->stat_list[redo_stat_insert_ind] = redo_stat_list;
        redo_stat->redo_stat_cnt = redo_stat->redo_stat_cnt < CKPT_LOG_REDO_STAT_COUNT ?
                               redo_stat->redo_stat_cnt + 1 : redo_stat->redo_stat_cnt;
        redo_stat->redo_stat_start_ind = (redo_stat_insert_ind + 1) % CKPT_LOG_REDO_STAT_COUNT;

        if (is_standby) {
            dtc_save_standby_redo_points(session, pre_stdby_lrp_points, pre_stdby_rcy_points);
        } else {
            pre_lrp_point = node_ctrl->lrp_point;
            pre_rcy_point = node_ctrl->rcy_point;
        }
        update_time = now_time;

        redo_stat->ckpt_num = 0;
    }
    cm_spin_unlock(&redo_stat->lock);
    return;
}
