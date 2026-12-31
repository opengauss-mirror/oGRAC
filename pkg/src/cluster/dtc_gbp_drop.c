/* -------------------------------------------------------------------------
 *  This file is part of the oGRAC project.
 * Copyright (c) 2026 Huawei Technologies Co., Ltd. All rights reserved.
 *
 * oGRAC is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *
 *          http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 * -------------------------------------------------------------------------
 *
 * dtc_gbp_drop.c
 * GBP DROP TABLE: retire page identity before extent reuse.
 *
 * IDENTIFICATION
 * src/cluster/dtc_gbp_drop.c
 *
 * -------------------------------------------------------------------------
 */
#include "knl_cluster_module.h"
#include "dtc_gbp_drop.h"
#include "dtc_context.h"
#include "dtc_dcs.h"
#include "dtc_drc.h"
#include "dtc_remote_buffer.h"
#include "dtc_remote_lock.h"
#include "knl_buffer.h"
#include "knl_buffer_access.h"
#include "knl_page.h"
#include "knl_ckpt.h"
#include "knl_context.h"
#include "knl_space_base.h"
#include "mes_func.h"
#include "rc_reform.h"
#include "cm_date.h"

#define DTC_GBP_DROP_FENCE_RETRY 32
#define DTC_GBP_DROP_FENCE_SLEEP_MS 1

static bool32 dtc_gbp_drop_enabled(knl_session_t *session)
{
    return (bool32)(session != NULL && DB_IS_CLUSTER(session) && session->kernel->attr.enable_gbp);
}

static uint64 dtc_gbp_drop_peer_bits(knl_session_t *session)
{
    uint64 bits = 0;
    uint32 node_count = g_dtc->profile.node_count;
    uint8 self = DCS_SELF_INSTID(session);
    uint32 i;

    if (node_count > OG_MAX_INSTANCES) {
        node_count = OG_MAX_INSTANCES;
    }
    for (i = 0; i < node_count; i++) {
        if ((uint8)i != self) {
            bits |= ((uint64)1 << i);
        }
    }
    return bits;
}

static bool32 dtc_gbp_drop_fence_active(buf_ctrl_t *shmem_ctrl)
{
    remote_page_info_t *meta;

    if (shmem_ctrl == NULL || shmem_ctrl->shmem_page_meta == NULL || shmem_ctrl->shmem_page_meta->lock_ptr == 0) {
        return OG_FALSE;
    }
    meta = shmem_ctrl->shmem_page_meta;
    return ub_rw_lock_get_readonly((ub_rw_lock_t *)(uintptr_t)meta->lock_ptr);
}

status_t dtc_gbp_drop_local_leftover(knl_session_t *session, page_id_t page_id)
{
    buf_ctrl_t *ctrl;
    ckpt_context_t *ckpt;

    if (IS_INVALID_PAGID(page_id)) {
        return OG_SUCCESS;
    }

    ctrl = buf_try_latchx_page(session, page_id, OG_FALSE, OG_FALSE);
    if (ctrl == NULL) {
        buf_expire_page(session, page_id);
        return OG_SUCCESS;
    }

    ckpt = &session->kernel->ckpt_ctx;
    if (ctrl->in_ckpt && (ctrl->is_dirty || ctrl->is_remote_dirty)) {
        if (ckpt->batch_end == ctrl) {
            ckpt->batch_end = ctrl->ckpt_prev;
        }
        ckpt_pop_page(session, ckpt, ctrl);
    }
    ctrl->is_dirty = 0;
    ctrl->is_remote_dirty = 0;
    ctrl->is_in_gbp = OG_FALSE;
    ctrl->is_hot = OG_FALSE;
    ctrl->disk_expect_lsn = 0;
    ctrl->shmem_page_meta = NULL;
    ctrl->shmem_page_addr = NULL;
    ctrl->gbp_slot_generation = 0;
    ctrl->force_request = 1;
    ctrl->lock_mode = DRC_LOCK_NULL;
    buf_unlatch_page(session, ctrl);
    buf_expire_page(session, page_id);
    return OG_SUCCESS;
}

static status_t dtc_gbp_drop_wait_fence(knl_session_t *session, buf_ctrl_t *shmem_ctrl)
{
    uint32 i;

    for (i = 0; i < DTC_GBP_DROP_FENCE_RETRY; i++) {
        if (!dtc_gbp_drop_fence_active(shmem_ctrl)) {
            return OG_SUCCESS;
        }
        if (dtc_buf_session_owns_gbp_store_fence(session, shmem_ctrl)) {
            return OG_SUCCESS;
        }
        cm_sleep(DTC_GBP_DROP_FENCE_SLEEP_MS);
    }
    OG_LOG_RUN_ERR("[GBP-DROP][%u-%u] store fence still active", shmem_ctrl->page_id.file, shmem_ctrl->page_id.page);
    return OG_ERROR;
}

static status_t dtc_gbp_drop_broadcast_leftover(knl_session_t *session, page_id_t page_id)
{
    dtc_page_req_t req;
    uint64 peers = dtc_gbp_drop_peer_bits(session);

    if (peers == 0) {
        return OG_SUCCESS;
    }
    mes_init_send_head(&req.head, MES_CMD_GBP_DROP_PAGE, sizeof(dtc_page_req_t), OG_INVALID_ID32,
                       DCS_SELF_INSTID(session), 0, session->id, OG_INVALID_ID16);
    req.pagid = page_id;
    req.req_version = DRC_GET_CURR_REFORM_VERSION;
    req.head.flags = 0;
    return mes_broadcast_data_and_wait_with_retry(session->id, peers, (void *)&req, DCS_WAIT_MSG_TIMEOUT,
                                                  DCS_MAX_RETRY_TIEMS);
}

static status_t dtc_gbp_drop_ask_master(knl_session_t *session, page_id_t page_id, uint8 master_id)
{
    dtc_page_req_t req;
    mes_message_t msg;
    status_t ret;

    mes_init_send_head(&req.head, MES_CMD_GBP_DROP_PAGE, sizeof(dtc_page_req_t), OG_INVALID_ID32,
                       DCS_SELF_INSTID(session), master_id, session->id, OG_INVALID_ID16);
    req.pagid = page_id;
    req.req_version = DRC_GET_CURR_REFORM_VERSION;
    req.head.flags = MES_FLAG_OWNER;
    if (dcs_send_data_retry(&req) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (mes_recv(session->id, &msg, OG_TRUE, req.head.rsn, MES_WAIT_MAX_TIME) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[GBP-DROP][%u-%u] wait master identity drop timeout", page_id.file, page_id.page);
        return OG_ERROR;
    }
    ret = msg.head->status;
    mes_release_message_buf(msg.buffer);
    return ret;
}

status_t dtc_gbp_drop_page(knl_session_t *session, page_id_t page_id)
{
    uint8 master_id;

    if (!dtc_gbp_drop_enabled(session) || IS_INVALID_PAGID(page_id)) {
        return OG_SUCCESS;
    }
    if (drc_remaster_in_progress()) {
        OG_LOG_RUN_WAR("[GBP-DROP][%u-%u] skip because remaster in progress", page_id.file, page_id.page);
        return OG_ERROR;
    }
    if (dtc_gbp_drop_local_leftover(session, page_id) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (dtc_gbp_drop_broadcast_leftover(session, page_id) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[GBP-DROP][%u-%u] leftover broadcast failed", page_id.file, page_id.page);
        return OG_ERROR;
    }
    {
        buf_ctrl_t *shmem_ctrl = buf_find_shmem_by_pageid(session, page_id);
        if (shmem_ctrl != NULL && dtc_gbp_drop_wait_fence(session, shmem_ctrl) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    if (drc_get_page_master_id(page_id, &master_id) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (master_id == DCS_SELF_INSTID(session)) {
        return drc_gbp_drop_identity(session, page_id);
    }
    return dtc_gbp_drop_ask_master(session, page_id, master_id);
}

static status_t dtc_gbp_drop_one_extent(knl_session_t *session, page_id_t extent, page_id_t *next_extent)
{
    page_head_t *head;
    uint32 ext_size;
    uint32 i;
    page_id_t page_id;

    if (IS_INVALID_PAGID(extent)) {
        *next_extent = INVALID_PAGID;
        return OG_SUCCESS;
    }

    buf_enter_page(session, extent, LATCH_MODE_S, ENTER_PAGE_NORMAL);
    head = (page_head_t *)CURR_PAGE(session);
    *next_extent = AS_PAGID(head->next_ext);
    ext_size = spc_ext_size_by_id((uint8)head->ext_size);
    buf_leave_page(session, OG_FALSE);

    if (ext_size == 0) {
        ext_size = 1;
    }
    for (i = 0; i < ext_size; i++) {
        page_id = extent;
        page_id.page = extent.page + i;
        if (dtc_gbp_drop_page(session, page_id) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

status_t dtc_gbp_drop_extent_list(knl_session_t *session, page_list_t *extents)
{
    page_id_t curr;
    page_id_t next;
    uint32 i;

    if (!dtc_gbp_drop_enabled(session) || extents == NULL || extents->count == 0) {
        return OG_SUCCESS;
    }
    if (IS_INVALID_PAGID(extents->first)) {
        return OG_SUCCESS;
    }

    curr = extents->first;
    for (i = 0; i < extents->count; i++) {
        if (dtc_gbp_drop_one_extent(session, curr, &next) != OG_SUCCESS) {
            return OG_ERROR;
        }
        curr = next;
        if (IS_INVALID_PAGID(curr) && (i + 1) < extents->count) {
            OG_LOG_RUN_ERR("[GBP-DROP] extent list shorter than count %u at %u", extents->count, i);
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

void dtc_process_gbp_drop_page(void *sess, mes_message_t *msg)
{
    knl_session_t *session = (knl_session_t *)sess;
    dtc_page_req_t *req;
    mes_message_head_t ack_head = { 0 };
    page_id_t pagid;
    bool32 do_identity;
    status_t ret = OG_SUCCESS;
    mes_command_t ack_type;

    if (sizeof(dtc_page_req_t) != msg->head->size) {
        OG_LOG_RUN_ERR("[GBP-DROP] invalid msg size %u", msg->head->size);
        mes_release_message_buf(msg->buffer);
        return;
    }
    req = (dtc_page_req_t *)msg->buffer;
    pagid = req->pagid;
    do_identity = (bool32)(req->head.flags & MES_FLAG_OWNER);
    ack_type = do_identity ? MES_CMD_MSG_ACK : MES_CMD_BROADCAST_ACK;
    mes_init_ack_head(&req->head, &ack_head, ack_type, sizeof(mes_message_head_t), session->id);

    if (IS_INVALID_PAGID(pagid) || drc_remaster_in_progress()) {
        ret = OG_ERROR;
    } else {
        ret = dtc_gbp_drop_local_leftover(session, pagid);
        if (ret == OG_SUCCESS && do_identity) {
            ret = drc_gbp_drop_identity(session, pagid);
        }
    }
    mes_release_message_buf(msg->buffer);
    ack_head.status = ret;
    (void)dcs_send_data_retry(&ack_head);
}
