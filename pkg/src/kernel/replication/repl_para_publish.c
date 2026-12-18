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
#include "knl_context.h"
#include "repl_para_publish.h"
#include "repl_para_layout.h"
#include "dtc_database.h"
#include "knl_db_ctrl.h"
#include "knl_redo_mailbox.h"

status_t para_repl_mailbox_check(knl_session_t *session, const redo_mb_snapshot_t *snapshot)
{
    if (!para_log_dual_cluster_enabled(session) || !(snapshot->flags & REDO_MB_PARALLEL) ||
        redo_mb_validate(snapshot) != REDO_MB_OK) {
        return OG_ERROR;
    }
    para_repl_layout_t *layout = malloc(sizeof(*layout));
    if (layout == NULL) {
        return OG_ERROR;
    }
    status_t status = para_repl_load_layout(session, snapshot->identity.node_id, OG_FALSE, layout);
    uint64 signature;
    uint32 lanes;
    knl_securec_check(memcpy_sp(&signature, sizeof(signature), snapshot->last_batch_digest, sizeof(signature)));
    knl_securec_check(memcpy_sp(&lanes, sizeof(lanes), snapshot->last_batch_digest + sizeof(signature), sizeof(lanes)));
    if (status != OG_SUCCESS || signature != layout->signature || lanes != layout->lane_count ||
        snapshot->file_hwm != layout->file_hwm) {
        free(layout);
        return OG_ERROR;
    }
    uint64 currents = 0, covered = 0;
    for (uint32 id = 0; id < layout->file_hwm; id++) {
        const log_file_ctrl_t *ctrl = layout->files[id].ctrl;
        const redo_mb_file_t *file = &snapshot->files[id];
        if (LOG_IS_DROPPED(ctrl->flg)) {
            if (!(file->flags & REDO_MB_FILE_DROPPED)) {
                status = OG_ERROR;
                break;
            }
            continue;
        }
        if (!(file->flags & REDO_MB_FILE_READY)) {
            if (file->last_lfn != 0) {
                status = OG_ERROR;
                break;
            }
            continue;
        }
        uint64 bit = UINT64_C(1) << layout->files[id].lane;
        if (file->valid_begin != CM_CALC_ALIGN(sizeof(log_file_head_t), ctrl->block_size) / ctrl->block_size ||
            (uint64)file->committed_end * ctrl->block_size > (uint64)ctrl->size) {
            status = OG_ERROR;
            break;
        }
        if (file->last_lfn & REDO_MB_PARA_CURRENT) {
            if (currents & bit) {
                status = OG_ERROR;
                break;
            }
            currents |= bit;
        }
        if (file->last_lfn & REDO_MB_PARA_COVERED) {
            if (covered & bit) {
                status = OG_ERROR;
                break;
            }
            covered |= bit;
        }
    }
    uint64 all = para_repl_all_lanes(layout->lane_count);
    if (currents != all || ((snapshot->flags & REDO_MB_CERTIFICATE) &&
        (covered != all || snapshot->frontier_lsn == 0 || snapshot->frontier_lsn == OG_INVALID_ID64))) {
        status = OG_ERROR;
    }
    free(layout);
    return status;
}

status_t para_repl_mailbox_apply(knl_session_t *session, const redo_mb_snapshot_t *snapshot)
{
    OG_RETURN_IFERR(para_repl_mailbox_check(session, snapshot));
    uint32 node_id = snapshot->identity.node_id;
    database_t *db = &session->kernel->db;
    uint32 first[CPU_SEG_MAX_NUM], last[CPU_SEG_MAX_NUM], first_asn[CPU_SEG_MAX_NUM] = {0};
    for (uint32 g = 0; g < CPU_SEG_MAX_NUM; g++) {
        first[g] = last[g] = OG_INVALID_ID32;
    }
    uint32 slot[CPU_SEG_MAX_NUM] = {0};
    cm_spin_lock(&db->ctrl_lock, NULL);
    dtc_node_ctrl_t *node = dtc_get_ctrl(session, node_id);
    if (session->kernel->redo_source_ctx.consumer_sequence[node_id] == 0 && node_id != session->kernel->id) {
        dtc_node_ctrl_t persisted;
        if (redo_mailbox_read_node(session, node_id, &persisted) != OG_SUCCESS) {
            cm_spin_unlock(&db->ctrl_lock);
            return OG_ERROR;
        }
        *node = persisted;
    }
    for (uint32 id = 0; id < snapshot->file_hwm; id++) {
        log_file_ctrl_t *ctrl = (log_file_ctrl_t *)db_get_log_ctrl_item(db->ctrl.pages, id, sizeof(*ctrl),
            db->ctrl.log_segment, node_id);
        uint32 lane = ctrl->group_id;
        if (lane >= db->ctrl.core.para_log_groups || lane >= CPU_SEG_MAX_NUM || slot[lane] >= CPU_SEG_MAX_NUM) {
            cm_spin_unlock(&db->ctrl_lock);
            return OG_ERROR;
        }
        uint32 local_slot = slot[lane]++;
        const redo_mb_file_t *file = &snapshot->files[id];
        if (LOG_IS_DROPPED(ctrl->flg)) {
            continue;
        }
        bool32 ready = (file->flags & REDO_MB_FILE_READY) != 0;
        bool32 current = (file->last_lfn & REDO_MB_PARA_CURRENT) != 0;
        ctrl->status = !ready ? LOG_FILE_INACTIVE : (current ? LOG_FILE_CURRENT : LOG_FILE_ACTIVE);
        if (!ready) {
            continue;
        }
        if (first[lane] == OG_INVALID_ID32 || file->asn < first_asn[lane]) {
            first_asn[lane] = file->asn;
            first[lane] = local_slot;
        }
        if (current) {
            last[lane] = local_slot;
        }
        uint64 generation = ((uint64)file->rst_id << 32) | file->asn;
        if (session->kernel->redo_source_ctx.consumer_file_generation[node_id][id] != generation) {
            ctrl->archived = OG_FALSE;
            session->kernel->redo_source_ctx.consumer_file_generation[node_id][id] = generation;
        }
    }
    for (uint32 lane = 0; lane < db->ctrl.core.para_log_groups; lane++) {
        node->para_log_first[lane] = first[lane];
        node->para_log_last[lane] = last[lane];
    }
    session->kernel->redo_source_ctx.consumer_layout_dirty[node_id] = OG_FALSE;
    cm_spin_unlock(&db->ctrl_lock);
    return OG_SUCCESS;
}

status_t para_repl_mailbox_limit(knl_session_t *session, uint64 *limit)
{
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) {
        return OG_ERROR;
    }
    *limit = OG_INVALID_ID64;
    for (uint32 node = 0; node < session->kernel->db.ctrl.core.node_count; node++) {
        bool32 exists;
        status_t status = redo_mailbox_load(session, node, snapshot, &exists);
        if (status != OG_SUCCESS) {
            free(snapshot);
            return status;
        }
        if (!exists || !(snapshot->flags & REDO_MB_PARALLEL) || !(snapshot->flags & REDO_MB_CERTIFICATE)) {
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[PARA REPL] source=%u publication pending exists=%u flags=%u",
                node, exists, exists ? snapshot->flags : 0);
            free(snapshot);
            return OG_EAGAIN;
        }
        if (para_repl_mailbox_check(session, snapshot) != OG_SUCCESS) {
            free(snapshot);
            return OG_ERROR;
        }
        *limit = MIN(*limit, snapshot->frontier_lsn);
    }
    free(snapshot);
    return *limit != 0 && *limit != OG_INVALID_ID64 ? OG_SUCCESS : OG_EAGAIN;
}

status_t para_repl_mailbox_pending(knl_session_t *session, bool32 *pending, uint64 *bytes, bool32 *immediate)
{
    *pending = *immediate = OG_FALSE;
    *bytes = 0;
    uint64 limit;
    status_t status = para_repl_mailbox_limit(session, &limit);
    if (status == OG_EAGAIN) {
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(status);
    if (limit != 0 && limit != OG_INVALID_ID64) {
        for (uint32 node = 0; node < session->kernel->db.ctrl.core.node_count; node++) {
            if (dtc_get_ctrl(session, node)->rcy_point.lsn < limit) {
                *pending = *immediate = OG_TRUE;
            }
        }
    }
    return OG_SUCCESS;
}
