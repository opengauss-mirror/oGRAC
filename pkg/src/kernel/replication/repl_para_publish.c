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
#include "knl_ckpt.h"
#include "repl_para_publish.h"
#include "repl_log_replay.h"
#include "repl_para_layout.h"
#include "repl_para_channel.h"
#include "dtc_database.h"
#include "knl_db_ctrl.h"
#include "knl_redo_mailbox.h"

typedef struct st_para_repl_source_cut {
    uint64 view, lsn;
    bool32 final;
} para_repl_source_cut_t;

static uint64 para_repl_complete_limit(const para_repl_source_cut_t *cuts, uint32 count)
{
    uint64 view = 0, limit = OG_INVALID_ID64;
    for (uint32 node = 0; node < count; node++) {
        if (cuts[node].lsn == 0 || cuts[node].lsn == OG_INVALID_ID64) {
            return 0;
        }
        view = MAX(view, cuts[node].view);
    }
    for (uint32 node = 0; node < count; node++) {
        if (!cuts[node].final || cuts[node].view != view) {
            limit = MIN(limit, cuts[node].lsn);
        }
    }
    return limit == OG_INVALID_ID64 ? 0 : limit;
}

static void para_repl_cache_publication(knl_session_t *session, const redo_mb_snapshot_t *snapshot, uint64 build)
{
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    if (build != session->kernel->db.ctrl.core.redo_build_id ||
        !__atomic_load_n(&ctx->files_ready, __ATOMIC_ACQUIRE) ||
        snapshot->sequence < ctx->para_cache_sequence[snapshot->identity.node_id]) {
        cm_spin_unlock(&ctx->lock);
        return;
    }
    uint32 source = snapshot->identity.node_id;
    ctx->para_cache_sequence[source] = snapshot->sequence;
    ctx->para_view[source].certified_lsn = (snapshot->flags & REDO_MB_CERTIFICATE) ? snapshot->frontier_lsn : 0;
    ctx->para_view[source].reason = PARA_REPL_REPAIR_NONE;
    if (snapshot->final_point.lfn > __atomic_load_n(&ctx->para_primary_view, __ATOMIC_RELAXED)) {
        __atomic_store_n(&ctx->para_primary_view, snapshot->final_point.lfn, __ATOMIC_RELEASE);
    }
    uint64 bit = UINT64_C(1) << snapshot->identity.node_id;
    bool32 final = (snapshot->flags & REDO_MB_FINAL) != 0;
    if (snapshot->flags & REDO_MB_REBUILD) {
        uint32 lane, reason;
        knl_securec_check(memcpy_sp(&lane, sizeof(lane), snapshot->last_batch_digest + PARA_REPL_REPAIR_LANE_OFFSET,
            sizeof(lane)));
        knl_securec_check(memcpy_sp(&reason, sizeof(reason), snapshot->last_batch_digest + PARA_REPL_REPAIR_REASON_OFFSET,
            sizeof(reason)));
        if (lane < session->kernel->db.ctrl.core.para_log_groups && reason < PARA_REPL_REPAIR_REASON_COUNT) {
            ctx->para_view[source].lane = lane;
            ctx->para_view[source].reason = reason;
        }
        __atomic_fetch_or(&ctx->para_repair_sources, bit, __ATOMIC_RELEASE);
    } else if (ctx->para_damage[snapshot->identity.node_id].reason == PARA_REPL_REPAIR_NONE) {
        __atomic_fetch_and(&ctx->para_repair_sources, ~bit, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&ctx->para_final_version[snapshot->identity.node_id],
        final ? snapshot->final_point.lfn : 0, __ATOMIC_RELEASE);
    /* Readiness is the complete published baseline, not an existing certificate.
     * Requiring CERTIFICATE here would prevent its first publication and would
     * deadlock re-certification after SWITCH revokes a covered file. */
    if (!final && !(snapshot->flags & REDO_MB_REBUILD)) {
        __atomic_fetch_or(&ctx->para_live_sources, bit, __ATOMIC_RELEASE);
    } else {
        __atomic_fetch_and(&ctx->para_live_sources, ~bit, __ATOMIC_RELEASE);
    }
    cm_spin_unlock(&ctx->lock);
}

void para_repl_reset_peer_state(knl_session_t *session)
{
    if (!para_log_dual_cluster_enabled(session)) {
        return;
    }
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    for (uint32 node = 0; node < OG_MAX_INSTANCES; node++) {
        ctx->para_cache_sequence[node] = 0;
        ctx->para_view[node].certified_lsn = 0;
        ctx->para_view[node].reason = PARA_REPL_REPAIR_NONE;
        __atomic_store_n(&ctx->para_final_version[node], 0, __ATOMIC_RELEASE);
        __atomic_store_n(&ctx->para_applied_lsn[node], 0, __ATOMIC_RELEASE);
        __atomic_store_n(&ctx->para_checkpoint_lsn[node], 0, __ATOMIC_RELEASE);
        ctx->para_damage[node].reason = PARA_REPL_REPAIR_NONE;
    }
    __atomic_store_n(&ctx->para_live_sources, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->para_complete_frontier, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->para_primary_view, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->para_repair_sources, 0, __ATOMIC_RELEASE);
    ctx->para_cache_time = 0;
    cm_spin_unlock(&ctx->lock);
}

/* Every receiving node needs this cache, including nodes that do not own the
 * replay/control merge. Never perform mailbox I/O in the network receive loop. */
status_t para_repl_refresh_peer_state(knl_session_t *session)
{
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        DB_STATUS(session) < DB_STATUS_MOUNT || !__atomic_load_n(&ctx->files_ready, __ATOMIC_ACQUIRE)) {
        return OG_SUCCESS;
    }
    cm_spin_lock(&ctx->lock, NULL);
    date_t now = cm_monotonic_now();
    if (now - ctx->para_cache_time < MICROSECS_PER_SECOND) {
        cm_spin_unlock(&ctx->lock);
        return OG_SUCCESS;
    }
    ctx->para_cache_time = now;
    cm_spin_unlock(&ctx->lock);
    uint64 build = session->kernel->db.ctrl.core.redo_build_id;
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) {
        return OG_ERROR;
    }
    status_t result = OG_SUCCESS;
    para_repl_source_cut_t cuts[OG_MAX_INSTANCES] = {0};
    for (uint32 node = 0; node < session->kernel->db.ctrl.core.node_count; node++) {
        cm_spin_lock(&ctx->lock, NULL);
        uint32 damage_reason = ctx->para_damage[node].reason;
        uint32 damage_lane = ctx->para_damage[node].lane;
        uint64 damage_owner = ctx->para_damage[node].owner;
        uint64 damage_build = ctx->para_damage[node].build;
        cm_spin_unlock(&ctx->lock);
        if (damage_reason != PARA_REPL_REPAIR_NONE) {
            (void)para_repl_report_damage(session, node, damage_lane, damage_reason, damage_owner, damage_build);
        }
        bool32 exists = OG_FALSE;
        status_t status = redo_mailbox_load(session, node, snapshot, &exists);
        if (build != session->kernel->db.ctrl.core.redo_build_id ||
            !__atomic_load_n(&ctx->files_ready, __ATOMIC_ACQUIRE)) {
            break;
        }
        if (status == OG_SUCCESS && exists && para_repl_mailbox_check(session, snapshot) == OG_SUCCESS) {
            para_repl_cache_publication(session, snapshot, build);
            log_point_t applied = {0};
            lrpl_read_dtc_curr_point(session, node, &applied);
            dtc_node_ctrl_t control;
            if (redo_mailbox_read_node(session, node, &control) == OG_SUCCESS) {
                __atomic_store_n(&ctx->para_checkpoint_lsn[node], control.rcy_point.lsn, __ATOMIC_RELEASE);
                /* On a receiving node that does not own replay, the persisted
                 * checkpoint is a conservative, cluster-visible applied cut. */
                applied.lsn = MAX(applied.lsn, control.rcy_point.lsn);
            }
            /* Do not expose the follower's raw local point while reading its
             * checkpoint. A transient regression would reset the apply watch. */
            __atomic_store_n(&ctx->para_applied_lsn[node], applied.lsn, __ATOMIC_RELEASE);
            cuts[node] = (para_repl_source_cut_t){snapshot->final_point.lfn,
                (snapshot->flags & REDO_MB_CERTIFICATE) ? snapshot->frontier_lsn : 0,
                (snapshot->flags & REDO_MB_FINAL) != 0};
        } else {
            cm_spin_lock(&ctx->lock, NULL);
            if (build == session->kernel->db.ctrl.core.redo_build_id &&
                __atomic_load_n(&ctx->files_ready, __ATOMIC_ACQUIRE)) {
                ctx->para_view[node].certified_lsn = 0;
                __atomic_store_n(&ctx->para_final_version[node], 0, __ATOMIC_RELEASE);
                __atomic_fetch_and(&ctx->para_live_sources, ~(UINT64_C(1) << node), __ATOMIC_RELEASE);
            }
            cm_spin_unlock(&ctx->lock);
            result = status == OG_SUCCESS && !exists ? result : OG_ERROR;
        }
    }
    uint64 limit = para_repl_receiver_needs_repair(session) ? 0 :
        para_repl_complete_limit(cuts, session->kernel->db.ctrl.core.node_count);
    cm_spin_lock(&ctx->lock, NULL);
    if (build == session->kernel->db.ctrl.core.redo_build_id && __atomic_load_n(&ctx->files_ready, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&ctx->para_complete_frontier, limit, __ATOMIC_RELEASE);
    }
    cm_spin_unlock(&ctx->lock);
    free(snapshot);
    return result;
}

static void para_repl_queue_damage(knl_session_t *session, uint32 source, uint32 lane, uint32 reason,
    uint64 owner, uint64 build)
{
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    if (build == session->kernel->db.ctrl.core.redo_build_id &&
        __atomic_load_n(&ctx->files_ready, __ATOMIC_ACQUIRE) && ctx->para_damage[source].reason == PARA_REPL_REPAIR_NONE) {
        ctx->para_damage[source].owner = owner;
        ctx->para_damage[source].build = build;
        ctx->para_damage[source].lane = lane;
        ctx->para_damage[source].reason = reason;
        __atomic_fetch_or(&ctx->para_repair_sources, UINT64_C(1) << source, __ATOMIC_RELEASE);
        __atomic_store_n(&ctx->para_complete_frontier, 0, __ATOMIC_RELEASE);
    }
    cm_spin_unlock(&ctx->lock);
}

status_t para_repl_report_damage(knl_session_t *session, uint32 source, uint32 lane, uint32 reason,
    uint64 owner_epoch, uint64 build_id)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        source >= session->kernel->db.ctrl.core.node_count || lane >= session->kernel->db.ctrl.core.para_log_groups ||
        reason == PARA_REPL_REPAIR_NONE || reason >= PARA_REPL_REPAIR_REASON_COUNT) {
        return OG_ERROR;
    }
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) {
        para_repl_queue_damage(session, source, lane, reason, owner_epoch, build_id);
        return OG_ERROR;
    }
    status_t status = OG_EAGAIN;
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    for (uint32 retry = 0; retry < 3; retry++) {
        bool32 exists = OG_FALSE;
        status = redo_mailbox_load(session, source, snapshot, &exists);
        if (status == OG_SUCCESS && exists && build_id == session->kernel->db.ctrl.core.redo_build_id &&
            snapshot->owner_epoch == owner_epoch) {
            /* Replay corruption can be reported while read_latch S is held.
             * Queue a busy validation for the background publisher instead of
             * waiting for a checkpoint's ctrl_lock with the read latch pinned. */
            status = para_repl_mailbox_try_check(session, snapshot);
        }
        if (status != OG_SUCCESS || !exists || build_id != session->kernel->db.ctrl.core.redo_build_id ||
            snapshot->owner_epoch != owner_epoch) {
            if (status != OG_SUCCESS) {
                /* The caller already diagnosed a published range. A temporary
                 * failure to reload control files must not lose that report. */
                para_repl_queue_damage(session, source, lane, reason, owner_epoch, build_id);
            }
            if (status == OG_SUCCESS && (build_id != session->kernel->db.ctrl.core.redo_build_id ||
                (exists && snapshot->owner_epoch != owner_epoch))) {
                cm_spin_lock(&ctx->lock, NULL);
                if (ctx->para_damage[source].owner == owner_epoch && ctx->para_damage[source].build == build_id) {
                    ctx->para_damage[source].reason = PARA_REPL_REPAIR_NONE;
                }
                cm_spin_unlock(&ctx->lock);
            }
            status = status == OG_SUCCESS ? OG_EAGAIN : status;
            break;
        }
        cm_spin_lock(&ctx->lock, NULL);
        ctx->para_damage[source].owner = owner_epoch;
        ctx->para_damage[source].build = build_id;
        ctx->para_damage[source].lane = lane;
        ctx->para_damage[source].reason = reason;
        __atomic_fetch_or(&ctx->para_repair_sources, UINT64_C(1) << source, __ATOMIC_RELEASE);
        __atomic_store_n(&ctx->para_complete_frontier, 0, __ATOMIC_RELEASE);
        cm_spin_unlock(&ctx->lock);
        if (snapshot->flags & REDO_MB_REBUILD) {
            para_repl_cache_publication(session, snapshot, build_id);
            status = OG_SUCCESS;
            break;
        }
        snapshot->flags = (snapshot->flags | REDO_MB_REBUILD) & ~(REDO_MB_CERTIFICATE | REDO_MB_FINAL);
        knl_securec_check(memcpy_sp(snapshot->last_batch_digest + PARA_REPL_REPAIR_LANE_OFFSET,
            sizeof(snapshot->last_batch_digest) - PARA_REPL_REPAIR_LANE_OFFSET, &lane, sizeof(lane)));
        knl_securec_check(memcpy_sp(snapshot->last_batch_digest + PARA_REPL_REPAIR_REASON_OFFSET,
            sizeof(snapshot->last_batch_digest) - PARA_REPL_REPAIR_REASON_OFFSET, &reason, sizeof(reason)));
        status = redo_mailbox_save_repair(session, snapshot, build_id);
        if (status == OG_SUCCESS) {
            para_repl_cache_publication(session, snapshot, build_id);
            break;
        }
        /* A concurrent receiver publication may win; reload before retrying.
         * save serializes every parallel publisher across standby instances. */
    }
    if (status == OG_SUCCESS) {
        cm_spin_lock(&ctx->lock, NULL);
        if (ctx->para_damage[source].owner == owner_epoch && ctx->para_damage[source].build == build_id) {
            ctx->para_damage[source].reason = PARA_REPL_REPAIR_NONE;
        }
        cm_spin_unlock(&ctx->lock);
    }
    free(snapshot);
    return status;
}

status_t para_repl_reuse_checkpoint(knl_session_t *session, const redo_mb_snapshot_t *snapshot)
{
    if (!para_log_dual_cluster_enabled(session) || !(snapshot->flags & REDO_MB_PARALLEL)) {
        return OG_ERROR;
    }
    uint64 demand;
    knl_securec_check(memcpy_sp(&demand, sizeof(demand),
        snapshot->last_batch_digest + PARA_REPL_REUSE_LSN_OFFSET, sizeof(demand)));
    if (demand == OG_INVALID_ID64) {
        return OG_ERROR;
    }
    if (snapshot->flags & (REDO_MB_REBUILD | REDO_MB_FINAL)) {
        demand = 0;
    }
    log_point_t target = {0};
    target.lsn = target.lfn = demand;
    return ckpt_request_reuse(session, snapshot->identity.node_id, demand == 0 ? NULL : &target);
}

static status_t para_repl_mailbox_check_impl(knl_session_t *session, const redo_mb_snapshot_t *snapshot,
    bool32 nowait)
{
    if (!para_log_dual_cluster_enabled(session) || !(snapshot->flags & REDO_MB_PARALLEL) ||
        redo_mb_validate(snapshot) != REDO_MB_OK) {
        return OG_ERROR;
    }
    para_repl_layout_t *layout = malloc(sizeof(*layout));
    if (layout == NULL) {
        return OG_ERROR;
    }
    status_t status = nowait ? para_repl_try_load_layout(session, snapshot->identity.node_id, layout) :
        para_repl_load_layout(session, snapshot->identity.node_id, OG_FALSE, layout);
    if (status != OG_SUCCESS) {
        free(layout);
        return status;
    }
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
            if ((snapshot->flags & REDO_MB_FINAL) &&
                (!(file->last_lfn & REDO_MB_PARA_CURRENT) ||
                 (file->last_lfn & REDO_MB_PARA_BLOCK_MASK) != file->committed_end)) {
                status = OG_ERROR;
                break;
            }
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

status_t para_repl_mailbox_check(knl_session_t *session, const redo_mb_snapshot_t *snapshot)
{
    return para_repl_mailbox_check_impl(session, snapshot, OG_FALSE);
}

status_t para_repl_mailbox_try_check(knl_session_t *session, const redo_mb_snapshot_t *snapshot)
{
    return para_repl_mailbox_check_impl(session, snapshot, OG_TRUE);
}

status_t para_repl_mailbox_apply(knl_session_t *session, const redo_mb_snapshot_t *snapshot)
{
    uint64 build = session->kernel->db.ctrl.core.redo_build_id;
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
    para_repl_cache_publication(session, snapshot, build);
    return OG_SUCCESS;
}

bool32 para_repl_publication_covers(const redo_mb_snapshot_t *snapshot, uint64 limit, uint64 view)
{
    if (limit == 0 || limit == OG_INVALID_ID64 ||
        snapshot->frontier_lsn == 0 || snapshot->frontier_lsn == OG_INVALID_ID64 ||
        (snapshot->flags & (REDO_MB_PARALLEL | REDO_MB_CERTIFICATE | REDO_MB_REBUILD)) !=
            (REDO_MB_PARALLEL | REDO_MB_CERTIFICATE)) {
        return OG_FALSE;
    }
    /* A terminal source proves its own lane tails, not a fictitious higher LSN.
     * Only the lifetime selected for this admission can release the global gate. */
    if (snapshot->flags & REDO_MB_FINAL) {
        return view != 0 && view != OG_INVALID_ID64 && snapshot->final_point.lfn == view;
    }
    /* Verified BUILD installs a nonterminal certificate before any primary
     * membership handshake. That durable baseline does not require a view. */
    return snapshot->frontier_lsn >= limit;
}

status_t para_repl_mailbox_cut(knl_session_t *session, uint64 *limit, uint64 *view)
{
    /* Never expose a partial minimum when a later source is missing or broken.
     * Recovery may use zero to decide whether admission must continue waiting. */
    *limit = 0;
    *view = 0;
    if (para_repl_receiver_needs_repair(session)) {
        return OG_EAGAIN;
    }
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) {
        return OG_ERROR;
    }
    para_repl_source_cut_t cuts[OG_MAX_INSTANCES] = {0};
    for (uint32 node = 0; node < session->kernel->db.ctrl.core.node_count; node++) {
        bool32 exists;
        status_t status = redo_mailbox_load(session, node, snapshot, &exists);
        if (status != OG_SUCCESS) {
            free(snapshot);
            return status == OG_TIMEDOUT ? OG_EAGAIN : status;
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
        cuts[node] = (para_repl_source_cut_t){snapshot->final_point.lfn, snapshot->frontier_lsn,
            (snapshot->flags & REDO_MB_FINAL) != 0};
    }
    free(snapshot);
    uint64 complete = para_repl_complete_limit(cuts, session->kernel->db.ctrl.core.node_count);
    if (complete == 0) {
        return OG_EAGAIN;
    }
    *limit = complete;
    for (uint32 node = 0; node < session->kernel->db.ctrl.core.node_count; node++) {
        *view = MAX(*view, cuts[node].view);
    }
    return OG_SUCCESS;
}

status_t para_repl_mailbox_limit(knl_session_t *session, uint64 *limit)
{
    uint64 view;
    return para_repl_mailbox_cut(session, limit, &view);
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
