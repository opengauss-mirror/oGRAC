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
 * -------------------------------------------------------------------------
 *
 * knl_redo_source.c
 *
 *
 * IDENTIFICATION
 * src/kernel/persist/knl_redo_source.c
 *
 * -------------------------------------------------------------------------
 */
#include "knl_persist_module.h"
#include "knl_database.h"
#include "knl_redo_source.h"
#include "knl_redo_mailbox.h"
#include "knl_context.h"
#include "knl_db_ctrl.h"
#include "dtc_database.h"
#include "dtc_dls.h"
#include "rc_reform.h"
#include "cm_dbs_intf.h"

#define REDO_FINAL_RETRY_US 100000

bool32 redo_source_uses_recovery_lrp(knl_session_t *session)
{
    database_t *db = &session->kernel->db;
    /* BUILD restores core control before mount sets cluster_ready. */
    return db_dual_cluster_standby(session) && db->ctrl.core.clustered && !DB_CLUSTER_NO_CMS &&
        !cm_dbs_is_enable_dbs() && !db->recover_for_restore && !ENABLE_PARA_LOG_FLUSH(session) &&
        db->ctrl.core.node_count > 1;
}

void redo_source_init(knl_session_t *session)
{
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    errno_t ret = memset_sp(ctx, sizeof(*ctx), 0, sizeof(*ctx));
    knl_securec_check(ret);
    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        dls_init_spinlock(&ctx->writer_lock[i], DR_TYPE_DATABASE, DR_ID_DATABASE_CTRL, i + 2);
        dls_init_latch(&ctx->recovery_lrp_latch[i], DR_TYPE_DATABASE, DR_ID_DATABASE_CTRL, OG_MAX_INSTANCES + i + 2);
        dls_init_latch(&ctx->para_publication_latch[i], DR_TYPE_DATABASE, DR_ID_DATABASE_CTRL,
            2 * OG_MAX_INSTANCES + i + 2);
    }
}

/* Called and returned with ctx->lock held, including on lock contention. */
static status_t redo_source_reserve_writer(knl_session_t *session, uint32 node_id, bool32 local)
{
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    redo_source_state_t *source = &ctx->sources[node_id];
    if (source->writer_reserved && source->writer_lock_local && !local) {
        source->writer_reserved = OG_FALSE;
        cm_spin_unlock(&ctx->writer_lock[node_id].lock);
    }
    if (source->writer_reserved || session->kernel->db.ctrl.pages == NULL ||
        session->kernel->db.ctrlfiles.count == 0) {
        return OG_SUCCESS;
    }
    cm_spin_unlock(&ctx->lock);
    bool32 acquired = local ? cm_spin_try_lock(&ctx->writer_lock[node_id].lock) :
        dls_spin_try_lock(session, &ctx->writer_lock[node_id]);
    cm_spin_lock(&ctx->lock, NULL);
    if (!acquired) {
        OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[REDO SOURCE] source %u writer reservation busy, retry bind", node_id);
        return OG_EAGAIN;
    }
    source->writer_reserved = OG_TRUE;
    source->writer_lock_local = local;
    return OG_SUCCESS;
}

static status_t redo_source_begin_write_internal(knl_session_t *session, uint32 node_id, uint64 *generation,
                                                 bool32 handoff, bool32 switchover)
{
    if (node_id >= OG_MAX_INSTANCES || generation == NULL) {
        return OG_ERROR;
    }
    *generation = 0;
    if (switchover && (!DB_IS_PRIMARY(&session->kernel->db) || node_id != session->kernel->id)) {
        return OG_ERROR;
    }
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    bool32 local = DB_CLUSTER_NO_CMS || !session->kernel->attr.clustered ||
        session->kernel->db.status < DB_STATUS_MOUNT;
    cm_spin_lock(&ctx->lock, NULL);
    /*
     * BUILD owns the source files until it has installed the verified layout.
     * Runtime RFS binds must wait for that handoff instead of racing it; the
     * bind caller retries OG_EAGAIN while the barrier is active.
     */
    if (!handoff && ctx->handoff_in_progress) {
        cm_spin_unlock(&ctx->lock);
        return OG_EAGAIN;
    }
    if (ctx->sources[node_id].writer_reserved && ctx->sources[node_id].writer_lock_local && !local) {
        /* A fresh bind retires the pre-MOUNT writer lifecycle. */
        ctx->sources[node_id].writer_refs = 0;
        __atomic_store_n(&ctx->sources[node_id].writer_active, OG_FALSE, __ATOMIC_RELEASE);
    }
    status_t status = redo_source_reserve_writer(session, node_id, local);
    if (status != OG_SUCCESS) {
        cm_spin_unlock(&ctx->lock);
        return status;
    }
    redo_source_state_t *source = &ctx->sources[node_id];
    bool32 reconnect = source->writer_refs == 0;
    source->writer_refs++;
    if (reconnect) {
        /*
         * writer_active only says that a sender socket is present.  The new
         * connection may not have published the source frontier yet, so keep
         * the replay barrier at this source's last applied point until a
         * drained frontier proves that the reconnect has been observed.
         */
        __atomic_store_n(&source->writer_synced, OG_FALSE, __ATOMIC_RELEASE);
        OG_LOG_RUN_INF("[REDO SOURCE] writer attached node=%u refs=%u generation=%llu synced=0",
                       node_id, source->writer_refs,
                       (unsigned long long)(source->file_generation + 1));
        source->file_generation++;
        if (source->file_generation == 0) {
            source->file_generation++;
        }
        source->writer_drained = OG_FALSE;
        __atomic_fetch_and(&ctx->pending_final_mask, ~((uint64)1 << node_id), __ATOMIC_RELEASE);
    }
    source->rotation_blocked = OG_FALSE;
    __atomic_store_n(&source->writer_active, OG_TRUE, __ATOMIC_RELEASE);
    /*
     * file_generation names the storage-writer lifecycle, not each reference.
     * BUILD handoff and other short-lived readers may add a reference while
     * the receiver is already publishing the same files.  Bumping the
     * generation for those references strands the active receiver on the
     * previous generation and makes every layout/frontier publication fail.
     */
    uint64 token = source->file_generation;
    cm_spin_unlock(&ctx->lock);

    uint64 runtime_id = ((uint64)session->kernel->db.ctrl.core.dbid << 32) |
        ((uint64)session->kernel->db.ctrl.core.cluster_epoch + 1);
    if (!switchover && DB_IS_CLUSTER(session) && DB_STATUS(session) >= DB_STATUS_MOUNT &&
        session->kernel->db.ctrl.pages != NULL && session->kernel->db.ctrlfiles.count != 0) {
        redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
        if (snapshot == NULL) {
            status = OG_ERROR;
        } else {
            bool32 exists = OG_FALSE;
            status = redo_mailbox_recover(session, node_id, snapshot, &exists);
            if (status == OG_SUCCESS && exists && (snapshot->flags & REDO_MB_FINAL) && !switchover &&
                !(para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db) &&
                  (snapshot->flags & REDO_MB_PARALLEL))) {
                status = OG_ERROR;
            }
            free(snapshot);
        }
    }
    if (status == OG_SUCCESS) {
        cm_spin_lock(&ctx->lock, NULL);
        source->writer_runtime_id = runtime_id;
        source->writer_epoch = session->kernel->db.ctrl.core.cluster_epoch;
        cm_spin_unlock(&ctx->lock);
        *generation = token;
    } else {
        redo_source_end_write(session, node_id, token);
    }
    return status;
}

status_t redo_source_begin_write(knl_session_t *session, uint32 node_id, uint64 *generation)
{
    return redo_source_begin_write_internal(session, node_id, generation, OG_FALSE, OG_FALSE);
}

status_t redo_source_begin_write_handoff(knl_session_t *session, uint32 node_id, uint64 *generation)
{
    return redo_source_begin_write_internal(session, node_id, generation, OG_TRUE, OG_FALSE);
}

status_t redo_source_begin_write_switchover(knl_session_t *session, uint32 node_id, uint64 *generation)
{
    return redo_source_begin_write_internal(session, node_id, generation, OG_TRUE, OG_TRUE);
}

/* Upgrade a startup bind without adding a reference or replacing its generation. */
status_t redo_source_ensure_writer(knl_session_t *session, uint32 node_id, uint64 generation)
{
    if (node_id >= OG_MAX_INSTANCES || generation == 0) {
        return OG_ERROR;
    }
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    redo_source_state_t *source = &ctx->sources[node_id];
    if (source->file_generation != generation || source->writer_refs == 0) {
        cm_spin_unlock(&ctx->lock);
        return OG_ERROR;
    }
    if (DB_CLUSTER_NO_CMS || !session->kernel->attr.clustered) {
        cm_spin_unlock(&ctx->lock);
        return OG_SUCCESS;
    }
    if (session->kernel->db.status < DB_STATUS_MOUNT || session->kernel->db.ctrl.pages == NULL ||
        session->kernel->db.ctrlfiles.count == 0) {
        cm_spin_unlock(&ctx->lock);
        return OG_EAGAIN;
    }
    status_t status = redo_source_reserve_writer(session, node_id, OG_FALSE);
    cm_spin_unlock(&ctx->lock);
    return status;
}

void redo_source_end_write(knl_session_t *session, uint32 node_id, uint64 generation)
{
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    bool32 release = OG_FALSE;
    bool32 local = OG_FALSE;
    cm_spin_lock(&ctx->lock, NULL);
    redo_source_state_t *source = &ctx->sources[node_id];
    if (generation == 0 || source->file_generation != generation) {
        cm_spin_unlock(&ctx->lock);
        return;
    }
    if (source->writer_refs > 0) {
        source->writer_refs--;
    }
    __atomic_store_n(&source->writer_active, source->writer_refs != 0, __ATOMIC_RELEASE);
    if (source->writer_refs == 0) {
        OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[REDO SOURCE] writer detached node=%u generation=%llu synced=%u rotation_blocked=%u",
            node_id, (unsigned long long)generation, (uint32)source->writer_synced,
            (uint32)source->rotation_blocked);
    }
    if (source->writer_reserved && source->writer_refs == 0 &&
        (__atomic_load_n(&ctx->pending_final_mask, __ATOMIC_ACQUIRE) & ((uint64)1 << node_id)) == 0) {
        release = OG_TRUE;
        local = source->writer_lock_local;
        source->writer_reserved = OG_FALSE;
    }
    cm_spin_unlock(&ctx->lock);
    if (release) {
        if (local) {
            cm_spin_unlock(&ctx->writer_lock[node_id].lock);
        } else {
            dls_spin_unlock(session, &ctx->writer_lock[node_id]);
        }
    }
}

bool32 redo_source_writer_active(knl_session_t *session, uint32 node_id)
{
    if (session == NULL || node_id >= OG_MAX_INSTANCES) {
        return OG_FALSE;
    }
    return __atomic_load_n(&session->kernel->redo_source_ctx.sources[node_id].writer_active, __ATOMIC_ACQUIRE);
}

bool32 redo_source_writer_synced(knl_session_t *session, uint32 node_id)
{
    if (session == NULL || node_id >= OG_MAX_INSTANCES) {
        return OG_FALSE;
    }
    return __atomic_load_n(&session->kernel->redo_source_ctx.sources[node_id].writer_synced, __ATOMIC_ACQUIRE);
}

uint64 redo_source_writer_generation(knl_session_t *session, uint32 node_id)
{
    if (session == NULL || node_id >= OG_MAX_INSTANCES) {
        return 0;
    }
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    uint64 generation = ctx->sources[node_id].file_generation;
    cm_spin_unlock(&ctx->lock);
    return generation;
}

status_t redo_source_mark_writer_synced(knl_session_t *session, uint32 node_id, uint64 generation, uint64 lsn)
{
    if (session == NULL || node_id >= OG_MAX_INSTANCES || generation == 0) {
        return OG_ERROR;
    }
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    bool32 transitioned = OG_FALSE;
    bool32 matched = OG_FALSE;

    cm_spin_lock(&ctx->lock, NULL);
    redo_source_state_t *source = &ctx->sources[node_id];
    if (source->file_generation == generation && source->writer_active) {
        matched = OG_TRUE;
        transitioned = !source->writer_synced;
        __atomic_store_n(&source->writer_synced, OG_TRUE, __ATOMIC_RELEASE);
    }
    cm_spin_unlock(&ctx->lock);
    if (!matched) {
        return OG_ERROR;
    }
    if (transitioned) {
        OG_LOG_RUN_INF("[REDO SOURCE] writer synced node=%u generation=%llu lsn=%llu reason=drained-heartbeat",
                       node_id, (unsigned long long)generation, (unsigned long long)lsn);
    }
    return OG_SUCCESS;
}

bool32 redo_source_rotation_blocked(knl_session_t *session, uint32 node_id)
{
    if (session == NULL || node_id >= OG_MAX_INSTANCES) {
        return OG_FALSE;
    }
    return __atomic_load_n(&session->kernel->redo_source_ctx.sources[node_id].rotation_blocked,
                           __ATOMIC_ACQUIRE);
}

void redo_source_set_rotation_blocked(knl_session_t *session, uint32 node_id, bool32 blocked)
{
    if (session == NULL || node_id >= OG_MAX_INSTANCES) {
        return;
    }
    bool32 old = __atomic_exchange_n(&session->kernel->redo_source_ctx.sources[node_id].rotation_blocked,
                                     blocked, __ATOMIC_ACQ_REL);
    if (old != blocked) {
        OG_LOG_RUN_INF("[REDO SOURCE] rotation state node=%u old=%u new=%u writer_active=%u synced=%u",
                       node_id, (uint32)old, (uint32)blocked,
                       (uint32)redo_source_writer_active(session, node_id),
                       (uint32)redo_source_writer_synced(session, node_id));
    }
}

void redo_source_set_drained(knl_session_t *session, uint32 node_id, uint64 generation, bool32 drained)
{
    if (node_id >= OG_MAX_INSTANCES || generation == 0) {
        return;
    }
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    if (ctx->sources[node_id].file_generation == generation) {
        ctx->sources[node_id].requires_drain = OG_TRUE;
        ctx->sources[node_id].writer_drained = drained;
    }
    cm_spin_unlock(&ctx->lock);
}

static uint64 redo_source_file_generation(knl_session_t *session, uint32 node_id)
{
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    uint64 generation = ctx->sources[node_id].file_generation;
    cm_spin_unlock(&ctx->lock);
    return generation;
}

void redo_source_lock_files(knl_session_t *session, uint32 node_id)
{
    if (node_id == session->kernel->id) {
        log_lock_logfile(session);
    } else {
        cm_spin_lock(&session->kernel->redo_source_ctx.file_lock[node_id], NULL);
    }
}

void redo_source_unlock_files(knl_session_t *session, uint32 node_id)
{
    if (node_id == session->kernel->id) {
        log_unlock_logfile(session);
    } else {
        cm_spin_unlock(&session->kernel->redo_source_ctx.file_lock[node_id]);
    }
}

status_t redo_source_enter_read(knl_session_t *session, uint32 node_id, const log_point_t *point)
{
    redo_source_context_t *context = &session->kernel->redo_source_ctx;
    cm_latch_s(&context->read_latch[node_id], session->id, OG_FALSE, NULL);
    log_point_t checkpoint = dtc_get_ctrl(session, node_id)->rcy_point;
    log_point_t requested = *point;
    if (log_cmp_point(&requested, &context->read_floor[node_id]) < 0 || log_cmp_point(&requested, &checkpoint) < 0) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[REDO SOURCE] read entry rejected node=%u requested=%u-%u/%u/%llu "
            "floor=%u-%u/%u/%llu checkpoint=%u-%u/%u/%llu",
            node_id, requested.rst_id, requested.asn, requested.block_id,
            (unsigned long long)requested.lfn, context->read_floor[node_id].rst_id,
            context->read_floor[node_id].asn, context->read_floor[node_id].block_id,
            (unsigned long long)context->read_floor[node_id].lfn, checkpoint.rst_id,
            checkpoint.asn, checkpoint.block_id, (unsigned long long)checkpoint.lfn);
        cm_unlatch(&context->read_latch[node_id], NULL);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

void redo_source_leave_read(knl_session_t *session, uint32 node_id)
{
    cm_unlatch(&session->kernel->redo_source_ctx.read_latch[node_id], NULL);
}

status_t redo_source_checkpoint_lock(knl_session_t *session, uint32 node_id, const log_point_t *point)
{
    redo_source_context_t *context = &session->kernel->redo_source_ctx;
    cm_latch_x(&context->read_latch[node_id], session->id, NULL);
    log_point_t requested = *point;
    if (log_cmp_point(&requested, &context->read_floor[node_id]) < 0) {
        cm_unlatch(&context->read_latch[node_id], NULL);
        return OG_ERROR;
    }
    context->read_floor[node_id] = *point;
    return OG_SUCCESS;
}

void redo_source_checkpoint_unlock(knl_session_t *session, uint32 node_id)
{
    cm_unlatch(&session->kernel->redo_source_ctx.read_latch[node_id], NULL);
}

void redo_source_install_file_head(knl_session_t *session, uint32 node_id, log_file_t *file,
    const log_file_head_t *head)
{
    redo_source_lock_files(session, node_id);
    file->head = *head;
    redo_source_unlock_files(session, node_id);
}

status_t redo_source_read_frontiers(knl_session_t *session, redo_frontier_snapshot_t *snapshot)
{
    errno_t ret = memset_sp(snapshot, sizeof(*snapshot), 0, sizeof(*snapshot));
    knl_securec_check(ret);
    snapshot->cluster_epoch = session->kernel->db.ctrl.core.cluster_epoch;
    snapshot->runtime_id = ((uint64)session->kernel->db.ctrl.core.dbid << 32) |
        ((uint64)snapshot->cluster_epoch + 1);
    redo_mb_snapshot_t *source = malloc(sizeof(*source));
    if (source == NULL) {
        return OG_ERROR;
    }
    status_t status = OG_SUCCESS;
    for (uint32 node_id = 0; node_id < session->kernel->db.ctrl.core.node_count; node_id++) {
        bool32 exists = OG_FALSE;
        if (redo_mailbox_load(session, node_id, source, &exists) != OG_SUCCESS) {
            status = OG_ERROR;
            break;
        }
        if (!exists) {
            continue;
        }
        redo_mailbox_project_frontier(source, snapshot);
    }
    free(source);
    return status;
}

static status_t redo_source_publish_layout_internal(knl_session_t *session, uint32 node_id, uint64 generation,
    logfile_set_t *files, uint32 current, uint32 active, const log_point_t *receive, const uint64 *last_lfn,
    bool32 switchover)
{
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;

    if (node_id >= OG_MAX_INSTANCES || files == NULL || files->logfile_hwm == 0 ||
        files->logfile_hwm > OG_MAX_LOG_FILES || current >= files->logfile_hwm || active >= files->logfile_hwm ||
        (generation != 0 && redo_source_file_generation(session, node_id) != generation)) {
        return OG_ERROR;
    }
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) {
        return OG_ERROR;
    }
    bool32 exists = OG_FALSE;
    status_t status = OG_SUCCESS;
    if (!switchover) {
        status = redo_mailbox_load(session, node_id, snapshot, &exists);
    }
    if (status != OG_SUCCESS) {
        free(snapshot);
        return status;
    }
    if (switchover) {
        errno_t ret = memset_sp(snapshot, sizeof(*snapshot), 0, sizeof(*snapshot));
        knl_securec_check(ret);
        redo_mailbox_identity(session, node_id, &snapshot->identity);
        snapshot->owner_epoch = 1; /* New lifetime; never inherit the retired receiver state. */
        snapshot->flags = REDO_MB_INITIALIZED | REDO_MB_CONTINUOUS;
        /* This is a new receiver owner and a freshly verified file layout;
         * both durable and continuous cursors start at the frozen cut. */
        snapshot->receive_end = *receive;
        snapshot->continuous_end = *receive;
    } else if (!exists) {
        errno_t ret = memset_sp(snapshot, sizeof(*snapshot), 0, sizeof(*snapshot));
        knl_securec_check(ret);
        redo_mailbox_identity(session, node_id, &snapshot->identity);
        snapshot->owner_epoch = 1;
        snapshot->flags = REDO_MB_INITIALIZED | REDO_MB_CONTINUOUS;
        snapshot->receive_end = *receive;
        snapshot->continuous_end = *receive;
    }
    snapshot->file_hwm = files->logfile_hwm;
    snapshot->current_file = current;
    snapshot->active_file = active;
    if (!(snapshot->flags & REDO_MB_CONTINUOUS)) {
        /* Legacy snapshots had only the high watermark. Keep it as the
         * initial cursor, but require a fresh certificate after migration. */
        snapshot->continuous_end = snapshot->receive_end;
        snapshot->flags |= REDO_MB_CONTINUOUS;
        snapshot->flags &= ~REDO_MB_CERTIFICATE;
        snapshot->frontier_lsn = 0;
    }
    if (redo_mb_point_compare(receive, &snapshot->receive_end) > 0 ||
        receive->lfn > snapshot->receive_end.lfn) {
        snapshot->receive_end = *receive;
    }
    dtc_node_ctrl_t node;
    if (redo_mailbox_read_node(session, node_id, &node) != OG_SUCCESS) {
        free(snapshot);
        return OG_ERROR;
    }
    for (uint32 file_id = 0; file_id < files->logfile_hwm; file_id++) {
        log_file_t *file = &files->items[file_id];
        redo_mb_file_t *published = &snapshot->files[file_id];
        if (file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg)) {
            published->flags = REDO_MB_FILE_DROPPED;
            continue;
        }
        if (file->ctrl->block_size == 0 || file->ctrl->type == DEV_TYPE_ULOG) {
            free(snapshot);
            return OG_ERROR;
        }
        uint32 header_blocks = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size) / file->ctrl->block_size;
        uint32 end = (uint32)(file->head.write_pos / file->ctrl->block_size);
        bool32 same = published->rst_id == file->head.rst_id && published->asn == file->head.asn &&
            published->valid_begin != 0;
        published->rst_id = file->head.rst_id;
        published->asn = file->head.asn;
        published->valid_begin = same ? published->valid_begin : header_blocks;
        published->committed_end = MAX(end, published->valid_begin);
        if (!same && LOG_POINT_FILE_EQUAL(node.rcy_point, file->head) &&
            node.rcy_point.block_id > header_blocks && node.rcy_point.block_id <= published->committed_end) {
            published->valid_begin = node.rcy_point.block_id;
        }
        if (file->ctrl->status == LOG_FILE_INACTIVE) {
            published->valid_begin = header_blocks;
            published->committed_end = header_blocks;
            published->last_lfn = 0;
            published->flags = REDO_MB_FILE_EMPTY;
            continue;
        }
        published->last_lfn = last_lfn == NULL ? 0 : last_lfn[file_id];
        if (file_id == current && LOG_POINT_FILE_EQUAL(*receive, file->head)) {
            published->last_lfn = receive->lfn;
            published->committed_end = receive->block_id;
        }
        if (published->committed_end == published->valid_begin) {
            published->flags = REDO_MB_FILE_EMPTY;
            published->last_lfn = 0;
            if (file_id == current && file->head.asn != OG_INVALID_ASN) {
                published->flags |= REDO_MB_FILE_READY;
            }
        } else if (file->head.asn != OG_INVALID_ASN) {
            published->flags = REDO_MB_FILE_READY | (file_id == current ? 0 : REDO_MB_FILE_SEALED);
            if (published->last_lfn == 0 && (node.rcy_point.rst_id > file->head.rst_id ||
                (node.rcy_point.rst_id == file->head.rst_id && node.rcy_point.asn > file->head.asn))) {
                published->last_lfn = node.rcy_point.lfn;
            }
        } else {
            published->flags = REDO_MB_FILE_RETIRED;
        }
    }
    log_file_head_t head = files->items[current].head;
    log_head_set_file_id(&head, current);
    log_calc_head_checksum(session, &head);
    errno_t ret = memcpy_sp(snapshot->current_head, sizeof(snapshot->current_head), &head, sizeof(head));
    knl_securec_check(ret);
    status = switchover ? redo_mailbox_init_switchover(session, generation, snapshot) :
        redo_mailbox_save(session, snapshot);
    if (status == OG_SUCCESS && generation != 0 && DB_NOT_READY(session)) {
        /*
         * During BUILD/OPEN recovery the sender heartbeat is not consumed yet.
         * A complete-file layout published by the receiver's file
         * initialization is the recovery connection's synchronization point;
         * blocking on a drained heartbeat here would gate the last few LSNs
         * forever.  OPEN-time reconnects still require a drained writer
         * frontier.
         */
        cm_spin_lock(&ctx->lock, NULL);
        if (ctx->sources[node_id].file_generation == generation) {
            __atomic_store_n(&ctx->sources[node_id].writer_synced, OG_TRUE, __ATOMIC_RELEASE);
        }
        cm_spin_unlock(&ctx->lock);
    }
    free(snapshot);
    return status;
}

status_t redo_source_publish_layout(knl_session_t *session, uint32 node_id, uint64 generation,
    logfile_set_t *files, uint32 current, uint32 active, const log_point_t *receive, const uint64 *last_lfn)
{
    return redo_source_publish_layout_internal(session, node_id, generation, files, current, active, receive,
        last_lfn, OG_FALSE);
}

status_t redo_source_publish_switchover_layout(knl_session_t *session, uint32 node_id, uint64 generation,
    logfile_set_t *files, uint32 current, uint32 active, const log_point_t *receive, const uint64 *last_lfn)
{
    return redo_source_publish_layout_internal(session, node_id, generation, files, current, active, receive,
        last_lfn, OG_TRUE);
}

status_t redo_source_reset_frontiers(knl_session_t *session)
{
    redo_source_context_t *context = &session->kernel->redo_source_ctx;
    /* Primary -> standby starts a new consumer lifetime, including on a
     * second switchover in the same process. Reload durable node controls
     * before publishing any of this lifetime's layouts to recovery. */
    cm_latch_x(&context->consumer_latch, session->id, NULL);
    for (uint32 node_id = 0; node_id < session->kernel->db.ctrl.core.node_count; node_id++) {
        context->consumer_sequence[node_id] = 0;
        context->consumer_layout_dirty[node_id] = OG_TRUE;
    }
    context->runtime_prepared = OG_TRUE;
    cm_unlatch(&context->consumer_latch, NULL);
    return OG_SUCCESS;
}

status_t redo_source_prepare_replay(knl_session_t *session, bool32 takeover)
{
    (void)takeover;
    if (!db_dual_cluster_enabled(session)) {
        return OG_SUCCESS;
    }
    session->kernel->redo_source_ctx.runtime_prepared = OG_TRUE;
    return OG_SUCCESS;
}

static status_t redo_frontier_write(knl_session_t *session, uint32 node_id, uint64 generation,
    uint64 lsn, bool32 valid)
{
    if (node_id >= OG_MAX_INSTANCES || (generation != 0 &&
        redo_source_file_generation(session, node_id) != generation)) {
        return OG_ERROR;
    }
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    bool32 incomplete = valid && lsn == OG_INVALID_ID64 && ctx->sources[node_id].requires_drain &&
        !ctx->sources[node_id].writer_drained;
    cm_spin_unlock(&ctx->lock);
    if (incomplete) {
        return OG_ERROR;
    }
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) {
        return OG_ERROR;
    }
    bool32 exists = OG_FALSE;
    status_t status = redo_mailbox_load(session, node_id, snapshot, &exists);
    if (status == OG_SUCCESS && !exists) {
        status = OG_ERROR;
    }
    if (status == OG_SUCCESS && exists) {
        if (valid && (snapshot->flags & REDO_MB_REBUILD)) {
            /* A drained connection cannot certify the old high watermark
             * while this source's contiguous prefix is being reconstructed. */
            status = OG_ERROR;
        }
    }
    if (status == OG_SUCCESS && exists) {
        if (valid) {
            if (lsn == OG_INVALID_ID64) {
                snapshot->flags |= REDO_MB_FINAL;
                snapshot->final_point = (snapshot->flags & REDO_MB_CONTINUOUS) ?
                    snapshot->continuous_end : snapshot->receive_end;
            } else {
                snapshot->flags |= REDO_MB_CERTIFICATE;
                snapshot->frontier_lsn = MAX(snapshot->frontier_lsn, lsn);
                snapshot->covered_point = (snapshot->flags & REDO_MB_CONTINUOUS) ?
                    snapshot->continuous_end : snapshot->receive_end;
            }
            cm_spin_lock(&ctx->lock, NULL);
            if (ctx->sources[node_id].file_generation == generation) {
                __atomic_store_n(&ctx->sources[node_id].writer_synced, OG_TRUE, __ATOMIC_RELEASE);
            }
            cm_spin_unlock(&ctx->lock);
        }
        status = redo_mailbox_save(session, snapshot);
    }
    free(snapshot);
    return status;
}

status_t redo_source_publish_frontier(knl_session_t *session, uint32 node_id, uint64 lsn, bool32 valid)
{
    if (node_id >= OG_MAX_INSTANCES) {
        return OG_ERROR;
    }
    uint64 generation = redo_source_file_generation(session, node_id);
    bool32 active = redo_source_writer_active(session, node_id);
    if (!active) {
        OG_RETURN_IFERR(redo_source_begin_write(session, node_id, &generation));
    }
    status_t status = redo_frontier_write(session, node_id, generation, lsn, valid);
    if (!active) {
        redo_source_end_write(session, node_id, generation);
    }
    return status;
}

status_t redo_source_try_finish_switchover(knl_session_t *session, uint32 node_id)
{
    if (node_id >= OG_MAX_INSTANCES || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
        return OG_ERROR;
    }
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) {
        return OG_ERROR;
    }
    bool32 exists = OG_FALSE;
    /* load validates the source identity/history/configuration and checksum.
     * Reusing a valid FINAL must not try to rebind an already finished source. */
    status_t status = redo_mailbox_load(session, node_id, snapshot, &exists);
    if (status != OG_SUCCESS || !exists) {
        free(snapshot);
        return status == OG_TIMEDOUT ? OG_EAGAIN : OG_ERROR;
    }
    if (snapshot->flags & REDO_MB_FINAL) {
        free(snapshot);
        return OG_SUCCESS;
    }

    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    redo_source_state_t *source = &ctx->sources[node_id];
    if (ctx->handoff_in_progress || source->writer_active || source->writer_reserved) {
        cm_spin_unlock(&ctx->lock);
        free(snapshot);
        return OG_EAGAIN;
    }
    if (source->requires_drain && !source->writer_drained) {
        /* A local receiver has already exited without a successful drain. */
        cm_spin_unlock(&ctx->lock);
        free(snapshot);
        return OG_ERROR;
    }
    cm_spin_unlock(&ctx->lock);

    /* A remote RFS can still own the files. A temporary metadata reservation
     * excludes it without resetting writer generation, drain state or retries. */
    bool32 local = DB_CLUSTER_NO_CMS || !session->kernel->attr.clustered ||
        session->kernel->db.status < DB_STATUS_MOUNT;
    bool32 acquired = local ? cm_spin_try_lock(&ctx->writer_lock[node_id].lock) :
        dls_spin_try_lock(session, &ctx->writer_lock[node_id]);
    if (!acquired) {
        free(snapshot);
        return OG_EAGAIN;
    }
    /* The owner may have finished while we were acquiring its reservation. */
    status = redo_mailbox_load(session, node_id, snapshot, &exists);
    if (status == OG_SUCCESS && !exists) {
        status = OG_ERROR;
    }
    if (status == OG_SUCCESS && !(snapshot->flags & REDO_MB_FINAL)) {
        if ((snapshot->flags & REDO_MB_REBUILD) || snapshot->reuse.prepared) {
            status = OG_ERROR;
        } else {
            snapshot->flags |= REDO_MB_FINAL;
            snapshot->final_point = (snapshot->flags & REDO_MB_CONTINUOUS) ?
                snapshot->continuous_end : snapshot->receive_end;
            status = redo_mailbox_save(session, snapshot);
        }
    }
    if (local) {
        cm_spin_unlock(&ctx->writer_lock[node_id].lock);
    } else {
        dls_spin_unlock(session, &ctx->writer_lock[node_id]);
    }
    free(snapshot);
    return status == OG_TIMEDOUT ? OG_EAGAIN : status;
}

status_t redo_source_publish_writer_frontier(knl_session_t *session, uint32 node_id, uint64 generation,
    uint64 lsn, bool32 valid)
{
    if (generation == 0) {
        return OG_ERROR;
    }
    return redo_frontier_write(session, node_id, generation, lsn, valid);
}

static void redo_source_complete_final(knl_session_t *session, uint32 node_id, uint64 generation)
{
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    if (ctx->sources[node_id].final_generation == generation) {
        __atomic_fetch_and(&ctx->pending_final_mask, ~((uint64)1 << node_id), __ATOMIC_RELEASE);
    }
    cm_spin_unlock(&ctx->lock);
    redo_source_end_write(session, node_id, generation);
}

status_t redo_source_finish_write(knl_session_t *session, uint32 node_id, uint64 generation, bool32 final)
{
    if (node_id >= OG_MAX_INSTANCES || generation == 0) {
        return OG_ERROR;
    }
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    bool32 current = ctx->sources[node_id].file_generation == generation;
    if (final && current) {
        ctx->sources[node_id].final_generation = generation;
        ctx->sources[node_id].final_epoch = session->kernel->db.ctrl.core.cluster_epoch;
        __atomic_fetch_or(&ctx->pending_final_mask, (uint64)1 << node_id, __ATOMIC_RELEASE);
    }
    cm_spin_unlock(&ctx->lock);
    redo_source_end_write(session, node_id, generation);
    if (!final || !current) {
        return OG_SUCCESS;
    }
    status_t status = redo_source_publish_writer_frontier(session, node_id, generation, OG_INVALID_ID64, OG_TRUE);
    if (status == OG_SUCCESS) {
        redo_source_complete_final(session, node_id, generation);
    }
    return status;
}

/* Called by the instance loop on every receiver node. A connection can be
 * released after end_write; the retry retains no session/connection pointer. */
status_t redo_source_retry_final_frontiers(knl_session_t *session)
{
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    if (__atomic_load_n(&ctx->pending_final_mask, __ATOMIC_ACQUIRE) == 0) {
        return OG_SUCCESS;
    }
    date_t now = cm_monotonic_now();
    cm_spin_lock(&ctx->lock, NULL);
    if (now - ctx->final_retry_time < REDO_FINAL_RETRY_US) {
        cm_spin_unlock(&ctx->lock);
        return OG_SUCCESS;
    }
    ctx->final_retry_time = now;
    cm_spin_unlock(&ctx->lock);
    status_t result = OG_SUCCESS;
    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        cm_spin_lock(&ctx->lock, NULL);
        redo_source_state_t *source = &ctx->sources[i];
        bool32 pending = (__atomic_load_n(&ctx->pending_final_mask, __ATOMIC_ACQUIRE) & ((uint64)1 << i)) != 0;
        uint64 generation = source->final_generation;
        uint64 runtime_id = source->writer_runtime_id;
        if (pending && (source->file_generation != generation || DB_IS_PRIMARY(&session->kernel->db) ||
            source->final_epoch != session->kernel->db.ctrl.core.cluster_epoch)) {
            __atomic_fetch_and(&ctx->pending_final_mask, ~((uint64)1 << i), __ATOMIC_RELEASE);
            pending = OG_FALSE;
        }
        cm_spin_unlock(&ctx->lock);
        if (!pending) {
            if (!redo_source_writer_active(session, i)) {
                redo_source_end_write(session, i, generation);
            }
            continue;
        }
        redo_frontier_snapshot_t snapshot;
        if (redo_source_read_frontiers(session, &snapshot) != OG_SUCCESS) {
            result = OG_ERROR;
            continue;
        }
        if (snapshot.runtime_id != runtime_id) {
            /* A lifecycle reset fences the old final, including remote resets. */
            redo_source_complete_final(session, i, generation);
            continue;
        }
        if (redo_source_publish_writer_frontier(session, i, generation, OG_INVALID_ID64, OG_TRUE) == OG_SUCCESS) {
            redo_source_complete_final(session, i, generation);
        } else {
            result = OG_ERROR;
        }
    }
    return result;
}
