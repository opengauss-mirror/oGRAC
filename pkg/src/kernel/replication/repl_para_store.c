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
#include "repl_para_store.h"
#include "repl_para_publish.h"
#include "repl_para_channel.h"
#include "knl_redo_source.h"
#include "knl_db_ctrl.h"
#include "dtc_database.h"
#include "knl_para_archive.h"
#include "repl_log_replay.h"
#include "knl_ckpt.h"

static status_t para_repl_restore_head_internal(knl_session_t *session, uint32 source, uint32 file_id,
    const redo_mb_snapshot_t *snapshot, int32 handle, log_file_head_t *head, uint32 *repair_reason);

/* Only a validated recovery snapshot or a successful save may change the visible cut. */
static void para_repl_record_publication(para_repl_store_t *store, const redo_mb_snapshot_t *snapshot)
{
    store->published_frontier = (snapshot->flags & REDO_MB_CERTIFICATE) ? snapshot->frontier_lsn : 0;
    store->published_final_view = (snapshot->flags & REDO_MB_FINAL) ? snapshot->final_point.lfn : 0;
}

static status_t para_repl_store_handle(knl_session_t *session, para_repl_store_t *store, uint32 file_id)
{
    if (store->handles[file_id] != OG_INVALID_HANDLE) {
        return OG_SUCCESS;
    }
    const log_file_ctrl_t *ctrl = store->layout->files[file_id].ctrl;
    return cm_open_device(ctrl->name, ctrl->type, knl_redo_io_flag(session), &store->handles[file_id]);
}

static bool32 para_repl_store_ready(knl_session_t *session, para_repl_store_t *store)
{
    if (__atomic_load_n(&session->kernel->redo_source_ctx.para_repair_sources, __ATOMIC_ACQUIRE) &
        (UINT64_C(1) << store->layout->source)) {
        return OG_FALSE;
    }
    cm_spin_lock(&store->metadata_lock, NULL);
    bool32 ready = store->initialized_mask == para_repl_all_lanes(store->layout->lane_count) &&
        store->published_revision != 0 && !(store->mailbox->flags & REDO_MB_REBUILD);
    cm_spin_unlock(&store->metadata_lock);
    return ready;
}

status_t para_repl_store_open(knl_session_t *session, const para_repl_layout_t *layout,
    para_repl_store_t **result)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        layout == NULL || result == NULL || *result != NULL) {
        return OG_ERROR;
    }
    para_repl_store_t *store = calloc(1, sizeof(*store));
    if (store == NULL) {
        return OG_ERROR;
    }
    store->layout = layout;
    for (uint32 i = 0; i < OG_MAX_LOG_FILES; i++) {
        store->handles[i] = OG_INVALID_HANDLE;
    }
    if (redo_source_begin_write(session, layout->source, &store->writer_generation) != OG_SUCCESS) {
        free(store);
        return OG_ERROR;
    }
    store->mailbox = calloc(1, sizeof(*store->mailbox));
    if (store->mailbox == NULL) {
        para_repl_store_close(session, &store);
        return OG_ERROR;
    }
    bool32 exists = OG_FALSE;
    if (redo_mailbox_recover(session, layout->source, store->mailbox, &exists) != OG_SUCCESS ||
        store->mailbox->owner_epoch == OG_INVALID_ID64) {
        para_repl_store_close(session, &store);
        return OG_ERROR;
    }
    if (!exists) {
        redo_mailbox_identity(session, layout->source, &store->mailbox->identity);
    } else if (!(store->mailbox->flags & REDO_MB_PARALLEL)) {
        para_repl_store_close(session, &store);
        return OG_ERROR;
    }
    if (exists && (store->mailbox->flags & REDO_MB_PARALLEL)) {
        if (para_repl_mailbox_check(session, store->mailbox) != OG_SUCCESS) {
            para_repl_store_close(session, &store);
            return OG_ERROR;
        }
        store->recovery = malloc(sizeof(*store->recovery));
        if (store->recovery == NULL) {
            para_repl_store_close(session, &store);
            return OG_ERROR;
        }
        *store->recovery = *store->mailbox;
        para_repl_record_publication(store, store->recovery);
    }
    store->mailbox->owner_epoch++;
    if (exists && (store->mailbox->flags & REDO_MB_PARALLEL)) {
        /* Fence older publishers by advancing the epoch. Reconnection alone
         * does not invalidate the already durable certificate; SWITCH revokes
         * it before reusing any covered file. */
        if (!(store->mailbox->flags & REDO_MB_FINAL) && redo_mailbox_save(session, store->mailbox) != OG_SUCCESS) {
            para_repl_store_close(session, &store);
            return OG_ERROR;
        }
    }
    store->mailbox->file_hwm = layout->file_hwm;
    store->mailbox->flags = REDO_MB_INITIALIZED | REDO_MB_PARALLEL |
        (store->mailbox->flags & REDO_MB_CERTIFICATE);
    if (!(store->mailbox->flags & REDO_MB_CERTIFICATE)) {
        store->mailbox->frontier_lsn = 0;
    }
    store->mailbox->reuse.prepared = 0;
    knl_securec_check(memset_sp(store->mailbox->files, sizeof(store->mailbox->files), 0,
        sizeof(store->mailbox->files)));
    knl_securec_check(memset_sp(store->mailbox->last_batch_digest, sizeof(store->mailbox->last_batch_digest), 0,
        sizeof(store->mailbox->last_batch_digest)));
    knl_securec_check(memcpy_sp(store->mailbox->last_batch_digest, sizeof(store->mailbox->last_batch_digest),
        &layout->signature, sizeof(layout->signature)));
    knl_securec_check(memcpy_sp(store->mailbox->last_batch_digest + sizeof(uint64),
        sizeof(store->mailbox->last_batch_digest) - sizeof(uint64), &layout->lane_count, sizeof(layout->lane_count)));
    *result = store;
    return OG_SUCCESS;
}

void para_repl_store_close(knl_session_t *session, para_repl_store_t **opened)
{
    if (*opened == NULL) {
        return;
    }
    para_repl_store_t *store = *opened;
    for (uint32 lane = 0; lane < store->layout->lane_count; lane++) {
        if (store->initialized[lane] && para_repl_flush_lane_head(session, store, lane) != OG_SUCCESS) {
            OG_LOG_RUN_WAR("[PARA REPL] deferred head pending source=%u lane=%u", store->layout->source, lane);
        }
    }
    if (store->mailbox != NULL && para_repl_store_publish(session, store) != OG_SUCCESS) {
        OG_LOG_RUN_WAR("[PARA REPL] source %u final publication pending; recover from durable file heads",
            store->layout->source);
    }
    for (uint32 i = 0; i < store->layout->file_hwm; i++) {
        if (store->handles[i] != OG_INVALID_HANDLE) {
            cm_close_device(store->layout->files[i].ctrl->type, &store->handles[i]);
        }
    }
    cm_aligned_array_free(store->head_blocks, CPU_SEG_MAX_NUM);
    redo_source_end_write(session, store->layout->source, store->writer_generation);
    free(store->mailbox);
    free(store->recovery);
    free(store);
    *opened = NULL;
}

static status_t para_repl_store_head(knl_session_t *session, para_repl_store_t *store,
    const para_repl_pos_t *position, log_file_head_t *head)
{
    const log_file_ctrl_t *ctrl = store->layout->files[position->file_id].ctrl;
    uint32 lane = ctrl->group_id;
    aligned_buf_t *buffer = &store->head_blocks[lane];
    if (ctrl->block_size < sizeof(*head)) {
        return OG_ERROR;
    }
    if (buffer->aligned_buf == NULL || buffer->buf_size != ctrl->block_size) {
        cm_aligned_free(buffer);
        OG_RETURN_IFERR(cm_aligned_malloc(ctrl->block_size, "parallel replica head", buffer));
    }
    /* Skip read-modify-write only for a full block replacement. Larger
     * blocks may carry a control backup and must always preserve its latest bytes. */
    if (ctrl->block_size > sizeof(*head) && cm_read_device(ctrl->type, store->handles[position->file_id], 0,
        buffer->aligned_buf, ctrl->block_size) != OG_SUCCESS) {
        return OG_ERROR;
    }
    head->write_pos = position->end_offset;
    log_head_set_file_id(head, position->file_id);
    log_calc_head_checksum(session, head);
    knl_securec_check(memcpy_sp(buffer->aligned_buf, ctrl->block_size, head, sizeof(*head)));
    status_t status = cm_write_device(ctrl->type, store->handles[position->file_id], 0,
        buffer->aligned_buf, ctrl->block_size);
    if (status == OG_SUCCESS) {
        status = cm_fdatasync_device(ctrl->type, store->handles[position->file_id]);
    }
    if (status == OG_SUCCESS) {
        store->head_flushed_wpos[lane] = position->end_offset;
        log_file_t *file = &LOGFILE_SET(session, store->layout->source)->items[position->file_id];
        redo_source_install_file_head(session, store->layout->source, file, head);
    }
    return status;
}

status_t para_repl_flush_lane_head(knl_session_t *session, para_repl_store_t *store, uint32 lane)
{
    if (lane >= store->layout->lane_count || !store->initialized[lane]) {
        return OG_ERROR;
    }
    const para_repl_pos_t *pos = &store->lanes[lane].durable;
    if (store->head_flushed_wpos[lane] == pos->end_offset) {
        return OG_SUCCESS;
    }
    return para_repl_store_head(session, store, pos, &store->heads[lane]);
}

/* Only extend the confirmed CURRENT generation. An append can cross the gap
 * before its head is written. Never skip padding errors or scan into another
 * generation. A short probe may split a frame, so retry at the same offset. */
static status_t para_repl_probe_current(knl_session_t *session, para_repl_store_t *store,
    uint32 lane, uint32 id, log_file_head_t *head, uint64 floor)
{
    const log_file_ctrl_t *ctrl = store->layout->files[id].ctrl;
    uint64 begin = head->write_pos;
    para_repl_range_t range = {{head->rst_id, head->asn, id, 0, begin}, lane, 0, 0, 0};
    aligned_buf_t buf;
    uint32 capacity = SIZE_M(1);
    OG_RETURN_IFERR(cm_aligned_malloc(capacity, "replica tail", &buf));
    status_t status = OG_SUCCESS;
    while (range.start.end_offset < (uint64)ctrl->size &&
           range.start.end_offset - begin < PARA_LOG_HEAD_FLUSH_GAP) {
        uint32 bytes = (uint32)MIN((uint64)capacity, (uint64)ctrl->size - range.start.end_offset);
        bytes -= bytes % ctrl->block_size;
        uint32 complete;
        if (bytes == 0 || cm_read_device(ctrl->type, store->handles[id], range.start.end_offset,
            buf.aligned_buf, bytes) != OG_SUCCESS ||
            para_repl_recovery_prefix(store->layout, &range, buf.aligned_buf, bytes, &complete) != OG_SUCCESS) {
            status = OG_ERROR;
            break;
        }
        if (complete == 0) {
            if (bytes < capacity || capacity == PARA_REPL_MAX_PAYLOAD ||
                ((log_group_t *)buf.aligned_buf)->asn != head->asn ||
                ((log_group_t *)buf.aligned_buf)->rst_id != head->rst_id) {
                break;
            }
            cm_aligned_free(&buf);
            capacity = MIN(capacity * 2, PARA_REPL_MAX_PAYLOAD);
            OG_RETURN_IFERR(cm_aligned_malloc(capacity, "replica tail", &buf));
            continue;
        }
        uint64 low, high;
        status = para_repl_payload_bounds(store->layout, &range, buf.aligned_buf, complete, &low, &high);
        if (status != OG_SUCCESS) {
            break;
        }
        head->first_lsn = head->first_lsn == 0 ? low : MIN(head->first_lsn, low);
        head->last_lsn = MAX(head->last_lsn, high);
        range.start.end_offset += complete;
    }
    cm_aligned_free(&buf);
    OG_RETURN_IFERR(status);
    if (range.start.end_offset < floor) {
        store->repair_reason[lane] = PARA_REPL_REPAIR_COMMITTED_LOST;
        return OG_ERROR;
    }
    if (range.start.end_offset != begin) {
        OG_RETURN_IFERR(cm_fdatasync_device(ctrl->type, store->handles[id]));
        OG_RETURN_IFERR(para_repl_store_head(session, store, &range.start, head));
        OG_LOG_RUN_INF("[PARA REPL] recovered tail source=%u lane=%u asn=%u head=%llu floor=%llu end=%llu",
            store->layout->source, lane, head->asn, begin, floor, range.start.end_offset);
    }
    return OG_SUCCESS;
}

status_t para_repl_store_query(knl_session_t *session, para_repl_store_t *store, uint32 lane,
    para_repl_pos_t *position)
{
    if (lane >= store->layout->lane_count) {
        return OG_ERROR;
    }
    /* Other lane workers can quarantine the shared source while this QUERY is
     * running. Read the runtime flag and its reason as one metadata snapshot. */
    uint32 reason = PARA_REPL_REPAIR_NONE;
    cm_spin_lock(&store->metadata_lock, NULL);
    bool32 quarantined = (store->mailbox->flags & REDO_MB_REBUILD) != 0;
    if (quarantined) {
        knl_securec_check(memcpy_sp(&reason, sizeof(reason),
            store->mailbox->last_batch_digest + PARA_REPL_REPAIR_REASON_OFFSET, sizeof(reason)));
    }
    cm_spin_unlock(&store->metadata_lock);
    if (!quarantined && (__atomic_load_n(&session->kernel->redo_source_ctx.para_repair_sources, __ATOMIC_ACQUIRE) &
        (UINT64_C(1) << store->layout->source))) {
        redo_mb_snapshot_t *copy = malloc(sizeof(*copy));
        if (copy == NULL) {
            return OG_ERROR;
        }
        bool32 exists;
        status_t status = redo_mailbox_load(session, store->layout->source, copy, &exists);
        if (status == OG_SUCCESS && exists && copy->owner_epoch == store->mailbox->owner_epoch &&
            (copy->flags & REDO_MB_REBUILD) && para_repl_mailbox_check(session, copy) == OG_SUCCESS) {
            quarantined = OG_TRUE;
            knl_securec_check(memcpy_sp(&reason, sizeof(reason),
                copy->last_batch_digest + PARA_REPL_REPAIR_REASON_OFFSET, sizeof(reason)));
        }
        free(copy);
        if (!quarantined) {
            return status == OG_SUCCESS ? OG_EAGAIN : status;
        }
    }
    if (!quarantined && store->recovery != NULL && (store->recovery->flags & REDO_MB_REBUILD)) {
        quarantined = OG_TRUE;
        knl_securec_check(memcpy_sp(&reason, sizeof(reason),
            store->recovery->last_batch_digest + PARA_REPL_REPAIR_REASON_OFFSET, sizeof(reason)));
    }
    if (quarantined) {
        store->repair_reason[lane] = reason > PARA_REPL_REPAIR_NONE && reason < PARA_REPL_REPAIR_REASON_COUNT ?
            reason : PARA_REPL_REPAIR_COMMITTED_LOST;
        return OG_ERROR;
    }
    if (store->initialized[lane]) {
        *position = store->lanes[lane].durable;
        return OG_SUCCESS;
    }
    store->repair_reason[lane] = PARA_REPL_REPAIR_NONE;
    bool32 found = OG_FALSE;
    const para_repl_lane_layout_t *map = &store->layout->lanes[lane];
    for (uint32 slot = 0; slot < map->file_count; slot++) {
        uint32 id = map->file_ids[slot];
        const log_file_ctrl_t *ctrl = store->layout->files[id].ctrl;
        if (LOG_IS_DROPPED(ctrl->flg)) {
            cm_spin_lock(&store->metadata_lock, NULL);
            store->mailbox->files[id].flags = REDO_MB_FILE_DROPPED;
            cm_spin_unlock(&store->metadata_lock);
            continue;
        }
        OG_RETURN_IFERR(para_repl_store_handle(session, store, id));
        aligned_buf_t buffer;
        OG_RETURN_IFERR(cm_aligned_malloc(ctrl->block_size, "parallel replica baseline", &buffer));
        status_t status = cm_read_device(ctrl->type, store->handles[id], 0, buffer.aligned_buf, ctrl->block_size);
        bool32 readable_head = status == OG_SUCCESS;
        log_file_head_t head;
        if (status == OG_SUCCESS) {
            knl_securec_check(memcpy_sp(&head, sizeof(head), buffer.aligned_buf, sizeof(head)));
            status = log_verify_head_checksum(session, &head, (char *)ctrl->name);
        }
        cm_aligned_free(&buffer);
        if (status == OG_SUCCESS && head.asn != 0 && head.asn != OG_INVALID_ASN && log_head_file_id(&head) != id) {
            /* A checksum-valid head from another physical slot is not a torn
             * header. Reconstructing it could silently adopt another lane. */
            store->repair_reason[lane] = PARA_REPL_REPAIR_INVALID_BASELINE;
            return OG_ERROR;
        }
        const redo_mb_file_t *intent = store->recovery == NULL ? NULL : &store->recovery->files[id];
        bool32 probe = intent != NULL && (intent->flags & REDO_MB_FILE_READY) &&
            (intent->last_lfn & REDO_MB_PARA_CURRENT) && !(intent->flags & REDO_MB_FILE_SEALED);
        if (store->recovery != NULL && (status != OG_SUCCESS || head.block_size != ctrl->block_size ||
            head.write_pos < CM_CALC_ALIGN(sizeof(head), ctrl->block_size) ||
            head.write_pos > (uint64)ctrl->size || head.write_pos % ctrl->block_size != 0 ||
            (!probe && (intent->flags & REDO_MB_FILE_READY) &&
             head.write_pos < (uint64)intent->committed_end * ctrl->block_size) ||
            (intent->asn != 0 && intent->asn != OG_INVALID_ASN &&
             (head.rst_id != intent->rst_id || head.asn != intent->asn)))) {
            status = para_repl_restore_head_internal(session, store->layout->source, id, store->recovery,
                store->handles[id], &head, &store->repair_reason[lane]);
        } else if (probe && head.asn != 0 && head.asn != OG_INVALID_ASN) {
            status = para_repl_probe_current(session, store, lane, id, &head,
                (uint64)intent->committed_end * ctrl->block_size);
        }
        if (status != OG_SUCCESS && store->recovery == NULL && readable_head) {
            store->repair_reason[lane] = PARA_REPL_REPAIR_INVALID_BASELINE;
        }
        OG_RETURN_IFERR(status);
        if (head.asn == 0 || head.asn == OG_INVALID_ASN) {
            continue;
        }
        para_repl_pos_t candidate = {head.rst_id, head.asn, id, 0, head.write_pos};
        if (!para_repl_position_valid(store->layout, lane, &candidate) || head.block_size != ctrl->block_size) {
            store->repair_reason[lane] = PARA_REPL_REPAIR_INVALID_BASELINE;
            return OG_ERROR;
        }
        for (uint32 prev = 0; prev < slot; prev++) {
            /* This worker exclusively owns every file in the lane. Check old
             * generations too, not just whichever slot currently has max ASN. */
            const redo_mb_file_t *seen = &store->mailbox->files[map->file_ids[prev]];
            if ((seen->flags & REDO_MB_FILE_READY) && seen->rst_id == candidate.rst_id &&
                seen->asn == candidate.asn) {
                store->repair_reason[lane] = PARA_REPL_REPAIR_DUPLICATE_GENERATION;
                return OG_ERROR;
            }
        }
        uint64 covered = 0;
        if (store->recovery != NULL && (store->recovery->flags & REDO_MB_CERTIFICATE) &&
            (intent->last_lfn & REDO_MB_PARA_COVERED)) {
            uint64 floor = intent->last_lfn & REDO_MB_PARA_BLOCK_MASK;
            if (!(intent->flags & REDO_MB_FILE_READY) || intent->rst_id != head.rst_id || intent->asn != head.asn ||
                floor > head.write_pos / ctrl->block_size) {
                store->repair_reason[lane] = PARA_REPL_REPAIR_COMMITTED_LOST;
                return OG_ERROR;
            }
            covered = REDO_MB_PARA_COVERED | floor;
        }
        cm_spin_lock(&store->metadata_lock, NULL);
        store->mailbox->files[id] = (redo_mb_file_t){head.rst_id, head.asn, REDO_MB_FILE_READY | REDO_MB_FILE_SEALED,
            (uint32)(CM_CALC_ALIGN(sizeof(head), ctrl->block_size) / ctrl->block_size),
            (uint32)(head.write_pos / ctrl->block_size), covered};
        cm_spin_unlock(&store->metadata_lock);
        if (!found || candidate.rst_id > position->rst_id ||
            (candidate.rst_id == position->rst_id && candidate.asn > position->asn)) {
            found = OG_TRUE;
            *position = candidate;
            store->heads[lane] = head;
        }
    }
    if (!found) {
        store->repair_reason[lane] = PARA_REPL_REPAIR_NO_BASELINE;
        OG_LOG_RUN_ERR("[PARA REPL] source %u lane %u has no trusted file baseline", store->layout->source, lane);
        return OG_ERROR;
    }
    /* A prior connection may have written its head but failed the final sync.
     * Make the baseline durable before reporting it to a new sender. */
    const log_file_ctrl_t *current = store->layout->files[position->file_id].ctrl;
    OG_RETURN_IFERR(cm_fdatasync_device(current->type, store->handles[position->file_id]));
    cm_spin_lock(&store->metadata_lock, NULL);
    store->lanes[lane].received = store->lanes[lane].durable = *position;
    store->head_flushed_wpos[lane] = position->end_offset;
    store->mailbox->files[position->file_id].flags &= ~REDO_MB_FILE_SEALED;
    store->mailbox->files[position->file_id].last_lfn |= REDO_MB_PARA_CURRENT;
    if (lane == 0) {
        store->mailbox->current_file = position->file_id;
        store->mailbox->active_file = position->file_id;
    }
    store->initialized_mask |= UINT64_C(1) << lane;
    store->revision++;
    store->initialized[lane] = OG_TRUE;
    cm_spin_unlock(&store->metadata_lock);
    return OG_SUCCESS;
}

status_t para_repl_store_repair(knl_session_t *session, para_repl_store_t *store, uint32 lane)
{
    /* An uninitialized store has no authoritative snapshot to quarantine.
     * Its missing baseline already prevents every replay admission. */
    cm_spin_lock(&store->metadata_lock, NULL);
    bool32 baseline = store->recovery != NULL || store->published_revision != 0;
    cm_spin_unlock(&store->metadata_lock);
    if (!baseline || (store->recovery != NULL && (store->recovery->flags & REDO_MB_REBUILD))) {
        return OG_SUCCESS;
    }
    cm_latch_x(&store->publication_latch, session->id, NULL);
    cm_spin_lock(&store->metadata_lock, NULL);
    uint64 owner = store->mailbox->owner_epoch;
    uint32 reason = store->repair_reason[lane];
    store->mailbox->flags |= REDO_MB_REBUILD;
    knl_securec_check(memcpy_sp(store->mailbox->last_batch_digest + PARA_REPL_REPAIR_REASON_OFFSET,
        sizeof(store->mailbox->last_batch_digest) - PARA_REPL_REPAIR_REASON_OFFSET, &reason, sizeof(reason)));
    cm_spin_unlock(&store->metadata_lock);
    __atomic_fetch_or(&session->kernel->redo_source_ctx.para_repair_sources,
        UINT64_C(1) << store->layout->source, __ATOMIC_RELEASE);
    /* Receiver and replay failures share the same BUILD/owner fencing and
     * background retry path. Load the latest persistent baseline there; an
     * incomplete runtime lane vector is never used as repair evidence. */
    status_t status = para_repl_report_damage(session, store->layout->source, lane, reason,
        owner, session->kernel->db.ctrl.core.redo_build_id);
    cm_unlatch(&store->publication_latch, NULL);
    return status;
}

status_t para_repl_store_append(knl_session_t *session, para_repl_store_t *store,
    const para_repl_range_t *const *ranges, uint32 count, const char *payload, uint32 size, para_repl_pos_t *durable)
{
    const para_repl_range_t *range = count == 0 || ranges == NULL ? NULL : ranges[0];
    uint64 highest = 0;
    uint64 lowest = OG_INVALID_ID64;
    if (range == NULL || range->lane >= store->layout->lane_count) {
        return OG_ERROR;
    }
    uint32 *stage = &store->failure_stage[range->lane];
    *stage = PARA_REPL_ERROR_PAYLOAD;
    if (!store->initialized[range->lane] || payload == NULL) {
        return OG_ERROR;
    }
    para_repl_lane_progress_t progress = store->lanes[range->lane];
    /* Validate each original checksum and group boundary. Advance only a
     * private cursor until the complete contiguous run has been synced. */
    uint32 offset = 0;
    for (uint32 i = 0; i < count; i++) {
        const para_repl_range_t *part = ranges[i];
        uint64 low, high;
        *stage = PARA_REPL_ERROR_PAYLOAD;
        if (part == NULL || part->lane != range->lane || part->bytes > size - offset ||
            para_repl_payload_bounds(store->layout, part, payload + offset, part->bytes, &low, &high) != OG_SUCCESS) {
            return OG_ERROR;
        }
        *stage = PARA_REPL_ERROR_CONTINUITY;
        OG_RETURN_IFERR(para_repl_accept_range(store->layout, range->lane, &progress, part));
        lowest = MIN(lowest, low);
        highest = MAX(highest, high);
        offset += part->bytes;
    }
    if (offset != size) {
        return OG_ERROR;
    }
    if (!para_repl_store_ready(session, store)) {
        *stage = PARA_REPL_ERROR_NONE;
        return OG_EAGAIN;
    }
    *stage = PARA_REPL_ERROR_IO;
    const log_file_ctrl_t *ctrl = store->layout->files[range->start.file_id].ctrl;
    OG_RETURN_IFERR(para_repl_store_handle(session, store, range->start.file_id));
    OG_RETURN_IFERR(cm_write_device(ctrl->type, store->handles[range->start.file_id],
        (int64)range->start.end_offset, payload, size));
    OG_RETURN_IFERR(cm_fdatasync_device(ctrl->type, store->handles[range->start.file_id]));
    log_file_head_t head = store->heads[range->lane];
    head.last_lsn = MAX(head.last_lsn, highest);
    head.first_lsn = head.first_lsn == 0 ? lowest : MIN(head.first_lsn, lowest);
    /* Persist the first payload and every gap. QUERY validates the suffix
     * after a crash even when the mailbox has not caught up with an ACK. */
    uint64 published = store->head_flushed_wpos[range->lane];
    if (ctrl->type != DEV_TYPE_RAW || store->heads[range->lane].first_lsn == 0 ||
        progress.received.end_offset - published >= PARA_LOG_HEAD_FLUSH_GAP) {
        OG_RETURN_IFERR(para_repl_store_head(session, store, &progress.received, &head));
    } else {
        head.write_pos = progress.received.end_offset;
        log_calc_head_checksum(session, &head);
        log_file_t *file = &LOGFILE_SET(session, store->layout->source)->items[range->start.file_id];
        redo_source_install_file_head(session, store->layout->source, file, &head);
    }
    *stage = PARA_REPL_ERROR_CONTINUITY;
    OG_RETURN_IFERR(para_repl_commit_range(store->layout, range->lane, &progress, &progress.received));
    store->heads[range->lane] = head;
    cm_spin_lock(&store->metadata_lock, NULL);
    store->lanes[range->lane] = progress;
    store->mailbox->files[range->start.file_id].committed_end =
        (uint32)(progress.durable.end_offset / ctrl->block_size);
    store->revision++;
    cm_spin_unlock(&store->metadata_lock);
    *durable = progress.durable;
    *stage = PARA_REPL_ERROR_NONE;
    return OG_SUCCESS;
}

status_t para_repl_store_switch(knl_session_t *session, para_repl_store_t *store, uint32 lane,
    const para_repl_pos_t *sealed, const para_repl_pos_t *next, uint64 *reuse_lsn)
{
    *reuse_lsn = 0;
    if (lane >= store->layout->lane_count || !store->initialized[lane]) {
        return OG_ERROR;
    }
    if (!para_repl_store_ready(session, store)) {
        return OG_EAGAIN;
    }
    para_repl_lane_progress_t progress = store->lanes[lane];
    OG_RETURN_IFERR(para_repl_switch_lane(store->layout, lane, &progress, sealed, next));
    OG_RETURN_IFERR(para_repl_flush_lane_head(session, store, lane));
    log_file_t *target = &LOGFILE_SET(session, store->layout->source)->items[next->file_id];
    if (target->head.asn != 0 && target->head.asn != OG_INVALID_ASN) {
        para_repl_pos_t retained = {target->head.rst_id, target->head.asn, next->file_id, 0, target->head.write_pos};
        if (!para_repl_cascade_reuse_allowed(session, store->layout->source, lane, &retained)) {
            if (BAK_IS_FULL_BUILDING(&session->kernel->backup_ctx.bak)) return OG_EAGAIN;
            int32 archive = OG_INVALID_HANDLE;
            device_type_t type;
            log_file_head_t head;
            status_t status = para_arch_open_replica_checked(session, store->layout->source, lane,
                retained.rst_id, retained.asn, &archive, &type, &head);
            if (status == OG_SUCCESS) cm_close_device(type, &archive);
            if (status != OG_SUCCESS || log_head_file_id(&head) != retained.file_id ||
                head.block_size != target->ctrl->block_size || head.write_pos < retained.end_offset) return OG_EAGAIN;
            /* Exact durable archive replaces the online retention hold. The
             * downstream certificate still caps ordinary archive cleanup. */
        }
    }
    dtc_node_ctrl_t saved;
    OG_RETURN_IFERR(redo_mailbox_read_node(session, store->layout->source, &saved));
    uint64 checkpoint = saved.rcy_point.lsn;
    uint32 old_asn = target->head.asn;
    uint64 old_last_lsn = target->head.last_lsn;
    if (checkpoint == OG_INVALID_ID64) {
        return OG_ERROR;
    }
    if (old_asn != OG_INVALID_ASN && old_last_lsn > checkpoint) {
        /* Demand is not a reuse permission. The replay owner observes it via
         * shared mailbox polling even when this receiver runs on another node. */
        if (old_last_lsn == OG_INVALID_ID64) {
            return OG_ERROR;
        }
        cm_spin_lock(&store->metadata_lock, NULL);
        date_t now = cm_monotonic_now();
        para_repl_reuse_wait_t *wait = &store->reuse_wait[lane];
        if (wait->target_lsn == 0) {
            *wait = (para_repl_reuse_wait_t){*next, old_last_lsn, now};
        }
        bool32 trigger = store->last_reuse_trigger == 0 ||
            now - store->last_reuse_trigger >= MICROSECS_PER_SECOND;
        if (trigger) {
            store->last_reuse_trigger = now;
        }
        uint64 demand;
        knl_securec_check(memcpy_sp(&demand, sizeof(demand),
            store->mailbox->last_batch_digest + PARA_REPL_REUSE_LSN_OFFSET, sizeof(demand)));
        if (old_last_lsn > demand) {
            demand = old_last_lsn;
            knl_securec_check(memcpy_sp(store->mailbox->last_batch_digest + PARA_REPL_REUSE_LSN_OFFSET,
                sizeof(demand), &demand, sizeof(demand)));
            store->revision++;
        }
        cm_spin_unlock(&store->metadata_lock);
        OG_RETURN_IFERR(para_repl_store_publish(session, store));
        /* The shared demand reaches a remote replay owner. A local owner
         * can start an incremental checkpoint without waiting for its poll. */
        if (trigger && DB_IS_OPEN(session) && dtc_lrpl_can_recover(session)) {
            ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
        }
        *reuse_lsn = old_last_lsn;
        return OG_EAGAIN; /* Caller retries without advancing or overwriting this slot. */
    }
    cm_spin_lock(&store->metadata_lock, NULL);
    if (store->barrier_mask != 0 && store->barrier_mask != para_repl_all_lanes(store->layout->lane_count)) {
        for (uint32 g = 0; g < store->layout->lane_count; g++) {
            if ((store->barrier_mask & (UINT64_C(1) << g)) && store->barrier_cuts[g].file_id == next->file_id) {
                cm_spin_unlock(&store->metadata_lock);
                return OG_EAGAIN;
            }
        }
    }
    bool32 revoke = (store->mailbox->flags & REDO_MB_CERTIFICATE) &&
        (store->mailbox->files[next->file_id].last_lfn & REDO_MB_PARA_COVERED);
    if (revoke) {
        store->mailbox->flags &= ~REDO_MB_CERTIFICATE;
        store->revision++;
    }
    cm_spin_unlock(&store->metadata_lock);
    if (revoke) {
        OG_RETURN_IFERR(para_repl_store_publish(session, store));
    }
    /* Persist replacement intent before touching its head. This also recovers
     * a torn new head whose previous generation's bytes remain in the slot. */
    cm_spin_lock(&store->metadata_lock, NULL);
    uint32 prepared_begin = (uint32)(next->end_offset / target->ctrl->block_size);
    store->mailbox->files[next->file_id] = (redo_mb_file_t){next->rst_id, next->asn, 0,
        prepared_begin, prepared_begin, 0};
    store->revision++;
    cm_spin_unlock(&store->metadata_lock);
    OG_RETURN_IFERR(para_repl_store_publish(session, store));
    OG_RETURN_IFERR(para_repl_store_handle(session, store, next->file_id));
    log_file_head_t head = store->heads[lane];
    head.asn = next->asn;
    head.rst_id = next->rst_id;
    head.block_size = target->ctrl->block_size;
    head.first_lsn = head.last_lsn = head.rcy_off = 0;
    head.first = head.last = OG_INVALID_ID64;
    log_head_clear_unused_preserve_file_id(&head);
    latch_t *reader = &session->kernel->redo_source_ctx.read_latch[store->layout->source];
    latch_t *slot = para_log_replay_file_latch(store->layout->source, next->file_id);
    cm_latch_x(reader, session->id, NULL);
    cm_latch_x(slot, session->id, NULL);
    status_t installed = para_repl_store_head(session, store, next, &head);
    cm_unlatch(slot, NULL);
    cm_unlatch(reader, NULL);
    OG_RETURN_IFERR(installed);
    cm_spin_lock(&session->kernel->db.ctrl_lock, NULL);
    LOGFILE_SET(session, store->layout->source)->items[sealed->file_id].ctrl->status = LOG_FILE_ACTIVE;
    target->ctrl->status = LOG_FILE_CURRENT;
    target->ctrl->archived = OG_FALSE;
    dtc_get_ctrl(session, store->layout->source)->para_log_last[lane] = store->layout->files[next->file_id].slot;
    cm_spin_unlock(&session->kernel->db.ctrl_lock);
    /* The parallel mailbox owns the dynamic layout. Do not save a receiver's
     * cached node page: another standby node may own checkpoint advancement. */
    store->heads[lane] = head;
    cm_spin_lock(&store->metadata_lock, NULL);
    store->reuse_wait[lane].target_lsn = 0;
    store->lanes[lane] = progress;
    store->mailbox->files[sealed->file_id].flags |= REDO_MB_FILE_SEALED;
    store->mailbox->files[sealed->file_id].last_lfn &= ~REDO_MB_PARA_CURRENT;
    uint32 begin = (uint32)(next->end_offset / target->ctrl->block_size);
    store->mailbox->files[next->file_id] = (redo_mb_file_t){next->rst_id, next->asn, REDO_MB_FILE_READY,
        begin, begin, REDO_MB_PARA_CURRENT};
    if (lane == 0) {
        store->mailbox->current_file = store->mailbox->active_file = next->file_id;
    }
    store->revision++;
    cm_spin_unlock(&store->metadata_lock);
    /* QUERY probes only a published CURRENT. Persist that identity before
     * accepting deferred appends. A failed publish requires a fresh QUERY,
     * not a retry of the already installed switch. */
    return para_repl_store_publish(session, store) == OG_SUCCESS ? OG_SUCCESS : OG_ERROR;
}

status_t para_repl_store_publish(knl_session_t *session, para_repl_store_t *store)
{
    if (store == NULL || store->mailbox == NULL) {
        return OG_SUCCESS;
    }
    cm_spin_lock(&store->metadata_lock, NULL);
    bool32 due = store->revision != store->published_revision &&
        store->initialized_mask == para_repl_all_lanes(store->layout->lane_count);
    cm_spin_unlock(&store->metadata_lock);
    if (!due) {
        return OG_SUCCESS;
    }
    redo_mb_snapshot_t *copy = malloc(sizeof(*copy));
    if (copy == NULL) {
        return OG_ERROR;
    }
    cm_latch_x(&store->publication_latch, session->id, NULL);
    cm_spin_lock(&store->metadata_lock, NULL);
    uint64 revision = store->revision;
    bool32 dirty = !(store->mailbox->flags & REDO_MB_REBUILD) && revision != store->published_revision &&
        store->initialized_mask == para_repl_all_lanes(store->layout->lane_count);
    *copy = *store->mailbox;
    cm_spin_unlock(&store->metadata_lock);
    status_t status = dirty ? redo_mailbox_save(session, copy) : OG_SUCCESS;
    if (dirty) {
        if (status != OG_SUCCESS) {
            bool32 exists;
            /* Reconcile a partially mirrored publication before retrying. */
            if (redo_mailbox_recover(session, store->layout->source, copy, &exists) != OG_SUCCESS || !exists) {
                copy->sequence = 0;
            }
        }
        cm_spin_lock(&store->metadata_lock, NULL);
        if (copy->sequence > store->mailbox->sequence) {
            store->mailbox->sequence = copy->sequence;
        }
        if (status == OG_SUCCESS) {
            store->published_revision = revision;
            para_repl_record_publication(store, copy);
        }
        cm_spin_unlock(&store->metadata_lock);
    }
    cm_unlatch(&store->publication_latch, NULL);
    free(copy);
    return status;
}

status_t para_repl_store_barrier(knl_session_t *session, para_repl_store_t *store,
    uint32 lane, uint64 id, uint64 lsn, const para_repl_pos_t *cut)
{
    if (lane >= store->layout->lane_count || id == 0 || lsn == 0 || lsn == OG_INVALID_ID64) {
        return OG_ERROR;
    }
    cm_spin_lock(&store->metadata_lock, NULL);
    uint64 all = para_repl_all_lanes(store->layout->lane_count);
    if ((store->mailbox->flags & REDO_MB_REBUILD) || !store->initialized[lane] ||
        !para_repl_cut_covered(store->layout, lane, &store->lanes[lane].durable, cut) ||
        id < store->barrier_id || lsn < store->mailbox->frontier_lsn ||
        (id == store->barrier_id && lsn != store->barrier_lsn) ||
        (id > store->barrier_id && store->barrier_mask != 0 && store->barrier_mask != all)) {
        cm_spin_unlock(&store->metadata_lock);
        return OG_ERROR;
    }
    if (id > store->barrier_id) {
        store->barrier_id = id;
        store->barrier_lsn = lsn;
        store->barrier_mask = 0;
    }
    store->barrier_cuts[lane] = *cut;
    store->barrier_mask |= UINT64_C(1) << lane;
    if (store->barrier_mask == all) {
        for (uint32 g = 0; g < store->layout->lane_count; g++) {
            para_repl_pos_t *position = &store->barrier_cuts[g];
            redo_mb_file_t *file = &store->mailbox->files[position->file_id];
            if (file->rst_id != position->rst_id || file->asn != position->asn) {
                cm_spin_unlock(&store->metadata_lock);
                return OG_ERROR;
            }
        }
        for (uint32 f = 0; f < store->layout->file_hwm; f++) {
            store->mailbox->files[f].last_lfn &= REDO_MB_PARA_CURRENT;
        }
        for (uint32 g = 0; g < store->layout->lane_count; g++) {
            para_repl_pos_t *position = &store->barrier_cuts[g];
            const log_file_ctrl_t *ctrl = store->layout->files[position->file_id].ctrl;
            store->mailbox->files[position->file_id].last_lfn |= REDO_MB_PARA_COVERED |
                (position->end_offset / ctrl->block_size);
        }
        store->mailbox->frontier_lsn = lsn;
        store->mailbox->flags |= REDO_MB_CERTIFICATE;
        store->revision++;
    }
    bool32 complete = store->barrier_mask == all;
    cm_spin_unlock(&store->metadata_lock);
    /* The final lane ACK also confirms publication of the complete vector.
     * Earlier lane ACKs only acknowledge their individual durable cuts. */
    return complete ? para_repl_store_publish(session, store) : OG_SUCCESS;
}

static status_t para_repl_missing_generation(knl_session_t *session, const para_repl_layout_t *layout,
    uint32 lane, uint32 rst, uint32 asn)
{
    bool32 passed = OG_FALSE;
    status_t unavailable = OG_SUCCESS;
    para_log_context_t *writer = layout->lanes[lane].writer;
    cm_spin_lock(&writer->b_flush_lock.lock, NULL);
    for (uint32 slot = 0; slot < writer->log_file_idx; slot++) {
        log_file_t *file = writer->files[slot];
        if (LOG_IS_DROPPED(file->ctrl->flg)) continue;
        int32 problem = layout->files[(uint32)file->ctrl->file_id].source_status;
        if (problem == OG_SUCCESS && file->head.rst_id == rst && file->head.asn == asn) {
            cm_spin_unlock(&writer->b_flush_lock.lock);
            return OG_EAGAIN; /* appeared after the first lookup */
        }
        if (problem == OG_ERROR) unavailable = OG_ERROR;
        else if (problem == PARA_REPL_SOURCE_CORRUPT && unavailable == OG_SUCCESS) unavailable = problem;
        if (file->head.rst_id == rst && file->head.asn != OG_INVALID_ASN && file->head.asn > asn) passed = OG_TRUE;
    }
    cm_spin_unlock(&writer->b_flush_lock.lock);
    uint32 first = arch_get_arch_start(session, layout->source), end = arch_get_arch_end(session, layout->source);
    for (uint32 slot = first; slot != end; slot = (slot + 1) % OG_MAX_ARCH_NUM) {
        arch_ctrl_t *entry = db_get_arch_ctrl(session, slot, layout->source);
        if (entry == NULL) continue;
        arch_ctrl_t copy = *entry;
        if (copy.recid != entry->recid) return OG_EAGAIN;
        if (copy.recid == 0 || copy.rst_id != rst || para_arch_entry_lane(&copy) != lane) continue;
        if (copy.asn == asn) return OG_EAGAIN; /* publication won the race; retry the exact generation */
        if (copy.asn != OG_INVALID_ASN && copy.asn > asn) passed = OG_TRUE;
    }
    if (first != arch_get_arch_start(session, layout->source) || end != arch_get_arch_end(session, layout->source))
        return OG_EAGAIN;
    if (unavailable == OG_ERROR) return OG_ERROR; /* unreadable online storage may still contain this ASN */
    return passed ? (unavailable == PARA_REPL_SOURCE_CORRUPT ? unavailable : PARA_REPL_SOURCE_LOST) : OG_EAGAIN;
}

static status_t para_repl_source_next(knl_session_t *session, const para_repl_layout_t *layout,
    const para_repl_range_t *range, para_repl_pos_t *next)
{
    if (range->start.asn >= OG_INVALID_ASN - 1) {
        return OG_ERROR;
    }
    para_log_context_t *writer = layout->lanes[range->lane].writer;
    bool32 found = OG_FALSE;
    cm_spin_lock(&writer->b_flush_lock.lock, NULL);
    for (uint32 i = 0; i < writer->log_file_idx; i++) {
        log_file_t *candidate = writer->files[i];
        if (!LOG_IS_DROPPED(candidate->ctrl->flg) && candidate->head.rst_id == range->start.rst_id &&
            candidate->head.asn == range->start.asn + 1) {
            *next = (para_repl_pos_t){candidate->head.rst_id, candidate->head.asn,
                (uint32)candidate->ctrl->file_id, 0,
                CM_CALC_ALIGN(sizeof(log_file_head_t), candidate->ctrl->block_size)};
            found = OG_TRUE;
            break;
        }
    }
    cm_spin_unlock(&writer->b_flush_lock.lock);
    if (found) {
        return OG_SUCCESS;
    }
    int32 handle;
    device_type_t type;
    log_file_head_t head;
    if (layout->source != session->kernel->id) {
        OG_RETURN_IFERR(arch_update_arch_ctrl(layout->source));
    }
    status_t status = para_arch_open_replica_checked(session, layout->source, range->lane, range->start.rst_id,
        range->start.asn + 1, &handle, &type, &head);
    if (status != OG_SUCCESS) {
        return status == OG_EAGAIN ? para_repl_missing_generation(session, layout, range->lane,
            range->start.rst_id, range->start.asn + 1) : status;
    }
    *next = (para_repl_pos_t){head.rst_id, head.asn, log_head_file_id(&head), 0,
        CM_CALC_ALIGN(sizeof(head), head.block_size)};
    cm_close_device(type, &handle);
    return para_repl_position_valid(layout, range->lane, next) ? OG_SUCCESS : OG_ERROR;
}

static status_t para_repl_source_frame(const para_repl_layout_t *layout, para_repl_range_t *range,
    const char *payload, uint32 bytes, bool32 more)
{
    uint32 complete;
    status_t status = para_repl_frame_prefix(layout, range, payload, bytes, &complete);
    if (status == OG_SUCCESS) return status;
    /* A frame may span many small groups before its first aligned endpoint. */
    if (status == PARA_REPL_SOURCE_NEED_MORE && more) return status;
    OG_LOG_RUN_ERR("[PARA REPL] invalid source frame node=%u lane=%u file=%u rst=%u asn=%u "
        "offset=%llu bytes=%u more=%u parse_result=%d", layout->source, range->lane, range->start.file_id,
        range->start.rst_id, range->start.asn, (unsigned long long)range->start.end_offset, bytes, more, status);
    return PARA_REPL_SOURCE_CORRUPT;
}

static status_t para_repl_source_archive(knl_session_t *session, const para_repl_layout_t *layout,
    para_repl_range_t *range, char *payload, uint32 capacity, bool32 *sealed, para_repl_pos_t *next)
{
    int32 handle;
    device_type_t type;
    log_file_head_t head;
    status_t status = para_arch_open_replica_checked(session, layout->source, range->lane, range->start.rst_id,
        range->start.asn, &handle, &type, &head);
    if (status == OG_EAGAIN && layout->source != session->kernel->id) {
        /* A relay may have a stale in-memory catalog for another instance. */
        OG_RETURN_IFERR(arch_update_arch_ctrl(layout->source));
        status = para_arch_open_replica_checked(session, layout->source, range->lane, range->start.rst_id,
            range->start.asn, &handle, &type, &head);
    }
    if (status != OG_SUCCESS) {
        return status == OG_EAGAIN ? para_repl_missing_generation(session, layout, range->lane,
            range->start.rst_id, range->start.asn) : status;
    }
    const log_file_ctrl_t *ctrl = layout->files[range->start.file_id].ctrl;
    if (capacity < ctrl->block_size || capacity % ctrl->block_size != 0) {
        cm_close_device(type, &handle);
        return OG_ERROR;
    }
    if (log_head_file_id(&head) != range->start.file_id || head.block_size != ctrl->block_size ||
        head.write_pos > (uint64)ctrl->size || head.write_pos < range->start.end_offset ||
        head.write_pos % ctrl->block_size != 0) {
        status = PARA_REPL_SOURCE_CORRUPT;
    } else {
        *sealed = OG_TRUE;
        uint32 bytes = (uint32)MIN((uint64)capacity, head.write_pos - range->start.end_offset);
        if (bytes != 0) {
            status = cm_read_device(type, handle, (int64)range->start.end_offset, payload, bytes);
            if (status == OG_SUCCESS) {
                status = para_repl_source_frame(layout, range, payload, bytes,
                    range->start.end_offset + bytes < head.write_pos);
            }
        }
    }
    cm_close_device(type, &handle);
    if (status == OG_SUCCESS && range->bytes == 0) {
        status = para_repl_source_next(session, layout, range, next);
    }
    return status;
}

/* The intermediate standby forwards only its local source, as serial LSND
 * does. Upstream publication, never the local LGWR, bounds every read. */
status_t para_repl_cascade_snapshot(knl_session_t *session, const para_repl_layout_t *layout,
    redo_mb_snapshot_t *snapshot, para_repl_pos_t *cuts)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        layout->source != session->kernel->id ||
        !__atomic_load_n(&session->kernel->redo_source_ctx.files_ready, __ATOMIC_ACQUIRE)) return OG_ERROR;
    if (para_repl_cascade_terminal(session)) return OG_ERROR;
    uint64 bitmap, version;
    if (!para_repl_cascade_view(session, &bitmap, &version)) return OG_EAGAIN;
    if (__atomic_load_n(&session->kernel->redo_source_ctx.para_repair_sources, __ATOMIC_ACQUIRE) &
        (UINT64_C(1) << layout->source)) return OG_EAGAIN;
    bool32 exists = OG_FALSE;
    OG_RETURN_IFERR(redo_mailbox_load(session, layout->source, snapshot, &exists));
    /* Checkpoint takes ctrl_lock before the source write latch. A cascade
     * reader must drop its shared latch and retry on control contention. */
    if (!exists || snapshot->final_point.lfn != version || !(snapshot->flags & REDO_MB_CERTIFICATE) ||
        (snapshot->flags & (REDO_MB_REBUILD | REDO_MB_FINAL)) ||
        para_repl_mailbox_try_check(session, snapshot) != OG_SUCCESS) return OG_EAGAIN;
    uint64 signature;
    knl_securec_check(memcpy_sp(&signature, sizeof(signature), snapshot->last_batch_digest, sizeof(signature)));
    if (signature != layout->signature || snapshot->file_hwm != layout->file_hwm) return OG_ERROR;
    for (uint32 lane = 0; lane < layout->lane_count; lane++) {
        uint32 currents = 0;
        for (uint32 slot = 0; slot < layout->lanes[lane].file_count; slot++) {
            uint32 id = layout->lanes[lane].file_ids[slot];
            const redo_mb_file_t *file = &snapshot->files[id];
            if ((file->flags & REDO_MB_FILE_READY) && (file->last_lfn & REDO_MB_PARA_CURRENT)) {
                cuts[lane] = (para_repl_pos_t){file->rst_id, file->asn, id, 0,
                    (uint64)file->committed_end * layout->files[id].ctrl->block_size};
                if (!para_repl_position_valid(layout, lane, &cuts[lane])) return OG_ERROR;
                currents++;
            }
        }
        if (currents != 1) return OG_EAGAIN;
    }
    return OG_SUCCESS;
}

static status_t para_repl_cascade_next(knl_session_t *session, const para_repl_layout_t *layout,
    const redo_mb_snapshot_t *snapshot, uint32 lane, const para_repl_pos_t *start, para_repl_pos_t *next)
{
    if (start->asn == OG_INVALID_ASN - 1) return OG_ERROR;
    for (uint32 slot = 0; slot < layout->lanes[lane].file_count; slot++) {
        uint32 id = layout->lanes[lane].file_ids[slot];
        const redo_mb_file_t *file = &snapshot->files[id];
        if ((file->flags & REDO_MB_FILE_READY) && file->rst_id == start->rst_id && file->asn == start->asn + 1) {
            uint32 block = layout->files[id].ctrl->block_size;
            *next = (para_repl_pos_t){file->rst_id, file->asn, id, 0, CM_CALC_ALIGN(sizeof(log_file_head_t), block)};
            return OG_SUCCESS;
        }
    }
    int32 handle;
    device_type_t type;
    log_file_head_t head;
    OG_RETURN_IFERR(para_arch_open_replica_checked(session, layout->source, lane, start->rst_id,
        start->asn + 1, &handle, &type, &head));
    cm_close_device(type, &handle);
    *next = (para_repl_pos_t){head.rst_id, head.asn, log_head_file_id(&head), 0,
        CM_CALC_ALIGN(sizeof(head), head.block_size)};
    return para_repl_position_valid(layout, lane, next) ? OG_SUCCESS : OG_ERROR;
}

static status_t para_repl_cascade_read(knl_session_t *session, const para_repl_layout_t *layout,
    para_repl_range_t *range, char *payload, uint32 capacity, bool32 *sealed, para_repl_pos_t *next)
{
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) return OG_ERROR;
    para_repl_pos_t cuts[CPU_SEG_MAX_NUM];
    latch_t *reader = &session->kernel->redo_source_ctx.read_latch[layout->source];
    cm_latch_s(reader, session->id, OG_FALSE, NULL);
    status_t status = para_repl_cascade_snapshot(session, layout, snapshot, cuts);
    int32 handle = OG_INVALID_HANDLE;
    device_type_t type = DEV_TYPE_FILE;
    uint32 lane = range->lane;
    if (status == OG_SUCCESS && !para_repl_cut_covered(layout, lane, &cuts[lane], &range->start)) status = OG_EAGAIN;
    if (status == OG_SUCCESS) {
        const log_file_ctrl_t *ctrl = layout->files[range->start.file_id].ctrl;
        const redo_mb_file_t *entry = &snapshot->files[range->start.file_id];
        uint64 end;
        bool32 online = (entry->flags & REDO_MB_FILE_READY) && entry->rst_id == range->start.rst_id &&
            entry->asn == range->start.asn;
        if (online) {
            type = ctrl->type;
            status = cm_open_device(ctrl->name, type, knl_redo_io_flag(session), &handle);
            end = (uint64)entry->committed_end * ctrl->block_size;
            *sealed = (entry->flags & REDO_MB_FILE_SEALED) != 0;
            if (status == OG_SUCCESS) {
                aligned_buf_t block;
                status = cm_aligned_malloc(ctrl->block_size, "cascade source head", &block);
                if (status == OG_SUCCESS) {
                    status = cm_read_device(type, handle, 0, block.aligned_buf, ctrl->block_size);
                    if (status == OG_SUCCESS) {
                        log_file_head_t head;
                        knl_securec_check(memcpy_sp(&head, sizeof(head), block.aligned_buf, sizeof(head)));
                        char name[OG_FILE_NAME_BUFFER_SIZE];
                        knl_securec_check(strcpy_sp(name, sizeof(name), ctrl->name));
                        if (log_verify_head_checksum(session, &head, name) != OG_SUCCESS ||
                            head.rst_id != entry->rst_id || head.asn != entry->asn ||
                            log_head_file_id(&head) != range->start.file_id || head.block_size != ctrl->block_size ||
                            head.write_pos < end) status = OG_EAGAIN;
                    }
                    cm_aligned_free(&block);
                }
            }
        } else {
            log_file_head_t head;
            status = para_arch_open_replica_checked(session, layout->source, lane, range->start.rst_id,
                range->start.asn, &handle, &type, &head);
            end = status == OG_SUCCESS ? head.write_pos : 0;
            *sealed = OG_TRUE;
            if (status == OG_SUCCESS && (log_head_file_id(&head) != range->start.file_id ||
                head.block_size != ctrl->block_size)) status = PARA_REPL_SOURCE_CORRUPT;
        }
        range->bytes = 0;
        if (status == OG_SUCCESS && (end > (uint64)ctrl->size || end < range->start.end_offset ||
            end % ctrl->block_size != 0 || capacity < ctrl->block_size || capacity % ctrl->block_size != 0))
            status = OG_ERROR;
        if (status == OG_SUCCESS && range->start.end_offset < end) {
            uint32 bytes = (uint32)MIN((uint64)capacity, end - range->start.end_offset);
            status = cm_read_device(type, handle, range->start.end_offset, payload, bytes);
            if (status == OG_SUCCESS) status = para_repl_source_frame(layout, range, payload, bytes,
                range->start.end_offset + bytes < end);
        }
        if (status == OG_SUCCESS && *sealed && range->bytes == 0)
            status = para_repl_cascade_next(session, layout, snapshot, lane, &range->start, next);
    }
    if (handle != OG_INVALID_HANDLE) cm_close_device(type, &handle);
    cm_unlatch(reader, NULL);
    free(snapshot);
    return status;
}

/* Only the local writer publishes a synced cut. Frozen relays use synthetic
 * writers and must never borrow the live node's tail or cache. */
static bool32 para_repl_local_cut(knl_session_t *session, const para_repl_layout_t *layout,
    const para_repl_range_t *range, para_repl_pos_t *cut)
{
    int32 lrc;
    return layout->source == session->kernel->id &&
        layout->lanes[range->lane].writer == session->kernel->para_log_ctx[range->lane] &&
        para_repl_read_durable_cut(session, range->lane, cut, &lrc) &&
        para_repl_same_file(cut, &range->start) && para_repl_position_valid(layout, range->lane, cut);
}

static bool32 para_repl_copy_cached(para_log_repl_cache_t *cache, const para_repl_pos_t *pos,
    char *payload, uint32 bytes)
{
    if (cache == NULL || !cm_spin_try_lock(&cache->lock)) {
        return OG_FALSE;
    }
    bool32 hit = pos->file_id == cache->file_id && pos->rst_id == cache->rst_id && pos->asn == cache->asn &&
        pos->end_offset >= cache->begin && bytes <= cache->used &&
        pos->end_offset - cache->begin <= cache->used - bytes;
    if (hit) {
        knl_securec_check(memcpy_sp(payload, bytes, cache->data + (pos->end_offset - cache->begin), bytes));
    }
    cm_spin_unlock(&cache->lock);
    return hit;
}
static status_t para_repl_source_read_once(knl_session_t *session, const para_repl_layout_t *layout,
    para_repl_range_t *range, char *payload, uint32 capacity, bool32 *sealed, para_repl_pos_t *next)
{
    if (!para_log_dual_cluster_enabled(session) ||
        range == NULL || payload == NULL || sealed == NULL || next == NULL ||
        !para_repl_position_valid(layout, range->lane, &range->start)) {
        return OG_ERROR;
    }
    if (DB_IS_PHYSICAL_STANDBY(&session->kernel->db))
        return para_repl_cascade_read(session, layout, range, payload, capacity, sealed, next);
    if (!DB_IS_PRIMARY(&session->kernel->db)) return OG_ERROR;
    para_log_context_t *writer = layout->lanes[range->lane].writer;
    if (writer == NULL) {
        return OG_ERROR;
    }
    uint32 slot = layout->files[range->start.file_id].slot;
    log_file_t *file = writer->files[slot];
    *sealed = OG_FALSE;
    range->bytes = 0;
    para_repl_pos_t cut;
    bool32 fast = para_repl_local_cut(session, layout, range, &cut);
    if (fast && range->start.end_offset == cut.end_offset &&
        capacity >= file->ctrl->block_size && capacity % file->ctrl->block_size == 0) {
        return OG_SUCCESS;
    }
    /* Confirm an apparent peer-ahead conflict under the original flush lock. */
    fast = fast && range->start.end_offset < cut.end_offset;
    if (fast) {
        /* Recycle and switch take this latch exclusively. Never take the
         * flush lock while holding it, or inspect a mutable write_pos here. */
        cm_latch_s(&file->latch, session->id, OG_FALSE, NULL);
        fast = file->head.asn == cut.asn && file->head.rst_id == cut.rst_id &&
            para_repl_local_cut(session, layout, range, &cut);
        if (!fast) {
            cm_unlatch(&file->latch, NULL);
        }
    }
    uint64 end = 0;
    status_t status = OG_SUCCESS;
    bool32 read_archive = OG_FALSE;
    bool32 durable_cut = fast;
    if (fast) {
        end = cut.end_offset;
    } else {
        cm_spin_lock(&writer->b_flush_lock.lock, NULL);
        cm_latch_s(&file->latch, session->id, OG_FALSE, NULL);
        end = file->head.write_pos;
        if (file->head.rst_id != range->start.rst_id || file->head.asn != range->start.asn) {
            read_archive = OG_TRUE;
            status = OG_EAGAIN;
        } else if (slot == writer->curr_file) {
            int32 lrc;
            if (!para_repl_read_durable_cut(session, range->lane, &cut, &lrc) ||
                !para_repl_same_file(&cut, &range->start)) {
                status = OG_EAGAIN;
            } else {
                end = cut.end_offset;
                durable_cut = OG_TRUE;
            }
        } else {
            *sealed = OG_TRUE;
        }
        cm_spin_unlock(&writer->b_flush_lock.lock);
    }
    if (status == OG_SUCCESS && durable_cut && range->start.end_offset > end) {
        /* A confirmed peer position beyond the recovered source is a history
         * conflict. Use the existing repair protocol instead of retrying forever. */
        status = PARA_REPL_SOURCE_CORRUPT;
    } else if (status == OG_SUCCESS && (range->start.end_offset > end ||
        capacity < file->ctrl->block_size || capacity % file->ctrl->block_size != 0)) {
        status = OG_ERROR;
    }
    if (status == OG_SUCCESS && range->start.end_offset < end) {
        uint32 bytes = (uint32)MIN((uint64)capacity, end - range->start.end_offset);
        bool32 more = range->start.end_offset + bytes < end;
        uint32 complete;
        /* A cache miss or invalid copy must be checked against the device. */
        if (!fast || !para_repl_copy_cached(writer->repl_cache, &range->start, payload, bytes) ||
            para_repl_frame_prefix(layout, range, payload, bytes, &complete) != OG_SUCCESS) {
            status = cm_read_device(file->ctrl->type, file->handle, (int64)range->start.end_offset, payload, bytes);
            if (status == OG_SUCCESS) {
                status = para_repl_source_frame(layout, range, payload, bytes, more);
            }
        }
    }
    cm_unlatch(&file->latch, NULL);
    if (read_archive) {
        status = para_repl_source_archive(session, layout, range, payload, capacity, sealed, next);
    } else if (status == OG_SUCCESS && *sealed && range->bytes == 0) {
        status = para_repl_source_next(session, layout, range, next);
    }
    if (status == OG_ERROR) {
        OG_LOG_RUN_ERR("[PARA REPL] unreadable source range node=%u lane=%u file=%u rst=%u asn=%u offset=%llu",
            layout->source, range->lane, range->start.file_id, range->start.rst_id, range->start.asn,
            (unsigned long long)range->start.end_offset);
    }
    return status;
}

status_t para_repl_source_read(knl_session_t *session, const para_repl_layout_t *layout,
    para_repl_range_t *range, aligned_buf_t *payload, uint32 *capacity, uint64 limit,
    bool32 *sealed, para_repl_pos_t *next)
{
    if (!para_log_dual_cluster_enabled(session) || payload == NULL || capacity == NULL || *capacity == 0) {
        return OG_ERROR;
    }
    for (;;) {
        uint32 bytes = (uint32)MIN((uint64)*capacity, limit);
        status_t status = para_repl_source_read_once(session, layout, range, payload->aligned_buf, bytes, sealed, next);
        if (status != PARA_REPL_SOURCE_NEED_MORE) return status;
        if (*capacity >= PARA_REPL_MAX_PAYLOAD || bytes == limit) {
            /* An execution/wire limit is not evidence of damaged durable redo. */
            OG_LOG_RUN_ERR("[PARA REPL] source frame exceeds read limit node=%u lane=%u file=%u asn=%u "
                "offset=%llu capacity=%u limit=%llu", layout->source, range->lane, range->start.file_id,
                range->start.asn, (unsigned long long)range->start.end_offset, *capacity, (unsigned long long)limit);
            return OG_ERROR;
        }
        OG_RETURN_IFERR(para_repl_grow_buffer(payload, capacity));
    }
}

typedef struct st_para_repl_extent {
    uint32 asn, block;
    uint64 end;
} para_repl_extent_t;

static int para_repl_extent_compare(const void *left, const void *right)
{
    uint32 a = ((const para_repl_extent_t *)left)->asn;
    uint32 b = ((const para_repl_extent_t *)right)->asn;
    return a < b ? -1 : a > b ? 1 : 0;
}

/* Observation only: sum each generation's valid body, excluding file heads.
 * Read catalog metadata, not file bodies, and never publish a repair diagnosis
 * from a view sample racing archive cleanup or a file switch. */
status_t para_repl_source_backlog(knl_session_t *session, const para_repl_layout_t *layout, uint32 lane,
    const para_repl_pos_t *begin, const para_repl_pos_t *end, uint64 *bytes)
{
    if (!para_log_dual_cluster_enabled(session) || bytes == NULL ||
        (!DB_IS_PRIMARY(&session->kernel->db) && !DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) ||
        !para_repl_position_valid(layout, lane, begin) || !para_repl_position_valid(layout, lane, end) ||
        begin->rst_id != end->rst_id || begin->asn > end->asn) return OG_ERROR;
    if (begin->asn == end->asn && begin->file_id != end->file_id) return OG_ERROR;
    if (para_repl_same_file(begin, end)) {
        if (begin->end_offset > end->end_offset) return OG_ERROR;
        *bytes = end->end_offset - begin->end_offset;
        return OG_SUCCESS;
    }
    /* Only the primary owns the writer history needed across generations. */
    if (!DB_IS_PRIMARY(&session->kernel->db)) return OG_EAGAIN;
    para_log_context_t *writer = layout->lanes[lane].writer;
    if (writer == NULL || end->asn - begin->asn > OG_MAX_ARCH_NUM + writer->log_file_idx) return OG_EAGAIN;
    uint32 capacity = OG_MAX_ARCH_NUM + writer->log_file_idx;
    para_repl_extent_t *extents = malloc(capacity * sizeof(*extents));
    if (extents == NULL) return OG_ERROR;
    uint32 count = 0;
    cm_spin_lock(&writer->b_flush_lock.lock, NULL);
    for (uint32 slot = 0; slot < writer->log_file_idx; slot++) {
        log_file_t *file = writer->files[slot];
        if (!LOG_IS_DROPPED(file->ctrl->flg) && file->head.rst_id == begin->rst_id &&
            file->head.asn >= begin->asn && file->head.asn < end->asn) {
            extents[count++] = (para_repl_extent_t){file->head.asn, file->ctrl->block_size, file->head.write_pos};
        }
    }
    cm_spin_unlock(&writer->b_flush_lock.lock);
    uint32 first = arch_get_arch_start(session, layout->source), last = arch_get_arch_end(session, layout->source);
    for (uint32 slot = first; slot != last; slot = (slot + 1) % OG_MAX_ARCH_NUM) {
        arch_ctrl_t *entry = db_get_arch_ctrl(session, slot, layout->source);
        if (entry != NULL && entry->recid != 0 && entry->rst_id == begin->rst_id && entry->asn >= begin->asn &&
            entry->asn < end->asn && entry->block_size >= sizeof(log_file_head_t) && entry->blocks > 0 &&
            para_arch_entry_lane(entry) == lane) {
            extents[count++] = (para_repl_extent_t){entry->asn, entry->block_size,
                (uint64)entry->blocks * entry->block_size};
        }
    }
    qsort(extents, count, sizeof(*extents), para_repl_extent_compare);
    uint64 total = 0;
    uint32 expected = begin->asn;
    status_t status = OG_SUCCESS;
    for (uint32 i = 0; i < count && status == OG_SUCCESS; i++) {
        para_repl_extent_t *extent = &extents[i];
        if (i != 0 && extent->asn == extents[i - 1].asn) {
            if (extent->block != extents[i - 1].block || extent->end != extents[i - 1].end) status = OG_EAGAIN;
            continue;
        }
        uint64 start = extent->asn == begin->asn ? begin->end_offset : CM_CALC_ALIGN(sizeof(log_file_head_t), extent->block);
        if (extent->asn != expected || extent->block < sizeof(log_file_head_t) || extent->end < start ||
            extent->end % extent->block != 0 || total > OG_INVALID_ID64 - (extent->end - start)) {
            status = OG_EAGAIN;
            break;
        }
        total += extent->end - start;
        expected++;
    }
    uint64 header = CM_CALC_ALIGN(sizeof(log_file_head_t), layout->files[end->file_id].ctrl->block_size);
    if (expected != end->asn || first != arch_get_arch_start(session, layout->source) ||
        last != arch_get_arch_end(session, layout->source) || total > OG_MAX_INT64 - (end->end_offset - header)) {
        status = OG_EAGAIN;
    }
    if (status == OG_SUCCESS) *bytes = total + end->end_offset - header;
    free(extents);
    return status;
}

status_t para_repl_source_prefix_checked(knl_session_t *session, const para_repl_layout_t *layout,
    const para_repl_pos_t *received, const para_repl_pos_t *ends, uint64 ceiling, uint64 *safe,
    status_t (*poll)(void *), void *argument, uint32 *failed_lane)
{
    if (!para_log_dual_cluster_enabled(session)) return OG_ERROR;
    aligned_buf_t buffer;
    uint32 capacity = SIZE_M(2);
    OG_RETURN_IFERR(cm_aligned_malloc(capacity, "parallel prefix proof", &buffer));
    *safe = ceiling;
    status_t status = OG_SUCCESS;
    /* Scan the entire fixed unsent suffix: physical LSN order need not increase.
     * Every group omitted from the acknowledged vector must be above safe. */
    for (uint32 lane = 0; lane < layout->lane_count && status == OG_SUCCESS; lane++) {
        para_repl_range_t range = {0};
        range.lane = lane;
        range.start = received[lane];
        while (!para_repl_cut_covered(layout, lane, &range.start, &ends[lane])) {
            if (poll != NULL && poll(argument) != OG_SUCCESS) {
                status = OG_ERROR;
                break;
            }
            uint64 limit = PARA_REPL_MAX_PAYLOAD;
            if (para_repl_same_file(&range.start, &ends[lane])) {
                limit = ends[lane].end_offset - range.start.end_offset;
            }
            bool32 sealed;
            para_repl_pos_t next;
            status = para_repl_source_read(session, layout, &range, &buffer, &capacity, limit, &sealed, &next);
            if (status != OG_SUCCESS) {
                if (failed_lane != NULL) *failed_lane = lane;
                break;
            }
            if (range.bytes != 0) {
                uint64 low, high;
                status = para_repl_payload_bounds(layout, &range, buffer.aligned_buf, range.bytes, &low, &high);
                if (status != OG_SUCCESS) {
                    break;
                }
                *safe = MIN(*safe, low - 1);
                range.start.end_offset += range.bytes;
            } else if (sealed) {
                range.start = next;
            } else {
                status = OG_EAGAIN;
                break;
            }
        }
    }
    cm_aligned_free(&buffer);
    return status;
}

status_t para_repl_source_prefix(knl_session_t *session, const para_repl_layout_t *layout,
    const para_repl_pos_t *received, const para_repl_pos_t *ends, uint64 ceiling, uint64 *safe,
    status_t (*poll)(void *), void *argument)
{
    return para_repl_source_prefix_checked(session, layout, received, ends, ceiling, safe, poll, argument, NULL);
}

status_t para_repl_source_seed(knl_session_t *session, const para_repl_layout_t *layout)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PRIMARY(&session->kernel->db) || !DB_IS_OPEN(session)) {
        return OG_EAGAIN;
    }
    for (uint32 g = 0; g < layout->lane_count; g++) {
        para_log_context_t *writer = layout->lanes[g].writer;
        cm_spin_lock(&writer->b_flush_lock.lock, NULL);
        if (writer->curr_file >= writer->log_file_idx) {
            cm_spin_unlock(&writer->b_flush_lock.lock);
            return OG_ERROR;
        }
        cm_spin_lock(&writer->repl_tail_lock, NULL);
        bool32 seeded = writer->repl_tail.end_offset != 0;
        cm_spin_unlock(&writer->repl_tail_lock);
        if (!seeded) {
            log_file_t *file = writer->files[writer->curr_file];
            para_repl_pos_t position = {file->head.rst_id, file->head.asn, (uint32)file->ctrl->file_id, 0,
                file->head.write_pos};
            if (!para_repl_position_valid(layout, g, &position) ||
                cm_fdatasync_device(file->ctrl->type, file->handle) != OG_SUCCESS) {
                cm_spin_unlock(&writer->b_flush_lock.lock);
                return OG_ERROR;
            }
            /* OPEN has completed recovery. A lane with no new LRC still needs a physical baseline. */
            cm_spin_lock(&writer->repl_tail_lock, NULL);
            writer->repl_tail.rst_id = position.rst_id;
            writer->repl_tail.asn = position.asn;
            writer->repl_tail.file_id = position.file_id;
            writer->repl_tail.end_offset = position.end_offset;
            writer->repl_tail.lrc = para_log_lrc_load_acquire(&writer->last_flushed_lrc);
            for (uint32 slot = 0; slot < writer->log_file_idx; slot++) {
                uint64 last = writer->files[slot]->head.last_lsn;
                if (last != OG_INVALID_ID64) writer->repl_tail.lsn = MAX(writer->repl_tail.lsn, last);
            }
            writer->repl_tail.flush_time = cm_monotonic_now();
            cm_spin_unlock(&writer->repl_tail_lock);
        }
        cm_spin_unlock(&writer->b_flush_lock.lock);
    }
    return OG_SUCCESS;
}

void para_repl_source_capture(knl_session_t *session, const para_repl_layout_t *layout, uint64 *lsn, int32 *targets)
{
    /* Reservation precedes LSN allocation. Take C first, then cover every reservation visible after C.
     * A delayed reserver may get an LSN > C; waiting for it is conservative, never an undercount. */
    *lsn = DB_CURR_LSN(session);
    para_log_snap_flush_lrc(session, targets, layout->lane_count);
}

status_t para_repl_source_certify(knl_session_t *session, uint64 lsn)
{
    /* An idle source's Lamport clock can outrun its redo. Persist the promise so
     * a process restart cannot generate redo below an already advertised frontier. */
    cm_spin_lock(&session->kernel->db.ctrl_lock, NULL);
    dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, session->kernel->id);
    ctrl->lsn = MAX((uint64)ctrl->lsn, lsn);
    cm_spin_unlock(&session->kernel->db.ctrl_lock);
    return dtc_save_ctrl(session, session->kernel->id);
}

static status_t para_repl_restore_head_internal(knl_session_t *session, uint32 source, uint32 file_id,
    const redo_mb_snapshot_t *snapshot, int32 handle, log_file_head_t *head, uint32 *repair_reason)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        snapshot == NULL || !(snapshot->flags & REDO_MB_PARALLEL) || file_id >= snapshot->file_hwm ||
        snapshot->identity.node_id != source) {
        return OG_ERROR;
    }
    para_repl_layout_t *layout = malloc(sizeof(*layout));
    if (layout == NULL) {
        return OG_ERROR;
    }
    status_t status = para_repl_load_layout(session, source, OG_FALSE, layout);
    if (status != OG_SUCCESS) {
        free(layout);
        return status;
    }
    const log_file_ctrl_t *ctrl = layout->files[file_id].ctrl;
    const redo_mb_file_t *file = &snapshot->files[file_id];
    uint64 signature;
    knl_securec_check(memcpy_sp(&signature, sizeof(signature), snapshot->last_batch_digest, sizeof(signature)));
    if (signature != layout->signature) {
        free(layout);
        return OG_ERROR;
    }
    uint64 begin = CM_CALC_ALIGN(sizeof(*head), ctrl->block_size);
    para_repl_range_t range = {{file->rst_id, file->asn, file_id, 0, begin}, layout->files[file_id].lane, 0, 0, 0};
    bool32 inactive = !(file->flags & REDO_MB_FILE_READY) && (file->asn == 0 || file->asn == OG_INVALID_ASN);
    if (!inactive && !para_repl_position_valid(layout, range.lane, &range.start)) {
        free(layout);
        return OG_ERROR;
    }
    aligned_buf_t buffer;
    if (cm_aligned_malloc(PARA_REPL_MAX_PAYLOAD, "parallel head recovery", &buffer) != OG_SUCCESS) {
        free(layout);
        return OG_ERROR;
    }
    uint64 lowest = OG_INVALID_ID64, highest = 0;
    while (!inactive && range.start.end_offset < (uint64)ctrl->size) {
        uint32 bytes = (uint32)MIN((uint64)PARA_REPL_MAX_PAYLOAD, (uint64)ctrl->size - range.start.end_offset);
        bytes -= bytes % ctrl->block_size;
        if (bytes == 0 || cm_read_device(ctrl->type, handle, (int64)range.start.end_offset,
            buffer.aligned_buf, bytes) != OG_SUCCESS) {
            status = OG_ERROR;
            break;
        }
        uint32 complete;
        status = para_repl_recovery_prefix(layout, &range, buffer.aligned_buf, bytes, &complete);
        if (status != OG_SUCCESS || complete == 0) {
            break;
        }
        uint64 min_lsn, max_lsn;
        status = para_repl_payload_bounds(layout, &range, buffer.aligned_buf, complete, &min_lsn, &max_lsn);
        if (status != OG_SUCCESS) {
            break;
        }
        lowest = MIN(lowest, min_lsn);
        highest = MAX(highest, max_lsn);
        range.start.end_offset += complete;
    }
    if (range.start.end_offset < (uint64)file->committed_end * ctrl->block_size) {
        if (status == OG_SUCCESS && repair_reason != NULL) {
            /* A successfully read/validated prefix ended before the persisted
             * commitment. A transient read failure is not corruption evidence. */
            *repair_reason = PARA_REPL_REPAIR_COMMITTED_LOST;
        }
        status = OG_ERROR; /* Never repair by discarding an already published committed range. */
    }
    if (status == OG_SUCCESS) {
        status = cm_fdatasync_device(ctrl->type, handle);
    }
    if (status == OG_SUCCESS) {
        knl_securec_check(memset_sp(head, sizeof(*head), 0, sizeof(*head)));
        head->rst_id = file->rst_id;
        head->dbid = session->kernel->db.ctrl.core.dbid;
        head->asn = inactive ? OG_INVALID_ASN : file->asn;
        head->block_size = ctrl->block_size;
        head->write_pos = range.start.end_offset;
        head->first_lsn = lowest == OG_INVALID_ID64 ? 0 : lowest;
        head->last_lsn = highest;
        head->first = head->last = OG_INVALID_ID64;
        log_head_set_file_id(head, file_id);
        log_calc_head_checksum(session, head);
        status = cm_read_device(ctrl->type, handle, 0, buffer.aligned_buf, ctrl->block_size);
        if (status == OG_SUCCESS) {
            knl_securec_check(memcpy_sp(buffer.aligned_buf, ctrl->block_size, head, sizeof(*head)));
            status = cm_write_device(ctrl->type, handle, 0, buffer.aligned_buf, ctrl->block_size);
        }
        if (status == OG_SUCCESS) {
            status = cm_fdatasync_device(ctrl->type, handle);
        }
    }
    cm_aligned_free(&buffer);
    free(layout);
    return status;
}

status_t para_repl_restore_head(knl_session_t *session, uint32 source, uint32 file_id,
    const redo_mb_snapshot_t *snapshot, int32 handle, log_file_head_t *head)
{
    return para_repl_restore_head_internal(session, source, file_id, snapshot, handle, head, NULL);
}
