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
 * knl_redo_mailbox.c
 *
 *
 * IDENTIFICATION
 * src/kernel/persist/knl_redo_mailbox.c
 *
 * -------------------------------------------------------------------------
 */
#include "knl_persist_module.h"
#include "knl_database.h"
#include "knl_redo_mailbox.h"
#include "repl_para_publish.h"
#include "knl_parallel_log.h"
#include "knl_context.h"
#include "knl_db_ctrl.h"
#include "dtc_database.h"
#include "dtc_dls.h"
#include "knl_ckpt.h"
#include "rc_reform.h"
#include "dtc_switchover.h"
#include <stddef.h>

typedef struct redo_mailbox_device {
    knl_session_t *session;
    int32 handles[OG_MAX_CTRL_FILES];
    char *buffer;
    char *allocation;
    uint32 mirror_count;
    device_type_t types[OG_MAX_CTRL_FILES];
} redo_mailbox_device_t;

typedef struct redo_mailbox_writer {
    redo_mailbox_device_t device;
    redo_mb_io_t io;
    uint64 configuration;
} redo_mailbox_writer_t;

CM_STATIC_ASSERT(REDO_MB_SOURCE_COUNT == OG_MAX_INSTANCES);
CM_STATIC_ASSERT(REDO_MB_FILE_COUNT == OG_MAX_LOG_FILES);
CM_STATIC_ASSERT(REDO_MB_PAGE_SIZE == OG_DFLT_CTRL_BLOCK_SIZE);
CM_STATIC_ASSERT(REDO_MB_HEAD_SIZE == sizeof(log_file_head_t));
CM_STATIC_ASSERT(REDO_MB_PAGE_BEGIN == CTRL_REDO_MAILBOX_BEGIN);
CM_STATIC_ASSERT(CTRL_MAX_PAGES_CLUSTERED == CTRL_REDO_MAILBOX_BEGIN + REDO_MB_SOURCE_COUNT);

static void redo_mailbox_base_identity(knl_session_t *session, uint32 node_id, redo_mb_identity_t *identity)
{
    database_t *db = &session->kernel->db;
    uint64 configuration = UINT64_C(14695981039346656037);
    dtc_node_ctrl_t *node = dtc_get_ctrl(session, node_id);
    for (uint32 file_id = 0; file_id < node->log_hwm; file_id++) {
        log_file_ctrl_t *file = (log_file_ctrl_t *)db_get_log_ctrl_item(db->ctrl.pages, file_id,
            sizeof(log_file_ctrl_t), db->ctrl.log_segment, node_id);
        uint64 fields[] = {file_id, (uint64)file->size, file->block_size, file->type,
            LOG_IS_DROPPED(file->flg) ? 1 : 0};
        for (uint32 field = 0; field < sizeof(fields) / sizeof(fields[0]); field++) {
            for (uint32 byte = 0; byte < sizeof(uint64); byte++) {
                configuration ^= (fields[field] >> (byte * 8)) & 255;
                configuration *= UINT64_C(1099511628211);
            }
        }
    }
    identity->node_id = node_id;
    identity->dbid = db->ctrl.core.dbid;
    identity->history = ((uint64)db->ctrl.core.dbid << 32) | ((uint64)db->ctrl.core.cluster_epoch + 1);
    identity->configuration = configuration;
}

void redo_mailbox_stream_identity(knl_session_t *session, uint32 node_id, redo_mb_identity_t *identity)
{
    redo_mailbox_base_identity(session, node_id, identity);
    for (uint32 byte = 0; byte < sizeof(uint64); byte++) {
        identity->configuration *= UINT64_C(1099511628211); /* zero BUILD nonce on the wire */
    }
}

void redo_mailbox_identity(knl_session_t *session, uint32 node_id, redo_mb_identity_t *identity)
{
    redo_mailbox_base_identity(session, node_id, identity);
    /* A receiver-local BUILD nonce must not change the source wire identity. */
    for (uint32 byte = 0; byte < sizeof(uint64); byte++) {
        identity->configuration ^= (session->kernel->db.ctrl.core.redo_build_id >> (byte * 8)) & 255;
        identity->configuration *= UINT64_C(1099511628211);
    }
}

static int redo_mailbox_device_read(void *context, uint32_t mirror, uint64_t offset, void *buffer, size_t size)
{
    redo_mailbox_device_t *device = context;
    if (device->handles[mirror] == OG_INVALID_HANDLE || size > REDO_MB_BANK_SIZE ||
        cm_read_device(device->types[mirror], device->handles[mirror],
        (int64)offset, device->buffer, (int32)size) != OG_SUCCESS) {
        return -1;
    }
    errno_t ret = memcpy_sp(buffer, size, device->buffer, size);
    knl_securec_check(ret);
    return 0;
}

static int redo_mailbox_device_write(void *context, uint32_t mirror, uint64_t offset, const void *buffer, size_t size)
{
    redo_mailbox_device_t *device = context;
    if (size > REDO_MB_BANK_SIZE) {
        return -1;
    }
    errno_t ret = memcpy_sp(device->buffer, REDO_MB_BANK_SIZE, buffer, size);
    knl_securec_check(ret);
    return cm_write_device(device->types[mirror], device->handles[mirror], (int64)offset, device->buffer, (int32)size) ==
        OG_SUCCESS ? 0 : -1;
}

static int redo_mailbox_device_sync(void *context, uint32_t mirror)
{
    redo_mailbox_device_t *device = context;
    return cm_fdatasync_device(device->types[mirror], device->handles[mirror]) == OG_SUCCESS ? 0 : -1;
}

static void redo_mailbox_device_close(redo_mailbox_device_t *device)
{
    for (uint32 mirror = 0; mirror < device->mirror_count; mirror++) {
        if (device->handles[mirror] != OG_INVALID_HANDLE) {
            cm_close_device(device->types[mirror], &device->handles[mirror]);
        }
    }
    CM_FREE_PTR(device->allocation);
}

static status_t redo_mailbox_device_open_internal(knl_session_t *session, redo_mailbox_device_t *device,
    redo_mb_io_t *io, bool32 allow_mirror_open_failure)
{
    if (session->kernel->db.ctrlfiles.count == 0 || session->kernel->db.ctrlfiles.count > OG_MAX_CTRL_FILES) {
        return OG_ERROR;
    }
    device->session = session;
    device->mirror_count = session->kernel->db.ctrlfiles.count;
    for (uint32 mirror = 0; mirror < OG_MAX_CTRL_FILES; mirror++) {
        device->handles[mirror] = OG_INVALID_HANDLE;
    }
    device->allocation = malloc(REDO_MB_BANK_SIZE + OG_MAX_ALIGN_SIZE_4K);
    if (device->allocation == NULL) {
        return OG_ERROR;
    }
    device->buffer = cm_aligned_buf(device->allocation);
    uint32 opened = 0;
    for (uint32 mirror = 0; mirror < session->kernel->db.ctrlfiles.count; mirror++) {
        ctrlfile_t *file = &session->kernel->db.ctrlfiles.items[mirror];
        device->types[mirror] = file->type;
        if (cm_open_device(file->name, file->type, knl_io_flag(session), &device->handles[mirror]) != OG_SUCCESS) {
            if (allow_mirror_open_failure) {
                OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                    "[REDO SOURCE] cannot open mailbox mirror %s, try another mirror", file->name);
                continue;
            }
            redo_mailbox_device_close(device);
            return OG_ERROR;
        }
        opened++;
    }
    if (opened == 0) {
        redo_mailbox_device_close(device);
        return OG_ERROR;
    }
    io->context = device;
    io->mirror_count = session->kernel->db.ctrlfiles.count;
    io->read = redo_mailbox_device_read;
    io->write = redo_mailbox_device_write;
    io->sync = redo_mailbox_device_sync;
    return OG_SUCCESS;
}

static status_t redo_mailbox_device_open(knl_session_t *session, redo_mailbox_device_t *device, redo_mb_io_t *io)
{
    return redo_mailbox_device_open_internal(session, device, io, OG_FALSE);
}

static uint64 redo_mailbox_members(knl_session_t *session)
{
    uint64 hash = session->kernel->db.ctrlfiles.count;
    for (uint32 i = 0; i < session->kernel->db.ctrlfiles.count; i++) {
        ctrlfile_t *file = &session->kernel->db.ctrlfiles.items[i];
        hash = (hash ^ file->type) * UINT64_C(1099511628211);
        for (const char *name = file->name; *name != 0; name++) {
            hash = (hash ^ (uint8)*name) * UINT64_C(1099511628211);
        }
    }
    return hash;
}

status_t redo_mailbox_writer_open(knl_session_t *session, void **writer)
{
    redo_mailbox_writer_t *opened = calloc(1, sizeof(*opened));
    if (opened == NULL) {
        return OG_ERROR;
    }
    if (redo_mailbox_device_open(session, &opened->device, &opened->io) != OG_SUCCESS) {
        free(opened);
        return OG_ERROR;
    }
    opened->configuration = redo_mailbox_members(session);
    *writer = opened;
    return OG_SUCCESS;
}

status_t redo_mailbox_writer_save(void *writer, redo_mb_snapshot_t *snapshot)
{
    redo_mailbox_writer_t *opened = writer;
    if (opened == NULL || snapshot->identity.node_id >= OG_MAX_INSTANCES) {
        return OG_ERROR;
    }
    knl_session_t *session = opened->device.session;
    uint64 configuration = redo_mailbox_members(session);
    if (configuration != opened->configuration || opened->io.mirror_count == 0) {
        redo_mailbox_device_close(&opened->device);
        if (redo_mailbox_device_open(session, &opened->device, &opened->io) != OG_SUCCESS) {
            opened->configuration = 0;
            opened->io.mirror_count = 0;
            return OG_ERROR;
        }
        opened->configuration = configuration;
    }
    latch_t *publisher = &session->kernel->redo_source_ctx.publisher_latch[snapshot->identity.node_id];
    cm_latch_x(publisher, session->id, NULL);
    int result = redo_mb_publish(&opened->io, snapshot);
    cm_unlatch(publisher, NULL);
    return result == REDO_MB_OK ? OG_SUCCESS : OG_ERROR;
}

void redo_mailbox_writer_close(void **writer)
{
    if (*writer != NULL) {
        redo_mailbox_writer_t *opened = *writer;
        redo_mailbox_device_close(&opened->device);
        free(opened);
        *writer = NULL;
    }
}

status_t redo_mailbox_load(knl_session_t *session, uint32 node_id, redo_mb_snapshot_t *snapshot, bool32 *exists)
{
    if (node_id >= session->kernel->db.ctrl.core.node_count || node_id >= OG_MAX_INSTANCES ||
        !DB_IS_CLUSTER(session) || dtc_get_ctrl(session, node_id)->log_hwm > OG_MAX_LOG_FILES) {
        return OG_ERROR;
    }
    redo_mb_identity_t identity;
    redo_mailbox_identity(session, node_id, &identity);
    redo_mailbox_device_t device;
    redo_mb_io_t io;
    OG_RETURN_IFERR(redo_mailbox_device_open_internal(session, &device, &io, OG_TRUE));
    int result = redo_mb_read_first_valid(&io, &identity, snapshot);
    redo_mailbox_device_close(&device);
    *exists = result == REDO_MB_OK;
    if (result == REDO_MB_OK) {
        cm_reset_error();
    }
    if (result == REDO_MB_AGAIN) {
        return OG_TIMEDOUT;
    }
    return result == REDO_MB_OK || result == REDO_MB_EMPTY ? OG_SUCCESS : OG_ERROR;
}

static status_t redo_mailbox_save_internal(knl_session_t *session, redo_mb_snapshot_t *snapshot, uint64 build_id)
{
    if (snapshot->identity.node_id >= OG_MAX_INSTANCES) {
        return OG_ERROR;
    }
    redo_mailbox_device_t device;
    redo_mb_io_t io;
    OG_RETURN_IFERR(redo_mailbox_device_open(session, &device, &io));
    latch_t *publisher = &session->kernel->redo_source_ctx.publisher_latch[snapshot->identity.node_id];
    cm_latch_x(publisher, session->id, NULL);
    bool32 parallel = para_log_dual_cluster_enabled(session) && (snapshot->flags & REDO_MB_PARALLEL) &&
        DB_IS_CLUSTER(session) && !DB_CLUSTER_NO_CMS;
    drlatch_t *shared = &session->kernel->redo_source_ctx.para_publication_latch[snapshot->identity.node_id];
    if (parallel) {
        dls_latch_x(session, shared, session->id, NULL);
    }
    int result = REDO_MB_CONFLICT;
    if (build_id == 0) {
        result = redo_mb_publish(&io, snapshot);
    } else {
        /* Replay may report damage on a different node from the receiver.
         * Check the persisted BUILD lifetime under the same publication lock
         * used by BUILD initialization, rather than relying on a local core. */
        dtc_node_ctrl_t control;
        if (__atomic_load_n(&session->kernel->redo_source_ctx.files_ready, __ATOMIC_ACQUIRE) &&
            session->kernel->db.ctrl.core.redo_build_id == build_id &&
            redo_mailbox_read_node(session, snapshot->identity.node_id, &control) == OG_SUCCESS &&
            control.redo_build_id == build_id) {
            result = redo_mb_publish(&io, snapshot);
        }
    }
    if (parallel) {
        dls_unlatch(session, shared, NULL);
    }
    cm_unlatch(publisher, NULL);
    redo_mailbox_device_close(&device);
    return result == REDO_MB_OK ? OG_SUCCESS : OG_ERROR;
}

status_t redo_mailbox_save(knl_session_t *session, redo_mb_snapshot_t *snapshot)
{
    return redo_mailbox_save_internal(session, snapshot, 0);
}

status_t redo_mailbox_save_repair(knl_session_t *session, redo_mb_snapshot_t *snapshot, uint64 build_id)
{
    if (!para_log_dual_cluster_enabled(session) || build_id == 0 || !(snapshot->flags & REDO_MB_REBUILD)) {
        return OG_ERROR;
    }
    return redo_mailbox_save_internal(session, snapshot, build_id);
}

status_t redo_mailbox_init_build(knl_session_t *session, redo_mb_snapshot_t *snapshot)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        session->kernel->db.ctrl.core.redo_build_phase != REDO_BUILD_RESTORING || snapshot == NULL ||
        snapshot->identity.node_id >= session->kernel->db.ctrl.core.node_count ||
        __atomic_load_n(&session->kernel->redo_source_ctx.files_ready, __ATOMIC_ACQUIRE)) {
        return OG_ERROR;
    }
    redo_mb_identity_t identity;
    redo_mailbox_identity(session, snapshot->identity.node_id, &identity);
    if (memcmp(&identity, &snapshot->identity, sizeof(identity)) != 0 ||
        !(snapshot->flags & REDO_MB_PARALLEL)) {
        return OG_ERROR;
    }
    snapshot->sequence = 1;
    OG_RETURN_IFERR(para_repl_mailbox_check(session, snapshot));
    redo_mailbox_device_t device;
    redo_mb_io_t io;
    OG_RETURN_IFERR(redo_mailbox_device_open(session, &device, &io));
    latch_t *publisher = &session->kernel->redo_source_ctx.publisher_latch[snapshot->identity.node_id];
    cm_latch_x(publisher, session->id, NULL);
    bool32 clustered = DB_IS_CLUSTER(session) && !DB_CLUSTER_NO_CMS;
    drlatch_t *shared = &session->kernel->redo_source_ctx.para_publication_latch[snapshot->identity.node_id];
    if (clustered) {
        dls_latch_x(session, shared, session->id, NULL);
    }
    int result = redo_mb_initialize_parallel(&io, snapshot);
    if (clustered) {
        dls_unlatch(session, shared, NULL);
    }
    cm_unlatch(publisher, NULL);
    redo_mailbox_device_close(&device);
    return result == REDO_MB_OK ? OG_SUCCESS : OG_ERROR;
}

status_t redo_mailbox_init_switchover(knl_session_t *session, uint64 generation, redo_mb_snapshot_t *snapshot)
{
    if (snapshot == NULL || !dtc_switch_in_progress() || dtc_switch_demote_aborted()) {
        return OG_ERROR;
    }
    uint32 node_id = snapshot->identity.node_id;
    if (node_id >= session->kernel->db.ctrl.core.node_count || node_id >= OG_MAX_INSTANCES) {
        return OG_ERROR;
    }
    redo_mb_identity_t identity;
    redo_mailbox_identity(session, node_id, &identity);
    if (!DB_IS_PRIMARY(&session->kernel->db) || node_id != session->kernel->id || generation == 0 ||
        redo_source_writer_generation(session, node_id) != generation || !redo_source_writer_active(session, node_id) ||
        memcmp(&identity, &snapshot->identity, sizeof(identity)) != 0) {
        return OG_ERROR;
    }
    redo_mailbox_device_t device;
    redo_mb_io_t io;
    OG_RETURN_IFERR(redo_mailbox_device_open(session, &device, &io));
    latch_t *publisher = &session->kernel->redo_source_ctx.publisher_latch[node_id];
    cm_latch_x(publisher, session->id, NULL);
    int result = redo_mb_initialize(&io, snapshot);
    cm_unlatch(publisher, NULL);
    redo_mailbox_device_close(&device);
    if (result != REDO_MB_OK) {
        OG_LOG_RUN_ERR("[SWITCHOVER REDO] node %u baseline initialization failed result=%d history=%llu configuration=%llu",
            node_id, result, (unsigned long long)identity.history, (unsigned long long)identity.configuration);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t redo_mailbox_recover(knl_session_t *session, uint32 node_id, redo_mb_snapshot_t *snapshot, bool32 *exists)
{
    if (node_id >= session->kernel->db.ctrl.core.node_count || node_id >= OG_MAX_INSTANCES ||
        !DB_IS_CLUSTER(session) || dtc_get_ctrl(session, node_id)->log_hwm > OG_MAX_LOG_FILES) {
        return OG_ERROR;
    }
    redo_mb_identity_t identity;
    redo_mailbox_identity(session, node_id, &identity);
    redo_mailbox_device_t device;
    redo_mb_io_t io;
    OG_RETURN_IFERR(redo_mailbox_device_open(session, &device, &io));
    int result = redo_mb_recover(&io, &identity, snapshot);
    redo_mailbox_device_close(&device);
    *exists = result == REDO_MB_OK;
    return result == REDO_MB_OK || result == REDO_MB_EMPTY ? OG_SUCCESS : OG_ERROR;
}

static status_t redo_mailbox_read_control(knl_session_t *session, uint32 page_id, uint32 item_offset,
    void *output, uint32 size)
{
    uint32 mirror_count = session->kernel->db.ctrlfiles.count;
    if (size == 0 || item_offset + size > CTRL_MAX_BUF_SIZE ||
        mirror_count == 0 || mirror_count > OG_MAX_CTRL_FILES) {
        return OG_ERROR;
    }
    char *allocation = malloc(OG_DFLT_CTRL_BLOCK_SIZE + OG_MAX_ALIGN_SIZE_4K);
    if (allocation == NULL) {
        return OG_ERROR;
    }
    ctrl_page_t *page = (ctrl_page_t *)cm_aligned_buf(allocation);
    status_t status = OG_ERROR;
    /* Use the first valid control page in CONTROL_FILES order. */
    for (uint32 mirror = 0; mirror < mirror_count; mirror++) {
        const ctrlfile_t *file = &session->kernel->db.ctrlfiles.items[mirror];
        int32 handle = OG_INVALID_HANDLE;
        if (cm_open_device(file->name, file->type, knl_io_flag(session), &handle) != OG_SUCCESS) {
            OG_LOG_RUN_WAR("[REDO SOURCE] failed to open %s for control page %u", file->name, page_id);
            continue;
        }
        status_t read_status = cm_read_device(file->type, handle, (int64)page_id * OG_DFLT_CTRL_BLOCK_SIZE,
            page, OG_DFLT_CTRL_BLOCK_SIZE);
        cm_close_device(file->type, &handle);
        if (read_status != OG_SUCCESS || page->head.pcn != page->tail.pcn ||
            (!DB_IS_CHECKSUM_OFF(session) && !page_verify_checksum(&page->head, OG_DFLT_CTRL_BLOCK_SIZE))) {
            OG_LOG_RUN_WAR("[REDO SOURCE] failed to read or validate control page %u in %s", page_id, file->name);
            continue;
        }
        errno_t ret = memcpy_sp(output, size, page->buf + item_offset, size);
        knl_securec_check(ret);
        if (mirror != 0) {
            cm_reset_error();
        }
        status = OG_SUCCESS;
        break;
    }
    free(allocation);
    return status;
}

status_t redo_mailbox_read_node(knl_session_t *session, uint32 node_id, void *node_ctrl)
{
    if (node_id >= OG_MAX_INSTANCES) {
        return OG_ERROR;
    }
    return redo_mailbox_read_control(session, CTRL_LOG_SEGMENT + node_id, 0, node_ctrl, sizeof(dtc_node_ctrl_t));
}

status_t redo_mailbox_read_log(knl_session_t *session, uint32 node_id, uint32 file_id, log_file_ctrl_t *control)
{
    if (node_id >= OG_MAX_INSTANCES || file_id >= OG_MAX_LOG_FILES) {
        return OG_ERROR;
    }
    uint32 count = CTRL_MAX_BUF_SIZE / sizeof(log_file_ctrl_t);
    uint32 page_id = db_get_log_ctrl_pageid(file_id, session->kernel->db.ctrl.log_segment, node_id);
    return redo_mailbox_read_control(session, page_id, (file_id % count) * sizeof(log_file_ctrl_t),
        control, sizeof(*control));
}

status_t redo_mailbox_adjust_head(knl_session_t *session, uint32 node_id, uint32 file_id,
    log_file_head_t *head, bool32 *exists)
{
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) {
        return OG_ERROR;
    }
    status_t status = redo_mailbox_load(session, node_id, snapshot, exists);
    if (status == OG_SUCCESS && *exists && (snapshot->flags & REDO_MB_PARALLEL)) {
        /* Startup needs raw durable heads to reconcile an unpublished suffix.
         * The parallel consumer installs its bounded view separately per lane. */
        *exists = OG_FALSE;
        free(snapshot);
        return para_log_dual_cluster_enabled(session) ? OG_SUCCESS : OG_ERROR;
    }
    if (status == OG_SUCCESS && *exists) {
        if (file_id >= snapshot->file_hwm || !(snapshot->files[file_id].flags & REDO_MB_FILE_READY)) {
            status = OG_ERROR;
        } else {
            log_file_ctrl_t *file = (log_file_ctrl_t *)db_get_log_ctrl_item(session->kernel->db.ctrl.pages,
                file_id, sizeof(log_file_ctrl_t), session->kernel->db.ctrl.log_segment, node_id);
            if (file_id == snapshot->current_file) {
                *head = *(log_file_head_t *)snapshot->current_head;
            }
            const redo_mb_file_t *range = &snapshot->files[file_id];
            if (head->rst_id != range->rst_id || head->asn != range->asn ||
                log_verify_head_checksum(session, head, file->name) != OG_SUCCESS) {
                status = OG_ERROR;
            } else {
                head->write_pos = (uint64)range->committed_end * file->block_size;
                log_calc_head_checksum(session, head);
            }
        }
    }
    free(snapshot);
    return status;
}

static bool32 redo_mailbox_enter_merge(knl_session_t *session)
{
    redo_source_context_t *source = &session->kernel->redo_source_ctx;
    if (__atomic_load_n(&source->mailbox_merge_paused, __ATOMIC_ACQUIRE)) {
        return OG_FALSE;
    }
    cm_latch_s(&source->mailbox_merge_latch, session->id, OG_FALSE, NULL);
    if (__atomic_load_n(&source->mailbox_merge_paused, __ATOMIC_ACQUIRE)) {
        cm_unlatch(&source->mailbox_merge_latch, NULL);
        return OG_FALSE;
    }
    return OG_TRUE;
}

void redo_mailbox_pause_merge(knl_session_t *session)
{
    redo_source_context_t *source = &session->kernel->redo_source_ctx;
    /* Close admission first so the periodic poll cannot starve the drain. */
    __atomic_store_n(&source->mailbox_merge_paused, OG_TRUE, __ATOMIC_RELEASE);
    cm_latch_x(&source->mailbox_merge_latch, session->id, NULL);
    cm_unlatch(&source->mailbox_merge_latch, NULL);
}

void redo_mailbox_resume_merge(knl_session_t *session)
{
    redo_source_context_t *source = &session->kernel->redo_source_ctx;
    cm_latch_x(&source->mailbox_merge_latch, session->id, NULL);
    __atomic_store_n(&source->mailbox_merge_paused, OG_FALSE, __ATOMIC_RELEASE);
    cm_unlatch(&source->mailbox_merge_latch, NULL);
}

static status_t redo_mailbox_apply_internal(knl_session_t *session, const redo_mb_snapshot_t *snapshot)
{
    database_t *db = &session->kernel->db;
    uint32 node_id = snapshot->identity.node_id;
    if (!db_dual_cluster_standby(session) || !DB_IS_CLUSTER(session) ||
        redo_mb_validate(snapshot) != REDO_MB_OK) {
        return OG_ERROR;
    }
    if (node_id >= db->ctrl.core.node_count) {
        return OG_ERROR;
    }
    if (snapshot->flags & REDO_MB_PARALLEL) {
        return para_log_dual_cluster_enabled(session) ? para_repl_mailbox_apply(session, snapshot) : OG_ERROR;
    }
    dtc_node_ctrl_t *node = dtc_get_ctrl(session, node_id);
    redo_source_context_t *source = &session->kernel->redo_source_ctx;
    bool32 shared_ctrl = dtc_use_shared_standby_ctrl(session);
    cm_spin_lock(&db->ctrl_lock, NULL);
    if (source->consumer_sequence[node_id] == 0 && node_id != session->kernel->id) {
        /* The former primary's reformer may cache an old control page for a
         * peer. Take over the durable node state before this consumer first
         * saves a mailbox layout; otherwise the whole-page save below would
         * overwrite the peer's checkpoint with that stale cached RCP.
         * The local node already owns its current checkpoint. On demote,
         * the reformer resets consumer_sequence after peer demote ACKs and
         * before starting standby replay. */
        dtc_node_ctrl_t persisted;
        if (redo_mailbox_read_node(session, node_id, &persisted) != OG_SUCCESS) {
            cm_spin_unlock(&db->ctrl_lock);
            return OG_ERROR;
        }
        *node = persisted;
    }
    if (node->log_hwm != snapshot->file_hwm) {
        cm_spin_unlock(&db->ctrl_lock);
        return OG_ERROR;
    }
    bool32 layout_dirty = source->consumer_layout_dirty[node_id] ||
        source->consumer_sequence[node_id] == 0 || node->log_first != snapshot->active_file ||
        node->log_last != snapshot->current_file;
    status_t status = OG_SUCCESS;
    for (uint32 file_id = 0; file_id < snapshot->file_hwm; file_id++) {
        log_file_ctrl_t *file = (log_file_ctrl_t *)db_get_log_ctrl_item(db->ctrl.pages, file_id,
            sizeof(log_file_ctrl_t), db->ctrl.log_segment, node_id);
        const redo_mb_file_t *published = &snapshot->files[file_id];
        if (LOG_IS_DROPPED(file->flg)) {
            continue;
        }
        if (file->block_size == 0 ||
            (uint64)published->committed_end * file->block_size > (uint64)file->size ||
            ((published->flags & REDO_MB_FILE_READY) && published->valid_begin <
            CM_CALC_ALIGN(sizeof(log_file_head_t), file->block_size) / file->block_size)) {
            cm_spin_unlock(&db->ctrl_lock);
            return OG_ERROR;
        }
        uint64 generation = ((uint64)published->rst_id << 32) | published->asn;
        if ((published->flags & REDO_MB_FILE_READY) &&
            (source->consumer_sequence[node_id] == 0 ||
            source->consumer_file_generation[node_id][file_id] != generation)) {
            /* Coalesced publications may skip this generation's CURRENT
             * state. An archived bit from its previous ASN is not evidence
             * that the replacement body has been archived. */
            file->archived = OG_FALSE;
            source->consumer_file_generation[node_id][file_id] = generation;
            layout_dirty = OG_TRUE;
        }
        logfile_status_t desired = (published->flags & REDO_MB_FILE_READY) ?
            (file_id == snapshot->current_file ? LOG_FILE_CURRENT : LOG_FILE_ACTIVE) : LOG_FILE_INACTIVE;
        layout_dirty |= file->status != desired;
        file->status = desired;
        if (file_id == snapshot->current_file && layout_dirty) {
            file->archived = OG_FALSE;
        }
    }
    source->consumer_layout_dirty[node_id] = layout_dirty;
    uint32 first_page = db_get_log_ctrl_pageid(0, db->ctrl.log_segment, node_id);
    uint32 last_page = db_get_log_ctrl_pageid(snapshot->file_hwm - 1, db->ctrl.log_segment, node_id);
    for (uint32 page_id = first_page; layout_dirty && page_id <= last_page; page_id++) {
        for (uint32 mirror = 0; mirror < db->ctrlfiles.count; mirror++) {
            ctrlfile_t *control = &db->ctrlfiles.items[mirror];
            if (cm_open_device(control->name, control->type, knl_io_flag(session), &control->handle) != OG_SUCCESS ||
                db_save_ctrl_page(session, control, page_id) != OG_SUCCESS) {
                status = OG_ERROR;
                break;
            }
        }
        if (status != OG_SUCCESS) {
            break;
        }
    }
    if (status == OG_SUCCESS && !shared_ctrl) {
        node->log_first = snapshot->active_file;
        node->log_last = snapshot->current_file;
        if (layout_dirty) {
            for (uint32 mirror = 0; mirror < db->ctrlfiles.count; mirror++) {
                ctrlfile_t *control = &db->ctrlfiles.items[mirror];
                if (cm_open_device(control->name, control->type, knl_io_flag(session), &control->handle) != OG_SUCCESS ||
                    db_save_ctrl_page(session, control, CTRL_LOG_SEGMENT + node_id) != OG_SUCCESS) {
                    status = OG_ERROR;
                    break;
                }
            }
        }
    }
    cm_spin_unlock(&db->ctrl_lock);
    if (status == OG_SUCCESS && shared_ctrl && layout_dirty) {
        status = dtc_save_standby_log_layout(session, node_id, snapshot->active_file, snapshot->current_file);
    }
    if (status == OG_SUCCESS) {
        source->consumer_layout_dirty[node_id] = OG_FALSE;
    }
    return status;
}

status_t redo_mailbox_apply(knl_session_t *session, const redo_mb_snapshot_t *snapshot)
{
    if (!redo_mailbox_enter_merge(session)) {
        return OG_ERROR;
    }
    status_t status = redo_mailbox_apply_internal(session, snapshot);
    cm_unlatch(&session->kernel->redo_source_ctx.mailbox_merge_latch, NULL);
    return status;
}

static bool32 redo_mailbox_layout_visible(knl_session_t *session, const redo_mb_snapshot_t *snapshot)
{
    uint32 node_id = snapshot->identity.node_id;
    if (node_id >= session->kernel->db.ctrl.core.node_count) {
        return OG_FALSE;
    }
    if (snapshot->flags & REDO_MB_PARALLEL) {
        return para_log_dual_cluster_enabled(session) &&
            session->kernel->redo_source_ctx.consumer_sequence[node_id] == snapshot->sequence &&
            !session->kernel->redo_source_ctx.consumer_layout_dirty[node_id];
    }
    if (session->kernel->redo_source_ctx.consumer_sequence[node_id] == 0 ||
        session->kernel->redo_source_ctx.consumer_layout_dirty[node_id]) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[REDO MB TRACE] node %u invisible: snapshot_seq %llu consumer_seq %llu layout_dirty %u",
            node_id, (uint64)snapshot->sequence,
            (uint64)session->kernel->redo_source_ctx.consumer_sequence[node_id],
            session->kernel->redo_source_ctx.consumer_layout_dirty[node_id]);
        return OG_FALSE;
    }
    dtc_node_ctrl_t *node = dtc_get_ctrl(session, node_id);
    if (node->log_first != snapshot->active_file || node->log_last != snapshot->current_file) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[REDO MB TRACE] node %u invisible: log_first/last %u/%u mailbox active/current %u/%u",
            node_id, node->log_first, node->log_last, snapshot->active_file, snapshot->current_file);
        return OG_FALSE;
    }
    for (uint32 file_id = 0; file_id < snapshot->file_hwm; file_id++) {
        const redo_mb_file_t *range = &snapshot->files[file_id];
        if (range->flags & REDO_MB_FILE_READY) {
            log_file_ctrl_t *file = (log_file_ctrl_t *)db_get_log_ctrl_item(session->kernel->db.ctrl.pages,
                file_id, sizeof(log_file_ctrl_t), session->kernel->db.ctrl.log_segment, node_id);
            if (file->status != (file_id == snapshot->current_file ? LOG_FILE_CURRENT : LOG_FILE_ACTIVE)) {
                OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                    "[REDO MB TRACE] node %u invisible: file %u status %u expected %u, flags %u",
                    node_id, file_id, file->status,
                    file_id == snapshot->current_file ? LOG_FILE_CURRENT : LOG_FILE_ACTIVE,
                    range->flags);
                return OG_FALSE;
            }
        }
    }
    return OG_TRUE;
}

bool32 redo_mailbox_is_visible(knl_session_t *session, const redo_mb_snapshot_t *snapshot)
{
    latch_t *consumer = &session->kernel->redo_source_ctx.consumer_latch;
    cm_latch_s(consumer, session->id, OG_FALSE, NULL);
    bool32 visible = redo_mailbox_layout_visible(session, snapshot);
    cm_unlatch(consumer, NULL);
    return visible;
}

void redo_mailbox_project_frontier(const redo_mb_snapshot_t *mailbox, redo_frontier_snapshot_t *frontiers)
{
    redo_frontier_t *frontier = &frontiers->sources[mailbox->identity.node_id];
    frontier->present = OG_TRUE;
    frontier->publication_sequence = mailbox->sequence;
    frontier->owner_epoch = mailbox->owner_epoch;
    frontier->configuration = mailbox->identity.configuration;
    if (mailbox->flags & REDO_MB_PARALLEL) {
        frontier->frontier_valid = (mailbox->flags & REDO_MB_CERTIFICATE) != 0;
        frontier->frontier_lsn = mailbox->frontier_lsn;
        frontier->receive_end = (log_point_t){0};
        frontier->receive_end.rst_id = mailbox->receive_end.rst_id;
        frontier->receive_end.lfn = frontier->receive_end.lsn = mailbox->frontier_lsn;
        frontier->covered_point = frontier->receive_end;
        frontiers->sequence += mailbox->sequence;
        return;
    }
    frontier->waiting_reuse = (mailbox->flags & REDO_MB_WAIT_REUSE) != 0;
    frontier->frontier_valid = (mailbox->flags & REDO_MB_CONTINUOUS) != 0 &&
        (mailbox->flags & REDO_MB_REBUILD) == 0 &&
        (mailbox->flags & (REDO_MB_CERTIFICATE | REDO_MB_FINAL)) != 0;
    frontier->frontier_lsn = (mailbox->flags & REDO_MB_FINAL) ? OG_INVALID_ID64 : mailbox->frontier_lsn;
    frontier->receive_end = (mailbox->flags & REDO_MB_CONTINUOUS) ?
        mailbox->continuous_end : mailbox->receive_end;
    frontier->covered_point = (mailbox->flags & REDO_MB_FINAL) ? mailbox->final_point : mailbox->covered_point;
    frontiers->sequence += mailbox->sequence;
}

static status_t redo_mailbox_request_reuse_checkpoint(knl_session_t *session, const redo_mb_snapshot_t *snapshot)
{
    if (snapshot->flags & REDO_MB_PARALLEL) {
        return para_log_dual_cluster_enabled(session) ? para_repl_reuse_checkpoint(session, snapshot) : OG_ERROR;
    }
    uint32 node_id = snapshot->identity.node_id;
    if (!(snapshot->flags & REDO_MB_WAIT_REUSE)) {
        return ckpt_request_reuse(session, node_id, NULL);
    }
    dtc_node_ctrl_t saved;
    OG_RETURN_IFERR(redo_mailbox_read_node(session, node_id, &saved));
    log_point_t target = { 0 };
    bool32 have_target = OG_FALSE;
    /* The mailbox already carries every sealed file's exact end. Request the
     * oldest unsafe file, including when its receiver runs on another node. */
    for (uint32 i = 0; i < snapshot->file_hwm; i++) {
        const redo_mb_file_t *file = &snapshot->files[i];
        if (i == snapshot->current_file ||
            (file->flags & (REDO_MB_FILE_READY | REDO_MB_FILE_SEALED)) !=
                (REDO_MB_FILE_READY | REDO_MB_FILE_SEALED) ||
            (file->flags & (REDO_MB_FILE_DROPPED | REDO_MB_FILE_RETIRED | REDO_MB_FILE_EMPTY)) ||
            file->last_lfn == 0) {
            continue;
        }
        const log_point_t *rcy = &saved.rcy_point;
        bool32 unsafe = file->last_lfn > rcy->lfn || file->rst_id > rcy->rst_id ||
            (file->rst_id == rcy->rst_id && (file->asn > rcy->asn ||
            (file->asn == rcy->asn && file->committed_end >= rcy->block_id)));
        if (unsafe && (!have_target || file->last_lfn < target.lfn)) {
            target.rst_id = file->rst_id;
            target.asn = file->asn;
            target.block_id = file->committed_end;
            target.lfn = file->last_lfn;
            have_target = OG_TRUE;
        }
    }
    return ckpt_request_reuse(session, node_id, have_target ? &target : NULL);
}

static status_t redo_mailbox_poll_frontiers_internal(knl_session_t *session, redo_frontier_snapshot_t *frontiers)
{
    if (frontiers != NULL) {
        errno_t ret = memset_sp(frontiers, sizeof(*frontiers), 0, sizeof(*frontiers));
        knl_securec_check(ret);
        frontiers->cluster_epoch = session->kernel->db.ctrl.core.cluster_epoch;
        frontiers->runtime_id = ((uint64)session->kernel->db.ctrl.core.dbid << 32) |
            ((uint64)frontiers->cluster_epoch + 1);
    }
    if (!db_dual_cluster_standby(session) || !DB_IS_CLUSTER(session)) {
        return OG_SUCCESS;
    }
    /* A surviving LRPL owner must be able to drain after CMS changes master.
     * Refusing a consumer is not evidence that all sources are caught up. */
    if (!DB_CLUSTER_NO_CMS && dtc_lrpl_uses_reform_owner(session) && !dtc_lrpl_can_recover(session)) {
        return frontiers != NULL ? OG_EAGAIN : OG_SUCCESS;
    }
    if (!DB_CLUSTER_NO_CMS && !dtc_lrpl_uses_reform_owner(session) && !rc_is_master()) {
        return OG_SUCCESS;
    }
    latch_t *consumer = &session->kernel->redo_source_ctx.consumer_latch;
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) {
        return OG_ERROR;
    }
    status_t status = OG_SUCCESS;
    bool32 waiting_reuse = OG_FALSE;
    bool32 update_reuse = session->kernel->ckpt_ctx.per_source_rcy_enabled && DB_IS_OPEN(session) &&
        DB_IS_PHYSICAL_STANDBY(&session->kernel->db) && dtc_lrpl_can_recover(session) &&
        session->kernel->db.ctrl.core.node_count > 1 && !cm_dbs_is_enable_dbs() &&
        !session->kernel->db.recover_for_restore && !KNL_RECOVERY_WITH_RBP(session->kernel) &&
        cm_monotonic_now() - session->kernel->redo_source_ctx.reuse_checkpoint_time >= MICROSECS_PER_SECOND;
    for (uint32 node_id = 0; node_id < session->kernel->db.ctrl.core.node_count; node_id++) {
        bool32 exists = OG_FALSE;
        status_t loaded = redo_mailbox_load(session, node_id, snapshot, &exists);
        if (loaded == OG_TIMEDOUT) {
            if (frontiers != NULL) {
                status = OG_TIMEDOUT;
                break;
            }
            continue;
        }
        if (loaded != OG_SUCCESS) {
            status = OG_ERROR;
            break;
        }
        if (!exists) {
            if (frontiers != NULL && session->kernel->db.ctrl.core.redo_build_phase >= REDO_BUILD_HANDOFF) {
                OG_LOG_RUN_ERR("[REDO SOURCE] source %u lost its durable mailbox baseline", node_id);
                status = OG_ERROR;
                break;
            }
            continue;
        }
        waiting_reuse |= (snapshot->flags & REDO_MB_WAIT_REUSE) != 0;
        if (update_reuse &&
            redo_mailbox_request_reuse_checkpoint(session, snapshot) != OG_SUCCESS) {
            status = OG_ERROR;
            break;
        }
        dtc_node_ctrl_t *node = dtc_get_ctrl(session, node_id);
        /*
         * Mailbox load performs multiple 8 KiB mirror reads and CRC passes.
         * Do not hold the consumer writer latch across that I/O: the recovery
         * reader takes this latch for visibility checks and a tight poll loop
         * can otherwise starve it indefinitely (observed at BUILD handoff).
         */
        cm_latch_x(consumer, session->id, NULL);
        if (session->kernel->redo_source_ctx.consumer_sequence[node_id] != snapshot->sequence ||
            (!(snapshot->flags & REDO_MB_PARALLEL) &&
                (node->log_first != snapshot->active_file || node->log_last != snapshot->current_file)) ||
            session->kernel->redo_source_ctx.consumer_layout_dirty[node_id]) {
            /*
             * Drop consumer_latch before apply. apply -> db_save_ctrl_page ->
             * redo_source_checkpoint_lock wants read_latch X; the recovery
             * read path holds read_latch S then calls redo_mailbox_is_visible
             * (consumer S). Holding consumer X across apply deadlocks that
             * path. While apply runs, consumer_layout_dirty stays true so
             * is_visible returns false and readers wait_for_stream instead.
             */
            cm_unlatch(consumer, NULL);
            if (redo_mailbox_apply_internal(session, snapshot) != OG_SUCCESS) {
                status = OG_ERROR;
                free(snapshot);
                return status;
            }
            cm_latch_x(consumer, session->id, NULL);
            __atomic_store_n(&session->kernel->redo_source_ctx.consumer_sequence[node_id],
                snapshot->sequence, __ATOMIC_RELEASE);
        }
        cm_unlatch(consumer, NULL);
        if (frontiers != NULL) {
            redo_mailbox_project_frontier(snapshot, frontiers);
        }
    }
    free(snapshot);
    bool32 request_checkpoint = waiting_reuse && DB_STATUS(session) >= DB_STATUS_RECOVERY &&
        cm_monotonic_now() - session->kernel->redo_source_ctx.reuse_checkpoint_time >= MICROSECS_PER_SECOND;
    /* Parallel reuse demands use the existing per-source request queue rather
     * than WAIT_REUSE. Still throttle their polling when no serial flag is set. */
    if (request_checkpoint || (update_reuse && status == OG_SUCCESS && para_log_dual_cluster_enabled(session))) {
        session->kernel->redo_source_ctx.reuse_checkpoint_time = cm_monotonic_now();
    }
    if (request_checkpoint) {
        ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
    }
    return status;
}

status_t redo_mailbox_poll_frontiers(knl_session_t *session, redo_frontier_snapshot_t *frontiers)
{
    /* Cover load as well as apply: a snapshot loaded before takeover must
     * not survive the barrier and overwrite the newly adopted layout. */
    if (!redo_mailbox_enter_merge(session)) {
        if (frontiers != NULL) {
            errno_t ret = memset_sp(frontiers, sizeof(*frontiers), 0, sizeof(*frontiers));
            knl_securec_check(ret);
            return OG_EAGAIN;
        }
        return OG_SUCCESS;
    }
    status_t status = redo_mailbox_poll_frontiers_internal(session, frontiers);
    cm_unlatch(&session->kernel->redo_source_ctx.mailbox_merge_latch, NULL);
    return status;
}

status_t redo_mailbox_poll(knl_session_t *session)
{
    return redo_mailbox_poll_frontiers(session, NULL);
}
