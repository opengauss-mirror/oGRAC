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
 * bak_redo_layout.c
 *
 *
 * IDENTIFICATION
 * src/kernel/backup/bak_redo_layout.c
 *
 * -------------------------------------------------------------------------
 */
/* The BUILD trailer transfers the source online layout, then the actual redo
 * prefixes. A cursor alone is never accepted as evidence of a copied prefix. */
#include "knl_backup_module.h"
#include "knl_database.h"
#include "bak_redo_layout.h"
#include "bak_restore.h"
#include "knl_backup.h"
#include "knl_context.h"
#include "dtc_backup.h"
#include "cm_file.h"
#include "knl_archive.h"
#include "knl_recovery.h"
#include "repl_para_store.h"
#include "repl_para_channel.h"
#include "knl_para_archive.h"
#include "knl_redo_source.h"
#include "rc_reform.h"

#define BUILD_REDO_MAGIC 0x52444c31U
#define BUILD_REDO_ARCHIVE_ID OG_INVALID_ID32
#define BUILD_REDO_SNAPSHOT_RETRIES 8
#define BUILD_PARA_REDO_MAGIC 0x50424c31U
#define BUILD_PARA_FINAL_MAGIC 0x50424c32U

static status_t build_para_send(knl_session_t *session);
static status_t build_para_receive(knl_session_t *session, const void *header);

typedef struct st_build_redo_header {
    uint32 magic;
    uint32 dbid;
    uint32 nodes;
    uint32 history;
    uint64 build_id;
} build_redo_header_t;

typedef struct st_build_redo_file {
    uint32 id;
    uint32 status;
    uint32 flags;
    uint32 block_size;
    uint64 size;
    log_file_head_t head;
} build_redo_file_t;

typedef struct st_build_redo_source_file {
    build_redo_file_t file;
    device_type_t type;
    char name[OG_FILE_NAME_BUFFER_SIZE];
} build_redo_source_file_t;

static bool32 build_redo_enabled(knl_session_t *session)
{
    bak_t *bak = &session->kernel->backup_ctx.bak;
    return db_dual_cluster_enabled(session) && BAK_IS_FULL_BUILDING(bak) && !BAK_IS_DBSOTR(bak);
}

static status_t build_redo_send(knl_session_t *session, void *data, uint32 size)
{
    bak_t *bak = &session->kernel->backup_ctx.bak;
    /*
     * The write thread consumes this shared buffer asynchronously.  Wait for
     * the previous packet to drain, publish buf/buf_size, then publish the
     * new offset with a full barrier.  Without the ordering the writer can
     * observe the new offset while buf/buf_size are still the old packet,
     * which races BUILD's small metadata packets at the head handoff.
     */
    OG_RETURN_IFERR(bak_wait_write(bak));
    bak->send_buf.buf = data;
    bak->send_buf.buf_size = size;
    CM_MFENCE;
    bak->send_buf.offset = 0;
    return bak_wait_write(bak);
}

static status_t build_redo_read(knl_session_t *session, void *data, uint32 size)
{
    uint32 offset = 0;
    while (offset < size) {
        int32 count = 0;
        bool32 end = OG_FALSE;
        if (rst_read_data(&session->kernel->backup_ctx, (char *)data + offset,
            size - offset, &count, &end, 0) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[BUILD TRACE] build_redo_read failed at offset %u/%u", offset, size);
            return OG_ERROR;
        }
        if (count <= 0 || (uint32)count > size - offset) {
            OG_LOG_RUN_ERR("[BUILD REDO] truncated layout/body offset %u/%u count %d end %u",
                offset, size, count, end);
            return OG_ERROR;
        }
        offset += (uint32)count;
    }
    return OG_SUCCESS;
}

static status_t build_redo_node(knl_session_t *session, uint32 id, dtc_node_ctrl_t *node)
{
    /* Existing backup helper obtains a live node snapshot or the offline ctrl. */
    OG_RETURN_IFERR(dtc_bak_get_node_ctrl(session, id));
    ctrl_page_t *pages = (ctrl_page_t *)session->kernel->backup_ctx.bak.ctrl_backup_bak_buf;
    *node = *(dtc_node_ctrl_t *)pages[id].buf;
    return OG_SUCCESS;
}

#define BUILD_REDO_CHUNK_SIZE SIZE_M(8)

static status_t build_redo_output(knl_session_t *session, uint32 mode, int32 handle,
    device_type_t type, uint64 offset, void *data, uint32 size)
{
    return mode == 1 ? build_redo_send(session, data, size) :
        cm_write_device(type, handle, offset, data, size);
}

/* Validate each batch at both endpoints and group consecutive batches for output. */
static status_t build_redo_body(knl_session_t *session, uint32 mode, int32 handle,
    device_type_t type, build_redo_file_t *file, log_point_t *end, uint64 *first_lfn)
{
    uint32 block = file->block_size;
    uint64 offset = CM_CALC_ALIGN(sizeof(log_file_head_t), block);
    aligned_buf_t buffer;
    aligned_buf_t chunk = {0};
    uint32 chunk_size = 0;
    bool32 output_body = mode == 0 || mode == 1;
    const char *invalid_reason = NULL;
    OG_RETURN_IFERR(cm_aligned_malloc(OG_MAX_BATCH_SIZE, "BUILD redo batch", &buffer));
    if (output_body && offset < file->head.write_pos &&
        cm_aligned_malloc(BUILD_REDO_CHUNK_SIZE, "BUILD redo chunk", &chunk) != OG_SUCCESS) {
        cm_aligned_free(&buffer);
        return OG_ERROR;
    }
    status_t status = OG_SUCCESS;
    uint64 last_lfn = 0;
    while (offset < file->head.write_pos) {
        bool32 from_stream = mode == 0 || mode == 3;
        status = from_stream ? build_redo_read(session, buffer.aligned_buf, block) :
            cm_read_device(type, handle, offset, buffer.aligned_buf, block);
        if (status != OG_SUCCESS) {
            break;
        }
        log_batch_t *batch = (log_batch_t *)buffer.aligned_buf;
        uint32 size = batch->space_size;
        if (batch->head.magic_num != LOG_MAGIC_NUMBER || !LOG_POINT_FILE_EQUAL(batch->head.point, file->head) ||
            batch->head.point.block_id != offset / block ||
            batch->size < sizeof(log_batch_t) + sizeof(log_batch_tail_t) || size < block ||
            size > OG_MAX_BATCH_SIZE || size != CM_CALC_ALIGN((uint64)batch->size, block) ||
            size > file->head.write_pos - offset || (last_lfn != 0 && batch->head.point.lfn != last_lfn + 1)) {
            invalid_reason = "batch head/geometry/lfn";
            status = OG_ERROR;
            break;
        }
        if (from_stream && size > block) {
            status = build_redo_read(session, buffer.aligned_buf + block, size - block);
        } else if (!from_stream) {
            status = cm_read_device(type, handle, offset, buffer.aligned_buf, size);
        }
        if (status != OG_SUCCESS) {
            break;
        }
        if (batch->space_size != size || batch->size > size ||
            batch->size < sizeof(log_batch_t) + sizeof(log_batch_tail_t) ||
            batch->head.point.block_id != offset / block || !LOG_POINT_FILE_EQUAL(batch->head.point, file->head) ||
            (last_lfn != 0 && batch->head.point.lfn != last_lfn + 1)) {
            invalid_reason = "batch geometry/lfn";
            status = OG_ERROR;
            break;
        }
        status = rcy_verify_checksum(session, batch);
        if (status != OG_SUCCESS) {
            invalid_reason = "batch checksum";
            break;
        }
        log_batch_tail_t *tail = (log_batch_tail_t *)(buffer.aligned_buf + batch->size - sizeof(log_batch_tail_t));
        if (tail->magic_num != LOG_MAGIC_NUMBER || tail->point.lfn != batch->head.point.lfn) {
            invalid_reason = "batch tail";
            status = OG_ERROR;
            break;
        }
        if (last_lfn == 0 && first_lfn != NULL) {
            *first_lfn = batch->head.point.lfn;
        }
        if (output_body) {
            if (chunk_size > 0 && size > BUILD_REDO_CHUNK_SIZE - chunk_size) {
                status = build_redo_output(session, mode, handle, type,
                    offset - chunk_size, chunk.aligned_buf, chunk_size);
                chunk_size = 0;
            }
            if (status == OG_SUCCESS) {
                if (size > BUILD_REDO_CHUNK_SIZE) {
                    status = build_redo_output(session, mode, handle, type, offset, buffer.aligned_buf, size);
                } else {
                    errno_t ret = memcpy_sp(chunk.aligned_buf + chunk_size, BUILD_REDO_CHUNK_SIZE - chunk_size,
                        buffer.aligned_buf, size);
                    knl_securec_check(ret);
                    chunk_size += size;
                }
            }
        }
        if (status != OG_SUCCESS) {
            invalid_reason = "body I/O";
            break;
        }
        if (last_lfn == 0) {
            file->head.first = batch->scn;
            file->head.first_lsn = batch->lsn;
        }
        file->head.last = batch->scn;
        file->head.last_lsn = batch->lsn;
        last_lfn = batch->head.point.lfn;
        *end = batch->head.point;
        end->block_id += size / block;
        end->lsn = batch->lsn;
        offset += size;
    }
    if (status == OG_SUCCESS && chunk_size > 0) {
        status = build_redo_output(session, mode, handle, type, offset - chunk_size, chunk.aligned_buf, chunk_size);
        invalid_reason = "body I/O";
    }
    cm_aligned_free(&chunk);
    cm_aligned_free(&buffer);
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BUILD REDO] invalid/missing body file %u [%u-%u] offset %llu "
            "write_pos %llu expected_lfn %llu reason %s",
            file->id, file->head.rst_id, file->head.asn, (unsigned long long)offset,
            (unsigned long long)file->head.write_pos, (unsigned long long)(last_lfn + 1),
            invalid_reason != NULL ? invalid_reason : "unknown");
    } else {
        OG_LOG_RUN_INF("[BUILD TRACE] body done file %u [%u-%u] mode %u first_lfn %llu "
            "end_lfn %llu end_asn %u end_block %u end_lsn %llu write_pos %llu",
            file->id, file->head.rst_id, file->head.asn, mode,
            (unsigned long long)(first_lfn != NULL ? *first_lfn : 0),
            (unsigned long long)end->lfn, end->asn, end->block_id, (unsigned long long)end->lsn,
            (unsigned long long)file->head.write_pos);
    }
    return status;
}

static status_t build_redo_snapshot_file(knl_session_t *session, uint32 id, uint32 slot,
    const dtc_node_ctrl_t *node, build_redo_source_file_t *source, bool32 physical_head)
{
    log_file_ctrl_t *ctrl = (log_file_ctrl_t *)db_get_log_ctrl_item(session->kernel->db.ctrl.pages, slot,
        sizeof(log_file_ctrl_t), session->kernel->db.ctrl.log_segment, id);
    build_redo_file_t *file = &source->file;
    errno_t ret = memset_sp(source, sizeof(*source), 0, sizeof(*source));
    knl_securec_check(ret);
    source->type = ctrl->type;
    ret = strcpy_sp(source->name, sizeof(source->name), ctrl->name);
    knl_securec_check(ret);
    file->id = slot;
    file->flags = ctrl->flg;
    file->block_size = ctrl->block_size;
    file->size = ctrl->size;
    bool32 active = node->log_first <= node->log_last ?
        slot >= node->log_first && slot <= node->log_last : slot >= node->log_first || slot <= node->log_last;
    file->status = slot == node->log_last ? LOG_FILE_CURRENT : active ? LOG_FILE_ACTIVE : LOG_FILE_INACTIVE;
    if (LOG_IS_DROPPED(ctrl->flg)) {
        return OG_SUCCESS;
    }
    if (ctrl->block_size < sizeof(log_file_head_t) || ctrl->block_size > OG_MAX_BATCH_SIZE) {
        return OG_ERROR;
    }
    aligned_buf_t buffer;
    OG_RETURN_IFERR(cm_aligned_malloc(ctrl->block_size, "BUILD source head", &buffer));
    int32 handle = OG_INVALID_HANDLE;
    status_t status = cm_open_device(source->name, source->type, knl_io_flag(session), &handle);
    if (status == OG_SUCCESS) {
        status = cm_read_device(source->type, handle, 0, buffer.aligned_buf, file->block_size);
    }
    if (status == OG_SUCCESS) {
        file->head = *(log_file_head_t *)buffer.aligned_buf;
        status = log_verify_head_checksum(session, &file->head, source->name);
    }
    if (status == OG_SUCCESS) {
        /* Parallel files use the synchronized physical head of each lane. */
        if (!physical_head) {
            if (!active) {
                file->head.write_pos = file->block_size;
            } else if (slot == node->log_last && LOG_POINT_FILE_EQUAL(node->lrp_point, file->head)) {
                file->head.write_pos = (uint64)node->lrp_point.block_id * file->block_size;
            }
        }
        if (file->head.block_size != file->block_size || file->head.write_pos < file->block_size ||
            file->head.write_pos > file->size || file->head.write_pos % file->block_size != 0) {
            status = OG_ERROR;
        }
    }
    cm_close_device(source->type, &handle);
    cm_aligned_free(&buffer);
    return status;
}

static status_t build_redo_snapshot_node(knl_session_t *session, uint32 id, dtc_node_ctrl_t *node,
    build_redo_source_file_t *files)
{
    /* Only the small manifest capture must be stable. File bodies and archive
     * transfers below may take minutes while the primary continues switching. */
    for (uint32 attempt = 0; attempt < BUILD_REDO_SNAPSHOT_RETRIES; attempt++) {
        OG_RETURN_IFERR(bak_check_session_status(session));
        OG_RETURN_IFERR(build_redo_node(session, id, node));
        if (node->log_hwm == 0 || node->log_hwm > OG_MAX_LOG_FILES ||
            node->log_last >= node->log_hwm || node->log_first >= node->log_hwm) {
            return OG_ERROR;
        }
        status_t status = OG_SUCCESS;
        for (uint32 slot = 0; slot < node->log_hwm && status == OG_SUCCESS; slot++) {
            status = build_redo_snapshot_file(session, id, slot, node, &files[slot], OG_FALSE);
        }
        dtc_node_ctrl_t after;
        OG_RETURN_IFERR(build_redo_node(session, id, &after));
        if (status == OG_SUCCESS && node->log_first == after.log_first && node->log_last == after.log_last &&
            node->log_hwm == after.log_hwm && node->log_count == after.log_count &&
            LOG_POINT_FILE_EQUAL(node->lrp_point, after.lrp_point)) {
            return OG_SUCCESS;
        }
        if (attempt + 1 < BUILD_REDO_SNAPSHOT_RETRIES) {
            cm_reset_error();
            cm_sleep(1);
        }
    }
    OG_THROW_ERROR(ERR_BACKUP_RESTORE, "build", "cannot capture a stable redo manifest");
    return OG_ERROR;
}

static status_t build_redo_stage_prefix(knl_session_t *session, const char *name, device_type_t type,
    int32 stage, build_redo_file_t *file, bool32 archive)
{
    aligned_buf_t buffer;
    OG_RETURN_IFERR(cm_aligned_malloc(OG_MAX_BATCH_SIZE, "BUILD redo staging", &buffer));
    int32 handle = OG_INVALID_HANDLE;
    status_t status = cm_open_device(name, type, knl_io_flag(session), &handle);
    if (status == OG_SUCCESS) {
        status = cm_read_device(type, handle, 0, buffer.aligned_buf, file->block_size);
    }
    if (status == OG_SUCCESS) {
        log_file_head_t *head = (log_file_head_t *)buffer.aligned_buf;
        uint32 dbid = session->kernel->db.ctrl.core.dbid;
        /* Archive creation stamps the database ID even when a reused online
         * slot's frozen header still has a zero ID. */
        bool32 dbid_matches = archive ?
            (head->dbid == dbid && (file->head.dbid == 0 || file->head.dbid == dbid)) :
            (head->dbid == file->head.dbid);
        if (!LOG_POINT_FILE_EQUAL(file->head, *head) || !dbid_matches ||
            head->block_size != file->block_size ||
            (archive && head->write_pos < file->head.write_pos)) {
            OG_LOG_RUN_INF("[BUILD REDO] frozen prefix header rejected: file %s archive %u, "
                "actual [%u-%u dbid %u block %u end %llu], frozen [%u-%u dbid %u block %u end %llu], database %u",
                name, (uint32)archive, head->rst_id, head->asn, head->dbid, (uint32)head->block_size,
                (unsigned long long)head->write_pos, file->head.rst_id, file->head.asn, file->head.dbid,
                file->block_size, (unsigned long long)file->head.write_pos, dbid);
            status = OG_ERROR;
        } else {
            status = log_verify_head_checksum(session, head, (char *)name);
        }
    }
    for (uint64 offset = file->block_size; status == OG_SUCCESS && offset < file->head.write_pos;) {
        uint32 size = (uint32)MIN((uint64)OG_MAX_BATCH_SIZE, file->head.write_pos - offset);
        status = bak_check_session_status(session);
        if (status == OG_SUCCESS) {
            status = cm_read_device(type, handle, offset, buffer.aligned_buf, size);
        }
        if (status == OG_SUCCESS) {
            status = cm_write_device(DEV_TYPE_FILE, stage, offset, buffer.aligned_buf, size);
        }
        offset += size;
    }
    cm_close_device(type, &handle);
    cm_aligned_free(&buffer);
    if (status != OG_SUCCESS) {
        return status;
    }
    /* Validate the private copy, not a second read of the moving source. A
     * recycled source can never publish a mixed or incomplete prefix. */
    log_point_t end = {0};
    return build_redo_body(session, 2, stage, DEV_TYPE_FILE, file, &end, NULL);
}

static status_t build_redo_stage_file(knl_session_t *session, uint32 id,
    const build_redo_source_file_t *source, int32 stage, build_redo_file_t *file)
{
    *file = source->file;
    if (build_redo_stage_prefix(session, source->name, source->type, stage, file, OG_FALSE) == OG_SUCCESS) {
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(bak_check_session_status(session));
    /* No file metadata/body has reached the receiver yet. Resolve the frozen
     * identity in the archive and overwrite the failed private copy in full. */
    cm_reset_error();
    *file = source->file;
    char name[OG_FILE_NAME_BUFFER_SIZE] = {0};
    if (!arch_get_archived_log_name(session, file->head.rst_id, file->head.asn, ARCH_DEFAULT_DEST,
        name, sizeof(name), id)) {
        arch_set_archive_log_name(session, file->head.rst_id, file->head.asn, ARCH_DEFAULT_DEST,
            name, sizeof(name), id);
    }
    OG_LOG_RUN_INF("[BUILD REDO] source %u slot %u retry frozen prefix [%u-%u] from archive %s",
        id, file->id, file->head.rst_id, file->head.asn, name);
    if (build_redo_stage_prefix(session, name, arch_get_device_type(name), stage, file, OG_TRUE) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_BACKUP_RESTORE, "build", "frozen redo prefix is unavailable or invalid in online and archive");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t build_redo_send_file(knl_session_t *session, uint32 id,
    const build_redo_source_file_t *source, uint32 *first_online_asn)
{
    build_redo_file_t file = source->file;
    if (LOG_IS_DROPPED(file.flags)) {
        return build_redo_send(session, &file, sizeof(file));
    }
    log_head_set_file_id(&file.head, file.id);
    if (file.head.write_pos == file.block_size) {
        log_calc_head_checksum(session, &file.head);
        return build_redo_send(session, &file, sizeof(file));
    }
    char name[OG_FILE_NAME_BUFFER_SIZE];
    int32 stage = OG_INVALID_HANDLE;
    errno_t ret = snprintf_s(name, sizeof(name), sizeof(name) - 1, "%s/build_redo_%u_%u.tmp",
        session->kernel->backup_ctx.bak.record.path, id, file.id);
    knl_securec_check_ss(ret);
    OG_RETURN_IFERR(cm_create_file(name, O_BINARY | O_RDWR | O_EXCL, &stage));
    status_t status = build_redo_stage_file(session, id, source, stage, &file);
    if (status == OG_SUCCESS) {
        log_head_set_file_id(&file.head, file.id);
        log_calc_head_checksum(session, &file.head);
        status = build_redo_send(session, &file, sizeof(file));
    }
    log_point_t end = {0};
    if (status == OG_SUCCESS) {
        status = build_redo_body(session, 1, stage, DEV_TYPE_FILE, &file, &end, NULL);
    }
    cm_close_file(stage);
    if (cm_remove_file(name) != OG_SUCCESS) {
        OG_LOG_RUN_WAR("[BUILD REDO] cannot remove staging file %s", name);
        if (status == OG_SUCCESS) {
            cm_reset_error();
        }
    }
    if (status == OG_SUCCESS && file.status != LOG_FILE_INACTIVE && end.lfn != 0 &&
        (*first_online_asn == 0 || file.head.asn < *first_online_asn)) {
        *first_online_asn = file.head.asn;
    }
    return status;
}

static status_t build_redo_send_archive(knl_session_t *session, uint32 id, uint32 rst_id, uint32 asn)
{
    char name[OG_FILE_NAME_BUFFER_SIZE] = {0};
    bool32 name_found = arch_get_archived_log_name(session, rst_id, asn, ARCH_DEFAULT_DEST,
        name, sizeof(name), id);
    if (!name_found) {
        arch_set_archive_log_name(session, rst_id, asn, ARCH_DEFAULT_DEST, name, sizeof(name), id);
    }
    device_type_t type = arch_get_device_type(name);
    bool32 exists = cm_exist_device(type, name);
    OG_LOG_RUN_INF("[BUILD TRACE] send_archive node %u rst/asn %u/%u name_found %u "
        "exists %u name %s", id, rst_id, asn, name_found, exists, name);
    if (!exists) {
        OG_LOG_RUN_ERR("[BUILD REDO] source %u archive rst/asn %u/%u is not available: %s",
            id, rst_id, asn, name);
        return OG_ERROR;
    }

    int32 handle = OG_INVALID_HANDLE;
    status_t status = cm_open_device(name, type, knl_io_flag(session), &handle);
    aligned_buf_t buffer = {0};
    if (status == OG_SUCCESS) {
        status = cm_aligned_malloc(OG_MAX_BATCH_SIZE, "BUILD source archive", &buffer);
    }
    build_redo_file_t file = {0};
    file.id = BUILD_REDO_ARCHIVE_ID;
    file.status = LOG_FILE_INACTIVE;
    if (status == OG_SUCCESS) {
        status = cm_read_device(type, handle, 0, buffer.aligned_buf, sizeof(log_file_head_t));
    }
    if (status == OG_SUCCESS) {
        file.head = *(log_file_head_t *)buffer.aligned_buf;
        file.block_size = file.head.block_size;
        file.size = file.head.write_pos;
        if (file.head.rst_id != rst_id || file.head.asn != asn ||
            file.block_size < sizeof(log_file_head_t) || file.block_size > OG_MAX_BATCH_SIZE ||
            file.head.write_pos < file.block_size || file.head.write_pos % file.block_size != 0) {
            status = OG_ERROR;
        } else {
            status = log_verify_head_checksum(session, &file.head, name);
        }
    }
    log_point_t end = {0};
    uint64 first = 0;
    /* The archive header frames the stream. Both endpoints validate the body
     * as it passes, and restore derives the final header before persisting it. */
    if (status == OG_SUCCESS) {
        log_calc_head_checksum(session, &file.head);
        status = build_redo_send(session, &file, sizeof(file));
    }
    if (status == OG_SUCCESS) {
        status = build_redo_body(session, 1, handle, type, &file, &end, &first);
    }
    if (handle != OG_INVALID_HANDLE) {
        cm_close_device(type, &handle);
    }
    cm_aligned_free(&buffer);
    OG_LOG_RUN_INF("[BUILD TRACE] send_archive node %u rst/asn %u/%u final status %d "
        "first_lfn %llu end_lfn %llu", id, rst_id, asn, status,
        (unsigned long long)first, (unsigned long long)end.lfn);
    return status;
}

static status_t build_redo_send_node(knl_session_t *session, uint32 id, build_redo_source_file_t *files)
{
    dtc_node_ctrl_t node, after;
    OG_RETURN_IFERR(build_redo_snapshot_node(session, id, &node, files));
    OG_LOG_RUN_INF("[BUILD TRACE] send layout node %u hwm %u count %u first %u current %u "
        "rcy [%u-%u-%u-%llu] lrp [%u-%u-%u-%llu]",
        id, node.log_hwm, node.log_count, node.log_first, node.log_last,
        node.rcy_point.rst_id, node.rcy_point.asn, node.rcy_point.block_id,
        (unsigned long long)node.rcy_point.lfn, node.lrp_point.rst_id, node.lrp_point.asn,
        node.lrp_point.block_id, (unsigned long long)node.lrp_point.lfn);
    OG_RETURN_IFERR(build_redo_send(session, &node, sizeof(node)));
    uint32 first_online_asn = 0;
    for (uint32 slot = 0; slot < node.log_hwm; slot++) {
        OG_RETURN_IFERR(build_redo_send_file(session, id, &files[slot], &first_online_asn));
    }
    log_point_t archive_rcy = session->kernel->backup_ctx.bak.record.ctrlinfo.dtc_rcy_point[id];
    uint32 archive_first = archive_rcy.asn;
    uint32 archive_last = first_online_asn != 0 ? first_online_asn - 1 : node.lrp_point.asn;
    uint32 archive_count = archive_first <= archive_last ? archive_last - archive_first + 1 : 0;
    OG_LOG_RUN_INF("[BUILD TRACE] send layout node %u archives first %u last %u count %u "
        "frozen_lrp_asn %u first_online_asn %u", id, archive_first, archive_last, archive_count,
        node.lrp_point.asn, first_online_asn);
    OG_RETURN_IFERR(build_redo_send(session, &archive_count, sizeof(archive_count)));
    for (uint32 asn = archive_first; asn <= archive_last && archive_count != 0; asn++) {
        OG_RETURN_IFERR(build_redo_send_archive(session, id, archive_rcy.rst_id, asn));
        if (asn == OG_INVALID_ASN - 1) {
            return OG_ERROR;
        }
    }
    OG_RETURN_IFERR(build_redo_node(session, id, &after));
    /* The private prefixes and frozen manifest are already verified. Normal
     * CURRENT/ACTIVE movement and LRP advancement do not invalidate them. */
    if (after.log_hwm != node.log_hwm || after.log_count != node.log_count ||
        after.lrp_point.rst_id != node.lrp_point.rst_id ||
        log_cmp_point(&after.lrp_point, &node.lrp_point) < 0 || after.lrp_point.lfn < node.lrp_point.lfn) {
        OG_THROW_ERROR(ERR_BACKUP_RESTORE, "build", "source redo configuration/history changed or LRP regressed");
        return OG_ERROR;
    }
    for (uint32 slot = 0; slot < node.log_hwm; slot++) {
        log_file_ctrl_t *ctrl = (log_file_ctrl_t *)db_get_log_ctrl_item(session->kernel->db.ctrl.pages, slot,
            sizeof(log_file_ctrl_t), session->kernel->db.ctrl.log_segment, id);
        if (ctrl->size != files[slot].file.size || ctrl->block_size != files[slot].file.block_size ||
            ctrl->type != files[slot].type || LOG_IS_DROPPED(ctrl->flg) != LOG_IS_DROPPED(files[slot].file.flags) ||
            strcmp(ctrl->name, files[slot].name) != 0) {
            OG_THROW_ERROR(ERR_BACKUP_RESTORE, "build", "source redo file configuration changed");
            return OG_ERROR;
        }
    }
    OG_LOG_RUN_INF("[BUILD TRACE] send layout node %u frozen current %u live current %u "
        "frozen lrp [%u-%u] live lrp [%u-%u]", id, node.log_last, after.log_last,
        node.lrp_point.rst_id, node.lrp_point.asn, after.lrp_point.rst_id, after.lrp_point.asn);
    return OG_SUCCESS;
}

/* Before the head ACK the standby can spend minutes formatting redo. The
 * normal send-buffer checks cannot run while both workers are waiting. */
static status_t build_para_wait_layout_ack(knl_session_t *session)
{
    bak_t *bak = &session->kernel->backup_ctx.bak;
    cs_pipe_t *pipe = bak->remote.pipe;
    while (pipe->type == CS_TYPE_TCP) {
        OG_RETURN_IFERR(bak_check_session_status(session));
        OG_RETURN_IFERR(bak_para_check_membership(session, OG_FALSE));
        struct pollfd fd = {pipe->link.tcp.sock, POLLIN, 0};
        if (cs_tcp_poll(&fd, 1, 500) != 0) {
            break; /* The normal reader handles ACK, EOF and transport errors. */
        }
    }
    OG_RETURN_IFERR(bak_agent_wait_pkg(bak, BAK_PKG_ACK));
    return bak_para_check_membership(session, OG_FALSE);
}

status_t bak_send_redo_layout(knl_session_t *session)
{
    if (!build_redo_enabled(session)) {
        return OG_SUCCESS;
    }
    /* Do not sample layout while the receiver is still creating its groups. */
    if (para_log_dual_cluster_enabled(session)) {
        OG_RETURN_IFERR(build_para_wait_layout_ack(session));
        status_t status = build_para_send(session);
        if (status != OG_SUCCESS && cm_get_error_code() == 0) {
            OG_THROW_ERROR(ERR_BACKUP_RESTORE, "build", "parallel redo manifest/body transfer failed");
        }
        return status;
    }
    OG_RETURN_IFERR(bak_agent_wait_pkg(&session->kernel->backup_ctx.bak, BAK_PKG_ACK));
    core_ctrl_t *core = &session->kernel->db.ctrl.core;
    build_redo_header_t header = {BUILD_REDO_MAGIC, core->dbid, core->node_count, core->resetlogs.rst_id,
        (uint64)cm_now()};
    bak_ctrlinfo_t *ctrlinfo = &session->kernel->backup_ctx.bak.record.ctrlinfo;
    for (uint32 id = 0; id < header.nodes; id++) {
        OG_RETURN_IFERR(arch_build_retain(session, id, header.build_id, ctrlinfo->dtc_rcy_point[id]));
    }
    OG_LOG_RUN_INF("[BUILD TRACE] send layout begin dbid %u nodes %u history %u build_id %llu",
        header.dbid, header.nodes, header.history, (unsigned long long)header.build_id);
    OG_RETURN_IFERR(build_redo_send(session, &header, sizeof(header)));
    build_redo_source_file_t *files = (build_redo_source_file_t *)malloc(sizeof(*files) * OG_MAX_LOG_FILES);
    if (files == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)sizeof(*files) * OG_MAX_LOG_FILES, "BUILD redo manifest");
        return OG_ERROR;
    }
    status_t status = OG_SUCCESS;
    for (uint32 id = 0; id < header.nodes && status == OG_SUCCESS; id++) {
        status = build_redo_send_node(session, id, files);
    }
    free(files);
    if (status != OG_SUCCESS) {
        return status;
    }
    if (core->dbid != header.dbid || core->node_count != header.nodes || core->resetlogs.rst_id != header.history) {
        OG_THROW_ERROR(ERR_BACKUP_RESTORE, "build", "source database identity or history changed");
        return OG_ERROR;
    }
    /* The receiver publishes BUILD only after every frozen prefix is verified. */
    status = build_redo_send(session, &header, sizeof(header));
    OG_LOG_RUN_INF("[BUILD TRACE] send layout commit status %d build_id %llu", status,
        (unsigned long long)header.build_id);
    return status;
}

static status_t build_redo_verify_local_archive(knl_session_t *session, uint32 id, const log_point_t *rcy,
    uint32 asn, char *name, int32 handle, device_type_t type, log_point_t *end, uint64 *first)
{
    aligned_buf_t buffer = {0};
    status_t status = cm_aligned_malloc(OG_MAX_BATCH_SIZE, "BUILD archive head", &buffer);
    build_redo_file_t file = {0};
    if (status == OG_SUCCESS) {
        status = cm_read_device(type, handle, 0, buffer.aligned_buf, sizeof(log_file_head_t));
    }
    OG_LOG_RUN_INF("[BUILD TRACE] archive node %u asn %u head read status %d",
        id, asn, status);
    if (status == OG_SUCCESS) {
        file.head = *(log_file_head_t *)buffer.aligned_buf;
        file.block_size = file.head.block_size;
        const char *invalid_reason = NULL;
        if (file.head.rst_id != rcy->rst_id) {
            invalid_reason = "rst_id";
        } else if (file.head.asn != asn) {
            invalid_reason = "asn";
        } else if (file.block_size < sizeof(log_file_head_t) ||
            file.block_size > OG_MAX_BATCH_SIZE) {
            invalid_reason = "block_size";
        } else if (file.head.write_pos < file.block_size ||
            file.head.write_pos % file.block_size != 0) {
            invalid_reason = "write_pos";
        } else if (asn == rcy->asn &&
            (uint64)rcy->block_id * file.block_size > file.head.write_pos) {
            invalid_reason = "rcy_block";
        }
        if (invalid_reason != NULL) {
            status = OG_ERROR;
        } else {
            status = log_verify_head_checksum(session, &file.head, name);
        }
        OG_LOG_RUN_INF("[BUILD TRACE] archive node %u asn %u head status %d "
            "[rst %u asn %u] block %u write_pos %llu first_lsn %llu last_lsn %llu "
            "recid %u invalid_reason %s",
            id, asn, status, file.head.rst_id, file.head.asn, file.head.block_size,
            (unsigned long long)file.head.write_pos,
            (unsigned long long)file.head.first_lsn,
            (unsigned long long)file.head.last_lsn, file.head.recid,
            invalid_reason != NULL ? invalid_reason : "none");
    }
    if (status == OG_SUCCESS) {
        status = build_redo_body(session, 2, handle, type, &file, end, first);
    }
    cm_aligned_free(&buffer);
    return status;
}

static status_t build_redo_restore_archive(knl_session_t *session, uint32 id, uint32 expected_asn,
    const log_point_t *rcy, bool32 verify, log_point_t *verified_end, uint64 *verified_first)
{
    build_redo_file_t file;
    OG_LOG_RUN_INF("[BUILD TRACE] restore_archive node %u asn %u read begin", id, expected_asn);
    if (build_redo_read(session, &file, sizeof(file)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BUILD TRACE] restore_archive node %u asn %u metadata read failed",
            id, expected_asn);
        return OG_ERROR;
    }
    if (file.id != BUILD_REDO_ARCHIVE_ID || file.head.asn == 0 ||
        file.head.asn != expected_asn || file.block_size < sizeof(log_file_head_t) ||
        file.block_size > OG_MAX_BATCH_SIZE || file.head.write_pos < file.block_size ||
        file.head.write_pos % file.block_size != 0 ||
        log_verify_head_checksum(session, &file.head, "BUILD archive") != OG_SUCCESS ||
        file.head.dbid != session->kernel->db.ctrl.core.dbid) {
        OG_LOG_RUN_ERR("[BUILD REDO] invalid archive manifest node %u id %u expected_asn %u "
            "head [dbid %u rst %u asn %u] block %u write_pos %llu",
            id, file.id, expected_asn, file.head.dbid, file.head.rst_id, file.head.asn,
            file.block_size, (unsigned long long)file.head.write_pos);
        return OG_ERROR;
    }

    if (verify && (file.head.rst_id != rcy->rst_id ||
        (expected_asn == rcy->asn && (uint64)rcy->block_id * file.block_size > file.head.write_pos))) {
        OG_LOG_RUN_ERR("[BUILD REDO] source %u archive %u does not cover recovery point [%u-%u/%u]",
            id, expected_asn, rcy->rst_id, rcy->asn, rcy->block_id);
        return OG_ERROR;
    }

    char name[OG_FILE_NAME_BUFFER_SIZE] = {0};
    if (BAK_IS_DBSOTR(&session->kernel->backup_ctx.bak)) {
        arch_file_name_info_t info = {file.head.rst_id, file.head.asn, id, sizeof(name),
            file.head.first_lsn, file.head.last_lsn, name};
        arch_set_archive_log_name_with_lsn(session, ARCH_DEFAULT_DEST, &info);
    } else {
        arch_set_archive_log_name(session, file.head.rst_id, file.head.asn, ARCH_DEFAULT_DEST,
            name, sizeof(name), id);
    }
    device_type_t type = arch_get_device_type(name);
    bool32 exists = cm_exist_device(type, name);
    bool32 ignore_data = OG_FALSE;
    status_t status = OG_SUCCESS;
    OG_LOG_RUN_INF("[BUILD TRACE] restore_archive node %u rst/asn %u/%u exists %u name %s",
        id, file.head.rst_id, file.head.asn, exists, name);
    if (exists) {
        status = arch_process_existed_archfile(session, name, file.head, &ignore_data);
    }

    int32 handle = OG_INVALID_HANDLE;
    bool32 created = OG_FALSE;
    if (status == OG_SUCCESS && !ignore_data) {
        status = cm_create_device(name, type, O_BINARY | O_SYNC | O_RDWR | O_EXCL, &handle);
        created = status == OG_SUCCESS;
    } else if (status == OG_SUCCESS) {
        status = cm_open_device(name, type, O_BINARY | O_SYNC | O_RDWR, &handle);
    }
    aligned_buf_t buffer = {0};
    if (status == OG_SUCCESS) {
        status = cm_aligned_malloc(file.block_size, "BUILD restored archive", &buffer);
    }
    log_point_t end = {0};
    uint64 first = 0;
    if (status == OG_SUCCESS) {
        status = build_redo_body(session, ignore_data ? 3 : 0, handle, type, &file, &end, &first);
    }
    if (status == OG_SUCCESS && !ignore_data) {
        log_calc_head_checksum(session, &file.head);
        errno_t ret = memset_sp(buffer.aligned_buf, file.block_size, 0, file.block_size);
        knl_securec_check(ret);
        ret = memcpy_sp(buffer.aligned_buf, file.block_size, &file.head, sizeof(file.head));
        knl_securec_check(ret);
        status = cm_write_device(type, handle, 0, buffer.aligned_buf, file.block_size);
    }
    if (status == OG_SUCCESS && !ignore_data) {
        status = cm_fdatasync_device(type, handle);
    }
    /* A skipped write validates the stream, not the archive we actually reuse. */
    if (status == OG_SUCCESS && ignore_data && verify) {
        log_point_t local_end = {0};
        uint64 local_first = 0;
        status = build_redo_verify_local_archive(session, id, rcy, expected_asn, name, handle, type,
            &local_end, &local_first);
        end = local_end;
        first = local_first;
    }
    if (handle != OG_INVALID_HANDLE) {
        cm_close_device(type, &handle);
    }
    cm_aligned_free(&buffer);
    if (status != OG_SUCCESS && created && cm_remove_device(type, name) != OG_SUCCESS) {
        OG_LOG_RUN_WAR("[BUILD REDO] failed to remove incomplete archive %s", name);
    }
    if (status == OG_SUCCESS) {
        status = dtc_rst_arch_try_record_archinfo(session, ARCH_DEFAULT_DEST, name, &file.head, id);
    }
    OG_LOG_RUN_INF("[BUILD TRACE] restore_archive node %u rst/asn %u/%u final status %d "
        "existing_skip %u first_lfn %llu end_lfn %llu", id, file.head.rst_id, file.head.asn,
        status, ignore_data, (unsigned long long)first, (unsigned long long)end.lfn);
    if (status == OG_SUCCESS) {
        *verified_end = end;
        *verified_first = first;
    }
    return status;
}

static status_t build_redo_restore_file(knl_session_t *session, uint32 id, uint32 slot,
    const dtc_node_ctrl_t *source, log_point_t *durable, bool32 *rcy_covered, uint64 *first_lfn, log_point_t *first_online)
{
    build_redo_file_t file;
    OG_LOG_RUN_INF("[BUILD TRACE] restore_file node %u slot %u read begin", id, slot);
    if (build_redo_read(session, &file, sizeof(file)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BUILD TRACE] restore_file node %u slot %u read file metadata failed", id, slot);
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[BUILD TRACE] restore_file node %u slot %u metadata id %u status %u block %u size %llu",
        id, slot, file.id, file.status, file.block_size, file.size);
    log_file_ctrl_t *ctrl = (log_file_ctrl_t *)db_get_log_ctrl_item(session->kernel->db.ctrl.pages, slot,
        sizeof(log_file_ctrl_t), session->kernel->db.ctrl.log_segment, id);
    if (file.id != slot || file.block_size != ctrl->block_size || file.size != (uint64)ctrl->size ||
        LOG_IS_DROPPED(file.flags) != LOG_IS_DROPPED(ctrl->flg) ||
        file.status > LOG_FILE_CURRENT) {
        OG_LOG_RUN_ERR("[BUILD REDO] source %u slot %u geometry/configuration changed", id, slot);
        return OG_ERROR;
    }
    ctrl->status = file.status;
    if (LOG_IS_DROPPED(ctrl->flg)) {
        return OG_SUCCESS;
    }
    uint32 block = ctrl->block_size;
    if (block < sizeof(log_file_head_t) || file.head.block_size != block ||
        file.head.write_pos < block || file.head.write_pos > file.size || file.head.write_pos % block != 0 ||
        log_head_file_id(&file.head) != slot || log_verify_head_checksum(session, &file.head, ctrl->name) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BUILD REDO] invalid source %u slot %u head [%u-%u] block %u write_pos %llu",
            id, slot, file.head.rst_id, file.head.asn, block, (uint64)file.head.write_pos);
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[BUILD TRACE] restore_file node %u slot %u valid head status %u "
        "[rst %u asn %u] source_file_id %u block %u write_pos %llu size %llu",
        id, slot, file.status, file.head.rst_id, file.head.asn, log_head_file_id(&file.head),
        file.head.block_size, (unsigned long long)file.head.write_pos,
        (unsigned long long)file.size);
    aligned_buf_t buffer;
    if (cm_aligned_malloc(block, "BUILD restored head", &buffer) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BUILD TRACE] restore_file node %u slot %u alloc failed", id, slot);
        return OG_ERROR;
    }
    int32 handle = OG_INVALID_HANDLE;
    status_t status = cm_open_device(ctrl->name, ctrl->type, knl_io_flag(session), &handle);
    OG_LOG_RUN_INF("[BUILD TRACE] restore_file node %u slot %u open status %d handle %d",
        id, slot, status, handle);
    log_point_t end = {0};
    if (status == OG_SUCCESS) {
        status = build_redo_body(session, OG_FALSE, handle, ctrl->type, &file, &end, first_lfn);
        OG_LOG_RUN_INF("[BUILD TRACE] restore_file node %u slot %u body status %d "
            "first_lfn %llu end_lfn %llu end_asn %u end_block %u",
            id, slot, status, (unsigned long long)*first_lfn, (unsigned long long)end.lfn,
            end.asn, end.block_id);
    }
    if (status == OG_SUCCESS) {
        log_calc_head_checksum(session, &file.head);
        errno_t ret = memset_sp(buffer.aligned_buf, block, 0, block);
        knl_securec_check(ret);
        ret = memcpy_sp(buffer.aligned_buf, block, &file.head, sizeof(file.head));
        knl_securec_check(ret);
        status = cm_write_device(ctrl->type, handle, 0, buffer.aligned_buf, block);
        OG_LOG_RUN_INF("[BUILD TRACE] restore_file node %u slot %u write head status %d",
            id, slot, status);
    }
    if (status == OG_SUCCESS) {
        status = cm_fdatasync_device(ctrl->type, handle);
        OG_LOG_RUN_INF("[BUILD TRACE] restore_file node %u slot %u sync status %d",
            id, slot, status);
    }
    cm_close_device(ctrl->type, &handle);
    cm_aligned_free(&buffer);
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BUILD TRACE] restore_file node %u slot %u failed status %d", id, slot, status);
        return status;
    }
    dtc_node_ctrl_t *node = dtc_get_ctrl(session, id);
    node->redo_build_last_lfn[slot] = end.lfn;
    if (*first_lfn != 0 && file.status != LOG_FILE_INACTIVE &&
        (first_online->asn == 0 || file.head.asn < first_online->asn)) {
        *first_online = end;
        first_online->block_id = 1;
        first_online->lfn = *first_lfn;
        OG_LOG_RUN_INF("[BUILD TRACE] restore_file node %u slot %u set first_online "
            "[rst %u asn %u block %u lfn %llu lsn %llu]",
            id, slot, first_online->rst_id, first_online->asn, first_online->block_id,
            (unsigned long long)first_online->lfn, (unsigned long long)first_online->lsn);
    }
    if (end.lfn == 0 && slot == source->log_last && source->lrp_point.lfn == 0 &&
        LOG_POINT_FILE_EQUAL(source->lrp_point, file.head) && source->lrp_point.block_id == 1) {
        end = source->lrp_point;
        *durable = end;
    }
    if (end.lfn > durable->lfn) {
        *durable = end;
        OG_LOG_RUN_INF("[BUILD TRACE] restore_file node %u slot %u advance durable "
            "[rst %u asn %u block %u lfn %llu lsn %llu]",
            id, slot, durable->rst_id, durable->asn, durable->block_id,
            (unsigned long long)durable->lfn, (unsigned long long)durable->lsn);
    }
    log_point_t rcy = session->kernel->backup_ctx.bak.record.ctrlinfo.dtc_rcy_point[id];
    bool32 rcy_head_equal = LOG_POINT_FILE_EQUAL(rcy, file.head);
    bool32 rcy_offset_covered = (uint64)rcy.block_id * block <= file.head.write_pos;
    if (rcy_head_equal && rcy_offset_covered && file.status != LOG_FILE_INACTIVE) {
        *rcy_covered = OG_TRUE;
    }
    OG_LOG_RUN_INF("[BUILD TRACE] restore_file node %u slot %u rcy [rst %u asn %u block %u "
        "lfn %llu lsn %llu] head [rst %u asn %u], head_equal %u offset_covered %u "
        "status %u covered %u",
        id, slot, rcy.rst_id, rcy.asn, rcy.block_id, (unsigned long long)rcy.lfn,
        (unsigned long long)rcy.lsn, file.head.rst_id, file.head.asn, rcy_head_equal,
        rcy_offset_covered, file.status, *rcy_covered);
    status = db_save_log_ctrl(session, slot, id);
    OG_LOG_RUN_INF("[BUILD TRACE] restore_file node %u slot %u save_ctrl status %d",
        id, slot, status);
    return status;
}

/* Receive archives in ASN order and reuse their validated endpoints. Only
 * skipped writes need a local body scan before accepting the recovery prefix. */
static status_t build_redo_archives(knl_session_t *session, uint32 id, const log_point_t *rcy,
    const log_point_t *first_online, const log_point_t *source_end, log_point_t *durable,
    uint32 archive_count, bool32 verify)
{
    uint32 last = first_online->asn != 0 ? first_online->asn - 1 : source_end->asn;
    OG_LOG_RUN_INF("[BUILD TRACE] archives begin node %u rcy [rst %u asn %u block %u lfn %llu "
        "lsn %llu] first_online [rst %u asn %u block %u lfn %llu lsn %llu] "
        "source_end [rst %u asn %u block %u lfn %llu lsn %llu] durable_lfn %llu last_asn %u",
        id, rcy->rst_id, rcy->asn, rcy->block_id, (unsigned long long)rcy->lfn,
        (unsigned long long)rcy->lsn, first_online->rst_id, first_online->asn,
        first_online->block_id, (unsigned long long)first_online->lfn,
        (unsigned long long)first_online->lsn, source_end->rst_id, source_end->asn,
        source_end->block_id, (unsigned long long)source_end->lfn,
        (unsigned long long)source_end->lsn, (unsigned long long)durable->lfn, last);
    if (verify && (rcy->asn > last || (first_online->asn != 0 && first_online->rst_id != rcy->rst_id))) {
        OG_LOG_RUN_ERR("[BUILD REDO] source %u archive range invalid: rcy rst/asn %u/%u, "
            "first_online rst/asn %u/%u, last_asn %u",
            id, rcy->rst_id, rcy->asn, first_online->rst_id, first_online->asn, last);
        return OG_ERROR;
    }
    uint64 previous = 0;
    for (uint32 index = 0; index < archive_count; index++) {
        uint32 asn = rcy->asn + index;
        log_point_t end = {0};
        uint64 first = 0;
        OG_RETURN_IFERR(build_redo_restore_archive(session, id, asn, rcy, verify, &end, &first));
        if (!verify) {
            continue;
        }
        if (first == 0) {
            OG_LOG_RUN_ERR("[BUILD REDO] source %u archive rst/asn %u/%u has no redo body",
                id, rcy->rst_id, asn);
            return OG_ERROR;
        }
        if (previous != 0 && first != previous + 1) {
            OG_LOG_RUN_ERR("[BUILD REDO] source %u archive rst/asn %u/%u discontinuous: "
                "previous_lfn %llu first_lfn %llu expected_first_lfn %llu",
                id, rcy->rst_id, asn, (unsigned long long)previous,
                (unsigned long long)first, (unsigned long long)(previous + 1));
            return OG_ERROR;
        }
        OG_LOG_RUN_INF("[BUILD TRACE] archive node %u asn %u accepted first_lfn %llu end_lfn %llu",
            id, asn, (unsigned long long)first, (unsigned long long)end.lfn);
        previous = end.lfn;
        if (end.lfn > durable->lfn) {
            *durable = end;
            OG_LOG_RUN_INF("[BUILD TRACE] archive node %u asn %u advance durable [rst %u asn %u "
                "block %u lfn %llu lsn %llu]",
                id, asn, durable->rst_id, durable->asn, durable->block_id,
                (unsigned long long)durable->lfn, (unsigned long long)durable->lsn);
        }
        if (asn == OG_INVALID_ASN - 1) {
            OG_LOG_RUN_ERR("[BUILD TRACE] archive node %u asn range reached ASN limit", id);
            return OG_ERROR;
        }
    }
    bool32 continuous = !verify || first_online->asn == 0 || previous + 1 == first_online->lfn;
    if (!continuous) {
        OG_LOG_RUN_ERR("[BUILD REDO] source %u archive/online boundary discontinuous: "
            "previous_lfn %llu first_online_lfn %llu expected_first_online_lfn %llu",
            id, (unsigned long long)previous, (unsigned long long)first_online->lfn,
            (unsigned long long)(previous + 1));
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[BUILD TRACE] archives done node %u previous_lfn %llu durable_lfn %llu",
        id, (unsigned long long)previous, (unsigned long long)durable->lfn);
    return OG_SUCCESS;
}

/* Parallel BUILD uses the same HEAD stream and physical range validator as
 * online replication. Its certificate is a reservation barrier, never max(LSN)
 * observed in one file. Archive and online generations form one lane sequence. */
typedef struct st_build_para_file {
    build_redo_file_t file;
    uint32 lane;
    bool32 archive;
} build_para_file_t;

typedef struct st_build_para_source {
    build_para_file_t wire;
    bool32 frozen;
    device_type_t type;
    char name[OG_FILE_NAME_BUFFER_SIZE];
} build_para_source_t;

typedef struct st_build_para_node {
    uint64 signature;
    uint64 cut;
    uint32 count;
    uint32 source_tag; /* source + 1 for a membership-bound stream, zero otherwise */
} build_para_node_t;

/* Only a primary building with absent sources sends this extension. The
 * ordinary all-online and cascaded streams retain their original framing. */
typedef struct st_build_para_view {
    uint64 bitmap;
    uint64 version;
} build_para_view_t;

static bool32 build_para_final(const build_para_view_t *view, uint32 source)
{
    return view->version != 0 && !(view->bitmap & (UINT64_C(1) << source));
}

static bool32 build_para_valid_view(const build_para_view_t *view, uint32 nodes)
{
    uint64 all = para_repl_all_lanes(nodes);
    return view->version != 0 && view->version <= REDO_MB_LFN_MAX && view->bitmap != 0 &&
        view->bitmap != all && (view->bitmap & ~all) == 0;
}

/* An absent source at admission is supported. Losing or rejoining a source
 * after the backup checkpoint invalidates the original set of control points.
 * A reconnect must check the original generation, not adopt the new one. */
status_t bak_para_check_membership(knl_session_t *session, bool32 capture)
{
    bak_t *bak = &session->kernel->backup_ctx.bak;
    uint64 bitmap = 0;
    uint64 version = 0;
    if (capture) {
        bak->build_bitmap = 0;
        bak->build_version = 0;
    }
    if (!DB_IS_PRIMARY(&session->kernel->db) && bak->build_bitmap == 0) {
        return OG_SUCCESS; /* Cascading standby uses its upstream view. */
    }
    /* The role can move without a membership change. Unlike rc_is_master(),
     * do not wait for a new election while holding the BUILD send buffer. */
    uint8 master_id = DB_CLUSTER_NO_CMS ? 0 : g_rc_ctx->info.master_id;
    bool32 master = master_id != OG_INVALID_ID8 && master_id == g_rc_ctx->self_id;
    if (!master || !DB_IS_PRIMARY(&session->kernel->db) || !lsnd_para_primary_view(session, &bitmap, &version) ||
        (!capture && (bitmap != bak->build_bitmap || version != bak->build_version))) {
        OG_LOG_RUN_ERR("[BUILD PARA] primary view invalid: master %u, bitmap %llu -> %llu, version %llu -> %llu", master,
            (unsigned long long)bak->build_bitmap, (unsigned long long)bitmap,
            (unsigned long long)bak->build_version, (unsigned long long)version);
        /* A topology change invalidates the checkpoint. Return the existing
         * cancellation code so the receiver discards only this failed BUILD. */
        cm_set_error((char *)__FILE__, (uint32)__LINE__, ERR_BUILD_CANCELLED,
            "primary reformer or membership changed or unstable, restart full BUILD after reform");
        bak_set_error(&bak->error_info);
        return OG_ERROR;
    }
    if (capture) {
        bak->build_bitmap = bitmap;
        bak->build_version = version;
    }
    return OG_SUCCESS;
}

static int build_para_compare(const void *left, const void *right)
{
    const build_para_file_t *a = &((const build_para_source_t *)left)->wire;
    const build_para_file_t *b = &((const build_para_source_t *)right)->wire;
    if (a->lane != b->lane) {
        return a->lane < b->lane ? -1 : 1;
    }
    return a->file.head.asn == b->file.head.asn ? 0 : a->file.head.asn < b->file.head.asn ? -1 : 1;
}

/* mode 0: receive/write, 1: validate/send, 2: validate private staging file.
 * Framing each complete range avoids interpreting raw groups as serial batches. */
static status_t build_para_body(knl_session_t *session, const para_repl_layout_t *layout,
    build_para_file_t *item, uint32 mode, device_type_t type, int32 handle)
{
    build_redo_file_t *file = &item->file;
    aligned_buf_t buffer;
    uint32 capacity = SIZE_M(2);
    OG_RETURN_IFERR(cm_aligned_malloc(capacity, "BUILD parallel range", &buffer));
    para_repl_pos_t position = {file->head.rst_id, file->head.asn, file->id, 0, file->block_size};
    status_t status = OG_SUCCESS;
    uint64 lowest = OG_INVALID_ID64, highest = 0;
    while (position.end_offset < file->head.write_pos && status == OG_SUCCESS) {
        status = bak_check_session_status(session);
        if (status != OG_SUCCESS) {
            break;
        }
        para_repl_range_t range = {0};
        range.start = position;
        range.lane = item->lane;
        uint64 remaining = file->head.write_pos - position.end_offset;
        if (mode == 0) {
            status = build_redo_read(session, &range, sizeof(range));
            if (status == OG_SUCCESS && (range.lane != item->lane || range.bytes == 0 ||
                range.bytes > remaining || range.bytes > PARA_REPL_MAX_PAYLOAD ||
                range.bytes % file->block_size != 0 ||
                memcmp(&position, &range.start, sizeof(position)) != 0)) {
                status = OG_ERROR;
            }
            while (status == OG_SUCCESS && capacity < range.bytes) {
                status = para_repl_grow_buffer(&buffer, &capacity);
            }
            if (status == OG_SUCCESS) {
                status = build_redo_read(session, buffer.aligned_buf, range.bytes);
            }
        } else {
            for (;;) {
                uint32 available = (uint32)MIN((uint64)capacity, remaining);
                status = cm_read_device(type, handle, position.end_offset, buffer.aligned_buf, available);
                if (status != OG_SUCCESS) break;
                uint32 framed;
                status = para_repl_frame_prefix(layout, &range, buffer.aligned_buf, available, &framed);
                if (status != PARA_REPL_SOURCE_NEED_MORE) break;
                if (available == remaining) {
                    status = OG_ERROR; /* A complete captured file cannot end inside a frame. */
                    break;
                }
                status = para_repl_grow_buffer(&buffer, &capacity);
                if (status != OG_SUCCESS) break;
                status = bak_check_session_status(session);
                if (status != OG_SUCCESS) break;
            }
        }
        uint64 low, high;
        if (status == OG_SUCCESS) {
            status = para_repl_payload_bounds(layout, &range, buffer.aligned_buf, range.bytes, &low, &high);
        }
        if (status == OG_SUCCESS && mode == 1) {
            status = build_redo_send(session, &range, sizeof(range));
            if (status == OG_SUCCESS) {
                status = build_redo_send(session, buffer.aligned_buf, range.bytes);
            }
        } else if (status == OG_SUCCESS && mode == 0) {
            status = cm_write_device(type, handle, position.end_offset, buffer.aligned_buf, range.bytes);
        }
        if (status == OG_SUCCESS) {
            lowest = MIN(lowest, low);
            highest = MAX(highest, high);
            position.end_offset += range.bytes;
        }
    }
    cm_aligned_free(&buffer);
    if (status == OG_SUCCESS) {
        /* Physical LSN order may decrease. Reclamation must use the maximum of
         * ALL groups; first_lsn is their minimum, not the first physical group. */
        file->head.first_lsn = highest == 0 ? 0 : lowest;
        file->head.last_lsn = highest;
    }
    return status;
}

static status_t build_para_refresh_catalog(knl_session_t *session, uint32 source, dtc_node_ctrl_t *catalog,
    bool32 frozen)
{
    if (source == session->kernel->id) {
        cm_spin_lock(&session->kernel->db.ctrl_lock, NULL);
        *catalog = *dtc_my_ctrl(session);
        cm_spin_unlock(&session->kernel->db.ctrl_lock);
        return catalog->archived_start < OG_MAX_ARCH_NUM && catalog->archived_end < OG_MAX_ARCH_NUM ?
            OG_SUCCESS : OG_ERROR;
    }
    if (frozen) {
        OG_RETURN_IFERR(redo_mailbox_read_node(session, source, catalog));
    } else {
        OG_RETURN_IFERR(dtc_bak_get_node_ctrl_by_instance(session, source, catalog));
    }
    if (catalog->archived_start >= OG_MAX_ARCH_NUM || catalog->archived_end >= OG_MAX_ARCH_NUM) {
        return OG_ERROR;
    }
    OG_RETURN_IFERR(arch_update_arch_ctrl(source));
    /* The exact-archive opener uses the node's ring bounds as well as catalog
     * pages. Refresh only those cached bounds; never replace/save its checkpoint. */
    cm_spin_lock(&session->kernel->db.ctrl_lock, NULL);
    dtc_node_ctrl_t *cached = dtc_get_ctrl(session, source);
    cached->archived_start = catalog->archived_start;
    cached->archived_end = catalog->archived_end;
    cm_spin_unlock(&session->kernel->db.ctrl_lock);
    return OG_SUCCESS;
}

static status_t build_para_stage_copy(knl_session_t *session, const para_repl_layout_t *layout,
    build_para_source_t *source, device_type_t type, int32 handle, int32 stage, char *buffer)
{
    build_redo_file_t *file = &source->wire.file;
    for (uint64 offset = file->block_size; offset < file->head.write_pos;) {
        uint32 bytes = (uint32)MIN((uint64)SIZE_M(2), file->head.write_pos - offset);
        OG_RETURN_IFERR(bak_check_session_status(session));
        OG_RETURN_IFERR(cm_read_device(type, handle, offset, buffer, bytes));
        OG_RETURN_IFERR(cm_write_device(DEV_TYPE_FILE, stage, offset, buffer, bytes));
        offset += bytes;
    }
    /* Reuse may happen after the source head was read. Validate the private
     * bytes before publishing metadata, and let the caller retry the archive. */
    return build_para_body(session, layout, &source->wire, 2, DEV_TYPE_FILE, stage);
}

static status_t build_para_stage(knl_session_t *session, const para_repl_layout_t *layout,
    build_para_source_t *source, int32 stage)
{
    build_redo_file_t *file = &source->wire.file;
    aligned_buf_t buffer;
    OG_RETURN_IFERR(cm_aligned_malloc(SIZE_M(2), "BUILD parallel staging", &buffer));
    status_t status = OG_ERROR;
    for (uint32 attempt = 0; attempt < 2; attempt++) {
        int32 handle = OG_INVALID_HANDLE;
        device_type_t type = source->type;
        log_file_head_t head = {0};
        if (attempt == 0) {
            status = cm_open_device(source->name, type, knl_redo_io_flag(session), &handle);
            if (status == OG_SUCCESS) {
                status = cm_read_device(type, handle, 0, buffer.aligned_buf, file->block_size);
            }
            if (status == OG_SUCCESS) {
                head = *(log_file_head_t *)buffer.aligned_buf;
                status = log_verify_head_checksum(session, &head, source->name);
            }
        } else {
            dtc_node_ctrl_t catalog;
            status = build_para_refresh_catalog(session, layout->source, &catalog, source->frozen);
            if (status == OG_SUCCESS) {
                status = para_arch_open_replica(session, layout->source, source->wire.lane,
                    file->head.rst_id, file->head.asn, &handle, &type, &head);
            }
        }
        if (status == OG_SUCCESS && (!LOG_POINT_FILE_EQUAL(head, file->head) ||
            head.block_size != file->block_size || head.cmp_algorithm != COMPRESS_NONE ||
            head.write_pos < file->head.write_pos || (source->frozen && head.write_pos != file->head.write_pos) ||
            (head.dbid != 0 && head.dbid != session->kernel->db.ctrl.core.dbid))) {
            status = OG_ERROR;
        }
        if (status == OG_SUCCESS) {
            status = build_para_stage_copy(session, layout, source, type, handle, stage, buffer.aligned_buf);
        }
        cm_close_device(type, &handle);
        /* Only live writers may rotate a generation during staging. Never
         * conceal a changed terminal position with an older archive copy. */
        if (status == OG_SUCCESS || (source->frozen && !source->wire.archive) || attempt == 1) {
            break;
        }
        /* Cancellation is not an archive-lookup failure. */
        if (bak_check_session_status(session) != OG_SUCCESS) {
            break;
        }
        cm_reset_error();
    }
    cm_aligned_free(&buffer);
    return status;
}

static status_t build_para_send_file(knl_session_t *session, const para_repl_layout_t *layout,
    build_para_source_t *source)
{
    build_redo_file_t *file = &source->wire.file;
    if (LOG_IS_DROPPED(file->flags) || file->head.write_pos == file->block_size) {
        file->head.rcy_off = 0;
        log_head_set_file_id(&file->head, file->id);
        log_calc_head_checksum(session, &file->head);
        return build_redo_send(session, &source->wire, sizeof(source->wire));
    }
    char name[OG_FILE_NAME_BUFFER_SIZE];
    knl_securec_check_ss(snprintf_s(name, sizeof(name), sizeof(name) - 1, "%s/build_para_%u_%u.tmp",
        session->kernel->backup_ctx.bak.record.path, layout->source, file->id));
    int32 stage = OG_INVALID_HANDLE;
    OG_RETURN_IFERR(cm_create_file(name, O_BINARY | O_RDWR | O_EXCL, &stage));
    status_t status = build_para_stage(session, layout, source, stage);
    if (status == OG_SUCCESS) {
        file->head.rcy_off = 0;
        log_head_set_file_id(&file->head, file->id);
        log_calc_head_checksum(session, &file->head);
        status = build_redo_send(session, &source->wire, sizeof(source->wire));
    }
    if (status == OG_SUCCESS) {
        status = build_para_body(session, layout, &source->wire, 1, DEV_TYPE_FILE, stage);
    }
    cm_close_file(stage);
    if (cm_remove_file(name) != OG_SUCCESS && status == OG_SUCCESS) {
        status = OG_ERROR;
    }
    return status;
}

static status_t build_para_frozen_file(knl_session_t *session, const para_repl_layout_t *layout,
    const dtc_node_ctrl_t *node, uint32 slot, build_para_source_t *entry, bool32 offline)
{
    const log_file_ctrl_t *ctrl = layout->files[slot].ctrl;
    knl_securec_check(memset_sp(entry, sizeof(*entry), 0, sizeof(*entry)));
    entry->wire.lane = ctrl->group_id;
    entry->frozen = offline;
    entry->type = ctrl->type;
    knl_securec_check(strcpy_sp(entry->name, sizeof(entry->name), ctrl->name));
    build_redo_file_t *file = &entry->wire.file;
    file->id = slot;
    file->flags = ctrl->flg;
    file->size = ctrl->size;
    file->block_size = ctrl->block_size;
    uint64 frozen = node->redo_build_last_lfn[slot];
    file->head.asn = OG_INVALID_ASN;
    file->head.rst_id = session->kernel->db.ctrl.core.resetlogs.rst_id;
    file->head.block_size = ctrl->block_size;
    file->head.write_pos = ctrl->block_size;
    if (LOG_IS_DROPPED(ctrl->flg) || frozen == 0) {
        return OG_SUCCESS;
    }
    uint32 asn = (uint32)(frozen >> 32);
    uint64 end = (uint64)(uint32)frozen * ctrl->block_size;
    if (asn == 0 || asn == OG_INVALID_ASN || end < ctrl->block_size || end > (uint64)ctrl->size) {
        return OG_ERROR;
    }
    if (!offline && end == ctrl->block_size) {
        /* The frozen, synced vector proves this generation has no body. Its
         * online slot may already have been reused, with no legacy archive file. */
        file->head.asn = asn;
        file->head.dbid = session->kernel->db.ctrl.core.dbid;
        file->head.first = file->head.last = OG_INVALID_ID64;
        return OG_SUCCESS;
    }
    build_redo_source_file_t raw;
    status_t status = build_redo_snapshot_file(session, layout->source, slot, node, &raw, OG_TRUE);
    log_file_head_t head = raw.file.head;
    if (offline && (status != OG_SUCCESS || head.asn != asn || head.rst_id != file->head.rst_id ||
        head.write_pos != end || log_head_file_id(&head) != slot)) {
        OG_LOG_RUN_ERR("[BUILD PARA] frozen generation changed source=%u file=%u ASN=%u end=%llu",
            layout->source, slot, asn, end);
        return OG_ERROR;
    }
    if (status != OG_SUCCESS || head.asn != asn || head.rst_id != file->head.rst_id || head.write_pos < end) {
        cm_reset_error();
        dtc_node_ctrl_t catalog;
        OG_RETURN_IFERR(build_para_refresh_catalog(session, layout->source, &catalog, OG_FALSE));
        int32 handle = OG_INVALID_HANDLE;
        device_type_t type = ctrl->type;
        status = para_arch_open_replica(session, layout->source, entry->wire.lane,
            file->head.rst_id, asn, &handle, &type, &head);
        cm_close_device(type, &handle);
    }
    if (status != OG_SUCCESS || head.write_pos < end || head.block_size != file->block_size) {
        return OG_ERROR;
    }
    file->head = head;
    file->head.write_pos = end; /* Never adopt a later, possibly pre-sync source head. */
    file->head.rcy_off = 0;
    return OG_SUCCESS;
}

static status_t build_para_manifest(knl_session_t *session, para_repl_layout_t *layout,
    build_para_source_t *files, build_para_node_t *manifest, const build_para_view_t *view)
{
    uint32 id = layout->source;
    dtc_node_ctrl_t node;
    bool32 offline = build_para_final(view, id);
    if (offline) {
        OG_RETURN_IFERR(bak_para_check_membership(session, OG_FALSE));
        OG_RETURN_IFERR(redo_mailbox_read_node(session, id, &node));
        OG_RETURN_IFERR(para_repl_frozen_build_snapshot(session, layout, node.redo_build_last_lfn,
            &node.redo_build_end.lsn));
        OG_RETURN_IFERR(bak_para_check_membership(session, OG_FALSE));
        /* Recovery can checkpoint an idle source past its last physical group.
         * Credit only the checkpoint covered by both the copied data and the
         * frozen source. Never advance a file end or use the required LRP as proof. */
        uint64 base = session->kernel->backup_ctx.bak.record.ctrlinfo.dtc_rcy_point[id].lsn;
        if (base != OG_INVALID_ID64 && node.rcy_point.lsn != OG_INVALID_ID64 &&
            node.redo_build_end.lsn != 0 && node.redo_build_end.lsn < base && base <= node.rcy_point.lsn) {
            OG_LOG_RUN_INF("[BUILD PARA] offline source %u physical cut %llu covered by checkpoint %llu",
                id, (unsigned long long)node.redo_build_end.lsn, (unsigned long long)base);
            node.redo_build_end.lsn = base;
        }
    } else {
        OG_RETURN_IFERR(dtc_bak_get_para_build_ctrl(session, id, &node));
    }
    manifest->cut = node.redo_build_end.lsn;
    manifest->signature = layout->signature;
    manifest->count = layout->file_hwm;
    manifest->source_tag = view->version == 0 ? 0 : id + 1;
    if (node.log_hwm != layout->file_hwm || manifest->cut == 0 || manifest->cut == OG_INVALID_ID64 ||
        manifest->cut < session->kernel->backup_ctx.bak.record.ctrlinfo.dtc_lrp_point[id].lsn) {
        OG_LOG_RUN_ERR("[BUILD PARA] invalid source %u hwm %u/%u cut %llu required %llu", id,
            node.log_hwm, layout->file_hwm, (unsigned long long)manifest->cut,
            (unsigned long long)session->kernel->backup_ctx.bak.record.ctrlinfo.dtc_lrp_point[id].lsn);
        return OG_ERROR;
    }
    /* maximum is also the existence marker for a lane: a nonzero value means
     * at least one frozen online generation was captured for that lane. */
    uint32 maximum[CPU_SEG_MAX_NUM] = {0};
    for (uint32 slot = 0; slot < layout->file_hwm; slot++) {
        build_para_source_t *entry = &files[slot];
        const log_file_ctrl_t *ctrl = layout->files[slot].ctrl;
        OG_RETURN_IFERR(build_para_frozen_file(session, layout, &node, slot, entry, offline));
        if (!LOG_IS_DROPPED(ctrl->flg) && entry->wire.file.head.asn != 0 && entry->wire.file.head.asn != OG_INVALID_ASN) {
            maximum[ctrl->group_id] = MAX(maximum[ctrl->group_id], entry->wire.file.head.asn);
        }
    }
    /* Refresh the remote source's catalog after head capture. A source may have
     * archived a frozen generation while we were reading its online files. */
    dtc_node_ctrl_t catalog;
    OG_RETURN_IFERR(build_para_refresh_catalog(session, id, &catalog, offline));
    for (uint32 slot = catalog.archived_start; slot != catalog.archived_end; slot = (slot + 1) % OG_MAX_ARCH_NUM) {
        arch_ctrl_t *arch = db_get_arch_ctrl(session, slot, id);
        if (arch == NULL || arch->recid == 0 || arch->rst_id != session->kernel->db.ctrl.core.resetlogs.rst_id) {
            continue;
        }
        if (arch->end_lsn == 0 && arch->blocks == 1 && arch->block_size >= sizeof(log_file_head_t) &&
            (arch->real_size == 0 || arch->real_size == arch->block_size)) {
            continue; /* A confirmed header-only generation has no BUILD redo. */
        }
        /* Match parallel recovery: an archive wholly covered by the backup's
         * initial checkpoint is unnecessary, even between required ASNs.
         * Keep unknown end-LSN entries for full body validation. */
        uint64 rcy_lsn = session->kernel->backup_ctx.bak.record.ctrlinfo.dtc_rcy_point[id].lsn;
        if (arch->end_lsn != 0 && arch->end_lsn != OG_INVALID_ID64 && arch->end_lsn <= rcy_lsn) {
            continue;
        }
        uint32 lane;
        knl_securec_check(memcpy_sp(&lane, sizeof(lane), arch->reserve, sizeof(lane)));
        if (lane >= layout->lane_count || maximum[lane] == 0) {
            return OG_ERROR;
        }
        bool32 online = OG_FALSE;
        for (uint32 n = 0; n < layout->file_hwm; n++) {
            const build_para_file_t *entry = &files[n].wire;
            online |= !LOG_IS_DROPPED(entry->file.flags) && entry->lane == lane &&
                entry->file.head.asn == arch->asn && entry->file.head.rst_id == arch->rst_id;
        }
        if (offline && arch->asn > maximum[lane]) {
            return OG_ERROR; /* A later required generation contradicts this terminal cut. */
        }
        if (online || arch->asn > maximum[lane]) {
            continue;
        }
        build_para_source_t *entry = &files[manifest->count++];
        entry->frozen = offline;
        entry->wire.lane = lane;
        entry->wire.archive = OG_TRUE;
        entry->wire.file.flags = 0;
        entry->wire.file.status = LOG_FILE_ACTIVE;
        entry->type = arch_get_device_type(arch->name);
        knl_securec_check(strcpy_sp(entry->name, sizeof(entry->name), arch->name));
        int32 handle = OG_INVALID_HANDLE;
        log_file_head_t head;
        device_type_t type;
        OG_RETURN_IFERR(para_arch_open_replica(session, id, lane, arch->rst_id, arch->asn, &handle, &type, &head));
        cm_close_device(type, &handle);
        uint32 representative = OG_INVALID_ID32;
        for (uint32 n = 0; n < layout->lanes[lane].file_count; n++) {
            uint32 candidate = layout->lanes[lane].file_ids[n];
            const log_file_ctrl_t *ctrl = layout->files[candidate].ctrl;
            if (!LOG_IS_DROPPED(ctrl->flg) && ctrl->block_size == head.block_size &&
                (uint64)ctrl->size >= head.write_pos) {
                representative = candidate;
                if (candidate == log_head_file_id(&head)) {
                    break;
                }
            }
        }
        if (representative == OG_INVALID_ID32 || head.write_pos < head.block_size ||
            head.write_pos % head.block_size != 0) {
            return OG_ERROR;
        }
        entry->wire.file.id = representative;
        entry->wire.file.size = layout->files[representative].ctrl->size;
        entry->wire.file.block_size = layout->files[representative].ctrl->block_size;
        entry->wire.file.head = head;
    }
    for (uint32 lane = 0; lane < layout->lane_count; lane++) {
        if (maximum[lane] == 0) {
            return OG_ERROR;
        }
    }
    for (uint32 slot = 0; slot < layout->file_hwm; slot++) {
        build_para_file_t *entry = &files[slot].wire;
        entry->file.status = entry->file.head.asn == maximum[entry->lane] ? LOG_FILE_CURRENT : LOG_FILE_ACTIVE;
    }
    qsort(files, manifest->count, sizeof(*files), build_para_compare);
    return OG_SUCCESS;
}

static status_t build_para_send(knl_session_t *session)
{
    core_ctrl_t *core = &session->kernel->db.ctrl.core;
    build_redo_header_t header = {BUILD_PARA_REDO_MAGIC, core->dbid, core->node_count,
        core->resetlogs.rst_id, (uint64)cm_now()};
    build_para_view_t view = {0};
    if (DB_IS_PRIMARY(&session->kernel->db) && header.nodes > 1) {
        bak_t *bak = &session->kernel->backup_ctx.bak;
        build_para_view_t current = {.bitmap = bak->build_bitmap, .version = bak->build_version};
        if (build_para_valid_view(&current, header.nodes)) {
            view = current;
            header.magic = BUILD_PARA_FINAL_MAGIC;
            OG_LOG_RUN_INF("[BUILD PARA] offline capture view=%llu online=%llu", view.version, view.bitmap);
        }
    }
    for (uint32 id = 0; id < core->node_count; id++) {
        OG_RETURN_IFERR(arch_build_retain(session, id, header.build_id,
            session->kernel->backup_ctx.bak.record.ctrlinfo.dtc_rcy_point[id]));
    }
    OG_RETURN_IFERR(build_redo_send(session, &header, sizeof(header)));
    if (view.version != 0) {
        OG_RETURN_IFERR(build_redo_send(session, &view, sizeof(view)));
    }
    para_repl_layout_t *layout = malloc(sizeof(*layout));
    build_para_source_t *files = calloc(OG_MAX_LOG_FILES + OG_MAX_ARCH_NUM, sizeof(*files));
    if (layout == NULL || files == NULL) {
        free(layout);
        free(files);
        return OG_ERROR;
    }
    status_t status = OG_SUCCESS;
    for (uint32 id = 0; id < header.nodes && status == OG_SUCCESS; id++) {
        build_para_node_t manifest = {0};
        status = para_repl_load_layout(session, id, OG_FALSE, layout);
        if (status == OG_SUCCESS) {
            status = build_para_manifest(session, layout, files, &manifest, &view);
        }
        if (status == OG_SUCCESS) {
            status = build_redo_send(session, &manifest, sizeof(manifest));
        }
        for (uint32 n = 0; n < manifest.count && status == OG_SUCCESS; n++) {
            status = bak_para_check_membership(session, OG_FALSE);
            if (status == OG_SUCCESS) {
                status = build_para_send_file(session, layout, &files[n]);
            }
        }
        if (status == OG_SUCCESS) {
            status = para_repl_load_layout(session, id, OG_FALSE, layout);
            if (status == OG_SUCCESS && layout->signature != manifest.signature) {
                status = OG_ERROR;
            }
        }
        OG_LOG_RUN_INF("[BUILD PARA] source %u cut %llu files %u status %d", id,
            (unsigned long long)manifest.cut, manifest.count, status);
    }
    free(files);
    free(layout);
    if (status != OG_SUCCESS || core->dbid != header.dbid || core->node_count != header.nodes ||
        core->resetlogs.rst_id != header.history) {
        return OG_ERROR;
    }
    if (view.version != 0) {
        OG_RETURN_IFERR(bak_para_check_membership(session, OG_FALSE));
        OG_RETURN_IFERR(build_redo_send(session, &view, sizeof(view)));
    }
    OG_RETURN_IFERR(bak_para_check_membership(session, OG_FALSE));
    return build_redo_send(session, &header, sizeof(header));
}

static status_t build_para_archive_name(knl_session_t *session, uint64 build_id, uint32 source, uint32 lane,
    uint32 rst_id, uint32 asn, char *name)
{
    const char *dest = session->kernel->attr.arch_attr[0].local_path;
    if (dest[0] == '\0') {
        OG_LOG_RUN_ERR("[BUILD PARA] local archive destination is required");
        return OG_ERROR;
    }
    PRTS_RETURN_IFERR(snprintf_s(name, OG_FILE_NAME_BUFFER_SIZE, OG_FILE_NAME_BUFFER_SIZE - 1,
        "%s/build_%llu_%u_%u_%u_%u.arc", dest, (unsigned long long)build_id, source, lane, rst_id, asn));
    return OG_SUCCESS;
}

static status_t build_para_remove_archives(knl_session_t *session, uint32 source, uint64 build_id)
{
    uint32 start = arch_get_arch_start(session, source);
    uint32 end = arch_get_arch_end(session, source);
    if (start >= OG_MAX_ARCH_NUM || end >= OG_MAX_ARCH_NUM) {
        return OG_ERROR;
    }
    for (uint32 i = start; i != end; i = (i + 1) % OG_MAX_ARCH_NUM) {
        arch_ctrl_t *arch = db_get_arch_ctrl(session, i, source);
        uint32 lane;
        knl_securec_check(memcpy_sp(&lane, sizeof(lane), arch->reserve, sizeof(lane)));
        char name[OG_FILE_NAME_BUFFER_SIZE];
        OG_RETURN_IFERR(build_para_archive_name(session, build_id, source, lane, arch->rst_id, arch->asn, name));
        /* Never unlink by prefix or by a path supplied by the restored control file. */
        if (strncmp(name, arch->name, sizeof(arch->name)) != 0) {
            continue;
        }
        device_type_t type = arch_get_device_type(name);
        if (cm_remove_device(type, name) != OG_SUCCESS) {
            if (!para_arch_file_missing(type, name)) {
                OG_LOG_RUN_ERR("[BUILD PARA] failed to remove archive %s", name);
                return OG_ERROR;
            }
            cm_reset_error();
        }
    }
    return OG_SUCCESS;
}

status_t rst_reset_para_build_archives(knl_session_t *session)
{
    core_ctrl_t *core = &session->kernel->db.ctrl.core;
    if (core->build_completed || core->node_count == 0 || core->node_count > OG_MAX_INSTANCES ||
        (core->redo_build_phase != REDO_BUILD_RESTORING && core->redo_build_phase != REDO_BUILD_VERIFIED)) {
        OG_LOG_RUN_ERR("[BUILD PARA] invalid control state for archive cleanup");
        return OG_ERROR;
    }
    /* Fence even a partially persisted VERIFIED trailer. Keep the old ID until
     * every source is reset so an interrupted cleanup can repeat the same work. */
    core->redo_build_phase = REDO_BUILD_RESTORING;
    __atomic_store_n(&session->kernel->redo_source_ctx.files_ready, OG_FALSE, __ATOMIC_RELEASE);
    OG_RETURN_IFERR(db_save_core_ctrl(session));
    for (uint32 id = 0; id < core->node_count; id++) {
        if (core->redo_build_id != 0) {
            OG_RETURN_IFERR(build_para_remove_archives(session, id, core->redo_build_id));
        }
        dtc_node_ctrl_t *node = dtc_get_ctrl(session, id);
        node->archived_start = node->archived_end = 0;
        session->kernel->redo_source_ctx.consumer_sequence[id] = 0;
        OG_RETURN_IFERR(dtc_save_ctrl(session, id));
    }
    core->redo_build_id = 0;
    return db_save_core_ctrl(session);
}

static status_t build_para_reserve_archive(knl_session_t *session, uint32 source, uint32 lane,
    const char *name, const log_file_head_t *head, uint32 *slot)
{
    uint32 start = arch_get_arch_start(session, source);
    uint32 end = arch_get_arch_end(session, source);
    uint32 next = (end + 1) % OG_MAX_ARCH_NUM;
    if (next == start) {
        OG_LOG_RUN_ERR("[BUILD PARA] source %u archive catalog is full", source);
        return OG_ERROR;
    }
    arch_ctrl_t *arch = db_get_arch_ctrl(session, end, source);
    knl_securec_check(memset_sp(arch, sizeof(*arch), 0, sizeof(*arch)));
    /* A zero recid is not readable. Persist ownership before transferring
     * the body so a crash during a large archive leaves a reclaimable slot. */
    arch->dest_id = ARCH_DEFAULT_DEST;
    arch->rst_id = head->rst_id;
    arch->asn = head->asn;
    arch->block_size = head->block_size;
    arch->blocks = (int32)(head->write_pos / head->block_size);
    arch->real_size = head->write_pos;
    arch->first = head->first;
    arch->last = head->last;
    knl_securec_check(memcpy_sp(arch->reserve, sizeof(arch->reserve), &lane, sizeof(lane)));
    knl_securec_check(strcpy_sp(arch->name, sizeof(arch->name), name));
    OG_RETURN_IFERR(db_save_arch_ctrl(session, end, source, start, next));
    *slot = end;
    return OG_SUCCESS;
}

static status_t build_para_record_archive(knl_session_t *session, uint32 source, uint32 slot,
    const log_file_head_t *head)
{
    arch_ctrl_t *arch = db_get_arch_ctrl(session, slot, source);
    arch->start_lsn = head->first_lsn;
    arch->end_lsn = head->last_lsn;
    arch->recid = slot + 1;
    return db_save_arch_ctrl(session, slot, source, arch_get_arch_start(session, source),
        arch_get_arch_end(session, source));
}

static status_t build_para_restore_file(knl_session_t *session, const para_repl_layout_t *layout,
    build_para_file_t *item, uint64 build_id)
{
    build_redo_file_t *file = &item->file;
    if (file->id >= layout->file_hwm || item->lane >= layout->lane_count ||
        layout->files[file->id].lane != item->lane || item->archive > OG_TRUE) {
        return OG_ERROR;
    }
    const log_file_ctrl_t *ctrl = layout->files[file->id].ctrl;
    if (file->size != (uint64)ctrl->size || file->block_size != ctrl->block_size ||
        file->status > LOG_FILE_CURRENT ||
        (!item->archive && LOG_IS_DROPPED(file->flags) != LOG_IS_DROPPED(ctrl->flg)) ||
        (item->archive && (LOG_IS_DROPPED(file->flags) || LOG_IS_DROPPED(ctrl->flg)))) {
        return OG_ERROR;
    }
    if (LOG_IS_DROPPED(file->flags)) {
        return OG_SUCCESS;
    }
    if (file->block_size < sizeof(file->head) || file->block_size > SIZE_M(2) ||
        file->head.block_size != file->block_size || file->head.write_pos < file->block_size ||
        file->head.write_pos > file->size || file->head.write_pos % file->block_size != 0 ||
        log_head_file_id(&file->head) != file->id || file->head.cmp_algorithm != COMPRESS_NONE ||
        (file->head.dbid != 0 && file->head.dbid != session->kernel->db.ctrl.core.dbid) ||
        log_verify_head_checksum(session, &file->head, "BUILD parallel head") != OG_SUCCESS ||
        ((file->head.asn == 0 || file->head.asn == OG_INVALID_ASN) && file->head.write_pos != file->block_size) ||
        (item->archive && (file->head.asn == 0 || file->head.asn == OG_INVALID_ASN)) ||
        (file->head.asn != 0 && file->head.asn != OG_INVALID_ASN &&
         file->head.rst_id != session->kernel->db.ctrl.core.resetlogs.rst_id)) {
        return OG_ERROR;
    }
    char archive_name[OG_FILE_NAME_BUFFER_SIZE];
    const char *name = ctrl->name;
    device_type_t type = ctrl->type;
    if (item->archive) {
        OG_RETURN_IFERR(build_para_archive_name(session, build_id, layout->source, item->lane,
            file->head.rst_id, file->head.asn, archive_name));
        name = archive_name;
        type = arch_get_device_type(name);
    }
    aligned_buf_t buffer;
    OG_RETURN_IFERR(cm_aligned_malloc(file->block_size, "BUILD parallel head", &buffer));
    int32 handle = OG_INVALID_HANDLE;
    status_t status = item->archive ? cm_create_device(name, type, O_BINARY | O_RDWR | O_EXCL, &handle) :
        cm_open_device(name, type, knl_redo_io_flag(session), &handle);
    bool32 created = item->archive && status == OG_SUCCESS;
    uint32 slot = OG_INVALID_ID32;
    if (created) {
        status = build_para_reserve_archive(session, layout->source, item->lane, name, &file->head, &slot);
    }
    if (status == OG_SUCCESS) {
        status = build_para_body(session, layout, item, 0, type, handle);
    }
    if (status == OG_SUCCESS) {
        status = cm_fdatasync_device(type, handle);
    }
    if (status == OG_SUCCESS) {
        if (item->archive) {
            knl_securec_check(memset_sp(buffer.aligned_buf, file->block_size, 0, file->block_size));
        } else {
            /* Keep the logfile-control backup in the rest of block zero. */
            status = cm_read_device(type, handle, 0, buffer.aligned_buf, file->block_size);
        }
    }
    if (status == OG_SUCCESS) {
        file->head.rcy_off = 0;
        file->head.dbid = session->kernel->db.ctrl.core.dbid;
        log_calc_head_checksum(session, &file->head);
        knl_securec_check(memcpy_sp(buffer.aligned_buf, file->block_size, &file->head, sizeof(file->head)));
        status = cm_write_device(type, handle, 0, buffer.aligned_buf, file->block_size);
    }
    if (status == OG_SUCCESS) {
        status = cm_fdatasync_device(type, handle);
    }
    cm_close_device(type, &handle);
    cm_aligned_free(&buffer);
    if (status == OG_SUCCESS && item->archive) {
        status = build_para_record_archive(session, layout->source, slot, &file->head);
    }
    /* Without a durable reservation this empty file may not be reachable
     * from the catalog. All reserved files are reclaimed by trailer rollback. */
    if (status != OG_SUCCESS && created && slot == OG_INVALID_ID32 && cm_remove_device(type, name) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BUILD PARA] failed to remove unreserved archive %s", name);
    }
    return status;
}

static status_t build_para_receive_node(knl_session_t *session, uint32 source, uint64 build_id,
    para_repl_layout_t *layout, redo_mb_snapshot_t *mailbox, const build_para_view_t *view)
{
    OG_RETURN_IFERR(para_repl_load_layout(session, source, OG_FALSE, layout));
    build_para_node_t manifest;
    OG_RETURN_IFERR(build_redo_read(session, &manifest, sizeof(manifest)));
    bak_ctrlinfo_t *ctrlinfo = &session->kernel->backup_ctx.bak.record.ctrlinfo;
    bool32 final = build_para_final(view, source);
    uint64 floor = final ? ctrlinfo->dtc_lrp_point[source].lsn : dtc_bak_get_max_lrp_lsn(ctrlinfo);
    if (view->version != 0 && !final) {
        /* The standby's local instance number can name the absent primary.
         * Include every source explicitly, as the primary barrier does. */
        for (uint32 id = 0; id < session->kernel->db.ctrl.core.node_count; id++) {
            floor = MAX(floor, ctrlinfo->dtc_lrp_point[id].lsn);
        }
    }
    if (manifest.source_tag != (view->version == 0 ? 0 : source + 1) || manifest.signature != layout->signature ||
        manifest.count < layout->file_hwm || manifest.count > layout->file_hwm + OG_MAX_ARCH_NUM ||
        manifest.cut == 0 || manifest.cut == OG_INVALID_ID64 ||
        manifest.cut < floor) {
        OG_LOG_RUN_ERR("[BUILD PARA] invalid manifest source=%u view=%llu cut=%llu required=%llu",
            source, view->version, manifest.cut, floor);
        return OG_ERROR;
    }
    knl_securec_check(memset_sp(mailbox, sizeof(*mailbox), 0, sizeof(*mailbox)));
    redo_mailbox_identity(session, source, &mailbox->identity);
    mailbox->owner_epoch = 1;
    mailbox->flags = REDO_MB_INITIALIZED | REDO_MB_PARALLEL | REDO_MB_CERTIFICATE;
    mailbox->file_hwm = layout->file_hwm;
    mailbox->frontier_lsn = manifest.cut;
    mailbox->final_point.lfn = view->version;
    knl_securec_check(memcpy_sp(mailbox->last_batch_digest, sizeof(mailbox->last_batch_digest),
        &layout->signature, sizeof(layout->signature)));
    knl_securec_check(memcpy_sp(mailbox->last_batch_digest + sizeof(uint64),
        sizeof(mailbox->last_batch_digest) - sizeof(uint64), &layout->lane_count, sizeof(layout->lane_count)));
    uint32 previous[CPU_SEG_MAX_NUM] = {0};
    uint32 current[CPU_SEG_MAX_NUM];
    bool32 seen[OG_MAX_LOG_FILES] = {0};
    for (uint32 lane = 0; lane < layout->lane_count; lane++) {
        current[lane] = OG_INVALID_ID32;
    }
    dtc_node_ctrl_t *node = dtc_get_ctrl(session, source);
    for (uint32 n = 0; n < manifest.count; n++) {
        build_para_file_t item;
        OG_RETURN_IFERR(build_redo_read(session, &item, sizeof(item)));
        if (item.lane >= layout->lane_count || item.file.id >= layout->file_hwm ||
            (!item.archive && seen[item.file.id])) {
            return OG_ERROR;
        }
        OG_RETURN_IFERR(build_para_restore_file(session, layout, &item, build_id));
        build_redo_file_t *file = &item.file;
        if (final && file->head.write_pos > file->block_size && file->head.last_lsn > manifest.cut) {
            OG_LOG_RUN_ERR("[BUILD PARA] source=%u lane=%u ASN=%u exceeds terminal cut=%llu",
                source, item.lane, file->head.asn, manifest.cut);
            return OG_ERROR;
        }
        if (!item.archive) {
            seen[file->id] = OG_TRUE;
        }
        if (LOG_IS_DROPPED(file->flags)) {
            mailbox->files[file->id].flags = REDO_MB_FILE_DROPPED;
            continue;
        }
        if (file->head.asn == 0 || file->head.asn == OG_INVALID_ASN) {
            continue;
        }
        uint32 lane = item.lane;
        /* This is a checkpoint-based BUILD inventory, not an online SWITCH.
         * Parallel archive cleanup may have removed fully checkpointed ASNs
         * before BUILD began. Retained generations must be unique and ordered;
         * missing/unreadable catalog files still fail transfer on the source. */
        if (previous[lane] != 0 && file->head.asn <= previous[lane]) {
            OG_LOG_RUN_ERR("[BUILD PARA] source %u lane %u unordered/duplicate generation %u -> %u",
                source, lane, previous[lane], file->head.asn);
            return OG_ERROR;
        }
        previous[lane] = file->head.asn;
        if (item.archive) {
            continue;
        }
        uint32 begin = 1, end = (uint32)(file->head.write_pos / file->block_size);
        uint64 tags = 0;
        uint32 flags = REDO_MB_FILE_READY | REDO_MB_FILE_SEALED;
        if (file->status == LOG_FILE_CURRENT) {
            if (current[lane] != OG_INVALID_ID32) {
                return OG_ERROR;
            }
            current[lane] = file->id;
            flags &= ~REDO_MB_FILE_SEALED;
            tags = REDO_MB_PARA_CURRENT | REDO_MB_PARA_COVERED | end;
        }
        mailbox->files[file->id] = (redo_mb_file_t){file->head.rst_id, file->head.asn, flags, begin, end, tags};
    }
    for (uint32 id = 0; id < layout->file_hwm; id++) {
        if (!seen[id]) {
            return OG_ERROR;
        }
    }
    for (uint32 lane = 0; lane < layout->lane_count; lane++) {
        if (current[lane] == OG_INVALID_ID32 || mailbox->files[current[lane]].asn != previous[lane]) {
            return OG_ERROR;
        }
        node->para_log_last[lane] = layout->files[current[lane]].slot;
        uint32 first = current[lane];
        for (uint32 n = 0; n < layout->lanes[lane].file_count; n++) {
            uint32 id = layout->lanes[lane].file_ids[n];
            if ((mailbox->files[id].flags & REDO_MB_FILE_READY) && mailbox->files[id].asn < mailbox->files[first].asn) {
                first = id;
            }
        }
        node->para_log_first[lane] = layout->files[first].slot;
    }
    mailbox->current_file = current[0];
    mailbox->active_file = current[0];
    if (final) {
        /* Only release the global minimum for a fully restored source in
         * this membership. Every CURRENT above is covered to its exact end. */
        mailbox->flags |= REDO_MB_FINAL;
        OG_LOG_RUN_INF("[BUILD PARA] terminal source=%u view=%llu cut=%llu", source, view->version, manifest.cut);
    }
    node->redo_build_id = build_id;
    knl_securec_check(memset_sp(&node->redo_build_end, sizeof(node->redo_build_end), 0, sizeof(node->redo_build_end)));
    node->redo_build_end.rst_id = session->kernel->db.ctrl.core.resetlogs.rst_id;
    node->redo_build_end.lsn = manifest.cut;
    node->redo_build_end.lfn = manifest.cut;
    OG_RETURN_IFERR(dtc_save_ctrl(session, source));
    OG_RETURN_IFERR(redo_mailbox_init_build(session, mailbox));
    OG_LOG_RUN_INF("[BUILD PARA] installed source %u lanes %u cut %llu files %u", source,
        layout->lane_count, (unsigned long long)manifest.cut, manifest.count);
    return OG_SUCCESS;
}

static status_t build_para_receive(knl_session_t *session, const void *data)
{
    const build_redo_header_t *header = data;
    core_ctrl_t *core = &session->kernel->db.ctrl.core;
    if ((header->magic != BUILD_PARA_REDO_MAGIC && header->magic != BUILD_PARA_FINAL_MAGIC) ||
        header->dbid != core->dbid ||
        header->nodes != core->node_count || header->history != core->resetlogs.rst_id ||
        header->build_id == 0 || core->redo_build_phase != REDO_BUILD_RESTORING ||
        core->para_log_mode != PARA_LOG_DB_MODE_PARA || core->para_log_groups == 0 ||
        core->para_log_groups > CPU_SEG_MAX_NUM) {
        return OG_ERROR;
    }
    build_para_view_t view = {0};
    if (header->magic == BUILD_PARA_FINAL_MAGIC) {
        OG_RETURN_IFERR(build_redo_read(session, &view, sizeof(view)));
        if (!build_para_valid_view(&view, header->nodes)) {
            return OG_ERROR;
        }
    }
    /* Mailbox configuration is salted with redo_build_id. Install this
     * identity while RESTORING still fences mount and runtime publishers,
     * before initializing any source mailbox with the new baseline. */
    core->redo_build_id = header->build_id;
    if (db_save_core_ctrl(session) != OG_SUCCESS) {
        core->redo_build_id = 0;
        return OG_ERROR;
    }
    para_repl_layout_t *layout = malloc(sizeof(*layout));
    redo_mb_snapshot_t *mailbox = malloc(sizeof(*mailbox));
    if (layout == NULL || mailbox == NULL) {
        free(layout);
        free(mailbox);
        return OG_ERROR;
    }
    status_t status = OG_SUCCESS;
    for (uint32 id = 0; id < header->nodes && status == OG_SUCCESS; id++) {
        status = build_para_receive_node(session, id, header->build_id, layout, mailbox, &view);
    }
    free(mailbox);
    free(layout);
    if (status == OG_SUCCESS && view.version != 0) {
        build_para_view_t confirmed;
        OG_RETURN_IFERR(build_redo_read(session, &confirmed, sizeof(confirmed)));
        if (confirmed.version != view.version || confirmed.bitmap != view.bitmap) {
            return OG_ERROR;
        }
    }
    build_redo_header_t commit;
    if (status == OG_SUCCESS) {
        status = build_redo_read(session, &commit, sizeof(commit));
    }
    if (status != OG_SUCCESS || memcmp(header, &commit, sizeof(commit)) != 0) {
        return OG_ERROR;
    }
    core->redo_build_id = header->build_id;
    core->redo_build_phase = REDO_BUILD_VERIFIED;
    status = db_save_core_ctrl(session);
    if (status != OG_SUCCESS) {
        /* Retain ownership until RESTORING is durable on every mirror. */
        core->redo_build_phase = REDO_BUILD_RESTORING;
    }
    return status;
}

status_t rst_receive_redo_layout(knl_session_t *session)
{
    if (!build_redo_enabled(session)) {
        return OG_SUCCESS;
    }
    core_ctrl_t *core = &session->kernel->db.ctrl.core;
    build_redo_header_t header, commit;
    OG_LOG_RUN_INF("[BUILD TRACE] read layout header begin");
    if (build_redo_read(session, &header, sizeof(header)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BUILD TRACE] read layout header failed");
        return OG_ERROR;
    }
    if (para_log_dual_cluster_enabled(session)) {
        status_t status = build_para_receive(session, &header);
        if (status != OG_SUCCESS && cm_get_error_code() == 0) {
            OG_THROW_ERROR(ERR_BACKUP_RESTORE, "build", "parallel redo manifest/body verification failed");
        }
        return status;
    }
    OG_LOG_RUN_INF("[BUILD TRACE] layout header magic=%u dbid=%u nodes=%u history=%u build_id=%llu",
        header.magic, header.dbid, header.nodes, header.history, header.build_id);
    if (header.magic != BUILD_REDO_MAGIC || header.dbid != core->dbid || header.nodes != core->node_count ||
        header.history != core->resetlogs.rst_id || header.build_id == 0 || core->redo_build_phase != REDO_BUILD_RESTORING) {
        OG_LOG_RUN_ERR("[BUILD REDO] invalid manifest magic %u dbid %u nodes %u history %u phase %u",
            header.magic, header.dbid, header.nodes, header.history, core->redo_build_phase);
        return OG_ERROR;
    }
    for (uint32 id = 0; id < header.nodes; id++) {
        dtc_node_ctrl_t source;
        OG_LOG_RUN_INF("[BUILD TRACE] receive layout node %u control begin", id);
        if (build_redo_read(session, &source, sizeof(source)) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[BUILD TRACE] receive layout node %u control read failed", id);
            return OG_ERROR;
        }
        OG_LOG_RUN_INF("[BUILD TRACE] receive layout node %u hwm %u count %u first %u current %u",
            id, source.log_hwm, source.log_count, source.log_first, source.log_last);
        dtc_node_ctrl_t *node = dtc_get_ctrl(session, id);
        if (source.log_hwm != node->log_hwm || source.log_count != node->log_count ||
            source.log_hwm == 0 || source.log_hwm > OG_MAX_LOG_FILES || source.log_last >= source.log_hwm ||
            source.log_first >= source.log_hwm) {
            OG_LOG_RUN_ERR("[BUILD REDO] source %u layout hwm %u count %u first %u current %u differs from ctrl",
                id, source.log_hwm, source.log_count, source.log_first, source.log_last);
            return OG_ERROR;
        }
        log_point_t durable = {0};
        bool32 rcy_covered = OG_FALSE;
        uint64 first_lfn[OG_MAX_LOG_FILES] = {0};
        log_point_t first_online = {0};
        log_point_t rcy = session->kernel->backup_ctx.bak.record.ctrlinfo.dtc_rcy_point[id];
        log_point_t lrp = session->kernel->backup_ctx.bak.record.ctrlinfo.dtc_lrp_point[id];
        for (uint32 slot = 0; slot < source.log_hwm; slot++) {
            OG_RETURN_IFERR(build_redo_restore_file(session, id, slot, &source, &durable, &rcy_covered, &first_lfn[slot], &first_online));
        }
        uint32 archive_count = 0;
        if (build_redo_read(session, &archive_count, sizeof(archive_count)) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[BUILD TRACE] receive layout node %u archive count read failed", id);
            return OG_ERROR;
        }
        uint32 expected_archive_count = 0;
        uint32 archive_last = first_online.asn != 0 ? first_online.asn - 1 : source.lrp_point.asn;
        if (rcy.asn <= archive_last) {
            expected_archive_count = archive_last - rcy.asn + 1;
        }
        OG_LOG_RUN_INF("[BUILD TRACE] receive layout node %u archive count %u expected %u "
            "rcy_asn %u archive_last %u", id, archive_count, expected_archive_count,
            rcy.asn, archive_last);
        if (archive_count != expected_archive_count) {
            OG_LOG_RUN_ERR("[BUILD REDO] source %u archive count mismatch: received %u expected %u",
                id, archive_count, expected_archive_count);
            return OG_ERROR;
        }
        OG_RETURN_IFERR(build_redo_archives(session, id, &rcy, &first_online, &source.lrp_point, &durable,
            archive_count, !rcy_covered));
        uint64 previous_lfn = 0;
        for (uint32 step = 0; step < source.log_hwm; step++) {
            uint32 slot = (source.log_first + step) % source.log_hwm;
            OG_LOG_RUN_INF("[BUILD TRACE] receive layout node %u ring step %u slot %u "
                "first_lfn %llu last_lfn %llu previous_lfn %llu",
                id, step, slot, (unsigned long long)first_lfn[slot],
                (unsigned long long)node->redo_build_last_lfn[slot],
                (unsigned long long)previous_lfn);
            if (first_lfn[slot] != 0) {
                if (previous_lfn != 0 && first_lfn[slot] != previous_lfn + 1) {
                    OG_LOG_RUN_ERR("[BUILD REDO] source %u has a gap before slot %u: "
                        "previous_lfn %llu first_lfn %llu expected_first_lfn %llu",
                        id, slot, (unsigned long long)previous_lfn,
                        (unsigned long long)first_lfn[slot],
                        (unsigned long long)(previous_lfn + 1));
                    return OG_ERROR;
                }
                previous_lfn = node->redo_build_last_lfn[slot];
            }
            if (slot == source.log_last) {
                break;
            }
        }
        OG_LOG_RUN_INF("[BUILD TRACE] receive layout node %u continuity done, previous_lfn %llu",
            id, (uint64)previous_lfn);
        OG_LOG_RUN_INF("[BUILD TRACE] receive layout node %u points rcy [rst %u asn %u block %u "
            "lfn %llu lsn %llu] lrp [rst %u asn %u block %u lfn %llu lsn %llu] "
            "rcy_covered %u",
            id, rcy.rst_id, rcy.asn, rcy.block_id, (unsigned long long)rcy.lfn,
            (unsigned long long)rcy.lsn, lrp.rst_id, lrp.asn, lrp.block_id,
            (unsigned long long)lrp.lfn, (unsigned long long)lrp.lsn, rcy_covered);
        /*
         * Data/redo files are copied while the primary keeps writing.  A
         * fully verified online suffix may legitimately advance durable past
         * the source LRP sampled in the BUILD header.  Require the durable
         * prefix to include the sampled point, not to stop exactly at it.
         */
        if (log_cmp_point(&durable, &source.lrp_point) < 0 || durable.lfn < source.lrp_point.lfn ||
            durable.lfn < lrp.lfn) {
            OG_LOG_RUN_ERR("[BUILD REDO] source %u has no verified continuous BUILD prefix: "
                "durable [rst %u asn %u block %u lfn %llu lsn %llu] "
                "source_lrp [rst %u asn %u block %u lfn %llu lsn %llu] "
                "ctrl_lrp_lfn %llu",
                id, durable.rst_id, durable.asn, durable.block_id,
                (unsigned long long)durable.lfn, (unsigned long long)durable.lsn,
                source.lrp_point.rst_id, source.lrp_point.asn, source.lrp_point.block_id,
                (unsigned long long)source.lrp_point.lfn,
                (unsigned long long)source.lrp_point.lsn, (unsigned long long)lrp.lfn);
            return OG_ERROR;
        }
        if (log_cmp_point(&durable, &source.lrp_point) > 0 || durable.lfn > source.lrp_point.lfn) {
            OG_LOG_RUN_INF("[BUILD TRACE] receive layout node %u durable advanced beyond sampled LRP "
                "by [asn %u block %u lfn %llu lsn %llu]",
                id, durable.asn, durable.block_id, (unsigned long long)durable.lfn,
                (unsigned long long)durable.lsn);
        }
        OG_LOG_RUN_INF("[BUILD TRACE] receive layout node %u durable check done, source_lrp_lfn %llu ctrl_lrp_lfn %llu",
            id, (uint64)source.lrp_point.lfn, (uint64)lrp.lfn);
        node->log_first = source.log_first;
        node->log_last = source.log_last;
        node->redo_build_id = header.build_id;
        node->redo_build_end = durable;
        status_t save_status = dtc_save_ctrl(session, id);
        OG_LOG_RUN_INF("[BUILD TRACE] receive layout node %u save node ctrl status %d", id, save_status);
        if (save_status != OG_SUCCESS) {
            return save_status;
        }
    }
    OG_LOG_RUN_INF("[BUILD TRACE] receive layout all nodes done, read commit marker begin");
    if (build_redo_read(session, &commit, sizeof(commit)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BUILD TRACE] receive layout commit marker read failed");
        return OG_ERROR;
    }
    if (memcmp(&header, &commit, sizeof(header)) != 0) {
        OG_LOG_RUN_ERR("[BUILD TRACE] receive layout commit marker mismatch");
        return OG_ERROR;
    }
    core->redo_build_id = header.build_id;
    core->redo_build_phase = REDO_BUILD_VERIFIED;
    status_t core_status = db_save_core_ctrl(session);
    OG_LOG_RUN_INF("[BUILD TRACE] receive layout commit done, save core ctrl status %d", core_status);
    return core_status;
}
