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

#define BUILD_REDO_MAGIC 0x52444c31U
#define BUILD_REDO_ARCHIVE_ID OG_INVALID_ID32
#define BUILD_REDO_SNAPSHOT_RETRIES 8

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
    const dtc_node_ctrl_t *node, build_redo_source_file_t *source)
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
        if (!active) {
            file->head.write_pos = file->block_size;
        } else if (slot == node->log_last && LOG_POINT_FILE_EQUAL(node->lrp_point, file->head)) {
            file->head.write_pos = (uint64)node->lrp_point.block_id * file->block_size;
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
            status = build_redo_snapshot_file(session, id, slot, node, &files[slot]);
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

status_t bak_send_redo_layout(knl_session_t *session)
{
    if (!build_redo_enabled(session)) {
        return OG_SUCCESS;
    }
    /* Do not sample layout while the receiver is still creating its groups. */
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
