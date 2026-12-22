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
#include "knl_persist_module.h"
#include "knl_database.h"
#include "knl_log.h"
#include "knl_parallel_log.h"
#include "cm_log.h"
#include "cm_file.h"
#include "cm_checksum.h"
#include "cm_kmc.h"
#include "knl_context.h"
#include "knl_buffer_access.h"
#include "repl_log_send.h"
#include "knl_ctrl_restore.h"
#include "knl_redo_mailbox.h"
#include "repl_para_store.h"
#include "knl_page.h"
#include "dtc_dcs.h"
#include "dtc_remote_buffer.h"
#include "dtc_database.h"
#include "dtc_dls.h"
#include "cm_dbs_ulog.h"
#include "cm_io_record.h"
#include "dtc_dmon.h"
#include "dtc_database.h"
#include "dtc_context.h"
#include "dtc_recovery.h"
#include "dtc_remote_lock.h"
#include "dtc_gbp_server_fault.h"
#include "cm_ub_fault.h"
#include "ub_pool_lifecycle.h"
#include "dtc_shmem_scn.h"

extern bool32 g_crc_verify;

// log_buf_init: init log buffer
static inline void log_buf_init(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    log_context_t *ogx = &kernel->redo_ctx;
    log_dual_buffer_t *section = NULL;
    uint32 sid_array_size = OG_MAX_SESSIONS * sizeof(uint16);

    ogx->buf_count = kernel->attr.log_buf_count;
    ogx->buf_size = (uint32)kernel->attr.log_buf_size;
   /*
    * ogx->buf_size / 2 is the size of the async buffer,which is half of the public buffer
    * We must reserve head and tail space for each batch
    */
    uint32 buffer_size = (ogx->buf_size / 2 - sizeof(log_batch_t) - sizeof(log_batch_tail_t) - sid_array_size) /
                   ogx->buf_count - sizeof(log_part_t);
    buffer_size = (buffer_size / 8) * 8;  // ALIGN8

    for (uint32 i = 0; i < ogx->buf_count; i++) {
        section = &ogx->bufs[i];
        section->members[0].size = buffer_size;
        section->members[0].addr = kernel->attr.log_buf + (i * OG_LOG_AREA_COUNT) * buffer_size;
        section->members[1].size = buffer_size;
        section->members[1].addr = kernel->attr.log_buf + (uint64)(i * OG_LOG_AREA_COUNT + 1) * buffer_size;
    }

    ogx->wid = 0;
    ogx->fid = 1;
    ogx->flushed_lfn = 0;
    ogx->logwr_head_buf = kernel->attr.lgwr_head_buf;
    ogx->logwr_buf = kernel->attr.lgwr_buf;
    ogx->logwr_buf_size = (uint32)kernel->attr.lgwr_buf_size;
    ogx->logwr_cipher_buf = kernel->attr.lgwr_cipher_buf;
    ogx->logwr_cipher_buf_size = (uint32)kernel->attr.lgwr_cipher_buf_size;
    ogx->logwr_buf_pos = 0;
    ogx->log_encrypt = OG_FALSE;
}

static inline bool32 log_file_not_used(log_context_t *ogx, uint32 file)
{
    if (ogx->active_file <= ogx->curr_file) {
        return (bool32)(file < ogx->active_file || file > ogx->curr_file);
    } else {
        return (bool32)(file < ogx->active_file && file > ogx->curr_file);
    }
}

static inline bool32 para_log_file_not_used(const para_log_context_t *para_ogx, uint32 file)
{
    if (para_ogx->active_file <= para_ogx->curr_file) {
        return (bool32)(file < para_ogx->active_file || file > para_ogx->curr_file);
    }

    return (bool32)(file < para_ogx->active_file && file > para_ogx->curr_file);
}

static void log_file_reset_unused_head(log_file_t *file, database_t *db)
{
    file->head.rst_id = db->ctrl.core.resetlogs.rst_id;
    file->head.write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    file->head.block_size = file->ctrl->block_size;
    file->head.asn = OG_INVALID_ASN;
    file->head.first = OG_INVALID_ID64;
    file->head.last = OG_INVALID_ID64;
    file->head.cmp_algorithm = COMPRESS_NONE;
    file->head.rcy_off = 0;
}

inline uint64 log_file_freesize(log_file_t *file)
{
    return (uint64)file->ctrl->size - file->head.write_pos;
}

status_t log_verify_head_checksum(knl_session_t *session, log_file_head_t *head, char *name)
{
    uint32 cks_level = session->kernel->attr.db_block_checksum;
    uint32 org_cks = head->checksum;

    if (DB_IS_CHECKSUM_OFF(session) || org_cks == OG_INVALID_CHECKSUM) {
        return OG_SUCCESS;
    }

    head->checksum = OG_INVALID_CHECKSUM;
    uint32 new_cks = cm_get_checksum(head, sizeof(log_file_head_t));
    head->checksum = org_cks;
    if (org_cks != new_cks) {
        OG_LOG_RUN_ERR("[LOG] invalid log file head checksum.file %s, rst_id %u, asn %u, "
                       "org_cks %u, new_cks %u, checksum level %s",
                       name, head->rst_id, head->asn, org_cks, new_cks, knl_checksum_level(cks_level));
        OG_THROW_ERROR(ERR_CHECKSUM_FAILED, name);
        if (DB_IS_MAXFIX(session)) {
            OG_LOG_RUN_WAR("[LOG] log file damaged, recovery will skip log batch and continue");
            return OG_SUCCESS;
        }
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

void log_calc_head_checksum(knl_session_t *session, log_file_head_t *head)
{
    head->checksum = OG_INVALID_CHECKSUM;

    if (DB_IS_CHECKSUM_OFF(session)) {
        return;
    }
    head->checksum = cm_get_checksum(head, sizeof(log_file_head_t));
}

status_t log_init_file_head(knl_session_t *session, log_file_t *file)
{
    knl_instance_t *kernel = session->kernel;
    aligned_buf_t log_buf;

    if (cm_aligned_malloc((int64)kernel->attr.lgwr_buf_size, "log buffer", &log_buf) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[PITR] failed to alloc log buffer with size %u", (uint32)kernel->attr.lgwr_buf_size);
        return OG_ERROR;
    }

    if (cm_read_device(file->ctrl->type, file->handle, 0, log_buf.aligned_buf,
                       CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[LOG] failed to read %s ", file->ctrl->name);
        cm_close_device(file->ctrl->type, &file->handle);
        cm_aligned_free(&log_buf);
        return OG_ERROR;
    }

    if (db_dual_cluster_standby(session) && DB_IS_CLUSTER(session) && !cm_dbs_is_enable_dbs()) {
        bool32 exists = OG_FALSE;
        if (redo_mailbox_adjust_head(session, file->ctrl->node_id, file->ctrl->file_id,
            (log_file_head_t *)log_buf.aligned_buf, &exists) != OG_SUCCESS) {
            cm_aligned_free(&log_buf);
            return OG_ERROR;
        }
    }
    if (log_verify_head_checksum(session, (log_file_head_t *)log_buf.aligned_buf, file->ctrl->name) != OG_SUCCESS) {
        cm_close_device(file->ctrl->type, &file->handle);
        cm_aligned_free(&log_buf);
        return OG_ERROR;
    }

    uint32 log_head_size = sizeof(log_file_head_t);
    errno_t ret = memcpy_sp(&file->head, log_head_size, log_buf.aligned_buf, log_head_size);
    knl_securec_check(ret);
    cm_aligned_free(&log_buf);

    return OG_SUCCESS;
}

static status_t log_file_init(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    log_context_t *ogx = &kernel->redo_ctx;
    database_t *db = &session->kernel->db;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);
    log_file_t *file = NULL;
    char *head_buf = ogx->logwr_buf;

    if (head_buf == NULL) {
        head_buf = kernel->attr.lgwr_head_buf;
    }

    if (para_log_check_db_mode(session) != OG_SUCCESS) {
        return OG_ERROR;
    }

    ogx->logfile_hwm = logfile_set->logfile_hwm;
    ogx->files = logfile_set->items;
    ogx->free_size = 0;

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        uint32 group_count = SYS_NUMA_GROUP_COUNT;
        for (uint32 g = 0; g < group_count; g++) {
            para_log_context_t *para_ogx = kernel->para_log_ctx[g];
            if (para_ogx == NULL) {
                continue;
            }

            para_ogx->log_file_idx = 0;
            cm_atomic_set(&para_ogx->free_size, 0);
        }

        if (para_log_check_unsupported(session) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    if (cm_dbs_is_enable_dbs() == OG_TRUE) {
        file = &ogx->files[0];
        file->head.rst_id = db->ctrl.core.resetlogs.rst_id;
        file->head.write_pos = 0;
        file->head.rcy_off = 0;
        ogx->free_size += log_file_freesize(file);
        return OG_SUCCESS;
    }

    redo_mb_snapshot_t published;
    bool32 has_published_snapshot = OG_FALSE;
    bool32 has_parallel_snapshot = OG_FALSE;
    if (db_dual_cluster_standby(session) && DB_IS_CLUSTER(session)) {
        status_t loaded = redo_mailbox_load(session, kernel->id, &published, &has_published_snapshot);
        if (loaded != OG_SUCCESS && loaded != OG_TIMEDOUT) {
            return OG_ERROR;
        }
        if (has_published_snapshot && (published.flags & REDO_MB_PARALLEL)) {
            if (!para_log_dual_cluster_enabled(session)) {
                OG_LOG_RUN_ERR("[LOG] parallel redo mailbox cannot be used for serial startup");
                return OG_ERROR;
            }
            has_parallel_snapshot = OG_TRUE;
            has_published_snapshot = OG_FALSE; /* Parallel startup reconciles raw heads, not a scalar current_head. */
        }
        if (has_published_snapshot) {
            if (published.file_hwm != ogx->logfile_hwm) {
                return OG_ERROR;
            }
            ogx->active_file = published.active_file;
            ogx->curr_file = published.current_file;
        }
    }
    for (uint32 i = 0; i < ogx->logfile_hwm; i++) {
        para_log_context_t *para_ogx = NULL;

        file = &ogx->files[i];
        if (ENABLE_PARA_LOG_FLUSH(session)) {
            uint32 group_id;

            if (file->ctrl == NULL) {
                OG_LOG_RUN_ERR("[LOG] logfile %u has null ctrl during para log init", i);
                return OG_ERROR;
            }

            group_id = file->ctrl->group_id;
            if (group_id >= SYS_NUMA_GROUP_COUNT) {
                OG_LOG_RUN_ERR("[LOG] invalid para log group_id %u for file %s", group_id, file->ctrl->name);
                return OG_ERROR;
            }

            para_ogx = kernel->para_log_ctx[group_id];
            if (para_ogx == NULL) {
                OG_LOG_RUN_ERR("[LOG] para log context is not initialized for group %u, file %s",
                               group_id, file->ctrl->name);
                return OG_ERROR;
            }

            if (para_ogx->log_file_idx >= CPU_SEG_MAX_NUM) {
                OG_LOG_RUN_ERR("[LOG] too many log files for para log group %u", group_id);
                return OG_ERROR;
            }

            para_ogx->files[para_ogx->log_file_idx] = file;
            para_ogx->log_file_idx++;
        }

        if (LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }

        if (has_published_snapshot &&
            (i == published.current_file || !(published.files[i].flags & REDO_MB_FILE_READY))) {
            if (i == published.current_file) {
                file->head = *(log_file_head_t *)published.current_head;
            } else {
                file->head.rst_id = published.files[i].rst_id;
                file->head.asn = published.files[i].asn;
                file->head.block_size = file->ctrl->block_size;
                file->head.write_pos = (uint64)published.files[i].committed_end * file->ctrl->block_size;
            }
            ogx->free_size += log_file_freesize(file);
            continue;
        }

        if (head_buf == NULL) {
            OG_LOG_RUN_ERR("[LOG] log head buffer is not initialized, file %s", file->ctrl->name);
            cm_close_device(file->ctrl->type, &file->handle);
            return OG_ERROR;
        }

        if (cm_read_device(file->ctrl->type, file->handle, 0, head_buf,
                           CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size)) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[LOG] failed to read %s ", file->ctrl->name);
            cm_close_device(file->ctrl->type, &file->handle);
            return OG_ERROR;
        }

        status_t checked = log_verify_head_checksum(session, (log_file_head_t *)head_buf, file->ctrl->name);
        if (has_parallel_snapshot && (checked != OG_SUCCESS ||
            ((log_file_head_t *)head_buf)->block_size != file->ctrl->block_size ||
            ((log_file_head_t *)head_buf)->write_pos < CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size) ||
            ((log_file_head_t *)head_buf)->write_pos > (uint64)file->ctrl->size ||
            ((log_file_head_t *)head_buf)->write_pos % file->ctrl->block_size != 0 ||
            (published.files[i].asn != 0 && published.files[i].asn != OG_INVALID_ASN &&
             (((log_file_head_t *)head_buf)->asn != published.files[i].asn ||
              ((log_file_head_t *)head_buf)->rst_id != published.files[i].rst_id)))) {
            checked = para_repl_restore_head(session, kernel->id, i, &published, file->handle,
                (log_file_head_t *)head_buf);
        }
        if (checked != OG_SUCCESS) {
            cm_close_device(file->ctrl->type, &file->handle);
            return OG_ERROR;
        }

        if (!ENABLE_PARA_LOG_FLUSH(session) && log_file_not_used(ogx, i)) {
            log_file_reset_unused_head(file, db);
            ogx->free_size += log_file_freesize(&logfile_set->items[i]);
            continue;
        }

        uint32 log_head_size = sizeof(log_file_head_t);
        errno_t ret = memcpy_sp(&file->head, log_head_size, head_buf, log_head_size);
        knl_securec_check(ret);
        if (ENABLE_PARA_LOG_FLUSH(session)) {
            uint32 slot;

            if (para_ogx == NULL || para_ogx->log_file_idx == 0) {
                OG_LOG_RUN_ERR("[LOG] para log context is not initialized for group %u",
                               file->ctrl->group_id);
                return OG_ERROR;
            }

            slot = para_ogx->log_file_idx - 1;

            /*
             * Spare files of this writer: only wipe heads that are already unused (INVALID_ASN).
             * A file outside the active window may still hold a valid ASN; resetting it would
             * make recovery skip the file and create a false commit_lsn hole.
             * Do not accumulate free_size here: INACTIVE write_pos often stays at EOF,
             * and curr may be changed by para_log_fix_curr_by_asn. free_size is rebuilt
             * only in para_log_file_load / switch / apply_reset.
             */
            if (para_log_file_not_used(para_ogx, slot) && file->head.asn == OG_INVALID_ASN) {
                log_file_reset_unused_head(file, db);
            }
        }
    }

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        if (para_log_file_load(session) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

status_t log_init(knl_session_t *session)
{
    errno_t ret = memset_sp(&session->kernel->redo_ctx, sizeof(log_context_t), 0, sizeof(log_context_t));
    knl_securec_check(ret);
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        OG_LOG_RUN_INF("[PARA LOG] log_init enable_para_log_flush=1 wal_groups=%u numa=%u",
                       SYS_NUMA_GROUP_COUNT, SYS_NUMA_NODE_COUNT);
        if (para_log_init(session) != OG_SUCCESS) {
            return OG_ERROR;
        }

        if (para_log_check_unsupported(session) != OG_SUCCESS) {
            return OG_ERROR;
        }

        /*
         * para_log_init does not fill redo_ctx.logwr_buf. Mount/open still reads file heads
         * through redo_ctx; leave those pointing at the SGA lgwr buffers.
         */
        session->kernel->redo_ctx.logwr_head_buf = session->kernel->attr.lgwr_head_buf;
        session->kernel->redo_ctx.logwr_buf = session->kernel->attr.lgwr_buf;
        session->kernel->redo_ctx.logwr_buf_size = (uint32)session->kernel->attr.lgwr_buf_size;
    } else {
        log_buf_init(session);
    }

    raft_async_log_buf_init(session);
    return OG_SUCCESS;
}

status_t log_load(knl_session_t *session)
{
    log_context_t *ogx = &session->kernel->redo_ctx;

    ogx->active_file = dtc_my_ctrl(session)->log_first;
    ogx->curr_file = dtc_my_ctrl(session)->log_last;
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        uint32 group_count = SYS_NUMA_GROUP_COUNT;
        for (uint32 i = 0; i < group_count; i++) {
            if (session->kernel->para_log_ctx[i] == NULL) {
                OG_LOG_RUN_ERR("[LOG] para log context is not initialized for group %u", i);
                return OG_ERROR;
            }

            session->kernel->para_log_ctx[i]->active_file = dtc_my_ctrl(session)->para_log_first[i];
            session->kernel->para_log_ctx[i]->curr_file = dtc_my_ctrl(session)->para_log_last[i];
        }
    }

    OG_RETURN_IFERR(log_file_init(session));
    return dtc_rcy_init_standby_logfiles(session);
}

void log_close(knl_session_t *session)
{
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        para_log_close(session);
    } else {
        cm_close_thread(&session->kernel->redo_ctx.thread);
    }
}

/* Set only by the redo-build threads. Other flushes while the database is still
 * CREATING, including system-table redo, keep the original abort. */
static __thread bool32 g_log_flush_return_error = OG_FALSE;

void log_set_flush_head_return_error(bool32 enable)
{
    g_log_flush_return_error = enable;
}

static bool32 log_file_latch_held_by(log_file_t *file, uint32 sid)
{
    bool32 owned = OG_FALSE;

    cm_spin_lock(&file->latch.lock, NULL);
    if (file->latch.stat == LATCH_STATUS_X && file->latch.sid == (uint16)sid) {
        owned = OG_TRUE;
    }
    cm_spin_unlock(&file->latch.lock);
    return owned;
}

static void log_release_flush_latch(log_file_t *file, bool32 release_latch)
{
    if (release_latch) {
        cm_unlatch(&file->latch, NULL);
    }
}

/*
 * Recycle sets the live head asn to 0 and does not write the file. Checksum the
 * live head and copy it only after that store, and the disk head is asn 0 with
 * the previous checksum. log_load then fails. Copy under the recycle latch and
 * keep that latch until the copy is written. Releasing it before the write lets
 * a later flush land first and this older copy overwrite it. Callers that
 * already hold the latch must not take it again; release_latch is false then.
 */
bool32 log_seal_head_for_flush(knl_session_t *session, log_file_t *file, log_file_head_t *snap,
    bool32 skip_invalid_asn, bool32 *release_latch)
{
    bool32 owned;

    *release_latch = OG_FALSE;
    owned = log_file_latch_held_by(file, session->id);
    if (!owned) {
        cm_latch_x(&file->latch, session->id, NULL);
    }
    if (skip_invalid_asn && file->head.asn == OG_INVALID_ASN) {
        if (!owned) {
            cm_unlatch(&file->latch, NULL);
        }
        return OG_FALSE;
    }
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        para_log_stamp_wpos_bound(session, file);
    }
    if (file->ctrl != NULL) {
        log_head_set_file_id(&file->head, file->ctrl->file_id);
    }
    log_calc_head_checksum(session, &file->head);
    *snap = file->head;
    *release_latch = (bool32)(!owned);
    return OG_TRUE;
}

status_t log_flush_head(knl_session_t *session, log_file_t *file)
{
    return log_flush_head_ex(session, file, OG_FALSE);
}

status_t log_flush_head_ex(knl_session_t *session, log_file_t *file, bool32 skip_invalid_asn)
{
    log_file_head_t snap;
    bool32 release_latch = OG_FALSE;
    char *log_head_buf = session->kernel->attr.lgwr_head_buf;

    if (ENABLE_PARA_LOG_FLUSH(session) && file->ctrl != NULL) {
        uint32 gid = file->ctrl->group_id;
        para_log_context_t *para_ogx = NULL;

        if (gid < SYS_NUMA_GROUP_COUNT) {
            para_ogx = session->kernel->para_log_ctx[gid];
        }

        if (para_ogx != NULL && para_ogx->logwr_head_buf != NULL) {
            log_head_buf = para_ogx->logwr_head_buf;
        }
    } else if (session->kernel->redo_ctx.logwr_head_buf != NULL) {
        log_head_buf = session->kernel->redo_ctx.logwr_head_buf;
    }

    if (log_head_buf == NULL) {
        OG_LOG_RUN_ERR("[LOG] log head buffer is not initialized, file %s",
                       (file->ctrl != NULL) ? file->ctrl->name : "unknown");
        if (g_log_flush_return_error) {
            return OG_ERROR;
        }
        CM_ABORT(0, "[LOG] ABORT INFO: log head buffer is null when flush redo head.");
        return OG_ERROR;
    }

    if (file->ctrl->type == DEV_TYPE_ULOG) {
        OG_LOG_RUN_INF("NO need flush head for ulog %s.", file->ctrl->name);
        return OG_SUCCESS;
    }
    if (DB_IS_RAFT_ENABLED(session->kernel)) {
        if (ENABLE_PARA_LOG_FLUSH(session)) {
            para_log_stamp_wpos_bound(session, file);
        }
        /* File identity is persistent metadata, independent of transport mode. */
        log_head_set_file_id(&file->head, file->ctrl->file_id);
        log_calc_head_checksum(session, &file->head);
        raft_log_flush_async_head(&session->kernel->raft_ctx, file);
        return OG_SUCCESS;
    }
    if (!log_seal_head_for_flush(session, file, &snap, skip_invalid_asn, &release_latch)) {
        return OG_SUCCESS;
    }

    /* since rebuild ctrlfiles was supported, the log file ctrl info was backup in the first block of log file. in
     * order not to overwrite it, we need to read it before write in flush log file head */
    int32 size = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    /*
     * Read-modify-write keeps the bytes after the file head in the first block
     * (e.g. a backup of the log ctrl).  If the read fails, write only the head
     * itself so that a transient standby read failure does not stop the receiver.
     */
    int32 head_size = size;
    if (cm_read_device(file->ctrl->type, file->handle, 0, log_head_buf, size) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[LOG] failed to read %s", file->ctrl->name);
        if (g_log_flush_return_error) {
            log_release_flush_latch(file, release_latch);
            return OG_ERROR;
        }
        if (!db_dual_cluster_enabled(session) || !DB_IS_CLUSTER(session) || DB_IS_PRIMARY(&session->kernel->db) ||
            cm_dbs_is_enable_dbs() || ENABLE_PARA_LOG_FLUSH(session)) {
            log_release_flush_latch(file, release_latch);
            CM_ABORT(0, "[LOG] ABORT INFO: read redo head:%s failed.", file->ctrl->name);
            return OG_ERROR;
        }
        OG_LOG_RUN_WAR("[LOG] failed to read %s head, write head only", file->ctrl->name);
        head_size = (int32)sizeof(log_file_head_t);
    }
    /* A failed read may leave arbitrary bytes in the buffer. Both paths must
     * overwrite the head; a successful read additionally preserves the tail.
     * snap is sealed; file->head may already have been recycled. */
    *(log_file_head_t *)log_head_buf = snap;

    if (cm_write_device(file->ctrl->type, file->handle, 0, log_head_buf, head_size) != OG_SUCCESS) {
        OG_LOG_ALARM(WARN_FLUSHREDO, "'file-name':'%s'}", file->ctrl->name);
        if (g_log_flush_return_error) {
            log_release_flush_latch(file, release_latch);
            return OG_ERROR;
        }
        log_release_flush_latch(file, release_latch);
        CM_ABORT(0, "[LOG] ABORT INFO: flush redo file:%s, offset:%u, size:%lu failed.", file->ctrl->name, 0,
                 (unsigned long)head_size);
    }

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        para_log_note_head_flushed(session, file);
        if (para_log_fredosync(file->ctrl->type, file->handle) != OG_SUCCESS) {
            OG_LOG_ALARM(WARN_FLUSHREDO, "'file-name':'%s'}", file->ctrl->name);
            if (g_log_flush_return_error) {
                log_release_flush_latch(file, release_latch);
                return OG_ERROR;
            }
            log_release_flush_latch(file, release_latch);
            CM_ABORT(0, "[LOG] ABORT INFO: fdatasync redo file head %s failed.", file->ctrl->name);
        }
    }

    OG_LOG_DEBUG_INF("Flush log[%u] head with asn %u status %d", file->ctrl->file_id, snap.asn,
                     file->ctrl->status);
    log_release_flush_latch(file, release_latch);
    return OG_SUCCESS;
}

status_t log_switch_file(knl_session_t *session)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    uint32 next;
    log_file_t *curr_file = NULL;

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "switch logfile with parallel log flush");
        OG_LOG_RUN_ERR("[LOG] serial log_switch_file is not supported with parallel log flush");
        return OG_ERROR;
    }

    reset_log_t resetlog = session->kernel->db.ctrl.core.resetlogs;

    if (cm_dbs_is_enable_dbs() == OG_TRUE) {
        curr_file = &ogx->files[ogx->curr_file];
        curr_file->head.write_pos = 0;
        curr_file->head.rcy_off = 0;
        OG_LOG_RUN_INF("Succeed to switch logfile active %u current %u.", ogx->active_file, ogx->curr_file);
        return OG_SUCCESS;
    }

    log_get_next_file(session, &next, OG_TRUE);
    knl_panic_log((next != ogx->active_file), "failed to switch log file, current file is %d, "
                  "active file is %d, log free size is %llu", ogx->curr_file, ogx->active_file,
                  ogx->free_size);

    curr_file = &ogx->files[ogx->curr_file];
    curr_file->ctrl->status = LOG_FILE_ACTIVE;
    uint32 asn = curr_file->head.asn;
    uint32 rst_id = (curr_file->head.asn == resetlog.last_asn) ? (resetlog.rst_id) : curr_file->head.rst_id;
    ogx->free_size -= log_file_freesize(curr_file);
    ogx->curr_file = next;

    log_file_t *next_file = &ogx->files[next];
    next_file->arch_pos = 0;
    next_file->head.write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), next_file->ctrl->block_size);
    next_file->head.block_size = next_file->ctrl->block_size;
    next_file->head.rst_id = rst_id;
    next_file->head.asn = asn + 1;
    next_file->head.first = OG_INVALID_ID64;
    next_file->head.cmp_algorithm = COMPRESS_NONE;
    next_file->head.rcy_off = 0;
    next_file->ctrl->status = LOG_FILE_CURRENT;
    next_file->ctrl->archived = OG_FALSE;
    log_flush_head(session, next_file);

    dtc_my_ctrl(session)->log_last = ogx->curr_file;
    if (db_save_log_ctrl(session, ogx->curr_file, session->kernel->id) != OG_SUCCESS) {
        CM_ABORT(0, "[LOG] ABORT INFO: save control space file failed when switch log file");
    }
    if (ctrl_backup_log_ctrl(session, curr_file->ctrl->file_id, session->kernel->id) != OG_SUCCESS) {
        CM_ABORT(0, "[LOG] ABORT INFO: backup log control info failed when switch log file");
    }
    ogx->stat.switch_count++;

    OG_LOG_RUN_INF("succeed to switch logfile active %u current %u", ogx->active_file, ogx->curr_file);

    return OG_SUCCESS;
}

void log_flush_init(knl_session_t *session, uint32 batch_size_input)
{
    uint32 batch_size = batch_size_input;
    log_context_t *ogx = &session->kernel->redo_ctx;
    log_file_t *file = &ogx->files[ogx->curr_file];

    if (file->ctrl->type == DEV_TYPE_ULOG) {
        batch_size = cm_align_device_size(file->ctrl->type, batch_size);
    }

    if (log_file_freesize(file) < batch_size) {
        log_flush_head(session, file);
        (void)log_switch_file(session);
        ogx->stat.space_requests++;
    }

    file = &ogx->files[ogx->curr_file];
    knl_panic_log(log_file_freesize(file) >= batch_size, "the log_file_freesize is smaller than batch_size, "
                  "panic info: freesize %llu batch_size %u", log_file_freesize(file), batch_size);
}

inline void log_calc_batch_checksum(knl_session_t *session, log_batch_t *batch)
{
    batch->checksum = OG_INVALID_CHECKSUM;
    if (DB_IS_CHECKSUM_OFF(session)) {
        return;
    }

    uint32 cks = cm_get_checksum(batch, batch->size);
    batch->checksum = REDUCE_CKS2UINT16(cks);
}

status_t log_flush_to_disk(knl_session_t *session, log_context_t *ogx, log_batch_t *batch)
{
    log_file_t *file = &ogx->files[ogx->curr_file];
    uint64 free_size = 0;
    batch->space_size = CM_CALC_ALIGN(batch->size, file->ctrl->block_size);
    log_calc_batch_checksum(session, batch);
    uint32 space_size = batch->space_size;
    status_t ret = OG_SUCCESS;
    if (file->ctrl->type == DEV_TYPE_ULOG) {
        ret = cm_dbs_ulog_write(file->handle, batch->head.point.lsn, batch, batch->space_size, &free_size);
    } else {
        if (db_dual_cluster_enabled(session)) {
            uint64 head_size = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
            if (file->head.write_pos < head_size || file->head.write_pos % file->ctrl->block_size != 0) {
                OG_LOG_RUN_ERR("[LOG] invalid redo write position %llu, head size %llu, file %s",
                               file->head.write_pos, head_size, file->ctrl->name);
                OG_THROW_ERROR(ERR_INVALID_OPERATION, "redo write position overlaps file head or is unaligned");
                return OG_ERROR;
            }
        }
        ret = cm_write_device(file->ctrl->type, file->handle, file->head.write_pos, batch, space_size);
    }
    if (ret != OG_SUCCESS) {
        int32 err_code = 0;
        const char *err_msg = NULL;
        cm_get_error(&err_code, &err_msg, NULL);
        OG_LOG_ALARM(WARN_FLUSHREDO, "'file-name':'%s'}", file->ctrl->name);
        OG_LOG_RUN_ERR("[LOG] failed to write %s, handle %d, write_pos %llu, batch size %u, error %d: %s",
                       file->ctrl->name, file->handle, file->head.write_pos, space_size, err_code,
                       (err_msg == NULL) ? "unknown error" : err_msg);
        return OG_ERROR;
    }

    file->head.write_pos += space_size;
    /**
     * The log_flush_init has previously checked the available capacity of the current file,
     * but the batch_size used is the estimated capacity. If there are fragments at the bottom
     * layer of DBStor, the actual space usage exceeds the estimated capacity. As a result,
     * write_pos exceeds the total size. In this case, use log_switch_file to rectify the fault.
     * */
    if (file->ctrl->type == DEV_TYPE_ULOG && file->head.write_pos > file->ctrl->size) {
        (void)log_switch_file(session);
        ogx->stat.space_requests++;
    }
    if (file->ctrl->type == DEV_TYPE_ULOG) {
        ogx->free_size = free_size;
    } else {
        ogx->free_size -= space_size;
    }
    
    file->head.last = batch->scn;
    if (file->head.first == OG_INVALID_ID64) {
        file->head.first = batch->scn;
        log_flush_head(session, file);
    }

    return OG_SUCCESS;
}

/*
 * Slot clear publishes the redo just copied into the public buffer.
 * Acquire loads of buf->value pair with it: value 0 means those bytes are visible.
 */
static inline void log_release_buf_slot(log_buffer_t *buf, uint8 slot)
{
    cm_atomic_store_release_u8(&buf->slots[slot], 0);
}

static inline uint64 log_acquire_buf_value(log_buffer_t *buf)
{
    return cm_atomic_barrier_read(&buf->value);
}

static inline void log_assemble_buffer(log_context_t *ogx, log_buffer_t *buf, uint64 *max_lsn)
{
    log_part_t part;

    part.size = buf->write_pos;
    *(log_part_t *)(ogx->logwr_buf + ogx->logwr_buf_pos) = part;
    ogx->logwr_buf_pos += sizeof(log_part_t);

    errno_t ret = memcpy_sp(ogx->logwr_buf + ogx->logwr_buf_pos, ogx->logwr_buf_size - ogx->logwr_buf_pos,
        buf->addr, buf->write_pos);
    knl_securec_check(ret);
    ogx->logwr_buf_pos += buf->write_pos;
    if (buf->log_encrypt) {
        ogx->log_encrypt = OG_TRUE;
    }
    buf->write_pos = 0;
    buf->log_encrypt = OG_FALSE;
    if (buf->lsn > *max_lsn) {
        *max_lsn = buf->lsn;
        buf->lsn = 0;
    }
}

inline void log_stat_prepare(log_context_t *ogx)
{
    (void)cm_gettimeofday(&ogx->stat.flush_begin);
}

static inline void log_stat(log_context_t *ogx, uint32 size)
{
    struct timeval flush_end;

    (void)cm_gettimeofday(&flush_end);
    int64 usecs = (flush_end.tv_sec - ogx->stat.flush_begin.tv_sec) * MICROSECS_PER_SECOND;
    usecs += flush_end.tv_usec - ogx->stat.flush_begin.tv_usec;
    ogx->stat.flush_elapsed += (uint64)usecs;
    ogx->stat.flush_bytes += size;
    ogx->stat.flush_times++;

    if (size <= SIZE_K(128)) {  // binary testing
        if (size <= SIZE_K(16)) {
            if (size <= SIZE_K(8)) {
                if (size <= SIZE_K(4)) {
                    ogx->stat.times_4k++;
                } else {
                    ogx->stat.times_8k++;
                }
            } else {
                ogx->stat.times_16k++;
            }
        } else {
            if (size <= SIZE_K(64)) {
                if (size <= SIZE_K(32)) {
                    ogx->stat.times_32k++;
                } else {
                    ogx->stat.times_64k++;
                }
            } else {
                ogx->stat.times_128k++;
            }
        }
    } else if (size <= SIZE_K(512)) {
        if (size <= SIZE_K(256)) {
            ogx->stat.times_256k++;
        } else {
            ogx->stat.times_512k++;
        }
    } else if (size <= SIZE_K(1024)) {
        ogx->stat.times_1m++;
    } else {
        ogx->stat.times_inf++;
    }
}

bool32 log_try_lock_logfile(knl_session_t *session)
{
    return cm_spin_try_lock(&session->kernel->redo_ctx.flush_lock);
}

inline void log_lock_logfile(knl_session_t *session)
{
    cm_spin_lock(&session->kernel->redo_ctx.flush_lock, &session->stat->spin_stat.stat_log_flush);
}

inline void log_unlock_logfile(knl_session_t *session)
{
    cm_spin_unlock(&session->kernel->redo_ctx.flush_lock);
}

status_t log_decrypt(knl_session_t *session, log_batch_t *batch, char *plain_buf, uint32 plain_length)
{
    uint32 plain_len = plain_length;
    char *tmp_buf = NULL;
    knl_panic_log(batch->encrypted, "the batch is not encrypted.");
    cipher_ctrl_t cipher_ctrl = *(cipher_ctrl_t *)((char *)batch + sizeof(log_batch_t));
    log_batch_tail_t tail = *(log_batch_tail_t *)((char *)batch + batch->size - sizeof(log_batch_tail_t));

    char *cipher_buf = (char *)batch + cipher_ctrl.offset;
    uint32 cipher_len = batch->size - sizeof(log_batch_t) - sizeof(cipher_ctrl_t) - sizeof(log_batch_tail_t);

    if (cipher_len - cipher_ctrl.cipher_expanded_size > plain_len) {
        tmp_buf = (char *)malloc(cipher_len - cipher_ctrl.cipher_expanded_size);
        if (tmp_buf == NULL) {
            OG_LOG_RUN_ERR("[LOG] failed to malloc length: %d", (cipher_len - cipher_ctrl.cipher_expanded_size));
            return OG_ERROR;
        }
        plain_buf = tmp_buf;
        plain_len = cipher_len - cipher_ctrl.cipher_expanded_size;
    }
    uint32 org_plain_len = plain_len;
    status_t status = cm_decrypt_impl(cipher_buf, cipher_len, plain_buf, &plain_len);
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("batch decrypt failed");
        if (tmp_buf != NULL) {
            free(tmp_buf);
        }
        return OG_ERROR;
    }

#ifdef LOG_DIAG
    uint32 cks = cm_get_checksum(plain_buf, plain_len);
    knl_panic_log(cipher_ctrl.plain_cks == REDUCE_CKS2UINT16(cks),
                  "the plain_cks is abnormal, panic info: plain_cks %u", cipher_ctrl.plain_cks);
#endif

    knl_panic_log(cipher_len - cipher_ctrl.cipher_expanded_size == plain_len, "the cipher_len is abnormal, "
                  "panic info: cipher_len %u cipher_expanded_size %u plain_len %u", cipher_len,
                  cipher_ctrl.cipher_expanded_size, plain_len);
    char *org_plain_buf = (char *)batch + sizeof(log_batch_t);
    errno_t ret = memcpy_sp(org_plain_buf, org_plain_len, plain_buf, plain_len);
    knl_securec_check(ret);

    log_batch_tail_t *org_tail = (log_batch_tail_t *)((char *)batch + sizeof(log_batch_t) + plain_len);
    *org_tail = tail;
    batch->size = sizeof(log_batch_t) + plain_len + sizeof(log_batch_tail_t);

    if (tmp_buf != NULL) {
        free(tmp_buf);
    }
    return OG_SUCCESS;
}

static void log_encrypt(knl_session_t *session, log_context_t *ogx)
{
    log_batch_t *batch = (log_batch_t *)ogx->logwr_buf;

    knl_panic_log(!batch->encrypted, "the batch is encrypted.");
    char *cipher_buf = ogx->logwr_cipher_buf;
    uint32 cipher_len = ogx->logwr_cipher_buf_size;
    char *plain_buf = (char *)batch + sizeof(log_batch_t);
    uint32 plain_len = ogx->logwr_buf_pos - sizeof(log_batch_t);

#ifdef LOG_DIAG
    uint32 cks = cm_get_checksum(plain_buf, plain_len);
#endif

    status_t status = cm_encrypt_impl(plain_buf, plain_len, cipher_buf, &cipher_len);
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("batch encrypt failed");
        return;
    }

    knl_panic_log(sizeof(log_batch_t) + sizeof(cipher_ctrl_t) + cipher_len + sizeof(log_batch_tail_t) <=
                  ogx->logwr_buf_size, "the plain_len is abnormal, panic info: plain_len %u logwr_buf_size %u",
                  cipher_len, ogx->logwr_buf_size);
    cipher_ctrl_t *cipher_ctrl = (cipher_ctrl_t *)((char *)batch + sizeof(log_batch_t));
    cipher_ctrl->cipher_expanded_size = cipher_len - plain_len;
    cipher_ctrl->encrypt_version = 0;
    cipher_ctrl->offset = sizeof(log_batch_t) + sizeof(cipher_ctrl_t);
    cipher_ctrl->plain_cks = 0;
    cipher_ctrl->reserved = 0;

#ifdef LOG_DIAG
    cipher_ctrl->plain_cks = REDUCE_CKS2UINT16(cks);
#endif

    errno_t ret = memcpy_sp((char *)batch + cipher_ctrl->offset, ogx->logwr_buf_size - cipher_ctrl->offset,
        cipher_buf, cipher_len);
    knl_securec_check(ret);
    batch->encrypted = OG_TRUE;
    knl_panic_log(sizeof(log_batch_t) + plain_len == ogx->logwr_buf_pos,
        "the plain_len is abnormal, panic info: plain_len %u logwr_buf_pos %u", plain_len, ogx->logwr_buf_pos);
    ogx->logwr_buf_pos = sizeof(log_batch_t) + sizeof(cipher_ctrl_t) + cipher_len;
}

static log_batch_t *log_assemble_batch(knl_session_t *session, log_context_t *ogx)
{
    log_batch_t *batch = (log_batch_t *)ogx->logwr_buf;
    uint32 part_count = 0;
    uint32 spin_times = 0;
    bool8 handled[OG_MAX_LOG_BUFFERS] = { OG_FALSE };
    uint64 max_lsn = 0;

    uint32 fid = ogx->fid;
    batch->encrypted = OG_FALSE;
    ogx->log_encrypt = OG_FALSE;
    ogx->logwr_buf_pos = sizeof(log_batch_t);
    for (;;) {
        uint32 skip_count = 0;
        for (uint32 i = 0; i < ogx->buf_count; i++) {
            log_buffer_t *buf = &ogx->bufs[i].members[fid];

            if (handled[i]) {
                continue;
            }

            if (log_acquire_buf_value(buf) != 0) {
                skip_count++;
                continue;
            }

            cm_spin_lock(&buf->lock, &session->stat->spin_stat.stat_redo_buf);
            if (log_acquire_buf_value(buf) != 0) {
                cm_spin_unlock(&buf->lock);
                skip_count++;
                continue;
            }
            cm_spin_unlock(&buf->lock);

            if (buf->write_pos > 0) {
                log_assemble_buffer(ogx, buf, &max_lsn);
                spin_times = 0;
                part_count++;
            }

            handled[i] = OG_TRUE;
        }

        if (skip_count == 0) {
            break;
        }

        SPIN_STAT_INC(&session->stat->spin_stat.stat_redo_buf, spins);
        spin_times++;
        if (spin_times == OG_SPIN_COUNT) {
            cm_spin_sleep_and_stat(&session->stat->spin_stat.stat_redo_buf);
            spin_times = 0;
        }
    }

    batch->batch_session_cnt = ogx->batch_session_cnt;
    if (ogx->batch_session_cnt > 0) {
        uint32 sid_array_size = ogx->batch_session_cnt * sizeof(uint32);
        errno_t ret = memcpy_sp(ogx->logwr_buf + ogx->logwr_buf_pos, ogx->logwr_buf_size - ogx->logwr_buf_pos,
            (char *)ogx->batch_sids, sid_array_size);
        knl_securec_check(ret);

        ogx->logwr_buf_pos += sid_array_size;
        ogx->batch_session_cnt = 0;
    }

    if (ogx->log_encrypt) {
        log_encrypt(session, ogx);
    }
    batch->size = ogx->logwr_buf_pos + sizeof(log_batch_tail_t);
    batch->part_count = part_count;
    batch->scn = db_next_scn(session);
    batch->lsn = max_lsn;

    return batch;
}

bool32 log_need_flush(knl_session_t *session)
{
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        return para_log_need_flush(session);
    }

    log_context_t *ogx = &session->kernel->redo_ctx;
    uint32 wid = ogx->wid;
    for (uint32 i = 0; i < ogx->buf_count; i++) {
        log_buffer_t *buf = &ogx->bufs[i].members[wid];

        if (log_acquire_buf_value(buf) != 0) {
            return OG_TRUE;
        }

        if (buf->write_pos != 0) {
            return OG_TRUE;
        }
    }

    return OG_FALSE;
}

static void log_switch_buffer(knl_session_t *session, log_context_t *ogx)
{
    uint32 wid = ogx->wid;
    bool32 dbs_enabled = cm_dbs_is_enable_dbs();
    if (dbs_enabled) {
        for (uint32 i = 0; i < ogx->buf_count; i++) {
            log_buffer_t *buf = &ogx->bufs[i].members[wid];
            cm_spin_lock(&buf->lock, &session->stat->spin_stat.stat_redo_buf);
        }
    }

    ogx->wid = !ogx->wid;
    ogx->fid = !ogx->fid;

    if (dbs_enabled) {
        for (uint32 i = 0; i < ogx->buf_count; i++) {
            log_buffer_t *buf = &ogx->bufs[i].members[wid];
            cm_spin_unlock(&buf->lock);
        }
    }
}

status_t log_flush(knl_session_t *session, log_point_t *point, knl_scn_t *scn, uint64 *lsn, uint64* queue_max_lfn)
{
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        return para_log_self_flush(session, point, scn, lsn);
    }

    log_context_t *ogx = &session->kernel->redo_ctx;
    raft_context_t *raft_ctx = &session->kernel->raft_ctx;
    log_batch_t *new_batch = NULL;

    if (queue_max_lfn != NULL) {
        uint64 q_max_lfn = *queue_max_lfn;
        for (;;) {
            if (cm_atomic_barrier_read(&ogx->flushed_lfn) >= q_max_lfn) {
                return OG_SUCCESS;
            }
            if (cm_spin_timed_lock(&ogx->flush_lock, 1)) {
                break;
            }
        }

        if (cm_atomic_barrier_read(&ogx->flushed_lfn) >= q_max_lfn) {
            cm_spin_unlock(&ogx->flush_lock);
            return OG_SUCCESS;
        }
    } else {
        cm_spin_lock(&ogx->flush_lock, &session->stat->spin_stat.stat_log_flush);
    }

    if (DB_NOT_READY(session) || DB_IS_READONLY(session)) {
        if (point != NULL && log_cmp_point(point, &ogx->curr_point) < 0) {
            *point = ogx->curr_point;
        }

        if (scn != NULL) {
            *scn = DB_CURR_SCN(session);
        }
        if (lsn != NULL) {
            *lsn = ogx->flushed_lsn;
        }
        cm_spin_unlock(&ogx->flush_lock);
        return OG_SUCCESS;
    }

    if (!log_need_flush(session)) {
        if (point != NULL && log_cmp_point(point, &ogx->curr_point) < 0) {
            *point = ogx->curr_point;
        }

        if (scn != NULL) {
            *scn = DB_CURR_SCN(session);
        }
        if (lsn != NULL) {
            *lsn = ogx->flushed_lsn;
        }
        cm_spin_unlock(&ogx->flush_lock);
        return OG_SUCCESS;
    }

    /* set next write buffer expected lfn */
    ogx->buf_lfn[ogx->fid] = ogx->lfn + OG_LOG_AREA_COUNT;

    /* switch write buffer */
    log_switch_buffer(session, ogx);

    log_batch_t *batch = log_assemble_batch(session, ogx);

    log_stat_prepare(ogx);

    if (!DB_IS_RAFT_ENABLED(session->kernel)) {
        log_flush_init(session, batch->size);
    } else {
        log_flush_init_for_raft(session, batch->size);
    }

    log_file_t *file = &ogx->files[ogx->curr_file];

    if (db_dual_cluster_enabled(session) && file->ctrl->type != DEV_TYPE_ULOG &&
        (file->head.write_pos < CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size) ||
         file->head.write_pos % file->ctrl->block_size != 0)) {
        CM_ABORT_REASONABLE(0, "[LOG] ABORT INFO: invalid redo write position %llu for file %s",
                            file->head.write_pos, file->ctrl->name);
        cm_spin_unlock(&ogx->flush_lock);
        return OG_ERROR;
    }

    batch->head.magic_num = LOG_MAGIC_NUMBER;
    /* Only dual-cluster drain readers require atomic publication outside flush_lock. */
    if (db_dual_cluster_enabled(session)) {
        batch->head.point.lfn = (uint64)cm_atomic_inc((atomic_t *)&ogx->lfn);
    } else {
        batch->head.point.lfn = DB_INC_LFN(ogx->lfn);
    }
    batch->head.point.block_id = (uint32)(file->head.write_pos / file->ctrl->block_size);
    batch->head.point.asn = file->head.asn;
    batch->head.point.rst_id = file->head.rst_id;
    if (cm_dbs_is_enable_dbs() || db_dual_cluster_enabled(session)) {
        batch->head.point.lsn = batch->lsn;
    }
    log_batch_tail_t *tail = (log_batch_tail_t *)(ogx->logwr_buf + ogx->logwr_buf_pos);
    tail->magic_num = batch->head.magic_num;
    tail->point = batch->head.point;

    if (!DB_IS_RAFT_ENABLED(session->kernel)) {
        // do not reset raft_index in cluster mode
        if (!DB_IS_CLUSTER(session)) {
            batch->raft_index = RAFT_DEFAULT_INDEX;
        }

        if (log_flush_to_disk(session, ogx, batch) != OG_SUCCESS) {
            CM_ABORT_REASONABLE(0,
                "[LOG] ABORT INFO: flush redo filed, Flush batch %llu lsn %llu scn %llu head magic %llx point "
                "[%u-%u/%u/%llu] size %u space size %u for instance %u, freesize of ulog is %llu",
                (uint64)batch->head.point.lfn, batch->lsn, batch->scn, batch->head.magic_num, batch->head.point.rst_id,
                batch->head.point.asn, batch->head.point.block_id, (uint64)batch->head.point.lfn, batch->size,
                batch->space_size, session->kernel->id, ogx->free_size);
            cm_spin_unlock(&ogx->flush_lock);
            return OG_ERROR;
        }

        session->kernel->lfn = batch->head.point.lfn;
        if (session->kernel->lsnd_ctx.standby_num > 0) {
            lsnd_flush_log(session, ogx, file, batch);
        }
    } else {
        batch->raft_index = OG_INVALID_ID64;

        /* set batch->space_size inside raft_write_to_async_buffer */
        knl_panic_log(raft_ctx->status >= RAFT_STATUS_INITED, "the raft_ctx's status is abnormal.");
        if (raft_write_to_async_buffer_num(session, batch, &new_batch) != OG_SUCCESS) {
            cm_spin_unlock(&ogx->flush_lock);
            return OG_ERROR;
        }

        file->head.write_pos += batch->space_size;
        ogx->free_size -= batch->space_size;
        file->head.last = batch->scn;
        if (file->head.first == OG_INVALID_ID64) {
            file->head.first = batch->scn;
            log_flush_head(session, file);
        }

        raft_ctx->sent_lfn = batch->head.point.lfn;

        knl_panic_log(new_batch != NULL, "the new_batch is NULL.");
        if (raft_flush_log(session, new_batch) != OG_SUCCESS) {
            cm_spin_unlock(&ogx->flush_lock);
            return OG_ERROR;
        }
    }

    if (db_dual_cluster_enabled(session)) {
        cm_atomic_set((atomic_t *)&ogx->flushed_lfn, (int64)batch->head.point.lfn);
    } else {
        ogx->flushed_lfn = batch->head.point.lfn;
    }
    ogx->curr_point = batch->head.point;
    ogx->curr_point.block_id += (uint32)(batch->space_size / file->ctrl->block_size);
    if (cm_dbs_is_enable_dbs() || db_dual_cluster_enabled(session)) {
        ogx->curr_point.lsn = batch->lsn;
    }
    ogx->curr_replay_point = ogx->curr_point;
    ckpt_set_trunc_point_with_rbp_lsn(session, &ogx->curr_point, batch->lsn);
    rbp_queue_set_trunc_point(session, &ogx->curr_point);
    if (point != NULL && log_cmp_point(point, &ogx->curr_point) < 0) {
        *point = ogx->curr_point;
    }

    if (scn != NULL) {
        *scn = batch->scn;
    }
    if (lsn != NULL) {
        *lsn = batch->lsn;
    }

    knl_panic(ogx->flushed_lsn < batch->lsn || !cm_dbs_is_enable_dbs());
    if (db_dual_cluster_enabled(session)) {
        cm_atomic_set((atomic_t *)&ogx->flushed_lsn, (int64)batch->lsn);
    } else {
        ogx->flushed_lsn = batch->lsn;
    }
    ogx->curr_scn = batch->scn;
    log_stat(ogx, batch->space_size);

    /*
     * Serial flush (!ENABLE_PARA_LOG_FLUSH): publish node_flush_lsn for peer HOT wait.
     * Parallel path publishes in para_log_note_flushed_curr when ENABLE_PARA_LOG_FLUSH is on.
     * Not maintained in no-CMS mode.
     */
    if (session->kernel->attr.enable_gbp && !DB_CLUSTER_NO_CMS && DB_IS_CLUSTER(session)) {
        remote_sga_t *rsga = &DRC_RES_CTX->remote_sga;
        drc_set_node_flush_lsn(rsga, ogx->flushed_lsn);
    }

    cm_spin_unlock(&ogx->flush_lock);
    OG_LOG_DEBUG_INF("[DTC RCY] Flush batch %llu lsn %llu scn %llu head magic %llx point [%u-%u/%u/%llu] size %u space size %u for instance %u",
                     (uint64)batch->head.point.lfn, batch->lsn, batch->scn, batch->head.magic_num,
                     batch->head.point.rst_id, batch->head.point.asn, batch->head.point.block_id,
                     (uint64)batch->head.point.lfn, batch->size, batch->space_size, session->kernel->id);
    return OG_SUCCESS;
}

status_t log_flush_for_page(knl_session_t *session, buf_ctrl_t *ctrl)
{
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        return para_log_flush_page_redo(session, ctrl);
    }
    /* Serial redo is one prefix: flushed_lfn >= lastest_lfn means this page's redo is durable. */
    if (OGRAC_NEED_FLUSH_LOG(session, ctrl)) {
        return log_flush(session, NULL, NULL, NULL, NULL);
    }
    return OG_SUCCESS;
}

void log_proc(thread_t *thread)
{
    knl_session_t *session = (knl_session_t *)thread->argument;
    log_context_t *ogx = &session->kernel->redo_ctx;
    time_t flush_time = cm_current_time();
    uint32 flush_needed = OG_FALSE;

    cm_set_thread_name("lgwr");
    OG_LOG_RUN_INF("lgwr thread started");
    KNL_SESSION_SET_CURR_THREADID(session, cm_get_current_thread_id());
    knl_attach_cpu_core();
    while (!thread->closed) {
        if (DB_NOT_READY(session)) {
            cm_sleep(200);
            continue;
        }

        if (DB_IS_READONLY(session)) {
            cm_sleep(200);
            continue;
        }

        uint32 wid = ogx->wid;

        for (uint32 i = 0; i < ogx->buf_count; i++) {
            if (ogx->bufs[i].members[wid].write_pos >= LOG_FLUSH_THRESHOLD) {
                flush_needed = OG_TRUE;
                break;
            }
        }

        if ((cm_current_time() - flush_time) < LOG_FLUSH_INTERVAL && !flush_needed) {
            cm_sleep(5);
            continue;
        }

        if (log_flush(session, NULL, NULL, NULL, NULL) != OG_SUCCESS) {
            KNL_SESSION_CLEAR_THREADID(session);
            CM_ABORT(0, "[LOG] ABORT INFO: redo log task flush redo file failed.");
        }

        flush_needed = OG_FALSE;
        flush_time = cm_current_time();
    }

    OG_LOG_RUN_INF("lgwr thread closed");
    KNL_SESSION_CLEAR_THREADID(session);
}

// important: this function ensures clean read-only after set SCN
static void log_reset_readonly(knl_session_t *session, buf_ctrl_t *ctrl)
{
#if !defined(__arm__) && !defined(__aarch64__)
    if (SECUREC_UNLIKELY(ctrl == NULL)) {
        return;
    }
#endif

    ctrl->is_readonly = 0;
}

static inline void log_calc_checksum(knl_session_t *session, page_head_t *page, uint32 checksum_level)
{
    if (checksum_level == (uint32)CKS_FULL) {
        page_calc_checksum(page, DEFAULT_PAGE_SIZE(session));
        return;
    }
    if (g_crc_verify == OG_TRUE && checksum_level == (uint32)CKS_TYPICAL) {
        datafile_t *df = DATAFILE_GET(session, AS_PAGID(page->id).file);
        space_t *space = SPACE_GET(session, df->space_id);
        if (IS_SYSTEM_SPACE(space) || IS_SYSAUX_SPACE(space)) {
            page_calc_checksum(page, DEFAULT_PAGE_SIZE(session));
        }
    }
}

static status_t log_gbp_lock_before_store(knl_session_t *session, buf_ctrl_t *ctrl)
{
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    uint64 lock_ptr;
    uint32 home;
    bool32 guarded;
    status_t ret;

    if (shmem_page_meta == NULL) {
        return OG_SUCCESS;
    }
    if (SECUREC_LIKELY(!session->kernel->attr.enable_gbp_rc)) {
        /* Switch-off path: the master lock acquisition, no guards. */
        ret = drc_gbp_distribute_lock_for_store(session, shmem_page_meta->lock_ptr, ctrl->page_id);
        if (ret != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[GBP-BUF][%u-%u] failed to lock shmem page before store",
                ctrl->page_id.file, ctrl->page_id.page);
        }
        return ret;
    }
    home = dtc_gbp_sf_addr_home(shmem_page_meta);
    if (home < DTC_UB_POOL_NODES && dtc_gbp_sf_is_down(home)) {
        return DTC_GBP_HOME_DOWN;
    }
    guarded = (bool32)(dtc_gbp_sf_enabled() && home < DTC_UB_POOL_NODES && home != (uint32)DCS_SELF_INSTID(session));
    if (guarded && !cm_ub_guard_available()) {
        return DTC_GBP_GUARD_UNAVAILABLE;
    }
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                return DTC_GBP_GUARD_UNAVAILABLE;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(home, "GBP store lock meta SIGBUS");
                return DTC_GBP_STORE_ABANDONED;
            }
        }
        lock_ptr = shmem_page_meta->lock_ptr;
    }
    if (lock_ptr == 0) {
        OG_LOG_RUN_ERR("[GBP-BUF][%u-%u] null shmem page lock before store",
            ctrl->page_id.file, ctrl->page_id.page);
        return OG_ERROR;
    }
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO((const void *)(uintptr_t)lock_ptr),
                CM_UB_OBJ_HI((const void *)(uintptr_t)lock_ptr, UB_RW_LOCK_SIZE));
            if (guard == NULL) {
                return DTC_GBP_GUARD_UNAVAILABLE;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(home, "GBP store lock SIGBUS");
                return DTC_GBP_STORE_ABANDONED;
            }
        }
        ret = drc_gbp_distribute_lock_for_store(session, lock_ptr, ctrl->page_id);
    }
    if (ret != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[GBP-BUF][%u-%u] failed to lock shmem page before store",
            ctrl->page_id.file, ctrl->page_id.page);
        return ret;
    }
    return OG_SUCCESS;
}

static status_t log_gbp_unlock_after_store(knl_session_t *session, buf_ctrl_t *ctrl)
{
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    uint64 lock_ptr;
    uint32 home;
    bool32 guarded;

    if (shmem_page_meta == NULL) {
        return OG_SUCCESS;
    }

    if (SECUREC_LIKELY(!session->kernel->attr.enable_gbp_rc)) {
        /* Switch-off order: unlock first, then clear the fence; failures only logged. */
        if (drc_gbp_distribute_unlock(session, shmem_page_meta->lock_ptr, ctrl->page_id, LATCH_MODE_X) !=
            OG_SUCCESS) {
            OG_LOG_RUN_ERR("[GBP-BUF][%u-%u] failed to unlock shmem page after store, gbp_lock %d, "
                           "gbp_store_pending %d, page_lsn %llu",
                ctrl->page_id.file, ctrl->page_id.page, ctrl->gbp_lock_mode, (int32)ctrl->gbp_store_pending,
                (uint64)ctrl->page->lsn);
        }
        if (ctrl->gbp_store_pending) {
            drc_gbp_end_page_store(session, shmem_page_meta->lock_ptr);
            ctrl->gbp_store_pending = 0;
        }
        return OG_SUCCESS;
    }

    home = dtc_gbp_sf_addr_home(shmem_page_meta);
    if (home < DTC_UB_POOL_NODES && dtc_gbp_sf_is_down(home)) {
        return DTC_GBP_HOME_DOWN;
    }
    guarded = (bool32)(dtc_gbp_sf_enabled() && home < DTC_UB_POOL_NODES && home != (uint32)DCS_SELF_INSTID(session));
    if (guarded && !cm_ub_guard_available()) {
        return DTC_GBP_GUARD_UNAVAILABLE;
    }
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                return DTC_GBP_GUARD_UNAVAILABLE;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(home, "GBP unlock meta SIGBUS");
                return DTC_GBP_STORE_ABANDONED;
            }
        }
        lock_ptr = shmem_page_meta->lock_ptr;
    }
    if (lock_ptr == 0) {
        return OG_ERROR;
    }
    /*
     * Clear the store fence while X is still held.  If X is released first,
     * a peer can observe (x_held=false, readonly=true), acquire S and copy a
     * page whose bulk stores are not remotely visible yet, then read
     * readonly=false after we clear it and treat the torn page as fatal.
     * Keeping the transition (x=1,ro=1) -> (x=1,ro=0) -> (x=0,ro=0) leaves
     * no window in which a reader can enter during the fence.
     */
    if (ctrl->gbp_store_pending) {
        if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) &&
            SECUREC_UNLIKELY(ctrl->gbp_store_owner_sid != (uint16)session->id)) {
            /*
             * Another session owns the pending publish.  Its store fence must
             * have blocked ours; if we still got here, do not touch its state.
             */
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[GBP-STORE-FENCE-FOREIGN] %u-%u owner=%u self=%u flush_lsn=%llu",
                ctrl->page_id.file, ctrl->page_id.page, (uint32)ctrl->gbp_store_owner_sid,
                (uint32)session->id, (uint64)ctrl->page->lsn);
        } else {
            {
                cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
                if (guarded) {
                    guard = cm_ub_guard_enter(CM_UB_OBJ_LO((const void *)(uintptr_t)lock_ptr),
                        CM_UB_OBJ_HI((const void *)(uintptr_t)lock_ptr, UB_RW_LOCK_SIZE));
                    if (guard == NULL) {
                        return DTC_GBP_GUARD_UNAVAILABLE;
                    }
                    if (sigsetjmp(guard->jb, 1) != 0) {
                        cm_ub_guard_leave();
                        guard = NULL;
                        dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                        dtc_gbp_sf_mark_down(home, "GBP store fence SIGBUS");
                        return DTC_GBP_STORE_ABANDONED;
                    }
                }
                drc_gbp_end_page_store(session, lock_ptr);
            }
            ctrl->gbp_store_pending = 0;
            if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc)) {
                ctrl->gbp_dml_base_lsn = 0;
                ctrl->gbp_store_owner_sid = 0;
            }
        }
    }
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO((const void *)(uintptr_t)lock_ptr),
                CM_UB_OBJ_HI((const void *)(uintptr_t)lock_ptr, UB_RW_LOCK_SIZE));
            if (guard == NULL) {
                return DTC_GBP_GUARD_UNAVAILABLE;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(home, "GBP unlock SIGBUS");
                return DTC_GBP_STORE_ABANDONED;
            }
        }
        if (drc_gbp_distribute_unlock(session, lock_ptr, ctrl->page_id, LATCH_MODE_X) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[GBP-BUF][%u-%u] failed to unlock shmem page after store, gbp_lock %d, "
                           "gbp_store_pending %d, page_lsn %llu",
                ctrl->page_id.file, ctrl->page_id.page, ctrl->gbp_lock_mode, (int32)ctrl->gbp_store_pending,
                (uint64)ctrl->page->lsn);
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

/*
 * A store into a peer pool whose server is gone cannot be completed.  The
 * local page stays dirty (and is checkpointed from the local image); the
 * binding is detached so the next reader does not retry a dead slot.  Never
 * abort the instance for a shared-memory fault that the page layer can absorb.
 */
static void log_gbp_store_abandon(knl_session_t *session, buf_ctrl_t *ctrl, uint32 home, status_t status,
    const char *where)
{
    (void)status;

    if (home < DTC_UB_POOL_NODES && ctrl->shmem_page_meta != NULL &&
        dtc_ub_address_node(ctrl->shmem_page_meta) == home) {
        (void)dtc_gbp_sf_detach_ctrl(session, ctrl, home, where);
    }
}

/*
 * Switch-on owner publication.  Outlined so log_set_page_lsn_one carries no
 * sigsetjmp or guard scopes on its switch-off path.
 */
static __attribute__((noinline)) void log_gbp_sf_publish_owner(knl_session_t *session, buf_ctrl_t *ctrl)
{
    remote_page_info_t *meta = ctrl->shmem_page_meta;
    uint32 home = dtc_gbp_sf_addr_home(meta);
    bool32 guarded = (bool32)(home < DTC_UB_POOL_NODES && home != (uint32)session->kernel->id);

    if (home < DTC_UB_POOL_NODES && dtc_gbp_sf_is_down(home)) {
        log_gbp_store_abandon(session, ctrl, home, DTC_GBP_HOME_DOWN, "store precheck");
        return;
    }
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        bool32 faulted = OG_FALSE;
        bool32 guard_missing = OG_FALSE;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(meta), CM_UB_OBJ_HI(meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                guard_missing = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                faulted = OG_TRUE;
            }
        }
        if (!faulted && !guard_missing) {
            meta->xlog_owner_node = session->kernel->id;
            remote_page_info_set_timeline_id(meta,
                session->kernel->db.ctrl.core.instance_timeline_id[session->kernel->id]);
        } else if (faulted) {
            dtc_gbp_sf_mark_down(home, "GBP store meta owner SIGBUS");
            log_gbp_store_abandon(session, ctrl, home, DTC_GBP_STORE_ABANDONED, "store meta owner guard");
        } else {
            log_gbp_store_abandon(session, ctrl, home, DTC_GBP_GUARD_UNAVAILABLE, "store meta owner guard depth");
        }
    }
}

/*
 * Switch-on GBP store at commit.  Outlined for the same reason as above.
 */
static __attribute__((noinline)) void log_gbp_sf_store_page(knl_session_t *session, buf_ctrl_t *ctrl, uint64 lsn)
{
    uint32 home;
    status_t store_status = OG_SUCCESS;

    if (SECUREC_UNLIKELY(ctrl->gbp_store_pending &&
        ctrl->gbp_store_owner_sid != (uint16)session->id)) {
        /*
         * Another session's pending store publishes the shared page body,
         * which already contains this session's changes.  Publishing it
         * again here would clear that owner's fence/base and could push a
         * staler lineage over the slot.  Leave the publication to the owner.
         */
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[GBP-STORE-FENCE-FOREIGN] %u-%u skip publish owner=%u self=%u page_lsn=%llu",
            ctrl->page_id.file, ctrl->page_id.page, (uint32)ctrl->gbp_store_owner_sid,
            (uint32)session->id, (uint64)ctrl->page->lsn);
        return;
    }
    home = dtc_gbp_sf_addr_home(ctrl->shmem_page_meta);
    if (home < DTC_UB_POOL_NODES && dtc_gbp_sf_is_down(home)) {
        log_gbp_store_abandon(session, ctrl, home, DTC_GBP_HOME_DOWN, "store begin");
        return;
    }
    {
        /* Hold the actual pool through lock, copy, unlock and fence removal.
         * A peer pool closing must not reject a store into the surviving pool. */
        ub_access_scope_t store_scope __attribute__((cleanup(dtc_ub_scope_leave))) =
            dtc_ub_scope_address(ctrl->shmem_page_meta);
        if (!store_scope.entered) {
            log_gbp_store_abandon(session, ctrl, home, DTC_GBP_HOME_DOWN, "no admitted UB scope");
            return;
        }
        store_status = log_gbp_lock_before_store(session, ctrl);
        if (store_status == OG_SUCCESS) {
            store_status = dtc_buf_try_store_to_gbp(session, ctrl, lsn);
        }
        if (store_status == OG_SUCCESS) {
            store_status = log_gbp_unlock_after_store(session, ctrl);
        }
        if (store_status == DTC_GBP_STORE_ABANDONED || store_status == DTC_GBP_HOME_DOWN ||
            store_status == DTC_GBP_GUARD_UNAVAILABLE) {
            if (home >= DTC_UB_POOL_NODES && ctrl->shmem_page_meta != NULL) {
                home = dtc_gbp_sf_addr_home(ctrl->shmem_page_meta);
            }
            log_gbp_store_abandon(session, ctrl, home, store_status, "store path");
        } else if (store_status != OG_SUCCESS) {
            CM_ABORT(0, "[GBP-BUF] ABORT INFO: failed to store shmem page %u-%u status=%d",
                ctrl->page_id.file, ctrl->page_id.page, store_status);
        }
    }
}

/*
 * Raise one page's lsn (and finish the bookkeeping that goes with it).  This is the body of
 * log_set_page_lsn(), split out so the page parallel replay path can stamp a single page
 * with the lsn of the group that actually changed it instead of stamping every page of the
 * session with one lsn.
 */
void log_set_page_lsn_one(knl_session_t *session, buf_ctrl_t *ctrl, uint64 lsn, uint64 lfn)
{
    if (ctrl == NULL) {
        OG_LOG_RUN_ERR("[LOG][SET_PAGE_LSN] null ctrl: sid=%u spid=%u inst=%u lsn=%llu lfn=%llu",
                       session->id, session->spid, session->kernel->id, lsn, lfn);
        knl_panic(ctrl != NULL);
        return;
    }
    if (!DB_CLUSTER_NO_CMS) {
        /* GBP pages may keep lock_mode NULL while dirty; skip owner check when mapped to GBP.
         * A page detached from a dead peer pool during a server fault has no
         * shared owner to consult: the local image is the only authority. */
        bool32 ub_page = session->kernel->attr.enable_gbp && ctrl->shmem_page_meta != NULL;
        bool32 sf_local = OG_FALSE;
        if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc)) {
            sf_local = dtc_gbp_sf_local_authority(ctrl);
        }
        bool32 is_owner = !DB_IS_CLUSTER(session) || DCS_BUF_CTRL_IS_OWNER(session, ctrl) || ub_page || sf_local;
        if (!is_owner) {
            OG_LOG_RUN_ERR("[LOG][SET_PAGE_LSN] owner mismatch: sid=%u spid=%u inst=%u ctrl=%p page=%p "
                           "ctrl_page=%u-%u lock=%u edp=%u dirty=%u remote_dirty=%u readonly=%u "
                           "lsn=%llu page_lsn=%llu",
                           session->id, session->spid, session->kernel->id, (void *)ctrl, (void *)ctrl->page,
                           ctrl->page_id.file, ctrl->page_id.page, ctrl->lock_mode, ctrl->is_edp, ctrl->is_dirty,
                           ctrl->is_remote_dirty, ctrl->is_readonly, lsn,
                           ctrl->page == NULL ? 0 : ctrl->page->lsn);
        }
        knl_panic(is_owner);
    }
    ctrl->lastest_lfn = lfn;

    /* diagnostic: trace where a replayed page gets its lsn raised (see rcy_pp_event_t) */
    if (db_dual_cluster_enabled(session)) {
        rcy_pp_note_lsn_stamp(session, (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page, lsn,
                              (uint32)ctrl->page->pcn);
    }
    DB_SET_LSN(ctrl->page->lsn, lsn);
    if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) && !OGRAC_SESSION_IN_RECOVERY(session)) {
        (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
        ctrl->gbp_version_owner = session->kernel->id;
        ctrl->gbp_version_timeline = session->kernel->db.ctrl.core.instance_timeline_id[session->kernel->id];
        ctrl->gbp_version_lsn = lsn;
        ctrl->gbp_version_valid = OG_TRUE;
        (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
    }
    if (session->kernel->attr.enable_gbp && ctrl->shmem_page_meta != NULL &&
        SECUREC_LIKELY(!session->kernel->attr.enable_gbp_rc)) {
        /* Switch-off path: publish the owner directly, as the master did. */
        ctrl->shmem_page_meta->xlog_owner_node = session->kernel->id;
        remote_page_info_set_timeline_id(ctrl->shmem_page_meta,
            session->kernel->db.ctrl.core.instance_timeline_id[session->kernel->id]);
    } else if (ctrl->shmem_page_meta != NULL) {
        log_gbp_sf_publish_owner(session, ctrl);
    }
    /* Shared writer/timeline metadata is also published by the store while GBP X is held. */
    log_calc_checksum(session, ctrl->page, g_cks_level);

#ifdef __PROTECT_BUF__
    if (!IS_BLOCK_RECOVER(session)) {
        BUF_PROTECT_PAGE(ctrl->page);
    }
#endif

#if defined(__arm__) || defined(__aarch64__)
    CM_MFENCE;
#endif
    if (!DB_CLUSTER_NO_CMS) {
        if (session->kernel->attr.enable_gbp && ctrl->shmem_page_meta != NULL) {
            /* A GBP page is stored under its distributed lock below. */
        } else {
            knl_panic(!DB_IS_CLUSTER(session) || DCS_BUF_CTRL_IS_OWNER(session, ctrl) ||
                dtc_gbp_sf_local_authority(ctrl));
        }
    }

    /* Re-acquire GBP X at commit, store this page's stamped LSN, then unlock before cleaning read-only. */
    if (session->kernel->attr.enable_gbp && ctrl->shmem_page_meta != NULL &&
        SECUREC_LIKELY(!session->kernel->attr.enable_gbp_rc)) {
        /* Switch-off path: no lifetime scope and no store/unlock status handling. */
        if (log_gbp_lock_before_store(session, ctrl) != OG_SUCCESS) {
            CM_ABORT(0, "[GBP-BUF] ABORT INFO: failed to lock shmem page before store %u-%u",
                     ctrl->page_id.file, ctrl->page_id.page);
        }
        dtc_buf_try_store_to_gbp_base(session, ctrl, lsn);
        log_gbp_unlock_after_store(session, ctrl);
    } else if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) && session->kernel->attr.enable_gbp &&
        ctrl->shmem_page_meta != NULL) {
        log_gbp_sf_store_page(session, ctrl, lsn);
    }

    log_reset_readonly(session, ctrl);

    if (OGRAC_PARTIAL_RECOVER_SESSION(session) && dtc_rcy_rbp_partial_enabled(session)) {
        rbp_partial_item_t *partial_item = dtc_rcy_rbp_partial_get_item(ctrl->page_id);
        uint64 expect_lsn;

        if (partial_item != NULL && partial_item->required && partial_item->rcy_item != NULL &&
            partial_item->rcy_item->need_replay && partial_item->selected_pulled && !partial_item->verified) {
            expect_lsn = dtc_rcy_rbp_partial_get_expect_lsn(partial_item);
            if (expect_lsn > 0 && lsn >= expect_lsn) {
                dtc_rcy_rbp_partial_mark_item_verified(partial_item);
            }
        }
    }
}

void log_set_page_lsn(knl_session_t *session, uint64 lsn, uint64 lfn)
{
    for (uint32 i = 0; i < session->changed_count; i++) {
        log_set_page_lsn_one(session, session->changed_pages[i], lsn, lfn);
    }

    session->changed_count = 0;
    uint32 ub_mask = session->gbp_changed_ub_mask;
    session->gbp_changed_ub_mask = 0;
    dtc_ub_scope_unpin(ub_mask);
}

static bool32 log_commit_try_lock(knl_session_t *session, log_context_t *ogx)
{
    for (;;) {
        if (session->log_progress == LOG_COMPLETED) {
            return OG_FALSE;
        }

        if (session->log_progress == LOG_PENDING) {
            if (cm_spin_try_lock(&ogx->commit_lock)) {
                if (session->log_progress == LOG_PENDING) {
                    return OG_TRUE;
                }
                cm_spin_unlock(&ogx->commit_lock);
            }
        }
        (void)cm_wait_cond(&session->commit_cond, 3);
    }
}

HOT_FUNCTION static void log_set_commit_progress(knl_session_t *begin, knl_session_t *end, log_progress_t log_progress)
{
    knl_session_t *next = NULL;
    knl_session_t *curr = begin;
    log_context_t *ogx = &curr->kernel->redo_ctx;

    for (;;) {
        next = curr->log_next;
#if defined(__arm__) || defined(__aarch64__)
        CM_MFENCE;
#endif

        if (log_progress == LOG_WAITING && curr->kernel->db.ctrl.core.lrep_mode == LOG_REPLICATION_ON) {
            ogx->batch_sids[ogx->batch_session_cnt] = curr->id;
            ogx->batch_session_cnt++;
        }
        curr->log_progress = log_progress;

        if (log_progress == LOG_COMPLETED) {
            cm_release_cond_signal(&curr->commit_cond);
        }

        if (curr == end) {
            break;
        }
        curr = next;
    }
}

static inline void log_wake_up_waiter(knl_session_t *session, log_context_t *ogx)
{
    cm_spin_lock(&ogx->tx_queue.lock, &session->stat->spin_stat.stat_commit_queue);
    knl_session_t *next_head = ogx->tx_queue.first;
    cm_spin_unlock(&ogx->tx_queue.lock);

    if (next_head != NULL) {
        cm_release_cond_signal(&next_head->commit_cond);
    }
}

void tx_process_scn_broadcast(void *sess, mes_message_t *msg)
{
    if (sizeof(mes_scn_bcast_t) != msg->head->size) {
        OG_LOG_RUN_ERR("msg is invalid, msg size %u.", msg->head->size);
        mes_release_message_buf(msg->buffer);
        return;
    }
    mes_scn_bcast_t *bcast = (mes_scn_bcast_t *)msg->buffer;
    knl_scn_t latest_scn = bcast->scn;
    mes_message_head_t ack_head = {0};
    knl_session_t *session = (knl_session_t *)sess;

    if (msg->head->src_inst >= OG_MAX_INSTANCES) {
        mes_release_message_buf(msg->buffer);
        OG_LOG_RUN_ERR("Do not process scn broadcast, because src_inst is invalid: %u", msg->head->src_inst);
        return;
    }
    if (shmem_scn_need_broadcast()) {
        DB_SET_CURR_SCN(session, latest_scn);
    }
    mes_init_ack_head(msg->head, &ack_head, MES_CMD_BROADCAST_ACK, sizeof(mes_message_head_t), session->id);
    ack_head.status = OG_SUCCESS;
    drc_mes_send_data_with_retry((const char*)&ack_head, BROADCAST_SCN_WAIT_INTERVEL,
        BROADCAST_SCN_SEND_MSG_RETRY_TIMES);
    OG_LOG_DEBUG_INF("process scn broadcast, latest scn: %llu", latest_scn);
    mes_release_message_buf(msg->buffer);
}
#ifdef _DEBUG
void new_tx_process_scn_broadcast(void *sess, mes_message_t *msg)
{
    new_mes_scn_bcast_t *new_bcast = (new_mes_scn_bcast_t *)msg->buffer;
    if (new_bcast->fakeFlag) {
        OG_LOG_DEBUG_INF("The SCN receiver is receiving the latest the message from the sender.");
    }
    knl_scn_t latest_scn = new_bcast->scn;
    mes_message_head_t ack_head = {0};
    knl_session_t *session = (knl_session_t *)sess;

    if (msg->head->src_inst >= OG_MAX_INSTANCES) {
        mes_release_message_buf(msg->buffer);
        OG_LOG_RUN_ERR("Do not process scn broadcast, because src_inst is invalid: %u", msg->head->src_inst);
        return;
    }
    if (shmem_scn_need_broadcast()) {
        DB_SET_CURR_SCN(session, latest_scn);
    }
    mes_init_ack_head(msg->head, &ack_head, MES_CMD_BROADCAST_ACK, sizeof(mes_message_head_t), session->id);
    ack_head.status = OG_SUCCESS;
    drc_mes_send_data_with_retry((const char*)&ack_head, BROADCAST_SCN_WAIT_INTERVEL,
        BROADCAST_SCN_SEND_MSG_RETRY_TIMES);
    OG_LOG_DEBUG_INF("process scn broadcast, latest scn: %llu", latest_scn);
    mes_release_message_buf(msg->buffer);
}
#endif

status_t tx_scn_broadcast(knl_session_t *session)
{
#ifdef _DEBUG
    ctrl_version_t fake_local_version = { 1, 0, 0, 1 };
    ctrl_version_t cluster_version = DB_CORE_CTRL(session)->version;
    OG_LOG_DEBUG_INF("Testing the rolling update function...");
    OG_LOG_DEBUG_INF("The cluster version is %d.%d.%d.%d",
        cluster_version.main, cluster_version.major, cluster_version.revision, cluster_version.inner);
    
    if (db_cur_ctrl_version_is_higher(session, fake_local_version) ||
        db_equal_to_cur_ctrl_version(session, fake_local_version)) {
        // The cluster version is higher than (or equal to) the local version. It could send the latest version.
        OG_LOG_DEBUG_INF("The broadcast sender will send the NEW_MES_CMD_TXN_SCN_BROADCAST, the sender version is %d.%d.%d.%d",
            fake_local_version.main, fake_local_version.major, fake_local_version.revision, fake_local_version.inner);
        drc_remaster_mngr_t *remaster_mngr = &g_drc_res_ctx.part_mngr.remaster_mngr;
        new_mes_scn_bcast_t new_bcast;
        new_bcast.fakeFlag = 1;
        status_t ret;
        mes_init_send_head(&new_bcast.head, NEW_MES_CMD_TXN_SCN_BROADCAST, sizeof(new_mes_scn_bcast_t), OG_INVALID_ID32,
            session->kernel->id, OG_INVALID_ID8, session->id, OG_INVALID_ID16);
        new_bcast.scn = DB_CURR_SCN(session);

        uint64 alive_bitmap = get_alive_bitmap_by_reform_info(&(remaster_mngr->reform_info));
        rc_bitmap64_clear(&alive_bitmap, session->kernel->id);
        OG_LOG_DEBUG_INF("tx scn broadcast, latest scn: %llu, alive_bitmap: %llu", new_bcast.scn, alive_bitmap);
        OG_LOG_DEBUG_INF("The broadcast sender is trying to send the NEW_MES_CMD_TXN_SCN_BROADCAST.");
        ret = mes_broadcast_data_and_wait_with_retry(session->id, alive_bitmap, (const void *)&new_bcast,
            BROADCAST_SCN_WAIT_INTERVEL, BROADCAST_SCN_SEND_MSG_RETRY_TIMES);
        if (ret == OG_ERROR) {
            OG_LOG_RUN_ERR("tx scn broadcast failed");
        }
        OG_LOG_DEBUG_INF("The broadcast sender sends the NEW_MES_CMD_TXN_SCN_BROADCAST successfully.");
        return ret;
    }
#endif
    drc_remaster_mngr_t *remaster_mngr = &g_drc_res_ctx.part_mngr.remaster_mngr;
    mes_scn_bcast_t bcast;
    status_t ret;

    mes_init_send_head(&bcast.head, MES_CMD_TXN_SCN_BROADCAST, sizeof(mes_scn_bcast_t), OG_INVALID_ID32,
        session->kernel->id, OG_INVALID_ID8, session->id, OG_INVALID_ID16);
    bcast.scn = DB_CURR_SCN(session);

    uint64 alive_bitmap = get_alive_bitmap_by_reform_info(&(remaster_mngr->reform_info));
    rc_bitmap64_clear(&alive_bitmap, session->kernel->id);
    OG_LOG_DEBUG_INF("tx scn broadcast, latest scn: %llu, alive_bitmap: %llu", bcast.scn, alive_bitmap);
    ret = mes_broadcast_data_and_wait_with_retry(session->id, alive_bitmap, (const void *)&bcast,
        BROADCAST_SCN_WAIT_INTERVEL, BROADCAST_SCN_SEND_MSG_RETRY_TIMES);
    if (ret == OG_ERROR) {
        OG_LOG_RUN_ERR("tx scn broadcast failed");
    }
    return ret;
}

static status_t log_commit_flush(knl_session_t *session)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    uint64 quorum_lfn = 0;

    if (!log_commit_try_lock(session, ogx)) {
        return OG_SUCCESS;
    }

    cm_spin_lock(&ogx->tx_queue.lock, &session->stat->spin_stat.stat_commit_queue);
    knl_session_t *begin = ogx->tx_queue.first;
    knl_session_t *end = ogx->tx_queue.last;
    ogx->tx_queue.first = NULL;
    cm_spin_unlock(&ogx->tx_queue.lock);

    log_set_commit_progress(begin, end, LOG_WAITING);

    if (log_flush(session, NULL, NULL, NULL, NULL) != OG_SUCCESS) {
        cm_spin_unlock(&ogx->commit_lock);
        log_wake_up_waiter(session, ogx);
        return OG_ERROR;
    }
    uint64 flushed_lfn = ogx->flushed_lfn;
    cm_spin_unlock(&ogx->commit_lock);
    if (session->kernel->attr.enable_boc && shmem_scn_need_broadcast()) {
        tx_scn_broadcast(session);
    }
    log_wake_up_waiter(session, ogx);

    if (DB_IS_RAFT_ENABLED(session->kernel)) {
        knl_panic_log(session->kernel->raft_ctx.status == RAFT_STATUS_INITED, "the raft_ctx's status is abnormal.");
        raft_wait_for_batch_commit_in_raft(session, flushed_lfn);
    } else if (session->kernel->lsnd_ctx.standby_num > 0) {
        lsnd_wait(session, flushed_lfn, &quorum_lfn);

        if (quorum_lfn > 0) {
            cm_atomic_set((atomic_t *)&session->kernel->redo_ctx.quorum_lfn, (int64)quorum_lfn);
        }
    }
    log_set_commit_progress(begin, end, LOG_COMPLETED);
    return OG_SUCCESS;
}

static void log_commit_enque(knl_session_t *session)
{
    log_context_t *ogx = &session->kernel->redo_ctx;

    session->log_progress = LOG_PENDING;
    session->log_next = NULL;

    cm_spin_lock(&ogx->tx_queue.lock, &session->stat->spin_stat.stat_commit_queue);
    if (ogx->tx_queue.first == NULL) {
        ogx->tx_queue.first = session;
        ogx->tx_queue.last = session;
    } else {
        ogx->tx_queue.last->log_next = session;
        ogx->tx_queue.last = session;
    }
    cm_spin_unlock(&ogx->tx_queue.lock);
}

void log_commit(knl_session_t *session)
{
    uint64 quorum_lfn = 0;

    if (SECUREC_UNLIKELY(DB_NOT_READY(session))) {
        return;
    }

    knl_panic_log((!DB_IS_READONLY(session) || DB_IS_MAXFIX(session) || !DB_IS_PRIMARY(&session->kernel->db)), "current DB is readonly.");

    /* NOWAIT must not bypass the local flush and remote durability fence. */
    if (session->commit_nowait && !(para_log_dual_cluster_enabled(session) &&
        DB_IS_PRIMARY(&session->kernel->db) && MODE_MAX_PROTECTION(&session->kernel->db))) {
        session->stat->nowait_commits++;
        return;
    }

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        if (para_log_commit_flush(session) != OG_SUCCESS) {
            CM_ABORT(0, "[LOG] ABORT INFO: para log commit flush redo log failed");
        }
        return;
    }

    if (session->curr_lfn <= session->kernel->redo_ctx.flushed_lfn) {
        if (DB_IS_RAFT_ENABLED(session->kernel)) {
            knl_panic_log(session->kernel->raft_ctx.status == RAFT_STATUS_INITED, "the raft_ctx status is abnormal.");
            raft_wait_for_batch_commit_in_raft(session, session->curr_lfn);
        } else if (session->kernel->lsnd_ctx.standby_num > 0) {
            lsnd_wait(session, session->curr_lfn, &quorum_lfn);

            if (quorum_lfn > 0) {
                cm_atomic_set((atomic_t *)&session->kernel->redo_ctx.quorum_lfn, (int64)quorum_lfn);
            }
        }
        return;
    }

    log_commit_enque(session);

    if (SECUREC_UNLIKELY(session->commit_batch)) {
        cm_sleep(OG_WAIT_FLUSH_TIME);
        if (session->log_progress == LOG_COMPLETED) {
            return;
        }
    }

    knl_begin_session_wait(session, LOG_FILE_SYNC, OG_TRUE);
    if (log_commit_flush(session) != OG_SUCCESS) {
        CM_ABORT(0, "[LOG] ABORT INFO: commit flush redo log failed");
    }

    knl_end_session_wait(session, LOG_FILE_SYNC);
}

// copy redo log from session private buffer to kernel public buffer
static void log_copy(knl_session_t *session, log_buffer_t *buf, uint32 start_pos)
{
    knl_rm_t *rm = session->rm;
    log_group_t *group = (log_group_t *)session->log_buf;
    uint32 ori_group_size = LOG_GROUP_ACTUAL_SIZE(group);

    // Update group size if having logic log before flushing log
    if (rm->need_copy_logic_log) {
        log_add_group_size(group, rm->logic_log_size);
    }

    uint32 remain_buf_size = buf->size - start_pos;
    errno_t ret = memcpy_sp(buf->addr + start_pos, remain_buf_size, session->log_buf, ori_group_size);
    knl_securec_check(ret);

    if (rm->need_copy_logic_log) {
        log_copy_logic_data(session, buf, start_pos + ori_group_size);
    }
}

static log_buffer_t *log_write_try_lock(knl_session_t *session, log_context_t *ogx)
{
    uint32 buf_id = session->id % ogx->buf_count;

    for (;;) {
        uint32 wid = ogx->wid;
        log_buffer_t *buf = &ogx->bufs[buf_id].members[wid];

        if (buf->value == LOG_BUF_SLOT_FULL) {
            cm_spin_sleep();
            continue;
        }

        cm_spin_lock(&buf->lock, &session->stat->spin_stat.stat_redo_buf);
        if (buf->value == LOG_BUF_SLOT_FULL) {
            cm_spin_unlock(&buf->lock);
            cm_spin_sleep();
            continue;
        }
        if (wid == ogx->wid) {
            session->curr_lfn = ogx->buf_lfn[wid];
            return buf;
        }
        cm_spin_unlock(&buf->lock);
        continue;
    }
}

/* The caller holds the selected redo buffer lock. */
static inline void log_assign_group_lsn(knl_session_t *session, log_context_t *ogx)
{
    /* Only a cluster sender can arm tracking. Test under buf->lock so first
     * activation also accounts for writers that were already in flight. */
    if (SECUREC_UNLIKELY(db_dual_cluster_enabled(session) && DB_IS_CLUSTER(session) &&
        cm_atomic32_get(&ogx->drain_tracking))) {
        cm_spin_lock(&ogx->drain_lock, NULL);
        session->curr_lsn = (uint64)DB_INC_LSN(session);
        ogx->write_lsn = session->curr_lsn;
        cm_spin_unlock(&ogx->drain_lock);
    } else {
        session->curr_lsn = (uint64)DB_INC_LSN(session);
    }
}

static void log_write(knl_session_t *session)
{
    log_buffer_t *buf = NULL;
    uint8 cur_slot = 0;
    log_context_t *ogx = &session->kernel->redo_ctx;

    if (SECUREC_UNLIKELY(DB_NOT_READY(session))) {
        if (ENABLE_PARA_LOG_FLUSH(session)) {
            para_log_abort_page_redo(session);
        }
        return;
    }
    knl_panic_log((!DB_IS_READONLY(session) || DB_IS_MAXFIX(session) || !DB_IS_PRIMARY(&session->kernel->db)), "current DB is readonly.");

    log_group_t *group = (log_group_t *)session->log_buf;
    knl_rm_t *rm = session->rm;
    uint32 ori_group_size = LOG_GROUP_ACTUAL_SIZE(group);
    uint32 log_size = (!rm->need_copy_logic_log) ? ori_group_size : (ori_group_size + rm->logic_log_size);

    if (log_size <= sizeof(log_group_t)) {
        if (ENABLE_PARA_LOG_FLUSH(session)) {
            /* No WAL group. Still bump LSN when pages changed, same as serial. */
            if (session->changed_count > 0) {
                session->curr_lsn = (uint64)DB_INC_LSN(session);
            }
            para_log_abort_page_redo(session);
        } else if (session->changed_count > 0) {
            /*
             * lsn is used to check if the page changed in btree split. for nologging table,
             * if page changed, there is no log recording, lsn should increase though.
             * Deliberately NOT published to write_lsn: no redo is produced, so
             * the drain certificate treats this clock bump as vacuum (see
             * the drain-certificate construction in repl_log_send.c).
             */
            session->curr_lsn = (uint64)DB_INC_LSN(session);
        }
        return;
    }

    group->rmid = session->rmid;
    group->opr_uid = (uint16)session->uid;
    uint32 total_size = (!rm->need_copy_logic_log) ? ori_group_size : (ori_group_size + rm->logic_log_size);
    session->stat->atomic_opers++;
    session->stat->redo_bytes += ori_group_size;

    if (SECUREC_UNLIKELY(session->kernel->switch_ctrl.request == SWITCH_REQ_DEMOTE)) {
        knl_panic(DB_IS_PRIMARY(&session->kernel->db) && session->kernel->switch_ctrl.state < SWITCH_WAIT_LOG_SYNC);
    }

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        para_log_write(session, total_size, group, ori_group_size);
        return;
    }

    for (;;) {
        buf = log_write_try_lock(session, &session->kernel->redo_ctx);
        if (buf->size - buf->write_pos >= total_size) {
            break;
        }

        cm_spin_unlock(&buf->lock);

        if (log_flush(session, NULL, NULL, NULL, NULL) != OG_SUCCESS) {
            CM_ABORT(0, "[LOG] ABORT INFO: flush redo log failed");
        }

        continue;
    }

    log_assign_group_lsn(session, ogx);

    uint32 start_pos = buf->write_pos;
    buf->write_pos += total_size;

    if (SECUREC_UNLIKELY(session->log_encrypt)) {
        buf->log_encrypt = OG_TRUE;
    }
    for (uint8 i = 0; i < LOG_BUF_SLOT_COUNT; i++) {
        if (buf->slots[i] == 0) {
            buf->slots[i] = 1;
            cur_slot = i;
            break;
        }
    }

    group->lsn = session->curr_lsn;
    {
        log_context_t *ogx = &session->kernel->redo_ctx;
        if (ogx->files != NULL && ogx->curr_file < ogx->logfile_hwm) {
            group->asn = ogx->files[ogx->curr_file].head.asn;
            group->rst_id = ogx->files[ogx->curr_file].head.rst_id;
        } else {
            group->asn = 0;
            group->rst_id = 0;
        }
    }
    if (group->lsn > buf->lsn) {
        buf->lsn = group->lsn;
    }
    
    cm_spin_unlock(&buf->lock);

    log_copy(session, buf, start_pos);
    log_release_buf_slot(buf, cur_slot);
}

static bool32 log_can_recycle(knl_session_t *session, log_file_t *file, arch_log_id_t *last_arch_log)
{
    bool32 is_archive = session->kernel->arch_ctx.is_archive;
    if (cm_dbs_is_enable_dbs() == OG_TRUE) {
        return OG_TRUE;
    }
    if (is_archive) {
        if (last_arch_log->asn == OG_INVALID_ASN) {
            /*
             * If archive thread has not archived any log file,
             * there is only one situation can we recycle log file:
             * The active log is invalid
             */
            knl_panic_log(last_arch_log->rst_id == 0, "the last_arch_log's rst_id is abnormal, panic info: rst_id %u",
                          last_arch_log->rst_id);
            if (file->head.asn != OG_INVALID_ASN) {
                return OG_FALSE;
            }
        } else {
            // Should not recycle log file if it is not archived
            if (file->head.asn > last_arch_log->asn ||
                (file->ctrl->status == LOG_FILE_ACTIVE && !file->ctrl->archived)) {
                return OG_FALSE;
            }
        }
    }
    return OG_TRUE;
}

static void log_recycle_ulog_space(knl_session_t *session, log_point_t *point)
{
    uint64_t free_size = 0;
    log_context_t *ogx = &session->kernel->redo_ctx;
    log_file_t *file = NULL;

    log_lock_logfile(session);
    file = &ogx->files[ogx->curr_file];
    uint64_t tv_begin;
    oGRAC_record_io_stat_begin(IO_RECORD_EVENT_NS_TRUNCATE_ULOG, &tv_begin);
    free_size = cm_dbs_ulog_recycle(file->handle, point->lsn);
    if (free_size != 0) {
        ogx->free_size = free_size;
    }
    ogx->alerted = OG_FALSE;
    oGRAC_record_io_stat_end(IO_RECORD_EVENT_NS_TRUNCATE_ULOG, &tv_begin);
    log_unlock_logfile(session);
    return;
}

static log_point_t log_recycle_get_arch_point(knl_session_t *session, log_point_t *point)
{
    st_arch_log_record_id_t last_arch_log_record = {0};
    arch_context_t *arch_ctx = &session->kernel->arch_ctx;
    bool32 is_archive = session->kernel->arch_ctx.is_archive;
    log_point_t recycle_point = {0};
    arch_proc_context_t *proc_ctx = NULL;
    uint32 dest = ARCH_DEFAULT_DEST;

    if (is_archive) {
        proc_ctx = &arch_ctx->arch_proc[dest - 1];
        last_arch_log_record = proc_ctx->last_archived_log_record;
        recycle_point.lsn = MIN(point->lsn, last_arch_log_record.end_lsn);
    } else {
        recycle_point.lsn = point->lsn;
    }
    OG_LOG_DEBUG_INF("[ARCH] point(%llu), end(%llu) recycle(%llu)", point->lsn,
                     last_arch_log_record.end_lsn, recycle_point.lsn);
    return recycle_point;
}

static void log_recycle_ulog_space_standby(knl_session_t *session)
{
    arch_context_t *arch_ctx = &session->kernel->arch_ctx;
    bool32 is_archive = session->kernel->arch_ctx.is_archive;
    log_context_t *ogx = &session->kernel->redo_ctx;
    uint64 recycle_lsn = 0;

    log_lock_logfile(session);
    for (uint32 node_id = 0; node_id < g_dtc->profile.node_count; node_id++) {
        arch_proc_context_t *proc_ctx = &g_arch_standby_ctx.arch_proc_ctx[node_id];
        log_point_t point = dtc_get_ctrl(session, node_id)->rcy_point;
        int32 logfile_handle = arch_ctx->logfile[node_id].handle;
        if (is_archive && proc_ctx->enabled == OG_TRUE) {
            st_arch_log_record_id_t last_arch_log_record = proc_ctx->last_archived_log_record;
            recycle_lsn = MIN(point.lsn, last_arch_log_record.end_lsn);
            OG_LOG_DEBUG_INF("[ARCH] recycle lsn %llu, point lsn %llu, end lsn %llu",
                           recycle_lsn, point.lsn, last_arch_log_record.end_lsn);
        } else if (is_archive && proc_ctx->enabled != OG_TRUE) {
            OG_LOG_DEBUG_INF("[ARCH] skip recycle log, wait standby arch proc ogx initialized");
            continue;
        } else {
            recycle_lsn = point.lsn;
            OG_LOG_DEBUG_INF("[ARCH] recycle lsn %llu, archive disabled", recycle_lsn);
        }

        uint64_t tv_begin;
        oGRAC_record_io_stat_begin(IO_RECORD_EVENT_NS_TRUNCATE_ULOG, &tv_begin);
        uint64 free_size = cm_dbs_ulog_recycle(logfile_handle, recycle_lsn);
        if (free_size != 0) {
            ogx->free_size = free_size;
        }
        ogx->alerted = OG_FALSE;
        oGRAC_record_io_stat_end(IO_RECORD_EVENT_NS_TRUNCATE_ULOG, &tv_begin);
    }
    log_unlock_logfile(session);
    return;
}

static void log_recycle_file_dbstor(knl_session_t *session, log_point_t *point)
{
    log_point_t recycle_point = {0};
    if (DB_IS_PRIMARY(&session->kernel->db)) {
        recycle_point = log_recycle_get_arch_point(session, point);
        log_recycle_ulog_space(session, &recycle_point);
        return;
    }
    if (!DB_IS_PRIMARY(&session->kernel->db) && rc_is_master()) {
        log_recycle_ulog_space_standby(session);
        return;
    }
    OG_LOG_RUN_ERR("the standby node %u is not master, can not recycle log", session->kernel->id);
    return;
}

void log_recycle_file(knl_session_t *session, log_point_t *point)
{
    if (DB_CLUSTER_NO_CMS) {
        OG_LOG_RUN_INF("no cms log recycle file dont need log recycle file");
        return;
    }

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        uint32 cluster_count = SYS_NUMA_GROUP_COUNT;
        for (uint32 i = 0; i < cluster_count; i++) {
            para_log_recycle_file(session, i, point);
        }

        return;
    }

    log_context_t *ogx = &session->kernel->redo_ctx;
    lrcv_context_t *lrcv = lrcv_get_local_stream(session);

    if (lrcv == NULL) {
        return;
    }
    arch_log_id_t last_arch_log;

    arch_last_archived_log(session, ARCH_DEFAULT_DEST, &last_arch_log);

    log_file_t *file = &ogx->files[ogx->active_file];

    if (!log_can_recycle(session, file, &last_arch_log) || lrcv->wait_info.waiting) {
        return;
    }

    OG_LOG_DEBUG_INF("try to recycle log file with last_arch_log [%u-%u] active[%d] file [%u-%u]",
                     last_arch_log.rst_id, last_arch_log.asn, ogx->active_file, file->head.rst_id, file->head.asn);
    if (cm_dbs_is_enable_dbs() == OG_TRUE) {
        log_recycle_file_dbstor(session, point);
        return;
    }
    log_lock_logfile(session);
    uint32 file_id = ogx->active_file;
    while (LOG_POINT_FILE_LT(ogx->files[file_id].head, *point) || (!DB_IS_CLUSTER(session) &&
        !DB_IS_PRIMARY(&session->kernel->db))) {
        file = &ogx->files[file_id];
        if ((file_id == ogx->curr_file) || (!log_can_recycle(session, file, &last_arch_log))) {
            break;
        }

        /*
         * [RST-DIAG] This recycle path discards by the file-head ASN test
         * (LOG_POINT_FILE_LT) and never consults the receiver's per-file
         * last-batch watermark, unlike lrcv_recycle_file().  On a standby the
         * redo files may still hold batches replay has not applied, so record
         * every discard with the file's real write position: a discard with
         * content (write_pos beyond the head) on a standby is a prime
         * redo-loss candidate.
         */
        if (db_dual_cluster_enabled(session)) {
            OG_LOG_RUN_WAR("[RST-DIAG] log_recycle_file discard: file %u [%u-%u] write_pos %llu (head_size %llu) "
                           "point [%u-%u/%u/%llu] role %s curr_file %u active_file %u",
                           file_id, file->head.rst_id, file->head.asn, (uint64)file->head.write_pos,
                           (uint64)CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size), point->rst_id,
                           point->asn, point->block_id, (uint64)point->lfn,
                           DB_IS_PRIMARY(&session->kernel->db) ? "primary" : "standby", ogx->curr_file,
                           ogx->active_file);
        }
        file->ctrl->status = LOG_FILE_INACTIVE;
        file->ctrl->archived = OG_FALSE;
        OG_LOG_RUN_INF("recycle log file[%u] [%u-%u] rcy_point [%u-%u]",
                       file_id, file->head.rst_id, file->head.asn, point->rst_id, point->asn);
        knl_panic(!session->kernel->arch_ctx.is_archive || file->head.asn <= last_arch_log.asn);
        knl_begin_session_wait(session, LOG_RECYCLE, OG_FALSE);
        cm_latch_x(&file->latch, session->id, NULL);
        file->head.asn = OG_INVALID_ASN;
        file->head.write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
        file->head.rcy_off = 0;
        file->arch_pos = 0;
        cm_unlatch(&file->latch, NULL);

        ogx->free_size += log_file_freesize(file);
        log_get_next_file(session, &file_id, OG_FALSE);

        ogx->active_file = file_id;
        dtc_my_ctrl(session)->log_first = file_id;
        if (db_save_log_ctrl(session, file_id, session->kernel->id) != OG_SUCCESS) {
            CM_ABORT(0, "[LOG] ABORT INFO: save core control file failed when recycling log file");
        }

        if (ogx->alerted) {
            ogx->alerted = OG_FALSE;
            OG_LOG_RUN_WAR("[LOG] Alert for checkpoint is cleared.");
        }
    }
    knl_end_session_wait(session, LOG_RECYCLE);
    log_unlock_logfile(session);
}

void log_reset_point(knl_session_t *session, log_point_t *point)
{
    log_context_t *ogx = &session->kernel->redo_ctx;

    cm_spin_lock(&ogx->flush_lock, &session->stat->spin_stat.stat_log_flush);
    ogx->curr_point = *point;
    cm_spin_unlock(&ogx->flush_lock);
}

void log_reset_analysis_point(knl_session_t *session, log_point_t *point)
{
    session->kernel->redo_ctx.curr_analysis_point = *point;
}

/*
 * find logfile with specified (rst_id, asn), return logfile id if found, else invalid id.
 * Notes:
 *   if return valid file id, file is latched, caller should release the latch explicit by calling `log_unlatch_file'.
 */
uint32 log_get_id_by_asn(knl_session_t *session, uint32 rst_id, uint32 asn, bool32 *is_curr_file)
{
    log_context_t *ogx = &session->kernel->redo_ctx;

    if (asn == OG_INVALID_ASN) {
        CM_SET_VALUE_IF_NOTNULL(is_curr_file, OG_FALSE);
        return OG_INVALID_ID32;
    }

    for (uint32 i = 0; i < ogx->logfile_hwm; i++) {
        log_file_t *file = &ogx->files[i];

        if (LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }

        if (file->head.rst_id != rst_id || file->head.asn != asn) {
            continue;
        }

        cm_latch_s(&file->latch, session->id, OG_FALSE, NULL);
        if (file->head.rst_id != rst_id || file->head.asn != asn) {
            cm_unlatch(&file->latch, NULL);
            continue;
        }

        CM_SET_VALUE_IF_NOTNULL(is_curr_file, (i == ogx->curr_file));
        return i;
    }

    CM_SET_VALUE_IF_NOTNULL(is_curr_file, OG_FALSE);
    return OG_INVALID_ID32;
}

void log_unlatch_file(knl_session_t *session, uint32 file_id)
{
    knl_panic_log(file_id < OG_MAX_LOG_FILES, "the file_id is abnormal, panic info: file_id %u", file_id);
    log_file_t *file = &session->kernel->redo_ctx.files[file_id];

    cm_unlatch(&file->latch, NULL);
}

void log_reset_file(knl_session_t *session, log_point_t *point)
{
    knl_instance_t *kernel = session->kernel;
    bak_context_t *bak_ctx = &kernel->backup_ctx;
    bak_t *bak = &bak_ctx->bak;
    log_context_t *ogx = &kernel->redo_ctx;

    if (!DB_IS_RAFT_ENABLED(session->kernel) && !DB_IS_PRIMARY(&kernel->db)) {
        return;
    }
    uint32 file_id = bak_log_get_id(session, bak->record.data_type, (uint32)point->rst_id, point->asn);
    if (file_id == OG_INVALID_ID32) {
        return;
    }

    /* if not last file, do not reset write_pos */
    if (DB_IS_RAFT_ENABLED(session->kernel) && file_id != ogx->curr_file) {
        log_unlatch_file(session, file_id);
        return;
    }

    log_file_t *file = &ogx->files[file_id];

    file->head.write_pos = (uint64)point->block_id * file->ctrl->block_size;
    if (db_dual_cluster_enabled(session) && file->ctrl->type != DEV_TYPE_ULOG && point->block_id == 0) {
        /* Recovery may stop at the next file's block-zero sentinel before
         * finding a valid batch. The writer must start after the file head. */
        file->head.write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    }
    ogx->free_size += log_file_freesize(file);
    log_unlatch_file(session, file_id);
}

// try to alerting for check point not completed
static void log_try_alert(knl_session_t *session)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    if (ogx->alerted) {
        return;
    }

    cm_spin_lock(&ogx->alert_lock, NULL);

    if (ogx->alerted) {
        cm_spin_unlock(&ogx->alert_lock);
        return;
    }

    ogx->alerted = OG_TRUE;
    cm_spin_unlock(&ogx->alert_lock);

    uint64 current_free_size;
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        para_log_context_t *para_ogx = para_log_ctx_of(session);
        knl_panic_log(para_ogx != NULL, "para log context is not initialized");
        current_free_size = (uint64)cm_atomic_get(&para_ogx->free_size);
    } else {
        current_free_size = ogx->free_size;
    }

    OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
        "checkpoint not completed, freesize of rlog is %llu.", current_free_size);
}

static wait_event_t log_get_switch_wait_event(knl_session_t *session)
{
    arch_log_id_t last_arch_log;
    log_context_t *ogx = &session->kernel->redo_ctx;

    arch_last_archived_log(session, ARCH_DEFAULT_DEST, &last_arch_log);

    log_file_t *log_file = &ogx->files[ogx->active_file];
    if (!log_can_recycle(session, log_file, &last_arch_log)) {
        return LOG_FILE_SWITCH_ARCH;
    }

    return LOG_FILE_SWITCH_CKPT;
}

void log_atomic_op_begin(knl_session_t *session)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    log_group_t *group = (log_group_t *)session->log_buf;
    knl_panic_log(!session->atomic_op, "the atomic_op of session is true.");
    knl_panic_log(session->gbp_changed_ub_mask == 0, "previous GBP changed-page pins remain");
    session->atomic_op = OG_TRUE;
    group->lsn = OG_INVALID_ID64;
    group->rmid = session->rmid;
    group->opr_uid = (uint16)session->uid;
    group->size = sizeof(log_group_t);
    group->extend = 0;
    group->nologging_insert = OG_FALSE;
    group->asn = 0;
    group->rst_id = 0;

    if (DB_NOT_READY(session)) {
        knl_panic_log(!session->kernel->db.ctrl.core.build_completed, "the core table is build_completed.");
        return;
    }

    knl_panic_log((!DB_IS_READONLY(session) || DB_IS_MAXFIX(session) || !DB_IS_PRIMARY(&session->kernel->db)), "current DB is readonly.");

    wait_event_t wait_event = log_get_switch_wait_event(session);
    for (;;) {
        uint64 current_free_size;
        if (ENABLE_PARA_LOG_FLUSH(session)) {
            para_log_context_t *para_ogx = para_log_ctx_of(session);
            knl_panic_log(para_ogx != NULL, "para log context is not initialized");
            if (para_log_has_keep_space(session, para_ogx)) {
                break;
            }

            knl_begin_session_wait(session, wait_event, OG_TRUE);
            log_try_alert(session);
            para_log_wait_keep_space(session, para_ogx);
            continue;
        }

        current_free_size = ogx->free_size;
        if (current_free_size > LOG_KEEP_SIZE(session, session->kernel)) {
            break;
        }

        knl_begin_session_wait(session, wait_event, OG_TRUE);
        log_try_alert(session);
        ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
        cm_sleep(200);
    }

    knl_end_session_wait(session, wait_event);

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        para_log_reset_page_dep(session);
        /* A drop belongs to the previous op. This op has not published a page redo yet. */
        if (para_log_page_redo_phase(session) == PARA_PAGE_REDO_DROP) {
            para_log_set_page_redo_phase(session, PARA_PAGE_REDO_IDLE);
        }
    }
    knl_panic_log(session->page_stack.depth == 0, "page_stack's depth is abnormal, panic info: page_stack depth %u",
                  session->page_stack.depth);
    knl_panic_log(session->dirty_count == 0, "the dirty_count is abnormal, panic info: dirty_count %u",
                  session->dirty_count);
    knl_panic_log(session->changed_count == 0, "the changed_count is abnormal, panic info: changed_count %u",
                  session->changed_count);
}

void log_atomic_op_end(knl_session_t *session)
{
    log_group_t *group = (log_group_t *)session->log_buf;

    knl_panic_log(LOG_GROUP_ACTUAL_SIZE(group) > 0, "the group's size is abnormal, panic info: group size %u",
        LOG_GROUP_ACTUAL_SIZE(group));
    knl_panic_log(session->atomic_op, "the session's atomic_op is false.");

    if (session->dirty_count > 0) {
        ckpt_enque_page(session);
    }

    if (SECUREC_UNLIKELY(session->rbp_dirty_count > 0)) {
        rbp_enque_pages(session);
    }

    log_write(session);

    if (session->changed_count > 0) {
        log_set_page_lsn(session, session->curr_lsn, session->curr_lfn);
    }

    group->size = 0;
    group->extend = 0;
    group->nologging_insert = OG_FALSE;
    session->log_encrypt = OG_FALSE;
    session->atomic_op = OG_FALSE;
}

void log_put_logic_data(knl_session_t *session, const void *data, uint32 size, uint8 flag)
{
    knl_rm_t *rm = session->rm;
    log_entry_t *entry = (log_entry_t *)(rm->logic_log_buf + rm->logic_log_size);
    char *logic_log_buf = NULL;
    uint32 log_buf_size = KNL_LOGIC_LOG_BUF_SIZE;
    errno_t ret;
    if (rm->logic_log_size + size + LOG_ENTRY_SIZE > KNL_LOGIC_LOG_BUF_SIZE) {
    // Shared storage writes more logical logs, log_buf maybe exceed 800 bytes.
        if (rm->large_page_id == OG_INVALID_ID32) {
            knl_begin_session_wait(session, LARGE_POOL_ALLOC, OG_FALSE);
            while (!mpool_try_alloc_page(session->kernel->attr.large_pool, &rm->large_page_id)) {
                cm_spin_sleep_and_stat2(1);
            }
            knl_end_session_wait(session, LARGE_POOL_ALLOC);
        }
 
        logic_log_buf = mpool_page_addr(session->kernel->attr.large_pool, rm->large_page_id);
        if (rm->logic_log_size <= KNL_LOGIC_LOG_BUF_SIZE) {
            ret = memcpy_sp(logic_log_buf, OG_LARGE_PAGE_SIZE, rm->logic_log_buf, rm->logic_log_size);
            knl_securec_check(ret);
        }
        entry = (log_entry_t *)(logic_log_buf + rm->logic_log_size);
        log_buf_size = OG_LARGE_PAGE_SIZE;
        OG_LOG_RUN_INF("logic log buffer exceed 800 bytes，logic_log_size %u size %u", rm->logic_log_size,
                       size);
    }
    entry->type = RD_LOGIC_OPERATION;
    entry->size = (uint16)LOG_ENTRY_SIZE;
    entry->flag = flag;
    rm->logic_log_size += LOG_ENTRY_SIZE;

    if (size > 0) {
        uint32 remain_buf_size = log_buf_size - rm->logic_log_size;
        ret = memcpy_sp(entry->data, remain_buf_size, data, size);
        knl_securec_check(ret);
        entry->size += CM_ALIGN4(size);
        rm->logic_log_size += CM_ALIGN4(size);
    }

    session->log_entry = entry;
}

void log_copy_logic_data(knl_session_t *session, log_buffer_t *buf, uint32 start_pos)
{
    knl_rm_t *rm = session->rm;

    knl_panic_log(rm->logic_log_size > 0, "the logic_log_size is abnormal, panic info: logic_log_size %u",
                  rm->logic_log_size);
    knl_panic_log(rm->need_copy_logic_log, "the need_copy_logic_log is false.");

    uint32 remain_buf_size = buf->size - start_pos;
    if (rm->logic_log_size <= KNL_LOGIC_LOG_BUF_SIZE) {
        errno_t ret = memcpy_sp(buf->addr + start_pos, remain_buf_size, rm->logic_log_buf, rm->logic_log_size);
        knl_securec_check(ret);
    } else {
        knl_panic_log(rm->large_page_id != OG_INVALID_ID32, "the rm's large_page_id is invalid.");
        char *logic_log_buf = mpool_page_addr(session->kernel->attr.large_pool, rm->large_page_id);
        errno_t ret = memcpy_sp(buf->addr + start_pos, remain_buf_size, logic_log_buf, rm->logic_log_size);
        knl_securec_check(ret);
    }
    
    if (!DB_IS_CLUSTER(session)) {
        if (rm->large_page_id != OG_INVALID_ID32) {
            mpool_free_page(session->kernel->attr.large_pool, rm->large_page_id);
            rm->large_page_id = OG_INVALID_ID32;
        }
    }

    session->logic_log_size = rm->logic_log_size;
    rm->logic_log_size = 0;
    rm->need_copy_logic_log = OG_FALSE;
    session->log_entry = NULL;
}

void log_put(knl_session_t *session, log_type_t type, const void *data, uint32 size, uint8 flag)
{
    log_group_t *group = (log_group_t *)(session->log_buf);
    log_entry_t *entry = (log_entry_t *)(session->log_buf + LOG_GROUP_ACTUAL_SIZE(group));

    if (DB_NOT_READY(session)) {
        knl_panic_log(!session->kernel->db.ctrl.core.build_completed,
                      "Attempt to generate log information when db is not ready.");
        return;
    }

    knl_panic_log((!DB_IS_READONLY(session) || DB_IS_MAXFIX(session) || !DB_IS_PRIMARY(&session->kernel->db)), "current DB is readonly.");

    if (type == RD_LOGIC_OPERATION) {
        log_put_logic_data(session, data, size, flag);
        return;
    }

#ifdef LOG_DIAG
    if (session->log_diag) {
        (void)printf("WARNING : disable put log on recovery proc\n");
        return;
    }
#endif

    knl_panic_log(size + LOG_GROUP_ACTUAL_SIZE(group) + LOG_ENTRY_SIZE <= DEFAULT_PAGE_SIZE(session) * OG_PLOG_PAGES,
                  "the log size is abnormal, panic info: size %u group size %u", size, LOG_GROUP_ACTUAL_SIZE(group));

    entry->type = type;
    entry->flag = flag;
    entry->size = (uint16)LOG_ENTRY_SIZE;
    log_add_group_size(group, (uint16)LOG_ENTRY_SIZE);


    if (size > 0) {
        uint32 remain_buf_size = DEFAULT_PAGE_SIZE(session) * OG_PLOG_PAGES - LOG_GROUP_ACTUAL_SIZE(group);
        errno_t ret = memcpy_sp(entry->data, remain_buf_size, data, size);
        knl_securec_check(ret);
        entry->size += CM_ALIGN4(size);
        log_add_group_size(group, CM_ALIGN4(size));
    }

    session->log_entry = entry;
}

void log_append_data(knl_session_t *session, const void *data, uint32 size)
{
    knl_rm_t *rm = session->rm;
    log_group_t *group = (log_group_t *)(session->log_buf);
    log_entry_t *entry = (log_entry_t *)(session->log_entry);
    errno_t ret;

    if (DB_NOT_READY(session)) {
        return;
    }

    knl_panic_log((!DB_IS_READONLY(session) || DB_IS_MAXFIX(session) || !DB_IS_PRIMARY(&session->kernel->db)), "current DB is readonly.");

#ifdef LOG_DIAG
    if (session->log_diag) {
        (void)printf("WARNING : disable append log on recovery proc\n");
        return;
    }
#endif

    if (entry->type == RD_LOGIC_OPERATION) {
        char *logic_log_buf = NULL;
        uint32 max_buf_len;

        if (rm->logic_log_size + size <= KNL_LOGIC_LOG_BUF_SIZE) {
            logic_log_buf = rm->logic_log_buf;
            max_buf_len = KNL_LOGIC_LOG_BUF_SIZE;
        } else {
            if (rm->large_page_id == OG_INVALID_ID32) {
                knl_begin_session_wait(session, LARGE_POOL_ALLOC, OG_FALSE);
                while (!mpool_try_alloc_page(session->kernel->attr.large_pool, &rm->large_page_id)) {
                    cm_spin_sleep_and_stat2(1);
                }
                knl_end_session_wait(session, LARGE_POOL_ALLOC);
                logic_log_buf = mpool_page_addr(session->kernel->attr.large_pool, rm->large_page_id);
                if (rm->logic_log_size > 0) {
                    ret = memcpy_sp(logic_log_buf, OG_LARGE_PAGE_SIZE, rm->logic_log_buf, rm->logic_log_size);
                    knl_securec_check(ret);
                }
                entry = (log_entry_t *)(logic_log_buf + rm->logic_log_size - entry->size);
                session->log_entry = entry;
            } else {
                logic_log_buf = mpool_page_addr(session->kernel->attr.large_pool, rm->large_page_id);
            }
            max_buf_len = OG_LARGE_PAGE_SIZE;
        }

        ret = memcpy_sp(logic_log_buf + rm->logic_log_size, max_buf_len - rm->logic_log_size, data, size);
        knl_securec_check(ret);
        entry->size += CM_ALIGN4(size);
        rm->logic_log_size += CM_ALIGN4(size);
    } else {
        knl_panic_log(size + LOG_GROUP_ACTUAL_SIZE(group) <= DEFAULT_PAGE_SIZE(session) * OG_PLOG_PAGES,
                      "the log size is abnormal, panic info: size %u group size %u",
                      size, LOG_GROUP_ACTUAL_SIZE(group));

        uint32 remain_buf_size = DEFAULT_PAGE_SIZE(session) * OG_PLOG_PAGES - LOG_GROUP_ACTUAL_SIZE(group);
        ret = memcpy_sp(session->log_buf + LOG_GROUP_ACTUAL_SIZE(group), remain_buf_size, data, size);
        knl_securec_check(ret);
        entry->size += CM_ALIGN4(size);
        log_add_group_size(group, CM_ALIGN4(size));
    }
}

/* if make sure not to recod dml lrep log when procedure ddl, call log_add_lrep_ddl_begin before add ddl log */
void log_add_lrep_ddl_begin(knl_session_t *session)
{
    bool32 has_logic = LOGIC_REP_DB_ENABLED(session);
    if (has_logic) {
        session->rm->is_ddl_op = OG_TRUE;
    }
}

void log_add_lrep_ddl_begin_4database(knl_session_t *session, bool32 need_lrep)
{
    if (!need_lrep) {
        return;
    }
    return log_add_lrep_ddl_begin(session);
}

/* log_add_lrep_ddl_begin and log_add_lrep_ddl_end appear in pairs */
void log_add_lrep_ddl_end(knl_session_t *session)
{
    bool32 has_logic = LOGIC_REP_DB_ENABLED(session);
    if (has_logic) {
        session->rm->is_ddl_op = OG_FALSE;
    }
}

void log_add_lrep_ddl_end_4database(knl_session_t *session, bool32 need_lrep)
{
    if (!need_lrep) {
        return;
    }
    return log_add_lrep_ddl_end(session);
}

static void log_write_data(knl_session_t *session, logic_rep_ddl_head_t *data_head, text_t *sql)
{
    uint32 write_len = sql->len;
    log_atomic_op_begin(session);
    log_put(session, RD_LOGIC_REP_ALL_DDL, data_head, sizeof(logic_rep_ddl_head_t), LOG_ENTRY_FLAG_WITH_LOGIC_OID);
    log_append_data(session, (char *)&(write_len), sizeof(uint32));
    log_append_data(session, sql->str, sql->len);
    OG_LOG_DEBUG_INF("[DDL]: sql len: %u, sql: %s", sql->len, sql->str);
    log_atomic_op_end(session);
}

void log_append_lrep_ddl_info(knl_session_t *session, knl_handle_t stmt, logic_rep_ddl_head_t *data_head)
{
    log_group_t *group = (log_group_t *)(session->log_buf);
    if (data_head == NULL) {
        return;
    }
    OG_LOG_DEBUG_INF("[LREP_DDL]: op_class: %u, op_type: %u", data_head->op_class, data_head->op_type);
    text_t sql = {0};
    vmc_t vmc;
    bool8 need_free = OG_FALSE;
    status_t status = g_knl_callback.get_ddl_sql(stmt, &sql, &vmc, &need_free);
    uint32 remain_len = LOG_GROUP_ACTUAL_SIZE(group) + (uint16)LOG_ENTRY_SIZE +
        sizeof(logic_rep_ddl_head_t) + sizeof(uint32);
    if (status != OG_SUCCESS || sql.len >= (uint32)((DEFAULT_PAGE_SIZE(session)) * (OG_PLOG_PAGES)) - remain_len) {
        OG_LOG_RUN_ERR("[LREP_DDL]: get ddl sql status[%u] failed or sql length[%u] is oversized.", status, sql.len);
        if (need_free) {
            vmc_free(&vmc);
        }
        return;
    }
    if (sql.str == NULL || sql.len == 0) {
        if (need_free) {
            vmc_free(&vmc);
        }
        return;
    }
    log_write_data(session, data_head, &sql);
    if (need_free) {
        vmc_free(&vmc);
    }
}

void log_add_lrep_ddl_info(knl_session_t *session, knl_handle_t stmt, uint16 op_class, uint16 op_type,
    knl_handle_t handle)
{
    logic_rep_ddl_head_t logic_rep_head;
    table_t *table = (table_t *)handle;
    arch_context_t *arch_ctx = &session->kernel->arch_ctx;

    /* only recode when log from sql, logic rep enabled and none sysuser */
    if (stmt == NULL || !arch_ctx->is_archive || session->uid == DB_SYS_USER_ID) {
        return;
    }

    logic_rep_head.op_class = op_class;
    logic_rep_head.op_type = op_type;
    logic_rep_head.table_oid = 0xFFFF;

    switch (op_class) {
        case LOGIC_OP_VIEW:
        case LOGIC_OP_SEQUNCE:
        case LOGIC_OP_SYNONYM:
        case LOGIC_OP_COMMENT:
        case LOGIC_OP_INDEX:
        case LOGIC_OP_TABLESPACE:
        case LOGIC_OP_OTHER:
            break;

        case LOGIC_OP_TABLE:
            if (table == NULL || table->desc.oid == 0xFFFFFFFF) {
                return;
            }
            logic_rep_head.table_oid = table->desc.oid;
            break;
        default:
            OG_LOG_RUN_ERR("[LREP_DDL] Invalid ddl log class.");
            return;
    }

    log_append_lrep_ddl_info(session, stmt, &logic_rep_head);
}

void log_add_lrep_ddl_info_4database(knl_session_t *session, knl_handle_t stmt, uint16 op_class, uint16 op_type,
    knl_handle_t handle, bool32 need_lrep)
{
    if (!need_lrep) {
        return;
    }
    log_add_lrep_ddl_info(session, stmt, op_class, op_type, handle);
}

void log_lrep_shrink_table(knl_session_t *session, knl_handle_t stmt, knl_handle_t handle, status_t status)
{
    table_t *table = (table_t *)handle;
    if (status == OG_SUCCESS) {
        log_add_lrep_ddl_info(session, stmt, LOGIC_OP_TABLE, RD_ALTER_TABLE, table);
    }
}

void log_print_lrep_ddl(log_entry_t *log)
{
    logic_rep_ddl_head_t *redo = (logic_rep_ddl_head_t *)log->data;
    uint32 sql_len = *(uint32 *)(log->data + sizeof(logic_rep_ddl_head_t));
    char *sql_text = (char *)(log->data + sizeof(logic_rep_ddl_head_t) + sizeof(uint32));

    printf("op_class %u, op_type %u, op_table_oid %u, sql_len %u\n",
        redo->op_class, redo->op_type, redo->table_oid, sql_len);

    char *tmp_buf = (char *)malloc(sql_len + 1);
    if (tmp_buf == NULL) {
        OG_LOG_RUN_ERR("[LOG] failed to malloc length: %d", sql_len + 1);
        return;
    }

    errno_t ret = memset_s(tmp_buf, sql_len + 1, 0, sql_len + 1);
    knl_securec_check(ret);
    ret = memcpy_sp(tmp_buf, sql_len + 1, sql_text, sql_len);
    knl_securec_check(ret);

    printf("sql_text:%s\n", tmp_buf);
    free(tmp_buf);
}

uint32 log_get_free_count(knl_session_t *session)
{
    uint32 next;
    uint32 count = 0;

    log_context_t *ogx = &session->kernel->redo_ctx;
    log_get_next_file(session, &next, OG_TRUE);
    while (next != ogx->active_file) {
        ++count;
        log_get_next_file(session,  &next, OG_FALSE);
    }
    return count;
}

void log_get_next_file(knl_session_t *session, uint32 *next, bool32 use_curr)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    if (use_curr) {
        *next = ogx->curr_file;
    }

    for (;;) {
        CM_CYCLED_MOVE_NEXT(ogx->logfile_hwm, *next);
        log_file_t *logfile = &ogx->files[*next];
        if (!LOG_IS_DROPPED(logfile->ctrl->flg)) {
            break;
        }
    }
}

static status_t log_switch_keep_hb(callback_t *callback, time_t *last_send_time)
{
    time_t now = cm_current_time();

    if (callback != NULL && callback->keep_hb_entry != NULL) {
        if ((now - *last_send_time) >= REPL_HEART_BEAT_CHECK) {
            if (callback->keep_hb_entry(callback->keep_hb_param) != OG_SUCCESS) {
                return OG_ERROR;
            }
            *last_send_time = now;
        }
    }
    return OG_SUCCESS;
}

static inline bool32 log_switch_finished(uint16 spec_file_id, uint32 spec_asn, uint16 file_id, uint32 file_asn)
{
    if (spec_file_id == OG_INVALID_FILEID || spec_asn == OG_INVALID_ASN ||
        (file_id == spec_file_id && file_asn == spec_asn)) {
        return OG_TRUE;
    }

    return OG_FALSE;
}

static inline bool32 log_fileid_asn_mismatch(log_context_t *ogx, uint16 spec_fileid, uint32 spec_asn, uint32 next)
{
    if (spec_fileid == OG_INVALID_FILEID || spec_asn == OG_INVALID_ASN) {
        return OG_FALSE;
    }

    log_file_t *file = &ogx->files[ogx->curr_file];
    uint32 next_asn = file->head.asn + 1;

    if (spec_asn == next_asn && next != spec_fileid) {
        OG_THROW_ERROR(ERR_SWITCH_LOGFILE, "asn %u located in different fileid %u/%u on peer node and local node",
            spec_asn, spec_fileid, next);
        OG_LOG_RUN_ERR("[LOG] asn %u located in different fileid %u/%u on peer node and local node, "
                       "perhaps the add/drop logfile has not been replayed", spec_asn, spec_fileid, next);
        return OG_TRUE;
    }

    return OG_FALSE;
}

bool32 log_switch_need_wait(knl_session_t *session, uint16 spec_file_id, uint32 spec_asn)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    uint32 curr_asn;

    log_lock_logfile(session);
    uint32 next_asn = ogx->files[ogx->curr_file].head.asn;
    uint32 next_file = ogx->curr_file;

    for (;;) {
        curr_asn = next_asn;
        log_get_next_file(session,  &next_file, OG_FALSE);
        next_asn = curr_asn + 1;

        if (spec_asn == next_asn && next_file != spec_file_id) {
            log_unlock_logfile(session);
            return OG_TRUE;
        }

        if (log_switch_finished(spec_file_id, spec_asn, next_file, next_asn)) {
            break;
        }
    }

    log_unlock_logfile(session);
    return OG_FALSE;
}

/*
 * switch logfile will not stop until final current file id equal to spec_file_id and file asn equal to spec_asn
 */
status_t log_switch_logfile(knl_session_t *session, uint16 spec_file_id, uint32 spec_asn, callback_t *callback)
{
    status_t status;
    uint32 next;
    log_context_t *log = &session->kernel->redo_ctx;
    time_t last_send_time = cm_current_time();
    bool32 need_skip = OG_FALSE;

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "switch logfile with parallel log flush");
        OG_LOG_RUN_ERR("[LOG] serial log_switch_logfile is not supported with parallel log flush");
        return OG_ERROR;
    }

    log_lock_logfile(session);

    if (DB_IS_RAFT_ENABLED(session->kernel) && (session->kernel->raft_ctx.status >= RAFT_STATUS_INITED)) {
        raft_wait_for_log_flush(session, session->kernel->raft_ctx.sent_lfn);
    }

    log_file_t *file = &log->files[log->curr_file];
    if (file->head.write_pos == CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size)) {
        if (log_switch_finished(spec_file_id, spec_asn, log->curr_file, file->head.asn)) {
            log_unlock_logfile(session);
            return OG_SUCCESS;
        }

        need_skip = OG_TRUE;
        OG_LOG_RUN_INF("[LOG] Switch log, need to skip file %u asn %u state %d",
                       log->curr_file, file->head.asn, file->ctrl->status);
    }

    log_unlock_logfile(session);

    for (;;) {
        log_get_next_file(session, &next, OG_TRUE);
        while (next == log->active_file) {
            ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
            cm_sleep(1);

            if (session->killed) {
                OG_THROW_ERROR(ERR_OPERATION_KILLED);
                return OG_ERROR;
            }

            if (log_switch_keep_hb(callback, &last_send_time) != OG_SUCCESS) {
                OG_THROW_ERROR(ERR_SWITCH_LOGFILE, "the standby failed to send heart beat message to primary");
                return OG_ERROR;
            }

            log_get_next_file(session, &next, OG_TRUE);
        }

        if (log_fileid_asn_mismatch(log, spec_file_id, spec_asn, next)) {
            return OG_ERROR;
        }

        log_lock_logfile(session);

        if (DB_IS_RAFT_ENABLED(session->kernel) && (session->kernel->raft_ctx.status >= RAFT_STATUS_INITED)) {
            raft_wait_for_log_flush(session, session->kernel->raft_ctx.sent_lfn);
        }

        file = &log->files[log->curr_file];
        if (file->head.write_pos == CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size)) {
            if (spec_file_id == OG_INVALID_FILEID || spec_asn == OG_INVALID_ASN) {
                log_unlock_logfile(session);
                return OG_SUCCESS;
            }
        }

        log_get_next_file(session, &next, OG_TRUE);
        if (next == log->active_file) {
            log_unlock_logfile(session);
            continue;
        }

        uint16 pre_fileid = log->curr_file;
        file = &log->files[log->curr_file];
        if (DB_NOT_READY(session) && log_repair_file_offset(session, file) != OG_SUCCESS) {
            OG_THROW_ERROR(ERR_SWITCH_LOGFILE, "repair current log offset failed");
            log_unlock_logfile(session);
            return OG_ERROR;
        }
        log_flush_head(session, file);
        status = log_switch_file(session);
        log->alerted = OG_FALSE;

        if (need_skip) {
            file = &log->files[pre_fileid];
            file->head.asn = OG_INVALID_ASN;
            file->head.rcy_off = 0;
            file->ctrl->status = LOG_FILE_INACTIVE;
            file->ctrl->archived = OG_FALSE;
            log_flush_head(session, file);
            if (db_save_log_ctrl(session, pre_fileid, session->kernel->id) != OG_SUCCESS) {
                CM_ABORT(0, "[LOG] ABORT INFO: save control space file failed when switch log file");
            }
        }

        file = &log->files[log->curr_file];
        if (status == OG_SUCCESS && !log_switch_finished(spec_file_id, spec_asn, log->curr_file, file->head.asn)) {
            need_skip = OG_TRUE;
            log_unlock_logfile(session);
            OG_LOG_RUN_INF("[LOG] Switch log, need to skip file %u asn %u state %d",
                           log->curr_file, file->head.asn, file->ctrl->status);
            continue;
        }

        log_unlock_logfile(session);

        return status;
    }
}

void log_add_freesize(knl_session_t *session, uint32 inx)
{
    log_context_t *ogx = &session->kernel->redo_ctx;

    if (!log_file_not_used(ogx, inx)) {
        return;
    }

    log_file_t *logfile = &ogx->files[inx];
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        uint32 group_id = logfile->ctrl->group_id;
        para_log_context_t *para_ogx;

        if (group_id >= CPU_SEG_MAX_NUM) {
            return;
        }

        para_ogx = session->kernel->para_log_ctx[group_id];
        if (para_ogx != NULL) {
            cm_atomic_add(&para_ogx->free_size, (int64)log_file_freesize(logfile));
        }
        return;
    }

    ogx->free_size += log_file_freesize(logfile);
}

void log_decrease_freesize(knl_session_t *session, log_file_t *logfile)
{
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        uint32 group_id = logfile->ctrl->group_id;
        para_log_context_t *para_ogx;

        if (group_id >= CPU_SEG_MAX_NUM) {
            return;
        }

        para_ogx = session->kernel->para_log_ctx[group_id];
        if (para_ogx != NULL) {
            cm_atomic_sub(&para_ogx->free_size, (int64)log_file_freesize(logfile));
        }
        return;
    }

    session->kernel->redo_ctx.free_size -= log_file_freesize(logfile);
}

bool32 log_file_can_drop(log_context_t *ogx, uint32 file)
{
    return log_file_not_used(ogx, file);
}

status_t log_check_blocksize(knl_session_t *session)
{
    knl_instance_t *kernel = (knl_instance_t *)session->kernel;
    log_context_t *ogx = &kernel->redo_ctx;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);

    ogx->logfile_hwm = logfile_set->logfile_hwm;
    ogx->files = logfile_set->items;
    int64 blocksize = ogx->files[0].ctrl->block_size;
    for (uint32 i = 0; i < ogx->logfile_hwm; i++) {
        log_file_t *file = &ogx->files[i];
        if (!LOG_IS_DROPPED(file->ctrl->flg) && file->ctrl->block_size != blocksize) {
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

status_t log_check_minsize(knl_session_t *session)
{
    knl_instance_t *kernel = (knl_instance_t *)session->kernel;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);
    int64 min_size = (int64)LOG_MIN_SIZE(session, kernel);

    for (uint32 i = 0; i < logfile_set->logfile_hwm; i++) {
        log_file_t *file = &logfile_set->items[i];
        if (!LOG_IS_DROPPED(file->ctrl->flg) && file->ctrl->size <= min_size) {
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

static status_t log_get_first_batch_lfn(knl_session_t *session, log_file_t *logfile, uint64 *first_batch_lfn)
{
    uint32 log_head_size = CM_CALC_ALIGN(sizeof(log_file_head_t), logfile->ctrl->block_size);
    aligned_buf_t log_buf;

    if (cm_aligned_malloc(OG_MAX_BATCH_SIZE, "log buffer", &log_buf) != OG_SUCCESS) {
        return OG_ERROR;
    }
    int64 size = logfile->ctrl->size - log_head_size;
    size = (size > OG_MAX_BATCH_SIZE) ? OG_MAX_BATCH_SIZE : size;
    if (size < (int64)sizeof(log_batch_t) + (int64)sizeof(log_batch_tail_t)) {
        OG_LOG_RUN_INF("[LOG] %s has no room for a log batch, body size %lld", logfile->ctrl->name, size);
        cm_aligned_free(&log_buf);
        return OG_ERROR;
    }
    if (cm_read_device(logfile->ctrl->type, logfile->handle, log_head_size,
        log_buf.aligned_buf, (int32)size) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[LOG] failed to read %s ", logfile->ctrl->name);
        cm_aligned_free(&log_buf);
        return OG_ERROR;
    }

    log_batch_t *batch = (log_batch_t *)log_buf.aligned_buf;
    if (batch->size < sizeof(log_batch_t) + sizeof(log_batch_tail_t) || batch->size > (uint32)size) {
        OG_LOG_RUN_INF("[LOG] %s first batch size %u is outside read window %lld",
            logfile->ctrl->name, batch->size, size);
        cm_aligned_free(&log_buf);
        return OG_ERROR;
    }
    log_batch_tail_t *tail = (log_batch_tail_t *)((char *)batch + batch->size - sizeof(log_batch_tail_t));
    if (!rcy_validate_batch(batch, tail)) {
        OG_LOG_RUN_INF("[LOG] %s may be new or corrupted, first batch size %u head [%llu/%llu/%llu] tail [%llu/%llu]",
            logfile->ctrl->name, batch->size, batch->head.magic_num, (uint64)batch->head.point.lfn, batch->raft_index,
            tail->magic_num, (uint64)tail->point.lfn);
        cm_aligned_free(&log_buf);
        return OG_ERROR;
    }

    *first_batch_lfn = batch->head.point.lfn;
    cm_aligned_free(&log_buf);
    return OG_SUCCESS;
}

static bool32 log_lfn_is_effective(knl_session_t *session, log_file_t *logfile)
{
    log_point_t rcy_point = dtc_my_ctrl(session)->rcy_point;
    uint64 first_batch_lfn;

    if (log_get_first_batch_lfn(session, logfile, &first_batch_lfn) != OG_SUCCESS) {
        return OG_FALSE;
    }

    if (first_batch_lfn < rcy_point.lfn) {
        return (logfile->head.asn == rcy_point.asn);
    }

    return OG_TRUE;
}

// After restore, only arch log will be replayed, online logfile is empty, so rcy point not in online log
static bool32 rcy_point_belong_previous_log(log_file_t *logfile, log_point_t rcy_point)
{
    if (rcy_point.block_id <= 1) {
        // after pitr restore, rcy block_id must be 1, and rcy asn maybe reset to curr asn
        return (bool32)((logfile->head.asn == rcy_point.asn + 1) || (logfile->head.asn == rcy_point.asn));
    }
    // after normal restore, rcy asn is curr asn - 1
    return (bool32)(logfile->head.asn == rcy_point.asn + 1);
}

bool32 log_current_asn_is_correct(knl_session_t *session, log_file_t *logfile, uint64 *first_batch_lfn)
{
    log_point_t rcy_point = dtc_my_ctrl(session)->rcy_point;
    bool32 real_empty = log_is_empty(&logfile->head) && !log_lfn_is_effective(session, logfile);
    if (real_empty) {
        // After backup, restore and recover database, current log is first active log and is empty,
        // but rcy_point must be in the previous log of the current log.
        if (logfile->head.asn > OG_FIRST_ASN) {
            return rcy_point_belong_previous_log(logfile, rcy_point);
        }
        return (bool32)(logfile->head.asn == rcy_point.asn);
    }

    if (log_get_first_batch_lfn(session, logfile, first_batch_lfn) != OG_SUCCESS) {
        return OG_FALSE;
    }
    // After installation, rcy_point.lfn maybe 0, first batch lfn of current log is 1,
    // but rcy_point is in the current log
    if (rcy_point.lfn != 0 && LFN_IS_CONTINUOUS(*first_batch_lfn, rcy_point.lfn)) {
        return rcy_point_belong_previous_log(logfile, rcy_point);
    }

    // When the standby switchover to primary, rcy_point may be in the archived log.
    bool32 is_archive = session->kernel->db.ctrl.core.log_mode == ARCHIVE_LOG_ON;
    arch_log_id_t last_arch_log = session->kernel->arch_ctx.arch_proc[0].last_archived_log;
    if (rcy_point.asn < logfile->head.asn) {
        return (is_archive && logfile->head.asn == last_arch_log.asn + 1);
    }

    return (bool32)(logfile->head.asn == rcy_point.asn);
}

status_t log_check_active_log_asn(knl_session_t *session, uint32 *pre_asn)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    *pre_asn = ogx->files[ogx->active_file].head.asn;
    uint32 file_id = ogx->active_file;
    log_file_t *logfile = NULL;

    while (file_id != ogx->curr_file) {
        logfile = &ogx->files[file_id];
        if (logfile->ctrl->status == LOG_FILE_UNUSED) {
            log_get_next_file(session, &file_id, OG_FALSE);
            continue;
        }
        if (logfile->head.asn == OG_INVALID_ASN) {
            OG_LOG_RUN_ERR("[LOG] asn of redo log %s is invalid", logfile->ctrl->name);
            return OG_ERROR;
        }

        if (file_id != ogx->active_file && *pre_asn != OG_INVALID_ASN && logfile->head.asn != *pre_asn + 1) {
            OG_LOG_RUN_ERR("[LOG] redo log asn are not continuous, %s asn: %u, previous log asn: %u",
                logfile->ctrl->name, logfile->head.asn, *pre_asn);
            return OG_ERROR;
        }

        *pre_asn = logfile->head.asn;
        log_get_next_file(session, &file_id, OG_FALSE);
    }
    return OG_SUCCESS;
}

/*
 * Check if asn is normal:
 * 1.Rcy_point is usually in the the log between first active and current logs.
      When the standby switchover to primary, rcy_point may be in the archived log.
 * 2.Asn of active and current redo logs must be valid and continuous.
 * 3.If first active log is also current log, rcy_point must be in the current log or the previous log of current log.
 */
status_t log_check_asn(knl_session_t *session, bool32 force_ignorlog)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    log_point_t rcy_point = dtc_my_ctrl(session)->rcy_point;

    if (LOG_SKIP_CHECK_ASN(session->kernel, force_ignorlog)) {
        return OG_SUCCESS;
    }

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        return para_log_check_asn(session);
    }

    if (ogx->active_file == ogx->curr_file) {
        log_file_t *logfile = &ogx->files[ogx->curr_file];
        if (logfile->ctrl->type == DEV_TYPE_ULOG) {
            return OG_SUCCESS;
        }
        uint64 first_batch_lfn = 0;
        if (!log_current_asn_is_correct(session, logfile, &first_batch_lfn)) {
            OG_LOG_RUN_ERR("[LOG] check asn of redo log %s failed, logfile [%u-%u/%llu], "
                "first batch lfn: %llu, rcy_point [%llu-%u-%llu]",
                logfile->ctrl->name, logfile->head.rst_id, logfile->head.asn, logfile->head.write_pos,
                first_batch_lfn, (uint64)rcy_point.rst_id, rcy_point.asn, (uint64)rcy_point.lfn);
            return OG_ERROR;
        }
        return OG_SUCCESS;
    }

    uint32 last_active_asn;
    if (log_check_active_log_asn(session, &last_active_asn) != OG_SUCCESS) {
        return OG_ERROR;
    }

    log_file_t *logfile = &ogx->files[ogx->curr_file];
    if (logfile->head.asn != last_active_asn + 1) {
        OG_LOG_RUN_ERR("[LOG] redo log asn are not continuous, %s asn: %u, previous log asn: %u",
            logfile->ctrl->name, logfile->head.asn, last_active_asn);
        return OG_ERROR;
    }

    /*
     * When the standby switchover to primary, rcy_point may be in the archived log.
     * In this case, inactive logs must be archived, active logs may or may not be archived.
     */
    bool32 is_archive = session->kernel->db.ctrl.core.log_mode == ARCHIVE_LOG_ON;
    arch_log_id_t last_arch_log = session->kernel->arch_ctx.arch_proc[0].last_archived_log;
    if ((rcy_point.asn < ogx->files[ogx->active_file].head.asn &&
        !(is_archive && last_arch_log.asn >= ogx->files[ogx->active_file].head.asn - 1)) ||
        rcy_point.asn > logfile->head.asn) {
        OG_LOG_RUN_ERR("[LOG] check log asn failed, rcy_point[%u], online log start[%u] end[%u], last arch log[%u]",
            rcy_point.asn, ogx->files[ogx->active_file].head.asn, logfile->head.asn, last_arch_log.asn);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

uint32 log_get_count(knl_session_t *session)
{
    uint32 count = 0;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);
    uint32 hwm = logfile_set->logfile_hwm;
    for (uint32 i = 0; i < hwm; i++) {
        log_file_t *logfile = &logfile_set->items[i];

        if (!LOG_IS_DROPPED(logfile->ctrl->flg)) {
            count++;
        }
    }

    return count;
}

bool32 log_point_equal(log_point_t *point, log_context_t *redo_ctx)
{
    log_file_t *curr_file = &redo_ctx->files[redo_ctx->curr_file];
    uint32 block_id = point->block_id;

    if (block_id == 0) {
        block_id = 1;
    }

    bool32 is_equal = ((point->rst_id == curr_file->head.rst_id) && (point->asn == curr_file->head.asn) &&
                ((uint64)block_id * curr_file->ctrl->block_size >= curr_file->head.write_pos));
    return is_equal;
}

void log_get_curr_rstid_asn(knl_session_t *session, uint32 *rst_id, uint32 *asn)
{
    *rst_id = (uint32)session->kernel->redo_ctx.curr_point.rst_id;
    *asn = session->kernel->redo_ctx.curr_point.asn;
}

status_t log_set_file_asn(knl_session_t *session, uint32 asn, uint32 log_first)
{
    database_t *db = &session->kernel->db;
    core_ctrl_t *core = &db->ctrl.core;
    log_context_t *ogx = &session->kernel->redo_ctx;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);
    log_file_ctrl_t *log_file = logfile_set->items[dtc_my_ctrl(session)->log_first].ctrl;
    log_file_head_t tmp_head;
    log_file_head_t *head = &tmp_head;
    int32 handle = OG_INVALID_HANDLE;

    if (cm_open_device(log_file->name, log_file->type, knl_redo_io_flag(session), &handle) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BACKUP] failed to open %s", log_file->name);
        return OG_ERROR;
    }

    if (cm_read_device(log_file->type, handle, 0, ogx->logwr_head_buf,
        CM_CALC_ALIGN(sizeof(log_file_head_t), log_file->block_size)) != OG_SUCCESS) {
        cm_close_device(log_file->type, &handle);
        OG_LOG_RUN_ERR("[BACKUP] failed to read log head %s", log_file->name);
        return OG_ERROR;
    }

    errno_t ret = memcpy_sp(head, sizeof(log_file_head_t), ogx->logwr_head_buf, sizeof(log_file_head_t));
    knl_securec_check(ret);

    if (log_first == OG_INVALID_ID32) {
        head->first = OG_INVALID_ID64;
        head->last = OG_INVALID_ID64;
        head->write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), log_file->block_size);
    }
    head->asn = asn;
    head->block_size = log_file->block_size;
    head->rst_id = core->resetlogs.rst_id;
    head->cmp_algorithm = COMPRESS_NONE;
    log_calc_head_checksum(session, head);

    ret = memcpy_sp(ogx->logwr_head_buf, log_file->block_size, head, sizeof(log_file_head_t));
    knl_securec_check(ret);

    if (cm_write_device(log_file->type, handle, 0, ogx->logwr_head_buf,
                        CM_CALC_ALIGN(sizeof(log_file_head_t), log_file->block_size)) != OG_SUCCESS) {
        cm_close_device(log_file->type, &handle);
        OG_LOG_RUN_ERR("[BACKUP] failed to write %s", log_file->name);
        return OG_ERROR;
    }

    if (ENABLE_PARA_LOG_FLUSH(session) && para_log_fredosync(log_file->type, handle) != OG_SUCCESS) {
        cm_close_device(log_file->type, &handle);
        OG_LOG_RUN_ERR("[BACKUP] failed to fdatasync %s", log_file->name);
        return OG_ERROR;
    }

    cm_close_device(log_file->type, &handle);
    return OG_SUCCESS;
}

static void log_reset_log_head(knl_session_t *session, log_file_t *logfile)
{
    errno_t ret = memset_s(&logfile->head, sizeof(log_file_head_t), 0, sizeof(log_file_head_t));
    knl_securec_check(ret);
    log_flush_head(session, logfile);
}

status_t log_reset_logfile(knl_session_t *session, uint32 asn, uint32 log_first)
{
    uint32 curr = log_first;

    for (uint32 i = 0; i < dtc_my_ctrl(session)->log_hwm; i++) {
        log_file_t *logfile = &MY_LOGFILE_SET(session)->items[i];
        log_file_ctrl_t *logfile_ctrl = logfile->ctrl;
        if (LOG_IS_DROPPED(logfile_ctrl->flg)) {
            logfile_ctrl->status = LOG_FILE_INACTIVE;
            continue;
        }

        if (curr == OG_INVALID_ID32 || curr == i) {
            curr = i;
            dtc_my_ctrl(session)->log_first = i;
            dtc_my_ctrl(session)->log_last = i;
            logfile_ctrl->status = LOG_FILE_CURRENT;
        } else {
            logfile_ctrl->status = LOG_FILE_INACTIVE;
        }
        logfile_ctrl->archived = OG_FALSE;
        if (db_save_log_ctrl(session, i, session->kernel->id) != OG_SUCCESS) {
            CM_ABORT(0, "[BACKUP] ABORT INFO: save core control file failed when restore log files");
        }
    }

    knl_panic_log(curr < dtc_my_ctrl(session)->log_hwm,
                  "curr position is more than core's log_hwm, panic info: curr position %u log_hwm %u", curr,
                  dtc_my_ctrl(session)->log_hwm);

    if (log_set_file_asn(session, asn, log_first) != OG_SUCCESS) {
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

void log_reset_inactive_head(knl_session_t *session)
{
    for (uint32 i = 0; i < dtc_my_ctrl(session)->log_hwm; i++) {
        log_file_t *logfile = &MY_LOGFILE_SET(session)->items[i];

        if (LOG_IS_DROPPED(logfile->ctrl->flg)) {
            continue;
        }

        if (logfile->ctrl->status == LOG_FILE_INACTIVE) {
            log_reset_log_head(session, logfile);
        }
    }
}

status_t log_prepare_for_pitr(knl_session_t *se)
{
    arch_ctrl_t *last = arch_get_last_log(se);
    uint32 rst_id = se->kernel->db.ctrl.core.resetlogs.rst_id;
    uint32 archive_asn = last->asn + 1;

    if (arch_try_regist_archive(se, rst_id, &archive_asn) != OG_SUCCESS) {
        return OG_ERROR;
    }

    uint32 max_asn;
    if (arch_try_arch_redo_by_nodeid(se, &max_asn, se->kernel->id) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (max_asn >= archive_asn) {
        archive_asn = max_asn + 1;
    }

    if (log_reset_logfile(se, archive_asn, OG_INVALID_ID32) != OG_SUCCESS) {
        return OG_ERROR;
    }
    log_reset_inactive_head(se);

    return OG_SUCCESS;
}

bool32 log_need_realloc_buf(log_batch_t *batch, aligned_buf_t *buf, const char *name, int64 new_size)
{
    if (batch->head.magic_num != LOG_MAGIC_NUMBER) {
        return OG_FALSE;
    }
    if (batch->space_size > OG_MAX_BATCH_SIZE) {
        return OG_FALSE;
    }
    if (batch->space_size <= buf->buf_size) {
        return OG_FALSE;
    }

    if (cm_aligned_realloc(new_size, name, buf) != OG_SUCCESS) {
        CM_ABORT(0, "ABORT INFO: malloc redo buf fail.");
    }
    return OG_TRUE;
}

status_t log_get_file_offset(knl_session_t *session, const char *file_name, aligned_buf_t *buf, uint64 *offset,
    uint64 *latest_lfn, uint64 *last_scn)
{
    log_file_head_t head;
    int32 handle = OG_INVALID_HANDLE;
    bool32 finished = OG_FALSE;
    uint64 size;
    uint64 remain_size;
    char *read_buf = buf->aligned_buf;
    uint64 buf_size = buf->buf_size;
    bool32 first_batch = OG_TRUE;
    device_type_t type = cm_device_type(file_name);

    if (log_get_file_head(file_name, &head) != OG_SUCCESS) {
        return OG_ERROR;
    }

    bool32 compressed = (head.cmp_algorithm == COMPRESS_ZSTD);
    if (cm_open_device(file_name, type, knl_arch_io_flag(session, compressed), &handle) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[LOG] failed to open %s ", file_name);
        return OG_ERROR;
    }

    /*
     * The handle may be a remote DSS/RAW device (e.g. +vg2/redo01.dat on a
     * cluster standby), so the size must be queried through the device layer
     * (cm_get_size_device -> dss_fseek).  A plain local lseek64
     * (cm_file_size) on such a remote handle always fails with EBADF and
     * sends the standby replay reader into an open/size/close error loop
     * (observed right after BUILD STANDBY DATABASE transfers the redo files).
     */
    int64 file_size = -1;
    if (cm_get_size_device(type, handle, &file_size) != OG_SUCCESS || file_size == -1) {
        cm_close_device(type, &handle);
        OG_LOG_RUN_ERR("[LOG] failed to get %s size ", file_name);
        OG_THROW_ERROR(ERR_SEEK_FILE, 0, SEEK_END, errno);
        return OG_ERROR;
    }

    *offset = CM_CALC_ALIGN(sizeof(log_file_head_t), (uint32)head.block_size);
    *last_scn = OG_INVALID_ID64;
    *latest_lfn = 0;

    while (1) {
        size = (uint64)file_size - *offset;
        size = size > buf_size ? buf_size : size;
        if (finished || size == 0) {
            break;
        }

        if (cm_read_device(type, handle, *offset, read_buf, size) != OG_SUCCESS) {
            cm_close_device(type, &handle);
            return OG_ERROR;
        }

        log_batch_t *batch = (log_batch_t *)read_buf;
        if (log_need_realloc_buf(batch, buf, "log buffer", OG_MAX_BATCH_SIZE + SIZE_K(4))) {
            read_buf = buf->aligned_buf;
            buf_size = buf->buf_size;
            continue;
        }
        log_batch_tail_t *tail = (log_batch_tail_t *)((char *)batch + batch->size - sizeof(log_batch_tail_t));

        if (first_batch && !DB_IS_RAFT_ENABLED(session->kernel) &&
            (batch->head.point.asn != head.asn || batch->head.point.rst_id != head.rst_id)) {
            *offset = CM_CALC_ALIGN(sizeof(log_file_head_t), (uint32)head.block_size);
            cm_close_device(type, &handle);
            OG_LOG_DEBUG_INF("[LOG] no need to repair file offset for %s, "
                             "batch rstid/asn [%u/%u], file head rstid/asn [%u/%u]",
                             file_name, batch->head.point.rst_id, batch->head.point.asn, head.rst_id, head.asn);
            return OG_SUCCESS;
        }

        remain_size = size;
        while (remain_size >= sizeof(log_batch_t)) {
            if (remain_size < batch->space_size || !rcy_validate_batch(batch, tail) ||
                batch->head.point.rst_id != head.rst_id ||
                (*latest_lfn != 0 && batch->head.point.lfn != *latest_lfn + 1)) {
                finished = OG_TRUE;
                OG_LOG_RUN_INF("[LOG] log %s [%u-%u] offset %llu invalid batch size %u "
                               "head [%llu/%u-%u/%llu/%llu] latest_lfn %llu",
                               file_name, head.rst_id, head.asn, *offset, batch->size, batch->head.magic_num,
                               batch->head.point.rst_id, batch->head.point.asn,
                               (uint64)batch->head.point.lfn, batch->raft_index, *latest_lfn);

                break;
            }

            first_batch = OG_FALSE;
            *latest_lfn = batch->head.point.lfn;
            *last_scn = batch->scn;
            *offset += batch->space_size;
            remain_size -= batch->space_size;
            batch = (log_batch_t *)((char *)batch + batch->space_size);
            tail = (log_batch_tail_t *)((char *)batch + batch->size - sizeof(log_batch_tail_t));
            if (remain_size < batch->space_size) {
                break;
            }
        }
    }

    cm_close_device(type, &handle);
    return OG_SUCCESS;
}

status_t log_repair_file_offset(knl_session_t *session, log_file_t *file)
{
    uint64 latest_lfn;
    aligned_buf_t log_buf;

    if (cm_aligned_malloc((int64)LOG_LGWR_BUF_SIZE(session), "log buffer", &log_buf) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[LOG] failed to alloc log buffer with size %u", (uint32)LOG_LGWR_BUF_SIZE(session));
        return OG_ERROR;
    }

    if (log_get_file_offset(session, file->ctrl->name, &log_buf, (uint64 *)&file->head.write_pos,
        &latest_lfn, &file->head.last) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[LOG] failed to get online log %s write pos", file->ctrl->name);
        cm_aligned_free(&log_buf);
        return OG_ERROR;
    }
    cm_aligned_free(&log_buf);
    return OG_SUCCESS;
}

log_group_t *log_fetch_group(log_context_t *ogx, log_cursor_t *cursor)
{
    uint32 i;
    uint32 id;
    log_group_t *group;
    log_group_t *group_cmp = NULL;

    id = 0;
    group = CURR_GROUP(cursor, 0);

    for (i = 1; i < cursor->part_count; i++) {
        if (group == NULL) {
            group = CURR_GROUP(cursor, i);
            id = i;
            continue;
        }

        group_cmp = CURR_GROUP(cursor, i);
        if (group_cmp == NULL) {
            continue;
        }

        if (group->lsn > group_cmp->lsn) {
            group = group_cmp;
            id = i;
        }
    }

    if (group == NULL) {
        return NULL;
    }

    cursor->offsets[id] += LOG_GROUP_ACTUAL_SIZE(group);
    return group;
}

status_t log_get_file_head(const char *file_name, log_file_head_t *head)
{
    int32 handle = OG_INVALID_HANDLE;
    device_type_t type = cm_device_type(file_name);
    aligned_buf_t read_buf = { 0 };

    if (cm_open_device(file_name, type, 0, &handle) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[LOG] failed to open %s", file_name);
        return OG_ERROR;
    }

    /*
     * RAW/ULOG devices require the read buffer to be 512B aligned; a stack
     * buffer is not guaranteed to be aligned, so use an aligned heap buffer.
     */
    if (cm_aligned_malloc(CM_CALC_ALIGN(sizeof(log_file_head_t), FILE_BLOCK_SIZE), "log file head",
                          &read_buf) != OG_SUCCESS) {
        cm_close_device(type, &handle);
        OG_LOG_RUN_ERR("[LOG] failed to alloc buffer for %s", file_name);
        return OG_ERROR;
    }

    if (cm_read_device(type, handle, 0, read_buf.aligned_buf,
                       CM_CALC_ALIGN(sizeof(log_file_head_t), FILE_BLOCK_SIZE)) != OG_SUCCESS) {
        cm_aligned_free(&read_buf);
        cm_close_device(type, &handle);
        OG_LOG_RUN_ERR("[LOG] failed to read %s", file_name);
        return OG_ERROR;
    }

    errno_t err = memcpy_sp(head, sizeof(log_file_head_t), read_buf.aligned_buf, sizeof(log_file_head_t));
    knl_securec_check(err);
    cm_aligned_free(&read_buf);
    cm_close_device(type, &handle);
    return OG_SUCCESS;
}

void log_set_logfile_writepos(knl_session_t *session, log_file_t *file, uint64 offset)
{
    cm_latch_x(&file->latch, session->id, NULL);
    file->head.write_pos = offset;
    cm_unlatch(&file->latch, NULL);
}
