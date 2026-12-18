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
#include "knl_database.h"
#include "repl_log_replay.h"
#include "cm_log.h"
#include "cm_file.h"
#include "cm_dbs_ulog.h"
#include "knl_context.h"
#include "dtc_database.h"
#include "dtc_dls.h"
#include "dtc_recovery.h"
#include "knl_redo_source.h"
#include "knl_redo_mailbox.h"
#include "dtc_switchover.h"

#define REPLAY_FAIL_THRESHOLD  100
#define LOAD_FAIL_THRESHOLD    10
#define STANDBY_LRPL_BATCH_WAIT_US MICROSECS_PER_SECOND
#define STANDBY_LRPL_BATCH_CHECK_SLEEP_MS 100
#define STANDBY_LRPL_BATCH_SIZE_BYTES (100ULL * 1024ULL * 1024ULL)

/*
 * redo apply from file routine, including from archive files and log files
 * @param kernel session, log point, data size, need more log flag
 */
static status_t lrpl_replay(knl_session_t *session, log_point_t *point, uint32 data_size,
    log_batch_t *batch, uint32 block_size)
{
    bool32 need_more = OG_FALSE;
    bool32 replay_fail = OG_FALSE;
    lrpl_context_t *ogx = &session->kernel->lrpl_ctx;

    if (rcy_replay(session, point, data_size, batch, block_size, &need_more, &replay_fail, OG_FALSE) != OG_SUCCESS) {
        OG_LOG_RUN_INF("[Log Replayer] failed to replay log at point [%u-%u/%u/%llu]",
                       point->rst_id, point->asn, point->block_id, (uint64)point->lfn);
        return OG_ERROR;
    }

    if (replay_fail) {
        if (ogx->replay_fail_cnt < REPLAY_FAIL_THRESHOLD) {
            ogx->replay_fail_cnt++;
        }
    } else {
        ogx->replay_fail_cnt = 0;
    }

    if (!need_more) {
        OG_LOG_RUN_INF("[Log Replayer] failed to replay log at point [%u-%u/%u/%llu], no more log needed",
                       point->rst_id, point->asn, point->block_id, (uint64)point->lfn);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static bool32 lrpl_check_gap_exist(knl_session_t *session, log_point_t *point)
{
    uint32 file_id;

    log_lock_logfile(session);
    file_id = log_get_id_by_asn(session, (uint32)point->rst_id, point->asn, NULL);
    if (file_id == OG_INVALID_ID32) {
        log_unlock_logfile(session);
        return OG_TRUE;
    }

    log_unlatch_file(session, file_id);
    log_unlock_logfile(session);
    return OG_FALSE;
}

status_t lrpl_prepare_archfile(knl_session_t *session, log_point_t *point, bool32 *reset)
{
    lrpl_context_t *lrpl_ctx = &session->kernel->lrpl_ctx;
    rbp_aly_ctx_t *aly_ctx = &session->kernel->rbp_aly_ctx;
    thread_t *thread = SESSION_IS_LOG_ANALYZE(session) ? &aly_ctx->thread : &lrpl_ctx->thread;
    char arch_name[OG_FILE_NAME_BUFFER_SIZE] = {0};
    lftc_task_handle_t task_handle;
    bool32 fetch_done = OG_FALSE;

    *reset = OG_FALSE;

    bool32 file_exist = arch_get_archived_log_name(session, (uint32)point->rst_id, point->asn, ARCH_DEFAULT_DEST,
                                                   arch_name, OG_FILE_NAME_BUFFER_SIZE, session->kernel->id);
    if (file_exist && cm_file_exist(arch_name)) {
        return OG_SUCCESS;
    }

    arch_set_archive_log_name(session, (uint32)point->rst_id, point->asn, ARCH_DEFAULT_DEST, arch_name,
                              OG_FILE_NAME_BUFFER_SIZE, session->kernel->id);

    if (cm_file_exist(arch_name)) {
        return OG_SUCCESS;
    }
    OG_LOG_RUN_INF("[%s] Archive log %s not found, start to fetch it from primary.",
        LRPL_OR_RBPALY(session), arch_name);

    if (lftc_clt_create_task(session, (uint32)point->rst_id, point->asn, arch_name, &task_handle) != OG_SUCCESS) {
        return OG_ERROR;
    }

    for (;;) {
        if (thread->closed) {
            return OG_ERROR;
        }

        if (lftc_clt_task_running(session, &task_handle, &fetch_done)) {
            cm_sleep(100);
            continue;
        }

        if (fetch_done || session->kernel->lftc_client_ctx.arch_lost) {
            lrpl_ctx->has_gap = session->kernel->lftc_client_ctx.arch_lost;
            break;
        }

        // Check replay point is in online
        uint32 file_id = log_get_id_by_asn(session, (uint32)point->rst_id, point->asn, NULL);
        if (file_id != OG_INVALID_ID32) {
            log_unlatch_file(session, file_id);
            *reset = OG_TRUE;
            *point = session->kernel->redo_ctx.curr_point;
            return OG_SUCCESS;
        }

        // Check whether restlog has changed.
        if (point->rst_id < session->kernel->db.ctrl.core.resetlogs.rst_id &&
            point->asn > session->kernel->db.ctrl.core.resetlogs.last_asn) {
            OG_LOG_RUN_INF("[%s] point rstid/asn [%u/%u], resetlogs rstid/last_asn [%u/%u], "
                "curr_file rstid/asn [%u/%u], current point [%u-%u/%u/%llu]",
                LRPL_OR_RBPALY(session),
                point->rst_id, point->asn, session->kernel->db.ctrl.core.resetlogs.rst_id,
                session->kernel->db.ctrl.core.resetlogs.last_asn,
                session->kernel->redo_ctx.files[session->kernel->redo_ctx.curr_file].head.rst_id,
                session->kernel->redo_ctx.files[session->kernel->redo_ctx.curr_file].head.asn,
                session->kernel->redo_ctx.curr_point.rst_id, session->kernel->redo_ctx.curr_point.asn,
                session->kernel->redo_ctx.curr_point.block_id,
                (uint64)session->kernel->redo_ctx.curr_point.lfn);
            *reset = OG_TRUE;
            *point = session->kernel->redo_ctx.curr_point;
            return OG_SUCCESS;
        }

        if (knl_failover_triggered(session->kernel)) {
            lrpl_ctx->has_gap = lrpl_check_gap_exist(session, point);
            return OG_ERROR;
        }

        // Sleep 3 seconds and retry
        cm_sleep(3000);

        arch_set_archive_log_name(session, (uint32)point->rst_id, point->asn, ARCH_DEFAULT_DEST, arch_name,
                                  OG_FILE_NAME_BUFFER_SIZE, session->kernel->id);
        if (cm_file_exist(arch_name)) {
            OG_LOG_RUN_INF("[Log Replayer] Archive log %s already exists", arch_name);
            return OG_SUCCESS;
        }

        if (lftc_clt_create_task(session, (uint32)point->rst_id, point->asn,
            arch_name, &task_handle) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

static inline void lrpl_switch_buf(lrpl_context_t *lrpl_ctx, rcy_context_t *rcy_ctx)
{
    if (rcy_ctx->paral_rcy) {
        if (rcy_ctx->swich_buf) {
            lrpl_ctx->read_buf = &rcy_ctx->read_buf2;
        } else {
            lrpl_ctx->read_buf = &rcy_ctx->read_buf;
        }
        rcy_ctx->swich_buf = !rcy_ctx->swich_buf;
    }
}

static bool32 lrpl_need_realloc_buf(log_batch_t *batch, lrpl_context_t *lrpl_ctx, rcy_context_t *rcy_ctx)
{
    if (rcy_ctx->paral_rcy) {
        if (rcy_ctx->swich_buf) {
            if (log_need_realloc_buf(batch, &rcy_ctx->read_buf, "rcy", OG_MAX_BATCH_SIZE)) {
                lrpl_ctx->read_buf = &rcy_ctx->read_buf;
                return OG_TRUE;
            }
        } else {
            if (log_need_realloc_buf(batch, &rcy_ctx->read_buf2, "rcy second buf", OG_MAX_BATCH_SIZE)) {
                lrpl_ctx->read_buf = &rcy_ctx->read_buf2;
                return OG_TRUE;
            }
        }
    } else {
        if (log_need_realloc_buf(batch, &rcy_ctx->read_buf, "rcy", OG_MAX_BATCH_SIZE)) {
            lrpl_ctx->read_buf = &rcy_ctx->read_buf;
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static bool32 lrpl_archive_pending(knl_session_t *session, const log_point_t *point)
{
    char name[OG_FILE_NAME_BUFFER_SIZE] = {0};
    if (!arch_get_archived_log_name(session, point->rst_id, point->asn, ARCH_DEFAULT_DEST,
                                   name, sizeof(name), session->kernel->id)) {
        arch_set_archive_log_name(session, point->rst_id, point->asn, ARCH_DEFAULT_DEST,
                                  name, sizeof(name), session->kernel->id);
    }
    if (!cm_exist_device(arch_get_device_type(name), name)) {
        return OG_FALSE;
    }
    log_file_head_t head;
    if (log_get_file_head(name, &head) != OG_SUCCESS ||
        log_verify_head_checksum(session, &head, name) != OG_SUCCESS || head.block_size <= 0 ||
        head.rst_id != point->rst_id || head.asn != point->asn) {
        return OG_TRUE; /* let loading report the error; never declare caught up */
    }
    return head.write_pos > (uint64)MAX(point->block_id, 1) * head.block_size;
}

static uint32 lrpl_select_logfile(knl_session_t *session, log_point_t *point, bool32 *is_current)
{
    log_context_t *log = &session->kernel->redo_ctx;
    log_lock_logfile(session);
    uint32 file_id = log_get_id_by_asn(session, point->rst_id, point->asn, is_current);
    log_unlock_logfile(session);
    if (file_id != OG_INVALID_ID32 && !cm_dbs_is_enable_dbs()) {
        log_file_t *file = &log->files[file_id];
        if (file->head.write_pos <= (uint64)MAX(point->block_id, 1) * file->ctrl->block_size) {
            log_unlatch_file(session, file_id);
            if (lrpl_archive_pending(session, point)) {
                *is_current = OG_FALSE;
                return OG_INVALID_ID32; /* installed archive fills the online tail */
            }
            /* File state may have changed during archive I/O. */
            log_lock_logfile(session);
            file_id = log_get_id_by_asn(session, point->rst_id, point->asn, is_current);
            log_unlock_logfile(session);
        }
    }
    return file_id;
}

static status_t lrpl_load(knl_session_t *session, log_point_t *point, uint32 *data_size, uint32 *block_size)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    lrpl_context_t *ogx = &session->kernel->lrpl_ctx;
    log_context_t *log = &session->kernel->redo_ctx;
    bool32 dual_cluster = db_dual_cluster_enabled(session);
    lrcv_context_t *lrcv = dual_cluster ? NULL : lrcv_get_local_stream(session);
    if (!dual_cluster && lrcv == NULL) {
        OG_LOG_RUN_WAR("[Log Replayer] local redo stream is not connected");
        return OG_ERROR;
    }
    uint32 file_id = OG_INVALID_ID32;
    rcy->loading_curr_file = OG_FALSE;

    if (dual_cluster) {
        file_id = lrpl_select_logfile(session, point, &rcy->loading_curr_file);
    } else if (!lrcv->wait_info.waiting) {
        /* During a legacy log switch wait, catch up from the archive instead. */
        log_lock_logfile(session);
        file_id = log_get_id_by_asn(session, point->rst_id, point->asn, &rcy->loading_curr_file);
        log_unlock_logfile(session);
    }

    if (file_id == OG_INVALID_ID32) {
        bool32 reset = OG_FALSE;
        if (lrpl_prepare_archfile(session, point, &reset) != OG_SUCCESS) {
            OG_LOG_RUN_INF("[Log Replayer] failed to prepare archive log at point [%u-%u/%u/%llu]",
                point->rst_id, point->asn, point->block_id, (uint64)point->lfn);
            return OG_ERROR;
        }

        if (reset) {
            log_file_t *current = &log->files[log->curr_file];
            rcy->loading_curr_file = dual_cluster ? LOG_POINT_FILE_EQUAL(*point, current->head) :
                lrcv->wait_info.waiting;
            return OG_SUCCESS;
        }

        if (rcy_load_from_arch(session, point, data_size, &rcy->arch_file, ogx->read_buf) != OG_SUCCESS) {
            OG_LOG_RUN_INF("[Log Replayer] failed to load archive log at point [%u-%u/%u/%llu]",
                point->rst_id, point->asn, point->block_id, (uint64)point->lfn);
            return OG_ERROR;
        }
        *block_size = (uint32)rcy->arch_file.head.block_size;
    } else {
        /*
         * Close archive logfile descriptor as soon as possible,
         * to free disk space after it has been cleaned automatically.
         */
        cm_close_file(rcy->arch_file.handle);
        rcy->arch_file.handle = OG_INVALID_HANDLE;

        /* rcy->read_buf.buf_size <= 64M, cannot overflow */
        if (rcy_load_from_online(session, file_id, point, data_size, ogx->log_handle + file_id,
                                 ogx->read_buf) != OG_SUCCESS) {
            OG_LOG_RUN_INF("[Log Replayer] failed to load online log[%u] at point [%u-%u/%u/%llu]",
                file_id, point->rst_id, point->asn, point->block_id, (uint64)point->lfn);
            return OG_ERROR;
        }
        *block_size = log->files[file_id].ctrl->block_size;
    }

    return OG_SUCCESS;
}

static status_t lrpl_do_replay(knl_session_t *session, log_point_t *point, uint32 data_size,
    log_batch_t *batch, uint32 block_size)
{
    lrpl_context_t *ogx = &session->kernel->lrpl_ctx;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    date_t start_time = g_timer()->now;
    status_t status;

    rcy->last_lrpl_time = start_time;

    if (rcy->paral_rcy) {
        rcy_wait_preload_complete(session);
        rcy->wait_stats_view[PRELOAD_WAIT_TIME] = (uint64)(g_timer()->now - start_time) / MILLISECS_PER_SECOND;

        rcy_wait_replay_complete(session);
        if (rcy->last_point.asn != OG_INVALID_ASN) {
            ckpt_set_trunc_point(session, &rcy->last_point);

        }
    }

    rcy->wait_stats_view[PARAL_PROC_WAIT_TIME] = (uint64)(g_timer()->now - start_time) / MILLISECS_PER_SECOND;
    start_time = g_timer()->now;
    rcy->add_page_time = 0;
    rcy->add_bucket_time = 0;

    rcy->curr_group = rcy->group_list;
    rcy->curr_group_id = 0;
    /*
     * data_size less than 0.9 * buf_size, means no more log to relpay. When switch log file, the log tail is also
     * less than buf_size, but mostly log tail > 0.9 * buf_size
     */
    rcy->replay_no_lag = (data_size < RCY_NO_LAG_TRESHOLD(ogx->read_buf->buf_size));
    status = lrpl_replay(session, point, data_size, batch, block_size);

    rcy->wait_stats_view[GROUP_ANALYZE_TIME] = (uint64)(g_timer()->now - start_time) / MILLISECS_PER_SECOND;
    rcy->wait_stats_view[ADD_PAGE_TIME] = (uint64)rcy->add_page_time / MILLISECS_PER_SECOND;
    rcy->wait_stats_view[ADD_BUCKET_TIME] = (uint64)rcy->add_bucket_time / MILLISECS_PER_SECOND;

    rcy->last_point = *point;

    return status;
}

static void inline lrpl_record_load_err(lrpl_context_t *lrpl_ctx)
{
    if (lrpl_ctx->load_fail_cnt < LOAD_FAIL_THRESHOLD) {
        lrpl_ctx->load_fail_cnt++;
    }

    if (lrpl_ctx->load_fail_cnt >= LOAD_FAIL_THRESHOLD) {
        cm_reset_error();
        OG_LOG_RUN_ERR("[Log Replayer] log loading failures is %u, need repair", lrpl_ctx->load_fail_cnt);
    }
}

static status_t lrpl_perform(knl_session_t *session, log_point_t *point)
{
    uint32 data_size = 0;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    lrpl_context_t *ogx = &session->kernel->lrpl_ctx;
    log_batch_t *batch = NULL;
    date_t start_time = g_timer()->now;
    date_t curr_time;
    uint32 block_size = 0;

    lrpl_switch_buf(ogx, rcy);

    if (lrpl_load(session, point, &data_size, &block_size) != OG_SUCCESS) {
        lrpl_record_load_err(ogx);
        return OG_ERROR;
    }

    ogx->load_fail_cnt = 0;
    batch = (log_batch_t *)ogx->read_buf->aligned_buf;
    if (lrpl_need_realloc_buf(batch, ogx, rcy)) {
        rcy_wait_replay_complete(session);
        return OG_SUCCESS;
    }

    curr_time = g_timer()->now;
    rcy->wait_stats_view[READ_LOG_TIME] = (uint64)(curr_time - start_time) / MILLISECS_PER_SECOND;
    rcy->wait_stats_view[READ_LOG_SIZE] = data_size / SIZE_M(1);
    rcy->wait_stats_view[REPALY_SPEED] = (uint64)data_size * MICROSECS_PER_SECOND / SIZE_M(1)
                                         / MAX(curr_time - rcy->last_lrpl_time, 1);
    
    if (lrpl_do_replay(session, point, data_size, batch, block_size) != OG_SUCCESS) {
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static bool32 lrpl_need_replay_legacy(knl_session_t *session, log_point_t *point)
{
    log_context_t *redo_ctx = &session->kernel->redo_ctx;
    lrcv_context_t *lrcv = lrcv_get_local_stream(session);
    if (lrcv == NULL) {
        return OG_FALSE;
    }
    log_file_t *file = &redo_ctx->files[redo_ctx->curr_file];
    log_point_t *flush_point = &lrcv->flush_point;
    log_point_t *primary_point = &lrcv->primary_curr_point;
    log_point_t *wait_point = &lrcv->wait_info.wait_point;

    if (db_terminate_lfn_reached(session, point->lfn)) {
        return OG_FALSE;
    }

    // If standby is waiting for log switch, replay point should stop at wait point.
    if (lrcv->wait_info.waiting && log_cmp_point(point, wait_point) == 0) {
        return OG_FALSE;
    }

    if (session->kernel->rcy_ctx.log_decrypt_failed) {
        return OG_FALSE;
    }

    // IF flush_point is valid, choose the latest log point to check whether LRPL has finished its work
    if (flush_point->asn != OG_INVALID_ASN && lrcv->status > LRCV_DISCONNECTED && lrcv->status != LRCV_NEED_REPAIR) {
        if (log_cmp_point(primary_point, flush_point) >= 0) {
            return (bool32)(log_cmp_point(point, primary_point) < 0 && !LOG_POINT_LFN_EQUAL(point, primary_point));
        } else {
            return (log_cmp_point(point, flush_point) < 0);
        }
    } else {  // Else need to use the latest log point on current log file to check
        // If status is LOG_FILE_INACTIVE, the asn is 0
        if (file != NULL && (file->ctrl->status == LOG_FILE_CURRENT || file->ctrl->status == LOG_FILE_ACTIVE)) {
            return !log_point_equal(point, redo_ctx);
        }

        return (log_cmp_point(point, flush_point) < 0);
    }
}

bool32 lrpl_need_replay(knl_session_t *session, log_point_t *point)
{
    if (!db_dual_cluster_enabled(session)) {
        return lrpl_need_replay_legacy(session, point);
    }
    if (db_terminate_lfn_reached(session, point->lfn) || session->kernel->rcy_ctx.log_decrypt_failed) {
        return OG_FALSE;
    }
    log_context_t *redo = &session->kernel->redo_ctx;
    bool32 pending = OG_FALSE;
    log_lock_logfile(session);
    for (uint32 i = 0; i < redo->logfile_hwm; i++) {
        log_file_t *file = &redo->files[i];
        if (LOG_IS_DROPPED(file->ctrl->flg) || file->head.asn == OG_INVALID_ASN ||
            file->head.write_pos <= CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size)) {
            continue;
        }
        log_point_t end = {0};
        end.rst_id = file->head.rst_id;
        end.asn = file->head.asn;
        end.block_id = (uint32)(file->head.write_pos / file->ctrl->block_size);
        if (log_cmp_point(point, &end) < 0) {
            pending = OG_TRUE;
            break;
        }
    }
    log_unlock_logfile(session);
    if (!pending && !cm_dbs_is_enable_dbs()) {
        /* A switch can be waiting on archived redo without any new online
         * bytes. Use installed archive contents, not the sender's position. */
        log_point_t next = *point;
        for (uint32 i = 0; i < 2; i++, next.asn++, next.block_id = 0) {
            if (lrpl_archive_pending(session, &next)) {
                pending = OG_TRUE;
                break;
            }
        }
    }
    return pending;
}

static inline uint16 lrpl_get_new_curr_fileid(knl_session_t *session, log_point_t *replay_point)
{
    log_context_t *redo_ctx = &session->kernel->redo_ctx;
    log_file_t *file = &redo_ctx->files[redo_ctx->curr_file];

    if (file->head.asn == OG_INVALID_ASN) {
        return redo_ctx->curr_file;
    }

    knl_panic(file->head.asn > replay_point->asn);
    return (redo_ctx->curr_file + redo_ctx->logfile_hwm - (file->head.asn - replay_point->asn) %
           redo_ctx->logfile_hwm) % redo_ctx->logfile_hwm;
}

static void lrpl_reset_single_loginfo(knl_session_t *session, uint32 file_id, uint32 replay_asn)
{
    log_context_t *redo_ctx = &session->kernel->redo_ctx;
    log_file_t *file = redo_ctx->files + file_id;
    uint64 start_pos;

    if (file->head.asn > replay_asn) {
        OG_LOG_RUN_INF("[Log Replayer] reset logfile [%d]-[%u/%u/%llu]",
            file_id, file->head.rst_id, file->head.asn, file->head.write_pos);

        start_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
        file->head.asn = OG_INVALID_ASN;
        redo_ctx->free_size += (file_id == redo_ctx->curr_file) ? (file->head.write_pos - start_pos) : 0;
        file->head.write_pos = start_pos;
        file->head.rcy_off = 0;
        file->ctrl->status = LOG_FILE_INACTIVE;
        file->ctrl->archived = OG_FALSE;
        log_flush_head(session, file);
        if (db_save_log_ctrl(session, file_id, session->kernel->id) != OG_SUCCESS) {
            CM_ABORT(0, "[Log Replayer] ABORT INFO: save control space file failed when reset log file");
        }
    }
}

static void lrpl_reset_loginfo(knl_session_t *session, uint32 replay_asn)
{
    log_context_t *redo_ctx = &session->kernel->redo_ctx;
    uint32 file_id = redo_ctx->active_file;

    log_lock_logfile(session);

    while (file_id != redo_ctx->curr_file) {
        lrpl_reset_single_loginfo(session, file_id, replay_asn);
        log_get_next_file(session, &file_id, OG_FALSE);
    }

    log_flush_head(session, redo_ctx->files + redo_ctx->curr_file);
    lrpl_reset_single_loginfo(session, redo_ctx->curr_file, replay_asn);

    log_unlock_logfile(session);
}

static bool32 lrpl_promote_keeps_file(const redo_mb_file_t *file, const log_point_t *point)
{
    return (file->flags & REDO_MB_FILE_READY) &&
        (file->rst_id < point->rst_id || (file->rst_id == point->rst_id && file->asn <= point->asn));
}

static bool32 lrpl_promote_can_reuse(const redo_mb_file_t *file, const log_point_t *persistent_rcy)
{
    if (persistent_rcy->asn == OG_INVALID_ASN || persistent_rcy->asn == OG_INVALID_ID32 ||
        persistent_rcy->rst_id > REDO_MB_RST_MAX) {
        return OG_FALSE;
    }
    if (file->flags & (REDO_MB_FILE_RETIRED | REDO_MB_FILE_DROPPED)) {
        return OG_FALSE;
    }
    if (file->committed_end == file->valid_begin && file->last_lfn == 0) {
        return OG_TRUE;
    }
    /* Applied redo may still have dirty pages. Require the durable checkpoint,
     * and retain its file even at EOF so restart can discover the successor. */
    return (file->flags & (REDO_MB_FILE_READY | REDO_MB_FILE_SEALED)) ==
        (REDO_MB_FILE_READY | REDO_MB_FILE_SEALED) && file->last_lfn != 0 &&
        file->last_lfn <= persistent_rcy->lfn &&
        (file->rst_id < persistent_rcy->rst_id ||
         (file->rst_id == persistent_rcy->rst_id && file->asn < persistent_rcy->asn));
}

static bool32 lrpl_promote_can_discard_tail(knl_session_t *session, const redo_mb_file_t *file,
    const log_point_t *cut, const log_point_t *persistent_rcy)
{
    /* Only explicit cluster failover accepts received redo beyond its frozen,
     * checkpointed cut. Ordinary slot recycling must retain its old rules. */
    return db_dual_cluster_enabled(session) && DB_IS_CLUSTER(session) &&
        !cm_dbs_is_enable_dbs() && dtc_failover_active() &&
        !session->kernel->lrpl_ctx.is_replaying && cut->rst_id == persistent_rcy->rst_id &&
        cut->asn == persistent_rcy->asn && cut->block_id == persistent_rcy->block_id &&
        cut->lfn == persistent_rcy->lfn && (file->flags & REDO_MB_FILE_READY) &&
        !(file->flags & (REDO_MB_FILE_RETIRED | REDO_MB_FILE_DROPPED)) &&
        file->rst_id == cut->rst_id && file->asn != OG_INVALID_ASN && file->asn != OG_INVALID_ID32 &&
        file->asn > cut->asn &&
        file->committed_end > file->valid_begin && file->last_lfn > cut->lfn;
}

static status_t lrpl_archive_promote_slot(knl_session_t *session, uint32 slot, const log_file_head_t *head)
{
    if (!session->kernel->arch_ctx.is_archive) {
        return OG_SUCCESS;
    }
    /* The standby archiver is stopped. Archive synchronously before reusing
     * a retained slot instead of waiting for a worker that cannot run. */
    log_file_t file = session->kernel->redo_ctx.files[slot];
    file.head = *head;
    aligned_buf_t log_buf, arch_buf;
    knl_compress_t compress_ctx = {0};
    OG_RETURN_IFERR(arch_redo_alloc_resource(session, &log_buf, &arch_buf, &compress_ctx));
    char name[OG_FILE_NAME_BUFFER_SIZE];
    arch_set_archive_log_name(session, head->rst_id, head->asn, ARCH_DEFAULT_DEST,
        name, sizeof(name), session->kernel->id);
    status_t status = arch_archive_file(session, arch_buf, &file, name, &compress_ctx);
    if (status == OG_SUCCESS) {
        if (DB_IS_CLUSTER(session) && !cm_dbs_is_enable_dbs()) {
            status = arch_try_record_promote_archinfo(session, ARCH_DEFAULT_DEST, name, &file.head, &arch_buf);
        } else {
            status = arch_try_record_archinfo(session, ARCH_DEFAULT_DEST, name, &file.head);
        }
    }
    cm_aligned_free(&log_buf);
    cm_aligned_free(&arch_buf);
    cm_aligned_free(&compress_ctx.compress_buf);
    knl_compress_free(DEFAULT_ARCH_COMPRESS_ALGO, &compress_ctx, OG_TRUE);
    return status;
}

/* This is deliberately separate from ordinary archive reset: failover must
 * reject an I/O error, including removal of an archive covering the cut ASN. */
static status_t lrpl_remove_tail_archives(knl_session_t *session, const log_point_t *cut)
{
    arch_proc_context_t *proc = &session->kernel->arch_ctx.arch_proc[0];
    uint32 start = arch_get_arch_start(session, session->kernel->id);
    uint32 end = arch_get_arch_end(session, session->kernel->id);
    status_t status = OG_SUCCESS;
    cm_spin_lock(&proc->record_lock, NULL);
    for (uint32 i = start; i != end; i = (i + 1) % OG_MAX_ARCH_NUM) {
        arch_ctrl_t *ctrl = db_get_arch_ctrl(session, i, session->kernel->id);
        if (ctrl->recid == 0 || ctrl->rst_id != cut->rst_id || ctrl->asn < cut->asn) {
            continue;
        }
        device_type_t type = arch_get_device_type(ctrl->name);
        if (cm_exist_device(type, ctrl->name) && cm_remove_device(type, ctrl->name) != OG_SUCCESS) {
            status = OG_ERROR;
            break;
        }
        proc->curr_arch_size -= arch_get_ctrl_real_size(ctrl);
        ctrl->recid = 0;
        if (db_save_arch_ctrl(session, i, session->kernel->id, start, end) != OG_SUCCESS) {
            status = OG_ERROR;
            break;
        }
    }
    if (status == OG_SUCCESS && proc->last_archived_log.rst_id == cut->rst_id &&
        proc->last_archived_log.asn >= cut->asn) {
        proc->last_archived_log.asn = cut->asn == 0 ? 0 : cut->asn - 1;
    }
    cm_spin_unlock(&proc->record_lock);
    return status;
}

static status_t lrpl_clear_promote_tail(knl_session_t *session, const redo_mb_snapshot_t *layout,
    log_file_head_t *heads, uint32 boundary, uint32 next, const log_point_t *cut)
{
    log_context_t *redo = &session->kernel->redo_ctx;
    aligned_buf_t buf;
    OG_RETURN_IFERR(cm_aligned_malloc(SIZE_M(1), "failover tail", &buf));
    status_t status = OG_SUCCESS;
    log_file_t *file = &redo->files[boundary];
    uint64 limit = (uint64)cut->block_id * file->ctrl->block_size;
    uint64 offset = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    uint64 last_lfn = cut->lfn;
    heads[boundary].first = OG_INVALID_ID64;
    heads[boundary].last = OG_INVALID_ID64;
    heads[boundary].first_lsn = 0;
    heads[boundary].last_lsn = 0;
    /* Read only batch headers in the already replayed prefix to rebuild its
     * end metadata. Never scan the discarded bytes to infer a new cut. */
    while (offset < limit) {
        status = cm_read_device(file->ctrl->type, file->handle, offset, buf.aligned_buf,
            file->ctrl->block_size);
        if (status != OG_SUCCESS) {
            break;
        }
        log_batch_t *batch = (log_batch_t *)buf.aligned_buf;
        if (batch->head.point.rst_id != cut->rst_id || batch->head.point.asn != cut->asn ||
            batch->space_size < file->ctrl->block_size ||
            batch->space_size % file->ctrl->block_size != 0 || batch->space_size > limit - offset) {
            status = OG_ERROR;
            break;
        }
        if (heads[boundary].first == OG_INVALID_ID64) {
            heads[boundary].first = batch->scn;
            heads[boundary].first_lsn = batch->lsn;
        }
        heads[boundary].last = batch->scn;
        heads[boundary].last_lsn = batch->lsn;
        last_lfn = batch->head.point.lfn;
        offset += batch->space_size;
    }
    if (status == OG_SUCCESS && (offset != limit || last_lfn != cut->lfn)) {
        status = OG_ERROR;
    }
    if (status == OG_SUCCESS) {
        status = lrpl_remove_tail_archives(session, cut);
    }
    /* A completed copy can exist before its archive control record is saved. */
    for (uint32 i = 0; status == OG_SUCCESS && session->kernel->arch_ctx.is_archive &&
        i < layout->file_hwm; i++) {
        const redo_mb_file_t *range = &layout->files[i];
        if (!(range->flags & REDO_MB_FILE_READY) || range->rst_id != cut->rst_id || range->asn < cut->asn) {
            continue;
        }
        char name[OG_FILE_NAME_BUFFER_SIZE];
        arch_set_archive_log_name(session, range->rst_id, range->asn, ARCH_DEFAULT_DEST,
            name, sizeof(name), session->kernel->id);
        device_type_t type = arch_get_device_type(name);
        if (cm_exist_device(type, name) && cm_remove_device(type, name) != OG_SUCCESS) {
            status = OG_ERROR;
        }
    }
    errno_t ret = memset_sp(buf.aligned_buf, SIZE_M(1), 0, SIZE_M(1));
    knl_securec_check(ret);
    for (uint32 i = 0; status == OG_SUCCESS && i < layout->file_hwm; i++) {
        file = &redo->files[i];
        if (LOG_IS_DROPPED(file->ctrl->flg) ||
            (i != boundary && i != next && lrpl_promote_keeps_file(&layout->files[i], cut))) {
            continue;
        }
        offset = i == boundary ? limit : CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
        /* Clear the entire remainder, not just a stop marker which a future
         * write could overwrite and expose another valid old batch. */
        while (offset < (uint64)file->ctrl->size) {
            int32 size = (int32)MIN((uint64)SIZE_M(1), (uint64)file->ctrl->size - offset);
            status = cm_write_device(file->ctrl->type, file->handle, offset, buf.aligned_buf, size);
            if (status != OG_SUCCESS) {
                break;
            }
            offset += size;
        }
        if (status == OG_SUCCESS) {
            status = cm_fsync_device(file->ctrl->type, file->handle);
        }
    }
    cm_aligned_free(&buf);
    return status;
}

static bool32 lrpl_promote_view_changed(const cluster_view_t *view)
{
    cluster_view_t current;
    rc_get_cluster_view(&current, OG_FALSE);
    return !current.is_stable || current.version != view->version || current.bitmap != view->bitmap;
}

static status_t lrpl_load_promote_layout(knl_session_t *session, const redo_mb_snapshot_t *layout,
    log_file_head_t *heads, uint32 *boundary, uint32 *next, bool32 *discard_tail)
{
    *discard_tail = OG_FALSE;
    log_context_t *redo_ctx = &session->kernel->redo_ctx;
    log_point_t rcy_point = dtc_my_ctrl(session)->rcy_point;
    log_point_t end = (layout->flags & REDO_MB_CONTINUOUS) ?
        layout->continuous_end : layout->receive_end;
    if (layout->file_hwm != redo_ctx->logfile_hwm || layout->file_hwm == 0 ||
        layout->current_file >= layout->file_hwm || layout->active_file >= layout->file_hwm ||
        layout->reuse.prepared || (layout->flags & REDO_MB_REBUILD) ||
        rcy_point.asn == OG_INVALID_ASN || rcy_point.asn == OG_INVALID_ID32 ||
        log_cmp_point(&rcy_point, &end) > 0 || rcy_point.lfn > end.lfn ||
        ((layout->flags & REDO_MB_FINAL) && rcy_point.lfn != layout->final_point.lfn)) {
        OG_LOG_RUN_ERR("[Log Replayer] invalid mailbox or replay boundary for promote, node=%u",
            session->kernel->id);
        return OG_ERROR;
    }

    *boundary = OG_INVALID_ID32;
    for (uint32 i = 0; i < layout->file_hwm; i++) {
        const redo_mb_file_t *range = &layout->files[i];
        log_file_t *file = &redo_ctx->files[i];
        if (LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }
        if (file->ctrl->block_size == 0 || file->ctrl->type == DEV_TYPE_ULOG ||
            (uint64)range->committed_end * file->ctrl->block_size > (uint64)file->ctrl->size) {
            return OG_ERROR;
        }
        if (!(range->flags & REDO_MB_FILE_READY)) {
            continue;
        }
        for (uint32 j = 0; j < i; j++) {
            if ((layout->files[j].flags & REDO_MB_FILE_READY) &&
                range->rst_id == layout->files[j].rst_id && range->asn == layout->files[j].asn) {
                OG_LOG_RUN_ERR("[Log Replayer] duplicate redo identity %u-%u in slots %u and %u",
                    range->rst_id, range->asn, j, i);
                return OG_ERROR;
            }
        }
        /* Use the source's published head, not the startup writer's cursor.
         * For sealed files, read and validate the head without modifying it. */
        if (i == layout->current_file) {
            heads[i] = *(const log_file_head_t *)layout->current_head;
        } else {
            aligned_buf_t buf;
            uint32 size = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
            OG_RETURN_IFERR(cm_aligned_malloc(size, "promote redo head", &buf));
            status_t status = cm_read_device(file->ctrl->type, file->handle, 0, buf.aligned_buf, size);
            if (status == OG_SUCCESS) {
                heads[i] = *(log_file_head_t *)buf.aligned_buf;
            }
            cm_aligned_free(&buf);
            OG_RETURN_IFERR(status);
        }
        if (log_verify_head_checksum(session, &heads[i], file->ctrl->name) != OG_SUCCESS ||
            heads[i].rst_id != range->rst_id || heads[i].asn != range->asn ||
            heads[i].block_size != file->ctrl->block_size) {
            OG_LOG_RUN_ERR("[Log Replayer] promote redo head conflicts with mailbox, slot=%u", i);
            return OG_ERROR;
        }
        heads[i].write_pos = (uint64)range->committed_end * file->ctrl->block_size;
        if (range->rst_id == rcy_point.rst_id && range->asn == rcy_point.asn &&
            range->valid_begin <= rcy_point.block_id && rcy_point.block_id <= range->committed_end) {
            *boundary = i;
        }
    }
    if (*boundary == OG_INVALID_ID32) {
        OG_LOG_RUN_ERR("[Log Replayer] mailbox does not cover replay boundary for promote");
        return OG_ERROR;
    }
    *next = (*boundary + 1) % layout->file_hwm;
    while (*next != *boundary && LOG_IS_DROPPED(redo_ctx->files[*next].ctrl->flg)) {
        *next = (*next + 1) % layout->file_hwm;
    }
    const redo_mb_file_t *candidate = &layout->files[*next];
    dtc_node_ctrl_t durable;
    OG_RETURN_IFERR(redo_mailbox_read_node(session, session->kernel->id, &durable));
    *discard_tail = lrpl_promote_can_discard_tail(session, candidate, &rcy_point, &durable.rcy_point);
    if (durable.log_hwm != layout->file_hwm || log_cmp_point(&durable.rcy_point, &rcy_point) > 0 ||
        durable.rcy_point.lfn > rcy_point.lfn || *next == *boundary ||
        (!lrpl_promote_can_reuse(candidate, &durable.rcy_point) && !*discard_tail)) {
        OG_LOG_RUN_ERR("[Log Replayer] no safe next redo slot after boundary slot %u", *boundary);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t lrpl_reset_logfile_for_promote(knl_session_t *session)
{
    uint64 epoch = session->kernel->db.ctrl.core.cluster_epoch;
    cluster_view_t view;
    bool32 distributed = session->kernel->attr.clustered && !DB_CLUSTER_NO_CMS;
    if (distributed) {
        rc_get_cluster_view(&view, OG_FALSE);
        if (!view.is_stable || !(view.bitmap & ((uint64)1 << session->kernel->id))) {
            return OG_EAGAIN;
        }
    }
    log_context_t *redo_ctx = &session->kernel->redo_ctx;
    log_point_t rcy_point = dtc_my_ctrl(session)->rcy_point;
    redo_mb_snapshot_t *layout = malloc(sizeof(*layout));
    log_file_head_t *heads = calloc(redo_ctx->logfile_hwm, sizeof(*heads));
    if (layout == NULL || heads == NULL) {
        free(layout);
        free(heads);
        return OG_ERROR;
    }
    /* Also exclude a receiver hosted on another standby node. A busy owner
     * is an incomplete handover, not permission to rewrite its file heads. */
    drlock_t *writer = &session->kernel->redo_source_ctx.writer_lock[session->kernel->id];
    bool32 local = DB_CLUSTER_NO_CMS || !session->kernel->attr.clustered;
    bool32 acquired = local ? cm_spin_try_lock(&writer->lock) : dls_spin_try_lock(session, writer);
    if (!acquired) {
        free(layout);
        free(heads);
        return OG_EAGAIN;
    }
    bool32 exists = OG_FALSE;
    bool32 discard_tail = OG_FALSE;
    uint32 boundary = OG_INVALID_ID32;
    uint32 next = OG_INVALID_ID32;
    status_t status = distributed && lrpl_promote_view_changed(&view) ? OG_EAGAIN :
        redo_mailbox_load(session, session->kernel->id, layout, &exists);
    status = status == OG_TIMEDOUT ? OG_EAGAIN : status;
    if (status == OG_SUCCESS) {
        status = exists ? lrpl_load_promote_layout(session, layout, heads, &boundary, &next, &discard_tail) : OG_ERROR;
    }
    if (status == OG_SUCCESS && (boundary >= layout->file_hwm || next >= layout->file_hwm)) {
        status = OG_ERROR;
    }
    if (status == OG_SUCCESS && !discard_tail &&
        layout->files[next].committed_end > layout->files[next].valid_begin) {
        status = lrpl_archive_promote_slot(session, next, &heads[next]);
    }
    if (status == OG_SUCCESS && distributed && lrpl_promote_view_changed(&view)) {
        status = OG_EAGAIN;
    }
    if (session->kernel->db.ctrl.core.cluster_epoch != epoch ||
        !DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
        status = OG_ERROR;
    }
    bool32 clear_tail = db_dual_cluster_enabled(session) && DB_IS_CLUSTER(session) &&
        !cm_dbs_is_enable_dbs() && dtc_failover_active();
    if (status == OG_SUCCESS && clear_tail) {
        dtc_node_ctrl_t durable;
        status = redo_mailbox_read_node(session, session->kernel->id, &durable);
        if (status == OG_SUCCESS && (session->kernel->lrpl_ctx.is_replaying ||
            durable.rcy_point.rst_id != rcy_point.rst_id || durable.rcy_point.asn != rcy_point.asn ||
            durable.rcy_point.block_id != rcy_point.block_id || durable.rcy_point.lfn != rcy_point.lfn)) {
            status = OG_ERROR;
        }
        if (status == OG_SUCCESS) {
            status = lrpl_clear_promote_tail(session, layout, heads, boundary, next, &rcy_point);
        }
    }
    if (status != OG_SUCCESS) {
        if (status != OG_EAGAIN) {
            OG_LOG_RUN_ERR("[Log Replayer] cannot adopt local redo layout at [%u-%u/%u/%llu]",
                rcy_point.rst_id, rcy_point.asn, rcy_point.block_id, (uint64)rcy_point.lfn);
        }
        if (local) {
            cm_spin_unlock(&writer->lock);
        } else {
            dls_spin_unlock(session, writer);
        }
        free(layout);
        free(heads);
        return status;
    }

    /* Validation above is read-only. Install the same snapshot only after
     * replay and receivers have stopped, before rollback can generate redo. */
    if (discard_tail) {
        OG_LOG_RUN_WAR("[Log Replayer] cluster failover discards unapplied tail in slot %u asn %u "
            "last_lfn=%llu beyond checkpointed cut [%u-%u/%u/%llu]",
            next, layout->files[next].asn, (uint64)layout->files[next].last_lfn,
            rcy_point.rst_id, rcy_point.asn, rcy_point.block_id, (uint64)rcy_point.lfn);
    }
    if (!clear_tail) {
        arch_reset_archfile(session, rcy_point.asn);
    }
    log_lock_logfile(session);
    redo_ctx->free_size = 0;
    for (uint32 i = 0; i < layout->file_hwm; i++) {
        log_file_t *file = &redo_ctx->files[i];
        if (LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }
        uint32 header = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
        if (lrpl_promote_keeps_file(&layout->files[i], &rcy_point)) {
            file->head = heads[i];
            file->ctrl->status = LOG_FILE_ACTIVE;
            if (i == boundary) {
                file->head.write_pos = (uint64)rcy_point.block_id * file->ctrl->block_size;
                if (clear_tail) {
                    file->head.rcy_off = MIN(file->head.rcy_off, file->head.write_pos);
                    file->ctrl->archived = OG_FALSE;
                    file->arch_pos = 0;
                }
            }
        } else {
            errno_t ret = memset_sp(&file->head, sizeof(file->head), 0, sizeof(file->head));
            knl_securec_check(ret);
            file->head.rst_id = rcy_point.rst_id;
            file->head.asn = OG_INVALID_ASN;
            file->head.block_size = file->ctrl->block_size;
            file->head.write_pos = header;
            file->ctrl->status = LOG_FILE_INACTIVE;
            file->ctrl->archived = OG_FALSE;
        }
        if (i == next) {
            errno_t ret = memset_sp(&file->head, sizeof(file->head), 0, sizeof(file->head));
            knl_securec_check(ret);
            file->head.rst_id = rcy_point.rst_id;
            file->head.asn = rcy_point.asn + 1;
            file->head.block_size = file->ctrl->block_size;
            file->head.write_pos = header;
            file->head.first = OG_INVALID_ID64;
            file->head.last = OG_INVALID_ID64;
            file->ctrl->status = LOG_FILE_CURRENT;
            file->ctrl->archived = OG_FALSE;
            file->arch_pos = 0;
        }
        if (i == next || file->ctrl->status == LOG_FILE_INACTIVE) {
            redo_ctx->free_size += log_file_freesize(file);
        }
        log_flush_head(session, file);
        if (db_save_log_ctrl(session, i, session->kernel->id) != OG_SUCCESS) {
            status = OG_ERROR;
            break;
        }
    }
    redo_ctx->curr_file = next;
    /* The new current may reuse the former oldest slot. Preserve ring order
     * for the remaining ACTIVE files instead of making active == current. */
    redo_ctx->active_file = (next + 1) % layout->file_hwm;
    while (redo_ctx->active_file != next &&
        (LOG_IS_DROPPED(redo_ctx->files[redo_ctx->active_file].ctrl->flg) ||
         redo_ctx->files[redo_ctx->active_file].ctrl->status != LOG_FILE_ACTIVE)) {
        redo_ctx->active_file = (redo_ctx->active_file + 1) % redo_ctx->logfile_hwm;
    }
    dtc_node_ctrl_t *ctrl = dtc_my_ctrl(session);
    ctrl->log_first = redo_ctx->active_file;
    ctrl->log_last = redo_ctx->curr_file;
    if (status == OG_SUCCESS) {
        /* The installed redo ends at the recovery cut. The next file's header
         * is the writer cursor, and any old LRP beyond the cut is obsolete. */
        ctrl->lrp_point = rcy_point;
        status = db_save_node_ctrl(session);
    }
    log_unlock_logfile(session);
    if (status == OG_SUCCESS) {
        session->kernel->ckpt_ctx.lrp_point = rcy_point;
        log_point_t point = rcy_point;
        point.asn++;
        point.block_id = (uint32)(redo_ctx->files[next].head.write_pos / redo_ctx->files[next].ctrl->block_size);
        log_reset_point(session, &point);
        log_reset_analysis_point(session, &point);
        DB_SET_LFN(&redo_ctx->lfn, rcy_point.lfn);
        /* Rebase the drain certificate on the durable redo inherited at promotion.
         * An idle new primary may never flush a locally generated batch. */
        cm_spin_lock(&redo_ctx->drain_lock, NULL);
        redo_ctx->write_lsn = rcy_point.lsn;
        cm_atomic_set((atomic_t *)&redo_ctx->flushed_lsn, (int64)rcy_point.lsn);
        cm_atomic_set((atomic_t *)&redo_ctx->flushed_lfn, (int64)rcy_point.lfn);
        cm_spin_unlock(&redo_ctx->drain_lock);
        redo_ctx->buf_lfn[0] = rcy_point.lfn + 1;
        redo_ctx->buf_lfn[1] = rcy_point.lfn + 2;
        OG_LOG_RUN_INF("[Log Replayer] adopted redo layout: boundary file %u asn %u, current file %u asn %u",
            boundary, rcy_point.asn, next, point.asn);
    }
    free(layout);
    free(heads);
    if (local) {
        cm_spin_unlock(&writer->lock);
    } else {
        dls_spin_unlock(session, writer);
    }
    return status;
}

static void lrpl_process_for_failover(knl_session_t *session)
{
    log_context_t *redo_ctx = &session->kernel->redo_ctx;
    lrpl_context_t *lrpl_ctx = &session->kernel->lrpl_ctx;
    log_file_t *file = NULL;
    uint16 new_curr_file;

    if (!lrpl_ctx->has_gap) {
        return;
    }

    new_curr_file = lrpl_get_new_curr_fileid(session, &lrpl_ctx->curr_point);

    OG_LOG_RUN_INF("[Log Replayer] replay has gap, active file [%u]-[%u/%u/%llu], "
                   "current file [%u]-[%u/%u/%llu], new current file %u",
                   redo_ctx->active_file, redo_ctx->files[redo_ctx->active_file].head.rst_id,
                   redo_ctx->files[redo_ctx->active_file].head.asn,
                   redo_ctx->files[redo_ctx->active_file].head.write_pos,
                   redo_ctx->curr_file, redo_ctx->files[redo_ctx->curr_file].head.rst_id,
                   redo_ctx->files[redo_ctx->curr_file].head.asn,
                   redo_ctx->files[redo_ctx->curr_file].head.write_pos, new_curr_file);

    arch_reset_archfile(session, lrpl_ctx->curr_point.asn);
    lrpl_reset_loginfo(session, lrpl_ctx->curr_point.asn);
    ckpt_trigger(session, OG_TRUE, CKPT_TRIGGER_FULL);

    file = &redo_ctx->files[new_curr_file];
    redo_ctx->curr_file = new_curr_file;
    redo_ctx->active_file = new_curr_file;
    file->head.asn = lrpl_ctx->curr_point.asn;
    file->ctrl->status = LOG_FILE_CURRENT;
    file->ctrl->archived = OG_FALSE;
    log_flush_head(session, file);
    if (db_save_log_ctrl(session, new_curr_file, session->kernel->id) != OG_SUCCESS) {
        CM_ABORT(0, "[Log Replayer] ABORT INFO: save control space file failed when reset log file");
    }

    dtc_my_ctrl(session)->log_first = redo_ctx->active_file;
    dtc_my_ctrl(session)->log_last = redo_ctx->curr_file;
    if (db_save_core_ctrl(session) != OG_SUCCESS) {
        CM_ABORT(0, "[Log Replayer] ABORT INFO: save core control space file failed when reset log file");
    }
}

static void lrpl_try_repair_file_offset(knl_session_t *session)
{
    log_context_t *log_ctx = &session->kernel->redo_ctx;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    lrpl_context_t *lrpl_ctx = &session->kernel->lrpl_ctx;
    switch_ctrl_t *ctrl = &session->kernel->switch_ctrl;
    log_file_t *file = &log_ctx->files[log_ctx->curr_file];
    int64 buf_size = rcy->read_buf.buf_size;
    uint64 lfn = 0;
    uint64 scn;

    bool32 dual_cluster = db_dual_cluster_enabled(session);
    lrcv_context_t *lrcv = dual_cluster ? NULL : lrcv_get_local_stream(session);
    if (DB_IS_RAFT_ENABLED(session->kernel) ||
        (dual_cluster ? lrpl_ctx->file_offset_repaired : (lrcv == NULL || lrcv->reconnected))) {
        return;
    }

    OG_LOG_RUN_INF("[Log Replayer] start to repair file offset");
    if (log_get_file_offset(session, file->ctrl->name, &rcy->read_buf,
        (uint64 *)&file->head.write_pos, &lfn, &scn) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Replayer] failed to get file offset for logfile[%u] %s, latest lfn %llu",
            log_ctx->curr_file, file->ctrl->name, lfn);
        if (buf_size != rcy->read_buf.buf_size) {
            lrpl_ctx->read_buf = &rcy->read_buf;
        }

        cm_spin_lock(&ctrl->lock, NULL);
        ctrl->handling = OG_FALSE;
        ctrl->request = SWITCH_REQ_NONE;
        cm_spin_unlock(&ctrl->lock);
    }
    OG_LOG_RUN_INF("[Log Replayer] end to repair file offset");

    /* Add current file's remain size into free size. */
    log_ctx->free_size += log_file_freesize(file);

    /* Credit the remaining free space only once during promotion. */
    if (dual_cluster) {
        lrpl_ctx->file_offset_repaired = OG_TRUE;
    } else {
        lrcv->reconnected = OG_TRUE;
    }
}

static inline bool32 lrpl_can_failover(knl_session_t *session)
{
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
    lrcv_context_t *lrcv = lrcv_get_local_stream(session);
    if (lrcv == NULL) {
        return (bool32)(lrpl->has_gap || lrpl->load_fail_cnt >= LOAD_FAIL_THRESHOLD);
    }

    return (bool32)(lrcv->status == LRCV_NEED_REPAIR || lrpl->has_gap ||
        !lrpl_need_replay(session, &lrpl->curr_point) ||
        lrpl->load_fail_cnt >= LOAD_FAIL_THRESHOLD);
}

/* Get redo log size between begin point and end point */
status_t lrpl_log_size_btw_2points(knl_session_t *session, log_point_t begin, log_point_t end, uint64 *file_size)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    log_point_t point = begin;
    uint32 file_id;
    uint64 size;
    uint64 end_pos;

    *file_size = 0;
    point.block_id = (point.block_id == 0) ? 1 : point.block_id;

    while (LOG_POINT_FILE_LT(point, end) || LOG_POINT_FILE_EQUAL(point, end)) {
        size = 0;
        file_id = log_get_id_by_asn(session, (uint32)point.rst_id, point.asn, NULL);
        if (file_id == OG_INVALID_ID32) {
            arch_file_t arch_file;
            arch_file.handle = OG_INVALID_HANDLE;
            bool32 is_compress = OG_FALSE;
            if (rcy_load_arch(session, (uint32)point.rst_id, point.asn, &arch_file, &is_compress) != OG_SUCCESS) {
                cm_close_file(arch_file.handle);
                return OG_ERROR;
            }
            cm_close_file(arch_file.handle);

            if (LOG_POINT_FILE_EQUAL(point, end)) {
                end_pos = (uint64)end.block_id * arch_file.head.block_size;
            } else {
                end_pos = arch_file.head.write_pos;
            }

            if (end_pos > (uint64)point.block_id * arch_file.head.block_size) {
                size = end_pos - (uint64)point.block_id * arch_file.head.block_size;
            }
        } else {
            log_file_t *online_file = &ogx->files[file_id];

            if (LOG_POINT_FILE_EQUAL(point, end)) {
                end_pos = (uint64)end.block_id * online_file->ctrl->block_size;
            } else {
                end_pos = online_file->head.write_pos;
            }

            if (end_pos > (uint64)point.block_id * online_file->ctrl->block_size) {
                size = end_pos - (uint64)point.block_id * online_file->ctrl->block_size;
            }
            log_unlatch_file(session, file_id);
        }

        *file_size += size;
        /* switch to first point of next file */
        if (point.rst_id < end.rst_id && point.asn >= session->kernel->db.ctrl.core.resetlogs.last_asn) {
            point.rst_id++;
        }
        point.asn++;
        point.block_id = 1;
    }
    return OG_SUCCESS;
}

static void lrpl_wait_replay_complete(knl_session_t *session)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;

    if (rcy->paral_rcy && rcy->last_point.asn != OG_INVALID_ASN) {
        rcy_wait_replay_complete(session);
        ckpt_set_trunc_point(session, &rcy->last_point);

        rcy->last_point.asn = OG_INVALID_ASN;
    }
}

static void lrpl_proc_loop(thread_t *thread)
{
    knl_session_t *session = (knl_session_t *)thread->argument;
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
    bool32 sleep_needed = OG_FALSE;

    while (!thread->closed) {
        if (lrpl->is_closing) {
            break;
        }

        if (sleep_needed) {
            if (knl_failover_triggered(session->kernel)) {
                lrpl_try_repair_file_offset(session);
                if (lrpl_can_failover(session)) {
                    OG_LOG_RUN_INF("[Log Replayer] failover triggered");
                    break;
                }
            }

            cm_sleep(20);
        }

        if (!lrpl_need_replay(session, &lrpl->curr_point)) {
            lrpl_wait_replay_complete(session);
            sleep_needed = OG_TRUE;
            lrpl->replay_fail_cnt = 0;
            lrpl->load_fail_cnt = 0;
            continue;
        }

        if (session->kernel->lftc_client_ctx.arch_lost || lrpl->load_fail_cnt >= LOAD_FAIL_THRESHOLD) {
            sleep_needed = OG_TRUE;
            continue;
        }

        if (lrpl_perform(session, &lrpl->curr_point) != OG_SUCCESS) {
            sleep_needed = OG_TRUE;
            continue;
        }

        sleep_needed = OG_FALSE;
    }

    lrpl_wait_replay_complete(session);
}

static void lrpl_update_resetlog_scn(knl_session_t *session)
{
    log_context_t *redo_ctx = &session->kernel->redo_ctx;
    core_ctrl_t *core = &session->kernel->db.ctrl.core;
    switch_ctrl_t *ctrl = &session->kernel->switch_ctrl;

    if (ctrl->request != SWITCH_REQ_NONE || OG_INVALID_SCN(redo_ctx->curr_scn)) {
        return;
    }

    core->reset_log_scn = redo_ctx->curr_scn;
    if (db_save_core_ctrl(session) != OG_SUCCESS) {
        CM_ABORT(0, "[Log Replayer] ABORT INFO: failed to save core ctrlfile");
    }
}

static bool32 dtc_lrpl_files_pending(knl_session_t *session)
{
    if (db_dual_cluster_enabled(session) && DB_IS_CLUSTER(session) && !cm_dbs_is_enable_dbs()) {
        for (uint32 node_id = 0; node_id < session->kernel->db.ctrl.core.node_count; node_id++) {
            redo_mb_snapshot_t snapshot;
            bool32 exists = OG_FALSE;
            if (redo_mailbox_load(session, node_id, &snapshot, &exists) != OG_SUCCESS) {
                return OG_TRUE;
            }
            log_point_t end = dtc_get_ctrl(session, node_id)->lrp_point;
            if (exists) {
                end = (snapshot.flags & REDO_MB_CONTINUOUS) ?
                    snapshot.continuous_end : snapshot.receive_end;
            }
            if (log_cmp_point(&dtc_get_ctrl(session, node_id)->rcy_point, &end) < 0) {
                return OG_TRUE;
            }
        }
        return OG_FALSE;
    }
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
    bool32 pending = OG_FALSE;
    for (uint32 node_id = 0; node_id < g_dtc->profile.node_count; node_id++) {
        dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, node_id);
        logfile_set_t *set = LOGFILE_SET(session, node_id);
        if (cm_dbs_is_enable_dbs()) {
            uint32 bytes = 0;
            if (dtc_cal_redo_size_by_node_id(session, node_id, &bytes) != OG_SUCCESS || bytes != 0) {
                pending = OG_TRUE;
            }
            continue;
        }
        for (uint32 i = 0; i < set->logfile_hwm; i++) {
            log_file_t *file = &set->items[i];
            if (file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg)) {
                continue;
            }
            log_file_head_t head;
            if (log_get_file_head(file->ctrl->name, &head) != OG_SUCCESS ||
                log_verify_head_checksum(session, &head, file->ctrl->name) != OG_SUCCESS) {
                pending = OG_TRUE; /* recovery reports the actual read error */
                continue;
            }
            uint32 slot = node_id * OG_MAX_LOG_FILES + i;
            log_file_head_t *previous = lrpl->file_head_snapshot[slot];
            bool32 changed = previous == NULL || memcmp(previous, &head, sizeof(head)) != 0;
            if (previous == NULL) {
                previous = malloc(sizeof(head));
                if (previous == NULL) {
                    pending = OG_TRUE;
                    continue;
                }
                lrpl->file_head_snapshot[slot] = previous;
            }
            *previous = head;
            if (head.block_size == 0 || head.asn == OG_INVALID_ASN ||
                head.write_pos <= CM_CALC_ALIGN(sizeof(head), (uint32)head.block_size)) {
                /* An empty head changes the snapshot but supplies no redo.
                 * Later nonempty contents trigger alignment on their own;
                 * frontier revocation belongs to the storage lifecycle. */
                continue;
            }
            log_point_t end = {0};
            end.rst_id = head.rst_id;
            end.asn = head.asn;
            end.block_id = (uint32)(head.write_pos / head.block_size);
            if (log_cmp_point(&ctrl->rcy_point, &end) < 0) {
                pending = OG_TRUE;
            }
            if (changed) {
                pending = OG_TRUE;
            }
        }
    }
    return pending;
}

/* Preserve the original periodic replay and follower waiting outside dual clusters. */
static void dtc_lrpl_proc_loop_legacy(thread_t *thread)
{
    knl_session_t *session = (knl_session_t *)thread->argument;
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;

    for (uint32 i = 0; i < g_dtc->profile.node_count; i++) {
        lrpl->dtc_curr_point[i] = dtc_get_ctrl(session, i)->rcy_point;
    }
    while (!thread->closed) {
        if (rc_is_master() == OG_TRUE && lrpl->is_done == OG_FALSE) {
            OG_LOG_RUN_INF("[DTC LRPL]oGRAC master start lrpl replay");
            lrpl->is_replaying = OG_TRUE;
            if (dtc_recover(session) != OG_SUCCESS) {
                CM_ABORT_REASONABLE(0, "ABORT INFO: [DTC LRPL]dtc lrpl recovery failed");
                return;
            }
            lrpl->is_replaying = OG_FALSE;
        }
        cm_sleep(STANDBY_LRPL_WAIT_SLEEP_TIME);
    }
}

void dtc_lrpl_proc_loop(thread_t *thread)
{
    knl_session_t *session = (knl_session_t *)thread->argument;
    if (!db_dual_cluster_enabled(session)) {
        dtc_lrpl_proc_loop_legacy(thread);
        return;
    }
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
    dtc_node_ctrl_t *node_ctrl = NULL;
    bool32 first_cycle = OG_TRUE;
    date_t pending_since = 0;
    for (uint32 i = 0; i < g_dtc->profile.node_count; i++) {
        node_ctrl = dtc_get_ctrl(session, i);
        lrpl->dtc_curr_point[i] = node_ctrl->rcy_point;
        lrpl_publish_dtc_curr_point(session, i, &node_ctrl->rcy_point);
    }

    while (!thread->closed) {
        bool32 reform_managed = dtc_lrpl_uses_reform_owner(session);
        if (reform_managed && __atomic_load_n(&lrpl->is_closing, __ATOMIC_ACQUIRE)) {
            break;
        }
        if (dtc_failover_draining() && dtc_failover_drain_finished()) {
            cm_sleep(STANDBY_LRPL_WAIT_SLEEP_TIME);
            continue;
        }
        /* File-based physical standby LRPL is stopped explicitly by reform. */
        if (!reform_managed && rc_is_master() != OG_TRUE) {
            OG_LOG_RUN_INF("[DTC LRPL] stop replay loop because this instance is no longer reform master");
            lrpl->is_done = OG_TRUE;
            lrpl->is_replaying = OG_FALSE;
            thread->closed = OG_TRUE;
            break;
        }
        /* Startup LRPL must not regress reform state while dc_init reads DCS pages. */
        if (!DB_IS_OPEN(session) || (!DB_CLUSTER_NO_CMS && g_rc_ctx->status != REFORM_DONE)) {
            cm_sleep(STANDBY_LRPL_WAIT_SLEEP_TIME);
            continue;
        }
        if (lrpl->is_done == OG_FALSE) {
            bool32 pending = OG_FALSE;
            bool32 force_immediate = OG_FALSE;
            uint64 pending_bytes = 0;
            status_t progress_status = dtc_rcy_mailbox_pending(session, &pending, &pending_bytes,
                &force_immediate);
            if (progress_status != OG_SUCCESS) {
                /*
                 * A mailbox can be absent or temporarily unreadable while
                 * BUILD publishes the first baseline.  That is not a reason
                 * to kill the only MRP thread: keep the thread alive and
                 * retry, retaining first_cycle so the first complete snapshot
                 * still triggers the initial replay cycle.
                 */
                OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                    "[DTC LRPL] durable mailbox not ready (status=%d), retry replay cycle",
                    (int32)progress_status);
                cm_sleep(STANDBY_LRPL_WAIT_SLEEP_TIME);
                continue;
            }
            bool32 urgent = first_cycle || force_immediate || lrpl->pending_gated_redo ||
                __atomic_load_n(&lrpl->retry_recovery_lrp, __ATOMIC_ACQUIRE) || dtc_failover_draining();
            bool32 need_cycle = urgent;
            uint32 sleep_ms = STANDBY_LRPL_WAIT_SLEEP_TIME;
            if (pending) {
                date_t now = cm_monotonic_now();
                if (pending_since == 0) {
                    pending_since = now;
                }
                date_t remaining_us = STANDBY_LRPL_BATCH_WAIT_US - (now - pending_since);
                if (pending_bytes >= STANDBY_LRPL_BATCH_SIZE_BYTES || remaining_us <= 0) {
                    need_cycle = OG_TRUE;
                } else {
                    uint32 remaining_ms = (uint32)((remaining_us + 999) / 1000);
                    sleep_ms = MIN(remaining_ms, STANDBY_LRPL_BATCH_CHECK_SLEEP_MS);
                }
            } else {
                pending_since = 0;
            }
            if (!need_cycle && cm_dbs_is_enable_dbs()) {
                need_cycle = dtc_lrpl_files_pending(session);
            }
            if (!need_cycle) {
                cm_sleep(sleep_ms);
                continue;
            }
            pending_since = 0;
            lrpl->is_replaying = OG_TRUE;
            bool32 retry_lrp = __atomic_exchange_n(&lrpl->retry_recovery_lrp, OG_FALSE, __ATOMIC_ACQ_REL);
            bool32 draining = dtc_failover_drain_begin();
            if (dtc_lrpl_recover(session, first_cycle || retry_lrp) != OG_SUCCESS) {
                if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db) &&
                    (thread->closed || __atomic_load_n(&lrpl->is_closing, __ATOMIC_ACQUIRE))) {
                    /* Parallel admission can wait for an unavailable source.
                     * Its canceled recovery has unwound before ownership is released. */
                    lrpl->is_replaying = OG_FALSE;
                    break;
                }
                CM_ABORT_REASONABLE(0, "ABORT INFO: [DTC LRPL]dtc lrpl recovery failed");
                return;
            }
            first_cycle = OG_FALSE;
            lrpl->is_replaying = OG_FALSE;
            lrpl->is_done = OG_FALSE;
            if (draining) {
                dtc_failover_drain_complete(!__atomic_load_n(&lrpl->retry_recovery_lrp, __ATOMIC_ACQUIRE));
            }
            /* Keep the original retry cadence for forced rounds and DBStor. */
            if (!urgent && !cm_dbs_is_enable_dbs()) {
                continue;
            }
        }
        cm_sleep(STANDBY_LRPL_WAIT_SLEEP_TIME);
    }
    dtc_lrpl_finish_async_checkpoint(session);
}

/*
 * lrpl thread global apply routine, include real time apply and archive apply
 * @param thread
 */
void lrpl_proc(thread_t *thread)
{
    knl_session_t *session = (knl_session_t *)thread->argument;
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;

    cm_set_thread_name("log_replayer");
    OG_LOG_RUN_INF("log replayer thread started");
    KNL_SESSION_SET_CURR_THREADID(session, cm_get_current_thread_id());

    lrpl->curr_point = session->kernel->redo_ctx.curr_point;
    lrpl->begin_point = lrpl->curr_point;
    rcy->last_lrpl_time = 0;

    if (DB_IS_CLUSTER(session)) {
        dtc_lrpl_proc_loop(thread);
        thread->closed = OG_TRUE;
        OG_LOG_RUN_INF("log replayer thread closed");
        KNL_SESSION_CLEAR_THREADID(session);
        return;
    }

    lrpl_proc_loop(thread);
    OG_LOG_RUN_INF("[Log Replayer] recovery end with log point: rst_id %u asn %u lfn %llu offset %u",
        lrpl->curr_point.rst_id, lrpl->curr_point.asn, (uint64)lrpl->curr_point.lfn, lrpl->curr_point.block_id);

    lrpl_process_for_failover(session);

    thread->closed = OG_TRUE;
    lrpl->read_buf = NULL;

    /* rcy_ctx->file is opened in lrpl_perform=>rcy_load_from_arch */
    cm_close_file(session->kernel->rcy_ctx.arch_file.handle);
    session->kernel->rcy_ctx.arch_file.handle = INVALID_FILE_HANDLE;
    for (uint32 i = 0; i < OG_MAX_LOG_FILES; i++) {
        cm_close_file(lrpl->log_handle[i]);
        lrpl->log_handle[i] = INVALID_FILE_HANDLE;
    }
    lrpl->end_time = cm_now();

    lrpl_update_resetlog_scn(session);
    OG_LOG_RUN_INF("log replayer thread closed");
    KNL_SESSION_CLEAR_THREADID(session);
}

bool32 dtc_lrpl_uses_reform_owner(knl_session_t *session)
{
    return db_dual_cluster_standby(session) && DB_IS_CLUSTER(session) && !DB_CLUSTER_NO_CMS &&
        !cm_dbs_is_enable_dbs() &&
        !session->kernel->db.recover_for_restore && !ENABLE_PARA_LOG_FLUSH(session);
}

bool32 dtc_lrpl_can_recover(knl_session_t *session)
{
    if (!dtc_lrpl_uses_reform_owner(session) || !DB_IS_OPEN(session)) {
        return rc_is_master();
    }
    if (__atomic_load_n(&session->kernel->lrpl_ctx.reform_replay_owner, __ATOMIC_ACQUIRE)) {
        return OG_TRUE;
    }
    /* Do not give the new master checkpoint access during the freeze, while
     * a surviving old owner may still be draining its LRPL. */
    reform_status_t status = g_rc_ctx->status;
    return status >= REFORM_RECOVERING && status < REFORM_DONE && rc_is_master();
}

static void dtc_lrpl_stop(knl_session_t *session, bool32 drain, bool32 release_owner);

status_t dtc_lrpl_start_master(knl_session_t *session)
{
    knl_session_t *replay_session = session->kernel->sessions[SESSION_ID_REPLAY];
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;

    if (replay_session == NULL) {
        replay_session = session;
    }

    /* Idempotent start: the initial startup path and the reform callback can
     * both observe the same master.  A closed-but-not-yet-joined thread is
     * reaped before its thread object is reused. */
    if (lrpl->thread.entry != NULL) {
        if (!lrpl->thread.closed) {
            return OG_SUCCESS;
        }
        dtc_lrpl_stop(session, OG_FALSE, OG_TRUE);
    }

    __atomic_store_n(&lrpl->is_closing, OG_FALSE, __ATOMIC_RELEASE);
    lrpl->is_done = OG_FALSE;
    lrpl->is_replaying = OG_FALSE;
    __atomic_store_n(&lrpl->reform_replay_owner, dtc_lrpl_uses_reform_owner(session), __ATOMIC_RELEASE);
    if (cm_create_thread(lrpl_proc, 0, replay_session, &lrpl->thread) != OG_SUCCESS) {
        __atomic_store_n(&lrpl->reform_replay_owner, OG_FALSE, __ATOMIC_RELEASE);
        lrpl->thread.entry = NULL;
        lrpl->thread.argument = NULL;
        OG_LOG_RUN_ERR("[DTC LRPL] failed to start replay thread for reform master");
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[DTC LRPL] replay thread started on reform master %u", session->kernel->id);
    return OG_SUCCESS;
}

static void dtc_lrpl_stop(knl_session_t *session, bool32 drain, bool32 release_owner)
{
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
    __atomic_store_n(&lrpl->is_closing, OG_TRUE, __ATOMIC_RELEASE);
    if (lrpl->thread.entry == NULL) {
        lrpl->is_replaying = OG_FALSE;
        if (release_owner) {
            __atomic_store_n(&lrpl->reform_replay_owner, OG_FALSE, __ATOMIC_RELEASE);
        }
        return;
    }

    /* Reform may revoke master ownership while a DTC recovery cycle is still
     * draining.  Cancel that cycle before joining LRPL so the old master
     * cannot continue applying redo after ownership has moved. */
    if (!drain && dtc_recovery_in_progress()) {
        dtc_stop_recovery();
    }
    cm_close_thread(&lrpl->thread);
    /* cm_close_thread joins on POSIX; on Windows the handle remains valid,
     * but entry==NULL is our portable "thread object is free" marker. */
    lrpl->thread.entry = NULL;
    lrpl->thread.argument = NULL;
    lrpl->is_replaying = OG_FALSE;
    if (release_owner) {
        __atomic_store_n(&lrpl->reform_replay_owner, OG_FALSE, __ATOMIC_RELEASE);
    }
}

/* Joining LRPL for promotion is not an ownership transfer. Keep the existing
 * owner until reform revokes it; never re-grant ownership after joining. */
void dtc_lrpl_stop_for_promote(knl_session_t *session)
{
    if (dtc_lrpl_uses_reform_owner(session)) {
        dtc_lrpl_stop(session, OG_TRUE, OG_FALSE);
    } else {
        /* Preserve ordinary shutdown semantics outside file-based dual-cluster replay. */
        lrpl_close(session);
    }
}

void dtc_lrpl_stop_for_reform(knl_session_t *session)
{
    dtc_lrpl_stop(session, OG_TRUE, OG_TRUE);
}

status_t lrpl_init(knl_session_t *session)
{
    knl_session_t *replay_session = session->kernel->sessions[SESSION_ID_REPLAY];
    lrpl_context_t *lrpl = &replay_session->kernel->lrpl_ctx;
    uint32 i;

    lrpl->has_gap = OG_FALSE;
    lrpl->recovery_need_repair = OG_FALSE;
    lrpl->file_offset_repaired = OG_FALSE;
    if (db_dual_cluster_enabled(session) && DB_IS_CLUSTER(session)) {
        OG_RETURN_IFERR(redo_source_prepare_replay(session, OG_FALSE));
    }
    if (db_dual_cluster_enabled(session) && DB_IS_CLUSTER(session) && lrpl->file_head_snapshot == NULL) {
        lrpl->file_head_snapshot = calloc(OG_MAX_INSTANCES * OG_MAX_LOG_FILES, sizeof(log_file_head_t *));
        if (lrpl->file_head_snapshot == NULL) {
            OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)(OG_MAX_INSTANCES * OG_MAX_LOG_FILES * sizeof(void *)),
                           "replay file snapshots");
            return OG_ERROR;
        }
    }
    lrpl->replay_fail_cnt = 0;
    lrpl->load_fail_cnt = 0;

    if (lrpl->read_buf == NULL) {
        lrpl->read_buf = &session->kernel->rcy_ctx.read_buf;
    }
    lrpl->is_closing = OG_FALSE;
    lrpl->is_promoting = OG_FALSE;
    lrpl->is_done = OG_FALSE;
    lrpl->curr_point.asn = OG_INVALID_ASN;
    lrpl->begin_point.asn = OG_INVALID_ASN;
    lrpl->begin_time = cm_now();
    lrpl->end_time = 0;
    lrpl->is_replaying = OG_FALSE;

    for (i = 0; i < OG_MAX_LOG_FILES; i++) {
        lrpl->log_handle[i] = -1;
    }

    if (rc_is_master() == OG_TRUE) {
        if (db_dual_cluster_enabled(session)) {
            return dtc_lrpl_start_master(replay_session);
        }
        if (cm_create_thread(lrpl_proc, 0, replay_session, &lrpl->thread) != OG_SUCCESS) {
            OG_LOG_RUN_INF("[Log Replayer] failed to start log replayer thread");
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

void lrpl_close(knl_session_t *session)
{
    if (!db_dual_cluster_enabled(session)) {
        lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
        lrpl->is_closing = OG_TRUE;
        cm_close_thread(&lrpl->thread);
        return;
    }
    dtc_lrpl_stop(session, OG_FALSE, OG_TRUE);
}

bool32 lrpl_replay_blocked(knl_session_t *session)
{
    knl_instance_t *kernel = (knl_instance_t *)session->kernel;
    lrpl_context_t *lrpl = &kernel->lrpl_ctx;
    if (DB_STATUS(session) != DB_STATUS_OPEN) {
        return OG_FALSE;
    }

    bool32 dual_cluster = db_dual_cluster_enabled(session);
    if (!dual_cluster) {
        lrcv_context_t *lrcv = lrcv_get_local_stream(session);
        if (lrcv == NULL || lrcv->status < LRCV_READY) {
            return OG_FALSE;
        }
    }
    if (dual_cluster && lrpl->recovery_need_repair) {
        return OG_TRUE;
    }

    if (lrpl_need_replay(session, &lrpl->curr_point) &&
        (lrpl->replay_fail_cnt >= REPLAY_FAIL_THRESHOLD || lrpl->load_fail_cnt >= LOAD_FAIL_THRESHOLD)) {
        return OG_TRUE;
    }

    return OG_FALSE;
}

void lrpl_set_recovery_need_repair(knl_session_t *session, bool32 need_repair)
{
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
    __atomic_store_n(&lrpl->recovery_need_repair, need_repair, __ATOMIC_RELEASE);
}

bool32 lrpl_recovery_need_repair(knl_session_t *session)
{
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
    return __atomic_load_n(&lrpl->recovery_need_repair, __ATOMIC_ACQUIRE);
}

char* dtc_get_lrpl_status(knl_session_t *session)
{
    if (DB_IS_PRIMARY(&session->kernel->db)) {
        return "STOP_REPLAY";
    }
    if (cm_dbs_log_recycled()) {
        return "LOG_RECYCLED";
    }
    lrpl_context_t *lrpl_ctx = &session->kernel->lrpl_ctx;
    if (lrpl_ctx->is_replaying) {
        return "START_REPLAY";
    }
    return "STOP_REPLAY";
}

status_t dtc_cal_redo_size_by_node_id(knl_session_t *session, uint32 node_id, uint32* redo_recovery_size)
{
    logfile_set_t *log_set = LOGFILE_SET(session, node_id);
    log_file_t *log_file = &log_set->items[0];
    device_type_t type = cm_device_type(log_file->ctrl->name);
    int32 handle = -1;
    log_point_t completed;
    lrpl_read_dtc_curr_point(session, node_id, &completed);
    if (cm_open_device_no_retry(log_file->ctrl->name, type, knl_io_flag(session), &handle) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DB] failed to open redo log file %s ", log_file->ctrl->name);
        return OG_ERROR;
    }
    if (cm_device_get_used_cap_no_retry(log_file->ctrl->type, handle, completed.lsn + 1,
                                        redo_recovery_size) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("failed to fetch rcy redo log size of rcy point lsn(%llu) from DBStor",
                       completed.lsn + 1);
        return OG_ERROR;
    }
    OG_LOG_DEBUG_INF("succ to fetch rcy redo log size (%u) of rcy point lsn(%llu) from DBStor", *redo_recovery_size,
                     completed.lsn + 1);
    return OG_SUCCESS;
}

status_t dtc_cal_lrpl_redo_size(knl_session_t *session, uint32* redo_recovery_size, double* redo_recovery_time)
{
    if (DB_IS_PRIMARY(&session->kernel->db)) {
        return OG_SUCCESS;
    }
    lrpl_context_t *lrpl_ctx = &session->kernel->lrpl_ctx;
    if (lrpl_ctx->is_replaying == OG_FALSE) {
        return OG_SUCCESS;
    }
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 rcy_log_size = 0;
    for (uint32 node_id = 0; node_id < dtc_rcy->node_count; node_id++) {
        if (dtc_cal_redo_size_by_node_id(session, node_id, &rcy_log_size) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("failed to fetch rcy redo log size of node %u", node_id);
            return OG_ERROR;
        }
        *redo_recovery_size += rcy_log_size / SIZE_K(1);
    }

    if (lrpl_ctx->lrpl_speed != 0) {
        *redo_recovery_time = ((double)(*redo_recovery_size) / lrpl_ctx->lrpl_speed) / MICROSECS_PER_SECOND;
    }
    return OG_SUCCESS;
}
