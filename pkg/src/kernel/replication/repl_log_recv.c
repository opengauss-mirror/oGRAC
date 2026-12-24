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
#include "repl_log_recv.h"
#include "repl_para_channel.h"
#include "cm_file.h"
#include "knl_context.h"
#include "knl_abr.h"
#include "knl_ctrl_restore.h"
#include "dtc_database.h"
#include "dtc_dls.h"
#include "dtc_recovery.h"
#include "dtc_reform.h"
#include "dtc_switchover.h"
#include "mes_func.h"
#include "knl_redo_source.h"
#include "knl_redo_mailbox.h"
#include "repl_para_layout.h"

#define SUSPEND_INTERVAL 1000
#define EMPTY_LOG_POINT(pt) (((pt).rst_id == 0) && ((pt).asn == 0) && ((pt).offset == 0) && ((pt).lfn == 0))
#define LRCV_IS_RUNING(lrcv) ((lrcv)->session != NULL)
#define LRCV_INVALID_DBID(peer_dbid, local_dbid) ((peer_dbid) != 0 && (peer_dbid) != (local_dbid))

/* Runtime ACK batch threshold (bounded by LRCV_PEND_ACK_MAX). Kept as a
 * global so performance tests can sweep the value with gdb on a live
 * standby without a rebuild/restart per threshold. */
uint32 g_lrcv_pend_ack_max = 128;

/* EXPERIMENT ONLY: when set to 1, the receiver skips the real redo-log data
 * and stream-head device writes (no standby disk I/O on the receive path) and
 * only advances the in-memory watermarks before ACKing.  Replay/MRP must be
 * kept away from the un-written region while this is enabled, otherwise it
 * reads holes.  Used to measure how much of the SYNC latency is caused by the
 * standby-side log flush. */
uint32 g_lrcv_skip_disk_flush = 0;

/* Double-buffer the received redo and write each filled block with a single
 * device write from a dedicated writer thread, instead of one synchronous
 * device write per batch in the receive loop.  Runtime-tunable for tests. */
uint32 g_lrcv_async_write = 1;
/* Per-block capacity of the double buffer (1MB by default). */
uint32 g_lrcv_wblk_size = SIZE_M(1);

static status_t lrcv_flush_log(lrcv_context_t *lrcv, log_point_t *log_point, void *batch, uint32 size,
                               bool32 dual_cluster);
static status_t lrcv_send_batch_ack(lrcv_context_t *lrcv);
static status_t lrcv_flush_pending_acks(lrcv_context_t *lrcv);
static void lrcv_needrepair(lrcv_context_t *lrcv);
static bool32 lrcv_recovery_route_ready(knl_session_t *session, cluster_view_t *view, bool32 *full_restart);

static inline void lrcv_disconnect(lrcv_context_t *lrcv)
{
    /*
     * The connection may already have been torn down by another thread's
     * error path (lrcv_set_conn_err / srv_clear_lrcv_ctx) when the receiver
     * thread itself notices the failure, so a NULL pipe is a normal state
     * here, not a bug.  cs_disconnect asserts a non-NULL pipe, therefore
     * guard it and clear the pointer so a later disconnect is a no-op.
     */
    if (lrcv->pipe != NULL) {
        cs_disconnect(lrcv->pipe);
        lrcv->pipe = NULL;
    }
}

static void lrcv_reset_bak_task(lrcv_context_t *lrcv)
{
    rep_bak_task_t *task = &lrcv->task;

    if (task->status == BAK_TASK_DONE) {
        return;
    }

    if (task->status == BAK_TASK_WAIT_PROCESS) {
        lrcv->task.error_no = ERR_SEND_RECORD_REQ_FAILED;
    } else {
        lrcv->task.error_no = ERR_RECORD_BACKUP_FAILED;
    }

    task->status = BAK_TASK_DONE;
}

static void lrcv_set_conn_err(lrcv_context_t *lrcv)
{
    lrcv_disconnect(lrcv);
    lrcv_reset_bak_task(lrcv);
}

static status_t lrcv_process_heart_beat(lrcv_context_t *lrcv);
static status_t lrcv_file_init(lrcv_context_t *receiver);
static status_t lrcv_file_capture(lrcv_context_t *receiver, const log_point_t *point);
static status_t lrcv_file_rotate(lrcv_context_t *receiver, uint32 target, const log_point_t *source);
static status_t lrcv_file_rotate_rewind(lrcv_context_t *receiver, uint32 target, const log_point_t *source);
static status_t lrcv_file_select_existing(lrcv_context_t *receiver, uint32 target, const log_point_t *source,
    bool32 rebuild);
static status_t lrcv_file_reset_current_rewind(lrcv_context_t *receiver, const log_point_t *source);
static status_t lrcv_file_batch(lrcv_context_t *receiver);
static status_t lrcv_file_flush_acks(lrcv_context_t *receiver);
static void lrcv_file_stop_publisher(lrcv_context_t *receiver);
static void lrcv_takeover_stale_stream(lrcv_context_t *other, uint32 src_node_id);

static status_t lrcv_async_drain(lrcv_context_t *lrcv);
static status_t lrcv_async_submit_filling(lrcv_context_t *lrcv);
static void lrcv_diag_dump_files(lrcv_context_t *lrcv, const char *tag, bool32 scan);
static uint64 lrcv_applied_lfn_for_switch(lrcv_context_t *lrcv);

/*
 * ---- per-stream log file group accessors (N-to-M replication) ----
 *
 * A standby node accepts one redo stream per source primary node.  Stream
 * `src_node_id` is stored in the per-node log file group
 * LOGFILE_SET(session, src_node_id), reusing the cluster per-node
 * recovery/archiving machinery.  The stream whose source id equals the local
 * node id mirrors `redo_ctx`; its connection-pool slot is not fixed.
 */
static inline bool32 lrcv_stream_active(const lrcv_context_t *lrcv)
{
    return (lrcv->stream_bound && !lrcv->taken_over);
}

/*
 * A newer connection for the same stream preempts this receiver's context and
 * the preempting thread runs in parallel with this one.  The receiver can be
 * deep inside its message path when that happens -- a REP_QUERY_STATUS_REQ
 * bind scans every stream log file and takes hundreds of milliseconds -- so
 * the latch has to be re-checked at every message boundary, inside the slow
 * bind scan and before every response write.  Checking it only at the top of
 * lrcv_proc()'s outer loop left a window in which the preempted thread wrote
 * the query-status response through a connection the takeover had already
 * torn down (observed as a SIGSEGV in cs_write_stream() on its cleared pipe).
 *
 * The latch is one-way for a connection: only srv_init_lrcv_ctx() clears it,
 * when the pool slot is claimed by a brand new connection.  A receiver must
 * never revive its own context after it has been preempted.
 */
static inline bool32 lrcv_preempted(lrcv_context_t *lrcv)
{
    if (lrcv->taken_over) {
        OG_LOG_RUN_INF("[Log Receiver] stream %u: connection taken over by a newer one, abandon this path",
                       lrcv->src_node_id);
        return OG_TRUE;
    }
    return OG_FALSE;
}

static inline bool32 lrcv_is_remote_stream(lrcv_context_t *lrcv)
{
    if (lrcv->private_file_set != NULL) {
        return OG_TRUE;
    }
    return (lrcv_stream_active(lrcv) && lrcv->src_node_id != lrcv->session->kernel->id);
}

static inline logfile_set_t *lrcv_get_file_set(lrcv_context_t *lrcv)
{
    if (lrcv->private_file_set != NULL) {
        return lrcv->private_file_set;
    }
    if (lrcv->stream_bound) {
        return LOGFILE_SET(lrcv->session, lrcv->src_node_id);
    }
    return MY_LOGFILE_SET(lrcv->session);
}

static inline dtc_node_ctrl_t *lrcv_get_node_ctrl(lrcv_context_t *lrcv)
{
    if (lrcv->private_node_ctrl != NULL) {
        return lrcv->private_node_ctrl;
    }
    if (lrcv->stream_bound && lrcv->src_node_id < lrcv->session->kernel->db.ctrl.core.node_count) {
        return dtc_get_ctrl(lrcv->session, lrcv->src_node_id);
    }
    return dtc_my_ctrl(lrcv->session);
}

static inline bool32 lrcv_uses_source_points(lrcv_context_t *lrcv)
{
    return (lrcv->stream_bound && db_dual_cluster_enabled(lrcv->session) && DB_IS_CLUSTER(lrcv->session) &&
            !DB_IS_PRIMARY(&lrcv->session->kernel->db));
}

static inline void lrcv_lock_logfile(lrcv_context_t *lrcv)
{
    if (!db_dual_cluster_enabled(lrcv->session)) {
        log_lock_logfile(lrcv->session);
        return;
    }
    if (lrcv->private_file_set != NULL) {
        cm_spin_lock(&lrcv->stream_lock, NULL);
        return;
    }
    redo_source_lock_files(lrcv->session,
        lrcv_is_remote_stream(lrcv) ? lrcv->src_node_id : lrcv->session->kernel->id);
}

static inline void lrcv_unlock_logfile(lrcv_context_t *lrcv)
{
    if (!db_dual_cluster_enabled(lrcv->session)) {
        log_unlock_logfile(lrcv->session);
        return;
    }
    if (lrcv->private_file_set != NULL) {
        cm_spin_unlock(&lrcv->stream_lock);
        return;
    }
    redo_source_unlock_files(lrcv->session,
        lrcv_is_remote_stream(lrcv) ? lrcv->src_node_id : lrcv->session->kernel->id);
}

/* Mirror per-stream file state back to redo_ctx for the local stream. */
static inline void lrcv_sync_stream_state(lrcv_context_t *lrcv)
{
    bool32 is_dual_cluster = db_dual_cluster_enabled(lrcv->session);
    if (lrcv->private_file_set != NULL) {
        return;
    }
    if ((is_dual_cluster && !lrcv->stream_bound) || lrcv_is_remote_stream(lrcv)) {
        return;
    }

    log_context_t *redo = &lrcv->session->kernel->redo_ctx;
    redo->curr_file = lrcv->stream_curr_file;
    redo->active_file = lrcv->stream_active_file;
    if (is_dual_cluster) {
        redo->logfile_hwm = lrcv->stream_logfile_hwm;
        redo->free_size = lrcv->stream_free_size;
    }
}

static inline uint16 lrcv_get_curr_file(lrcv_context_t *lrcv)
{
    if (lrcv->stream_bound) {
        return lrcv->stream_curr_file;
    }
    return lrcv->session->kernel->redo_ctx.curr_file;
}

/*
 * whether this stream's log file group is backed by DSS (ulog addressed by
 * LSN, or raw device that cannot be byte-scanned via lseek); such devices
 * cannot use log_get_file_offset for write-pos repair.
 */
static inline bool32 lrcv_is_dss_log(lrcv_context_t *lrcv)
{
    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    if (file_set == NULL || file_set->logfile_hwm == 0 || file_set->items[0].ctrl == NULL) {
        return OG_FALSE;
    }
    return (file_set->items[0].ctrl->type == DEV_TYPE_ULOG ||
            file_set->items[0].ctrl->type == DEV_TYPE_RAW);
}

static inline uint16 lrcv_get_active_file(lrcv_context_t *lrcv)
{
    if (lrcv->stream_bound) {
        return lrcv->stream_active_file;
    }
    return lrcv->session->kernel->redo_ctx.active_file;
}

static inline uint32 lrcv_get_logfile_hwm(lrcv_context_t *lrcv)
{
    if (lrcv->stream_bound) {
        return lrcv->stream_logfile_hwm;
    }
    return lrcv->session->kernel->redo_ctx.logfile_hwm;
}

static inline uint64 lrcv_get_free_size(lrcv_context_t *lrcv)
{
    if (lrcv->stream_bound) {
        return lrcv->stream_free_size;
    }
    return lrcv->session->kernel->redo_ctx.free_size;
}

static inline void lrcv_set_free_size(lrcv_context_t *lrcv, uint64 free_size)
{
    lrcv->stream_free_size = free_size;
    if (!lrcv->stream_bound || !lrcv_is_remote_stream(lrcv)) {
        lrcv->session->kernel->redo_ctx.free_size = free_size;
    }
}

static inline void lrcv_get_next_file(lrcv_context_t *lrcv, uint32 *next, bool32 use_curr)
{
    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    uint32 hwm = lrcv_get_logfile_hwm(lrcv);

    if (use_curr) {
        *next = lrcv_get_curr_file(lrcv);
    }

    for (;;) {
        CM_CYCLED_MOVE_NEXT(hwm, *next);
        if (!LOG_IS_DROPPED(file_set->items[*next].ctrl->flg)) {
            break;
        }
    }
}

/*
 * Flush a stream log file head using the receiver's own handle (remote
 * streams must not use the shared log_file_t.handle owned by the archiver /
 * dtc recovery).  Writes only the head itself, never touching the redo
 * batches after it.
 */
static status_t lrcv_flush_head(lrcv_context_t *lrcv, log_file_t *file)
{
    /* EXPERIMENT ONLY: skip the on-disk head write with the no-flush switch. */
    if (g_lrcv_skip_disk_flush != 0) {
        return OG_SUCCESS;
    }

    log_calc_head_checksum(lrcv->session, &file->head);
    if (DB_IS_RAFT_ENABLED(lrcv->session->kernel)) {
        raft_log_flush_async_head(&lrcv->session->kernel->raft_ctx, file);
        return OG_SUCCESS;
    }

    int32 handle = lrcv_is_remote_stream(lrcv) ? lrcv->stream_handle[file - lrcv->file_set->items] : file->handle;
    int32 size = (int32)CM_CALC_ALIGN(sizeof(log_file_head_t), FILE_BLOCK_SIZE);
    if (cm_write_device(file->ctrl->type, handle, 0, &file->head, size) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to flush durable head of %s", file->ctrl->name);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t lrcv_flush_stream_head(lrcv_context_t *lrcv, log_file_t *file)
{
    if (!db_dual_cluster_enabled(lrcv->session)) {
        log_flush_head(lrcv->session, file);
        return OG_SUCCESS;
    }
    if (!lrcv_stream_active(lrcv)) {
        return OG_SUCCESS;
    }

    if (lrcv_is_remote_stream(lrcv)) {
        return lrcv_flush_head(lrcv, file);
    } else {
        log_flush_head(lrcv->session, file);
        return OG_SUCCESS;
    }
}

/*
 * Whether the log switch to (spec_file_id, spec_asn) has to wait: the target
 * asn maps to a different file id in the local stream file group.
 */
static bool32 lrcv_switch_need_wait(lrcv_context_t *lrcv, uint16 spec_file_id, uint32 spec_asn)
{
    uint32 curr_asn;

    lrcv_lock_logfile(lrcv);
    uint32 next_asn = lrcv_get_file_set(lrcv)->items[lrcv_get_curr_file(lrcv)].head.asn;
    uint32 next_file = lrcv_get_curr_file(lrcv);

    for (;;) {
        curr_asn = next_asn;
        lrcv_get_next_file(lrcv, &next_file, OG_FALSE);
        next_asn = curr_asn + 1;

        if (spec_asn == next_asn && next_file != spec_file_id) {
            lrcv_unlock_logfile(lrcv);
            return OG_TRUE;
        }

        if (spec_file_id == OG_INVALID_FILEID || spec_asn == OG_INVALID_ASN ||
            (next_file == spec_file_id && next_asn == spec_asn)) {
            break;
        }
    }

    lrcv_unlock_logfile(lrcv);
    return OG_FALSE;
}

/* Switch the stream current log file to the next file (mirror of log_switch_file). */
static status_t lrcv_switch_stream_file(lrcv_context_t *lrcv)
{
    knl_session_t *session = lrcv->session;
    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    reset_log_t resetlog = session->kernel->db.ctrl.core.resetlogs;
    uint32 next;
    log_file_t *curr_file = NULL;
    dtc_node_ctrl_t *node_ctrl = lrcv_get_node_ctrl(lrcv);

    if (file_set->items[0].ctrl->type == DEV_TYPE_ULOG) {
        curr_file = &file_set->items[lrcv->stream_curr_file];
        curr_file->head.write_pos = 0;
        OG_LOG_RUN_INF("[Log Receiver] Succeed to switch logfile active %u current %u for stream %u.",
                       lrcv->stream_active_file, lrcv->stream_curr_file, lrcv->src_node_id);
        return OG_SUCCESS;
    }

    lrcv_get_next_file(lrcv, &next, OG_TRUE);
    knl_panic_log((next != lrcv->stream_active_file), "failed to switch log file, current file is %u, "
                  "active file is %u, log free size is %llu, stream is %u",
                  lrcv->stream_curr_file, lrcv->stream_active_file, lrcv->stream_free_size, lrcv->src_node_id);

    curr_file = &file_set->items[lrcv->stream_curr_file];
    curr_file->ctrl->status = LOG_FILE_ACTIVE;
    /*
     * Persist the rotated-out file's status transition.  The saves below
     * only write the NEW current file's ctrl (and the core ctrl), so without
     * this the disk copy keeps the rotated-out file as LOG_FILE_CURRENT.
     * The standby's LRPL cycle reloads the per-file ctrl statuses from disk
     * at every cycle start (dtc_rcy_init_rcynode -> dtc_read_node_ctrl); the
     * stale CURRENT then comes back to life with the old asn still equal to
     * the read point, dtc_rcy_next_file parks on it forever, and the standby
     * replay freezes while the receiver keeps appending the real current file
     * (observed under two-node TPCC load: node read stuck at the old file
     * tail, recv watermark frozen, the other node's batches permanently gated
     * by the cross-node drain frontier).
     */
    if (db_save_log_ctrl(session, lrcv->stream_curr_file, lrcv->src_node_id) != OG_SUCCESS) {
        CM_ABORT(0, "[Log Receiver] ABORT INFO: save control space file failed when switch stream log file");
    }
    /*
     * Record the last batch lfn written into the file being rotated out;
     * the recycle logic on a standby compares this against the applied point
     * by lfn (the per-node files and the saved rcy point use different asn
     * numbering after a (re)send, so an asn-based comparison is not valid).
     * Do not scan the file here: a full log_get_file_offset of a multi-GB
     * online redo blocks the receive thread long enough for the primary's
     * ACK timeout to drop the stream.
     */
    if (lrcv->private_file_set != NULL && lrcv->mailbox != NULL) {
        lrcv->stream_file_last_lfn[lrcv->stream_curr_file] =
            lrcv->mailbox->files[lrcv->stream_curr_file].last_lfn;
    } else {
        lrcv->stream_file_last_lfn[lrcv->stream_curr_file] = lrcv->flush_point.lfn;
    }
    uint32 asn = curr_file->head.asn;
    uint32 rst_id = (curr_file->head.asn == resetlog.last_asn) ? resetlog.rst_id : curr_file->head.rst_id;
    lrcv->stream_free_size -= log_file_freesize(curr_file);
    lrcv->stream_curr_file = (uint16)next;
    /* This entry may have been used by an older file generation.  Its old
     * end LFN must not authorize recycle/reset of the new generation. */
    lrcv->stream_file_last_lfn[next] = 0;

    log_file_t *next_file = &file_set->items[next];
    next_file->arch_pos = 0;
    next_file->head.write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), next_file->ctrl->block_size);
    next_file->head.block_size = next_file->ctrl->block_size;
    next_file->head.rst_id = rst_id;
    next_file->head.asn = asn + 1;
    next_file->head.first = OG_INVALID_ID64;
    next_file->head.cmp_algorithm = COMPRESS_NONE;
    next_file->ctrl->status = LOG_FILE_CURRENT;
    next_file->ctrl->archived = OG_FALSE;
    lrcv_flush_stream_head(lrcv, next_file);

    node_ctrl->log_last = lrcv->stream_curr_file;
    if (db_save_log_ctrl(session, lrcv->stream_curr_file, lrcv->src_node_id) != OG_SUCCESS) {
        CM_ABORT(0, "[Log Receiver] ABORT INFO: save control space file failed when switch stream log file");
    }
    /*
     * Persist the per-node ctrl window (log_last / log_first).  The file
     * status pages above are not enough: LRPL reloads the node ctrl from
     * disk at every cycle start (dtc_rcy_init_rcynode -> dtc_read_node_ctrl).
     * Without this save, a just-rotated log_last reverts to the old file,
     * dtc_rcy_next_file parks on the stale window, and standby replay freezes
     * at the old file tail while the receiver appends the new current file.
     */
    if (dtc_save_ctrl(session, lrcv->src_node_id) != OG_SUCCESS) {
        CM_ABORT(0, "[Log Receiver] ABORT INFO: save node control failed when switch stream log file");
    }
    if (ctrl_backup_log_ctrl(session, curr_file->ctrl->file_id, lrcv->src_node_id) != OG_SUCCESS) {
        CM_ABORT(0, "[Log Receiver] ABORT INFO: backup log control info failed when switch stream log file");
    }

    OG_LOG_RUN_INF("[Log Receiver] Succeed to switch logfile active %u current %u for stream %u.",
                   lrcv->stream_active_file, lrcv->stream_curr_file, lrcv->src_node_id);
    lrcv_sync_stream_state(lrcv);
    return OG_SUCCESS;
}

/*
 * Switch the stream log file to (spec_file_id, spec_asn); keep heart beating
 * while the switch is blocked (current file is the active file).
 */
static void lrcv_recycle_file(lrcv_context_t *lrcv, log_point_t *point);
static void lrcv_fill_peer_flush_point(const lrcv_context_t *lrcv, log_point_t *point);

static status_t lrcv_switch_logfile(lrcv_context_t *lrcv, uint16 spec_file_id, uint32 spec_asn)
{
    knl_session_t *session = lrcv->session;
    status_t status;
    uint32 next;
    time_t last_send_time = cm_current_time();
    bool32 need_skip = OG_FALSE;

    lrcv_lock_logfile(lrcv);

    log_file_t *file = &lrcv_get_file_set(lrcv)->items[lrcv->stream_curr_file];
    if (file->head.write_pos == CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size)) {
        if (spec_file_id == OG_INVALID_FILEID || spec_asn == OG_INVALID_ASN ||
            (lrcv->stream_curr_file == spec_file_id && file->head.asn == spec_asn)) {
            lrcv_unlock_logfile(lrcv);
            return OG_SUCCESS;
        }

        need_skip = OG_TRUE;
        OG_LOG_RUN_INF("[Log Receiver] Switch stream %u log, need to skip file %u asn %u state %d",
                       lrcv->src_node_id, lrcv->stream_curr_file, file->head.asn, file->ctrl->status);
    }

    lrcv_unlock_logfile(lrcv);

    for (;;) {
        lrcv_get_next_file(lrcv, &next, OG_TRUE);
        while (next == lrcv->stream_active_file) {
            ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
            /*
             * No free file: recycle the stream's consumed files by the
             * applied point.  A remote stream on a physical standby is not
             * archived, so without this the group fills up and the switch
             * (and with it the whole receiver message loop, including
             * heartbeat processing) blocks forever; the LRPL then waits on
             * the drain frontier and the applied point can never advance.
             */
            lrcv_recycle_file(lrcv, &lrcv_get_node_ctrl(lrcv)->rcy_point);
            cm_sleep(1);

            if (session->killed) {
                OG_THROW_ERROR(ERR_OPERATION_KILLED);
                return OG_ERROR;
            }

            time_t now = cm_current_time();
            if ((now - last_send_time) >= REPL_HEART_BEAT_CHECK) {
                if (lrcv_process_heart_beat(lrcv) != OG_SUCCESS) {
                    OG_THROW_ERROR(ERR_SWITCH_LOGFILE, "the standby failed to send heart beat message to primary");
                    return OG_ERROR;
                }
                last_send_time = now;
            }

            lrcv_get_next_file(lrcv, &next, OG_TRUE);
        }

        if (spec_file_id != OG_INVALID_FILEID && spec_asn != OG_INVALID_ASN) {
            log_file_t *curr = &lrcv_get_file_set(lrcv)->items[lrcv->stream_curr_file];
            uint32 next_asn = curr->head.asn + 1;
            if (spec_asn == next_asn && next != spec_file_id) {
                OG_THROW_ERROR(ERR_SWITCH_LOGFILE,
                    "asn %u located in different fileid %u/%u on peer node and local node",
                    spec_asn, spec_file_id, next);
                OG_LOG_RUN_ERR("[Log Receiver] asn %u located in different fileid %u/%u on peer node and local node, "
                               "perhaps the add/drop logfile has not been replayed",
                               spec_asn, spec_file_id, next);
                return OG_ERROR;
            }
        }

        lrcv_lock_logfile(lrcv);

        file = &lrcv_get_file_set(lrcv)->items[lrcv->stream_curr_file];
        if (file->head.write_pos == CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size)) {
            if (spec_file_id == OG_INVALID_FILEID || spec_asn == OG_INVALID_ASN) {
                lrcv_unlock_logfile(lrcv);
                return OG_SUCCESS;
            }
        }

        lrcv_get_next_file(lrcv, &next, OG_TRUE);
        if (next == lrcv->stream_active_file) {
            lrcv_unlock_logfile(lrcv);
            continue;
        }

        uint16 pre_fileid = lrcv->stream_curr_file;
        file = &lrcv_get_file_set(lrcv)->items[lrcv->stream_curr_file];
        /* A standby stream file is addressed by the source's persisted points.
         * Its first batch after BUILD may start beyond the local file header,
         * so a sequential scan from byte zero would stop at the unpopulated
         * prefix and move write_pos behind already received source blocks. */
        if (DB_NOT_READY(session) && !lrcv_uses_source_points(lrcv) &&
            log_repair_file_offset(session, file) != OG_SUCCESS) {
            OG_THROW_ERROR(ERR_SWITCH_LOGFILE, "repair current log offset failed");
            lrcv_unlock_logfile(lrcv);
            return OG_ERROR;
        }
        lrcv_flush_stream_head(lrcv, file);
        status = lrcv_switch_stream_file(lrcv);

        if (need_skip) {
            file = &lrcv_get_file_set(lrcv)->items[pre_fileid];
            file->head.asn = OG_INVALID_ASN;
            file->ctrl->status = LOG_FILE_INACTIVE;
            file->ctrl->archived = OG_FALSE;
            lrcv_flush_stream_head(lrcv, file);
            if (db_save_log_ctrl(session, pre_fileid, lrcv->src_node_id) != OG_SUCCESS) {
                CM_ABORT(0, "[Log Receiver] ABORT INFO: save control space file failed when switch stream log file");
            }
        }

        file = &lrcv_get_file_set(lrcv)->items[lrcv->stream_curr_file];
        if (status == OG_SUCCESS &&
            !(spec_file_id == OG_INVALID_FILEID || spec_asn == OG_INVALID_ASN ||
              (lrcv->stream_curr_file == spec_file_id && file->head.asn == spec_asn))) {
            need_skip = OG_TRUE;
            lrcv_unlock_logfile(lrcv);
            OG_LOG_RUN_INF("[Log Receiver] Switch stream %u log, need to skip file %u asn %u state %d",
                           lrcv->src_node_id, lrcv->stream_curr_file, file->head.asn, file->ctrl->status);
            continue;
        }

        lrcv_unlock_logfile(lrcv);
        return status;
    }
}

/*
 * Close the log file handles opened by this receiver for a remote stream.
 *
 * Identity, not bind state, decides whether this context owns stream handles:
 * a context whose stream was preempted by a newer connection is already
 * unbound (stream_bound == FALSE) but still owns the handles it opened, and
 * its own thread -- not the preempting one -- must close them.  Closing a
 * descriptor under a thread that may still be writing through it lets an
 * unrelated open() reuse that descriptor, so the takeover deliberately leaves
 * the handles for this cleanup.  file_set is only set once the context bound a
 * remote stream and is cleared by this cleanup, so it is a safe "ever bound"
 * flag; the local mirror stream uses the shared file handles instead.
 */
void lrcv_close_stream_files(lrcv_context_t *lrcv)
{
    if (lrcv != NULL) {
        lrcv->pend_cnt = 0;
        lrcv_file_stop_publisher(lrcv);
        redo_mailbox_writer_close(&lrcv->mailbox_writer);
    }
    if (lrcv == NULL || lrcv->session == NULL || lrcv->file_set == NULL ||
        (lrcv->src_node_id == lrcv->session->kernel->id && lrcv->private_file_set == NULL)) {
        return;
    }

    for (uint32 i = 0; i < lrcv->stream_logfile_hwm; i++) {
        if (lrcv->stream_handle[i] >= 0) {
            log_file_t *file = &lrcv->file_set->items[i];
            cm_close_device(file->ctrl->type, &lrcv->stream_handle[i]);
            lrcv->stream_handle[i] = -1;
        }
    }
    if (lrcv->private_file_set != NULL) {
        CM_FREE_PTR(lrcv->mailbox);
        CM_FREE_PTR(lrcv->private_controls);
        CM_FREE_PTR(lrcv->private_node_ctrl);
        CM_FREE_PTR(lrcv->private_file_set);
        lrcv->file_set = NULL;
    }
}

static lrcv_context_t *lrcv_get_stream_locked(lrcv_mgr_t *mgr, uint32 src_node_id)
{
    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        lrcv_context_t *lrcv = &mgr->streams[i];
        if (lrcv->stream_bound && lrcv->src_node_id == src_node_id) {
            return lrcv;
        }
    }
    return NULL;
}

lrcv_context_t *lrcv_get_stream(knl_session_t *session, uint32 src_node_id)
{
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    lrcv_context_t *result;

    cm_spin_lock(&mgr->lock, NULL);
    result = lrcv_get_stream_locked(mgr, src_node_id);
    cm_spin_unlock(&mgr->lock);
    return result;
}

bool32 lrcv_async_write_enabled(void)
{
    return (bool32)(g_lrcv_async_write != 0);
}

lrcv_context_t *lrcv_get_local_stream(knl_session_t *session)
{
    if (!db_dual_cluster_enabled(session)) {
        return &session->kernel->lrcv_mgr.streams[0];
    }

    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    lrcv_context_t *result = NULL;
    bool32 has_bound_stream = OG_FALSE;

    cm_spin_lock(&mgr->lock, NULL);
    result = lrcv_get_stream_locked(mgr, session->kernel->id);
    if (result != NULL) {
        cm_spin_unlock(&mgr->lock);
        return result;
    }

    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        if (mgr->streams[i].stream_bound) {
            has_bound_stream = OG_TRUE;
            break;
        }
    }

    /* Before the first source is bound, preserve the legacy default context. */
    if (!has_bound_stream) {
        result = &mgr->streams[0];
    }
    cm_spin_unlock(&mgr->lock);
    return result;
}

bool32 lrcv_has_active_session(knl_session_t *session)
{
    if (para_log_dual_cluster_enabled(session)) {
        return para_repl_receiver_active(session);
    }
    if (!db_dual_cluster_enabled(session)) {
        return session->kernel->lrcv_mgr.streams[0].session != NULL;
    }

    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    bool32 result = OG_FALSE;

    cm_spin_lock(&mgr->lock, NULL);
    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        if (mgr->streams[i].session != NULL) {
            result = OG_TRUE;
            break;
        }
    }
    cm_spin_unlock(&mgr->lock);
    return result;
}

bool32 lrcv_has_status(knl_session_t *session, lrcv_status_t status)
{
    if (para_log_dual_cluster_enabled(session) && status == LRCV_NEED_REPAIR) {
        return para_repl_receiver_needs_repair(session);
    }
    if (!db_dual_cluster_enabled(session)) {
        lrcv_context_t *lrcv = &session->kernel->lrcv_mgr.streams[0];
        cm_spin_lock(&lrcv->lock, NULL);
        bool32 result = lrcv->status == status;
        cm_spin_unlock(&lrcv->lock);
        return result;
    }

    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    bool32 result = OG_FALSE;
    bool32 has_bound_stream = OG_FALSE;
    bool32 legacy_match = OG_FALSE;

    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        lrcv_context_t *lrcv = &mgr->streams[i];
        cm_spin_lock(&lrcv->lock, NULL);
        if (lrcv->stream_bound) {
            has_bound_stream = OG_TRUE;
            if (lrcv->status == status) {
                result = OG_TRUE;
            }
        } else if (i == 0 && lrcv->session != NULL && lrcv->status == status) {
            /* Keep pre-bind errors visible through the legacy context. */
            legacy_match = OG_TRUE;
        }
        cm_spin_unlock(&lrcv->lock);
    }
    return (bool32)(result || (!has_bound_stream && legacy_match));
}

bool32 lrcv_has_state(knl_session_t *session, rep_state_t state)
{
    if (!db_dual_cluster_enabled(session)) {
        lrcv_context_t *lrcv = &session->kernel->lrcv_mgr.streams[0];
        cm_spin_lock(&lrcv->lock, NULL);
        bool32 result = lrcv->state == state;
        cm_spin_unlock(&lrcv->lock);
        return result;
    }

    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    bool32 result = OG_FALSE;
    bool32 has_bound_stream = OG_FALSE;
    bool32 legacy_match = OG_FALSE;

    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        lrcv_context_t *lrcv = &mgr->streams[i];
        cm_spin_lock(&lrcv->lock, NULL);
        if (lrcv->stream_bound) {
            has_bound_stream = OG_TRUE;
            if (lrcv->state == state) {
                result = OG_TRUE;
            }
        } else if (i == 0 && lrcv->session != NULL && lrcv->state == state) {
            legacy_match = OG_TRUE;
        }
        cm_spin_unlock(&lrcv->lock);
    }
    return (bool32)(result || (!has_bound_stream && legacy_match));
}

bool32 lrcv_has_unready_stream(knl_session_t *session)
{
    if (!db_dual_cluster_enabled(session)) {
        lrcv_context_t *lrcv = &session->kernel->lrcv_mgr.streams[0];
        cm_spin_lock(&lrcv->lock, NULL);
        bool32 result = lrcv->session != NULL && lrcv->status < LRCV_PREPARE;
        cm_spin_unlock(&lrcv->lock);
        return result;
    }

    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    bool32 result = OG_FALSE;
    bool32 has_bound_stream = OG_FALSE;
    bool32 legacy_unready = OG_FALSE;

    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        lrcv_context_t *lrcv = &mgr->streams[i];
        cm_spin_lock(&lrcv->lock, NULL);
        if (lrcv->stream_bound) {
            has_bound_stream = OG_TRUE;
            if (lrcv->session != NULL && lrcv->status < LRCV_PREPARE) {
                result = OG_TRUE;
            }
        } else if (i == 0 && lrcv->session != NULL && lrcv->status < LRCV_PREPARE) {
            legacy_unready = OG_TRUE;
        }
        cm_spin_unlock(&lrcv->lock);
    }
    return (bool32)(result || (!has_bound_stream && legacy_unready));
}

void lrcv_set_reconnected(knl_session_t *session, bool32 reconnected)
{
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    bool32 has_bound_stream = OG_FALSE;

    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        lrcv_context_t *lrcv = &mgr->streams[i];
        cm_spin_lock(&lrcv->lock, NULL);
        if (lrcv->stream_bound) {
            has_bound_stream = OG_TRUE;
            lrcv->reconnected = reconnected;
        }
        cm_spin_unlock(&lrcv->lock);
    }
    if (!has_bound_stream) {
        cm_spin_lock(&mgr->streams[0].lock, NULL);
        mgr->streams[0].reconnected = reconnected;
        cm_spin_unlock(&mgr->streams[0].lock);
    }
}

void lrcv_set_timeout(knl_session_t *session, uint32 timeout)
{
    if (para_log_dual_cluster_enabled(session)) {
        para_repl_receiver_set_timeout(session, timeout);
        return;
    }
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;

    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        cm_spin_lock(&mgr->streams[i].lock, NULL);
        mgr->streams[i].timeout = timeout;
        cm_spin_unlock(&mgr->streams[i].lock);
    }
}

/*
 * Recycle stream log files whose head is before the given point.
 *
 * Local stream: the file group is the node's own redo files and is recycled
 * by the kernel (log_recycle_file), including the DBStor/RAW path.
 *
 * Remote stream: the group is LOGFILE_SET(session, src_node_id), which on a
 * physical standby is never touched by the archiver (the standby archiver
 * only handles the local node).  If the archive requirement were kept here,
 * the group would fill up and the receiver's log switch would block forever:
 * the switch waits for a free file, the LRPL waits for the drain frontier
 * (which needs this receiver to keep processing messages), recycling needs
 * the applied point to advance (which needs the LRPL) -- a cycle with no
 * exit.  Received redo on a standby is consumed by replay, so the archive
 * gate is dropped there; on a primary node the gate is kept so a file is
 * only reused after the archiver has covered it.
 */
static bool32 lrcv_file_replay_consumed(lrcv_context_t *lrcv, uint32 file_id, uint64 applied_lfn,
                                        log_point_t *rcy_point)
{
    log_file_t *file = &lrcv_get_file_set(lrcv)->items[file_id];
    if (LRCV_LOG_POINT_ON_POST_FILE(*rcy_point, file->head)) {
        return OG_TRUE;
    }

    uint64 file_last_lfn = lrcv->stream_file_last_lfn[file_id];
    return (file_last_lfn != 0 && applied_lfn >= file_last_lfn);
}

static void lrcv_recycle_file(lrcv_context_t *lrcv, log_point_t *point)
{
    if (lrcv->private_file_set != NULL) {
        return;
    }
    if (DB_CLUSTER_NO_CMS) {
        return;
    }

    /*
     * On a cluster standby every bound stream is a received stream,
     * including the one whose src_node_id equals the local node id.  The
     * legacy local path (log_recycle_file) is meant for a node's own online
     * redo and refuses to recycle a file until it has been archived, but a
     * non-DBStor standby never starts an archiver for the received files
     * (arch_start skips non-primary nodes and arch_init_proc_standby only
     * runs in DBStor mode), so a fully replayed file could never become
     * INACTIVE and lrcv_wait_logfile_no_active would spin forever on
     * ckpt_trigger.  Route such streams through the same per-node recycle
     * logic as the remote streams, which consumes by replay point and skips
     * the archive requirement on a standby (physical or cascaded).
     */
    bool32 received_stream = lrcv_is_remote_stream(lrcv) ||
        (DB_IS_CLUSTER(lrcv->session) && !DB_IS_PRIMARY(&lrcv->session->kernel->db));
    if (!received_stream) {
        log_recycle_file(lrcv->session, point);
        return;
    }

    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    database_t *db = &lrcv->session->kernel->db;
    bool32 need_arch = !DB_IS_PHYSICAL_STANDBY(db);
    arch_log_id_t last_arch_log;
    if (need_arch) {
        arch_last_archived_log(lrcv->session, ARCH_DEFAULT_DEST, &last_arch_log);
    }

    log_file_t *file = &file_set->items[lrcv->stream_active_file];
    if (lrcv->wait_info.waiting) {
        return;
    }

    /* A caller may pass a ctrl point that is checkpoint-lagged.  Recycle is
     * destructive, so always use the completion-published apply frontier. */
    uint64 applied_lfn = lrcv_applied_lfn_for_switch(lrcv);
    lrcv_lock_logfile(lrcv);
    uint32 file_id = lrcv->stream_active_file;
    for (;;) {
        file = &file_set->items[file_id];
        if ((file_id == lrcv->stream_curr_file) ||
            (need_arch && (file->head.asn > last_arch_log.asn ||
                           (file->ctrl->status == LOG_FILE_ACTIVE && !file->ctrl->archived)))) {
            break;
        }
        if (!lrcv_file_replay_consumed(lrcv, file_id, applied_lfn, point)) {
            if (file->ctrl->status == LOG_FILE_ACTIVE && lrcv->stream_file_last_lfn[file_id] == 0) {
                OG_LOG_RUN_WAR("[Log Receiver] defer recycling active file %u of stream %u: last lfn unknown and "
                               "replay point has not passed the file, rcy [%u-%u/%u/%llu]",
                               file_id, lrcv->src_node_id, point->rst_id, point->asn, point->block_id,
                               applied_lfn);
            }
            break;
        }
        /* An ACTIVE file with no known tail LFN may still contain redo.
         * lrcv_file_replay_consumed only permits it when the supplied applied
         * point is in a later file; otherwise keep it active and retry. */
        file->ctrl->status = LOG_FILE_INACTIVE;
        file->ctrl->archived = OG_FALSE;
        cm_latch_x(&file->latch, lrcv->session->id, NULL);
        file->head.asn = OG_INVALID_ASN;
        file->head.write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
        /*
         * Keep the block size consistent on every head (re)initialization:
         * freshly created per-node files on a standby may carry a zeroed
         * head, and readers that consume the head (log-switch wait and
         * source-point reads) rely on a valid block size.
         */
        file->head.block_size = file->ctrl->block_size;
        file->arch_pos = 0;
        lrcv->stream_file_last_lfn[file_id] = 0;
        cm_unlatch(&file->latch, NULL);

        lrcv->stream_free_size += log_file_freesize(file);
        lrcv_get_next_file(lrcv, &file_id, OG_FALSE);
        lrcv->stream_active_file = (uint16)file_id;
        lrcv_get_node_ctrl(lrcv)->log_first = file_id;
        if (db_save_log_ctrl(lrcv->session, file_id, lrcv->src_node_id) != OG_SUCCESS) {
            CM_ABORT(0, "[Log Receiver] ABORT INFO: save core control file failed when recycling stream log file");
        }
        if (dtc_save_ctrl(lrcv->session, lrcv->src_node_id) != OG_SUCCESS) {
            CM_ABORT(0, "[Log Receiver] ABORT INFO: save node control failed when recycling stream log file");
        }
    }
    lrcv_sync_stream_state(lrcv);
    lrcv_unlock_logfile(lrcv);
}

static bool32 lrcv_need_suspend(lrcv_context_t *lrcv)
{
    database_t *db = &lrcv->session->kernel->db;

    if (lrcv->private_file_set != NULL) {
        return lrcv->status == LRCV_NEED_REPAIR && DB_IS_PHYSICAL_STANDBY(db) && lrcv->peer_role == PEER_PRIMARY;
    }
    if (lrcv->session->kernel->lftc_client_ctx.arch_lost) {
        lrcv->status = LRCV_NEED_REPAIR;
        return OG_TRUE;
    }

    if (lrcv->session->kernel->rcy_ctx.log_decrypt_failed) {
        lrcv->status = LRCV_NEED_REPAIR;
        return OG_TRUE;
    }

    if (lrcv->status == LRCV_NEED_REPAIR && DB_IS_PHYSICAL_STANDBY(db) && lrcv->peer_role == PEER_PRIMARY) {
        return OG_TRUE;
    }

    return OG_FALSE;
}

static bool32 lrcv_rcv_msg_is_valid(lrcv_context_t *lrcv)
{
    char *extend_buf = lrcv->extend_buf.read_buf.aligned_buf;

    switch (lrcv->header.type) {
        case REP_BATCH_REQ: {
            rep_batch_req_t *req = (rep_batch_req_t *)extend_buf;
            if (log_point_is_invalid(&req->log_point) || log_point_is_invalid(&req->curr_point) ||
                req->compress_alg < COMPRESS_NONE || req->compress_alg > COMPRESS_LZ4 ||
                req->log_file_id >= lrcv_get_logfile_hwm(lrcv)) {
                return OG_FALSE;
            }
            break;
        }

        case REP_QUERY_STATUS_REQ: {
            /* Check the minimum before dereferencing fields in a partial packet. */
            if (lrcv->header.size < sizeof(rep_msg_header_t) + REP_QUERY_STATUS_REQ_V1_SHORT_SIZE) {
                return OG_FALSE;
            }
            rep_query_status_req_t *query_req = (rep_query_status_req_t *)extend_buf;
            if (db_dual_cluster_enabled(lrcv->session) != (query_req->version >= ST_VERSION_2)) {
                OG_LOG_RUN_ERR("[Log Receiver] replication mode mismatch: dual_cluster=%u peer_version=%u",
                    db_dual_cluster_enabled(lrcv->session), (uint32)query_req->version);
                return OG_FALSE;
            }
            if (rep_query_status_req_wire_size(query_req->version, query_req->log_num, lrcv->header.size) == 0 ||
                log_point_is_invalid(&query_req->curr_point)) {
                return OG_FALSE;
            }
            break;
        }

        case REP_ROUTE_PROBE_REQ: {
            if (!(db_dual_cluster_enabled(lrcv->session) && DB_IS_CLUSTER(lrcv->session)) ||
                lrcv->header.size != sizeof(rep_msg_header_t) + sizeof(rep_route_probe_req_t)) {
                return OG_FALSE;
            }
            break;
        }

        case REP_ROUTE_REBALANCE_PROBE_REQ: {
            if (!(db_dual_cluster_enabled(lrcv->session) && DB_IS_CLUSTER(lrcv->session)) ||
                lrcv->header.size != sizeof(rep_msg_header_t) + sizeof(rep_route_probe_req_t)) {
                return OG_FALSE;
            }
            break;
        }

        case REP_SWITCH_RESP: {
            rep_switch_resp_t *switch_resp = (rep_switch_resp_t *)extend_buf;
            if (switch_resp->state < REP_STATE_NORMAL || switch_resp->state > REP_STATE_REJECTED) {
                return OG_FALSE;
            }
            break;
        }

        case REP_CLUSTER_SWITCH_RESP: {
            rep_cluster_switch_resp_t *resp = (rep_cluster_switch_resp_t *)extend_buf;

            if (!db_dual_cluster_enabled(lrcv->session) ||
                resp->state < REP_STATE_NORMAL || resp->state > REP_STATE_REJECTED) {
                return OG_FALSE;
            }
            break;
        }

        case REP_ABR_REQ: {
            rep_abr_req_t *abr_req = (rep_abr_req_t *)extend_buf;
            if (abr_req->blk_size != lrcv->session->kernel->attr.page_size) {
                return OG_FALSE;
            }
            break;
        }

        case REP_HEART_BEAT_REQ: {
            if (lrcv->header.size != sizeof(rep_msg_header_t) &&
                (!db_dual_cluster_enabled(lrcv->session) ||
                 lrcv->header.size != sizeof(rep_msg_header_t) + sizeof(rep_hb_req_t))) {
                return OG_FALSE;
            }
            break;
        }

        case REP_RECORD_BACKUPSET_RESP: {
            break;
        }

        default: {
            return OG_FALSE;
        }
    }

    return OG_TRUE;
}

static bool32 lrcv_need_exit(lrcv_context_t *lrcv)
{
    database_t *db = &lrcv->session->kernel->db;

    if (lrcv->session->killed) {
        OG_LOG_RUN_INF("Log receiver thread has been killed");
        return OG_TRUE;
    }

    if (db->status >= DB_STATUS_MOUNT && DB_IS_PRIMARY(db)) {
        OG_LOG_RUN_INF("[Log Receiver] database role is primary, database status is %s, thread will exit normally",
                       db_get_status(lrcv->session));
        return OG_TRUE;
    }

    return OG_FALSE;
}

/*
 * EXPERIMENT (g_lrcv_async_write): dedicated writer thread.  It waits for a
 * filled block, writes the whole block at the file/offset captured when the
 * block was submitted, then publishes that file head write_pos and the
 * received-batch watermark.  ACKs are still sent by the receive thread only
 * after lrcv_async_drain() has waited for every submitted block, so the
 * "ACK after durable write" ordering is preserved.
 */
static void lrcv_writer_proc(thread_t *thread)
{
    lrcv_context_t *lrcv = (lrcv_context_t *)thread->argument;

    cm_set_thread_name("lrcv_writer");
    OG_LOG_RUN_INF("[Log Receiver] async writer thread started");

    while (lrcv->writer_run && !lrcv->taken_over) {
        cm_spin_lock(&lrcv->wlock, NULL);
        if (!lrcv->wblock_submit) {
            cm_spin_unlock(&lrcv->wlock);
            cm_sleep(1);
            continue;
        }

        uint32 blk = lrcv->wsub_idx;
        uint32 blk_bytes = lrcv->wsub_bytes;
        uint64 blk_end_lfn = lrcv->wsub_end_lfn;
        uint32 write_file_id = lrcv->wsub_file_id;
        uint64 write_offset = lrcv->wsub_write_pos;
        lrcv->wblock_submit = OG_FALSE; /* writer takes ownership of this block */
        cm_spin_unlock(&lrcv->wlock);

        logfile_set_t *file_set = lrcv_get_file_set(lrcv);
        /*
         * The target belongs to the submitted block, not to the stream's
         * current file at drain time.  Rotation/reset paths drain before
         * changing layout; the head check below turns any future violation
         * into a stream error instead of silently writing redo into another
         * file (or into a changed offset of the same file).
         */
        lrcv_lock_logfile(lrcv);
        if (lrcv->taken_over) {
            lrcv_unlock_logfile(lrcv);
            break;
        }
        log_file_t *file = &file_set->items[write_file_id];
        int32 handle = (lrcv->stream_bound && lrcv_is_remote_stream(lrcv))
                           ? lrcv->stream_handle[write_file_id]
                           : file->handle;
        if ((uint64)file->head.write_pos != write_offset) {
            uint64 actual_offset = (uint64)file->head.write_pos;
            lrcv_unlock_logfile(lrcv);
            OG_LOG_RUN_ERR("[Log Receiver][writer] target changed before async write: stream=%u file=%u "
                           "expected_offset=%llu actual_offset=%llu lfn=..%llu bytes=%u",
                           lrcv->src_node_id, write_file_id, (uint64)write_offset,
                           actual_offset, (uint64)blk_end_lfn, blk_bytes);
            lrcv->writer_run = OG_FALSE;
            return;
        }
        if (lrcv->wdiag_blocks != 0 && write_file_id == (uint32)lrcv->wdiag_file_id &&
            write_offset != lrcv->wdiag_prev_end) {
            OG_LOG_RUN_ERR("[RST-DIAG] writer non-contiguous placement: file %u write offset %llu but previous "
                           "block ended at %llu (delta %lld, stream %u, lfn ..%llu) -- %s",
                           write_file_id, (uint64)write_offset, (uint64)lrcv->wdiag_prev_end,
                           (long long)(write_offset - lrcv->wdiag_prev_end), lrcv->src_node_id,
                           (uint64)lrcv->wsub_end_lfn, write_offset > lrcv->wdiag_prev_end ? "byte hole" : "overlap");
        }
        if (g_lrcv_skip_disk_flush == 0 &&
            cm_write_device(file->ctrl->type, handle, write_offset, lrcv->wbuf[blk].aligned_buf,
                            blk_bytes) != OG_SUCCESS) {
            lrcv_unlock_logfile(lrcv);
            OG_LOG_RUN_ERR("[Log Receiver][writer] failed to write block size %u into %s[%u] at %llu",
                           blk_bytes, file->ctrl->name, lrcv_get_curr_file(lrcv),
                           (unsigned long long)write_offset);
            lrcv->writer_run = OG_FALSE;
            return;
        }

        file->head.write_pos = (uint64)write_offset + blk_bytes;
        lrcv->wdiag_file_id = (uint16)write_file_id;
        lrcv->wdiag_prev_end = (uint64)write_offset + blk_bytes;
        if (++lrcv->wdiag_blocks <= 2 || (lrcv->wdiag_blocks % 4096) == 0) {
            OG_LOG_RUN_WAR("[RST-DIAG] writer block #%llu: stream %u file %u offset %llu bytes %u -> end %llu "
                           "(lfn ..%llu; submit snapshot file %u offset %llu)",
                           (uint64)lrcv->wdiag_blocks, lrcv->src_node_id, write_file_id, (uint64)write_offset,
                           blk_bytes, (uint64)lrcv->wdiag_prev_end, (uint64)lrcv->wsub_end_lfn,
                           (uint32)lrcv->wsub_file_id, (uint64)lrcv->wsub_write_pos);
        }
        file->head.last = lrcv->wsub_end_scn;
        if (file->head.first == OG_INVALID_ID64) {
            file->head.first = lrcv->wsub_first_scn;
            file->head.first_lsn = lrcv->wsub_first_lsn;
        }
        if (g_lrcv_skip_disk_flush == 0) {
            uint64 flushed_lfn = (uint64)cm_atomic_get((atomic_t *)&lrcv->stream_flushed_lfn);
            if (blk_end_lfn > flushed_lfn) {
                cm_atomic_set((atomic_t *)&lrcv->stream_flushed_lfn, (int64)blk_end_lfn);
            }
            /* blk_bytes is the sum of space_size-aligned batches in this write block */
            rcy_throughput_note_recv((uint64)blk_bytes);
        }
        lrcv_unlock_logfile(lrcv);

        cm_spin_lock(&lrcv->wlock, NULL);
        lrcv->wsub_idx = 2; /* block done, back to the receiver */
        cm_spin_unlock(&lrcv->wlock);
    }

    lrcv->writer_run = OG_FALSE;
    OG_LOG_RUN_INF("[Log Receiver] async writer thread closed");
}

static status_t lrcv_async_ensure_writer(lrcv_context_t *lrcv)
{
    if (lrcv_preempted(lrcv)) {
        return OG_ERROR;
    }
    if (lrcv->writer_run) {
        return OG_SUCCESS;
    }

    cm_spin_lock(&lrcv->wlock, NULL);
    if (lrcv->writer_run) {
        cm_spin_unlock(&lrcv->wlock);
        return OG_SUCCESS;
    }

    if (lrcv->wbuf[0].aligned_buf == NULL) {
        uint32 blk_size = (lrcv->wblk_size != 0) ? lrcv->wblk_size : (uint32)SIZE_M(1);
        for (uint32 i = 0; i < 2; i++) {
            if (cm_aligned_malloc((int64)blk_size, "lrcv writer block", &lrcv->wbuf[i]) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[Log Receiver] failed to alloc async writer block %u size %u", i, blk_size);
                cm_spin_unlock(&lrcv->wlock);
                return OG_ERROR;
            }
        }
        lrcv->wblk_size = blk_size;
    }

    lrcv->wfill = 0;
    lrcv->wfill_start_pos = 0;
    lrcv->wfill_idx = 0;
    lrcv->wsub_idx = 2;
    lrcv->wblock_submit = OG_FALSE;
    lrcv->wdiag_file_id = OG_INVALID_ID16;
    lrcv->wdiag_prev_end = 0;
    lrcv->wdiag_blocks = 0;
    lrcv->writer_run = OG_TRUE;
    if (cm_create_thread(lrcv_writer_proc, 0, lrcv, &lrcv->writer_thread) != OG_SUCCESS) {
        lrcv->writer_run = OG_FALSE;
        cm_spin_unlock(&lrcv->wlock);
        OG_LOG_RUN_ERR("[Log Receiver] failed to create async writer thread");
        return OG_ERROR;
    }
    cm_spin_unlock(&lrcv->wlock);
    return OG_SUCCESS;
}

static status_t lrcv_async_submit_filling(lrcv_context_t *lrcv)
{
    if (lrcv->wfill == 0) {
        return OG_SUCCESS;
    }

    for (;;) {
        cm_spin_lock(&lrcv->wlock, NULL);
        if (lrcv->wsub_idx == 2) {
            break;
        }
        cm_spin_unlock(&lrcv->wlock);
        if (!lrcv->writer_run) {
            return OG_ERROR;
        }
        cm_sleep(1);
    }

    /*
     * [RST-DIAG] Hand the block over together with the file its content
     * belongs to.  The buffer is filled batch by batch and is agnostic to
     * stream-file rotation: a block can therefore hold batches of a file that
     * is no longer the receiver's current file by the time it is drained.  Log
     * it here, at the handover, and again in the writer thread, so a
     * misplaced/lost redo tail is witnessed at the moment it happens.
     */
    lrcv->wsub_idx = lrcv->wfill_idx;
    lrcv->wsub_bytes = lrcv->wfill;
    lrcv->wsub_end_lfn = lrcv->wfill_end_lfn;
    lrcv->wsub_first_scn = lrcv->wfill_first_scn;
    lrcv->wsub_first_lsn = lrcv->wfill_first_lsn;
    lrcv->wsub_end_scn = lrcv->wfill_end_scn;
    lrcv->wsub_file_id = lrcv->wfill_file_id;
    lrcv_lock_logfile(lrcv);
    if ((uint32)lrcv->wfill_file_id != lrcv_get_curr_file(lrcv)) {
        lrcv_unlock_logfile(lrcv);
        lrcv->wsub_idx = 2;
        cm_spin_unlock(&lrcv->wlock);
        OG_LOG_RUN_ERR("[Log Receiver] async block crosses a stream-file transition: stream=%u block_file=%u "
                       "current_file=%u lfn=..%llu; the layout must be drained before switching",
                       lrcv->src_node_id, (uint32)lrcv->wfill_file_id, lrcv_get_curr_file(lrcv),
                       (uint64)lrcv->wfill_end_lfn);
        return OG_ERROR;
    }
    log_file_t *file = &lrcv_get_file_set(lrcv)->items[lrcv->wfill_file_id];
    if ((uint64)file->head.write_pos != lrcv->wfill_start_pos) {
        uint64 actual_offset = (uint64)file->head.write_pos;
        uint64 expected_offset = lrcv->wfill_start_pos;
        lrcv_unlock_logfile(lrcv);
        lrcv->wsub_idx = 2;
        cm_spin_unlock(&lrcv->wlock);
        OG_LOG_RUN_ERR("[Log Receiver] async append cursor changed: stream=%u file=%u expected_offset=%llu "
                       "actual_offset=%llu lfn=..%llu",
                       lrcv->src_node_id, (uint32)lrcv->wfill_file_id, expected_offset, actual_offset,
                       (uint64)lrcv->wfill_end_lfn);
        return OG_ERROR;
    }
    lrcv->wsub_write_pos = lrcv->wfill_start_pos;
    lrcv_unlock_logfile(lrcv);
    lrcv->wfill_idx ^= 1;
    lrcv->wfill = 0;
    lrcv->wblock_submit = OG_TRUE;
    cm_spin_unlock(&lrcv->wlock);

    /* Account the reserved bytes against the stream free space. */
    lrcv_set_free_size(lrcv, lrcv_get_free_size(lrcv) - lrcv->wsub_bytes);
    return OG_SUCCESS;
}

/* Wait until every submitted block has been written by the writer thread. */
static status_t lrcv_async_drain(lrcv_context_t *lrcv)
{
    if (!lrcv->writer_run && lrcv->wfill == 0 && lrcv->wsub_idx == 2) {
        return OG_SUCCESS;
    }

    if (lrcv_async_submit_filling(lrcv) != OG_SUCCESS) {
        return OG_ERROR;
    }

    for (;;) {
        cm_spin_lock(&lrcv->wlock, NULL);
        bool32 done = (lrcv->wsub_idx == 2);
        cm_spin_unlock(&lrcv->wlock);
        if (done) {
            return OG_SUCCESS;
        }
        if (!lrcv->writer_run) {
            return OG_ERROR;
        }
        cm_sleep(1);
    }
}

/* Stop the writer thread (if any) and release the double buffers.  Un-written
 * buffered data is dropped: it was never ACKed, so the primary re-sends it
 * after the next handshake. */
void lrcv_async_writer_stop(lrcv_context_t *lrcv)
{
    if (lrcv == NULL) {
        return;
    }

    cm_spin_lock(&lrcv->wlock, NULL);
    lrcv->writer_run = OG_FALSE;
    cm_spin_unlock(&lrcv->wlock);

    if (lrcv->writer_thread.id != 0) {
        cm_close_thread(&lrcv->writer_thread);
    }

    cm_aligned_free(&lrcv->wbuf[0]);
    cm_aligned_free(&lrcv->wbuf[1]);
    lrcv->wfill = 0;
    lrcv->wfill_idx = 0;
    lrcv->wsub_idx = 2;
    lrcv->wblock_submit = OG_FALSE;
    lrcv->wblk_size = 0;
}

/* EXPERIMENT: buffer one batch into the filling block instead of writing it
 * synchronously.  Callers keep DEV_TYPE_ULOG and oversized batches on the
 * synchronous lrcv_flush_log path. */
static log_batch_t *lrcv_last_batch(void *buffer, uint32 size)
{
    log_batch_t *batch = buffer;
    uint32 left = size;
    while (batch->space_size >= sizeof(log_batch_t) && left > batch->space_size &&
        left - batch->space_size >= sizeof(log_batch_t)) {
        left -= batch->space_size;
        batch = (log_batch_t *)((char *)batch + batch->space_size);
    }
    return batch;
}

static status_t lrcv_async_append_batch(lrcv_context_t *lrcv, log_point_t *log_point, void *batch,
                                        uint32 size, log_file_t *file)
{
    log_batch_t *batch_x = (log_batch_t *)batch;
    uint64 source_offset;
    uint64 expected_offset;

    if (lrcv_async_ensure_writer(lrcv) != OG_SUCCESS) {
        return OG_ERROR;
    }

    uint32 space_size = CM_CALC_ALIGN(size, file->ctrl->block_size);
    source_offset = (uint64)batch_x->head.point.block_id * file->ctrl->block_size;
    if (space_size > lrcv->wblk_size) {
        /* Oversized single batch: drain everything buffered, then write it
         * synchronously so the file layout stays sequential. */
        if (lrcv_async_drain(lrcv) != OG_SUCCESS) {
            return OG_ERROR;
        }
        return lrcv_flush_log(lrcv, log_point, batch, size, OG_TRUE);
    }

    /* The async path only combines writes that extend the file contiguously.
     * A resend can begin before the current tail; drain buffered writes and
     * let the synchronous source-offset path overwrite that prefix. */
    if (lrcv->wfill != 0) {
        expected_offset = lrcv->wfill_start_pos + lrcv->wfill;
    } else {
        cm_spin_lock(&lrcv->wlock, NULL);
        if (lrcv->wsub_idx != 2) {
            expected_offset = lrcv->wsub_write_pos + lrcv->wsub_bytes;
        } else {
            lrcv_lock_logfile(lrcv);
            expected_offset = (uint64)file->head.write_pos;
            lrcv_unlock_logfile(lrcv);
        }
        cm_spin_unlock(&lrcv->wlock);
    }
    if (source_offset != expected_offset) {
        if (lrcv_async_drain(lrcv) != OG_SUCCESS) {
            return OG_ERROR;
        }
        return lrcv_flush_log(lrcv, log_point, batch, size, OG_TRUE);
    }

    if (lrcv->wfill + space_size > lrcv->wblk_size) {
        if (lrcv_async_submit_filling(lrcv) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    errno_t err = memcpy_sp(lrcv->wbuf[lrcv->wfill_idx].aligned_buf + lrcv->wfill,
                            (size_t)(lrcv->wblk_size - lrcv->wfill), batch, (size_t)space_size);
    knl_securec_check(err);
    if (lrcv->wfill == 0) {
        lrcv->wfill_first_scn = batch_x->scn;
        lrcv->wfill_first_lsn = batch_x->lsn;
        lrcv->wfill_file_id = (uint16)lrcv_get_curr_file(lrcv);
        lrcv->wfill_start_pos = source_offset;
    }
    lrcv->wfill += space_size;
    lrcv->wfill_end_scn = lrcv_last_batch(batch, size)->scn;
    lrcv->wfill_end_lfn = (uint64)log_point->lfn;
    return OG_SUCCESS;
}

static status_t lrcv_flush_log(lrcv_context_t *lrcv, log_point_t *log_point, void *batch, uint32 size,
                               bool32 dual_cluster)
{
    if (lrcv_preempted(lrcv)) {
        return OG_ERROR;
    }
    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    log_file_t *file = &file_set->items[lrcv_get_curr_file(lrcv)];
    log_batch_t *batch_x = (log_batch_t *)batch;
    /* ULOG uses LSN addressing. Byte-addressed files use the source batch's
     * block id directly. The first post-BUILD batch may be beyond the local
     * head, leaving an unpopulated prefix that is outside the source read point. */
    uint64 offset = (uint64)log_point->block_id * file->ctrl->block_size;
    if (dual_cluster) {
        offset = (file->ctrl->type == DEV_TYPE_ULOG) ? (uint64)log_point->lsn :
            (uint64)batch_x->head.point.block_id * file->ctrl->block_size;
    }
    uint32 space_size = CM_CALC_ALIGN(size, file->ctrl->block_size);
    log_batch_tail_t *tail = (log_batch_tail_t *)((char *)batch + batch_x->size - sizeof(log_batch_tail_t));
    uint64 old_write_pos = (uint64)file->head.write_pos;
    uint64 end_pos = offset + space_size;
    uint64 extend_size = 0;

    if (dual_cluster && file->ctrl->type != DEV_TYPE_ULOG) {
        uint64 head_size = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
        if (offset < head_size || end_pos > (uint64)file->ctrl->size) {
            OG_LOG_RUN_ERR("[Log Receiver] stream %u source block %u is outside file %u bounds: offset %llu, "
                           "header_end %llu, end %llu, file_size %lld",
                           lrcv->src_node_id, batch_x->head.point.block_id, lrcv_get_curr_file(lrcv), offset,
                           head_size, end_pos, (long long)file->ctrl->size);
            lrcv_needrepair(lrcv);
            return OG_ERROR;
        }
        if (end_pos > old_write_pos) {
            extend_size = end_pos - old_write_pos;
        }
    } else {
        extend_size = space_size;
    }

    int32 write_handle = (lrcv->stream_bound && lrcv_is_remote_stream(lrcv))
                             ? lrcv->stream_handle[lrcv_get_curr_file(lrcv)]
                             : file->handle;
    if (!dual_cluster || g_lrcv_skip_disk_flush == 0) {
        if (cm_write_device(file->ctrl->type, write_handle, offset, batch, space_size) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] failed to write log into %s[%u] with log size %u at point [%u-%u/%llu]",
                           file->ctrl->name, lrcv_get_curr_file(lrcv), space_size,
                           file->head.rst_id, file->head.asn, file->head.write_pos);
            return OG_ERROR;
        }
        if (dual_cluster) {
            /* Include synchronous writes in the writer's continuity probe. */
            lrcv->wdiag_file_id = (uint16)lrcv_get_curr_file(lrcv);
            lrcv->wdiag_prev_end = MAX(old_write_pos, end_pos);
            rcy_throughput_note_recv((uint64)space_size);
        }
    }

    OG_LOG_DEBUG_INF("[Log Receiver] Write space size %u into log file[%u] at point [%u-%u/%llu] to %llu "
                     "size %u head [%llx/%llu/%llu] tail [%llx/%llu]",
                     space_size, lrcv_get_curr_file(lrcv), file->head.rst_id, file->head.asn,
                     file->head.write_pos, offset + space_size, batch_x->size, batch_x->head.magic_num,
                     (uint64)batch_x->head.point.lfn, batch_x->raft_index, tail->magic_num, (uint64)tail->point.lfn);
    /* Read by LRPL from another thread.  Keep the durable receive watermark
     * monotonic when the primary re-sends an already-flushed prefix. */
    if (dual_cluster && g_lrcv_skip_disk_flush == 0) {
        uint64 flushed_lfn = (uint64)cm_atomic_get((atomic_t *)&lrcv->stream_flushed_lfn);
        if ((uint64)log_point->lfn > flushed_lfn) {
            cm_atomic_set((atomic_t *)&lrcv->stream_flushed_lfn, (int64)log_point->lfn);
        }
    }
    if (!lrcv->stream_bound || !lrcv_is_remote_stream(lrcv)) {
        lrcv->session->kernel->lfn = log_point->lfn;
    }
    if (!dual_cluster || end_pos > old_write_pos) {
        file->head.write_pos = end_pos;
    }
    /* A retry may overwrite an already-written prefix; keep its later tail SCN. */
    if (!dual_cluster) {
        file->head.last = batch_x->scn;
        log_point->block_id = (uint32)(end_pos / file->ctrl->block_size);
    } else if (end_pos >= old_write_pos) {
        file->head.last = lrcv_last_batch(batch, size)->scn;
        file->head.last_lsn = lrcv_last_batch(batch, size)->lsn;
    }
    if (file->head.first == OG_INVALID_ID64) {
        file->head.first = batch_x->scn;
        if (dual_cluster) {
            file->head.first_lsn = batch_x->lsn;
        } else {
            log_flush_head(lrcv->session, file);
        }
    }
    lrcv_set_free_size(lrcv, lrcv_get_free_size(lrcv) - extend_size);

    return OG_SUCCESS;
}

static status_t lrcv_process_heart_beat(lrcv_context_t *lrcv)
{
    knl_session_t *session = lrcv->session;
    /*
     * Heartbeat responses also report flush_point, which the primary's
     * SYNC commit wait (lsnd_wait) honors just like a batch ACK.  With
     * grouped head flushes, flush_point may be ahead of the on-disk head
     * while batches are pending, so flush the pending group (head + batch
     * ACKs) first: a heartbeat must never advertise redo whose stream-file
     * head is not persisted yet.
     */
    if (db_dual_cluster_enabled(session) && lrcv->pend_cnt > 0) {
        if (lrcv_flush_pending_acks(lrcv) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    if (lrcv->private_file_set != NULL) {
        dtc_node_ctrl_t saved;
        status_t read_status = OG_ERROR;
        for (uint32 attempt = 0; attempt < 1000; attempt++) {
            read_status = redo_mailbox_read_node(session, lrcv->src_node_id, &saved);
            if (read_status == OG_SUCCESS) {
                break;
            }
            cm_sleep(1);
        }
        if (read_status != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] heartbeat mailbox read failed stream=%u status=%d after 1s",
                           lrcv->src_node_id, (int32)read_status);
            return read_status;
        }
        *lrcv->private_node_ctrl = saved;
        lrcv->contflush_point = saved.rcy_point;
        lrcv->flush_point = lrcv->continuous_point;
    }
    char *buf = lrcv->send_buf.read_buf.aligned_buf;
    rep_msg_header_t *rep_msg_header = (rep_msg_header_t *)buf;
    rep_hb_resp_t *rep_hb_resp = (rep_hb_resp_t *)(buf + sizeof(rep_msg_header_t));
    cluster_view_t view = { 0 };
    status_t status;

    rep_msg_header->size = sizeof(rep_msg_header_t) + REP_HB_RESP_LEGACY_SIZE;
    rep_msg_header->type = REP_HEART_BEAT_RESP;

    rep_hb_resp->flush_point = lrcv->flush_point;
    lrcv_fill_peer_flush_point(lrcv, &rep_hb_resp->flush_point);
    rep_hb_resp->rcy_point = db_dual_cluster_enabled(session) ?
        lrcv_get_node_ctrl(lrcv)->rcy_point : session->kernel->redo_ctx.curr_replay_point;
    rep_hb_resp->replay_lsn = db_dual_cluster_enabled(session) ?
        (uint64)lrcv_get_node_ctrl(lrcv)->lsn : (uint64)session->kernel->lsn;
    rep_hb_resp->flush_scn = lrcv->flush_scn;
    rep_hb_resp->current_scn = DB_CURR_SCN(lrcv->session);
    rep_hb_resp->contflush_point.rst_id = lrcv->contflush_point.rst_id;
    rep_hb_resp->contflush_point.asn = lrcv->contflush_point.asn;
    if (db_dual_cluster_enabled(session) && DB_IS_CLUSTER(session) && lrcv->stream_bound && lrcv->peer_supports_route &&
        DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
        rc_get_cluster_view(&view, OG_FALSE);
        rep_hb_resp->cluster_epoch = session->kernel->db.ctrl.core.cluster_epoch;
        rep_hb_resp->alive_bitmap = view.is_stable ? view.bitmap : 0;
        rep_hb_resp->view_stable = view.is_stable;
        rep_hb_resp->view_version = view.version;
        rep_msg_header->size = sizeof(rep_msg_header_t) + sizeof(rep_hb_resp_t);
    }

    status = cs_write_stream(lrcv->pipe, buf, rep_msg_header->size,
                             (int32)cm_atomic_get(&session->kernel->attr.repl_pkg_size));
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to send heart beat response message to primary");
    }
    return status;
}

static status_t lrcv_fetch_archived_log(lrcv_context_t *lrcv, log_file_t *file, bool32 need_wait,
    char *arch_name, uint32 arch_name_buf_size)
{
    lftc_task_handle_t lftc_handle;
    bool32 lftc_done = OG_FALSE;
    time_t last_send_time = cm_current_time();

    uint32 rst_id = file->head.rst_id;
    uint32 asn = file->head.asn;
    uint32 node_id = lrcv->stream_bound ? lrcv->src_node_id : lrcv->session->kernel->id;

    // Check whether corresponding archived log exists
    if (arch_get_archived_log_name(lrcv->session, rst_id, asn, ARCH_DEFAULT_DEST, arch_name, arch_name_buf_size,
                                   node_id)) {
        return OG_SUCCESS;
    }

    arch_set_archive_log_name(lrcv->session, rst_id, asn, ARCH_DEFAULT_DEST, arch_name, arch_name_buf_size,
                              node_id);
    OG_LOG_RUN_INF("[Log Receiver] Archive log %s for node %d not found", arch_name, node_id);
    if (cm_file_exist(arch_name)) {
        return OG_SUCCESS;
    }

    if (lftc_clt_create_task(lrcv->session, rst_id, asn, arch_name, &lftc_handle) != OG_SUCCESS) {
        return OG_ERROR;
    }

    // Loop to check whether corresponding archived log exists & keep heart beat
    for (;;) {
        if (lrcv_need_exit(lrcv) || lrcv_need_suspend(lrcv)) {
            return OG_ERROR;
        }

        if (need_wait) {
            time_t now = cm_current_time();
            if ((now - last_send_time) >= REPL_HEART_BEAT_CHECK) {
                if (lrcv_process_heart_beat(lrcv) != OG_SUCCESS) {
                    lrcv_set_conn_err(lrcv);
                    return OG_ERROR;
                }
                last_send_time = now;
            }
        }

        if (lftc_clt_task_running(lrcv->session, &lftc_handle, &lftc_done)) {
            cm_sleep(100);
            continue;
        }

        if (lftc_done) {
            return OG_SUCCESS;
        }
        if (!need_wait) {
            return OG_ERROR;
        }

        // Sleep 1 seconds and retry
        cm_sleep(1000);

        // If failed to fetch log from primary, restart the task
        arch_set_archive_log_name(lrcv->session, rst_id, asn, ARCH_DEFAULT_DEST, arch_name, arch_name_buf_size,
                                  node_id);
        if (lftc_clt_create_task(lrcv->session, rst_id, asn, arch_name, &lftc_handle) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

static status_t lrcv_verify_checksum_batch(knl_session_t *session, log_batch_t *batch_input, uint32 size,
                                           uint32 block_size, log_point_t *end_point, bool32 dual_cluster)
{
    uint32 left_size = size;
    log_batch_t *batch = batch_input;

    if (batch == NULL || block_size == 0 || size < sizeof(log_batch_t)) {
        OG_LOG_RUN_ERR("[Log Receiver] batch is NULL!");
        return OG_ERROR;
    }

    while (left_size >= sizeof(log_batch_t)) {
        if (batch->size < sizeof(log_batch_t) + sizeof(log_batch_tail_t) || batch->size > left_size ||
            batch->space_size < batch->size ||
            (dual_cluster && (batch->space_size != CM_CALC_ALIGN(batch->size, block_size) ||
             batch->head.point.block_id > UINT32_MAX - batch->space_size / block_size)) ||
            (left_size < batch->space_size && left_size != batch->size)) {
            return OG_ERROR;
        }
        if (dual_cluster && left_size != size && (!LOG_POINT_FILE_EQUAL(*end_point, batch->head.point) ||
            end_point->block_id != batch->head.point.block_id || end_point->lfn + 1 != batch->head.point.lfn)) {
            return OG_ERROR;
        }
        log_batch_tail_t *tail = (log_batch_tail_t *)((char *)batch + batch->size - sizeof(log_batch_tail_t));
        if (!rcy_validate_batch(batch, tail)) {
            OG_LOG_RUN_ERR("[Log Receiver] invalid received batch with lfn %llu, size is [%u/%u]",
                           (uint64)batch->head.point.lfn, left_size, size);
            return OG_ERROR;
        }

        if (rcy_verify_checksum(session, batch) != OG_SUCCESS) {
            return OG_ERROR;
        }

        *end_point = batch->head.point;
        end_point->lsn = batch->lsn;
        end_point->block_id = batch->head.point.block_id + batch->space_size / block_size;

        if (left_size <= batch->space_size) {
            return OG_SUCCESS;
        }
        left_size -= batch->space_size;

        batch = (log_batch_t *)((char *)batch + batch->space_size);
    }

    return OG_ERROR;
}

static inline void lrcv_set_switch_wait(lrcv_context_t *lrcv, rep_batch_req_t *req)
{
    lrcv->wait_info.waiting = OG_TRUE;
    lrcv->wait_info.wait_point = req->log_point;
    lrcv->wait_info.wait_point.block_id = 0; // Set to 0, easy to compare it with replay point
    lrcv->wait_info.resume_point = req->log_point;
    lrcv->wait_info.resume_pending = OG_FALSE;
    lrcv->wait_info.file_id = req->log_file_id;
    if (db_dual_cluster_enabled(lrcv->session)) {
        redo_source_set_rotation_blocked(lrcv->session, lrcv->src_node_id, OG_TRUE);
    }
}

static void lrcv_reset_switch_wait(lrcv_context_t *lrcv, bool32 dual_cluster)
{
    if (dual_cluster && !lrcv_stream_active(lrcv)) {
        lrcv->wait_info.waiting = OG_FALSE;
        return;
    }

    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    log_file_t *file = &file_set->items[lrcv_get_curr_file(lrcv)];
    log_point_t *wait_point = &lrcv->wait_info.wait_point;
    dtc_node_ctrl_t *node_ctrl = lrcv_get_node_ctrl(lrcv);
    uint32 node_id = lrcv->stream_bound ? lrcv->src_node_id : lrcv->session->kernel->id;

    lrcv_lock_logfile(lrcv);

    /* Invalidate current log file if it exists still */
    if (!LOG_IS_DROPPED(file->ctrl->flg)) {
        uint64 start_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
        cm_latch_x(&file->latch, lrcv->session->id, NULL);
        file->head.asn = OG_INVALID_ASN;
        lrcv_set_free_size(lrcv, lrcv_get_free_size(lrcv) + file->head.write_pos - start_pos);
        file->head.write_pos = start_pos;
        file->head.rcy_off = 0;
        file->ctrl->status = LOG_FILE_INACTIVE;
        file->ctrl->archived = OG_FALSE;
        if (dual_cluster) {
            lrcv_flush_stream_head(lrcv, file);
        } else {
            log_flush_head(lrcv->session, file);
        }
        if (db_save_log_ctrl(lrcv->session, lrcv_get_curr_file(lrcv), node_id) != OG_SUCCESS) {
            CM_ABORT(0, "[Log Receiver] ABORT INFO: save control space file failed when reset switch wait");
        }
        cm_unlatch(&file->latch, NULL);
    }

    if (dual_cluster) {
        lrcv->stream_active_file = (uint16)lrcv->wait_info.file_id;
        lrcv->stream_curr_file = (uint16)lrcv->wait_info.file_id;
    } else {
        lrcv->session->kernel->redo_ctx.active_file = lrcv->wait_info.file_id;
        lrcv->session->kernel->redo_ctx.curr_file = lrcv->wait_info.file_id;
    }

    /* Reset current log file */
    file = &file_set->items[lrcv_get_curr_file(lrcv)];
    cm_latch_x(&file->latch, lrcv->session->id, NULL);
    file->head.asn = wait_point->asn;
    file->head.rst_id = (uint32)wait_point->rst_id;
    file->head.write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    file->head.rcy_off = 0;
    file->ctrl->status = LOG_FILE_CURRENT;
    file->ctrl->archived = OG_FALSE;
    if (dual_cluster) {
        lrcv_flush_stream_head(lrcv, file);
    } else {
        log_flush_head(lrcv->session, file);
    }
    if (db_save_log_ctrl(lrcv->session, lrcv_get_curr_file(lrcv), node_id) != OG_SUCCESS) {
        CM_ABORT(0, "[Log Receiver] ABORT INFO: save control space file failed when reset switch wait");
    }
    cm_unlatch(&file->latch, NULL);
    lrcv_unlock_logfile(lrcv);

    node_ctrl->log_first = lrcv_get_active_file(lrcv);
    node_ctrl->log_last = lrcv_get_curr_file(lrcv);
    if (db_save_core_ctrl(lrcv->session) != OG_SUCCESS) {
        CM_ABORT(0, "[Log Receiver] ABORT INFO: save control space file failed when reset switch wait");
    }
    lrcv_sync_stream_state(lrcv);

    /* Reset switch wait info */
    lrcv->wait_info.waiting = OG_FALSE;
    errno_t err = memset_sp(wait_point, sizeof(log_point_t), 0, sizeof(log_point_t));
    knl_securec_check(err);
    lrcv->wait_info.file_id = OG_INVALID_FILEID;
}

static status_t lrcv_send_switch_wait(lrcv_context_t *lrcv)
{
    char *buf = lrcv->send_buf.read_buf.aligned_buf;
    rep_msg_header_t *rep_msg_header = (rep_msg_header_t *)buf;
    rep_log_switch_wait_t *rep_switch_wait = (rep_log_switch_wait_t *)(buf + sizeof(rep_msg_header_t));
    status_t status;

    rep_msg_header->size = sizeof(rep_msg_header_t) + sizeof(rep_log_switch_wait_t);
    rep_msg_header->type = REP_LOG_SWITCH_WAIT_REQ;

    rep_switch_wait->wait_point = lrcv->wait_info.wait_point;
    status = cs_write_stream(lrcv->pipe, buf, rep_msg_header->size,
                             (int32)cm_atomic_get(&lrcv->session->kernel->attr.repl_pkg_size));
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to send log switch wait message to primary");
    }

    return status;
}

/*
 * [RST-DIAG] Localization aid for the standby redo hole.
 *
 * Dump the receiver's own view of the stream files (status, on-disk content
 * end, recorded last-batch watermark, applied/lrp/flush points) at every point
 * that can discard redo.  This is the "catch the hole being written" probe: if
 * a file whose recorded watermark is behind its real content (or whose content
 * runs past the applied point) is about to be reset/recycled, the dump records
 * exactly which file, which watermark and which decision let the tail go, at
 * the moment it happens rather than after a restart.
 *
 * When scan is true each file is also scanned on disk, so the recorded
 * watermark can be compared with what the file actually holds:
 *   actual_lfn > wm   -> the watermark under-states the file (reset would drop redo)
 *   actual_lfn > rcy  -> there is redo in the file replay has not applied yet
 * Both are the direct fingerprint of the hole this run is chasing.
 *
 * The scan buffer is allocated locally because the callers may be in the middle
 * of processing a batch that already lives in recv_buf.
 */
static void lrcv_diag_dump_files(lrcv_context_t *lrcv, const char *tag, bool32 scan)
{
    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    dtc_node_ctrl_t *node_ctrl = lrcv_get_node_ctrl(lrcv);
    log_point_t *rcy_point = &node_ctrl->rcy_point;
    log_point_t *lrp_point = &node_ctrl->lrp_point;
    uint32 file_id = lrcv_get_active_file(lrcv);
    uint32 curr_file = lrcv_get_curr_file(lrcv);
    uint32 guard = 0;
    aligned_buf_t scan_buf;
    bool32 can_scan = OG_FALSE;

    OG_LOG_RUN_WAR("[RST-DIAG] %s stream %u: active %u curr %u rcy [%u-%u/%u/%llu] lrp [%u-%u/%u/%llu] "
                   "flush [%u-%u/%u/%llu]",
                   tag, lrcv->src_node_id, file_id, curr_file, rcy_point->rst_id, rcy_point->asn,
                   rcy_point->block_id, (uint64)rcy_point->lfn, lrp_point->rst_id, lrp_point->asn,
                   lrp_point->block_id, (uint64)lrp_point->lfn, lrcv->flush_point.rst_id, lrcv->flush_point.asn,
                   lrcv->flush_point.block_id, (uint64)lrcv->flush_point.lfn);

    if (scan) {
        uint32 buf_size = (uint32)LOG_LGWR_BUF_SIZE(lrcv->session) + SIZE_K(4);
        if (cm_aligned_malloc((int64)buf_size, "lrcv diag scan buffer", &scan_buf) == OG_SUCCESS) {
            can_scan = OG_TRUE;
        }
    }

    for (;;) {
        log_file_t *file = &file_set->items[file_id];
        uint64 wm = lrcv->stream_file_last_lfn[file_id];
        uint64 actual_lfn = 0;
        uint64 actual_pos = 0;
        uint64 actual_scn = 0;
        bool32 scanned = OG_FALSE;
        int32 status = (file->ctrl == NULL) ? -1 : (int32)file->ctrl->status;
        uint32 type = (file->ctrl == NULL) ? 0 : (uint32)file->ctrl->type;
        const char *name = (file->ctrl == NULL) ? "?" : file->ctrl->name;

        if (can_scan && file->ctrl != NULL && file->ctrl->type != DEV_TYPE_ULOG &&
            (file->ctrl->status == LOG_FILE_ACTIVE || file->ctrl->status == LOG_FILE_CURRENT)) {
            if (log_get_file_offset(lrcv->session, file->ctrl->name, &scan_buf, &actual_pos, &actual_lfn,
                                    &actual_scn) == OG_SUCCESS) {
                scanned = OG_TRUE;
            }
        }

        OG_LOG_RUN_WAR("[RST-DIAG]   %s file %u %s status %d type %u head [%u-%u] write_pos %llu "
                       "wm %llu rcy_lfn %llu scan_ok %u scan_pos %llu scan_lfn %llu "
                       "WM_UNDER %u UNREPLAYED %u",
                       tag, file_id, name, status, type, file->head.rst_id, file->head.asn,
                       (uint64)file->head.write_pos, (uint64)wm, (uint64)rcy_point->lfn, (uint32)scanned,
                       (uint64)actual_pos, (uint64)actual_lfn, (scanned && actual_lfn > wm) ? 1 : 0,
                       (scanned && actual_lfn > rcy_point->lfn) ? 1 : 0);

        if (file_id == curr_file || file->ctrl == NULL) {
            break;
        }
        lrcv_get_next_file(lrcv, &file_id, OG_FALSE);
        if (++guard > lrcv_get_logfile_hwm(lrcv)) {
            break;
        }
    }

    if (can_scan) {
        cm_aligned_free(&scan_buf);
    }
}

/*
 * Have all stream log files a pending reset would discard been consumed by replay?
 *
 * Compare the replayed LFN with the last received LFN recorded for each file.
 * File coordinates are preserved across the stream, but a file's write_pos
 * only says which bytes were received; it does not prove that parallel replay
 * has applied them. If a source file's LFN watermark is unknown, only a
 * persisted RCY point in a later file proves that the whole file was applied.
 */
static uint64 lrcv_applied_lfn_for_switch(lrcv_context_t *lrcv)
{
    uint64 applied = 0;
    log_point_t completed;

    if (lrcv->private_node_ctrl != NULL) {
        dtc_node_ctrl_t saved;
        if (redo_mailbox_read_node(lrcv->session, lrcv->src_node_id, &saved) != OG_SUCCESS) {
            return 0;
        }
        lrcv->private_node_ctrl->rcy_point = saved.rcy_point;
        applied = saved.rcy_point.lfn;
    } else {
        applied = lrcv_get_node_ctrl(lrcv)->rcy_point.lfn;
    }
    /*
     * The per-node ctrl is persisted at replay-cycle boundaries.  During
     * archive catch-up the PP completion point can be many files ahead while
     * both streams need to rotate; using only the persisted point makes each
     * stream wait for the other forever.  dtc_curr_point is the completed
     * batch watermark and is therefore allowed to raise the file-reuse basis.
     */
    lrpl_read_dtc_curr_point(lrcv->session, lrcv->src_node_id, &completed);
    applied = MAX(applied, completed.lfn);
    return applied;
}

static bool32 lrcv_switch_files_consumed(lrcv_context_t *lrcv)
{
    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    dtc_node_ctrl_t *node_ctrl = lrcv_get_node_ctrl(lrcv);
    uint32 file_id = lrcv_get_active_file(lrcv);
    uint32 curr_file = lrcv_get_curr_file(lrcv);
    uint32 guard = 0;
    uint64 applied_lfn = lrcv_applied_lfn_for_switch(lrcv);

    for (;;) {
        log_file_t *file = &file_set->items[file_id];
        if ((file->ctrl->status == LOG_FILE_ACTIVE || file->ctrl->status == LOG_FILE_CURRENT) &&
            file->head.write_pos > CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size)) {
            uint64 file_last_lfn = lrcv->stream_file_last_lfn[file_id];
            bool32 consumed = lrcv_file_replay_consumed(lrcv, file_id, applied_lfn, &node_ctrl->rcy_point);
            OG_LOG_RUN_WAR("[RST-DIAG] switch_files_consumed: file %u %s status %d write_pos %llu "
                           "wm %llu applied_lfn %llu -> %s",
                           file_id, file->ctrl->name, (int32)file->ctrl->status, (uint64)file->head.write_pos,
                           (uint64)file_last_lfn, applied_lfn, consumed ? "consumed" : "NOT-consumed");
            if (!consumed) {
                return OG_FALSE;
            }
        }
        if (file_id == curr_file) {
            OG_LOG_RUN_WAR("[RST-DIAG] switch_files_consumed: all files consumed (active %u curr %u)",
                           lrcv_get_active_file(lrcv), curr_file);
            return OG_TRUE;
        }
        lrcv_get_next_file(lrcv, &file_id, OG_FALSE);
        if (++guard > lrcv_get_logfile_hwm(lrcv)) {
            return OG_FALSE;
        }
    }
}

/*
 * Seed the "last received batch lfn" watermark of one stream log file from the
 * file's on-disk content.
 *
 * The map is recorded when the receiver rotates out of a file, so the file that
 * is CURRENT at (re)bind time has no entry yet, and a file whose bind-time scan
 * failed silently keeps a zero.  The reset/defer logic reads the map through the
 * same lfn basis as the recycle logic, so a missing watermark makes the stream
 * look like it still needs the file -- and because the switch-wait release then
 * depends on a watermark that never appears, the stream parks forever.  Scanning
 * recovers the real value; the receiver handles messages strictly one at a time
 * and this is a rare path (bind scan gap), so the cost is acceptable.
 *
 * The stream's flush point is taken as a lower bound as well: a batch that was
 * received and acked may not be visible on disk yet (async write pipeline), and
 * an underestimate here would let the caller reset a file that still holds redo
 * replay has not consumed. This scan seeds only the file-recycle safety
 * watermark; it never changes the persisted LRP/RCY point or sender resume
 * point, which remain in source coordinates from replication/control state.
 */
static void lrcv_seed_file_last_lfn(lrcv_context_t *lrcv, uint32 file_id)
{
    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    log_file_t *file = &file_set->items[file_id];
    dtc_node_ctrl_t *node_ctrl = lrcv_get_node_ctrl(lrcv);
    aligned_buf_t scan_buf;
    uint64 file_write_pos = 0;
    uint64 file_last_lfn = 0;
    uint64 file_scn = 0;
    uint32 buf_size = (uint32)LOG_LGWR_BUF_SIZE(lrcv->session) + SIZE_K(4);

    if (lrcv_uses_source_points(lrcv)) {
        if (LRCV_LOG_POINT_ON_POST_FILE(node_ctrl->rcy_point, file->head)) {
            file_last_lfn = (uint64)node_ctrl->rcy_point.lfn;
        } else if (LOG_POINT_FILE_EQUAL(node_ctrl->lrp_point, file->head)) {
            /* Same-file LRP is the exact received tail; do not scan a
             * possibly sparse prefix. */
            file_last_lfn = (uint64)node_ctrl->lrp_point.lfn;
        }
        lrcv->stream_file_last_lfn[file_id] = file_last_lfn;
        OG_LOG_RUN_INF("[Log Receiver] stream %u file %s last lfn seeded from source points: %llu "
                       "(LRP %llu, RCY %llu); skip sequential scan",
                       lrcv->src_node_id, file->ctrl->name, file_last_lfn,
                       (uint64)node_ctrl->lrp_point.lfn, (uint64)node_ctrl->rcy_point.lfn);
        return;
    }

    if (cm_aligned_malloc((int64)buf_size, "lrcv last lfn scan buffer", &scan_buf) != OG_SUCCESS) {
        OG_LOG_RUN_WAR("[Log Receiver] stream %u cannot scan log file %s for its last lfn, file reset stays "
                       "deferred until replay provably consumed it", lrcv->src_node_id, file->ctrl->name);
        return;
    }
    if (log_get_file_offset(lrcv->session, file->ctrl->name, &scan_buf, &file_write_pos, &file_last_lfn,
                            &file_scn) != OG_SUCCESS) {
        cm_aligned_free(&scan_buf);
        OG_LOG_RUN_WAR("[Log Receiver] stream %u failed to scan log file %s for its last lfn, file reset stays "
                       "deferred until replay provably consumed it", lrcv->src_node_id, file->ctrl->name);
        return;
    }
    cm_aligned_free(&scan_buf);

    if (file_id == lrcv_get_curr_file(lrcv) && lrcv->flush_point.lfn > file_last_lfn) {
        OG_LOG_RUN_WAR("[RST-DIAG] seed %s: on-disk end lfn %llu is behind flush point lfn %llu; raising the "
                       "watermark to the flush point (receiver has acked batches not visible on disk yet)",
                       file->ctrl->name, (uint64)file_last_lfn, (uint64)lrcv->flush_point.lfn);
        file_last_lfn = lrcv->flush_point.lfn;
    }
    lrcv->stream_file_last_lfn[file_id] = file_last_lfn;
    lrcv_diag_dump_files(lrcv, "post-seed", OG_FALSE);
    OG_LOG_RUN_INF("[Log Receiver] stream %u log file %s last lfn seeded to %llu (write_pos %llu, was unknown)",
                   lrcv->src_node_id, file->ctrl->name, (uint64)file_last_lfn, (uint64)file_write_pos);
}

/*
 * Repair the watermarks of every file a pending reset would discard (the files
 * from the active file to the current one).  Called before the defer decision so
 * that the follow-up switch-wait can actually be released once replay catches up.
 */
static void lrcv_seed_pending_file_last_lfn(lrcv_context_t *lrcv)
{
    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    uint32 file_id = lrcv_get_active_file(lrcv);
    uint32 curr_file = lrcv_get_curr_file(lrcv);
    uint32 guard = 0;

    lrcv_diag_dump_files(lrcv, "seed-pending-entry", OG_FALSE);
    for (;;) {
        log_file_t *file = &file_set->items[file_id];
        /* Seed every file that still carries data, not only ACTIVE/CURRENT.
         * Source-coordinate streams use persisted LRP/RCY points here; local
         * streams may scan. Unknown watermarks keep reset deferred until the
         * persisted RCY point proves the whole file has been consumed. */
        if (file->head.write_pos > CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size) &&
            lrcv->stream_file_last_lfn[file_id] == 0) {
            lrcv_seed_file_last_lfn(lrcv, file_id);
        }
        if (file_id == curr_file) {
            break;
        }
        lrcv_get_next_file(lrcv, &file_id, OG_FALSE);
        if (++guard > lrcv_get_logfile_hwm(lrcv)) {
            break;
        }
    }
}

static status_t lrcv_process_switch_wait_private(lrcv_context_t *lrcv)
{
    if (!lrcv->wait_info.waiting) {
        return OG_SUCCESS;
    }
    status_t result = lrcv_file_rotate(lrcv, lrcv->wait_info.file_id, &lrcv->wait_info.wait_point);
    if (result == OG_EAGAIN) {
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(result);
    log_point_t released = lrcv->wait_info.wait_point;
    lrcv->wait_info.resume_point = released;
    lrcv->wait_info.resume_pending = OG_TRUE;
    lrcv->wait_info.waiting = OG_FALSE;
    redo_source_set_rotation_blocked(lrcv->session, lrcv->src_node_id, OG_FALSE);
    /*
     * A non-invalid wait point tells the sender to keep parking.  Release
     * must carry an invalid ASN, exactly like lrcv_reset_switch_wait() on
     * the local-file path.  Leaving the request point in place made the
     * sender re-arm the same wait forever after the standby had already
     * rotated.
     */
    errno_t err = memset_sp(&lrcv->wait_info.wait_point, sizeof(lrcv->wait_info.wait_point), 0,
                            sizeof(lrcv->wait_info.wait_point));
    knl_securec_check(err);
    lrcv->wait_info.file_id = OG_INVALID_FILEID;
    OG_LOG_RUN_INF("[RST-DIAG] switch-wait released stream=%u file=%u wait=%u-%u/%u/%llu "
                   "current=%u active=%u",
                   lrcv->src_node_id, released.asn, released.rst_id, released.asn,
                   released.block_id, (unsigned long long)released.lfn,
                   lrcv->stream_curr_file, lrcv->stream_active_file);
    return lrcv_send_switch_wait(lrcv);
}

static bool32 lrcv_switch_resume_allowed(lrcv_context_t *lrcv, const log_point_t *batch_start)
{
    if (!lrcv->wait_info.resume_pending) {
        return OG_TRUE;
    }
    /*
     * The sender may already have queued later files before it processes our
     * switch-wait release.  Those batches must not advance the stream past the
     * batch that failed while the receiver was rotating.  The sender rewinds
     * to the release point and resends it; only then may later batches be
     * accepted.
     */
    return batch_start->lfn <= lrcv->wait_info.resume_point.lfn;
}

static status_t lrcv_process_switch_wait(lrcv_context_t *lrcv)
{
    bool32 is_dual_cluster = db_dual_cluster_enabled(lrcv->session);
    if (lrcv->private_file_set != NULL) {
        return lrcv_process_switch_wait_private(lrcv);
    }
    knl_session_t *session = lrcv->session;
    dtc_node_ctrl_t *node_ctrl = lrcv_get_node_ctrl(lrcv);
    log_point_t *rcy_point = &node_ctrl->rcy_point;
    log_point_t *lrp_point = &node_ctrl->lrp_point;
    if (!lrcv->wait_info.waiting) {
        return OG_SUCCESS;
    }

    if (is_dual_cluster && !lrcv_stream_active(lrcv)) {
        return OG_SUCCESS;
    }

    /*
     * Release criterion: replay has applied every batch of the files this receiver is about to
     * discard, measured in LFNs only.
     *
     * Source file/block coordinates are preserved across reconnects, but the reader cursor can be
     * ahead of applied progress while a batch is in the parallel replay pipeline. The receiver
     * must therefore wait until each pending file's last received LFN is covered by the applied
     * LFN before invalidating it. An unknown (0) watermark keeps the reset deferred; the bind and
     * pending-reset paths seed the watermark for files that still carry data.
     */
    bool32 files_consumed;
    if (is_dual_cluster) {
        files_consumed = lrcv_switch_files_consumed(lrcv);
    } else {
        log_context_t *redo = &session->kernel->redo_ctx;
        log_file_head_t *head = &session->kernel->rcy_ctx.arch_file.head;
        log_file_head_t *curr = &redo->files[redo->curr_file].head;
        log_point_t *wait = &lrcv->wait_info.wait_point;
        log_point_t *replay = &session->kernel->lrpl_ctx.curr_point;
        files_consumed = (head->asn == wait->asn - 1 && replay->block_id * head->block_size == head->write_pos) ||
            (curr->asn == wait->asn - 1 && redo->curr_point.block_id > 1 &&
             redo->curr_point.block_id * curr->block_size == curr->write_pos) || log_cmp_point(replay, wait) == 0;
    }
    if (!files_consumed) {
        OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[Log Receiver] stream %u defers file reset: replay has not consumed every batch of the pending "
            "files yet (rcy [%u-%u/%u/%llu])", lrcv->src_node_id, rcy_point->rst_id, rcy_point->asn,
            rcy_point->block_id, (uint64)rcy_point->lfn);
        return OG_SUCCESS;
    }

    OG_LOG_RUN_INF("[Log Receiver] stream %u switch-wait released by consumed files: replay applied every "
                   "batch of the files pending reset (rcy [%u-%u/%u/%llu])",
                   lrcv->src_node_id, rcy_point->rst_id, rcy_point->asn, rcy_point->block_id,
                   (uint64)rcy_point->lfn);

    if (is_dual_cluster && !rcy_wait_replay_complete(session)) {
        OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[Log Receiver] defer log switch wait while parallel recovery context is closing");
        return OG_SUCCESS;
    }

    /* The LRP boundary is safe to reset only after actual replay reaches it. */
    {
        uint64 applied_lfn = is_dual_cluster ? lrcv_applied_lfn_for_switch(lrcv) : rcy_point->lfn;
        if (applied_lfn < (uint64)lrp_point->lfn) {
            ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
            cm_sleep(10);
            return OG_SUCCESS;
        }
    }

    OG_LOG_RUN_INF("[Log Receiver] asn %u can locate in fileid %u on stream %u, log switch will succeed",
        lrcv->wait_info.wait_point.asn, lrcv->wait_info.file_id, lrcv->src_node_id);

    lrcv_reset_switch_wait(lrcv, is_dual_cluster);
    if (lrcv_send_switch_wait(lrcv) != OG_SUCCESS) {
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static void lrcv_needrepair(lrcv_context_t *lrcv);

static inline void lrcv_fill_peer_flush_point(const lrcv_context_t *lrcv, log_point_t *point)
{
    *point = lrcv->flush_point;
}

static status_t lrcv_file_capture(lrcv_context_t *receiver, const log_point_t *point)
{
    return redo_source_publish_layout(receiver->session, receiver->src_node_id, receiver->storage_generation,
        receiver->private_file_set, receiver->stream_curr_file, receiver->stream_active_file, point,
        receiver->stream_file_last_lfn);
}

static void lrcv_file_dirty(lrcv_context_t *receiver)
{
    if (receiver->publish_revision == receiver->published_revision) {
        receiver->publish_dirty_time = cm_monotonic_now();
    }
    receiver->publish_revision++;
}

static status_t lrcv_file_save(lrcv_context_t *receiver, redo_mb_snapshot_t *snapshot)
{
    if (lrcv_preempted(receiver)) {
        return OG_ERROR;
    }
    return receiver->mailbox_writer == NULL ? redo_mailbox_save(receiver->session, snapshot) :
        redo_mailbox_writer_save(receiver->mailbox_writer, snapshot);
}

static status_t lrcv_file_save_rewind(lrcv_context_t *receiver, redo_mb_snapshot_t *snapshot)
{
    knl_session_t *session = receiver->session;
    uint32 id = receiver->src_node_id;
    if (!redo_source_uses_recovery_lrp(session)) {
        return lrcv_file_save(receiver, snapshot);
    }

    drlatch_t *latch = &session->kernel->redo_source_ctx.recovery_lrp_latch[id];
    dls_latch_x(session, latch, session->id, NULL);
    dtc_node_ctrl_t ctrl;
    status_t status = redo_mailbox_read_node(session, id, &ctrl);
    if (status == OG_SUCCESS) {
        /* Published redo can already be in a replay buffer, even if no
         * checkpoint has published that batch's recovery target yet. */
        const log_point_t *published = &receiver->continuous_point;
        const log_point_t *required = published->lfn > ctrl.lrp_point.lfn ? published : &ctrl.lrp_point;
        const log_point_t *end = &snapshot->continuous_end;
        const redo_mb_file_t *removed = snapshot->reuse.prepared ? &snapshot->reuse.previous : NULL;
        if ((required->lfn > ctrl.rcy_point.lfn &&
            (end->lfn < required->lfn || redo_mb_point_compare(end, required) < 0)) ||
            (removed != NULL && (removed->flags & REDO_MB_FILE_READY) && !(removed->flags & REDO_MB_FILE_EMPTY) &&
             (removed->last_lfn == 0 || removed->last_lfn > ctrl.rcy_point.lfn))) {
            OG_LOG_RUN_ERR("[Log Receiver] stream %u rewind would discard published redo above checkpoint RCY", id);
            status = OG_ERROR;
        }
    }
    if (status == OG_SUCCESS) {
        status = lrcv_file_save(receiver, snapshot);
    }
    dls_unlatch(session, latch, NULL);
    return status;
}

static void lrcv_point_before(const log_point_t *point, log_point_t *previous)
{
    *previous = *point;
    if (previous->lfn > 0) {
        previous->lfn--;
    }
    /* The block is the restart offset for the next batch; LSN is certified
     * separately by the drained-writer frontier. */
    previous->lsn = 0;
}

static bool32 lrcv_point_after(const log_point_t *point, const log_point_t *baseline)
{
    return point->lfn > baseline->lfn || redo_mb_point_compare(point, baseline) > 0;
}

/* A rebuild may restart from an older batch, or append the exact next batch.
 * Starting beyond continuous_end + 1 would certify a missing LFN range. */
static bool32 lrcv_rebuild_start_contiguous(const log_point_t *source, const log_point_t *continuous)
{
    return source->lfn <= continuous->lfn ||
        (continuous->lfn != UINT64_MAX && source->lfn == continuous->lfn + 1);
}

static bool32 lrcv_point_follows(const log_point_t *start, const log_point_t *continuous, uint32 block_size)
{
    if (continuous->lfn == 0 || start->lfn != continuous->lfn + 1 || start->rst_id != continuous->rst_id) {
        return OG_FALSE;
    }
    if (start->asn == continuous->asn) {
        return start->block_id == continuous->block_id;
    }
    return continuous->asn < UINT32_MAX && start->asn == continuous->asn + 1 &&
        start->block_id == CM_CALC_ALIGN(sizeof(log_file_head_t), block_size) / block_size;
}

/* An in-place suffix rewrite does not invalidate an unchanged, published
 * same-file prefix. A replacement file has no such evidence to inherit. */
static bool32 lrcv_file_has_rewind_prefix(const redo_mb_file_t *range, const log_point_t *source)
{
    return (range->flags & REDO_MB_FILE_READY) && !(range->flags & REDO_MB_FILE_EMPTY) &&
        range->rst_id == source->rst_id && range->asn == source->asn &&
        range->valid_begin < source->block_id && source->block_id <= range->committed_end &&
        source->lfn > 1 && source->lfn - 1 <= range->last_lfn;
}

/* Matching bytes outside the published range must go through the normal
 * durable write path; accepting them without publishing leaves a read hole. */
static bool32 lrcv_file_start_is_published(lrcv_context_t *receiver, uint32 file_id,
    const log_point_t *point)
{
    cm_spin_lock(&receiver->stream_lock, NULL);
    const redo_mb_file_t *range = &receiver->mailbox->files[file_id];
    bool32 published = (range->flags & REDO_MB_FILE_READY) && !(range->flags & REDO_MB_FILE_EMPTY) &&
        range->rst_id == point->rst_id && range->asn == point->asn &&
        range->valid_begin <= point->block_id && point->block_id < range->committed_end;
    cm_spin_unlock(&receiver->stream_lock);
    return published;
}

/* A matching start alone does not prove that the entire overlap is durable.
 * In particular, an async writer can have an unpublished suffix in this file. */
static bool32 lrcv_file_range_covers(const redo_mb_file_t *range, const log_point_t *start, const log_point_t *end)
{
    return (range->flags & REDO_MB_FILE_READY) && !(range->flags & REDO_MB_FILE_EMPTY) &&
        LOG_POINT_FILE_EQUAL(*start, *end) && range->rst_id == start->rst_id && range->asn == start->asn &&
        range->valid_begin <= start->block_id && start->block_id < end->block_id &&
        end->block_id <= range->committed_end && end->lfn <= range->last_lfn;
}

static bool32 lrcv_file_range_is_published(lrcv_context_t *receiver, uint32 file_id,
    const log_point_t *start, const log_point_t *end)
{
    cm_spin_lock(&receiver->stream_lock, NULL);
    bool32 published = lrcv_file_range_covers(&receiver->mailbox->files[file_id], start, end);
    cm_spin_unlock(&receiver->stream_lock);
    return published;
}

static bool32 lrcv_archived_batch_is_covered(lrcv_context_t *receiver, const rep_batch_req_t *request,
    log_batch_t *batch, uint32 size, log_point_t *end)
{
    if (!(db_dual_cluster_enabled(receiver->session) && DB_IS_CLUSTER(receiver->session)) || size < sizeof(log_batch_t) ||
        batch->head.point.asn == 0 || batch->head.point.lfn > receiver->flush_point.lfn ||
        request->log_point.rst_id != batch->head.point.rst_id ||
        request->log_point.asn != batch->head.point.asn ||
        request->log_point.block_id != batch->head.point.block_id) {
        return OG_FALSE;
    }

    arch_ctrl_t *arch_ctrl = arch_get_archived_log_info(receiver->session, batch->head.point.rst_id,
        batch->head.point.asn, ARCH_DEFAULT_DEST, receiver->src_node_id);
    if (arch_ctrl == NULL || arch_ctrl->recid == 0 || arch_ctrl->rst_id != batch->head.point.rst_id ||
        arch_ctrl->asn != batch->head.point.asn || arch_ctrl->block_size <= 0 || arch_ctrl->blocks <= 0) {
        return OG_FALSE;
    }

    uint32 block_size = (uint32)arch_ctrl->block_size;
    if (lrcv_verify_checksum_batch(receiver->session, batch, size, block_size, end, OG_TRUE) != OG_SUCCESS) {
        return OG_FALSE;
    }

    return end->rst_id == batch->head.point.rst_id && end->asn == batch->head.point.asn &&
        end->block_id >= batch->head.point.block_id &&
        (uint64)end->block_id <= (uint64)(uint32)arch_ctrl->blocks;
}

static status_t lrcv_file_note_durable(lrcv_context_t *receiver, const log_point_t *point,
    bool32 advance_continuous)
{
    log_file_t *file = &receiver->private_file_set->items[receiver->stream_curr_file];
    if (g_lrcv_skip_disk_flush != 0 ||
        cm_fdatasync_device(file->ctrl->type, receiver->stream_handle[receiver->stream_curr_file]) != OG_SUCCESS) {
        return OG_ERROR;
    }
    cm_spin_lock(&receiver->stream_lock, NULL);
    redo_mb_snapshot_t *snapshot = receiver->mailbox;
    redo_mb_file_t *range = &snapshot->files[receiver->stream_curr_file];
    /*
     * Rewind may install a lower-LFN file after the receiver has already
     * observed a higher durable tail.  Advance the file-local committed
     * range so replay can discover the reconstructed bytes, while keeping
     * receive_end/durable_point monotonic for the stream as a whole.
     */
    if (point->lfn > range->last_lfn) {
        uint64 point_offset = (uint64)point->block_id * file->ctrl->block_size;
        if (!LOG_POINT_FILE_EQUAL(*point, file->head) ||
            point_offset < file->head.write_pos || point_offset > (uint64)file->ctrl->size) {
            OG_LOG_RUN_ERR("[Log Receiver] durable cursor mismatch stream=%u file=%u point=%u-%u/%u/%llu "
                           "file_head=%u-%u/%llu block_size=%u range_last_lfn=%llu file_size=%lld",
                           receiver->src_node_id, receiver->stream_curr_file, point->rst_id, point->asn,
                           point->block_id, (unsigned long long)point->lfn, file->head.rst_id, file->head.asn,
                           (unsigned long long)file->head.write_pos, file->ctrl->block_size,
                           (unsigned long long)range->last_lfn, (long long)file->ctrl->size);
            cm_spin_unlock(&receiver->stream_lock);
            return OG_ERROR;
        }
        if (point_offset > file->head.write_pos) {
            /*
             * The async writer records the appended bytes in the durable
             * pending point, but this head may still be the BUILD snapshot
             * copied during file initialization.  All submitted writes have
             * drained here, so the same-file durable point is the authoritative
             * tail; persist it instead of reconnecting forever.
             */
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[Log Receiver] repair stale current head stream=%u file=%u asn=%u "
                "offset=%llu->%llu lfn=%llu",
                receiver->src_node_id, receiver->stream_curr_file, point->asn,
                (unsigned long long)file->head.write_pos, (unsigned long long)point_offset,
                (unsigned long long)point->lfn);
            file->head.write_pos = point_offset;
        }
        receiver->unpublished_bytes += (uint64)(point->block_id - range->committed_end) * file->ctrl->block_size;
        range->committed_end = point->block_id;
        range->last_lfn = point->lfn;
        range->flags = REDO_MB_FILE_READY;
        receiver->stream_file_last_lfn[receiver->stream_curr_file] = point->lfn;
        file->head.last_lsn = point->lsn;
        if (lrcv_point_after(point, &receiver->durable_point)) {
            receiver->durable_point = *point;
            snapshot->receive_end = *point;
        }
        if (advance_continuous && lrcv_point_after(point, &receiver->continuous_point)) {
            receiver->continuous_point = *point;
            snapshot->continuous_end = *point;
            snapshot->flags |= REDO_MB_CONTINUOUS;
            if (!lrcv_point_after(&snapshot->receive_end, &snapshot->continuous_end)) {
                snapshot->flags &= ~REDO_MB_REBUILD;
            }
        }
        log_head_set_file_id(&file->head, receiver->stream_curr_file);
        log_calc_head_checksum(receiver->session, &file->head);
        errno_t ret = memcpy_sp(snapshot->current_head, sizeof(snapshot->current_head), &file->head, sizeof(file->head));
        knl_securec_check(ret);
        lrcv_file_dirty(receiver);
    }
    cm_spin_unlock(&receiver->stream_lock);
    return OG_SUCCESS;
}

/*
 * A skipped archived retransmission is queued by the message loop as a pending
 * ACK even though its point belongs to an older, already archived file.  Such a
 * point must not be noted against the current ring file: lrcv_file_note_durable()
 * compares the point ASN with the current file head and would fail with
 * "durable cursor mismatch", tearing the receiver down and stalling BUILD.
 *
 * Note a point when it belongs to the current file (this includes the rewind
 * case, where the point may legitimately be behind the stream durable), or when
 * it is ahead of the stream durable.  A point from another file that is already
 * covered by the stream durable is a duplicate/archived retransmission: ACK it,
 * but do not note it in the current file.
 */
static bool32 lrcv_file_needs_durable_note(lrcv_context_t *receiver, const log_point_t *point)
{
    const log_file_t *file = &receiver->private_file_set->items[receiver->stream_curr_file];
    return LOG_POINT_FILE_EQUAL(*point, file->head) ||
        lrcv_point_after(point, &receiver->durable_point);
}

static status_t lrcv_file_publish_locked(lrcv_context_t *receiver)
{
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) {
        return OG_ERROR;
    }
    cm_spin_lock(&receiver->stream_lock, NULL);
    uint64 revision = receiver->publish_revision;
    uint64 bytes = receiver->unpublished_bytes;
    *snapshot = *receiver->mailbox;
    cm_spin_unlock(&receiver->stream_lock);
    status_t status = lrcv_file_save(receiver, snapshot);
    if (status == OG_SUCCESS) {
        cm_spin_lock(&receiver->stream_lock, NULL);
        receiver->mailbox->sequence = snapshot->sequence;
        receiver->published_revision = revision;
        receiver->unpublished_bytes -= MIN(bytes, receiver->unpublished_bytes);
        cm_spin_unlock(&receiver->stream_lock);
    } else {
        bool32 exists = OG_FALSE;
        if (redo_mailbox_recover(receiver->session, receiver->src_node_id, snapshot, &exists) == OG_SUCCESS && exists) {
            cm_spin_lock(&receiver->stream_lock, NULL);
            uint64 owner_epoch = receiver->mailbox->owner_epoch;
            if (!(snapshot->flags & REDO_MB_FINAL)) {
                receiver->mailbox->sequence = snapshot->sequence;
            }
            cm_spin_unlock(&receiver->stream_lock);
            if (snapshot->owner_epoch > owner_epoch) {
                OG_LOG_RUN_ERR("[Log Receiver] source %u writer ownership lost: local epoch=%llu published epoch=%llu",
                    receiver->src_node_id, (unsigned long long)owner_epoch,
                    (unsigned long long)snapshot->owner_epoch);
                lrcv_mgr_t *mgr = &receiver->session->kernel->lrcv_mgr;
                cm_spin_lock(&mgr->lock, NULL);
                if (!receiver->taken_over) {
                    lrcv_takeover_stale_stream(receiver, receiver->src_node_id);
                }
                cm_spin_unlock(&mgr->lock);
            }
        }
    }
    free(snapshot);
    return status;
}

static void lrcv_file_publish_proc(thread_t *thread)
{
    lrcv_context_t *receiver = (lrcv_context_t *)thread->argument;
    cm_set_thread_name("redo_publish");
    while (__atomic_load_n(&receiver->publish_running, __ATOMIC_ACQUIRE)) {
        if (receiver->taken_over) {
            break;
        }
        cm_spin_lock(&receiver->stream_lock, NULL);
        bool32 dirty = receiver->publish_revision != receiver->published_revision;
        bool32 due = dirty && !receiver->rotation_pending && (receiver->unpublished_bytes >= SIZE_M(4) ||
            cm_monotonic_now() - receiver->publish_dirty_time >= 5000);
        cm_spin_unlock(&receiver->stream_lock);
        if (due) {
            cm_latch_x(&receiver->publish_latch, receiver->session->id, NULL);
            if (!receiver->rotation_pending && lrcv_file_publish_locked(receiver) != OG_SUCCESS) {
                OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                    "[Log Receiver] source %u mailbox publication pending", receiver->src_node_id);
            }
            cm_unlatch(&receiver->publish_latch, NULL);
        }
        cm_sleep(1);
    }
}

static void lrcv_file_stop_publisher(lrcv_context_t *receiver)
{
    __atomic_store_n(&receiver->publish_running, OG_FALSE, __ATOMIC_RELEASE);
    if (receiver->publish_thread.id != 0) {
        cm_close_thread(&receiver->publish_thread);
    }
}

static void lrcv_file_certificate(lrcv_context_t *receiver, uint64 lsn)
{
    cm_spin_lock(&receiver->stream_lock, NULL);
    redo_mb_snapshot_t *snapshot = receiver->mailbox;
    if (!(snapshot->flags & REDO_MB_REBUILD) &&
        (!(snapshot->flags & REDO_MB_CERTIFICATE) || lsn > snapshot->frontier_lsn)) {
        snapshot->flags |= REDO_MB_CERTIFICATE;
        snapshot->frontier_lsn = lsn;
        snapshot->covered_point = receiver->continuous_point;
        lrcv_file_dirty(receiver);
    }
    cm_spin_unlock(&receiver->stream_lock);
}

static status_t lrcv_file_certify_writer(lrcv_context_t *receiver, uint64 lsn)
{
    lrcv_file_certificate(receiver, lsn);
    /* Connection synchronization is producer-local. Replay observes only the
     * persisted certificate and verifies its covered prefix independently. */
    status_t status = redo_source_mark_writer_synced(receiver->session, receiver->src_node_id,
                                                     receiver->storage_generation, lsn);
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_WAR("[Log Receiver] stream %u failed to mark writer synced generation=%llu lsn=%llu",
                       receiver->src_node_id, (unsigned long long)receiver->storage_generation,
                       (unsigned long long)lsn);
    }
    return status;
}

static status_t lrcv_file_scan_tail(lrcv_context_t *receiver)
{
    log_file_t *file = &receiver->private_file_set->items[receiver->stream_curr_file];
    redo_mb_file_t *range = &receiver->mailbox->files[receiver->stream_curr_file];
    /* An empty range has no trusted LFN seed. Let the sender retransmit it;
     * the stream-wide receive watermark may belong to another ASN. */
    if ((range->flags & REDO_MB_FILE_EMPTY) || range->last_lfn == 0) {
        return OG_SUCCESS;
    }
    uint32 block_size = file->ctrl->block_size;
    uint64 offset = (uint64)range->committed_end * block_size;
    uint64 expected_lfn = range->last_lfn + 1;
    log_point_t tail_point;
    bool32 scanned = OG_FALSE;
    bool32 tail_contiguous = range->rst_id == receiver->continuous_point.rst_id &&
        range->asn == receiver->continuous_point.asn &&
        range->committed_end == receiver->continuous_point.block_id &&
        range->last_lfn == receiver->continuous_point.lfn;
    aligned_buf_t block;
    OG_RETURN_IFERR(cm_aligned_malloc(block_size, "redo tail header", &block));
    status_t status = OG_SUCCESS;
    while (offset + block_size <= (uint64)file->ctrl->size) {
        status = cm_read_device(file->ctrl->type, receiver->stream_handle[receiver->stream_curr_file],
            (int64)offset, block.aligned_buf, block_size);
        if (status != OG_SUCCESS) {
            break;
        }
        log_batch_t *head = (log_batch_t *)block.aligned_buf;
        if (head->head.magic_num != LOG_MAGIC_NUMBER || !LOG_POINT_FILE_EQUAL(head->head.point, file->head) ||
            head->head.point.block_id != offset / block_size ||
            head->head.point.lfn != expected_lfn ||
            head->size < sizeof(log_batch_t) + sizeof(log_batch_tail_t) ||
            head->space_size != CM_CALC_ALIGN((uint64)head->size, block_size) ||
            offset + head->space_size > (uint64)file->ctrl->size) {
            break;
        }
        aligned_buf_t batch_buffer;
        status = cm_aligned_malloc(head->space_size, "redo tail batch", &batch_buffer);
        if (status != OG_SUCCESS) {
            break;
        }
        uint32 size = head->space_size;
        status = cm_read_device(file->ctrl->type, receiver->stream_handle[receiver->stream_curr_file],
            (int64)offset, batch_buffer.aligned_buf, size);
        if (status != OG_SUCCESS) {
            cm_aligned_free(&batch_buffer);
            break;
        }
        log_batch_t *batch = (log_batch_t *)batch_buffer.aligned_buf;
        log_point_t end;
        bool32 valid = batch->size == head->size && batch->space_size == size &&
            batch->head.point.block_id == offset / block_size && LOG_POINT_FILE_EQUAL(batch->head.point, file->head) &&
            batch->head.point.lfn == expected_lfn &&
            lrcv_verify_checksum_batch(receiver->session, batch, size, block_size, &end, OG_TRUE) == OG_SUCCESS;
        if (valid) {
            tail_point = end;
            scanned = OG_TRUE;
            expected_lfn = end.lfn + 1;
            receiver->flush_scn = batch->scn;
            file->head.last = batch->scn;
            file->head.last_lsn = batch->lsn;
            if (file->head.first == OG_INVALID_ID64) {
                file->head.first = batch->scn;
                file->head.first_lsn = batch->lsn;
            }
            offset += size;
            file->head.write_pos = offset;
        }
        cm_aligned_free(&batch_buffer);
        if (!valid) {
            break;
        }
    }
    cm_aligned_free(&block);
    if (scanned) {
        status_t durable_status = lrcv_file_note_durable(receiver, &tail_point, tail_contiguous);
        if (durable_status != OG_SUCCESS) {
            return durable_status;
        }
        if (lrcv_point_after(&receiver->continuous_point, &receiver->flush_point)) {
            receiver->flush_point = receiver->continuous_point;
        }
    }
    return status;
}

static status_t lrcv_file_write_head(lrcv_context_t *receiver, log_file_t *file)
{
    if (lrcv_preempted(receiver)) {
        return OG_ERROR;
    }
    log_head_set_file_id(&file->head, (uint32)(file - receiver->private_file_set->items));
    aligned_buf_t buffer;
    OG_RETURN_IFERR(cm_aligned_malloc(REDO_MB_HEAD_SIZE, "receiver file head", &buffer));
    log_calc_head_checksum(receiver->session, &file->head);
    errno_t ret = memcpy_sp(buffer.aligned_buf, buffer.buf_size, &file->head, sizeof(file->head));
    knl_securec_check(ret);
    uint32 file_id = (uint32)(file - receiver->private_file_set->items);
    status_t status = cm_write_device(file->ctrl->type, receiver->stream_handle[file_id], 0,
        buffer.aligned_buf, REDO_MB_HEAD_SIZE);
    if (status == OG_SUCCESS) {
        status = cm_fdatasync_device(file->ctrl->type, receiver->stream_handle[file_id]);
    }
    cm_aligned_free(&buffer);
    return status;
}

static void lrcv_file_refresh_free(lrcv_context_t *receiver)
{
    receiver->stream_free_size = 0;
    for (uint32 file_id = 0; file_id < receiver->stream_logfile_hwm; file_id++) {
        log_file_t *file = &receiver->private_file_set->items[file_id];
        if (!LOG_IS_DROPPED(file->ctrl->flg)) {
            receiver->stream_free_size += log_file_freesize(file);
        }
    }
}

static status_t lrcv_file_finish_reuse(lrcv_context_t *receiver, redo_mb_snapshot_t *snapshot)
{
    uint32 target = snapshot->reuse.target;
    log_file_t *file = &receiver->private_file_set->items[target];
    errno_t ret = memcpy_sp(&file->head, sizeof(file->head), snapshot->reuse.head, sizeof(file->head));
    knl_securec_check(ret);
    OG_RETURN_IFERR(lrcv_file_write_head(receiver, file));
    ret = memcpy_sp(snapshot->reuse.head, sizeof(snapshot->reuse.head), &file->head, sizeof(file->head));
    knl_securec_check(ret);
    if (redo_mb_commit_reuse(snapshot) != REDO_MB_OK || lrcv_file_save(receiver, snapshot) != OG_SUCCESS) {
        return OG_ERROR;
    }
    receiver->private_file_set->items[receiver->stream_curr_file].ctrl->status = LOG_FILE_ACTIVE;
    receiver->stream_curr_file = snapshot->current_file;
    receiver->stream_active_file = snapshot->active_file;
    file->ctrl->status = LOG_FILE_CURRENT;
    file->ctrl->archived = OG_FALSE;
    receiver->stream_file_last_lfn[target] = 0;
    receiver->durable_point = snapshot->receive_end;
    receiver->continuous_point = snapshot->continuous_end;
    receiver->flush_point = snapshot->continuous_end;
    receiver->stream_curr_point = snapshot->continuous_end;
    lrcv_file_refresh_free(receiver);
    if (receiver->mailbox != NULL) {
        cm_spin_lock(&receiver->stream_lock, NULL);
        *receiver->mailbox = *snapshot;
        receiver->rotation_pending = OG_FALSE;
        receiver->published_revision = receiver->publish_revision;
        receiver->unpublished_bytes = 0;
        cm_spin_unlock(&receiver->stream_lock);
    }
    return OG_SUCCESS;
}

static status_t lrcv_file_init(lrcv_context_t *receiver)
{
    if (DB_STATUS(receiver->session) >= DB_STATUS_MOUNT) {
        OG_RETURN_IFERR(redo_source_ensure_writer(receiver->session, receiver->src_node_id,
            receiver->storage_generation));
    }
    if (receiver->private_file_set != NULL) {
        return OG_SUCCESS;
    }
    receiver->pend_cnt = 0;
    redo_source_set_drained(receiver->session, receiver->src_node_id, receiver->storage_generation, OG_FALSE);
    receiver->private_file_set = calloc(1, sizeof(logfile_set_t));
    receiver->private_controls = calloc(OG_MAX_LOG_FILES, sizeof(log_file_ctrl_t));
    receiver->private_node_ctrl = calloc(1, sizeof(dtc_node_ctrl_t));
    if (receiver->private_file_set == NULL || receiver->private_controls == NULL || receiver->private_node_ctrl == NULL) {
        OG_LOG_RUN_ERR("[Log Receiver] stream %u file init allocation failed", receiver->src_node_id);
        CM_FREE_PTR(receiver->private_file_set);
        CM_FREE_PTR(receiver->private_controls);
        CM_FREE_PTR(receiver->private_node_ctrl);
        return OG_ERROR;
    }
    receiver->file_set = receiver->private_file_set;
    for (uint32 file_id = 0; file_id < OG_MAX_LOG_FILES; file_id++) {
        receiver->stream_handle[file_id] = OG_INVALID_HANDLE;
    }
    if (redo_mailbox_read_node(receiver->session, receiver->src_node_id, receiver->private_node_ctrl) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] stream %u file init read node ctrl failed", receiver->src_node_id);
        lrcv_close_stream_files(receiver);
        return OG_ERROR;
    }
    dtc_node_ctrl_t *node = receiver->private_node_ctrl;
    if (node->log_hwm == 0 || node->log_hwm > OG_MAX_LOG_FILES || node->log_last >= node->log_hwm ||
        node->log_first >= node->log_hwm) {
        OG_LOG_RUN_ERR("[Log Receiver] stream %u file init invalid hwm=%u first=%u last=%u",
                       receiver->src_node_id, node->log_hwm, node->log_first, node->log_last);
        lrcv_close_stream_files(receiver);
        return OG_ERROR;
    }
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    bool32 exists = OG_FALSE;
    if (snapshot == NULL || redo_mailbox_load(receiver->session, receiver->src_node_id, snapshot, &exists) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] stream %u file init mailbox load failed", receiver->src_node_id);
        free(snapshot);
        lrcv_close_stream_files(receiver);
        return OG_ERROR;
    }
    if (exists && snapshot->file_hwm != node->log_hwm) {
        OG_LOG_RUN_ERR("[Log Receiver] stream %u file init hwm mismatch snapshot=%u node=%u",
                       receiver->src_node_id, snapshot->file_hwm, node->log_hwm);
        free(snapshot);
        lrcv_close_stream_files(receiver);
        return OG_ERROR;
    }
    /* Once BUILD handed off, an absent mailbox is a persistence failure,
     * never an invitation to infer a prefix from the checkpoint LRP. */
    if (!exists && (receiver->session->kernel->db.ctrl.core.redo_build_phase != REDO_BUILD_VERIFIED ||
        node->redo_build_id == 0 || node->redo_build_id != receiver->session->kernel->db.ctrl.core.redo_build_id)) {
        OG_LOG_RUN_ERR("[Log Receiver] stream %u mailbox missing and BUILD not verified "
            "(exists=0 phase=%u node_build_id=%llu core_build_id=%llu)",
            receiver->src_node_id, receiver->session->kernel->db.ctrl.core.redo_build_phase,
            (unsigned long long)node->redo_build_id,
            (unsigned long long)receiver->session->kernel->db.ctrl.core.redo_build_id);
        free(snapshot);
        lrcv_close_stream_files(receiver);
        return OG_ERROR;
    }
    receiver->stream_logfile_hwm = node->log_hwm;
    receiver->stream_curr_file = exists ? snapshot->current_file : node->log_last;
    receiver->stream_active_file = exists ? snapshot->active_file : node->log_first;
    receiver->private_file_set->logfile_hwm = node->log_hwm;
    receiver->private_file_set->log_count = node->log_count;
    receiver->flush_point = node->redo_build_end;
    receiver->continuous_point = node->redo_build_end;
    receiver->durable_point = node->redo_build_end;
    receiver->stream_free_size = 0;
    bool32 repair_head = OG_FALSE;
    if (exists) {
        if (!(snapshot->flags & REDO_MB_CONTINUOUS)) {
            /* Old mailbox layouts stored only the historical maximum. Use it
             * as the bootstrap cursor, but discard any certificate until the
             * current writer certifies the range again. */
            snapshot->continuous_end = snapshot->receive_end;
            snapshot->flags |= REDO_MB_CONTINUOUS;
            snapshot->flags &= ~REDO_MB_CERTIFICATE;
            snapshot->frontier_lsn = 0;
        }
        receiver->durable_point = snapshot->receive_end;
        receiver->continuous_point = snapshot->continuous_end;
        receiver->flush_point = snapshot->continuous_end;
    }
    status_t status = OG_SUCCESS;
    for (uint32 file_id = 0; file_id < node->log_hwm; file_id++) {
        log_file_t *file = &receiver->private_file_set->items[file_id];
        log_file_ctrl_t *configuration = (log_file_ctrl_t *)db_get_log_ctrl_item(
            receiver->session->kernel->db.ctrl.pages, file_id, sizeof(log_file_ctrl_t),
            receiver->session->kernel->db.ctrl.log_segment, receiver->src_node_id);
        receiver->private_controls[file_id] = *configuration;
        file->ctrl = &receiver->private_controls[file_id];
        if (LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }
        if (file->ctrl->block_size == 0 || file->ctrl->type == DEV_TYPE_ULOG ||
            cm_open_device(file->ctrl->name, file->ctrl->type, knl_io_flag(receiver->session),
                &receiver->stream_handle[file_id]) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] stream %u file init open failed file=%u name=%s block=%u type=%u",
                           receiver->src_node_id, file_id, file->ctrl->name, file->ctrl->block_size,
                           (uint32)file->ctrl->type);
            status = OG_ERROR;
            break;
        }
        uint32 head_size = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
        char *buffer = receiver->recv_buf.read_buf.aligned_buf;
        if (cm_read_device(file->ctrl->type, receiver->stream_handle[file_id], 0, buffer, head_size) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] stream %u file init head read failed file=%u name=%s",
                           receiver->src_node_id, file_id, file->ctrl->name);
            status = OG_ERROR;
            break;
        }
        errno_t ret = memcpy_sp(&file->head, sizeof(file->head), buffer, sizeof(file->head));
        knl_securec_check(ret);
        if (exists && file_id == snapshot->current_file) {
            repair_head = file->head.rst_id != snapshot->files[file_id].rst_id ||
                file->head.asn != snapshot->files[file_id].asn ||
                file->head.write_pos != (uint64)snapshot->files[file_id].committed_end * file->ctrl->block_size ||
                log_verify_head_checksum(receiver->session, &file->head, file->ctrl->name) != OG_SUCCESS;
            if (repair_head) {
                cm_reset_error();
            }
        }
        if (exists) {
            const redo_mb_file_t *published = &snapshot->files[file_id];
            if ((uint64)published->committed_end * file->ctrl->block_size > (uint64)file->ctrl->size) {
                OG_LOG_RUN_ERR("[Log Receiver] stream %u file init published end out of range file=%u end=%u size=%lld",
                               receiver->src_node_id, file_id, published->committed_end,
                               (long long)file->ctrl->size);
                status = OG_ERROR;
                break;
            }
            receiver->stream_file_last_lfn[file_id] = published->last_lfn;
            file->ctrl->status = (published->flags & REDO_MB_FILE_READY) ?
                (file_id == snapshot->current_file ? LOG_FILE_CURRENT : LOG_FILE_ACTIVE) : LOG_FILE_INACTIVE;
            if (file_id == snapshot->current_file) {
                ret = memcpy_sp(&file->head, sizeof(file->head), snapshot->current_head, sizeof(file->head));
                knl_securec_check(ret);
            }
            /* Validate the original head before projecting the durable range.
             * CURRENT has an authoritative mailbox head; a sealed file uses
             * its disk head, which may validly lag the published write_pos. */
            if ((published->flags & REDO_MB_FILE_READY) &&
                (file->head.rst_id != published->rst_id || file->head.asn != published->asn ||
                file->head.block_size != file->ctrl->block_size ||
                (file_id == snapshot->current_file &&
                file->head.write_pos != (uint64)published->committed_end * file->ctrl->block_size) ||
                log_verify_head_checksum(receiver->session, &file->head, file->ctrl->name) != OG_SUCCESS)) {
                OG_LOG_RUN_ERR("[Log Receiver] stream %u file init invalid published head file=%u",
                    receiver->src_node_id, file_id);
                status = OG_ERROR;
                break;
            }
            file->head.rst_id = published->rst_id;
            file->head.asn = published->asn;
            file->head.block_size = file->ctrl->block_size;
            file->head.write_pos = (uint64)published->committed_end * file->ctrl->block_size;
            log_calc_head_checksum(receiver->session, &file->head);
        } else {
            status = log_verify_head_checksum(receiver->session, &file->head, file->ctrl->name);
            if (status != OG_SUCCESS) {
                break;
            }
            receiver->stream_file_last_lfn[file_id] = node->redo_build_last_lfn[file_id];
        }
        receiver->stream_free_size += log_file_freesize(file);
    }
    if (status == OG_SUCCESS && exists && snapshot->reuse.prepared) {
        status = lrcv_file_finish_reuse(receiver, snapshot);
    }
    if (status == OG_SUCCESS && !exists) {
        status = lrcv_file_write_head(receiver, &receiver->private_file_set->items[receiver->stream_curr_file]);
        if (status == OG_SUCCESS) {
            status = lrcv_file_capture(receiver, &receiver->flush_point);
        }
        if (status == OG_SUCCESS) {
            status = redo_mailbox_load(receiver->session, receiver->src_node_id, snapshot, &exists);
        }
    }
    if (status == OG_SUCCESS) {
        receiver->mailbox = malloc(sizeof(*receiver->mailbox));
        if (receiver->mailbox == NULL || !exists || snapshot->owner_epoch == UINT64_MAX) {
            OG_LOG_RUN_ERR("[Log Receiver] stream %u file init mailbox state invalid exists=%u epoch=%llu",
                           receiver->src_node_id, (uint32)exists, (unsigned long long)snapshot->owner_epoch);
            status = OG_ERROR;
        } else {
            *receiver->mailbox = *snapshot;
            receiver->mailbox->owner_epoch++;
            /* Preserve existing fenced evidence; a receive watermark alone
             * does not certify that no lower-LSN redo can arrive later. */
            receiver->publish_revision = 1;
            receiver->published_revision = 0;
            receiver->unpublished_bytes = 0;
            status = redo_mailbox_writer_open(receiver->session, &receiver->mailbox_writer);
            if (status == OG_SUCCESS && __atomic_load_n(
                &receiver->session->kernel->redo_source_ctx.files_ready, __ATOMIC_ACQUIRE)) {
                status_t scan_status = lrcv_file_scan_tail(receiver);
                if (scan_status != OG_SUCCESS) {
                    /*
                     * The durable mailbox boundary is authoritative.  Tail
                     * scanning only discovers a disk-visible, not-yet-published
                     * suffix.  If the preallocated raw/DSS tail is unreadable,
                     * resume conservatively from the durable point; the sender
                     * retransmits any suffix that was written but not published.
                     * Failing initialization here strands BUILD/OPEN forever.
                     */
                    OG_LOG_RUN_WAR("[Log Receiver] stream %u file init tail scan failed status=%d; "
                                   "resume from durable receive_end",
                                   receiver->src_node_id, (int32)scan_status);
                    cm_reset_error();
                }
            }
            if (status != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[Log Receiver] stream %u file init mailbox writer failed status=%d",
                               receiver->src_node_id, (int32)status);
            }
        }
    }
    bool32 recovery_lrp = redo_source_uses_recovery_lrp(receiver->session);
    log_point_t *receive_limit = recovery_lrp ? &receiver->continuous_point : &receiver->durable_point;
    if (status == OG_SUCCESS && (!recovery_lrp || node->lrp_point.lfn > node->rcy_point.lfn) &&
        ((recovery_lrp ? redo_mb_point_compare(&node->lrp_point, receive_limit) :
                         log_cmp_point(&node->lrp_point, receive_limit)) > 0 ||
         node->lrp_point.lfn > receive_limit->lfn)) {
        OG_LOG_RUN_ERR("[Log Receiver] stream %u LRP ahead of valid redo: "
            "lrp=%u-%u/%u/%llu receive_end=%u-%u/%u/%llu",
            receiver->src_node_id, node->lrp_point.rst_id, node->lrp_point.asn, node->lrp_point.block_id,
            (unsigned long long)node->lrp_point.lfn, receive_limit->rst_id,
            receive_limit->asn, receive_limit->block_id, (unsigned long long)receive_limit->lfn);
        status = OG_ERROR;
    }
    if (status == OG_SUCCESS) {
        if (repair_head) {
            status = lrcv_file_write_head(receiver, &receiver->private_file_set->items[receiver->stream_curr_file]);
        }
    }
    if (status == OG_SUCCESS) {
        status = lrcv_file_publish_locked(receiver);
    }
    if (status == OG_SUCCESS) {
        receiver->stream_curr_point = receiver->flush_point;
        receiver->contflush_point = node->rcy_point;
        lrcv_file_refresh_free(receiver);
        cm_atomic_set((atomic_t *)&receiver->stream_flushed_lfn, (int64)receiver->flush_point.lfn);
        __atomic_store_n(&receiver->publish_running, OG_TRUE, __ATOMIC_RELEASE);
        status = cm_create_thread(lrcv_file_publish_proc, 0, receiver, &receiver->publish_thread);
        if (status != OG_SUCCESS) {
            __atomic_store_n(&receiver->publish_running, OG_FALSE, __ATOMIC_RELEASE);
        }
    }
    free(snapshot);
    if (status == OG_SUCCESS) {
        OG_LOG_RUN_INF("[Log Receiver] stream %u file init ready current=%u active=%u reuse=%u "
                       "rebuild_phase=%u flush=%u-%u/%u/%llu durable=%u-%u/%u/%llu "
                       "rcy=%u-%u/%u/%llu lrp=%u-%u/%u/%llu",
                       receiver->src_node_id, receiver->stream_curr_file, receiver->stream_active_file,
                       (uint32)(receiver->mailbox != NULL && receiver->mailbox->reuse.prepared),
                       receiver->session->kernel->db.ctrl.core.redo_build_phase,
                       receiver->flush_point.rst_id, receiver->flush_point.asn,
                       receiver->flush_point.block_id, (unsigned long long)receiver->flush_point.lfn,
                       receiver->durable_point.rst_id, receiver->durable_point.asn,
                       receiver->durable_point.block_id, (unsigned long long)receiver->durable_point.lfn,
                       node->rcy_point.rst_id, node->rcy_point.asn, node->rcy_point.block_id,
                       (unsigned long long)node->rcy_point.lfn,
                       node->lrp_point.rst_id, node->lrp_point.asn, node->lrp_point.block_id,
                       (unsigned long long)node->lrp_point.lfn);
    }
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] stream %u file init final failure status=%d flush=%u-%u/%u/%llu "
                       "rcy=%u-%u/%u/%llu lrp=%u-%u/%u/%llu",
                       receiver->src_node_id, (int32)status, receiver->flush_point.rst_id,
                       receiver->flush_point.asn, receiver->flush_point.block_id,
                       (unsigned long long)receiver->flush_point.lfn, node->rcy_point.rst_id,
                       node->rcy_point.asn, node->rcy_point.block_id, (unsigned long long)node->rcy_point.lfn,
                       node->lrp_point.rst_id, node->lrp_point.asn, node->lrp_point.block_id,
                       (unsigned long long)node->lrp_point.lfn);
        lrcv_close_stream_files(receiver);
    }
    return status;
}

static status_t lrcv_para_build_handoff(knl_session_t *session)
{
    core_ctrl_t *core = &session->kernel->db.ctrl.core;
    para_repl_layout_t *layout = malloc(sizeof(*layout));
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (layout == NULL || snapshot == NULL) {
        free(layout);
        free(snapshot);
        return OG_ERROR;
    }
    status_t status = OG_SUCCESS;
    for (uint32 id = 0; id < core->node_count && status == OG_SUCCESS; id++) {
        dtc_node_ctrl_t *node = dtc_get_ctrl(session, id);
        bool32 exists = OG_FALSE;
        status = para_repl_load_layout(session, id, OG_FALSE, layout);
        if (status == OG_SUCCESS) {
            status = redo_mailbox_recover(session, id, snapshot, &exists);
        }
        uint64 signature = 0;
        if (status == OG_SUCCESS && exists) {
            knl_securec_check(memcpy_sp(&signature, sizeof(signature), snapshot->last_batch_digest, sizeof(signature)));
            if (node->redo_build_id != core->redo_build_id ||
                node->redo_build_id == 0 || signature != layout->signature ||
                snapshot->frontier_lsn != node->redo_build_end.lsn ||
                (snapshot->flags & (REDO_MB_PARALLEL | REDO_MB_CERTIFICATE)) !=
                    (REDO_MB_PARALLEL | REDO_MB_CERTIFICATE)) {
                status = OG_ERROR;
            }
        } else if (status == OG_SUCCESS) {
            status = OG_ERROR;
        }
        if (status == OG_SUCCESS) {
            status = redo_mailbox_apply(session, snapshot);
        }
    }
    free(snapshot);
    free(layout);
    if (status == OG_SUCCESS) {
        core->redo_build_phase = REDO_BUILD_HANDOFF;
        status = db_save_core_ctrl(session);
        if (status != OG_SUCCESS) {
            core->redo_build_phase = REDO_BUILD_VERIFIED;
        }
    }
    return status;
}

/* Exclusive BUILD bootstrap runs before files_ready; all runtime publishers
 * remain gated until every source has a stable baseline. */
status_t lrcv_build_handoff(knl_session_t *session)
{
    core_ctrl_t *core = &session->kernel->db.ctrl.core;
    if (!db_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        cm_dbs_is_enable_dbs() || core->redo_build_phase == REDO_BUILD_NONE ||
        core->redo_build_phase >= REDO_BUILD_HANDOFF) {
        return OG_SUCCESS;
    }
    if (core->redo_build_phase != REDO_BUILD_VERIFIED || !rc_is_master()) {
        OG_LOG_RUN_ERR("[BUILD REDO] handoff requires verified layout and the RC master");
        return OG_ERROR;
    }
    if (para_log_dual_cluster_enabled(session)) {
        return lrcv_para_build_handoff(session);
    }
    lrcv_context_t *receiver = calloc(1, sizeof(*receiver));
    if (receiver == NULL) {
        return OG_ERROR;
    }
    receiver->session = session;
    status_t status = cm_aligned_malloc(OG_MAX_BATCH_SIZE, "BUILD handoff", &receiver->recv_buf.read_buf);
    if (status != OG_SUCCESS) {
        free(receiver);
        return status;
    }
    redo_source_context_t *source_ctx = &session->kernel->redo_source_ctx;
    cm_spin_lock(&source_ctx->lock, NULL);
    source_ctx->handoff_in_progress = OG_TRUE;
    cm_spin_unlock(&source_ctx->lock);
    for (uint32 id = 0; id < core->node_count && status == OG_SUCCESS; id++) {
        dtc_node_ctrl_t *node = dtc_get_ctrl(session, id);
        if (node->redo_build_id == 0 || node->redo_build_id != core->redo_build_id) {
            status = OG_ERROR;
            break;
        }
        receiver->src_node_id = id;
        receiver->stream_bound = OG_TRUE;
        receiver->storage_generation = 0;
        uint32 reservation_retry = 0;
        do {
            status = redo_source_begin_write_handoff(session, id, &receiver->storage_generation);
            if (status == OG_EAGAIN) {
                cm_sleep(50);
                reservation_retry++;
            }
        } while (status == OG_EAGAIN && reservation_retry < 100);
        if (status == OG_SUCCESS) {
            status = lrcv_file_init(receiver);
        }
        lrcv_close_stream_files(receiver);
        if (receiver->storage_generation != 0) {
            redo_source_end_write(session, id, receiver->storage_generation);
        }
    }
    cm_aligned_free(&receiver->recv_buf.read_buf);
    free(receiver);
    if (status == OG_SUCCESS) {
        core->redo_build_phase = REDO_BUILD_HANDOFF;
        status = db_save_core_ctrl(session);
    }
    cm_spin_lock(&source_ctx->lock, NULL);
    source_ctx->handoff_in_progress = OG_FALSE;
    cm_spin_unlock(&source_ctx->lock);
    return status;
}

/*
 * A primary that is demoted by cluster switchover has no BUILD phase on the
 * new standby. Publish the frozen local redo layout as the initial receiver
 * mailbox before the role change, so the promoted peer can attach RFS without
 * inferring a baseline from a BUILD marker.
 */
status_t lrcv_switchover_handoff(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    log_context_t *redo = &kernel->redo_ctx;
    logfile_set_t *files = MY_LOGFILE_SET(session);
    uint64 tails[OG_MAX_LOG_FILES] = {0};
    aligned_buf_t scan_buf;
    uint64 generation = 0;
    bool32 locked = OG_FALSE;
    bool32 allocated = OG_FALSE;
    status_t status;
    uint32 current;
    uint32 active;
    log_point_t receive;

    if (!(db_dual_cluster_enabled(session) && DB_IS_CLUSTER(session)) || !DB_IS_PRIMARY(&kernel->db)) {
        return OG_ERROR;
    }
    if (files->logfile_hwm == 0 || files->logfile_hwm > OG_MAX_LOG_FILES ||
        redo->curr_file >= files->logfile_hwm || redo->active_file >= files->logfile_hwm) {
        OG_LOG_RUN_ERR("[SWITCHOVER REDO] invalid local redo layout hwm=%u current=%u active=%u",
            files->logfile_hwm, (uint32)redo->curr_file, (uint32)redo->active_file);
        return OG_ERROR;
    }

    if (redo_source_writer_active(session, kernel->id)) {
        OG_LOG_RUN_ERR("[SWITCHOVER REDO] node %u still has an active receiver writer", kernel->id);
        return OG_ERROR;
    }
    do {
        status = redo_source_begin_write_switchover(session, kernel->id, &generation);
        if (status == OG_EAGAIN) {
            if (dtc_switch_demote_aborted()) {
                return OG_ERROR;
            }
            cm_sleep(50);
        }
    } while (status == OG_EAGAIN);
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[SWITCHOVER REDO] node %u could not reserve mailbox writer status=%d",
            kernel->id, (int32)status);
        return status;
    }
    uint32 buf_size = (uint32)LOG_LGWR_BUF_SIZE(session) + SIZE_K(4);
    status = cm_aligned_malloc((int64)buf_size, "switchover mailbox scan", &scan_buf);
    if (status != OG_SUCCESS) {
        redo_source_end_write(session, kernel->id, generation);
        return status;
    }
    allocated = OG_TRUE;

    redo_source_lock_files(session, kernel->id);
    locked = OG_TRUE;
    current = redo->curr_file;
    active = redo->active_file;
    receive = redo->curr_point;
    log_file_t *current_file = &files->items[current];
    if (current_file->ctrl == NULL || LOG_IS_DROPPED(current_file->ctrl->flg) ||
        current_file->ctrl->block_size == 0 || current_file->head.rst_id != receive.rst_id ||
        current_file->head.asn != receive.asn) {
        OG_LOG_RUN_ERR("[SWITCHOVER REDO] node %u current redo head does not match frozen point "
                       "head=%u-%u point=%u-%u",
            kernel->id, current_file->head.rst_id, current_file->head.asn, receive.rst_id, receive.asn);
        status = OG_ERROR;
    }

    for (uint32 file_id = 0; status == OG_SUCCESS && file_id < files->logfile_hwm; file_id++) {
        log_file_t *file = &files->items[file_id];
        if (file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg) ||
            file->ctrl->status == LOG_FILE_INACTIVE) {
            continue;
        }
        if (file->ctrl->block_size == 0 || file->ctrl->type == DEV_TYPE_ULOG) {
            status = OG_ERROR;
            break;
        }
        uint32 header_size = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
        if (file->head.write_pos < header_size) {
            OG_LOG_RUN_ERR("[SWITCHOVER REDO] node %u file %u write position precedes its header: %llu < %u",
                kernel->id, file_id, (unsigned long long)file->head.write_pos, header_size);
            status = OG_ERROR;
            break;
        }
        if (file->head.write_pos == header_size) {
            continue;
        }
        uint64 scanned_end = 0;
        uint64 last_lfn = 0;
        uint64 last_scn = 0;
        if (log_get_file_offset(session, file->ctrl->name, &scan_buf, &scanned_end, &last_lfn,
                &last_scn) != OG_SUCCESS || scanned_end != file->head.write_pos) {
            OG_LOG_RUN_ERR("[SWITCHOVER REDO] node %u file %u scan does not match frozen head "
                           "scanned=%llu head=%llu status=%u",
                kernel->id, file_id, (unsigned long long)scanned_end,
                (unsigned long long)file->head.write_pos, (uint32)file->ctrl->status);
            status = OG_ERROR;
            break;
        }
        tails[file_id] = last_lfn;
        uint64 point_end = (uint64)receive.block_id * file->ctrl->block_size;
        if (file_id == current && (last_lfn != receive.lfn || point_end != scanned_end)) {
            OG_LOG_RUN_ERR("[SWITCHOVER REDO] node %u current file scan disagrees with frozen point "
                           "scanned_lfn=%llu point_lfn=%llu scanned_end=%llu point_end=%llu",
                kernel->id, (unsigned long long)last_lfn, (unsigned long long)receive.lfn,
                (unsigned long long)scanned_end,
                (unsigned long long)point_end);
            status = OG_ERROR;
            break;
        }
    }

    if (status == OG_SUCCESS) {
        status = redo_source_publish_switchover_layout(session, kernel->id, generation, files,
            current, active, &receive, tails);
    }
    if (locked) {
        redo_source_unlock_files(session, kernel->id);
    }
    if (allocated) {
        cm_aligned_free(&scan_buf);
    }
    redo_source_end_write(session, kernel->id, generation);
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[SWITCHOVER REDO] node %u failed to publish mailbox baseline", kernel->id);
    } else {
        OG_LOG_RUN_INF("[SWITCHOVER REDO] node %u mailbox baseline published at %u-%u/%u/%llu",
            kernel->id, receive.rst_id, receive.asn, receive.block_id, (unsigned long long)receive.lfn);
    }
    return status;
}

static status_t lrcv_file_install_current(lrcv_context_t *receiver, const redo_mb_snapshot_t *snapshot)
{
    uint32 target = snapshot->current_file;
    if (snapshot->reuse.prepared || target >= receiver->stream_logfile_hwm || target >= snapshot->file_hwm) {
        return OG_ERROR;
    }
    const redo_mb_file_t *range = &snapshot->files[target];
    log_file_t *file = &receiver->private_file_set->items[target];
    log_file_head_t head;
    errno_t ret = memcpy_sp(&head, sizeof(head), snapshot->current_head, sizeof(head));
    knl_securec_check(ret);
    if (!(range->flags & REDO_MB_FILE_READY) ||
        (range->flags & (REDO_MB_FILE_DROPPED | REDO_MB_FILE_RETIRED)) ||
        head.rst_id != range->rst_id || head.asn != range->asn ||
        head.block_size != file->ctrl->block_size || head.block_size == 0 ||
        head.write_pos != (uint64)range->committed_end * head.block_size ||
        head.write_pos < CM_CALC_ALIGN(sizeof(head), head.block_size) ||
        head.write_pos > (uint64)file->ctrl->size ||
        log_verify_head_checksum(receiver->session, &head, file->ctrl->name) != OG_SUCCESS) {
        return OG_ERROR;
    }
    receiver->private_file_set->items[receiver->stream_curr_file].ctrl->status = LOG_FILE_ACTIVE;
    receiver->stream_curr_file = target;
    receiver->stream_active_file = snapshot->active_file;
    file->head = head;
    file->ctrl->status = LOG_FILE_CURRENT;
    file->ctrl->archived = OG_FALSE;
    receiver->stream_file_last_lfn[target] = range->last_lfn;
    lrcv_file_refresh_free(receiver);
    cm_spin_lock(&receiver->stream_lock, NULL);
    *receiver->mailbox = *snapshot;
    receiver->rotation_pending = OG_FALSE;
    receiver->published_revision = receiver->publish_revision;
    receiver->unpublished_bytes = 0;
    cm_spin_unlock(&receiver->stream_lock);
    receiver->durable_point = snapshot->receive_end;
    receiver->continuous_point = snapshot->continuous_end;
    receiver->flush_point = snapshot->continuous_end;
    receiver->stream_curr_point = snapshot->continuous_end;
    return OG_SUCCESS;
}

static status_t lrcv_file_takeover_existing(lrcv_context_t *receiver, redo_mb_snapshot_t *snapshot,
    uint32 target, const log_point_t *source)
{
    log_file_t *file = &receiver->private_file_set->items[target];
    uint32 previous = snapshot->current_file;
    bool32 was_active = snapshot->active_file == target;
    if (previous == target || (snapshot->flags & REDO_MB_FINAL) ||
        snapshot->files[target].rst_id != source->rst_id ||
        snapshot->files[target].asn != source->asn ||
        !LOG_POINT_FILE_EQUAL(file->head, *source) ||
        !(snapshot->files[target].flags & REDO_MB_FILE_READY) ||
        (snapshot->files[target].flags & (REDO_MB_FILE_DROPPED | REDO_MB_FILE_RETIRED)) ||
        file->ctrl->status == LOG_FILE_UNUSED ||
        file->head.write_pos != (uint64)snapshot->files[target].committed_end * file->ctrl->block_size) {
        return OG_ERROR;
    }
    snapshot->files[previous].flags |= REDO_MB_FILE_SEALED;
    snapshot->current_file = target;
    if (was_active) {
        /* Match existing-file selection: retain the previous CURRENT as ACTIVE,
         * including in a two-file ring. It still carries a published range. */
        snapshot->active_file = previous;
    }
    snapshot->files[target].flags &= ~REDO_MB_FILE_SEALED;
    snapshot->flags &= ~REDO_MB_WAIT_REUSE;
    log_file_head_t head = file->head;
    log_calc_head_checksum(receiver->session, &head);
    errno_t ret = memcpy_sp(snapshot->current_head, sizeof(snapshot->current_head), &head, sizeof(head));
    knl_securec_check(ret);
    status_t status = lrcv_file_save(receiver, snapshot);
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] existing file takeover failed stream=%u target=%u previous=%u "
                       "source=%u-%u/%u/%llu range=%u-%u flags=%u last_lfn=%llu status=%d",
                       receiver->src_node_id, target, previous, source->rst_id, source->asn,
                       source->block_id, (unsigned long long)source->lfn,
                       snapshot->files[target].rst_id, snapshot->files[target].asn,
                       snapshot->files[target].flags,
                       (unsigned long long)snapshot->files[target].last_lfn, (int32)status);
        return status;
    }
    OG_RETURN_IFERR(lrcv_file_install_current(receiver, snapshot));
    OG_LOG_RUN_INF("[Log Receiver] existing file taken over stream=%u current=%u active=%u asn=%u "
                   "last_lfn=%llu continuous=%llu",
                   receiver->src_node_id, target, snapshot->active_file, source->asn,
                   (unsigned long long)snapshot->files[target].last_lfn,
                   (unsigned long long)receiver->continuous_point.lfn);
    return OG_SUCCESS;
}

static status_t lrcv_file_rotate_locked(lrcv_context_t *receiver, uint32 target, const log_point_t *source,
                                        bool32 allow_rewind, bool32 *wait_checkpoint)
{
    if (target >= receiver->stream_logfile_hwm) {
        return OG_ERROR;
    }
    dtc_node_ctrl_t saved;
    OG_RETURN_IFERR(redo_mailbox_read_node(receiver->session, receiver->src_node_id, &saved));
    /* File reuse is authorized only by the durable database recovery point,
     * never by another thread's execution-completion watermark. */
    log_point_t persisted = saved.rcy_point;
    receiver->private_node_ctrl->rcy_point = saved.rcy_point;
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) {
        return OG_ERROR;
    }
    bool32 exists = OG_FALSE;
    status_t status = redo_mailbox_recover(receiver->session, receiver->src_node_id, snapshot, &exists);
    if (status != OG_SUCCESS || !exists) {
        free(snapshot);
        return OG_ERROR;
    }
    log_file_t *target_file_meta = &receiver->private_file_set->items[target];
    uint64 rewind_pos = allow_rewind ?
        (uint64)source->block_id * target_file_meta->ctrl->block_size :
        CM_CALC_ALIGN(sizeof(log_file_head_t), target_file_meta->ctrl->block_size);
    /* A clean retry may reinstall a nonempty CURRENT; never discard an
     * unpublished append when the in-memory selection already matches. */
    bool32 reinstall_existing = !allow_rewind && (target != receiver->stream_curr_file ||
        receiver->publish_revision == receiver->published_revision);
    if (!snapshot->reuse.prepared && snapshot->current_file == target &&
        snapshot->files[target].rst_id == source->rst_id && snapshot->files[target].asn == source->asn &&
        (reinstall_existing || target_file_meta->head.write_pos == rewind_pos ||
        (uint64)((log_file_head_t *)snapshot->current_head)->write_pos == rewind_pos)) {
        /* A previous save may have reached disk before reporting an I/O error.
         * Reinstall that committed selection, including a nonempty file. */
        status = lrcv_file_install_current(receiver, snapshot);
        free(snapshot);
        return status;
    }
    if (snapshot->reuse.prepared) {
        const redo_mb_file_t *replacement = &snapshot->reuse.replacement;
        if (snapshot->reuse.target != target || replacement->rst_id != source->rst_id || replacement->asn != source->asn) {
            free(snapshot);
            return OG_ERROR;
        }
        status = lrcv_file_finish_reuse(receiver, snapshot);
        free(snapshot);
        return status;
    }
    if (target == receiver->stream_curr_file || snapshot->current_file != receiver->stream_curr_file) {
        free(snapshot);
        return OG_ERROR;
    }
    uint64 sequence = snapshot->sequence;
    cm_spin_lock(&receiver->stream_lock, NULL);
    *snapshot = *receiver->mailbox;
    snapshot->sequence = sequence;
    cm_spin_unlock(&receiver->stream_lock);
    if (!allow_rewind && !snapshot->reuse.prepared && snapshot->file_hwm != 0 &&
        (snapshot->active_file == target ||
        target == (snapshot->current_file + 1) % snapshot->file_hwm) &&
        snapshot->current_file == receiver->stream_curr_file &&
        snapshot->files[target].rst_id == source->rst_id &&
        snapshot->files[target].asn == source->asn &&
        (snapshot->files[target].flags & REDO_MB_FILE_READY)) {
        status_t takeover_status = lrcv_file_takeover_existing(receiver, snapshot, target, source);
        free(snapshot);
        return takeover_status;
    }
    log_file_t *file = &receiver->private_file_set->items[target];
    log_file_ctrl_t retained;
    /* DSS standbys do not start arch_start's primary archiver. Their safe
     * reuse boundary is the persisted RCY plus the sealed file's last LFN,
     * checked by prepare_reuse below. Requiring archived here deadlocks a
     * complete ring even when checkpoint has consumed every old batch. */
    if (redo_mailbox_read_log(receiver->session, receiver->src_node_id, target, &retained) != OG_SUCCESS) {
        free(snapshot);
        return OG_ERROR;
    }
    if (DB_IS_PRIMARY(&receiver->session->kernel->db) &&
        receiver->session->kernel->db.ctrl.core.log_mode == ARCHIVE_LOG_ON &&
        !(snapshot->files[target].flags & REDO_MB_FILE_EMPTY) && !retained.archived) {
        cm_spin_lock(&receiver->stream_lock, NULL);
        if (!(receiver->mailbox->flags & REDO_MB_WAIT_REUSE)) {
            receiver->mailbox->flags |= REDO_MB_WAIT_REUSE;
            lrcv_file_dirty(receiver);
        }
        cm_spin_unlock(&receiver->stream_lock);
        free(snapshot);
        return OG_EAGAIN;
    }
    log_file_head_t head = file->head;
    head.rst_id = source->rst_id;
    head.asn = source->asn;
    head.block_size = file->ctrl->block_size;
    head.write_pos = CM_CALC_ALIGN(sizeof(head), file->ctrl->block_size);
    if (allow_rewind) {
        uint64 rewind_pos = (uint64)source->block_id * file->ctrl->block_size;
        if (rewind_pos >= head.write_pos) {
            head.write_pos = rewind_pos;
        }
    }
    head.first = OG_INVALID_ID64;
    head.last = 0;
    head.first_lsn = 0;
    head.last_lsn = 0;
    redo_mb_file_t replacement = {0};
    replacement.rst_id = head.rst_id;
    replacement.asn = head.asn;
    replacement.flags = REDO_MB_FILE_READY | REDO_MB_FILE_EMPTY;
    replacement.valid_begin = (uint32)(head.write_pos / file->ctrl->block_size);
    replacement.committed_end = replacement.valid_begin;
    int prepared;
    if (allow_rewind) {
        /* Destructive reconstruction must remain observable even when a reader
         * misses PREPARE and sees the same ASN/range after COMMIT. */
        if (!lrcv_rebuild_start_contiguous(source, &snapshot->continuous_end)) {
            OG_LOG_RUN_ERR("[Log Receiver] reject rewind with LFN gap stream=%u target=%u "
                           "source_lfn=%llu continuous_lfn=%llu",
                           receiver->src_node_id, target, (unsigned long long)source->lfn,
                           (unsigned long long)snapshot->continuous_end.lfn);
            free(snapshot);
            return OG_ERROR;
        }
        snapshot->owner_epoch = MAX(snapshot->owner_epoch, receiver->mailbox->owner_epoch);
        if (snapshot->owner_epoch == UINT64_MAX) {
            free(snapshot);
            return OG_ERROR;
        }
        snapshot->owner_epoch++;
        snapshot->flags &= ~REDO_MB_CERTIFICATE;
        snapshot->flags |= REDO_MB_CONTINUOUS | REDO_MB_REBUILD;
        snapshot->frontier_lsn = 0;
        lrcv_point_before(source, &snapshot->continuous_end);
        if (lrcv_point_after(&snapshot->continuous_end, &snapshot->receive_end)) {
            snapshot->receive_end = snapshot->continuous_end;
        }
        prepared = redo_mb_prepare_rewind(snapshot, target, &replacement, (const unsigned char *)&head,
            &saved.rcy_point, snapshot->sequence + 1);
    } else {
        prepared = redo_mb_prepare_reuse(snapshot, target, &replacement, (const unsigned char *)&head,
            &saved.rcy_point, snapshot->sequence + 1);
    }
    if (prepared != REDO_MB_OK) {
        const redo_mb_file_t *previous = &snapshot->files[target];
        if (wait_checkpoint != NULL && prepared == REDO_MB_AGAIN &&
            (previous->flags & (REDO_MB_FILE_READY | REDO_MB_FILE_SEALED)) ==
                (REDO_MB_FILE_READY | REDO_MB_FILE_SEALED) &&
            !(previous->flags & (REDO_MB_FILE_DROPPED | REDO_MB_FILE_RETIRED | REDO_MB_FILE_EMPTY)) &&
            previous->last_lfn != 0) {
            *wait_checkpoint = OG_TRUE;
        }
        if (prepared == REDO_MB_AGAIN) {
            cm_spin_lock(&receiver->stream_lock, NULL);
            bool32 first_wait = !(receiver->mailbox->flags & REDO_MB_WAIT_REUSE);
            if (first_wait) {
                receiver->mailbox->flags |= REDO_MB_WAIT_REUSE;
                lrcv_file_dirty(receiver);
            }
            cm_spin_unlock(&receiver->stream_lock);
            if (first_wait) {
                OG_LOG_RUN_INF("[Log Receiver] rotate waiting for reuse stream=%u target=%u old_asn=%u "
                               "old_last_lfn=%llu persisted_asn=%u persisted_lfn=%llu",
                               receiver->src_node_id, target, previous->asn,
                               (uint64)previous->last_lfn, persisted.asn, (uint64)persisted.lfn);
            }
            free(snapshot);
            return OG_EAGAIN;
        }
        OG_LOG_RUN_ERR("[Log Receiver] rotate prepare failed stream=%u target=%u current=%u allow_rewind=%u "
                       "code=%d reuse_prepared=%u final=%u previous_flags=%u previous_asn=%u previous_last_lfn=%llu "
                       "replacement_flags=%u replacement_asn=%u persisted=%u-%u/%u/%llu/%llu "
                       "seq=%llu",
                       receiver->src_node_id, target, snapshot->current_file, (uint32)allow_rewind, prepared,
                       (uint32)snapshot->reuse.prepared, (uint32)(snapshot->flags & REDO_MB_FINAL),
                       snapshot->files[target].flags, snapshot->files[target].asn,
                       (unsigned long long)snapshot->files[target].last_lfn, replacement.flags, replacement.asn,
                       persisted.rst_id, persisted.asn, persisted.block_id,
                       (unsigned long long)persisted.lfn, (unsigned long long)persisted.lsn,
                       (unsigned long long)snapshot->sequence);
        free(snapshot);
        return OG_ERROR;
    }
    snapshot->flags &= ~REDO_MB_WAIT_REUSE;
    snapshot->files[receiver->stream_curr_file].flags |= REDO_MB_FILE_SEALED;
    status = lrcv_file_write_head(receiver, &receiver->private_file_set->items[receiver->stream_curr_file]);
    if (status == OG_SUCCESS) {
        cm_spin_lock(&receiver->stream_lock, NULL);
        receiver->rotation_pending = OG_TRUE;
        cm_spin_unlock(&receiver->stream_lock);
        status = allow_rewind ? lrcv_file_save_rewind(receiver, snapshot) : lrcv_file_save(receiver, snapshot);
    }
    if (status == OG_SUCCESS) {
        status = lrcv_file_finish_reuse(receiver, snapshot);
    }
    free(snapshot);
    return status;
}

static status_t lrcv_file_rotate(lrcv_context_t *receiver, uint32 target, const log_point_t *source)
{
    /*
     * ACK publication also takes publish_latch during recovery.  Drain first:
     * taking publish_latch here and calling flush_acks from the locked helper
     * recursively acquires the same X latch and deadlocks on the first pending
     * ACK (observed during the BUILD replay rewind of stream 0).
     */
    if (!receiver->wait_info.waiting) {
        OG_LOG_RUN_INF("[RST-DIAG] rotate prepare stream=%u target=%u current=%u pending=%u db_status=%u rewind=0",
                   receiver->src_node_id, target, receiver->stream_curr_file,
                   receiver->pend_cnt, (uint32)receiver->session->kernel->db.status);
    }
    OG_RETURN_IFERR(lrcv_file_flush_acks(receiver));
    OG_RETURN_IFERR(lrcv_async_drain(receiver));
    cm_latch_x(&receiver->publish_latch, receiver->session->id, NULL);
    bool32 wait_checkpoint = OG_FALSE;
    status_t status = lrcv_file_rotate_locked(receiver, target, source, OG_FALSE, &wait_checkpoint);
    cm_unlatch(&receiver->publish_latch, NULL);
    if (wait_checkpoint && dtc_lrpl_can_recover(receiver->session)) {
        ckpt_trigger(receiver->session, OG_FALSE, CKPT_TRIGGER_INC);
    }
    if (status == OG_EAGAIN) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[Log Receiver] rotate still waiting stream=%u target=%u persisted_asn=%u persisted_lfn=%llu",
            receiver->src_node_id, target, receiver->private_node_ctrl->rcy_point.asn,
            (uint64)receiver->private_node_ctrl->rcy_point.lfn);
        return status;
    }
    OG_LOG_RUN_INF("[RST-DIAG] rotate complete stream=%u target=%u status=%d current=%u active=%u pending=%u",
                   receiver->src_node_id, target, (int32)status, receiver->stream_curr_file,
                   receiver->stream_active_file, receiver->pend_cnt);
    return status;
}

static status_t lrcv_file_rotate_rewind(lrcv_context_t *receiver, uint32 target, const log_point_t *source)
{
    OG_LOG_RUN_INF("[RST-DIAG] rotate prepare stream=%u target=%u current=%u pending=%u db_status=%u rewind=1",
                   receiver->src_node_id, target, receiver->stream_curr_file,
                   receiver->pend_cnt, (uint32)receiver->session->kernel->db.status);
    OG_RETURN_IFERR(lrcv_file_flush_acks(receiver));
    if (target == receiver->stream_curr_file) {
        return lrcv_file_reset_current_rewind(receiver, source);
    }
    OG_RETURN_IFERR(lrcv_async_drain(receiver));
    if (target < receiver->stream_logfile_hwm &&
        LOG_POINT_FILE_EQUAL(receiver->private_file_set->items[target].head, *source)) {
        cm_spin_lock(&receiver->stream_lock, NULL);
        bool32 retain_prefix = lrcv_file_has_rewind_prefix(&receiver->mailbox->files[target], source);
        cm_spin_unlock(&receiver->stream_lock);
        if (retain_prefix) {
            /* Select the retained file, then truncate its suffix in place.
             * The reuse protocol intentionally creates an empty replacement. */
            log_point_t before;
            lrcv_point_before(source, &before);
            OG_RETURN_IFERR(lrcv_file_select_existing(receiver, target, &before, OG_FALSE));
            return lrcv_file_reset_current_rewind(receiver, source);
        }
    }
    /* Sealed mailbox ranges retain the old file's exact end. A receiver on
     * another instance cannot wait on a process-local reader cursor. */
    cm_latch_x(&receiver->publish_latch, receiver->session->id, NULL);
    status_t status = lrcv_file_rotate_locked(receiver, target, source, OG_TRUE, NULL);
    cm_unlatch(&receiver->publish_latch, NULL);
    if (status == OG_SUCCESS) {
        lrcv_point_before(source, &receiver->continuous_point);
        receiver->flush_point = receiver->continuous_point;
        receiver->stream_curr_point = receiver->continuous_point;
    }
    OG_LOG_RUN_INF("[RST-DIAG] rotate complete stream=%u target=%u status=%d current=%u active=%u pending=%u",
                   receiver->src_node_id, target, (int32)status, receiver->stream_curr_file,
                   receiver->stream_active_file, receiver->pend_cnt);
    return status;
}

static status_t lrcv_file_reset_current_rewind(lrcv_context_t *receiver, const log_point_t *source)
{
    uint32 target = receiver->stream_curr_file;
    log_file_t *file = &receiver->private_file_set->items[target];
    uint64 start_pos = (uint64)source->block_id * file->ctrl->block_size;

    if (!LOG_POINT_FILE_EQUAL(file->head, *source) ||
        start_pos < CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size) ||
        start_pos > file->head.write_pos || lrcv_file_flush_acks(receiver) != OG_SUCCESS ||
        lrcv_async_drain(receiver) != OG_SUCCESS) {
        return OG_ERROR;
    }
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) {
        return OG_ERROR;
    }
    cm_latch_x(&receiver->publish_latch, receiver->session->id, NULL);
    cm_spin_lock(&receiver->stream_lock, NULL);
    *snapshot = *receiver->mailbox;
    cm_spin_unlock(&receiver->stream_lock);

    if (!lrcv_rebuild_start_contiguous(source, &snapshot->continuous_end)) {
        OG_LOG_RUN_ERR("[Log Receiver] reject current rewind with LFN gap stream=%u file=%u "
                       "source_lfn=%llu continuous_lfn=%llu",
                       receiver->src_node_id, target, (unsigned long long)source->lfn,
                       (unsigned long long)snapshot->continuous_end.lfn);
        free(snapshot);
        cm_unlatch(&receiver->publish_latch, NULL);
        return OG_ERROR;
    }

    log_file_head_t rewind_head = file->head;
    rewind_head.write_pos = start_pos;
    rewind_head.first = OG_INVALID_ID64;
    rewind_head.last = 0;
    rewind_head.first_lsn = 0;
    rewind_head.last_lsn = 0;
    log_head_set_file_id(&rewind_head, target);
    /* The mailbox stores its own copy of the current head. Finalize its
     * checksum before copying it, or recovery will validate a stale checksum
     * against the rewound head fields. */
    log_calc_head_checksum(receiver->session, &rewind_head);
    status_t status = OG_SUCCESS;
    if (snapshot->owner_epoch == UINT64_MAX) {
        status = OG_ERROR;
    }
    if (status == OG_SUCCESS) {
        snapshot->owner_epoch++;
        snapshot->flags &= ~REDO_MB_CERTIFICATE;
        snapshot->flags |= REDO_MB_CONTINUOUS | REDO_MB_REBUILD;
        snapshot->frontier_lsn = 0;
        lrcv_point_before(source, &snapshot->continuous_end);
        if (lrcv_point_after(&snapshot->continuous_end, &snapshot->receive_end)) {
            snapshot->receive_end = snapshot->continuous_end;
        }
        redo_mb_file_t *range = &snapshot->files[target];
        bool32 retain_prefix = lrcv_file_has_rewind_prefix(range, source);
        if (!retain_prefix) {
            range->valid_begin = source->block_id;
        }
        range->committed_end = source->block_id;
        range->last_lfn = retain_prefix ? source->lfn - 1 : 0;
        range->flags = REDO_MB_FILE_READY | (retain_prefix ? 0 : REDO_MB_FILE_EMPTY);
        errno_t ret = memcpy_sp(snapshot->current_head, sizeof(snapshot->current_head),
                                &rewind_head, sizeof(rewind_head));
        knl_securec_check(ret);
        cm_spin_lock(&receiver->stream_lock, NULL);
        receiver->rotation_pending = OG_TRUE;
        cm_spin_unlock(&receiver->stream_lock);
        status = lrcv_file_save_rewind(receiver, snapshot);
    }
    if (status == OG_SUCCESS) {
        file->head = rewind_head;
        receiver->durable_point = snapshot->receive_end;
        receiver->continuous_point = snapshot->continuous_end;
        receiver->flush_point = snapshot->continuous_end;
        receiver->stream_curr_point = snapshot->continuous_end;
        cm_spin_lock(&receiver->stream_lock, NULL);
        *receiver->mailbox = *snapshot;
        receiver->rotation_pending = OG_FALSE;
        receiver->published_revision = receiver->publish_revision;
        receiver->unpublished_bytes = 0;
        cm_spin_unlock(&receiver->stream_lock);
        receiver->stream_file_last_lfn[target] = snapshot->files[target].last_lfn;
        lrcv_file_refresh_free(receiver);
        status = lrcv_file_write_head(receiver, file);
        if (status != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] rewind mailbox committed but file head write failed "
                           "stream=%u file=%u asn=%u block=%u",
                           receiver->src_node_id, target, source->asn, source->block_id);
        }
    } else {
        cm_spin_lock(&receiver->stream_lock, NULL);
        receiver->rotation_pending = OG_FALSE;
        cm_spin_unlock(&receiver->stream_lock);
        OG_LOG_RUN_ERR("[Log Receiver] current rewind transaction failed stream=%u file=%u "
                       "source=%u-%u/%u/%llu status=%d",
                       receiver->src_node_id, target, source->rst_id, source->asn, source->block_id,
                       (unsigned long long)source->lfn, (int32)status);
    }
    if (status == OG_SUCCESS) {
        OG_LOG_RUN_INF("[Log Receiver] current file reset for rewind stream=%u file=%u asn=%u block=%u "
                       "continuous=%llu receive_end=%llu",
                       receiver->src_node_id, target, source->asn, source->block_id,
                       (unsigned long long)receiver->continuous_point.lfn,
                       (unsigned long long)receiver->durable_point.lfn);
    }
    free(snapshot);
    cm_unlatch(&receiver->publish_latch, NULL);
    return status;
}

static status_t lrcv_file_select_existing_internal(lrcv_context_t *receiver, uint32 target,
    const log_point_t *source, bool32 rebuild, const log_point_t *next)
{
    if (target >= receiver->stream_logfile_hwm) {
        return OG_ERROR;
    }
    /*
     * A file switch must not leave pending durable points attributed to the
     * new current file.  Flush the old file's ACKs while its file id is still
     * current, then drain the writer before publishing the new selection.
     */
    if (lrcv_file_flush_acks(receiver) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] existing-file select failed stream=%u target=%u "
                       "source=%u-%u/%u/%llu stage=flush-old-file-acks",
                       receiver->src_node_id, target, source->rst_id, source->asn, source->block_id,
                       (unsigned long long)source->lfn);
        return OG_ERROR;
    }
    /*
     * The async writer may still own a block captured for the previous file.
     * Drain it before publishing a different current file, otherwise its
     * completion sees block_file != current_file and fails the ACK flush.
     */
    if (lrcv_async_drain(receiver) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] existing-file select failed stream=%u target=%u "
                       "source=%u-%u/%u/%llu stage=drain-old-writer",
                       receiver->src_node_id, target, source->rst_id, source->asn, source->block_id,
                       (unsigned long long)source->lfn);
        return OG_ERROR;
    }
    cm_latch_x(&receiver->publish_latch, receiver->session->id, NULL);
    log_file_t *file = &receiver->private_file_set->items[target];
    if (!LOG_POINT_FILE_EQUAL(file->head, *source) || file->ctrl->status == LOG_FILE_UNUSED) {
        OG_LOG_RUN_ERR("[Log Receiver] existing-file select rejected stream=%u target=%u "
                       "source=%u-%u/%u/%llu head=%u-%u/%llu status=%u reason=file-identity-or-status",
                       receiver->src_node_id, target, source->rst_id, source->asn, source->block_id,
                       (unsigned long long)source->lfn, file->head.rst_id, file->head.asn,
                       (unsigned long long)file->head.write_pos, (uint32)file->ctrl->status);
        cm_unlatch(&receiver->publish_latch, NULL);
        return OG_ERROR;
    }
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) {
        cm_unlatch(&receiver->publish_latch, NULL);
        return OG_ERROR;
    }
    cm_spin_lock(&receiver->stream_lock, NULL);
    *snapshot = *receiver->mailbox;
    cm_spin_unlock(&receiver->stream_lock);
    uint32 previous = receiver->stream_curr_file;
    redo_mb_file_t *range = &snapshot->files[target];
    if (rebuild && !lrcv_rebuild_start_contiguous(source, &snapshot->continuous_end)) {
        OG_LOG_RUN_ERR("[Log Receiver] reject existing-file rebuild with LFN gap stream=%u target=%u "
                       "source_lfn=%llu continuous_lfn=%llu",
                       receiver->src_node_id, target, (unsigned long long)source->lfn,
                       (unsigned long long)snapshot->continuous_end.lfn);
        free(snapshot);
        cm_unlatch(&receiver->publish_latch, NULL);
        return OG_ERROR;
    }
    uint64 source_offset = (uint64)source->block_id * file->ctrl->block_size;
    /* Rebuild callers pass the first block of the retransmitted suffix;
     * ordinary selection callers pass the end cursor of an already-present
     * range. Do not apply next-LFN append validation to an end cursor. */
    bool32 append_at_tail = rebuild && source_offset == file->head.write_pos;
    if ((snapshot->flags & REDO_MB_FINAL) || range->rst_id != source->rst_id || range->asn != source->asn ||
        source_offset > file->head.write_pos ||
        (!(range->flags & REDO_MB_FILE_READY) &&
        (!append_at_tail || !(range->flags & REDO_MB_FILE_EMPTY))) ||
        ((range->flags & REDO_MB_FILE_READY) && append_at_tail &&
        (range->committed_end != source->block_id ||
        (!(range->flags & REDO_MB_FILE_EMPTY) && source->lfn != range->last_lfn + 1))) ||
        ((range->flags & REDO_MB_FILE_READY) && !append_at_tail &&
        (source->block_id < range->valid_begin || source->block_id > range->committed_end ||
        source->lfn > range->last_lfn))) {
        OG_LOG_RUN_ERR("[Log Receiver] existing-file select rejected stream=%u target=%u source=%u-%u/%u/%llu "
                       "range=%u-%u flags=%u valid=%u..%u last_lfn=%llu committed=%u head=%llu append=%u "
                       "rebuild=%u reason=range-does-not-cover-source",
                       receiver->src_node_id, target, source->rst_id, source->asn, source->block_id,
                       (unsigned long long)source->lfn, range->rst_id, range->asn, range->flags,
                       range->valid_begin, range->committed_end, (unsigned long long)range->last_lfn,
                       range->committed_end, (unsigned long long)file->head.write_pos,
                       (uint32)append_at_tail, (uint32)rebuild);
        free(snapshot);
        cm_unlatch(&receiver->publish_latch, NULL);
        return OG_ERROR;
    }
    if (!(range->flags & REDO_MB_FILE_READY)) {
        range->flags = REDO_MB_FILE_READY | REDO_MB_FILE_EMPTY;
        range->valid_begin = source->block_id;
        range->committed_end = source->block_id;
        range->last_lfn = 0;
    }
    if (next != NULL) {
        /* Publish only the verified suffix of an already durable range. */
        if (snapshot->reuse.prepared || !lrcv_point_follows(next, &snapshot->continuous_end, file->ctrl->block_size) ||
            !lrcv_file_range_covers(range, next, source) || lrcv_point_after(source, &snapshot->receive_end)) {
            free(snapshot);
            cm_unlatch(&receiver->publish_latch, NULL);
            return OG_ERROR;
        }
        snapshot->continuous_end = *source;
        snapshot->flags |= REDO_MB_CONTINUOUS;
        if (!lrcv_point_after(&snapshot->receive_end, source)) {
            snapshot->flags &= ~REDO_MB_REBUILD;
        }
    }
    if (rebuild) {
        log_point_t restart_point;
        lrcv_point_before(source, &restart_point);
        bool32 lower = lrcv_point_after(&snapshot->continuous_end, &restart_point);
        if (lower && snapshot->owner_epoch == UINT64_MAX) {
            free(snapshot);
            cm_unlatch(&receiver->publish_latch, NULL);
            return OG_ERROR;
        }
        if (lower || (snapshot->flags & REDO_MB_REBUILD)) {
            if (lower) {
                snapshot->owner_epoch++;
            }
            snapshot->flags |= REDO_MB_CONTINUOUS | REDO_MB_REBUILD;
            snapshot->flags &= ~REDO_MB_CERTIFICATE;
            snapshot->frontier_lsn = 0;
            snapshot->continuous_end = restart_point;
            if (lrcv_point_after(&restart_point, &snapshot->receive_end)) {
                snapshot->receive_end = restart_point;
            }
        }
    }
    if (append_at_tail && source->lfn != snapshot->continuous_end.lfn + 1) {
        OG_LOG_RUN_ERR("[Log Receiver] existing-file select rejected noncontiguous append stream=%u target=%u "
                       "source_lfn=%llu continuous_lfn=%llu rebuild=%u",
                       receiver->src_node_id, target, (unsigned long long)source->lfn,
                       (unsigned long long)snapshot->continuous_end.lfn, (uint32)rebuild);
        free(snapshot);
        cm_unlatch(&receiver->publish_latch, NULL);
        return OG_ERROR;
    }
    if (snapshot->active_file == target) {
        snapshot->active_file = previous;
    }
    snapshot->current_file = target;
    /* The cached head can have been projected from an older on-disk head.
     * Publish a checksum for exactly the committed range, never an unsaved
     * append or a checksum from before that projection. */
    if (file->head.block_size != file->ctrl->block_size ||
        file->head.write_pos != (uint64)range->committed_end * file->ctrl->block_size) {
        free(snapshot);
        cm_unlatch(&receiver->publish_latch, NULL);
        return OG_ERROR;
    }
    log_file_head_t head = file->head;
    log_calc_head_checksum(receiver->session, &head);
    errno_t ret = memcpy_sp(snapshot->current_head, sizeof(snapshot->current_head),
                            &head, sizeof(head));
    knl_securec_check(ret);
    int validate = redo_mb_validate(snapshot);
    status_t status = OG_ERROR;
    if (validate == REDO_MB_OK) {
        status = rebuild ? lrcv_file_save_rewind(receiver, snapshot) : lrcv_file_save(receiver, snapshot);
    }
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] existing-file select transaction failed stream=%u target=%u "
                       "source=%u-%u/%u/%llu validate=%d status=%d seq=%llu epoch=%llu",
                       receiver->src_node_id, target, source->rst_id, source->asn, source->block_id,
                       (unsigned long long)source->lfn, validate, (int32)status,
                       (unsigned long long)snapshot->sequence, (unsigned long long)snapshot->owner_epoch);
    }
    if (status == OG_SUCCESS) {
        if (previous != target) {
            receiver->private_file_set->items[previous].ctrl->status = LOG_FILE_ACTIVE;
        }
        receiver->stream_curr_file = target;
        receiver->stream_active_file = snapshot->active_file;
        file->ctrl->status = LOG_FILE_CURRENT;
        file->ctrl->archived = OG_FALSE;
        cm_spin_lock(&receiver->stream_lock, NULL);
        *receiver->mailbox = *snapshot;
        receiver->published_revision = receiver->publish_revision;
        receiver->unpublished_bytes = 0;
        cm_spin_unlock(&receiver->stream_lock);
        receiver->durable_point = snapshot->receive_end;
        if (next != NULL || (snapshot->flags & REDO_MB_REBUILD)) {
            receiver->continuous_point = snapshot->continuous_end;
            receiver->flush_point = snapshot->continuous_end;
        }
        /* Rebase the connection cursor independently of durable REBUILD state.
         * Rebuild callers pass the next batch start; other callers pass an end cursor. */
        if (rebuild) {
            lrcv_point_before(source, &receiver->stream_curr_point);
        } else {
            receiver->stream_curr_point = *source;
        }
    }
    free(snapshot);
    cm_unlatch(&receiver->publish_latch, NULL);
    if (status == OG_SUCCESS && next != NULL) {
        OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[Log Receiver] advanced continuous redo over retained range stream=%u target=%u asn=%u lfn=%llu..%llu",
            receiver->src_node_id, target, source->asn, (unsigned long long)next->lfn,
            (unsigned long long)source->lfn);
    } else if (status == OG_SUCCESS) {
        OG_LOG_RUN_INF("[Log Receiver] selected existing file stream=%u target=%u asn=%u rebuild=%u "
                       "continuous=%llu receive_end=%llu",
                       receiver->src_node_id, target, source->asn, (uint32)rebuild,
                       (unsigned long long)receiver->continuous_point.lfn,
                       (unsigned long long)receiver->durable_point.lfn);
    }
    return status;
}

static status_t lrcv_file_select_existing(lrcv_context_t *receiver, uint32 target, const log_point_t *source,
    bool32 rebuild)
{
    return lrcv_file_select_existing_internal(receiver, target, source, rebuild, NULL);
}

static status_t lrcv_file_flush_acks(lrcv_context_t *receiver)
{
    if (receiver->pend_cnt == 0) {
        return OG_SUCCESS;
    }
    if (lrcv_async_drain(receiver) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] flush pending ACKs failed: async drain stream=%u file=%u pend=%u "
                       "writer_run=%u write_pos=%llu submit=%u",
                       receiver->src_node_id, receiver->stream_curr_file, receiver->pend_cnt,
                       (uint32)receiver->writer_run, (unsigned long long)receiver->wsub_write_pos,
                       (uint32)receiver->wblock_submit);
        return OG_ERROR;
    }
    log_point_t durable = receiver->pend_point[receiver->pend_cnt - 1];
    if (lrcv_file_needs_durable_note(receiver, &durable)) {
        if (lrcv_file_note_durable(receiver, &durable, OG_TRUE) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] flush pending ACKs failed: note durable stream=%u file=%u pend=%u "
                           "durable=%u-%u/%u/%llu",
                           receiver->src_node_id, receiver->stream_curr_file, receiver->pend_cnt,
                           durable.rst_id, durable.asn, durable.block_id, (unsigned long long)durable.lfn);
            return OG_ERROR;
        }
    } else {
        /* The batch was already covered by the archive (or belongs to a
         * previous file).  Its ACK still reports the current stream flush
         * point, but the old point must not be noted in the current file. */
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[Log Receiver] skip durable note for covered old-file batch stream=%u file=%u "
            "point=%u-%u/%u/%llu durable=%u-%u/%u/%llu",
            receiver->src_node_id, receiver->stream_curr_file,
            durable.rst_id, durable.asn, durable.block_id, (unsigned long long)durable.lfn,
            receiver->durable_point.rst_id, receiver->durable_point.asn,
            receiver->durable_point.block_id, (unsigned long long)receiver->durable_point.lfn);
    }
    if (receiver->session->kernel->db.status < DB_STATUS_OPEN) {
        cm_latch_x(&receiver->publish_latch, receiver->session->id, NULL);
        status_t publish_status = lrcv_file_publish_locked(receiver);
        cm_unlatch(&receiver->publish_latch, NULL);
        if (publish_status != OG_SUCCESS) {
            /*
             * Publication is retried by the publisher thread.  The batch is
             * already durable, so keep the ACK path alive instead of turning
             * a transient ctrl-write failure into another receiver reconnect.
             */
            OG_LOG_RUN_ERR("[Log Receiver] recovery publish pending stream=%u file=%u "
                           "durable=%u-%u/%u/%llu",
                           receiver->src_node_id, receiver->stream_curr_file, durable.rst_id, durable.asn,
                           durable.block_id, (unsigned long long)durable.lfn);
        }
    }
    if (lrcv_point_after(&receiver->continuous_point, &receiver->flush_point)) {
        receiver->flush_point = receiver->continuous_point;
        receiver->flush_scn = receiver->pend_scn[receiver->pend_cnt - 1];
    }
    for (uint32 pending = 0; pending < receiver->pend_cnt; pending++) {
        if (lrcv_send_batch_ack(receiver) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] flush pending ACKs failed: send ACK stream=%u file=%u "
                           "index=%u flush=%u-%u/%u/%llu",
                           receiver->src_node_id, receiver->stream_curr_file, pending,
                           receiver->flush_point.rst_id, receiver->flush_point.asn,
                           receiver->flush_point.block_id, (unsigned long long)receiver->flush_point.lfn);
            return OG_ERROR;
        }
    }
    receiver->pend_cnt = 0;
    return OG_SUCCESS;
}

status_t lrcv_file_quiesce(lrcv_context_t *receiver, bool32 seal)
{
    lrcv_file_stop_publisher(receiver);
    if (receiver->taken_over) {
        return OG_ERROR;
    }
    if (receiver->private_file_set == NULL || receiver->mailbox == NULL) {
        return OG_SUCCESS;
    }
    if (receiver->file_drained) {
        return OG_SUCCESS;
    }
    if (receiver->rotation_pending) {
        return OG_ERROR;
    }
    if (seal) {
        receiver->file_quiesced = OG_TRUE;
    }
    OG_RETURN_IFERR(lrcv_async_drain(receiver));
    if (receiver->pend_cnt > 0) {
        log_point_t durable = receiver->pend_point[receiver->pend_cnt - 1];
        if (lrcv_file_needs_durable_note(receiver, &durable)) {
            OG_RETURN_IFERR(lrcv_file_note_durable(receiver, &durable, OG_TRUE));
        }
        receiver->pend_cnt = 0;
    } else {
        log_file_t *file = &receiver->private_file_set->items[receiver->stream_curr_file];
        const redo_mb_file_t *range = &receiver->mailbox->files[receiver->stream_curr_file];
        uint64 cursor_offset = (uint64)receiver->stream_curr_point.block_id * file->ctrl->block_size;
        if (LOG_POINT_FILE_EQUAL(receiver->stream_curr_point, file->head) &&
            cursor_offset == file->head.write_pos && receiver->stream_curr_point.lfn > range->last_lfn) {
            OG_RETURN_IFERR(lrcv_file_note_durable(receiver, &receiver->stream_curr_point, OG_TRUE));
        }
    }
    if (lrcv_point_after(&receiver->continuous_point, &receiver->flush_point)) {
        receiver->flush_point = receiver->continuous_point;
    }
    cm_latch_x(&receiver->publish_latch, receiver->session->id, NULL);
    status_t status = OG_SUCCESS;
    if (seal) {
        status = lrcv_file_write_head(receiver,
            &receiver->private_file_set->items[receiver->stream_curr_file]);
    }
    if (status == OG_SUCCESS && (seal || receiver->publish_revision != receiver->published_revision)) {
        status = lrcv_file_publish_locked(receiver);
    }
    cm_unlatch(&receiver->publish_latch, NULL);
    if (status == OG_SUCCESS && seal) {
        receiver->file_drained = OG_TRUE;
        redo_source_set_drained(receiver->session, receiver->src_node_id, receiver->storage_generation, OG_TRUE);
    }
    return status;
}

static status_t lrcv_file_batch_reject(lrcv_context_t *receiver, const char *reason, uint32 size)
{
    rep_batch_req_t *request = (rep_batch_req_t *)receiver->extend_buf.read_buf.aligned_buf;
    log_batch_t *batch = (log_batch_t *)receiver->recv_buf.read_buf.aligned_buf;
    log_file_t *target = NULL;
    log_file_ctrl_t *ctrl = NULL;

    if (receiver->private_file_set != NULL && request->log_file_id < receiver->stream_logfile_hwm &&
        request->log_file_id < OG_MAX_LOG_FILES) {
        target = &receiver->private_file_set->items[request->log_file_id];
        ctrl = target->ctrl;
    }
    OG_LOG_RUN_ERR("[Log Receiver] batch reject stream=%u reason=%s header=%u payload=%u "
                   "peer=%u/%u local=%u/%u file=%u hwm=%u req=%u-%u/%u/%llu curr=%u-%u/%u/%llu "
                   "batch=%u-%u/%u/%llu batch_size=%u batch_space=%u "
                   "target=%s target_status=%u target_flg=%u target_head=%u-%u/%llu target_block=%u target_size=%lld "
                   "flush=%u-%u/%u/%llu durable=%u-%u/%u/%llu "
                   "files_ready=%u terminal=%u quiesced=%u",
                   receiver->src_node_id, reason, receiver->header.size, size,
                   request->src_node_id, request->src_dbid, receiver->src_node_id, receiver->src_dbid,
                   request->log_file_id, receiver->stream_logfile_hwm,
                   request->log_point.rst_id, request->log_point.asn, request->log_point.block_id,
                   (unsigned long long)request->log_point.lfn,
                   request->curr_point.rst_id, request->curr_point.asn, request->curr_point.block_id,
                   (unsigned long long)request->curr_point.lfn,
                   batch->head.point.rst_id, batch->head.point.asn, batch->head.point.block_id,
                   (unsigned long long)batch->head.point.lfn, batch->size, batch->space_size,
                   ctrl == NULL ? "<invalid>" : ctrl->name, ctrl == NULL ? 0 : (uint32)ctrl->status,
                   ctrl == NULL ? 0 : ctrl->flg, target == NULL ? 0 : target->head.rst_id,
                   target == NULL ? 0 : target->head.asn,
                   target == NULL ? 0ULL : (unsigned long long)target->head.write_pos,
                   ctrl == NULL ? 0 : ctrl->block_size, ctrl == NULL ? 0LL : (long long)ctrl->size,
                   receiver->flush_point.rst_id, receiver->flush_point.asn, receiver->flush_point.block_id,
                   (unsigned long long)receiver->flush_point.lfn,
                   receiver->durable_point.rst_id, receiver->durable_point.asn,
                   receiver->durable_point.block_id, (unsigned long long)receiver->durable_point.lfn,
                   (uint32)__atomic_load_n(
                       &receiver->session->kernel->redo_source_ctx.files_ready, __ATOMIC_ACQUIRE),
                   (uint32)receiver->terminal, (uint32)receiver->file_quiesced);
    return OG_ERROR;
}

static uint32 lrcv_first_byte_diff(const char *received, const char *existing, uint32 size)
{
    if (memcmp(received, existing, size) == 0) {
        return size;
    }
    for (uint32 offset = 0; offset < size; offset++) {
        if (received[offset] != existing[offset]) {
            return offset;
        }
    }
    return size;
}

static uint32 lrcv_rewind_first_diff(const log_batch_t *received, const char *existing,
    uint32 size, bool32 ignore_padding)
{
    const char *data = (const char *)received;
    if (!ignore_padding) {
        return lrcv_first_byte_diff(data, existing, size);
    }

    /* The received batches have been validated. Compare through each tail
     * and skip the alignment padding, which may be absent on the final batch. */
    for (uint32 offset = 0; offset < size;) {
        const log_batch_t *batch = (const log_batch_t *)(data + offset);
        uint32 diff = lrcv_first_byte_diff(data + offset, existing + offset, batch->size);
        if (diff != batch->size) {
            return offset + diff;
        }
        if (batch->space_size >= size - offset) {
            break;
        }
        offset += batch->space_size;
    }
    return size;
}

static const log_point_t *lrcv_retained_next_batch(const log_batch_t *batch, uint32 size,
    const log_point_t *continuous, uint32 block_size)
{
    /* Called only on a validated, matching, published span. Its verified
     * suffix may start inside the message, after an already covered prefix. */
    for (;;) {
        if (batch->head.point.lfn > continuous->lfn) {
            return lrcv_point_follows(&batch->head.point, continuous, block_size) ? &batch->head.point : NULL;
        }
        if (batch->space_size >= size) {
            return NULL;
        }
        size -= batch->space_size;
        batch = (const log_batch_t *)((const char *)batch + batch->space_size);
    }
}

static void lrcv_log_rewind_mismatch(lrcv_context_t *receiver, const log_file_t *target,
    const log_batch_t *received, const char *existing, uint32 size, uint32 aligned_size,
    uint32 first_diff, uint64 start_offset, const log_point_t *end)
{
    const log_batch_t *batch = received;
    uint32 consumed = 0;
    uint64 mismatch_lfn = 0;
    uint32 mismatch_size = 0;
    uint32 mismatch_space = 0;

    while (consumed < size) {
        if (first_diff - consumed < batch->space_size) {
            mismatch_lfn = (uint64)batch->head.point.lfn;
            mismatch_size = batch->size;
            mismatch_space = batch->space_size;
            break;
        }
        consumed += batch->space_size;
        batch = (log_batch_t *)((const char *)batch + batch->space_size);
    }
    uint32 received_byte = first_diff < size ? (uint8)((const char *)received)[first_diff] : 0;
    uint32 existing_byte = first_diff < size ? (uint8)existing[first_diff] : 0;

    OG_LOG_RUN_ERR("[Log Receiver][REWIND TRACE] stream=%u file=%s target_head=%u-%u/%llu "
                   "start_block=%llu start_lfn=%llu end_asn=%u end_block=%u end_lfn=%llu "
                   "message_size=%u aligned=%u first_diff=%u received_byte=%u existing_byte=%u "
                   "mismatch_lfn=%llu batch_size=%u batch_space=%u",
                   receiver->src_node_id, target->ctrl->name, target->head.rst_id, target->head.asn,
                   (unsigned long long)target->head.write_pos,
                   (unsigned long long)(start_offset / target->ctrl->block_size),
                   (unsigned long long)received->head.point.lfn, end->asn, end->block_id,
                   (unsigned long long)end->lfn, size, aligned_size, first_diff, received_byte,
                   existing_byte, (unsigned long long)mismatch_lfn, mismatch_size, mismatch_space);
}

static status_t lrcv_file_batch(lrcv_context_t *receiver)
{
    rep_batch_req_t *request = (rep_batch_req_t *)receiver->extend_buf.read_buf.aligned_buf;
    log_batch_t *batch = (log_batch_t *)receiver->recv_buf.read_buf.aligned_buf;
    if (receiver->header.size <= sizeof(rep_msg_header_t) + sizeof(rep_batch_req_t) ||
        request->src_node_id != receiver->src_node_id || request->src_dbid != receiver->src_dbid) {
        return lrcv_file_batch_reject(receiver, "invalid-header-or-stream-identity", 0);
    }
    uint32 size = receiver->header.size - sizeof(rep_msg_header_t) - sizeof(rep_batch_req_t);
    if (g_lrcv_skip_disk_flush != 0 || size < sizeof(log_batch_t) || receiver->terminal || receiver->file_quiesced ||
        !__atomic_load_n(&receiver->session->kernel->redo_source_ctx.files_ready, __ATOMIC_ACQUIRE)) {
        return lrcv_file_batch_reject(receiver, "stream-not-writable", size);
    }
    log_point_t archived_end;
    if (lrcv_archived_batch_is_covered(receiver, request, batch, size, &archived_end)) {
        OG_LOG_RUN_WAR("[Log Receiver] skip archived retransmission stream=%u file=%u asn=%u "
                       "block=%u..%u lfn=%llu..%llu",
                       receiver->src_node_id, request->log_file_id, batch->head.point.asn,
                       batch->head.point.block_id, archived_end.block_id,
                       (unsigned long long)batch->head.point.lfn, (unsigned long long)archived_end.lfn);
        receiver->status = LRCV_READY;
        return OG_SUCCESS;
    }
    if (request->log_file_id >= receiver->stream_logfile_hwm) {
        return lrcv_file_batch_reject(receiver, "invalid-header-or-stream-identity", size);
    }
    log_file_t *target = &receiver->private_file_set->items[request->log_file_id];
    if (LOG_IS_DROPPED(target->ctrl->flg) || target->ctrl->block_size == 0) {
        return lrcv_file_batch_reject(receiver, "invalid-target-file", size);
    }
    uint32 block_size = target->ctrl->block_size;
    uint64 start_offset = (uint64)batch->head.point.block_id * block_size;
    if (size > receiver->recv_buf.read_buf.buf_size ||
        start_offset < CM_CALC_ALIGN(sizeof(log_file_head_t), block_size) ||
        start_offset + CM_CALC_ALIGN((uint64)size, block_size) > (uint64)target->ctrl->size) {
        return lrcv_file_batch_reject(receiver, "batch-out-of-file-range", size);
    }
    log_point_t end;
    if (lrcv_verify_checksum_batch(receiver->session, batch, size, block_size, &end, OG_TRUE) != OG_SUCCESS) {
        return lrcv_file_batch_reject(receiver, "checksum-or-layout-invalid", size);
    }
    if (!LOG_POINT_FILE_EQUAL(request->log_point, batch->head.point) ||
        request->log_point.block_id != batch->head.point.block_id) {
        return lrcv_file_batch_reject(receiver, "request-batch-point-mismatch", size);
    }
    uint32 aligned_size = CM_CALC_ALIGN(size, block_size);
    if (aligned_size > receiver->recv_buf.read_buf.buf_size) {
        return lrcv_file_batch_reject(receiver, "aligned-batch-exceeds-buffer", size);
    }
    if (aligned_size > size) {
        errno_t ret = memset_sp((char *)batch + size, receiver->recv_buf.read_buf.buf_size - size, 0,
            aligned_size - size);
        knl_securec_check(ret);
    }
    /*
     * The sender rewinds to the replay point and can read a batch window that
     * starts in replayed history but extends beyond the durable receive
     * watermark.  Decide from the batch start, not its end: a batch spanning
     * the watermark must still rebuild/select the slot at its source start.
     */
    bool32 retained_prefix = LOG_POINT_FILE_EQUAL(batch->head.point, target->head) &&
        start_offset < target->head.write_pos &&
        lrcv_file_start_is_published(receiver, request->log_file_id, &batch->head.point);
    /* BUILD and earlier connections can retain bytes ahead of the current
     * contiguous cursor. Such a retransmission is not an EOF append, even
     * when its first LFN is greater than flush_point. */
    if (retained_prefix) {
        /* The preceding file can still have pending ACKs. Publish those
         * writes before deciding whether the retained batch skips an LFN. */
        if (lrcv_file_flush_acks(receiver) != OG_SUCCESS || lrcv_async_drain(receiver) != OG_SUCCESS) {
            return lrcv_file_batch_reject(receiver, "retained-prefix-drain-failed", size);
        }
        if (!lrcv_rebuild_start_contiguous(&batch->head.point, &receiver->continuous_point)) {
            return lrcv_file_batch_reject(receiver, "retained-prefix-lfn-gap", size);
        }
    }
    bool32 rewind = (batch->head.point.lfn <= receiver->flush_point.lfn) || retained_prefix;
    bool32 cursor_rebased = OG_FALSE;
    if (rewind) {
        bool32 recovery_lrp = redo_source_uses_recovery_lrp(receiver->session);
        OG_LOG_RUN_WAR(
            "[Log Receiver] rewind batch stream=%u range=%u-%u/%u/%llu..%llu target=%s "
            "target_head=%u-%u/%llu flush=%u-%u/%llu",
            receiver->src_node_id, batch->head.point.rst_id, batch->head.point.asn,
            batch->head.point.block_id, (uint64)batch->head.point.lfn, (uint64)end.lfn,
            target->ctrl->name, target->head.rst_id, target->head.asn,
            (uint64)target->head.write_pos, receiver->flush_point.rst_id, receiver->flush_point.asn,
            (uint64)receiver->flush_point.lfn);
        uint64 end_offset = (uint64)end.block_id * block_size;
        bool32 target_file = LOG_POINT_FILE_EQUAL(batch->head.point, target->head);
        bool32 append_at_cursor = target_file && start_offset == target->head.write_pos &&
            end_offset > start_offset;
        bool32 overlaps_target = LOG_POINT_FILE_EQUAL(batch->head.point, target->head) &&
            target->head.write_pos > start_offset && target->head.write_pos < end_offset;
        if (append_at_cursor) {
            if (lrcv_file_select_existing(receiver, request->log_file_id, &batch->head.point, OG_TRUE) != OG_SUCCESS) {
                return lrcv_file_batch_reject(receiver, "rewind-append-file-select-failed", size);
            }
            OG_LOG_RUN_INF("[Log Receiver] rewind append accepted stream=%u file=%u start=%u/%u/%llu "
                           "target_head=%llu",
                           receiver->src_node_id, request->log_file_id, batch->head.point.asn,
                           batch->head.point.block_id, (unsigned long long)batch->head.point.lfn,
                           (unsigned long long)target->head.write_pos);
            rewind = OG_FALSE;
            cursor_rebased = OG_TRUE;
        } else if (overlaps_target) {
            if (lrcv_file_flush_acks(receiver) != OG_SUCCESS || lrcv_async_drain(receiver) != OG_SUCCESS) {
                return lrcv_file_batch_reject(receiver, "rewind-overlap-drain-failed", size);
            }
            uint32 overlap = (uint32)(target->head.write_pos - start_offset);
            uint32 consumed = 0;
            log_batch_t *suffix = batch;
            log_point_t overlap_end = batch->head.point;

            while (consumed < size && consumed < overlap) {
                if (suffix->space_size == 0 || consumed + suffix->space_size > size) {
                    break;
                }
                overlap_end = suffix->head.point;
                overlap_end.block_id += suffix->space_size / block_size;
                overlap_end.lsn = suffix->lsn;
                consumed += suffix->space_size;
                suffix = (log_batch_t *)((char *)batch + consumed);
            }
            if (consumed != overlap) {
                return lrcv_file_batch_reject(receiver, "rewind-overlap-not-batch-boundary", size);
            }
            aligned_buf_t existing;
            if (cm_aligned_malloc(overlap, "redo rewind overlap", &existing) != OG_SUCCESS) {
                return lrcv_file_batch_reject(receiver, "rewind-overlap-alloc-failed", size);
            }
            status_t status = cm_read_device(target->ctrl->type,
                receiver->stream_handle[request->log_file_id], (int64)start_offset,
                existing.aligned_buf, overlap);
            if (status == OG_SUCCESS &&
                lrcv_rewind_first_diff(batch, existing.aligned_buf, overlap, recovery_lrp) != overlap) {
                status = OG_ERROR;
            }
            cm_aligned_free(&existing);
            bool32 overlap_published = status == OG_SUCCESS &&
                lrcv_file_range_is_published(receiver, request->log_file_id, &batch->head.point, &overlap_end);
            if (overlap_published && recovery_lrp && lrcv_point_after(&overlap_end, &receiver->continuous_point)) {
                const log_point_t *next = lrcv_retained_next_batch(batch, overlap, &receiver->continuous_point, block_size);
                if (next != NULL && lrcv_file_select_existing_internal(receiver, request->log_file_id, &overlap_end,
                    OG_FALSE, next) != OG_SUCCESS) {
                    return lrcv_file_batch_reject(receiver, "rewind-overlap-publish-failed", size);
                }
            }
            if (!overlap_published ||
                lrcv_point_after(&overlap_end, &receiver->continuous_point)) {
                if (request->log_file_id == receiver->stream_curr_file) {
                    status = lrcv_file_reset_current_rewind(receiver, &batch->head.point);
                } else {
                    status = lrcv_file_rotate_rewind(receiver, request->log_file_id, &batch->head.point);
                }
                if (status != OG_SUCCESS) {
                    return lrcv_file_batch_reject(receiver, "rewind-overlap-rebuild-failed", size);
                }
                OG_LOG_RUN_WAR("[Log Receiver] rewind overlap rebuilt stream=%u file=%u "
                               "start=%u/%u target_head=%llu",
                               receiver->src_node_id, request->log_file_id,
                               batch->head.point.asn, batch->head.point.block_id,
                               (unsigned long long)target->head.write_pos);
                rewind = OG_FALSE;
                cursor_rebased = OG_TRUE;
            } else {
                uint32 suffix_size = size - overlap;
                if (suffix_size == 0) {
                    bool32 rebuild_missing_prefix = lrcv_point_after(&end, &receiver->continuous_point);
                    if (rebuild_missing_prefix) {
                        status = request->log_file_id == receiver->stream_curr_file ?
                            lrcv_file_reset_current_rewind(receiver, &batch->head.point) :
                            lrcv_file_rotate_rewind(receiver, request->log_file_id, &batch->head.point);
                        if (status != OG_SUCCESS) {
                            return lrcv_file_batch_reject(receiver, "rewind-overlap-rebuild-failed", size);
                        }
                        OG_LOG_RUN_WAR("[Log Receiver] replay matching batch during rebuild from source stream=%u "
                                       "file=%u start_lfn=%llu end_lfn=%llu continuous_lfn=%llu",
                                       receiver->src_node_id, request->log_file_id,
                                       (unsigned long long)batch->head.point.lfn,
                                       (unsigned long long)end.lfn,
                                       (unsigned long long)receiver->continuous_point.lfn);
                        rewind = OG_FALSE;
                        cursor_rebased = OG_TRUE;
                    } else {
                        if (request->log_file_id != receiver->stream_curr_file) {
                            status = lrcv_file_select_existing(receiver, request->log_file_id, &end, OG_FALSE);
                        }
                        if (status != OG_SUCCESS) {
                            return lrcv_file_batch_reject(receiver, "rewind-overlap-file-select-failed", size);
                        }
                        receiver->stream_curr_point = end;
                        receiver->status = LRCV_READY;
                        request->log_point = end;
                        return OG_SUCCESS;
                    }
                }
                if (suffix_size > 0) {
                    status = lrcv_file_select_existing(receiver, request->log_file_id,
                        &suffix->head.point, OG_TRUE);
                    if (status != OG_SUCCESS) {
                        return lrcv_file_batch_reject(receiver, "rewind-overlap-file-select-failed", size);
                    }
                    OG_LOG_RUN_INF("[Log Receiver] rewind overlap accepted stream=%u file=%u "
                                   "overlap=%u append=%u target_head=%llu range_end=%llu",
                                   receiver->src_node_id, request->log_file_id, overlap, size - overlap,
                                   (unsigned long long)target->head.write_pos,
                                   (unsigned long long)end_offset);
                    batch = suffix;
                    size = suffix_size;
                    aligned_size = CM_CALC_ALIGN(size, block_size);
                    rewind = OG_FALSE;
                    cursor_rebased = OG_TRUE;
                }
            }
        } else if (!LOG_POINT_FILE_EQUAL(end, target->head) ||
            (uint64)end.block_id * block_size > target->head.write_pos) {
            OG_LOG_RUN_WAR(
                "[Log Receiver] rewind rebuild stream=%u batch_end=%u-%u/%u/%llu target=%s "
                "target_head=%u-%u/%llu",
                receiver->src_node_id, end.rst_id, end.asn, end.block_id, (uint64)end.lfn,
                target->ctrl->name, target->head.rst_id, target->head.asn,
                (uint64)target->head.write_pos);
            /*
             * Sender rewind starts at peer replay point after this stream's
             * local online window was recycled.  Rebuild the file slot even
             * though its LFN is below the durable receive watermark; all
             * future data in [replay, current] is re-sent in sequence.
             */
            if (lrcv_file_rotate_rewind(receiver, request->log_file_id, &batch->head.point) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[Log Receiver] failed to rebuild rewind file stream=%u target=%u asn=%u",
                               receiver->src_node_id, request->log_file_id, batch->head.point.asn);
                (void)lrcv_file_batch_reject(receiver, "rewind-file-rebuild-deferred", size);
                lrcv_set_switch_wait(receiver, request);
                return OG_SUCCESS;
            }
            OG_LOG_RUN_INF("[Log Receiver] rewind file rebuilt stream=%u target=%u asn=%u",
                           receiver->src_node_id, request->log_file_id, batch->head.point.asn);
            rewind = OG_FALSE;
            cursor_rebased = OG_TRUE;
        } else {
            aligned_buf_t previous;
            if (cm_aligned_malloc(aligned_size, "redo retransmission", &previous) != OG_SUCCESS) {
                return lrcv_file_batch_reject(receiver, "rewind-compare-alloc-failed", size);
            }
            status_t status = cm_read_device(target->ctrl->type, receiver->stream_handle[request->log_file_id],
                (int64)batch->head.point.block_id * block_size, previous.aligned_buf, aligned_size);
            if (status == OG_SUCCESS) {
                uint32 first_diff = lrcv_rewind_first_diff(batch, previous.aligned_buf, size, recovery_lrp);
                if (first_diff != size) {
                    lrcv_log_rewind_mismatch(receiver, target, batch, previous.aligned_buf, size, aligned_size,
                                             first_diff, (uint64)batch->head.point.block_id * block_size, &end);
                    status = OG_ERROR;
                }
            }
            cm_aligned_free(&previous);
            if (status != OG_SUCCESS ||
                !lrcv_file_range_is_published(receiver, request->log_file_id, &batch->head.point, &end)) {
                /*
                 * A rewound sender is authoritative for [replay, current].
                 * If the local slot contains a different incarnation of this
                 * prefix, rebuild from the rewind start instead of reconnecting
                 * forever: every following batch remains ordered and will be
                 * appended from the new cursor.
                 */
                if (request->log_file_id == receiver->stream_curr_file) {
                    status = lrcv_file_reset_current_rewind(receiver, &batch->head.point);
                } else {
                    status = lrcv_file_rotate_rewind(receiver, request->log_file_id, &batch->head.point);
                }
                if (status != OG_SUCCESS) {
                    (void)lrcv_file_batch_reject(receiver, "rewind-existing-content-rebuild-failed", size);
                    return status;
                }
                OG_LOG_RUN_WAR("[Log Receiver] rewind existing content rebuilt stream=%u file=%u "
                               "start=%u-%u/%u/%llu target_head=%llu",
                               receiver->src_node_id, request->log_file_id, batch->head.point.rst_id,
                               batch->head.point.asn, batch->head.point.block_id,
                               (unsigned long long)batch->head.point.lfn,
                               (unsigned long long)target->head.write_pos);
                rewind = OG_FALSE;
                cursor_rebased = OG_TRUE;
            } else {
                if (recovery_lrp && lrcv_point_after(&end, &receiver->continuous_point)) {
                    const log_point_t *next = lrcv_retained_next_batch(batch, size, &receiver->continuous_point,
                        block_size);
                    if (next != NULL && lrcv_file_select_existing_internal(receiver, request->log_file_id, &end,
                        OG_FALSE, next) != OG_SUCCESS) {
                        return lrcv_file_batch_reject(receiver, "rewind-existing-range-publish-failed", size);
                    }
                }
                bool32 rebuild_missing_prefix = lrcv_point_after(&end, &receiver->continuous_point);
                if (rebuild_missing_prefix) {
                    status = request->log_file_id == receiver->stream_curr_file ?
                        lrcv_file_reset_current_rewind(receiver, &batch->head.point) :
                        lrcv_file_rotate_rewind(receiver, request->log_file_id, &batch->head.point);
                    if (status != OG_SUCCESS) {
                        (void)lrcv_file_batch_reject(receiver, "rewind-existing-content-rebuild-failed", size);
                        return status;
                    }
                    OG_LOG_RUN_WAR("[Log Receiver] replay matching existing batch during rebuild from source "
                                   "stream=%u file=%u start_lfn=%llu end_lfn=%llu continuous_lfn=%llu",
                                   receiver->src_node_id, request->log_file_id,
                                   (unsigned long long)batch->head.point.lfn,
                                   (unsigned long long)end.lfn,
                                   (unsigned long long)receiver->continuous_point.lfn);
                    rewind = OG_FALSE;
                    cursor_rebased = OG_TRUE;
                } else {
                    if (request->log_file_id != receiver->stream_curr_file) {
                        status = lrcv_file_select_existing(receiver, request->log_file_id, &end, OG_FALSE);
                    }
                    if (status != OG_SUCCESS) {
                        (void)lrcv_file_batch_reject(receiver, "rewind-existing-file-select-failed", size);
                        return status;
                    }
                    receiver->status = LRCV_READY;
                    receiver->stream_curr_point = end;
                    request->log_point = end;
                    return status;
                }
            }
        }
    }
    if (!rewind &&
        (request->log_file_id != receiver->stream_curr_file || !LOG_POINT_FILE_EQUAL(end, target->head))) {
        log_point_t rcy_point = receiver->private_node_ctrl->rcy_point;
        uint32 target_asn = target->head.asn;
        cm_spin_lock(&receiver->stream_lock, NULL);
        bool32 rebuilding = (receiver->mailbox->flags & REDO_MB_REBUILD) != 0;
        uint32 target_flags = receiver->mailbox->files[request->log_file_id].flags;
        cm_spin_unlock(&receiver->stream_lock);

        bool32 recycle_stale_slot = request->log_file_id != receiver->stream_curr_file &&
            target_asn < batch->head.point.asn && target_asn < rcy_point.asn;
        bool32 rebuild_next_batch = rebuilding &&
            receiver->continuous_point.lfn != UINT64_MAX &&
            batch->head.point.lfn == receiver->continuous_point.lfn + 1;
        bool32 replace_rebuild_target = rebuild_next_batch &&
            request->log_file_id != receiver->stream_curr_file &&
            (target_flags & REDO_MB_FILE_READY) && !(target_flags & REDO_MB_FILE_EMPTY);
        /* Let regular reuse verify persisted RCY for a contiguous file switch
         * onto an empty or sealed slot. */
        bool32 normal_forward = !rebuilding &&
            request->log_file_id != receiver->stream_curr_file &&
            batch->head.point.asn != receiver->stream_curr_point.asn &&
            lrcv_point_follows(&batch->head.point, &receiver->stream_curr_point, block_size) &&
            ((target_flags & REDO_MB_FILE_EMPTY) ||
             (target_flags & (REDO_MB_FILE_READY | REDO_MB_FILE_SEALED)) ==
                 (REDO_MB_FILE_READY | REDO_MB_FILE_SEALED));
        bool32 use_rewind = replace_rebuild_target || (recycle_stale_slot && !normal_forward);
        status_t rotate_status;

        if (use_rewind) {
            if (replace_rebuild_target) {
                OG_LOG_RUN_WAR("[Log Receiver] rebuild contiguous forward batch replaces old target stream=%u "
                               "target=%u source_lfn=%llu continuous_lfn=%llu",
                               receiver->src_node_id, request->log_file_id,
                               (unsigned long long)batch->head.point.lfn,
                               (unsigned long long)receiver->continuous_point.lfn);
            }
            rotate_status = lrcv_file_rotate_rewind(receiver, request->log_file_id, &batch->head.point);
        } else {
            rotate_status = lrcv_file_rotate(receiver, request->log_file_id, &end);
        }
        if (rotate_status != OG_SUCCESS && rotate_status != OG_EAGAIN) {
            return rotate_status;
        }
        if (rotate_status == OG_EAGAIN) {
            (void)lrcv_file_batch_reject(receiver, "forward-file-rotate-deferred", size);
            lrcv_set_switch_wait(receiver, request);
            return OG_SUCCESS;
        }
    }
    log_point_t expected = receiver->stream_curr_point;
    uint64 expected_offset = cursor_rebased ? target->head.write_pos :
        (LOG_POINT_FILE_EQUAL(expected, batch->head.point) ?
        (uint64)expected.block_id * block_size : target->head.write_pos);
    if ((uint64)batch->head.point.block_id * block_size != expected_offset ||
        (expected.lfn != 0 && batch->head.point.lfn != expected.lfn + 1)) {
        return lrcv_file_batch_reject(receiver, "batch-cursor-mismatch", size);
    }
    if (db_dual_cluster_enabled(receiver->session) && g_lrcv_async_write != 0) {
        if (lrcv_async_append_batch(receiver, &end, batch, size, target) != OG_SUCCESS) {
            return lrcv_file_batch_reject(receiver, "async-append-failed", size);
        }
    } else {
        log_point_t write = batch->head.point;
        write.lfn = end.lfn;
        if (lrcv_flush_log(receiver, &write, batch, size, OG_TRUE) != OG_SUCCESS) {
            return lrcv_file_batch_reject(receiver, "synchronous-flush-failed", size);
        }
    }

    if (end.lfn > receiver->flush_point.lfn) {
        receiver->flush_point = end;
    }
    receiver->stream_curr_point = end;
    receiver->primary_curr_point = request->curr_point;
    receiver->flush_scn = lrcv_last_batch(batch, size)->scn;
    request->log_point = end;
    receiver->status = LRCV_READY;
    return OG_SUCCESS;
}

static status_t lrcv_single_keep_heartbeat(knl_session_t *session)
{
    return lrcv_process_heart_beat(&session->kernel->lrcv_mgr.streams[0]);
}

static status_t lrcv_process_batch(lrcv_context_t *lrcv, bool32 dual_cluster)
{
    if (dual_cluster && lrcv->private_file_set != NULL) {
        return lrcv_file_batch(lrcv);
    }
    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    dtc_node_ctrl_t *node_ctrl = lrcv_get_node_ctrl(lrcv);
    log_batch_t *batch = (log_batch_t *)(lrcv->recv_buf.read_buf.aligned_buf);
    rep_batch_req_t *req = (rep_batch_req_t *)lrcv->extend_buf.read_buf.aligned_buf;
    uint32 node_id = lrcv->stream_bound ? lrcv->src_node_id : lrcv->session->kernel->id;
    log_point_t primary_start;
    log_point_t batch_end;
    uint32 block_size;

    if (lrcv->header.size <= sizeof(rep_msg_header_t) + sizeof(rep_batch_req_t)) {
        OG_LOG_RUN_ERR("[Log Receiver] invalid batch head size %u received, which is smaller than %u",
                       lrcv->header.size, (uint32)(sizeof(rep_msg_header_t) + sizeof(rep_batch_req_t)));
        return OG_ERROR;
    }

    uint32 size = lrcv->header.size - sizeof(rep_msg_header_t) - sizeof(rep_batch_req_t);

    OG_LOG_DEBUG_INF("[Log Receiver] Received batch with size %u on log file[%u] at point [%u-%u/%u/%llu], "
                     "current log file is %u",
                     size, req->log_file_id, req->log_point.rst_id, req->log_point.asn,
                     req->log_point.block_id, (uint64)req->log_point.lfn, lrcv_get_curr_file(lrcv));

    lrcv->primary_curr_point = req->curr_point;

    /* Validate the complete message before PREPARE can reset files or a file
     * switch can mutate the stream layout.  The source file id and block size
     * are part of the replication coordinates, so a bad id is a repair error. */
    if (req->log_file_id >= lrcv_get_logfile_hwm(lrcv) ||
        file_set->items[req->log_file_id].ctrl == NULL ||
        LOG_IS_DROPPED(file_set->items[req->log_file_id].ctrl->flg)) {
        OG_LOG_RUN_ERR("[Log Receiver] invalid source logfile id %u for stream %u (hwm %u)",
                       req->log_file_id, lrcv->src_node_id, lrcv_get_logfile_hwm(lrcv));
        lrcv_needrepair(lrcv);
        return OG_ERROR;
    }
    block_size = file_set->items[req->log_file_id].ctrl->block_size;
    if (block_size == 0) {
        OG_LOG_RUN_ERR("[Log Receiver] invalid block size for source logfile %u, stream %u",
                       req->log_file_id, lrcv->src_node_id);
        lrcv_needrepair(lrcv);
        return OG_ERROR;
    }
    primary_start = req->log_point;
    if (lrcv_verify_checksum_batch(lrcv->session, batch, size, block_size, &batch_end, dual_cluster) != OG_SUCCESS) {
        lrcv_needrepair(lrcv);
        return OG_ERROR;
    }

    /* A synchronous message may contain only batch->size bytes.  Disk writes
     * still use the block-aligned span, so initialize the unsent padding. */
    uint32 aligned_size = CM_CALC_ALIGN(size, block_size);
    if (aligned_size > lrcv->recv_buf.read_buf.buf_size) {
        OG_LOG_RUN_ERR("[Log Receiver] aligned batch size %u exceeds receive buffer size %u",
                       aligned_size, (uint32)lrcv->recv_buf.read_buf.buf_size);
        lrcv_needrepair(lrcv);
        return OG_ERROR;
    }
    if (aligned_size > size) {
        errno_t err = memset_sp((char *)batch + size, lrcv->recv_buf.read_buf.buf_size - size,
                                0, aligned_size - size);
        knl_securec_check(err);
    }

    if (lrcv->status == LRCV_PREPARE) {
        log_file_t *file = &file_set->items[lrcv_get_curr_file(lrcv)];

        /*
         * 1) req log_point > file head scenario: primary switched logfile during disconnection.
         * 2) req log_point = file head scenario: standby has just been built end.
         * 3) req log_point < file head scenario: this is cascaded standby, redo switched with skip,
         *                                        and peer node has failovered.
         */
        if (LRCV_LOG_POINT_ON_POST_FILE(req->log_point, file->head) ||
            (LRCV_LOG_POINT_ON_CURR_FILE(req->log_point, file->head) && req->log_file_id != lrcv_get_curr_file(lrcv)) ||
            LRCV_LOG_POINT_ON_PRE_FILE(req->log_point, file->head)) {
            if (dual_cluster) {
                /*
                 * Before the reset below discards any file, make sure replay has
                 * consumed it.  The current file (and every ACTIVE file before
                 * it) may still hold un-applied redo; the "primary re-sends from
                 * the applied point" assumption only holds while the primary
                 * still retains that range (online or archive-readable).  Under
                 * heavy load the primary can recycle the online file right after
                 * a send-timeout disconnect, and the re-send then skips the
                 * missing range -- the standby's ring ends up with a hole and
                 * replay either panics (PCN mismatch, knl_recovery.c) or must be
                 * rebuilt.  Defer through the switch-wait path instead: the
                 * files stay intact, replay drains them, and only then is the
                 * file reset and the primary told to re-send (same contract as
                 * lrcv_switch_logfile's no-free-file wait). A file whose last
                 * LFN is unknown remains needed unless persisted RCY is already
                 * in a later file, which proves the whole file was applied.
                 */
                /*
                 * A missing watermark would also make the switch-wait this path
                 * falls into unreleasable (the release test reads the same map), and
                 * the bind scan cannot cover a file that only became current inside
                 * this receiver session.  Repair any gap before deciding.
                 */
                lrcv_seed_pending_file_last_lfn(lrcv);
                uint32 head_size = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
                bool32 can_release = OG_TRUE;
                uint64 applied_lfn = lrcv_applied_lfn_for_switch(lrcv);
                uint32 check_id = lrcv_get_active_file(lrcv);
                uint32 guard_pass = 0;
                for (;;) {
                    log_file_t *check_file = &file_set->items[check_id];
                    if ((check_file->ctrl->status == LOG_FILE_ACTIVE ||
                         check_file->ctrl->status == LOG_FILE_CURRENT) &&
                        check_file->head.write_pos > head_size) {
                        if (!lrcv_file_replay_consumed(lrcv, check_id, applied_lfn, &node_ctrl->rcy_point)) {
                            can_release = OG_FALSE;
                            break;
                        }
                    }
                    if (check_id == lrcv_get_curr_file(lrcv)) {
                        break;
                    }
                    lrcv_get_next_file(lrcv, &check_id, OG_FALSE);
                    if (++guard_pass > lrcv_get_logfile_hwm(lrcv)) {
                        can_release = OG_FALSE;
                        break;
                    }
                }
                OG_LOG_RUN_INF("[Log Receiver] prepare-reset decision: can_release %u trigger request log_point "
                               "[%u-%u/%u/%llu] file_id %u",
                               (uint32)can_release, req->log_point.rst_id, req->log_point.asn,
                               req->log_point.block_id, (uint64)req->log_point.lfn, req->log_file_id);
                if (!can_release) {
                    OG_LOG_RUN_INF("[Log Receiver] stream %u defers file reset: current/active files still hold redo "
                                   "replay needs (rcy [%u-%u/%u/%llu]); switch-wait resets after replay consumes them",
                                   lrcv->src_node_id, node_ctrl->rcy_point.rst_id, node_ctrl->rcy_point.asn,
                                   node_ctrl->rcy_point.block_id, (uint64)node_ctrl->rcy_point.lfn);
                    lrcv_set_switch_wait(lrcv, req);
                    return OG_SUCCESS;
                }
            }

            uint64 start_pos;
            uint32 file_id = lrcv_get_active_file(lrcv);
            char arch_name[OG_FILE_NAME_BUFFER_SIZE];

            /*
             * The batch is ahead of the current file: normally the primary
             * switched files while disconnected and the receiver must fetch
             * the archive of the current file to bridge the gap.  When the
             * current file is EMPTY (only the head, e.g. right after a fresh
             * build / standby restart), there is nothing to preserve: the
             * missing redo is re-sent by the primary from the applied point.
             * The same applies when the archive path is a DBStor logical path
             * ("+vg..."): the log fetcher creates its temp file with raw file
             * APIs, which cannot address DBStor objects, so the fetch could
             * never succeed and would stall the receiver's message loop
             * forever.  The bind-time flush-point reset makes the primary
             * re-send every batch after the applied point, so the invalidate
             * below loses nothing; log and skip the fetch instead of waiting
             * on an archive that cannot be created locally.
             */
            bool32 need_fetch = LRCV_LOG_POINT_ON_POST_FILE(req->log_point, file->head);
            if (dual_cluster) {
                need_fetch = need_fetch &&
                    file->head.write_pos > CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
            }
            if (dual_cluster && need_fetch) {
                arch_set_archive_log_name(lrcv->session, file->head.rst_id, file->head.asn, ARCH_DEFAULT_DEST,
                                          arch_name, OG_FILE_NAME_BUFFER_SIZE, node_id);
                need_fetch = (arch_name[0] != '+');
                if (!need_fetch) {
                    OG_LOG_RUN_WAR("[Log Receiver] skip fetching DBStor archive %s for stream %u; "
                                   "the primary re-sends from the applied point",
                                   arch_name, lrcv->src_node_id);
                }
            }
            if (need_fetch) {
                if (lrcv_fetch_archived_log(lrcv, file, OG_TRUE, arch_name, OG_FILE_NAME_BUFFER_SIZE) != OG_SUCCESS) {
                    OG_LOG_RUN_ERR("[Log Receiver] failed to fetch archive log file [%u/%u] from primary",
                                   file->head.rst_id, file->head.asn);
                    return OG_ERROR;
                }
            }

            /* The reset below invalidates heads and changes the current file.
             * A submitted async block must reach its captured target first. */
            if (dual_cluster && lrcv_async_drain(lrcv) != OG_SUCCESS) {
                return OG_ERROR;
            }
            lrcv_lock_logfile(lrcv);

            // Need to invalidate current log file
            start_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
            cm_latch_x(&file->latch, lrcv->session->id, NULL);
            file->head.asn = OG_INVALID_ASN;
            file->head.rst_id = (uint32)req->log_point.rst_id;
            file->head.block_size = file->ctrl->block_size;
            lrcv_set_free_size(lrcv, lrcv_get_free_size(lrcv) + file->head.write_pos - start_pos);
            file->head.write_pos = start_pos;
            file->head.rcy_off = 0;
            file->ctrl->status = LOG_FILE_INACTIVE;
            file->ctrl->archived = OG_FALSE;
            if (dual_cluster) {
                lrcv->stream_file_last_lfn[lrcv_get_curr_file(lrcv)] = 0;
                lrcv_flush_stream_head(lrcv, file);
            } else {
                log_flush_head(lrcv->session, file);
            }
            if (db_save_log_ctrl(lrcv->session, lrcv_get_curr_file(lrcv), node_id) != OG_SUCCESS) {
                CM_ABORT(0, "[Log Receiver] ABORT INFO: save control space file failed when switch log file");
            }
            cm_unlatch(&file->latch, NULL);

            OG_LOG_RUN_INF("[Log Receiver] Invalidate current file, active %u current %u for stream %u",
                           lrcv_get_active_file(lrcv), lrcv_get_curr_file(lrcv), lrcv->src_node_id);

            while (file_id != lrcv_get_curr_file(lrcv)) {
                file = file_set->items + file_id;
                if (file->ctrl->status == LOG_FILE_ACTIVE) {
                    start_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
                    lrcv_set_free_size(lrcv, lrcv_get_free_size(lrcv) + (uint64)file->ctrl->size - start_pos);
                    file->ctrl->status = LOG_FILE_UNUSED;
                    if (dual_cluster) {
                        file->ctrl->archived = OG_FALSE;
                        lrcv->stream_file_last_lfn[file_id] = 0;
                        if (db_save_log_ctrl(lrcv->session, file_id, node_id) != OG_SUCCESS) {
                            CM_ABORT(0, "[Log Receiver] ABORT INFO: save stream log control when resetting files");
                        }
                    }
                }
                lrcv_get_next_file(lrcv, &file_id, OG_FALSE);
            }

            if (dual_cluster) {
                lrcv->stream_active_file = (uint16)req->log_file_id;
                lrcv->stream_curr_file = (uint16)req->log_file_id;
            } else {
                lrcv->session->kernel->redo_ctx.active_file = req->log_file_id;
                lrcv->session->kernel->redo_ctx.curr_file = req->log_file_id;
            }

            file = &file_set->items[lrcv_get_curr_file(lrcv)];
            cm_latch_x(&file->latch, lrcv->session->id, NULL);
            file->head.asn = req->log_point.asn;
            file->head.rst_id = (uint32)req->log_point.rst_id;
            file->head.block_size = file->ctrl->block_size;
            file->head.write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
            file->head.rcy_off = 0;
            file->ctrl->status = LOG_FILE_CURRENT;
            file->ctrl->archived = OG_FALSE;
            if (dual_cluster) {
                lrcv->stream_file_last_lfn[lrcv->stream_curr_file] = 0;
                lrcv_flush_stream_head(lrcv, file);
            } else {
                log_flush_head(lrcv->session, file);
            }
            if (db_save_log_ctrl(lrcv->session, lrcv_get_curr_file(lrcv), node_id) != OG_SUCCESS) {
                CM_ABORT(0, "[Log Receiver] ABORT INFO: save control space file failed when switch log file");
            }
            cm_unlatch(&file->latch, NULL);
            lrcv_unlock_logfile(lrcv);

            OG_LOG_RUN_INF("[Log Receiver] Reset current file asn %u status %d, active %u current %u for stream %u",
                           file->head.asn, file->ctrl->status, lrcv_get_active_file(lrcv), lrcv_get_curr_file(lrcv),
                           lrcv->src_node_id);

            node_ctrl->log_first = lrcv_get_active_file(lrcv);
            node_ctrl->log_last = lrcv_get_curr_file(lrcv);
            status_t save_status = dual_cluster ? dtc_save_ctrl(lrcv->session, node_id) :
                db_save_core_ctrl(lrcv->session);
            if (save_status != OG_SUCCESS) {
                CM_ABORT(0, "[Log Receiver] ABORT INFO: save node control failed when switch log file");
            }
            lrcv_sync_stream_state(lrcv);
        }

        lrcv->reset_asn = req->log_point.asn;
        lrcv->status = LRCV_READY;
    }

    if (req->log_file_id != lrcv_get_curr_file(lrcv) ||
        req->log_point.asn != file_set->items[lrcv_get_curr_file(lrcv)].head.asn) {
        if (dual_cluster) {
            /*
             * [RST-DIAG] File rotation starts here.  Print the async pipeline state
             * at the switching instant: a non-empty filling block holding batches
             * of the file being rotated out is exactly the window in which redo is
             * silently lost from the old file if nothing drains the pipeline first.
             */
            OG_LOG_RUN_WAR("[RST-DIAG] rotation requested: stream %u req file %u asn %u, curr file %u; async wfill %u "
                           "(first batch file %u, lfn ..%llu), wsub_idx %u (file %u offset %llu bytes %u), pend_cnt %u",
                           lrcv->src_node_id, req->log_file_id, req->log_point.asn, lrcv_get_curr_file(lrcv),
                           lrcv->wfill, (uint32)lrcv->wfill_file_id, (uint64)lrcv->wfill_end_lfn, lrcv->wsub_idx,
                           (uint32)lrcv->wsub_file_id, (uint64)lrcv->wsub_write_pos, lrcv->wsub_bytes, lrcv->pend_cnt);
        }
        bool32 need_wait = dual_cluster ?
            lrcv_switch_need_wait(lrcv, (uint16)req->log_file_id, req->log_point.asn) :
            log_switch_need_wait(lrcv->session, (uint16)req->log_file_id, req->log_point.asn);
        if (need_wait) {
            lrcv_set_switch_wait(lrcv, req);
            OG_LOG_RUN_INF("[Log Receiver] asn %u does not locate in fileid %u on stream %u, log switch should wait",
                req->log_point.asn, req->log_file_id, lrcv->src_node_id);
            return OG_SUCCESS;
        }

        if (dual_cluster && lrcv_flush_pending_acks(lrcv) != OG_SUCCESS) {
            return OG_ERROR;
        }
        /* pend_cnt normally covers every async block, but make the layout
         * boundary unconditional: a rotate must never race a writer drain. */
        if (dual_cluster && lrcv_async_drain(lrcv) != OG_SUCCESS) {
            return OG_ERROR;
        }
        status_t switch_status;
        if (dual_cluster) {
            switch_status = lrcv_switch_logfile(lrcv, (uint16)req->log_file_id, req->log_point.asn);
        } else {
            callback_t callback;
            callback.keep_hb_entry = lrcv_single_keep_heartbeat;
            callback.keep_hb_param = lrcv->session;
            switch_status = log_switch_logfile(lrcv->session, (uint16)req->log_file_id, req->log_point.asn,
                                               &callback);
        }
        if (switch_status != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] failed to switch log file to %u with asn %u", req->log_file_id,
                           req->log_point.asn);
            return OG_ERROR;
        }
    }

    knl_panic(req->log_file_id == lrcv_get_curr_file(lrcv));

    if (file_set->items[lrcv_get_curr_file(lrcv)].ctrl->block_size != block_size) {
        OG_LOG_RUN_ERR("[Log Receiver] stream %u target file block size changed during logfile switch",
                       lrcv->src_node_id);
        lrcv_needrepair(lrcv);
        return OG_ERROR;
    }

    log_point_t write_point = primary_start;
    write_point.lfn = batch_end.lfn;
    if (dual_cluster && g_lrcv_async_write != 0 &&
        file_set->items[lrcv_get_curr_file(lrcv)].ctrl->type != DEV_TYPE_ULOG) {
        if (lrcv_async_append_batch(lrcv, &batch_end, (void *)batch, size,
                                    &file_set->items[lrcv_get_curr_file(lrcv)]) != OG_SUCCESS) {
            return OG_ERROR;
        }
    } else {
        if (lrcv_flush_log(lrcv, &write_point, (void *)batch, size, dual_cluster) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    if (!dual_cluster) {
        batch_end = write_point;
    }
    if (!dual_cluster || lrcv->flush_point.lfn == 0 || batch_end.rst_id > lrcv->flush_point.rst_id ||
        batch_end.lfn >= lrcv->flush_point.lfn) {
        lrcv->flush_point = batch_end;
    }
    lrcv->stream_curr_point = lrcv->flush_point;
    req->log_point = batch_end;
    lrcv->flush_scn = req->scn;

    return OG_SUCCESS;
}

static status_t lrcv_send_batch_ack(lrcv_context_t *lrcv)
{
    if (lrcv_preempted(lrcv)) {
        return OG_ERROR;
    }
    bool32 dual_cluster = db_dual_cluster_enabled(lrcv->session);
    char *buf = lrcv->send_buf.read_buf.aligned_buf;
    rep_msg_header_t *rep_msg_header = (rep_msg_header_t *)buf;
    rep_batch_resp_t *rep_batch_resp = (rep_batch_resp_t *)(buf + sizeof(rep_msg_header_t));
    status_t status;

    rep_msg_header->size = sizeof(rep_msg_header_t) + (dual_cluster ?
        (uint32)sizeof(rep_batch_resp_t) : REP_BATCH_RESP_V1_SIZE);
    rep_msg_header->type = REP_BATCH_RESP;

    rep_batch_resp->flush_point = lrcv->flush_point;
    lrcv_fill_peer_flush_point(lrcv, &rep_batch_resp->flush_point);
    rep_batch_resp->rcy_point = dual_cluster ?
        lrcv_get_node_ctrl(lrcv)->rcy_point : lrcv->session->kernel->redo_ctx.curr_replay_point;
    rep_batch_resp->replay_lsn = dual_cluster ?
        (uint64)lrcv_get_node_ctrl(lrcv)->lsn : (uint64)lrcv->session->kernel->lsn;
    rep_batch_resp->flush_scn = lrcv->flush_scn;
    rep_batch_resp->current_scn = DB_CURR_SCN(lrcv->session);
    rep_batch_resp->contflush_point.rst_id = lrcv->contflush_point.rst_id;
    rep_batch_resp->contflush_point.asn = lrcv->contflush_point.asn;
    if (dual_cluster) {
        rep_batch_resp->reserved_perf_seq = 0;
        rep_batch_resp->reserved_perf_us = 0;
    }

    status = cs_write_stream(lrcv->pipe, buf, rep_msg_header->size,
                             (int32)cm_atomic_get(&lrcv->session->kernel->attr.repl_pkg_size));
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to send batch response message to primary");
    }
    return status;
}

static status_t lrcv_flush_pending_acks(lrcv_context_t *lrcv)
{
    if (lrcv->private_file_set != NULL) {
        return lrcv_file_flush_acks(lrcv);
    }
    logfile_set_t *file_set;
    log_file_t *file;
    uint32 i;

    if (lrcv->pend_cnt == 0) {
        return OG_SUCCESS;
    }

    /* EXPERIMENT (async write): make sure every buffered/submitted block has
     * reached the device before the head flush and the ACKs. */
    if (g_lrcv_async_write != 0 && lrcv->writer_run) {
        if (lrcv_async_drain(lrcv) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    file_set = lrcv_get_file_set(lrcv);
    file = &file_set->items[lrcv_get_curr_file(lrcv)];
    if (lrcv_flush_stream_head(lrcv, file) != OG_SUCCESS) {
        /* Do not ACK redo whose durable file head could not be written. */
        return OG_ERROR;
    }

    /* Persist the receiver's source-coordinate resume point only after the
     * logfile head covers every batch being acknowledged.  A batch header
     * point names its first block; the durable LRP point names the block after
     * the last durable batch, with the same LFN.  This lets the primary resume
     * at that exact source offset and avoids reconstructing progress by scan. */
    if (db_dual_cluster_enabled(lrcv->session) && DB_IS_CLUSTER(lrcv->session) && !DB_IS_PRIMARY(&lrcv->session->kernel->db)) {
        dtc_node_ctrl_t *node_ctrl = lrcv_get_node_ctrl(lrcv);
        uint32 node_id = lrcv->stream_bound ? lrcv->src_node_id : lrcv->session->kernel->id;
        log_point_t *durable_point = &lrcv->pend_point[lrcv->pend_cnt - 1];
        if (log_cmp_point(&node_ctrl->lrp_point, durable_point) < 0) {
            node_ctrl->lrp_point = *durable_point;
            node_ctrl->lsn = durable_point->lsn;
            node_ctrl->lfn = (uint64)durable_point->lfn;
            if (dtc_save_ctrl(lrcv->session, node_id) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[Log Receiver] failed to persist stream %u durable source point "
                               "[%u-%u/%u/%llu] before ACK",
                               node_id, durable_point->rst_id, durable_point->asn, durable_point->block_id,
                               (uint64)durable_point->lfn);
                return OG_ERROR;
            }
        }
    }

    for (i = 0; i < lrcv->pend_cnt; i++) {
        lrcv->flush_point = lrcv->pend_point[i];
        lrcv->flush_scn = lrcv->pend_scn[i];
        if (lrcv_send_batch_ack(lrcv) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    lrcv->pend_cnt = 0;
    return OG_SUCCESS;
}

static void lrcv_needrepair(lrcv_context_t *lrcv)
{
    lrcv->status = LRCV_NEED_REPAIR;
    cm_sleep(2000);
}

static status_t lrcv_wait_logfile_no_active(lrcv_context_t *lrcv, bool32 dual_cluster)
{
    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    log_point_t *rcy_point = &lrcv_get_node_ctrl(lrcv)->rcy_point;
    uint32 file_id = lrcv_get_active_file(lrcv);
    log_file_t *file = NULL;
    uint64 lfn;
    uint64 scn;
    uint32 node_id = lrcv->stream_bound ? lrcv->src_node_id : lrcv->session->kernel->id;

    OG_LOG_RUN_INF("[Log Receiver] log file active %u current %u for stream %u", lrcv_get_active_file(lrcv),
                   lrcv_get_curr_file(lrcv), lrcv->src_node_id);
    // Wait for all log files before current file to become LOG_STATE_INACTIVE or LOG_STATE_UNUSED
    while (file_id != lrcv_get_curr_file(lrcv)) {
        ckpt_trigger(lrcv->session, OG_FALSE, CKPT_TRIGGER_INC);

        file = file_set->items + file_id;
        if (file->ctrl->status == LOG_FILE_INACTIVE || file->ctrl->status == LOG_FILE_UNUSED) {
            lrcv_get_next_file(lrcv, &file_id, OG_FALSE);
        } else if (file->ctrl->status == LOG_FILE_ACTIVE) {
            if (LRCV_LOG_POINT_ON_CURR_FILE(*rcy_point, file->head)) {
                char arch_name[OG_FILE_NAME_BUFFER_SIZE];

                if (arch_get_archived_log_name(lrcv->session, file->head.rst_id, file->head.asn, ARCH_DEFAULT_DEST,
                                               arch_name, OG_FILE_NAME_BUFFER_SIZE, node_id)) {
                    uint64 file_offset = 0;
                    if (log_get_file_offset(lrcv->session, arch_name, &lrcv->recv_buf.read_buf, &file_offset,
                                            &lfn, &scn) != OG_SUCCESS) {
                        OG_LOG_RUN_ERR("[Log Receiver] failed to get file offset for archived log %s ", arch_name);
                        return OG_ERROR;
                    }

                    uint64 applied_lfn = dual_cluster ? lrcv_applied_lfn_for_switch(lrcv) :
                        MAX(rcy_point->lfn, lrcv->session->kernel->redo_ctx.lfn);
                    if (applied_lfn >= lfn) {
                        OG_LOG_RUN_INF("[Log Receiver] applied lfn %llu has reached "
                                       "the end of log file[%u] [%u-%u/%llu/%llu]",
                                       applied_lfn, file_id,
                                       file->head.rst_id, file->head.asn, file_offset, lfn);
                        lrcv_get_next_file(lrcv, &file_id, OG_FALSE);
                    } else {
                        OG_LOG_DEBUG_INF("[Log Receiver] rcy_point [%u-%u/%u/%llu] has not reached the end of "
                                         "log file[%u] [%u-%u/%llu/%llu], so continue",
                                         rcy_point->rst_id, rcy_point->asn, rcy_point->block_id,
                                         (uint64)rcy_point->lfn, file_id, file->head.rst_id,
                                         file->head.asn, file_offset, lfn);
                        cm_sleep(100);
                    }
                } else {
                    /*
                     * No archived copy exists (a non-DBStor standby never
                     * archives the received files, and a primary may not
                     * have archived this file yet): the file is still being
                     * consumed by replay.  Pace the wait -- without this the
                     * loop spins at 100% CPU on ckpt_trigger while the
                     * replay point catches up.
                     */
                    OG_LOG_DEBUG_INF("[Log Receiver] no archived log for active file %u [%u-%u] of stream %u, "
                                     "wait for replay to consume it",
                                     file_id, file->head.rst_id, file->head.asn, lrcv->src_node_id);
                    cm_sleep(100);
                }
            } else if (LRCV_LOG_POINT_ON_POST_FILE(*rcy_point, file->head)) {
                if (file->head.asn != OG_INVALID_ASN) {
                    if (dual_cluster) {
                        lrcv_recycle_file(lrcv, rcy_point);
                    } else {
                        log_recycle_file(lrcv->session, rcy_point);
                    }
                } else {
                    lrcv_get_next_file(lrcv, &file_id, OG_FALSE);
                }
            } else {
                cm_sleep(1000);

                if (lrcv_process_heart_beat(lrcv) != OG_SUCCESS) {
                    return OG_ERROR;
                }
            }
        } else {
            cm_sleep(10);
        }

        if (lrcv->session->killed || lrcv->thread.closed) {
            OG_LOG_RUN_INF("Log receiver thread has been killed");
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

/*
 * Best-effort recycle pass used at bind time on a cluster standby.
 *
 * A blocking wait here would deadlock: an ACTIVE file whose tail is still
 * un-applied can only be drained by replay, and replay is gated by the
 * cross-node drain-certificate frontier, which needs this stream to answer
 * QUERY_STATUS READY first.  The receiver would wait for replay while replay
 * waits for the receiver (observed as a permanent LSND CONNECTED / stream-0
 * bind stall after a send-timeout disconnect under TPCC load).
 *
 * Recycle only the files replay has already consumed (rcy_point past the
 * file's asn); leave the rest ACTIVE.  They are re-checked and recycled by
 * lrcv_switch_logfile while the message loop (and heartbeat) stays alive, so
 * the primary keeps flowing and replay can advance past them.
 */
static void lrcv_recycle_consumed_logfiles(lrcv_context_t *lrcv)
{
    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    log_point_t *rcy_point = &lrcv_get_node_ctrl(lrcv)->rcy_point;
    uint32 file_id = lrcv_get_active_file(lrcv);
    uint32 curr_file = lrcv_get_curr_file(lrcv);

    while (file_id != curr_file) {
        log_file_t *file = &file_set->items[file_id];
        if (file->ctrl->status == LOG_FILE_INACTIVE || file->ctrl->status == LOG_FILE_UNUSED) {
            lrcv_get_next_file(lrcv, &file_id, OG_FALSE);
            continue;
        }
        if (file->ctrl->status == LOG_FILE_ACTIVE &&
            LRCV_LOG_POINT_ON_POST_FILE(*rcy_point, file->head) &&
            file->head.asn != OG_INVALID_ASN) {
            /* lrcv_recycle_file advances stream_active_file itself; the next
             * iteration re-reads the same file_id, now INACTIVE. */
            lrcv_recycle_file(lrcv, rcy_point);
            continue;
        }
        OG_LOG_RUN_INF("[Log Receiver] stream %u defers recycling active file %u [%u-%u] (rcy "
                       "[%u-%u/%u/%llu]): replay still consuming it, the log-switch path will recycle it",
                       lrcv->src_node_id, file_id, file->head.rst_id, file->head.asn,
                       rcy_point->rst_id, rcy_point->asn, rcy_point->block_id, (uint64)rcy_point->lfn);
        break;
    }
}

/*
 * The persisted LRP point is the restart cursor for the primary stream.
 * BUILD establishes the source file layout and point; the current file may
 * have no materialized bytes after its header yet. LRCV writes each later
 * batch at its source block_id. Do not infer a replacement cursor by scanning
 * local bytes: LRCV validates batch checksums and replay requires the next
 * LFN to be continuous.
 */
static status_t lrcv_file_prepare(lrcv_context_t *lrcv)
{
    dtc_node_ctrl_t saved;
    OG_RETURN_IFERR(redo_mailbox_read_node(lrcv->session, lrcv->src_node_id, &saved));
    *lrcv->private_node_ctrl = saved;
    lrcv->flush_point = lrcv->continuous_point;
    lrcv->contflush_point = saved.rcy_point;
    lrcv->stream_curr_point = lrcv->continuous_point;
    return OG_SUCCESS;
}

static status_t lrcv_prepare_log_files(lrcv_context_t *lrcv, rep_query_status_req_t *req,
                                       bool32 dual_cluster)
{
    if (dual_cluster && lrcv->private_file_set != NULL) {
        return lrcv_file_prepare(lrcv);
    }

    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    dtc_node_ctrl_t *node_ctrl = lrcv_get_node_ctrl(lrcv);
    uint32 node_id = lrcv->stream_bound ? lrcv->src_node_id : lrcv->session->kernel->id;
    log_file_t *file;

    /* Do not discard any file that still contains unapplied redo. */
    if (dual_cluster && DB_IS_CLUSTER(lrcv->session) && !DB_IS_PRIMARY(&lrcv->session->kernel->db)) {
        lrcv_recycle_consumed_logfiles(lrcv);
    } else if (lrcv_wait_logfile_no_active(lrcv, dual_cluster) != OG_SUCCESS) {
        return OG_ERROR;
    }

    arch_reset_file_id(lrcv->session, ARCH_DEFAULT_DEST);
    if (dual_cluster) {
        lrcv->contflush_point = node_ctrl->rcy_point;
        lrcv->flush_point = node_ctrl->lrp_point;
        lrcv->stream_curr_point = node_ctrl->lrp_point;
        cm_atomic_set((atomic_t *)&lrcv->stream_flushed_lfn, (int64)node_ctrl->lrp_point.lfn);
        lrcv->flush_scn = node_ctrl->scn;

        file = &file_set->items[lrcv_get_curr_file(lrcv)];
        OG_LOG_RUN_INF("[Log Receiver] stream %u resume from persisted LRP source point [%u-%u/%u/%llu], "
                       "current file [%u-%u] write_pos %llu, primary current [%u-%u/%u/%llu]",
                       node_id, lrcv->flush_point.rst_id, lrcv->flush_point.asn, lrcv->flush_point.block_id,
                       (uint64)lrcv->flush_point.lfn, file->head.rst_id, file->head.asn,
                       (uint64)file->head.write_pos, req->curr_point.rst_id, req->curr_point.asn,
                       req->curr_point.block_id, (uint64)req->curr_point.lfn);
    } else {
        log_context_t *log_ctx = &lrcv->session->kernel->redo_ctx;
        log_point_t *lrp_point = &node_ctrl->lrp_point;
        log_point_t *rcy_point = &node_ctrl->rcy_point;
        uint64 curr_lfn = 0;
        uint64 scn;
        lrcv->flush_point.lfn = 0;
        lrcv->contflush_point.rst_id = rcy_point->rst_id;
        lrcv->contflush_point.asn = rcy_point->asn;
        file = &log_ctx->files[log_ctx->curr_file];

        OG_LOG_RUN_INF("[Log Receiver] Standby current log file[%u] status %d log point is [%u-%u/%llu/%llu]",
                       log_ctx->curr_file, file->ctrl->status, file->head.rst_id,
                       file->head.asn, file->head.write_pos, curr_lfn);
        OG_LOG_RUN_INF("[Log Receiver] Standby lrp_point is [%u-%u/%u/%llu] rcy_point is [%u-%u/%u/%llu]",
                       lrp_point->rst_id, lrp_point->asn, lrp_point->block_id, (uint64)lrp_point->lfn,
                       rcy_point->rst_id, rcy_point->asn, rcy_point->block_id, (uint64)rcy_point->lfn);
        OG_LOG_RUN_INF("[Log Receiver] Primary current log point is [%u-%u/%u/%llu]",
                       req->curr_point.rst_id, req->curr_point.asn,
                       req->curr_point.block_id, (uint64)req->curr_point.lfn);

        if (LRCV_LOG_POINT_ON_CURR_FILE(*lrp_point, file->head)) {
            if (LRCV_LOG_POINT_ON_CURR_FILE(req->curr_point, file->head)) {
                if (!lrcv->reconnected) {
                    lrcv->flush_point.rst_id = file->head.rst_id;
                    lrcv->flush_point.asn = file->head.asn;
                    if (log_get_file_offset(lrcv->session, file->ctrl->name, &lrcv->recv_buf.read_buf,
                                            (uint64 *)&file->head.write_pos, &curr_lfn, &scn) != OG_SUCCESS) {
                        OG_LOG_RUN_ERR("[Log Receiver] failed to get file offset for online log %s ", file->ctrl->name);
                        return OG_ERROR;
                    }
                    OG_LOG_RUN_INF("[Log Receiver] Standby repaired current log file[%u] status %d "
                                   "log point is [%u-%u/%llu/%llu]",
                                   log_ctx->curr_file, file->ctrl->status, file->head.rst_id, file->head.asn,
                                   file->head.write_pos, curr_lfn);
                    lrcv->flush_point.block_id = (uint32)(file->head.write_pos / file->ctrl->block_size);
                    lrcv->flush_point.lfn = curr_lfn;
                } else {
                    lrcv->flush_point = log_ctx->curr_point;
                }
                OG_LOG_RUN_INF("[Log Receiver] lrp_point is on current log, and primary/standby log has no gap");
            } else if (LRCV_LOG_POINT_ON_POST_FILE(req->curr_point, file->head)) {
                char arch_name[OG_FILE_NAME_BUFFER_SIZE];
                uint64 write_pos_ori = file->head.write_pos;
                uint64 write_pos_new;

                // Start LFTC to fetch corresponding archived log from primary
                if (lrcv_fetch_archived_log(lrcv, file, OG_FALSE, arch_name, OG_FILE_NAME_BUFFER_SIZE) != OG_SUCCESS) {
                    OG_LOG_RUN_ERR("[Log Receiver] failed to fetch archive log file [%u/%u] from primary",
                                   file->head.rst_id, file->head.asn);
                    return OG_ERROR;
                }
                file->ctrl->archived = OG_TRUE;
                if (db_save_log_ctrl(lrcv->session, log_ctx->curr_file, lrcv->session->kernel->id) != OG_SUCCESS) {
                    CM_ABORT(0, "[Log Receiver] ABORT INFO: save control redo file failed when prepare logfile");
                }
                lrcv->flush_point.rst_id = file->head.rst_id;
                lrcv->flush_point.asn = file->head.asn;
                if (log_get_file_offset(lrcv->session, arch_name, &lrcv->recv_buf.read_buf,
                                        &write_pos_new, &curr_lfn, &scn) != OG_SUCCESS) {
                    OG_LOG_RUN_ERR("[Log Receiver] failed to get file offset for archived log %s ", arch_name);
                    return OG_ERROR;
                }

                log_set_logfile_writepos(lrcv->session, file, write_pos_new);
                OG_LOG_RUN_INF("[Log Receiver] Standby repaired current log file[%u] status %d log point "
                               "is [%u-%u/%llu/%llu] with old pos %llu",
                               log_ctx->curr_file, file->ctrl->status, file->head.rst_id, file->head.asn,
                               file->head.write_pos, curr_lfn, write_pos_ori);
                if (lrcv->reconnected) {
                    log_ctx->free_size -= file->head.write_pos - write_pos_ori;
                }
                lrcv->flush_point.lfn = curr_lfn;
                lrcv->flush_point.block_id = (uint32)(file->head.write_pos / file->ctrl->block_size);
                OG_LOG_RUN_INF("[Log Receiver] lrp_point is on current log, and primary/standby log has gap");
            } else {
                OG_LOG_RUN_ERR("[Log Receiver] current log point [%u-%u/%u/%llu] from primary is "
                               "less than standby current log [%u-%u]",
                               req->curr_point.rst_id, req->curr_point.asn, req->curr_point.block_id,
                               (uint64)req->curr_point.lfn, file->head.rst_id, file->head.asn);
                return OG_ERROR;
            }
        } else if (LRCV_LOG_POINT_ON_PRE_FILE(*lrp_point, file->head)) {
            lrcv->flush_point = log_ctx->curr_point;

            if (!lrcv->reconnected) {
                if (log_get_file_offset(lrcv->session, file->ctrl->name, &lrcv->recv_buf.read_buf,
                                        (uint64 *)&file->head.write_pos, &curr_lfn, &scn) != OG_SUCCESS) {
                    OG_LOG_RUN_ERR("[Log Receiver] failed to get file offset for logfile[%u] %s, latest lfn %llu",
                                   log_ctx->curr_file, file->ctrl->name, curr_lfn);
                    return OG_ERROR;
                }
            }

            /*
             * The current point of the primary node is smaller than the current file of the standby node,
             * this issue occurs only when redo skips and the peer node becomes the primary node after failover.
             * In this case, we set flush point with redo current point.
             */
            if (!LRCV_LOG_POINT_ON_PRE_FILE(req->curr_point, file->head)) {
                lrcv->flush_point.rst_id = file->head.rst_id;
                lrcv->flush_point.asn = file->head.asn;
                lrcv->flush_point.block_id = (uint32)(file->head.write_pos / file->ctrl->block_size);
                if (curr_lfn > lrcv->flush_point.lfn) {
                    lrcv->flush_point.lfn = curr_lfn;
                }
            }

            OG_LOG_RUN_INF("[Log Receiver] lrp_point is on previous log");
        } else {
            knl_panic(file->head.asn == OG_INVALID_ASN);
        }
    }

    if (!lrcv->reconnected) {
        lrcv_set_free_size(lrcv, lrcv_get_free_size(lrcv) + log_file_freesize(file));
    }
    return OG_SUCCESS;
}
static bool32 lrcv_log_ctrl_check(lrcv_context_t *lrcv, rep_query_status_req_t *req)
{
    logfile_set_t *file_set = lrcv_get_file_set(lrcv);
    log_file_t *logfile = NULL;
    log_file_ctrl_t *ctrl_pri = NULL;
    uint32 hwm = lrcv_get_logfile_hwm(lrcv);

    if (req->log_num != hwm) {
        OG_LOG_RUN_ERR("[Log Receiver] Redo hwm [%u/%u] is no equal for primary/standby, need repair",
                       req->log_num, hwm);
        return OG_FALSE;
    }

    uint32 request_size = rep_query_status_req_wire_size(req->version, req->log_num, lrcv->header.size);
    if (request_size == 0) {
        OG_LOG_RUN_ERR("[Log Receiver] invalid query status layout: version %u size %u logs %u",
            (uint32)req->version, lrcv->header.size, req->log_num);
        return OG_FALSE;
    }
    ctrl_pri = (log_file_ctrl_t *)((char *)req + request_size);
    for (uint32 i = 0; i < hwm; i++) {
        logfile = &file_set->items[i];

        if (logfile->ctrl->flg != ctrl_pri->flg) {
            OG_LOG_RUN_ERR("[Log Receiver] %s flag %u is different from %s flag %u (0-normal, 1-dropped, 2-alarmed), "
                           "need repair", (strlen(ctrl_pri->name) != 0) ? ctrl_pri->name : "redo", ctrl_pri->flg,
                           (strlen(logfile->ctrl->name) != 0) ? logfile->ctrl->name : "redo", logfile->ctrl->flg);
            return OG_FALSE;
        }

        if (logfile->ctrl->block_size != ctrl_pri->block_size) {
            OG_LOG_RUN_ERR("[Log Receiver] %s block size %u is different from %s block size %u, need repair",
                           ctrl_pri->name, ctrl_pri->block_size, logfile->ctrl->name, logfile->ctrl->block_size);
            return OG_FALSE;
        }

        if (logfile->ctrl->file_id != ctrl_pri->file_id) {
            OG_LOG_RUN_ERR("[Log Receiver] %s fileid %d is different from %s fileid %d, need repair",
                           ctrl_pri->name, ctrl_pri->file_id, logfile->ctrl->name, logfile->ctrl->file_id);
            return OG_FALSE;
        }

        if (logfile->ctrl->size != ctrl_pri->size) {
            OG_LOG_RUN_ERR("[Log Receiver] %s file size %lld is different from %s file size %lld, need repair",
                           ctrl_pri->name, ctrl_pri->size, logfile->ctrl->name, logfile->ctrl->size);
            return OG_FALSE;
        }

        if (logfile->ctrl->type != ctrl_pri->type) {
            OG_LOG_RUN_ERR("[Log Receiver] %s type %u is different from %s type %u (1-file, 2-raw, 3-cfs), "
                           "need repair", ctrl_pri->name, ctrl_pri->type, logfile->ctrl->name, logfile->ctrl->type);
            return OG_FALSE;
        }

        ctrl_pri++;
    }

    return OG_TRUE;
}

static void lrcv_repair_logfile_rstid(lrcv_context_t *lrcv, reset_log_t *rst_log)
{
    bool32 dual_cluster = db_dual_cluster_enabled(lrcv->session);
    log_file_t *file = NULL;
    logfile_set_t *file_set = lrcv_get_file_set(lrcv);

    for (uint32 i = 0; i < lrcv_get_logfile_hwm(lrcv); i++) {
        file = &file_set->items[i];

        if (file->head.asn > rst_log->last_asn && file->head.rst_id < rst_log->rst_id) {
            OG_LOG_RUN_INF("[Log Receiver] logfile %s asn %u larger than resetlog asn %u, "
                           "but rstid %u less than resetlog rstid %u, revise file rstid with %u",
                           file->ctrl->name, file->head.asn, rst_log->last_asn, file->head.rst_id,
                           rst_log->rst_id, rst_log->rst_id);
            file->head.rst_id = rst_log->rst_id;
            if (dual_cluster) {
                lrcv_flush_stream_head(lrcv, file);
            } else {
                log_flush_head(lrcv->session, file);
            }
        }
    }
}

static status_t lrcv_check_resetid(lrcv_context_t *lrcv, rep_query_status_req_t *req)
{
    log_point_t *point = db_dual_cluster_enabled(lrcv->session) ?
        &lrcv->stream_curr_point : &lrcv->session->kernel->redo_ctx.curr_point;
    database_t *db = &lrcv->session->kernel->db;
    log_point_t *rcy_point = &lrcv_get_node_ctrl(lrcv)->rcy_point;
    reset_log_t *resetlog = &db->ctrl.core.resetlogs;

    if (req->rst_log.rst_id == resetlog->rst_id && resetlog->rst_id != 0 &&
        req->rst_log.last_lfn != resetlog->last_lfn) {
        lrcv_needrepair(lrcv);
        OG_LOG_RUN_ERR("[Log Receiver] primary has same resetid [%u] with standby, "
                       "but last lfn is not equal [%llu/%llu], "
                       "they are different sources, need repair",
                       req->rst_log.rst_id, req->rst_log.last_lfn, resetlog->last_lfn);
        return OG_ERROR;
    }

    if (req->rst_log.rst_id > point->rst_id + OG_MAX_RESETLOG_DISTANCE) {
        lrcv_needrepair(lrcv);
        OG_LOG_RUN_ERR("[Log Receiver] Resetlog distance is larger than [%u], need repair, "
                       "rst_id in message/curr_point is %u/%u",
                       OG_MAX_RESETLOG_DISTANCE, req->rst_log.rst_id, point->rst_id);
        return OG_ERROR;
    }

    if (req->rst_log.rst_id > rcy_point->rst_id + OG_MAX_RESETLOG_DISTANCE) {
        // wait ckpt update rcy point
        ckpt_trigger(lrcv->session, OG_TRUE, CKPT_TRIGGER_FULL);
        if (req->rst_log.rst_id > rcy_point->rst_id + OG_MAX_RESETLOG_DISTANCE) {
            lrcv_needrepair(lrcv);
            OG_LOG_RUN_ERR("[Log Receiver] Resetlog distance is larger than [%u], need repair, "
                           "rst_id in message/rcy_point is %u/%u",
                           OG_MAX_RESETLOG_DISTANCE, req->rst_log.rst_id, rcy_point->rst_id);
            return OG_ERROR;
        }
    }

    if (req->rst_log.rst_id < point->rst_id || req->rst_log.rst_id < resetlog->rst_id) {
        lrcv_needrepair(lrcv);
        OG_LOG_RUN_ERR("[Log Receiver] Standby current point resetid [%u] or resetlogs resetid [%u] is faster "
                       "than primary resetlogs [%u], need repair",
                       point->rst_id, resetlog->rst_id, req->rst_log.rst_id);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

void lrcv_reset_primary_host(knl_session_t *session)
{
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;

    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        errno_t ret = memset_sp(&mgr->streams[i].primary_host, sizeof(mgr->streams[i].primary_host), 0,
                                sizeof(mgr->streams[i].primary_host));
        knl_securec_check(ret);
    }
}

static void lrcv_trigger_start_lsnd(lrcv_context_t *lrcv)
{
    knl_session_t *session = lrcv->session;
    arch_context_t *arch_ctx = &session->kernel->arch_ctx;

    cm_spin_lock(&arch_ctx->dest_lock, NULL);
    arch_ctx->arch_dest_state_changed = OG_TRUE;
    while (arch_ctx->arch_dest_state_changed) {
        if (session->killed) {
            cm_spin_unlock(&arch_ctx->dest_lock);
            return;
        }
        cm_sleep(1);
    }

    cm_spin_unlock(&arch_ctx->dest_lock);
}

static status_t lrcv_resetlog_check(lrcv_context_t *lrcv, rep_query_status_req_t *req)
{
    bool32 is_dual_cluster = db_dual_cluster_enabled(lrcv->session);
    if (lrcv->private_file_set != NULL) {
        reset_log_t *baseline = &lrcv->session->kernel->db.ctrl.core.resetlogs;
        if (req->rst_log.rst_id != baseline->rst_id ||
            (baseline->rst_id != 0 && req->rst_log.last_lfn != baseline->last_lfn) ||
            req->curr_point.lfn < lrcv->flush_point.lfn || !lrcv_log_ctrl_check(lrcv, req)) {
            return OG_ERROR;
        }
        return OG_SUCCESS;
    }
    log_point_t *point = is_dual_cluster ?
        &lrcv->stream_curr_point : &lrcv->session->kernel->redo_ctx.curr_point;
    database_t *db = &lrcv->session->kernel->db;
    log_point_t *rcy_point = &lrcv_get_node_ctrl(lrcv)->rcy_point;
    log_point_t *lrp_point = &lrcv_get_node_ctrl(lrcv)->lrp_point;
    reset_log_t *resetlog = &db->ctrl.core.resetlogs;
    bool32 resetid_changed = OG_FALSE;

    if (req->version >= ST_VERSION_1 && req->notify_repair) {
        if (!is_dual_cluster) {
            lrcv_needrepair(lrcv);
            OG_LOG_RUN_ERR("[Log Receiver] primary detects invalid batches based on the sending point returned by "
                           "standby, need repair");
            return OG_ERROR;
        }
        /*
         * Keep the persisted source LRP point. LRCV validates each received
         * batch before writing, and replay rejects any LFN discontinuity.
         */
        OG_LOG_RUN_WAR("[Log Receiver] primary detected an invalid batch boundary at the reported source point; "
                       "standby will resume from its persisted source LRP point");
    }

    if (!db->ctrl.core.is_restored && LRCV_INVALID_DBID(req->dbid, db->ctrl.core.dbid)) {
        lrcv_needrepair(lrcv);
        OG_LOG_RUN_ERR("[Log Receiver] primary dbid [%u] is not equal to standby dbid [%u], need repair",
                       req->dbid, db->ctrl.core.dbid);
        return OG_ERROR;
    }

    OG_LOG_RUN_INF("[Log Receiver] resetlog_check primary resetlog is [%u/%u/%llu], standby resetlog is [%u/%u/%llu], "
                   "primary current point is [%u/%u/%llu], standby current point is [%u/%u/%llu], "
                   "standby rcy point is [%u/%u/%llu], lrp point is [%u/%u/%llu], "
                   "standby flush point is [%u/%u/%llu]",
                   req->rst_log.rst_id, req->rst_log.last_asn, req->rst_log.last_lfn,
                   resetlog->rst_id, resetlog->last_asn, resetlog->last_lfn,
                   req->curr_point.rst_id, req->curr_point.asn, (uint64)req->curr_point.lfn,
                   point->rst_id, point->asn, (uint64)point->lfn,
                   rcy_point->rst_id, rcy_point->asn, (uint64)rcy_point->lfn,
                   lrp_point->rst_id, lrp_point->asn, (uint64)lrp_point->lfn,
                   lrcv->flush_point.rst_id, lrcv->flush_point.asn, (uint64)lrcv->flush_point.lfn);

    if (lrcv_check_resetid(lrcv, req) != OG_SUCCESS) {
        return OG_ERROR;
    }

    /*
     * "Standby faster" must be decided by LFN (the monotonic per-stream
     * sequence), not by the (rst_id, asn) file representation: at a log-switch
     * boundary the standby may be at the start of the next file while the
     * primary is still at the end of the previous one with the same LFN, and
     * the standby may be behind in LFN while its file asn looks higher.
     * Fall back to the file comparison only when both LFN values are
     * uninitialized.
     */
    if (point->lfn > req->curr_point.lfn ||
        ((!is_dual_cluster || (point->lfn == 0 && req->curr_point.lfn == 0)) &&
         LOG_POINT_FILE_LT(req->curr_point, *point))) {
        lrcv_needrepair(lrcv);
        OG_LOG_RUN_ERR("[Log Receiver] Standby current point [%u/%u/%llu] is faster "
                       "than primary current point [%u/%u/%llu], need repair", point->rst_id, point->asn,
                       (uint64)point->lfn, req->curr_point.rst_id, req->curr_point.asn, (uint64)req->curr_point.lfn);
        return OG_ERROR;
    }

    if (req->rst_log.rst_id != point->rst_id &&
        ((req->rst_log.last_lfn < lrp_point->lfn - 1) || (req->rst_log.last_lfn < point->lfn))) {
        lrcv_needrepair(lrcv);
        OG_LOG_RUN_ERR("[Log Receiver] Standby log lrp point [%u/%llu] current redo point [%u/%llu] is faster "
                       "than primary [%u/%llu], need repair",
                       point->rst_id, (uint64)lrp_point->lfn - 1, point->rst_id,
                       (uint64)point->lfn, req->rst_log.rst_id, req->rst_log.last_lfn);
        return OG_ERROR;
    }

    if (!lrcv_log_ctrl_check(lrcv, req)) {
        lrcv_needrepair(lrcv);
        return OG_ERROR;
    }

    /*
     * Consider the disaster recovery scenario as follows: node A is primary, node B & C is standby,
     * and node D is cascaded standby.
     * A ----------> C
     * |             |
     * B             D
     *
     * If node A is down abnormally, and node B is promoted to primary by failover, then node B will
     * connect to node C.
     * A        ---> C
     *        /      |
     * B ----        D
     *
     * resetlog in node C will be different from D. So node C should reconnect to node D to transfer
     * new resetlog to node D.
     */
    if (req->rst_log.rst_id > resetlog->rst_id) {
        resetid_changed = OG_TRUE;
    }

    *resetlog = req->rst_log;
    if (!OG_INVALID_SCN(req->reset_log_scn)) {
        db->ctrl.core.reset_log_scn = req->reset_log_scn;
    }
    if (db_save_core_ctrl(lrcv->session) != OG_SUCCESS) {
        CM_ABORT(0, "[Log Receiver] ABORT INFO: Save core control file failed when database reset logs, need repair");
    }

    if (resetid_changed || lrcv->host_changed) {
        lsnd_mark_reconnect(lrcv->session, resetid_changed, lrcv->host_changed);
    }

    lrcv_repair_logfile_rstid(lrcv, &req->rst_log);

    OG_LOG_RUN_INF("[Log Receiver] Resetlog check passed. Current reset log is [%u/%u/%llu], "
                   "current log point in redo context is [%u-%u/%u/%llu]",
                   req->rst_log.rst_id, req->rst_log.last_asn, req->rst_log.last_lfn,
                   point->rst_id, point->asn, point->block_id, (uint64)point->lfn);

    return OG_SUCCESS;
}

static void lrcv_try_change_db_role(lrcv_context_t *lrcv)
{
    database_t *db = &lrcv->session->kernel->db;

    if (lrcv->role_spec_building) {
        return;
    }

    if (DB_IS_PHYSICAL_STANDBY(db) && (lrcv->peer_role == PEER_STANDBY)) {
        db->ctrl.core.db_role = REPL_ROLE_CASCADED_PHYSICAL_STANDBY;
        OG_LOG_RUN_INF("[Log Receiver] Changes database role from physical standby to cascaded physical standby");
    }

    if (DB_IS_CASCADED_PHYSICAL_STANDBY(db) && (lrcv->peer_role == PEER_PRIMARY)) {
        db->ctrl.core.db_role = REPL_ROLE_PHYSICAL_STANDBY;
        lrcv_trigger_start_lsnd(lrcv);
        OG_LOG_RUN_INF("[Log Receiver] Changes database role from cascaded physical standby to physical standby");
    }

    if (db->status == DB_STATUS_OPEN && db_save_core_ctrl(lrcv->session) != OG_SUCCESS) {
        CM_ABORT(0, "[Log Receiver] ABORT INFO: Save core control file failed when changes database role");
    }
}

static void lrcv_try_save_dbid(lrcv_context_t *lrcv)
{
    database_t *db = &lrcv->session->kernel->db;

    if (db->ctrl.core.is_restored) {
        db->ctrl.core.dbid = lrcv->dbid;
        db_set_ctrl_restored(lrcv->session, OG_FALSE);
    }
}

static inline bool32 lrcv_standby_recovery_active(knl_session_t *session, uint32 src_node_id)
{
    database_t *db;

    if (session == NULL) {
        return OG_FALSE;
    }
    db = &session->kernel->db;
    if (DB_IS_PRIMARY(db) || !(db_dual_cluster_enabled(session) && DB_IS_CLUSTER(session))) {
        return OG_FALSE;
    }
    return db->status >= DB_STATUS_MOUNT && db->status < DB_STATUS_OPEN &&
        __atomic_load_n(&session->kernel->redo_source_ctx.files_ready, __ATOMIC_ACQUIRE) &&
        src_node_id < db->ctrl.core.node_count;
}

/*
 * Bind this receiver connection to a redo stream identified by
 * (src_dbid, src_node_id).  A newer connection for an already-served stream
 * takes the old one over (the primary only reconnects after dropping the
 * previous connection; the epoch check above rejects stale-epoch peers).
 * The context remains in its connection-pool slot; later lookups use the
 * source node id stored in the context rather than the array index.
 */
static void lrcv_takeover_stale_stream(lrcv_context_t *other, uint32 src_node_id)
{
    /*
     * Latch first: the old receiver thread may be anywhere in its message path
     * (a query-status bind scans every stream log file) and must observe the
     * takeover before it touches anything again.  Every message boundary, the
     * bind scan and every response write test this flag.
     */
    other->taken_over = OG_TRUE;

    /*
     * Unblock any in-flight socket I/O of the old thread, but do NOT tear the
     * connection down here.  The pipe and its buffers belong to the old
     * thread's session/agent and are released by that thread's own
     * srv_clear_lrcv_ctx() when it exits.  lrcv_disconnect() used to NULL
     * other->pipe at this point, and the old thread then dereferenced that
     * NULL pipe in cs_write_stream() (CM_POINTER2 only prints in a debug
     * build) -- a SIGSEGV that took down the whole standby instance.
     * shutdown(2) wakes a blocked recv/send without invalidating the
     * descriptor, so the old thread fails out and closes the socket itself.
     */
    if (other->pipe != NULL) {
        cs_shutdown(other->pipe);
    }

    errno_t err = memset_sp(&other->wait_info, sizeof(log_switch_wait_info_t), 0, sizeof(log_switch_wait_info_t));
    knl_securec_check(err);
    other->reset_asn = OG_INVALID_ASN;

    /*
     * Release the stream identity so lookups (lrcv_get_stream) and the replay
     * drain barrier only see the incoming connection, but keep the file set,
     * the open handles and the flush state: the old thread still needs them to
     * unwind safely and it closes the handles in its own cleanup (see
     * lrcv_close_stream_files).  Closing them here, under a thread that may be
     * writing through them, is what makes descriptor reuse possible.
     */
    other->stream_bound = OG_FALSE;
    /* called with mgr->lock held by lrcv_bind_stream; session stays valid */
    other->session->kernel->lrcv_mgr.bound_mask &= ~((uint64)1 << other->src_node_id);
    other->stream_flushed_lfn = 0;
    OG_LOG_RUN_WAR("[Log Receiver] stream %u: stale bound connection taken over by a new connection "
                   "(old thread closed=%u), old thread left to unwind on its own",
                   src_node_id, other->thread.closed);
}

static lrcv_context_t *lrcv_bind_stream_locked(lrcv_context_t *lrcv, rep_query_status_req_t *req)
{
    knl_instance_t *kernel = lrcv->session->kernel;
    lrcv_mgr_t *mgr = &kernel->lrcv_mgr;
    uint32 src_node_id = req->src_node_id;
    uint32 src_dbid = req->src_dbid;

    /*
     * Never bind through a connection that has already been preempted: this
     * thread is on its way out (it may be several messages behind the
     * takeover) and must not claim the stream back from the newer connection.
     */
    if (lrcv->taken_over) {
        OG_LOG_RUN_WAR("[Log Receiver] bind requested on a connection already taken over by a newer one, drop it");
        return NULL;
    }

    /* legacy peer (version < ST_VERSION_2): single stream, node 0 */
    if (req->version < ST_VERSION_2) {
        src_node_id = 0;
        src_dbid = req->dbid;
    }

    if (src_node_id >= OG_MAX_INSTANCES) {
        lrcv_needrepair(lrcv);
        OG_LOG_RUN_ERR("[Log Receiver] invalid source node id %u from primary, need repair", src_node_id);
        return NULL;
    }
    if (db_dual_cluster_enabled(lrcv->session) && DB_IS_CLUSTER(lrcv->session) && DB_STATUS(lrcv->session) >= DB_STATUS_MOUNT &&
        (req->version < ST_VERSION_2 || src_node_id >= kernel->db.ctrl.core.node_count ||
        src_dbid != kernel->db.ctrl.core.dbid)) {
        OG_LOG_RUN_ERR("[Log Receiver] stream %u reject bind: version=%u node=%u/%u src_dbid=%u local_dbid=%u status=%u",
            src_node_id, req->version, src_node_id, kernel->db.ctrl.core.node_count, src_dbid,
            kernel->db.ctrl.core.dbid, (uint32)DB_STATUS(lrcv->session));
        return NULL;
    }
    if (db_dual_cluster_enabled(lrcv->session) && DB_IS_CLUSTER(lrcv->session) && DB_STATUS(lrcv->session) >= DB_STATUS_MOUNT) {
        redo_mb_identity_t identity;
        redo_mailbox_stream_identity(lrcv->session, src_node_id, &identity);
        if (req->reserved[2] != identity.configuration || req->reserved[3] != identity.history) {
            OG_LOG_RUN_ERR("[Log Receiver] stream %u identity mismatch: peer cfg/hist=%llu/%llu "
                "local cfg/hist=%llu/%llu",
                src_node_id, (unsigned long long)req->reserved[2], (unsigned long long)req->reserved[3],
                (unsigned long long)identity.configuration, (unsigned long long)identity.history);
            return NULL;
        }
    }

    /*
     * Brain-split backstop: after a cluster failover the new primary bumps
     * core_ctrl.cluster_epoch; a peer that still carries the old epoch must
     * not be accepted as a stream source.
     */
    if (db_dual_cluster_enabled(lrcv->session)) {
        uint32 peer_epoch = (uint32)req->reserved[0];
        uint32 local_epoch = kernel->db.ctrl.core.cluster_epoch;
        if (peer_epoch != local_epoch) {
            lrcv_needrepair(lrcv);
            OG_LOG_RUN_ERR("[Log Receiver] stream %u epoch mismatch: peer=%u local=%u, reject as source, need repair",
                src_node_id, peer_epoch, local_epoch);
            return NULL;
        }
    }

    cm_spin_lock(&mgr->lock, NULL);
    /*
     * Re-check the latch under the manager lock before publishing this bind.
     * A receiver that was preempted while it scanned the stream files must not
     * claim the stream back: doing so would leave two contexts bound to the
     * same source node and let the dying thread clear the bound bit that now
     * belongs to the incoming connection.
     */
    if (lrcv->taken_over) {
        cm_spin_unlock(&mgr->lock);
        OG_LOG_RUN_WAR("[Log Receiver] stream %u: bind request on a connection taken over by a newer one, drop it",
                       src_node_id);
        return NULL;
    }
    /*
     * Same connection re-QUERY keeps its writer reference and generation.
     * File initialization upgrades any pre-MOUNT local reservation before
     * opening the source files; a generation alone does not grant write access.
     */
    if (lrcv->stream_bound && lrcv->src_node_id == src_node_id && lrcv->src_dbid == src_dbid &&
        lrcv->storage_generation != 0) {
        cm_spin_unlock(&mgr->lock);
        if (lrcv->session->kernel->db.status < DB_STATUS_OPEN &&
            !lrcv_standby_recovery_active(lrcv->session, src_node_id)) {
            OG_LOG_RUN_INF("[Log Receiver] stream %u rebind keep reservation, redo files not ready "
                "(status=%u files_ready=%u)",
                src_node_id, (uint32)lrcv->session->kernel->db.status,
                (uint32)__atomic_load_n(&kernel->redo_source_ctx.files_ready, __ATOMIC_ACQUIRE));
            return lrcv;
        }
        if (db_dual_cluster_enabled(lrcv->session) && DB_IS_CLUSTER(lrcv->session) && !DB_IS_PRIMARY(&kernel->db) && lrcv->private_file_set == NULL) {
            if (lrcv_file_init(lrcv) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[Log Receiver] stream %u delayed lrcv_file_init failed (status=%u files_ready=%u)",
                    src_node_id, (uint32)lrcv->session->kernel->db.status,
                    (uint32)__atomic_load_n(&kernel->redo_source_ctx.files_ready, __ATOMIC_ACQUIRE));
                return NULL;
            }
        }
        return lrcv;
    }
    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        lrcv_context_t *other = &mgr->streams[i];
        if (other == lrcv) {
            continue;
        }
        /*
         * A reconnect must take over a still-published private file set the
         * same way it takes over a stream_bound slot.  Returning NULL here
         * used to reject every fresh connection while the dying thread still
         * held private_file_set, which left BUILD/OPEN recovery waiting on a
         * frontier that live redo could never advance (P0/P1 → S0 reconnect
         * loop right after MOUNT).
         */
        if (other->private_file_set != NULL && other->src_node_id == src_node_id && other->session != NULL) {
            if (!other->taken_over) {
                lrcv_takeover_stale_stream(other, src_node_id);
            }
            break;
        }
        if (other->stream_bound && other->src_node_id == src_node_id && other->session != NULL) {
            /*
             * The primary only opens a new connection after it has dropped
             * the previous one (send timeout / RST).  A stream that is still
             * marked bound here -- receiver thread already exited, pipe
             * already torn down, or the old thread wedged after a failed
             * file reset -- must not reject the fresh connection forever
             * (observed as a 1s OG-00777 reject loop after a send-timeout
             * disconnect under TPCC load).  Take the new connection over:
             * latch the old context so its thread stops touching the stream
             * (and unblock it with a socket shutdown so it can get there),
             * then release the stream identity.  The epoch check above already
             * rejected stale-epoch peers, so a same-epoch duplicate is a
             * reconnect, not a brain split; the old context keeps its
             * session pointer, its file set and its open handles so its own
             * thread cleanup still unwinds it completely.
             */
            lrcv_takeover_stale_stream(other, src_node_id);
            break;
        }
    }

    lrcv->src_node_id = src_node_id;
    lrcv->src_dbid = src_dbid;
    lrcv->storage_generation = 0;
    lrcv->stream_bound = OG_TRUE;
    /* a new source connection starts a fresh stream; clear any stale terminal mark */
    lrcv->terminal = OG_FALSE;
    mgr->bound_mask |= ((uint64)1 << src_node_id);

    /*
     * The stream identity lives in the context itself (src_node_id), so the
     * slot index is only a pool allocation and does not need to match the
     * stream id.  Never migrate the context between slots: another connection
     * may be initializing the target slot concurrently, and overwriting it
     * would corrupt that connection's session/buffers.
     */
    mgr->stream_count = MAX(mgr->stream_count, src_node_id + 1);
    cm_spin_unlock(&mgr->lock);

    /* No manager spinlock is held across mailbox I/O or cache-lease expiry.
     * The source bind latch serializes this transaction with its successors.
     *
     * A reservation transition during BUILD handoff is transient.  Wait for
     * it instead of tearing down the stream and forcing the primary to
     * reconnect; that reconnect would create another writer generation and
     * another rewind before the previous handoff has converged. */
    status_t bind_status;
    uint32 bind_wait_ms = 0;
    const uint32 bind_wait_timeout_ms = 10000;
    do {
        bind_status = redo_source_begin_write(lrcv->session, src_node_id, &lrcv->storage_generation);
        if (bind_status == OG_EAGAIN) {
            if (bind_wait_ms == 0 || (bind_wait_ms % 1000) == 0) {
                OG_LOG_RUN_INF("[Log Receiver] stream %u waiting for writer reservation, waited=%ums",
                    src_node_id, bind_wait_ms);
            }
            cm_sleep(50);
            bind_wait_ms += 50;
        }
    } while (bind_status == OG_EAGAIN && bind_wait_ms < bind_wait_timeout_ms);
    if (bind_status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] stream %u redo_source_begin_write failed status=%d waited=%ums",
            src_node_id, (int32)bind_status, bind_wait_ms);
        return NULL;
    }

    /*
     * While the database is not OPEN (e.g. standby in NOMOUNT before/while
     * BUILD), the control file / node ctrl may not be loaded yet.  Do not
     * initialize the per-stream file group from unloaded state; the stream
     * simply stays not-ready until the database opens.
     *
     * Exception: a cluster physical standby mid-recovery (BUILD STANDBY /
     * startup catch-up after ctrl restore) already has files_ready and
     * replay threads consuming the current redo files.  The receiver must
     * bind and flush the primary's live redo immediately, otherwise recovery
     * waits on a frontier that never advances (deadlock after BUILD).
     *
     * files_ready is required by lrcv_standby_recovery_active(); do not add a
     * separate "!files_ready => not ready" OR that overrides the recovery
     * exception -- that reintroduced the same deadlock under OPEN recovery.
     */
    if (lrcv->session->kernel->db.status < DB_STATUS_OPEN &&
        !lrcv_standby_recovery_active(lrcv->session, src_node_id)) {
        OG_LOG_RUN_INF("[Log Receiver] stream %u bound, redo files not ready (status=%u files_ready=%u)",
            src_node_id, (uint32)lrcv->session->kernel->db.status,
            (uint32)__atomic_load_n(&kernel->redo_source_ctx.files_ready, __ATOMIC_ACQUIRE));
        return lrcv;
    }

    if (db_dual_cluster_enabled(lrcv->session) && DB_IS_CLUSTER(lrcv->session) && !DB_IS_PRIMARY(&kernel->db)) {
        if (lrcv_file_init(lrcv) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] stream %u lrcv_file_init failed (status=%u files_ready=%u phase=%u)",
                src_node_id, (uint32)lrcv->session->kernel->db.status,
                (uint32)__atomic_load_n(&kernel->redo_source_ctx.files_ready, __ATOMIC_ACQUIRE),
                kernel->db.ctrl.core.redo_build_phase);
            return NULL;
        }
        return lrcv;
    }

    /* initialize per-stream log file group state */
    logfile_set_t *file_set = LOGFILE_SET(lrcv->session, src_node_id);
    dtc_node_ctrl_t *node_ctrl = dtc_get_ctrl(lrcv->session, src_node_id);
    lrcv->file_set = file_set;
    if (src_node_id == kernel->id) {
        lrcv->stream_curr_file = kernel->redo_ctx.curr_file;
        lrcv->stream_active_file = kernel->redo_ctx.active_file;
        lrcv->stream_logfile_hwm = kernel->redo_ctx.logfile_hwm;
        lrcv->stream_free_size = kernel->redo_ctx.free_size;
        lrcv->stream_curr_point = kernel->redo_ctx.curr_point;
    } else {
        file_set->logfile_hwm = node_ctrl->log_hwm;
        file_set->log_count = node_ctrl->log_count;
        for (uint32 h = 0; h < OG_MAX_LOG_FILES; h++) {
            lrcv->stream_handle[h] = -1;
        }
        /*
         * Bind per-node ctrl pointers and open the source node's log files so
         * the receiver can write this stream's redo into the correct file
         * group.  File heads are derived from the node ctrl / replay point
         * instead of being read from the device: DSS-backed devices may not
         * support the byte-scanned head read, and the node ctrl already
         * carries the authoritative rst_id/asn/write position.
         */
        for (uint32 i = 0; i < file_set->logfile_hwm; i++) {
            log_file_t *file = &file_set->items[i];
            file->ctrl = (log_file_ctrl_t *)db_get_log_ctrl_item(lrcv->session->kernel->db.ctrl.pages, i,
                                                                 sizeof(log_file_ctrl_t),
                                                                 lrcv->session->kernel->db.ctrl.log_segment,
                                                                 src_node_id);
            if (LOG_IS_DROPPED(file->ctrl->flg)) {
                continue;
            }

            /* same not-used rule as dtc_log_file_not_used */
            bool32 not_used = OG_FALSE;
            if (node_ctrl->log_first <= node_ctrl->log_last) {
                not_used = (i < node_ctrl->log_first || i > node_ctrl->log_last);
            } else {
                not_used = (i < node_ctrl->log_first && i > node_ctrl->log_last);
            }
            /*
             * Open into the receiver's own handle array: the file structs of a
             * remote node are shared with the archiver / dtc recovery, so the
             * receiver must not touch their handles (avoid double close).
             */
            lrcv->stream_handle[i] = -1;
            if (cm_open_device(file->ctrl->name, file->ctrl->type, knl_io_flag(lrcv->session),
                               &lrcv->stream_handle[i]) != OG_SUCCESS) {
                OG_LOG_RUN_WAR("[Log Receiver] failed to open stream log file=%s for src node %u",
                               file->ctrl->name, src_node_id);
                continue;
            }

            /*
             * If the file head was not yet initialized (dtc recovery normally
             * loads the real heads during open), derive it from the replay
             * point so the prepare logic has a consistent current file.
             */
            if (not_used) {
                /*
                 * Keep the head loaded by dtc recovery (it may carry the real
                 * rst_id/asn/write_pos of a previously used file); the receiver
                 * only writes to the current file and re-initializes heads on
                 * log switch.
                 */
                continue;
            }
            /* Keep the CURRENT end rebuilt by log_load() before reception. */
            if (i == node_ctrl->log_last &&
                (file->head.asn == 0 || file->head.asn != node_ctrl->lrp_point.asn) &&
                !(lrcv_uses_source_points(lrcv) && file->head.block_size != 0)) {
                /*
                 * Prefer the REAL on-disk head: the BUILD snapshot writes the
                 * remote node's redo into this file group, so write_pos/asn
                 * must continue from the actual data end.  Resetting write_pos
                 * to the head size would make the receiver overwrite the
                 * build data from block 1 and desync the redo replay read
                 * point.  Fall back to the ctrl-derived values only when the
                 * device head cannot be read (e.g. ULOG-addressed DBStor).
                 */
                log_file_head_t disk_head;
                errno_t err = memset_sp(&disk_head, sizeof(disk_head), 0, sizeof(disk_head));
                knl_securec_check(err);
                int32 head_size = (int32)CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
                if (file->ctrl->type != DEV_TYPE_ULOG) {
                    /*
                     * The device layer requires a 512-byte aligned buffer;
                     * a stack struct is not guaranteed to be aligned, so read
                     * into a scratch aligned buffer first.  The recv buffer
                     * is free here: the receiver processes messages strictly
                     * one at a time and this is the bind path (no batch is
                     * being read concurrently).
                     */
                    aligned_buf_t *head_buf = &lrcv->recv_buf.read_buf;
                    if (cm_read_device(file->ctrl->type, lrcv->stream_handle[i], 0, head_buf->aligned_buf,
                                       head_size) == OG_SUCCESS) {
                        err = memcpy_sp(&disk_head, sizeof(disk_head), head_buf->aligned_buf, sizeof(disk_head));
                        knl_securec_check(err);
                    } else {
                        err = memset_sp(&disk_head, sizeof(disk_head), 0, sizeof(disk_head));
                        knl_securec_check(err);
                    }
                }
                if (disk_head.asn != 0 && disk_head.block_size != 0) {
                    file->head = disk_head;
                } else {
                    file->head.rst_id = node_ctrl->lrp_point.rst_id;
                    file->head.asn = node_ctrl->lrp_point.asn;
                    file->head.block_size = file->ctrl->block_size;
                    if (file->ctrl->type == DEV_TYPE_ULOG) {
                        file->head.write_pos = 0;
                    } else {
                        file->head.write_pos =
                            CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
                    }
                }
            }
            OG_LOG_RUN_INF("[Log Receiver] stream %u logfile %s head [%u-%u] write_pos %llu",
                           src_node_id, file->ctrl->name, file->head.rst_id, file->head.asn,
                           (uint64)file->head.write_pos);
        }
        lrcv->stream_curr_file = node_ctrl->log_last;
        lrcv->stream_active_file = node_ctrl->log_first;
        lrcv->stream_logfile_hwm = file_set->logfile_hwm;
        lrcv->stream_free_size = 0;
        lrcv->stream_curr_point = node_ctrl->lrp_point;
    }
    cm_atomic_set((atomic_t *)&lrcv->stream_flushed_lfn, 0);

    for (uint32 i = 0; i < OG_MAX_LOG_FILES; i++) {
        lrcv->stream_file_last_lfn[i] = 0;
    }
    /*
     * Seed the per-file last-lfn map for files that still carry redo across
     * a reconnect.  An ACTIVE file rotated out by a previous receiver
     * session may still hold an un-applied tail; lrcv_recycle_file compares
     * this map against the applied point, and a zero seed would make every
     * file look already consumed and recycle it before replay finished
     * (redo loss).  The file scan is safe here: the receiver processes
     * messages strictly one at a time and this is the bind path (no batch is
     * being read concurrently).  ULOG files are LSN-addressed and have no
     * physical ring, so they never need recycling.
     *
     * On a standby, seed file watermarks from persisted LRP/RCY points instead
     * of scanning source-addressed files. A BUILD-origin file can have an
     * unpopulated prefix even after it becomes ACTIVE. Unknown watermarks stay
     * conservative until RCY passes the whole file. Other stream types retain
     * the scan used to recover their recycle watermarks.
     */
    for (uint32 i = 0; i < file_set->logfile_hwm; i++) {
        log_file_t *file = &file_set->items[i];
        if (file->ctrl == NULL ||
            (file->ctrl->status != LOG_FILE_ACTIVE && file->ctrl->status != LOG_FILE_CURRENT) ||
            file->ctrl->type == DEV_TYPE_ULOG) {
            continue;
        }
        /* Give a preempting connection the chance to stop bind-time point or
         * scan seeding before this context touches any more files. */
        if (lrcv_preempted(lrcv)) {
            return NULL;
        }
        uint64 file_last_lfn = 0;
        uint64 file_write_pos = 0;
        uint64 file_scn = 0;
        if (lrcv_uses_source_points(lrcv)) {
            lrcv_seed_file_last_lfn(lrcv, i);
            continue;
        }
        if (log_get_file_offset(lrcv->session, file->ctrl->name, &lrcv->recv_buf.read_buf,
                                &file_write_pos, &file_last_lfn, &file_scn) != OG_SUCCESS) {
            OG_LOG_RUN_WAR("[Log Receiver] failed to scan %s log file %s of stream %u at bind, "
                           "recycle deferred until the file is provably applied",
                           file->ctrl->status == LOG_FILE_CURRENT ? "current" : "active",
                           file->ctrl->name, lrcv->src_node_id);
            continue;
        }
        lrcv->stream_file_last_lfn[i] = file_last_lfn;
        OG_LOG_RUN_WAR("[RST-DIAG] bind-seed file %u %s %s status %d head [%u-%u] head_write_pos %llu "
                       "scan_pos %llu scan_lfn %llu (flush lfn %llu, lrp lfn %llu, rcy lfn %llu)",
                       i, file->ctrl->status == LOG_FILE_CURRENT ? "current" : "active", file->ctrl->name,
                       (int32)file->ctrl->status, file->head.rst_id, file->head.asn,
                       (uint64)file->head.write_pos, (uint64)file_write_pos, (uint64)file_last_lfn,
                       (uint64)lrcv->flush_point.lfn, (uint64)node_ctrl->lrp_point.lfn,
                       (uint64)node_ctrl->rcy_point.lfn);
        OG_LOG_RUN_INF("[Log Receiver] stream %u %s log file %s last lfn %llu",
                       lrcv->src_node_id, file->ctrl->status == LOG_FILE_CURRENT ? "current" : "active",
                       file->ctrl->name, (uint64)file_last_lfn);
    }

    OG_LOG_RUN_INF("[Log Receiver] stream bound: src_dbid %u src_node_id %u, file set hwm %u, "
                   "active %u current %u, lrp [%u-%u/%u/%llu]",
                   lrcv->src_dbid, lrcv->src_node_id, lrcv->stream_logfile_hwm, lrcv->stream_active_file,
                   lrcv->stream_curr_file, node_ctrl->lrp_point.rst_id, node_ctrl->lrp_point.asn,
                   node_ctrl->lrp_point.block_id, (uint64)node_ctrl->lrp_point.lfn);
    return lrcv;
}

static latch_t g_lrcv_failover_bind_latch;

static lrcv_context_t *lrcv_bind_stream_internal(lrcv_context_t *lrcv, rep_query_status_req_t *req)
{
    if (dtc_failover_active()) {
        OG_LOG_RUN_WAR("[Log Receiver] reject source during cluster failover");
        return NULL;
    }
    uint32 node_id = req->version < ST_VERSION_2 ? 0 : req->src_node_id;
    if (node_id >= OG_MAX_INSTANCES) {
        return lrcv_bind_stream_locked(lrcv, req); /* report the invalid source */
    }
    lrcv_mgr_t *mgr = &lrcv->session->kernel->lrcv_mgr;
    cm_latch_x(&mgr->bind_latch[node_id], lrcv->session->id, NULL);
    lrcv_context_t *result = lrcv_bind_stream_locked(lrcv, req);
    if (result == NULL) {
        if (lrcv->storage_generation != 0) {
            redo_source_end_write(lrcv->session, lrcv->src_node_id, lrcv->storage_generation);
            lrcv->storage_generation = 0;
        }
        cm_spin_lock(&mgr->lock, NULL);
        if (lrcv->stream_bound && !lrcv->taken_over && lrcv->src_node_id < OG_MAX_INSTANCES) {
            mgr->bound_mask &= ~((uint64)1 << lrcv->src_node_id);
        }
        lrcv->stream_bound = OG_FALSE;
        cm_spin_unlock(&mgr->lock);
    }
    cm_unlatch(&mgr->bind_latch[node_id], NULL);
    return result;
}

static lrcv_context_t *lrcv_bind_stream(lrcv_context_t *lrcv, rep_query_status_req_t *req)
{
    cm_latch_s(&g_lrcv_failover_bind_latch, lrcv->session->id, OG_FALSE, NULL);
    lrcv_context_t *result = lrcv_bind_stream_internal(lrcv, req);
    cm_unlatch(&g_lrcv_failover_bind_latch, NULL);
    return result;
}

status_t lrcv_failover_freeze(knl_session_t *session)
{
    /* Drain binds which passed the admission check before active was set. */
    cm_latch_x(&g_lrcv_failover_bind_latch, session->id, NULL);
    cm_unlatch(&g_lrcv_failover_bind_latch, NULL);
    date_t start = g_timer()->now;
    for (;;) {
        bool32 ready = OG_TRUE;
        for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
            lrcv_context_t *receiver = &session->kernel->lrcv_mgr.streams[i];
            if (receiver->stream_bound && receiver->session != NULL &&
                !__atomic_load_n(&receiver->failover_frozen, __ATOMIC_ACQUIRE)) {
                ready = OG_FALSE;
            }
        }
        if (ready) {
            return OG_SUCCESS;
        }
        if ((g_timer()->now - start) / MICROSECS_PER_SECOND >= DTC_SWITCH_DRAIN_TIMEOUT) {
            return OG_ERROR;
        }
        cm_sleep(10);
    }
}

/* The mailbox proves the durable extent. Check the actual batch at each
 * entry point so matching ASNs alone cannot hide a gap or a stale file. */
static bool32 lrcv_online_replay_entry(lrcv_context_t *lrcv, uint32 file_id, const redo_mb_file_t *range,
    const log_point_t *cursor, const log_point_t *limit)
{
    const log_file_t *file = &lrcv->private_file_set->items[file_id];
    uint32 block_size = file->ctrl->block_size;
    uint32 header_size = CM_CALC_ALIGN(sizeof(log_batch_t), block_size);
    aligned_buf_t *buf = &lrcv->recv_buf.read_buf;
    uint64 bytes = (uint64)(limit->block_id - cursor->block_id) * block_size;
    int64 offset = (int64)cursor->block_id * block_size;
    if (header_size > bytes || header_size > buf->buf_size ||
        cm_read_device(file->ctrl->type, lrcv->stream_handle[file_id], offset, buf->aligned_buf,
            header_size) != OG_SUCCESS) {
        return OG_FALSE;
    }
    log_batch_t *batch = (log_batch_t *)buf->aligned_buf;
    uint32 space = batch->space_size;
    if (space < header_size || space > bytes || space > buf->buf_size || space % block_size != 0 ||
        (space > header_size && cm_read_device(file->ctrl->type, lrcv->stream_handle[file_id], offset,
            buf->aligned_buf, space) != OG_SUCCESS)) {
        return OG_FALSE;
    }
    const log_point_t *start = &batch->head.point;
    log_point_t end;
    return batch->space_size == space && LOG_POINT_FILE_EQUAL(*start, *cursor) &&
        start->block_id == cursor->block_id && start->lfn == cursor->lfn + 1 &&
        lrcv_verify_checksum_batch(lrcv->session, batch, space, block_size, &end, OG_TRUE) == OG_SUCCESS &&
        end.lfn <= limit->lfn && lrcv_file_range_covers(range, start, &end);
}

static bool32 lrcv_online_replay_covered(lrcv_context_t *lrcv, const redo_mb_snapshot_t *snapshot,
    const log_point_t *rcy, const log_point_t *flush)
{
    if (!(snapshot->flags & REDO_MB_CONTINUOUS) || snapshot->reuse.prepared ||
        snapshot->file_hwm != lrcv->stream_logfile_hwm ||
        redo_mb_point_compare(flush, &snapshot->continuous_end) != 0 ||
        rcy->rst_id != flush->rst_id || rcy->asn == 0 || rcy->asn > flush->asn ||
        flush->asn - rcy->asn >= snapshot->file_hwm) {
        return OG_FALSE;
    }

    log_point_t cursor = *rcy;
    for (;;) {
        uint32 file_id = OG_INVALID_ID32;
        for (uint32 i = 0; i < snapshot->file_hwm; i++) {
            const redo_mb_file_t *range = &snapshot->files[i];
            if (!(range->flags & REDO_MB_FILE_READY) || range->rst_id != cursor.rst_id ||
                range->asn != cursor.asn) {
                continue;
            }
            if (file_id != OG_INVALID_ID32) {
                return OG_FALSE;
            }
            file_id = i;
        }
        if (file_id == OG_INVALID_ID32) {
            return OG_FALSE;
        }
        const redo_mb_file_t *range = &snapshot->files[file_id];
        const log_file_t *file = &lrcv->private_file_set->items[file_id];
        uint32 block_size = file->ctrl->block_size;
        if ((range->flags & REDO_MB_FILE_EMPTY) || block_size == 0 ||
            lrcv->stream_handle[file_id] == OG_INVALID_HANDLE || !LOG_POINT_FILE_EQUAL(file->head, cursor)) {
            return OG_FALSE;
        }
        if (cursor.asn != rcy->asn) {
            cursor.block_id = CM_CALC_ALIGN(sizeof(log_file_head_t), block_size) / block_size;
        }
        log_point_t limit = cursor;
        limit.block_id = range->committed_end;
        limit.lfn = range->last_lfn;
        if (cursor.asn == flush->asn) {
            return lrcv_file_range_covers(range, &cursor, flush) &&
                lrcv_online_replay_entry(lrcv, file_id, range, &cursor, flush);
        }
        if (!(range->flags & REDO_MB_FILE_SEALED) || range->last_lfn >= flush->lfn ||
            cursor.block_id < range->valid_begin || cursor.block_id > range->committed_end) {
            return OG_FALSE;
        }
        if (cursor.block_id == limit.block_id ? cursor.lfn != limit.lfn :
            !lrcv_online_replay_entry(lrcv, file_id, range, &cursor, &limit)) {
            return OG_FALSE;
        }
        cursor.asn++;
        cursor.lfn = range->last_lfn;
    }
}

static bool32 lrcv_local_replay_covered(lrcv_context_t *lrcv, const log_point_t *rcy, const log_point_t *flush)
{
    if (!(db_dual_cluster_enabled(lrcv->session) && DB_IS_CLUSTER(lrcv->session)) || rcy->asn == 0 || rcy->lfn >= flush->lfn) {
        return OG_FALSE;
    }
    if (redo_source_uses_recovery_lrp(lrcv->session)) {
        if (lrcv->mailbox == NULL || lrcv->private_file_set == NULL) {
            return OG_FALSE;
        }
        /* The bound receiver owns this source. Keep its published file
         * layout fixed until all entry points have been checked. */
        cm_latch_x(&lrcv->publish_latch, lrcv->session->id, NULL);
        bool32 covered = lrcv->publish_revision == lrcv->published_revision &&
            lrcv_online_replay_covered(lrcv, lrcv->mailbox, rcy, flush);
        cm_unlatch(&lrcv->publish_latch, NULL);
        if (!covered) {
            cm_reset_error();
        } else {
            OG_LOG_RUN_INF("[Log Receiver] stream %u verified local online redo from RCY %llu to flush %llu",
                lrcv->src_node_id, (unsigned long long)rcy->lfn, (unsigned long long)flush->lfn);
        }
        return covered;
    }
    arch_ctrl_t *arch_ctrl = arch_get_archived_log_info(lrcv->session, rcy->rst_id,
        rcy->asn, ARCH_DEFAULT_DEST, lrcv->src_node_id);
    return arch_ctrl != NULL && arch_ctrl->blocks > 0;
}

static status_t lrcv_process_query_status(lrcv_context_t **lrcv_ptr, rep_query_status_req_t *req)
{
    lrcv_context_t *lrcv = *lrcv_ptr;
    bool32 is_dual_cluster = db_dual_cluster_enabled(lrcv->session);
    database_t *db = &lrcv->session->kernel->db;
    char *buf = lrcv->send_buf.read_buf.aligned_buf;
    rep_msg_header_t *msg_hdr = (rep_msg_header_t *)buf;
    rep_query_status_resp_t *resp = (rep_query_status_resp_t *)(buf + sizeof(rep_msg_header_t));
    knl_instance_t *kernel = lrcv->session->kernel;
    cluster_view_t view = { 0 };
    status_t status;
    bool32 is_building_cascaded = OG_FALSE;

    if (is_dual_cluster) {
        lrcv = lrcv_bind_stream(lrcv, req);
        if (lrcv == NULL) {
            return OG_ERROR;
        }
    } else {
        lrcv->stream_bound = OG_FALSE;
        lrcv->src_node_id = kernel->id;
        lrcv->stream_curr_point = kernel->redo_ctx.curr_point;
    }
    *lrcv_ptr = lrcv;

    lrcv->peer_supports_route = is_dual_cluster && DB_IS_CLUSTER(lrcv->session) && lrcv->stream_bound &&
        DB_IS_PHYSICAL_STANDBY(db) && !req->is_standby && req->version >= ST_VERSION_4;
    if (lrcv->peer_supports_route) {
        rc_get_cluster_view(&view, OG_FALSE);
        (void)lrcv_recovery_route_ready(lrcv->session, &view, NULL);
        resp->standby_node_id = kernel->id;
        resp->standby_view_stable = view.is_stable;
        resp->standby_alive_bitmap = view.bitmap;
        resp->standby_view_version = view.version;
        resp->standby_cluster_epoch = kernel->db.ctrl.core.cluster_epoch;
    }

    lrcv->peer_repl_port = req->repl_port;
    lrcv->peer_role = req->is_standby ? PEER_STANDBY : PEER_PRIMARY;

    if (DB_IS_CASCADED_PHYSICAL_STANDBY(db) && lrcv->role_spec_building) {
        is_building_cascaded = OG_TRUE;
    }

    lrcv->dbid = req->dbid;
    lrcv->primary_curr_point = req->curr_point;
    lrcv->primary_resetlog = req->rst_log;
    lrcv->primary_reset_log_scn = req->reset_log_scn;

    /*
     * Report ready while the database is still below OPEN when a cluster
     * physical standby is mid-recovery (BUILD STANDBY / startup catch-up):
     * the replay threads are already consuming the current redo files and
     * wait for the receiver to append the primary's live redo.  If the
     * receiver keeps answering "not ready" here, the primary's log sender
     * stays in QUERYING forever and never ships the redo that recovery is
     * waiting for (deadlock observed right after BUILD STANDBY DATABASE).
     * lrcv_prepare_log_files resumes reception from the persisted source LRP
     * point. Recovery independently resumes reading from the persisted source
     * RCP point and checks LFN continuity, so making the stream ready early is
     * safe without translating either point from local file contents.
     */
    if ((db->status != DB_STATUS_OPEN && !lrcv_standby_recovery_active(lrcv->session, lrcv->src_node_id)) ||
        (is_building_cascaded && lrcv->peer_role == PEER_PRIMARY)) {
        resp->is_ready = OG_FALSE;
    } else {
        if (lrcv_resetlog_check(lrcv, req) == OG_SUCCESS) {
            if (lrcv_prepare_log_files(lrcv, req, is_dual_cluster) == OG_SUCCESS) {
                resp->is_ready = OG_TRUE;
                resp->flush_point = lrcv->flush_point;
                lrcv_fill_peer_flush_point(lrcv, &resp->flush_point);
                resp->rcy_point = is_dual_cluster ?
                    lrcv_get_node_ctrl(lrcv)->rcy_point : kernel->redo_ctx.curr_replay_point;
                resp->replay_lsn = is_dual_cluster ?
                    (uint64)lrcv_get_node_ctrl(lrcv)->lsn : (uint64)lrcv->session->kernel->lsn;
                lrcv->status = LRCV_PREPARE;
                lrcv->reconnected = OG_TRUE;

                if (lrcv->private_file_set == NULL) {
                    lrcv_try_save_dbid(lrcv);
                    lrcv_try_change_db_role(lrcv);
                }
            } else {
                OG_LOG_RUN_ERR("[Log Receiver] Failed to prepare log files");
                resp->is_ready = OG_FALSE;
            }
        } else {
            OG_LOG_RUN_ERR("[Log Receiver] Failed to check reset log");
            return OG_ERROR;
        }
    }

    resp->is_building_cascaded = is_building_cascaded;
    resp->is_building = lrcv->is_building;
    resp->local_replay_covered = resp->is_ready && lrcv_local_replay_covered(lrcv, &resp->rcy_point, &resp->flush_point);
    msg_hdr->size = sizeof(rep_msg_header_t) + REP_QUERY_STATUS_RESP_V2_SIZE;
    if (req->version >= ST_VERSION_3 && is_dual_cluster) {
        dtc_node_ctrl_t *node = lrcv_get_node_ctrl(lrcv);
        resp->redo_build_id = resp->is_ready && node->redo_build_id == db->ctrl.core.redo_build_id ?
            node->redo_build_id : 0;
        msg_hdr->size = sizeof(rep_msg_header_t) + (lrcv->peer_supports_route ?
            sizeof(rep_query_status_resp_t) : REP_QUERY_STATUS_RESP_V3_SIZE);
    }
    msg_hdr->type = REP_QUERY_STATUS_RESP;

    /*
     * Re-check the latch before answering: everything above (the stream bind
     * scans every log file, the reset-log check and the flush-point report)
     * can take hundreds of milliseconds, which is plenty of time for a newer
     * connection to preempt this context.  Answering now would write through a
     * connection this thread no longer owns -- the original crash.
     */
    if (lrcv_preempted(lrcv)) {
        return OG_ERROR;
    }

    status = cs_write_stream(lrcv->pipe, buf, msg_hdr->size,
                             (int32)cm_atomic_get(&lrcv->session->kernel->attr.repl_pkg_size));
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to send query status response to primary");
    }
    return status;
}

status_t lrcv_buf_alloc(knl_session_t *session, lrcv_context_t *lrcv)
{
    if (lrcv->para_channel != NULL) {
        return OG_SUCCESS; /* channel control frames are fixed-size; no serial batch/compression buffers */
    }
    uint32 log_size = (uint32)LOG_LGWR_BUF_SIZE(session); /* LOG_LGWR_BUF_SIZE(session) <= 64M, cannot overflow */
    uint32 buf_size;

    if (lrcv->recv_buf.read_buf.alloc_buf != NULL) {
        return OG_SUCCESS;
    }

    buf_size = log_size + SIZE_K(4);
    if (cm_aligned_malloc((int64)buf_size, "lrcv recv buffer", &lrcv->recv_buf.read_buf) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to alloc recv buffer with size %u", buf_size);
        return OG_ERROR;
    }
    lrcv->recv_buf.illusion_count = 0;
    lrcv->recv_buf.read_pos = 0;
    lrcv->recv_buf.write_pos = 0;

    lrcv->d_ctx.zstd_dctx = ZSTD_createDCtx();
    lrcv->d_ctx.buf_size = (uint32)LZ4_compressBound((int32)log_size) + SIZE_K(4);
    lrcv->d_ctx.data_size = 0;
    if (cm_aligned_malloc((int64)lrcv->d_ctx.buf_size, "lrcv compressed buffer",
                          &lrcv->d_ctx.compressed_buf) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to alloc compressed buffer with size %u", lrcv->d_ctx.buf_size);
        cm_aligned_free(&lrcv->recv_buf.read_buf);
        return OG_ERROR;
    }

    buf_size = SIZE_K(64);
    if (cm_aligned_malloc((int64)buf_size, "lrcv send buffer", &lrcv->send_buf.read_buf) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to alloc send buffer with size %u", buf_size);
        cm_aligned_free(&lrcv->recv_buf.read_buf);
        cm_aligned_free(&lrcv->d_ctx.compressed_buf);
        return OG_ERROR;
    }
    lrcv->send_buf.illusion_count = 0;
    lrcv->send_buf.read_pos = 0;
    lrcv->send_buf.write_pos = 0;

    buf_size = SIZE_M(1);
    if (cm_aligned_malloc((int64)buf_size, "lrcv extend buffer", &lrcv->extend_buf.read_buf) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to alloc extend buffer with size %u", buf_size);
        cm_aligned_free(&lrcv->recv_buf.read_buf);
        cm_aligned_free(&lrcv->send_buf.read_buf);
        cm_aligned_free(&lrcv->d_ctx.compressed_buf);
        return OG_ERROR;
    }
    lrcv->extend_buf.illusion_count = 0;
    lrcv->extend_buf.read_pos = 0;
    lrcv->extend_buf.write_pos = 0;

    return OG_SUCCESS;
}

static status_t lrcv_process_switch_response(lrcv_context_t *lrcv, rep_switch_resp_t *resp)
{
    switch_ctrl_t *ctrl = &lrcv->session->kernel->switch_ctrl;

    cm_spin_lock(&lrcv->lock, NULL);
    if (lrcv->state != REP_STATE_WAITING_DEMOTE) {
        cm_spin_unlock(&lrcv->lock);
        OG_LOG_RUN_INF("[Log Receiver] ignore switchover response message from primary");
        return OG_SUCCESS;
    }

    if (resp->state != REP_STATE_PROMOTE_APPROVE) {
        lrcv->state = REP_STATE_REJECTED;
        cm_spin_unlock(&lrcv->lock);
        OG_LOG_RUN_INF("[Log Receiver] switchover request is rejected by primary");
        return OG_SUCCESS;
    }

    OG_LOG_RUN_INF("[Log Receiver] received switchover response message from primary");

    cm_spin_lock(&ctrl->lock, NULL);
    ctrl->request = SWITCH_REQ_PROMOTE;
    cm_spin_unlock(&ctrl->lock);

    lrcv->state = REP_STATE_STANDBY_PROMOTING;
    cm_spin_unlock(&lrcv->lock);

    return OG_SUCCESS;
}

static status_t lrcv_process_abr_req(lrcv_context_t *lrcv, rep_abr_req_t *abr_req)
{
    char *buf = lrcv->send_buf.read_buf.aligned_buf;
    rep_msg_header_t *msg_hdr = (rep_msg_header_t *)buf;
    rep_abr_resp_t *abr_resp = (rep_abr_resp_t *)(buf + sizeof(rep_msg_header_t));
    uint32 page_offset = sizeof(rep_msg_header_t) + sizeof(rep_abr_resp_t);
    page_id_t page_id;
    status_t status;
    errno_t err;

    page_id.file = abr_req->file;
    page_id.page = abr_req->page;

    msg_hdr->size = page_offset + abr_req->blk_size;
    msg_hdr->type = REP_ABR_RESP;

    abr_resp->lsnd_id = abr_req->lsnd_id;
    abr_resp->file = abr_req->file;
    abr_resp->page = abr_req->page;

    if (abr_req->blk_size != lrcv->session->kernel->attr.page_size) {
        OG_LOG_RUN_ERR("[Log Receiver] receives invalid ABR message, request page size is %u, default page size is %u",
                       abr_req->blk_size, lrcv->session->kernel->attr.page_size);
        return OG_ERROR;
    }

    if (abr_wait_paral_rcy_compelte(lrcv->session) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (buf_read_page(lrcv->session, page_id, LATCH_MODE_S, ENTER_PAGE_NORMAL) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] ABR standby failed to read page [%u-%u]", page_id.file, page_id.page);
        return OG_ERROR;
    }
    err = memcpy_sp(buf + page_offset, (uint32)lrcv->send_buf.read_buf.buf_size - page_offset, lrcv->session->curr_page,
                    abr_req->blk_size);
    knl_securec_check(err);
    buf_leave_page(lrcv->session, OG_FALSE);

    status = cs_write_stream(lrcv->pipe, buf, msg_hdr->size,
                             (int32)cm_atomic_get(&lrcv->session->kernel->attr.repl_pkg_size));
    OG_LOG_RUN_INF("[Log Receiver] send ABR response to primary for file %u page %u with lsnd id %u status %d",
                   abr_req->file, abr_req->page, abr_req->lsnd_id, status);
    return status;
}

status_t lrcv_para_receive_control(lrcv_context_t *receiver, const rep_abr_req_t *request)
{
    if (!para_log_dual_cluster_enabled(receiver->session) ||
        request->blk_size != receiver->session->kernel->attr.page_size) {
        return OG_ERROR;
    }
    uint32 size = sizeof(rep_msg_header_t) + sizeof(rep_abr_resp_t) + request->blk_size;
    OG_RETURN_IFERR(cm_aligned_malloc(size, "parallel ABR response", &receiver->send_buf.read_buf));
    rep_abr_req_t copy = *request;
    status_t status = lrcv_process_abr_req(receiver, &copy);
    cm_aligned_free(&receiver->send_buf.read_buf);
    return status;
}

static bool32 lrcv_recovery_route_ready(knl_session_t *session, cluster_view_t *view, bool32 *full_restart)
{
    knl_instance_t *kernel = session->kernel;
    if (full_restart != NULL) {
        *full_restart = OG_FALSE;
    }
    if (!db_dual_cluster_enabled(session) || !DB_IS_CLUSTER(session) ||
        !DB_IS_PHYSICAL_STANDBY(&kernel->db)) {
        return OG_FALSE;
    }
    /* Before CMS initialization, the zero view is unknown. Advertising it as
     * stable makes a sender reject the connection before files become ready. */
    if (view->version == 0 && view->bitmap == 0) {
        view->is_stable = OG_FALSE;
    }
    if (DB_CLUSTER_NO_CMS || view->is_stable || kernel->db.status < DB_STATUS_MOUNT ||
        !__atomic_load_n(&kernel->redo_source_ctx.files_ready, __ATOMIC_ACQUIRE)) {
        return OG_FALSE;
    }

    const reform_info_t *info = &g_rc_ctx->info;
    const drc_part_mngr_t *parts = &g_drc_res_ctx.part_mngr;
    if (view->version != info->next_version) {
        return OG_FALSE;
    }
    if (rc_is_full_restart() && rc_is_master() && g_rc_ctx->status == REFORM_MOUNTING &&
        parts->inited && g_drc_res_ctx.instance_num == 1 && kernel->id < 64) {
        /* drc_start_one_master installed exclusive ownership before MOUNTING.
         * The first node must receive every source before other nodes can join. */
        view->bitmap = (uint64)1 << kernel->id;
        if (full_restart != NULL) {
            *full_restart = OG_TRUE;
        }
        return OG_TRUE;
    }
    return kernel->db.status == DB_STATUS_OPEN && g_rc_ctx->status == REFORM_RECOVERING &&
        parts->remaster_status == REMASTER_DONE &&
        parts->remaster_mngr.reform_info.trigger_version == info->trigger_version &&
        info->reform_list[REFORM_LIST_ABORT].inst_id_count != 0 &&
        info->reform_list[REFORM_LIST_JOIN].inst_id_count == 0 &&
        info->reform_list[REFORM_LIST_LEAVE].inst_id_count == 0;
}

void lrcv_para_peer_view(knl_session_t *session, para_repl_channel_resp_t *response)
{
    cluster_view_t view = {0};
    rc_get_cluster_view(&view, OG_FALSE);
    (void)lrcv_recovery_route_ready(session, &view, NULL);
    response->receiver_node_id = session->kernel->id;
    response->receiver_epoch = session->kernel->db.ctrl.core.cluster_epoch;
    response->receiver_bitmap = view.bitmap;
    response->receiver_view_version = view.version;
    response->receiver_view_stable = view.is_stable;
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    response->receiver_sources = __atomic_load_n(&ctx->para_live_sources, __ATOMIC_ACQUIRE);
    response->receiver_complete_frontier = __atomic_load_n(&ctx->para_complete_frontier, __ATOMIC_ACQUIRE);
    response->receiver_finals = 0;
    uint64 primary_version = response->request.identity.primary_view_version;
    for (uint32 node = 0; primary_version != 0 && node < session->kernel->db.ctrl.core.node_count; node++) {
        if (__atomic_load_n(&ctx->para_final_version[node], __ATOMIC_ACQUIRE) == primary_version) {
            response->receiver_finals |= UINT64_C(1) << node;
        }
    }
}

status_t lrcv_process_route_probe_with_buffer(lrcv_context_t *lrcv, uint32 type,
    const rep_route_probe_req_t *req, char *response_buffer)
{
    if (!(db_dual_cluster_enabled(lrcv->session) && DB_IS_CLUSTER(lrcv->session)) ||
        (type != REP_ROUTE_PROBE_REQ && type != REP_ROUTE_REBALANCE_PROBE_REQ) || response_buffer == NULL) {
        return OG_ERROR;
    }
    rep_msg_header_t *resp_hdr = (rep_msg_header_t *)response_buffer;
    bool32 rebalance_probe = (type == REP_ROUTE_REBALANCE_PROBE_REQ);
    rep_route_probe_resp_t *resp = NULL;
    rep_route_recovery_probe_resp_t *recovery_resp = NULL;
    rep_route_rebalance_probe_resp_t *rebalance_resp = NULL;
    uint64 *source_stream_bitmap = NULL;
    uint64 *view_version = NULL;
    if (rebalance_probe) {
        rebalance_resp = (rep_route_rebalance_probe_resp_t *)
            (response_buffer + sizeof(rep_msg_header_t));
        errno_t rebalance_err = memset_sp(rebalance_resp, sizeof(*rebalance_resp), 0,
                                           sizeof(*rebalance_resp));
        knl_securec_check(rebalance_err);
        resp = &rebalance_resp->route;
        source_stream_bitmap = &rebalance_resp->source_stream_bitmap;
        view_version = &rebalance_resp->view_version;
    } else {
        recovery_resp = (rep_route_recovery_probe_resp_t *)
            (response_buffer + sizeof(rep_msg_header_t));
        knl_securec_check(memset_sp(recovery_resp, sizeof(*recovery_resp), 0, sizeof(*recovery_resp)));
        resp = &recovery_resp->route;
    }
    knl_instance_t *kernel = lrcv->session->kernel;
    lrcv_mgr_t *mgr = &kernel->lrcv_mgr;
    cluster_view_t view = { 0 };

    errno_t err = memset_sp(resp, sizeof(*resp), 0, sizeof(*resp));
    knl_securec_check(err);
    rc_get_cluster_view(&view, OG_FALSE);
    /* An aborted owner has already been fenced when remaster finishes.
     * Recovery may need its replacement RFS to publish a newer drain
     * certificate. Waiting for REFORM_DONE here creates a cycle. */
    bool32 recovery_ready = !rebalance_probe && lrcv_recovery_route_ready(lrcv->session, &view,
        &recovery_resp->full_restart);
    if (recovery_resp != NULL) {
        recovery_resp->view_version = view.version;
        recovery_resp->recovery_ready = recovery_ready;
    }
    resp->standby_dbid = kernel->db.ctrl.core.dbid;
    resp->standby_node_id = kernel->id;
    resp->cluster_epoch = kernel->db.ctrl.core.cluster_epoch;
    resp->alive_bitmap = view.bitmap;
    resp->view_stable = view.is_stable;
    resp->is_physical_standby = DB_IS_PHYSICAL_STANDBY(&kernel->db);
    resp->is_ready = OG_FALSE;
    if (view_version != NULL) {
        *view_version = view.version;
    }

    if (db_dual_cluster_enabled(lrcv->session) && DB_IS_CLUSTER(lrcv->session) && resp->is_physical_standby &&
        ((kernel->db.status == DB_STATUS_OPEN && view.is_stable) || recovery_ready) &&
        (!rebalance_probe || (!DB_CLUSTER_NO_CMS && g_rc_ctx->status == REFORM_DONE)) &&
        !dtc_failover_active() && !dtc_switch_in_progress() &&
        req->src_node_id < kernel->db.ctrl.core.node_count &&
        kernel->id < 64 && (view.bitmap & ((uint64)1 << kernel->id)) != 0 &&
        req->src_dbid == kernel->db.ctrl.core.dbid) {
        if (para_log_dual_cluster_enabled(lrcv->session)) {
            uint64 sources = para_repl_receiver_sources(lrcv->session);
            resp->active_stream_count = (uint32)__builtin_popcountll(sources);
            if (source_stream_bitmap != NULL) {
                *source_stream_bitmap = sources;
            }
        } else {
            cm_spin_lock(&mgr->lock, NULL);
            for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
                lrcv_context_t *stream = &mgr->streams[i];
                if (stream->stream_bound && !stream->taken_over && stream->src_dbid == req->src_dbid &&
                    (stream->status == LRCV_PREPARE || stream->status == LRCV_READY)) {
                    resp->active_stream_count++;
                    if (source_stream_bitmap != NULL && stream->src_node_id < 64) {
                        *source_stream_bitmap |= ((uint64)1 << stream->src_node_id);
                    }
                }
            }
            cm_spin_unlock(&mgr->lock);
        }
        resp->is_ready = OG_TRUE;
        if (rebalance_resp != NULL) {
            dtc_node_ctrl_t saved;
            if (redo_mailbox_read_node(lrcv->session, req->src_node_id, &saved) == OG_SUCCESS) {
                rebalance_resp->contflush_point = saved.rcy_point;
            } else {
                cm_reset_error();
                resp->is_ready = OG_FALSE;
            }
        }
    }

    resp_hdr->size = sizeof(rep_msg_header_t) + (rebalance_probe ?
        sizeof(rep_route_rebalance_probe_resp_t) :
        (recovery_ready ? sizeof(rep_route_recovery_probe_resp_t) : sizeof(rep_route_probe_resp_t)));
    resp_hdr->type = rebalance_probe ? REP_ROUTE_REBALANCE_PROBE_RESP : REP_ROUTE_PROBE_RESP;
    if (cs_write_stream(lrcv->pipe, response_buffer, resp_hdr->size,
                        (int32)cm_atomic_get((atomic_t *)&kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t lrcv_process_route_probe(lrcv_context_t *lrcv, uint32 type, const rep_route_probe_req_t *req)
{
    return lrcv_process_route_probe_with_buffer(lrcv, type, req, lrcv->send_buf.read_buf.aligned_buf);
}

static status_t lrcv_process_message(lrcv_context_t **lrcv_ptr)
{
    lrcv_context_t *lrcv = *lrcv_ptr;
    char *extend_buf = lrcv->extend_buf.read_buf.aligned_buf;

    /*
     * A preempted connection may still have messages buffered (the socket
     * shutdown only stops further reads); every one of them belongs to a
     * stream this context no longer owns, so drop the whole message path here
     * instead of letting it write redo or answer the peer.
     */
    if (lrcv_preempted(lrcv)) {
        return OG_ERROR;
    }

    switch (lrcv->header.type) {
        case REP_BATCH_REQ: {
            /* The remaining batches in the message queue should be discarded */
            if (SECUREC_UNLIKELY(lrcv->wait_info.waiting)) {
                break;
            }

            bool32 is_dual_cluster = db_dual_cluster_enabled(lrcv->session);
            log_batch_t *resume_batch = (log_batch_t *)lrcv->recv_buf.read_buf.aligned_buf;
            if (is_dual_cluster && !lrcv_switch_resume_allowed(lrcv, &resume_batch->head.point)) {
                OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                    "[Log Receiver] switch-wait resume fence discards stream=%u batch=%u-%u/%u/%llu "
                    "fence=%u-%u/%u/%llu",
                    lrcv->src_node_id, resume_batch->head.point.rst_id, resume_batch->head.point.asn,
                    resume_batch->head.point.block_id, (unsigned long long)resume_batch->head.point.lfn,
                    lrcv->wait_info.resume_point.rst_id, lrcv->wait_info.resume_point.asn,
                    lrcv->wait_info.resume_point.block_id,
                    (unsigned long long)lrcv->wait_info.resume_point.lfn);
                break;
            }
            bool32 clearing_resume = is_dual_cluster && lrcv->wait_info.resume_pending;
            if (lrcv_process_batch(lrcv, is_dual_cluster) != OG_SUCCESS) {
                return OG_ERROR;
            }

            if (SECUREC_UNLIKELY(lrcv->wait_info.waiting)) {
                if (lrcv_send_switch_wait(lrcv) != OG_SUCCESS) {
                    return OG_ERROR;
                }
                break;
            }
            if (clearing_resume) {
                lrcv->wait_info.resume_pending = OG_FALSE;
                OG_LOG_RUN_INF("[Log Receiver] switch-wait resumed stream=%u at %u-%u/%u/%llu",
                               lrcv->src_node_id, resume_batch->head.point.rst_id,
                               resume_batch->head.point.asn, resume_batch->head.point.block_id,
                               (unsigned long long)resume_batch->head.point.lfn);
            }

            if (!is_dual_cluster) {
                if (lrcv_send_batch_ack(lrcv) != OG_SUCCESS) {
                    return OG_ERROR;
                }
                break;
            }

            if (lrcv->pend_cnt < g_lrcv_pend_ack_max) {
                rep_batch_req_t *pend_req = (rep_batch_req_t *)lrcv->extend_buf.read_buf.aligned_buf;
                /*
                 * A rewind batch can be durable in its source file while the
                 * stream-wide receive watermark remains ahead.  Persist the
                 * batch end that actually reached the file; the ACK response
                 * still reports the monotonic stream flush point below.
                 */
                lrcv->pend_point[lrcv->pend_cnt] = pend_req->log_point;
                lrcv->pend_scn[lrcv->pend_cnt] = lrcv->flush_scn;
                lrcv->pend_cnt++;
            }
            if (lrcv->pend_cnt >= g_lrcv_pend_ack_max) {
                if (lrcv_flush_pending_acks(lrcv) != OG_SUCCESS) {
                    return OG_ERROR;
                }
            }
            break;
        }

        case REP_QUERY_STATUS_REQ: {
            rep_query_status_req_t *rep_query_status_req = (rep_query_status_req_t *)extend_buf;
            if (lrcv_process_query_status(lrcv_ptr, rep_query_status_req) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        }

        case REP_ROUTE_PROBE_REQ:
        case REP_ROUTE_REBALANCE_PROBE_REQ: {
            OG_RETURN_IFERR(lrcv_process_route_probe(lrcv, lrcv->header.type,
                (const rep_route_probe_req_t *)extend_buf));
            break;
        }

        case REP_HEART_BEAT_REQ: {
            /*
             * Drain certificate: since version ST_VERSION_2 the heart beat
             * request carries {curr_lsn, drained}.  A drained certificate
             * promises that all redo with lsn <= curr_lsn has been generated
             * and already delivered to this standby, so the per-stream LSN
             * frontier can be pushed forward.  Red line: only update the
             * frontier after this stream's redo has been flushed, which is
             * guaranteed here because heart beats are processed after all
             * preceding batches have been flushed synchronously.
             */
            if (db_dual_cluster_enabled(lrcv->session) && lrcv->header.size > sizeof(rep_msg_header_t)) {
                rep_hb_req_t *hb_req = (rep_hb_req_t *)extend_buf;
                /* Data and file heads must be visible before the shared
                 * blackboard observation; this also drains the async writer.
                 * Publish the latest observation, including drained=false;
                 * the replay consumer owns caching and EOF activation. */
                if (lrcv->storage_generation != 0 && g_lrcv_skip_disk_flush == 0) {
                    if (lrcv_flush_pending_acks(lrcv) != OG_SUCCESS || lrcv_async_drain(lrcv) != OG_SUCCESS) {
                        return OG_ERROR;
                    }
                    if (lrcv->private_file_set != NULL) {
                        if (hb_req->drained) {
                            (void)lrcv_file_certify_writer(lrcv, hb_req->curr_lsn);
                        }
                    } else if (redo_source_publish_writer_frontier(lrcv->session, lrcv->src_node_id,
                                                           lrcv->storage_generation,
                                                           hb_req->curr_lsn, hb_req->drained) != OG_SUCCESS) {
                        OG_LOG_RUN_WAR("[Log Receiver] stream %u failed to publish writer frontier %llu",
                                       lrcv->src_node_id, (uint64)hb_req->curr_lsn);
                    }
                }
            }
            if (lrcv_process_heart_beat(lrcv) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        }

        case REP_SWITCH_RESP: {
            rep_switch_resp_t *switch_resp = (rep_switch_resp_t *)extend_buf;

            if (lrcv_process_switch_response(lrcv, switch_resp) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        }

        case REP_CLUSTER_SWITCH_RESP: {
            rep_cluster_switch_resp_t *resp = (rep_cluster_switch_resp_t *)extend_buf;

            if (lrcv->header.size != sizeof(rep_msg_header_t) + sizeof(rep_cluster_switch_resp_t)) {
                OG_LOG_RUN_ERR("[Log Receiver] invalid cluster switch response size %u", lrcv->header.size);
                return OG_ERROR;
            }
            if (!dtc_switch_response_matches(resp->request_id, resp->epoch)) {
                break;
            }
            if (resp->state == REP_STATE_PROMOTE_APPROVE && lrcv->private_file_set != NULL &&
                lrcv_file_quiesce(lrcv, OG_TRUE) != OG_SUCCESS) {
                return OG_ERROR;
            }
            OG_LOG_RUN_INF("[Log Receiver] received cluster switch response from primary: state=%d demoted=%llx",
                (int)resp->state, resp->demoted_nodes);
            if (resp->state == REP_STATE_REJECTED || resp->state == REP_STATE_DEMOTE_FAILED) {
                cm_spin_lock(&lrcv->lock, NULL);
                lrcv->state = REP_STATE_NORMAL;
                cm_spin_unlock(&lrcv->lock);
            }
            OG_RETURN_IFERR(dtc_switch_set_resp(lrcv->session, resp->state, resp->demoted_nodes));
            break;
        }

        case REP_ABR_REQ: {
            rep_abr_req_t *abr_req = (rep_abr_req_t *)extend_buf;

            if (lrcv_process_abr_req(lrcv, abr_req) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        }

        case REP_RECORD_BACKUPSET_RESP: {
            lrcv->task.failed = *(bool32 *)extend_buf;
            if (lrcv->task.failed) {
                lrcv->task.error_no = ERR_RECORD_BACKUP_FAILED;
            }
            lrcv->task.status = BAK_TASK_DONE;
            break;
        }

        default:
            OG_LOG_RUN_ERR("[Log Receiver] invalid replication message type %u", lrcv->header.type);
            return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t lrcv_zstd_decompress(lrcv_context_t *lrcv, const char *buf, uint32 size, uint32 *data_size)
{
    if (lrcv->recv_buf.read_buf.buf_size != OG_MAX_BATCH_SIZE + SIZE_K(4)) {
        uint64 ori_batches_size = ZSTD_getFrameContentSize(buf, size);
        if (ori_batches_size == ZSTD_CONTENTSIZE_ERROR || ori_batches_size == ZSTD_CONTENTSIZE_UNKNOWN) {
            OG_LOG_RUN_ERR("[Log Receiver] failed to decompress(zstd) log batch message");
            return OG_ERROR;
        }
        if (ori_batches_size > lrcv->recv_buf.read_buf.buf_size) {
            if (cm_aligned_realloc((int64)(OG_MAX_BATCH_SIZE + SIZE_K(4)), "lrcv recv buffer",
                                   &lrcv->recv_buf.read_buf) != OG_SUCCESS) {
                CM_ABORT(0, "ABORT INFO: malloc lrcv compressed buffer fail.");
            }
        }
    }

    *data_size = (uint32)ZSTD_decompressDCtx(lrcv->d_ctx.zstd_dctx, lrcv->recv_buf.read_buf.aligned_buf,
                                             (size_t)lrcv->recv_buf.read_buf.buf_size, buf, size);
    if (ZSTD_isError(*data_size)) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to decompress(zstd) log batch message");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t lrcv_lz4_decompress(lrcv_context_t *lrcv, const char *buf, uint32 size, uint32 *data_size)
{
    int result = LZ4_decompress_safe(buf, lrcv->recv_buf.read_buf.aligned_buf, (int32)size,
                                     (int32)lrcv->recv_buf.read_buf.buf_size);
    if (result <= 0) {
        if (lrcv->recv_buf.read_buf.buf_size != OG_MAX_BATCH_SIZE + SIZE_K(4)) {
            if (cm_aligned_realloc((int64)(OG_MAX_BATCH_SIZE + SIZE_K(4)), "lrcv recv buffer",
                                   &lrcv->recv_buf.read_buf) != OG_SUCCESS) {
                CM_ABORT(0, "ABORT INFO: malloc lrcv compressed buffer fail.");
            }
            result = LZ4_decompress_safe(buf, lrcv->recv_buf.read_buf.aligned_buf, (int32)size,
                                         (int32)lrcv->recv_buf.read_buf.buf_size);
            if (result < 0) {
                OG_LOG_RUN_ERR("[Log Receiver] failed to decompress(lz4) log batch message");
                return OG_ERROR;
            }
        } else {
            OG_LOG_RUN_ERR("[Log Receiver] failed to decompress(lz4) log batch message");
            return OG_ERROR;
        }
    }
    *data_size = (uint32)result;
    return OG_SUCCESS;
}

static status_t lrcv_compress_receive(lrcv_context_t *lrcv, rep_batch_req_t *req, uint32 remain_size, int32 *recv_size)
{
    uint32 batches_size = 0;
    if (cs_read_stream(lrcv->pipe, lrcv->d_ctx.compressed_buf.aligned_buf, REPL_RECV_TIMEOUT, remain_size,
                       recv_size) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to receive log batch message from primary with size %u", remain_size);
        return OG_ERROR;
    }
    if ((uint32)*recv_size != remain_size) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to receive log batch message from primary with size %u, %u received",
                       remain_size, *recv_size);
        return OG_ERROR;
    }

    switch (req->compress_alg) {
        case COMPRESS_ZSTD:
            if (lrcv_zstd_decompress(lrcv, lrcv->d_ctx.compressed_buf.aligned_buf, (uint32)*recv_size,
                &batches_size) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        case COMPRESS_LZ4:
            if (lrcv_lz4_decompress(lrcv, lrcv->d_ctx.compressed_buf.aligned_buf, (uint32)*recv_size,
                &batches_size) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        default:
            break;
    }

    lrcv->header.size = sizeof(rep_msg_header_t) + sizeof(rep_batch_req_t) + batches_size;
    return OG_SUCCESS;
}

static status_t lrcv_receive(lrcv_context_t *lrcv, uint32 timeout, int32 *recv_size)
{
    rep_batch_req_t *rep_batch_req = NULL;
    uint32 remain_size;
    uint32 new_compress_buf_size = 0;
    uint32 new_buf_size;

    /*
     * Defensive guard: after a cluster role flip the receiver slot may be
     * recycled while a stale connection is still being torn down; a NULL pipe
     * must be treated as a normal disconnect (the log sender retries), not a
     * NULL dereference in cs_read_stream.
     */
    if (lrcv->pipe == NULL) {
        OG_LOG_RUN_WAR("[Log Receiver] stream %u pipe is NULL, treat as disconnect", lrcv->src_node_id);
        return OG_ERROR;
    }

    if (cs_read_stream(lrcv->pipe, (char *)&lrcv->header, timeout, sizeof(rep_msg_header_t), recv_size) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to receive message from primary");
        return OG_ERROR;
    }

    if (*recv_size == 0) {
        return OG_SUCCESS;
    }

    if (lrcv->header.size < (uint32)*recv_size) {
        OG_LOG_RUN_ERR("[Log Receiver] invalid head size %u received, which is smaller than %u", lrcv->header.size,
            (uint32)*recv_size);
        return OG_ERROR;
    }

    remain_size = lrcv->header.size - (uint32)*recv_size;

    if (lrcv->header.type == REP_BATCH_REQ) {
        uint32 request_size = db_dual_cluster_enabled(lrcv->session) ?
            (uint32)sizeof(rep_batch_req_t) : (uint32)sizeof(rep_batch_req_v1_t);
        if (remain_size <= request_size || lrcv->header.size > (uint32)-1 -
            ((uint32)sizeof(rep_batch_req_t) - request_size)) {
            OG_LOG_RUN_ERR("[Log Receiver] invalid batch request size %u", lrcv->header.size);
            return OG_ERROR;
        }
        errno_t cleared = memset_sp(lrcv->extend_buf.read_buf.aligned_buf, sizeof(rep_batch_req_t), 0,
            sizeof(rep_batch_req_t));
        knl_securec_check(cleared);
        // For batch message, batch should be 4K aligned in recv_buf
        if (cs_read_stream(lrcv->pipe, lrcv->extend_buf.read_buf.aligned_buf, REPL_RECV_TIMEOUT,
                           request_size, recv_size) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] failed to receive rep_batch_req_t message from primary with size %u",
                           request_size);
            return OG_ERROR;
        }
        if ((uint32)*recv_size != request_size) {
            OG_LOG_RUN_ERR("[Log Receiver] failed to receive rep_batch_req_t message from "
                           "primary with size %u, %u received",
                           request_size, *recv_size);
            return OG_ERROR;
        }
        rep_batch_req = (rep_batch_req_t *)lrcv->extend_buf.read_buf.aligned_buf;
        if (remain_size <= (uint32)*recv_size) {
            OG_LOG_RUN_ERR("[Log Receiver] invalid head size %u received, which is smaller than %u", lrcv->header.size,
                lrcv->header.size - remain_size + (uint32)*recv_size);
                return OG_ERROR;
        }
        remain_size -= (uint32)*recv_size;
        if (request_size == sizeof(rep_batch_req_v1_t)) {
            /* The V1 tail padding overlaps src_dbid in the internal structure. */
            rep_batch_req->src_dbid = 0;
            rep_batch_req->src_node_id = 0;
            rep_batch_req->reserved_perf_seq = 0;
        }
        lrcv->header.size += (uint32)sizeof(rep_batch_req_t) - request_size;

        if (rep_batch_req->compress_alg == COMPRESS_NONE) {
            if (lrcv->header.size > lrcv->recv_buf.read_buf.buf_size) {
                new_buf_size = OG_MAX_BATCH_SIZE + SIZE_K(8);
                if (cm_aligned_realloc((int64)new_buf_size, "lrcv recv buffer",
                                       &lrcv->recv_buf.read_buf) != OG_SUCCESS) {
                    CM_ABORT(0, "[Log Receiver] failed to alloc recv buffer with size %u", new_buf_size);
                }
            }
            if (remain_size > lrcv->recv_buf.read_buf.buf_size) {
                OG_LOG_RUN_ERR("[Log Receiver] the remain data size %u exceeds the receive buffer size %u",
                               remain_size, (uint32)lrcv->extend_buf.read_buf.buf_size);
                return OG_ERROR;
            }
            // Now we are truly receiving the log batch
            if (cs_read_stream(lrcv->pipe, lrcv->recv_buf.read_buf.aligned_buf, REPL_RECV_TIMEOUT, remain_size,
                               recv_size) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[Log Receiver] failed to receive log batch message from primary with size %u",
                               remain_size);
                return OG_ERROR;
            }
            if ((uint32)*recv_size != remain_size) {
                OG_LOG_RUN_ERR("[Log Receiver] failed to receive log batch message from primary "
                               "with size %u, %u received",
                               remain_size, *recv_size);
                return OG_ERROR;
            }
        } else {
            if (lrcv->header.size > lrcv->d_ctx.compressed_buf.buf_size) {
                if (rep_batch_req->compress_alg == COMPRESS_ZSTD) {
                    new_compress_buf_size = (uint32)ZSTD_compressBound(OG_MAX_BATCH_SIZE) + SIZE_K(4);
                } else if (rep_batch_req->compress_alg == COMPRESS_LZ4) {
                    new_compress_buf_size = (uint32)LZ4_compressBound((int32)OG_MAX_BATCH_SIZE) + SIZE_K(4);
                } else {
                    OG_LOG_RUN_ERR("[Log Receiver] unsupported compress algorithm.");
                    return OG_ERROR;
                }
                if (cm_aligned_realloc((int64)new_compress_buf_size, "lrcv compressed buffer",
                                       &lrcv->d_ctx.compressed_buf) != OG_SUCCESS) {
                    CM_ABORT(0, "ABORT INFO: malloc lrcv compress buffer fail.");
                }
                lrcv->d_ctx.compressed_buf.buf_size = new_compress_buf_size;
            }
            if (lrcv_compress_receive(lrcv, rep_batch_req, remain_size, recv_size) != OG_SUCCESS) {
                return OG_ERROR;
            }
        }
    } else {
        if (remain_size > 0) {
            if (remain_size > lrcv->extend_buf.read_buf.buf_size) {
                OG_LOG_RUN_ERR("[Log Receiver] the remain data size %u exceeds the receive buffer size %u",
                               remain_size, (uint32)lrcv->extend_buf.read_buf.buf_size);
                return OG_ERROR;
            }
            if (cs_read_stream(lrcv->pipe, lrcv->extend_buf.read_buf.aligned_buf, REPL_RECV_TIMEOUT, remain_size,
                               recv_size) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[Log Receiver] failed to receive message %u from primary with size %u",
                               lrcv->header.type, remain_size);
                return OG_ERROR;
            }
            if ((uint32)*recv_size != remain_size) {
                OG_LOG_RUN_ERR("[Log Receiver] failed to receive message %u from primary with size %u, %u received",
                               lrcv->header.type, remain_size, *recv_size);
                return OG_ERROR;
            }
        }
    }

    (*recv_size) = lrcv->header.size;

    if (!lrcv_rcv_msg_is_valid(lrcv)) {
        OG_LOG_RUN_ERR("[Log Receiver] invalid message %u received", lrcv->header.type);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t lrcv_send_switch_request(lrcv_context_t *lrcv)
{
    char *buf = lrcv->send_buf.read_buf.aligned_buf;
    rep_msg_header_t *rep_msg_header = (rep_msg_header_t *)buf;

    rep_msg_header->size = sizeof(rep_msg_header_t);
    rep_msg_header->type = REP_SWITCH_REQ;

    if (cs_write_stream(lrcv->pipe, buf, rep_msg_header->size,
                        (int32)cm_atomic_get(&lrcv->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to send switchover request message to primary");
        return OG_ERROR;
    }

    lrcv->state = REP_STATE_WAITING_DEMOTE;

    OG_LOG_RUN_INF("[Log Receiver] send switchover request to primary");

    return OG_SUCCESS;
}

static status_t lrcv_send_cluster_switch_request(lrcv_context_t *lrcv)
{
    char *buf = lrcv->send_buf.read_buf.aligned_buf;
    rep_msg_header_t *rep_msg_header = (rep_msg_header_t *)buf;
    rep_cluster_switch_req_t *req = (rep_cluster_switch_req_t *)(buf + sizeof(rep_msg_header_t));
    knl_instance_t *kernel = lrcv->session->kernel;
    uint32 node_count = kernel->db.ctrl.core.node_count;
    uint32 i;
    uint64 expected_nodes = 0;

    rep_msg_header->size = sizeof(rep_msg_header_t) + sizeof(rep_cluster_switch_req_t);
    rep_msg_header->type = REP_CLUSTER_SWITCH_REQ;
    req->request_id = dtc_switch_request_id();
    req->epoch = kernel->db.ctrl.core.cluster_epoch;
    req->node_count = node_count;
    /*
     * Demote set = the streams actually bound on this standby.  A source
     * cluster may run fewer nodes than the logical node_count (e.g. the
     * simulated standby cluster runs node0 only), so do not blindly require
     * every node id; the primary coordinator validates the set against its
     * own cluster view.
     */
    for (i = 0; i < node_count; i++) {
        lrcv_context_t *stream = lrcv_get_stream(lrcv->session, i);
        if (stream != NULL && stream->stream_bound && stream->session != NULL) {
            expected_nodes |= ((uint64)1 << i);
        }
    }
    if (expected_nodes == 0) {
        expected_nodes = 1; // safety: at least the handshake stream itself
    }
    req->expected_nodes = expected_nodes;
    req->reserved = 0;

    if (cs_write_stream(lrcv->pipe, buf, rep_msg_header->size,
                        (int32)cm_atomic_get(&lrcv->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to send cluster switchover request message to primary");
        return OG_ERROR;
    }

    lrcv->state = REP_STATE_WAITING_DEMOTE;
    OG_LOG_RUN_INF("[Log Receiver] send cluster switchover request to primary, epoch=%u nodes=%u expected=%llx",
        req->epoch, node_count, expected_nodes);
    return OG_SUCCESS;
}

status_t lrcv_send_record_backupset(lrcv_context_t *lrcv)
{
    bak_context_t *bak_ctx = &lrcv->session->kernel->backup_ctx;
    bak_record_t *record = &bak_ctx->bak.record;
    rep_msg_header_t rep_msg_header;

    rep_msg_header.size = sizeof(rep_msg_header_t) + sizeof(bak_record_t);
    rep_msg_header.type = REP_RECORD_BACKUPSET_REQ;

    if (cs_write_stream(lrcv->pipe, (char *)&rep_msg_header, sizeof(rep_msg_header_t),
                        (int32)cm_atomic_get(&lrcv->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to send record backupset request message to primary");
        return OG_ERROR;
    }

    if (cs_write_stream(lrcv->pipe, (char *)record, sizeof(bak_record_t),
                        (int32)cm_atomic_get(&lrcv->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] failed to send backupset record data to standby");
        return OG_ERROR;
    }

    OG_LOG_RUN_INF("[Log Receiver] send record backupset request to primary");

    return OG_SUCCESS;
}

static void lrcv_process_backup_req(lrcv_context_t *lrcv)
{
    rep_bak_task_t *task = &lrcv->task;

    if (task->status != BAK_TASK_WAIT_PROCESS) {
        return;
    }

    if (lrcv_send_record_backupset(lrcv) != OG_SUCCESS) {
        task->status = BAK_TASK_DONE;
        task->failed = OG_TRUE;
        task->error_no = ERR_SEND_RECORD_REQ_FAILED;
    } else {
        task->status = BAK_TASK_WAIT_RESPONSE;
    }
}

static status_t lrcv_process_req(lrcv_context_t *lrcv)
{
    if (lrcv->state == REP_STATE_DEMOTE_REQUEST) {
        return lrcv_send_switch_request(lrcv);
    }
    if (lrcv->state == REP_STATE_CLUSTER_DEMOTE_REQUEST) {
        return lrcv_send_cluster_switch_request(lrcv);
    }
    if (db_dual_cluster_enabled(lrcv->session) && DB_IS_CLUSTER(lrcv->session) && lrcv->state == REP_STATE_WAITING_DEMOTE) {
        struct {
            rep_msg_header_t head;
            rep_cluster_switch_cancel_t body;
        } cancel;
        if (dtc_switch_get_cancel(lrcv, &cancel.body)) {
            cancel.head.type = REP_CLUSTER_SWITCH_CANCEL;
            cancel.head.size = sizeof(cancel);
            return cs_write_stream(lrcv->pipe, (char *)&cancel, sizeof(cancel),
                (int32)cm_atomic_get(&lrcv->session->kernel->attr.repl_pkg_size));
        }
    }

    lrcv_process_backup_req(lrcv);

    if (lrcv_process_switch_wait(lrcv) != OG_SUCCESS) {
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t lrcv_process_msg_loop(lrcv_context_t **lrcv_ptr)
{
    int32 recv_size;

    do {
        if (lrcv_process_message(lrcv_ptr) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] message loop failed: process message type=%u size=%u "
                           "stream=%u status=%u file=%u",
                           (*lrcv_ptr)->header.type, (*lrcv_ptr)->header.size, (*lrcv_ptr)->src_node_id,
                           (uint32)(*lrcv_ptr)->status, (*lrcv_ptr)->stream_curr_file);
            return OG_ERROR;
        }
    
        if (lrcv_process_req(*lrcv_ptr) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] message loop failed: process request type=%u size=%u "
                           "stream=%u status=%u waiting=%u wait_file=%u wait_point=%u-%u/%u/%llu",
                           (*lrcv_ptr)->header.type, (*lrcv_ptr)->header.size, (*lrcv_ptr)->src_node_id,
                           (uint32)(*lrcv_ptr)->status, (uint32)(*lrcv_ptr)->wait_info.waiting,
                           (*lrcv_ptr)->wait_info.file_id, (*lrcv_ptr)->wait_info.wait_point.rst_id,
                           (*lrcv_ptr)->wait_info.wait_point.asn, (*lrcv_ptr)->wait_info.wait_point.block_id,
                           (unsigned long long)(*lrcv_ptr)->wait_info.wait_point.lfn);
            return OG_ERROR;
        }
    
        if (dtc_failover_active()) {
            break;
        }
        if (lrcv_receive(*lrcv_ptr, 0, &recv_size) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] message loop failed: opportunistic receive stream=%u status=%u "
                           "file=%u pend=%u flush=%u-%u/%u/%llu",
                           (*lrcv_ptr)->src_node_id, (uint32)(*lrcv_ptr)->status,
                           (*lrcv_ptr)->stream_curr_file, (*lrcv_ptr)->pend_cnt,
                           (*lrcv_ptr)->flush_point.rst_id, (*lrcv_ptr)->flush_point.asn,
                           (*lrcv_ptr)->flush_point.block_id, (unsigned long long)(*lrcv_ptr)->flush_point.lfn);
            return OG_ERROR;
        }
    } while (recv_size > 0 && !dtc_failover_active());

    if (lrcv_flush_pending_acks(*lrcv_ptr) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[Log Receiver] message loop failed: flush pending ACKs stream=%u status=%u "
                       "file=%u pend=%u flush=%u-%u/%u/%llu",
                       (*lrcv_ptr)->src_node_id, (uint32)(*lrcv_ptr)->status,
                       (*lrcv_ptr)->stream_curr_file, (*lrcv_ptr)->pend_cnt,
                       (*lrcv_ptr)->flush_point.rst_id, (*lrcv_ptr)->flush_point.asn,
                       (*lrcv_ptr)->flush_point.block_id, (unsigned long long)(*lrcv_ptr)->flush_point.lfn);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static inline void lrcv_try_set_repl_port(lrcv_context_t *lrcv, int32 recv_size)
{
    if (recv_size == 0) {
        return;
    }

    if (lrcv->header.type == REP_QUERY_STATUS_REQ) {
        rep_query_status_req_t *req = (rep_query_status_req_t *)lrcv->extend_buf.read_buf.aligned_buf;
        lrcv->peer_repl_port = req->repl_port;
    }
}

status_t lrcv_proc(lrcv_context_t *lrcv)
{
    thread_t *thread = &lrcv->thread;
    int32 recv_size;
    uint32 recv_retry_cnt = 0;

    cm_set_thread_name("log_receiver");
    OG_LOG_RUN_INF("log receiver thread started");
    __atomic_store_n(&lrcv->failover_frozen, OG_FALSE, __ATOMIC_RELEASE);

    while (!thread->closed) {
        if (dtc_failover_active() && lrcv->stream_bound) {
            if (!__atomic_load_n(&lrcv->failover_frozen, __ATOMIC_ACQUIRE)) {
                if (lrcv_async_drain(lrcv) != OG_SUCCESS || lrcv_flush_pending_acks(lrcv) != OG_SUCCESS) {
                    return OG_ERROR;
                }
                __atomic_store_n(&lrcv->failover_frozen, OG_TRUE, __ATOMIC_RELEASE);
            }
            cm_sleep(10);
            continue;
        }
        __atomic_store_n(&lrcv->failover_frozen, OG_FALSE, __ATOMIC_RELEASE);
        if (lrcv->taken_over) {
            OG_LOG_RUN_INF("[Log Receiver] exiting after the stream was taken over by a new connection");
            return OG_SUCCESS;
        }

        if (lrcv_need_exit(lrcv)) {
            lrcv_set_conn_err(lrcv);
            return OG_ERROR;
        }

        if (lrcv_process_req(lrcv) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] stream %u exiting: request processing failed "
                           "status=%u file=%u flush=%u-%u/%llu",
                           lrcv->src_node_id, (uint32)lrcv->status, lrcv->stream_curr_file,
                           lrcv->flush_point.asn, lrcv->flush_point.block_id,
                           (unsigned long long)lrcv->flush_point.lfn);
            lrcv_set_conn_err(lrcv);
            return OG_ERROR;
        }

        if (lrcv_receive(lrcv, LRCV_RECV_INTERVAL, &recv_size) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[Log Receiver] stream %u exiting: receive failed "
                           "status=%u file=%u flush=%u-%u/%llu",
                           lrcv->src_node_id, (uint32)lrcv->status, lrcv->stream_curr_file,
                           lrcv->flush_point.asn, lrcv->flush_point.block_id,
                           (unsigned long long)lrcv->flush_point.lfn);
            lrcv_set_conn_err(lrcv);
            return OG_ERROR;
        }

        if (lrcv_need_suspend(lrcv)) {
            lrcv_try_set_repl_port(lrcv, recv_size);
            cm_sleep(SUSPEND_INTERVAL);
            continue;
        }

        if (recv_size > 0) {
            recv_retry_cnt = 0;
            if (lrcv_process_msg_loop(&lrcv) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[Log Receiver] stream %u exiting: message processing failed "
                               "type=%u size=%u status=%u file=%u flush=%u-%u/%llu",
                               lrcv->src_node_id, lrcv->header.type, lrcv->header.size,
                               (uint32)lrcv->status, lrcv->stream_curr_file,
                               lrcv->flush_point.asn, lrcv->flush_point.block_id,
                               (unsigned long long)lrcv->flush_point.lfn);
                lrcv_set_conn_err(lrcv);
                return OG_ERROR;
            }
        } else {
            if ((lrcv->status == LRCV_PREPARE || lrcv->status == LRCV_READY) &&
                (recv_retry_cnt++ > lrcv->timeout * MILLISECS_PER_SECOND / LRCV_RECV_INTERVAL)) {
                OG_LOG_RUN_INF("[Log Receiver] lrcv has not received message more than %us, primary is down probably",
                               lrcv->timeout);
                lrcv_set_conn_err(lrcv);
                return OG_ERROR;
            }
        }
    }

    lrcv_set_conn_err(lrcv);
    OG_LOG_RUN_INF("log receiver thread closed");
    return OG_SUCCESS;
}

void lrcv_close(knl_session_t *session)
{
    if (para_log_dual_cluster_enabled(session)) {
        para_repl_receiver_close(session);
        return;
    }
    knl_instance_t *kernel = (knl_instance_t *)session->kernel;
    lrcv_mgr_t *mgr = &kernel->lrcv_mgr;

    lrcv_reset_primary_host(session);
    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        lrcv_context_t *lrcv = &mgr->streams[i];
        if (lrcv->thread.closed) {
            continue;
        }
        lrcv->thread.closed = OG_TRUE;
        while (LRCV_IS_RUNING(lrcv) && lrcv->thread.closed) {
            cm_sleep(10);
        }
    }
}

static status_t lrcv_get_primary_host(knl_session_t *session, int32 retry_count_input, char *host, uint32 host_buf_size)
{
    int32 retry_count = retry_count_input;
    lrcv_context_t *lrcv = NULL;
    errno_t ret;

    while ((lrcv = lrcv_get_local_stream(session)) == NULL || lrcv->pipe == NULL) {
        if (retry_count == 0) {
            OG_LOG_RUN_ERR("[Log Receiver] abort wait connection ready during to exceeded max retries");
            OG_THROW_ERROR(ERR_PRI_NOT_CONNECT, "primary info");
            return OG_ERROR;
        }

        if (knl_failover_triggered(session->kernel)) {
            OG_LOG_RUN_ERR("[Log Receiver] abort wait connection ready during to force promote");
            return OG_ERROR;
        }

        if (session->kernel->lrpl_ctx.thread.closed) {
            OG_LOG_RUN_ERR("[Log Receiver] abort wait connection ready during to lrpl closed");
            OG_THROW_ERROR(ERR_OPERATION_KILLED);
            return OG_ERROR;
        }
        cm_sleep(5);

        if (retry_count > 0) {
            retry_count--;
        }
    }

    lrcv = lrcv_get_local_stream(session);
    if (lrcv == NULL) {
        OG_THROW_ERROR(ERR_PRI_NOT_CONNECT, "primary info");
        return OG_ERROR;
    }
    ret = strncpy_s(host, host_buf_size, lrcv->primary_host, OG_HOST_NAME_BUFFER_SIZE - 1);

    knl_securec_check(ret);
    return OG_SUCCESS;
}

status_t lrcv_get_primary_server(knl_session_t *session, int32 retry_count,
    char *host, uint32 host_buf_size, uint16 *port)
{
    lrcv_context_t *lrcv;

    if (lrcv_get_primary_host(session, retry_count, host, host_buf_size) != OG_SUCCESS) {
        return OG_ERROR;
    }

    lrcv = lrcv_get_local_stream(session);
    if (lrcv == NULL) {
        OG_THROW_ERROR(ERR_PRI_NOT_CONNECT, "primary info");
        return OG_ERROR;
    }

    if (port == NULL) {
        return OG_SUCCESS;
    }

    *port = lrcv->peer_repl_port;
    if (*port == 0) {
        OG_THROW_ERROR(ERR_INVALID_REPL_PORT);
        OG_LOG_RUN_ERR("[Log Receiver] peer repl port is 0, it may be that the REPL_PORT parameter "
                       "of the peer node is not set, or it has been disconnected from the peer node");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

bool32 lrcv_switchover_enabled(knl_session_t *session)
{
    char pri_host[OG_HOST_NAME_BUFFER_SIZE];
    uint16 pri_port;
    knl_attr_t *attr = &session->kernel->attr;
    arch_attr_t *arch_attr = NULL;

    if (lrcv_get_primary_server(session, 0, pri_host, OG_HOST_NAME_BUFFER_SIZE, &pri_port) != OG_SUCCESS) {
        return OG_FALSE;
    }

    for (uint32 i = 1; i < OG_MAX_ARCH_DEST; i++) {
        arch_attr = &attr->arch_attr[i];

        if (strcmp(pri_host, arch_attr->service.host) == 0 && pri_port == arch_attr->service.port &&
            arch_attr->enable && arch_attr->role_valid != VALID_FOR_STANDBY_ROLE) {
            return OG_TRUE;
        }
    }

    return OG_FALSE;
}

void lrcv_trigger_backup_task(knl_session_t *session)
{
    if (para_log_dual_cluster_enabled(session)) {
        para_repl_backup_trigger(session);
        return;
    }
    lrcv_context_t *lrcv = lrcv_get_local_stream(session);
    if (lrcv == NULL) {
        return;
    }
    rep_bak_task_t *task = &lrcv->task;

    CM_ASSERT(task->status == BAK_TASK_DONE);

    if (LRCV_IS_RUNING(lrcv)) {
        task->failed = OG_FALSE;
        task->status = BAK_TASK_WAIT_PROCESS;
    } else {
        task->failed = OG_TRUE;
        task->error_no = ERR_SEND_RECORD_REQ_FAILED;
    }
}

status_t lrcv_wait_task_process(knl_session_t *session)
{
    if (para_log_dual_cluster_enabled(session)) {
        return para_repl_backup_wait(session);
    }
    lrcv_context_t *lrcv = lrcv_get_local_stream(session);
    if (lrcv == NULL) {
        OG_THROW_ERROR(ERR_SEND_RECORD_REQ_FAILED);
        return OG_ERROR;
    }
    rep_bak_task_t *task = &lrcv->task;

    while (task->status != BAK_TASK_DONE) {
        if (session->canceled) {
            OG_THROW_ERROR(ERR_OPERATION_CANCELED);
            return OG_ERROR;
        }

        if (session->killed) {
            OG_THROW_ERROR(ERR_OPERATION_KILLED);
            return OG_ERROR;
        }

        cm_sleep(100);
    }

    if (task->failed) {
        OG_THROW_ERROR(task->error_no);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

void lrcv_wait_status_prepared(knl_session_t *session)
{
    lrcv_context_t *lrcv = lrcv_get_local_stream(session);

    while (lrcv != NULL && lrcv->status < LRCV_PREPARE) {
        if (lrcv->session == NULL || lrcv->session->killed) {
            return;
        }

        cm_sleep(100);
        lrcv = lrcv_get_local_stream(session);
    }
}

void lrcv_clear_needrepair_for_failover(knl_session_t *session)
{
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    bool32 has_bound_stream = OG_FALSE;

    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        lrcv_context_t *lrcv = &mgr->streams[i];
        cm_spin_lock(&lrcv->lock, NULL);
        if (lrcv->stream_bound) {
            has_bound_stream = OG_TRUE;
            lrcv->status = LRCV_DISCONNECTED;
        }
        cm_spin_unlock(&lrcv->lock);
    }
    if (!has_bound_stream) {
        lrcv_context_t *lrcv = lrcv_get_local_stream(session);
        if (lrcv != NULL) {
            lrcv->status = LRCV_DISCONNECTED;
        }
    }
    session->kernel->lftc_client_ctx.arch_lost = OG_FALSE;
    session->kernel->rcy_ctx.log_decrypt_failed = OG_FALSE;
}
