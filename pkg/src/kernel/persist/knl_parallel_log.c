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
#include "knl_parallel_log.h"
#include "knl_para_archive.h"
#include "knl_log.h"
#include "knl_database.h"
#include "knl_recovery.h"
#include "srv_instance.h"
#include "cm_futex.h"
#include "dtc_database.h"
#include "dtc_drc.h"
#include "dtc_remote_buffer.h"
#include "rc_reform.h"
#include "knl_ctrl_restore.h"
#include "knl_ckpt.h"
#include "knl_backup.h"
#include "knl_rbp.h"
#include "cm_memory.h"
#include "cm_malloc.h"
#include "cm_date.h"
#include "cm_log.h"
#include "cm_checksum.h"
#include "repl_para_channel.h"
#include "repl_para_publish.h"
#include "knl_redo_source.h"
#include "knl_redo_mailbox.h"
#include <numa.h>

typedef char knl_log_file_head_size_check[(sizeof(log_file_head_t) == OG_LOG_FILE_HEAD_SIZE) ? 1 : -1];
typedef char knl_log_wpos_bound_fit[((OG_LOG_WPOS_SLACK_OFF + sizeof(uint32)) <= OG_LOG_HEAD_RESERVED_BYTES) ? 1 : -1];

static void para_log_persist_ctrl_if_dirty(knl_session_t *session, para_log_context_t *ogx);
static void para_log_fix_curr_by_asn(knl_session_t *session, para_log_context_t *ogx);
static void para_log_demote_extra_current(knl_session_t *session, para_log_context_t *ogx);
static void para_log_rebuild_free_size(para_log_context_t *ogx);
static uint32 para_log_rcy_current_idx(para_log_rcy_cursor_t *cur);
static uint32 para_log_rcy_newest_current_slot(para_log_rcy_cursor_t *c);

bool32 para_log_dual_cluster_enabled(knl_session_t *session)
{
    return ENABLE_PARA_LOG_FLUSH(session) && db_dual_cluster_enabled(session);
}

uint32 para_log_dual_cluster_channel_count(knl_session_t *session, uint32 source_lane_count)
{
    if (!para_log_dual_cluster_enabled(session) || source_lane_count == 0) {
        return 0;
    }

    uint32 configured = session->kernel->attr.para_log_dual_cluster_channels;
    return (configured == 0) ? source_lane_count : MIN(configured, source_lane_count);
}

static inline bool32 para_log_lsn_in_page_space(uint64 lsn, uint64 curr_hi)
{
    if (lsn == 0 || lsn == OG_INVALID_ID64) {
        return OG_FALSE;
    }

    return (bool32)(lsn <= curr_hi);
}

static inline bool32 para_log_rcy_group_before_ckpt(const log_group_t *hdr, uint64 rcy_lsn)
{
    if (rcy_lsn == 0 || hdr == NULL) {
        return OG_FALSE;
    }

    return (bool32)(hdr->lsn <= rcy_lsn);
}

/* Previous ASN leftover on a reused CURRENT file. Do not use "LSN decreased along offset"
 * as EOF — that misses valid same-gen groups (9914d98d). Primary leftover stop is
 * para_log_rcy_group_wrong_asn; first_lsn is only a defense for unstamped groups. */
static inline bool32 para_log_rcy_group_foreign_gen(const log_group_t *hdr, uint64 first_lsn)
{
    if (first_lsn == 0 || hdr == NULL) {
        return OG_FALSE;
    }

    return (bool32)(hdr->lsn + PARA_LOG_RCY_GEN_INVERT_SLACK < first_lsn);
}

static inline bool32 para_log_rcy_group_wrong_asn(const log_group_t *hdr, uint32 file_asn)
{
    if (hdr == NULL || file_asn == 0 || file_asn == OG_INVALID_ASN) {
        return OG_FALSE;
    }

    /* Unstamped groups cannot be judged by ASN; first_lsn heuristic remains as defense. */
    if (hdr->asn == 0 || hdr->asn == OG_INVALID_ASN) {
        return OG_FALSE;
    }

    return (bool32)(hdr->asn != file_asn);
}

static inline void para_log_stamp_group_file(log_group_t *group, const log_file_t *file)
{
    if (group == NULL || file == NULL) {
        return;
    }

    group->asn = file->head.asn;
    group->rst_id = file->head.rst_id;
}

uint32 para_log_bind_group(const knl_session_t *session)
{
    uint32 group_count;
    uint32 numa;

    if (session == NULL || session->kernel == NULL) {
        return 0;
    }

    group_count = SYS_NUMA_GROUP_COUNT;
    if (group_count == 0) {
        return 0;
    }

    numa = session->ass_numa;
    if (numa >= group_count) {
        numa %= group_count;
    }

    return numa;
}

uint32 para_log_file_lgwr_count(void)
{
    uint32 groups = SYS_NUMA_GROUP_COUNT;

    if (groups == 0) {
        return 1;
    }
    return groups;
}

uint32 para_log_group_to_numa(uint32 group_id)
{
    /* Return group_id when lgwr to WAL group is 1:1 */
    uint32 groups = SYS_NUMA_GROUP_COUNT;
    uint32 nodes = para_log_file_lgwr_count();

    if (groups == 0) {
        return 0;
    }
    return group_id * nodes / groups;
}

uint32 para_log_numa_home_group(uint32 numa_id)
{
    uint32 groups = SYS_NUMA_GROUP_COUNT;
    uint32 nodes = para_log_file_lgwr_count();

    if (nodes == 0) {
        return 0;
    }
    return numa_id * groups / nodes;
}

uint32 para_log_numa_group_end(uint32 numa_id)
{
    uint32 groups = SYS_NUMA_GROUP_COUNT;
    uint32 nodes = para_log_file_lgwr_count();

    if (nodes == 0) {
        return groups;
    }
    return (numa_id + 1) * groups / nodes;
}

static uint32 para_log_head_u32(const log_file_head_t *head, uint32 off)
{
    uint32 val = 0;
    errno_t ret = memcpy_s(&val, sizeof(val), head->unused + off, sizeof(val));

    knl_securec_check(ret);
    return val;
}

static void para_log_head_set_u32(log_file_head_t *head, uint32 off, uint32 val)
{
    errno_t ret = memcpy_s(head->unused + off, (size_t)OG_LOG_HEAD_RESERVED_BYTES - off, &val, sizeof(val));

    knl_securec_check(ret);
}

static void para_log_clear_wpos_bound(log_file_head_t *head)
{
    para_log_head_set_u32(head, OG_LOG_WPOS_MAGIC_OFF, 0);
    para_log_head_set_u32(head, OG_LOG_WPOS_SLACK_OFF, 0);
}

static para_log_context_t *para_log_head_ogx(knl_session_t *session, const log_file_t *file)
{
    uint32 gid;

    if (session == NULL || session->kernel == NULL || file == NULL || file->ctrl == NULL) {
        return NULL;
    }
    if (!ENABLE_PARA_LOG_FLUSH(session)) {
        return NULL;
    }
    gid = file->ctrl->group_id;
    if (gid >= SYS_NUMA_GROUP_COUNT) {
        return NULL;
    }
    return session->kernel->para_log_ctx[gid];
}

static uint32 para_log_wpos_scan_slack(const para_log_context_t *ogx)
{
    uint64 extra = (uint64)PARA_LOG_FLUSH_BATCH_SIZE;
    uint64 slack;

    if (ogx != NULL && ogx->flush_buf_size > extra) {
        extra = ogx->flush_buf_size;
    }
    slack = (uint64)PARA_LOG_HEAD_FLUSH_GAP + extra;
    if (slack > (uint64)OG_MAX_UINT32) {
        return OG_MAX_UINT32;
    }
    return (uint32)slack;
}

static bool32 para_log_wpos_bound_covers(const para_log_context_t *ogx, const log_file_t *file)
{
    uint32 magic;
    uint32 slack;
    uint64 hdr;

    if (ogx == NULL || file == NULL || file->ctrl == NULL) {
        return OG_FALSE;
    }
    hdr = (uint64)CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    if (file->head.write_pos <= hdr) {
        return OG_FALSE;
    }
    magic = para_log_head_u32(&file->head, OG_LOG_WPOS_MAGIC_OFF);
    slack = para_log_head_u32(&file->head, OG_LOG_WPOS_SLACK_OFF);
    return (bool32)(magic == OG_LOG_WPOS_BOUND_MAGIC && slack >= para_log_wpos_scan_slack(ogx));
}

void para_log_stamp_wpos_bound(knl_session_t *session, log_file_t *file)
{
    para_log_context_t *ogx;
    uint64 hdr;
    uint32 old_magic;
    uint32 slack;

    if (session == NULL || file == NULL || file->ctrl == NULL || !ENABLE_PARA_LOG_FLUSH(session)) {
        return;
    }

    old_magic = para_log_head_u32(&file->head, OG_LOG_WPOS_MAGIC_OFF);
    if (DB_IS_CHECKSUM_OFF(session)) {
        para_log_clear_wpos_bound(&file->head);
        return;
    }

    ogx = para_log_head_ogx(session, file);
    hdr = (uint64)CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    if (file->head.write_pos <= hdr) {
        para_log_clear_wpos_bound(&file->head);
        return;
    }

    slack = para_log_wpos_scan_slack(ogx);
    para_log_head_set_u32(&file->head, OG_LOG_WPOS_MAGIC_OFF, OG_LOG_WPOS_BOUND_MAGIC);
    para_log_head_set_u32(&file->head, OG_LOG_WPOS_SLACK_OFF, slack);
    if (old_magic != OG_LOG_WPOS_BOUND_MAGIC) {
        OG_LOG_RUN_INF("[PARA LOG] wpos bound group=%u file=%s write_pos=%llu slack=%u",
                       file->ctrl->group_id, file->ctrl->name, file->head.write_pos, slack);
    }
}

void para_log_note_head_flushed(knl_session_t *session, log_file_t *file)
{
    para_log_context_t *ogx = para_log_head_ogx(session, file);

    if (ogx == NULL || ogx->logwr_head_buf == NULL || file->ctrl == NULL) {
        return;
    }

    ogx->head_buf_valid = OG_TRUE;
    ogx->head_buf_file = file->ctrl->file_id;
    if (para_log_file_slot_valid(ogx, ogx->curr_file) && ogx->files[ogx->curr_file] == file) {
        ogx->head_flushed_wpos = file->head.write_pos;
    }
}

static uint64 para_log_home_flush_buf_size(uint32 file_numa, uint64 per_group_wal)
{
    uint32 begin = para_log_numa_home_group(file_numa);
    uint32 end = para_log_numa_group_end(file_numa);
    uint32 nsrc = (end > begin) ? (end - begin) : 1;
    uint64 size = per_group_wal * (uint64)nsrc + SIZE_K(8);

    if (size < PARA_LOG_FLUSH_BATCH_SIZE) {
        size = PARA_LOG_FLUSH_BATCH_SIZE;
    }
    return size;
}

para_log_context_t *para_log_ctx_of(const knl_session_t *session)
{
    uint32 group;

    if (session == NULL || session->kernel == NULL) {
        return NULL;
    }

    group = para_log_bind_group(session);
    return session->kernel->para_log_ctx[group];
}

para_log_context_t *para_log_file_ogx_of(const knl_session_t *session, const para_log_context_t *ogx)
{
    uint32 home;

    if (session == NULL || session->kernel == NULL || ogx == NULL) {
        return NULL;
    }

    home = para_log_numa_home_group(ogx->file_numa_id);
    if (home >= CPU_SEG_MAX_NUM) {
        return NULL;
    }
    return session->kernel->para_log_ctx[home];
}

static void para_log_dfx_dump(knl_session_t *session, para_log_context_t *ogx, const char *reason)
{
    log_context_t *redo;
    log_file_t *file = NULL;
    const char *fname = "-";
    uint32 asn = 0;
    uint64 wpos = 0;
    uint64 file_max = 0;
    uint64 flushed;

    if (ogx == NULL || session == NULL || session->kernel == NULL) {
        return;
    }

    if (!ENABLE_PARA_LOG_DFX(session)) {
        return;
    }

    redo = &session->kernel->redo_ctx;
    if (para_log_file_slot_valid(ogx, ogx->curr_file)) {
        file = ogx->files[ogx->curr_file];
        file_max = ogx->file_max_lsn[ogx->curr_file];
        if (file != NULL && file->ctrl != NULL) {
            fname = file->ctrl->name;
            asn = file->head.asn;
            wpos = file->head.write_pos;
        }
    }

    flushed = cm_atomic_barrier_read(&redo->flushed_lsn);
    OG_LOG_RUN_INF("[PARA LOG] stat reason=%s group=%u writes=%llu wbytes=%llu wretry=%llu slot_wait=%llu "
                   "flush=%llu fbytes=%llu fentries=%llu empty=%llu hold=%llu commit_loop=%llu switch=%llu "
                   "recycle=%llu active=%u curr=%u file=%s asn=%u wpos=%llu file_max_lsn=%llu free=%lld "
                   "flushed_curr=%llu flushed_lrc=%d",
                   (reason == NULL) ? "-" : reason, ogx->thread_idx, ogx->dfx.write_cnt, ogx->dfx.write_bytes,
                   ogx->dfx.write_retry, ogx->dfx.slot_wait, ogx->dfx.flush_cnt, ogx->dfx.flush_bytes,
                   ogx->dfx.flush_entries, ogx->dfx.empty_poll, ogx->dfx.flush_hold, ogx->dfx.commit_wait_loop,
                   ogx->dfx.switch_cnt, ogx->dfx.recycle_cnt, ogx->active_file, ogx->curr_file, fname, asn, wpos,
                   file_max, (int64)cm_atomic_get(&ogx->free_size), flushed,
                   para_log_lrc_load_acquire(&ogx->last_flushed_lrc));
}

static void para_log_dfx_dump_due(knl_session_t *session, para_log_context_t *ogx)
{
    date_t now;

    if (ogx == NULL || session == NULL || !ENABLE_PARA_LOG_DFX(session)) {
        return;
    }

    now = cm_now();
    if (ogx->dfx.last_dump != 0 &&
        (now - ogx->dfx.last_dump) < ((date_t)LOG_PRINT_INTERVAL_SECOND_10 * MICROSECS_PER_SECOND)) {
        return;
    }

    ogx->dfx.last_dump = now;
    para_log_dfx_dump(session, ogx, "period");
}

static void para_log_free_flush_buf(para_log_context_t *ogx)
{
    /* need free all numa alloced buffer */
    para_log_buf_ctx_t *buf_ctx = &ogx->log_buf_ctx;
    if (buf_ctx->buffer != NULL) {
        numa_free(buf_ctx->buffer, buf_ctx->buffer_size);
        buf_ctx->buffer = NULL;
        buf_ctx->buffer_size = 0;
    }

    if (buf_ctx->status_table != NULL) {
        numa_free(buf_ctx->status_table, buf_ctx->status_tbl_size);
        buf_ctx->status_table = NULL;
    }

    if (buf_ctx->page_dep_lrc != NULL) {
        numa_free(buf_ctx->page_dep_lrc, (size_t)buf_ctx->page_dep_bytes);
        buf_ctx->page_dep_lrc = NULL;
        buf_ctx->page_dep_bytes = 0;
    }

    free(ogx->repl_cache);
    ogx->repl_cache = NULL;
    if (ogx->flush_buf != NULL) {
        numa_free(ogx->flush_buf, (size_t)ogx->flush_buf_size);
        ogx->flush_buf = NULL;
        ogx->flush_buf_size = 0;
    }

    if (ogx->logwr_head_buf != NULL) {
        numa_free(ogx->logwr_head_buf, (size_t)CM_CALC_ALIGN(sizeof(log_file_head_t), OG_DFLT_LOG_BLOCK_SIZE));
        ogx->logwr_head_buf = NULL;
    }
}

status_t para_log_init(knl_session_t *session)
{
    uint32 status_entries_count = 1 << RD_STATUS_ENTRIES_POWER;
    uint32 cluster_count = SYS_NUMA_GROUP_COUNT;
    uint32 numa_count = SYS_NUMA_NODE_COUNT;
    uint64 per_numa_buffer_size;
    uint64 flush_buf_size = PARA_LOG_FLUSH_BATCH_SIZE;
    knl_session_t *lgwr_se;
    errno_t ret;

    if (cluster_count == 0) {
        OG_LOG_RUN_ERR("[LOG] para log group count is 0");
        return OG_ERROR;
    }

    lgwr_se = session->kernel->sessions[SESSION_ID_PARA_LOG_FLUSH];
    if (lgwr_se == NULL) {
        OG_LOG_RUN_ERR("[LOG] para log lgwr session %u is not initialized", SESSION_ID_PARA_LOG_FLUSH);
        return OG_ERROR;
    }

    per_numa_buffer_size = session->kernel->attr.log_buf_size / cluster_count;

    for (uint32 i = 0; i < cluster_count; i++) {
        uint32 phys_numa = 0;
        uint32 file_numa;
        uint32 home_group;

        if (numa_count > 0) {
            phys_numa = i * numa_count / cluster_count;
        }
        file_numa = para_log_group_to_numa(i);
        home_group = para_log_numa_home_group(file_numa);
        if (i == home_group) {
            flush_buf_size = para_log_home_flush_buf_size(file_numa, per_numa_buffer_size);
        } else {
            flush_buf_size = PARA_LOG_FLUSH_BATCH_SIZE;
        }

        session->kernel->para_log_ctx[i] = (para_log_context_t *)numa_alloc_onnode(sizeof(para_log_context_t), (int)phys_numa);
        if (session->kernel->para_log_ctx[i] == NULL) {
            OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)sizeof(para_log_context_t), "para log context");
            OG_LOG_RUN_ERR("failed to malloc para log context for numa %u", i);
            goto err_cleanup;
        }

        ret = memset_sp(session->kernel->para_log_ctx[i], sizeof(para_log_context_t), 0, sizeof(para_log_context_t));
        knl_securec_check(ret);
        para_log_context_t *ogx = session->kernel->para_log_ctx[i];

        /* files[] / file_max_lsn[] are embedded arrays; whole-context memset already zeroed them. */
        ogx->log_file_idx = 0;
        ogx->thread_idx = i;
        ogx->file_numa_id = file_numa;
        if (para_log_dual_cluster_enabled(session)) {
            ogx->memory_numa_id = (uint16)phys_numa;
            /* Optional. An allocation miss leaves the normal device reader available. */
            ogx->repl_cache = calloc(1, sizeof(para_log_repl_cache_t));
        }
        ogx->session = lgwr_se;
        ogx->tx_queue.atomic_first = (int64)NULL;
        ogx->leader_wait_cond.futex = 0;
        (void)cm_atomic32_set(&ogx->lrc_wake_seq, 0);
        cm_futex_init(&ogx->kick_futex);
        cm_futex_init(&ogx->ack_futex);
        cm_futex_init(&ogx->space_futex);

        para_log_buf_ctx_t *buf_ctx = &ogx->log_buf_ctx;
        
        buf_ctx->buffer = (char *)numa_alloc_onnode(per_numa_buffer_size, (int)phys_numa);
        if (buf_ctx->buffer == NULL) {
            OG_LOG_RUN_ERR("failed to malloc wal buffer for numa %d", i);
            CM_ABORT(0, "ABORT INFO: failed to malloc wal buffer");
        }

        ret = memset_sp(buf_ctx->buffer, per_numa_buffer_size, 0, per_numa_buffer_size);
        knl_securec_check(ret);
        buf_ctx->buffer_size = per_numa_buffer_size;

        
        ret = memset_sp(&buf_ctx->ctl, sizeof(para_log_buf_ctl_t), 0, sizeof(para_log_buf_ctl_t));
        knl_securec_check(ret);
        buf_ctx->ctl.struct128.curr_byte_pos = 0;
        buf_ctx->ctl.struct128.curr_byte_size = 0;
        buf_ctx->ctl.struct128.curr_lrc = 0;
        
        buf_ctx->status_tbl_size = sizeof(para_log_ins_status_ent_t) * status_entries_count;
        buf_ctx->status_table = (para_log_ins_status_ent_t *)numa_alloc_onnode(buf_ctx->status_tbl_size, (int)phys_numa);
        if (buf_ctx->status_table == NULL) {
            OG_LOG_RUN_ERR("failed to malloc status_table for numa %d", i);
            CM_ABORT(0, "ABORT INFO: failed to malloc status_table");
        }

        ret = memset_sp(buf_ctx->status_table, buf_ctx->status_tbl_size, 0, buf_ctx->status_tbl_size);
        knl_securec_check(ret);

        buf_ctx->page_dep_groups = cluster_count;
        buf_ctx->page_dep_bytes = (uint64)status_entries_count * (uint64)cluster_count * sizeof(int32);
        buf_ctx->page_dep_lrc = (int32 *)numa_alloc_onnode((size_t)buf_ctx->page_dep_bytes, (int)phys_numa);
        if (buf_ctx->page_dep_lrc == NULL) {
            OG_LOG_RUN_ERR("failed to malloc page flush deps for numa %d", i);
            CM_ABORT(0, "ABORT INFO: failed to malloc page flush deps");
        }
        ret = memset_sp(buf_ctx->page_dep_lrc, (size_t)buf_ctx->page_dep_bytes, 0xFF,
                        (size_t)buf_ctx->page_dep_bytes);
        knl_securec_check(ret);

        ogx->last_flushed_entry = -1;
        para_log_lrc_store_release(&ogx->last_flushed_lrc, -1);
        (void)cm_atomic32_set(&ogx->oldest_unflushed_lrc, -1);
        para_log_lrc_store_release(&ogx->reserved_lrc, 0);
        ogx->last_flushed_pos = 0;
        ogx->flush_buf = NULL;
        ogx->flush_buf_size = 0;
        ogx->file_write_pos = 0;

        ogx->flush_buf = (char *)numa_alloc_onnode((size_t)flush_buf_size, (int)phys_numa);
        if (ogx->flush_buf == NULL) {
            OG_LOG_RUN_ERR("failed to alloc numa wal flush buf for numa %d", i);
            goto err_cleanup;
        }

        ogx->logwr_head_buf =
            (char *)numa_alloc_onnode(CM_CALC_ALIGN(sizeof(log_file_head_t), OG_DFLT_LOG_BLOCK_SIZE), (int)phys_numa);
        if (ogx->logwr_head_buf == NULL) {
            OG_THROW_ERROR(ERR_ALLOC_MEMORY,
                           (uint64)CM_CALC_ALIGN(sizeof(log_file_head_t), OG_DFLT_LOG_BLOCK_SIZE),
                           "para log head buf");
            OG_LOG_RUN_ERR("failed to alloc numa wal head buf for numa %u", i);
            goto err_cleanup;
        }
        
        ogx->flush_buf_size = flush_buf_size;
        OG_LOG_RUN_INF("[PARA LOG] init group=%u phys_numa=%u file_numa=%u home=%u sid=%u wal_buf=%llu "
                       "flush_buf=%llu status_entries=%u",
                       i, phys_numa, file_numa, home_group, lgwr_se->id, per_numa_buffer_size, flush_buf_size,
                       status_entries_count);
    }

    session->kernel->para_log_init = OG_FALSE;
    OG_LOG_RUN_INF("[PARA LOG] init done groups=%u numa_nodes=%u file_lgwr=%u log_buf=%llu lgwr_session=%u",
                   cluster_count, numa_count, para_log_file_lgwr_count(), session->kernel->attr.log_buf_size,
                   (uint32)SESSION_ID_PARA_LOG_FLUSH);
    return OG_SUCCESS;

err_cleanup:
    para_log_close(session);
    return OG_ERROR;
}

/*
 * The redo layout is decided at CREATE DATABASE and cannot follow ENABLE_PARA_LOG_FLUSH: the
 * per-lane binding lives in logfile ctrl->group_id, which is only ever written there. Opening a
 * serially created database in parallel mode leaves every file in group 0 and lanes 1..N-1 with
 * no file at all, and the opposite direction hands a set of N CURRENT files to serial code that
 * assumes exactly one. Neither is detected anywhere else, so refuse the mismatch up front.
 *
 * Runs in both modes. Called before any lane state is built.
 */
status_t para_log_check_db_mode(knl_session_t *session)
{
    core_ctrl_t *core = &session->kernel->db.ctrl.core;
    bool32 enabled = ENABLE_PARA_LOG_FLUSH(session);
    uint32 groups = SYS_NUMA_GROUP_COUNT;

    if (core->para_log_mode == PARA_LOG_DB_MODE_UNKNOWN) {
        /*
         * Control file written before the mode was recorded. Nothing to compare against, so fall
         * through: para_log_check_group_coverage() still rejects a serial layout opened in
         * parallel mode, which is the direction that corrupts redo.
         */
        OG_LOG_RUN_WAR("[PARA LOG] control file has no recorded redo layout, relying on logfile "
                       "group coverage (enable_para_log_flush=%u)", (uint32)enabled);
        return OG_SUCCESS;
    }

    if (enabled && core->para_log_mode != PARA_LOG_DB_MODE_PARA) {
        OG_THROW_ERROR(ERR_OPERATIONS_NOT_ALLOW, "enable parallel log flush on a serially created database");
        OG_LOG_RUN_ERR("[PARA LOG] database was created without parallel log flush, recreate the instance or set "
                       "ENABLE_PARA_LOG_FLUSH=FALSE");
        return OG_ERROR;
    }

    if (!enabled && core->para_log_mode == PARA_LOG_DB_MODE_PARA) {
        OG_THROW_ERROR(ERR_OPERATIONS_NOT_ALLOW, "disable parallel log flush on a database created with it");
        OG_LOG_RUN_ERR("[LOG] database was created with parallel log flush, set ENABLE_PARA_LOG_FLUSH=TRUE");
        return OG_ERROR;
    }

    /*
     * SYS_NUMA_GROUP_COUNT comes from the live hardware topology, so moving the data directory to
     * a host with a different NUMA layout silently changes the lane count. group_id was baked as
     * (file_index % create_time_groups), so any change breaks the mapping.
     */
    if (enabled && core->para_log_groups != (uint8)groups) {
        OG_THROW_ERROR(ERR_OPERATIONS_NOT_ALLOW, "open a parallel log database with a different lane group count");
        OG_LOG_RUN_ERR("[PARA LOG] database was created with %u lane groups but this instance reports %u",
                       (uint32)core->para_log_groups, groups);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

/*
 * Every lane writes only into its own files, so a lane with no file has nothing to make current
 * and its lgwr would dereference files[0] == NULL. log_file_init() only rejects a group_id that
 * is out of range and para_log_file_load() only rejects too many files, so an empty lane used to
 * pass startup unnoticed.
 */
static status_t para_log_check_group_coverage(knl_session_t *session)
{
    uint32 groups = SYS_NUMA_GROUP_COUNT;
    uint32 g;

    for (g = 0; g < groups; g++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[g];

        if (ogx == NULL) {
            OG_THROW_ERROR(ERR_OPERATIONS_NOT_ALLOW, "open parallel log flush without a context for every lane");
            OG_LOG_RUN_ERR("[PARA LOG] lane group %u has no context, groups=%u", g, groups);
            return OG_ERROR;
        }

        if (ogx->log_file_idx < OG_MIN_LOG_FILES) {
            OG_THROW_ERROR(ERR_OPERATIONS_NOT_ALLOW, "open parallel log flush with too few logfiles per lane");
            OG_LOG_RUN_ERR("[PARA LOG] lane group %u owns %u logfiles, at least %u required; the database was most "
                           "likely not created with parallel log flush",
                           g, ogx->log_file_idx, OG_MIN_LOG_FILES);
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

status_t para_log_check_unsupported(knl_session_t *session)
{
    knl_instance_t *kernel;
    logfile_set_t *logfile_set;
    uint32 i;

    if (!ENABLE_PARA_LOG_FLUSH(session)) {
        return OG_SUCCESS;
    }

    kernel = session->kernel;

    if (para_log_dual_cluster_enabled(session) && kernel->attr.rcy_page_parallel != RCY_PAGE_PARALLEL_OFF) {
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "page-parallel replay with parallel dual-cluster replication");
        return OG_ERROR;
    }

    /*
     * Page shipping and partial recovery use the durable curr_lsn prefix. The runtime
     * analyzer still parses serial log_batch_t headers, which parallel redo does not have.
     */
    if (KNL_RBP_RT_ANALYSIS(kernel)) {
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "RBP runtime analysis with parallel log flush");
        OG_LOG_RUN_ERR("[PARA LOG] RBP runtime analysis only understands serial batches, set RBP_RT_ANALYSIS=FALSE");
        return OG_ERROR;
    }

    if (DB_IS_RAFT_ENABLED(kernel)) {
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "RAFT with parallel log flush");
        OG_LOG_RUN_ERR("[PARA LOG] parallel log flush does not support RAFT");
        return OG_ERROR;
    }

    if (cm_dbs_is_enable_dbs() == OG_TRUE) {
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "DBStor with parallel log flush");
        OG_LOG_RUN_ERR("[PARA LOG] parallel log flush does not support DBStor");
        return OG_ERROR;
    }

    if (para_log_check_archive_allowed(session, kernel->db.ctrl.core.log_mode == ARCHIVE_LOG_ON ||
                                                    kernel->arch_ctx.is_archive) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (kernel->db.ctrl.core.lrep_mode == LOG_REPLICATION_ON) {
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "logic replication with parallel log flush");
        OG_LOG_RUN_ERR("[PARA LOG] parallel log flush does not support logic replication");
        return OG_ERROR;
    }

    if (kernel->lsnd_ctx.standby_num > 0 && !para_log_dual_cluster_enabled(session)) {
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "physical standby (lsnd) with parallel log flush");
        OG_LOG_RUN_ERR("[PARA LOG] parallel log flush does not support lsnd/physical standby");
        return OG_ERROR;
    }

    for (i = 0; i < OG_MAX_ARCH_DEST; i++) {
        arch_attr_t *arch_attr = &kernel->attr.arch_attr[i];
        if (arch_attr->dest_mode == LOG_ARCH_DEST_SERVICE && arch_attr->enable &&
            !para_log_dual_cluster_enabled(session)) {
            OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "physical standby (lsnd) with parallel log flush");
            OG_LOG_RUN_ERR("[PARA LOG] parallel log flush does not support lsnd archive dest");
            return OG_ERROR;
        }
    }

    logfile_set = MY_LOGFILE_SET(session);
    for (i = 0; i < logfile_set->logfile_hwm; i++) {
        log_file_t *file = &logfile_set->items[i];
        if (file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }

        if (file->ctrl->type == DEV_TYPE_ULOG) {
            OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "ULOG with parallel log flush");
            OG_LOG_RUN_ERR("[PARA LOG] parallel log flush does not support ULOG file %s", file->ctrl->name);
            return OG_ERROR;
        }
    }

    OG_LOG_RUN_INF("[PARA LOG] capability check passed groups=%u rbp=%u raft=%u archive=%u",
                   SYS_NUMA_GROUP_COUNT, (uint32)KNL_RBP_ENABLE(kernel),
                   (uint32)DB_IS_RAFT_ENABLED(kernel), (uint32)kernel->arch_ctx.is_archive);
    return OG_SUCCESS;
}

static bool32 para_log_slot_in_active_range(para_log_context_t *ogx, uint32 file_id)
{
    if (ogx->active_file <= ogx->curr_file) {
        return (bool32)(file_id >= ogx->active_file && file_id <= ogx->curr_file);
    }

    return (bool32)(file_id >= ogx->active_file || file_id <= ogx->curr_file);
}

/*
 * One sample per 32MB of a redo file. 512 buckets cover 16GB, which is one file.
 * Samples stay until the file asn changes. A shared ring would drop the rcy cut
 * after later flushes and the straddling file would be counted from its header.
 */
#define PARA_LOG_STAT_MARK_INTERVAL (32ULL * 1024ULL * 1024ULL)
#define PARA_LOG_STAT_BUCKETS 512

typedef struct st_para_log_stat_bucket {
    volatile uint64 pos;
    volatile uint64 lsn;
    atomic32_t seq; /* odd: write in progress; 0: empty; even: stable */
    uint32 reserved;
} para_log_stat_bucket_t;

typedef struct st_para_log_file_stat {
    uint32 asn;
    atomic32_t seq; /* odd while this file's buckets are reset */
    uint64 last_pos; /* lgwr only */
    atomic32_t pub_seq; /* even and nonzero: pub_* is one flush; 0: unpublished */
    atomic32_t pub_asn;
    volatile uint64 pub_pos;
    volatile uint64 pub_first;
    volatile uint64 pub_last;
    para_log_stat_bucket_t bucket[PARA_LOG_STAT_BUCKETS];
} para_log_file_stat_t;

typedef struct st_para_log_head_snap {
    uint32 asn;
    uint64 first_lsn;
    uint64 last_lsn;
    uint64 write_pos;
    bool32 stable;
} para_log_head_snap_t;

static uint64 para_log_stat_file_hdr(const log_file_t *file)
{
    return (uint64)CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
}

static uint64 para_log_stat_payload(const log_file_t *file, uint64 wpos, uint64 start)
{
    uint64 hdr = para_log_stat_file_hdr(file);

    if (start < hdr) {
        start = hdr;
    }
    if (wpos <= start) {
        return 0;
    }
    return wpos - start;
}

static para_log_file_stat_t *para_log_stat_tab_load(para_log_context_t *ogx)
{
    return (para_log_file_stat_t *)(uintptr_t)cm_atomic_barrier_read(&ogx->stat_file_tab);
}

static void para_log_stat_tab_store(para_log_context_t *ogx, para_log_file_stat_t *files)
{
    (void)cm_atomic_set_u64(&ogx->stat_file_tab, (uint64)(uintptr_t)files);
}

/* Even stable value, never 0. 0 means the tail has not been published. */
static uint32 para_log_stat_seq_pair(uint32 cur, uint32 *odd)
{
    uint32 stable = cur + 2;

    if (stable < 2) {
        stable = 2;
    }
    *odd = stable - 1;
    return stable;
}

static para_log_file_stat_t *para_log_stat_file_table(para_log_context_t *ogx)
{
    para_log_file_stat_t *files;
    uint32 bytes;
    errno_t ret;

    files = para_log_stat_tab_load(ogx);
    if (files != NULL) {
        return files;
    }

    bytes = (uint32)(sizeof(para_log_file_stat_t) * CPU_SEG_MAX_NUM);
    files = (para_log_file_stat_t *)cm_malloc(bytes);
    if (files == NULL) {
        if (ogx->stat_alloc_warned == 0) {
            ogx->stat_alloc_warned = 1;
            OG_LOG_RUN_WAR("[PARA LOG] DFX redo stat alloc failed group=%u bytes=%u", ogx->thread_idx, bytes);
        }
        return NULL;
    }
    ret = memset_sp(files, bytes, 0, bytes);
    knl_securec_check(ret);
    ogx->stat_file_cap = CPU_SEG_MAX_NUM;
    para_log_stat_tab_store(ogx, files);
    return files;
}

static void para_log_stat_reset_file(para_log_file_stat_t *fst, uint32 asn)
{
    uint32 seq = (uint32)cm_atomic32_get(&fst->seq);
    uint32 pub = (uint32)cm_atomic32_get(&fst->pub_seq);
    uint32 odd;
    uint32 pub_odd;
    uint32 stable = para_log_stat_seq_pair(seq, &odd);
    errno_t ret;

    (void)para_log_stat_seq_pair(pub, &pub_odd);
    (void)cm_atomic32_set(&fst->seq, (int32)odd);
    (void)cm_atomic32_set(&fst->pub_seq, (int32)pub_odd);
    ret = memset_sp(fst->bucket, sizeof(fst->bucket), 0, sizeof(fst->bucket));
    knl_securec_check(ret);
    fst->last_pos = 0;
    (void)cm_atomic32_set(&fst->pub_asn, 0);
    (void)cm_atomic_set_u64(&fst->pub_pos, 0);
    (void)cm_atomic_set_u64(&fst->pub_first, 0);
    (void)cm_atomic_set_u64(&fst->pub_last, 0);
    fst->asn = asn;
    (void)cm_atomic32_set(&fst->pub_seq, 0);
    (void)cm_atomic32_set(&fst->seq, (int32)stable);
}

/* Keep the earliest offset in a 32MB bucket. Bytes before pos have lsn <= this lsn. */
static void para_log_stat_publish_bucket(para_log_file_stat_t *fst, uint64 pos, uint64 lsn)
{
    uint64 idx64 = pos / PARA_LOG_STAT_MARK_INTERVAL;
    uint32 idx = (idx64 >= PARA_LOG_STAT_BUCKETS) ? (PARA_LOG_STAT_BUCKETS - 1) : (uint32)idx64;
    para_log_stat_bucket_t *bkt = &fst->bucket[idx];
    uint32 seq = (uint32)cm_atomic32_get(&bkt->seq);
    uint64 old_pos = cm_atomic_barrier_read(&bkt->pos);
    bool32 overflow = (bool32)(idx64 >= PARA_LOG_STAT_BUCKETS);
    uint32 odd;
    uint32 stable;

    if (!overflow && seq != 0 && old_pos != 0 && old_pos <= pos) {
        return;
    }
    stable = para_log_stat_seq_pair(seq, &odd);
    (void)cm_atomic32_set(&bkt->seq, (int32)odd);
    (void)cm_atomic_set_u64(&bkt->pos, pos);
    (void)cm_atomic_set_u64(&bkt->lsn, lsn);
    (void)cm_atomic32_set(&bkt->seq, (int32)stable);
}

static void para_log_stat_publish_tail(para_log_file_stat_t *fst, uint32 asn, uint64 first, uint64 last, uint64 pos)
{
    uint32 seq = (uint32)cm_atomic32_get(&fst->pub_seq);
    uint32 odd;
    uint32 stable = para_log_stat_seq_pair(seq, &odd);

    (void)cm_atomic32_set(&fst->pub_seq, (int32)odd);
    (void)cm_atomic32_set(&fst->pub_asn, (int32)asn);
    (void)cm_atomic_set_u64(&fst->pub_first, first);
    (void)cm_atomic_set_u64(&fst->pub_last, last);
    (void)cm_atomic_set_u64(&fst->pub_pos, pos);
    (void)cm_atomic32_set(&fst->pub_seq, (int32)stable);
}

/* Greatest sampled offset on this file generation whose lsn is still <= rcy. 0 means none. */
static uint64 para_log_stat_ckpt_pos(para_log_context_t *ogx, uint32 slot, uint32 asn, uint64 rcy_lsn, uint64 wpos)
{
    para_log_file_stat_t *files;
    para_log_file_stat_t *fst;
    uint32 cap;
    uint32 s1;
    uint32 s2;
    uint32 i;
    uint64 best = 0;

    if (ogx == NULL || rcy_lsn == 0) {
        return 0;
    }
    files = para_log_stat_tab_load(ogx);
    if (files == NULL) {
        return 0;
    }
    cap = ogx->stat_file_cap;
    if (slot >= cap) {
        return 0;
    }

    fst = &files[slot];
    s1 = (uint32)cm_atomic32_get(&fst->seq);
    if ((s1 & 1u) != 0 || fst->asn != asn) {
        return 0;
    }
    for (i = 0; i < PARA_LOG_STAT_BUCKETS; i++) {
        para_log_stat_bucket_t *bkt = &fst->bucket[i];
        uint32 b1 = (uint32)cm_atomic32_get(&bkt->seq);
        uint64 pos;
        uint64 lsn;
        uint32 b2;

        if (b1 == 0 || (b1 & 1u) != 0) {
            continue;
        }
        pos = cm_atomic_barrier_read(&bkt->pos);
        lsn = cm_atomic_barrier_read(&bkt->lsn);
        b2 = (uint32)cm_atomic32_get(&bkt->seq);
        if (b1 != b2 || (b2 & 1u) != 0) {
            continue;
        }
        if (pos == 0 || pos > wpos || lsn == 0 || lsn > rcy_lsn) {
            continue;
        }
        if (pos > best) {
            best = pos;
        }
    }
    s2 = (uint32)cm_atomic32_get(&fst->seq);
    if (s1 != s2 || fst->asn != asn) {
        return 0;
    }
    return best;
}

static bool32 para_log_stat_slot_active(uint16 active, uint16 curr, uint32 slot)
{
    if (active <= curr) {
        return (bool32)(slot >= active && slot <= curr);
    }
    return (bool32)(slot >= active || slot <= curr);
}

/* Tail published by lgwr after a flush: pos and last_lsn belong to the same pwrite. */
static bool32 para_log_stat_read_tail(para_log_context_t *ogx, uint32 slot, para_log_head_snap_t *snap)
{
    para_log_file_stat_t *files;
    para_log_file_stat_t *fst;
    uint32 cap;
    uint32 s1;
    uint32 s2;

    files = para_log_stat_tab_load(ogx);
    if (files == NULL) {
        return OG_FALSE;
    }
    cap = ogx->stat_file_cap;
    if (slot >= cap) {
        return OG_FALSE;
    }
    fst = &files[slot];
    s1 = (uint32)cm_atomic32_get(&fst->pub_seq);
    if (s1 == 0 || (s1 & 1u) != 0) {
        return OG_FALSE;
    }
    snap->asn = (uint32)cm_atomic32_get(&fst->pub_asn);
    snap->first_lsn = cm_atomic_barrier_read(&fst->pub_first);
    snap->last_lsn = cm_atomic_barrier_read(&fst->pub_last);
    snap->write_pos = cm_atomic_barrier_read(&fst->pub_pos);
    s2 = (uint32)cm_atomic32_get(&fst->pub_seq);
    if (s1 != s2 || (s2 & 1u) != 0) {
        return OG_FALSE;
    }
    snap->stable = OG_TRUE;
    return OG_TRUE;
}

/*
 * last_flushed_lrc is release-stored after write_pos. Acquire it first so a finished
 * flush's last_lsn and write_pos are both visible. A flush still in pwrite can show
 * the new last_lsn with the previous write_pos; that undercounts one batch.
 */
static void para_log_stat_snap_head(para_log_context_t *ogx, const log_file_t *file, para_log_head_snap_t *snap)
{
    uint32 i;

    (void)para_log_lrc_load_acquire(&ogx->last_flushed_lrc);
    snap->stable = OG_FALSE;
    snap->asn = file->head.asn;
    snap->first_lsn = file->head.first_lsn;
    snap->last_lsn = file->head.last_lsn;
    snap->write_pos = file->head.write_pos;
    for (i = 0; i < 3; i++) {
        uint64 last1 = file->head.last_lsn;

        snap->first_lsn = file->head.first_lsn;
        snap->write_pos = file->head.write_pos;
        snap->asn = file->head.asn;
        snap->last_lsn = file->head.last_lsn;
        if (last1 == snap->last_lsn) {
            snap->stable = OG_TRUE;
            return;
        }
    }
}

static uint64 para_log_stat_group_pending(para_log_context_t *ogx, uint64 rcy_lsn, bool32 *sampled)
{
    uint32 attempt;
    uint64 pending = 0;
    bool32 exact = OG_TRUE;

    if (sampled != NULL) {
        *sampled = OG_TRUE;
    }
    if (ogx == NULL) {
        return 0;
    }

    for (attempt = 0; attempt < 2; attempt++) {
        uint16 active = ogx->active_file;
        uint16 curr = ogx->curr_file;
        uint32 nslot = para_log_file_slot_count(ogx);
        uint32 slot;

        pending = 0;
        exact = OG_TRUE;
        for (slot = 0; slot < nslot; slot++) {
            log_file_t *file = ogx->files[slot];
            para_log_head_snap_t snap;
            uint64 cut;

            if (!para_log_stat_slot_active(active, curr, slot)) {
                continue;
            }
            if (file == NULL || file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg)) {
                continue;
            }
            if (!para_log_stat_read_tail(ogx, slot, &snap) || snap.asn != file->head.asn) {
                para_log_stat_snap_head(ogx, file, &snap);
            }
            if (snap.asn == OG_INVALID_ASN) {
                continue;
            }
            if (!snap.stable) {
                exact = OG_FALSE;
            }
            if (snap.last_lsn == 0 || snap.last_lsn == OG_INVALID_ID64 ||
                snap.write_pos <= para_log_stat_file_hdr(file)) {
                continue;
            }
            /* Whole file is behind the checkpoint. An unstable snap must not take this skip. */
            if (snap.stable && rcy_lsn > 0 && snap.last_lsn <= rcy_lsn) {
                continue;
            }
            /* Whole file is after the checkpoint, or rcy has not been established. */
            if (rcy_lsn == 0 || snap.first_lsn > rcy_lsn) {
                pending += para_log_stat_payload(file, snap.write_pos, 0);
                continue;
            }

            cut = para_log_stat_ckpt_pos(ogx, slot, snap.asn, rcy_lsn, snap.write_pos);
            if (cut == 0) {
                exact = OG_FALSE;
            }
            pending += para_log_stat_payload(file, snap.write_pos, cut);
        }
        if (ogx->active_file == active && ogx->curr_file == curr) {
            break;
        }
        exact = OG_FALSE;
    }

    if (sampled != NULL) {
        *sampled = exact;
    }
    return pending;
}

/* Lgwr only, and only when ENABLE_PARA_LOG_DFX is on. end_lsn is this flush's max curr. */
static void para_log_stat_note_flush(para_log_context_t *ogx, log_file_t *file, uint32 slot, uint64 start_pos,
                                     uint64 prev_lsn, uint64 end_lsn)
{
    para_log_file_stat_t *files;
    para_log_file_stat_t *fst;
    uint64 end_pos;
    uint32 asn;

    if (ogx == NULL || file == NULL || file->ctrl == NULL || slot >= CPU_SEG_MAX_NUM) {
        return;
    }

    asn = file->head.asn;
    end_pos = file->head.write_pos;
    if (asn == OG_INVALID_ASN || end_pos <= para_log_stat_file_hdr(file) || end_lsn == 0 ||
        end_lsn == OG_INVALID_ID64) {
        return;
    }

    files = para_log_stat_file_table(ogx);
    if (files == NULL || slot >= ogx->stat_file_cap) {
        return;
    }
    fst = &files[slot];
    if (fst->asn != asn) {
        para_log_stat_reset_file(fst, asn);
    }
    para_log_stat_publish_tail(fst, asn, file->head.first_lsn, end_lsn, end_pos);
    if (fst->last_pos != 0 && end_pos < fst->last_pos + PARA_LOG_STAT_MARK_INTERVAL) {
        return;
    }
    if (prev_lsn != 0 && prev_lsn != OG_INVALID_ID64 && start_pos > para_log_stat_file_hdr(file)) {
        para_log_stat_publish_bucket(fst, start_pos, prev_lsn);
    }
    para_log_stat_publish_bucket(fst, end_pos, end_lsn);
    fst->last_pos = end_pos;
}

uint64 para_log_stat_pending_bytes(knl_session_t *session)
{
    uint32 groups;
    uint32 i;
    uint64 rcy_lsn;
    uint64 pending = 0;

    if (session == NULL || session->kernel == NULL || !session->kernel->para_log_init) {
        return 0;
    }

    rcy_lsn = dtc_my_ctrl(session)->rcy_point.lsn;
    groups = SYS_NUMA_GROUP_COUNT;
    if (groups > KNL_PARA_LOG_MAX_GROUPS) {
        groups = KNL_PARA_LOG_MAX_GROUPS;
    }
    for (i = 0; i < groups; i++) {
        pending += para_log_stat_group_pending(session->kernel->para_log_ctx[i], rcy_lsn, NULL);
    }
    return pending;
}

uint64 para_log_stat_flushed_bytes(knl_session_t *session)
{
    uint32 groups;
    uint32 i;
    uint64 flushed = 0;

    if (session == NULL || session->kernel == NULL || !session->kernel->para_log_init) {
        return 0;
    }

    groups = SYS_NUMA_GROUP_COUNT;
    if (groups > KNL_PARA_LOG_MAX_GROUPS) {
        groups = KNL_PARA_LOG_MAX_GROUPS;
    }
    for (i = 0; i < groups; i++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[i];

        if (ogx == NULL) {
            continue;
        }
        flushed += cm_atomic_barrier_read(&ogx->dfx.flush_bytes);
    }
    return flushed;
}

bool32 para_log_writer_flush_stat(knl_session_t *session, uint32 group_id, para_log_writer_flush_t *out)
{
    para_log_context_t *ogx;
    log_file_t *file;
    uint32 groups;
    errno_t ret;

    if (out == NULL || session == NULL || session->kernel == NULL || !session->kernel->para_log_init) {
        return OG_FALSE;
    }

    groups = SYS_NUMA_GROUP_COUNT;
    if (groups > KNL_PARA_LOG_MAX_GROUPS) {
        groups = KNL_PARA_LOG_MAX_GROUPS;
    }
    if (group_id >= groups) {
        return OG_FALSE;
    }

    ogx = session->kernel->para_log_ctx[group_id];
    if (ogx == NULL) {
        return OG_FALSE;
    }

    ret = memset_sp(out, sizeof(para_log_writer_flush_t), 0, sizeof(para_log_writer_flush_t));
    knl_securec_check(ret);
    out->group_id = ogx->thread_idx;
    out->rcy_lsn = dtc_my_ctrl(session)->rcy_point.lsn;
    out->pending_bytes = para_log_stat_group_pending(ogx, out->rcy_lsn, &out->pending_sampled);
    out->dfx_on = ENABLE_PARA_LOG_DFX(session);
    out->file_name[0] = '-';
    out->file_name[1] = '\0';

    if (!para_log_file_slot_valid(ogx, ogx->curr_file)) {
        return OG_TRUE;
    }

    out->slot = ogx->curr_file;
    file = ogx->files[out->slot];
    if (file == NULL || file->ctrl == NULL) {
        return OG_TRUE;
    }

    {
        para_log_head_snap_t snap;

        if (!para_log_stat_read_tail(ogx, out->slot, &snap) || snap.asn != file->head.asn) {
            para_log_stat_snap_head(ogx, file, &snap);
        }
        out->asn = snap.asn;
        out->flushed_pos = snap.write_pos;
        out->first_lsn = snap.first_lsn;
        out->last_lsn = snap.last_lsn;
    }
    if (file->ctrl->name[0] != '\0') {
        ret = memcpy_sp(out->file_name, OG_FILE_NAME_BUFFER_SIZE, file->ctrl->name, OG_FILE_NAME_BUFFER_SIZE);
        knl_securec_check(ret);
        out->file_name[OG_FILE_NAME_BUFFER_SIZE - 1] = '\0';
    }
    return OG_TRUE;
}

/* Fill file_max_lsn from the on-disk head. Unused slots keep this too: recycle may
 * later advance active_file onto them, and a cached 0 would pin the ring forever. */
static void para_log_load_set_file_max_lsn(para_log_context_t *ogx, uint32 group_id, uint32 file_id,
                                           log_file_t *file, uint64 start_lsn)
{
    uint64 hdr_size = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);

    if (file->head.write_pos <= hdr_size) {
        file->head.first_lsn = 0;
        file->head.last_lsn = 0;
        ogx->file_max_lsn[file_id] = 0;
        return;
    }

    if (para_log_lsn_in_page_space(file->head.last_lsn, start_lsn)) {
        ogx->file_max_lsn[file_id] = file->head.last_lsn;
        return;
    }

    /* Has data but last_lsn not in commit space: forbid recycling by this value. */
    ogx->file_max_lsn[file_id] = OG_INVALID_ID64;
    OG_LOG_RUN_WAR("[PARA LOG] load ignore stale last_lsn group=%u slot=%u file=%s "
                   "last_lsn=%llu start_lsn=%llu write_pos=%llu",
                   group_id, file_id, file->ctrl->name, file->head.last_lsn, start_lsn, file->head.write_pos);
}

/*
 * Slots outside [active, curr] are not in this generation's ring. A previous switch
 * can leave their ctrl status ACTIVE; skip_idle only skips INACTIVE/UNUSED, so recycle
 * would later land on them and stall. Demote and persist so the slot is reusable.
 */
static status_t para_log_load_demote_unused_active(knl_session_t *session, para_log_context_t *ogx,
                                                   uint32 group_id, uint32 file_id, log_file_t *file)
{
    int32 old_status;

    if (session == NULL || ogx == NULL || file == NULL || file->ctrl == NULL) {
        return OG_SUCCESS;
    }

    if (file_id == ogx->curr_file || file_id == ogx->active_file) {
        return OG_SUCCESS;
    }

    old_status = (int32)file->ctrl->status;
    if (old_status != LOG_FILE_ACTIVE && old_status != LOG_FILE_CURRENT) {
        return OG_SUCCESS;
    }

    file->ctrl->status = LOG_FILE_INACTIVE;
    OG_LOG_RUN_INF("[PARA LOG] load demote leftover group=%u slot=%u file=%s asn=%u status %d -> INACTIVE",
                   group_id, file_id, file->ctrl->name, file->head.asn, old_status);

    if (db_save_log_ctrl(session, (uint32)file->ctrl->file_id, session->kernel->id) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[PARA LOG] load demote save ctrl failed group=%u slot=%u file=%s",
                       group_id, file_id, file->ctrl->name);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

status_t para_log_file_load(knl_session_t *session)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    uint32 group_count = SYS_NUMA_GROUP_COUNT;

    OG_RETURN_IFERR(para_log_check_group_coverage(session));

    uint64 start_lsn = (uint64)cm_atomic_get(&session->kernel->lsn);
    uint64 start_curr = dtc_my_ctrl(session)->lrp_point.lsn;
    if (start_lsn < start_curr) {
        start_lsn = start_curr;
    }

    cm_atomic_set((atomic_t *)&ogx->flushed_lsn, (int64)start_lsn);
    cm_atomic_set((atomic_t *)&ogx->flushed_lfn, (int64)ogx->flushed_lsn);

    for (uint32 i = 0; i < group_count; i++) {
        para_log_context_t *para_ogx = session->kernel->para_log_ctx[i];
        log_file_t *curr_file = NULL;

        if (para_ogx == NULL) {
            continue;
        }

        if (para_ogx->log_file_idx > CPU_SEG_MAX_NUM) {
            OG_LOG_RUN_ERR("[PARA LOG] group %u log_file_idx %u exceeds %u, refuse to truncate "
                           "(would skip log files and create recovery holes)",
                           i, para_ogx->log_file_idx, CPU_SEG_MAX_NUM);
            return OG_ERROR;
        }

        /* ctrl's para_log_last may lag behind the file head ASN (ctrl is flushed async after file switch). */
        para_log_fix_curr_by_asn(session, para_ogx);
        para_log_demote_extra_current(session, para_ogx);

        if (para_log_file_slot_valid(para_ogx, para_ogx->curr_file)) {
            curr_file = para_ogx->files[para_ogx->curr_file];
        }

        if (curr_file != NULL) {
            para_ogx->file_write_pos = curr_file->head.write_pos;
            para_ogx->head_buf_valid = OG_FALSE;
            para_ogx->head_flushed_wpos = 0;
            if (para_log_wpos_bound_covers(para_ogx, curr_file)) {
                para_ogx->head_flushed_wpos = curr_file->head.write_pos;
            }
        }

        for (uint32 file_id = 0; file_id < para_log_file_slot_count(para_ogx); file_id++) {
            log_file_t *file = para_ogx->files[file_id];
            bool32 in_use;

            if (file == NULL || file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg) ||
                file->head.asn == OG_INVALID_ASN) {
                para_ogx->file_max_lsn[file_id] = 0;
                continue;
            }

            in_use = para_log_slot_in_active_range(para_ogx, file_id);
            para_log_load_set_file_max_lsn(para_ogx, i, file_id, file, start_lsn);
            if (!in_use) {
                if (para_log_load_demote_unused_active(session, para_ogx, i, file_id, file) != OG_SUCCESS) {
                    return OG_ERROR;
                }
                OG_LOG_RUN_INF("[PARA LOG] load skip unused group=%u slot=%u file=%s asn=%u status=%d "
                               "write_pos=%llu file_max_lsn=%llu",
                               i, file_id, file->ctrl->name, file->head.asn, file->ctrl->status,
                               file->head.write_pos, para_ogx->file_max_lsn[file_id]);
                continue;
            }

            OG_LOG_RUN_INF("[PARA LOG] load group=%u slot=%u file=%s asn=%u status=%d write_pos=%llu "
                           "first_lsn=%llu last_lsn=%llu in_use=%u file_max_lsn=%llu",
                           i, file_id, file->ctrl->name, file->head.asn, file->ctrl->status, file->head.write_pos,
                           file->head.first_lsn, file->head.last_lsn, in_use, para_ogx->file_max_lsn[file_id]);
        }

        /* INACTIVE file head may still be at EOF, cannot compute free space by write_pos */
        para_log_rebuild_free_size(para_ogx);

        OG_LOG_RUN_INF("[PARA LOG] load group=%u files=%u active=%u curr=%u write_pos=%llu free=%lld",
                       i, para_ogx->log_file_idx, para_ogx->active_file, para_ogx->curr_file,
                       para_ogx->file_write_pos, (int64)cm_atomic_get(&para_ogx->free_size));
        para_log_persist_ctrl_if_dirty(session, para_ogx);
    }

    session->kernel->para_log_init = OG_TRUE;
    OG_LOG_RUN_INF("[PARA LOG] file_load done start_lsn=%llu flushed=%llu groups=%u",
                   start_lsn, ogx->flushed_lsn, group_count);
    return OG_SUCCESS;
}

void para_log_close(knl_session_t *session)
{
    uint32 cluster_count = SYS_NUMA_GROUP_COUNT;
    uint32 i;

    OG_LOG_RUN_INF("[PARA LOG] close begin groups=%u flushed=%llu", cluster_count,
                   cm_atomic_barrier_read(&session->kernel->redo_ctx.flushed_lsn));
    // stop all lgwr threads before freeing buffers; otherwise flush_by_numa may still be using flush_buf
    for (i = 0; i < cluster_count; i++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[i];
        if (ogx != NULL) {
            para_log_dfx_dump(session, ogx, "close");

            ogx->thread.closed = OG_TRUE;
            cm_futex_wake(&ogx->kick_futex, 1);
            cm_close_thread(&ogx->thread);
        }
    }

    for (i = 0; i < cluster_count; i++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[i];
        if (ogx != NULL) {
            para_log_persist_ctrl_if_dirty(session, ogx);
        }
    }

    for (i = 0; i < cluster_count; i++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[i];
        if (ogx == NULL) {
            continue;
        }

        para_log_free_flush_buf(ogx);
        {
            para_log_file_stat_t *stat_files = para_log_stat_tab_load(ogx);

            if (stat_files != NULL) {
                cm_free(stat_files);
                para_log_stat_tab_store(ogx, NULL);
            }
        }
        numa_free(ogx, sizeof(para_log_context_t));
        session->kernel->para_log_ctx[i] = NULL;
    }
}

static log_file_t *para_log_checked_file(const para_log_context_t *ogx, uint32 slot)
{
    log_file_t *file;

    knl_panic_log(ogx != NULL, "para log context is null");

    knl_panic_log(para_log_file_slot_valid(ogx, slot),
                  "para log file slot is out of range, panic info: group=%u slot=%u file_count=%u",
                  ogx->thread_idx, slot, ogx->log_file_idx);

    file = ogx->files[slot];
    knl_panic_log(file != NULL && file->ctrl != NULL,
                  "para log file pointer is null, panic info: group=%u slot=%u file_count=%u",
                  ogx->thread_idx, slot, ogx->log_file_idx);
    return file;
}

static uint64 para_log_file_capacity(const para_log_context_t *ogx)
{
    log_file_t *file;

    if (!para_log_file_slot_valid(ogx, ogx->curr_file)) {
        return 0;
    }

    file = ogx->files[ogx->curr_file];
    if (file == NULL || file->ctrl == NULL || file->ctrl->size <= 0) {
        return 0;
    }

    return (uint64)file->ctrl->size;
}

static uint64 para_log_inactive_capacity(const log_file_t *file)
{
    uint64 hdr;

    if (file == NULL || file->ctrl == NULL || file->ctrl->size <= 0) {
        return 0;
    }

    hdr = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    if ((uint64)file->ctrl->size <= hdr) {
        return 0;
    }

    /* switched-out INACTIVE file head write_pos often stays at EOF, cannot use log_file_freesize */
    return (uint64)file->ctrl->size - hdr;
}

static void para_log_rebuild_free_size(para_log_context_t *ogx)
{
    uint64 total = 0;
    uint32 i;
    uint32 n;

    if (ogx == NULL) {
        return;
    }

    n = para_log_file_slot_count(ogx);
    for (i = 0; i < n; i++) {
        log_file_t *file = ogx->files[i];

        if (file == NULL || file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }

        /* Only the slot lgwr appends to is free space. A leftover CURRENT must not inflate it. */
        if (file->ctrl->status == LOG_FILE_CURRENT && i == ogx->curr_file) {
            total += log_file_freesize(file);
            continue;
        }

        if (file->ctrl->status == LOG_FILE_INACTIVE || file->ctrl->status == LOG_FILE_UNUSED) {
            total += para_log_inactive_capacity(file);
        }
    }

    cm_atomic_set(&ogx->free_size, (int64)total);
}

static bool32 para_log_has_inactive_slot(const para_log_context_t *ogx)
{
    uint32 i;
    uint32 n;

    if (ogx == NULL) {
        return OG_FALSE;
    }

    n = para_log_file_slot_count(ogx);
    for (i = 0; i < n; i++) {
        log_file_t *file = ogx->files[i];

        if (file == NULL || file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }

        if (i == ogx->curr_file || i == ogx->active_file) {
            continue;
        }

        if (file->ctrl->status == LOG_FILE_INACTIVE || file->ctrl->status == LOG_FILE_UNUSED) {
            return OG_TRUE;
        }
    }

    return OG_FALSE;
}

static uint64 para_log_keep_size(knl_session_t *session, const para_log_context_t *ogx)
{
    uint32 groups;
    uint64 session_keep;
    uint64 file_size;

    groups = para_log_file_lgwr_count();
    if (groups == 0) {
        groups = 1;
    }

    session_keep = LOG_KEEP_SIZE(session, session->kernel) / groups;
    file_size = para_log_file_capacity(ogx);
    if (file_size == 0 || session_keep < file_size) {
        return session_keep;
    }

    return file_size;
}

bool32 para_log_has_keep_space(knl_session_t *session, para_log_context_t *ogx)
{
    para_log_context_t *file_ogx;
    uint64 free_size;

    knl_panic_log(session != NULL && ogx != NULL, "para log keep space args are null");
    file_ogx = para_log_file_ogx_of(session, ogx);
    if (file_ogx == NULL) {
        file_ogx = ogx;
    }
    free_size = (uint64)cm_atomic_get(&file_ogx->free_size);
    if (free_size > para_log_keep_size(session, file_ogx)) {
        return OG_TRUE;
    }

    /* When an INACTIVE slot is available to switch to, do not stall business because CURRENT tail is below KEEP */
    return para_log_has_inactive_slot(file_ogx);
}

void para_log_wait_keep_space(knl_session_t *session, para_log_context_t *ogx)
{
    para_log_context_t *file_ogx;

    knl_panic_log(session != NULL && ogx != NULL, "para log keep wait args are null");
    file_ogx = para_log_file_ogx_of(session, ogx);
    if (file_ogx == NULL) {
        file_ogx = ogx;
    }
    ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
    (void)cm_futex_wait(&file_ogx->space_futex, PARA_LOG_SPACE_WAIT_SLICE_MS);
}

static void para_log_wake_space_waiters(para_log_context_t *ogx)
{
    if (ogx == NULL) {
        return;
    }

    cm_futex_wake(&ogx->space_futex, PARA_LOG_SPACE_WAKE_COUNT);
}

/* b_flush_lock is a spinlock; recycling wait must happen outside the lock. */
static void para_log_wait_if_switch_blocked(knl_session_t *session, para_log_context_t *ogx)
{
    if (session == NULL || ogx == NULL) {
        return;
    }

    if (cm_atomic32_get(&ogx->switch_blocked) == 0) {
        return;
    }

    ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
    (void)cm_futex_wait(&ogx->space_futex, PARA_LOG_SPACE_WAIT_SLICE_MS);
}

static void para_log_maybe_kick_ckpt(knl_session_t *session, para_log_context_t *ogx)
{
    uint64 file_size;
    uint64 watermark;
    uint64 free_size;
    date_t now;

    if (session == NULL || ogx == NULL || DB_NOT_READY(session)) {
        return;
    }

    if (ogx->active_file == ogx->curr_file) {
        return;
    }

    file_size = para_log_file_capacity(ogx);
    if (file_size == 0) {
        return;
    }

    watermark = file_size * 2;
    free_size = (uint64)cm_atomic_get(&ogx->free_size);
    if (free_size > watermark) {
        return;
    }

    now = cm_now();
    if (ogx->last_ckpt_kick != 0 && (now - ogx->last_ckpt_kick) < PARA_LOG_CKPT_KICK_INTERVAL) {
        return;
    }

    ogx->last_ckpt_kick = now;
    ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
}

static bool32 para_log_get_next_file(knl_session_t *session, para_log_context_t *ogx, uint32 *next,
    bool32 use_curr, bool32 require_free)
{
    uint32 scanned = 0;
    uint32 file_count = para_log_file_slot_count(ogx);

    (void)session;

    if (use_curr) {
        knl_panic_log(para_log_file_slot_valid(ogx, ogx->curr_file),
                      "para log current file slot is out of range, panic info: group=%u curr_file=%u file_count=%u",
                      ogx->thread_idx, ogx->curr_file, ogx->log_file_idx);
        *next = ogx->curr_file;
    }

    if (file_count == 0) {
        return OG_FALSE;
    }

    for (;;) {
        log_file_t *logfile;

        CM_CYCLED_MOVE_NEXT(ogx->log_file_idx, *next);
        scanned++;
        if (scanned > file_count) {
            if (require_free) {
                return OG_FALSE;
            }

            knl_panic_log(0, "para log get next file wrapped without candidate, panic info: group=%u start=%u",
                          ogx->thread_idx, ogx->curr_file);
            return OG_FALSE;
        }

        logfile = para_log_checked_file(ogx, *next);
        if (LOG_IS_DROPPED(logfile->ctrl->flg)) {
            continue;
        }

        if (require_free) {
            if (logfile->ctrl->status == LOG_FILE_INACTIVE || logfile->ctrl->status == LOG_FILE_UNUSED) {
                return OG_TRUE;
            }

            continue;
        }

        return OG_TRUE;
    }
}

static bool32 para_log_pick_inactive_slot(knl_session_t *session, para_log_context_t *ogx, uint32 *next)
{
    log_file_t *file;

    if (!para_log_get_next_file(session, ogx, next, OG_TRUE, OG_TRUE)) {
        return OG_FALSE;
    }

    if (*next == ogx->curr_file || *next == ogx->active_file) {
        return OG_FALSE;
    }

    file = para_log_checked_file(ogx, *next);
    if (file->ctrl->status != LOG_FILE_INACTIVE && file->ctrl->status != LOG_FILE_UNUSED) {
        return OG_FALSE;
    }

    return OG_TRUE;
}

static void para_log_write_file_head(para_log_context_t *ogx, log_file_t *file)
{
    char *log_head_buf = ogx->logwr_head_buf;
    int32 size;
    bool32 cached;
    bool32 release_latch = OG_FALSE;
    log_file_head_t snap;

    if (file->ctrl->type == DEV_TYPE_ULOG) {
        return;
    }

    /* Do not publish a head recycle has already cleared in memory. */
    if (!log_seal_head_for_flush(ogx->session, file, &snap, OG_TRUE, &release_latch)) {
        return;
    }

    /* since rebuild ctrlfiles was supported, the log file ctrl info was backup in the first block of log file. in
     * order not to overwrite it, we need to read it before write in flush log file head */
    size = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    cached = (bool32)(ogx->head_buf_valid && ogx->head_buf_file == file->ctrl->file_id);
    if (!cached && cm_read_device(file->ctrl->type, file->handle, 0, log_head_buf, size) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[LOG] failed to read %s ", file->ctrl->name);
        if (release_latch) {
            cm_unlatch(&file->latch, NULL);
        }
        CM_ABORT(0, "[LOG] ABORT INFO: read redo head:%s, offset:%u, size:%lu failed.", file->ctrl->name, 0,
                 sizeof(log_file_head_t));
    }

    *(log_file_head_t *)log_head_buf = snap;

    size = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    if (cm_write_device(file->ctrl->type, file->handle, 0, log_head_buf, size) != OG_SUCCESS) {
        ogx->head_buf_valid = OG_FALSE;
        OG_LOG_ALARM(WARN_FLUSHREDO, "'file-name':'%s'}", file->ctrl->name);
        if (release_latch) {
            cm_unlatch(&file->latch, NULL);
        }
        CM_ABORT(0, "[LOG] ABORT INFO: flush redo file:%s, offset:%u, size:%lu failed.", file->ctrl->name, 0,
                 sizeof(log_file_head_t));
    }
    para_log_note_head_flushed(ogx->session, file);
    if (release_latch) {
        cm_unlatch(&file->latch, NULL);
    }
}

static void para_log_ensure_wpos_bound(para_log_context_t *ogx, log_file_t *file)
{
    uint64 hdr;

    if (file->ctrl->type == DEV_TYPE_ULOG || DB_IS_CHECKSUM_OFF(ogx->session)) {
        return;
    }

    hdr = (uint64)CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    if (file->head.write_pos <= hdr || para_log_wpos_bound_covers(ogx, file)) {
        return;
    }
    para_log_write_file_head(ogx, file);
}

static void para_log_publish_wpos_if_due(para_log_context_t *ogx, log_file_t *file)
{
    uint64 published;
    uint64 wpos;

    if (file->ctrl->type == DEV_TYPE_ULOG || DB_IS_CHECKSUM_OFF(ogx->session)) {
        return;
    }

    published = ogx->head_flushed_wpos;
    wpos = file->head.write_pos;
    if (wpos > published && (wpos - published) >= (uint64)PARA_LOG_HEAD_FLUSH_GAP) {
        para_log_write_file_head(ogx, file);
    }
}

static void para_log_flush_head(para_log_context_t *ogx, log_file_t *file)
{
    if (file->ctrl->type == DEV_TYPE_ULOG) {
        OG_LOG_RUN_INF("NO need flush head for ulog %s.", file->ctrl->name);
        return;
    }

    para_log_write_file_head(ogx, file);

    if (para_log_fredosync(file->ctrl->type, file->handle) != OG_SUCCESS) {
        OG_LOG_ALARM(WARN_FLUSHREDO, "'file-name':'%s'}", file->ctrl->name);
        CM_ABORT(0, "[LOG] ABORT INFO: fdatasync redo file head %s failed.", file->ctrl->name);
    }

    OG_LOG_DEBUG_INF("Flush log[%u] head with asn %u status %d rcy_off %llu write_pos=%llu first_lsn=%llu",
                     file->ctrl->file_id, file->head.asn, file->ctrl->status, file->head.rcy_off, file->head.write_pos,
                     file->head.first_lsn);
}

void para_log_ckpt_flush_rcy_off(knl_session_t *session)
{
    uint64 rcy_lsn;
    uint32 group_count;
    uint32 i;

    if (session == NULL || session->kernel == NULL || !ENABLE_PARA_LOG_FLUSH(session)) {
        return;
    }

    rcy_lsn = dtc_my_ctrl(session)->rcy_point.lsn;
    if (rcy_lsn == 0) {
        return;
    }

    group_count = SYS_NUMA_GROUP_COUNT;
    for (i = 0; i < group_count; i++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[i];
        uint32 slot;
        uint32 nslot;

        if (ogx == NULL) {
            continue;
        }

        nslot = para_log_file_slot_count(ogx);
        cm_spin_lock(&ogx->b_flush_lock.lock, NULL);
        for (slot = 0; slot < nslot; slot++) {
            log_file_t *file = ogx->files[slot];
            uint64 hdr;
            uint64 wpos;
            uint64 last_lsn;

            if (file == NULL || file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg) ||
                file->head.asn == OG_INVALID_ASN) {
                continue;
            }

            hdr = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
            wpos = file->head.write_pos;
            last_lsn = file->head.last_lsn;
            if (!para_log_lsn_in_page_space(last_lsn, rcy_lsn) || wpos <= hdr) {
                continue;
            }

            if (file->head.rcy_off == wpos) {
                continue;
            }

            file->head.rcy_off = wpos;
            para_log_flush_head(ogx, file);
            OG_LOG_RUN_INF("[PARA LOG] ckpt rcy_off group=%u slot=%u file=%s rcy_off=%llu last_lsn=%llu "
                           "rcy_lsn=%llu status=%d",
                           i, slot, file->ctrl->name, file->head.rcy_off, last_lsn, rcy_lsn, file->ctrl->status);
        }
        cm_spin_unlock(&ogx->b_flush_lock.lock);
    }
}

static status_t para_log_check_active_log_asn(knl_session_t *session, para_log_context_t *ogx, uint32 *pre_asn)
{
    if (!para_log_file_slot_valid(ogx, ogx->active_file) || ogx->files[ogx->active_file] == NULL ||
        ogx->files[ogx->active_file]->ctrl == NULL) {
        OG_LOG_RUN_ERR("[LOG] para log group %u active file index %u is invalid, file_count %u",
                       ogx->thread_idx, ogx->active_file, ogx->log_file_idx);
        return OG_ERROR;
    }

    *pre_asn = OG_INVALID_ASN;
    uint32 file_id = ogx->active_file;
    log_file_t *logfile = NULL;
    log_file_t *curr_file = ogx->files[ogx->curr_file];
    uint32 curr_asn = OG_INVALID_ASN;

    if (curr_file != NULL && curr_file->ctrl != NULL) {
        curr_asn = curr_file->head.asn;
    }

    while (file_id != ogx->curr_file) {
        if (!para_log_file_slot_valid(ogx, file_id) || ogx->files[file_id] == NULL ||
            ogx->files[file_id]->ctrl == NULL) {
            OG_LOG_RUN_ERR("[LOG] para log group %u file index %u is invalid, file_count %u",
                           ogx->thread_idx, file_id, ogx->log_file_idx);
            return OG_ERROR;
        }

        logfile = ogx->files[file_id];
        /* Recycle marks slots INACTIVE (not UNUSED). Skip both so a just-recycled
         * slot between active and curr does not fail the ASN walk. */
        if (logfile->ctrl->status == LOG_FILE_UNUSED || logfile->ctrl->status == LOG_FILE_INACTIVE) {
            (void)para_log_get_next_file(session, ogx, &file_id, OG_FALSE, OG_FALSE);
            continue;
        }

        if (logfile->head.asn == OG_INVALID_ASN) {
            OG_LOG_RUN_ERR("[LOG] asn of redo log %s is invalid", logfile->ctrl->name);
            return OG_ERROR;
        }

        /* Same generation as the file lgwr is writing. It is not the previous ASN. */
        if (curr_asn != OG_INVALID_ASN && logfile->head.asn == curr_asn) {
            OG_LOG_RUN_WAR("[PARA LOG] asn walk skip duplicate group=%u file=%s asn=%u",
                           ogx->thread_idx, logfile->ctrl->name, logfile->head.asn);
            (void)para_log_get_next_file(session, ogx, &file_id, OG_FALSE, OG_FALSE);
            continue;
        }

        if (*pre_asn != OG_INVALID_ASN && logfile->head.asn != *pre_asn + 1) {
            OG_LOG_RUN_ERR("[LOG] redo log asn are not continuous, %s asn: %u, previous log asn: %u",
                logfile->ctrl->name, logfile->head.asn, *pre_asn);
            return OG_ERROR;
        }

        *pre_asn = logfile->head.asn;
        (void)para_log_get_next_file(session, ogx, &file_id, OG_FALSE, OG_FALSE);
    }
    return OG_SUCCESS;
}

status_t para_log_check_asn(knl_session_t *session)
{
    uint32 group_count = SYS_NUMA_GROUP_COUNT;
    uint32 i;

    /*
     * After recovery, drop already-checkpointed files before the ASN walk.
     * A stale file_max_lsn=0 used to pin active_file on an old slot; later
     * switches reused the other slots and left a hole (e.g. asn 3 then 6)
     * that this check would reject, refusing OPEN.
     */
    for (i = 0; i < group_count; i++) {
        para_log_recycle_file(session, i, NULL);
    }

    for (i = 0; i < group_count; i++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[i];
        log_file_t *logfile;

        if (ogx == NULL || ogx->log_file_idx == 0) {
            continue;
        }

        if (!para_log_file_slot_valid(ogx, ogx->curr_file) || ogx->files[ogx->curr_file] == NULL) {
            OG_LOG_RUN_ERR("[LOG] para log group %u current file index %u is invalid, file_count %u", i,
                           ogx->curr_file, ogx->log_file_idx);
            return OG_ERROR;
        }

        logfile = ogx->files[ogx->curr_file];
        if (logfile->ctrl == NULL) {
            OG_LOG_RUN_ERR("[LOG] para log group %u current file ctrl is null", i);
            return OG_ERROR;
        }

        if (logfile->ctrl->type == DEV_TYPE_ULOG) {
            continue;
        }

        /* Parallel redo has no log_batch_t; do not parse first-batch LFN. ckpt synth points use asn=0. */
        if (logfile->head.asn == OG_INVALID_ASN || logfile->ctrl->status != LOG_FILE_CURRENT) {
            OG_LOG_RUN_ERR("[LOG] para log group %u current file %s asn/status invalid, asn=%u status=%d", i,
                           logfile->ctrl->name, logfile->head.asn, logfile->ctrl->status);
            return OG_ERROR;
        }

        if (ogx->active_file == ogx->curr_file) {
            continue;
        }

        uint32 last_active_asn;
        if (para_log_check_active_log_asn(session, ogx, &last_active_asn) != OG_SUCCESS) {
            return OG_ERROR;
        }

        if (last_active_asn != OG_INVALID_ASN && logfile->head.asn != last_active_asn + 1) {
            OG_LOG_RUN_ERR("[LOG] redo log asn are not continuous, %s asn: %u, previous log asn: %u",
                logfile->ctrl->name, logfile->head.asn, last_active_asn);
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

status_t para_log_fredosync(device_type_t type, int32 handle)
{
    if (type != DEV_TYPE_FILE) {
        return OG_SUCCESS;
    }

    return cm_fdatasync_file(handle);
}

bool32 para_log_need_flush(knl_session_t *session)
{
    uint32 cluster_count = SYS_NUMA_GROUP_COUNT;
    for (int i = 0; i < cluster_count; i++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[i];        
        if (ogx == NULL) {
            continue;
        }

        if (cm_atomic_barrier_read(&ogx->last_flushed_pos) !=
            cm_atomic_barrier_read((volatile uint64 *)&ogx->log_buf_ctx.ctl.struct128.curr_byte_pos)) {
            return OG_TRUE;
        }
    }

    return OG_FALSE;
}

/*
 * Snapshot the per-lane flush barrier: the last LRC reserved in each lane at the moment
 * self_flush starts. Waiting on the live reservation counter instead (as para_log_need_flush
 * does) makes the target move with incoming traffic, so under sustained write load the waiter
 * never catches up and the 60s guard aborts the instance.
 *
 * The reservation counter inside the 128-bit ctl is read rather than the cached reserved_lrc:
 * reserved_lrc is published after the CAS, so concurrent reservers can make it momentarily go
 * backwards and understate the barrier. The commit path avoids touching the ctl cache line on
 * purpose, but self_flush runs per checkpoint, not per commit, so one load per lane is free.
 */
void para_log_snap_flush_lrc(knl_session_t *session, int32 *targets, uint32 groups)
{
    uint32 g;

    for (g = 0; g < groups; g++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[g];
        int32 flushed;
        int32 next_lrc;

        if (ogx == NULL) {
            targets[g] = -1;
            continue;
        }

        flushed = para_log_lrc_load_acquire(&ogx->last_flushed_lrc);
        next_lrc = (int32)cm_atomic32_get((atomic32_t *)&ogx->log_buf_ctx.ctl.struct128.curr_lrc);
        if (next_lrc == 0) {
            targets[g] = (flushed < 0) ? -1 : 0x7FFFFFFF;
            continue;
        }
        targets[g] = next_lrc - 1;
    }
}

static bool32 para_log_flush_lrc_reached(knl_session_t *session, const int32 *targets, uint32 groups,
                                         uint32 *lag_group)
{
    uint32 g;

    for (g = 0; g < groups; g++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[g];

        if (ogx == NULL) {
            continue;
        }

        if (!para_log_lrc_reached(para_log_lrc_load_acquire(&ogx->last_flushed_lrc), targets[g])) {
            *lag_group = g;
            return OG_FALSE;
        }
    }

    return OG_TRUE;
}

/*
 * Resolve the LSN used to decide recycle. Cached file_max_lsn may be 0 when:
 *  - the slot was unused at load, then active_file later advanced onto it, or
 *  - switch zeroed the cache and no flush has published a new last_lsn yet.
 * Treating 0 as "not in page LSN space" pins active_file and the ring wraps
 * around the stuck slot, creating an ASN hole. Fall back to the file head;
 * header-only files are empty and recyclable.
 */
static bool32 para_log_recycle_resolve_max_lsn(para_log_context_t *ogx, uint32 file_id, log_file_t *file,
                                               uint64 curr_hi, uint64 *max_lsn)
{
    uint64 cached;
    uint64 hdr;

    cached = ogx->file_max_lsn[file_id];
    if (para_log_lsn_in_page_space(cached, curr_hi)) {
        *max_lsn = cached;
        return OG_TRUE;
    }

    if (para_log_lsn_in_page_space(file->head.last_lsn, curr_hi)) {
        ogx->file_max_lsn[file_id] = file->head.last_lsn;
        *max_lsn = file->head.last_lsn;
        OG_LOG_RUN_INF("[PARA LOG] recycle refresh max_lsn group=%u slot=%u file=%s from_head=%llu",
                       ogx->thread_idx, file_id, file->ctrl->name, file->head.last_lsn);
        return OG_TRUE;
    }

    hdr = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    if (file->head.write_pos <= hdr) {
        ogx->file_max_lsn[file_id] = 0;
        *max_lsn = 0;
        return OG_TRUE;
    }

    *max_lsn = cached;
    return OG_FALSE;
}

static bool32 para_log_recycle_skip_idle(knl_session_t *session, para_log_context_t *ogx, uint32 *file_id)
{
    uint32 scanned = 0;
    uint32 file_count = para_log_file_slot_count(ogx);

    for (;;) {
        log_file_t *file;

        if (!para_log_file_slot_valid(ogx, *file_id) || ogx->files[*file_id] == NULL ||
            ogx->files[*file_id]->ctrl == NULL) {
            return OG_FALSE;
        }

        file = ogx->files[*file_id];
        if (*file_id == ogx->curr_file || file->ctrl->status == LOG_FILE_ACTIVE ||
            file->ctrl->status == LOG_FILE_CURRENT) {
            return OG_TRUE;
        }

        OG_LOG_RUN_INF("[PARA LOG] recycle skip idle group=%u slot=%u status=%u", ogx->thread_idx, *file_id,
                       file->ctrl->status);
        if (!para_log_get_next_file(session, ogx, file_id, OG_FALSE, OG_FALSE)) {
            return OG_FALSE;
        }
        scanned++;
        if (scanned > file_count) {
            return OG_FALSE;
        }
    }
}

void para_log_recycle_file(knl_session_t *session, uint32 group_id, log_point_t *point)
{
    para_log_context_t *ogx;
    uint64 rcy_lsn;

    if (group_id >= CPU_SEG_MAX_NUM) {
        return;
    }

    ogx = session->kernel->para_log_ctx[group_id];
    if (ogx == NULL) {
        return;
    }

    rcy_lsn = dtc_my_ctrl(session)->rcy_point.lsn;
    if (point != NULL && point->lsn < rcy_lsn) {
        rcy_lsn = point->lsn;
    }
    /*
     * A running parallel backup keeps the recovery point it captured before
     * copying datafiles. Live checkpoints move past that point; recycling
     * here would drop redo the backup still has to copy.
     */
    rcy_lsn = bak_para_backup_rcy_lsn(session, rcy_lsn);

    log_lock_logfile(session);
    uint32 file_id = ogx->active_file;
    uint32 recycled_fid;
    bool32 advanced;
    while (file_id != ogx->curr_file) {
        log_file_t *file;

        if (!para_log_file_slot_valid(ogx, file_id)) {
            break;
        }

        file = ogx->files[file_id];
        if (file == NULL || file->ctrl == NULL) {
            break;
        }

        if (file->ctrl->status == LOG_FILE_INACTIVE || file->ctrl->status == LOG_FILE_UNUSED) {
            if (!para_log_recycle_skip_idle(session, ogx, &file_id)) {
                break;
            }
            ogx->active_file = (uint16)file_id;
            dtc_my_ctrl(session)->para_log_first[group_id] = (uint32)file_id;
            continue;
        }

        {
            bool32 archive_on = (session->kernel->arch_ctx.is_archive ||
                                 session->kernel->db.ctrl.core.log_mode == ARCHIVE_LOG_ON) &&
                                cm_dbs_is_enable_dbs() != OG_TRUE;

            if (para_arch_recycle_needs_archive(archive_on, file->head.asn, file->ctrl->archived)) {
                OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                     "[PARA LOG] recycle blocked reason=not_archived group=%u slot=%u file=%s asn=%u",
                                     group_id, file_id, file->ctrl->name, file->head.asn);
                break;
            }
        }

        {
            uint64 max_lsn = 0;
            uint64 curr_hi = (uint64)cm_atomic_get(&session->kernel->lsn);

            if (!para_log_recycle_resolve_max_lsn(ogx, file_id, file, curr_hi, &max_lsn)) {
                OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                     "[PARA LOG] recycle blocked group=%u slot=%u file=%s max_lsn=%llu "
                                     "rcy_lsn=%llu (not in page LSN space)",
                                     group_id, file_id, file->ctrl->name, max_lsn, rcy_lsn);
                break;
            }

            if (max_lsn > rcy_lsn) {
                OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                     "[PARA LOG] recycle blocked group=%u slot=%u file=%s max_lsn=%llu "
                                     "stored_max=%llu rcy_lsn=%llu",
                                     group_id, file_id, file->ctrl->name, max_lsn,
                                     ogx->file_max_lsn[file_id], rcy_lsn);
                break;
            }
        }

        OG_LOG_RUN_INF("[PARA LOG] recycle group=%u slot=%u file=%s asn=%u max_lsn=%llu rcy_lsn=%llu",
                       group_id, file_id, file->ctrl->name, file->head.asn, ogx->file_max_lsn[file_id], rcy_lsn);
        /*
         * The lgwr picks its next file by scanning for an INACTIVE/UNUSED slot and does so
         * without log_lock_logfile, so ctrl->status is what publishes the slot as reusable.
         * Reset the header and credit the free size first and only then flip the status,
         * otherwise a concurrent para_log_switch_file() can grab the slot, write its new
         * header and start appending, and the resets below would wipe that header back to
         * OG_INVALID_ASN / an empty write_pos - losing the whole file worth of WAL.
         */
        knl_begin_session_wait(session, LOG_RECYCLE, OG_FALSE);
        cm_latch_x(&file->latch, session->id, NULL);
        file->head.asn = OG_INVALID_ASN;
        file->head.write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
        file->head.last_lsn = 0;
        file->head.first_lsn = 0;
        file->head.rcy_off = 0;
        ogx->file_max_lsn[file_id] = 0;
        file->arch_pos = 0;
        cm_unlatch(&file->latch, NULL);

        cm_atomic_add(&ogx->free_size, (int64)log_file_freesize(file));

        CM_MFENCE;
        recycled_fid = (uint32)file->ctrl->file_id;

        /*
         * Keep the slot ACTIVE until para_log_first is advanced and INACTIVE is
         * durable. lgwr treats INACTIVE as reusable and does not take
         * log_lock_logfile, so publishing first lets switch rewrite the slot
         * while this save is still in flight.
         */
        (void)para_log_get_next_file(session, ogx, &file_id, OG_FALSE, OG_FALSE);
        advanced = para_log_recycle_skip_idle(session, ogx, &file_id);
        if (advanced) {
            ogx->active_file = (uint16)file_id;
            dtc_my_ctrl(session)->para_log_first[group_id] = (uint32)file_id;
            ogx->dfx.recycle_cnt++;
            para_log_dfx_dump(session, ogx, "recycle");
        }

        cm_latch_x(&file->latch, session->id, NULL);
        file->ctrl->archived = OG_FALSE;
        file->ctrl->status = LOG_FILE_INACTIVE;
        /*
         * One save is enough: db_save_log_ctrl writes the recycled file's ctrl
         * page and, in cluster mode, the node ctrl that holds para_log_first.
         * The new active slot is unchanged here, so its page does not need a
         * second write. Saving only the new active page left the recycled slot
         * ACTIVE on disk when the two files sat on different ctrl pages.
         */
        if (db_save_log_ctrl(session, recycled_fid, session->kernel->id) != OG_SUCCESS) {
            cm_unlatch(&file->latch, NULL);
            CM_ABORT(0, "[LOG] ABORT INFO: save core control file failed when recycling para log file");
        }
        cm_unlatch(&file->latch, NULL);
        para_log_wake_space_waiters(ogx);

        if (!advanced) {
            break;
        }
    }

    knl_end_session_wait(session, LOG_RECYCLE);
    log_unlock_logfile(session);
}

static void para_log_recycle_status_entry(volatile para_log_ins_status_ent_t *entry, bool32 clear_curr_lsn)
{
    int32 old_lrc;
    int32 next_lrc;

    old_lrc = (int32)cm_atomic32_get((atomic32_t *)&entry->lrc);
    next_lrc = get_log_buf_next_lrc(old_lrc, RD_STATUS_ENTRIES_POWER);
    /* Drop the previous generation's curr_lsn before the next lrc becomes visible. */
    if (clear_curr_lsn) {
        (void)cm_atomic_set_u64((volatile uint64 *)&entry->curr_lsn, 0);
    }
    (void)cm_atomic32_set((atomic32_t *)&entry->lrc, next_lrc);
    /* release: lrc before NOT_COPIED, plain STR on ARM cannot guarantee this order */
    para_log_status_store_release(entry, RD_NOT_COPIED);
}

static inline void para_log_wait_and_claim_slot(para_log_buf_ctx_t *buf_ctx,
    volatile para_log_ins_status_ent_t *entry, int32 curr_lrc, uint32 group_id, uint64 *spin_acc,
    bool32 clear_curr_lsn)
{
    uint32 power = RD_STATUS_ENTRIES_POWER;
    uint32 wait_times = 0;

    for (;;) {
        uint8 status = para_log_status_load_acquire(entry);
        int32 entry_lrc;

        if (status == RD_COPIED) {
            if ((++wait_times & 0xFFF) == 1) {
                OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                     "[PARA LOG] slot wait COPIED group=%u lrc=%d entry_lrc=%d spins=%u",
                                     group_id, curr_lrc, (int32)cm_atomic32_get((atomic32_t *)&entry->lrc),
                                     wait_times);
            }

            if (spin_acc != NULL) {
                (*spin_acc)++;
            }

            cm_spin_sleep();
            continue;
        }

        entry_lrc = (int32)cm_atomic32_get((atomic32_t *)&entry->lrc);

        if (entry_lrc != 0) {
            knl_panic_log(is_log_buf_same_slot(entry_lrc, curr_lrc, power),
                "redo slot index mismatch, entry_lrc %d curr_lrc %d power %u", entry_lrc, curr_lrc, power);
            if (entry_lrc != curr_lrc) {
                if ((++wait_times & 0xFFF) == 1) {
                    OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                         "[PARA LOG] slot wait ticket group=%u lrc=%d entry_lrc=%d spins=%u",
                                         group_id, curr_lrc, entry_lrc, wait_times);
                }

                if (spin_acc != NULL) {
                    (*spin_acc)++;
                }

                cm_spin_sleep();
                continue;
            }
        }

        if (status != RD_NOT_COPIED) {
            cm_spin_sleep();
            continue;
        }

        /* Publish lrc only after curr_lsn is 0, so a scan cannot pair this lrc with the previous generation. */
        if (clear_curr_lsn) {
            (void)cm_atomic_set_u64((volatile uint64 *)&entry->curr_lsn, 0);
        }
        (void)cm_atomic32_exchange((atomic32_t *)&entry->lrc, curr_lrc);
        return;
    }
}

static bool32 para_log_writer_alive(const para_log_context_t *ogx)
{
    para_log_context_t *home;

    if (ogx == NULL || ogx->session == NULL) {
        return OG_FALSE;
    }

    home = para_log_file_ogx_of(ogx->session, ogx);
    if (home == NULL) {
        home = (para_log_context_t *)ogx;
    }
    return (bool32)(home->thread.id != 0 && !home->thread.closed);
}

static void para_log_kick_writer(para_log_context_t *ogx, bool32 new_req)
{
    para_log_context_t *home;

    if (ogx == NULL) {
        return;
    }

    home = (ogx->session != NULL) ? para_log_file_ogx_of(ogx->session, ogx) : ogx;
    if (home == NULL) {
        home = ogx;
    }

    if (new_req) {
        (void)cm_atomic_inc(&home->flush_req);
    }

    cm_futex_wake(&home->kick_futex, 1);
}

static status_t para_log_direct_flush_group(knl_session_t *session, para_log_context_t *ogx, uint32 group_id)
{
    para_log_context_t *file_ogx;
    status_t flush_ret;

    file_ogx = para_log_file_ogx_of(session, ogx);
    if (file_ogx == NULL) {
        file_ogx = ogx;
    }

    cm_spin_lock(&file_ogx->b_flush_lock.lock, &session->stat->spin_stat.stat_log_flush);
    flush_ret = para_log_flush_by_numa(session, group_id);
    cm_spin_unlock(&file_ogx->b_flush_lock.lock);
    para_log_wait_if_switch_blocked(session, file_ogx);
    para_log_persist_ctrl_if_dirty(session, file_ogx);
    para_log_dfx_dump_due(session, file_ogx);

    return flush_ret;
}

status_t para_log_self_flush(knl_session_t *session, log_point_t *point, knl_scn_t *scn, uint64 *lsn)
{
    log_context_t *redo_ctx = &session->kernel->redo_ctx;
    status_t result = OG_SUCCESS;
    uint32 lgwr_count = para_log_file_lgwr_count();
    uint64 durable_lsn;
    uint32 wait_loops = 0;
    bool32 any_writer = OG_FALSE;
    date_t wait_begin;
    uint32 groups = SYS_NUMA_GROUP_COUNT;
    uint32 lag_group = 0;
    int32 targets[KNL_PARA_LOG_MAX_GROUPS];

    wait_begin = cm_now();
    if (groups > KNL_PARA_LOG_MAX_GROUPS) {
        groups = KNL_PARA_LOG_MAX_GROUPS;
    }
    para_log_snap_flush_lrc(session, targets, groups);

    for (uint32 numa = 0; numa < lgwr_count; numa++) {
        uint32 home = para_log_numa_home_group(numa);
        para_log_context_t *ogx = session->kernel->para_log_ctx[home];
        status_t flush_ret;

        if (ogx == NULL) {
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                 "[PARA LOG] self_flush skip uninitialized file_numa=%u home=%u", numa, home);
            continue;
        }

        if (para_log_writer_alive(ogx)) {
            para_log_kick_writer(ogx, OG_TRUE);
            any_writer = OG_TRUE;
            continue;
        }

        flush_ret = para_log_direct_flush_group(session, ogx, home);
        if (flush_ret != OG_SUCCESS) {
            result = flush_ret;
        }
    }

    while (!para_log_flush_lrc_reached(session, targets, groups, &lag_group)) {
        bool32 alive = OG_FALSE;
        para_log_context_t *wait_ogx = NULL;

        for (uint32 numa = 0; numa < lgwr_count; numa++) {
            uint32 home = para_log_numa_home_group(numa);
            para_log_context_t *ogx = session->kernel->para_log_ctx[home];
            status_t flush_ret;

            if (ogx == NULL) {
                continue;
            }

            if (para_log_writer_alive(ogx)) {
                alive = OG_TRUE;
                if (wait_ogx == NULL) {
                    wait_ogx = ogx;
                }

                para_log_kick_writer(ogx, OG_FALSE);
            } else {
                flush_ret = para_log_direct_flush_group(session, ogx, home);
                if (flush_ret != OG_SUCCESS) {
                    result = flush_ret;
                }
            }
        }

        if (!alive) {
            break;
        }

        if (para_log_wait_timed_out(wait_begin)) {
            para_log_context_t *lag_ogx = session->kernel->para_log_ctx[lag_group];

            CM_ABORT(0, "[PARA LOG] ABORT INFO: self_flush wait timeout, lag_group=%u need_lrc=%d flushed_lrc=%d",
                     lag_group, targets[lag_group],
                     (lag_ogx == NULL) ? -1 : para_log_lrc_load_acquire(&lag_ogx->last_flushed_lrc));
        }

        if ((++wait_loops & 0x3F) == 1) {
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                 "[PARA LOG] self_flush wait lag_group=%u need_lrc=%d writers=%u", lag_group,
                                 targets[lag_group], (uint32)any_writer);
        }

        if (wait_ogx != NULL) {
            (void)cm_futex_wait(&wait_ogx->ack_futex, 5);
        } else {
            cm_spin_sleep_ex(1000);
        }
    }

    durable_lsn = cm_atomic_barrier_read(&redo_ctx->flushed_lsn);
    if (point != NULL) {
        point->asn = 0;
        point->block_id = 0;
        point->rst_id = session->kernel->db.ctrl.core.resetlogs.rst_id;
        point->lfn = durable_lsn;
        point->lsn = durable_lsn;
    }

    if (scn != NULL) {
        *scn = redo_ctx->curr_scn;
    }

    if (lsn != NULL) {
        *lsn = durable_lsn;
    }

    OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                         "[PARA LOG] self_flush durable_lsn=%llu curr_lsn=%llu scn=%llu signal=%u",
                         durable_lsn, DB_CURR_LSN(session), (uint64)redo_ctx->curr_scn, (uint32)any_writer);

    return result;
}

/**
 * @brief Write WAL data to disk (single write, length is aligned_size)
 */
static inline status_t para_log_flush_write_aligned(
    para_log_context_t *ogx,
    log_file_t *file,
    const char *buf,
    uint64 batch_lsn,
    uint64 file_pos,
    uint32 data_size,
    uint32 aligned_size
)
{
    if (cm_write_device(file->ctrl->type, file->handle, (int64)file_pos, buf, aligned_size) != OG_SUCCESS) {
        return OG_ERROR;
    }
    file->head.write_pos += aligned_size;
    ogx->file_write_pos = file->head.write_pos;
    if (file->head.first == OG_INVALID_ID64) {
        para_log_write_file_head(ogx, file);
    }
    cm_atomic_sub(&ogx->free_size, (int64)aligned_size);
    return OG_SUCCESS;
}

static inline status_t para_log_flush_stash_buf(para_log_context_t *ogx, para_log_buf_ctx_t *buf_ctx,
    uint64 start_flush_pos, uint64 end_log_pos, uint32 data_size, uint32 aligned_size)
{
    char *staging = ogx->flush_buf;
    uint64 first_part;
    uint64 second_part;
    errno_t ret;

    knl_panic_log(staging != NULL && aligned_size <= ogx->flush_buf_size,
        "invalid numa flush staging buf, aligned_size %u capacity %llu",
        aligned_size, ogx->flush_buf_size);

    if (end_log_pos > start_flush_pos) {
        ret = memcpy_sp(staging, (size_t)ogx->flush_buf_size,
            buf_ctx->buffer + start_flush_pos, data_size);
        knl_securec_check(ret);
    } else {
        first_part = buf_ctx->buffer_size - start_flush_pos;
        second_part = data_size - first_part;
        if (first_part > 0) {
            ret = memcpy_sp(staging, (size_t)ogx->flush_buf_size,
                buf_ctx->buffer + start_flush_pos, (size_t)first_part);
            knl_securec_check(ret);
        }
        ret = memcpy_sp(staging + first_part, (size_t)ogx->flush_buf_size - (size_t)first_part,
            buf_ctx->buffer, (size_t)second_part);
        knl_securec_check(ret);
    }

    if (aligned_size > data_size) {
        ret = memset_sp(staging + data_size, (size_t)(ogx->flush_buf_size - data_size),
            0, aligned_size - data_size);
        knl_securec_check(ret);
    }
    return OG_SUCCESS;
}

/* Destination file is only known at flush (switch may happen after reserve). Restamp
 * each group + recompute CRC so leftover scan matches the file we actually wrote. */
static void para_log_stamp_linear_groups(char *buf, uint32 data_size, const log_file_t *file)
{
    uint32 off = 0;
    uint32 asn;
    uint32 rst_id;

    if (buf == NULL || file == NULL || data_size < sizeof(log_group_t)) {
        return;
    }

    asn = file->head.asn;
    rst_id = file->head.rst_id;
    if (asn == 0 || asn == OG_INVALID_ASN) {
        return;
    }

    while (off + sizeof(log_group_t) <= data_size) {
        log_group_t *hdr = (log_group_t *)(buf + off);
        uint32 actual;
        uint32 disk_size;
        uint32 cks;
        errno_t ret;

        if (hdr->size == 0) {
            break;
        }

        actual = LOG_GROUP_ACTUAL_SIZE(hdr);
        if (actual < sizeof(log_group_t) || actual > OG_MAX_LOG_GROUP_SIZE) {
            break;
        }

        disk_size = actual + PARA_LOG_GROUP_CKS_SIZE;
        if (off + disk_size > data_size) {
            break;
        }

        if (hdr->asn != asn || hdr->rst_id != rst_id) {
            hdr->asn = asn;
            hdr->rst_id = rst_id;
            cks = cm_get_checksum(hdr, actual);
            ret = memcpy_sp(buf + off + actual, PARA_LOG_GROUP_CKS_SIZE, &cks, sizeof(cks));
            knl_securec_check(ret);
        }

        off += disk_size;
    }
}

/* The input is still owned by LGWR until the status entries are recycled.
 * Never stall the local flush on a reader. A missed append breaks continuity
 * and the next append starts a new suffix. */
static void para_log_cache_synced(para_log_repl_cache_t *cache, log_file_t *file,
    uint64 pos, const char *data, uint32 bytes)
{
    if (cache == NULL || bytes > PARA_LOG_REPL_CACHE_BYTES || !cm_spin_try_lock(&cache->lock)) {
        return;
    }
    uint32 id = (uint32)file->ctrl->file_id;
    if (cache->file_id != id || cache->rst_id != file->head.rst_id || cache->asn != file->head.asn ||
        cache->begin + cache->used != pos || bytes > PARA_LOG_REPL_CACHE_BYTES - cache->used) {
        cache->file_id = id;
        cache->rst_id = file->head.rst_id;
        cache->asn = file->head.asn;
        cache->begin = pos;
        cache->used = 0;
    }
    knl_securec_check(memcpy_sp(cache->data + cache->used, PARA_LOG_REPL_CACHE_BYTES - cache->used, data, bytes));
    cache->used += bytes;
    cm_spin_unlock(&cache->lock);
}

static status_t para_log_flush_to_disk(para_log_context_t *ogx, log_file_t *file, para_log_buf_ctx_t *buf_ctx,
    uint64 batch_lsn, uint64 file_pos, uint64 start_flush_pos, uint64 end_log_pos, uint32 data_size,
    uint32 aligned_size, const char **written)
{
    uint64 direct_buf_addr = (uint64)(uintptr_t)(buf_ctx->buffer + start_flush_pos);
    if (end_log_pos > start_flush_pos && aligned_size == data_size &&
        ((file_pos & (file->ctrl->block_size - 1)) == 0) &&
        ((direct_buf_addr & (file->ctrl->block_size - 1)) == 0)) {
        para_log_stamp_linear_groups(buf_ctx->buffer + start_flush_pos, data_size, file);
        *written = buf_ctx->buffer + start_flush_pos;
        return para_log_flush_write_aligned(ogx, file, *written, batch_lsn, file_pos,
            data_size, aligned_size);
    }

    if (para_log_flush_stash_buf(ogx, buf_ctx, start_flush_pos, end_log_pos, data_size,
        aligned_size) != OG_SUCCESS) {
        return OG_ERROR;
    }

    para_log_stamp_linear_groups(ogx->flush_buf, data_size, file);
    *written = ogx->flush_buf;
    return para_log_flush_write_aligned(ogx, file, *written, batch_lsn, file_pos, data_size,
        aligned_size);
}

static inline void para_log_atomic_max_u64(volatile uint64 *ptr, uint64 value)
{
    uint64 oldv;
    for (;;) {
        oldv = para_log_u64_load(ptr);
        if (value <= oldv) {
        return;
    }

        if (para_log_u64_cas(ptr, &oldv, value)) {
        return;
    }
    }
}

/* flushed_lsn / flushed_lfn are just high-water marks of flushed curr_lsn, not a dense prefix. */
static void para_log_note_flushed_curr(knl_session_t *session, uint64 batch_max_curr)
{
    knl_scn_t prefix_scn;

    if (batch_max_curr == 0) {
        return;
    }

    para_log_atomic_max_u64((volatile uint64 *)&session->kernel->redo_ctx.flushed_lsn, batch_max_curr);
    para_log_atomic_max_u64((volatile uint64 *)&session->kernel->redo_ctx.flushed_lfn, batch_max_curr);
    prefix_scn = db_next_scn(session);
    para_log_atomic_max_u64((volatile uint64 *)&session->kernel->redo_ctx.curr_scn, (uint64)prefix_scn);

    /*
     * ENABLE_PARA_LOG_FLUSH path: publish node_flush_lsn for peer HOT CR wait.
     * Serial log_flush() never runs when para flush is on, so this must live here.
     * Use monotonic max: multiple lgwr threads may advance concurrently.
     */
    if (!DB_CLUSTER_NO_CMS && DB_IS_CLUSTER(session)) {
        remote_sga_t *rsga = &DRC_RES_CTX->remote_sga;
        if (rsga->node_flush_lsn != NULL) {
            para_log_atomic_max_u64((volatile uint64 *)rsga->node_flush_lsn, batch_max_curr);
        }
    }
}

static bool32 para_log_file_status_idle(const log_file_t *file)
{
    if (file == NULL || file->ctrl == NULL) {
        return OG_TRUE;
    }

    return (bool32)(file->ctrl->status == LOG_FILE_INACTIVE || file->ctrl->status == LOG_FILE_UNUSED);
}

/*
 * One CURRENT slot per group: ogx->curr_file. Any other CURRENT is not written.
 * A lower ASN still holds redo, so it becomes ACTIVE and is archived before reuse.
 * The same ASN is the generation lgwr is already writing; keep its redo by marking
 * ACTIVE as well. An empty head is reusable and becomes INACTIVE.
 */
static void para_log_demote_extra_current(knl_session_t *session, para_log_context_t *ogx)
{
    uint32 i;
    uint32 n;
    uint32 curr_asn = OG_INVALID_ASN;
    log_file_t *curr_file;

    (void)session;
    if (ogx == NULL || !para_log_file_slot_valid(ogx, ogx->curr_file)) {
        return;
    }

    curr_file = ogx->files[ogx->curr_file];
    if (curr_file == NULL || curr_file->ctrl == NULL || curr_file->ctrl->status != LOG_FILE_CURRENT) {
        return;
    }
    curr_asn = curr_file->head.asn;
    n = para_log_file_slot_count(ogx);
    for (i = 0; i < n; i++) {
        log_file_t *file = ogx->files[i];
        logfile_status_t new_status;
        uint64 hdr;

        if ((uint32)i == ogx->curr_file || file == NULL || file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }
        if (file->ctrl->status != LOG_FILE_CURRENT) {
            continue;
        }

        hdr = (uint64)CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
        if (file->head.asn == OG_INVALID_ASN || file->head.write_pos <= hdr) {
            new_status = LOG_FILE_INACTIVE;
        } else if (curr_asn != OG_INVALID_ASN && file->head.asn > curr_asn) {
            new_status = LOG_FILE_INACTIVE;
        } else {
            new_status = LOG_FILE_ACTIVE;
        }
        file->ctrl->status = new_status;
        (void)cm_atomic32_set(&ogx->ctrl_dirty, 1);
        OG_LOG_RUN_INF("[PARA LOG] demote extra current group=%u slot=%u file=%s asn=%u curr_asn=%u status=%d",
                       ogx->thread_idx, i, file->ctrl->name, file->head.asn, curr_asn, (int32)new_status);
    }
}

static void para_log_fix_curr_by_asn(knl_session_t *session, para_log_context_t *ogx)
{
    uint32 i;
    uint32 best_slot = OG_INVALID_ID32;
    uint32 idle_slot = OG_INVALID_ID32;
    uint32 ctrl_last;
    log_file_t *file;
    log_file_t *old_file;
    log_file_t *best;
    bool32 curr_idle = OG_TRUE;
    bool32 need_fix;

    if (ogx == NULL) {
        return;
    }

    ctrl_last = ogx->curr_file;
    if (para_log_file_slot_valid(ogx, ctrl_last)) {
        curr_idle = para_log_file_status_idle(ogx->files[ctrl_last]);
    }

    for (i = 0; i < para_log_file_slot_count(ogx); i++) {
        file = ogx->files[i];
        if (file == NULL || file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg) ||
            file->head.asn == OG_INVALID_ASN) {
                continue;
            }

        if (para_log_file_status_idle(file)) {
            if (idle_slot == OG_INVALID_ID32) {
                idle_slot = i;
            } else {
                log_file_t *idle = ogx->files[idle_slot];

                if (file->head.last_lsn > idle->head.last_lsn ||
                    (file->head.last_lsn == idle->head.last_lsn && file->head.asn > idle->head.asn)) {
                    idle_slot = i;
                }
            }
            continue;
        }

        if (best_slot == OG_INVALID_ID32) {
            best_slot = i;
            continue;
        }

        best = ogx->files[best_slot];
        if (file->head.asn > best->head.asn ||
            (file->head.asn == best->head.asn && file->head.last_lsn > best->head.last_lsn)) {
            best_slot = i;
        }
    }

    if (best_slot == OG_INVALID_ID32) {
        best_slot = idle_slot;
    }

    if (best_slot == OG_INVALID_ID32) {
        return;
    }

    file = ogx->files[best_slot];
    need_fix = (bool32)(best_slot != ctrl_last || curr_idle || file->ctrl->status != LOG_FILE_CURRENT);
    if (!need_fix) {
        return;
    }

    OG_LOG_RUN_INF("[PARA LOG] load recover curr by asn group=%u ctrl_last=%u last_status=%d new_curr=%u "
                   "new_asn=%u new_status=%d last_lsn=%llu",
                   ogx->thread_idx, ctrl_last,
                   (para_log_file_slot_valid(ogx, ctrl_last) && ogx->files[ctrl_last] != NULL &&
                    ogx->files[ctrl_last]->ctrl != NULL) ?
                       ogx->files[ctrl_last]->ctrl->status : -1,
                   best_slot, file->head.asn, file->ctrl->status, file->head.last_lsn);

    if (best_slot != ctrl_last && para_log_file_slot_valid(ogx, ctrl_last)) {
        old_file = ogx->files[ctrl_last];
        /* Recycled slot stays INACTIVE; do not revert to ACTIVE just because it was once curr */
        if (old_file != NULL && old_file->ctrl != NULL && old_file->ctrl->status == LOG_FILE_CURRENT) {
            old_file->ctrl->status = LOG_FILE_ACTIVE;
        }
    }

    ogx->curr_file = (uint16)best_slot;
    file->ctrl->status = LOG_FILE_CURRENT;
    dtc_my_ctrl(session)->para_log_last[ogx->thread_idx] = best_slot;
    (void)cm_atomic32_set(&ogx->ctrl_dirty, 1);
}

static void para_log_persist_ctrl_if_dirty(knl_session_t *session, para_log_context_t *ogx)
{
    log_file_t *file;
    uint32 slot;
    uint32 file_id;

    if (ogx == NULL || session == NULL) {
        return;
    }

    while (cm_atomic32_cas(&ogx->ctrl_dirty, 1, 0)) {
        uint32 n = para_log_file_slot_count(ogx);
        uint32 i;

        /*
         * Switch marks the closed file ACTIVE in memory and the new file CURRENT.
         * Saving only curr left the closed file CURRENT on disk. The next load
         * then kept both, and lgwr still appended to just one of them.
         */
        for (i = 0; i < n; i++) {
            file = ogx->files[i];
            if (file == NULL || file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg)) {
                continue;
            }

            file_id = (uint32)file->ctrl->file_id;
            if (db_save_log_ctrl(session, file_id, session->kernel->id) != OG_SUCCESS) {
                (void)cm_atomic32_set(&ogx->ctrl_dirty, 1);
                OG_LOG_RUN_ERR("[PARA LOG] deferred ctrl save failed group=%u slot=%u file_id=%u",
                               ogx->thread_idx, i, file_id);
                return;
            }
        }

        slot = ogx->curr_file;
        OG_LOG_RUN_INF("[PARA LOG] deferred ctrl save group=%u slots=%u curr=%u", ogx->thread_idx, n, slot);
    }
}

static status_t para_log_switch_file(knl_session_t *session, para_log_context_t *ogx)
{
    reset_log_t resetlog = session->kernel->db.ctrl.core.resetlogs;
    uint32 next;
    uint32 old_slot;
    uint64 old_pos;
    log_file_t *curr_file = NULL;

    if (!para_log_pick_inactive_slot(session, ogx, &next)) {
        return OG_ERROR;
    }

    knl_panic_log((next != ogx->active_file) && (next != ogx->curr_file),
                  "failed to switch log file, current file is %d, active file is %d, next is %u, log free size is %llu",
                  ogx->curr_file, ogx->active_file, next, cm_atomic_get(&ogx->free_size));

    curr_file = para_log_checked_file(ogx, ogx->curr_file);
    old_slot = ogx->curr_file;
    old_pos = curr_file->head.write_pos;
    /* Publish ACTIVE only after the head is durable, so archive cannot copy a stale write_pos. */
    status_t flushed = log_flush_head(session, curr_file);
    if (para_log_dual_cluster_enabled(session) && flushed != OG_SUCCESS) {
        return OG_ERROR;
    }

    log_file_t *next_file = para_log_checked_file(ogx, next);
    cm_latch_x(&next_file->latch, session->id, NULL);
    if (next_file->ctrl->status != LOG_FILE_INACTIVE && next_file->ctrl->status != LOG_FILE_UNUSED) {
        cm_unlatch(&next_file->latch, NULL);
        return OG_ERROR;
    }

    curr_file->ctrl->status = LOG_FILE_ACTIVE;
    uint32 asn = curr_file->head.asn;
    uint32 rst_id = (curr_file->head.asn == resetlog.last_asn) ? (resetlog.rst_id) : curr_file->head.rst_id;
    ogx->curr_file = next;

    next_file->arch_pos = 0;
    next_file->head.write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), next_file->ctrl->block_size);
    next_file->head.block_size = next_file->ctrl->block_size;
    next_file->head.rst_id = rst_id;
    next_file->head.asn = asn + 1;
    next_file->head.first = OG_INVALID_ID64;
    next_file->head.first_lsn = 0;
    next_file->head.last_lsn = 0;
    next_file->head.rcy_off = 0;
    next_file->head.cmp_algorithm = COMPRESS_NONE;
    if (para_log_file_slot_valid(ogx, next)) {
        ogx->file_max_lsn[next] = 0;
    }

    ogx->file_write_pos = next_file->head.write_pos;
    next_file->ctrl->status = LOG_FILE_CURRENT;
    next_file->ctrl->archived = OG_FALSE;
    flushed = log_flush_head(session, next_file);
    if (para_log_dual_cluster_enabled(session)) {
        if (flushed != OG_SUCCESS) {
            cm_unlatch(&next_file->latch, NULL);
            return OG_ERROR;
        }
        /* Empty switches also advance the physical cut, with no new LRC.
         * Otherwise idle lanes retain a cut in a generation that can be recycled. */
        cm_spin_lock(&ogx->repl_tail_lock, NULL);
        ogx->repl_tail.rst_id = next_file->head.rst_id;
        ogx->repl_tail.asn = next_file->head.asn;
        ogx->repl_tail.file_id = (uint32)next_file->ctrl->file_id;
        ogx->repl_tail.end_offset = next_file->head.write_pos;
        ogx->repl_tail.lrc = para_log_lrc_load_acquire(&ogx->last_flushed_lrc);
        ogx->repl_tail.flush_time = cm_monotonic_now();
        cm_spin_unlock(&ogx->repl_tail_lock);
    }
    cm_unlatch(&next_file->latch, NULL);

    dtc_my_ctrl(session)->para_log_last[ogx->thread_idx] = ogx->curr_file;
    (void)cm_atomic32_set(&ogx->ctrl_dirty, 1);
    ogx->stat.switch_count++;
    ogx->dfx.switch_cnt++;

    para_log_rebuild_free_size(ogx);
    para_log_wake_space_waiters(ogx);

    OG_LOG_RUN_INF("[PARA LOG] switch group=%u old_slot=%u old_file=%s old_asn=%u old_pos=%llu "
                   "new_slot=%u new_file=%s new_asn=%u active=%u free=%lld",
                   ogx->thread_idx, old_slot, curr_file->ctrl->name, asn, old_pos, next, next_file->ctrl->name,
                   next_file->head.asn, ogx->active_file, (int64)cm_atomic_get(&ogx->free_size));
    para_log_dfx_dump(session, ogx, "switch");

    return OG_SUCCESS;
}

status_t para_log_request_archive_switch(knl_session_t *session, para_log_context_t *ogx)
{
    uint16 old_slot;
    uint32 spins;

    (void)session;
    if (ogx == NULL) {
        return OG_ERROR;
    }
    old_slot = ogx->curr_file;
    (void)cm_atomic32_set(&ogx->archive_force_switch, 1);
    cm_futex_wake(&ogx->kick_futex, 1);
    for (spins = 0; spins < 500; spins++) {
        if (ogx->curr_file != old_slot) {
            return OG_SUCCESS;
        }
        cm_sleep(10);
    }
    (void)cm_atomic32_set(&ogx->archive_force_switch, 0);
    OG_LOG_RUN_ERR("[PARA ARCH] archive fail reason=switch group=%u slot=%u", ogx->thread_idx, old_slot);
    return OG_ERROR;
}

static status_t para_log_publish_file_heads(knl_session_t *session, para_log_context_t *ogx)
{
    uint32 n;
    uint32 i;

    n = para_log_file_slot_count(ogx);
    for (i = 0; i < n; i++) {
        log_file_t *file = ogx->files[i];

        if (file == NULL || file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg) ||
            file->head.asn == 0 || file->head.asn == OG_INVALID_ASN) {
            continue;
        }
        if (log_flush_head_ex(session, file, OG_TRUE) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[PARA LOG] backup sync head flush failed group=%u slot=%u", ogx->thread_idx, i);
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

static status_t para_log_publish_file_heads_direct(knl_session_t *session, para_log_context_t *ogx)
{
    para_log_context_t *home;
    status_t status;

    home = para_log_file_ogx_of(session, ogx);
    if (home == NULL) {
        home = ogx;
    }
    cm_spin_lock(&home->b_flush_lock.lock, NULL);
    status = para_log_publish_file_heads(session, ogx);
    cm_spin_unlock(&home->b_flush_lock.lock);
    return status;
}

static status_t para_log_request_head_publish(para_log_context_t *ogx)
{
    int64 mine;
    date_t begin;

    mine = cm_atomic_inc(&ogx->head_pub_req);
    cm_futex_wake(&ogx->kick_futex, 1);
    begin = cm_now();
    while ((uint64)cm_atomic_get(&ogx->head_pub_ack) < (uint64)mine) {
        if (para_log_wait_timed_out(begin) || ogx->thread.closed) {
            OG_LOG_RUN_ERR("[PARA LOG] backup sync head publish timeout group=%u req=%lld ack=%lld",
                           ogx->thread_idx, (long long)mine, (long long)cm_atomic_get(&ogx->head_pub_ack));
            return OG_ERROR;
        }
        (void)cm_futex_wait(&ogx->head_pub_futex, PARA_LOG_COMMIT_WAIT_SLICE_MS);
    }
    if (cm_atomic32_get(&ogx->head_pub_status) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[PARA LOG] backup sync head publish failed group=%u", ogx->thread_idx);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

/* Freeze the synced BUILD prefix before requesting publication of its file heads. */
static status_t para_log_capture_backup_ends(knl_session_t *session, para_log_context_t *ogx, uint32 group_id,
    uint64 *ends, uint32 file_hwm)
{
    para_log_context_t *home;
    uint32 n;
    uint32 i;

    home = para_log_file_ogx_of(session, ogx);
    if (home == NULL) {
        home = ogx;
    }
    n = para_log_file_slot_count(ogx);
    cm_spin_lock(&home->b_flush_lock.lock, NULL);
    for (i = 0; i < n; i++) {
        log_file_t *file = ogx->files[i];
        uint32 id;
        uint32 block;

        if (file == NULL || file->ctrl == NULL) {
            cm_spin_unlock(&home->b_flush_lock.lock);
            return OG_ERROR;
        }
        if (LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }
        id = (uint32)file->ctrl->file_id;
        if (id >= file_hwm || ends[id] != 0 || file->ctrl->group_id != group_id) {
            cm_spin_unlock(&home->b_flush_lock.lock);
            return OG_ERROR;
        }
        if (file->head.asn == 0 || file->head.asn == OG_INVALID_ASN) {
            ends[id] = OG_INVALID_ID64; /* visited slot, no initialized generation */
            continue;
        }
        block = file->ctrl->block_size;
        /* The head can advance before the normal round's sync. Hold
         * its flush lock and sync before freezing any BUILD endpoint. */
        if (block == 0 ||
            file->head.write_pos < CM_CALC_ALIGN(sizeof(log_file_head_t), block) ||
            file->head.write_pos > (uint64)file->ctrl->size || file->head.write_pos % block != 0 ||
            file->head.write_pos / block > OG_INVALID_ID32 ||
            cm_fdatasync_device(file->ctrl->type, file->handle) != OG_SUCCESS) {
            cm_spin_unlock(&home->b_flush_lock.lock);
            return OG_ERROR;
        }
        ends[id] = ((uint64)file->head.asn << 32) | (file->head.write_pos / block);
    }
    cm_spin_unlock(&home->b_flush_lock.lock);
    return OG_SUCCESS;
}

/*
 * Switch returns while a copied batch may still be in the WAL buffer, and the
 * file head is published only every 32MB. Backup then samples last_lsn. Drain
 * what is already copied and write the heads under the lgwr lock so the disk
 * head matches that flush. kernel->lsn can stay ahead: a Lamport update from
 * the peer does not write a redo record on this node. The lgwr thread writes
 * the heads: its DSS connection already exists. A caller thread that writes
 * them attaches a connection libdssapi never closes.
 */
static status_t para_log_backup_sync_internal(knl_session_t *session, uint64 *ends, uint32 file_hwm)
{
    uint32 groups;
    uint32 g;
    status_t status;

    if (session == NULL || session->kernel == NULL || !ENABLE_PARA_LOG_FLUSH(session)) {
        return OG_SUCCESS;
    }
    status = para_log_self_flush(session, NULL, NULL, NULL);
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[PARA LOG] backup sync flush failed");
        return status;
    }
    groups = SYS_NUMA_GROUP_COUNT;
    if (groups > CPU_SEG_MAX_NUM) {
        groups = CPU_SEG_MAX_NUM;
    }
    for (g = 0; g < groups; g++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[g];

        if (ogx == NULL) {
            if (ends != NULL) {
                return OG_ERROR;
            }
            continue;
        }
        /* BUILD accepts a later head for the same ASN. Sampling after LGWR's
         * acknowledgement could pick up an append not yet in the disk head.
         * A switch seals the old head before advancing to the next file. */
        if (ends != NULL && para_log_capture_backup_ends(session, ogx, g, ends, file_hwm) != OG_SUCCESS) {
            return OG_ERROR;
        }
        if (para_log_writer_alive(ogx)) {
            if (para_log_request_head_publish(ogx) != OG_SUCCESS) {
                return OG_ERROR;
            }
        } else if (para_log_publish_file_heads_direct(session, ogx) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    OG_LOG_RUN_INF("[PARA LOG] backup sync published redo heads");
    return OG_SUCCESS;
}

status_t para_log_backup_sync(knl_session_t *session)
{
    return para_log_backup_sync_internal(session, NULL, 0);
}

status_t para_log_backup_snapshot(knl_session_t *session, uint64 *files, uint32 file_hwm)
{
    if (!para_log_dual_cluster_enabled(session) || files == NULL || file_hwm == 0 || file_hwm > OG_MAX_LOG_FILES ||
        SYS_NUMA_GROUP_COUNT == 0 || SYS_NUMA_GROUP_COUNT > CPU_SEG_MAX_NUM ||
        SYS_NUMA_GROUP_COUNT != session->kernel->db.ctrl.core.para_log_groups) {
        return OG_ERROR;
    }
    knl_securec_check(memset_sp(files, file_hwm * sizeof(uint64), 0, file_hwm * sizeof(uint64)));
    OG_RETURN_IFERR(para_log_backup_sync_internal(session, files, file_hwm));
    for (uint32 id = 0; id < file_hwm; id++) {
        if (files[id] == 0) {
            log_file_ctrl_t *ctrl = (log_file_ctrl_t *)db_get_log_ctrl_item(session->kernel->db.ctrl.pages, id,
                sizeof(log_file_ctrl_t), session->kernel->db.ctrl.log_segment, session->kernel->id);
            if (ctrl == NULL || !LOG_IS_DROPPED(ctrl->flg)) {
                return OG_ERROR; /* every live configured slot must have a writer mapping */
            }
        }
        if (files[id] == OG_INVALID_ID64) {
            files[id] = 0;
        }
    }
    return OG_SUCCESS;
}

/* Each NUMA group has its own current redo file. Lanes in a group share that file. */
status_t para_log_switch_logfile(knl_session_t *session)
{
    uint32 groups;
    uint32 g;
    bool32 switched = OG_FALSE;

    if (session == NULL || session->kernel == NULL) {
        OG_THROW_ERROR(ERR_SWITCH_LOGFILE, "parallel log context is not initialized");
        return OG_ERROR;
    }
    groups = SYS_NUMA_GROUP_COUNT;
    if (groups > CPU_SEG_MAX_NUM) {
        groups = CPU_SEG_MAX_NUM;
    }
    for (g = 0; g < groups; g++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[g];

        if (ogx == NULL) {
            OG_THROW_ERROR(ERR_SWITCH_LOGFILE, "parallel log group is not initialized");
            OG_LOG_RUN_ERR("[PARA LOG] switch logfile missing group=%u", g);
            return OG_ERROR;
        }
        if (para_log_request_archive_switch(session, ogx) != OG_SUCCESS) {
            OG_THROW_ERROR(ERR_SWITCH_LOGFILE, "parallel log group failed to switch");
            return OG_ERROR;
        }
        switched = OG_TRUE;
    }
    if (!switched) {
        OG_THROW_ERROR(ERR_SWITCH_LOGFILE, "no parallel log group to switch");
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[PARA LOG] switch logfile groups=%u", groups);
    return OG_SUCCESS;
}

static status_t para_log_flush_init(knl_session_t *session, para_log_context_t *ogx, uint32 batch_size_input)
{
    uint32 batch_size = batch_size_input;
    log_file_t *file = para_log_checked_file(ogx, ogx->curr_file);
    uint64 curr_free;
    uint64 keep;
    uint64 file_size;
    bool32 need_switch = OG_FALSE;

    if (cm_atomic32_get(&ogx->archive_force_switch) != 0) {
        log_flush_head(session, file);
        if (para_log_switch_file(session, ogx) == OG_SUCCESS) {
            (void)cm_atomic32_set(&ogx->archive_force_switch, 0);
            return OG_SUCCESS;
        }
    }

    if (file->ctrl->type == DEV_TYPE_ULOG) {
        batch_size = cm_align_device_size(file->ctrl->type, batch_size);
    }

    para_log_maybe_kick_ckpt(session, ogx);

    curr_free = log_file_freesize(file);
    keep = para_log_keep_size(session, ogx);
    file_size = para_log_file_capacity(ogx);
    if (curr_free < batch_size) {
        need_switch = OG_TRUE;
    } else if (keep < file_size && curr_free <= keep && para_log_has_inactive_slot(ogx)) {
        /* CURRENT tail no longer meets KEEP but INACTIVE files remain: switch proactively to avoid business stalling in log_atomic_op_begin */
        need_switch = OG_TRUE;
    }

    if (!need_switch) {
        ogx->switch_wait_begin = 0;
        (void)cm_atomic32_set(&ogx->switch_blocked, 0);
        return OG_SUCCESS;
    }

    log_flush_head(session, file);

    if (para_log_switch_file(session, ogx) != OG_SUCCESS) {
        date_t now = cm_now();

        if (ogx->switch_wait_begin == 0) {
            ogx->switch_wait_begin = now;
        } else if ((now - ogx->switch_wait_begin) >= PARA_LOG_SWITCH_WAIT_TIMEOUT) {
            CM_ABORT(0, "[PARA LOG] ABORT INFO: switch wait recycle timeout group=%u curr=%u active=%u free=%lld",
                     ogx->thread_idx, ogx->curr_file, ogx->active_file, (int64)cm_atomic_get(&ogx->free_size));
        }

        (void)cm_atomic32_set(&ogx->switch_blocked, 1);
        ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                             "[PARA LOG] switch blocked group=%u curr=%u active=%u free=%lld, wait recycle",
                             ogx->thread_idx, ogx->curr_file, ogx->active_file,
                             (int64)cm_atomic_get(&ogx->free_size));
        return OG_ERROR;
    }

    ogx->switch_wait_begin = 0;
    (void)cm_atomic32_set(&ogx->switch_blocked, 0);
    ogx->stat.space_requests++;

    file = para_log_checked_file(ogx, ogx->curr_file);
    knl_panic_log(log_file_freesize(file) >= batch_size, "the log_file_freesize is smaller than batch_size, "
                  "panic info: freesize %llu batch_size %u", log_file_freesize(file), batch_size);
    return OG_SUCCESS;
}

static status_t para_log_flush_by_numa_ex(knl_session_t *session, uint32 group_id);

status_t para_log_flush_by_numa(knl_session_t *session, uint32 numa_id)
{
    return para_log_flush_by_numa_ex(session, numa_id);
}

static uint32 para_log_wal_span(const para_log_buf_ctx_t *buf_ctx, uint64 start_pos, uint64 end_pos)
{
    if (end_pos == start_pos) {
        return 0;
    }
    if (end_pos > start_pos) {
        return (uint32)(end_pos - start_pos);
    }
    return (uint32)(buf_ctx->buffer_size - start_pos + end_pos);
}

/*
 * para_redo_pub: [31:0] lrc, [39:32] lane, [41:40] state, [63:42] session id.
 * state 0 none, 1 copy not finished, 2 copied. Same-lane order is the flush prefix.
 * A later group records the previous lane's LRC and lgwr waits before pwrite.
 */
#define PARA_REDO_ST_PENDING 1u
#define PARA_REDO_ST_READY 2u
#define PARA_REDO_OWNER_BITS 22u
#define PARA_REDO_OWNER_MASK ((1u << PARA_REDO_OWNER_BITS) - 1u)

static uint32 para_redo_state(uint64 word)
{
    return (uint32)((word >> 40) & 0x3u);
}

static uint32 para_redo_lane(uint64 word)
{
    return (uint32)((word >> 32) & 0xffu);
}

static uint32 para_redo_owner(uint64 word)
{
    return (uint32)((word >> 42) & PARA_REDO_OWNER_MASK);
}

static int32 para_redo_lrc(uint64 word)
{
    return (int32)(uint32)word;
}

static uint64 para_redo_pack(uint32 state, uint32 lane, uint32 owner, int32 lrc)
{
    return (uint64)(uint32)lrc | ((uint64)(lane & 0xffu) << 32) | ((uint64)(state & 0x3u) << 40) |
           ((uint64)(owner & PARA_REDO_OWNER_MASK) << 42);
}

/*
 * State 0 (retired or never published) is durable. PENDING is a copy still in flight.
 * READY compares only that lane's flushed LRC. flushed_lfn is not a prefix and is ignored.
 */
bool32 para_log_page_redo_covered(uint64 pub, const int32 *flushed_lrc, uint32 group_count)
{
    uint32 state = para_redo_state(pub);
    uint32 lane;

    if (state == PARA_REDO_ST_PENDING) {
        return OG_FALSE;
    }
    if (state != PARA_REDO_ST_READY) {
        return OG_TRUE;
    }

    lane = para_redo_lane(pub);
    if (flushed_lrc == NULL || lane >= group_count) {
        return OG_FALSE;
    }
    return para_log_lrc_reached(flushed_lrc[lane], para_redo_lrc(pub));
}

static uint32 para_log_changed_dep_count(const knl_session_t *session)
{
    uint32 n = session->changed_count;

    if (n > KNL_MAX_ATOMIC_PAGES) {
        n = KNL_MAX_ATOMIC_PAGES;
    }
    return n;
}

/*
 * curr_lrc is the next LRC to assign and starts at 0, so the first group is lrc 0.
 * reserved==0 && flushed<0 means this lane has never assigned a group. After wrap,
 * reserved is 0 again but flushed is no longer -1.
 */
static bool32 para_log_redo_lrc_assigned(knl_session_t *session, uint32 lane, int32 lrc)
{
    para_log_context_t *peer;
    int32 reserved;
    int32 flushed;

    if (session == NULL || session->kernel == NULL || lrc < 0 || lane >= CPU_SEG_MAX_NUM) {
        return OG_FALSE;
    }

    peer = session->kernel->para_log_ctx[lane];
    if (peer == NULL) {
        return OG_FALSE;
    }

    reserved = (int32)cm_atomic32_get((atomic32_t *)&peer->log_buf_ctx.ctl.struct128.curr_lrc);
    flushed = para_log_lrc_load_acquire(&peer->last_flushed_lrc);
    if (reserved == 0 && flushed < 0) {
        return OG_FALSE;
    }
    if (flushed >= 0 && para_log_lrc_reached(flushed, lrc)) {
        return OG_TRUE;
    }
    if (reserved == 0) {
        return OG_TRUE;
    }
    return (bool32)((uint32)lrc < (uint32)reserved);
}

static void para_log_collect_flushed_lrc(knl_session_t *session, int32 *flushed, uint32 groups)
{
    uint32 g;

    for (g = 0; g < groups; g++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[g];

        flushed[g] = (ogx == NULL) ? -1 : para_log_lrc_load_acquire(&ogx->last_flushed_lrc);
    }
}

static void para_log_load_dep_need(knl_session_t *session, uint64 pub, int32 *dep_need, uint32 groups)
{
    uint32 g;
    uint32 lane;
    uint32 idx;
    int32 pub_lrc;
    int32 slot_lrc;
    int32 *row;
    para_log_context_t *ogx;
    volatile para_log_ins_status_ent_t *slot;

    for (g = 0; g < groups; g++) {
        dep_need[g] = -1;
    }
    if (session == NULL || session->kernel == NULL || para_redo_state(pub) != PARA_REDO_ST_READY) {
        return;
    }
    lane = para_redo_lane(pub);
    if (lane >= groups || session->kernel->para_log_ctx[lane] == NULL) {
        return;
    }
    ogx = session->kernel->para_log_ctx[lane];
    if (ogx->log_buf_ctx.page_dep_lrc == NULL || ogx->log_buf_ctx.page_dep_groups == 0 ||
        ogx->log_buf_ctx.status_table == NULL) {
        return;
    }
    /*
     * The dep row is indexed by the LRC slot. After the ring wraps, that slot belongs to a later
     * group. Do not read that row. A flushed page already waited for its deps before pwrite; an
     * unflushed page still fails the own-lane check.
     */
    pub_lrc = para_redo_lrc(pub);
    idx = (uint32)get_status_entry_index(RD_STATUS_ENTRIES_POWER, pub_lrc);
    slot = &ogx->log_buf_ctx.status_table[idx];
    slot_lrc = (int32)cm_atomic32_get((atomic32_t *)&slot->lrc);
    if (slot_lrc != pub_lrc) {
        OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                             "[PARA LOG][RBP] page dep slot reused lane=%u pub_lrc=%d slot_lrc=%d", lane, pub_lrc,
                             slot_lrc);
        return;
    }
    row = ogx->log_buf_ctx.page_dep_lrc + (size_t)idx * ogx->log_buf_ctx.page_dep_groups;
    for (g = 0; g < ogx->log_buf_ctx.page_dep_groups && g < groups; g++) {
        dep_need[g] = row[g];
    }
    slot_lrc = (int32)cm_atomic32_get((atomic32_t *)&slot->lrc);
    if (slot_lrc != pub_lrc) {
        for (g = 0; g < groups; g++) {
            dep_need[g] = -1;
        }
        OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                             "[PARA LOG][RBP] page dep slot reused lane=%u pub_lrc=%d slot_lrc=%d", lane, pub_lrc,
                             slot_lrc);
    }
}

bool32 para_log_ctrl_image_durable(knl_session_t *session, buf_ctrl_t *ctrl)
{
    uint32 groups;
    int32 flushed[KNL_PARA_LOG_MAX_GROUPS];
    int32 dep_need[KNL_PARA_LOG_MAX_GROUPS];
    uint64 pub;

    if (session == NULL || ctrl == NULL || session->kernel == NULL) {
        return OG_TRUE;
    }
    groups = SYS_NUMA_GROUP_COUNT;
    if (groups > KNL_PARA_LOG_MAX_GROUPS) {
        groups = KNL_PARA_LOG_MAX_GROUPS;
    }
    /*
     * The page body can already hold a new image while para_redo_pub still names the
     * previous READY or 0. That window lasts until bind and log_set_page_lsn clear
     * is_readonly.
     */
    if (ctrl->is_readonly) {
        return OG_FALSE;
    }
    pub = cm_atomic_barrier_read(&ctrl->para_redo_pub);
    para_log_collect_flushed_lrc(session, flushed, groups);
    para_log_load_dep_need(session, pub, dep_need, groups);
    if (ctrl->is_readonly) {
        return OG_FALSE;
    }
    return para_log_page_image_durable(pub, flushed, groups, dep_need);
}

static int32 para_log_oldest_lock(para_log_context_t *ogx)
{
    for (;;) {
        int32 seq = cm_atomic32_get(&ogx->oldest_pub_seq);
        int32 next = (int32)((uint32)seq + 1U);

        if ((seq & 1) != 0) {
            CM_RELEASE_CPU;
            continue;
        }
        if (cm_atomic32_cas(&ogx->oldest_pub_seq, seq, next)) {
            return seq;
        }
    }
}

static void para_log_oldest_unlock(para_log_context_t *ogx, int32 seq)
{
    (void)cm_atomic32_set(&ogx->oldest_pub_seq, (int32)((uint32)seq + 2U));
}

/*
 * Caller holds para_log_oldest_lock. A later LRC can INC first and own a smaller curr_lsn.
 * Do not replace a flushed tag with this curr_lsn when it is larger: other groups may already
 * hold a smaller unflushed curr_lsn, and one store here would hide them from the prefix.
 */
static void para_log_oldest_observe_locked(para_log_context_t *ogx, int32 lrc, uint64 curr_lsn)
{
    uint64 old = cm_atomic_barrier_read(&ogx->oldest_unflushed_lsn);

    if (old != 0 && old <= curr_lsn) {
        return;
    }
    (void)cm_atomic_set_u64(&ogx->oldest_unflushed_lsn, curr_lsn);
    (void)cm_atomic32_set(&ogx->oldest_unflushed_lrc, lrc);
}

static void para_log_oldest_clear_locked(para_log_context_t *ogx)
{
    (void)cm_atomic_set_u64(&ogx->oldest_unflushed_lsn, 0);
    (void)cm_atomic32_set(&ogx->oldest_unflushed_lrc, -1);
}

static void para_log_oldest_read(para_log_context_t *ogx, uint64 *lsn, int32 *lrc)
{
    for (;;) {
        int32 seq1 = cm_atomic32_get(&ogx->oldest_pub_seq);
        uint64 cur;
        int32 tag;
        int32 seq2;

        if ((seq1 & 1) != 0) {
            CM_RELEASE_CPU;
            continue;
        }
        cur = cm_atomic_barrier_read(&ogx->oldest_unflushed_lsn);
        tag = cm_atomic32_get(&ogx->oldest_unflushed_lrc);
        seq2 = cm_atomic32_get(&ogx->oldest_pub_seq);
        if (seq1 == seq2) {
            *lsn = cur;
            if (lrc != NULL) {
                *lrc = tag;
            }
            return;
        }
    }
}

/* curr_lrc is the next LRC to assign. It differs from the flushed successor while a group is reserved. */
static bool32 para_log_lane_has_unflushed(para_log_context_t *ogx, int32 flushed_lrc)
{
    int32 reserved = (int32)cm_atomic32_get((atomic32_t *)&ogx->log_buf_ctx.ctl.struct128.curr_lrc);

    if (flushed_lrc < 0) {
        return (bool32)(reserved != 0);
    }
    return (bool32)(reserved != para_log_lrc_next(flushed_lrc));
}

/* True when every assigned lrc in (flushed, reserved) was visited. */
static bool32 para_log_scan_assigned_min(para_log_context_t *ogx, int32 flushed_lrc, uint64 *min_lsn, int32 *min_lrc)
{
    int32 reserved;
    int32 lrc;
    uint32 steps = 0;
    uint32 limit = (uint32)get_log_buf_ring_size(RD_STATUS_ENTRIES_POWER);

    *min_lsn = 0;
    *min_lrc = -1;
    if (ogx->log_buf_ctx.status_table == NULL) {
        return OG_TRUE;
    }
    reserved = (int32)cm_atomic32_get((atomic32_t *)&ogx->log_buf_ctx.ctl.struct128.curr_lrc);
    for (lrc = para_log_lrc_next(flushed_lrc); lrc != reserved && steps < limit;
         lrc = para_log_lrc_next(lrc), steps++) {
        uint32 idx = (uint32)get_status_entry_index(RD_STATUS_ENTRIES_POWER, lrc);
        volatile para_log_ins_status_ent_t *slot = &ogx->log_buf_ctx.status_table[idx];
        int32 entry_lrc = (int32)cm_atomic32_get((atomic32_t *)&slot->lrc);
        uint64 curr;

        if (entry_lrc != lrc) {
            continue;
        }
        curr = para_log_u64_load((volatile uint64 *)&slot->curr_lsn);
        if (curr == 0) {
            continue;
        }
        if (*min_lsn == 0 || curr < *min_lsn) {
            *min_lsn = curr;
            *min_lrc = lrc;
        }
    }
    return (bool32)(lrc == reserved);
}

static void para_log_note_flushed_oldest(para_log_context_t *ogx, int32 flushed_lrc)
{
    uint64 bound = 0;
    int32 bound_lrc = -1;
    int32 seq;
    uint64 scanned = 0;
    int32 scanned_lrc = -1;

    if (!para_log_lane_has_unflushed(ogx, flushed_lrc)) {
        seq = para_log_oldest_lock(ogx);
        if (!para_log_lane_has_unflushed(ogx, flushed_lrc)) {
            para_log_oldest_clear_locked(ogx);
        }
        para_log_oldest_unlock(ogx, seq);
        return;
    }
    /* The recorded min is still unflushed. flushed_lsn+1 would step over a smaller curr_lsn on a later LRC. */
    para_log_oldest_read(ogx, &bound, &bound_lrc);
    if (bound != 0 && !para_log_lrc_reached(flushed_lrc, bound_lrc)) {
        return;
    }
    seq = para_log_oldest_lock(ogx);
    if (!para_log_lane_has_unflushed(ogx, flushed_lrc)) {
        para_log_oldest_clear_locked(ogx);
        para_log_oldest_unlock(ogx, seq);
        return;
    }
    bound = cm_atomic_barrier_read(&ogx->oldest_unflushed_lsn);
    bound_lrc = cm_atomic32_get(&ogx->oldest_unflushed_lrc);
    if (bound != 0 && !para_log_lrc_reached(flushed_lrc, bound_lrc)) {
        para_log_oldest_unlock(ogx, seq);
        return;
    }
    if (!para_log_scan_assigned_min(ogx, flushed_lrc, &scanned, &scanned_lrc)) {
        para_log_oldest_unlock(ogx, seq);
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                             "[PARA LOG][RBP] lane %u oldest scan incomplete, flushed_lrc=%d",
                             ogx->thread_idx, flushed_lrc);
        return;
    }
    if (scanned != 0) {
        (void)cm_atomic_set_u64(&ogx->oldest_unflushed_lsn, scanned);
        (void)cm_atomic32_set(&ogx->oldest_unflushed_lrc, scanned_lrc);
    }
    para_log_oldest_unlock(ogx, seq);
    if (scanned != 0) {
        OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                             "[PARA LOG][RBP] lane %u oldest unflushed curr_lsn=%llu lrc=%d",
                             ogx->thread_idx, scanned, scanned_lrc);
    }
}

/* 1 blocks the prefix. 0 means the lane is idle and is not a bound. */
static uint64 para_log_lane_rbp_bound(para_log_context_t *lane)
{
    int32 flushed_lrc;
    uint64 bound = 0;

    if (lane == NULL) {
        return 0;
    }
    flushed_lrc = para_log_lrc_load_acquire(&lane->last_flushed_lrc);
    if (!para_log_lane_has_unflushed(lane, flushed_lrc)) {
        return 0;
    }
    para_log_oldest_read(lane, &bound, NULL);
    /* Reserved, but DB_INC_LSN has not published a curr_lsn yet. */
    return (bound == 0) ? 1 : bound;
}

static void para_log_fill_rbp_lane_bounds(knl_session_t *session, uint64 *lanes, uint32 groups)
{
    uint32 i;

    for (i = 0; i < groups; i++) {
        lanes[i] = para_log_lane_rbp_bound(session->kernel->para_log_ctx[i]);
    }
}

static bool32 para_log_rbp_bounds_idle(const uint64 *lanes, uint32 groups)
{
    uint32 i;

    for (i = 0; i < groups; i++) {
        if (lanes[i] != 0) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

uint64 para_log_load_durable_prefix(knl_session_t *session)
{
    uint64 lanes[KNL_PARA_LOG_MAX_GROUPS];
    uint64 confirm[KNL_PARA_LOG_MAX_GROUPS];
    uint32 groups;
    uint32 spins = 0;

    if (session == NULL || session->kernel == NULL) {
        return 0;
    }
    groups = SYS_NUMA_GROUP_COUNT;
    if (groups > KNL_PARA_LOG_MAX_GROUPS) {
        groups = KNL_PARA_LOG_MAX_GROUPS;
    }
    /*
     * A lane can leave idle, or a later LRC can publish a smaller curr_lsn, after the first
     * sample. Re-read before returning. A sample that does not settle blocks the prefix.
     */
    for (;;) {
        uint32 i;
        bool32 stable = OG_TRUE;

        para_log_fill_rbp_lane_bounds(session, lanes, groups);
        if (para_log_rbp_bounds_idle(lanes, groups)) {
            uint64 curr = DB_CURR_LSN(session);

            para_log_fill_rbp_lane_bounds(session, confirm, groups);
            if (para_log_rbp_bounds_idle(confirm, groups)) {
                return curr;
            }
        } else {
            uint64 prefix = para_log_calc_durable_prefix(lanes, groups, 0);

            para_log_fill_rbp_lane_bounds(session, confirm, groups);
            for (i = 0; i < groups; i++) {
                if (confirm[i] != 0 && (lanes[i] == 0 || confirm[i] < lanes[i])) {
                    stable = OG_FALSE;
                    break;
                }
            }
            if (stable) {
                return prefix;
            }
        }
        /* Resample count, not a time budget. Past this, leave the prefix where it is. */
        if (++spins >= 256) {
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                 "[PARA LOG][RBP] durable prefix snapshot did not settle, samples=%u", spins);
            return 0;
        }
    }
}

void para_log_publish_rbp_prefix(knl_session_t *session)
{
    uint64 prefix;
    uint64 prev;
    log_point_t point;

    if (session == NULL || session->kernel == NULL || !KNL_RBP_ENABLE(session->kernel) ||
        !ENABLE_PARA_LOG_FLUSH(session)) {
        return;
    }
    prefix = para_log_load_durable_prefix(session);
    prev = cm_atomic_barrier_read(&session->kernel->redo_ctx.para_rbp_prefix_lsn);
    if (prefix <= prev) {
        return;
    }
    (void)cm_atomic_set_u64(&session->kernel->redo_ctx.para_rbp_prefix_lsn, prefix);
    OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                         "[PARA LOG][RBP] durable prefix %llu -> %llu", prev, prefix);
    para_log_fill_curr_lsn_point((uint32)session->kernel->db.ctrl.core.resetlogs.rst_id, prefix, &point);
    rbp_queue_set_trunc_point(session, &point);
}

static bool32 para_log_reform_in_progress(knl_session_t *session)
{
    if (session == NULL || session->kernel == NULL || !DB_IS_CLUSTER(session) || g_rc_ctx == NULL) {
        return OG_FALSE;
    }
    return (bool32)RC_REFORM_IN_PROGRESS;
}

static bool32 para_log_session_stopping(knl_session_t *session)
{
    if (session == NULL) {
        return OG_FALSE;
    }
    return (bool32)(session->killed || session->canceled);
}

static knl_session_t *para_log_session_by_id(knl_session_t *session, uint32 sid)
{
    if (session == NULL || session->kernel == NULL || sid >= OG_MAX_SESSIONS) {
        return NULL;
    }
    return session->kernel->sessions[sid];
}

/*
 * A stuck owner may be reclaimed when it will not publish READY: it was killed,
 * the atomic op already ended with the snapshot still held, or reform has been
 * in progress for the whole wait. An owner inside para_log_write keeps COPY and
 * is left alone so this wait cannot restore over a group that is about to bind.
 */
static bool32 para_log_owner_reclaimable(knl_session_t *session, knl_session_t *owner, bool32 timed_out)
{
    uint8 phase;

    /*
     * dep_n == 0 is not a snapshot this wait can restore. Reclaim would zero the
     * live PENDING before the copy, and the following bind would leave that word.
     */
    if (owner == NULL || owner == session || owner->para_page_dep_n == 0) {
        return OG_FALSE;
    }
    phase = para_log_page_redo_phase(owner);
    if (phase == PARA_PAGE_REDO_COPY) {
        return OG_FALSE;
    }
    if (para_log_session_stopping(owner) || !owner->atomic_op) {
        return OG_TRUE;
    }
    if (timed_out && para_log_reform_in_progress(session)) {
        return OG_TRUE;
    }
    return OG_FALSE;
}

void para_log_reset_page_dep(knl_session_t *session)
{
    errno_t ret;

    if (session == NULL) {
        return;
    }

    session->para_page_dep_n = 0;
    ret = memset_sp(session->para_page_dep_valid, sizeof(session->para_page_dep_valid), 0,
                    sizeof(session->para_page_dep_valid));
    knl_securec_check(ret);
}

static void para_log_restore_page_redo_pub(knl_session_t *session)
{
    uint32 n;
    uint32 i;

    if (session == NULL || !ENABLE_PARA_LOG_FLUSH(session)) {
        return;
    }

    n = para_log_changed_dep_count(session);
    for (i = 0; i < n; i++) {
        buf_ctrl_t *ctrl = session->changed_pages[i];
        uint64 prev;
        uint64 expect;

        if (ctrl == NULL || session->para_page_dep_valid[i] == 0) {
            continue;
        }
        /*
         * Restore only the PENDING word this session published. A blind store would
         * overwrite a later owner that already took the page.
         */
        prev = session->para_page_dep_prev[i];
        expect = para_redo_pack(PARA_REDO_ST_PENDING, para_redo_lane(prev), session->id, para_redo_lrc(prev));
        (void)__atomic_compare_exchange_n(&ctrl->para_redo_pub, &expect, prev, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    }
}

/*
 * Abort copies no WAL group. Restore cannot rebuild a page whose note() returned
 * early, so drop this session's leftover PENDING on every changed page.
 */
static void para_log_drop_own_pending_pages(knl_session_t *session)
{
    uint32 n;
    uint32 i;

    if (session == NULL) {
        return;
    }

    n = session->changed_count;
    if (n > KNL_MAX_ATOMIC_PAGES) {
        n = KNL_MAX_ATOMIC_PAGES;
    }
    for (i = 0; i < n; i++) {
        buf_ctrl_t *ctrl = session->changed_pages[i];
        uint64 cur;

        if (ctrl == NULL) {
            continue;
        }
        for (;;) {
            cur = __atomic_load_n(&ctrl->para_redo_pub, __ATOMIC_ACQUIRE);
            if (para_redo_state(cur) != PARA_REDO_ST_PENDING || para_redo_owner(cur) != session->id) {
                break;
            }
            if (__atomic_compare_exchange_n(&ctrl->para_redo_pub, &cur, (uint64)0, 0, __ATOMIC_RELEASE,
                                            __ATOMIC_RELAXED)) {
                break;
            }
        }
    }
}

/* This copy already published READY. Retire and flush own the word from here. */
static bool32 para_log_owner_already_bound(uint64 word, uint32 owner_id)
{
    return (bool32)(para_redo_state(word) == PARA_REDO_ST_READY && para_redo_owner(word) == owner_id);
}

/* Restore the owner's snapped dependency word. True when this page is no longer its PENDING. */
static bool32 para_log_reclaim_pending(knl_session_t *session, buf_ctrl_t *ctrl, uint64 cur, knl_session_t *owner)
{
    uint32 owner_id = para_redo_owner(cur);
    uint64 now;

    if (owner == NULL || owner->para_page_dep_n == 0 ||
        para_log_page_redo_phase(owner) == PARA_PAGE_REDO_COPY) {
        return OG_FALSE;
    }
    /* DROP stays until this copy finishes. Bind then publishes this group's READY. */
    if (owner->atomic_op &&
        !para_log_cas_page_redo_phase(owner, PARA_PAGE_REDO_IDLE, PARA_PAGE_REDO_DROP) &&
        para_log_page_redo_phase(owner) != PARA_PAGE_REDO_DROP) {
        return OG_FALSE;
    }

    /* Restore the published word. Keep the owner's dep snapshot so its copy can still wait. */
    para_log_restore_page_redo_pub(owner);
    now = __atomic_load_n(&ctrl->para_redo_pub, __ATOMIC_ACQUIRE);
    if (para_redo_state(now) == PARA_REDO_ST_PENDING && para_redo_owner(now) == owner_id) {
        /*
         * The snapshot does not describe this word (a later op replaced it, or note()
         * returned early and left the old PENDING). Retrying every spin holds the page
         * X latch and fills the run log. The owner is not inside the copy, so READY
         * will not be published for this word. Drop it.
         */
        /*
         * The copy already finished (!atomic_op): publish that LRC as READY so a later
         * page transfer waits for it to hit disk. Zero only when this op never copied.
         */
        {
            uint64 repl = 0;

            if (!owner->atomic_op && owner->curr_lrc >= 0) {
                uint32 lane = owner->commit_wal_group;

                if (lane >= CPU_SEG_MAX_NUM) {
                    lane = 0;
                }
                repl = para_redo_pack(PARA_REDO_ST_READY, lane, owner_id, owner->curr_lrc);
            }
            if (!__atomic_compare_exchange_n(&ctrl->para_redo_pub, &now, repl, 0, __ATOMIC_RELEASE,
                                             __ATOMIC_RELAXED)) {
                return OG_FALSE;
            }
        }
        OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                             "[PARA LOG] drop abandoned pending page redo, page %u-%u owner=%u reform=%u "
                             "owner_killed=%u atomic_op=%u",
                             (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page, owner_id,
                             (uint32)para_log_reform_in_progress(session),
                             (uint32)para_log_session_stopping(owner), (uint32)owner->atomic_op);
        if (!owner->atomic_op) {
            para_log_set_page_redo_phase(owner, PARA_PAGE_REDO_IDLE);
        }
        return OG_TRUE;
    }
    if (para_log_owner_already_bound(now, owner_id)) {
        /*
         * READY with this owner may be the previous op's word after restore.
         * Keep DROP while atomic_op is set; para_log_write clears it after bind.
         */
        if (!owner->atomic_op) {
            para_log_set_page_redo_phase(owner, PARA_PAGE_REDO_IDLE);
        }
        return OG_FALSE;
    }
    if (!owner->atomic_op) {
        /* The op already ended. DROP would skip READY on its next copy. */
        para_log_set_page_redo_phase(owner, PARA_PAGE_REDO_IDLE);
    }
    return OG_TRUE;
}

/*
 * The op that published PENDING has left log_atomic_op_end and is not inside the copy.
 * bind will not publish READY (dep_n is already 0, or the session is gone). Point the
 * word at the copied LRC so flush waits for disk. A session with no copy settles to 0.
 * An open atomic op is not settled here: curr_lrc still names the previous group, and
 * the page may already hold this op's image.
 */
static bool32 para_log_settle_finished_pending(knl_session_t *session, buf_ctrl_t *ctrl, uint64 cur)
{
    knl_session_t *owner;
    uint64 now = cur;
    uint64 repl = 0;
    uint32 owner_id;
    uint32 lane;

    if (para_redo_state(cur) != PARA_REDO_ST_PENDING) {
        return OG_FALSE;
    }
    owner_id = para_redo_owner(cur);
    owner = para_log_session_by_id(session, owner_id);
    if (owner != NULL &&
        (owner->atomic_op || para_log_page_redo_phase(owner) == PARA_PAGE_REDO_COPY)) {
        return OG_FALSE;
    }
    if (owner != NULL && owner->curr_lrc >= 0) {
        lane = owner->commit_wal_group;
        if (lane >= CPU_SEG_MAX_NUM) {
            lane = 0;
        }
        repl = para_redo_pack(PARA_REDO_ST_READY, lane, owner_id, owner->curr_lrc);
    }
    if (!__atomic_compare_exchange_n(&ctrl->para_redo_pub, &now, repl, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
        return OG_FALSE;
    }
    OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                         "[PARA LOG] settle finished pending page redo, page %u-%u owner=%u lrc=%d",
                         (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page, owner_id,
                         (owner == NULL) ? -1 : owner->curr_lrc);
    return OG_TRUE;
}

static bool32 para_log_wait_prev_page_redo(knl_session_t *session, buf_ctrl_t *ctrl, uint64 *cur_out)
{
    date_t begin = cm_now();
    uint64 cur;

    for (;;) {
        knl_session_t *owner;
        bool32 timed_out;

        cur = __atomic_load_n(&ctrl->para_redo_pub, __ATOMIC_ACQUIRE);
        if (para_redo_state(cur) != PARA_REDO_ST_PENDING || para_redo_owner(cur) == session->id) {
            break;
        }

        owner = para_log_session_by_id(session, para_redo_owner(cur));
        timed_out = para_log_wait_timed_out(begin);
        if (para_log_settle_finished_pending(session, ctrl, cur)) {
            begin = cm_now();
            continue;
        }
        if (para_log_session_stopping(session)) {
            if (para_log_owner_reclaimable(session, owner, timed_out)) {
                (void)para_log_reclaim_pending(session, ctrl, cur, owner);
            }
            cur = __atomic_load_n(&ctrl->para_redo_pub, __ATOMIC_ACQUIRE);
            (void)knl_check_session_status(session);
            if (para_redo_state(cur) == PARA_REDO_ST_PENDING && para_redo_owner(cur) != session->id) {
                return OG_FALSE;
            }
            break;
        }

        if (para_log_owner_reclaimable(session, owner, timed_out)) {
            if (para_log_reclaim_pending(session, ctrl, cur, owner)) {
                begin = cm_now();
                continue;
            }
            if (timed_out && !para_log_reform_in_progress(session)) {
                CM_ABORT(0, "[PARA LOG] ABORT INFO: wait previous page redo copy timeout, page %u-%u owner=%u",
                         (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page, para_redo_owner(cur));
            }
            /*
             * !atomic_op stays reclaimable on every spin. A failed drop must not log and
             * retry at nanosleep speed while this thread holds the page X latch.
             */
            if (para_log_reform_in_progress(session) || !owner->atomic_op) {
                OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                     "[PARA LOG] pending page redo has no restorable snapshot, page %u-%u owner=%u",
                                     (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page, para_redo_owner(cur));
                begin = cm_now();
                cm_sleep(10);
                continue;
            }
            cm_spin_sleep();
            continue;
        }

        if (timed_out && para_log_reform_in_progress(session)) {
            OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                 "[PARA LOG] wait previous page redo copy during reform, page %u-%u owner=%u",
                                 (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page, para_redo_owner(cur));
            begin = cm_now();
            cm_spin_sleep();
            continue;
        }
        if (timed_out) {
            CM_ABORT(0, "[PARA LOG] ABORT INFO: wait previous page redo copy timeout, page %u-%u owner=%u",
                     (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page, para_redo_owner(cur));
        }
        cm_spin_sleep();
    }

    *cur_out = cur;
    return OG_TRUE;
}

status_t para_log_flush_page_redo(knl_session_t *session, buf_ctrl_t *ctrl)
{
    date_t begin;
    uint32 groups = SYS_NUMA_GROUP_COUNT;
    int32 flushed[KNL_PARA_LOG_MAX_GROUPS];

    if (session == NULL || ctrl == NULL || session->kernel == NULL) {
        return OG_SUCCESS;
    }

    if (groups > KNL_PARA_LOG_MAX_GROUPS) {
        groups = KNL_PARA_LOG_MAX_GROUPS;
    }
    begin = cm_now();
    for (;;) {
        uint64 pub;
        uint32 lane;
        para_log_context_t *ogx;
        bool32 alive;

        /*
         * is_readonly stays set from page leave until bind and log_set_page_lsn finish.
         * During that window reclaim may restore para_redo_pub to the previous READY or 0
         * while the page body already holds the new image. State 0 and a flushed old READY
         * both look covered, so dtc_flush_log must not return until readonly is clear.
         * DCS transfer already refuses a readonly page. RBP waits readonly before this call.
         * CR construct and txn-info ack use MES sessions, not the modifier.
         */
        if (ctrl->is_readonly) {
            bool32 timed_out = para_log_wait_timed_out(begin);

            if (timed_out && (para_log_reform_in_progress(session) || DB_NOT_READY(session))) {
                OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                     "[PARA LOG] flush wait readonly page redo, page %u-%u",
                                     (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page);
                begin = cm_now();
                cm_sleep(10);
                continue;
            }
            if (timed_out) {
                CM_ABORT(0, "[PARA LOG] ABORT INFO: page redo flush wait readonly timeout, page %u-%u",
                         (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page);
            }
            cm_spin_sleep();
            continue;
        }

        pub = cm_atomic_barrier_read(&ctrl->para_redo_pub);
        para_log_collect_flushed_lrc(session, flushed, groups);
        if (para_log_page_redo_covered(pub, flushed, groups) && !ctrl->is_readonly) {
            return OG_SUCCESS;
        }
        if (ctrl->is_readonly) {
            continue;
        }

        /*
         * PENDING is not an lgwr wait. After is_readonly is clear, reclaim or settle a
         * finished owner. A copy still in progress is left alone; during reform that
         * wait must not abort the survivor.
         */
        if (para_redo_state(pub) == PARA_REDO_ST_PENDING) {
            knl_session_t *owner = para_log_session_by_id(session, para_redo_owner(pub));
            bool32 timed_out = para_log_wait_timed_out(begin);

            if (para_log_owner_reclaimable(session, owner, timed_out)) {
                (void)para_log_reclaim_pending(session, ctrl, pub, owner);
                begin = cm_now();
                continue;
            }
            if (para_log_settle_finished_pending(session, ctrl, pub)) {
                begin = cm_now();
                continue;
            }
            if (timed_out && para_log_reform_in_progress(session)) {
                OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                     "[PARA LOG] flush wait pending page redo during reform, page %u-%u owner=%u",
                                     (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page, para_redo_owner(pub));
                begin = cm_now();
                cm_sleep(10);
                continue;
            }
            if (timed_out) {
                CM_ABORT(0, "[PARA LOG] ABORT INFO: page redo flush wait timeout, page %u-%u pub=%llu",
                         (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page, pub);
            }
            cm_spin_sleep();
            continue;
        }

        if (para_log_wait_timed_out(begin)) {
            CM_ABORT(0, "[PARA LOG] ABORT INFO: page redo flush wait timeout, page %u-%u pub=%llu",
                     (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page, pub);
        }

        if (para_redo_state(pub) != PARA_REDO_ST_READY) {
            cm_spin_sleep();
            continue;
        }

        lane = para_redo_lane(pub);
        if (lane >= CPU_SEG_MAX_NUM || session->kernel->para_log_ctx[lane] == NULL) {
            CM_ABORT(0, "[PARA LOG] ABORT INFO: page redo lane invalid, page %u-%u lane=%u", (uint32)ctrl->page_id.file,
                     (uint32)ctrl->page_id.page, lane);
        }

        ogx = session->kernel->para_log_ctx[lane];
        alive = (bool32)(ogx->thread.id != 0 && !ogx->thread.closed);
        if (alive) {
            uint32 seq;

            (void)cm_atomic_inc(&ogx->flush_req);
            cm_futex_wake(&ogx->kick_futex, 1);
            seq = (uint32)cm_atomic32_get(&ogx->lrc_wake_seq);
            pub = cm_atomic_barrier_read(&ctrl->para_redo_pub);
            para_log_collect_flushed_lrc(session, flushed, groups);
            if (para_log_page_redo_covered(pub, flushed, groups) && !ctrl->is_readonly) {
                return OG_SUCCESS;
            }
            (void)cm_futex_wait_value(&ogx->lrc_wake_seq, seq, PARA_LOG_COMMIT_WAIT_SLICE_MS);
        } else {
            status_t flush_ret = para_log_direct_flush_group(session, ogx, lane);

            if (flush_ret != OG_SUCCESS) {
                return flush_ret;
            }
            cm_spin_sleep();
        }
    }
}

static void para_log_clear_page_dep_row(para_log_context_t *ogx, int32 entry_idx)
{
    para_log_buf_ctx_t *buf_ctx = &ogx->log_buf_ctx;
    int32 *row;
    uint32 g;
    int32 idx = get_status_entry_index(RD_STATUS_ENTRIES_POWER, entry_idx);

    if (buf_ctx->page_dep_lrc == NULL || buf_ctx->page_dep_groups == 0) {
        return;
    }

    row = buf_ctx->page_dep_lrc + (size_t)idx * buf_ctx->page_dep_groups;
    for (g = 0; g < buf_ctx->page_dep_groups; g++) {
        row[g] = -1;
    }
}

static bool32 para_log_entry_page_deps_ready(knl_session_t *session, para_log_context_t *ogx, int32 entry_idx)
{
    para_log_buf_ctx_t *buf_ctx = &ogx->log_buf_ctx;
    int32 idx = get_status_entry_index(RD_STATUS_ENTRIES_POWER, entry_idx);
    int32 *row;
    uint32 g;

    if (buf_ctx->page_dep_lrc == NULL || buf_ctx->page_dep_groups == 0) {
        return OG_TRUE;
    }

    row = buf_ctx->page_dep_lrc + (size_t)idx * buf_ctx->page_dep_groups;
    for (g = 0; g < buf_ctx->page_dep_groups; g++) {
        para_log_context_t *peer;
        int32 need = row[g];

        if (need < 0 || g == ogx->thread_idx) {
            continue;
        }

        peer = session->kernel->para_log_ctx[g];
        if (peer == NULL) {
            continue;
        }
        if (!para_log_lrc_reached(para_log_lrc_load_acquire(&peer->last_flushed_lrc), need)) {
            return OG_FALSE;
        }
    }

    return OG_TRUE;
}

void para_log_note_page_redo(knl_session_t *session, buf_ctrl_t *ctrl)
{
    uint64 cur;
    uint32 idx;

    if (session == NULL || ctrl == NULL || session->id > PARA_REDO_OWNER_MASK ||
        !ENABLE_PARA_LOG_FLUSH(session) || DB_NOT_READY(session)) {
        return;
    }
    if (session->changed_count == 0 || session->changed_count > KNL_MAX_ATOMIC_PAGES) {
        return;
    }

    idx = session->changed_count - 1;
    session->para_page_dep_valid[idx] = 0;
    if (!para_log_wait_prev_page_redo(session, ctrl, &cur)) {
        return;
    }

    if (para_redo_state(cur) == PARA_REDO_ST_PENDING && para_redo_owner(cur) == session->id) {
        uint32 lane = para_redo_lane(cur);
        int32 lrc = para_redo_lrc(cur);

        /*
         * This PENDING was left by an earlier publication of the same session. It still
         * carries the previous lane and LRC. Save that as a READY snapshot so bind and
         * wait_foreign keep the cross-lane dependency. A zero previous word packs as
         * lane 0 lrc 0; record READY only when that LRC was actually assigned.
         */
        if (para_log_redo_lrc_assigned(session, lane, lrc)) {
            session->para_page_dep_prev[idx] = para_redo_pack(PARA_REDO_ST_READY, lane, session->id, lrc);
        } else {
            session->para_page_dep_prev[idx] = 0;
        }
        session->para_page_dep_valid[idx] = 1;
        session->para_page_dep_n = session->changed_count;
        return;
    }

    session->para_page_dep_prev[idx] = cur;
    session->para_page_dep_valid[idx] = 1;
    session->para_page_dep_n = session->changed_count;
    __atomic_store_n(&ctrl->para_redo_pub,
                     para_redo_pack(PARA_REDO_ST_PENDING, para_redo_lane(cur), session->id, para_redo_lrc(cur)),
                     __ATOMIC_RELEASE);
}

void para_log_retire_page_redo(knl_session_t *session, buf_ctrl_t *ctrl)
{
    uint64 cur;
    uint32 lane;
    para_log_context_t *peer;

    if (session == NULL || ctrl == NULL || session->kernel == NULL || !ENABLE_PARA_LOG_FLUSH(session)) {
        return;
    }

    cur = __atomic_load_n(&ctrl->para_redo_pub, __ATOMIC_ACQUIRE);
    if (para_redo_state(cur) != PARA_REDO_ST_READY) {
        return;
    }

    lane = para_redo_lane(cur);
    if (lane >= CPU_SEG_MAX_NUM) {
        return;
    }

    peer = session->kernel->para_log_ctx[lane];
    if (peer == NULL ||
        !para_log_lrc_reached(para_log_lrc_load_acquire(&peer->last_flushed_lrc), para_redo_lrc(cur))) {
        return;
    }

    (void)__atomic_compare_exchange_n(&ctrl->para_redo_pub, &cur, (uint64)0, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}

void para_log_abort_page_redo(knl_session_t *session)
{
    para_log_restore_page_redo_pub(session);
    para_log_drop_own_pending_pages(session);
    para_log_reset_page_dep(session);
}

static void para_log_bind_one_page_redo(buf_ctrl_t *ctrl, uint64 ready, uint32 owner_id)
{
    uint64 now;

    if (ctrl == NULL) {
        return;
    }

    for (;;) {
        now = __atomic_load_n(&ctrl->para_redo_pub, __ATOMIC_ACQUIRE);
        /*
         * Another session's copy is still in flight. Leave that PENDING.
         * A restored READY, a retired 0, or this session's PENDING all belong
         * to this copy: the page body already holds this op's image, so the
         * word must name this group's LRC before is_readonly is cleared.
         */
        if (para_redo_state(now) == PARA_REDO_ST_PENDING && para_redo_owner(now) != owner_id) {
            return;
        }
        if (now == ready) {
            return;
        }
        if (__atomic_compare_exchange_n(&ctrl->para_redo_pub, &now, ready, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            return;
        }
    }
}

static void para_log_bind_page_deps(knl_session_t *session, para_log_context_t *ogx, uint32 entry_idx)
{
    para_log_buf_ctx_t *buf_ctx = &ogx->log_buf_ctx;
    uint32 groups = buf_ctx->page_dep_groups;
    uint32 changed = para_log_changed_dep_count(session);
    uint32 i;
    uint64 ready;
    int32 *row;

    session->para_page_dep_n = 0;
    ready = para_redo_pack(PARA_REDO_ST_READY, ogx->thread_idx, session->id, session->curr_lrc);
    row = NULL;
    if (buf_ctx->page_dep_lrc != NULL && groups > 0) {
        row = buf_ctx->page_dep_lrc + (size_t)entry_idx * groups;
        for (i = 0; i < groups; i++) {
            row[i] = -1;
        }
    }

    /*
     * Cover every changed page. note() may have returned early on a leftover own PENDING
     * and still left a valid snapshot of the lane/LRC carried in that word.
     */
    for (i = 0; i < changed; i++) {
        uint64 prev = session->para_page_dep_prev[i];
        buf_ctrl_t *ctrl = session->changed_pages[i];
        uint32 lane;
        int32 lrc;

        if (session->para_page_dep_valid[i] != 0 && row != NULL && para_redo_state(prev) == PARA_REDO_ST_READY) {
            lane = para_redo_lane(prev);
            lrc = para_redo_lrc(prev);
            if (lane != ogx->thread_idx && lane < groups && lrc >= 0) {
                if (row[lane] < 0 || !para_log_lrc_reached(row[lane], lrc)) {
                    row[lane] = lrc;
                }
            }
        }
        /*
         * A waiter may already have restored this PENDING to the previous READY or 0.
         * The redo is in this group, so publish READY(current_lrc) unless another
         * session's PENDING is on the page. Record the lane deps either way.
         */
        para_log_bind_one_page_redo(ctrl, ready, session->id);
    }
    para_log_reset_page_dep(session);
}

static void para_log_recycle_entry_range(para_log_context_t *ogx, int32 start_idx, int32 last_idx, bool32 clear_curr_lsn)
{
    para_log_buf_ctx_t *buf_ctx = &ogx->log_buf_ctx;
    int32 ring_size = get_log_buf_ring_size(RD_STATUS_ENTRIES_POWER);
    int32 entry_idx = start_idx;
    uint32 recycled = 0;

    while (entry_idx != last_idx) {
        int32 idx = get_status_entry_index(RD_STATUS_ENTRIES_POWER, entry_idx);
        para_log_recycle_status_entry(&buf_ctx->status_table[idx], clear_curr_lsn);
        para_log_clear_page_dep_row(ogx, idx);
        recycled++;
        knl_panic_log(recycled <= (uint32)ring_size,
                      "para log recycle walk overflow, panic info: group=%u start=%d last=%d recycled=%u",
                      ogx->thread_idx, start_idx, last_idx, recycled);
        entry_idx = get_next_status_entry(RD_STATUS_ENTRIES_POWER, entry_idx);
    }
    {
        int32 last = get_status_entry_index(RD_STATUS_ENTRIES_POWER, last_idx);
        para_log_recycle_status_entry(&buf_ctx->status_table[last], clear_curr_lsn);
        para_log_clear_page_dep_row(ogx, last);
    }
}

static void para_log_snap_copied_lrc(knl_session_t *session)
{
    uint32 groups = SYS_NUMA_GROUP_COUNT;
    uint32 g;
    uint32 own = session->commit_wal_group;

    if (groups > KNL_PARA_LOG_MAX_GROUPS) {
        groups = KNL_PARA_LOG_MAX_GROUPS;
    }

    /*
     * Relaxed loads so the per-lane misses overlap. reserved_lrc is only a flush watermark;
     * durability is the acquire of last_flushed_lrc in para_log_commit_lrc_ready. The release
     * stores in para_log_write are sequenced-before this snapshot on the same thread.
     */
    for (g = 0; g < groups; g++) {
        para_log_context_t *peer = session->kernel->para_log_ctx[g];
        int32 next_lrc;

        if (peer == NULL || g == own) {
            session->commit_copied_lrc[g] = -1;
            continue;
        }

        next_lrc = para_log_lrc_load_relaxed(&peer->reserved_lrc);
        if (next_lrc == 0) {
            int32 flushed_lrc = para_log_lrc_load_relaxed(&peer->last_flushed_lrc);
            session->commit_copied_lrc[g] = (flushed_lrc < 0) ? -1 : 0x7FFFFFFF;
            continue;
        }
        session->commit_copied_lrc[g] = next_lrc - 1;
    }
}

static bool32 para_log_commit_lrc_ready(knl_session_t *session, para_log_context_t *ogx, uint32 *lag_group,
                                        int32 *lag_need, int32 *lag_flushed)
{
    uint32 groups = SYS_NUMA_GROUP_COUNT;
    uint32 g;
    int32 flushed;

    flushed = para_log_lrc_load_acquire(&ogx->last_flushed_lrc);
    if (!para_log_lrc_reached(flushed, session->curr_lrc)) {
        if (lag_group != NULL) {
            *lag_group = ogx->thread_idx;
            *lag_need = session->curr_lrc;
            *lag_flushed = flushed;
        }
        return OG_FALSE;
    }

    if (groups > KNL_PARA_LOG_MAX_GROUPS) {
        groups = KNL_PARA_LOG_MAX_GROUPS;
    }

    for (g = 0; g < groups; g++) {
        int32 need;
        para_log_context_t *peer;

        if (g == ogx->thread_idx) {
            continue;
        }

        need = session->commit_copied_lrc[g];
        if (need < 0) {
            continue;
        }

        peer = session->kernel->para_log_ctx[g];
        if (peer == NULL) {
            continue;
        }

        flushed = para_log_lrc_load_acquire(&peer->last_flushed_lrc);
        if (!para_log_lrc_reached(flushed, need)) {
            if (lag_group != NULL) {
                *lag_group = g;
                *lag_need = need;
                *lag_flushed = flushed;
            }
            return OG_FALSE;
        }
    }

    return OG_TRUE;
}

static void para_log_wake_commit(para_log_context_t *ogx)
{
    (void)cm_atomic32_inc(&ogx->lrc_wake_seq);
    cm_futex_wake_value(&ogx->lrc_wake_seq, CM_FUTEX_WAKE_ALL);
}

/*
 * Flushes whatever is already COPIED in this lane, coalescing consecutive entries into one
 * write. It never waits to accumulate a larger batch: the target storage is NVMe-over-Fabrics
 * all-flash, where an extra round trip costs far more than the syscall a bigger batch saves.
 */
static status_t para_log_flush_by_numa_ex(knl_session_t *session, uint32 group_id)
{
    para_log_context_t *ogx;
    para_log_buf_ctx_t *buf_ctx;
    volatile para_log_ins_status_ent_t *start_entry_ptr;
    volatile para_log_ins_status_ent_t *curr_entry_ptr;
    volatile para_log_ins_status_ent_t *next_entry_ptr;
    log_file_t *file;
    int32 start_entry_idx;
    int32 curr_entry_idx;
    int32 next_entry_idx;
    uint64 batch_min_curr;
    uint64 batch_max_curr;
    uint64 end_log_pos;
    uint64 start_flush_pos;
    uint64 current_file_pos;
    uint64 scn;
    uint32 data_size;
    uint32 aligned_size;
    uint32 flush_slot = 0;
    uint64 stat_prev_lsn = 0;
    uint32 taken = 1;

    if (!session->kernel->para_log_init) {
        return OG_SUCCESS;
    }

    ogx = (group_id < CPU_SEG_MAX_NUM) ? session->kernel->para_log_ctx[group_id] : NULL;
    if (ogx == NULL) {
        return OG_SUCCESS;
    }

    buf_ctx = &ogx->log_buf_ctx;
    start_entry_idx = get_next_status_entry(RD_STATUS_ENTRIES_POWER, ogx->last_flushed_entry);
    start_entry_ptr = &buf_ctx->status_table[start_entry_idx];

    if (para_log_status_load_acquire(start_entry_ptr) != RD_COPIED) {
        ogx->dfx.empty_poll++;
        if (cm_atomic32_get(&ogx->archive_force_switch) != 0) {
            log_file_t *curr = para_log_checked_file(ogx, ogx->curr_file);

            log_flush_head(session, curr);
            if (para_log_switch_file(session, ogx) == OG_SUCCESS) {
                (void)cm_atomic32_set(&ogx->archive_force_switch, 0);
            }
        }
        return OG_SUCCESS;
    }

    /* Do not pwrite this group until redo it depends on has reached disk on the other lanes. */
    if (!para_log_entry_page_deps_ready(session, ogx, start_entry_idx)) {
        if (cm_atomic32_get(&ogx->archive_force_switch) != 0) {
            log_file_t *curr = para_log_checked_file(ogx, ogx->curr_file);

            log_flush_head(session, curr);
            if (para_log_switch_file(session, ogx) == OG_SUCCESS) {
                (void)cm_atomic32_set(&ogx->archive_force_switch, 0);
            }
        }
        return OG_SUCCESS;
    }

    /* A flush ends on a block boundary, but intermediate groups need not.
     * Guarantee a complete frame even when the lane WAL exceeds the wire limit. */
    uint64 batch_limit = ogx->flush_buf_size - SIZE_K(8);
    if (batch_limit > PARA_REPL_MAX_PAYLOAD && para_log_dual_cluster_enabled(session) &&
        DB_IS_PRIMARY(&session->kernel->db)) {
        batch_limit = PARA_REPL_MAX_PAYLOAD;
    }
    next_entry_idx = start_entry_idx;
    next_entry_ptr = start_entry_ptr;
    batch_min_curr = cm_atomic_barrier_read(&start_entry_ptr->curr_lsn);
    batch_max_curr = batch_min_curr;

    do {
        uint64 next_curr;
        uint32 next_size;

        curr_entry_ptr = next_entry_ptr;
        curr_entry_idx = next_entry_idx;
        next_entry_idx = get_next_status_entry(RD_STATUS_ENTRIES_POWER, curr_entry_idx);
        next_entry_ptr = &buf_ctx->status_table[next_entry_idx];

        if (((cm_atomic32_get((atomic32_t *)&curr_entry_ptr->lrc) + 1) & 0x7FFFFFFF) !=
            cm_atomic32_get((atomic32_t *)&next_entry_ptr->lrc)) {
            break;
        }
        if (para_log_status_load_acquire(next_entry_ptr) == RD_NOT_COPIED) {
            break;
        }
        if (!para_log_entry_page_deps_ready(session, ogx, next_entry_idx)) {
            break;
        }

        next_curr = cm_atomic_barrier_read(&next_entry_ptr->curr_lsn);
        end_log_pos = cm_atomic_barrier_read(&next_entry_ptr->end_log_pos);
        start_flush_pos = cm_atomic_barrier_read(&ogx->last_flushed_pos);
        next_size = para_log_wal_span(buf_ctx, start_flush_pos, end_log_pos);
        if (next_size > batch_limit) {
            break;
        }

        if (next_curr < batch_min_curr) {
            batch_min_curr = next_curr;
        }
        if (next_curr > batch_max_curr) {
            batch_max_curr = next_curr;
        }
        taken++;
    } while (true);

    end_log_pos = cm_atomic_barrier_read(&curr_entry_ptr->end_log_pos);
    start_flush_pos = cm_atomic_barrier_read(&ogx->last_flushed_pos);
    if (start_flush_pos == end_log_pos) {
        return OG_SUCCESS;
    }

    data_size = para_log_wal_span(buf_ctx, start_flush_pos, end_log_pos);
    if (data_size == 0) {
        ogx->dfx.empty_poll++;
        return OG_SUCCESS;
    }

    if (para_log_flush_init(session, ogx, data_size) != OG_SUCCESS) {
        return OG_SUCCESS;
    }
    
    flush_slot = ogx->curr_file;
    file = para_log_checked_file(ogx, flush_slot);
    aligned_size = CM_CALC_ALIGN(data_size, file->ctrl->block_size);
    knl_panic_log(aligned_size <= ogx->flush_buf_size,
                  "para log aligned flush exceeds staging, aligned=%u cap=%llu",
                  aligned_size, ogx->flush_buf_size);

    current_file_pos = file->head.write_pos;
    stat_prev_lsn = file->head.last_lsn;
    if (batch_max_curr == 0) {
        batch_max_curr = DB_CURR_LSN(session);
    }
    if (!para_log_lsn_in_page_space(file->head.last_lsn, batch_max_curr) || file->head.last_lsn < batch_max_curr) {
        file->head.last_lsn = batch_max_curr;
    }
    if (file->head.first_lsn == 0) {
        file->head.first_lsn = (batch_min_curr != 0) ? batch_min_curr : batch_max_curr;
    }

    scn = db_next_scn(session);
    para_log_ensure_wpos_bound(ogx, file);
    const char *written = NULL;
    if (para_log_flush_to_disk(ogx, file, buf_ctx, batch_max_curr, current_file_pos, start_flush_pos, end_log_pos,
        data_size, aligned_size, &written) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[PARA LOG] flush write failed group=%u file=%s pos=%llu size=%u aligned=%u batch_lsn=%llu",
                       ogx->thread_idx, file->ctrl->name, current_file_pos, data_size, aligned_size, batch_max_curr);
        CM_ABORT(0, "[PARA LOG] ABORT INFO: log_flush_by_numa write failed.");
        return OG_ERROR;
    }

    para_log_publish_wpos_if_due(ogx, file);

    if (file->ctrl->type != DEV_TYPE_ULOG &&
        para_log_fredosync(file->ctrl->type, file->handle) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[PARA LOG] flush fdatasync failed group=%u file=%s pos=%llu size=%u",
                       ogx->thread_idx, file->ctrl->name, current_file_pos, aligned_size);
        CM_ABORT(0, "[PARA LOG] ABORT INFO: log_flush_by_numa fdatasync failed.");
        return OG_ERROR;
    }

    if (para_log_file_slot_valid(ogx, ogx->curr_file)) {
        uint64 *file_max = &ogx->file_max_lsn[ogx->curr_file];

        if (!para_log_lsn_in_page_space(*file_max, batch_max_curr) || *file_max < batch_max_curr) {
            *file_max = batch_max_curr;
        }
    }

    para_log_note_flushed_curr(session, batch_max_curr);
    {
        int32 flushed_lrc = (int32)cm_atomic32_get((atomic32_t *)&curr_entry_ptr->lrc);

        if (para_log_dual_cluster_enabled(session)) {
            para_log_cache_synced(ogx->repl_cache, file, current_file_pos, written, aligned_size);
            /* Publish one coherent post-sync cut before entries can be reused. */
            cm_spin_lock(&ogx->repl_tail_lock, NULL);
            ogx->repl_tail.rst_id = file->head.rst_id;
            ogx->repl_tail.asn = file->head.asn;
            ogx->repl_tail.file_id = (uint32)file->ctrl->file_id;
            ogx->repl_tail.lrc = flushed_lrc;
            ogx->repl_tail.end_offset = current_file_pos + aligned_size;
            ogx->repl_tail.lsn = MAX(ogx->repl_tail.lsn, batch_max_curr);
            ogx->repl_tail.flush_time = cm_monotonic_now();
            cm_spin_unlock(&ogx->repl_tail_lock);
        }
        para_log_recycle_entry_range(ogx, start_entry_idx, curr_entry_idx, KNL_RBP_ENABLE(session->kernel));
        (void)cm_atomic_set_u64(&ogx->last_flushed_pos, end_log_pos);
        ogx->last_flushed_entry = curr_entry_idx;
        para_log_lrc_store_release(&ogx->last_flushed_lrc, flushed_lrc);
        if (KNL_RBP_ENABLE(session->kernel)) {
            para_log_note_flushed_oldest(ogx, flushed_lrc);
        }
    }
    if (KNL_RBP_ENABLE(session->kernel)) {
        para_log_publish_rbp_prefix(session);
    }
    ogx->dfx.flush_entries += taken;

    file->head.last = scn;
    if (file->head.first == OG_INVALID_ID64) {
        file->head.first = scn;
        log_flush_head(session, file);
    }

    /*
     * A per-lane flushed max is not a global prefix. Publishing it as trunc/rcy lets
     * recovery skip redo that still-dirty pages need (PCN mismatch on crash recovery).
     * Parallel rcy is the min first-redo of queued dirty pages, maintained in ckpt.
     */

    ogx->dfx.flush_cnt++;
    ogx->dfx.flush_bytes += aligned_size;
    if (ENABLE_PARA_LOG_DFX(session)) {
        para_log_stat_note_flush(ogx, file, flush_slot, current_file_pos, stat_prev_lsn, batch_max_curr);
    }
    OG_LOG_DEBUG_INF("[PARA LOG] flush group=%u size=%u aligned=%u file=%s pos=%llu "
                     "min_curr=%llu max_curr=%llu flushed=%llu",
                     ogx->thread_idx, data_size, aligned_size, file->ctrl->name, current_file_pos,
                     batch_min_curr, batch_max_curr, cm_atomic_barrier_read(&session->kernel->redo_ctx.flushed_lsn));

    return OG_SUCCESS;
}

void para_log_proc(thread_t *thread)
{
    para_log_context_t *ogx = (para_log_context_t *)thread->argument;
    knl_session_t *session = ogx->session;
    uint32 cpuid = ogx->thread_idx * SYS_CPUS_PER_GROUP;
    uint32 file_numa = ogx->file_numa_id;
    char thread_name[16];
    snprintf(thread_name, sizeof(thread_name), "para_log_wr_%u", ogx->thread_idx);
    cm_set_thread_name(thread_name);
    OG_LOG_RUN_INF("[PARA LOG] lgwr start group=%u file_numa=%u cpu=%u sid=%u",
                   ogx->thread_idx, file_numa, cpuid, session->id);
    cpu_set_t log_proc_set;
    CPU_ZERO(&log_proc_set);
    CPU_SET(cpuid, &log_proc_set);
    int rc = sched_setaffinity(0, sizeof(cpu_set_t), &log_proc_set);
    if (rc == -1) {
        OG_LOG_RUN_ERR("[PARA LOG] lgwr bind cpu failed group=%u cpu=%u", ogx->thread_idx, cpuid);
    }

    int32 last_notified_lrc = para_log_lrc_load_acquire(&ogx->last_flushed_lrc);

    while (!thread->closed) {
        uint64 req = (uint64)cm_atomic_get(&ogx->flush_req);
        uint64 ack = (uint64)cm_atomic_get(&ogx->flush_ack);
        uint64 head_req = (uint64)cm_atomic_get(&ogx->head_pub_req);
        uint64 head_ack = (uint64)cm_atomic_get(&ogx->head_pub_ack);
        bool32 kicked = (bool32)(req != ack);
        bool32 publish = (bool32)(head_req != head_ack);

        if (!kicked && !publish && (DB_NOT_READY(session) || DB_IS_READONLY(session))) {
            para_log_dfx_dump_due(session, ogx);
            (void)cm_futex_wait(&ogx->kick_futex, 200);
            continue;
        }

        cm_spin_lock(&ogx->b_flush_lock.lock, NULL);
        (void)para_log_flush_by_numa_ex(session, ogx->thread_idx);
        head_req = (uint64)cm_atomic_get(&ogx->head_pub_req);
        if (head_req != head_ack) {
            status_t head_status = para_log_publish_file_heads(session, ogx);

            (void)cm_atomic32_set(&ogx->head_pub_status, (int32)head_status);
            (void)cm_atomic_set(&ogx->head_pub_ack, (int64)head_req);
            publish = OG_TRUE;
        }
        cm_spin_unlock(&ogx->b_flush_lock.lock);
        if (publish) {
            cm_futex_wake(&ogx->head_pub_futex, 1);
        }
        para_log_wait_if_switch_blocked(session, ogx);

        if (kicked) {
            (void)cm_atomic_set(&ogx->flush_ack, (int64)req);
            cm_futex_wake(&ogx->ack_futex, 1);
        }

        int32 curr_flushed_lrc = para_log_lrc_load_acquire(&ogx->last_flushed_lrc);

        if (curr_flushed_lrc != last_notified_lrc) {
            para_log_wake_commit(ogx);
            last_notified_lrc = curr_flushed_lrc;
        }

        /* commit already woken by last_flushed_lrc; ctrl fsync deferred outside lock, retried next time on failure */
        para_log_persist_ctrl_if_dirty(session, ogx);

        para_log_dfx_dump_due(session, ogx);
    }

    para_log_dfx_dump(session, ogx, "lgwr_stop");
    OG_LOG_RUN_INF("[PARA LOG] lgwr stop group=%u", ogx->thread_idx);
}

status_t para_log_commit_flush(knl_session_t *session)
{
    para_log_context_t *ogx;
    uint32 lag_group = 0;
    int32 lag_need = -1;
    int32 lag_flushed = -1;
    uint32 wal_group;
    uint32 wait_loops = 0;
    date_t wait_begin;

    if (session->curr_lrc < 0) {
        return OG_SUCCESS;
    }
    wal_group = session->commit_wal_group;
    knl_panic_log(wal_group < CPU_SEG_MAX_NUM, "para log commit group is invalid, group=%u", wal_group);
    ogx = session->kernel->para_log_ctx[wal_group];
    knl_panic_log(ogx != NULL, "para log context is not initialized");

    /* Once per para_log_write. Refreshing inside the wait would chase new reservations. */
    if (!session->commit_copied_lrc_valid) {
        para_log_snap_copied_lrc(session);
        session->commit_copied_lrc_valid = OG_TRUE;
    }

    knl_begin_session_wait(session, LOG_FILE_SYNC, OG_TRUE);
    wait_begin = cm_now();

    while (!para_log_commit_lrc_ready(session, ogx, &lag_group, &lag_need, &lag_flushed)) {
        para_log_context_t *lag_ogx;
        uint32 seq;

        if (para_log_wait_timed_out(wait_begin)) {
            CM_ABORT(0, "[PARA LOG] ABORT INFO: commit flush wait timeout, sid=%u group=%u own_lrc=%d "
                     "lag_group=%u need_lrc=%d flushed_lrc=%d curr_lsn=%llu",
                     session->id, ogx->thread_idx, session->curr_lrc, lag_group, lag_need, lag_flushed,
                     session->curr_lsn);
        }

        ogx->dfx.commit_wait_loop++;
        if ((++wait_loops & 0x3F) == 1) {
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                 "[PARA LOG] commit wait sid=%u group=%u own_lrc=%d flushed_lrc=%d "
                                 "lag_group=%u need_lrc=%d lag_flushed=%d loops=%u",
                                 session->id, ogx->thread_idx, session->curr_lrc,
                                 para_log_lrc_load_acquire(&ogx->last_flushed_lrc), lag_group, lag_need, lag_flushed,
                                 wait_loops);
        }

        lag_ogx = (lag_group < CPU_SEG_MAX_NUM) ? session->kernel->para_log_ctx[lag_group] : NULL;
        if (lag_ogx == NULL) {
            cm_spin_sleep_ex(1000);
            continue;
        }

        seq = (uint32)cm_atomic32_get(&lag_ogx->lrc_wake_seq);
        if (para_log_commit_lrc_ready(session, ogx, &lag_group, &lag_need, &lag_flushed)) {
                break;
            }
        if (lag_ogx->thread_idx != lag_group) {
            continue;
        }

        (void)cm_futex_wait_value(&lag_ogx->lrc_wake_seq, seq, PARA_LOG_COMMIT_WAIT_SLICE_MS);
    }

    if (session->kernel->attr.enable_boc && shmem_scn_need_broadcast()) {
        tx_scn_broadcast(session);
    }
    knl_end_session_wait(session, LOG_FILE_SYNC);
    return para_log_dual_cluster_enabled(session) ? para_repl_wait_commit(session) : OG_SUCCESS;
}

static bool32 para_log_wrbuf_space_enough_at(uint64 curr_pos, uint64 last_flushed_pos, uint64 buffer_size,
                                             uint32 record_size)
{
    uint64 new_curr_pos = curr_pos + record_size;

    if (new_curr_pos <= buffer_size) {
        return (bool32)((last_flushed_pos <= curr_pos) || (last_flushed_pos > new_curr_pos));
    }

    uint64 second_part = record_size - (buffer_size - curr_pos);
    return (bool32)((last_flushed_pos <= curr_pos) && (last_flushed_pos > second_part));
}

static status_t para_log_write_wait_progress(knl_session_t *session, date_t begin)
{
    uint32 lgwr_count;
    uint32 numa;

    if (para_log_wait_timed_out(begin)) {
        return OG_TIMEDOUT;
    }

    lgwr_count = para_log_file_lgwr_count();
    for (numa = 0; numa < lgwr_count; numa++) {
        uint32 home = para_log_numa_home_group(numa);
        para_log_context_t *peer = session->kernel->para_log_ctx[home];

        if (peer == NULL) {
            continue;
        }

        if (para_log_writer_alive(peer)) {
            para_log_kick_writer(peer, OG_TRUE);
            continue;
        }

        if (para_log_direct_flush_group(session, peer, home) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    cm_spin_sleep_ex(1000);
    return OG_SUCCESS;
}

/*
 * reserved_lrc must only ever move forward. The publish happens after the CAS, so a thread that
 * won an earlier lrc can be descheduled and store its value after a later winner already stored
 * a higher one: with a blind store reserved_lrc would go backwards. The commit barrier snapshots
 * reserved_lrc - 1 as "everything this peer lane has reserved", so an understated value lets a
 * commit return while a peer entry it should have covered is still unflushed - after a crash that
 * surfaces as a lost redo dependency. CAS-max keeps it monotonic; reserved_lrc has its own cache
 * line, so this does not add traffic to the 128-bit ctl that the reservation loop spins on.
 */
static inline void para_log_publish_reserved_lrc(para_log_context_t *ogx, int32 new_lrc)
{
    int32 curr = para_log_lrc_load_acquire(&ogx->reserved_lrc);

    while (!para_log_lrc_reached(curr, new_lrc)) {
        if (cm_atomic32_compare_exchange(&ogx->reserved_lrc, &curr, new_lrc)) {
            return;
        }
    }
}

static bool32 para_log_try_reserve_wrbuf(para_log_context_t *ogx, uint32 record_size, uint64 *start_pos,
                                         uint64 *end_pos, int32 *curr_lrc_ptr)
{
    para_log_buf_ctx_t *buf_ctx = &ogx->log_buf_ctx;    
    volatile uint128_u *ctl_val = (volatile uint128_u *)&buf_ctx->ctl.value;

    for (;;) {
        para_log_buf_ctl_t old_ctl;
        para_log_buf_ctl_t new_ctl;
        uint128_u cas_ret;
        uint64 last_flushed_pos;
        uint64 start;
        uint64 new_curr_pos;
        int32 lrc;

        old_ctl.value = buf_ctx->ctl.value;
        last_flushed_pos = cm_atomic_barrier_read(&ogx->last_flushed_pos);
        start = old_ctl.struct128.curr_byte_pos;
        lrc = old_ctl.struct128.curr_lrc;

        if (!para_log_wrbuf_space_enough_at(start, last_flushed_pos, buf_ctx->buffer_size, record_size)) {
            return OG_FALSE;
        }

        new_curr_pos = start + record_size;
        if (new_curr_pos > buf_ctx->buffer_size) {
            new_curr_pos -= buf_ctx->buffer_size;
        }

        new_ctl.struct128.curr_byte_pos = new_curr_pos;
        new_ctl.struct128.curr_byte_size = record_size;
        new_ctl.struct128.curr_lrc = (lrc + 1) & 0x7FFFFFFF;

        cas_ret = cm_compare_and_swap_u128(ctl_val, old_ctl.value, new_ctl.value);
        if (cas_ret.u128 != old_ctl.value.u128) {
            continue;
        }

        para_log_publish_reserved_lrc(ogx, new_ctl.struct128.curr_lrc);

        *start_pos = start;
        if (start + record_size <= buf_ctx->buffer_size) {
            *end_pos = start + record_size;
        } else {
            *end_pos = start + record_size - buf_ctx->buffer_size;
        }
        *curr_lrc_ptr = lrc;
        return OG_TRUE;
    }
}

static uint32 para_log_checksum_wrbuf(const para_log_buf_ctx_t *buf_ctx, uint64 start_pos, uint32 size)
{
    const char *first;
    const char *second;
    uint32 first_part;
    uint32 second_part;
    uint32 crc;

    if (start_pos + size <= buf_ctx->buffer_size) {
        return cm_get_checksum(buf_ctx->buffer + start_pos, size);
    }

    first_part = (uint32)(buf_ctx->buffer_size - start_pos);
    second_part = size - first_part;
    first = buf_ctx->buffer + start_pos;
    second = buf_ctx->buffer;

    cm_init_crc32c(&crc);

#if defined(HAVE_ARM_ACLE)
    if (cm_crc32c_aarch_available()) {
        crc = cm_crc32c_aarch(first, first_part, crc);
        crc = cm_crc32c_aarch(second, second_part, crc);
        cm_final_crc32c(&crc);
        return crc;
    }
#else
    if (cm_crc32c_sse42_available()) {
        crc = cm_crc32c_sse42(first, first_part, crc);
        crc = cm_crc32c_sse42(second, second_part, crc);
        cm_final_crc32c(&crc);
        return crc;
    }
#endif

    crc = cm_crc32c_sb8(first, first_part, crc);
    crc = cm_crc32c_sb8(second, second_part, crc);
    if (!IS_BIG_ENDIAN) {
        cm_final_crc32c(&crc);
    } else {
        cm_final_crc32c_bendian(&crc);
    }

    return crc;
}

static void para_log_copy_wrbuf(para_log_buf_ctx_t *buf_ctx, uint64 start_pos, const char *src, uint32 size)
{
    errno_t ret;

    if (size == 0) {
        return;
    }

    knl_panic_log(start_pos <= buf_ctx->buffer_size, "the start_pos is out of wal buffer range, panic info: "
                  "start_pos %llu, buffer_size %llu", start_pos, buf_ctx->buffer_size);

    if (start_pos + size <= buf_ctx->buffer_size) {
        ret = memcpy_sp(buf_ctx->buffer + start_pos, buf_ctx->buffer_size - start_pos, src, size);
        knl_securec_check(ret);
        return;
    }

    uint32 first_part = (uint32)(buf_ctx->buffer_size - start_pos);
    uint32 second_part = size - first_part;

    if (first_part > 0) {
        ret = memcpy_sp(buf_ctx->buffer + start_pos, first_part, src, first_part);
        knl_securec_check(ret);
    }

    ret = memcpy_sp(buf_ctx->buffer, buf_ctx->buffer_size, src + first_part, second_part);
    knl_securec_check(ret);
}

static void para_log_copy_logic_data(knl_session_t *session, para_log_buf_ctx_t *buf_ctx, uint64 start_pos)
{
    knl_rm_t *rm = session->rm;
    char *logic_log_buf = rm->logic_log_buf;

    knl_panic_log(rm->logic_log_size > 0, "the logic_log_size is abnormal, panic info: logic_log_size %u",
                  rm->logic_log_size);
    knl_panic_log(rm->need_copy_logic_log, "the need_copy_logic_log is false.");

    if (rm->logic_log_size > KNL_LOGIC_LOG_BUF_SIZE) {
        knl_panic_log(rm->large_page_id != OG_INVALID_ID32, "the rm's large_page_id is invalid.");
        logic_log_buf = mpool_page_addr(session->kernel->attr.large_pool, rm->large_page_id);
    }

    para_log_copy_wrbuf(buf_ctx, start_pos, logic_log_buf, rm->logic_log_size);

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

/*
 * Wait until a previous redo of the same page has been flushed on its lane, before this
 * group takes an LRC. Reserving first would block every later group on this lane behind
 * that one dependency. The dep was recorded at page leave and still points at an
 * already-copied LRC, so the peer lgwr can finish it without this group.
 */
static void para_log_wait_foreign_page_deps(knl_session_t *session, para_log_context_t *ogx)
{
    int32 need[CPU_SEG_MAX_NUM];
    uint32 groups;
    uint32 n;
    uint32 i;
    date_t begin;

    n = para_log_changed_dep_count(session);
    if (n == 0) {
        return;
    }

    groups = ogx->log_buf_ctx.page_dep_groups;
    if (groups == 0 || groups > CPU_SEG_MAX_NUM) {
        return;
    }

    for (i = 0; i < groups; i++) {
        need[i] = -1;
    }

    for (i = 0; i < n; i++) {
        uint64 prev = session->para_page_dep_prev[i];
        uint32 lane;
        int32 lrc;

        if (session->para_page_dep_valid[i] == 0 || para_redo_state(prev) != PARA_REDO_ST_READY) {
            continue;
        }

        lane = para_redo_lane(prev);
        lrc = para_redo_lrc(prev);
        if (lane == ogx->thread_idx || lane >= groups || lrc < 0) {
            continue;
        }
        if (need[lane] < 0 || !para_log_lrc_reached(need[lane], lrc)) {
            need[lane] = lrc;
        }
    }

    begin = cm_now();
    for (i = 0; i < groups; i++) {
        para_log_context_t *peer;

        if (need[i] < 0) {
            continue;
        }

        peer = session->kernel->para_log_ctx[i];
        if (peer == NULL) {
            continue;
        }

        while (!para_log_lrc_reached(para_log_lrc_load_acquire(&peer->last_flushed_lrc), need[i])) {
            uint32 seq;

            if (para_log_wait_timed_out(begin)) {
                CM_ABORT(0, "[PARA LOG] ABORT INFO: page dep flush wait timeout, sid=%u group=%u "
                         "peer=%u need_lrc=%d flushed_lrc=%d",
                         session->id, ogx->thread_idx, i, need[i],
                         para_log_lrc_load_acquire(&peer->last_flushed_lrc));
            }

            /* Wake this lane's lgwr. It is the thread that publishes last_flushed_lrc. */
            (void)cm_atomic_inc(&peer->flush_req);
            cm_futex_wake(&peer->kick_futex, 1);
            seq = (uint32)cm_atomic32_get(&peer->lrc_wake_seq);
            if (para_log_lrc_reached(para_log_lrc_load_acquire(&peer->last_flushed_lrc), need[i])) {
                break;
            }
            (void)cm_futex_wait_value(&peer->lrc_wake_seq, seq, PARA_LOG_COMMIT_WAIT_SLICE_MS);
        }
    }
}

void para_log_write(knl_session_t *session, uint32 total_size, log_group_t *group, uint32 ori_group_size)
{
    para_log_context_t *ogx = para_log_ctx_of(session);
    para_log_buf_ctx_t *buf_ctx;
    uint64 start_pos, end_pos;
    int32 curr_lrc = -1;
    date_t begin;
    uint64 wait_times = 0;
    status_t wait_ret;
    uint32 disk_size = total_size + PARA_LOG_GROUP_CKS_SIZE;

    knl_panic_log(ogx != NULL, "para log context is not initialized");
    buf_ctx = &ogx->log_buf_ctx;
    /*
     * DROP stays set until the copy finishes. Switching it to COPY would let a waiter
     * reclaim again, and returning here would skip the redo while log_set_page_lsn still runs.
     */
    {
        uint8 phase = para_log_page_redo_phase(session);

        if (phase != PARA_PAGE_REDO_DROP && phase != PARA_PAGE_REDO_COPY) {
            (void)para_log_cas_page_redo_phase(session, PARA_PAGE_REDO_IDLE, PARA_PAGE_REDO_COPY);
        }
    }
    para_log_wait_foreign_page_deps(session, ogx);

    knl_begin_session_wait(session, LOG_WRITE_RESERVE_SPACE, OG_TRUE);
    begin = cm_now();
    for (;;) {
        if (!para_log_try_reserve_wrbuf(ogx, disk_size, &start_pos, &end_pos, &curr_lrc)) {
            ogx->dfx.write_retry++;
            wait_times++;
            if ((wait_times & 0x3FF) == 1) {
                OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                     "[PARA LOG] write reserve retry group=%u size=%u flushed_pos=%llu buf_pos=%llu "
                                     "retries=%llu",
                                     ogx->thread_idx, disk_size, ogx->last_flushed_pos,
                                     buf_ctx->ctl.struct128.curr_byte_pos, wait_times);
            }

            wait_ret = para_log_write_wait_progress(session, begin);
            if (wait_ret != OG_SUCCESS) {
                knl_end_session_wait(session, LOG_WRITE_RESERVE_SPACE);
                if (wait_ret == OG_TIMEDOUT) {
                    CM_ABORT(0, "[PARA LOG] ABORT INFO: write reserve timeout, group=%u size=%u retries=%llu",
                             ogx->thread_idx, disk_size, wait_times);
                }

                CM_ABORT(0, "[PARA LOG] ABORT INFO: write reserve flush redo log failed, group=%u size=%u retries=%llu",
                         ogx->thread_idx, disk_size, wait_times);
            }

            continue;
        }

        break;
    }

    knl_end_session_wait(session, LOG_WRITE_RESERVE_SPACE);
    knl_panic_log(curr_lrc >= 0, "para log reserve did not assign lrc");

    uint32 current_entry = get_status_entry_index(RD_STATUS_ENTRIES_POWER, curr_lrc);
    volatile para_log_ins_status_ent_t *status_entry_ptr = &buf_ctx->status_table[current_entry];

    bool32 track_oldest = KNL_RBP_ENABLE(session->kernel);
    int32 oldest_seq = 0;

    para_log_wait_and_claim_slot(buf_ctx, status_entry_ptr, curr_lrc, ogx->thread_idx, &ogx->dfx.slot_wait,
                                 track_oldest);

    /*
     * One curr_lsn per atomic op, assigned here after every page modification and
     * before log_set_page_lsn clears is_readonly. The next X modifier of those
     * pages therefore gets a higher LSN, matching serial log_write. Commit still
     * waits on this record's LRC, not on the LSN value.
     */
    knl_panic_log(group->lsn == OG_INVALID_ID64,
                  "para log group lsn already assigned before copy, panic info: lsn %llu", group->lsn);
    if (track_oldest) {
        oldest_seq = para_log_oldest_lock(ogx);
    }
    session->curr_lsn = (uint64)DB_INC_LSN(session);
    group->lsn = session->curr_lsn;
    session->curr_lfn = session->curr_lsn;
    /* Publish before copy returns, so a page cannot enter RBP while this curr_lsn is still unflushed. */
    if (track_oldest) {
        (void)cm_atomic_set_u64((volatile uint64 *)&status_entry_ptr->curr_lsn, session->curr_lsn);
        para_log_oldest_observe_locked(ogx, curr_lrc, session->curr_lsn);
        para_log_oldest_unlock(ogx, oldest_seq);
    }
    session->curr_lrc = curr_lrc;
    session->commit_wal_group = ogx->thread_idx;
    session->commit_copied_lrc_valid = OG_FALSE;
    para_log_stamp_group_file(group, para_log_checked_file(ogx, ogx->curr_file));

    if (session->rm->need_copy_logic_log) {
        log_add_group_size(group, session->rm->logic_log_size);
    }

    para_log_copy_wrbuf(buf_ctx, start_pos, (char *)group, ori_group_size);

    if (session->rm->need_copy_logic_log) {
        uint64 logic_start_pos = start_pos + ori_group_size;
        if (logic_start_pos >= buf_ctx->buffer_size) {
            logic_start_pos -= buf_ctx->buffer_size;
        }

        para_log_copy_logic_data(session, buf_ctx, logic_start_pos);
    }

    {
        uint32 payload_size = LOG_GROUP_ACTUAL_SIZE(group);
        uint32 cks = para_log_checksum_wrbuf(buf_ctx, start_pos, payload_size);
        uint64 cks_pos = start_pos + payload_size;
        if (cks_pos >= buf_ctx->buffer_size) {
            cks_pos -= buf_ctx->buffer_size;
        }

        para_log_copy_wrbuf(buf_ctx, cks_pos, (const char *)&cks, PARA_LOG_GROUP_CKS_SIZE);
    }

    para_log_u64_store_release(&status_entry_ptr->end_log_pos, end_pos);
    para_log_u64_store_release(&status_entry_ptr->curr_lsn, session->curr_lsn);
    /* Deps must be visible before COPIED, or lgwr can flush this group ahead of the previous lane. */
    para_log_bind_page_deps(session, ogx, current_entry);
    /* release: WAL copy and end_log_pos/lsn precede COPIED. Does not rely on volatile for ordering of plain writes. */
    para_log_status_store_release(status_entry_ptr, RD_COPIED);
    para_log_set_page_redo_phase(session, PARA_PAGE_REDO_IDLE);
    ogx->dfx.write_cnt++;
    ogx->dfx.write_bytes += disk_size;
    OG_LOG_DEBUG_INF("[PARA LOG] write group=%u sid=%u lrc=%d curr_lsn=%llu size=%u pos=%llu..%llu",
                     ogx->thread_idx, session->id, curr_lrc, session->curr_lsn, disk_size,
                     start_pos, end_pos);
}

static int32 para_log_rcy_file_handle(log_file_t *file, const int32 *handles)
{
    int32 fid;

    if (file == NULL || file->ctrl == NULL) {
        return OG_INVALID_HANDLE;
    }

    fid = file->ctrl->file_id;
    if (handles != NULL && fid >= 0 && (uint32)fid < OG_MAX_LOG_FILES && handles[fid] != OG_INVALID_HANDLE) {
        return handles[fid];
    }

    return file->handle;
}

static int64 para_log_rcy_file_scan_limit(const para_log_rcy_cursor_t *cur, const log_file_t *file)
{
    int64 hdr;
    int64 wpos;
    int64 fsize;
    int64 limit;
    uint32 magic;
    uint32 slack;

    hdr = (int64)CM_CALC_ALIGN(sizeof(log_file_head_t), cur->blk_size);
    wpos = (int64)file->head.write_pos;
    fsize = (int64)file->ctrl->size;

    if (cur->published_limit) {
        return MAX(hdr, MIN(wpos, fsize));
    }

    if (file->ctrl->status != LOG_FILE_CURRENT) {
        if (wpos > hdr && (fsize <= 0 || wpos < fsize)) {
            return wpos;
        }
        return (fsize > hdr) ? fsize : hdr;
    }

    /* Switched in, no payload this ASN: leftover body must not be scanned. */
    if (file->head.first_lsn == 0 && wpos <= hdr) {
        return hdr;
    }

    /*
     * Trust write_pos only after this build published it (magic + slack). The slack
     * covers the payload written since that head, including one staging buffer.
     * A head from older code has magic 0: its write_pos lags the real tail, and
     * using it as a limit drops redo (PCN mismatch). Those files scan to EOF.
     * Padding and a torn tail are not EOF; the group walk still decides that.
     */
    magic = para_log_head_u32(&file->head, OG_LOG_WPOS_MAGIC_OFF);
    slack = para_log_head_u32(&file->head, OG_LOG_WPOS_SLACK_OFF);
    if (magic == OG_LOG_WPOS_BOUND_MAGIC && slack > 0 && wpos > hdr) {
        limit = wpos + (int64)slack;
        if (limit < wpos) {
            return (fsize > hdr) ? fsize : hdr;
        }
        if (fsize > 0 && limit > fsize) {
            return fsize;
        }
        return limit;
    }

    return (fsize > hdr) ? fsize : hdr;
}

/* A hint is valid only for the same append-only standby generation. It is
 * never a durable point or permission to reuse a file. */
typedef struct st_para_replay_prefix {
    uint64 build;
    uint64 owner;
    uint64 first_lsn;
    uint64 covered;
    int64 end;
    uint32 rst;
    uint32 asn;
} para_replay_prefix_t;

static spinlock_t g_para_prefix_lock;
static para_replay_prefix_t g_para_prefix[OG_MAX_INSTANCES][OG_MAX_LOG_FILES];

static void para_log_rcy_prefix(para_log_rcy_cursor_t *cur, const log_file_t *file, int64 end, uint64 covered)
{
    uint32 id = file->ctrl->file_id;
    if (cur->publication_source >= OG_MAX_INSTANCES || id >= OG_MAX_LOG_FILES ||
        cur->publication_build == 0 || cur->publication_owner == 0 || file->head.rcy_off != 0 ||
        cur->rcy_lsn == OG_INVALID_ID64 || file->head.asn == OG_INVALID_ASN || file->head.asn == 0) {
        return;
    }
    para_replay_prefix_t *hint = &g_para_prefix[cur->publication_source][id];
    cm_spin_lock(&g_para_prefix_lock, NULL);
    if (end > 0) {
        *hint = (para_replay_prefix_t){cur->publication_build, cur->publication_owner, file->head.first_lsn,
            covered, end, file->head.rst_id, file->head.asn};
    } else if (hint->build == cur->publication_build && hint->owner == cur->publication_owner &&
        hint->rst == file->head.rst_id && hint->asn == file->head.asn && hint->first_lsn == file->head.first_lsn &&
        hint->covered <= cur->rcy_lsn && hint->end > cur->offset && hint->end <= cur->file_limit) {
        cur->offset = hint->end;
    }
    cm_spin_unlock(&g_para_prefix_lock);
}

static inline void para_log_rcy_save_prefix(para_log_rcy_cursor_t *cur)
{
    /* Keep the first excluded group, even if lower LSNs follow it. */
    if (cur->bounded_files != NULL && !cur->arch_phase && cur->file_limit == (int64)cur->read_file->head.write_pos) {
        para_log_rcy_prefix(cur, cur->read_file, cur->first_future_offset, MAX(cur->rcy_lsn, cur->replay_limit));
    }
}

static void para_log_rcy_cursor_bind(para_log_rcy_cursor_t *cur, log_file_t *file, int32 handle, uint32 file_idx)
{
    int64 wpos;
    int64 fsize;

    cur->file_idx = file_idx;
    cur->read_file = file;
    cur->read_handle = handle;
    cur->cache_valid = 0;
    cur->cache_off = -1;
    cur->cache_file_idx = -1;
    cur->garbage_skip = OG_FALSE;
    cur->last_group_lsn = 0;
    cur->file_first_lsn = 0;
    cur->file_asn = 0;
    cur->durable_wpos = 0;
    if (file == NULL || file->ctrl == NULL) {
        cur->eof = OG_TRUE;
        return;
    }

    cur->blk_size = file->ctrl->block_size;
    if (cur->blk_size == 0) {
        cur->blk_size = OG_DFLT_LOG_BLOCK_SIZE;
    }

    cur->offset = (int64)CM_CALC_ALIGN(sizeof(log_file_head_t), cur->blk_size);
    wpos = (int64)file->head.write_pos;
    fsize = (int64)file->ctrl->size;
    cur->file_first_lsn = file->head.first_lsn;
    cur->file_asn = file->head.asn;
    cur->durable_wpos = (wpos > cur->offset) ? wpos : cur->offset;
    cur->file_limit = para_log_rcy_file_scan_limit(cur, file);

    if (cur->rcy_lsn > 0) {
        int64 rcy_off = (int64)file->head.rcy_off;

        if (rcy_off > cur->offset && rcy_off <= cur->file_limit && cur->blk_size > 0 &&
            (rcy_off % (int64)cur->blk_size) == 0) {
            OG_LOG_RUN_INF("[PARA RCY] cursor file group=%u idx=%u start rcy_off=%lld (was %lld) rcy_lsn=%llu",
                           cur->group_id, file_idx, rcy_off, cur->offset, cur->rcy_lsn);
            cur->offset = rcy_off;
        }
    }

    if (!cur->arch_phase && file_idx == cur->curr_valid_slot) {
        cur->curr_valid_end = cur->offset;
    }

    if (cur->source_tail.enabled && !cur->arch_phase && file_idx == cur->source_tail.slot) {
        cur->source_tail.seen = OG_TRUE;
        cur->source_tail.end = cur->offset;
        cur->source_tail.payload_end = cur->offset;
        /* The persisted switch head declares this generation empty. The
         * ordinary scan deliberately does not read the previous generation's body. */
        if (file->head.first_lsn == 0 && file->head.last_lsn == 0 &&
            wpos == cur->offset && cur->file_limit == cur->offset) {
            cur->source_tail.complete = OG_TRUE;
        }
    }

    if (cur->published_limit && cur->bounded_files != NULL && !cur->arch_phase) {
        cur->first_future_offset = cur->file_limit;
        para_log_rcy_prefix(cur, file, 0, 0);
    }
    OG_LOG_RUN_INF("[PARA RCY] cursor file group=%u idx=%u %s asn=%u status=%d write_pos=%lld size=%lld "
                   "limit=%lld offset=%lld rcy_off=%llu first_lsn=%llu",
                   cur->group_id, file_idx, file->ctrl->name, file->head.asn, file->ctrl->status, wpos, fsize,
                   cur->file_limit, cur->offset, file->head.rcy_off, cur->file_first_lsn);
    if (file->ctrl->status == LOG_FILE_CURRENT && fsize > 0 && cur->file_limit < fsize &&
        para_log_head_u32(&file->head, OG_LOG_WPOS_MAGIC_OFF) == OG_LOG_WPOS_BOUND_MAGIC) {
        OG_LOG_RUN_INF("[PARA RCY] wpos bound group=%u idx=%u write_pos=%lld slack=%u limit=%lld size=%lld",
                       cur->group_id, file_idx, wpos, para_log_head_u32(&file->head, OG_LOG_WPOS_SLACK_OFF),
                       cur->file_limit, fsize);
    }
}

static void para_log_rcy_cursor_set_file(para_log_rcy_cursor_t *cur, uint32 file_idx)
{
    para_log_rcy_cursor_bind(cur, cur->files[file_idx], cur->handles[file_idx], file_idx);
}

static void para_log_rcy_cursor_set_arch(para_log_rcy_cursor_t *cur)
{
    para_arch_rcy_slot_t *slot = &cur->arch_slots[cur->arch_pos];

    para_log_rcy_cursor_bind(cur, &slot->file, slot->handle, CPU_SEG_MAX_NUM + cur->arch_pos);
}

static bool32 para_log_rcy_file_usable(para_log_rcy_cursor_t *cur, uint32 file_idx)
{
    log_file_t *file = cur->files[file_idx];

    if (file == NULL || file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg)) {
        return OG_FALSE;
    }

    if (file->head.asn == OG_INVALID_ASN) {
        return OG_FALSE;
    }

    if (cur->handles[file_idx] == OG_INVALID_HANDLE) {
        return OG_FALSE;
    }

    return OG_TRUE;
}

static void para_log_rcy_cursor_next_file(para_log_rcy_cursor_t *cur)
{
    uint32 start;

    if (cur->arch_phase) {
        cur->arch_pos++;
        if (cur->arch_pos < cur->arch_count) {
            para_log_rcy_cursor_set_arch(cur);
            return;
        }
        cur->arch_phase = OG_FALSE;
        if (cur->compact_count == 0) {
            cur->eof = OG_TRUE;
            return;
        }
        cur->file_idx = cur->first_idx;
        if (para_log_rcy_file_usable(cur, cur->file_idx)) {
            para_log_rcy_cursor_set_file(cur, cur->file_idx);
            return;
        }
    }

    start = cur->file_idx;
    if (cur->compact_count == 0 || cur->eof) {
        cur->eof = OG_TRUE;
        return;
    }

    if (cur->file_idx == cur->last_idx) {
        cur->eof = OG_TRUE;
        return;
    }

    for (;;) {
        CM_CYCLED_MOVE_NEXT(cur->compact_count, cur->file_idx);
        if (para_log_rcy_file_usable(cur, cur->file_idx)) {
            para_log_rcy_cursor_set_file(cur, cur->file_idx);
            return;
        }

        if (cur->file_idx == cur->last_idx || cur->file_idx == start) {
            cur->eof = OG_TRUE;
            return;
        }
    }
}

static status_t para_log_rcy_cursor_ensure(para_log_rcy_cursor_t *cur, uint32 need)
{
    log_file_t *file;
    int64 aligned;
    int64 to_read;
    int64 avail;

    if (cur->eof) {
        return OG_SUCCESS;
    }

    if (cur->offset + (int64)need > cur->file_limit) {
        return OG_SUCCESS;
    }

    /*
     * The cache is keyed on the file slot as well as the offset, so a window read for one group
     * can serve every following group that falls inside it. Without the file check the cache
     * would have to be dropped on every reposition, which turned replay into one pread per
     * redo group.
     */
    avail = (cur->cache_file_idx == (int32)cur->file_idx && cur->cache_off >= 0)
                ? (cur->cache_off + (int64)cur->cache_valid - cur->offset)
                : -1;
    if (avail >= (int64)need && cur->offset >= cur->cache_off) {
        return OG_SUCCESS;
    }

    file = cur->read_file;
    if (file == NULL || file->ctrl == NULL) {
        return OG_ERROR;
    }
    aligned = cur->offset - (cur->offset % (int64)cur->blk_size);
    to_read = cur->file_limit - aligned;
    if (to_read > cur->cache.buf_size) {
        to_read = cur->cache.buf_size;
    }

    to_read = to_read - (to_read % (int64)cur->blk_size);
    if (to_read < (int64)cur->blk_size) {
        return OG_SUCCESS;
    }

    if (cm_read_device(file->ctrl->type, cur->read_handle, aligned, cur->cache.aligned_buf,
                       (int32)to_read) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[PARA RCY] failed to read %s offset=%lld size=%lld", file->ctrl->name, aligned, to_read);
        return OG_ERROR;
    }

    cur->cache_off = aligned;
    cur->cache_valid = (uint32)to_read;
    cur->cache_file_idx = (int32)cur->file_idx;
    return OG_SUCCESS;
}

static char *para_log_rcy_cursor_ptr(para_log_rcy_cursor_t *cur)
{
    return cur->cache.aligned_buf + (cur->offset - cur->cache_off);
}

/* Bytes readable at cur->offset from the cached window, 0 when the window does not cover it. */
static inline uint32 para_log_rcy_cursor_cached(const para_log_rcy_cursor_t *cur)
{
    if (cur->cache_file_idx != (int32)cur->file_idx || cur->cache_off < 0 || cur->offset < cur->cache_off) {
        return 0;
    }

    return (uint32)(cur->cache_off + (int64)cur->cache_valid - cur->offset);
}

static int64 para_log_rcy_next_block_off(int64 offset, uint32 blk_size)
{
    int64 next;

    if (blk_size == 0) {
        blk_size = OG_DFLT_LOG_BLOCK_SIZE;
    }

    // Next 512-aligned boundary. Cannot use offset+blk: when unaligned it stays misaligned and
    // never scans to the real group header.
    next = (int64)CM_CALC_ALIGN((uint64)offset + 1, (uint64)blk_size);
    if (next <= offset) {
        next = offset + (int64)blk_size;
    }

    return next;
}

static bool32 para_log_rcy_source_current(const para_log_rcy_cursor_t *cur)
{
    return cur->source_tail.enabled && !cur->source_tail.complete && !cur->arch_phase &&
        cur->file_idx == cur->source_tail.slot;
}

static bool32 para_log_rcy_source_zeros(para_log_rcy_cursor_t *cur, uint32 size)
{
    if (para_log_rcy_cursor_cached(cur) < size) {
        return OG_FALSE;
    }
    const char *bytes = para_log_rcy_cursor_ptr(cur);
    for (uint32 i = 0; i < size; i++) {
        if (bytes[i] != 0) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

static void para_log_rcy_source_end(para_log_rcy_cursor_t *cur, int64 boundary)
{
    int64 end = (int64)CM_CALC_ALIGN((uint64)cur->source_tail.end, (uint64)cur->blk_size);
    if (end > boundary || (!cur->source_tail.suffix && end != boundary)) {
        cur->source_tail.valid = OG_FALSE;
    }
    cur->source_tail.payload_end = cur->source_tail.end;
    cur->source_tail.end = end;
    cur->source_tail.clear_end = boundary;
    cur->source_tail.complete = OG_TRUE;
}

/* Collect before checkpoint filtering. Resync is useful for replay, but it must
 * never turn a hole into a source append position. */
static void para_log_rcy_source_note_group(para_log_rcy_cursor_t *cur, const log_group_t *group, uint32 disk_size)
{
    if (cur->source_tail.suffix || group->rst_id != cur->read_file->head.rst_id || group->asn != cur->file_asn ||
        group->lsn == 0 || group->lsn == OG_INVALID_ID64 ||
        para_log_rcy_group_foreign_gen(group, cur->file_first_lsn)) {
        cur->source_tail.valid = OG_FALSE;
    }
    if (!cur->source_tail.suffix) {
        cur->source_tail.end = cur->offset + disk_size;
    }
    cur->source_tail.max_lsn = MAX(cur->source_tail.max_lsn, group->lsn);
}

static status_t para_log_rcy_probe_valid_group(para_log_rcy_cursor_t *cur, bool32 hunt_cap,
                                              bool32 allow_ckpt_prefix, bool32 *ok)
{
    log_group_t *hdr;
    uint32 actual;
    uint32 disk_size;
    uint32 remain;
    uint32 expect_cks;
    uint32 got_cks;
    errno_t ret;

    *ok = OG_FALSE;
    if (cur->offset + (int64)sizeof(log_group_t) > cur->file_limit) {
        return OG_SUCCESS;
    }

    if (para_log_rcy_cursor_ensure(cur, sizeof(log_group_t)) != OG_SUCCESS) {
        return OG_ERROR;
    }

    remain = para_log_rcy_cursor_cached(cur);
    if (remain < sizeof(log_group_t)) {
        return OG_SUCCESS;
    }

    hdr = (log_group_t *)para_log_rcy_cursor_ptr(cur);
    if (hdr->size == 0) {
        return OG_SUCCESS;
    }

    actual = LOG_GROUP_ACTUAL_SIZE(hdr);
    if (actual < sizeof(log_group_t) || actual > OG_MAX_LOG_GROUP_SIZE) {
        return OG_SUCCESS;
    }
    if (hunt_cap && actual > SIZE_K(256)) {
        return OG_SUCCESS;
    }

    disk_size = actual + PARA_LOG_GROUP_CKS_SIZE;
    if (cur->offset + (int64)disk_size > cur->file_limit) {
        return OG_SUCCESS;
    }

    if (para_log_rcy_cursor_ensure(cur, disk_size) != OG_SUCCESS) {
        return OG_ERROR;
    }

    remain = para_log_rcy_cursor_cached(cur);
    if (remain < disk_size) {
        return OG_SUCCESS;
    }

    hdr = (log_group_t *)para_log_rcy_cursor_ptr(cur);
    ret = memcpy_sp(&expect_cks, sizeof(expect_cks), (char *)hdr + actual, sizeof(expect_cks));
    knl_securec_check(ret);
    got_cks = cm_get_checksum(hdr, actual);
    if (got_cks != expect_cks) {
        return OG_SUCCESS;
    }

    /* Hunt must not land on leftover or already-replayed prefix. Extend may
     * see a before_ckpt group at a stale write_pos and still needs to open
     * the rest of this ASN. */
    if (para_log_rcy_group_wrong_asn(hdr, cur->file_asn) ||
        para_log_rcy_group_foreign_gen(hdr, cur->file_first_lsn)) {
        return OG_SUCCESS;
    }
    if (!allow_ckpt_prefix && para_log_rcy_group_before_ckpt(hdr, cur->rcy_lsn)) {
        return OG_SUCCESS;
    }

    *ok = OG_TRUE;
    return OG_SUCCESS;
}

static status_t para_log_rcy_skip_to_next_block(para_log_rcy_cursor_t *cur, const char *reason, uint32 actual,
                                                uint32 expect_cks, uint32 got_cks, bool32 hunt)
{
    int64 old_off = cur->offset;
    int64 blk_end = para_log_rcy_next_block_off(cur->offset, cur->blk_size);
    int64 hunt_off;
    bool32 ok = OG_FALSE;

    cur->garbage_skip = OG_TRUE;
    cur->has_group = OG_FALSE;

    if (para_log_rcy_source_current(cur)) {
        uint32 padding = (uint32)(blk_end - old_off);
        if (blk_end > cur->file_limit || !para_log_rcy_source_zeros(cur, padding)) {
            cur->source_tail.suffix = OG_TRUE;
        }
        if (!cur->source_tail.suffix) {
            cur->source_tail.end = blk_end;
        }
        if (blk_end == cur->read_file->ctrl->size) {
            para_log_rcy_source_end(cur, blk_end);
        }
    }

    if (hunt) {
        bool32 source = cur->source_tail.enabled && !cur->arch_phase && cur->file_idx == cur->source_tail.slot;
        for (hunt_off = old_off + 1; hunt_off < blk_end; hunt_off++) {
            cur->offset = hunt_off;
            if (para_log_rcy_probe_valid_group(cur, !source, source, &ok) != OG_SUCCESS) {
                return OG_ERROR;
            }
            if (ok) {
                OG_LOG_RUN_INF("[PARA RCY] resync %s group=%u file=%u from=%lld to=%lld curr_lsn=%llu",
                               reason, cur->group_id, cur->file_idx, old_off, hunt_off,
                               ((log_group_t *)para_log_rcy_cursor_ptr(cur))->lsn);
                return OG_SUCCESS;
            }
        }
    }

    OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                         "[PARA RCY] %s group=%u file=%u off=%lld next=%lld limit=%lld actual=%u expect=%u got=%u",
                         reason, cur->group_id, cur->file_idx, old_off, blk_end, cur->file_limit, actual, expect_cks,
                         got_cks);

    /*
     * Flush pads each batch to the next block. That is not end-of-generation.
     * Stopping the file here drops the rest of the same ASN
     * (107: redo012 stopped at 1.4GB / last=9098882, then a later group
     * lsn=12011970 was applied and PCN jumped 1→66). Leftover is ASN mismatch.
     */
    if (blk_end >= cur->file_limit) {
        if (cur->published_limit && blk_end == cur->file_limit) {
            para_log_rcy_save_prefix(cur);
        }
        para_log_rcy_cursor_next_file(cur);
        return OG_SUCCESS;
    }

    cur->offset = blk_end;
    return OG_SUCCESS;
}

static bool32 para_log_rcy_is_flush_padding(para_log_rcy_cursor_t *cur, const log_group_t *hdr)
{
    int64 next;
    int64 pad;

    if (hdr->lsn != 0) {
        return OG_FALSE;
    }

    /* blk_size is uint32. ~((align)-1) is then a 32-bit mask and drops bits above 4GB. */
    next = (int64)CM_CALC_ALIGN((uint64)cur->offset, (uint64)cur->blk_size);
    if (next <= cur->offset) {
        return OG_FALSE;
    }

    pad = next - cur->offset;
    if (pad < (int64)sizeof(log_group_t)) {
        return OG_TRUE;
    }

    if (hdr->size == 0) {
        return OG_TRUE;
    }

    return OG_FALSE;
}

/*
 * Durable CURRENT write_pos often lags. If the next group is still this ASN,
 * open the rest of the file (including a before_ckpt prefix) and stop later
 * on leftover ASN / foreign gen, not on LSN decrease.
 */
static bool32 para_log_rcy_try_extend_stale_wpos(para_log_rcy_cursor_t *cur)
{
    if (cur->published_limit) {
        return OG_FALSE;
    }
    log_file_t *file = cur->read_file;
    int64 fsize;
    int64 old_limit;
    bool32 ok = OG_FALSE;
    log_group_t *hdr;

    if (cur->arch_phase || file == NULL || cur->file_idx >= cur->compact_count) {
        return OG_FALSE;
    }

    if (file == NULL || file->ctrl == NULL || file->ctrl->status != LOG_FILE_CURRENT) {
        return OG_FALSE;
    }

    fsize = (int64)file->ctrl->size;
    if (fsize <= cur->file_limit) {
        return OG_FALSE;
    }

    old_limit = cur->file_limit;
    cur->file_limit = fsize;
    if (para_log_rcy_probe_valid_group(cur, OG_FALSE, OG_TRUE, &ok) != OG_SUCCESS || !ok) {
        cur->file_limit = old_limit;
        return OG_FALSE;
    }

    hdr = (log_group_t *)para_log_rcy_cursor_ptr(cur);
    if (para_log_rcy_group_wrong_asn(hdr, cur->file_asn) ||
        para_log_rcy_group_foreign_gen(hdr, cur->file_first_lsn)) {
        cur->file_limit = old_limit;
        return OG_FALSE;
    }

    OG_LOG_RUN_INF("[PARA RCY] stale write_pos extend group=%u file=%u from=%lld to=%lld curr_lsn=%llu "
                   "durable_wpos=%lld first_lsn=%llu",
                   cur->group_id, cur->file_idx, old_limit, fsize, hdr->lsn, cur->durable_wpos, cur->file_first_lsn);
    return OG_TRUE;
}

static inline void para_log_rcy_note_curr_end(para_log_rcy_cursor_t *cur, int64 end)
{
    if (!cur->arch_phase && cur->file_idx == cur->curr_valid_slot && end > cur->curr_valid_end) {
        cur->curr_valid_end = end;
    }
}

/* Last post-checkpoint group in scan order. This is the file recovery keeps writing. */
static void para_log_rcy_note_tail(para_log_rcy_cursor_t *cur, const log_group_t *hdr, uint32 disk_size)
{
    cur->tail_file = cur->file_idx;
    cur->tail_end = cur->offset + (int64)disk_size;
    if (hdr->lsn > cur->tail_max_lsn) {
        cur->tail_max_lsn = hdr->lsn;
    }
    para_log_rcy_note_curr_end(cur, cur->tail_end);
}

/*
 * A group with lsn <= rcy still occupies bytes, but it is not a new write point.
 * Extend the keep point only inside the file a post-checkpoint group already selected.
 * The scan walks the whole ring, so the next slot is often an older full redo. Taking
 * that slot as curr_file leaves the real CURRENT file current, and recycle then waits
 * for an archive the archiver will not copy.
 */
static void para_log_rcy_note_ckpt_payload(para_log_rcy_cursor_t *cur, uint32 disk_size)
{
    int64 end = cur->offset + (int64)disk_size;

    para_log_rcy_note_curr_end(cur, end);
    if (cur->tail_file != cur->file_idx) {
        return;
    }

    if (end > cur->tail_end) {
        cur->tail_end = end;
    }
}

static status_t para_log_rcy_publication_corrupt(para_log_rcy_cursor_t *cur)
{
    if (cur->publication_session != NULL && cur->published_limit) {
        status_t status = para_repl_report_damage(cur->publication_session, cur->publication_source,
            cur->group_id, PARA_REPL_REPAIR_REPLAY_CORRUPT, cur->publication_owner, cur->publication_build);
        OG_LOG_RUN_ERR("[PARA RCY] corrupt published redo source=%u lane=%u asn=%u offset=%lld repair=%d",
            cur->publication_source, cur->group_id, cur->file_asn, cur->offset, status);
        (void)status;
    }
    return OG_ERROR;
}

static status_t para_log_rcy_cursor_load_group(para_log_rcy_cursor_t *cur)
{
    log_group_t *hdr;
    log_group_t published_header;
    uint32 actual;
    uint32 disk_size;
    uint32 remain;
    uint32 expect_cks;
    uint32 got_cks;
    errno_t ret;

    cur->has_group = OG_FALSE;
    while (!cur->eof) {
        if (cur->offset + (int64)sizeof(log_group_t) > cur->file_limit) {
            if (para_log_rcy_source_current(cur) && cur->file_limit == cur->read_file->ctrl->size) {
                uint32 padding = (uint32)(cur->file_limit - cur->offset);
                if (!para_log_rcy_source_zeros(cur, padding)) {
                    cur->source_tail.suffix = OG_TRUE;
                }
                if (!cur->source_tail.suffix) {
                    cur->source_tail.end = cur->file_limit;
                }
                para_log_rcy_source_end(cur, cur->file_limit);
            }
            if (cur->published_limit && cur->offset < cur->file_limit) {
                uint32 padding = (uint32)(cur->file_limit - cur->offset);
                if (cur->blk_size == 0 || cur->offset % cur->blk_size == 0 ||
                    para_log_rcy_cursor_ensure(cur, padding) != OG_SUCCESS ||
                    para_log_rcy_cursor_cached(cur) < padding) {
                    return OG_ERROR;
                }
                char *tail = para_log_rcy_cursor_ptr(cur);
                for (uint32 byte = 0; byte < padding; byte++) {
                    if (tail[byte] != 0) {
                        return para_log_rcy_publication_corrupt(cur);
                    }
                }
            }
            if (para_log_rcy_try_extend_stale_wpos(cur)) {
                continue;
            }
            if (cur->published_limit && cur->offset <= cur->file_limit) {
                para_log_rcy_save_prefix(cur);
            }
            para_log_rcy_cursor_next_file(cur);
            continue;
        }

        if (para_log_rcy_cursor_ensure(cur, sizeof(log_group_t)) != OG_SUCCESS) {
            return OG_ERROR;
        }

        remain = para_log_rcy_cursor_cached(cur);
        if (remain < sizeof(log_group_t)) {
            if (cur->published_limit) {
                return OG_ERROR;
            }
            if (para_log_rcy_try_extend_stale_wpos(cur)) {
                continue;
            }
            para_log_rcy_cursor_next_file(cur);
            continue;
        }

        if (para_log_rcy_source_current(cur) && cur->offset % cur->blk_size != 0) {
            uint32 padding_size = cur->blk_size - (uint32)(cur->offset % cur->blk_size);
            if (padding_size < sizeof(log_group_t) && para_log_rcy_source_zeros(cur, padding_size)) {
                bool32 valid_group;
                /* A short pad and the next block can look like one header.
                 * Prefer a complete valid group before accepting zero padding. */
                OG_RETURN_IFERR(para_log_rcy_probe_valid_group(cur, OG_FALSE, OG_TRUE, &valid_group));
                if (!valid_group) {
                    OG_RETURN_IFERR(para_log_rcy_skip_to_next_block(cur, "skip source short padding",
                                                                  0, 0, 0, OG_FALSE));
                    continue;
                }
            }
        }

        if (cur->published_limit) {
            knl_securec_check(memcpy_sp(&published_header, sizeof(published_header),
                para_log_rcy_cursor_ptr(cur), sizeof(published_header)));
            hdr = &published_header;
        } else {
            hdr = (log_group_t *)para_log_rcy_cursor_ptr(cur);
        }

        bool32 padding = para_log_rcy_is_flush_padding(cur, hdr);
        if (cur->published_limit && padding && hdr->size != 0 &&
            LOG_GROUP_ACTUAL_SIZE(hdr) >= sizeof(log_group_t) && LOG_GROUP_ACTUAL_SIZE(hdr) <= OG_MAX_LOG_GROUP_SIZE &&
            hdr->asn == cur->file_asn && hdr->rst_id == cur->read_file->head.rst_id) {
            padding = OG_FALSE; /* A valid header can straddle a block boundary. */
        }
        if (hdr->size == 0 || padding) {
            if (para_log_rcy_source_current(cur) && hdr->size == 0 && cur->offset % cur->blk_size == 0) {
                if (!para_log_rcy_source_zeros(cur, cur->blk_size)) {
                    cur->source_tail.suffix = OG_TRUE;
                    OG_RETURN_IFERR(para_log_rcy_skip_to_next_block(cur, "scan incomplete source tail",
                                                                  0, 0, 0, OG_TRUE));
                    continue;
                }
                para_log_rcy_source_end(cur, cur->offset);
            }
            if (cur->published_limit) {
                uint32 in_block = (uint32)(cur->offset % cur->blk_size);
                uint32 bytes = cur->blk_size - in_block;
                if (in_block == 0 || para_log_rcy_cursor_ensure(cur, bytes) != OG_SUCCESS ||
                    para_log_rcy_cursor_cached(cur) < bytes) {
                    return OG_ERROR;
                }
                char *tail = para_log_rcy_cursor_ptr(cur);
                for (uint32 byte = 0; byte < bytes; byte++) {
                    if (tail[byte] != 0) {
                        return para_log_rcy_publication_corrupt(cur);
                    }
                }
            }
            if (hdr->size == 0 && cur->blk_size > 0 &&
                (cur->offset % (int64)cur->blk_size) == 0 && !cur->garbage_skip &&
                !(cur->source_tail.enabled && !cur->arch_phase && cur->file_idx == cur->source_tail.slot &&
                  cur->offset < (int64)cur->read_file->head.write_pos)) {
                OG_LOG_RUN_INF("[PARA RCY] zero-tail eof group=%u file=%u off=%lld limit=%lld",
                               cur->group_id, cur->file_idx, cur->offset, cur->file_limit);
                para_log_rcy_cursor_next_file(cur);
                continue;
            }
            if (para_log_rcy_skip_to_next_block(cur, "skip padding", 0, 0, 0,
                                                (bool32)(hdr->size != 0)) != OG_SUCCESS) {
                return OG_ERROR;
            }
            continue;
        }

        actual = LOG_GROUP_ACTUAL_SIZE(hdr);
        if (actual < sizeof(log_group_t) || actual > OG_MAX_LOG_GROUP_SIZE) {
            /* A short zero pad may make the header read straddle the next
             * batch. skip_to_next_block validates that padding separately. */
            if (cur->published_limit) {
                return para_log_rcy_publication_corrupt(cur);
            }
            /* Mid-file garbage must not skip the rest of this file. */
            if (para_log_rcy_skip_to_next_block(cur, "skip invalid size", actual, 0, 0, OG_TRUE) != OG_SUCCESS) {
                return OG_ERROR;
            }
            continue;
        }

        disk_size = actual + PARA_LOG_GROUP_CKS_SIZE;
        if (cur->offset + (int64)disk_size > cur->file_limit) {
            if (cur->published_limit) {
                return para_log_rcy_publication_corrupt(cur);
            }
            if (para_log_rcy_try_extend_stale_wpos(cur)) {
                continue;
            }
            if (para_log_rcy_source_current(cur)) {
                cur->source_tail.suffix = OG_TRUE;
                if (cur->file_limit == cur->read_file->ctrl->size) {
                    OG_RETURN_IFERR(para_log_rcy_skip_to_next_block(cur, "scan incomplete source group",
                                                                  actual, 0, 0, OG_TRUE));
                    continue;
                }
            }
            OG_LOG_RUN_INF("[PARA RCY] torn group missing cks group=%u file=%u off=%lld actual=%u limit=%lld",
                           cur->group_id, cur->file_idx, cur->offset, actual, cur->file_limit);
            para_log_rcy_cursor_next_file(cur);
            continue;
        }

        if (para_log_rcy_cursor_ensure(cur, disk_size) != OG_SUCCESS) {
            return OG_ERROR;
        }

        remain = para_log_rcy_cursor_cached(cur);
        if (remain < disk_size) {
            if (cur->published_limit) {
                return OG_ERROR;
            }
            if (para_log_rcy_try_extend_stale_wpos(cur)) {
                continue;
            }
            if (para_log_rcy_source_current(cur)) {
                cur->source_tail.suffix = OG_TRUE;
            }
            para_log_rcy_cursor_next_file(cur);
            continue;
        }

        if (cur->published_limit) {
            knl_securec_check(memcpy_sp(&published_header, sizeof(published_header),
                para_log_rcy_cursor_ptr(cur), sizeof(published_header)));
            hdr = &published_header;
        } else {
            hdr = (log_group_t *)para_log_rcy_cursor_ptr(cur);
        }
        ret = memcpy_sp(&expect_cks, sizeof(expect_cks), para_log_rcy_cursor_ptr(cur) + actual, sizeof(expect_cks));
        knl_securec_check(ret);
        got_cks = cm_get_checksum(para_log_rcy_cursor_ptr(cur), actual);

        if (got_cks != expect_cks) {
            if (para_log_rcy_source_current(cur)) {
                cur->source_tail.suffix = OG_TRUE;
                OG_RETURN_IFERR(para_log_rcy_skip_to_next_block(cur, "scan source checksum tail",
                                                              actual, expect_cks, got_cks, OG_TRUE));
                continue;
            }
            if (cur->published_limit) {
                return para_log_rcy_publication_corrupt(cur);
            }
            if ((cur->file_limit - cur->offset) <= (int64)cur->blk_size * 2) {
                OG_LOG_RUN_INF("[PARA RCY] torn checksum mismatch group=%u file=%u off=%lld actual=%u "
                               "expect=%u got=%u limit=%lld",
                               cur->group_id, cur->file_idx, cur->offset, actual, expect_cks, got_cks,
                               cur->file_limit);
                para_log_rcy_cursor_next_file(cur);
            } else if (para_log_rcy_skip_to_next_block(cur, "checksum mismatch skip block", actual, expect_cks,
                                                      got_cks, OG_TRUE) != OG_SUCCESS) {
                return OG_ERROR;
            }

            continue;
        }

        if (para_log_rcy_group_wrong_asn(hdr, cur->file_asn)) {
            if (para_log_rcy_source_current(cur)) {
                const log_file_head_t *head = &cur->read_file->head;
                if (cur->offset % cur->blk_size != 0 || hdr->rst_id > head->rst_id ||
                    (hdr->rst_id == head->rst_id && hdr->asn > head->asn)) {
                    cur->source_tail.valid = OG_FALSE;
                }
                para_log_rcy_source_end(cur, cur->offset);
            }
            if (cur->published_limit) {
                return para_log_rcy_publication_corrupt(cur);
            }
            if (cur->source_tail.enabled && !cur->arch_phase && cur->file_idx == cur->source_tail.slot &&
                cur->offset < (int64)cur->read_file->head.write_pos) {
                /* A stale body before the recorded end may conceal a hole.
                 * Continue the same scan to reject later current-generation data. */
                cur->offset += disk_size;
                continue;
            }
            OG_LOG_RUN_INF("[PARA RCY] leftover asn eof group=%u file=%u off=%lld curr_lsn=%llu "
                           "hdr_asn=%u file_asn=%u rst_id=%u",
                           cur->group_id, cur->file_idx, cur->offset, hdr->lsn, hdr->asn, cur->file_asn,
                           hdr->rst_id);
            para_log_rcy_cursor_next_file(cur);
            continue;
        }

        if (cur->published_limit && (hdr->asn != cur->file_asn ||
            hdr->rst_id != cur->read_file->head.rst_id || hdr->lsn == 0 || hdr->lsn == OG_INVALID_ID64)) {
            return para_log_rcy_publication_corrupt(cur);
        }

        /*
         * LSN along one redo file is not monotonic: a group a few LSNs below rcy can
         * sit after a group above rcy. Ending the file there drops the rest of this
         * ASN (107: redo006 stopped at 1.0GB / lsn=33329641, write_pos still 2.1GB,
         * then lsn=33342940 replayed with page pcn 26 behind). Skip the group only.
         * Real leftover stops are ASN mismatch, foreign gen at extend, and zero tail.
         */
        if (para_log_rcy_source_current(cur)) {
            para_log_rcy_source_note_group(cur, hdr, disk_size);
        } else if (cur->source_tail.enabled && cur->source_tail.complete && !cur->arch_phase &&
            cur->file_idx == cur->source_tail.slot && hdr->rst_id == cur->read_file->head.rst_id &&
            hdr->asn == cur->file_asn) {
            /* A valid same-generation group after a zero boundary proves a
             * hole, not an appendable continuous source prefix. */
            cur->source_tail.valid = OG_FALSE;
        }
        if (cur->source_tail.enabled && !cur->source_tail.valid) {
            OG_LOG_RUN_ERR("[PARA RCY] invalid source prefix group=%u file=%u off=%lld lsn=%llu",
                           cur->group_id, cur->file_idx, cur->offset, hdr->lsn);
            OG_THROW_ERROR(ERR_INVALID_BATCH, "parallel replication source prefix");
            return OG_ERROR;
        }
        if (cur->published_limit && !cur->arch_phase && hdr->lsn > cur->replay_limit &&
            cur->offset < cur->first_future_offset) {
            cur->first_future_offset = cur->offset;
        }
        if (para_log_rcy_group_before_ckpt(hdr, cur->rcy_lsn) ||
            para_log_rcy_group_foreign_gen(hdr, cur->file_first_lsn)) {
            /* Foreign generation is leftover and must not move the keep point.
             * A same-ASN group with lsn <= rcy still occupies the file that already
             * holds a post-checkpoint group. It must not select another slot. */
            if (!para_log_rcy_group_foreign_gen(hdr, cur->file_first_lsn)) {
                para_log_rcy_note_ckpt_payload(cur, disk_size);
            }
            OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                 "[PARA RCY] skip ckpt/stale group=%u file=%u off=%lld curr_lsn=%llu rcy=%llu "
                                 "first_lsn=%llu",
                                 cur->group_id, cur->file_idx, cur->offset, hdr->lsn, cur->rcy_lsn,
                                 cur->file_first_lsn);
            cur->offset += (int64)disk_size;
            cur->garbage_skip = OG_FALSE;
            continue;
        }

        if (hdr->lsn > cur->replay_limit) {
            /* Keep scanning: a later physical group can have a smaller LSN. */
            cur->offset += (int64)disk_size;
            cur->garbage_skip = OG_FALSE;
            continue;
        }
        para_log_rcy_note_tail(cur, hdr, disk_size);

        if (cur->garbage_skip && cur->last_group_lsn != 0 && hdr->lsn < cur->last_group_lsn) {
            OG_LOG_RUN_INF("[PARA RCY] keep out-of-order group=%u file=%u off=%lld curr_lsn=%llu last=%llu",
                           cur->group_id, cur->file_idx, cur->offset, hdr->lsn, cur->last_group_lsn);
        }

        cur->last_group_lsn = hdr->lsn;
        cur->has_group = OG_TRUE;
        cur->garbage_skip = OG_FALSE;
        return OG_SUCCESS;
    }

    return OG_SUCCESS;
}

/*
 * Only the group pointer is dropped, not the window read that backs it: the caller repositions
 * the cursor right after and para_log_rcy_cursor_ensure() revalidates the cache against the new
 * file slot and offset by itself.
 */
static void para_log_rcy_cursor_drop_group(para_log_rcy_cursor_t *cur)
{
    cur->has_group = OG_FALSE;
}

static log_group_t *para_log_rcy_cursor_group(para_log_rcy_cursor_t *cur)
{
    if (!cur->has_group || cur->cache_file_idx != (int32)cur->file_idx || cur->cache_off < 0 ||
        cur->offset < cur->cache_off) {
        return NULL;
    }

    return (log_group_t *)para_log_rcy_cursor_ptr(cur);
}

static void para_log_rcy_cursor_advance(para_log_rcy_cursor_t *cur)
{
    log_group_t *group = para_log_rcy_cursor_group(cur);

    if (group == NULL) {
        return;
    }

    cur->offset += (int64)PARA_LOG_GROUP_DISK_SIZE(group);
    cur->has_group = OG_FALSE;
}

#define PARA_LOG_RCY_IDX_INIT_CAP ((uint32)1024)

static int para_log_rcy_idx_cmp(const void *a, const void *b)
{
    const para_log_rcy_idx_ent_t *x = (const para_log_rcy_idx_ent_t *)a;
    const para_log_rcy_idx_ent_t *y = (const para_log_rcy_idx_ent_t *)b;

    if (x->lsn < y->lsn) {
        return -1;
    }
    if (x->lsn > y->lsn) {
        return 1;
    }
    if (x->file_idx != y->file_idx) {
        return (x->file_idx < y->file_idx) ? -1 : 1;
    }
    if (x->offset < y->offset) {
        return -1;
    }
    if (x->offset > y->offset) {
        return 1;
    }
    return 0;
}

/*
 * memcpy_sp rejects a destination of SECUREC_MEM_MAX_LEN (2GB) or larger. A lane index doubles
 * through 1.5GB to 3GB, so the live entries are copied in pieces no bigger than that limit.
 * destMax of each call is the piece size, not the whole new block.
 */
static status_t para_log_rcy_idx_copy(void *dest, const void *src, size_t bytes)
{
    uint8 *out = (uint8 *)dest;
    const uint8 *in = (const uint8 *)src;
    size_t remain = bytes;
    size_t piece;

    while (remain > 0) {
        piece = (remain > (size_t)SECUREC_MEM_MAX_LEN) ? (size_t)SECUREC_MEM_MAX_LEN : remain;
        if (memcpy_sp(out, piece, in, piece) != EOK) {
            return OG_ERROR;
        }
        out += piece;
        in += piece;
        remain -= piece;
    }
    return OG_SUCCESS;
}

static para_log_rcy_group_visit_t g_para_log_rcy_group_visit = NULL;
static uint32 g_para_log_rcy_visit_gen = 0;

void para_log_rcy_set_group_visit(para_log_rcy_group_visit_t visit)
{
    g_para_log_rcy_group_visit = visit;
    g_para_log_rcy_visit_gen++;
}

uint32 para_log_rcy_group_visit_gen(void)
{
    return g_para_log_rcy_visit_gen;
}

bool32 para_log_rcy_stream_visit_matches(const para_log_rcy_stream_t *stream, uint32 gen)
{
    if (stream == NULL || stream->group_visit == NULL) {
        return OG_FALSE;
    }
    return (bool32)(stream->visit_gen == gen);
}

static status_t para_log_rcy_idx_push(para_log_rcy_stream_t *stream, para_log_rcy_cursor_t *cur, log_group_t *group)
{
    para_log_rcy_idx_ent_t *next;
    uint32 cap;
    size_t new_bytes;
    size_t old_bytes;

    /* idx and cap must be paired: when pointer is NULL, cap is treated as 0. */
    if (cur->idx == NULL) {
        cur->idx_cap = 0;
        cur->idx_count = 0;
    }

    if (cur->idx_count >= cur->idx_cap) {
        if (cur->idx_cap == 0) {
            cap = PARA_LOG_RCY_IDX_INIT_CAP;
        } else if (cur->idx_cap > (OG_MAX_UINT32 / 2)) {
            OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)cur->idx_cap, "para rcy idx overflow");
            return OG_ERROR;
        } else {
            cap = cur->idx_cap * 2;
        }

        new_bytes = (size_t)cap * sizeof(para_log_rcy_idx_ent_t);
        next = (para_log_rcy_idx_ent_t *)malloc(new_bytes);
        if (next == NULL) {
            OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)new_bytes, "para rcy idx");
            return OG_ERROR;
        }
        if (cur->idx != NULL && cur->idx_count > 0) {
            old_bytes = (size_t)cur->idx_count * sizeof(para_log_rcy_idx_ent_t);
            if (old_bytes > new_bytes || para_log_rcy_idx_copy(next, cur->idx, old_bytes) != OG_SUCCESS) {
                free(next);
                OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)new_bytes, "para rcy idx");
                return OG_ERROR;
            }
        }
        if (cur->idx != NULL) {
            free(cur->idx);
        }
        cur->idx = next;
        cur->idx_cap = cap;
    }

    cur->idx[cur->idx_count].lsn = group->lsn;
    cur->idx[cur->idx_count].offset = cur->offset;
    cur->idx[cur->idx_count].file_idx = cur->file_idx;
    cur->idx[cur->idx_count].disk_size = PARA_LOG_GROUP_DISK_SIZE(group);
    cur->idx[cur->idx_count].page = 0;
    cur->idx[cur->idx_count].file = 0;
    cur->idx[cur->idx_count].replay_class = PARA_LOG_RCY_REPLAY_LOAD;
    cur->idx[cur->idx_count].reserved = 0;
    if (stream->group_visit != NULL &&
        stream->group_visit(stream->session, stream->node_id, cur->group_id, group, &cur->idx[cur->idx_count]) !=
            OG_SUCCESS) {
        return OG_ERROR;
    }
    cur->idx_count++;
    return OG_SUCCESS;
}

static status_t para_log_rcy_cursor_build_idx(para_log_rcy_stream_t *stream, uint32 lane)
{
    para_log_rcy_cursor_t *cur = &stream->cursors[lane];
    log_group_t *group;

    cur->idx_count = 0;
    cur->idx_pos = 0;
    cur->tail_ready = OG_FALSE;
    cur->tail_file = OG_INVALID_ID32;
    cur->tail_end = 0;
    cur->tail_max_lsn = 0;
    if (cur->idx == NULL) {
        cur->idx_cap = 0;
    }
    while (!cur->eof) {
        if (para_log_rcy_cursor_load_group(cur) != OG_SUCCESS) {
            return OG_ERROR;
        }
        if (!cur->has_group) {
            break;
        }
        group = para_log_rcy_cursor_group(cur);
        if (para_log_rcy_idx_push(stream, cur, group) != OG_SUCCESS) {
            return OG_ERROR;
        }
        para_log_rcy_cursor_advance(cur);
    }

    if (cur->idx_count > 1) {
        qsort(cur->idx, cur->idx_count, sizeof(para_log_rcy_idx_ent_t), para_log_rcy_idx_cmp);
    }

    cur->has_group = OG_FALSE;
    cur->idx_pos = 0;
    cur->eof = (bool32)(cur->idx_count == 0);
    cur->tail_ready = OG_TRUE;
    OG_LOG_RUN_INF("[PARA RCY] idx built group=%u groups=%u rcy_lsn=%llu tail_slot=%u tail_end=%lld",
                   cur->group_id, cur->idx_count, cur->rcy_lsn, cur->tail_file, cur->tail_end);
    return OG_SUCCESS;
}

/* Index file_idx is the scan slot. read_handle stays on the last file the scan opened. */
static bool32 para_log_rcy_cursor_indexed_io(const para_log_rcy_cursor_t *cur, uint32 file_idx, log_file_t **file_out,
                                             int32 *handle_out)
{
    log_file_t *file = NULL;
    int32 handle = OG_INVALID_HANDLE;

    if (file_idx >= CPU_SEG_MAX_NUM) {
        uint32 arch_pos = file_idx - CPU_SEG_MAX_NUM;

        if (cur->arch_slots == NULL || arch_pos >= cur->arch_count) {
            return OG_FALSE;
        }
        file = &cur->arch_slots[arch_pos].file;
        handle = cur->arch_slots[arch_pos].handle;
    } else if (file_idx < cur->compact_count) {
        file = cur->files[file_idx];
        handle = cur->handles[file_idx];
    } else {
        return OG_FALSE;
    }

    if (file == NULL || file->ctrl == NULL || handle == OG_INVALID_HANDLE) {
        return OG_FALSE;
    }

    *file_out = file;
    *handle_out = handle;
    return OG_TRUE;
}

static status_t para_log_rcy_cursor_load_indexed(para_log_rcy_cursor_t *cur)
{
    para_log_rcy_idx_ent_t *ent;
    log_file_t *file = NULL;
    int32 handle = OG_INVALID_HANDLE;
    int64 wpos;
    int64 need;

    para_log_rcy_cursor_drop_group(cur);
    if (cur->idx_pos >= cur->idx_count) {
        cur->eof = OG_TRUE;
        return OG_SUCCESS;
    }

    ent = &cur->idx[cur->idx_pos];
    if (!para_log_rcy_cursor_indexed_io(cur, ent->file_idx, &file, &handle)) {
        cur->eof = OG_TRUE;
        OG_LOG_RUN_ERR("[PARA RCY] indexed file missing group=%u file=%u off=%lld", cur->group_id, ent->file_idx,
                       ent->offset);
        return OG_ERROR;
    }

    if (cur->read_file != file || cur->read_handle != handle || cur->file_idx != ent->file_idx) {
        cur->cache_valid = 0;
        cur->cache_off = -1;
        cur->cache_file_idx = -1;
    }
    cur->read_file = file;
    cur->read_handle = handle;
    cur->file_idx = ent->file_idx;
    cur->blk_size = file->ctrl->block_size;
    if (cur->blk_size == 0) {
        cur->blk_size = OG_DFLT_LOG_BLOCK_SIZE;
    }
    cur->offset = ent->offset;
    cur->eof = OG_FALSE;
    cur->garbage_skip = OG_FALSE;
    wpos = (int64)file->head.write_pos;
    cur->file_first_lsn = file->head.first_lsn;
    cur->file_asn = file->head.asn;
    cur->durable_wpos = wpos;
    cur->file_limit = para_log_rcy_file_scan_limit(cur, file);
    if (cur->offset + (int64)ent->disk_size > cur->file_limit) {
        if (cur->published_limit) {
            return OG_ERROR;
        }
        cur->file_limit = cur->offset + (int64)ent->disk_size;
    }

    need = (int64)ent->disk_size;
    if (para_log_rcy_cursor_ensure(cur, ent->disk_size) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (cur->cache_file_idx != (int32)cur->file_idx || cur->cache_off < 0 || cur->offset < cur->cache_off ||
        cur->offset + need > cur->cache_off + (int64)cur->cache_valid) {
        OG_LOG_RUN_ERR("[PARA RCY] indexed load miss group=%u file=%u off=%lld size=%u cache_file=%d cache_off=%lld "
                       "valid=%u eof=%u",
                       cur->group_id, ent->file_idx, cur->offset, ent->disk_size, cur->cache_file_idx, cur->cache_off,
                       cur->cache_valid, cur->eof);
        return OG_ERROR;
    }

    cur->has_group = OG_TRUE;
    return OG_SUCCESS;
}

static void para_log_rcy_cursor_close(para_log_rcy_cursor_t *cur)
{
    para_arch_detach_recovery(cur);
    if (cur->idx != NULL) {
        free(cur->idx);
        cur->idx = NULL;
    }
    cur->idx_count = 0;
    cur->idx_cap = 0;
    cur->idx_pos = 0;
    free(cur->bounded_files);
    cur->bounded_files = NULL;
    cm_aligned_free(&cur->cache);
}

static status_t para_log_rcy_cursor_open(knl_session_t *session, uint8 node_id, uint32 group_id, const int32 *handles,
    uint64 rcy_lsn, const redo_mb_snapshot_t *publication, para_log_rcy_cursor_t *cur)
{
    logfile_set_t *set = LOGFILE_SET(session, node_id);
    dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, node_id);
    uint32 first;
    uint32 last;
    uint32 i;

    MEMS_RETURN_IFERR(memset_sp(cur, sizeof(para_log_rcy_cursor_t), 0, sizeof(para_log_rcy_cursor_t)));
    cur->group_id = group_id;
    if (publication != NULL) {
        cur->publication_session = session;
        cur->publication_source = node_id;
        cur->publication_owner = publication->owner_epoch;
        cur->publication_build = session->kernel->db.ctrl.core.redo_build_id;
    }
    cur->published_limit = para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db);
    cur->replay_limit = OG_INVALID_ID64;
    cur->rcy_lsn = rcy_lsn;
    cur->tail_file = OG_INVALID_ID32;
    cur->curr_valid_slot = OG_INVALID_ID32;
    cur->cache_off = -1;
    cur->cache_file_idx = -1;
    cur->idx = NULL;
    cur->idx_count = 0;
    cur->idx_cap = 0;
    cur->idx_pos = 0;
    for (i = 0; i < CPU_SEG_MAX_NUM; i++) {
        cur->handles[i] = OG_INVALID_HANDLE;
    }

    /*
     * Compact order must match log_file_init: every file of this group_id occupies a slot, including dropped
     * ones. para_log_first/last are indices into that array, not into the live-file subset.
     * Do not silently drop files beyond CPU_SEG_MAX_NUM: that would skip redo and create a false LSN hole.
     */
    for (i = 0; i < set->logfile_hwm; i++) {
        log_file_t *file = &set->items[i];

        if (file->ctrl == NULL) {
            continue;
        }

        if (file->ctrl->group_id != group_id) {
            continue;
        }

        if (cur->compact_count >= CPU_SEG_MAX_NUM) {
            OG_LOG_RUN_ERR("[PARA RCY] too many log files for group %u, max %u, refuse to skip remaining files",
                           group_id, CPU_SEG_MAX_NUM);
            return OG_ERROR;
        }

        cur->files[cur->compact_count] = file;
        cur->handles[cur->compact_count] = para_log_rcy_file_handle(file, handles);
        cur->compact_count++;
    }

    if (publication != NULL && cur->compact_count != 0) {
        cur->bounded_files = calloc(cur->compact_count, sizeof(log_file_t));
        if (cur->bounded_files == NULL) {
            return OG_ERROR;
        }
        redo_source_lock_files(session, node_id);
        for (i = 0; i < cur->compact_count; i++) {
            log_file_t *original = cur->files[i];
            log_file_t *copy = &cur->bounded_files[i];
            copy->ctrl = original->ctrl;
            copy->handle = original->handle;
            copy->head = original->head;
            const redo_mb_file_t *range = &publication->files[original->ctrl->file_id];
            copy->head.asn = (range->flags & REDO_MB_FILE_READY) ? range->asn : OG_INVALID_ASN;
            copy->head.rst_id = range->rst_id;
            copy->head.write_pos = (uint64)range->committed_end * copy->ctrl->block_size;
            /* A deferred header cannot certify the newly published suffix. */
            if (copy->head.last_lsn <= rcy_lsn && copy->head.asn == original->head.asn &&
                copy->head.rst_id == original->head.rst_id && copy->head.write_pos == original->head.write_pos) {
                /* Fully checkpointed generations can be reused concurrently by
                 * the receiver; this round has no group to read from them. */
                if (cur->published_limit && copy->head.last_lsn != 0 && copy->head.first_lsn != 0 &&
                    copy->head.write_pos <= copy->ctrl->size &&
                    copy->head.write_pos > copy->ctrl->block_size) {
                    para_log_rcy_prefix(cur, copy, (int64)copy->head.write_pos, rcy_lsn);
                }
                copy->head.asn = OG_INVALID_ASN;
            }
            cur->files[i] = copy;
        }
        redo_source_unlock_files(session, node_id);
    }
    if (para_arch_attach_recovery(session, node_id, cur) != OG_SUCCESS) {
        para_arch_detach_recovery(cur);
        return OG_ERROR;
    }

    if (cur->compact_count == 0 && cur->arch_count == 0) {
        cur->eof = OG_TRUE;
        return OG_SUCCESS;
    }

    if (cm_aligned_malloc((int64)PARA_LOG_RCY_CACHE_SIZE, "para rcy cache", &cur->cache) != OG_SUCCESS) {
        para_arch_detach_recovery(cur);
        return OG_ERROR;
    }

    cur->curr_valid_slot = para_log_rcy_newest_current_slot(cur);

    if (para_log_dual_cluster_enabled(session) && DB_IS_PRIMARY(&session->kernel->db) && !cur->published_limit) {
        cur->source_tail.enabled = OG_TRUE;
        cur->source_tail.slot = para_log_rcy_current_idx(cur);
        if (cur->source_tail.slot != OG_INVALID_ID32) {
            log_file_t *file = cur->files[cur->source_tail.slot];
            uint32 block = file->ctrl->block_size;
            uint64 size = (uint64)file->ctrl->size;
            uint64 wpos = file->head.write_pos;
            uint64 rcy_off = file->head.rcy_off;
            cur->source_tail.valid = block != 0 && file->ctrl->size > 0 &&
                wpos >= sizeof(log_file_head_t) && wpos <= size && wpos % block == 0 && size % block == 0 &&
                rcy_off <= wpos && rcy_off % block == 0 && file->head.asn != 0;
            cur->source_tail.max_lsn = file->head.last_lsn;
        }
    }

    if (cur->compact_count == 0) {
        cur->arch_phase = OG_TRUE;
        cur->arch_pos = 0;
        para_log_rcy_cursor_set_arch(cur);
        return OG_SUCCESS;
    }

    first = ctrl->para_log_first[group_id];
    last = ctrl->para_log_last[group_id];
    if (first >= cur->compact_count) {
        first = 0;
    }

    /*
     * Walk the whole compact ring from first. A stale para_log_last must not hide files that
     * still have a valid ASN. Unusable slots are skipped later.
     */
    {
        uint32 idx = first;
        uint32 scan_last = first;
        uint32 ctrl_last = last;
        bool32 have_usable = OG_FALSE;

        do {
            if (para_log_rcy_file_usable(cur, idx)) {
                scan_last = idx;
                have_usable = OG_TRUE;
            }

            CM_CYCLED_MOVE_NEXT(cur->compact_count, idx);
        } while (idx != first);

        if (!have_usable) {
            cur->first_idx = first;
            cur->last_idx = first;
            if (cur->arch_count == 0) {
                cur->eof = OG_TRUE;
                return OG_SUCCESS;
            }
        } else {
            last = scan_last;
            OG_LOG_RUN_INF("[PARA RCY] group=%u first=%u last=%u ctrl_last=%u compact=%u",
                           group_id, first, last, ctrl_last, cur->compact_count);
        }
    }

    cur->first_idx = first;
    cur->last_idx = last;
    if (cur->arch_count > 0) {
        cur->arch_phase = OG_TRUE;
        cur->arch_pos = 0;
        para_log_rcy_cursor_set_arch(cur);
        return OG_SUCCESS;
    }
    if (!para_log_rcy_file_usable(cur, first)) {
        cur->file_idx = first;
        para_log_rcy_cursor_next_file(cur);
        if (cur->eof) {
            return OG_SUCCESS;
        }
    } else {
        para_log_rcy_cursor_set_file(cur, first);
    }

    return OG_SUCCESS;
}

/* Busy lanes are independent files. Four matches the lanes that actually hold redo. */
#define PARA_LOG_RCY_IDX_WORKERS 4

typedef struct st_para_log_rcy_idx_job {
    para_log_rcy_stream_t *stream;
    atomic32_t next_lane;
    atomic32_t failed;
    atomic32_t stop;
    atomic32_t reporter;
    uint32 failed_lane;
    int32 err_code;
    source_location_t err_loc;
    char err_msg[OG_MESSAGE_BUFFER_SIZE];
} para_log_rcy_idx_job_t;

static uint32 para_log_rcy_idx_busy_count(const para_log_rcy_stream_t *stream)
{
    uint32 i;
    uint32 busy = 0;

    for (i = 0; i < stream->writer_count; i++) {
        if (!stream->cursors[i].eof) {
            busy++;
        }
    }
    return busy;
}

static status_t para_log_rcy_idx_build_serial(para_log_rcy_stream_t *stream)
{
    uint32 i;

    for (i = 0; i < stream->writer_count; i++) {
        if (para_log_rcy_cursor_build_idx(stream, i) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

static void para_log_rcy_idx_note_fail(para_log_rcy_idx_job_t *job, uint32 lane)
{
    int32 code = 0;
    const char *message = NULL;
    source_location_t loc;
    errno_t ret;

    /*
     * Only the first failing lane copies its thread-local error. The store of
     * failed is what makes the other workers stop claiming new lanes.
     */
    if (cm_atomic32_cas(&job->reporter, 0, 1)) {
        cm_get_error(&code, &message, &loc);
        job->failed_lane = lane;
        job->err_code = code;
        job->err_loc = loc;
        job->err_msg[0] = '\0';
        if (message != NULL) {
            ret = memcpy_sp(job->err_msg, OG_MESSAGE_BUFFER_SIZE, message, OG_MESSAGE_BUFFER_SIZE);
            if (ret != EOK) {
                job->err_code = 0;
                job->err_msg[0] = '\0';
            }
        }
    }
    (void)cm_atomic32_set(&job->failed, 1);
}

static void para_log_rcy_idx_build_proc(thread_t *thread)
{
    para_log_rcy_idx_job_t *job = (para_log_rcy_idx_job_t *)thread->argument;
    para_log_rcy_stream_t *stream = job->stream;
    uint32 lane;

    /*
     * Do not stop on thread->closed. cm_close_thread sets it before join, and the
     * lanes not yet claimed would then be left without an index.
     */
    for (;;) {
        if (cm_atomic32_get(&job->stop) != 0 || cm_atomic32_get(&job->failed) != 0) {
            break;
        }
        lane = (uint32)cm_atomic32_fetch_inc(&job->next_lane);
        if (lane >= stream->writer_count) {
            break;
        }
        if (para_log_rcy_cursor_build_idx(stream, lane) != OG_SUCCESS) {
            para_log_rcy_idx_note_fail(job, lane);
            break;
        }
    }
}

static status_t para_log_rcy_idx_build_parallel(para_log_rcy_stream_t *stream, uint32 workers)
{
    para_log_rcy_idx_job_t job;
    thread_t threads[PARA_LOG_RCY_IDX_WORKERS];
    uint32 i;
    uint32 started = 0;
    uint32 lane;
    status_t ret = OG_SUCCESS;
    errno_t mem_ret;

    mem_ret = memset_sp(&job, sizeof(job), 0, sizeof(job));
    knl_securec_check(mem_ret);
    mem_ret = memset_sp(threads, sizeof(threads), 0, sizeof(threads));
    knl_securec_check(mem_ret);
    job.stream = stream;

    for (i = 0; i < workers; i++) {
        ret = cm_create_thread(para_log_rcy_idx_build_proc, 0, &job, &threads[i]);
        if (ret != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[PARA RCY] failed to create idx build worker, started=%u", started);
            break;
        }
        started++;
    }

    if (ret != OG_SUCCESS) {
        (void)cm_atomic32_set(&job.stop, 1);
    }
    for (i = 0; i < started; i++) {
        cm_close_thread(&threads[i]);
    }
    if (ret != OG_SUCCESS) {
        return ret;
    }
    if (cm_atomic32_get(&job.failed) != 0) {
        lane = job.failed_lane;
        if (lane < stream->writer_count) {
            OG_LOG_RUN_ERR("[PARA RCY] idx build failed group=%u", stream->cursors[lane].group_id);
        } else {
            OG_LOG_RUN_ERR("[PARA RCY] idx build failed");
        }
        if (job.err_code != 0) {
            (void)cm_revert_error(job.err_code, job.err_msg, &job.err_loc);
        } else {
            OG_THROW_ERROR(ERR_READ_DEVICE_INCOMPLETE, 0, 0);
        }
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t para_log_rcy_stream_prime(para_log_rcy_stream_t *stream)
{
    uint32 busy;
    uint32 workers;

    stream->expected = stream->rcy_lsn + 1;
    stream->recovered_end = stream->rcy_lsn;
    stream->peeked_writer = -1;
    stream->done = OG_FALSE;
    busy = para_log_rcy_idx_busy_count(stream);
    if (busy <= 1) {
        return para_log_rcy_idx_build_serial(stream);
    }

    workers = (busy < PARA_LOG_RCY_IDX_WORKERS) ? busy : PARA_LOG_RCY_IDX_WORKERS;
    OG_LOG_RUN_INF("[PARA RCY] idx build parallel workers=%u busy=%u", workers, busy);
    return para_log_rcy_idx_build_parallel(stream, workers);
}

latch_t *para_log_replay_file_latch(uint32 source, uint32 file_id)
{
    static latch_t files[OG_MAX_INSTANCES][OG_MAX_LOG_FILES];
    return &files[source][file_id];
}

/* The snapshot has private heads and already excludes checkpointed slots.
 * Pin its online generations before dropping source S. SWITCH takes source X
 * then target X. Never reacquire source S with a file latch still held. */
static status_t para_log_rcy_prime_standby(para_log_rcy_stream_t *stream)
{
    knl_session_t *session = stream->session;
    latch_t *reader = &session->kernel->redo_source_ctx.read_latch[stream->node_id];
    latch_t *held[OG_MAX_LOG_FILES];
    uint32 count = 0;
    for (uint32 i = 0; i < stream->writer_count; i++) {
        para_log_rcy_cursor_t *cur = &stream->cursors[i];
        for (uint32 j = 0; j < cur->compact_count; j++) {
            if (!para_log_rcy_file_usable(cur, j)) {
                continue;
            }
            uint32 id = cur->files[j]->ctrl->file_id;
            if (id >= OG_MAX_LOG_FILES || count >= OG_MAX_LOG_FILES) {
                return OG_ERROR;
            }
            held[count++] = para_log_replay_file_latch(stream->node_id, id);
        }
    }
    for (uint32 i = 0; i < count; i++) {
        cm_latch_s(held[i], session->id, OG_FALSE, NULL);
    }
    cm_unlatch(reader, NULL);
    status_t status = para_log_rcy_stream_prime(stream);
    for (uint32 i = 0; i < count; i++) {
        cm_unlatch(held[i], NULL);
    }
    cm_latch_s(reader, session->id, OG_FALSE, NULL);
    return status;
}

status_t para_log_rcy_stream_create_bounded(knl_session_t *session, uint8 node_id, uint64 rcy_lsn,
    const int32 *handles, uint64 limit, const redo_mb_snapshot_t *publication, para_log_rcy_stream_t **stream_out)
{
    para_log_rcy_stream_t *stream;
    uint32 i;
    uint32 writers = SYS_NUMA_GROUP_COUNT;
    errno_t ret;

    *stream_out = NULL;
    if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db) &&
        (publication == NULL || !(publication->flags & REDO_MB_PARALLEL) ||
        !(publication->flags & REDO_MB_CERTIFICATE) || publication->identity.node_id != node_id ||
        limit == 0 || limit == OG_INVALID_ID64 ||
        (!(publication->flags & REDO_MB_FINAL) && publication->frontier_lsn < limit))) {
        OG_LOG_RUN_ERR("[PARA REPL] refuse standby replay without a bounded source publication node=%u", node_id);
        return OG_ERROR;
    }
    stream = (para_log_rcy_stream_t *)malloc(sizeof(para_log_rcy_stream_t));
    if (stream == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)sizeof(para_log_rcy_stream_t), "para rcy stream");
        return OG_ERROR;
    }

    ret = memset_sp(stream, sizeof(para_log_rcy_stream_t), 0, sizeof(para_log_rcy_stream_t));
    knl_securec_check(ret);
    stream->session = session;
    stream->node_id = node_id;
    stream->rcy_lsn = rcy_lsn;
    stream->writer_count = writers;
    stream->peeked_writer = -1;
    stream->group_visit = g_para_log_rcy_group_visit;
    stream->visit_gen = g_para_log_rcy_visit_gen;

    for (i = 0; i < writers; i++) {
        if (para_log_rcy_cursor_open(session, node_id, i, handles, rcy_lsn, publication, &stream->cursors[i]) != OG_SUCCESS) {
            para_log_rcy_stream_close(stream);
            return OG_ERROR;
        }
        stream->cursors[i].replay_limit = limit;
    }

    bool32 standby = publication != NULL && para_log_dual_cluster_enabled(session) &&
        DB_IS_PHYSICAL_STANDBY(&session->kernel->db);
    if ((standby ? para_log_rcy_prime_standby(stream) : para_log_rcy_stream_prime(stream)) != OG_SUCCESS) {
        para_log_rcy_stream_close(stream);
        return OG_ERROR;
    }

    stream->idx_ready = OG_TRUE;
    *stream_out = stream;
    OG_LOG_RUN_INF("[PARA RCY] stream open node=%u rcy_lsn=%llu writers=%u merge=curr_lsn write-zone",
                   node_id, rcy_lsn, writers);
    return OG_SUCCESS;
}

status_t para_log_rcy_stream_create(knl_session_t *session, uint8 node_id, uint64 rcy_lsn, const int32 *handles,
    para_log_rcy_stream_t **stream_out)
{
    return para_log_rcy_stream_create_bounded(session, node_id, rcy_lsn, handles, OG_INVALID_ID64, NULL, stream_out);
}

void para_log_rcy_stream_close(para_log_rcy_stream_t *stream)
{
    uint32 i;

    if (stream == NULL) {
        return;
    }

    for (i = 0; i < stream->writer_count; i++) {
        para_log_rcy_cursor_close(&stream->cursors[i]);
    }

    free(stream);
}

status_t para_log_rcy_stream_reset(para_log_rcy_stream_t *stream)
{
    uint32 i;
    para_log_rcy_cursor_t *cur;

    if (stream == NULL) {
        return OG_SUCCESS;
    }

    /* idx_ready and each cursor's tail high-water stay. Only the replay cursor rewinds. */
    stream->peeked_writer = -1;
    stream->done = OG_FALSE;
    stream->recovered_end = stream->rcy_lsn;
    stream->expected = stream->rcy_lsn + 1;
    for (i = 0; i < stream->writer_count; i++) {
        cur = &stream->cursors[i];
        cur->idx_pos = 0;
        para_log_rcy_cursor_drop_group(cur);
        cur->eof = (bool32)(cur->idx_count == 0);
    }

    return OG_SUCCESS;
}

bool32 para_log_rcy_stream_reusable(const para_log_rcy_stream_t *stream, uint64 rcy_lsn)
{
    if (stream == NULL || !stream->idx_ready) {
        return OG_FALSE;
    }

    /* A different start LSN would have indexed a different set. Rebuild in that case. */
    return (bool32)(stream->rcy_lsn == rcy_lsn);
}

status_t para_log_rcy_stream_peek(para_log_rcy_stream_t *stream, log_group_t **group)
{
    uint32 i;
    int32 best = -1;
    uint64 best_lsn = OG_INVALID_ID64;
    para_log_rcy_cursor_t *cur;
    para_log_rcy_idx_ent_t *ent;

    *group = NULL;
    if (stream == NULL || stream->done) {
        return OG_SUCCESS;
    }

    if (stream->peeked_writer >= 0) {
        *group = para_log_rcy_cursor_group(&stream->cursors[stream->peeked_writer]);
        return OG_SUCCESS;
    }

    for (i = 0; i < stream->writer_count; i++) {
        cur = &stream->cursors[i];
        if (cur->idx_pos >= cur->idx_count) {
            continue;
        }
        ent = &cur->idx[cur->idx_pos];
        if (best < 0 || ent->lsn < best_lsn) {
            best = (int32)i;
            best_lsn = ent->lsn;
        }
    }

    if (best < 0) {
        stream->done = OG_TRUE;
        OG_LOG_RUN_INF("[PARA RCY] node=%u write-zone eof recovered_end=%llu", stream->node_id, stream->recovered_end);
        return OG_SUCCESS;
    }

    para_log_rcy_cursor_drop_group(&stream->cursors[best]);
    if (para_log_rcy_cursor_load_indexed(&stream->cursors[best]) != OG_SUCCESS) {
        return OG_ERROR;
    }

    stream->peeked_writer = best;
    *group = para_log_rcy_cursor_group(&stream->cursors[best]);
    if (*group == NULL) {
        OG_LOG_RUN_ERR("[PARA RCY] indexed peek empty group node=%u writer=%u idx_pos=%u", stream->node_id, best,
                       stream->cursors[best].idx_pos);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t para_log_rcy_stream_peek_idx(para_log_rcy_stream_t *stream, para_log_rcy_idx_ent_t *ent, int32 *writer)
{
    uint32 i;
    int32 best = -1;
    uint64 best_lsn = OG_INVALID_ID64;
    para_log_rcy_cursor_t *cur = NULL;
    para_log_rcy_idx_ent_t *best_ent = NULL;

    if (writer != NULL) {
        *writer = -1;
    }
    if (stream == NULL || ent == NULL || writer == NULL || stream->done) {
        return OG_SUCCESS;
    }

    if (stream->peeked_writer >= 0) {
        cur = &stream->cursors[stream->peeked_writer];
        if (cur->idx_pos >= cur->idx_count) {
            OG_LOG_RUN_ERR("[PARA RCY] peeked idx missing node=%u writer=%d", stream->node_id, stream->peeked_writer);
            return OG_ERROR;
        }
        *ent = cur->idx[cur->idx_pos];
        *writer = stream->peeked_writer;
        return OG_SUCCESS;
    }

    for (i = 0; i < stream->writer_count; i++) {
        cur = &stream->cursors[i];
        if (cur->idx_pos >= cur->idx_count) {
            continue;
        }
        if (best < 0 || cur->idx[cur->idx_pos].lsn < best_lsn) {
            best = (int32)i;
            best_lsn = cur->idx[cur->idx_pos].lsn;
            best_ent = &cur->idx[cur->idx_pos];
        }
    }
    if (best < 0 || best_ent == NULL) {
        return OG_SUCCESS;
    }
    *ent = *best_ent;
    *writer = best;
    return OG_SUCCESS;
}

void para_log_rcy_stream_skip_idx(para_log_rcy_stream_t *stream, int32 writer, uint64 lsn)
{
    para_log_rcy_cursor_t *cur = NULL;

    if (stream == NULL || writer < 0 || (uint32)writer >= stream->writer_count) {
        return;
    }
    cur = &stream->cursors[writer];
    if (lsn > stream->recovered_end) {
        stream->recovered_end = lsn;
    }
    if (cur->idx_pos < cur->idx_count) {
        cur->idx_pos++;
    }
    if (cur->has_group) {
        para_log_rcy_cursor_drop_group(cur);
    }
    if (cur->idx_pos >= cur->idx_count) {
        cur->eof = OG_TRUE;
    }
    if (stream->peeked_writer == writer) {
        stream->peeked_writer = -1;
    }
}

void para_log_rcy_stream_consume(para_log_rcy_stream_t *stream)
{
    para_log_rcy_cursor_t *cur;
    log_group_t *group;

    if (stream == NULL || stream->peeked_writer < 0) {
        return;
    }

    cur = &stream->cursors[stream->peeked_writer];
    group = para_log_rcy_cursor_group(cur);
    if (group != NULL && group->lsn > stream->recovered_end) {
        stream->recovered_end = group->lsn;
    }
    cur->idx_pos++;
    para_log_rcy_cursor_drop_group(cur);
    if (cur->idx_pos >= cur->idx_count) {
        cur->eof = OG_TRUE;
    }
    stream->peeked_writer = -1;
}

uint64 para_log_rcy_stream_recovered_end(const para_log_rcy_stream_t *stream)
{
    if (stream == NULL) {
        return 0;
    }

    return stream->recovered_end;
}

static status_t para_log_rcy_zero_range(log_file_t *file, int32 handle, int64 offset, int64 len, uint32 blk_size)
{
    aligned_buf_t zbuf;
    int64 remain = len;
    int64 pos = offset;
    int32 chunk;
    errno_t ret;

    if (len <= 0) {
        return OG_SUCCESS;
    }

    if (cm_aligned_malloc((int64)SIZE_M(1), "para rcy zero", &zbuf) != OG_SUCCESS) {
        return OG_ERROR;
    }

    ret = memset_sp(zbuf.aligned_buf, (size_t)zbuf.buf_size, 0, (size_t)zbuf.buf_size);
    knl_securec_check(ret);
    while (remain > 0) {
        chunk = (int32)MIN((int64)zbuf.buf_size, remain);
        chunk = (int32)(chunk - (chunk % (int32)blk_size));
        if (chunk < (int32)blk_size) {
            break;
        }

        if (cm_write_device(file->ctrl->type, handle, pos, zbuf.aligned_buf, chunk) != OG_SUCCESS) {
            cm_aligned_free(&zbuf);
            OG_LOG_RUN_ERR("[PARA RCY] failed to zero %s offset=%lld", file->ctrl->name, pos);
            return OG_ERROR;
        }

        pos += chunk;
        remain -= chunk;
    }

    cm_aligned_free(&zbuf);
    return OG_SUCCESS;
}

static status_t para_log_rcy_save_head(knl_session_t *session, log_file_t *file, int32 handle, uint32 node_id)
{
    aligned_buf_t hbuf;
    int32 size;

    if (file == NULL || file->ctrl == NULL || handle == OG_INVALID_HANDLE) {
        return OG_ERROR;
    }

    /* Own aligned buffer: log_flush_head reuses local lgwr head buf and races with live writers. */
    size = CM_CALC_ALIGN((uint32)sizeof(log_file_head_t), file->ctrl->block_size);
    if (cm_aligned_malloc((int64)size, "para rcy head", &hbuf) != OG_SUCCESS) {
        return OG_ERROR;
    }

    para_log_stamp_wpos_bound(session, file);
    log_calc_head_checksum(session, &file->head);
    if (cm_read_device(file->ctrl->type, handle, 0, hbuf.aligned_buf, size) != OG_SUCCESS) {
        cm_aligned_free(&hbuf);
        OG_LOG_RUN_ERR("[PARA RCY] failed to read head %s", file->ctrl->name);
        return OG_ERROR;
    }

    *(log_file_head_t *)hbuf.aligned_buf = file->head;
    if (cm_write_device(file->ctrl->type, handle, 0, hbuf.aligned_buf, size) != OG_SUCCESS) {
        cm_aligned_free(&hbuf);
        OG_LOG_RUN_ERR("[PARA RCY] failed to write head %s", file->ctrl->name);
        return OG_ERROR;
    }

    if (para_log_fredosync(file->ctrl->type, handle) != OG_SUCCESS) {
        cm_aligned_free(&hbuf);
        OG_LOG_RUN_ERR("[PARA RCY] failed to sync head %s", file->ctrl->name);
        return OG_ERROR;
    }

    cm_aligned_free(&hbuf);
    if (db_save_log_ctrl(session, (uint32)file->ctrl->file_id, node_id) != OG_SUCCESS) {
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static uint32 para_log_rcy_current_idx(para_log_rcy_cursor_t *cur)
{
    uint32 i;
    uint32 best_active = OG_INVALID_ID32;
    uint32 best_asn = 0;

    for (i = 0; i < cur->compact_count; i++) {
        log_file_t *file;

        if (!para_log_rcy_file_usable(cur, i)) {
            continue;
        }

        file = cur->files[i];
        if (file->ctrl->status == LOG_FILE_CURRENT) {
            return i;
        }

        if (file->ctrl->status == LOG_FILE_ACTIVE &&
            (best_active == OG_INVALID_ID32 || file->head.asn >= best_asn)) {
            best_asn = file->head.asn;
            best_active = i;
        }
    }

    return best_active;
}

static void para_log_rcy_init_keep_from_rcy_off(para_log_rcy_cursor_t *cur, uint32 *keep_file, int64 *keep_end)
{
    uint32 idx;
    log_file_t *file;
    uint64 hdr;
    uint64 rcy_off;

    if (cur->rcy_lsn == 0 || cur->compact_count == 0) {
        return;
    }

    idx = para_log_rcy_current_idx(cur);
    if (idx == OG_INVALID_ID32 || !para_log_rcy_file_usable(cur, idx)) {
        return;
    }

    file = cur->files[idx];
    hdr = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    rcy_off = file->head.rcy_off;
    if (rcy_off > hdr && (int64)rcy_off <= (int64)file->ctrl->size) {
        *keep_file = idx;
        *keep_end = (int64)rcy_off;
    }
}

/* No I/O here: consume only the physical result collected by the original scan. */
static status_t para_log_rcy_source_tail(knl_session_t *session, uint8 node_id, para_log_rcy_cursor_t *cur,
                                        uint32 *slot, int64 *end, uint64 *max_lsn)
{
    *slot = para_log_rcy_current_idx(cur);
    if (*slot == OG_INVALID_ID32 || *slot != cur->source_tail.slot || !cur->source_tail.enabled ||
        !cur->source_tail.seen || !cur->source_tail.valid || !cur->source_tail.complete ||
        cur->source_tail.max_lsn == OG_INVALID_ID64) {
        OG_LOG_RUN_ERR("[PARA RCY] unconfirmed source tail node=%u group=%u slot=%u "
                       "seen=%u valid=%u complete=%u end=%lld",
                       node_id, cur->group_id, *slot, cur->source_tail.seen, cur->source_tail.valid,
                       cur->source_tail.complete, cur->source_tail.end);
        OG_THROW_ERROR(ERR_INVALID_BATCH, "parallel replication source tail");
        return OG_ERROR;
    }
    log_file_t *file = cur->files[*slot];
    *end = cur->source_tail.end;
    /* The retained prefix before rcy_off was not reread. Keep the header's
     * conservative LSN high-water, rather than pretending its LSN is a file offset. */
    *max_lsn = cur->source_tail.max_lsn;
    if (*end < (int64)file->head.rcy_off || *end > file->ctrl->size) {
        OG_LOG_RUN_ERR("[PARA RCY] inconsistent source tail node=%u group=%u file=%s "
                       "write_pos=%llu end=%lld", node_id, cur->group_id, file->ctrl->name,
                       file->head.write_pos, *end);
        return OG_ERROR;
    }
    if (*end == (int64)CM_CALC_ALIGN((uint64)sizeof(log_file_head_t), (uint64)file->ctrl->block_size)) {
        *max_lsn = 0;
    }
    OG_LOG_RUN_INF("[PARA RCY] keep source physical tail node=%u group=%u file=%s rst=%u asn=%u "
                   "old_write_pos=%llu rcy_off=%llu end=%lld max_lsn=%llu",
                   node_id, cur->group_id, file->ctrl->name, file->head.rst_id, file->head.asn,
                   file->head.write_pos, file->head.rcy_off, *end, *max_lsn);
    return OG_SUCCESS;
}

static status_t para_log_rcy_source_clear_padding(para_log_rcy_cursor_t *cur, uint32 slot)
{
    log_file_t *file = cur->files[slot];
    uint32 block = file->ctrl->block_size;
    int64 payload_end = cur->source_tail.payload_end;
    uint32 offset = (uint32)(payload_end % block);
    if (offset == 0) {
        return OG_SUCCESS;
    }
    /* A torn group can start in the same block as the last valid group.
     * Preserve that prefix and zero only the bytes after its checksum. */
    if (cur->cache.buf_size < block) {
        return OG_ERROR;
    }
    int64 position = payload_end - offset;
    OG_RETURN_IFERR(cm_read_device(file->ctrl->type, cur->handles[slot], position, cur->cache.aligned_buf, block));
    knl_securec_check(memset_sp(cur->cache.aligned_buf + offset, cur->cache.buf_size - offset, 0, block - offset));
    status_t status = cm_write_device(file->ctrl->type, cur->handles[slot], position, cur->cache.aligned_buf, block);
    cur->cache_valid = 0;
    cur->cache_off = -1;
    cur->cache_file_idx = -1;
    return status;
}

static bool32 para_log_rcy_head_ahead(const log_file_t *newer, const log_file_t *older)
{
    if (newer == NULL || older == NULL) {
        return OG_FALSE;
    }
    if (newer->head.rst_id != older->head.rst_id) {
        return (bool32)(newer->head.rst_id > older->head.rst_id);
    }
    return (bool32)(newer->head.asn > older->head.asn);
}

/* Newest CURRENT slot. A switch that allocated a higher ASN must stay the append target. */
static uint32 para_log_rcy_newest_current_slot(para_log_rcy_cursor_t *c)
{
    uint32 i;
    uint32 best = OG_INVALID_ID32;

    for (i = 0; i < c->compact_count; i++) {
        log_file_t *file;

        if (!para_log_rcy_file_usable(c, i)) {
            continue;
        }
        file = c->files[i];
        if (file->ctrl->status != LOG_FILE_CURRENT) {
            continue;
        }
        if (best == OG_INVALID_ID32 || para_log_rcy_head_ahead(file, c->files[best])) {
            best = i;
        }
    }
    return best;
}

/*
 * Truncate any torn/unscanned tail on the preserved CURRENT slot so post-recovery
 * appends never land past a corrupt gap. When write_pos already matches the scanned
 * valid end (e.g. a freshly switched empty slot), this is a no-op with zero I/O.
 */
static status_t para_log_rcy_truncate_curr_ahead(knl_session_t *session, uint8 node_id, para_log_rcy_cursor_t *c,
                                                 uint32 curr_slot)
{
    log_file_t *curr_file = c->files[curr_slot];
    uint32 blk = (curr_file->ctrl->block_size != 0) ? curr_file->ctrl->block_size
                                                    : ((c->blk_size != 0) ? c->blk_size : OG_DFLT_LOG_BLOCK_SIZE);
    uint64 hdr = CM_CALC_ALIGN((uint64)sizeof(log_file_head_t), (uint64)blk);
    int64 old_pos = (int64)curr_file->head.write_pos;
    int64 new_pos;

    if (c->curr_valid_slot != curr_slot || c->curr_valid_end <= 0) {
        return OG_SUCCESS;
    }
    new_pos = (int64)CM_CALC_ALIGN((uint64)c->curr_valid_end, (uint64)blk);
    if (new_pos < c->curr_valid_end) {
        OG_LOG_RUN_ERR("[PARA RCY] truncate curr align dropped high bits node=%u group=%u valid_end=%lld new_pos=%lld",
                       node_id, c->group_id, c->curr_valid_end, new_pos);
        return OG_ERROR;
    }
    if (old_pos == new_pos) {
        return OG_SUCCESS;
    }
    if (old_pos > new_pos) {
        int64 zlen = old_pos - new_pos;
        zlen = zlen - (zlen % (int64)blk);
        OG_RETURN_IFERR(para_log_rcy_zero_range(curr_file, c->handles[curr_slot], new_pos, zlen, blk));
    }

    curr_file->head.write_pos = (uint64)new_pos;
    if ((uint64)new_pos <= hdr) {
        curr_file->head.first_lsn = 0;
        curr_file->head.last_lsn = 0;
        curr_file->head.rcy_off = 0;
    } else if (curr_file->head.rcy_off > (uint64)new_pos) {
        curr_file->head.rcy_off = (uint64)new_pos;
    }

    OG_RETURN_IFERR(para_log_rcy_save_head(session, curr_file, c->handles[curr_slot], node_id));
    OG_LOG_RUN_INF("[PARA RCY] truncate curr ahead node=%u group=%u curr_slot=%u old_pos=%lld new_pos=%lld",
                   node_id, c->group_id, curr_slot, old_pos, new_pos);
    return OG_SUCCESS;
}

static status_t para_log_rcy_truncate_finish(knl_session_t *session, uint8 node_id, para_log_rcy_cursor_t *c,
                                             uint32 keep_file, int64 keep_end, int64 scan_end, uint32 scan_file,
                                             uint64 keep_max_lsn)
{
    bool32 source_tail = OG_FALSE;
    bool32 keep_curr_ahead = OG_FALSE;
    uint32 curr_slot = OG_INVALID_ID32;
    if (c->source_tail.enabled && !c->source_tail.valid) {
        OG_LOG_RUN_ERR("[PARA RCY] refuse invalid source tail node=%u group=%u slot=%u",
                       node_id, c->group_id, c->source_tail.slot);
        OG_THROW_ERROR(ERR_INVALID_BATCH, "parallel replication source tail");
        return OG_ERROR;
    }
    if (keep_max_lsn == 0 && para_log_dual_cluster_enabled(session) && DB_IS_PRIMARY(&session->kernel->db)) {
        if (c->idx_count != 0) {
            OG_LOG_RUN_ERR("[PARA RCY] source replay index has no tail node=%u group=%u groups=%u",
                           node_id, c->group_id, c->idx_count);
            return OG_ERROR;
        }
        OG_RETURN_IFERR(para_log_rcy_source_tail(session, node_id, c, &keep_file, &keep_end, &keep_max_lsn));
        source_tail = OG_TRUE;
        /* Keep CURRENT's physical end without clearing other ring slots or
         * treating the checkpoint start as the source's append position. */
        scan_file = keep_file;
        scan_end = MAX(keep_end, c->source_tail.clear_end);
    } else if (keep_max_lsn == 0) {
        uint32 curr_idx = para_log_rcy_current_idx(c);
        log_file_t *cfile;
        uint64 hdr;
        uint64 rcy_off;

        if (curr_idx == OG_INVALID_ID32 || !para_log_rcy_file_usable(c, curr_idx)) {
            return OG_SUCCESS;
        }

        cfile = c->files[curr_idx];
        hdr = CM_CALC_ALIGN(sizeof(log_file_head_t), cfile->ctrl->block_size);
        keep_file = curr_idx;
        rcy_off = cfile->head.rcy_off;
        if (rcy_off > hdr && (int64)rcy_off <= (int64)cfile->ctrl->size) {
            keep_end = (int64)rcy_off;
        } else if (cfile->head.write_pos > hdr) {
            keep_end = (int64)cfile->head.write_pos;
        } else {
            keep_end = (int64)hdr;
        }
        if (cfile->head.last_lsn != 0 && cfile->head.last_lsn != OG_INVALID_ID64) {
            keep_max_lsn = cfile->head.last_lsn;
        }
        OG_LOG_RUN_INF("[PARA RCY] truncate keep current node=%u group=%u slot=%u write_pos=%lld last_lsn=%llu "
                       "(no post-ckpt group)",
                       node_id, c->group_id, keep_file, keep_end, keep_max_lsn);
    }

    if (keep_file != OG_INVALID_ID32 && keep_file >= c->compact_count) {
        /*
         * Archive slots are CPU_SEG_MAX_NUM + arch_pos (para_log_rcy_cursor_set_arch).
         * files[] only holds the online compact ring. The tail lands on an archive when
         * that ASN is no longer on any online head, which is the archive-recovery case.
         * Indexing files[] with that slot overruns the array, and the archive offset is
         * not a write position in any online redo. Leave curr_file / para_log_last as
         * load chose them.
         */
        OG_LOG_RUN_INF("[PARA RCY] truncate skip non-online tail node=%u group=%u slot=%u "
                       "keep_end=%lld max_lsn=%llu compact=%u",
                       node_id, c->group_id, keep_file, keep_end, keep_max_lsn, c->compact_count);
        return OG_SUCCESS;
    }

    if (keep_file != OG_INVALID_ID32) {
        log_file_t *file = c->files[keep_file];
        uint32 blk = file->ctrl->block_size;
        int64 new_pos;
        int64 old_pos = (int64)file->head.write_pos;
        int64 zero_to = MAX(old_pos, scan_end);
        uint64 hdr_size;

        if (blk == 0) {
            blk = c->blk_size;
        }
        if (blk == 0) {
            blk = OG_DFLT_LOG_BLOCK_SIZE;
        }
        /*
         * block_size is uint32. CM_CALC_ALIGN's ~((align)-1) is a 32-bit mask, so a
         * keep_end past 4GB loses its high bits (107: rcy_off 26731298304 became
         * write_pos 961494528, then [new_pos, write_pos) was zeroed).
         */
        new_pos = (int64)CM_CALC_ALIGN((uint64)keep_end, (uint64)blk);
        if (new_pos < keep_end) {
            OG_LOG_RUN_ERR("[PARA RCY] truncate align dropped high bits node=%u group=%u keep_end=%lld new_pos=%lld",
                           node_id, c->group_id, keep_end, new_pos);
            return OG_ERROR;
        }
        if (scan_file != OG_INVALID_ID32 && scan_file != keep_file) {
            zero_to = MAX(zero_to, file->ctrl->size);
        }

        if (source_tail && c->source_tail.suffix) {
            OG_RETURN_IFERR(para_log_rcy_source_clear_padding(c, keep_file));
        }
        if (zero_to > new_pos) {
            int64 zlen = zero_to - new_pos;
            zlen = zlen - (zlen % (int64)blk);
            if (para_log_rcy_zero_range(file, c->handles[keep_file], new_pos, zlen, blk) != OG_SUCCESS) {
                return OG_ERROR;
            }
        }

        if (source_tail && (c->source_tail.suffix || zero_to > new_pos)) {
            OG_RETURN_IFERR(para_log_fredosync(file->ctrl->type, c->handles[keep_file]));
        }
        file->head.write_pos = (uint64)new_pos;
        if (keep_max_lsn > 0) {
            file->head.last_lsn = keep_max_lsn;
        } else if (source_tail) {
            file->head.first_lsn = 0;
            file->head.last_lsn = 0;
        }
        /*
         * rcy_off must stay where the pre-crash checkpoint left it. It is the offset the next
         * scan starts from, and everything we just replayed is still only in the buffer pool.
         * Advancing it to new_pos here would make a second crash before the post-recovery
         * checkpoint skip [rcy_off, new_pos) for good, i.e. silently drop that redo.
         * para_log_ckpt_flush_rcy_off() moves it forward once the pages are on disk.
         * The clamp only guards against a head that already points past the kept payload.
         */
        if (file->head.rcy_off > (uint64)new_pos) {
            file->head.rcy_off = (uint64)new_pos;
        }

        /*
         * The tail slot is where the last replayed group landed. A durable switch can leave a
         * newer CURRENT slot ahead of that tail with no post-checkpoint group yet. Rolling
         * curr_file back onto the tail ACTIVE slot leaves the ring with a leftover CURRENT,
         * and when two switches happened it leaves active==curr and no INACTIVE slot.
         */
        if (!source_tail) {
            curr_slot = para_log_rcy_newest_current_slot(c);
            if (curr_slot != OG_INVALID_ID32 && curr_slot != keep_file &&
                file->ctrl->status != LOG_FILE_CURRENT &&
                para_log_rcy_head_ahead(c->files[curr_slot], file)) {
                keep_curr_ahead = OG_TRUE;
            } else if (curr_slot == OG_INVALID_ID32 && file->ctrl->status != LOG_FILE_CURRENT) {
                file->ctrl->status = LOG_FILE_CURRENT;
            }
        }

        if (para_log_rcy_save_head(session, file, c->handles[keep_file], node_id) != OG_SUCCESS) {
            return OG_ERROR;
        }

        if (keep_curr_ahead) {
            if (para_log_rcy_truncate_curr_ahead(session, node_id, c, curr_slot) != OG_SUCCESS) {
                return OG_ERROR;
            }
        }

        hdr_size = CM_CALC_ALIGN((uint64)sizeof(log_file_head_t), (uint64)blk);
        if (node_id == session->kernel->id && session->kernel->para_log_ctx[c->group_id] != NULL) {
            para_log_context_t *ogx = session->kernel->para_log_ctx[c->group_id];
            log_file_t *curr_file = keep_curr_ahead ? c->files[curr_slot] : file;
            uint32 write_slot = keep_curr_ahead ? curr_slot : keep_file;

            ogx->curr_file = (uint16)write_slot;
            ogx->file_write_pos = curr_file->head.write_pos;
            ogx->head_buf_valid = OG_FALSE;
            ogx->head_flushed_wpos = 0;
            if (para_log_wpos_bound_covers(ogx, curr_file)) {
                ogx->head_flushed_wpos = curr_file->head.write_pos;
            }
            if (para_log_file_slot_valid(ogx, keep_file)) {
                if (keep_max_lsn > 0) {
                    ogx->file_max_lsn[keep_file] = keep_max_lsn;
                } else if (file->head.write_pos <= hdr_size) {
                    ogx->file_max_lsn[keep_file] = 0;
                } else if (file->head.last_lsn != 0 && file->head.last_lsn != OG_INVALID_ID64) {
                    ogx->file_max_lsn[keep_file] = file->head.last_lsn;
                } else {
                    /* Has payload but neither scan nor file header yields max lsn: forbid writing 0, otherwise recycle gets stuck */
                    ogx->file_max_lsn[keep_file] = OG_INVALID_ID64;
                }
            }
            if (keep_curr_ahead && para_log_file_slot_valid(ogx, curr_slot)) {
                uint32 curr_blk = (curr_file->ctrl->block_size != 0) ? curr_file->ctrl->block_size : blk;
                if (curr_file->head.write_pos <= CM_CALC_ALIGN((uint64)sizeof(log_file_head_t), (uint64)curr_blk)) {
                    ogx->file_max_lsn[curr_slot] = 0;
                }
            }
        }

        if (keep_curr_ahead) {
            dtc_get_ctrl(session, node_id)->para_log_last[c->group_id] = curr_slot;
            OG_LOG_RUN_INF("[PARA RCY] truncate keep current ahead node=%u group=%u tail_slot=%u curr_slot=%u "
                           "tail_write_pos=%llu curr_write_pos=%llu keep_max_lsn=%llu",
                           node_id, c->group_id, keep_file, curr_slot, file->head.write_pos,
                           c->files[curr_slot]->head.write_pos, keep_max_lsn);
        } else {
            dtc_get_ctrl(session, node_id)->para_log_last[c->group_id] = keep_file;
            OG_LOG_RUN_INF("[PARA RCY] truncate node=%u group=%u keep_slot=%u write_pos=%llu keep_max_lsn=%llu",
                           node_id, c->group_id, keep_file, file->head.write_pos, keep_max_lsn);
        }
    }

    if (!keep_curr_ahead && keep_file != OG_INVALID_ID32 && scan_file != OG_INVALID_ID32 && scan_file != keep_file) {
        uint32 idx = keep_file;
        while (idx != c->last_idx) {
            CM_CYCLED_MOVE_NEXT(c->compact_count, idx);
            if (!para_log_rcy_file_usable(c, idx)) {
                if (idx == c->last_idx) {
                    break;
                }

                continue;
            }

            log_file_t *file = c->files[idx];
            uint32 blk = file->ctrl->block_size;
            int64 hdr = (int64)CM_CALC_ALIGN(sizeof(log_file_head_t), blk);
            int64 old_pos = (int64)file->head.write_pos;
            if (old_pos > hdr) {
                int64 zlen = old_pos - hdr;
                zlen = zlen - (zlen % (int64)blk);
                (void)para_log_rcy_zero_range(file, c->handles[idx], hdr, zlen, blk);
            }

            file->head.write_pos = (uint64)hdr;
            file->head.last_lsn = 0;
            file->head.rcy_off = 0;
            (void)para_log_rcy_save_head(session, file, c->handles[idx], node_id);
            if (idx == c->last_idx) {
                break;
            }
        }
    }

    return OG_SUCCESS;
}

static status_t para_log_rcy_truncate_writer(knl_session_t *session, uint8 node_id, uint32 group_id,
                                             uint64 ckpt_rcy, const int32 *handles)
{
    para_log_rcy_cursor_t cur;
    log_group_t *group;
    status_t trunc_status;
    uint32 keep_file = OG_INVALID_ID32;
    int64 keep_end = 0;
    int64 scan_end = 0;
    uint32 scan_file = OG_INVALID_ID32;
    uint64 keep_max_lsn = 0;

    if (para_log_rcy_cursor_open(session, node_id, group_id, handles, ckpt_rcy, NULL, &cur) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (cur.compact_count == 0 || cur.eof) {
        para_log_rcy_cursor_close(&cur);
        return OG_SUCCESS;
    }

    para_log_rcy_init_keep_from_rcy_off(&cur, &keep_file, &keep_end);

    while (!cur.eof) {
        if (para_log_rcy_cursor_load_group(&cur) != OG_SUCCESS) {
            para_log_rcy_cursor_close(&cur);
            return OG_ERROR;
        }

        if (!cur.has_group) {
            break;
        }

        group = para_log_rcy_cursor_group(&cur);
        scan_file = cur.file_idx;
        scan_end = cur.offset + (int64)PARA_LOG_GROUP_DISK_SIZE(group);
        // Keep all CRC-valid groups of this generation in the write region;
        // no longer discard larger numbers by dense prefix
        keep_file = cur.file_idx;
        keep_end = scan_end;
        if (group->lsn > keep_max_lsn) {
            keep_max_lsn = group->lsn;
        }

        para_log_rcy_cursor_advance(&cur);
    }

    trunc_status = para_log_rcy_truncate_finish(session, node_id, &cur, keep_file, keep_end, scan_end, scan_file,
                                                keep_max_lsn);
    para_log_rcy_cursor_close(&cur);
    return trunc_status;
}

static status_t para_log_rcy_truncate_cached(knl_session_t *session, uint8 node_id, para_log_rcy_cursor_t *cur)
{
    uint32 keep_file = cur->tail_file;
    int64 keep_end = cur->tail_end;
    uint32 scan_file = cur->tail_file;
    int64 scan_end = cur->tail_end;
    uint64 keep_max_lsn = cur->tail_max_lsn;

    /*
     * idx_count is groups with lsn > rcy. With none, keep the CURRENT slot chosen at
     * load. A tail from checkpointed groups is the last file in ring order.
     */
    if (cur->idx_count == 0 || keep_file == OG_INVALID_ID32) {
        keep_file = OG_INVALID_ID32;
        keep_end = 0;
        scan_file = OG_INVALID_ID32;
        scan_end = 0;
        keep_max_lsn = 0;
    }

    OG_LOG_RUN_INF("[PARA RCY] truncate cached node=%u group=%u groups=%u tail_slot=%u tail_end=%lld max_lsn=%llu",
                   node_id, cur->group_id, cur->idx_count, cur->tail_file, cur->tail_end, cur->tail_max_lsn);
    return para_log_rcy_truncate_finish(session, node_id, cur, keep_file, keep_end, scan_end, scan_file, keep_max_lsn);
}

status_t para_log_rcy_apply_reset(knl_session_t *session, uint8 node_id, uint64 recovered_end, uint64 last_curr_lsn,
                                  const int32 *handles, para_log_rcy_stream_t *stream)
{
    uint32 writers = SYS_NUMA_GROUP_COUNT;
    uint32 i;
    dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, node_id);

    OG_LOG_RUN_INF("[PARA RCY] apply reset node=%u recovered_end=%llu last_curr_lsn=%llu ckpt_rcy=%llu", node_id,
                   recovered_end, last_curr_lsn, ctrl->rcy_point.lsn);
    for (i = 0; i < writers; i++) {
        bool32 use_tail = OG_FALSE;

        if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
            continue; /* The receiver owns these files, including redo beyond this replay cut. */
        }

        if (stream != NULL && i < stream->writer_count && stream->cursors[i].tail_ready &&
            stream->rcy_lsn == ctrl->rcy_point.lsn) {
            use_tail = OG_TRUE;
        }
        if (use_tail) {
            if (para_log_rcy_truncate_cached(session, node_id, &stream->cursors[i]) != OG_SUCCESS) {
                return OG_ERROR;
            }
        } else if (para_log_rcy_truncate_writer(session, node_id, i, ctrl->rcy_point.lsn, handles) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    if (node_id == session->kernel->id) {
        log_context_t *ogx = &session->kernel->redo_ctx;
        uint64 ctl_lsn = (uint64)cm_atomic_get(&session->kernel->lsn);
        if (para_log_dual_cluster_enabled(session)) {
            /* A source can certify an idle Lamport interval with no redo group.
             * Never allocate a post-restart LSN inside that durable interval. */
            ctl_lsn = MAX(ctl_lsn, (uint64)ctrl->lsn);
            if (DB_IS_PRIMARY(&session->kernel->db)) {
                for (uint32 source = 0; source < session->kernel->db.ctrl.core.node_count; source++) {
                    dtc_node_ctrl_t saved;
                    OG_RETURN_IFERR(redo_mailbox_read_node(session, source, &saved));
                    ctl_lsn = MAX(ctl_lsn, (uint64)saved.lsn);
                }
            }
        }

        if (last_curr_lsn > ctl_lsn) {
            ctl_lsn = last_curr_lsn;
        }
        if (recovered_end > ctl_lsn) {
            ctl_lsn = recovered_end;
        }
        DB_SET_LSN(session->kernel->lsn, ctl_lsn);

        cm_atomic_set((atomic_t *)&ogx->flushed_lsn, (int64)recovered_end);
        cm_atomic_set((atomic_t *)&ogx->flushed_lfn, (int64)recovered_end);
        /* keep peer HOT wait baseline in sync after para recovery reset */
        if (!DB_CLUSTER_NO_CMS && DB_IS_CLUSTER(session)) {
            remote_sga_t *rsga = &DRC_RES_CTX->remote_sga;
            drc_set_node_flush_lsn(rsga, recovered_end);
        }

        ogx->curr_point.asn = 0;
        ogx->curr_point.block_id = 0;
        ogx->curr_point.rst_id = session->kernel->db.ctrl.core.resetlogs.rst_id;
        ogx->curr_point.lfn = recovered_end;
        ogx->curr_point.lsn = recovered_end;

        for (i = 0; i < writers; i++) {
            para_log_context_t *para_ogx = session->kernel->para_log_ctx[i];
            uint32 slot;
            uint32 n;

            if (para_ogx == NULL) {
                continue;
            }

            /*
             * Local OPEN recycle clears the live head ASN and marks the slot
             * INACTIVE, then recovery re-reads ctrl pages. If a recycled slot
             * still comes back ACTIVE while its in-memory ASN is invalid,
             * restore INACTIVE so switch reuses it and free_size counts it.
             */
            n = para_log_file_slot_count(para_ogx);
            for (slot = 0; slot < n; slot++) {
                log_file_t *file = para_ogx->files[slot];

                if (file == NULL || file->ctrl == NULL || LOG_IS_DROPPED(file->ctrl->flg)) {
                    continue;
                }
                if (file->head.asn != OG_INVALID_ASN || file->ctrl->status != LOG_FILE_ACTIVE) {
                    continue;
                }
                if (slot == para_ogx->curr_file) {
                    continue;
                }

                file->ctrl->status = LOG_FILE_INACTIVE;
                OG_LOG_RUN_INF("[PARA LOG] apply reset restore recycled group=%u slot=%u file=%s -> INACTIVE",
                               i, slot, file->ctrl->name);
                if (db_save_log_ctrl(session, (uint32)file->ctrl->file_id, session->kernel->id) != OG_SUCCESS) {
                    return OG_ERROR;
                }
            }

            para_log_rebuild_free_size(para_ogx);
            OG_LOG_RUN_INF("[PARA LOG] apply reset rebuild free group=%u active=%u curr=%u free=%lld",
                           i, para_ogx->active_file, para_ogx->curr_file,
                           (int64)cm_atomic_get(&para_ogx->free_size));
        }
    }

    /*
     * ctrl->rcy_point deliberately keeps its pre-recovery value. The redo we just replayed only
     * exists in the buffer pool. While the database is still in recovery, checkpoint flushes
     * must not move rcy either: a heap page can reach disk while its index page is still only
     * in the buffer, and the next crash would skip the index redo. ckpt_publish_rcy_to_lrp()
     * advances rcy to recovered_end after every dirty page has been written.
     */
    ctrl->lrp_point.asn = 0;
    ctrl->lrp_point.block_id = 0;
    ctrl->lrp_point.lsn = recovered_end;
    ctrl->lrp_point.lfn = recovered_end;
    if (node_id == session->kernel->id) {
        session->kernel->ckpt_ctx.lrp_point = ctrl->lrp_point;
    }
    ctrl->consistent_lfn = recovered_end;
    ctrl->lfn = recovered_end;
    if (last_curr_lsn > ctrl->lsn) {
        ctrl->lsn = last_curr_lsn;
    }

    if (dtc_save_ctrl(session, node_id) != OG_SUCCESS) {
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

status_t para_log_reject_time_pitr(knl_session_t *session)
{
    if (!ENABLE_PARA_LOG_FLUSH(session)) {
        return OG_SUCCESS;
    }
    if (session->kernel->rcy_ctx.max_scn == OG_INVALID_ID64) {
        return OG_SUCCESS;
    }
    OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "PITR until time with parallel log flush");
    OG_LOG_RUN_ERR("[PARA RCY] parallel log flush does not support time-based PITR");
    return OG_ERROR;
}

status_t para_log_recover(knl_session_t *session)
{
    para_log_rcy_stream_t *stream = NULL;
    log_group_t *group = NULL;
    log_context_t *ogx = &session->kernel->redo_ctx;
    dtc_node_ctrl_t *ctrl = dtc_my_ctrl(session);
    uint64 rcy_lsn = ctrl->rcy_point.lsn;
    uint64 recovered_end;
    logfile_set_t *set = MY_LOGFILE_SET(session);
    int32 handles[OG_MAX_LOG_FILES];
    uint32 i;

    for (i = 0; i < OG_MAX_LOG_FILES; i++) {
        handles[i] = OG_INVALID_HANDLE;
    }

    for (i = 0; i < set->logfile_hwm && i < OG_MAX_LOG_FILES; i++) {
        handles[i] = set->items[i].handle;
    }

    OG_LOG_RUN_INF("[PARA RCY] recover begin node=%u rcy_lsn=%llu rcy_lfn=%llu lrp_lsn=%llu lrp_lfn=%llu",
                   session->kernel->id, rcy_lsn, (uint64)ctrl->rcy_point.lfn, ctrl->lrp_point.lsn,
                   (uint64)ctrl->lrp_point.lfn);

    if (para_log_reject_time_pitr(session) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (para_log_rcy_stream_create(session, (uint8)session->kernel->id, rcy_lsn, handles, &stream) != OG_SUCCESS) {
        return OG_ERROR;
    }

    {
        uint64 replayed = 0;
        for (;;) {
            if (para_log_rcy_stream_peek(stream, &group) != OG_SUCCESS) {
                para_log_rcy_stream_close(stream);
                return OG_ERROR;
            }

            if (group == NULL) {
                break;
            }

            if (rcy_replay_group(session, ogx, group) != OG_SUCCESS) {
                para_log_rcy_stream_close(stream);
                return OG_ERROR;
            }

            replayed++;
            if ((replayed & 0x3FFF) == 0) {
                OG_LOG_RUN_INF("[PARA RCY] replay progress groups=%llu curr_lsn=%llu",
                               replayed, group->lsn);
            }

            DB_SET_LSN(session->kernel->lsn, group->lsn);
            DB_SET_LFN(&ogx->lfn, group->lsn);
            para_log_rcy_stream_consume(stream);
        }

        recovered_end = para_log_rcy_stream_recovered_end(stream);
        OG_LOG_RUN_INF("[PARA RCY] replay finished groups=%llu recovered_end=%llu", replayed, recovered_end);
    }

    if (recovered_end < ctrl->lrp_point.lfn && !RCY_IGNORE_CORRUPTED_LOG(&session->kernel->rcy_ctx)) {
        OG_LOG_RUN_WAR("[PARA RCY] recover max curr %llu < lrp %llu (gap=%llu), write-zone scan finished, continue",
                       recovered_end, (uint64)ctrl->lrp_point.lfn, (uint64)ctrl->lrp_point.lfn - recovered_end);
    }

    if (para_log_rcy_apply_reset(session, (uint8)session->kernel->id, recovered_end, session->kernel->lsn, handles,
                                 stream) != OG_SUCCESS) {
        para_log_rcy_stream_close(stream);
        return OG_ERROR;
    }
    para_log_rcy_stream_close(stream);

    OG_LOG_RUN_INF("[PARA RCY] single-node recover done recovered_end=%llu kernel_lsn=%llu", recovered_end,
                   (uint64)session->kernel->lsn);
    return OG_SUCCESS;
}
