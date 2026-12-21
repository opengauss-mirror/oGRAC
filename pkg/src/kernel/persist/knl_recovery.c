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
#include "knl_database.h"
#include "knl_persist_module.h"
#include "knl_recovery.h"
#include "knl_log_mgr.h"
#include "cm_log.h"
#include "cm_checksum.h"
#include "cm_file.h"
#include "knl_context.h"
#include "knl_ctlg.h"
#include "knl_xa_persist.h"
#include "dtc_dc.h"
#include "dtc_buffer.h"
#include "dtc_database.h"
#include "dtc_recovery.h"
#include "knl_rbp.h"
#include "knl_parallel_log.h"

rcy_throughput_t g_rcy_throughput = { 0 };

void rcy_throughput_note_recv(uint64 bytes)
{
    if (bytes == 0) {
        return;
    }
    (void)cm_atomic_add(&g_rcy_throughput.recv_bytes, (int64)bytes);
}

void rcy_throughput_note_apply(uint64 bytes)
{
    if (bytes == 0) {
        return;
    }
    (void)cm_atomic_add(&g_rcy_throughput.apply_bytes, (int64)bytes);
}

void rcy_throughput_sample(void)
{
    date_t now = cm_now();
    uint64 recv = (uint64)cm_atomic_get(&g_rcy_throughput.recv_bytes);
    uint64 apply = (uint64)cm_atomic_get(&g_rcy_throughput.apply_bytes);
    uint64 delta_recv;
    uint64 delta_apply;
    uint64 interval_us;

    cm_spin_lock(&g_rcy_throughput.lock, NULL);
    if (g_rcy_throughput.last_sample_time == 0 || now <= g_rcy_throughput.last_sample_time) {
        g_rcy_throughput.last_recv_bytes = recv;
        g_rcy_throughput.last_apply_bytes = apply;
        g_rcy_throughput.last_sample_time = now;
        g_rcy_throughput.recv_speed_mbs = 0;
        g_rcy_throughput.apply_speed_mbs = 0;
        g_rcy_throughput.sample_interval_us = 0;
        g_rcy_throughput.last_delta_recv = 0;
        g_rcy_throughput.last_delta_apply = 0;
        cm_spin_unlock(&g_rcy_throughput.lock);
        return;
    }

    interval_us = (uint64)(now - g_rcy_throughput.last_sample_time);
    delta_recv = (recv >= g_rcy_throughput.last_recv_bytes) ? (recv - g_rcy_throughput.last_recv_bytes) : 0;
    delta_apply = (apply >= g_rcy_throughput.last_apply_bytes) ? (apply - g_rcy_throughput.last_apply_bytes) : 0;

    /* MB/s = bytes * 1e6 / (interval_us * SIZE_M(1)) — same space_size unit as DV_REDO_STATS */
    g_rcy_throughput.recv_speed_mbs =
        (double)delta_recv * (double)MICROSECS_PER_SECOND / (double)SIZE_M(1) / (double)interval_us;
    g_rcy_throughput.apply_speed_mbs =
        (double)delta_apply * (double)MICROSECS_PER_SECOND / (double)SIZE_M(1) / (double)interval_us;
    g_rcy_throughput.sample_interval_us = interval_us;
    g_rcy_throughput.last_delta_recv = delta_recv;
    g_rcy_throughput.last_delta_apply = delta_apply;
    g_rcy_throughput.last_recv_bytes = recv;
    g_rcy_throughput.last_apply_bytes = apply;
    g_rcy_throughput.last_sample_time = now;
    cm_spin_unlock(&g_rcy_throughput.lock);
}

void log_get_manager(log_manager_t **lmgr, uint32 *count)
{
    *lmgr = g_lmgrs;
    *count = LMGR_COUNT;
}

void log_get_logic_manager(logic_log_manager_t **lmgr, uint32 *count)
{
    *lmgr = g_logic_lmgrs;
    *count = LOGIC_LMGR_COUNT;
}

static bool32 abr_supported_redo_type(log_type_t type)
{
    switch (type) {
        /* following space redo do not modify page context */
        case RD_SPC_CREATE_SPACE:
        case RD_SPC_REMOVE_SPACE:
        case RD_SPC_EXTEND_DATAFILE:
        case RD_SPC_TRUNCATE_DATAFILE:
            return OG_FALSE;
        default:
            break;
    }

    if (type >= LOG_TYPE_LREP && type <= LOG_TYPE_LOGIC) {
        return OG_FALSE;
    }

    return OG_TRUE;
}

static bool32 rcy_contain_spc_log(uint8 type)
{
    switch (type) {
        case RD_SPC_CREATE_SPACE:
        case RD_SPC_REMOVE_SPACE:
        case RD_SPC_CREATE_DATAFILE:
        case RD_SPC_REMOVE_DATAFILE:
        case RD_SPC_EXTEND_DATAFILE:
        case RD_SPC_TRUNCATE_DATAFILE:
        case RD_SPC_EXTEND_UNDO_SEGMENTS:
            return OG_TRUE;
        default:
            return OG_FALSE;
    }
}

void print_rcy_skip_page_limit(knl_session_t *session)
{
    page_head_t *head = (page_head_t *)session->curr_page;
    static page_id_t damage_pages[DAMAGE_PAGE_CACHE_COUNT] = { 0 };
    static uint64 count = 0;
    bool not_found = OG_TRUE;
    uint64 num = (count > DAMAGE_PAGE_CACHE_COUNT) ? DAMAGE_PAGE_CACHE_COUNT : count;
    for (uint64 i = 0; i < num; i++) {
        if (damage_pages[i].page == AS_PAGID(head->id).page && damage_pages[i].file == AS_PAGID(head->id).file) {
            not_found = OG_FALSE;
        }
    }
    if (not_found) {
        damage_pages[count % DAMAGE_PAGE_CACHE_COUNT] = AS_PAGID(head->id);
        count++;
        OG_LOG_RUN_WAR("[RCY] page: %u-%u is damaged, skip redo for this page, current count: %llu",
                       AS_PAGID(head->id).file, AS_PAGID(head->id).page, count);
    }
    return;
}

static bool32 rcy_is_skip(knl_session_t *session, log_type_t type)
{
    if ((session->kernel->rcy_ctx.abr_rcy_flag || session->kernel->rcy_ctx.is_file_repair) &&
        !abr_supported_redo_type(type)) {
        return OG_TRUE;
    }

    if (RD_TYPE_IS_ENTER_PAGE(type) || RD_TYPE_IS_LEAVE_PAGE(type) || session->page_stack.depth == 0) {
        return OG_FALSE;
    }

    if (!DB_IS_CLUSTER(session) && DB_IS_OPEN(session) && (type == RD_TX_END || type == RD_XA_PHASE1)) {
        /*
         * rbp log analyze proc will replay txn redo, and maintain txn area, but it can not forward scn
         * only lrpl proc can forward scn, so we do not skip RD_TX_END and RD_XA_PHASE1 in rcy_is_skip
         * is_skip will been judged in rd_tx_end and rd_xa_phase1
         */
        return OG_FALSE;
    }

    bool32 is_skip = session->page_stack.is_skip[session->page_stack.depth - 1];
    if (is_skip) {
        return is_skip;
    }
    is_skip = ((session->curr_page != NULL) && PAGE_IS_HARD_DAMAGE((page_head_t *)session->curr_page));
    if (is_skip) {
        print_rcy_skip_page_limit(session);
    }
    return is_skip;
}

static inline bool32 rcy_pcn_verifiable(knl_session_t *session, log_entry_t *log)
{
    return (bool32)(DB_IS_RCY_CHECK_PCN(session) && !RD_TYPE_IS_ENTER_PAGE(log->type) &&
                    !RD_TYPE_IS_LEAVE_PAGE(log->type) && log->type != RD_LOGIC_OPERATION &&
                    session->page_stack.depth > 0 && session->curr_page_ctrl &&
                    session->curr_page_ctrl->page->pcn != 0 && !format_page_redo_type(log->type)) &&
           !(session->rm->nolog_type == TABLE_LEVEL) && !session->curr_page_ctrl->page->soft_damage;
}

/* Orchestrator hooks registered for the current replay cycle (NULL when none). */
static inline const rcy_sched_ops_t *rcy_sched_ops(knl_session_t *session)
{
    return session->kernel->rcy_ctx.ops;
}

void rcy_page_set_damage(knl_session_t *session, pcn_verify_t *log_pcns, log_type_t at_log_type)
{
    if (DB_IS_MAXFIX(session)) {
        log_context_t *ogx = &session->kernel->redo_ctx;
        const rcy_sched_ops_t *ops = rcy_sched_ops(session);

        if (ops != NULL && ops->report_pcn_mismatch != NULL) {
            ops->report_pcn_mismatch(session, "pcn_verify_set_damage",
                log_pcns[session->page_stack.depth - 1].pcn, session->curr_page_ctrl->page->pcn, at_log_type);
        }
        session->curr_page_ctrl->page->hard_damage = OG_TRUE;
        OG_LOG_RUN_WAR(
            "set hard_damage, log entry pcn %u not equal page pcn %u.page_id: %u-%u, lsn: %llu, curr_file: %s",
            log_pcns[session->page_stack.depth - 1].pcn, session->curr_page_ctrl->page->pcn,
            session->curr_page_ctrl->page_id.file, session->curr_page_ctrl->page_id.page, session->curr_lsn,
            ogx->files[ogx->curr_file].ctrl->name);
    }
    return;
}

static void rcy_log_rbp_expect_page(knl_session_t *session, uint32 log_pcn)
{
    const rcy_sched_ops_t *ops = rcy_sched_ops(session);
    buf_ctrl_t *cp = session->curr_page_ctrl;

    if (ops == NULL || ops->report_rbp_expect_page == NULL) {
        return;
    }
    if (cp == NULL || cp->page == NULL || cp->rbp_ctrl == NULL) {
        return;
    }

    /* The per-node RBP window lives with the orchestrator: let it emit the trace. */
    ops->report_rbp_expect_page(session, log_pcn);
}
/*
 * BUILD is an online fuzzy copy: a data page can legitimately carry an LSN
 * newer than the redo seed.  rd_enter_page_internal() then marks the page
 * stack entry skipped for the whole enter/leave interval.  Such redo must not
 * be checked against the page PCN: the page image already contains the
 * changes, while a skipped leave cannot increment the PCN.
 */
bool32 rcy_pcn_verify_skip_page(knl_session_t *session, pcn_verify_t *log_pcn)
{
    uint32 depth = session->page_stack.depth;

    if (!db_dual_cluster_standby(session) || depth == 0 || !session->page_stack.is_skip[depth - 1]) {
        return OG_FALSE;
    }
    log_pcn->skip = OG_TRUE;
    return OG_TRUE;
}

static void rcy_pcn_log_skipped_page(knl_session_t *session, const pcn_verify_t *log_pcn, log_type_t log_type)
{
    uint32 depth = session->page_stack.depth;

    if (depth != 0) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[RCY PCN][SKIP] page=%u-%u reason=%u redo_lsn=%llu page_lsn=%llu log_pcn=%u page_pcn=%u "
            "log_type=%u action=suppress-pcn-check",
            session->curr_page_ctrl != NULL ? (uint32)session->curr_page_ctrl->page_id.file : 0,
            session->curr_page_ctrl != NULL ? (uint32)session->curr_page_ctrl->page_id.page : 0,
            session->rcy_pp_skip_reason[depth - 1], (unsigned long long)session->curr_lsn,
            (unsigned long long)session->rcy_pp_page_lsn[depth - 1], log_pcn->pcn,
            session->curr_page_ctrl != NULL ? (uint32)session->curr_page_ctrl->page->pcn : 0,
            (uint32)log_type);
    }
}
void rcy_replay_pcn_verify(knl_session_t *session, log_entry_t *log, pcn_verify_t *log_pcns, uint32 log_pcns_size)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    rd_enter_page_t *rd = NULL;
    datafile_t *df = NULL;
    bool32 changed = OG_FALSE;

    if (RD_TYPE_IS_ENTER_PAGE(log->type)) {
        rd = (rd_enter_page_t *)log->data;
        df = DATAFILE_GET(session, rd->file);
        knl_panic_log(session->page_stack.depth < log_pcns_size,
                      "the page_stack's depth is more than log_pcns_size, "
                      "panic info: log_pcns_size %u log_pcns_size %u",
                      session->page_stack.depth, log_pcns_size);
        log_pcns[session->page_stack.depth].failed = OG_FALSE;
        if (SPACE_IS_NOLOGGING(SPACE_GET(session, df->space_id)) || (rd->options & ENTER_PAGE_NO_READ)) {
            log_pcns[session->page_stack.depth].skip = OG_TRUE;
            return;
        }
        log_pcns[session->page_stack.depth].pcn = rd->pcn;
        log_pcns[session->page_stack.depth].skip = OG_FALSE;
        return;
    }

    if (RD_TYPE_IS_LEAVE_PAGE(log->type)) {
        if (!log_pcns[session->page_stack.depth - 1].failed) {
            return;
        }

        changed = *(bool32 *)log->data;
        if (changed && (!DB_IS_MAXFIX(session))) {
            const rcy_sched_ops_t *sched_ops = rcy_sched_ops(session);

            rcy_log_rbp_expect_page(session, log_pcns[session->page_stack.depth - 1].pcn);
            if (sched_ops != NULL && sched_ops->report_pcn_mismatch != NULL) {
                sched_ops->report_pcn_mismatch(session, "pcn_leave_page_panic",
                    log_pcns[session->page_stack.depth - 1].pcn, session->curr_page_ctrl->page->pcn, log->type);
            }
            knl_panic_log(OG_FALSE, "log entry pcn %u not equal page pcn %u.page_id: %u-%u, lsn: %llu, curr_file: %s",
                          log_pcns[session->page_stack.depth - 1].pcn, session->curr_page_ctrl->page->pcn,
                          session->curr_page_ctrl->page_id.file, session->curr_page_ctrl->page_id.page,
                          session->curr_lsn, ogx->files[ogx->curr_file].ctrl->name);
        }
        log_pcns[session->page_stack.depth - 1].failed = OG_FALSE;
        return;
    }

    if (rcy_pcn_verifiable(session, log)) {
        pcn_verify_t *log_pcn = &log_pcns[session->page_stack.depth - 1];
        if (log_pcn->skip) {
            return;
        }

        if (rcy_pcn_verify_skip_page(session, log_pcn)) {
            rcy_pcn_log_skipped_page(session, log_pcn, log->type);
            return;
        }

        // Open standby transaction tails may be replayed even when their page is skipped.
        if (DB_IS_OPEN(session) && (log->type == RD_TX_END || log->type == RD_XA_PHASE1) &&
            session->page_stack.is_skip[session->page_stack.depth - 1]) {
            return;
        }

        if (log_pcns[session->page_stack.depth - 1].pcn != session->curr_page_ctrl->page->pcn) {
            buf_ctrl_t *cp = session->curr_page_ctrl;
            rcy_log_rbp_expect_page(session, log_pcns[session->page_stack.depth - 1].pcn);
            /*
             * The per-page RBP control block is optional: it is only
             * allocated when the page participates in RBP recovery, so it can
             * legitimately be NULL on a standby that replays without RBP.
             * The diagnostic message below must not dereference it, otherwise
             * a PCN mismatch (which is exactly the situation this diagnostics
             * exists for) turns into a SIGSEGV and kills the whole standby.
             */
            uint32 rbp_read_version = (cp->rbp_ctrl != NULL) ? cp->rbp_ctrl->rbp_read_version : 0;
            uint32 is_from_rbp = (cp->rbp_ctrl != NULL) ? cp->rbp_ctrl->is_from_rbp : 0;
            uint32 rbp_page_status = (cp->rbp_ctrl != NULL) ? cp->rbp_ctrl->page_status : 0;
            OG_LOG_RUN_WAR(
                "[RBP_BUF_TRACE] PCN_MISMATCH before_damage log_type=%u log_pcn=%u page_pcn=%u page %u-%u "
                "page_lsn=%llu rcy_with_rbp=%u knl_rbp_read_ver=%u ctrl_rbp_read_ver=%u is_from_rbp=%u page_status=%u "
                "load_status=%u replay_lsn=%llu sid=%u",
                (uint32)log->type, log_pcns[session->page_stack.depth - 1].pcn, cp->page->pcn, cp->page_id.file,
                cp->page_id.page, (uint64)cp->page->lsn, (uint32)KNL_RECOVERY_WITH_RBP(session->kernel),
                (uint32)KNL_RBP_READ_VER(session->kernel), rbp_read_version, is_from_rbp, rbp_page_status,
                (uint32)cp->load_status, (uint64)session->curr_lsn, session->id);
            log_pcns[session->page_stack.depth - 1].failed = OG_TRUE;
            rcy_page_set_damage(session, log_pcns, log->type);
        }
    }
}

static void rcy_flexible_sleep(knl_session_t *session, rcy_context_t *rcy, rcy_bucket_t *bucket)
{
    if (!DB_IS_OPEN(session) || rcy->last_lrpl_time == 0) {
        cm_spin_sleep();  // when db is in recover, just sleep 100ns
        return;
    }
    if (g_timer()->now - rcy->last_lrpl_time > RCY_SLEEP_TIME_THRESHOLD) {
        cm_sleep(100);
        return;
    }

    if (bucket != NULL && (g_timer()->now - bucket->last_replay_time > RCY_SLEEP_TIME_THRESHOLD)) {
        cm_sleep(100);
        return;
    }

    if (rcy->replay_no_lag) {
        cm_sleep(1);
    } else {
        cm_spin_sleep();
    }
}

static void rcy_set_soft_damage_page(knl_session_t *session, log_entry_t *log)
{
    if (RD_TYPE_IS_ENTER_PAGE(log->type) && session->page_stack.depth != 0 && session->curr_page != NULL) {
        if (session->rm->nolog_type != TABLE_LEVEL) {
            return;
        }

        page_head_t *page = (page_head_t *)CURR_PAGE(session);

        if (page->soft_damage) {
            return;
        }

        if (page_type_suport_nolog_insert(page->type)) {
            page->soft_damage = OG_TRUE;
            return;
        }

        page_id_t *page_id = NULL;
        if (session->kernel->backup_ctx.block_repairing) {
            page_id = session->kernel->rcy_ctx.abr_ctrl == NULL ? NULL : &session->kernel->rcy_ctx.abr_ctrl->page_id;
        } else {
            page_id = session->curr_page_ctrl == NULL ? NULL : &session->curr_page_ctrl->page_id;
        }

        if (page_id == NULL) {
            return;
        }

        datafile_t *df = DATAFILE_GET(session, page_id->file);

        // df has punched and page is inited and page was nolog inserted, the page may be punched so we need skip entry.
        if (df->ctrl->punched && page->size_units == 0) {
            session->page_stack.is_skip[session->page_stack.depth - 1] = OG_TRUE;
        }
    }

    return;
}

static void rcy_unblock_backup(knl_session_t *session, log_entry_t *log, bool32 need_unblock_backup)
{
    bak_context_t *ogx = &session->kernel->backup_ctx;
    if (need_unblock_backup) {
        ogx->bak.rcy_stop_backup = OG_FALSE;
    }
}

atomic_t rcy_replay_entry_num;
atomic_t rcy_total_entry_num;
static inline void rcy_replay_entry(knl_session_t *session, log_entry_t *log, pcn_verify_t *log_pcns,
                                    uint32 log_pcns_size)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    bool32 need_replay = OG_TRUE;
    bool32 need_unblock_backup = OG_FALSE;

    if (!rcy_is_skip(session, log->type)) {
        rcy_replay_pcn_verify(session, log, log_pcns, log_pcns_size);
        if (DB_IS_MAXFIX(session) && rcy_is_skip(session, log->type)) {
            return;
        }
        /*
         * checking page was safe format or punch format,skip punch format situation
         */
        ogx->verify_page_format_proc[log->type](session, log, &need_replay);

        if (need_replay) {
            /*
             * checking page was nologging inserted, we need skip most logs of nolog_insert pages
             * just some specified logs must be rcy (eg: nolog_page_allow_redo_type).
             */
            ogx->verify_nolog_insert_proc[log->type](session, log, &need_replay);
            if (need_replay) {
                /* These handlers can persist changes independently of DBWR. */
                if (rcy_contain_spc_log(log->type) || log->type == RD_LOGIC_OPERATION ||
                    log->type == RD_LOGIC_REP_ALL_DDL || log->type == RD_SPC_RENAME_SPACE) {
                    const rcy_sched_ops_t *ops = rcy_sched_ops(session);
                    if (ops != NULL && ops->before_page_independent_replay != NULL &&
                        ops->before_page_independent_replay(session) != OG_SUCCESS) {
                        CM_ABORT(0, "[RCY] failed to save standby recovery LRP before replaying redo type %u",
                            log->type);
                    }
                }
                ogx->stop_backup_proc[log->type](session, log, &need_unblock_backup);
                ogx->replay_procs[log->type](session, log);
                rcy_unblock_backup(session, log, need_unblock_backup);
                rcy_set_soft_damage_page(session, log);
            }
        }
    }
}

static void rcy_analysis_entry(knl_session_t *session, log_entry_t *log)
{
    log_context_t *ogx = &session->kernel->redo_ctx;

    knl_panic_log(ogx->analysis_procs[log->type] != NULL, "current analysis_procs is NULL.");
    /* always analysis it if this log is rbp_unsafe or rbp_safe */
    if (ogx->analysis_procs[log->type] == rbp_aly_unsafe_entry ||
        ogx->analysis_procs[log->type] == rbp_aly_safe_entry) {
        ogx->analysis_procs[log->type](session, log, session->curr_lsn);
    } else {
        /* because we may replay log during log analysis, so we must follow `skip' logical */
        if (!rcy_is_skip(session, log->type)) {
            ogx->analysis_procs[log->type](session, log, session->curr_lsn);
        }
    }
}

void rcy_wait_preload_complete(knl_session_t *session)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;

    if (!rcy->paral_rcy) {
        return;
    }
    for (uint32 i = 0; i < rcy->preload_proc_num; i++) {
        while (rcy->preload_info[i].curr < (uint32)rcy->preload_hwm) {
            cm_spin_sleep();
        }
    }
}

bool32 rcy_wait_replay_complete(knl_session_t *session)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    errno_t ret;

    cm_spin_lock(&rcy->lock, NULL);
    if (!rcy->paral_rcy) {
        cm_spin_unlock(&rcy->lock);
        return OG_TRUE;
    }
    if (!rcy->paral_ctx_ready) {
        cm_spin_unlock(&rcy->lock);
        return OG_FALSE;
    }
    (void)cm_atomic_inc(&rcy->paral_ctx_ref_count);
    cm_spin_unlock(&rcy->lock);

    rcy_wait_preload_complete(session);
    if (rcy->pp.on) {
        /*
         * Page parallel mode: every fragment pushed so far has to be applied before the
         * round can be closed (this is also the barrier used in front of a logic group).
         */
        rcy_pp_wait_pipeline(session);
        rcy_pp_drain(session);
    }
    ret = memset_sp(rcy->page_bitmap, sizeof(uint16) * OG_RCY_MAX_PAGE_BITMAP_LEN, 0,
                    sizeof(uint16) * OG_RCY_MAX_PAGE_BITMAP_LEN);
    knl_securec_check(ret);
    for (uint32 i = 0; i < rcy->capacity; i++) {
        while (rcy->bucket[i].head != rcy->bucket[i].tail) {
            cm_spin_sleep();
        }
    }
    rcy->wait_stats_view[WAIT_RELAPY_COUNT]++;

    rcy->page_list_count = 0;
    rcy->tx_end_count = 0;
    rcy->current_tid = 0;
    rcy->preload_hwm = 0;
    for (uint32 i = 0; i < rcy->preload_proc_num; i++) {
        rcy->preload_info[i].group_id = 0;
        rcy->preload_info[i].curr = i;
    }
    if (KNL_RECOVERY_WITH_RBP(session->kernel)) {
        rbp_unsafe_redo_check(session);
    }
    (void)cm_atomic_dec(&rcy->paral_ctx_ref_count);
    return OG_TRUE;
}

static void rcy_wait_cond(knl_session_t *session, rcy_bucket_t *bucket, uint32 index, volatile uint32 *curr,
                          uint32 target, uint32 *wait_count)
{
    uint32 sleep_times = 0;

    if (bucket != NULL) {
        bucket->waiting_index = index;
        while (*curr + 1 < target) {
            cm_timedwait_eventfd(&bucket->eventfd, 1);
        }
        bucket->waiting_index = OG_INVALID_ID32;
    }

    for (;;) {
        if (*curr == target) {
            break;
        }

        sleep_times++;
        if (SECUREC_UNLIKELY(sleep_times == session->kernel->attr.rcy_sleep_interval)) {
            (*wait_count)++;
            cm_spin_sleep();
            sleep_times = 0;
            continue;
        }
#ifndef WIN32
        for (uint32 i = 0; i < sleep_times; i++) {
            fas_cpu_pause();
        }
#endif
    }
}

static void rcy_wakeup_next(rcy_context_t *rcy, uint16 next_bucket_id, uint32 waiting_index)
{
    if (next_bucket_id == OG_INVALID_ID16) {
        return;
    }

    if (rcy->bucket[next_bucket_id].waiting_index == waiting_index) {
        cm_wakeup_eventfd(&rcy->bucket[next_bucket_id].eventfd);
    }
}

static void rcy_record_time(rcy_bucket_t *bucket, uint64 wait_time)
{
    if (bucket != NULL) {
        rcy_paral_stat_t *rcy_stat = &bucket->rcy_stat;
        rcy_stat->wait_cond_time += wait_time;
    }
    return;
}

static status_t rcy_paral_replay_entry(knl_session_t *session, rcy_bucket_t *bucket, log_entry_t *log,
                                       rcy_paral_group_t *paral_group, pcn_verify_list_t pcn_list)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    pcn_verify_t *log_pcns = pcn_list.list;
    uint32 log_pcns_size = pcn_list.count;
    uint32 wait_count = 0;
    timeval_t rcy_wait_time_begin;
    uint64 rcy_wait_time_end = 0;

    if (RD_TYPE_IS_ENTER_PAGE(log->type)) {
        rd_enter_page_t *redo = (rd_enter_page_t *)log->data;
        uint32 index = paral_group->items[paral_group->curr_enter_id].page_index;
        rcy_page_t *page = &rcy->page_list[index >> RCY_PAGE_LIST_MOD_BITLEN][index & PCY_PAGE_LIST_MOD_MASK];
        knl_panic_log(redo->file == page->file && redo->page == page->page,
                      "the redo is not match to page, "
                      "panic info: page %u-%u redo %u-%u",
                      page->page, page->file, redo->file, redo->page);
        uint32 group_slot = paral_group->items[paral_group->curr_enter_id].slot;
        uint16 next_bucket_id = db_dual_cluster_enabled(session) ? OG_INVALID_ID16 :
            paral_group->items[paral_group->curr_enter_id].next_bucket_id;

        ELAPSED_BEGIN(rcy_wait_time_begin);
        rcy_wait_cond(session, bucket, index, &page->current_group, group_slot, &wait_count);
        ELAPSED_END(rcy_wait_time_begin, rcy_wait_time_end);
        rcy_record_time(bucket, rcy_wait_time_end);
        rcy_replay_entry(session, log, log_pcns, log_pcns_size);

        page_head_t *page_head = (page_head_t *)CURR_PAGE(session);
        if (SECUREC_LIKELY(page_head != NULL)) {
            rcy->wait_stats_view[page_head->type] += wait_count;
        }
        paral_group->curr_enter_id++;
        if (!db_dual_cluster_enabled(session)) {
            rcy_wakeup_next(rcy, next_bucket_id, index);
        }
        return OG_SUCCESS;
    }

    if (log->type == RD_TX_END || log->type == RD_XA_PHASE1) {
        if (!DB_IS_CLUSTER(session)) {
            rcy_wait_cond(session, bucket, paral_group->tx_id, &rcy->current_tid, paral_group->tx_id, &wait_count);
        }
        rcy_replay_entry(session, log, log_pcns, log_pcns_size);
        rcy->wait_stats_view[TXN_END_WAIT_COUNT] += wait_count;
        rcy->current_tid++;
        if (!DB_IS_CLUSTER(session)) {
            rcy_wakeup_next(rcy, paral_group->tx_next_bid, paral_group->tx_id + 1);
        }
        return OG_SUCCESS;
    }

    rcy_replay_entry(session, log, log_pcns, log_pcns_size);
    return OG_SUCCESS;
}

/* hand the dirty pages of the current fragment/group over to the checkpoint thread */
static void rcy_pp_dirty_end(knl_session_t *session)
{
    if (session->dirty_count > 0) {
        ckpt_enque_page(session);
    }

    if (SECUREC_UNLIKELY(KNL_RECOVERY_WITH_RBP(session->kernel) && session->rbp_dirty_count > 0)) {
        rbp_enque_pages(session);
    }
}

static void rcy_replay_group_end(knl_session_t *session)
{
    rcy_pp_dirty_end(session);
    if (session->changed_count > 0) {
        log_set_page_lsn(session, session->curr_lsn, session->curr_lfn);
    }
}

static void rcy_unwind_page_stack(knl_session_t *session, uint32 depth)
{
    while (session->page_stack.depth > depth) {
        buf_ctrl_t *ctrl = buf_curr_page(session);
        if (ctrl != NULL) {
            buf_unlatch(session, ctrl, OG_TRUE);
        }
        buf_pop_page(session);
    }
    if (session->page_stack.depth == 0) {
        session->curr_page = NULL;
        session->curr_page_ctrl = NULL;
    }
}

static inline bool32 rcy_rbp_fallback_required(knl_session_t *session)
{
    return (bool32)(SECUREC_UNLIKELY(KNL_RECOVERY_WITH_RBP(session->kernel)) &&
                    rbp_knl_dtc_fallback_required(session));
}

atomic_t rcy_group_page_violation_num;
atomic_t rcy_group_page_check_num;
atomic_t rcy_group_page_ctrl_num;
atomic_t rcy_group_guard_num;

/*
 * Arm the enter-page guard for a group that is replayed through a replay bucket,
 * i.e. a group that may run concurrently with groups of other buckets.
 * Barrier groups (bucket == NULL) replay in strict order and are not guarded.
 */
void rcy_group_guard_begin(knl_session_t *session, rcy_paral_group_t *paral_group, rcy_group_guard_t *guard)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;

    guard->active = OG_TRUE;
    guard->probe = (session->kernel->attr.rcy_check_group_pages > 1) ? OG_TRUE : OG_FALSE;
    /* mode 3: on a small sample of groups, drop the declared set, so that the
     * detection path itself is exercised by real replay traffic. */
    guard->ctrl = (session->kernel->attr.rcy_check_group_pages > 2 &&
                   (cm_atomic_get(&rcy_group_guard_num) % 4096) == 0) ? OG_TRUE : OG_FALSE;
    guard->group_id = paral_group->id;
    guard->rmid = paral_group->group->rmid;
    guard->curr_log_type = OG_INVALID_ID32;
    guard->enter_count = paral_group->enter_count;
    guard->group_lsn = paral_group->group->lsn;
    guard->items = paral_group->items;
    guard->page_list = rcy->page_list;
    session->rcy_group_guard = guard;
}

void rcy_group_guard_end(knl_session_t *session, rcy_group_guard_t *guard)
{
    (void)cm_atomic_inc(&rcy_group_guard_num);
    if (guard->probe) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[RCY GUARD-PROBE] group replayed, group %u, rmid %u, declared_pages %u, lsn %llu, self_test %u, "
            "guarded_groups %lld, checked_pages %lld, violations %lld, self_test_hits %lld",
            guard->group_id, guard->rmid, (uint32)guard->enter_count, guard->group_lsn,
            (uint32)guard->ctrl,
            (long long)cm_atomic_get(&rcy_group_guard_num), (long long)cm_atomic_get(&rcy_group_page_check_num),
            (long long)cm_atomic_get(&rcy_group_page_violation_num),
            (long long)cm_atomic_get(&rcy_group_page_ctrl_num));
    }
    guard->active = OG_FALSE;
    session->rcy_group_guard = NULL;
}

void rcy_group_guard_set_log_type(knl_session_t *session, uint32 log_type)
{
    rcy_group_guard_t *guard = (rcy_group_guard_t *)session->rcy_group_guard;

    if (guard != NULL) {
        guard->curr_log_type = log_type;
    }
}

/*
 * Report every page access that falls outside the group's declared enter-page set.
 */
void rcy_group_guard_check_page(knl_session_t *session, page_id_t page_id)
{
    rcy_group_guard_t *guard = (rcy_group_guard_t *)session->rcy_group_guard;
    uint32 i;
    uint32 index;
    rcy_page_t *page = NULL;

    if (guard == NULL || !guard->active) {
        return;
    }

    (void)cm_atomic_inc(&rcy_group_page_check_num);

    if (!guard->ctrl) {
        for (i = 0; i < guard->enter_count; i++) {
            index = guard->items[i].page_index;
            page = &guard->page_list[index >> RCY_PAGE_LIST_MOD_BITLEN][index & PCY_PAGE_LIST_MOD_MASK];
            if (page->file == page_id.file && page->page == page_id.page) {
                if (guard->probe) {
                    OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                        "[RCY GUARD-PROBE] page in declared group set, page %u-%u, group %u, lsn %llu, rmid %u, "
                        "log_type %u, declared_pages %u, checked_pages %lld",
                        (uint32)page_id.file, (uint32)page_id.page, guard->group_id, guard->group_lsn, guard->rmid,
                        guard->curr_log_type, (uint32)guard->enter_count,
                        (long long)cm_atomic_get(&rcy_group_page_check_num));
                }
                return;
            }
        }
    }

    if (guard->ctrl) {
        (void)cm_atomic_inc(&rcy_group_page_ctrl_num);
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[RCY GUARD-CTRL] self-test, declared set ignored on purpose, page %u-%u, group %u, lsn %llu, rmid %u, "
            "log_type %u, self_test_hits %lld",
            (uint32)page_id.file, (uint32)page_id.page, guard->group_id, guard->group_lsn, guard->rmid,
            guard->curr_log_type, (long long)cm_atomic_get(&rcy_group_page_ctrl_num));
        return;
    }

    (void)cm_atomic_inc(&rcy_group_page_violation_num);
    OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
        "[RCY GUARD] page outside declared group set, page %u-%u, group %u, lsn %llu, rmid %u, log_type %u, "
        "declared_pages %u, total violations %lld",
        (uint32)page_id.file, (uint32)page_id.page, guard->group_id, guard->group_lsn, guard->rmid,
        guard->curr_log_type, (uint32)guard->enter_count,
        (long long)cm_atomic_get(&rcy_group_page_violation_num));
}

static status_t rcy_paral_replay_group_impl(knl_session_t *session, rcy_bucket_t *bucket, log_context_t *ogx,
                                            rcy_paral_group_t *paral_group)
{
    uint32 offset;
    log_entry_t *log = NULL;
    log_group_t *group = paral_group->group;
    pcn_verify_t log_pcns[KNL_MAX_PAGE_STACK_DEPTH] = { 0 };
    pcn_verify_list_t pcn_list;
    uint32 stack_depth = session->page_stack.depth;

    pcn_list.list = log_pcns;
    pcn_list.count = KNL_MAX_PAGE_STACK_DEPTH;

    session->curr_lsn = group->lsn;
    session->ddl_lsn_pitr = paral_group->ddl_lsn_pitr;
    offset = sizeof(log_group_t);
    session->rm->nolog_type = group->nologging_insert ? TABLE_LEVEL : LOGGING_LEVEL;
    if (rcy_rbp_fallback_required(session)) {
        session->rm->nolog_type = LOGGING_LEVEL;
        return OG_ERROR;
    }
    while (offset < LOG_GROUP_ACTUAL_SIZE(group)) {
        log = (log_entry_t *)((char *)group + offset);
        if (SECUREC_UNLIKELY(session->rcy_group_guard != NULL)) {
            rcy_group_guard_set_log_type(session, log->type);
        }
        if (rcy_paral_replay_entry(session, bucket, log, paral_group, pcn_list) != OG_SUCCESS) {
            if (rcy_rbp_fallback_required(session)) {
                rcy_unwind_page_stack(session, stack_depth);
                rcy_replay_group_end(session);
            }
            session->rm->nolog_type = LOGGING_LEVEL;
            return OG_ERROR;
        }
        if (rcy_rbp_fallback_required(session)) {
            rcy_unwind_page_stack(session, stack_depth);
            rcy_replay_group_end(session);
            session->rm->nolog_type = LOGGING_LEVEL;
            return OG_ERROR;
        }
        if (!DB_IS_PRIMARY(&session->kernel->db) && DB_IS_CLUSTER(session) && log->type == RD_LOGIC_OPERATION) {
            const rcy_sched_ops_t *sched_ops = rcy_sched_ops(session);

            if (sched_ops != NULL && sched_ops->on_logic_redo != NULL &&
                sched_ops->on_logic_redo(session, log->data, log->size - LOG_ENTRY_SIZE) != OG_SUCCESS) {
                logic_op_t *op_type = (logic_op_t *)log->data;
                OG_LOG_RUN_ERR("dtc sync ddl failed, type=%d, op_type=%d, size=%u", log->type, *op_type, log->size);
                knl_panic(0);
            }
        }
        offset += log->size;
    }
    session->rm->nolog_type = LOGGING_LEVEL;
    rcy_replay_group_end(session);
    return OG_SUCCESS;
}

/*
 * Wrapper around the group replay body: while the _RCY_CHECK_GROUP_PAGES
 * diagnostic is on, arm the enter-page guard and check every page they touch.
 */
static status_t rcy_paral_replay_group(knl_session_t *session, rcy_bucket_t *bucket, log_context_t *ogx,
                                       rcy_paral_group_t *paral_group)
{
    rcy_group_guard_t guard;
    bool32 guarded = OG_FALSE;
    status_t status;

    if (bucket != NULL && session->kernel->attr.rcy_check_group_pages != 0 && db_dual_cluster_enabled(session)) {
        rcy_group_guard_begin(session, paral_group, &guard);
        guarded = OG_TRUE;
    }

    status = rcy_paral_replay_group_impl(session, bucket, ogx, paral_group);

    if (guarded) {
        rcy_group_guard_end(session, &guard);
    }
    return status;
}

status_t rcy_replay_group(knl_session_t *session, log_context_t *ogx, log_group_t *group)
{
    uint32 offset;
    log_entry_t *log = NULL;
    knl_session_t *se = session->kernel->sessions[SESSION_ID_KERNEL];
    pcn_verify_t log_pcns[KNL_MAX_PAGE_STACK_DEPTH] = { 0 };
    uint32 stack_depth = se->page_stack.depth;

    se->dtc_session_type = session->dtc_session_type;
    se->curr_lsn = group->lsn;
    offset = sizeof(log_group_t);
    se->rm->nolog_type = group->nologging_insert ? TABLE_LEVEL : LOGGING_LEVEL;
    if (rcy_rbp_fallback_required(se)) {
        se->rm->nolog_type = LOGGING_LEVEL;
        return OG_ERROR;
    }
    while (offset < LOG_GROUP_ACTUAL_SIZE(group)) {
        log = (log_entry_t *)((char *)group + offset);
        rcy_replay_entry(se, log, log_pcns, KNL_MAX_PAGE_STACK_DEPTH);
        if (rcy_rbp_fallback_required(se)) {
            rcy_unwind_page_stack(se, stack_depth);
            rcy_replay_group_end(se);
            se->rm->nolog_type = LOGGING_LEVEL;
            return OG_ERROR;
        }
        offset += log->size;
    }
    se->rm->nolog_type = LOGGING_LEVEL;
    rcy_replay_group_end(se);
    return OG_SUCCESS;
}

/* when RBP enabled, analyze standby redo log group, set page latest lsn to rbp aly item */
void rcy_analysis_group(knl_session_t *session, log_context_t *ogx, log_group_t *group)
{
    uint32 offset;
    log_entry_t *log = NULL;
    knl_session_t *se = session->kernel->sessions[SESSION_ID_KERNEL];

    if (SESSION_IS_LOG_ANALYZE(session)) {
        se = session;  // use aly session for log analysis
    }

    ogx->rbp_aly_lsn = group->lsn;
    se->curr_lsn = group->lsn;
    offset = sizeof(log_group_t);

    while (offset < LOG_GROUP_ACTUAL_SIZE(group)) {
        log = (log_entry_t *)((char *)group + offset);
        rcy_analysis_entry(se, log);
        offset += log->size;
    }
    rcy_replay_group_end(se);
}

static bool32 rcy_page_already_added(rcy_paral_group_t *paral_group, uint32 page_index, uint32 *inpage_slot)
{
    for (uint32 i = 0; i < paral_group->enter_count; i++) {
        if (page_index == paral_group->items[i].page_index) {
            *inpage_slot = paral_group->items[i].slot;
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static bool32 rcy_get_page_index(rcy_context_t *rcy_ctx, uint32 page, uint32 file, uint32 *index)
{
    uint32 page_index;
    uint32 page_list_idx;
    rcy_page_t *page_info = NULL;
    uint32 bucket_id = (file + HASH_SEED * page) * HASH_SEED % OG_RCY_MAX_PAGE_COUNT;
    rcy_page_bucket_t *bucket = &rcy_ctx->page_bucket[bucket_id];
    uint16 *bitmap = &rcy_ctx->page_bitmap[bucket_id / UINT16_BITS];
    uint16 map_idx = bucket_id % UINT16_BITS;

    if (!btree_get_bitmap(bitmap, map_idx)) {
        bucket->first = 0;
        bucket->count = 0;
        btree_set_bitmap(bitmap, map_idx);
    }

    page_index = bucket->first;
    for (uint32 i = 0; i < bucket->count; i++) {
        page_info = &rcy_ctx->page_list[page_index >> RCY_PAGE_LIST_MOD_BITLEN][page_index & PCY_PAGE_LIST_MOD_MASK];
        if (page_info->file == file && page_info->page == page) {
            *index = page_index;
            return OG_TRUE;
        }
        page_index = page_info->hash_next;
    }

    if (rcy_ctx->page_list_count >= RCY_PAGE_MAX_COUNT) {
        OG_LOG_RUN_ERR("rcy paral replay error, page list if full! page_limit:%u", RCY_PAGE_MAX_COUNT);
        knl_panic(0);
    }

    *index = rcy_ctx->page_list_count;
    page_list_idx = (*index) >> RCY_PAGE_LIST_MOD_BITLEN;
    if (!OG_BIT_TEST(rcy_ctx->page_list_bitmap, 1ULL << page_list_idx)) {
        rcy_ctx->page_list[page_list_idx] = (rcy_page_t *)malloc(sizeof(rcy_page_t) * RCY_PAGE_LIST_NUM_MAX);
        knl_panic_log(rcy_ctx->page_list[page_list_idx] != NULL, "alloc page_list failed.");
        OG_BIT_SET(rcy_ctx->page_list_bitmap, 1ULL << page_list_idx);
    }
    page_info = &rcy_ctx->page_list[(*index) >> RCY_PAGE_LIST_MOD_BITLEN][(*index) & PCY_PAGE_LIST_MOD_MASK];
    page_info->hash_next = bucket->first;
    bucket->count++;
    bucket->first = *index;
    rcy_ctx->page_list_count++;
    return OG_FALSE;
}

static void rcy_add_page(knl_session_t *session, rcy_page_t **pages, rcy_paral_group_t *paral_group,
                         rd_enter_page_t *rd, rcy_context_t *rcy)
{
    bool32 is_exist;
    uint32 index = 0;
    uint32 group_count = 0;
    uint32 page = rd->page;
    uint32 file = rd->file;
    uint32 slot = 0;
    rcy_page_t *now_page;
    rcy_paral_item_t *item = &paral_group->items[paral_group->enter_count];

    is_exist = rcy_get_page_index(rcy, page, file, &index);
    now_page = &pages[index >> RCY_PAGE_LIST_MOD_BITLEN][index & PCY_PAGE_LIST_MOD_MASK];
    item->page_index = index;
    item->next_bucket_id = OG_INVALID_ID16;
    if (is_exist) {
        if (rcy_page_already_added(paral_group, index, &slot)) {
            item->slot = slot;
            if (!db_dual_cluster_enabled(session)) {
                now_page->prev_enter = item;
            }
            paral_group->enter_count++;
            return;
        }

        if (db_dual_cluster_enabled(session)) {
            cm_spin_lock(&now_page->lock, NULL);
        }
        group_count = now_page->group_count;
        slot = group_count;
        now_page->group_count++;
        item->slot = slot;
        if (db_dual_cluster_enabled(session) && now_page->current_group < slot) {
            knl_panic_log(now_page->prev_enter != NULL,
                          "missing predecessor for page %u-%u slot %u current %u", page, file, slot,
                          now_page->current_group);
            now_page->prev_enter->next_bucket_id = (uint16)(paral_group->group->rmid % rcy->capacity);
        }
        now_page->prev_enter = item;
        if (db_dual_cluster_enabled(session)) {
            cm_spin_unlock(&now_page->lock);
        }
    } else {
        if (db_dual_cluster_enabled(session)) {
            now_page->lock = 0;
        }
        now_page->page = page;
        now_page->file = file;
        now_page->group_count = 1;
        now_page->current_group = 0;
        now_page->option = rd->options;
        now_page->gid = paral_group->id;
        now_page->prev_enter = item;
        item->slot = 0;
    }
    paral_group->enter_count++;
}

void rcy_record_batch_scn(log_entry_t *log, rcy_paral_group_t *paral_group)
{
    if (log->type == RD_TX_END) {
        rd_tx_end_t *rd_tx = (rd_tx_end_t *)log->data;
        paral_group->group_scn = MAX(paral_group->group_scn, rd_tx->scn);
        OG_LOG_DEBUG_INF("update scn %llu, rd_tx->scn %llu", paral_group->group_scn, rd_tx->scn);
    }

    if (log->type == RD_XA_PHASE1) {
        rd_xa_phase1_t *rd_xa = (rd_xa_phase1_t *)log->data;
        paral_group->group_scn = MAX(paral_group->group_scn, rd_xa->scn);
        OG_LOG_DEBUG_INF("update scn %llu, rd_tx->scn %llu", paral_group->group_scn, rd_xa->scn);
    }
    return;
}

static status_t rcy_group_buf_reserve(rcy_context_t *rcy, rcy_paral_group_t *paral_group, log_group_t *group)
{
    uint32 offset = sizeof(log_group_t);
    uint32 end = LOG_GROUP_ACTUAL_SIZE(group);
    uint32 enter_count = 0;

    if (rcy->group_buf_base == NULL || rcy->group_buf_size == 0 ||
        (uintptr_t)paral_group < (uintptr_t)rcy->group_buf_base) {
        OG_THROW_ERROR(ERR_INVALID_OPERATION, "invalid recovery group buffer bounds");
        return OG_ERROR;
    }
    uint64 used = (uint64)((uintptr_t)paral_group - (uintptr_t)rcy->group_buf_base);

    if (end < offset) {
        OG_THROW_ERROR(ERR_INVALID_OPERATION, "invalid recovery log group size");
        return OG_ERROR;
    }
    while (offset < end) {
        if (end - offset < LOG_ENTRY_SIZE) {
            OG_THROW_ERROR(ERR_INVALID_OPERATION, "incomplete recovery log entry");
            return OG_ERROR;
        }
        log_entry_t *log = (log_entry_t *)((char *)group + offset);
        if (log->size < LOG_ENTRY_SIZE || log->size > end - offset ||
            (RD_TYPE_IS_ENTER_PAGE(log->type) && log->size < LOG_ENTRY_SIZE + sizeof(rd_enter_page_t))) {
            OG_THROW_ERROR(ERR_INVALID_OPERATION, "invalid recovery log entry size");
            return OG_ERROR;
        }
        if (RD_TYPE_IS_ENTER_PAGE(log->type)) {
            enter_count++;
        }
        offset += log->size;
    }
    uint64 need = sizeof(rcy_paral_group_t) + (uint64)enter_count * sizeof(rcy_paral_item_t);
    if (used > rcy->group_buf_size || need > rcy->group_buf_size - used) {
        OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[RCY] group buffer exhausted: %llu used + %llu required, %llu available",
            used, need, rcy->group_buf_size);
        OG_THROW_ERROR(ERR_INVALID_OPERATION, "recovery group buffer exhausted");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t rcy_add_pages(knl_session_t *session, rcy_paral_group_t *paral_group, log_group_t *group, uint32 group_slot,
                   rcy_context_t *rcy, bool32 *logic, rcy_paral_group_t **next_group)
{
    rcy_page_t **pages = rcy->page_list;
    uint32 offset = sizeof(log_group_t);
    log_entry_t *log = NULL;
    rd_enter_page_t *rd = NULL;
    uint32 page_count = 0;

    OG_RETURN_IFERR(rcy_group_buf_reserve(rcy, paral_group, group));

    paral_group->group = group;
    paral_group->curr_enter_id = 0;
    paral_group->enter_count = 0;
    paral_group->tx_id = 0;
    paral_group->id = group_slot;
    paral_group->group_scn = 0;
    *logic = OG_FALSE;

    while (offset < LOG_GROUP_ACTUAL_SIZE(group)) {
        log = (log_entry_t *)((char *)group + offset);
        if (RD_TYPE_IS_ENTER_PAGE(log->type)) {
            rd = (rd_enter_page_t *)log->data;
            rcy_add_page(session, pages, paral_group, rd, rcy);
            page_count++;
        }
        if (log->type == RD_TX_END || log->type == RD_XA_PHASE1) {
            paral_group->tx_id = rcy->tx_end_count;
            paral_group->tx_next_bid = OG_INVALID_ID16;
            rcy->tx_end_count++;
            rcy_record_batch_scn(log, paral_group);
        }
        /*
         * Only the engine-inherent logical records keep the barrier path: they are replayed
         * by handlers (DDL, space/datafile management) whose effect is not bounded by the
         * enter-page set the standby can see, so a worker must not run one concurrently with
         * anything else.  The handler classes that d1bd362 added to this list (btree/pcrb
         * recycle, XA tail, rollback tail) are dispatched to the workers like any other group.
         */
        if (log->type == RD_LOGIC_OPERATION || log->type == RD_LOGIC_REP_ALL_DDL ||
            rcy_contain_spc_log(log->type)) {
            *logic = OG_TRUE;
        }
        offset += log->size;
    }

    knl_panic_log(page_count == paral_group->enter_count,
                  "the page_count is not equal to paral_group's enter_count, "
                  "panic info: page_count %u enter_count %u.",
                  page_count, paral_group->enter_count);
    *next_group = (rcy_paral_group_t *)(&paral_group->items[page_count]);
    return OG_SUCCESS;
}

static void rcy_release_lock_pages(knl_session_t *session, rcy_paral_group_t *paral_group);

/* Publish one group into a bucket ring (traditional FIFO enqueue). */
static void rcy_bucket_push(rcy_context_t *rcy, uint32 id, rcy_paral_group_t *paral_group)
{
    rcy_bucket_t *bucket = &rcy->bucket[id];
    uint32 free_slots;
    uint32 tail;
    timeval_t begin_time;
    uint64 sleep_time = 0;

    /* one slot of the ring is kept free so that head == tail means empty */
    free_slots = (bucket->head + bucket->count - bucket->tail - 1) % bucket->count;
    if (SECUREC_UNLIKELY(free_slots < 1)) {
        ELAPSED_BEGIN(begin_time);
        do {
            rcy->wait_stats_view[BUCKET_OVERFLOW_COUNT]++;
            cm_spin_sleep();
            free_slots = (bucket->head + bucket->count - bucket->tail - 1) % bucket->count;
        } while (free_slots < 1);
        ELAPSED_END(begin_time, sleep_time);
        bucket->rcy_stat.sleep_time_in_log_add_bucket += sleep_time;
    }

    cm_spin_lock(&bucket->lock, NULL);
    tail = bucket->tail;
    bucket->first[tail] = paral_group;
    tail++;
    if (SECUREC_UNLIKELY(tail == bucket->count)) {
        tail = 0;
    }
    bucket->tail = tail;
    cm_spin_unlock(&bucket->lock);
    bucket->rcy_stat.session_replay_log_group_count++;
}

void rcy_add_replay_bucket(rcy_paral_group_t *paral_group, rcy_context_t *rcy)
{
    uint32 id = paral_group->group->rmid % rcy->capacity;

    rcy_bucket_push(rcy, id, paral_group);
}

static void rcy_release_lock_pages(knl_session_t *session, rcy_paral_group_t *paral_group)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    rcy_page_t *page = NULL;
    uint32 i = 0;
    uint32 index = 0;

    for (i = 0; i < paral_group->enter_count; i++) {
        index = paral_group->items[i].page_index;
        page = &rcy->page_list[index >> RCY_PAGE_LIST_MOD_BITLEN][index & PCY_PAGE_LIST_MOD_MASK];

        if (db_dual_cluster_enabled(session)) {
            cm_spin_lock(&page->lock, NULL);
        }
        knl_panic_log(page->group_count >= page->current_group,
                      "the page's group_count is smaller than current_group,"
                      " panic info: page %u-%u group_count %u current_group %u",
                      page->page, page->file, page->group_count, page->current_group);
        if (page->current_group > paral_group->items[i].slot) {
            if (db_dual_cluster_enabled(session)) {
                cm_spin_unlock(&page->lock);
            }
            continue;
        }
        knl_panic_log(
            page->current_group == paral_group->items[i].slot,
            "page's current_group is not equal to paral_group's slot, panic info: page %u-%u current_group %u slot %u",
            page->page, page->file, page->current_group, paral_group->items[i].slot);
        page->current_group++;
        if (db_dual_cluster_enabled(session)) {
            cm_spin_unlock(&page->lock);
            rcy_wakeup_next(rcy, paral_group->items[i].next_bucket_id, index);
        }
    }
    paral_group->enter_count = 0;
}

status_t rcy_replay_logic_group(knl_session_t *session, rcy_paral_group_t *paral_group)
{
    knl_instance_t *kernel = session->kernel;
    log_context_t *ogx = &kernel->redo_ctx;
    rcy_context_t *rcy = &kernel->rcy_ctx;
    const rcy_sched_ops_t *ops = rcy_sched_ops(session);

    timeval_t begin_time;
    uint64 used_time;
    status_t status;

    ELAPSED_BEGIN(begin_time);
    for (uint32 j = 0; j < rcy->capacity; j++) {
        while (rcy->bucket[j].head != rcy->bucket[j].tail) {
            if (rcy_rbp_fallback_required(session)) {
                ELAPSED_END(begin_time, used_time);
                if (ops != NULL && ops->on_logic_group_wait != NULL) {
                    ops->on_logic_group_wait(session, used_time);
                }
                rcy_release_lock_pages(session, paral_group);
                return OG_ERROR;
            }
            cm_spin_sleep();
        }
    }
    ELAPSED_END(begin_time, used_time);
    if (ops != NULL && ops->on_logic_group_wait != NULL) {
        ops->on_logic_group_wait(session, used_time);
    }

    ELAPSED_BEGIN(begin_time);
    status = rcy_paral_replay_group(session, NULL, ogx, paral_group);
    if (status == OG_SUCCESS || rcy_rbp_fallback_required(session)) {
        rcy_release_lock_pages(session, paral_group);
    }
    ELAPSED_END(begin_time, used_time);
    if (ops != NULL && ops->on_logic_group_done != NULL) {
        ops->on_logic_group_done(session, used_time);
    }
    return status;
}

static status_t rcy_paral_replay_batch(knl_session_t *session, log_cursor_t *cursor, log_batch_t *batch)
{
    knl_instance_t *kernel = session->kernel;
    log_context_t *ogx = &kernel->redo_ctx;
    rcy_context_t *rcy = &kernel->rcy_ctx;
    log_group_t *group = NULL;
    bool32 logic = OG_FALSE;
    rcy_paral_group_t *next_paral_group = NULL;
    uint32 group_slot = rcy->curr_group_id;
    knl_session_t *redo_session = session->kernel->sessions[SESSION_ID_KERNEL];
    redo_session->dtc_session_type = session->dtc_session_type;

    rcy->group_buf_base = (char *)rcy->group_list;
    rcy->group_buf_size = OG_MAX_BATCH_SIZE;

    for (;;) {
        group = log_fetch_group(ogx, cursor);
        if (SECUREC_UNLIKELY(group == NULL)) {
            break;
        }
        // record curr replay lsn in redo_session when paral recovery, it will be used in rbp_page_verify
        // because redo_curr_lsn must >= page lsn during lrpl, if rbp_page_lsn > redo_curr_lsn, means rbp page can used
        redo_session->curr_lsn = group->lsn;
        OG_RETURN_IFERR(rcy_add_pages(session, rcy->curr_group, group, group_slot, rcy, &logic, &next_paral_group));
        group_slot++;
        rcy->curr_group_id = group_slot;
        cm_atomic_set(&rcy->preload_hwm, (int64)rcy->page_list_count);
        if (logic) {
            // redo log has logic log, must replay by order
            rcy->wait_stats_view[LOGIC_GROUP_COUNT]++;
            rcy_replay_logic_group(session, rcy->curr_group);
        } else {
            rcy_add_replay_bucket(rcy->curr_group, rcy);
        }
        DB_SET_LSN(session->kernel->lsn, group->lsn);
        rcy->curr_group = next_paral_group;
    }

    DB_SET_LFN(&ogx->lfn, batch->head.point.lfn);
    return OG_SUCCESS;
}

void rcy_init_log_cursor(log_cursor_t *cursor, log_batch_t *batch)
{
    char *ptr = (char *)batch + sizeof(log_batch_t);
    cursor->part_count = batch->part_count;
    knl_panic_log(batch->part_count > 0, "the batch's part_count is abnormal, panic info: part_count %u",
                  batch->part_count);
    knl_panic_log(batch->part_count <= OG_MAX_LOG_BUFFERS,
                  "the batch's part_count is more than max limit, panic info: part_count %u", batch->part_count);

    for (uint32 i = 0; i < batch->part_count; i++) {
        cursor->parts[i] = (log_part_t *)ptr;
        cursor->offsets[i] = sizeof(log_part_t);
        ptr = (ptr + cursor->parts[i]->size) + sizeof(log_part_t);
    }
}

status_t rcy_replay_batch(knl_session_t *session, log_batch_t *batch)
{
    knl_instance_t *kernel = session->kernel;
    log_context_t *ogx = &kernel->redo_ctx;
    rcy_context_t *rcy = &kernel->rcy_ctx;
    log_cursor_t cursor;

    rcy_init_log_cursor(&cursor, batch);
    if (rcy->paral_rcy) {
        OG_RETURN_IFERR(rcy_paral_replay_batch(session, &cursor, batch));
    } else {
        log_group_t *group = log_fetch_group(ogx, &cursor);
        while (group != NULL) {
            rcy_replay_group(session, ogx, group);
            DB_SET_LSN(session->kernel->lsn, group->lsn);
            group = log_fetch_group(ogx, &cursor);
        }
        DB_SET_LFN(&ogx->lfn, batch->head.point.lfn);
        if (KNL_RECOVERY_WITH_RBP(session->kernel)) {
            rbp_unsafe_redo_check(session);
        }
    }
    return OG_SUCCESS;
}

/* when RBP enabled, analyze standby redo log batch */
void rcy_analysis_batch(knl_session_t *session, log_batch_t *batch)
{
    knl_instance_t *kernel = session->kernel;
    log_context_t *ogx = &kernel->redo_ctx;
    rbp_aly_ctx_t *aly = &kernel->rbp_aly_ctx;
    log_cursor_t cursor;

    rcy_init_log_cursor(&cursor, batch);

    /* need set analysis lfn before analysis groups */
    DB_SET_LFN(&ogx->analysis_lfn, batch->head.point.lfn);

    log_group_t *group = log_fetch_group(ogx, &cursor);
    while (group != NULL) {
        rcy_analysis_group(session, ogx, group);

        if (aly->is_closing) {
            return;
        }
        group = log_fetch_group(ogx, &cursor);
    }
}

uint64 rcy_fetch_batch_lsn(knl_session_t *session, log_batch_t *batch)
{
    knl_instance_t *kernel = session->kernel;
    log_context_t *ogx = &kernel->redo_ctx;
    log_cursor_t cursor;

    rcy_init_log_cursor(&cursor, batch);

    log_group_t *group = log_fetch_group(ogx, &cursor);

    knl_panic_log(group != NULL, "the group is NULL.");
    return group->lsn;
}

bool32 rcy_validate_batch(log_batch_t *batch, log_batch_tail_t *tail)
{
    if (batch->head.magic_num == LOG_MAGIC_NUMBER && tail->magic_num == LOG_MAGIC_NUMBER &&
        batch->head.point.lfn == tail->point.lfn && batch->size != 0 && batch->raft_index != OG_INVALID_ID64) {
        return OG_TRUE;
    }
    return OG_FALSE;
}

static inline void rcy_next_file(knl_session_t *session, log_point_t *point, bool32 *need_more_log)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    reset_log_t *reset_log = &session->kernel->db.ctrl.core.resetlogs;
    database_t *db = &session->kernel->db;
    lrcv_context_t *lrcv = NULL;

    if (!db_dual_cluster_enabled(session)) {
        lrcv = lrcv_get_local_stream(session);
    }

    if ((db_dual_cluster_enabled(session) || !lrcv->wait_info.waiting) &&
        LOG_POINT_FILE_EQUAL(*point, ogx->files[ogx->curr_file].head)) {
        if (db_dual_cluster_enabled(session) && !DB_IS_PRIMARY(db) && !cm_dbs_is_enable_dbs()) {
            char name[OG_FILE_NAME_BUFFER_SIZE] = {0};
            if (!arch_get_archived_log_name(session, point->rst_id, point->asn + 1, ARCH_DEFAULT_DEST,
                                           name, sizeof(name), session->kernel->id)) {
                arch_set_archive_log_name(session, point->rst_id, point->asn + 1, ARCH_DEFAULT_DEST,
                                          name, sizeof(name), session->kernel->id);
            }
            if (cm_exist_device(arch_get_device_type(name), name)) {
                point->asn++;
                point->block_id = 0;
                *need_more_log = OG_TRUE;
                return;
            }
        }
        *need_more_log = (db->status != DB_STATUS_RECOVERY) && db->status != DB_STATUS_REDO_ANALYSIS;
    } else if (point->rst_id < reset_log->rst_id && point->asn == reset_log->last_asn &&
               (uint64)point->lfn == reset_log->last_lfn) {
        point->rst_id++;
        point->asn++;
        point->block_id = 0;
        *need_more_log = OG_TRUE;
    } else if (!SESSION_IS_LOG_ANALYZE(session) && session->kernel->rcy_ctx.loading_curr_file) {
        *need_more_log = OG_TRUE;
    } else if (SESSION_IS_LOG_ANALYZE(session) && session->kernel->rbp_aly_ctx.loading_curr_file) {
        *need_more_log = OG_TRUE;
    } else {
        point->asn++;
        point->block_id = 0;
        *need_more_log = OG_TRUE;
        OG_LOG_RUN_INF("[RCY] Move log point to [%u-%u/%u/%llu]", (uint32)point->rst_id, point->asn, point->block_id,
                       (uint64)point->lfn);
    }
}

static bool32 rcy_prepare_standby_batch(knl_session_t *session, log_point_t *point, log_batch_t *batch,
                                        bool32 *need_more_log)
{
    uint32 file_id;
    log_file_t *file = NULL;
    database_t *db = &session->kernel->db;
    reset_log_t *rst_log = &db->ctrl.core.resetlogs;

    if (point->rst_id >= rst_log->rst_id || batch->head.point.lfn <= rst_log->last_lfn) {
        return OG_TRUE;
    }

    /*
     * point->rst_id < rst_log->rst_id && batch->head.point.lfn > rst_log->last_lfn
     * We should reset file write_pos and update next batch point.
     */
    OG_LOG_RUN_INF("[RCY] find useless batch at point [%u-%u/%u/%llu] in %s recovery, rstlog [%u-%u/%llu]",
                   point->rst_id, point->asn, point->block_id, (uint64)point->lfn,
                   (db->status == DB_STATUS_RECOVERY) ? "rcy" : "lrpl", rst_log->rst_id, rst_log->last_asn,
                   rst_log->last_lfn);

    /* maxrst_id <= 2^18, cannot oveflow */
    file_id = log_get_id_by_asn(session, (uint32)point->rst_id, point->asn, NULL);
    if (file_id != OG_INVALID_ID32) {
        uint32 rst_id = (uint32)point->rst_id;
        uint32 asn = point->asn;

        file = session->kernel->redo_ctx.files + file_id;
        /*
         * log_get_id_by_asn returns holding S. log_flush_head takes X on this
         * latch, and X waits until shared_count drops. Release S first.
         */
        log_unlatch_file(session, file_id);
        cm_latch_x(&file->latch, session->id, NULL);
        if (file->head.rst_id == rst_id && file->head.asn == asn) {
            file->head.write_pos = (uint64)point->block_id * file->ctrl->block_size;
            file->head.rcy_off = 0;
            log_flush_head(session, file);
        }
        cm_unlatch(&file->latch, NULL);
    }

    rcy_next_file(session, point, need_more_log);

    return OG_FALSE;
}

static bool32 rcy_prepare_batch(knl_session_t *session, log_point_t *point, log_batch_t *batch, bool32 *need_more_log,
                                bool32 is_analysis)
{
    database_t *db = &session->kernel->db;
    log_context_t *ogx = &session->kernel->redo_ctx;
    rcy_context_t *rcy_ctx = &session->kernel->rcy_ctx;
    log_point_t max_lrp_point;
    uint64 valid_lfn;

    if (!DB_IS_PRIMARY(db) && db->status == DB_STATUS_RECOVERY && !DB_IS_RAFT_ENABLED(session->kernel)) {
        max_lrp_point = dtc_my_ctrl(session)->lrp_point;
        if (!rcy_ctx->is_demoting && log_cmp_point(&max_lrp_point, point) == 0) {
            *need_more_log = OG_FALSE;
            OG_LOG_RUN_INF("standby recover no need more log.core_lrp_point[%u-%u-%u-%llu]",
                           dtc_my_ctrl(session)->lrp_point.rst_id, dtc_my_ctrl(session)->lrp_point.asn,
                           dtc_my_ctrl(session)->lrp_point.block_id, (uint64)dtc_my_ctrl(session)->lrp_point.lfn);
            return OG_FALSE;
        } else {
            if (batch->head.magic_num != LOG_MAGIC_NUMBER || !LFN_IS_CONTINUOUS(batch->head.point.lfn, ogx->lfn)) {
                rcy_next_file(session, point, need_more_log);
                return OG_FALSE;
            }
            return rcy_prepare_standby_batch(session, point, batch, need_more_log);
        }
    }

    valid_lfn = is_analysis ? ogx->analysis_lfn : ogx->lfn;
    if (batch->head.magic_num != LOG_MAGIC_NUMBER || !LFN_IS_CONTINUOUS(batch->head.point.lfn, valid_lfn)) {
        rcy_next_file(session, point, need_more_log);
        return OG_FALSE;
    }

    if (DB_IS_PRIMARY(db)) {
        return OG_TRUE;
    }

    return rcy_prepare_standby_batch(session, point, batch, need_more_log);
}

status_t rcy_verify_checksum(knl_session_t *session, log_batch_t *batch)
{
    uint32 cks_level = session->kernel->attr.db_block_checksum;
    uint16 org_cks;
    uint32 new_cks;
    uint64 raft_index = 0;

    if (DB_IS_CHECKSUM_OFF(session) || batch->checksum == OG_INVALID_CHECKSUM) {
        return OG_SUCCESS;
    }

    if (DB_IS_RAFT_ENABLED(session->kernel)) {
        raft_index = batch->raft_index;
        batch->raft_index = OG_INVALID_ID64;
    }

    org_cks = batch->checksum;
    batch->checksum = OG_INVALID_CHECKSUM;
    new_cks = cm_get_checksum(batch, batch->size);
    batch->checksum = org_cks;
    if (org_cks != REDUCE_CKS2UINT16(new_cks)) {
        OG_LOG_RUN_ERR("invalid batch checksum.asn %u block_id %u lfn %llu rst_id %llu "
                       "size %u org_cks %u new_cks %u checksum level %s",
                       batch->head.point.asn, batch->head.point.block_id, (uint64)batch->head.point.lfn,
                       (uint64)batch->head.point.rst_id, batch->size, org_cks, REDUCE_CKS2UINT16(new_cks),
                       knl_checksum_level(cks_level));
        OG_THROW_ERROR(ERR_CHECKSUM_FAILED, "");
        return OG_ERROR;
    }
    if (DB_IS_RAFT_ENABLED(session->kernel)) {
        batch->raft_index = raft_index;
    }

    return OG_SUCCESS;
}

static bool32 rcy_pitr_replay_end(rcy_context_t *rcy, log_batch_t *batch, log_point_t *point, bool32 *need_more_log)
{
    if (batch->scn <= rcy->max_scn) {
        return OG_FALSE;
    }

    OG_LOG_RUN_INF("[RCY] pitr replay end at point [%u-%u/%u/%llu]", (uint32)point->rst_id, point->asn, point->block_id,
                   (uint64)point->lfn);
    if (point->block_id > 1) {
        point->asn = point->asn + 1;  // if block_id > 1, it means the half of current file has been replayed
    }
    *need_more_log = OG_FALSE;
    return OG_TRUE;
}

static status_t rcy_try_decrypt(knl_session_t *session, log_batch_t *batch, bool32 is_analysis)
{
    if (!batch->encrypted) {
        return OG_SUCCESS;
    }

    log_context_t *ogx = &session->kernel->redo_ctx;
    return log_decrypt(session, batch, ogx->logwr_cipher_buf, ogx->logwr_cipher_buf_size);
}

static void rcy_set_points(knl_session_t *session, log_point_t *point, bool32 is_analysis, bool32 paral_rcy)
{
    if (!paral_rcy) {
        ckpt_set_trunc_point(session, point);
    }
    log_reset_point(session, point);
}

status_t rcy_replay(knl_session_t *session, log_point_t *point, uint32 data_size_input, log_batch_t *batch,
                    uint32 block_size, bool32 *need_more_log, bool32 *replay_fail, bool32 is_analysis)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    log_batch_tail_t *tail = (log_batch_tail_t *)((char *)batch + batch->size - sizeof(log_batch_tail_t));
    uint32 data_size = data_size_input;
    bool32 first_batch = OG_TRUE;
    bool32 thread_closing = OG_FALSE;

    CM_SET_VALUE_IF_NOTNULL(replay_fail, OG_FALSE);

    if (data_size == 0) {
        rcy_next_file(session, point, need_more_log);
        return OG_SUCCESS;
    }

    while (data_size >= sizeof(log_batch_t)) {
        if (!rcy_prepare_batch(session, point, batch, need_more_log, is_analysis)) {
            CM_SET_VALUE_IF_NOTNULL(replay_fail, OG_TRUE);
            return OG_SUCCESS;
        }

        if (data_size < batch->space_size) {
            if (first_batch) {
                *need_more_log = OG_FALSE;
                CM_SET_VALUE_IF_NOTNULL(replay_fail, OG_TRUE);
                OG_LOG_RUN_ERR("recovery failed, invalid batch(%u,%u).", point->asn, point->block_id);
                return OG_SUCCESS;
            }
            *need_more_log = OG_TRUE;
            return OG_SUCCESS;
        }

        if (!LFN_IS_CONTINUOUS(batch->head.point.lfn, point->lfn)) {
            *need_more_log = OG_FALSE;
            CM_SET_VALUE_IF_NOTNULL(replay_fail, OG_TRUE);
            OG_LOG_RUN_ERR("recovery failed, invalid batch lfn(%llu:%llu).", (uint64)batch->head.point.lfn,
                           (uint64)point->lfn);
            return OG_SUCCESS;
        }

        if (rcy_pitr_replay_end(rcy, batch, point, need_more_log)) {
            return OG_SUCCESS;
        }

        if (db_terminate_lfn_reached(session, point->lfn)) {
            *need_more_log = OG_FALSE;
            OG_LOG_RUN_INF("[UPGRADE] recovery finished while lfn reach %llu", (uint64)point->lfn);
            return OG_SUCCESS;
        }

        if (!rcy_validate_batch(batch, tail)) {
            *need_more_log = OG_FALSE;
            CM_SET_VALUE_IF_NOTNULL(replay_fail, OG_TRUE);
            OG_LOG_RUN_ERR("recovery failed, invalid batch[%u-%u/%u] size %u head [%llu/%llu/%llu] tail [%llu/%llu]",
                           point->rst_id, point->asn, point->block_id, batch->size, batch->head.magic_num,
                           (uint64)batch->head.point.lfn, batch->raft_index, tail->magic_num, (uint64)tail->point.lfn);
            return OG_SUCCESS;
        }
        first_batch = OG_FALSE;
        if (rcy_verify_checksum(session, batch) != OG_SUCCESS) {
            *need_more_log = OG_FALSE;
            CM_SET_VALUE_IF_NOTNULL(replay_fail, OG_TRUE);
            OG_LOG_RUN_ERR("[RCY] recovery failed");
            return OG_SUCCESS;
        }
        if (rcy_try_decrypt(session, batch, is_analysis) != OG_SUCCESS) {
            *need_more_log = OG_FALSE;
            rcy->log_decrypt_failed = OG_TRUE;
            CM_SET_VALUE_IF_NOTNULL(replay_fail, OG_TRUE);
            OG_LOG_RUN_ERR("[RCY] recovery failed");
            return OG_SUCCESS;
        }

        log_point_t batch_start = *point;
        knl_scn_t previous_scn = session->kernel->redo_ctx.curr_scn;
        point->lfn = batch->head.point.lfn;
        point->block_id += batch->space_size / block_size;
        rcy->cur_pos += batch->space_size;
        session->kernel->redo_ctx.curr_scn = batch->scn;
        if (!DB_IS_PRIMARY(&session->kernel->db)) {
            log_reset_point(session, point);
        }

        if (rcy_replay_batch(session, batch) != OG_SUCCESS) {
            /* The batch was only partly dispatched; do not publish its end. */
            *point = batch_start;
            rcy->cur_pos -= batch->space_size;
            if (!DB_IS_PRIMARY(&session->kernel->db)) {
                log_reset_point(session, point);
            }
            /* Already published groups still refer to this batch's storage. */
            rcy_wait_replay_complete(session);
            session->kernel->redo_ctx.curr_scn = previous_scn;
            *need_more_log = OG_FALSE;
            CM_SET_VALUE_IF_NOTNULL(replay_fail, OG_TRUE);
            return OG_ERROR;
        }
        thread_closing = session->kernel->lrpl_ctx.is_closing;

        if (thread_closing) {
            rcy_wait_replay_complete(session);
            ckpt_set_trunc_point(session, point);
            return OG_SUCCESS;
        }
        data_size -= batch->space_size;
        OG_LOG_DEBUG_INF("[RCY] Replay log to [%u-%u/%u/%llu], scn %llu", (uint32)point->rst_id, point->asn,
                         point->block_id, (uint64)point->lfn, session->kernel->redo_ctx.curr_scn);

        rcy_set_points(session, point, is_analysis, rcy->paral_rcy);
        session->kernel->redo_ctx.curr_replay_point = *point;

        batch = (log_batch_t *)((char *)batch + batch->space_size);
        tail = (log_batch_tail_t *)((char *)batch + batch->size - sizeof(log_batch_tail_t));
    }

    *need_more_log = OG_TRUE;
    return OG_SUCCESS;
}

status_t rcy_analysis(knl_session_t *session, log_point_t *point, uint32 data_size, log_batch_t *batch,
                      uint32 block_size, bool32 *need_more_log)
{
    return rcy_replay(session, point, data_size, batch, block_size, need_more_log, NULL, OG_TRUE);
}

/* Only when doing auto block recover(page repair), we try to find archive log from backup */
static bool32 rcy_load_backup_arch(knl_session_t *session, uint32 asn, char *buf, uint32 buf_size)
{
    bak_context_t *ogx = &session->kernel->backup_ctx;
    bak_t *bak = &ogx->bak;
    char *path = bak->record.path;
    char file_name[OG_FILE_NAME_BUFFER_SIZE] = { 0 };
    errno_t ret;

    if (!(IS_BLOCK_RECOVER(session) || IS_FILE_RECOVER(session))) {
        return OG_FALSE;
    }

    /* when repairing data file to load arch from backupset, backupset with compress or enctyption is not supported */
    if (IS_FILE_RECOVER(session) && IS_ENCTYPT_OR_COMPRESS_BACKUPSET(bak)) {
        OG_THROW_ERROR(ERR_OPERATIONS_NOT_SUPPORT, "replaying log in backupset to repairing file",
                       "backupset with compress or enctyption");
        return OG_FALSE;
    }

    bak_generate_bak_file(session, path, BACKUP_ARCH_FILE, 0, asn, 0, file_name);

    if (cm_exist_device(cm_device_type(file_name), file_name)) {
        ret = strcpy_sp(buf, buf_size, file_name);
        knl_securec_check(ret);
        OG_LOG_DEBUG_INF("[ABR] find backup archive log %s", file_name);
        return OG_TRUE;
    }

    for (uint32 i = 0; i < bak->depend_num; i++) {
        path = bak->depends[i].file_dest;
        bak_generate_bak_file(session, path, BACKUP_ARCH_FILE, 0, asn, 0, file_name);
        if (cm_exist_device(cm_device_type(file_name), file_name)) {
            ret = strcpy_sp(buf, buf_size, file_name);
            knl_securec_check(ret);
            OG_LOG_DEBUG_INF("[ABR] find backup archive log %s", file_name);
            return OG_TRUE;
        }
    }

    return OG_FALSE;
}

static status_t rcy_init_compress(knl_session_t *session, arch_file_t *file)
{
    OG_LOG_RUN_INF("[RCY] arc compressed log %s", file->name);
    rcy_context_t *rcy_ctx = &session->kernel->rcy_ctx;
    rcy_ctx->cur_pos = 0;
    rcy_ctx->write_len = 0;
    rcy_ctx->cmp_file_offset = (int64)file->head.block_size;
    if (knl_compress_alloc(file->head.cmp_algorithm, &rcy_ctx->cmp_ctx, OG_FALSE) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (knl_compress_init(file->head.cmp_algorithm, &rcy_ctx->cmp_ctx, OG_FALSE) != OG_SUCCESS) {
        knl_compress_free(file->head.cmp_algorithm, &rcy_ctx->cmp_ctx, OG_FALSE);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t rcy_is_arch_compressed(arch_file_t *file, bool32 *is_compress)
{
    *is_compress = OG_FALSE;
    if (file->head.cmp_algorithm == COMPRESS_NONE) {
        return OG_SUCCESS;
    }
    if (file->head.cmp_algorithm != COMPRESS_ZSTD) {
        OG_LOG_RUN_ERR("arch compressed mode expected compress algorithm is zstd, actual is %s",
                       bak_compress_algorithm_name(file->head.cmp_algorithm));
        OG_THROW_ERROR(ERR_BACKUP_RESTORE, "recovery check arch compress algorithm",
                       "arch compressed mode expected compress algorithm is zstd, actual is zlib or lz4");
        return OG_ERROR;
    }
    *is_compress = OG_TRUE;
    return OG_SUCCESS;
}

status_t rcy_load_arch(knl_session_t *session, uint32 rst_id, uint32 asn, arch_file_t *file, bool32 *is_compress)
{
    char file_name[OG_FILE_NAME_BUFFER_SIZE];
    bak_t *bak = &session->kernel->backup_ctx.bak;
    device_type_t type = cm_device_type(file->name);
    bool32 is_dbstor = cm_dbs_is_enable_dbs();

    if (!arch_get_archived_log_name(session, rst_id, asn, ARCH_DEFAULT_DEST, file_name, OG_FILE_NAME_BUFFER_SIZE,
                                    session->kernel->id)) {
        if (is_dbstor) {
            if (arch_switch_archfile_trigger(session, OG_TRUE) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[BACKUP] faile switch archfile");
                return OG_ERROR;
            }
            if (!arch_get_archived_log_name(session, rst_id, asn, ARCH_DEFAULT_DEST, file_name,
                                            OG_FILE_NAME_BUFFER_SIZE, session->kernel->id)) {
                OG_LOG_RUN_ERR("[RECOVERY] failed to get archived log file[%u-%u]", rst_id, asn);
                return OG_ERROR;
            }
        } else {
            arch_set_archive_log_name(session, rst_id, asn, ARCH_DEFAULT_DEST, file_name, OG_FILE_NAME_BUFFER_SIZE,
                                      session->kernel->id);
            if (!cm_exist_device(type, file_name)) {
                if (BAK_IS_UDS_DEVICE(bak)) {
                    OG_LOG_RUN_ERR("[RECOVERY] failed to get archived log file[%u-%u]", rst_id, asn);
                    OG_THROW_ERROR(ERR_BACKUP_RESTORE, "repair", "because the lost of rcy point log");
                    return OG_ERROR;
                } else if (!rcy_load_backup_arch(session, asn, file_name, OG_FILE_NAME_BUFFER_SIZE)) {
                    OG_LOG_RUN_ERR("[RECOVERY] failed to get archived log file[%u-%u]", rst_id, asn);
                    return OG_ERROR;
                }
            }
        }
    }

    if (strcmp(file->name, file_name) == 0) {
        return rcy_is_arch_compressed(file, is_compress);
    }

    if (file->handle != OG_INVALID_HANDLE) {
        cm_close_device(type, &file->handle);
    }

    errno_t ret = strcpy_sp(file->name, OG_FILE_NAME_BUFFER_SIZE, file_name);
    knl_securec_check(ret);
    /* file->handle is closed in rcy_close_file */
    if (log_get_file_head(file->name, &file->head) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (log_verify_head_checksum(session, &file->head, file->name) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (rcy_is_arch_compressed(file, is_compress) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (cm_open_device(file->name, type, knl_arch_io_flag(session, *is_compress), &file->handle) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[RECOVERY] failed to open %s", file->name);
        return OG_ERROR;
    }

    if (!*is_compress) {
        return OG_SUCCESS;
    }

    return rcy_init_compress(session, file);
}

static void rcy_move_buf_data(rcy_context_t *rcy_ctx)
{
    if (rcy_ctx->cur_pos == 0) {
        return;
    }
    char *buf = rcy_ctx->read_buf.aligned_buf;
    uint32 data_len = rcy_ctx->write_len - rcy_ctx->cur_pos;
    if (data_len != 0) {
        errno_t ret = memmove_s(buf, (size_t)rcy_ctx->read_buf.buf_size, buf + rcy_ctx->cur_pos, data_len);
        knl_securec_check(ret);
    }
    rcy_ctx->cur_pos = 0;
    rcy_ctx->write_len = data_len;
}

static status_t rcy_deal_first_arch_file(rcy_context_t *rcy_ctx, log_point_t *point, knl_compress_t *cmp_ctx,
                                         arch_file_t *file)
{
    int64 targe_pos = point->block_id * file->head.block_size - file->head.block_size;
    aligned_buf_t *cmp_read_buf = &rcy_ctx->cmp_read_buf;
    aligned_buf_t *batch_buf = &rcy_ctx->read_buf;
    rcy_ctx->cur_arc_read_pos = 0;
    int32 read_size;
    for (;;) {
        OG_LOG_DEBUG_INF("[RECOVERY] seek log file %s to %lld", file->name, rcy_ctx->cmp_file_offset);
        if (cm_read_device_nocheck(cm_device_type(file->name), file->handle, rcy_ctx->cmp_file_offset,
                                   cmp_read_buf->aligned_buf, (int32)OG_ARC_COMPRESS_BUFFER_SIZE,
                                   &read_size) != OG_SUCCESS) {
            return OG_ERROR;
        }
        OG_LOG_DEBUG_INF("[RECOVERY] read log file %s with %d", file->name, read_size);

        if (read_size == 0) {
            knl_compress_free(file->head.cmp_algorithm, cmp_ctx, OG_FALSE);
            rcy_ctx->is_first_arch_file = OG_FALSE;
            rcy_ctx->write_len = 0;
            return OG_SUCCESS;
        }
        rcy_ctx->cmp_file_offset += read_size;
        knl_compress_set_input(file->head.cmp_algorithm, cmp_ctx, cmp_read_buf->aligned_buf, (uint32)read_size);
        OG_LOG_DEBUG_INF("[RECOVERY] read log file %s set input with %d", file->name, read_size);
        cmp_ctx->finished = OG_FALSE;
        while (!cmp_ctx->finished) {
            if (knl_decompress(file->head.cmp_algorithm, cmp_ctx, OG_FALSE, batch_buf->aligned_buf,
                               (uint32)batch_buf->buf_size) != OG_SUCCESS) {
                return OG_ERROR;
            }
            rcy_ctx->cur_arc_read_pos += cmp_ctx->write_len;
            OG_LOG_DEBUG_INF("[RECOVERY] decompress log file %s with %d to %u read %lld target pos %lld", file->name,
                             read_size, cmp_ctx->write_len, rcy_ctx->cur_arc_read_pos, targe_pos);
            if (rcy_ctx->cur_arc_read_pos >= targe_pos) {
                rcy_ctx->cmp_file_offset = rcy_ctx->cmp_file_offset - read_size + cmp_ctx->zstd_in_buf.pos;
                break;
            }
        }
        if (rcy_ctx->cur_arc_read_pos >= targe_pos) {
            break;
        }
    }
    /* len <= 64M, (uint32)size cannot overflow */
    uint32 len = (uint32)(rcy_ctx->cur_arc_read_pos - targe_pos);
    uint32 start = rcy_ctx->cmp_ctx.write_len - len;
    char *buf = rcy_ctx->read_buf.aligned_buf;
    errno_t ret = memmove_s(buf, (size_t)rcy_ctx->read_buf.buf_size, buf + start, len);
    rcy_ctx->write_len = len;
    knl_securec_check(ret);

    rcy_ctx->is_first_arch_file = OG_FALSE;
    return OG_SUCCESS;
}

static status_t rcy_load_arch_compressed_file(knl_session_t *session, log_point_t *point, uint32 *data_size,
                                              arch_file_t *arch_file)
{
    rcy_context_t *rcy_ctx = &session->kernel->rcy_ctx;
    knl_compress_t *cmp_ctx = &rcy_ctx->cmp_ctx;
    arch_file_t *file = &rcy_ctx->arch_file;
    aligned_buf_t *cmp_read_buf = &rcy_ctx->cmp_read_buf;
    aligned_buf_t *batch_buf = &rcy_ctx->read_buf;
    log_batch_t *batch = NULL;
    int32 read_size;

    if (rcy_ctx->is_first_arch_file) {
        if (cm_aligned_realloc(OG_MAX_BATCH_SIZE, "rcy", batch_buf) != OG_SUCCESS) {
            OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)OG_MAX_BATCH_SIZE, "rcy");
            return OG_ERROR;
        }
        if (rcy_deal_first_arch_file(rcy_ctx, point, cmp_ctx, file) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    rcy_move_buf_data(rcy_ctx);

    do {
        OG_LOG_DEBUG_INF("[RECOVERY] seek log file %s to %lld", file->name, rcy_ctx->cmp_file_offset);
        if (cm_read_device_nocheck(cm_device_type(file->name), file->handle, rcy_ctx->cmp_file_offset,
                                   cmp_read_buf->aligned_buf, (int32)OG_ARC_COMPRESS_BUFFER_SIZE,
                                   &read_size) != OG_SUCCESS) {
            return OG_ERROR;
        }
        OG_LOG_DEBUG_INF("[RECOVERY] read log file %s with %d", file->name, read_size);
        if (read_size == 0) {
            knl_compress_free(file->head.cmp_algorithm, cmp_ctx, OG_FALSE);
            *data_size = rcy_ctx->write_len;
            return OG_SUCCESS;
        }
        knl_compress_set_input(file->head.cmp_algorithm, cmp_ctx, cmp_read_buf->aligned_buf, (uint32)read_size);
        OG_LOG_DEBUG_INF("[RECOVERY] read log file %s set input with %d", file->name, read_size);
        if (knl_decompress(file->head.cmp_algorithm, cmp_ctx, OG_FALSE, batch_buf->aligned_buf + rcy_ctx->write_len,
                           (uint32)batch_buf->buf_size - rcy_ctx->write_len) != OG_SUCCESS) {
            return OG_ERROR;
        }
        OG_LOG_DEBUG_INF("[RECOVERY] decompress log file %s with %d to %u", file->name, read_size, cmp_ctx->write_len);
        rcy_ctx->cmp_file_offset = rcy_ctx->cmp_file_offset + cmp_ctx->zstd_in_buf.pos;
        rcy_ctx->write_len += cmp_ctx->write_len;
        *data_size = rcy_ctx->write_len;
        batch = (log_batch_t *)rcy_ctx->read_buf.aligned_buf;
    } while (*data_size < batch->space_size);
    return OG_SUCCESS;
}

static status_t rcy_load_arch_file(knl_session_t *session, log_point_t *point, uint32 *data_size, arch_file_t *file,
                            aligned_buf_t *align_buf)
{
    uint64 buf_size = (uint64)align_buf->buf_size;
    char *buf = align_buf->aligned_buf;

    if (file->head.write_pos < (uint64)point->block_id * file->head.block_size) {
        *data_size = 0;
        return OG_SUCCESS;
    }

    uint64 size = file->head.write_pos - (uint64)point->block_id * file->head.block_size;
    if (size > buf_size) {
        size = buf_size;
    }

    int64 offset = (int64)point->block_id * file->head.block_size;
    /* size <= buf_size, (int32)size cannot overflow */
    if (cm_read_device(cm_device_type(file->name), file->handle, offset, buf, (int32)size) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[RECOVERY] failed to read %s, offset %llu", file->name,
                       (uint64)point->block_id * file->head.block_size);
        rcy_close_file(session);
        return OG_ERROR;
    }

    *data_size = (uint32)size;

    return OG_SUCCESS;
}

status_t rcy_load_from_arch(knl_session_t *session, log_point_t *point, uint32 *data_size, arch_file_t *file,
                            aligned_buf_t *align_buf)
{
    rcy_context_t *rcy_ctx = &session->kernel->rcy_ctx;

    bool32 is_compress = OG_FALSE;
    if (rcy_load_arch(session, (uint32)point->rst_id, point->asn, file, &is_compress) != OG_SUCCESS) { /* max rst_id <=
                                                                                                          2^18, cannot
                                                                                                          overflow */
        rcy_close_file(session);
        return OG_ERROR;
    }

    if (point->block_id == 0) {
        point->block_id = 1;
    }

    if (is_compress) {
        if (rcy_load_arch_compressed_file(session, point, data_size, file) != OG_SUCCESS) {
            knl_compress_free(file->head.cmp_algorithm, &rcy_ctx->cmp_ctx, OG_FALSE);
            rcy_close_file(session);
            return OG_ERROR;
        }
    } else {
        if (rcy_load_arch_file(session, point, data_size, file, align_buf) != OG_SUCCESS) {
            rcy_close_file(session);
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

status_t rcy_load_from_online(knl_session_t *session, uint32 file_id, log_point_t *point, uint32 *data_size,
                              int32 *handle, aligned_buf_t *align_buf)
{
    uint64 size;
    uint64 buf_size = (uint64)align_buf->buf_size;
    log_context_t *ogx = &session->kernel->redo_ctx;
    log_file_t *file = &ogx->files[file_id];
    bak_t *bak = &session->kernel->backup_ctx.bak;
    char *buf = align_buf->aligned_buf;

    if (point->block_id == 0) {
        point->block_id = 1;
    }

    if (session->kernel->db.status == DB_STATUS_RECOVERY || session->kernel->db.status == DB_STATUS_REDO_ANALYSIS ||
        (bak->is_building && bak->record.attr.level == 1) || bak->record.is_repair) {
        size = (uint64)file->ctrl->size;
        if ((int64)point->block_id * file->ctrl->block_size + (int64)buf_size > file->ctrl->size) {
            size = (uint64)file->ctrl->size - (uint64)point->block_id * file->ctrl->block_size;
        }
    } else {
        size = file->head.write_pos - (uint64)point->block_id * file->ctrl->block_size;
    }

    if (size == 0) {
        *data_size = 0;
        log_unlatch_file(session, file_id);
        return OG_SUCCESS;
    }

    if (size > buf_size) {
        size = buf_size;
    }

    if (cm_open_device(file->ctrl->name, file->ctrl->type, knl_redo_io_flag(session), handle) != OG_SUCCESS) {
        log_unlatch_file(session, file_id);
        OG_LOG_RUN_ERR("[RECOVERY] failed to open %s", file->ctrl->name);
        return OG_ERROR;
    }
    /* size <= buf_size, (uint32)size cannot overflow */
    if (cm_read_device(file->ctrl->type, *handle, (int64)point->block_id * file->ctrl->block_size, buf, (uint32)size) !=
        OG_SUCCESS) {
        log_unlatch_file(session, file_id);
        OG_LOG_RUN_ERR("[RECOVERY] failed to read %s, offset %u", file->ctrl->name, point->block_id);
        cm_close_device(file->ctrl->type, handle);
        return OG_ERROR;
    }

    *data_size = (uint32)size;
    log_unlatch_file(session, file_id);
    return OG_SUCCESS;
}

static inline bool32 rcy_group_pages_preloaded(rcy_context_t *rcy, uint32 group_id)
{
    if (rcy->preload_proc_num == 0) {
        return OG_TRUE;
    }

    uint32 min = rcy->preload_info[0].group_id;
    for (uint32 i = 1; i < rcy->preload_proc_num; i++) {
        min = (min < rcy->preload_info[i].group_id) ? min : rcy->preload_info[i].group_id;
    }
    return (min > group_id);
}

/* Take the next group from this bucket in FIFO order (bucket head). */
static rcy_paral_group_t *rcy_bucket_pick(rcy_bucket_t *bucket)
{
    rcy_paral_group_t *ctrl = NULL;

    cm_spin_lock(&bucket->lock, NULL);
    if (SECUREC_UNLIKELY(bucket->head == bucket->tail)) {
        cm_spin_unlock(&bucket->lock);
        return NULL;
    }

    ctrl = bucket->first[bucket->head];
    cm_spin_unlock(&bucket->lock);
    return ctrl;
}

/* the group is done (replayed or abandoned): release its pages and publish it */
static void rcy_group_complete(knl_session_t *session, rcy_bucket_t *bucket, rcy_paral_group_t *ctrl)
{
    const rcy_sched_ops_t *ops = rcy_sched_ops(session);

    rcy_release_lock_pages(session, ctrl);
    if (ops != NULL && ops->on_group_complete != NULL) {
        ops->on_group_complete(session, ctrl->group_list_idx, 1);
    }

    /* no access to ctrl past this point: its record may be recycled by another batch */
    cm_spin_lock(&bucket->lock, NULL);
    knl_panic(bucket->head != bucket->tail);
    bucket->head = (bucket->head + 1) % bucket->count;
    cm_spin_unlock(&bucket->lock);
}

/* ===========================================================================
 * Page level parallel replay (standby): one parser thread, N replay workers.
 *
 * The parser cuts every log group into per-page fragments and pushes each fragment into
 * the SPSC ring of the worker that owns that page.  A page always maps to the same
 * worker, so a worker's FIFO order *is* "this page is replayed in LSN order" - the only
 * ordering rule this mode keeps.  No log byte is copied: a fragment is a descriptor
 * (group pointer + byte range) and the group stays alive in its batch slot until every
 * fragment of that slot has been applied.
 *
 * Contention rules: every ring has exactly one producer (the dispatcher) and one
 * consumer (its worker); head/tail/waiting of different workers never share a cache
 * line; workers never touch a shared counter, they only bump their own `applied`
 * watermark, and the dispatcher - the only thread that allocates and retires batch
 * slots - polls those watermarks to decide when a batch slot can be recycled.
 * =========================================================================== */

static inline uint32 rcy_pp_shard(rcy_context_t *rcy, uint32 file, uint32 page)
{
    uint32 hash = (file + HASH_SEED * page) * HASH_SEED;

    /* multiply-shift instead of a division: this runs once per page entry */
    return (uint32)(((uint64)hash * (uint64)rcy->pp.worker_num) >> 32);
}

/* the replay worker that owns this session, NULL when the session is not a worker */
static inline rcy_pp_worker_t *rcy_pp_worker_of(knl_session_t *session)
{
    rcy_pp_ctx_t *pp = &session->kernel->rcy_ctx.pp;
    uint32 id = session->rcy_pp_worker_id;

    if (!pp->on || id >= pp->worker_num || pp->worker[id].session != session) {
        return NULL;
    }
    return &pp->worker[id];
}

/* Grow/alloc parser shard tables to match live worker_num (up to OG_MAX_PARAL_RCY). */
void rcy_pp_batch_free_shard_slots(rcy_pp_batch_result_t *batch)
{
    uint32 i;

    if (batch == NULL) {
        return;
    }
    if (batch->shard_segs != NULL) {
        for (i = 0; i < batch->shard_slots; i++) {
            CM_FREE_PTR(batch->shard_segs[i]);
        }
    }
    CM_FREE_PTR(batch->shard_segs);
    CM_FREE_PTR(batch->shard_seg_count);
    CM_FREE_PTR(batch->shard_seg_capacity);
    batch->shard_slots = 0;
}

status_t rcy_pp_batch_ensure_shard_slots(rcy_pp_batch_result_t *batch, uint32 worker_num)
{
    rcy_pp_seg_t **segs;
    uint32 *counts;
    uint32 *caps;
    uint32 old;
    errno_t ret;

    if (batch == NULL || worker_num == 0 || worker_num > OG_MAX_PARAL_RCY) {
        return OG_ERROR;
    }
    if (batch->shard_slots >= worker_num && batch->shard_segs != NULL && batch->shard_seg_count != NULL &&
        batch->shard_seg_capacity != NULL) {
        return OG_SUCCESS;
    }

    old = batch->shard_slots;
    segs = (rcy_pp_seg_t **)realloc(batch->shard_segs, (size_t)worker_num * sizeof(rcy_pp_seg_t *));
    counts = (uint32 *)realloc(batch->shard_seg_count, (size_t)worker_num * sizeof(uint32));
    caps = (uint32 *)realloc(batch->shard_seg_capacity, (size_t)worker_num * sizeof(uint32));
    if (segs == NULL || counts == NULL || caps == NULL) {
        /* Leave prior pointers alone if realloc failed on a different vector; caller will
         * release the batch on prepare failure.  Stash whatever succeeded so free is safe. */
        if (segs != NULL) {
            batch->shard_segs = segs;
        }
        if (counts != NULL) {
            batch->shard_seg_count = counts;
        }
        if (caps != NULL) {
            batch->shard_seg_capacity = caps;
        }
        return OG_ERROR;
    }

    if (worker_num > old) {
        ret = memset_s(segs + old, (size_t)(worker_num - old) * sizeof(rcy_pp_seg_t *), 0,
                       (size_t)(worker_num - old) * sizeof(rcy_pp_seg_t *));
        knl_securec_check(ret);
        ret = memset_s(counts + old, (size_t)(worker_num - old) * sizeof(uint32), 0,
                       (size_t)(worker_num - old) * sizeof(uint32));
        knl_securec_check(ret);
        ret = memset_s(caps + old, (size_t)(worker_num - old) * sizeof(uint32), 0,
                       (size_t)(worker_num - old) * sizeof(uint32));
        knl_securec_check(ret);
    }

    batch->shard_segs = segs;
    batch->shard_seg_count = counts;
    batch->shard_seg_capacity = caps;
    batch->shard_slots = worker_num;
    return OG_SUCCESS;
}

/* parser thread body, defined with the multi parser dispatch below */
static void rcy_pp_parser_proc(thread_t *thread);

/*
 * Remember that page `ctrl` was changed by the group currently being replayed, so its lsn
 * can be written later with the lsn of *that* group and not with whatever group happens to
 * be running when the fragment ends.
 *
 * A page that is changed, left and entered again inside the same group must keep the lsn it
 * had when the group started, otherwise rd_enter_page_internal() sees redo_lsn <= page_lsn
 * and skips the second visit - that page then stays one pcn behind and the pcn verifier
 * panics.  So the lsn is written by rcy_pp_stamp_pending(), never here.
 */
void rcy_pp_note_changed_page(knl_session_t *session, buf_ctrl_t *ctrl)
{
    rcy_pp_worker_t *w = rcy_pp_worker_of(session);
    uint32 slot = session->changed_count - 1;

    if (w == NULL || session->changed_count == 0) {
        return;
    }
    /* buf_leave_page() has just appended this page to the session's changed list */
    if (SECUREC_UNLIKELY(slot >= RCY_PP_STAMP_MAX || session->changed_pages[slot] != ctrl)) {
        return;
    }
    w->stamps[slot] = session->curr_lsn;
}

/*
 * Write the lsn of every pending page of this worker.
 *
 * `below_lsn` flushes the pages changed by strictly older groups (called when a fragment of
 * a new group starts: nothing of the old group can reach that page again), `flush_all` flushes
 * everything (called at the end of the group's last fragment, and when the worker is drained).
 * Both are safe for the current group: a page of the running group is never stamped before
 * its last fragment is applied, so a page cannot look "already applied" to a later visit of
 * the same group.
 *
 * No shared DIAG counters here: 128 workers hitting the same pp fields dominated CPU in
 * profiling (false sharing on stamped_pages / stamp_carryovers).
 */
static void rcy_pp_stamp_pending(knl_session_t *session, rcy_pp_worker_t *w, uint64 below_lsn,
                                 bool32 flush_all)
{
    uint32 i;
    uint32 keep = 0;

    if (session->changed_count == 0) {
        return;
    }
    for (i = 0; i < session->changed_count; i++) {
        buf_ctrl_t *ctrl = session->changed_pages[i];
        uint64 lsn = w->stamps[i];

        if (!flush_all && lsn >= below_lsn) {
            session->changed_pages[keep] = ctrl;
            w->stamps[keep] = lsn;
            keep++;
            continue;
        }
        log_set_page_lsn_one(session, ctrl, lsn, session->curr_lfn);
    }
    session->changed_count = keep;
}

bool32 rcy_pp_enabled(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;

    /*
     * Standby only.  RBP needs the log group as the unit of work (it may abandon a group
     * half way and unwind it), so those instances stay on the legacy scheduler.
     */
    return (bool32)(kernel->attr.rcy_page_parallel != RCY_PAGE_PARALLEL_OFF && DB_IS_CLUSTER(session) &&
                    !ENABLE_PARA_LOG_FLUSH(session) &&
                    !KNL_RECOVERY_WITH_RBP(kernel) && db_dual_cluster_standby(session));
}

void rcy_pp_release(knl_session_t *session)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    rcy_pp_ctx_t *pp = &rcy->pp;
    uint32 i;

    if (pp->worker_num == 0) {
        return;
    }
    /* The pipeline is quiesced before release; now stop its control threads. */
    if (pp->parser_num > 0) {
        pp->parser_stop = 1;
        for (i = 0; i < pp->parser_num; i++) {
            if (pp->parser_thread[i].id != 0) {
                cm_notify_eventfd(&pp->parser_eventfd[i]);
                cm_close_thread(&pp->parser_thread[i]);
            }
        }
        pp->parser_num = 0;
    }
    /* All parser eventfds are initialized together, including prepare's failure path. */
    for (i = 0; i < RCY_PP_MAX_PARSERS; i++) {
        if (pp->parser_eventfd[i].efd != -1) {
            cm_release_eventfd(&pp->parser_eventfd[i]);
            pp->parser_eventfd[i].efd = -1;
            pp->parser_eventfd[i].epfd = -1;
        }
        if (pp->parser_arg[i].session != NULL) {
            g_knl_callback.release_knl_session(pp->parser_arg[i].session);
            pp->parser_arg[i].session = NULL;
        }
    }
    pp->on = OG_FALSE;
    for (i = 0; i < pp->worker_num; i++) {
        rcy_pp_worker_t *w = &pp->worker[i];

        /* the worker is stopped here: write the lsn of anything it left pending */
        if (w->session != NULL && w->session->changed_count > 0) {
            rcy_pp_stamp_pending(w->session, w, 0, OG_TRUE);
            rcy_pp_dirty_end(w->session);
        }
        /* workers are stopped here: release any page they still hold */
        if (w->session != NULL && w->session->page_stack.depth != 0) {
            OG_LOG_RUN_WAR("[RCY PP] worker %u still holds %u page(s) at close, unwinding",
                           i, w->session->page_stack.depth);
            rcy_unwind_page_stack(w->session, 0);
        }
        if (w->session != NULL) {
            w->session->rcy_pp_worker_id = RCY_PP_NO_WORKER;
        }
        if (w->eventfd.efd != -1) {
            cm_release_eventfd(&w->eventfd);
            w->eventfd.efd = -1;
            w->eventfd.epfd = -1;
        }
        w->applied = 0;
        w->waiting = 0;
        rcy->bucket[i].pp = NULL;
    }
    CM_FREE_PTR(pp->owner_key);
    CM_FREE_PTR(pp->owner_worker);
    pp->owner_slots = 0;
    CM_FREE_PTR(pp->events);
    pp->event_slots = 0;
    pp->event_head = 0;
    if (pp->batch_ring != NULL) {
        for (i = 0; i < pp->batch_ring_depth; i++) {
            rcy_pp_batch_result_t *batch = &pp->batch_ring[i].result;

            rcy_pp_batch_free_shard_slots(batch);
            CM_FREE_PTR(batch->groups);
            batch->group_capacity = 0;
            CM_FREE_PTR(batch->tasks);
            batch->group_count = 0;
            batch->task_count = 0;
            batch->task_capacity = 0;
        }
        CM_FREE_PTR(pp->batch_ring);
    }
    rcy_pp_buf_ring_fini(pp);
    pp->batch_ring_depth = 0;
    pp->worker_num = 0;
}

status_t rcy_pp_buf_ring_init(rcy_pp_ctx_t *pp, uint32 ring_mb)
{
    rcy_pp_buf_ring_t *ring = &pp->buf_ring;
    int64 bytes;
    errno_t ret;

    rcy_pp_buf_ring_fini(pp);
    if (ring_mb < RCY_PP_BUF_RING_MB_MIN) {
        ring_mb = RCY_PP_BUF_RING_MB_DEFAULT;
    } else if (ring_mb > RCY_PP_BUF_RING_MB_MAX) {
        ring_mb = RCY_PP_BUF_RING_MB_MAX;
    }
    bytes = (int64)ring_mb * (int64)RCY_PP_BUF_MB_BYTES;
    if (cm_aligned_malloc(bytes, "rcy pp buf ring", &ring->mem) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[RCY PP] failed to alloc buf ring %u MB", ring_mb);
        return OG_ERROR;
    }
    ring->base = ring->mem.aligned_buf;
    ring->capacity = (uint64)bytes;
    ring->alloc_head = 0;
    ring->free_tail = 0;
    ret = memset_s(ring->base, (size_t)bytes, 0, (size_t)bytes);
    knl_securec_check(ret);
    OG_LOG_RUN_INF("[RCY PP] buf ring ready: %u MB byte-granularity (capacity=%llu)",
                   ring_mb, (unsigned long long)ring->capacity);
    return OG_SUCCESS;
}

void rcy_pp_buf_ring_fini(rcy_pp_ctx_t *pp)
{
    rcy_pp_buf_ring_t *ring = &pp->buf_ring;

    if (ring->mem.aligned_buf != NULL) {
        cm_aligned_free(&ring->mem);
    }
    ring->base = NULL;
    ring->capacity = 0;
    ring->alloc_head = 0;
    ring->free_tail = 0;
}

bool32 rcy_pp_buf_ring_alloc(rcy_pp_ctx_t *pp, uint32 bytes, uint64 seq, rcy_pp_batch_span_t *span,
                             char **out)
{
    rcy_pp_buf_ring_t *ring = &pp->buf_ring;
    uint64 need;
    uint64 head;
    uint64 tail;
    uint64 inuse;
    uint64 free_b;
    uint64 off;
    uint64 to_end;
    uint64 grant;

    if (ring->base == NULL || ring->capacity == 0 || out == NULL || span == NULL || bytes == 0) {
        return OG_FALSE;
    }
    need = (uint64)bytes;
    if (need > ring->capacity) {
        /* Permanent: batch larger than ring; caller must not spin. */
        OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                             "[RCY PP] batch %u bytes > ring capacity %llu",
                             bytes, (unsigned long long)ring->capacity);
        return OG_FALSE;
    }

    head = __atomic_load_n(&ring->alloc_head, __ATOMIC_RELAXED);
    tail = __atomic_load_n(&ring->free_tail, __ATOMIC_ACQUIRE);
    inuse = head - tail;
    if (inuse > ring->capacity) {
        return OG_FALSE;
    }
    free_b = ring->capacity - inuse;
    off = head % ring->capacity;
    to_end = ring->capacity - off;

    /*
     * Empty ring with a mid-ring cursor: normalize to offset 0 so a large batch does not
     * charge (to_end + need) which can exceed capacity and deadlock the reader spin.
     */
    if (inuse == 0 && off != 0) {
        head -= off;
        __atomic_store_n(&ring->free_tail, head, __ATOMIC_RELAXED);
        __atomic_store_n(&ring->alloc_head, head, __ATOMIC_RELAXED);
        off = 0;
        to_end = ring->capacity;
        free_b = ring->capacity;
    }

    if (to_end < need) {
        /* Wrap: skip to_end pad bytes + need data bytes at ring start. */
        if (free_b < to_end + need) {
            return OG_FALSE;
        }
        grant = to_end + need;
        *out = ring->base;
        span->byte_begin = head;
        span->byte_count = grant;
        span->bytes = bytes;
        span->seq = seq;
        __atomic_store_n(&ring->alloc_head, head + grant, __ATOMIC_RELEASE);
    } else {
        if (free_b < need) {
            return OG_FALSE;
        }
        grant = need;
        *out = ring->base + (size_t)off;
        span->byte_begin = head;
        span->byte_count = grant;
        span->bytes = bytes;
        span->seq = seq;
        __atomic_store_n(&ring->alloc_head, head + grant, __ATOMIC_RELEASE);
    }

    return OG_TRUE;
}

void rcy_pp_buf_ring_free(rcy_pp_ctx_t *pp, const rcy_pp_batch_span_t *span)
{
    rcy_pp_buf_ring_t *ring = &pp->buf_ring;
    uint64 tail;

    if (ring->base == NULL || span == NULL || span->byte_count == 0) {
        return;
    }
    tail = __atomic_load_n(&ring->free_tail, __ATOMIC_RELAXED);
    if (tail != span->byte_begin) {
        OG_LOG_RUN_ERR("[RCY PP] buf ring free out of order: tail=%llu begin=%llu count=%llu seq=%llu",
                       (unsigned long long)tail, (unsigned long long)span->byte_begin,
                       (unsigned long long)span->byte_count, (unsigned long long)span->seq);
        return;
    }
    __atomic_store_n(&ring->free_tail, tail + span->byte_count, __ATOMIC_RELEASE);
}

void rcy_pp_buf_ring_abort(rcy_pp_ctx_t *pp, rcy_pp_batch_span_t *span)
{
    rcy_pp_buf_ring_t *ring = &pp->buf_ring;
    uint64 head;
    uint64 end;

    if (ring->base == NULL || span == NULL || span->byte_count == 0) {
        return;
    }
    head = __atomic_load_n(&ring->alloc_head, __ATOMIC_RELAXED);
    end = span->byte_begin + span->byte_count;
    if (head != end) {
        OG_LOG_RUN_ERR("[RCY PP] buf ring abort not at tip: head=%llu end=%llu begin=%llu count=%llu",
                       (unsigned long long)head, (unsigned long long)end,
                       (unsigned long long)span->byte_begin, (unsigned long long)span->byte_count);
        return;
    }
    __atomic_store_n(&ring->alloc_head, span->byte_begin, __ATOMIC_RELEASE);
    span->byte_count = 0;
    span->bytes = 0;
}

/*
 * PP logic path: build a transient paral_group on a heap arena sized to the group's
 * worst-case enter-page count, without touching the batch slot pool.
 */
status_t rcy_pp_replay_logic_group(knl_session_t *session, log_group_t *group)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    rcy_paral_group_t *paral = NULL;
    rcy_paral_group_t *next = NULL;
    bool32 logic = OG_FALSE;
    char *saved_base = rcy->group_buf_base;
    uint64 saved_size = rcy->group_buf_size;
    status_t status;
    uint32 max_items;
    uint64 need;
    char *arena = NULL;

    if (group == NULL) {
        return OG_ERROR;
    }
    if (LOG_GROUP_ACTUAL_SIZE(group) < sizeof(log_group_t)) {
        return OG_ERROR;
    }
    max_items = (LOG_GROUP_ACTUAL_SIZE(group) - sizeof(log_group_t)) / sizeof(log_entry_t);
    need = sizeof(rcy_paral_group_t) + (uint64)max_items * sizeof(rcy_paral_item_t);
    if (need < sizeof(rcy_paral_group_t)) {
        return OG_ERROR;
    }
    arena = (char *)malloc((size_t)need);
    if (arena == NULL) {
        OG_LOG_RUN_ERR("[RCY PP] failed to alloc logic group arena size=%llu", need);
        return OG_ERROR;
    }
    (void)memset_s(arena, (size_t)need, 0, (size_t)need);
    paral = (rcy_paral_group_t *)arena;
    rcy->group_buf_base = arena;
    rcy->group_buf_size = need;
    status = rcy_add_pages(session, paral, group, 0, rcy, &logic, &next);
    if (status == OG_SUCCESS) {
        paral->group_list_idx = OG_INVALID_ID32;
        paral->ddl_lsn_pitr = session->ddl_lsn_pitr;
        status = rcy_replay_logic_group(session, paral);
    }
    rcy->group_buf_base = saved_base;
    rcy->group_buf_size = saved_size;
    CM_FREE_PTR(arena);
    return status;
}

uint32 rcy_pp_parser_count(uint32 workers, uint32 requested)
{
    uint32 count = MIN(MAX(requested, RCY_PP_PARSERS_MIN), RCY_PP_MAX_PARSERS);
    return workers >= count ? count : RCY_PP_PARSERS_MIN;
}

status_t rcy_pp_prepare(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    rcy_context_t *rcy = &kernel->rcy_ctx;
    rcy_pp_ctx_t *pp = &rcy->pp;
    uint32 i;
    errno_t ret;

    if (pp->worker_num != 0) {
        /* A prior replay cycle is quiesced before this path re-enables the pipeline. */
        pp->on = OG_TRUE;
        return OG_SUCCESS;
    }
    if (rcy->capacity == 0 || rcy->capacity > OG_MAX_PARAL_RCY ||
        rcy->bucket[0].session == NULL) {
        OG_LOG_RUN_ERR("[RCY PP] invalid geometry: workers=%u", rcy->capacity);
        return OG_ERROR;
    }

    pp->worker_num = rcy->capacity;
    pp->parser_num = rcy_pp_parser_count(pp->worker_num, kernel->attr.rcy_pp_parsers);
    {
        uint32 batch_ring_depth = session->kernel->attr.rcy_pp_batch_ring_depth;

        if (batch_ring_depth < RCY_PP_BATCH_RING_DEPTH_MIN || batch_ring_depth > RCY_PP_BATCH_RING_DEPTH_MAX ||
            (batch_ring_depth & (batch_ring_depth - 1)) != 0) {
            batch_ring_depth = RCY_PP_BATCH_RING_DEPTH_DEFAULT;
        }
        pp->batch_ring_depth = batch_ring_depth;
    }
    {
        uint32 bend = session->kernel->attr.rcy_pp_batch_end_n;

        if (bend < RCY_PP_BATCH_END_N_MIN || bend > RCY_PP_BATCH_END_N_MAX) {
            bend = RCY_PP_BATCH_END_N_DEFAULT;
        }
        pp->batch_end_n = bend;
    }
    pp->deferred_lsn = 0;
    pp->deferred_scn = 0;
    pp->pub_seq = 0;
    pp->claim_seq = 0;
    pp->commit_seq = 0;
    pp->parser_stop = 0;
    pp->pipeline_error = OG_SUCCESS;
    for (i = 0; i < RCY_PP_MAX_PARSERS; i++) {
        pp->parser_eventfd[i].efd = -1;
        pp->parser_eventfd[i].epfd = -1;
        cm_init_eventfd(&pp->parser_eventfd[i]);
        pp->parser_arg[i].session = NULL;
    }
    for (i = 0; i < pp->worker_num; i++) {
        rcy_pp_worker_t *w = &pp->worker[i];

        (void)memset_s(w, sizeof(rcy_pp_worker_t), 0, sizeof(rcy_pp_worker_t));
        w->eventfd.efd = -1;
        w->eventfd.epfd = -1;
        cm_init_eventfd(&w->eventfd);
        w->shard = i;
        w->worker_id = i;
        w->session = rcy->bucket[i].session;
        w->session->rcy_pp_worker_id = i;
        w->session->changed_count = 0;
        w->task_next = 0;
        w->task_batch_seq = 0;
    }

    pp->batch_ring = (rcy_pp_batch_slot_t *)calloc(pp->batch_ring_depth, sizeof(rcy_pp_batch_slot_t));
    if (pp->batch_ring == NULL) {
        OG_LOG_RUN_ERR("[RCY PP] failed to allocate %u batch ring entries", pp->batch_ring_depth);
        rcy_pp_release(session);
        return OG_ERROR;
    }
    for (i = 0; i < pp->batch_ring_depth; i++) {
        rcy_pp_batch_slot_t *slot = &pp->batch_ring[i];

        slot->state = RCY_PP_BATCH_RETIRED;
        slot->result.seq = OG_INVALID_ID64;
        slot->result.slot = i;
        slot->result.publish_visible = OG_TRUE;
        if (rcy_pp_batch_ensure_shard_slots(&slot->result, pp->worker_num) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[RCY PP] failed to allocate parser shard tables for %u workers", pp->worker_num);
            rcy_pp_release(session);
            return OG_ERROR;
        }
    }
    /* page event ring: last RCY_PP_EVENT_SLOTS enters/leaves, dumped on a pcn mismatch */
    pp->event_slots = RCY_PP_EVENT_SLOTS;
    pp->events = (rcy_pp_event_t *)malloc((size_t)pp->event_slots * sizeof(rcy_pp_event_t));
    if (pp->events != NULL) {
        ret = memset_s(pp->events, (size_t)pp->event_slots * sizeof(rcy_pp_event_t), 0,
                       (size_t)pp->event_slots * sizeof(rcy_pp_event_t));
        knl_securec_check(ret);
    } else {
        pp->event_slots = 0;
    }
    pp->event_head = 0;
    pp->event_count = 0;
    /* page owner table (falsifier): a page may only ever be applied by one worker */
    pp->owner_slots = 1u << 17;
    pp->owner_key = (uint64 *)malloc((size_t)pp->owner_slots * sizeof(uint64));
    pp->owner_worker = (uint32 *)malloc((size_t)pp->owner_slots * sizeof(uint32));
    if (pp->owner_key == NULL || pp->owner_worker == NULL) {
        CM_FREE_PTR(pp->owner_key);
        CM_FREE_PTR(pp->owner_worker);
        pp->owner_slots = 0;
    } else {
        ret = memset_s(pp->owner_key, (size_t)pp->owner_slots * sizeof(uint64), 0,
                       (size_t)pp->owner_slots * sizeof(uint64));
        knl_securec_check(ret);
    }
    for (i = 0; i < pp->worker_num; i++) {
        rcy->bucket[i].pp = &pp->worker[i];
    }

    /* Reader publishes batches; parsers build batch-local tasks; workers own
     * SERIAL/BATCH_END. */
    for (i = 0; i < pp->parser_num; i++) {
        if (g_knl_callback.alloc_knl_session(OG_TRUE, (knl_handle_t *)&pp->parser_arg[i].session) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[RCY PP] failed to allocate parser session %u", i);
            rcy_pp_release(session);
            return OG_ERROR;
        }
        pp->parser_arg[i].session->dtc_session_type = session->dtc_session_type;
        pp->parser_ready[i] = 0;
        pp->parser_arg[i].rcy = rcy;
        pp->parser_arg[i].id = i;
        if (cm_create_thread(rcy_pp_parser_proc, 0, &pp->parser_arg[i], &pp->parser_thread[i]) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[RCY PP] failed to create parser thread %u", i);
            pp->parser_num = i;
            rcy_pp_release(session);
            return OG_ERROR;
        }
    }
    OG_LOG_RUN_INF("[RCY PP] task pipeline: reader, %u parsers, %u workers "
                   "(batch_ring_depth=%u batch_end_n=%u)",
                   pp->parser_num, pp->worker_num, pp->batch_ring_depth,
                   pp->batch_end_n);

    {
        uint32 ring_mb = kernel->attr.rcy_pp_buf_ring_mb;

        if (ring_mb < RCY_PP_BUF_RING_MB_MIN || ring_mb > RCY_PP_BUF_RING_MB_MAX) {
            ring_mb = RCY_PP_BUF_RING_MB_DEFAULT;
        }
        if (rcy_pp_buf_ring_init(pp, ring_mb) != OG_SUCCESS) {
            rcy_pp_release(session);
            return OG_ERROR;
        }
    }

    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    pp->on = OG_TRUE;
    OG_LOG_RUN_INF("[RCY PP] page parallel replay prepared: workers=%u "
                   "batch_slots=%u buf_ring_mb=%llu",
                   pp->worker_num, pp->batch_ring_depth,
                   (unsigned long long)(pp->buf_ring.capacity / (uint64)RCY_PP_BUF_MB_BYTES));
    return OG_SUCCESS;
}

void rcy_pp_quiesce(knl_session_t *session)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;

    if (rcy->pp.worker_num == 0) {
        rcy->pp.on = OG_FALSE;
        return;
    }
    if (rcy->pp.on) {
        rcy_pp_wait_pipeline(session);
        rcy_pp_drain(session);
        rcy->pp.on = OG_FALSE;
    }
}

/*
 * Fragment level page guard: while one fragment is applied, every page entered through
 * the buffer layer must be the page the fragment belongs to.  A violation means the
 * fragment's owner is not the only writer of that page - exactly the case that turns
 * "page = scheduling unit" into a PCN disorder.  Diagnostic only, enabled by
 * _RCY_CHECK_GROUP_PAGES.
 */
void rcy_pp_guard_begin(knl_session_t *session, uint32 file, uint32 page, uint32 worker, uint64 lsn)
{
    session->rcy_pp_guard_file = file;
    session->rcy_pp_guard_page = page;
    session->rcy_pp_guard_worker = worker;
    session->rcy_pp_guard_lsn = lsn;
    session->rcy_pp_guard_log_type = OG_INVALID_ID32;
    session->rcy_pp_guard_active = 1;
}

void rcy_pp_guard_end(knl_session_t *session)
{
    session->rcy_pp_guard_active = 0;
}

/* trace only: used for the inline (dispatcher thread) groups, see rcy_pp_guard_check_page */
void rcy_pp_guard_begin_trace(knl_session_t *session, uint32 worker, uint64 lsn)
{
    session->rcy_pp_guard_worker = worker;
    session->rcy_pp_guard_lsn = lsn;
    session->rcy_pp_guard_log_type = OG_INVALID_ID32;
    session->rcy_pp_guard_active = 2;
}

/* append one page event; the ring is only read when a pcn mismatch is reported */
static void rcy_pp_event_add_ex(knl_session_t *session, uint32 kind, uint32 file, uint32 page, uint32 pcn,
                                uint64 lsn)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    rcy_pp_ctx_t *pp = &rcy->pp;
    rcy_pp_event_t *ev;
    uint32 idx;

    /*
     * The event ring is a diagnostic; with the falsifier off it costs a shared atomic
     * increment plus a 40 byte store per page event (in the profile: ~8% of the worker
     * samples plus the atomic itself).  Only maintain it while _RCY_CHECK_GROUP_PAGES is on.
     */
    if (session->kernel->attr.rcy_check_group_pages == 0) {
        return;
    }
    if (pp->events == NULL) {
        return;
    }
    idx = (uint32)cm_atomic_inc((atomic_t *)&pp->event_head) - 1;
    pp->event_count++;
    ev = &pp->events[idx & (pp->event_slots - 1)];
    ev->lsn = (lsn == 0) ? session->curr_lsn : lsn;
    ev->file = file;
    ev->page = page;
    ev->log_type = kind;
    ev->worker = (session->rcy_pp_guard_active != 0) ? session->rcy_pp_guard_worker : session->rcy_pp_worker_id;
    ev->pcn = pcn;
}

static void rcy_pp_event_add(knl_session_t *session, uint32 kind, uint32 file, uint32 page, uint32 pcn)
{
    rcy_pp_event_add_ex(session, kind, file, page, pcn, 0);
}

/*
 * Record the moment a page's lsn is raised (kind 5).  Together with the "leave incremented the
 * pcn" events (kind 1) this shows whether a page ever gets its lsn raised without the matching
 * pcn increment - the signature of the pcn mismatch this mode used to hit.
 */
void rcy_pp_note_lsn_stamp(knl_session_t *session, uint32 file, uint32 page, uint64 new_lsn, uint32 pcn)
{
    if (session->kernel->attr.rcy_check_group_pages == 0) {
        return;
    }
    if (session->rcy_pp_guard_active == 0 && rcy_pp_worker_of(session) == NULL) {
        return;
    }
    rcy_pp_event_add_ex(session, 5, file, page, pcn, new_lsn);
}

void rcy_pp_note_leave(knl_session_t *session, uint32 file, uint32 page, uint32 pcn)
{
    if (session->rcy_pp_guard_active == 0) {
        return;
    }
    rcy_pp_event_add(session, 1, file, page, pcn);
}

/* The caller rate-limits the complete report before scanning the event ring. */
static void rcy_pp_event_dump(knl_session_t *session, uint32 file, uint32 page)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    rcy_pp_ctx_t *pp = &rcy->pp;
    uint32 head;
    uint32 i;
    uint32 printed = 0;

    if (pp->events == NULL) {
        return;
    }
    head = (uint32)pp->event_head;
    uint32 total = 0;
    uint32 last_pos = 0;
    bool32 have_last = OG_FALSE;

    for (i = 0; i < pp->event_slots; i++) {
        rcy_pp_event_t *ev = &pp->events[i];

        if (ev->page == page && ev->file == file && ev->lsn != 0) {
            total++;
            last_pos = i;
            have_last = OG_TRUE;
        }
    }
    OG_LOG_RUN_ERR("[RCY PP] page %u-%u has %u traced events in the ring (capacity %u)",
        file, page, total, pp->event_slots);
    if (have_last) {
        rcy_pp_event_t *ev = &pp->events[last_pos];
        OG_LOG_RUN_ERR("[RCY PP] oldest still traced: kind %u lsn %llu worker %u pcn %u",
            ev->log_type, (unsigned long long)ev->lsn, ev->worker, ev->pcn);
    }
    for (i = 0; i < pp->event_slots && printed < 32; i++) {
        uint32 pos = (head - 1 - i) & (pp->event_slots - 1);
        rcy_pp_event_t *ev = &pp->events[pos];

        if (ev->page != page || ev->file != file || ev->lsn == 0) {
            continue;
        }
        OG_LOG_RUN_ERR("[RCY PP] event[-%u]: kind %u lsn %llu worker %u pcn %u",
            i, ev->log_type, (unsigned long long)ev->lsn, ev->worker, ev->pcn);
        printed++;
    }
}

void rcy_pp_guard_set_log_type(knl_session_t *session, uint32 log_type)
{
    session->rcy_pp_guard_log_type = log_type;
}

void rcy_pp_guard_check_page(knl_session_t *session, page_id_t page_id)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;

    if (session->rcy_pp_guard_active == 0) {
        return;
    }
    /*
     * mode 2 = trace only (used around the inline/barrier groups that run on the
     * dispatcher thread): record the access so it shows up in the failing page's history,
     * but do not count it as a fragment violation.
     */
    if (session->rcy_pp_guard_active == 2) {
        rcy_pp_event_add(session, 3, (uint32)page_id.file, (uint32)page_id.page, 0);
        return;
    }
    if ((uint32)page_id.file == session->rcy_pp_guard_file &&
        (uint32)page_id.page == session->rcy_pp_guard_page) {
        return;
    }
    (void)__atomic_fetch_add(&rcy->pp.foreign_page_touches, 1, __ATOMIC_RELAXED);
    rcy_pp_event_add(session, 0, (uint32)page_id.file, (uint32)page_id.page, 0);
    OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
        "[RCY PP] fragment entered a foreign page: touched %u-%u, owned %u-%u, worker %u, log_type %u, lsn %llu, "
        "total %llu",
        (uint32)page_id.file, (uint32)page_id.page, session->rcy_pp_guard_file, session->rcy_pp_guard_page,
        session->rcy_pp_guard_worker, session->rcy_pp_guard_log_type,
        (unsigned long long)session->rcy_pp_guard_lsn,
        (unsigned long long)__atomic_load_n(&rcy->pp.foreign_page_touches, __ATOMIC_RELAXED));
}

/* page -> the first worker that applied a fragment for it; a second worker is a bug */
static void rcy_pp_owner_check(knl_session_t *session, rcy_pp_seg_t *seg, rcy_pp_worker_t *w)
{
    rcy_pp_ctx_t *pp = &session->kernel->rcy_ctx.pp;
    uint64 key;
    uint32 start;
    uint32 i;

    /*
     * Falsifier for "a page is only ever applied by one worker": a hash plus up to eight probes
     * per fragment, which the profile showed as 13% of the worker samples.  The mode does not
     * depend on it, so run it only while the diagnostic switch is on.
     */
    if (session->kernel->attr.rcy_check_group_pages == 0) {
        return;
    }
    if (seg->no_page != 0 || pp->owner_key == NULL || pp->owner_slots == 0) {
        return;
    }
    key = ((uint64)seg->file << 32) | (uint64)seg->page;
    if (key == 0) {
        return;
    }
    start = (uint32)((key * 0x9E3779B97F4A7C15ULL) >> (64 - 17));
    for (i = 0; i < 8; i++) {
        uint32 slot = (start + i) & (pp->owner_slots - 1);

        if (pp->owner_key[slot] == key) {
            if (pp->owner_worker[slot] != w->worker_id) {
                (void)__atomic_fetch_add(&pp->owner_conflicts, 1, __ATOMIC_RELAXED);
                OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                    "[RCY PP] page %u-%u applied by two workers: %u and %u, total %llu",
                    seg->file, seg->page, pp->owner_worker[slot], w->worker_id,
                    (unsigned long long)__atomic_load_n(&pp->owner_conflicts, __ATOMIC_RELAXED));
            }
            return;
        }
        if (pp->owner_key[slot] == 0) {
            pp->owner_key[slot] = key;
            pp->owner_worker[slot] = w->worker_id;
            return;
        }
    }
}

/* Admit one complete diagnostic report per 20 seconds across all replay workers. */
static bool32 rcy_pp_pcn_report_allowed(void)
{
    static atomic_t next_report_us = 0;
    int64 now = cm_monotonic_now();
    int64 next = cm_atomic_get(&next_report_us);

    if (now < next) {
        return OG_FALSE;
    }
    return cm_atomic_cas(&next_report_us, next, now + 20 * MICROSECS_PER_SECOND_LL);
}

/* Print genuine PCN mismatches before the authoritative verifier runs. */
static void rcy_pp_pcn_precheck(knl_session_t *session, rcy_pp_worker_t *w, log_entry_t *log)
{
    rcy_pp_ctx_t *pp = &session->kernel->rcy_ctx.pp;
    uint32 depth = session->page_stack.depth;
    uint32 i;

    if (depth == 0 || session->curr_page_ctrl == NULL) {
        return;
    }
    /* Match rcy_replay_pcn_verify(): skipped redo must not trigger diagnostics. */
    pcn_verify_t log_pcn = w->pcn_stack[depth - 1];
    if (log_pcn.skip || rcy_pcn_verify_skip_page(session, &log_pcn) ||
        (DB_IS_OPEN(session) && (log->type == RD_TX_END || log->type == RD_XA_PHASE1) &&
         session->page_stack.is_skip[depth - 1])) {
        return;
    }
    if (!rcy_pcn_verifiable(session, log)) {
        return;
    }
    if (w->pcn_stack[depth - 1].pcn == 0 ||
        w->pcn_stack[depth - 1].pcn == session->curr_page_ctrl->page->pcn) {
        return;
    }
    (void)__atomic_fetch_add(&pp->pcn_precheck_hits, 1, __ATOMIC_RELAXED);
    if (!rcy_pp_pcn_report_allowed()) {
        return;
    }
    OG_LOG_RUN_ERR("[RCY PP] pcn will mismatch: worker %u depth %u top %u-%u stack_top_pcn %u page_pcn %u "
        "page_lsn %llu curr_lsn %llu is_skip %u skip_reason %u "
        "entry_type %u lsn %llu fragment_page %u-%u, total %llu",
        w->worker_id, depth, (uint32)session->curr_page_ctrl->page_id.file,
        (uint32)session->curr_page_ctrl->page_id.page, w->pcn_stack[depth - 1].pcn,
        (uint32)session->curr_page_ctrl->page->pcn,
        (unsigned long long)session->curr_page_ctrl->page->lsn,
        (unsigned long long)session->curr_lsn,
        (uint32)session->page_stack.is_skip[depth - 1],
        session->rcy_pp_skip_reason[depth - 1], (uint32)log->type,
        (unsigned long long)session->curr_lsn, session->rcy_pp_guard_file, session->rcy_pp_guard_page,
        (unsigned long long)__atomic_load_n(&pp->pcn_precheck_hits, __ATOMIC_RELAXED));
    for (i = 0; i < depth; i++) {
        buf_ctrl_t *ctrl = session->page_stack.pages[i];

        if (ctrl == NULL) {
            continue;
        }
        OG_LOG_RUN_ERR("[RCY PP] page stack[%u]: %u-%u pcn %u expected_pcn %u "
            "page_lsn %llu is_skip %u skip_reason %u",
            i, (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page, (uint32)ctrl->page->pcn,
            w->pcn_stack[i].pcn, (unsigned long long)ctrl->page->lsn,
            (uint32)session->page_stack.is_skip[i], session->rcy_pp_skip_reason[i]);
    }
    rcy_pp_event_dump(session, (uint32)session->curr_page_ctrl->page_id.file,
                      (uint32)session->curr_page_ctrl->page_id.page);
}

static void rcy_pp_apply_segment(knl_session_t *session, rcy_pp_seg_t *seg, rcy_pp_worker_t *w)
{
    char *entry = (char *)seg->group + seg->entry_off;
    uint32 consumed = 0;
    uint32 stack_depth = session->page_stack.depth;
    bool32 guarded = (bool32)(session->kernel->attr.rcy_check_group_pages != 0 && seg->no_page == 0);

    /*
     * Group end marker (this worker got fragments of the group but not its last one): the
     * group is fully applied for the pages of this worker, so write their lsn and hand them
     * to the checkpoint thread.  There is no entry to replay.
     */
    if (SECUREC_UNLIKELY(seg->barrier != 0)) {
        rcy_pp_stamp_pending(session, w, 0, OG_TRUE);
        rcy_pp_dirty_end(session);
        return;
    }
    /*
     * Nothing of an older group can reach its pages any more (the worker applies fragments in
     * log order), so their lsn may be written now, with the lsn of the group that changed them.
     */
    rcy_pp_stamp_pending(session, w, seg->lsn, OG_FALSE);
    session->curr_lsn = seg->lsn;
    session->rm->nolog_type = (nologing_type_t)seg->nolog_type;
    if (guarded) {
        rcy_pp_guard_begin(session, seg->file, seg->page, w->worker_id, seg->lsn);
        rcy_pp_event_add(session, 2, seg->file, seg->page, 0);
    }
    rcy_pp_owner_check(session, seg, w);
    while (consumed < seg->entry_len) {
        log_entry_t *log = (log_entry_t *)(entry + consumed);

        if (guarded) {
            rcy_pp_guard_set_log_type(session, log->type);
        }
        /*
         * The leave handler decides whether the page's pcn is incremented:
         * rd_leave_page() calls buf_leave_page(changed) only when
         * (!is_skip || soft_damage) && changed, and is_skip comes from the *current*
         * top of the page stack.  Record the decision inputs so a page that ends up one
         * pcn behind can be traced back to the exact leave that did not increment it.
         */
        if (guarded && RD_TYPE_IS_LEAVE_PAGE(log->type)) {
            uint32 depth = session->page_stack.depth;
            bool32 changed = *(bool32 *)log->data;
            bool32 skip = (depth > 0) ? session->page_stack.is_skip[depth - 1] : OG_FALSE;
            buf_ctrl_t *ctrl = (depth > 0) ? session->page_stack.pages[depth - 1] : NULL;

            rcy_pp_event_add(session, 4, (ctrl == NULL) ? 0 : (uint32)ctrl->page_id.file,
                             (ctrl == NULL) ? 0 : (uint32)ctrl->page_id.page,
                             (uint32)((skip ? 1u : 0u) | (changed ? 2u : 0u)));
            if (skip || !changed) {
                (void)__atomic_fetch_add(&session->kernel->rcy_ctx.pp.leave_no_increment, 1,
                                         __ATOMIC_RELAXED);
                OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                    "[RCY PP] leave without pcn: page %u-%u depth %u skip %u changed %u worker %u redo_lsn %llu "
                    "page_lsn %llu pcn %u skip_reason %u, total %llu",
                    (depth > 0) ? (uint32)ctrl->page_id.file : 0, (depth > 0) ? (uint32)ctrl->page_id.page : 0,
                    depth, (uint32)skip, (uint32)changed, w->worker_id,
                    (unsigned long long)seg->lsn,
                    (unsigned long long)((depth > 0) ? session->rcy_pp_page_lsn[depth - 1] : 0),
                    (depth > 0) ? (uint32)ctrl->page->pcn : 0,
                    (depth > 0) ? session->rcy_pp_skip_reason[depth - 1] : 0,
                    (unsigned long long)__atomic_load_n(&session->kernel->rcy_ctx.pp.leave_no_increment,
                                                        __ATOMIC_RELAXED));
            }
        }
        rcy_pp_pcn_precheck(session, w, log);
        rcy_replay_entry(session, log, w->pcn_stack, KNL_MAX_PAGE_STACK_DEPTH);
        consumed += log->size;
    }
    if (guarded) {
        rcy_pp_guard_end(session);
    }
    /*
     * A fragment may legitimately end with a non zero page stack depth: the page on top is
     * latched by the enclosing fragment (nested latches are cut by stack top), and its
     * leave comes in a later fragment of the same group.  Only count it; rcy_pp_drain()
     * checks that the stack is empty again once every fragment has been applied.
     */
    if (SECUREC_UNLIKELY(session->page_stack.depth != stack_depth)) {
        w->nested_fragments++;
    }
    session->rm->nolog_type = LOGGING_LEVEL;
    if (seg->last_of_group != 0) {
        /*
         * Last fragment of the group: every page this group changed is done, whatever worker
         * changed it (a worker only ever holds its own pages), so the rest of this worker's
         * pending pages can be written now.
         */
        rcy_pp_stamp_pending(session, w, 0, OG_TRUE);
        /*
         * The pages are handed to the checkpoint thread only here, never while a lsn of a page
         * is still unwritten: a page that reaches disk with a lsn older than the redo it
         * already contains would be replayed again after a restart, and the pcn verifier would
         * then panic on the page it finds already advanced.
         */
        rcy_pp_dirty_end(session);
    }
}

void rcy_pp_task_wake_workers(rcy_pp_ctx_t *pp)
{
    uint32 i;

    for (i = 0; i < pp->worker_num; i++) {
        rcy_pp_worker_t *w = &pp->worker[i];

        if (__atomic_load_n(&w->waiting, __ATOMIC_ACQUIRE) != 0) {
            cm_notify_eventfd(&w->eventfd);
        }
    }
}

uint32 rcy_pp_task_arrive(rcy_pp_ctx_t *pp, rcy_pp_task_t *task)
{
    uint32 prev = __atomic_fetch_add(&task->arrive_cnt, 1, __ATOMIC_ACQ_REL);

    /* SERIAL participants park while waiting for all arrivals.  BATCH_PASS/END never
     * arrive here: workers continue immediately and the last depart finalizes. */
    /* Only the final arrival makes the rendezvous condition true. Earlier
     * arrivals must not wake participants that still cannot proceed. */
    if (task->type == RCY_PP_TASK_SERIAL && prev + 1 == task->worker_num) {
        rcy_pp_task_wake_workers(pp);
    }
    return prev;
}

void rcy_pp_task_wait_done(rcy_pp_ctx_t *pp, rcy_pp_task_t *task, knl_session_t *session)
{
    rcy_pp_worker_t *w = &pp->worker[session->rcy_pp_worker_id];

    while (__atomic_load_n(&task->state, __ATOMIC_ACQUIRE) != RCY_PP_TASK_DONE) {
        if (__atomic_load_n(&pp->pipeline_error, __ATOMIC_ACQUIRE) != OG_SUCCESS) {
            return;
        }
        __atomic_store_n(&w->waiting, 1, __ATOMIC_RELEASE);
        if (__atomic_load_n(&task->state, __ATOMIC_ACQUIRE) != RCY_PP_TASK_DONE) {
            cm_timedwait_eventfd(&w->eventfd, 1);
        }
        __atomic_store_n(&w->notified, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&w->waiting, 0, __ATOMIC_RELEASE);
    }
}

void rcy_pp_task_complete(rcy_pp_ctx_t *pp, rcy_pp_task_t *task)
{
    __atomic_store_n(&task->state, RCY_PP_TASK_DONE, __ATOMIC_RELEASE);
    rcy_pp_task_wake_workers(pp);
}

void rcy_sched_register_ops(knl_session_t *session, const rcy_sched_ops_t *ops)
{
    session->kernel->rcy_ctx.ops = ops;
}

/*
 * Publish the applied LSN watermark through the registered hook.  A zero watermark
 * carries no information (the implementations skip it too), so keep the guard here
 * and stay silent when no orchestrator is registered.
 */
static void rcy_sched_publish_lsn(knl_session_t *session, uint64 lsn)
{
    const rcy_sched_ops_t *ops = session->kernel->rcy_ctx.ops;

    if (ops != NULL && ops->publish_lsn != NULL && lsn != 0) {
        ops->publish_lsn(session, lsn);
    }
}

/*
 * Apply the logic group a SERIAL task carries.  PP keeps no persistent
 * rcy_paral_group_t, so the group is replayed straight from log_group_t; the LSN
 * covering it is published through the hook.
 */
static status_t rcy_pp_commit_inline(knl_session_t *session, rcy_pp_group_result_t *result,
                                     uint64 *published_lsn)
{
    rcy_sched_publish_lsn(session, *published_lsn);

    /* Page-parallel: apply logic from log_group_t without group_list / persistent paral_group. */
    rcy_pp_guard_begin_trace(session, 0xFFFF, result->group->lsn);
    if (rcy_pp_replay_logic_group(session, result->group) != OG_SUCCESS) {
        rcy_pp_guard_end(session);
        return OG_ERROR;
    }
    rcy_pp_guard_end(session);
    *published_lsn = result->group->lsn;
    return OG_SUCCESS;
}

/*
 * TASK sched barriers on workers (no coordinator):
 *   SERIAL      - only place workers rendezvous: first arriver owns inline replay after
 *                 all have arrived; others wait_done
 *   BATCH_PASS  - no sync: each worker stamps/marks and continues; last depart updates
 *                 deferred LSN/SCN and retires the slot
 *   BATCH_END   - like PASS, but last depart also publishes kernel LSN/SCN
 */
void rcy_pp_task_barrier_step(knl_session_t *session, rcy_pp_task_t *task)
{
    rcy_pp_ctx_t *pp = &session->kernel->rcy_ctx.pp;
    rcy_pp_worker_t *w;
    rcy_pp_batch_slot_t *batch_slot;
    uint32 prev;

    if (session->rcy_pp_worker_id >= pp->worker_num) {
        __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
        return;
    }
    /* Fences never rendezvous here; see rcy_pp_task_depart. */
    if (task->type != RCY_PP_TASK_SERIAL) {
        return;
    }
    w = &pp->worker[session->rcy_pp_worker_id];
    if (task->batch_slot >= pp->batch_ring_depth) {
        __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
        return;
    }
    batch_slot = &pp->batch_ring[task->batch_slot];
    if (batch_slot->seq != task->batch_seq ||
        __atomic_load_n(&batch_slot->state, __ATOMIC_ACQUIRE) != RCY_PP_BATCH_PUBLISHED) {
        __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
        return;
    }
    prev = rcy_pp_task_arrive(pp, task);

    {
        bool32 is_owner = (prev == 0);

        while (__atomic_load_n(&task->arrive_cnt, __ATOMIC_ACQUIRE) < task->worker_num) {
            if (__atomic_load_n(&pp->pipeline_error, __ATOMIC_ACQUIRE) != OG_SUCCESS) {
                if (is_owner) {
                    rcy_pp_task_complete(pp, task);
                } else {
                    rcy_pp_task_wait_done(pp, task, session);
                }
                return;
            }
            __atomic_store_n(&w->waiting, 1, __ATOMIC_RELEASE);
            if (__atomic_load_n(&task->arrive_cnt, __ATOMIC_ACQUIRE) < task->worker_num) {
                cm_timedwait_eventfd(&w->eventfd, 1);
            }
            __atomic_store_n(&w->notified, 0, __ATOMIC_RELEASE);
            __atomic_store_n(&w->waiting, 0, __ATOMIC_RELEASE);
        }

        if (is_owner) {
            rcy_pp_batch_result_t *batch = task->batch;
            rcy_pp_group_result_t *result;
            uint64 committed_lsn = 0;
            status_t status;

            if (batch == NULL || task->group_begin >= batch->group_count) {
                __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
                rcy_pp_task_complete(pp, task);
                return;
            }
            result = &batch->groups[task->group_begin];
            batch_slot->batch_scn = MAX(batch_slot->batch_scn, result->scn);
            status = rcy_pp_commit_inline(session, result, &committed_lsn);

            if (status != OG_SUCCESS) {
                __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
            }
            rcy_pp_task_complete(pp, task);
        } else {
            rcy_pp_task_wait_done(pp, task, session);
        }
    }
}

/*
 * Last worker to leave a BATCH_PASS / BATCH_END fence: retire the slot and update
 * (or publish) the LSN/SCN watermark.  Early workers never wait here.
 */
static void rcy_pp_task_fence_finalize(knl_session_t *session, rcy_pp_task_t *task)
{
    rcy_pp_ctx_t *pp = &session->kernel->rcy_ctx.pp;
    const rcy_sched_ops_t *ops = session->kernel->rcy_ctx.ops;
    rcy_pp_batch_result_t *batch = task->batch;
    rcy_pp_batch_slot_t *batch_slot;
    uint64 committed_lsn = task->max_lsn;
    bool32 publish_visible = (bool32)(task->type == RCY_PP_TASK_BATCH_END);

    if (task->batch_slot >= pp->batch_ring_depth) {
        __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
        return;
    }
    batch_slot = &pp->batch_ring[task->batch_slot];
    if (batch_slot->seq != task->batch_seq ||
        __atomic_load_n(&batch_slot->state, __ATOMIC_ACQUIRE) != RCY_PP_BATCH_PUBLISHED) {
        __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
        return;
    }

    if (batch != NULL) {
        publish_visible = batch->publish_visible || publish_visible;
        batch->publish_visible = publish_visible;
        for (uint32 i = 0; i < batch->group_count; i++) {
            batch_slot->batch_scn = MAX(batch_slot->batch_scn, batch->groups[i].scn);
        }
        if (batch->group_count > 0 && committed_lsn == 0) {
            committed_lsn = batch->groups[batch->group_count - 1].group->lsn;
        }
    }

    /* At the last departure, all workers passed this batch. Earlier fences
     * must have finished publishing before this completion can be visible. */
    if (__atomic_load_n(&pp->commit_seq, __ATOMIC_ACQUIRE) != task->batch_seq) {
        OG_LOG_RUN_ERR("[RCY PP] non-prefix completion: batch=%llu committed=%llu",
            (unsigned long long)task->batch_seq,
            (unsigned long long)__atomic_load_n(&pp->commit_seq, __ATOMIC_ACQUIRE));
        __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
        return;
    }

    rcy_pp_end_batch(session, batch_slot);

    /*
     * A PP slot is retired only by its last batch fence.  Unlike the reader
     * cursor, this is a true completion point and may safely release the
     * source stream's old log files.
     */
    if (__atomic_load_n(&pp->pipeline_error, __ATOMIC_ACQUIRE) == OG_SUCCESS && ops != NULL &&
        ops->publish_stream_progress != NULL) {
        ops->publish_stream_progress(session, batch_slot->trace.node_id, &batch_slot->trace.point,
                                     batch_slot->trace.lsn);
    }

    if (publish_visible) {
        uint64 def_lsn = __atomic_exchange_n(&pp->deferred_lsn, 0, __ATOMIC_ACQ_REL);
        uint64 def_scn = __atomic_exchange_n(&pp->deferred_scn, 0, __ATOMIC_ACQ_REL);

        if (def_lsn > committed_lsn) {
            committed_lsn = def_lsn;
        }
        if (def_scn > batch_slot->batch_scn) {
            batch_slot->batch_scn = def_scn;
        }
        rcy_sched_publish_lsn(session, committed_lsn);
    } else {
        uint64 old_lsn;
        uint64 old_scn;
        knl_scn_t batch_scn = batch_slot->batch_scn;

        old_lsn = __atomic_load_n(&pp->deferred_lsn, __ATOMIC_RELAXED);
        while (committed_lsn > old_lsn) {
            if (__atomic_compare_exchange_n(&pp->deferred_lsn, &old_lsn, committed_lsn, false,
                                           __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                break;
            }
        }
        old_scn = __atomic_load_n(&pp->deferred_scn, __ATOMIC_RELAXED);
        while ((uint64)batch_scn > old_scn) {
            if (__atomic_compare_exchange_n(&pp->deferred_scn, &old_scn, (uint64)batch_scn, false,
                                           __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                break;
            }
        }
    }

    if (publish_visible && ops != NULL && ops->publish_batch_scn != NULL) {
        ops->publish_batch_scn(session, batch_slot);
    }
}

/* Called after each worker advances past a fence and drops its ref on batch-local tasks. */
void rcy_pp_task_depart(knl_session_t *session, rcy_pp_task_t *task)
{
    rcy_pp_ctx_t *pp = &session->kernel->rcy_ctx.pp;
    uint32 prev = __atomic_fetch_add(&task->depart_cnt, 1, __ATOMIC_ACQ_REL);

    if (prev + 1 == task->worker_num) {
        uint64 batch_seq = task->batch_seq;

        /* Last leavers of PASS/END own LSN/SCN + slot retire; early workers already continued. */
        if (rcy_pp_task_is_batch_fence(task->type)) {
            rcy_pp_task_fence_finalize(session, task);
        }

        /* The slot is now safe to reuse. */
        if (task->batch_slot >= pp->batch_ring_depth) {
            __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
            return;
        }
        __atomic_store_n(&pp->batch_ring[task->batch_slot].state, RCY_PP_BATCH_RETIRED, __ATOMIC_RELEASE);
        __atomic_store_n(&pp->commit_seq, batch_seq + 1, __ATOMIC_RELEASE);
        /* Workers wait for publication, parse completion or SERIAL state,
         * not commit_seq. Ring-credit and drain waiters poll commit_seq;
         * retirement therefore needs no broadcast to worker eventfds. */
    }
}

void rcy_pp_task_worker_step(rcy_bucket_t *bucket)
{
    rcy_pp_worker_t *w = bucket->pp;
    rcy_pp_ctx_t *pp;
    knl_session_t *session;
    uint64 batch_seq;
    uint32 task_idx;
    uint64 pub;
    rcy_pp_batch_slot_t *batch_slot;
    rcy_pp_batch_result_t *batch;
    rcy_pp_task_t *task;
    uint32 type;

    if (w == NULL) {
        cm_spin_sleep();
        return;
    }
    session = bucket->session;
    pp = &session->kernel->rcy_ctx.pp;
    if (__atomic_load_n(&pp->pipeline_error, __ATOMIC_ACQUIRE) != OG_SUCCESS) {
        cm_spin_sleep();
        return;
    }
    batch_seq = __atomic_load_n(&w->task_batch_seq, __ATOMIC_RELAXED);
    task_idx = __atomic_load_n(&w->task_next, __ATOMIC_RELAXED);
    pub = __atomic_load_n(&pp->pub_seq, __ATOMIC_ACQUIRE);
    if (batch_seq >= pub) {
        w->idle_spins++;
        if (w->idle_spins < RCY_PP_SPIN_LIMIT) {
            cm_spin_sleep();
            return;
        }
        __atomic_store_n(&w->waiting, 1, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (batch_seq >= __atomic_load_n(&pp->pub_seq, __ATOMIC_ACQUIRE)) {
            cm_timedwait_eventfd(&w->eventfd, 1);
        }
        __atomic_store_n(&w->notified, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&w->waiting, 0, __ATOMIC_RELEASE);
        w->idle_spins = 0;
        return;
    }

    w->idle_spins = 0;
    batch_slot = &pp->batch_ring[batch_seq % pp->batch_ring_depth];
    if (batch_slot->seq != batch_seq) {
        __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
        return;
    }
    batch = &batch_slot->result;
    if (batch_slot->seq != batch_seq || __atomic_load_n(&batch_slot->state, __ATOMIC_ACQUIRE) !=
        RCY_PP_BATCH_PUBLISHED || batch->seq != batch_seq ||
        __atomic_load_n(&batch->parse_done, __ATOMIC_ACQUIRE) == 0) {
        w->idle_spins++;
        if (w->idle_spins < RCY_PP_SPIN_LIMIT) {
            cm_spin_sleep();
            return;
        }
        __atomic_store_n(&w->waiting, 1, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (batch_seq >= __atomic_load_n(&pp->pub_seq, __ATOMIC_ACQUIRE) ||
            batch_slot->seq != batch_seq || __atomic_load_n(&batch_slot->state, __ATOMIC_ACQUIRE) !=
            RCY_PP_BATCH_PUBLISHED || batch->seq != batch_seq ||
            __atomic_load_n(&batch->parse_done, __ATOMIC_ACQUIRE) == 0) {
            cm_timedwait_eventfd(&w->eventfd, 1);
        }
        __atomic_store_n(&w->notified, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&w->waiting, 0, __ATOMIC_RELEASE);
        w->idle_spins = 0;
        return;
    }
    if (task_idx >= batch->task_count) {
        __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
        return;
    }
    task = &batch->tasks[task_idx];
    if (task->seq != task_idx || task->batch_seq != batch_seq || task->batch != batch) {
        __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
        cm_spin_sleep();
        return;
    }
    type = task->type;
    if (type == RCY_PP_TASK_PARALLEL) {
        uint32 i;
        uint32 seg_begin = task->shard.begin[w->shard];
        uint32 seg_end = task->shard.end[w->shard];

        /* Parser appended segments directly to shard buckets in log order. */
        for (i = seg_begin; i < seg_end; i++) {
            rcy_pp_seg_t *seg = &batch->shard_segs[w->shard][i];

            rcy_pp_apply_segment(session, seg, w);
            __atomic_store_n(&w->applied, w->applied + 1, __ATOMIC_RELEASE);
            w->seg_count++;
        }
    } else {
        /* SERIAL: stamp then all-worker barrier.  PASS/END: stamp/mark only — no sync. */
        if (type == RCY_PP_TASK_SERIAL) {
            rcy_pp_stamp_pending(session, w, 0, OG_TRUE);
            rcy_pp_dirty_end(session);
            rcy_pp_task_barrier_step(session, task);
            if (__atomic_load_n(&pp->pipeline_error, __ATOMIC_ACQUIRE) != OG_SUCCESS) {
                return;
            }
            if (__atomic_load_n(&task->state, __ATOMIC_ACQUIRE) != RCY_PP_TASK_DONE) {
                return;
            }
        } else if (rcy_pp_task_is_batch_fence(type)) {
            /*
             * No rendezvous on PASS/END.  Each worker stamps its pages, records the
             * batch-local watermark, and continues to the next batch.  The last worker
             * to depart updates deferred/published LSN/SCN and retires the slot.
             */
            rcy_pp_stamp_pending(session, w, 0, OG_TRUE);
            rcy_pp_dirty_end(session);
        } else {
            __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
            return;
        }
    }
    if (rcy_pp_task_is_batch_fence(type)) {
        __atomic_store_n(&w->task_next, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&w->task_batch_seq, batch_seq + 1, __ATOMIC_RELEASE);
        /* Last departure finalizes LSN/SCN + commit_seq; early workers already moved on. */
        rcy_pp_task_depart(session, task);
    } else {
        __atomic_store_n(&w->task_next, task_idx + 1, __ATOMIC_RELEASE);
    }
}

static void rcy_pp_perform(rcy_bucket_t *bucket)
{
    if (bucket->pp == NULL) {
        cm_spin_sleep();
        return;
    }
    rcy_pp_task_worker_step(bucket);
}

/* Parser output is private until workers consume the published batch.  Keeping the group
 * bookkeeping thread-local removes the old cross-parser group_used race. */
static __thread rcy_pp_group_result_t *rcy_pp_t_result = NULL;
static __thread rcy_pp_batch_result_t *rcy_pp_t_batch = NULL;
static __thread uint8 rcy_pp_t_group_used[OG_MAX_PARAL_RCY];
static __thread uint32 rcy_pp_t_group_last_shard = OG_INVALID_ID32;

static status_t rcy_pp_collect_seg(rcy_pp_batch_result_t *batch, rcy_pp_group_result_t *result,
                                   const rcy_pp_seg_t *seg)
{
    rcy_pp_seg_t *new_segs;
    uint32 shard = seg->shard;
    uint32 capacity;

    if (shard >= batch->shard_slots || batch->shard_segs == NULL || batch->shard_seg_count == NULL ||
        batch->shard_seg_capacity == NULL) {
        result->status = OG_ERROR;
        return OG_ERROR;
    }
    if (batch->shard_seg_count[shard] == batch->shard_seg_capacity[shard]) {
        capacity = (batch->shard_seg_capacity[shard] == 0) ? 64 : batch->shard_seg_capacity[shard] * 2;
        new_segs = (rcy_pp_seg_t *)realloc(batch->shard_segs[shard],
                                            (size_t)capacity * sizeof(rcy_pp_seg_t));
        if (new_segs == NULL) {
            result->status = OG_ERROR;
            return OG_ERROR;
        }
        batch->shard_segs[shard] = new_segs;
        batch->shard_seg_capacity[shard] = capacity;
    }
    batch->shard_segs[shard][batch->shard_seg_count[shard]++] = *seg;
    return OG_SUCCESS;
}

static void rcy_pp_push_shard(log_group_t *group, uint32 shard, uint32 entry_off, uint32 entry_len,
                              uint32 file, uint32 page, uint64 lsn, uint8 nolog_type, uint8 no_page,
                              uint8 last_of_group, uint8 barrier)
{
    rcy_pp_seg_t seg = { 0 };

    if (rcy_pp_t_result == NULL || rcy_pp_t_batch == NULL) {
        return;
    }

    seg.lsn = lsn;
    seg.group = group;
    seg.entry_off = entry_off;
    seg.entry_len = entry_len;
    seg.file = file;
    seg.page = page;
    seg.nolog_type = nolog_type;
    seg.no_page = no_page;
    seg.last_of_group = last_of_group;
    seg.barrier = barrier;
    seg.shard = shard;
    if (rcy_pp_collect_seg(rcy_pp_t_batch, rcy_pp_t_result, &seg) != OG_SUCCESS) {
        return;
    }
    rcy_pp_t_group_used[shard] = 1;
    if (last_of_group != 0) {
        rcy_pp_t_group_last_shard = shard;
    }
}

static void rcy_pp_push(rcy_context_t *rcy, log_group_t *group, uint32 entry_off, uint32 entry_len, uint32 file,
                        uint32 page, uint64 lsn, uint8 nolog_type, uint8 no_page, uint8 last_of_group)
{
    /*
     * A group without any enter-page entry touches no page at all (the declared page set is
     * complete, see the group guard), so it cannot disturb any page order.  Keep it on a
     * shard picked by rmid instead of a page, which is exactly the legacy bucket choice: all
     * groups of one session stay on one worker, in log order.
     */
    uint32 shard = no_page ? (uint32)(((uint64)group->rmid * (uint64)rcy->pp.worker_num) >> 16)
                           : rcy_pp_shard(rcy, file, page);

    rcy_pp_push_shard(group, shard, entry_off, entry_len, file, page, lsn, nolog_type, no_page,
                      last_of_group, OG_FALSE);
}

/*
 * Tell one worker that the group is over for it.  A worker writes the page lsn of everything
 * it changed for a group only at that group's end, so a page never looks "already applied"
 * to a later visit of the same group.  Workers that changed something for the group but did
 * not receive its last fragment need this explicit marker - without it their pages would sit
 * in the "changed, lsn not written yet" list until the next group, and the checkpoint thread
 * could flush a page whose lsn is still the one of an older group.
 */
static void rcy_pp_push_barrier(log_group_t *group, uint32 shard)
{
    rcy_pp_push_shard(group, shard, 0, 0, 0, 0, group->lsn, LOGGING_LEVEL, OG_TRUE, OG_FALSE,
                      OG_TRUE);
}

/* hand a group end marker to every worker that got a fragment of the group */
static void rcy_pp_close_group(rcy_context_t *rcy, log_group_t *group)
{
    rcy_pp_ctx_t *pp = &rcy->pp;

    for (uint32 s = 0; s < pp->worker_num; s++) {
        if (rcy_pp_t_group_used[s] != 0 && s != rcy_pp_t_group_last_shard) {
            rcy_pp_push_barrier(group, s);
        }
    }
}

/*
 * One-pass splitter records closed fragment ranges locally, then publishes once the group is
 * known to stay on the page-parallel path.  The last recorded range carries the stamp flag.
 */
typedef struct st_rcy_pp_cut {
    uint32 start;
    uint32 len;
    uint32 file;
    uint32 page;
} rcy_pp_cut_t;

#define RCY_PP_LOCAL_CUTS 64

typedef struct st_rcy_pp_cut_buf {
    rcy_pp_cut_t local[RCY_PP_LOCAL_CUTS];
    rcy_pp_cut_t *cuts;
    uint32 count;
    uint32 capacity;
} rcy_pp_cut_buf_t;

static void rcy_pp_cut_buf_init(rcy_pp_cut_buf_t *buf)
{
    buf->cuts = buf->local;
    buf->count = 0;
    buf->capacity = RCY_PP_LOCAL_CUTS;
}

static void rcy_pp_cut_buf_fini(rcy_pp_cut_buf_t *buf)
{
    if (buf->cuts != buf->local) {
        free(buf->cuts);
        buf->cuts = buf->local;
    }
    buf->count = 0;
    buf->capacity = RCY_PP_LOCAL_CUTS;
}

static status_t rcy_pp_cut_buf_append(rcy_pp_cut_buf_t *buf, uint32 start, uint32 len, uint32 file, uint32 page)
{
    if (SECUREC_UNLIKELY(buf->count >= buf->capacity)) {
        uint32 new_cap = buf->capacity * 2;
        rcy_pp_cut_t *grown;

        if (buf->cuts == buf->local) {
            grown = (rcy_pp_cut_t *)malloc((size_t)new_cap * sizeof(rcy_pp_cut_t));
            if (grown == NULL) {
                return OG_ERROR;
            }
            MEMS_RETURN_IFERR(memcpy_s(grown, (size_t)new_cap * sizeof(rcy_pp_cut_t), buf->local,
                                       (size_t)buf->count * sizeof(rcy_pp_cut_t)));
        } else {
            grown = (rcy_pp_cut_t *)realloc(buf->cuts, (size_t)new_cap * sizeof(rcy_pp_cut_t));
            if (grown == NULL) {
                return OG_ERROR;
            }
        }
        buf->cuts = grown;
        buf->capacity = new_cap;
    }
    buf->cuts[buf->count].start = start;
    buf->cuts[buf->count].len = len;
    buf->cuts[buf->count].file = file;
    buf->cuts[buf->count].page = page;
    buf->count++;
    return OG_SUCCESS;
}

void rcy_pp_drain(knl_session_t *session)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    rcy_pp_ctx_t *pp = &rcy->pp;
    uint32 w;

    if (pp->worker_num == 0) {
        return;
    }
    for (w = 0; w < pp->worker_num; w++) {
        rcy_pp_worker_t *wk = &pp->worker[w];

        if (__atomic_load_n(&wk->waiting, __ATOMIC_ACQUIRE) != 0) {
            cm_notify_eventfd(&wk->eventfd);
        }
        /*
         * A non zero page stack here is EXPECTED: a page whose latch spans two fragments of
         * the same group (nested latches are cut by the page on top of the stack) stays
         * latched until the fragment carrying its leave is applied.  Unwinding it here would
         * release the latch without the pcn increment that buf_leave_page performs, and the
         * page would stay one pcn behind for the rest of the replay - that is exactly the
         * "undo page one pcn behind" failure this counter used to hide.  Only report it.
         */
        if (SECUREC_UNLIKELY(wk->session != NULL && wk->session->page_stack.depth != 0)) {
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[RCY PP] worker %u holds %u page(s) at a drain point (kept latched on purpose)",
                w, wk->session->page_stack.depth);
        }
        /*
         * Every fragment pushed so far has been applied, so nothing can reach these pages
         * again: write the lsn of whatever this worker still carries before the batch is
         * published as replayed.
         */
        if (wk->session != NULL) {
            rcy_pp_stamp_pending(wk->session, wk, 0, OG_TRUE);
            rcy_pp_dirty_end(wk->session);
        }
        (void)memset_s(wk->pcn_stack, sizeof(wk->pcn_stack), 0, sizeof(wk->pcn_stack));
    }
}

bool32 rcy_pp_idle(knl_session_t *session)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    rcy_pp_ctx_t *pp = &rcy->pp;
    uint32 w;
    uint64 pub = __atomic_load_n(&pp->pub_seq, __ATOMIC_ACQUIRE);

    for (w = 0; w < pp->worker_num; w++) {
        if (__atomic_load_n(&pp->worker[w].task_batch_seq, __ATOMIC_ACQUIRE) < pub) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

void rcy_pp_end_batch(knl_session_t *session, rcy_pp_batch_slot_t *slot)
{
    rcy_pp_ctx_t *pp = &session->kernel->rcy_ctx.pp;
    rcy_pp_batch_result_t *batch = &slot->result;

    /* Account applied redo once per retired batch (space_size), independent of ckpt. */
    {
        uint32 bytes = batch->span.bytes;

        if (bytes == 0 && batch->buf_base != NULL) {
            bytes = ((log_batch_t *)batch->buf_base)->space_size;
        }
        rcy_throughput_note_apply((uint64)bytes);
    }

    /* The last worker to leave the batch fence calls here, so no worker can still
     * access this batch's redo span. */
    rcy_pp_buf_ring_free(pp, &batch->span);
    batch->span.byte_count = 0;
    batch->buf_base = NULL;
}

/* Reader -> parser pool (SPMC): publish one batch; parsers claim via claim_seq. */
static void rcy_pp_publish_batch(rcy_context_t *rcy, rcy_pp_batch_slot_t *batch_slot)
{
    rcy_pp_ctx_t *pp = &rcy->pp;
    uint64 seq = __atomic_load_n(&pp->pub_seq, __ATOMIC_RELAXED);
    uint32 p;

    batch_slot->seq = seq;
    __atomic_store_n(&batch_slot->state, RCY_PP_BATCH_PUBLISHED, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    __atomic_store_n(&pp->pub_seq, seq + 1, __ATOMIC_RELEASE);
    for (p = 0; p < pp->parser_num; p++) {
        if (__atomic_load_n(&pp->parser_ready[p], __ATOMIC_ACQUIRE) != 0) {
            cm_notify_eventfd(&pp->parser_eventfd[p]);
        }
    }
}

static rcy_pp_task_t *rcy_pp_batch_add_task(rcy_pp_batch_result_t *batch, uint32 type, uint32 worker_num)
{
    rcy_pp_task_t *task;

    if (batch->task_count >= batch->task_capacity) {
        return NULL;
    }
    task = &batch->tasks[batch->task_count];
    (void)memset_s(task, sizeof(*task), 0, sizeof(*task));
    task->seq = batch->task_count;
    task->type = type;
    task->state = RCY_PP_TASK_OPEN;
    task->worker_num = worker_num;
    task->batch_slot = batch->slot;
    task->batch_seq = batch->seq;
    task->batch = batch;
    batch->task_count++;
    return task;
}

/* One parser builds immutable group results and the batch-local task schedule.
 * It does not publish worker queues or advance completion watermarks. */
static void rcy_pp_parser_process_batch(knl_session_t *session, rcy_context_t *rcy,
                                        rcy_pp_batch_slot_t *batch_slot)
{
    rcy_pp_ctx_t *pp = &rcy->pp;
    rcy_pp_batch_result_t *batch = &batch_slot->result;
    knl_scn_t batch_scn = 0;

    if (rcy_pp_batch_ensure_shard_slots(batch, pp->worker_num) != OG_SUCCESS) {
        __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
        __atomic_store_n(&batch->parse_done, 1, __ATOMIC_RELEASE);
        rcy_pp_task_wake_workers(pp);
        return;
    }

    {
        uint32 needed = batch->group_count + 1;

        /* commit_seq guarantees the prior users of this slot have departed. Recycle its
         * parser-owned vectors here, outside the worker's BATCH_END critical path. Keep
         * capacities so consecutive batches on this slot do not churn the heap. */
        batch->task_count = 0;
        for (uint32 shard = 0; shard < pp->worker_num; shard++) {
            batch->shard_seg_count[shard] = 0;
        }
        if (batch->task_capacity < needed) {
            rcy_pp_task_t *tasks = (rcy_pp_task_t *)realloc(
                batch->tasks, (size_t)needed * sizeof(rcy_pp_task_t));
            if (tasks == NULL) {
                __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
                __atomic_store_n(&batch->parse_done, 1, __ATOMIC_RELEASE);
                rcy_pp_task_wake_workers(pp);
                return;
            }
            batch->tasks = tasks;
            batch->task_capacity = needed;
        }
        if (batch->tasks == NULL) {
            __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
            __atomic_store_n(&batch->parse_done, 1, __ATOMIC_RELEASE);
            rcy_pp_task_wake_workers(pp);
            return;
        }
    }

    rcy_pp_t_batch = batch;
    for (uint32 i = 0; i < batch->group_count; i++) {
        rcy_pp_group_result_t *result = &batch->groups[i];
        bool32 logic = OG_FALSE;
        knl_scn_t group_scn = 0;
        uint32 parallel_begin[OG_MAX_PARAL_RCY];
        bool32 start_parallel = OG_FALSE;
        rcy_pp_task_t *task;

        result->status = OG_SUCCESS;
        if (batch->task_count == 0 ||
            batch->tasks[batch->task_count - 1].type != RCY_PP_TASK_PARALLEL) {
            start_parallel = OG_TRUE;
            for (uint32 shard = 0; shard < pp->worker_num; shard++) {
                parallel_begin[shard] = batch->shard_seg_count[shard];
            }
        }
        rcy_pp_t_result = result;
        if (rcy_pp_add_group(session, result->group, &logic, &group_scn) != OG_SUCCESS) {
            result->status = OG_ERROR;
            __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
        }
        rcy_pp_t_result = NULL;
        result->logic = logic;
        result->scn = group_scn;
        __atomic_store_n(&result->ready, 1, __ATOMIC_RELEASE);
        batch_scn = MAX(batch_scn, group_scn);

        if (logic) {
            task = rcy_pp_batch_add_task(batch, RCY_PP_TASK_SERIAL, pp->worker_num);
            if (task == NULL) {
                __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
                break;
            }
            task->group_begin = i;
            task->group_end = i + 1;
            task->max_lsn = result->group->lsn;
            task->max_scn = group_scn;
        } else {
            if (start_parallel) {
                task = rcy_pp_batch_add_task(batch, RCY_PP_TASK_PARALLEL, pp->worker_num);
                if (task == NULL) {
                    __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
                    break;
                }
                task->group_begin = i;
                for (uint32 shard = 0; shard < pp->worker_num; shard++) {
                    task->shard.begin[shard] = parallel_begin[shard];
                }
            } else {
                task = &batch->tasks[batch->task_count - 1];
            }
            task->group_end = i + 1;
            task->max_lsn = MAX(task->max_lsn, result->group->lsn);
            task->max_scn = MAX(task->max_scn, group_scn);
            for (uint32 shard = 0; shard < pp->worker_num; shard++) {
                task->shard.end[shard] = batch->shard_seg_count[shard];
            }
        }
    }
    rcy_pp_t_batch = NULL;
    if (__atomic_load_n(&pp->pipeline_error, __ATOMIC_ACQUIRE) == OG_SUCCESS) {
        bool32 has_logic = OG_FALSE;
        bool32 need_end;
        uint32 fence_kind;
        rcy_pp_task_t *end_task;
        uint32 n = pp->batch_end_n != 0 ? pp->batch_end_n : RCY_PP_BATCH_END_N_DEFAULT;

        for (uint32 i = 0; i < batch->group_count; i++) {
            if (batch->groups[i].logic) {
                has_logic = OG_TRUE;
                break;
            }
        }
        /* Every N batches, or any logic/DDL batch, publishes kernel LSN/SCN. */
        need_end = (bool32)(n <= 1 || ((batch_slot->seq + 1) % n) == 0 || has_logic);
        fence_kind = need_end ? RCY_PP_TASK_BATCH_END : RCY_PP_TASK_BATCH_PASS;
        batch->publish_visible = need_end;
        end_task = rcy_pp_batch_add_task(batch, fence_kind, pp->worker_num);

        if (end_task == NULL) {
            __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
        } else {
            end_task->group_begin = 0;
            end_task->group_end = batch->group_count;
            end_task->max_lsn = batch->max_lsn;
            end_task->max_scn = batch_scn;
        }
    } else {
        batch->publish_visible = OG_TRUE;
    }

    __atomic_store_n(&batch->parse_done, 1, __ATOMIC_RELEASE);
    rcy_pp_task_wake_workers(pp);
}

static void rcy_pp_parser_proc(thread_t *thread)
{
    rcy_pp_parser_arg_t *arg = (rcy_pp_parser_arg_t *)thread->argument;
    rcy_context_t *rcy = arg->rcy;
    rcy_pp_ctx_t *pp = &rcy->pp;
    knl_session_t *session = arg->session;
    uint32 id = arg->id;

    cm_set_thread_name("rcy_pp_parse");
    while (!thread->closed && !pp->parser_stop) {
        uint64 pub;
        uint64 claim;
        rcy_pp_batch_slot_t *batch_slot;

        pub = __atomic_load_n(&pp->pub_seq, __ATOMIC_ACQUIRE);
        claim = __atomic_load_n(&pp->claim_seq, __ATOMIC_RELAXED);
        if (claim >= pub) {
            __atomic_store_n(&pp->parser_ready[id], 1, __ATOMIC_RELEASE);
            cm_timedwait_eventfd(&pp->parser_eventfd[id], 1);
            __atomic_store_n(&pp->parser_ready[id], 0, __ATOMIC_RELEASE);
            continue;
        }
        /* SPMC: claim exactly one published seq. */
        if (!__atomic_compare_exchange_n(&pp->claim_seq, &claim, claim + 1, false,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            continue;
        }
        batch_slot = &pp->batch_ring[claim % pp->batch_ring_depth];
        if (SECUREC_UNLIKELY(batch_slot->seq != claim)) {
            __atomic_store_n(&pp->pipeline_error, OG_ERROR, __ATOMIC_RELEASE);
            continue;
        }
        rcy_pp_parser_process_batch(session, rcy, batch_slot);
    }
}

/*
 * Reserve bounded-ring credit before touching a slot that may still contain the prior batch's
 * parser output. The two entry checks are intentionally distinct: inflight constrains the
 * contiguous commit watermark, while state protects the entry itself. Retire stores state
 * before commit_seq, so the reader can observe a retired entry while the watermark still
 * reports a full ring.
 */
bool32 rcy_pp_wait_batch_credit(knl_session_t *session, rcy_pp_batch_slot_t **slot)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    rcy_pp_ctx_t *pp = &rcy->pp;
    uint64 seq;

    if (pp->parser_num == 0 || pp->batch_ring == NULL || pp->batch_ring_depth == 0 || slot == NULL) {
        return OG_FALSE;
    }
    seq = __atomic_load_n(&pp->pub_seq, __ATOMIC_RELAXED);
    for (;;) {
        uint64 head;
        uint64 tail;
        uint64 inuse;
        uint64 buf_free;

        if (session->canceled || session->killed ||
            __atomic_load_n(&pp->pipeline_error, __ATOMIC_ACQUIRE) != OG_SUCCESS) {
            return OG_FALSE;
        }
        uint64 commit_seq = __atomic_load_n(&pp->commit_seq, __ATOMIC_ACQUIRE);
        uint64 inflight = seq - commit_seq;
        rcy_pp_batch_slot_t *candidate = &pp->batch_ring[seq % pp->batch_ring_depth];
        bool32 slot_busy = (__atomic_load_n(&candidate->state, __ATOMIC_ACQUIRE) != RCY_PP_BATCH_RETIRED);

        head = __atomic_load_n(&pp->buf_ring.alloc_head, __ATOMIC_RELAXED);
        tail = __atomic_load_n(&pp->buf_ring.free_tail, __ATOMIC_ACQUIRE);
        inuse = head - tail;
        buf_free = (inuse < pp->buf_ring.capacity) ? (pp->buf_ring.capacity - inuse) : 0;
        /* Keep at least 1MB free so the next batch can allocate without spinning first. */
        bool32 buf_ok = (bool32)(buf_free >= (uint64)RCY_PP_BUF_MB_BYTES || inflight == 0);

        if (inflight < pp->batch_ring_depth && !slot_busy && buf_ok) {
            *slot = candidate;
            return OG_TRUE;
        }
        cm_spin_sleep_ex(10000);
    }
    return OG_FALSE;
}

/* Reader side: publish after the slot and bounded-ring credit are both available. */
bool32 rcy_pp_dispatch_batch(knl_session_t *session, rcy_pp_batch_slot_t *slot)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    rcy_pp_ctx_t *pp = &rcy->pp;
    uint64 seq;

    if (pp->parser_num == 0 || pp->batch_ring == NULL || pp->batch_ring_depth == 0 || slot == NULL ||
        __atomic_load_n(&pp->pipeline_error, __ATOMIC_ACQUIRE) != OG_SUCCESS) {
        return OG_FALSE;
    }
    seq = __atomic_load_n(&pp->pub_seq, __ATOMIC_RELAXED);
    if (seq - __atomic_load_n(&pp->commit_seq, __ATOMIC_ACQUIRE) >= pp->batch_ring_depth) {
        /* Credit must be reserved before the caller mutates parser output for this slot. */
        return OG_FALSE;
    }
    if (slot != &pp->batch_ring[seq % pp->batch_ring_depth] ||
        __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) != RCY_PP_BATCH_RETIRED) {
        return OG_FALSE;
    }
    /* The orchestrator supplies batch order. File/DSS batch maxima may
     * decrease; publication, dependencies and retirement use seq instead. */
    slot->result.seq = seq;
    slot->result.slot = (uint32)(seq % pp->batch_ring_depth);
    rcy_pp_publish_batch(rcy, slot);
    return OG_TRUE;
}

void rcy_pp_wait_pipeline(knl_session_t *session)
{
    rcy_pp_ctx_t *pp = &session->kernel->rcy_ctx.pp;

    while (__atomic_load_n(&pp->commit_seq, __ATOMIC_ACQUIRE) <
           __atomic_load_n(&pp->pub_seq, __ATOMIC_ACQUIRE)) {
        if (__atomic_load_n(&pp->pipeline_error, __ATOMIC_ACQUIRE) != OG_SUCCESS) {
            break;
        }
        cm_spin_sleep_ex(10000);
    }
    if (__atomic_load_n(&pp->pipeline_error, __ATOMIC_ACQUIRE) != OG_SUCCESS) {
        return;
    }
    /* Flush LSN/SCN deferred by a trailing BATCH_PASS window. */
    {
        uint64 def_lsn = __atomic_exchange_n(&pp->deferred_lsn, 0, __ATOMIC_ACQ_REL);
        uint64 def_scn = __atomic_exchange_n(&pp->deferred_scn, 0, __ATOMIC_ACQ_REL);

        if (def_lsn != 0) {
            dtc_update_lsn(session, (atomic_t)def_lsn);
        }
        if (def_scn > session->kernel->scn) {
            KNL_SET_SCN(&session->kernel->scn, def_scn);
        }
    }
}

/*
 * Split one log group into page-owned fragments (or mark it as logic/barrier).
 *
 * Single pass: classify logic/stray while cutting by owning page into a local fragment
 * list.  Nothing is published until the walk finishes, so a late logic/stray decision
 * never leaves half-pushed fragments on the page-parallel path.
 *
 * Cut rules: owning page is the stack top, or the page that was on top last while the
 * stack is empty.  A fragment ends when the owning page changes.  Interleaving inside a
 * group is not preserved across pages - see the entry-level falsifier in the design note.
 */
status_t rcy_pp_add_group(knl_session_t *session, log_group_t *group, bool32 *logic, knl_scn_t *group_scn)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    uint32 offset = sizeof(log_group_t);
    uint32 end = LOG_GROUP_ACTUAL_SIZE(group);
    uint32 seg_start = offset;
    bool32 any_page = OG_FALSE;
    bool32 has_stray = OG_FALSE;
    bool32 split_abort = OG_FALSE;
    uint8 nolog_type = (uint8)(group->nologging_insert ? TABLE_LEVEL : LOGGING_LEVEL);
    uint32 stack_file[KNL_MAX_PAGE_STACK_DEPTH];
    uint32 stack_page[KNL_MAX_PAGE_STACK_DEPTH];
    uint32 depth = 0;
    uint32 own_file = 0;
    uint32 own_page = 0;
    bool32 have_own = OG_FALSE;
    uint32 open_start = 0;
    uint32 open_len = 0;
    uint32 open_file = 0;
    uint32 open_page = 0;
    bool32 open_valid = OG_FALSE;
    uint32 pushed_bytes = 0;
    rcy_pp_cut_buf_t cuts;
    status_t status = OG_SUCCESS;

    *logic = OG_FALSE;
    *group_scn = 0;
    (void)memset_s(rcy_pp_t_group_used, sizeof(rcy_pp_t_group_used), 0, sizeof(rcy_pp_t_group_used));
    rcy_pp_t_group_last_shard = OG_INVALID_ID32;
    rcy_pp_cut_buf_init(&cuts);

    while (offset < end) {
        log_entry_t *log = (log_entry_t *)((char *)group + offset);
        uint32 entry_size = log->size;

        if (log->type == RD_TX_END) {
            *group_scn = MAX(*group_scn, ((rd_tx_end_t *)log->data)->scn);
        } else if (log->type == RD_XA_PHASE1) {
            *group_scn = MAX(*group_scn, ((rd_xa_phase1_t *)log->data)->scn);
        } else if (log->type == RD_LOGIC_OPERATION || log->type == RD_LOGIC_REP_ALL_DDL ||
                   rcy_contain_spc_log(log->type)) {
            *logic = OG_TRUE;
        }

        if (RD_TYPE_IS_ENTER_PAGE(log->type)) {
            rd_enter_page_t *rd = (rd_enter_page_t *)log->data;

            any_page = OG_TRUE;
            if (!(*logic) && !split_abort) {
                if (depth >= KNL_MAX_PAGE_STACK_DEPTH) {
                    split_abort = OG_TRUE;
                    *logic = OG_TRUE;
                } else {
                    if (have_own && (rd->file != own_file || rd->page != own_page) && offset > seg_start) {
                        if (open_valid) {
                            if (rcy_pp_cut_buf_append(&cuts, open_start, open_len, open_file, open_page) !=
                                OG_SUCCESS) {
                                status = OG_ERROR;
                                break;
                            }
                            pushed_bytes += open_len;
                            open_valid = OG_FALSE;
                        }
                        open_start = seg_start;
                        open_len = offset - seg_start;
                        open_file = own_file;
                        open_page = own_page;
                        open_valid = OG_TRUE;
                        seg_start = offset;
                    }
                    stack_file[depth] = rd->file;
                    stack_page[depth] = rd->page;
                    depth++;
                    own_file = rd->file;
                    own_page = rd->page;
                    have_own = OG_TRUE;
                }
            } else if (depth < KNL_MAX_PAGE_STACK_DEPTH) {
                depth++;
            }
        } else if (RD_TYPE_IS_LEAVE_PAGE(log->type)) {
            if (!(*logic) && !split_abort) {
                if (depth == 0) {
                    split_abort = OG_TRUE;
                    *logic = OG_TRUE;
                } else {
                    depth--;
                    if (depth > 0) {
                        if (stack_file[depth - 1] != own_file || stack_page[depth - 1] != own_page) {
                            if (open_valid) {
                                if (rcy_pp_cut_buf_append(&cuts, open_start, open_len, open_file, open_page) !=
                                    OG_SUCCESS) {
                                    status = OG_ERROR;
                                    break;
                                }
                                pushed_bytes += open_len;
                                open_valid = OG_FALSE;
                            }
                            open_start = seg_start;
                            open_len = offset + entry_size - seg_start;
                            open_file = own_file;
                            open_page = own_page;
                            open_valid = OG_TRUE;
                            seg_start = offset + entry_size;
                            own_file = stack_file[depth - 1];
                            own_page = stack_page[depth - 1];
                        }
                    }
                }
            } else if (depth > 0) {
                depth--;
            }
        } else if (depth == 0) {
            has_stray = OG_TRUE;
        }
        offset += entry_size;
    }

    if (status != OG_SUCCESS) {
        rcy_pp_cut_buf_fini(&cuts);
        return OG_ERROR;
    }

    if (has_stray && any_page) {
        *logic = OG_TRUE;
    }
    if (split_abort) {
        *logic = OG_TRUE;
    }
    if (*logic) {
        rcy_pp_cut_buf_fini(&cuts);
        return OG_SUCCESS;
    }
    if (!any_page) {
        rcy_pp_push(rcy, group, sizeof(log_group_t), end - (uint32)sizeof(log_group_t), 0, 0, group->lsn,
                    nolog_type, OG_TRUE, OG_TRUE);
        rcy_pp_cut_buf_fini(&cuts);
        return OG_SUCCESS;
    }

    if (have_own && end > seg_start) {
        if (open_valid) {
            if (rcy_pp_cut_buf_append(&cuts, open_start, open_len, open_file, open_page) != OG_SUCCESS) {
                rcy_pp_cut_buf_fini(&cuts);
                return OG_ERROR;
            }
            pushed_bytes += open_len;
            open_valid = OG_FALSE;
        }
        open_start = seg_start;
        open_len = end - seg_start;
        open_file = own_file;
        open_page = own_page;
        open_valid = OG_TRUE;
    }
    if (open_valid) {
        if (rcy_pp_cut_buf_append(&cuts, open_start, open_len, open_file, open_page) != OG_SUCCESS) {
            rcy_pp_cut_buf_fini(&cuts);
            return OG_ERROR;
        }
        pushed_bytes += open_len;
    }

    for (uint32 i = 0; i < cuts.count; i++) {
        rcy_pp_cut_t *cut = &cuts.cuts[i];
        bool32 last = (bool32)(i + 1 == cuts.count);

        rcy_pp_push(rcy, group, cut->start, cut->len, cut->file, cut->page, group->lsn, nolog_type,
                    OG_FALSE, last);
    }
    rcy_pp_close_group(rcy, group);
    if (SECUREC_UNLIKELY(pushed_bytes != end - sizeof(log_group_t))) {
        OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                             "[RCY PP] fragment coverage mismatch: group lsn %llu pushed %u of %u bytes", group->lsn,
                             pushed_bytes, end - (uint32)sizeof(log_group_t));
    }
    rcy_pp_cut_buf_fini(&cuts);
    if (rcy_pp_t_result != NULL && rcy_pp_t_result->status != OG_SUCCESS) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static void rcy_perform(knl_session_t *session, rcy_bucket_t *bucket, uint64 *rcy_perform_work_time)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    rcy_paral_group_t *ctrl = NULL;
    timeval_t calc_work_time;

    if (bucket->head == bucket->tail) {
        rcy_flexible_sleep(session, rcy, bucket);
        return;
    }

    ctrl = rcy_bucket_pick(bucket);
    if (ctrl == NULL) {
        rcy_flexible_sleep(session, rcy, bucket);
        return;
    }

    bucket->last_replay_time = g_timer()->now;
    if (rcy_rbp_fallback_required(session)) {
        ELAPSED_BEGIN(calc_work_time);
        rcy_group_complete(session, bucket, ctrl);
        ELAPSED_END(calc_work_time, *rcy_perform_work_time);
        return;
    }

    if (!rcy_group_pages_preloaded(rcy, ctrl->id)) {
        rcy_flexible_sleep(session, rcy, NULL);
        return;
    }

    ELAPSED_BEGIN(calc_work_time);

    if (rcy_paral_replay_group(session, bucket, ogx, ctrl) != OG_SUCCESS) {
        if (rcy_rbp_fallback_required(session)) {
            rcy_group_complete(session, bucket, ctrl);
            ELAPSED_END(calc_work_time, *rcy_perform_work_time);
        }
        return;
    }
    rcy_group_complete(session, bucket, ctrl);
    ELAPSED_END(calc_work_time, *rcy_perform_work_time);
}

static void rcy_release_session(knl_session_t *session)
{
    g_knl_callback.release_knl_session(session);
}

static void rcy_bucket_stat_update(rcy_bucket_t *bucket, uint64 rcy_disk_read, uint64 rcy_disk_read_time,
                                   uint64 work_time, uint64 used_time)
{
    bucket->rcy_stat.rcy_read_disk_page_num = rcy_disk_read;
    bucket->rcy_stat.rcy_read_disk_total_time = rcy_disk_read_time;
    bucket->rcy_stat.rcy_read_disk_avg_time = (rcy_disk_read == 0 ? 0 : rcy_disk_read_time / rcy_disk_read);
    bucket->rcy_stat.session_work_time = work_time;
    bucket->rcy_stat.session_used_time = used_time;
    bucket->rcy_stat.session_util_rate = (100.0 * work_time / (used_time + 1));
}

static void rcy_proc(thread_t *thread)
{
    rcy_bucket_t *bucket = (rcy_bucket_t *)thread->argument;
    knl_session_t *session = bucket->session;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    uint32 sid = session->id;
    uint64 used_time;
    uint64 work_time = 0;
    uint64 rcy_disk_read_time = session->stat->disk_read_time;
    uint64 rcy_disk_read = session->stat->disk_reads;

    OG_LOG_DEBUG_INF("[DTC RCY] rcy_paral_proc start. session_id:%u", sid);

    cm_set_thread_name("rcy_proc");
    KNL_SESSION_SET_CURR_THREADID(session, cm_get_current_thread_id());
    for (;;) {
        uint64 rcy_perform_work_time = 0;
        if (rcy->pp.on) {
            if (thread->closed && rcy_pp_idle(session)) {
                break;
            }
            if (rcy->rcy_end) {
                rcy_replay_group_end(session);
                break;
            }
            rcy_pp_perform(bucket);
            continue;
        }
        if (thread->closed && bucket->head == bucket->tail) {
            break;
        }
        if (session->kernel->rcy_ctx.rcy_end) {
            rcy_replay_group_end(session);
            break;
        }
        rcy_perform(session, bucket, &rcy_perform_work_time);
        work_time += rcy_perform_work_time;
    }

    rcy_disk_read_time = session->stat->disk_read_time - rcy_disk_read_time;
    rcy_disk_read = session->stat->disk_reads - rcy_disk_read;
    ELAPSED_END(rcy->paral_rcy_thread_start_work_time, used_time);

    rcy_bucket_stat_update(bucket, rcy_disk_read, rcy_disk_read_time, work_time, used_time);
    rcy_release_session(session);
    KNL_SESSION_CLEAR_THREADID(session);
}

static status_t rcy_alloc_buffer(rcy_context_t *rcy)
{
    errno_t ret;

    rcy->buf = (char *)malloc(OG_RCY_BUF_SIZE);  // 4M
    if (rcy->buf == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)OG_RCY_BUF_SIZE, "bucket");
        return OG_ERROR;
    }
    ret = memset_sp(rcy->buf, OG_RCY_BUF_SIZE, 0, OG_RCY_BUF_SIZE);
    knl_securec_check(ret);

    rcy->group_list = (rcy_paral_group_t *)malloc(OG_MAX_BATCH_SIZE);  // 64M
    if (rcy->group_list == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, OG_MAX_BATCH_SIZE, "group list");
        CM_FREE_PTR(rcy->buf);
        return OG_ERROR;
    }
    ret = memset_sp(rcy->group_list, OG_MAX_BATCH_SIZE, 0, OG_MAX_BATCH_SIZE);
    knl_securec_check(ret);

    rcy->page_bucket = (rcy_page_bucket_t *)malloc(sizeof(rcy_page_bucket_t) * OG_RCY_MAX_PAGE_COUNT);  // 32M
    if (rcy->page_bucket == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, sizeof(rcy_page_bucket_t) * OG_RCY_MAX_PAGE_COUNT, "page bucket");
        CM_FREE_PTR(rcy->buf);
        CM_FREE_PTR(rcy->group_list);
        return OG_ERROR;
    }
    ret = memset_sp(rcy->page_bucket, OG_RCY_MAX_PAGE_COUNT * sizeof(rcy_page_bucket_t), 0,
                    sizeof(rcy_page_bucket_t) * OG_RCY_MAX_PAGE_COUNT);
    knl_securec_check(ret);

    rcy->page_bitmap = (uint16 *)malloc(sizeof(uint16) * OG_RCY_MAX_PAGE_BITMAP_LEN);  // 512K
    if (rcy->page_bitmap == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, sizeof(uint16) * OG_RCY_MAX_PAGE_BITMAP_LEN, "page bucket");
        CM_FREE_PTR(rcy->buf);
        CM_FREE_PTR(rcy->group_list);
        CM_FREE_PTR(rcy->page_bucket);
        return OG_ERROR;
    }
    ret = memset_sp(rcy->page_bitmap, sizeof(uint16) * OG_RCY_MAX_PAGE_BITMAP_LEN, 0,
                    sizeof(uint16) * OG_RCY_MAX_PAGE_BITMAP_LEN);
    knl_securec_check(ret);

    ret = memset_sp(rcy->page_list, RCY_PAGE_LIST_BITMAP_LEN * sizeof(rcy_page_t *), 0,
                    RCY_PAGE_LIST_BITMAP_LEN * sizeof(rcy_page_t *));
    knl_securec_check(ret);
    return OG_SUCCESS;
}

void rcy_free_buffer(rcy_context_t *rcy)
{
    CM_FREE_PTR(rcy->buf);
    CM_FREE_PTR(rcy->group_list);
    CM_FREE_PTR(rcy->page_bucket);
    CM_FREE_PTR(rcy->page_bitmap);
    for (uint32 i = 0; i < RCY_PAGE_LIST_BITMAP_LEN; i++) {
        CM_FREE_PTR(rcy->page_list[i]);
    }
}

status_t rcy_init_context(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    rcy_context_t *rcy = &kernel->rcy_ctx;
    if (!rcy->paral_rcy) {
        return OG_SUCCESS;
    }

    if (rcy_alloc_buffer(rcy) != OG_SUCCESS) {
        return OG_ERROR;
    }
    rcy->page_list_bitmap = 0;
    rcy->abr_rcy_flag = OG_FALSE;
    rcy->abr_pagid = INVALID_PAGID;
    OG_LOG_RUN_INF("[RCY] init context finish");
    return OG_SUCCESS;
}

// load redo log from log files from the given recovery point offset.
status_t rcy_load(knl_session_t *session, log_point_t *point, uint32 *data_size, uint32 *block_size)
{
    uint32 file_id;
    rcy_context_t *rcy_ctx = &session->kernel->rcy_ctx;
    log_context_t *ogx = &session->kernel->redo_ctx;
    status_t status;

    if (session->kernel->rcy_ctx.paral_rcy) {
        rcy_wait_replay_complete(session);
    }

    if (IS_BLOCK_RECOVER(session) && rcy_ctx->abr_db_status == DB_STATUS_OPEN) {
        status = rcy_load_from_arch(session, point, data_size, &rcy_ctx->arch_file, &rcy_ctx->read_buf);
        *block_size = (uint32)rcy_ctx->arch_file.head.block_size;
        return status;
    }

    log_lock_logfile(session);
    file_id = log_get_id_by_asn(session, (uint32)point->rst_id, point->asn,
                                &rcy_ctx->loading_curr_file); /* max rst_id <= 2^18, cannot oveflow */
    log_unlock_logfile(session);
    if (file_id != OG_INVALID_ID32) {
        /* rcy_ctx->read_buf.buf_size <= 64M, cannot oveflow */
        status = rcy_load_from_online(session, file_id, point, data_size, rcy_ctx->handle + file_id,
                                      &rcy_ctx->read_buf);
        *block_size = ogx->files[file_id].ctrl->block_size;
    } else {
        status = rcy_load_from_arch(session, point, data_size, &rcy_ctx->arch_file, &rcy_ctx->read_buf);
        *block_size = (uint32)rcy_ctx->arch_file.head.block_size;
    }
    return status;
}
static void rcy_init_callback_proc(log_context_t *ogx)
{
    for (uint32 i = 0; i < LMGR_COUNT; i++) {
        knl_panic_log(ogx->replay_procs[g_lmgrs[i].type] == NULL,
                      "redo type %u is registered more than once, current name: %s.",
                      (uint32)g_lmgrs[i].type, g_lmgrs[i].name);
        ogx->replay_procs[g_lmgrs[i].type] = g_lmgrs[i].replay_proc;
        ogx->analysis_procs[g_lmgrs[i].type] = g_lmgrs[i].analysis_proc;
        ogx->verify_page_format_proc[g_lmgrs[i].type] = g_lmgrs[i].verify_page_format_proc;
        ogx->verify_nolog_insert_proc[g_lmgrs[i].type] = g_lmgrs[i].verify_nolog_insert_proc;
        ogx->stop_backup_proc[g_lmgrs[i].type] = g_lmgrs[i].stop_backup_proc;
        knl_panic_log(g_lmgrs[i].analysis_proc != NULL, "current analysis_proc is NULL.");
    }
}

status_t rcy_init(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    log_context_t *ogx = &kernel->redo_ctx;
    rcy_context_t *rcy = &kernel->rcy_ctx;

    errno_t ret = memset_sp(rcy, sizeof(rcy_context_t), 0, sizeof(rcy_context_t));
    knl_securec_check(ret);

    rcy_eventfd_init(rcy);

    rcy->capacity = kernel->attr.log_replay_processes;
    for (uint32 i = 0; i < RCY_WAIT_STATS_COUNT; i++) {
        rcy->wait_stats_view[i] = 0;
    }

    rcy_init_callback_proc(ogx);
    rcy->paral_rcy = OG_FALSE;
    if (rcy->capacity > OG_MIN_PARAL_RCY) {
        rcy->paral_rcy = OG_TRUE;
    }
    if (rcy->read_buf.alloc_buf == NULL) {
        int64 size = (int64)LOG_LGWR_BUF_SIZE(session);
        if (cm_aligned_malloc(size, "rcy", &rcy->read_buf) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    if (rcy->paral_rcy) {
        if (rcy->read_buf2.alloc_buf == NULL) {
            int64 size = (int64)LOG_LGWR_BUF_SIZE(session);
            if (cm_aligned_malloc(size, "rcy second buf", &rcy->read_buf2) != OG_SUCCESS) {
                cm_aligned_free(&rcy->read_buf);
                return OG_ERROR;
            }
        }
        rcy->swich_buf = OG_FALSE;
    }
    if (cm_aligned_malloc((int64)OG_ARC_COMPRESS_BUFFER_SIZE, "rcy process", &rcy->cmp_read_buf) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)OG_ARC_COMPRESS_BUFFER_SIZE, "rcy process");
        return OG_ERROR;
    }

    rcy->arch_file.handle = OG_INVALID_HANDLE;
    for (uint32 i = 0; i < OG_MAX_LOG_FILES; i++) {
        rcy->handle[i] = OG_INVALID_HANDLE;
    }

    rcy->max_scn = OG_INVALID_ID64;
    rcy->max_lrp_lsn = OG_INVALID_ID64;
    rcy->action = RECOVER_NORMAL;

    if (!rcy->paral_rcy || kernel->attr.clustered) {
        return OG_SUCCESS;
    }

    return rcy_init_context(session);
}

void rcy_close(knl_session_t *session)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;

    if (session->kernel->attr.clustered) {
        return;
    }

    rcy->is_closing = OG_TRUE;
    rcy_close_proc(session);
    for (;;) {
        if (!rcy->is_working) {
            break;
        }
    }
    cm_aligned_free(&rcy->cmp_read_buf);
    cm_aligned_free(&rcy->read_buf);
    cm_aligned_free(&rcy->read_buf2);
    rcy_free_buffer(rcy);
}

void rcy_close_file(knl_session_t *session)
{
    rcy_context_t *rcy_ctx = &session->kernel->rcy_ctx;
    log_context_t *redo_ctx = &session->kernel->redo_ctx;
    log_file_t *files = redo_ctx->files;
    uint32 i;

    if (SESSION_IS_LOG_ANALYZE(session)) {
        return;  // rbp aly session's log file handle is closed in rbp_aly_proc
    }
    cm_close_device(cm_device_type(rcy_ctx->arch_file.name), &rcy_ctx->arch_file.handle);
    rcy_ctx->arch_file.handle = OG_INVALID_HANDLE;
    rcy_ctx->arch_file.name[0] = '\0';

    for (i = 0; i < OG_MAX_LOG_FILES; i++) {
        cm_close_device(files[i].ctrl->type, &rcy_ctx->handle[i]);
    }
}

static status_t rcy_reset_file(knl_session_t *session, log_point_t *point)
{
    knl_instance_t *kernel = session->kernel;
    log_context_t *ogx = &kernel->redo_ctx;
    log_file_t *file = NULL;

    if (log_set_file_asn(session, point->asn, OG_INVALID_ID32) != OG_SUCCESS) {
        return OG_ERROR;
    }

    file = &ogx->files[dtc_my_ctrl(session)->log_first];
    /* file->head.write_pos / file->head.block_size < max int32, cannot overflow */
    point->block_id = (uint32)(file->head.write_pos / (uint32)file->head.block_size);
    ogx->free_size += log_file_freesize(file);
    return OG_SUCCESS;
}

static status_t rcy_redo_analysis(knl_session_t *session, log_point_t *curr_point)
{
    knl_instance_t *kernel = session->kernel;
    log_context_t *redo_ctx = &kernel->redo_ctx;
    log_point_t rcy_begin_point = *curr_point;
    errno_t ret;

    ret = memset_sp(&redo_ctx->redo_end_point, sizeof(log_point_t), 0, sizeof(log_point_t));
    knl_securec_check(ret);

    *curr_point = rcy_begin_point;
    return OG_SUCCESS;
}

static status_t rcy_recover_check(knl_session_t *session, log_point_t curr_point, log_point_t lrp_point)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    uint64 consistent_lfn = dtc_my_ctrl(session)->consistent_lfn;
    uint64 rcy_point_lfn = dtc_my_ctrl(session)->rcy_point.lfn;

    OG_LOG_RUN_INF("[RCY] recovery real end with file:%u,point:%u,lfn:%llu", curr_point.asn, curr_point.block_id,
                   (uint64)curr_point.lfn);
    OG_LOG_RUN_INF("[RCY] current lfn %llu, rcy point lfn %llu, consistent point %llu, lrp point lfn %llu",
                   (uint64)curr_point.lfn, (uint64)rcy_point_lfn, (uint64)consistent_lfn, (uint64)lrp_point.lfn);
    if (curr_point.lfn >= lrp_point.lfn) {
        return OG_SUCCESS;
    }

    if (RCY_IGNORE_CORRUPTED_LOG(rcy)) {
        OG_LOG_RUN_WAR("[RCY] database can not recover to lrp point");
        return OG_SUCCESS;
    }

    OG_THROW_ERROR(ERR_INVALID_RCV_END_POINT, curr_point.asn, curr_point.block_id, lrp_point.asn, lrp_point.block_id);
    knl_panic(0);
    return OG_ERROR;
}

bool32 db_terminate_lfn_reached(knl_session_t *session, uint64 curr_lfn)
{
    database_t *db = &session->kernel->db;

    if (DB_IS_PRIMARY(db) || db->terminate_lfn == OG_INVALID_LFN) {
        return OG_FALSE;
    }
    knl_panic(curr_lfn <= db->terminate_lfn);

    return ((curr_lfn == db->terminate_lfn) ? OG_TRUE : OG_FALSE);
}

/*
 * Prepare the per-cycle replay state (points, trunc point, lfn, recovery
 * watermark) before a recovery cycle starts.  Both deployments need it: a
 * clustered database is dispatched to the cluster module by the caller (see
 * db_recover_dispatch in knl_database.c) and must start from the same state, a
 * single-instance database continues into the local engine below.  Keeping it
 * here -- instead of inside rcy_recover() -- is what lets the executor stay
 * unaware of who drives it.
 */
void rcy_prepare_recover_cycle(knl_session_t *session)
{
    log_point_t curr_point = dtc_my_ctrl(session)->rcy_point;
    log_point_t lrp_point = dtc_my_ctrl(session)->lrp_point;

    log_reset_point(session, &lrp_point);
    log_reset_analysis_point(session, &lrp_point);
    ckpt_set_trunc_point(session, &curr_point);
    session->kernel->redo_ctx.lfn = curr_point.lfn;
    session->kernel->redo_ctx.analysis_lfn = curr_point.lfn;
    session->kernel->redo_ctx.curr_replay_point = curr_point;
    session->kernel->ckpt_ctx.trunc_lsn = (uint64)session->kernel->lsn;
    session->kernel->rcy_ctx.rcy_end = OG_FALSE;
}

status_t rcy_recover(knl_session_t *session)
{
    log_point_t curr_point = dtc_my_ctrl(session)->rcy_point;
    log_point_t lrp_point = dtc_my_ctrl(session)->lrp_point;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    log_context_t *log = &session->kernel->redo_ctx;
    log_batch_t *batch = NULL;
    bool32 need_more_log = OG_FALSE;
    uint32 data_size = 0;
    uint32 block_size;

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        session->kernel->db.status = DB_STATUS_RECOVERY;
        OG_LOG_RUN_INF("[RCY] database start para recovery, rcy_lsn=%llu lrp_lfn=%llu", curr_point.lsn,
                       (uint64)lrp_point.lfn);
        if (para_log_recover(session) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[RCY] para log recover failed");
            return OG_ERROR;
        }

        rcy->rcy_end = OG_TRUE;
        curr_point = dtc_my_ctrl(session)->rcy_point;
        ckpt_set_trunc_point(session, &curr_point);
        log_reset_analysis_point(session, &curr_point);
        OG_LOG_RUN_INF("[RCY] para recovery finished, recovered_end=%llu", curr_point.lsn);
        return OG_SUCCESS;
    }
    /* redo log analysis, if RBP is usable, move curr_point forward to rbp_rcy_point, skip some redo log */
    if (rcy_redo_analysis(session, &curr_point) != OG_SUCCESS) {
        rcy_close_file(session);
        OG_LOG_RUN_ERR("[RCY] database redo analysis failed");
        return OG_ERROR;
    }
    /* after log analysis, reset redo context */
    session->kernel->redo_ctx.lfn = curr_point.lfn;
    session->kernel->db.status = DB_STATUS_RECOVERY;
    (void)cm_gettimeofday(&log->replay_stat.replay_begin);

    OG_LOG_RUN_INF("[RCY] database start recovery");
    OG_LOG_RUN_INF("[RCY] recovery from file:%u,point:%u,lfn:%llu", curr_point.asn, curr_point.block_id,
                   (uint64)curr_point.lfn);
    OG_LOG_RUN_INF("[RCY] recovery expected least end with file:%u,point:%u,lfn:%llu", lrp_point.asn,
                   lrp_point.block_id, (uint64)lrp_point.lfn);

    rcy_init_proc(session);

    rcy->replay_no_lag = OG_FALSE;
    rcy->is_working = OG_TRUE;
    rcy->is_first_arch_file = OG_TRUE;
    while (rcy_load(session, &curr_point, &data_size, &block_size) == OG_SUCCESS) {
        if (rcy->is_closing) {
            rcy_close_file(session);
            OG_LOG_RUN_ERR("database recovery aborted");
            return OG_ERROR;
        }

        batch = (log_batch_t *)rcy->read_buf.aligned_buf;
        if (log_need_realloc_buf(batch, &rcy->read_buf, "rcy", OG_MAX_BATCH_SIZE)) {
            continue;
        }
        rcy->curr_group = rcy->group_list;
        rcy->curr_group_id = 0;
        if (rcy_replay(session, &curr_point, data_size, batch, block_size, &need_more_log, NULL, OG_FALSE) !=
            OG_SUCCESS) {
            rcy_close_file(session);
            return OG_ERROR;
        }

        if (!need_more_log) {
            break;
        }
    }

    cm_spin_lock(&rcy->lock, NULL);
    rcy->is_working = OG_FALSE;

    if (rcy->is_closing) {
        cm_spin_unlock(&rcy->lock);
        rcy_close_file(session);
        OG_LOG_RUN_ERR("database recovery aborted");
        return OG_ERROR;
    }

    cm_spin_unlock(&rcy->lock);
    (void)cm_gettimeofday(&log->replay_stat.replay_end);
    log->replay_stat.replay_elapsed = TIMEVAL_DIFF_US(&log->replay_stat.replay_begin, &log->replay_stat.replay_end);

    rcy_wait_replay_complete(session);
    rcy_close_proc(session);
    rcy->rcy_end = OG_TRUE;
    rcy_close_file(session);

    /* set next generate lfn equal to the previous lfn plus 1 */
    log->buf_lfn[0] = log->lfn + 1;
    log->buf_lfn[1] = log->lfn + 2;

    if (rcy_recover_check(session, curr_point, lrp_point) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (session->kernel->db.recover_for_restore && !RCY_IGNORE_CORRUPTED_LOG(rcy)) {
        if (rcy_reset_file(session, &curr_point) != OG_SUCCESS) {
            return OG_ERROR;
        }

        if (IS_PITR_RECOVER(rcy)) {
            OG_LOG_RUN_INF("[RCY] pitr clear useless archive logs");
            arch_reset_archfile(session, curr_point.asn - 1);
        }
    } else {
        log_reset_file(session, &curr_point);
    }

    log_reset_analysis_point(session, &curr_point);

    if (DB_IS_RAFT_ENABLED(session->kernel)) {
        session->kernel->raft_ctx.flush_point = curr_point;
        session->kernel->db.is_readonly = OG_TRUE;
        session->kernel->db.ctrl.core.db_role = REPL_ROLE_PHYSICAL_STANDBY;
    }

    ckpt_set_trunc_point(session, &log->curr_point);
    return OG_SUCCESS;
}

static status_t rcy_alloc_session(knl_instance_t *kernel, knl_session_t **session)
{
    if (g_knl_callback.alloc_knl_session(OG_TRUE, (knl_handle_t *)session) != OG_SUCCESS) {
        return OG_ERROR;
    }
    (*session)->curr_lsn = OG_INVALID_LSN;

    return OG_SUCCESS;
}

static void rcy_update_preload_info(rcy_preload_info_t *info, rcy_context_t *rcy, rcy_wait_stats_e rcy_event)
{
    info->curr += rcy->preload_proc_num;
    rcy->wait_stats_view[rcy_event]++;
}

static void rcy_preload_proc(thread_t *thread)
{
    rcy_preload_info_t *info = (rcy_preload_info_t *)thread->argument;
    knl_session_t *session = info->session;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    page_id_t page_id;
    buf_ctrl_t *ctrl = NULL;
    status_t status;
    rcy_page_t *page = NULL;
    cm_set_thread_name("rcy_preload");
    KNL_SESSION_SET_CURR_THREADID(session, cm_get_current_thread_id());
    for (;;) {
        if (thread->closed) {
            break;
        }

        uint32 preload_hwm = (uint32)cm_atomic_get(&rcy->preload_hwm);
        if (preload_hwm <= info->curr) {
            info->group_id = rcy->curr_group_id;
            rcy_flexible_sleep(session, rcy, NULL);
            continue;
        }
        page = &rcy->page_list[info->curr >> RCY_PAGE_LIST_MOD_BITLEN][info->curr & PCY_PAGE_LIST_MOD_MASK];
        info->group_id = page->gid;
        if ((session->kernel->db.status == DB_STATUS_OPEN) && (page->option & ENTER_PAGE_NO_READ)) {
            rcy_update_preload_info(info, rcy, ENTER_PAGE_NO_READ);
            continue;
        }

        page_id.file = page->file;
        page_id.page = page->page;

        /* RTO = 0, disable prefetch when db is recovery from RBP */
        if (SECUREC_UNLIKELY(KNL_RECOVERY_WITH_RBP(session->kernel) || IS_INVALID_PAGID(page_id))) {
            ctrl = NULL;
            rcy_update_preload_info(info, rcy, PRELOAD_BUFFER_PAGES);
            continue;
        }

        if (page_compress(session, page_id)) {
            ctrl = buf_try_alloc_compress(session, page_id, LATCH_MODE_S, ENTER_PAGE_NORMAL, BUF_ADD_HOT);
        } else {
            ctrl = buf_try_alloc_ctrl(session, page_id, LATCH_MODE_S, ENTER_PAGE_NORMAL, BUF_ADD_HOT, OG_FALSE);
        }

        if (ctrl == NULL) {
            rcy_update_preload_info(info, rcy, PRELOAD_BUFFER_PAGES);
            continue;
        }
        knl_panic(ctrl->load_status == (uint8)BUF_NEED_LOAD);

        if (DB_IS_CLUSTER(session)) {
            if (dtc_get_exclusive_owner_pages(session, &ctrl, NULL, 1) != OG_SUCCESS) {
                rcy_update_preload_info(info, rcy, PRELOAD_BUFFER_PAGES);
                buf_unlatch(session, ctrl, OG_TRUE);
                continue;
            }
        }

        if (page_compress(session, page_id)) {
            status = buf_load_group(session, ctrl);
        } else {
            status = buf_load_page(session, ctrl, page_id);
        }

        if (status != OG_SUCCESS) {
            rcy_update_preload_info(info, rcy, PRELOAD_BUFFER_PAGES);
            buf_unlatch(session, ctrl, OG_TRUE);
            continue;
        }
        rcy->wait_stats_view[PRELOAD_DISK_PAGES]++;

        buf_unlatch(session, ctrl, OG_TRUE);
        info->curr += rcy->preload_proc_num;
    }

    rcy_release_session(session);
    KNL_SESSION_CLEAR_THREADID(session);
}

void rcy_init_proc(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    rcy_context_t *rcy = &kernel->rcy_ctx;
    rcy_bucket_t *bucket = NULL;
    uint32 bucket_count;
    errno_t ret;
    uint32 i = 0;
    ELAPSED_BEGIN(rcy->paral_rcy_thread_start_work_time);

    rcy->capacity = kernel->attr.log_replay_processes;
    if (rcy->capacity > OG_MIN_PARAL_RCY) {
        rcy->paral_rcy = OG_TRUE;
        rcy->preload_proc_num = kernel->attr.rcy_preload_processes;
    } else {
        rcy->paral_rcy = OG_FALSE;
        rcy->preload_proc_num = 0;
    }

    if (!rcy->paral_rcy) {
        return;
    }

    rcy->replay_no_lag = OG_FALSE;
    rcy->swich_buf = OG_FALSE;
    bucket_count = OG_RCY_BUF_SIZE / sizeof(rcy_paral_group_t *);
    rcy->page_list_count = 0;
    rcy->preload_hwm = 0;
    rcy->rcy_end = OG_FALSE;
    ret = memset_s(rcy->page_bucket, (uint32)(OG_RCY_MAX_PAGE_COUNT * sizeof(rcy_page_bucket_t)), 0,
                   sizeof(rcy_page_bucket_t) * OG_RCY_MAX_PAGE_COUNT);
    knl_securec_check(ret);

    for (i = 0; i < rcy->capacity; i++) {
        bucket = &rcy->bucket[i];
        bucket->count = bucket_count / rcy->capacity;
        bucket->lock = 0;
        bucket->head = 0;
        bucket->tail = 0;
        bucket->first = (rcy_paral_group_t **)(rcy->buf + i * bucket->count * sizeof(rcy_paral_group_t *));
        bucket->last_replay_time = g_timer()->now;
        bucket->id = i;

        cm_init_eventfd(&bucket->eventfd);
        if (rcy_alloc_session(kernel, &bucket->session) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("rcy proc init failed as alloc session failed now=%u, capacity=%u", i, rcy->capacity);
            break;
        }

        bucket->session->dtc_session_type = session->dtc_session_type;

        if (cm_create_thread(rcy_proc, 0, bucket, &bucket->thread) != OG_SUCCESS) {
            rcy_release_session(bucket->session);
            OG_LOG_RUN_ERR("rcy proc init failed as create thread failed now=%u, capacity=%u", i, rcy->capacity);
            break;
        }

        rcy_paral_stat_t *rcy_stat = &bucket->rcy_stat;
        rcy_stat->session_id = bucket->session->id;
        rcy_stat->rcy_read_disk_page_num = 0;
        rcy_stat->rcy_read_disk_total_time = 0;
        rcy_stat->rcy_read_disk_avg_time = 0;
        rcy_stat->session_work_time = 0;
        rcy_stat->session_used_time = 0;
        rcy_stat->session_util_rate = 0;
        rcy_stat->sleep_time_in_log_add_bucket = 0;
        rcy_stat->session_replay_log_group_count = 0;
        rcy_stat->wait_cond_time = 0;

        OG_LOG_DEBUG_INF("[DTC RCY] init rcy_paral_proc,rcy->capacity=%u, session_id=%u, "
                         "sleep_time_in_log_add_bucket=%llu, session_replay_log_group_count=%llu",
                         rcy->capacity, rcy_stat->session_id, rcy_stat->sleep_time_in_log_add_bucket,
                         rcy_stat->session_replay_log_group_count);
    }

    if (i < rcy->capacity) {
        if (i > OG_MIN_PARAL_RCY) {
            rcy->capacity = i;
            rcy->paral_rcy = OG_TRUE;
        } else {
            rcy->paral_rcy = OG_FALSE;
        }
    }

    for (i = 0; i < rcy->preload_proc_num; i++) {
        rcy->preload_info[i].group_id = 0;
        rcy->preload_info->curr = i;

        if (rcy_alloc_session(kernel, &rcy->preload_info[i].session) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("rcy preload proc as alloc session failed now=%u, capacity=%u", i, rcy->preload_proc_num);
            break;
        }

        if (cm_create_thread(rcy_preload_proc, 0, &rcy->preload_info[i], &rcy->preload_thread[i]) != OG_SUCCESS) {
            rcy_release_session(rcy->preload_info[i].session);
            OG_LOG_RUN_ERR("rcy preload proc as create thread failed now=%u, capacity=%u", i, rcy->preload_proc_num);
            break;
        }
    }

    rcy->preload_proc_num = (i < rcy->preload_proc_num) ? i : rcy->preload_proc_num;
    cm_spin_lock(&rcy->lock, NULL);
    (void)cm_atomic_set(&rcy->paral_ctx_ref_count, 0);
    rcy->paral_ctx_ready = rcy->paral_rcy;
    cm_spin_unlock(&rcy->lock);

    return;
}

void rcy_close_proc(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    rcy_context_t *rcy = &kernel->rcy_ctx;
    rcy_bucket_t *bucket = NULL;
    uint32 i;

    if (!rcy->paral_rcy) {
        rcy->ops = NULL;
        return;
    }

    cm_spin_lock(&rcy->lock, NULL);
    rcy->paral_ctx_ready = OG_FALSE;
    cm_spin_unlock(&rcy->lock);
    while (cm_atomic_get(&rcy->paral_ctx_ref_count) != 0) {
        cm_spin_sleep();
    }

    /* page parallel mode: let every queued fragment finish before the workers go away */
    rcy_pp_quiesce(session);
    rcy->last_lrpl_time = 0;  // make sure parallel threads close immediately
    for (i = 0; i < rcy->capacity; i++) {
        bucket = &rcy->bucket[i];
        cm_close_thread(&bucket->thread);
        cm_release_eventfd(&bucket->eventfd);
    }
    rcy_pp_release(session);

    for (i = 0; i < rcy->preload_proc_num; i++) {
        cm_close_thread(&rcy->preload_thread[i]);
    }
    /* Keep the hooks available until all replay tasks and workers have stopped. */
    rcy->ops = NULL;
    rcy->swich_buf = OG_FALSE;
    OG_LOG_RUN_INF("[RCY] replay processes closed");
}

#ifdef LOG_DIAG
static inline void log_diag_entry(knl_session_t *session, log_entry_t *log)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    char *page = NULL;

    if (ogx->replay_procs[log->type] == NULL) {
        OG_LOG_RUN_WAR("undefined replay function for log type: %d\n", log->type);
        knl_panic(0);
        return;
    }

    page = session->curr_page;
    session->curr_page = session->log_diag_page[session->page_stack.depth - 1];

    ogx->replay_procs[log->type](session, log);
    session->curr_page = page;
}

void log_diag_page(knl_session_t *session)
{
    log_entry_t *entry = NULL;
    uint32 offset;
    uint32 group_pages = 0;

    session->log_diag = OG_TRUE;
    offset = session->page_stack.log_begin[session->page_stack.depth - 1];

    // only replay those logs which belong to current page
    while (offset < ((log_group_t *)session->log_buf)->size) {
        entry = (log_entry_t *)(session->log_buf + offset);
        offset += entry->size;
        if (RD_TYPE_IS_ENTER_PAGE(entry->type)) {
            group_pages++;
            continue;
        } else if (RD_TYPE_IS_LEAVE_PAGE(entry->type)) {
            knl_panic_log(group_pages != 0, "the group_pages is zero.");
            group_pages--;
            continue;
        }

        if (group_pages == 1) {
            log_diag_entry(session, entry);
        }
    }
    session->log_diag = OG_FALSE;
}
#endif

static bool32 need_replay_in_partial_restart(knl_session_t *session, log_entry_t *log)
{
    logic_op_t *op_type = (logic_op_t *)log->data;
    if (!OGRAC_PARTIAL_RECOVER_SESSION(session)) {
        return OG_FALSE;
    }
    if (*op_type != RD_CREATE_INDEX && *op_type != RD_ALTER_INDEX && *op_type != RD_DROP_INDEX &&
        *op_type != RD_RENAME_TABLE && *op_type != RD_ALTER_TABLE && *op_type != RD_DROP_TABLE &&
        *op_type != RD_CREATE_TABLE && *op_type != RD_TRUNCATE_TABLE && *op_type != RD_ALTER_DB_LOGICREP &&
        *op_type != RD_CREATE_USER && *op_type != RD_DROP_USER) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

void rcy_replay_logic(knl_session_t *session, log_entry_t *log)
{
    logic_op_t *op_type = (logic_op_t *)log->data;

    if (DB_NOT_READY(session) || (DB_IS_PRIMARY(&session->kernel->db)) || DB_IS_UPGRADE(session)) {
        if (*op_type != RD_UPDATE_SYSDATA_VERSION && !need_replay_in_partial_restart(session, log)) {
            return;
        }
    }

    // replay logical log need update session query_scn
    session->query_scn = DB_CURR_SCN(session);

    for (uint32 id = 0; id < LOGIC_LMGR_COUNT; id++) {
        if (g_logic_lmgrs[id].type == *op_type) {
            g_logic_lmgrs[id].replay_proc(session, log);
            return;
        }
    }

    if (*op_type >= RD_SQL_LOG_BEGIN && *op_type < RD_SQL_LOG_END) {
        if (g_knl_callback.pl_logic_log_replay(session, *op_type - RD_SQL_LOG_BEGIN,
                                               (void *)(log->data + CM_ALIGN4(sizeof(logic_op_t)))) != OG_SUCCESS) {
            int32 error_code;
            const char *error_message = NULL;
            cm_get_error(&error_code, &error_message, NULL);
            OG_LOG_RUN_ERR("sql logic log replay fail, error code:%u, error message:%s", error_code, error_message);
            cm_reset_error();
        }
    }
}

void print_replay_logic(log_entry_t *log)
{
    logic_op_t *op_type = (logic_op_t *)log->data;

    for (uint32 id = 0; id < LOGIC_LMGR_COUNT; id++) {
        if (g_logic_lmgrs[id].type == *op_type) {
            g_logic_lmgrs[id].desc_proc(log);
            return;
        }
    }
}

void rbp_aly_rbp_logic(knl_session_t *session, log_entry_t *log, uint64 lsn)
{
    logic_op_t *op_type = (logic_op_t *)log->data;

    if (DB_NOT_READY(session) || DB_IS_PRIMARY(&session->kernel->db)) {
        return;
    }

    switch (*op_type) {
        case RD_ADD_LOGFILE:
            rd_alter_add_logfile(session, log);
            break;
        case RD_DROP_LOGFILE:
            rd_alter_drop_logfile(session, log);
            break;
        default:
            rbp_aly_unsafe_entry(session, log, lsn);
            break;
    }
}

void backup_logic_entry(knl_session_t *session, log_entry_t *log, bool32 *need_unblock_backup)
{
    logic_op_t *op_type = (logic_op_t *)log->data;

    for (uint32 id = 0; id < LOGIC_LMGR_COUNT; id++) {
        if (g_logic_lmgrs[id].type == *op_type) {
            g_logic_lmgrs[id].stop_backup_proc(session, log, need_unblock_backup);
            return;
        }
    }
}

const char *rcy_logic_name(log_entry_t *log)
{
    logic_op_t *op_type = (logic_op_t *)log->data;

    for (uint32 id = 0; id < LOGIC_LMGR_COUNT; id++) {
        if (g_logic_lmgrs[id].type == *op_type) {
            return g_logic_lmgrs[id].name;
        }
    }
    return NULL;
}

const char *rcy_redo_name(log_entry_t *log)
{
    if (log->type == RD_LOGIC_OPERATION) {
        return rcy_logic_name(log);
    }

    for (uint32 id = 0; id < LMGR_COUNT; id++) {
        if (g_lmgrs[id].type == log->type) {
            return g_lmgrs[id].name;
        }
    }
    return NULL;
}
