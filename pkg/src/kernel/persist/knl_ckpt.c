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
#include "ub_pool_lifecycle.h"
#include <semaphore.h>
#include "cm_debug.h"
#include "cm_defs.h"
#include "cm_thread.h"
#include "cm_types.h"
#include "knl_common.h"
#include "cm_malloc.h"
#include "knl_context.h"
#include "knl_database.h"
#include "knl_log_persistent.h"
#include "knl_persist_module.h"
#include "cm_log.h"
#include "cm_file.h"
#include "knl_buflatch.h"
#include "knl_page.h"
#include "knl_log.h"
#include "knl_parallel_log.h"
#include "knl_ctrl_restore.h"
#include "knl_session.h"
#include "securec.h"
#include "session_defs.h"
#include "zstd.h"
#include "knl_space_ddl.h"
#include "dtc_database.h"
#include "dtc_recovery.h"
#include "dtc_switchover.h"
#include "knl_redo_mailbox.h"
#include "dtc_dls.h"
#include "dtc_dcs.h"
#include "dtc_ckpt.h"
#include "dtc_remote_lock.h"
#include "knl_rbp.h"
#include "knl_ckpt.h"
#include "repl_log_replay.h"
#include "knl_recovery.h"
#include "dtc_remote_buffer.h"
#include "dtc_gbp_recovery.h"
#include "dtc_gbp_server_fault.h"
#include "cm_ub_fault.h"
#include "dtc_remote_lock.h"

/* Only accelerate the physical standby's PP persistence while its switchover
 * request waits for primary demotion. No new lifecycle state survives cancel/failure. */
static bool32 ckpt_switchover_pp_chase(knl_session_t *session)
{
    return db_dual_cluster_standby(session) &&
        session->kernel->attr.rcy_page_parallel != RCY_PAGE_PARALLEL_OFF &&
        dtc_lrpl_async_checkpoint_active() && session->kernel->ckpt_ctx.ckpt_enabled &&
        dtc_lrpl_can_recover(session) && dtc_switch_in_demote_wait();
}

#define NEED_SYNC_LOG_INFO(ogx) ((ogx)->timed_task != CKPT_MODE_IDLE || (ogx)->trigger_task == CKPT_TRIGGER_FULL)

#define CKPT_WAIT_ENABLE_MS 2
#define CKPT_FLUSH_WAIT_MS 10
#define CKPT_PARA_FULL_EXTRA_PASS 3

#define CKPT_QUICK_GROUP_COUNT 2
#define CKPT_REFORM_WAIT_GROUP_IDLE_MS 200
static uint8 g_page_clean_finish_flag[PAGE_CLEAN_MAX_BYTES] = {0};
bool32 g_crc_verify = 0;

static inline void ckpt_verify_written_page(knl_session_t *session, dbwr_context_t *dbwr, buf_ctrl_t *ctrl,
    page_head_t *page, const char *reason)
{
    if (SECUREC_LIKELY((g_page_protect_check & PAGE_PROTECT_CHECK_CKPT) == 0)) {
        return;
    }

    /* DBWR workers share a session. Keep readback storage and file handles private to each writer. */
    if (dbwr->verify_buf.aligned_buf == NULL &&
        cm_aligned_malloc(DEFAULT_PAGE_SIZE(session), "DBWR page verification", &dbwr->verify_buf) != OG_SUCCESS) {
        OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[PAGE_PROTECT] cannot allocate DBWR readback buffer, skipping check for page %u-%u",
            AS_PAGID(page->id).file, AS_PAGID(page->id).page);
        cm_reset_error();
        return;
    }
    buf_verify_page_on_disk(session, ctrl, page, dbwr->datafiles, dbwr->verify_buf.aligned_buf, reason);
}

void ckpt_proc(thread_t *thread);
void dbwr_proc(thread_t *thread);
static status_t ckpt_perform(knl_session_t *session, ckpt_stat_items_t *stat);
static void ckpt_page_clean(knl_session_t *session, ckpt_stat_items_t *stat);

/* GBP-backed ctrl may have DRC lock_mode NULL after load-from-gbp; still flush local copy. */
static inline bool32 ckpt_need_check_owner(knl_session_t *session, buf_ctrl_t *ctrl)
{
    /* A page deliberately detached from a crashed GBP home has no owner claim
     * to prove; its LBP image is the only surviving copy and is flushed as an
     * ordinary dirty page.  The flag is only meaningful with _ENABLE_GBP_RC. */
    return (bool32)(!session->kernel->attr.enable_gbp ||
        (!ctrl->is_in_gbp && ctrl->shmem_page_meta == NULL &&
         !(session->kernel->attr.enable_gbp_rc && ctrl->gbp_sf_detached)));
}

static bool32 ckpt_ctrl_in_buffer_pool(knl_session_t *session, const buf_ctrl_t *ctrl)
{
    if (ctrl == NULL) {
        return OG_FALSE;
    }

    uintptr_t ctrl_addr = (uintptr_t)ctrl;
    for (uint32 i = 0; i < session->kernel->buf_ctx.buf_set_count; i++) {
        buf_set_t *set = &session->kernel->buf_ctx.buf_set[i];
        uintptr_t begin = (uintptr_t)set->ctrls;
        uintptr_t end = (uintptr_t)(set->ctrls + set->capacity);
        if (ctrl_addr >= begin && ctrl_addr < end) {
            return OG_TRUE;
        }
    }

    return OG_FALSE;
}

static void ckpt_validate_enque_ctrl(knl_session_t *session, const buf_ctrl_t *ctrl, const char *source, uint32 index)
{
    if (!ckpt_ctrl_in_buffer_pool(session, ctrl)) {
        knl_panic_log(0, "[CKPT] invalid ctrl before enqueue, source=%s index=%u ctrl=%p sid=%u dtc_type=%u "
                      "dirty_count=%u changed_count=%u rbp_dirty_count=%u",
                      source, index, ctrl, session->id, (uint32)session->dtc_session_type, session->dirty_count,
                      session->changed_count, session->rbp_dirty_count);
        return;
    }

    if (ctrl->page_id.file >= OG_MAX_DATA_FILES) {
        knl_panic_log(0, "[CKPT] invalid ctrl page_id before enqueue, source=%s index=%u ctrl=%p page=%u-%u sid=%u "
                      "dtc_type=%u dirty=%u remote_dirty=%u in_ckpt=%u lock_mode=%u",
                      source, index, ctrl, ctrl->page_id.file, ctrl->page_id.page, session->id,
                      (uint32)session->dtc_session_type, (uint32)ctrl->is_dirty, (uint32)ctrl->is_remote_dirty,
                      (uint32)ctrl->in_ckpt, (uint32)ctrl->lock_mode);
        return;
    }
}

static inline void ckpt_init_sort_item(ckpt_sort_item *item, buf_ctrl_t *ctrl, uint32 buf_id, bool8 need_punch,
    bool8 gbp_ckpt_mark, uint64 gbp_ckpt_lsn, uint64 gbp_claimed_state, uint64 gbp_old_state)
{
    item->ctrl = ctrl;
    item->buf_id = buf_id;
    item->need_punch = need_punch;
    item->gbp_ckpt_mark = gbp_ckpt_mark;
    item->gbp_ckpt_meta = (gbp_ckpt_mark && SECUREC_UNLIKELY(dtc_gbp_rc_enabled())) ?
        ctrl->shmem_page_meta : NULL;
    item->gbp_ckpt_lsn = gbp_ckpt_lsn;
    item->gbp_claimed_state = gbp_claimed_state;
    item->gbp_old_state = gbp_old_state;
    item->reserved[0] = 0;
    item->reserved[1] = 0;
}

static bool32 ckpt_gbp_read_stable_lsn(buf_ctrl_t *ctrl, uint64 *remote_lsn)
{
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    uint64 remote_head_lsn = 0;
    uint64 remote_tail_lsn = 0;
    uint32 home;
    bool32 guarded;

    if (shmem_page_meta == NULL || gbp_meta_home_down(shmem_page_meta) || ctrl->shmem_page_addr == NULL) {
        return OG_FALSE;
    }
    home = dtc_ub_gbp_rc_enabled() ? dtc_ub_address_node(shmem_page_meta) : DTC_UB_POOL_NODES;
    guarded = (bool32)(dtc_ub_gbp_rc_enabled() && dtc_gbp_sf_enabled() && home < DTC_UB_POOL_NODES &&
        g_instance != NULL && home != (uint32)g_instance->kernel.id);
    if (guarded && !cm_ub_guard_available()) {
        return OG_FALSE;
    }
    {
        bool32 fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                fault = OG_TRUE;
            }
        }
        if (fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(home, "ckpt stable lsn SIGBUS");
            return OG_FALSE;
        }
        remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
    }
    {
        bool32 fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_PAGE_LO(ctrl->shmem_page_addr),
                CM_UB_PAGE_HI((uintptr_t)ctrl->shmem_page_addr + g_dtc->kernel->attr.page_size - 1));
            if (guard == NULL) {
                fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                fault = OG_TRUE;
            }
        }
        if (fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(home, "ckpt stable tail SIGBUS");
            return OG_FALSE;
        }
        remote_tail_lsn = *gbp_tail_ptr_from_page(ctrl->shmem_page_addr, g_dtc->kernel->attr.page_size);
    }
    if (remote_head_lsn != remote_tail_lsn) {
        OG_LOG_DEBUG_WAR("[DTC-GBP-CKPT][%u-%u]: head/tail lsn mismatch, head lsn(%llu), tail lsn(%llu)",
            ctrl->page_id.file, ctrl->page_id.page, remote_head_lsn, remote_tail_lsn);
        return OG_FALSE;
    }

    *remote_lsn = remote_head_lsn;
    return OG_TRUE;
}

static void ckpt_gbp_rollback_claim(remote_page_info_t *shmem_page_meta, uint64 claimed_state, uint64 old_state)
{
    (void)gbp_ckpt_cas_state(shmem_page_meta, claimed_state, old_state);
}

static bool32 ckpt_gbp_store_fence_active(remote_page_info_t *shmem_page_meta)
{
    uint64 lock_ptr = 0;
    uint32 home;
    bool32 guarded;
    bool32 readonly = OG_FALSE;

    if (shmem_page_meta == NULL) {
        return OG_FALSE;
    }
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled())) {
        /* Switch-off path: the master fence check, no pool walk. */
        lock_ptr = shmem_page_meta->lock_ptr;
        return (lock_ptr == 0) ? OG_FALSE :
            ub_rw_lock_get_readonly((ub_rw_lock_t *)(uintptr_t)lock_ptr);
    }
    if (gbp_meta_home_down(shmem_page_meta)) {
        return OG_FALSE;
    }
    home = dtc_ub_address_node(shmem_page_meta);
    guarded = (bool32)(home < DTC_UB_POOL_NODES && g_instance != NULL &&
        home != (uint32)g_instance->kernel.id);
    {
        bool32 fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                fault = OG_TRUE;
            }
        }
        if (fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(home, "ckpt fence meta SIGBUS");
            return OG_FALSE;
        }
        lock_ptr = shmem_page_meta->lock_ptr;
    }
    if (lock_ptr == 0) {
        return OG_FALSE;
    }
    {
        bool32 fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO((const void *)(uintptr_t)lock_ptr),
                CM_UB_OBJ_HI((const void *)(uintptr_t)lock_ptr, UB_RW_LOCK_SIZE));
            if (guard == NULL) {
                fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                fault = OG_TRUE;
            }
        }
        if (fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(home, "ckpt fence SIGBUS");
            return OG_FALSE;
        }
        readonly = ub_rw_lock_get_readonly((ub_rw_lock_t *)(uintptr_t)lock_ptr);
    }
    return readonly;
}

/*
 * Pull local body up to stable remote head before any GBP ckpt claim.
 * No claim is held yet, so failure paths do not need rollback.
 */
static ckpt_gbp_prepare_result_t ckpt_gbp_catchup_local_to_remote(knl_session_t *session, buf_ctrl_t *ctrl,
    uint64 remote_lsn)
{
    bool32 is_load = OG_FALSE;
    status_t ret = OG_SUCCESS;

    if (ctrl->page->lsn >= remote_lsn) {
        return CKPT_GBP_PREPARE_FLUSHABLE;
    }

    ret = dtc_buf_check_local_page(session, ctrl, LATCH_MODE_S, &is_load);
    if (ret != OG_SUCCESS) {
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC-GBP-CKPT][%u-%u]: check local page failed before load from gbp, local_lsn(%llu), "
            "remote_lsn(%llu), ret(%d)",
            ctrl->page_id.file, ctrl->page_id.page, (uint64)ctrl->page->lsn, (uint64)remote_lsn, ret);
        if (session->kernel->attr.enable_gbp_rc &&
            (ret == DTC_GBP_RETRY || ret == DTC_GBP_HOME_DOWN || ret == DTC_GBP_GUARD_UNAVAILABLE)) {
            /* Server-fault retry statuses carry no cm error code; classify them as
             * retryable instead of a permanent error that pins the page forever.
             * With the recovery switch off the upstream EAGAIN handling below is
             * the only classifier. */
            return ctrl->shmem_page_meta == NULL ? CKPT_GBP_PREPARE_SKIP : CKPT_GBP_PREPARE_RETRY;
        }
        if (cm_get_error_code() == ERR_GBP_MSG_EAGAIN || cm_get_error_code() == ERR_DCS_MSG_EAGAIN) {
            if (ctrl->shmem_page_meta == NULL) {
                return CKPT_GBP_PREPARE_SKIP;
            }
            return CKPT_GBP_PREPARE_RETRY;
        }
        return CKPT_GBP_PREPARE_ERROR;
    }

    if (is_load || ctrl->page->lsn < remote_lsn) {
        ret = dtc_buf_try_load_from_gbp(session, ctrl, LATCH_MODE_S);
    }
    if (cm_atomic32_get(&ctrl->gbp_lock_local.s_ref) > 0) {
        (void)dtc_buf_gbp_unhold(session, ctrl, LATCH_MODE_S);
    }
    if (ret != OG_SUCCESS) {
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC-GBP-CKPT][%u-%u]: load from gbp failed before checkpoint flush, local_lsn(%llu), "
            "remote_lsn(%llu), ret(%d)",
            ctrl->page_id.file, ctrl->page_id.page, (uint64)ctrl->page->lsn, (uint64)remote_lsn, ret);
        if (session->kernel->attr.enable_gbp_rc &&
            (ret == DTC_GBP_RETRY || ret == DTC_GBP_HOME_DOWN || ret == DTC_GBP_GUARD_UNAVAILABLE)) {
            return ctrl->shmem_page_meta == NULL ? CKPT_GBP_PREPARE_SKIP : CKPT_GBP_PREPARE_RETRY;
        }
        if (cm_get_error_code() == ERR_GBP_MSG_EAGAIN || cm_get_error_code() == ERR_DCS_MSG_EAGAIN) {
            if (ctrl->shmem_page_meta == NULL) {
                return CKPT_GBP_PREPARE_SKIP;
            }
            return CKPT_GBP_PREPARE_RETRY;
        }
        return CKPT_GBP_PREPARE_ERROR;
    }
    if (ctrl->page->lsn < remote_lsn) {
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC-GBP-CKPT][%u-%u]: retry because local page is still stale after load from gbp, "
            "local_lsn(%llu), remote_lsn(%llu)",
            ctrl->page_id.file, ctrl->page_id.page, (uint64)ctrl->page->lsn, (uint64)remote_lsn);
        return CKPT_GBP_PREPARE_RETRY;
    }
    return CKPT_GBP_PREPARE_FLUSHABLE;
}

/* Evicted generation: slot image is already durable; drop local dirty/ckpt and do not write the slot. */
static void ckpt_drop_retired_gbp_ctrl(knl_session_t *session, ckpt_context_t *ogx, buf_ctrl_t *ctrl)
{
    if (ctrl->in_ckpt) {
        if (ogx->batch_end == ctrl) {
            ogx->batch_end = ctrl->ckpt_prev;
        }
        ckpt_pop_page(session, ogx, ctrl);
    }
    ctrl->is_dirty = 0;
    ctrl->is_remote_dirty = 0;
    ctrl->is_in_gbp = OG_FALSE;
    ctrl->is_hot = OG_FALSE;
    ctrl->shmem_page_meta = NULL;
    ctrl->shmem_page_addr = NULL;
    ctrl->gbp_slot_generation = 0;
    ctrl->force_request = 1;
    ctrl->lock_mode = DRC_LOCK_NULL;
}

/*
 * Drop stale dirty that must not write datafile: leftover without a live mapping, or behind
 * the eviction barrier_lsn. Leftover without meta is post-eviction residual
 * (promote now attaches local mapping) — see dtc_buf_gbp_leftover.
 */
static void ckpt_gbp_drop_forbidden_dirty(knl_session_t *session, ckpt_context_t *ogx, buf_ctrl_t *ctrl,
    const char *reason, uint64 barrier_lsn, bool32 page_in_gbp)
{
    (void)reason;
    (void)barrier_lsn;
    (void)page_in_gbp;
    if (ctrl->in_ckpt) {
        if (ogx->batch_end == ctrl) {
            ogx->batch_end = ctrl->ckpt_prev;
        }
        ckpt_pop_page(session, ogx, ctrl);
    }
    ctrl->is_dirty = 0;
    ctrl->is_remote_dirty = 0;
    ctrl->force_request = 1;
}

/*
 * meta==NULL + GBP leftover only (same gate as try_local / dtc_buf_gbp_leftover):
 *
 * 1) Still hot in GBP without a slot mapping → SKIP (page_still_in_gbp). Must not
 *    baseline-flush the local body. Promote attaches mapping; this is stale leftover.
 * 2) Post-eviction leftover: DRC already cold; require page->lsn >= barrier_lsn (buf_res->lsn
 *    set at eviction) or SKIP (behind_barrier).
 *
 * No finish-time raise needed.
 */
static ckpt_gbp_prepare_result_t ckpt_gbp_enforce_drc_barrier(knl_session_t *session, ckpt_context_t *ogx,
    buf_ctrl_t *ctrl, bool32 allow_catchup_retry)
{
    uint64 barrier_lsn = 0;
    bool32 page_in_gbp = OG_FALSE;

    (void)allow_catchup_retry;
    if (!DB_IS_CLUSTER(session) || !session->kernel->attr.enable_gbp) {
        return CKPT_GBP_PREPARE_FLUSHABLE;
    }
    /* Same leftover gate as try_local: ordinary dirty (no GBP flags) must not query DRC. */
    if (!ctrl->is_in_gbp && !ctrl->is_hot && ctrl->disk_expect_lsn == 0) {
        return CKPT_GBP_PREPARE_FLUSHABLE;
    }
    if (dcs_gbp_get_page_ckpt_guard(session, ctrl->page_id, &barrier_lsn, &page_in_gbp) != OG_SUCCESS) {
        /*
         * The guard query talks to the page's DRC master.  During a server
         * fault that master may be the departed node and every retry fails
         * until remaster, while remaster itself waits for this checkpoint:
         * retrying here spins the checkpoint forever.  With the peer pool down
         * and no shared binding left, no remote owner can hold or flush the
         * page, so the local dirty image is the only surviving copy; flush it
         * as an ordinary dirty page instead of waiting for the dead master.
         */
        if (dtc_gbp_sf_local_authority(ctrl)) {
            return CKPT_GBP_PREPARE_FLUSHABLE;
        }
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC-GBP-CKPT][%u-%u]: retry because ckpt guard query failed, local_lsn(%llu)",
            ctrl->page_id.file, ctrl->page_id.page, (uint64)ctrl->page->lsn);
        return CKPT_GBP_PREPARE_RETRY;
    }
    if (page_in_gbp) {
        /* Case 1: still hot in GBP but this ctrl has no mapping (stale leftover). */
        ckpt_gbp_drop_forbidden_dirty(session, ogx, ctrl, "page_still_in_gbp", barrier_lsn, page_in_gbp);
        return CKPT_GBP_PREPARE_SKIP;
    }
    if (barrier_lsn == 0 || ctrl->page->lsn >= barrier_lsn) {
        return CKPT_GBP_PREPARE_FLUSHABLE;
    }
    /* Case 2: cold after eviction but local body still behind the eviction floor. */
    ckpt_gbp_drop_forbidden_dirty(session, ogx, ctrl, "behind_barrier", barrier_lsn, page_in_gbp);
    return CKPT_GBP_PREPARE_SKIP;
}

/*
 * GBP ckpt prepare:
 * - meta==NULL + leftover: case1 DRC is_in_gbp → SKIP; case2 cold → page->lsn >= barrier_lsn
 *   (see ckpt_gbp_enforce_drc_barrier / dtc_buf_gbp_leftover). Ordinary dirty flushes as 18a6dbac.
 * - live mapping: store fence / catchup / slot watermark only (no DRC raise on finish)
 * - expect_lsn = page->lsn only; never MAX(..., flushed) above body
 * - expect < flushed => RETRY; == => FLUSHABLE; > => CLAIMED
 */
static ckpt_gbp_prepare_result_t ckpt_gbp_prepare_flush_inner(knl_session_t *session, ckpt_context_t *ogx, buf_ctrl_t *ctrl,
    uint64 *gbp_ckpt_lsn, uint64 *gbp_claimed_state, uint64 *gbp_old_state)
{
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    uint64 remote_lsn;
    uint64 expect_lsn;
    uint64 state;
    uint64 flushed_lsn;
    uint64 claimed_state;
    ckpt_gbp_prepare_result_t catchup_ret;

    *gbp_ckpt_lsn = 0;
    *gbp_claimed_state = 0;
    *gbp_old_state = 0;
    if (!DB_IS_CLUSTER(session) || !session->kernel->attr.enable_gbp) {
        return CKPT_GBP_PREPARE_FLUSHABLE;
    }
    if (shmem_page_meta == NULL) {
        if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc)) {
            /*
             * A promoted old owner must bind the shared metadata before its dirty
             * image can be flushed. It cannot fall back to an unserialized write.
             * Server fault is the exception: the promoted binding is unreachable
             * and RETRY here would spin the checkpoint (and block reform) forever;
             * keep the only surviving copy and flush it as an ordinary dirty page.
             */
            bool32 sf_peer_down = OG_FALSE;
            for (uint32 n = 0; n < DTC_UB_POOL_NODES; n++) {
                if (n != (uint32)session->kernel->id && dtc_ub_pool_is_down(n)) {
                    sf_peer_down = OG_TRUE;
                }
            }
            if (ctrl->is_in_gbp && sf_peer_down) {
                ctrl->is_in_gbp = OG_FALSE;
                ctrl->is_hot = OG_FALSE;
                ctrl->force_request = 1;
                return CKPT_GBP_PREPARE_FLUSHABLE;
            }
            return ctrl->is_in_gbp ? CKPT_GBP_PREPARE_RETRY : CKPT_GBP_PREPARE_FLUSHABLE;
        }
        /* meta==NULL: only leftover asks DRC (stale / post-evict). Ordinary dirty → 18a6dbac. */
        return ckpt_gbp_enforce_drc_barrier(session, ogx, ctrl, OG_FALSE);
    }

    bool32 identity_match;
    if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc)) {
        uint32 id_home = dtc_ub_address_node(shmem_page_meta);
        bool32 id_guarded = (bool32)(dtc_gbp_sf_enabled() && id_home < DTC_UB_POOL_NODES &&
            id_home != (uint32)session->kernel->id);
        bool32 fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (id_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                fault = OG_TRUE;
            }
        }
        if (fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(id_home, "ckpt identity SIGBUS");
            return CKPT_GBP_PREPARE_RETRY;
        }
        identity_match = (bool32)(shmem_page_meta->file_id == ctrl->page_id.file &&
            shmem_page_meta->page_id == ctrl->page_id.page &&
            shmem_page_meta->generation == ctrl->gbp_slot_generation);
    } else {
        /* Switch-off path: the master identity compare, no pool walk. */
        identity_match = (bool32)(shmem_page_meta->file_id == ctrl->page_id.file &&
            shmem_page_meta->page_id == ctrl->page_id.page &&
            shmem_page_meta->generation == ctrl->gbp_slot_generation);
    }
    if (!identity_match) {
        ckpt_drop_retired_gbp_ctrl(session, ogx, ctrl);
        return CKPT_GBP_PREPARE_SKIP;
    }

    /*
     * Live GBP mapping: rely on slot watermark / fence / catchup only.
     * Do not query DRC buf_res->lsn here — that RPC contends with hot migrate/access.
     * §6 barrier stays on meta==NULL (and compress-all-null) paths.
     */
    if (ckpt_gbp_store_fence_active(shmem_page_meta)) {
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC-GBP-CKPT][%u-%u]: retry because gbp store fence is active, local_lsn(%llu)",
            ctrl->page_id.file, ctrl->page_id.page, (uint64)ctrl->page->lsn);
        return CKPT_GBP_PREPARE_RETRY;
    }

    if (!ckpt_gbp_read_stable_lsn(ctrl, &remote_lsn)) {
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC-GBP-CKPT][%u-%u]: retry because gbp lsn is unstable, local_lsn(%llu)",
            ctrl->page_id.file, ctrl->page_id.page, (uint64)ctrl->page->lsn);
        return CKPT_GBP_PREPARE_RETRY;
    }

    catchup_ret = ckpt_gbp_catchup_local_to_remote(session, ctrl, remote_lsn);
    if (catchup_ret != CKPT_GBP_PREPARE_FLUSHABLE) {
        return catchup_ret;
    }

    if (ckpt_gbp_store_fence_active(shmem_page_meta)) {
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC-GBP-CKPT][%u-%u]: retry because gbp store fence became active after catchup, local_lsn(%llu)",
            ctrl->page_id.file, ctrl->page_id.page, (uint64)ctrl->page->lsn);
        return CKPT_GBP_PREPARE_RETRY;
    }

    if (!ckpt_gbp_read_stable_lsn(ctrl, &remote_lsn)) {
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC-GBP-CKPT][%u-%u]: retry because gbp lsn became unstable after catchup, local_lsn(%llu)",
            ctrl->page_id.file, ctrl->page_id.page, (uint64)ctrl->page->lsn);
        return CKPT_GBP_PREPARE_RETRY;
    }
    if (ctrl->page->lsn < remote_lsn) {
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC-GBP-CKPT][%u-%u]: retry because local fell behind remote after catchup, "
            "local_lsn(%llu), remote_lsn(%llu)",
            ctrl->page_id.file, ctrl->page_id.page, (uint64)ctrl->page->lsn, (uint64)remote_lsn);
        return CKPT_GBP_PREPARE_RETRY;
    }

    expect_lsn = ctrl->page->lsn;

    for (;;) {
        state = gbp_ckpt_get_state(shmem_page_meta);
        if (gbp_ckpt_state_is_marked(state)) {
            OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[DTC-GBP-CKPT][%u-%u]: retry because remote ckpt mark is set, expect_lsn(%llu), "
                "remote_lsn(%llu), mark_lsn(%llu), state(%llu)",
                ctrl->page_id.file, ctrl->page_id.page, (uint64)expect_lsn, (uint64)remote_lsn,
                (uint64)gbp_ckpt_state_lsn(state), (uint64)state);
            return CKPT_GBP_PREPARE_RETRY;
        }

        flushed_lsn = gbp_ckpt_state_lsn(state);
        if (expect_lsn < flushed_lsn) {
            OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[DTC-GBP-CKPT][%u-%u]: retry because local body is behind flushed watermark, "
                "expect_lsn(%llu), flushed_lsn(%llu), remote_lsn(%llu)",
                ctrl->page_id.file, ctrl->page_id.page, (uint64)expect_lsn, (uint64)flushed_lsn,
                (uint64)remote_lsn);
            return CKPT_GBP_PREPARE_RETRY;
        }
        if (expect_lsn == flushed_lsn) {
            OG_LOG_DEBUG_INF("[DTC-GBP-CKPT][%u-%u]: gbp watermark already covers body, flush without claim, "
                "expect_lsn(%llu), flushed_lsn(%llu)",
                ctrl->page_id.file, ctrl->page_id.page, (uint64)expect_lsn, (uint64)flushed_lsn);
            return CKPT_GBP_PREPARE_FLUSHABLE;
        }

        claimed_state = gbp_ckpt_pack_state(OG_TRUE, expect_lsn);
        if (gbp_ckpt_cas_state(shmem_page_meta, state, claimed_state)) {
            break;
        }
    }

    if (ckpt_gbp_store_fence_active(shmem_page_meta) || ctrl->page->lsn != expect_lsn) {
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC-GBP-CKPT][%u-%u]: rollback claim after fence/body change, expect_lsn(%llu), "
            "local_lsn(%llu), fence(%u)",
            ctrl->page_id.file, ctrl->page_id.page, (uint64)expect_lsn, (uint64)ctrl->page->lsn,
            (uint32)ckpt_gbp_store_fence_active(shmem_page_meta));
        ckpt_gbp_rollback_claim(shmem_page_meta, claimed_state, state);
        return CKPT_GBP_PREPARE_RETRY;
    }

    if (!ckpt_gbp_read_stable_lsn(ctrl, &remote_lsn) || expect_lsn < remote_lsn) {
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC-GBP-CKPT][%u-%u]: rollback claim because remote advanced past expect, "
            "expect_lsn(%llu), remote_lsn(%llu)",
            ctrl->page_id.file, ctrl->page_id.page, (uint64)expect_lsn, (uint64)remote_lsn);
        ckpt_gbp_rollback_claim(shmem_page_meta, claimed_state, state);
        return CKPT_GBP_PREPARE_RETRY;
    }

    *gbp_ckpt_lsn = expect_lsn;
    *gbp_claimed_state = claimed_state;
    *gbp_old_state = state;
    OG_LOG_DEBUG_INF("[DTC-GBP-CKPT][%u-%u]: gbp page need flush, flush_lsn(%llu), state(%llu)",
        ctrl->page_id.file, ctrl->page_id.page, (uint64)*gbp_ckpt_lsn,
        (uint64)*gbp_claimed_state);
    return CKPT_GBP_PREPARE_CLAIMED;
}

ckpt_gbp_prepare_result_t ckpt_gbp_prepare_flush(knl_session_t *session, ckpt_context_t *ogx, buf_ctrl_t *ctrl,
    uint64 *gbp_ckpt_lsn, uint64 *gbp_claimed_state, uint64 *gbp_old_state)
{
    remote_page_info_t *meta = ctrl->shmem_page_meta;
    if (SECUREC_LIKELY(!session->kernel->attr.enable_gbp_rc)) {
        /* Switch-off path: the master prepare flow, without the recovery pin. */
        return ckpt_gbp_prepare_flush_inner(session, ogx, ctrl, gbp_ckpt_lsn, gbp_claimed_state, gbp_old_state);
    }
    /*
     * Resolve the dead-home state before any dereference.  A ctrl still bound
     * to the dead peer pool must detach below instead of reading the pool.
     */
    bool32 home_down = (bool32)(meta != NULL && gbp_meta_home_down(meta));
    if (home_down) {
        /*
         * Server fault: the shared home is gone, so its flush/claim protocol
         * can never complete.  Keeping the local image and flushing it as an
         * ordinary dirty page is the only durable path; returning RETRY here
         * only spins the checkpoint (and blocks reform) forever.  Do this
         * before entering the UB scope: a dead pool must not gate the detach.
         */
        status_t status = dtc_gbp_sf_detach_ctrl(session, ctrl, dtc_ub_address_node(meta),
            "checkpoint home down");
        return (status == OG_SUCCESS) ? CKPT_GBP_PREPARE_FLUSHABLE : CKPT_GBP_PREPARE_RETRY;
    }
    DTC_UB_SCOPE_OR_RETURN(CKPT_GBP_PREPARE_RETRY);
    if (!dtc_gbp_ckpt_begin(meta)) {
        return CKPT_GBP_PREPARE_RETRY;
    }
    ckpt_gbp_prepare_result_t result = ckpt_gbp_prepare_flush_inner(session, ogx, ctrl,
        gbp_ckpt_lsn, gbp_claimed_state, gbp_old_state);
    if (result != CKPT_GBP_PREPARE_CLAIMED) {
        dtc_gbp_ckpt_end(meta);
    }
    return result;
}

static void ckpt_gbp_finish_remote_flush(knl_session_t *session, ckpt_sort_item *item)
{
    remote_page_info_t *shmem_page_meta = NULL;
    uint64 state;
    uint64 new_state;
    bool32 rc_enabled = dtc_gbp_rc_enabled();

    if (!item->gbp_ckpt_mark) {
        return;
    }
    if (SECUREC_LIKELY(!rc_enabled)) {
        /* Switch-off path: use the live ctrl binding and revalidate the slot identity. */
        if (item->ctrl == NULL || item->ctrl->shmem_page_meta == NULL) {
            return;
        }
        shmem_page_meta = item->ctrl->shmem_page_meta;
        if (shmem_page_meta->generation != item->ctrl->gbp_slot_generation ||
            shmem_page_meta->file_id != item->ctrl->page_id.file ||
            shmem_page_meta->page_id != item->ctrl->page_id.page) {
            OG_LOG_DEBUG_INF("[DTC-GBP-CKPT][%u-%u]: skip finish, slot=%u-%u gen=%u ctrl_gen=%u",
                item->ctrl->page_id.file, item->ctrl->page_id.page, shmem_page_meta->file_id,
                shmem_page_meta->page_id, shmem_page_meta->generation, item->ctrl->gbp_slot_generation);
            item->gbp_ckpt_mark = OG_FALSE;
            return;
        }
    } else {
        shmem_page_meta = item->gbp_ckpt_meta;
        if (shmem_page_meta == NULL) {
            return;
        }
        if (gbp_meta_home_down(shmem_page_meta)) {
            /* The pool died while the I/O was in flight; the claim mark is gone
             * with it and cannot be cleared.  Release the local pin only. */
            item->gbp_ckpt_mark = OG_FALSE;
            item->gbp_ckpt_meta = NULL;
            dtc_gbp_ckpt_end(shmem_page_meta);
            return;
        }
    }
    for (;;) {
        state = gbp_ckpt_get_state(shmem_page_meta);
        if (!gbp_ckpt_state_is_marked(state)) {
            break;
        }

        if (state != item->gbp_claimed_state) {
            OG_LOG_DEBUG_INF("[DTC-GBP-CKPT][%u-%u]: skip clearing unexpected ckpt state, current(%llu), "
                "claimed(%llu), flush_lsn(%llu)", item->ctrl->page_id.file, item->ctrl->page_id.page,
                state, item->gbp_claimed_state, item->gbp_ckpt_lsn);
            break;
        }

        new_state = gbp_ckpt_pack_state(OG_FALSE, item->gbp_ckpt_lsn);
        if (gbp_ckpt_cas_state(shmem_page_meta, item->gbp_claimed_state, new_state)) {
            /* No finish raise: while is_in_gbp, meta==NULL flush is forbidden; eviction sets lsn. */
            break;
        }
    }

    item->gbp_ckpt_mark = OG_FALSE;
    if (SECUREC_UNLIKELY(rc_enabled)) {
        item->gbp_ckpt_meta = NULL;
        dtc_gbp_ckpt_end(shmem_page_meta);
    }
}

static inline void ckpt_finish_flushed_item(knl_session_t *session, ckpt_sort_item *item)
{
    if (session->kernel->attr.enable_gbp) {
        ckpt_gbp_finish_remote_flush(session, item);
    }
    item->ctrl->is_marked = 0;
}

static void ckpt_finish_flushed_range(knl_session_t *session, ckpt_context_t *ogx, uint32 begin, uint32 end)
{
    ckpt_group_t *group = &ogx->group[ogx->fid];

    for (uint32 i = begin; i <= end; i++) {
        ckpt_finish_flushed_item(session, &group->items[i]);
    }
}

static inline void init_ckpt_part_group(knl_session_t *session)
{
    if (cm_dbs_is_enable_dbs() == OG_FALSE || cm_dbs_is_enable_batch_flush() == OG_FALSE) {
        return;
    }
    knl_instance_t *kernel = session->kernel;
    ckpt_context_t *ogx = &kernel->ckpt_ctx;
    for (uint32 i = 0; i < cm_dbs_get_part_num(); i++) {
        ogx->ckpt_part_group[i].count = 0;
    }
}

static inline uint64 ckpt_stat_time_diff(uint64 begin_time, uint64 end_time)
{
    if (end_time > begin_time) {
        return (end_time - begin_time);
    }
    return 0;
}

static inline void ckpt_param_init(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    ckpt_context_t *ogx = &kernel->ckpt_ctx;

    ogx->dbwr_count = kernel->attr.dbwr_processes;
    ogx->double_write = kernel->attr.enable_double_write;
}

status_t dbwr_aio_init(knl_session_t *session, dbwr_context_t *dbwr)
{
    knl_instance_t *kernel = session->kernel;
    errno_t ret;

    if (!session->kernel->attr.enable_asynch) {
        return OG_SUCCESS;
    }

    ret = memset_sp(&dbwr->async_ctx.aio_ctx, sizeof(cm_io_context_t), 0, sizeof(cm_io_context_t));
    knl_securec_check(ret);

    if (cm_aio_setup(&kernel->aio_lib, OG_CKPT_GROUP_SIZE(session), &dbwr->async_ctx.aio_ctx) != OG_SUCCESS) {
        OG_LOG_RUN_WAR("[CKPT]: setup asynchronous I/O context failed, errno %d", errno);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t dbwr_init(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    ckpt_context_t *ogx = &kernel->ckpt_ctx;
    dbwr_context_t *dbwr = NULL;
    errno_t ret;
    uint32 sid = (session->kernel->attr.enable_quick_ckpt) ? SESSION_ID_CKPT_PREPARE : SESSION_ID_DBWR;

    for (uint32 i = 0; i < ogx->dbwr_count; i++) {
        dbwr = &ogx->dbwr[i];
        dbwr->dbwr_trigger = OG_FALSE;
        dbwr->session = kernel->sessions[sid];
        dbwr->verify_buf = (aligned_buf_t){ 0 };
        ret = memset_sp(&dbwr->datafiles, OG_MAX_DATA_FILES * sizeof(int32), 0xFF, OG_MAX_DATA_FILES * sizeof(int32));
        knl_securec_check(ret);
#ifdef WIN32
        dbwr->sem = CreateSemaphore(NULL, 0, 1, NULL);
#else
        sem_init(&dbwr->sem, 0, 0);

        if (dbwr_aio_init(session, dbwr) != OG_SUCCESS) {
            return OG_ERROR;
        }
#endif  // WIN32
    }

    return OG_SUCCESS;
}

static status_t ckpt_init_group_buffer(knl_session_t *session, ckpt_group_t *group)
{
    knl_instance_t *kernel = session->kernel;
    uint32 iocbs_size = 0;
    if (kernel->attr.enable_asynch) {
        if (DB_ATTR_CLUSTER(session)) {
            iocbs_size = OG_CKPT_GROUP_SIZE(session) * CM_IOCB_LENTH_EX;
        } else {
            iocbs_size = OG_CKPT_GROUP_SIZE(session) * CM_IOCB_LENTH;
        }
        group->iocbs_buf = (char *)malloc(iocbs_size);
        if (group->iocbs_buf == NULL) {
            OG_LOG_RUN_ERR("[CKPT] iocb malloc fail, is cluster: %u, iocbs_size: %u",
                           DB_ATTR_CLUSTER(session), iocbs_size);
            return OG_ERROR;
        }
        OG_LOG_RUN_INF("[CKPT] iocb malloc success, is cluster: %u, iocbs_size: %u",
                       DB_ATTR_CLUSTER(session), iocbs_size);
    }
    return OG_SUCCESS;
}

static status_t ckpt_init_group(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    ckpt_context_t *ogx = &kernel->ckpt_ctx;

    knl_securec_check(memset_sp(ogx->group, CKPT_QUICK_GROUP_COUNT * sizeof(ckpt_group_t), 0,
                                CKPT_QUICK_GROUP_COUNT * sizeof(ckpt_group_t)));
    ogx->group[0].buf = kernel->attr.ckpt_buf;
    if (ckpt_init_group_buffer(session, &ogx->group[0]) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (kernel->attr.enable_quick_ckpt) {
        ogx->group[1].buf = kernel->attr.ckpt_buf + kernel->attr.dbwr_buf_size / CKPT_QUICK_GROUP_COUNT;
        if (ckpt_init_group_buffer(session, &ogx->group[1]) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

status_t ckpt_init(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    ckpt_context_t *ogx = &kernel->ckpt_ctx;
    errno_t ret;

    ret = memset_sp(ogx, sizeof(ckpt_context_t), 0, sizeof(ckpt_context_t));
    knl_securec_check(ret);

    ckpt_param_init(session);

    cm_init_cond(&ogx->ckpt_cond);

    ogx->ckpt_enabled = OG_TRUE;
    ogx->trigger_task = CKPT_MODE_IDLE;
    ogx->timed_task = CKPT_MODE_IDLE;
    ogx->trigger_completion = NULL;
    ogx->trigger_finish_num = 0;
    ogx->stat.proc_wait_cnt = 0;
    ogx->full_trigger_active_num = 0;
    ogx->dw_file = -1;
    ogx->batch_end = NULL;
    ogx->clean_end = NULL;
    ogx->ckpt_blocked = OG_FALSE;
    OG_INIT_SPIN_LOCK(ogx->disable_lock);
    ogx->disable_cnt = 0;
    ogx->ckpt_enable_update_point = OG_TRUE;
    ogx->page_cleanning = OG_FALSE;
    ogx->disable_update_point_cnt = 0;
    ogx->wid = 0;
    ogx->fid = (kernel->attr.enable_quick_ckpt) ? 1 : 0;
    (void)sem_init(&ogx->flush_sem, 0, 0);

    if (dbwr_init(session) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (ckpt_init_group(session) != OG_SUCCESS) {
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

void ckpt_load(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    ckpt_context_t *ogx = &kernel->ckpt_ctx;

    ogx->lrp_point = dtc_my_ctrl(session)->lrp_point;

    ogx->edp_group.count = 0;
    ogx->remote_edp_group.count = 0;
    ogx->remote_edp_clean_group.count = 0;
    ogx->local_edp_clean_group.count = 0;
    ogx->edp_group.lock = 0;
    ogx->remote_edp_group.lock = 0;
    ogx->remote_edp_clean_group.lock = 0;
    ogx->local_edp_clean_group.lock = 0;
}

void ckpt_close(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    ckpt_context_t *ogx = &kernel->ckpt_ctx;

#ifndef WIN32
    ogx->thread.closed = OG_TRUE;
#endif

    cm_close_thread(&ogx->thread);

    if (kernel->attr.enable_quick_ckpt) {
        ogx->ckpt_prepare_thread.closed = OG_TRUE;
        (void)sem_post(&ogx->flush_sem);
    }

    for (uint32 i = 0; i < ogx->dbwr_count; i++) {
#ifndef WIN32
        ogx->dbwr[i].thread.closed = OG_TRUE;
        ogx->dbwr[i].dbwr_trigger = OG_TRUE;
        (void)sem_post(&ogx->dbwr[i].sem);
#endif
        cm_close_thread(&ogx->dbwr[i].thread);
    }
    cm_close_file(ogx->dw_file);
    ogx->dw_file = OG_INVALID_HANDLE;
#ifndef WIN32
    for (uint32 i = 0; i < CKPT_QUICK_GROUP_COUNT; i++) {
        if (ogx->group[i].iocbs_buf != NULL) {
            free(ogx->group[i].iocbs_buf);
            ogx->group[i].iocbs_buf = NULL;
        }
    }
#endif
}

static void ckpt_para_heap_swap(ckpt_queue_t *queue, uint32 i, uint32 j)
{
    buf_ctrl_t *a = queue->para_trunc_heap[i];
    buf_ctrl_t *b = queue->para_trunc_heap[j];

    queue->para_trunc_heap[i] = b;
    queue->para_trunc_heap[j] = a;
    b->para_trunc_heap_idx = i;
    a->para_trunc_heap_idx = j;
}

static void ckpt_para_heap_up(ckpt_queue_t *queue, uint32 i)
{
    while (i > 1) {
        uint32 parent = i / 2;
        if (queue->para_trunc_heap[parent]->trunc_point.lsn <= queue->para_trunc_heap[i]->trunc_point.lsn) {
            break;
        }
        ckpt_para_heap_swap(queue, parent, i);
        i = parent;
    }
}

static void ckpt_para_heap_down(ckpt_queue_t *queue, uint32 i)
{
    uint32 n = queue->para_trunc_heap_n;

    for (;;) {
        uint32 left = i * 2;
        uint32 right = left + 1;
        uint32 best = i;

        if (left <= n && queue->para_trunc_heap[left]->trunc_point.lsn < queue->para_trunc_heap[best]->trunc_point.lsn) {
            best = left;
        }
        if (right <= n &&
            queue->para_trunc_heap[right]->trunc_point.lsn < queue->para_trunc_heap[best]->trunc_point.lsn) {
            best = right;
        }
        if (best == i) {
            break;
        }
        ckpt_para_heap_swap(queue, i, best);
        i = best;
    }
}

static bool32 ckpt_para_heap_grow(ckpt_queue_t *queue)
{
    uint32 cap = (queue->para_trunc_heap_cap == 0) ? 1024 : queue->para_trunc_heap_cap * 2;
    uint32 i;
    buf_ctrl_t **mem = (buf_ctrl_t **)cm_malloc(sizeof(buf_ctrl_t *) * ((size_t)cap + 1));

    if (mem == NULL) {
        return OG_FALSE;
    }
    for (i = 1; i <= queue->para_trunc_heap_n; i++) {
        mem[i] = queue->para_trunc_heap[i];
    }
    if (queue->para_trunc_heap != NULL) {
        cm_free(queue->para_trunc_heap);
    }
    queue->para_trunc_heap = mem;
    queue->para_trunc_heap_cap = cap;
    return OG_TRUE;
}

static void ckpt_para_heap_push(ckpt_queue_t *queue, buf_ctrl_t *ctrl)
{
    uint32 n;

    if (queue->para_trunc_heap_broken) {
        ctrl->para_trunc_heap_idx = 0;
        return;
    }
    if (queue->para_trunc_heap_n == queue->para_trunc_heap_cap && !ckpt_para_heap_grow(queue)) {
        queue->para_trunc_heap_broken = OG_TRUE;
        ctrl->para_trunc_heap_idx = 0;
        return;
    }

    n = ++queue->para_trunc_heap_n;
    queue->para_trunc_heap[n] = ctrl;
    ctrl->para_trunc_heap_idx = n;
    ckpt_para_heap_up(queue, n);
}

static void ckpt_para_heap_remove(ckpt_queue_t *queue, buf_ctrl_t *ctrl)
{
    uint32 i = ctrl->para_trunc_heap_idx;
    uint32 n;
    buf_ctrl_t *moved;

    ctrl->para_trunc_heap_idx = 0;
    if (queue->para_trunc_heap_broken || i == 0 || queue->para_trunc_heap == NULL || i > queue->para_trunc_heap_n) {
        return;
    }

    n = queue->para_trunc_heap_n;
    if (i == n) {
        queue->para_trunc_heap_n = n - 1;
        return;
    }

    moved = queue->para_trunc_heap[n];
    queue->para_trunc_heap[i] = moved;
    moved->para_trunc_heap_idx = i;
    queue->para_trunc_heap_n = n - 1;
    if (i > 1 && moved->trunc_point.lsn < queue->para_trunc_heap[i / 2]->trunc_point.lsn) {
        ckpt_para_heap_up(queue, i);
    } else {
        ckpt_para_heap_down(queue, i);
    }
}

/*
 * Partial restart may finish once every page pinned at or before snapshot_lsn
 * is gone. FIFO order is not lsn order, so the oldest pin is the trunc heap
 * minimum. This does not choose which page is written. A broken heap cannot
 * prove the oldest pin, and the caller keeps waiting until the queue is empty.
 */
bool32 ckpt_para_prcy_flushed(knl_session_t *session, uint64 snapshot_lsn)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    ckpt_queue_t *queue = &ogx->queue;
    bool32 done = OG_FALSE;
    uint64 oldest;

    cm_spin_lock(&queue->lock, &session->stat->spin_stat.stat_ckpt_queue);
    if (queue->count == 0) {
        done = OG_TRUE;
    } else if (snapshot_lsn != 0 && !queue->para_trunc_heap_broken && queue->para_trunc_heap != NULL &&
               queue->para_trunc_heap_n > 0) {
        oldest = queue->para_trunc_heap[1]->trunc_point.lsn;
        done = (bool32)(oldest > snapshot_lsn);
    }
    cm_spin_unlock(&queue->lock);
    return done;
}

static void ckpt_para_protect_locked(ckpt_queue_t *queue, log_point_t *trunc_point)
{
    uint64 pin;

    if (queue->para_trunc_heap_broken || queue->para_trunc_heap_n == 0 || queue->para_trunc_heap == NULL) {
        trunc_point->asn = 0;
        trunc_point->block_id = 0;
        trunc_point->rst_id = 0;
        trunc_point->lfn = 0;
        trunc_point->lsn = 0;
        return;
    }

    *trunc_point = queue->para_trunc_heap[1]->trunc_point;
    pin = trunc_point->lsn;
    if (pin <= 1) {
        trunc_point->lsn = 0;
        trunc_point->lfn = 0;
    } else {
        trunc_point->lsn = pin - 1;
        trunc_point->lfn = pin - 1;
    }
}

static inline void ckpt_assign_page_trunc_point(knl_session_t *session, buf_ctrl_t *ctrl,
                                                  const log_point_t *queue_trunc)
{
    /*
     * Serial: pin the page to the already-durable queue trunc (lgwr advances it).
     * Parallel: a per-lane flush high-water is not a prefix. Pin to this page's
     * dirty_redo_lsn. ckpt_enque_page raises that to the kernel lsn before the
     * atomic op's redo is assigned, so a long DDL cannot publish a stale
     * session curr_lsn and pull rcy backwards.
     */
    ctrl->trunc_point = *queue_trunc;
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        uint64 pin = ctrl->dirty_redo_lsn;

        if (pin == 0) {
            pin = (session->curr_lsn != 0) ? session->curr_lsn : 1;
            ctrl->dirty_redo_lsn = pin;
        }
        ctrl->trunc_point.lsn = pin;
        ctrl->trunc_point.lfn = pin;
    }
}

// Parallel: safe point is global commit prefix (compare by lsn); serial: compare by original log_point.
static inline int32 ckpt_cmp_point(knl_session_t *session, log_point_t *l, log_point_t *r)
{
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        return log_cmp_point_lsn(l, r);
    }

    return log_cmp_point(l, r);
}

static bool32 ckpt_get_valid_trunc_point(knl_session_t *session, ckpt_group_t *group, log_point_t *trunc_point)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;

    if (!ENABLE_PARA_LOG_FLUSH(session)) {
        if (group->trunc_point_valid) {
            *trunc_point = group->trunc_point;
            return OG_TRUE;
        }

        cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
        if (ogx->queue.count != 0) {
            *trunc_point = ogx->queue.first->trunc_point;
            cm_spin_unlock(&ogx->queue.lock);
            return OG_TRUE;
        }
        cm_spin_unlock(&ogx->queue.lock);

        return OG_FALSE;
    }

    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    if (ogx->queue.count == 0) {
        cm_spin_unlock(&ogx->queue.lock);
        return OG_FALSE;
    }
    ckpt_para_protect_locked(&ogx->queue, trunc_point);
    cm_spin_unlock(&ogx->queue.lock);
    return OG_TRUE;
}

static inline bool32 ckpt_rbp_private_lsn_enabled(knl_session_t *session)
{
    return ckpt_rbp_strips_private_lsn((bool32)KNL_RBP_ENABLE(session->kernel), cm_dbs_is_enable_dbs(),
                                       (bool32)ENABLE_PARA_LOG_FLUSH(session));
}

static inline bool32 ckpt_same_log_point(log_point_t *left, log_point_t *right)
{
    return (bool32)(left->rst_id == right->rst_id && left->asn == right->asn &&
                    left->block_id == right->block_id && left->lfn == right->lfn);
}

static inline void ckpt_strip_rbp_private_lsn(knl_session_t *session, log_point_t *point)
{
    if (ckpt_rbp_private_lsn_enabled(session)) {
        point->lsn = 0;
        return;
    }
    if (ENABLE_PARA_LOG_FLUSH(session) && KNL_RBP_ENABLE(session->kernel) && point->lsn != 0) {
        OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                             "[CKPT][PARA RBP] keep rcy curr_lsn=%llu lfn=%llu", point->lsn, (uint64)point->lfn);
    }
}

static void ckpt_get_queue_trunc_point(knl_session_t *session, log_point_t *point, bool32 keep_rbp_lsn)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;

    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    *point = ogx->queue.trunc_point;
    cm_spin_unlock(&ogx->queue.lock);
    if (!keep_rbp_lsn) {
        ckpt_strip_rbp_private_lsn(session, point);
    }
}

static void ckpt_set_rbp_lrp_point(knl_session_t *session, log_point_t *point, uint64 rbp_lsn)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    log_point_t rbp_point;

    if (!ckpt_rbp_private_lsn_enabled(session)) {
        return;
    }

    rbp_point = *point;
    rbp_point.lsn = rbp_lsn;
    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    ogx->rbp_lrp_point = rbp_point;
    cm_spin_unlock(&ogx->queue.lock);
}

static void ckpt_set_rbp_reset_point(knl_session_t *session, log_point_t *point, uint64 rbp_lsn)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    log_point_t rbp_point;

    if (!ckpt_rbp_private_lsn_enabled(session)) {
        return;
    }

    rbp_point = *point;
    rbp_point.lsn = rbp_lsn;
    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    ogx->rbp_ckpt_reset_point = rbp_point;
    cm_spin_unlock(&ogx->queue.lock);
}

static void ckpt_set_rbp_reset_from_lrp(knl_session_t *session, log_point_t *lrp_point)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    log_point_t reset_point;

    if (!ckpt_rbp_private_lsn_enabled(session)) {
        return;
    }

    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    reset_point = *lrp_point;
    reset_point.lsn = 0;
    if (ckpt_same_log_point(&ogx->rbp_lrp_point, lrp_point)) {
        reset_point.lsn = ogx->rbp_lrp_point.lsn;
    }
    ogx->rbp_ckpt_reset_point = reset_point;
    cm_spin_unlock(&ogx->queue.lock);
}

/* True when a session still holds redo that log_atomic_op_end has not enqueued. */
static bool32 ckpt_para_session_redo_pending(knl_instance_t *kernel)
{
    uint32 i;

    for (i = 0; i < OG_MAX_SESSIONS; i++) {
        knl_session_t *se = kernel->sessions[i];

        if (se == NULL) {
            continue;
        }
        if (se->atomic_op || se->dirty_count > 0 || se->changed_count > 0 || se->rbp_dirty_count > 0) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

/*
 * Queue empty does not mean lrp is a safe trunc point: parallel curr_lsn is not a
 * dense prefix, and lrp may still be the recovery end. log_atomic_op_end enqueues
 * dirty pages before it assigns the new curr_lsn. Once the queue is empty and no
 * session is inside an atomic op, kernel->lsn is the last completed redo.
 * Called only from the parallel branch, and only after the queue was observed empty.
 */
static void ckpt_para_publish_idle_rcy(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    dtc_node_ctrl_t *ctrl = dtc_my_ctrl(session);
    log_point_t point;
    uint64 target;
    uint64 prev;

    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    if (ogx->queue.count != 0) {
        cm_spin_unlock(&ogx->queue.lock);
        return;
    }
    target = (uint64)cm_atomic_get(&session->kernel->lsn);
    cm_spin_unlock(&ogx->queue.lock);
    if (target == 0 || target <= ctrl->rcy_point.lsn) {
        return;
    }
    if (ckpt_para_session_redo_pending(session->kernel)) {
        return;
    }

    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    if (ogx->queue.count != 0 || (uint64)cm_atomic_get(&session->kernel->lsn) != target) {
        cm_spin_unlock(&ogx->queue.lock);
        return;
    }
    cm_spin_unlock(&ogx->queue.lock);
    if (ckpt_para_session_redo_pending(session->kernel)) {
        return;
    }
    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    if (ogx->queue.count != 0) {
        cm_spin_unlock(&ogx->queue.lock);
        return;
    }
    cm_spin_unlock(&ogx->queue.lock);

    prev = ctrl->rcy_point.lsn;
    point = ctrl->rcy_point;
    point.asn = 0;
    point.block_id = 0;
    point.rst_id = session->kernel->db.ctrl.core.resetlogs.rst_id;
    point.lfn = target;
    point.lsn = target;
    ctrl->rcy_point = point;
    if (DB_IS_CLUSTER(session) && ckpt_cmp_point(session, &ogx->lrp_point, &ctrl->rcy_point) < 0) {
        ogx->lrp_point = ctrl->rcy_point;
        ctrl->lrp_point = ctrl->rcy_point;
        ckpt_set_rbp_lrp_point(session, &point, target);
    }
    ckpt_set_rbp_reset_point(session, &point, target);
    OG_LOG_RUN_INF("[CKPT][PARA] empty ckpt queue, publish rcy curr_lsn=%llu prev=%llu", target, prev);
}

static void ckpt_update_log_point(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    ckpt_group_t *group = &ogx->group[ogx->fid];
    log_point_t trunc_point;
    log_point_t ctrl_point;

    /*
     * when recovering file in mount status, ckpt can't update log point because there are only dirty pages
     * of the file to recover in queue.
     */
    if (IS_FILE_RECOVER(session)) {
        return;
    }

    /*
     * Parallel replay leaves the new heap and index images in the buffer and keeps
     * rcy_point at the pre-recovery checkpoint. Moving rcy from a partial flush makes
     * the next crash skip redo for whichever of those pages is not on disk yet.
     * ckpt_publish_rcy_to_lrp advances rcy once the buffer is clean.
     */
    if (ENABLE_PARA_LOG_FLUSH(session) && DB_NOT_READY(session)) {
        return;
    }

    if (ckpt_get_valid_trunc_point(session, group, &trunc_point)) {
        dtc_node_ctrl_t *ctrl = dtc_my_ctrl(session);
        ckpt_set_rbp_reset_point(session, &trunc_point, trunc_point.lsn);
        ctrl_point = trunc_point;
        ckpt_strip_rbp_private_lsn(session, &ctrl_point);
        ctrl->rcy_point = ctrl_point;
        if (DB_IS_CLUSTER(session) && ckpt_cmp_point(session, &ogx->lrp_point, &ctrl->rcy_point) < 0) {
            ogx->lrp_point = ctrl->rcy_point;
            ctrl->lrp_point = ctrl->rcy_point;
            ckpt_set_rbp_lrp_point(session, &trunc_point, trunc_point.lsn);
        }
        return;
    }

    /*
     * We can not directly set rcy_point to lrp_point when ckpt queue is empty.
     * Because it doesn't mean all dirty pages have been flushed to disk.
     * Serial mode may promote rcy to lrp after recovery is finished (DB ready or
     * recover_for_restore). Parallel LSN is not a dense prefix: empty-queue must
     * not copy lrp (recovered_end) into rcy. rcy advances from trunc_point of
     * pages this ckpt wrote, from the idle publish below when no atomic op is in
     * progress, or from ckpt_publish_rcy_to_lrp() after a waited FULL.
     */
    if (!DB_NOT_READY(session) || session->kernel->db.recover_for_restore) {
        if (ENABLE_PARA_LOG_FLUSH(session)) {
            rcy_context_t *rcy = &session->kernel->rcy_ctx;
            uint64 flushed_lsn = cm_atomic_barrier_read(&session->kernel->redo_ctx.flushed_lsn);

            if (RCY_IGNORE_CORRUPTED_LOG(rcy) && flushed_lsn < ogx->lrp_point.lsn) {
                dtc_node_ctrl_t *ctrl = dtc_my_ctrl(session);
                ctrl->rcy_point.asn = 0;
                ctrl->rcy_point.block_id = 0;
                ctrl->rcy_point.rst_id = session->kernel->db.ctrl.core.resetlogs.rst_id;
                ctrl->rcy_point.lfn = flushed_lsn;
                ctrl->rcy_point.lsn = flushed_lsn;
                return;
            }

            if (DB_IS_READONLY(session) &&
                ckpt_cmp_point(session, &group->trunc_point_snapshot, &ogx->lrp_point) < 0) {
                dtc_my_ctrl(session)->rcy_point = group->trunc_point_snapshot;
                return;
            }
            if (!DB_NOT_READY(session)) {
                ckpt_para_publish_idle_rcy(session);
            }
            return;
        } else {
            rcy_context_t *rcy = &session->kernel->rcy_ctx;
            log_point_t last_point = session->kernel->redo_ctx.curr_point;

            if (RCY_IGNORE_CORRUPTED_LOG(rcy) && last_point.lfn < ogx->lrp_point.lfn) {
                ckpt_set_rbp_reset_point(session, &last_point, 0);
                dtc_my_ctrl(session)->rcy_point = last_point;
                return;
            }

            /*
            * Logical logs do not generate dirty pages, so lfn of lrp_point could be less than trunc_point_snapshot_lfn
            * probablely. In this scenario, we should set rcy_point to lrp_point still.
            */
            if (DB_IS_READONLY(session) && group->trunc_point_snapshot.lfn < ogx->lrp_point.lfn) {
                ckpt_set_rbp_reset_point(session, &group->trunc_point_snapshot, group->trunc_point_snapshot.lsn);
                ctrl_point = group->trunc_point_snapshot;
                ckpt_strip_rbp_private_lsn(session, &ctrl_point);
                dtc_my_ctrl(session)->rcy_point = ctrl_point;
                return;
            }
        }

        if (ckpt_cmp_point(session, &(dtc_my_ctrl(session)->rcy_point), &(ogx->lrp_point)) <= 0) {
            ckpt_set_rbp_reset_from_lrp(session, &ogx->lrp_point);
            dtc_my_ctrl(session)->rcy_point = ogx->lrp_point;
            dtc_my_ctrl(session)->consistent_lfn = ogx->lrp_point.lfn;
        }
    }
}

/*
 * A dual-cluster physical standby replays independent source streams into one
 * checkpoint queue.  The single queue.trunc_point/curr_node_idx pair cannot
 * describe each source's own safe RCY.  The replay side records a per-source
 * completed point together with the checkpoint enqueue sequence reached at
 * that moment; publish a source's point only after every page enqueued before
 * it has left the checkpoint queue.
 *
 */
static bool32 ckpt_uses_per_source_rcy(knl_session_t *session)
{
    database_t *db = &session->kernel->db;
    /* The recovery cycle arms this flag only for a multi-source physical
     * standby.  Recheck the deployment here because a promoted primary or a
     * recycled recovery context can carry a stale in-memory flag. */
    return db_dual_cluster_standby(session) && session->kernel->ckpt_ctx.per_source_rcy_enabled &&
        DB_IS_CLUSTER(session) && DB_IS_OPEN(session) &&
        (DB_CLUSTER_NO_CMS || dtc_lrpl_can_recover(session)) &&
        db->ctrl.core.node_count > 1 && !cm_dbs_is_enable_dbs() &&
        !db->recover_for_restore && !KNL_RECOVERY_WITH_RBP(session->kernel);
}

/* Same-source ordering only; coordinates of different streams never compare. */
static bool32 ckpt_rcy_point_after(const log_point_t *next, const log_point_t *previous)
{
    if (next->lfn != previous->lfn) {
        return next->lfn > previous->lfn;
    }
    if (next->rst_id != previous->rst_id) {
        return next->rst_id > previous->rst_id;
    }
    if (next->asn != previous->asn) {
        return next->asn > previous->asn;
    }
    return next->block_id > previous->block_id;
}


/* Capture before another group can dequeue pages. Flush groups commit in order. */
static void ckpt_capture_source_rcy(knl_session_t *session, ckpt_group_t *group)
{
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;
    ckpt_queue_t *queue = &ckpt->queue;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    uint32 count = session->kernel->db.ctrl.core.node_count;
    group->source_rcy_snapshot.source_rcy_generation = 0;
    if (!ckpt_uses_per_source_rcy(session) || count > OG_MAX_INSTANCES) {
        return;
    }

    cm_spin_lock(&queue->lock, &session->stat->spin_stat.stat_ckpt_queue);
    if (queue->first != NULL && queue->first->ckpt_enqueue_seq == 0) {
        cm_spin_unlock(&queue->lock);
        return;
    }
    uint64 ready_seq = queue->first == NULL ? queue->enqueue_seq : queue->first->ckpt_enqueue_seq - 1;
    group->source_rcy_snapshot.source_rcy_generation = ckpt->source_rcy_generation;
    for (uint32 i = 0; i < count; i++) {
        group->source_rcy_snapshot.source_rcy_epochs[i] = 0;
        group->source_rcy_snapshot.source_rcy_scns[i] = 0;
        rcy_ckpt_progress_t *progress = &rcy->node_ckpt_progress[i];
        if (!progress->target.valid) {
            progress->target = progress->latest;
            progress->latest = (rcy_ckpt_mark_t){ 0 };
        }
        if (!progress->target.valid || progress->target.seq > ready_seq) {
            continue;
        }

        /* If this group covers both marks, it can publish the newer one. */
        if (progress->latest.valid && progress->latest.seq <= ready_seq) {
            progress->latest.scn = MAX(progress->target.scn, progress->latest.scn);
            progress->target = progress->latest;
            progress->latest = (rcy_ckpt_mark_t){ 0 };
        }
        group->source_rcy_snapshot.source_rcy_points[i] = progress->target.point;
        group->source_rcy_snapshot.source_rcy_scns[i] = progress->target.scn;
        group->source_rcy_snapshot.source_rcy_epochs[i] = rcy->node_current_owner_epoch[i];
        group->source_rcy_snapshot.source_rcy_configs[i] = rcy->node_current_configuration[i];

        /* Keep the next target fixed while replay continues advancing latest. */
        progress->target = progress->latest;
        progress->latest = (rcy_ckpt_mark_t){ 0 };
    }
    cm_spin_unlock(&queue->lock);
}

static bool32 ckpt_source_rcy_pending(knl_session_t *session)
{
    if (!ckpt_uses_per_source_rcy(session)) {
        return OG_FALSE;
    }
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    bool32 pending = OG_FALSE;
    cm_spin_lock(&ckpt->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    for (uint32 i = 0; i < session->kernel->db.ctrl.core.node_count; i++) {
        if (rcy->node_ckpt_progress[i].target.valid || rcy->node_ckpt_progress[i].latest.valid) {
            pending = OG_TRUE;
            break;
        }
    }
    cm_spin_unlock(&ckpt->queue.lock);
    return pending;
}

static bool32 ckpt_source_rcy_snapshot_matches(const ckpt_source_rcy_snapshot_t *snapshot,
    const rcy_context_t *rcy, uint32 node_id)
{
    return snapshot->source_rcy_epochs[node_id] != 0 &&
        snapshot->source_rcy_epochs[node_id] == rcy->node_current_owner_epoch[node_id] &&
        snapshot->source_rcy_configs[node_id] == rcy->node_current_configuration[node_id];
}

/* Called only after this group's pages have been flushed successfully. */
static void ckpt_stage_flushed_source_rcy(knl_session_t *session, ckpt_group_t *group)
{
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    ckpt_source_rcy_snapshot_t *snapshot = &group->source_rcy_snapshot;
    ckpt_source_rcy_snapshot_t *ready = &ckpt->source_rcy_ready;
    uint32 count = session->kernel->db.ctrl.core.node_count;
    if (snapshot->source_rcy_generation == 0 || count > OG_MAX_INSTANCES) {
        return;
    }

    cm_latch_x(&ckpt->source_rcy_latch, session->id, NULL);
    if (ckpt_uses_per_source_rcy(session) && snapshot->source_rcy_generation == ckpt->source_rcy_generation) {
        if (ready->source_rcy_generation != snapshot->source_rcy_generation) {
            *ready = (ckpt_source_rcy_snapshot_t){ 0 };
            ready->source_rcy_generation = snapshot->source_rcy_generation;
        }
        for (uint32 i = 0; i < count; i++) {
            if (!ckpt_source_rcy_snapshot_matches(snapshot, rcy, i)) {
                continue;
            }
            if (!ckpt_source_rcy_snapshot_matches(ready, rcy, i)) {
                ready->source_rcy_points[i] = snapshot->source_rcy_points[i];
                ready->source_rcy_scns[i] = snapshot->source_rcy_scns[i];
                ready->source_rcy_epochs[i] = snapshot->source_rcy_epochs[i];
                ready->source_rcy_configs[i] = snapshot->source_rcy_configs[i];
                continue;
            }
            if (ckpt_rcy_point_after(&snapshot->source_rcy_points[i], &ready->source_rcy_points[i])) {
                ready->source_rcy_points[i] = snapshot->source_rcy_points[i];
            }
            ready->source_rcy_scns[i] = MAX(ready->source_rcy_scns[i], snapshot->source_rcy_scns[i]);
        }
    }
    snapshot->source_rcy_generation = 0;
    cm_unlatch(&ckpt->source_rcy_latch, NULL);
}

static bool32 ckpt_reuse_covered(knl_session_t *session, const log_point_t *rcy, const log_point_t *target)
{
    if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
        return rcy->lsn >= target->lsn;
    }
    return rcy->lfn >= target->lfn && rcy->rst_id >= target->rst_id &&
        (rcy->rst_id > target->rst_id || rcy->asn > target->asn ||
        (rcy->asn == target->asn && rcy->block_id > target->block_id));
}

static void ckpt_publish_source_rcy(knl_session_t *session)
{
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;
    database_t *db = &session->kernel->db;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    uint32 count = db->ctrl.core.node_count;
    ckpt_source_rcy_snapshot_t *ready = &ckpt->source_rcy_ready;
    if (count > OG_MAX_INSTANCES) {
        return;
    }

    cm_latch_x(&ckpt->source_rcy_latch, session->id, NULL);
    if (!ckpt_uses_per_source_rcy(session) || ready->source_rcy_generation == 0 ||
        ready->source_rcy_generation != ckpt->source_rcy_generation) {
        cm_unlatch(&ckpt->source_rcy_latch, NULL);
        return;
    }
    knl_scn_t scn = 0;
    bool32 advances = OG_FALSE;
    cm_spin_lock(&db->ctrl_lock, NULL);
    for (uint32 i = 0; i < count; i++) {
        if (ckpt_source_rcy_snapshot_matches(ready, rcy, i)) {
            dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, i);
            advances |= ckpt_rcy_point_after(&ready->source_rcy_points[i], &ctrl->rcy_point);
            scn = MAX(scn, ready->source_rcy_scns[i]);
        }
    }
    cm_spin_unlock(&db->ctrl_lock);
    if (!advances) {
        ready->source_rcy_generation = 0;
        cm_unlatch(&ckpt->source_rcy_latch, NULL);
        return;
    }
    /* Any standby instance may restart from its own node control page. Save
     * the covered SCN on all those pages before any RCY can release redo. */
    if (scn != 0) {
        for (uint32 i = 0; i < count; i++) {
            cm_spin_lock(&db->ctrl_lock, NULL);
            dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, i);
            ctrl->scn = MAX(ctrl->scn, scn);
            cm_spin_unlock(&db->ctrl_lock);
            if (dtc_save_ctrl(session, i) != OG_SUCCESS) {
                cm_unlatch(&ckpt->source_rcy_latch, NULL);
                KNL_SESSION_CLEAR_THREADID(session);
                CM_ABORT(0, "ABORT INFO: save replay SCN failed before publishing per-source RCY");
            }
        }
    }
    for (uint32 i = 0; i < count; i++) {
        if (!ckpt_source_rcy_snapshot_matches(ready, rcy, i)) {
            continue;
        }
        cm_spin_lock(&db->ctrl_lock, NULL);
        dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, i);
        bool32 forward = ckpt_rcy_point_after(&ready->source_rcy_points[i], &ctrl->rcy_point);
        if (forward) {
            ctrl->rcy_point = ready->source_rcy_points[i];
            if (ckpt->standby_async_rcy) {
                ctrl->consistent_lfn = MAX(ctrl->consistent_lfn, ctrl->rcy_point.lfn);
                ctrl->lfn = MAX(ctrl->lfn, (atomic_t)ctrl->rcy_point.lfn);
                ctrl->lsn = MAX(ctrl->lsn, (atomic_t)ctrl->rcy_point.lsn);
            }
        }
        cm_spin_unlock(&db->ctrl_lock);
        if (!forward) {
            continue;
        }
        if (dtc_save_ctrl(session, i) != OG_SUCCESS) {
            cm_unlatch(&ckpt->source_rcy_latch, NULL);
            KNL_SESSION_CLEAR_THREADID(session);
            CM_ABORT(0, "ABORT INFO: save core control file failed when publishing per-source RCY");
        }
        const log_point_t *point = &ready->source_rcy_points[i];
        cm_spin_lock(&ckpt->lock, NULL);
        if (ckpt->reuse_pending[i] && ckpt_reuse_covered(session, point, &ckpt->reuse_targets[i])) {
            ckpt->reuse_pending[i] = OG_FALSE;
        }
        cm_spin_unlock(&ckpt->lock);
        OG_LOG_RUN_INF("[RCY-PERSIST] node_id=%u rst_id=%u asn=%u end_block=%u lfn=%llu "
                       "owner_epoch=%llu configuration=%llu persisted_mono_us=%llu",
                       i, (uint32)point->rst_id, point->asn, point->block_id, (uint64)point->lfn,
                       ready->source_rcy_epochs[i], ready->source_rcy_configs[i], (uint64)cm_monotonic_now());
    }
    ready->source_rcy_generation = 0;
    cm_unlatch(&ckpt->source_rcy_latch, NULL);
}

void ckpt_update_log_point_slave_role(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    uint32 curr_node_idx = 0;

    /*
     * when recovering file in mount status, ckpt can't update log point because there are only dirty pages
     * of the file to recover in queue.
     */
    if (IS_FILE_RECOVER(session)) {
        return;
    }

    if (ogx->per_source_rcy_enabled) {
        ckpt_publish_source_rcy(session);
        return;
    }

    if (ogx->trigger_task == CKPT_TRIGGER_FULL_STANDBY) {
        for (uint32 i = 0; i < g_dtc->profile.node_count; i++) {
            dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, i);
            log_point_t *applied = &session->kernel->rcy_ctx.node_applied_point[i];

            if (DB_IS_CLUSTER(session) && ckpt_cmp_point(session, applied, &ctrl->rcy_point) > 0) {
                ctrl->rcy_point = *applied;
                if (dtc_save_ctrl(session, i) != OG_SUCCESS) {
                    KNL_SESSION_CLEAR_THREADID(session);
                    CM_ABORT(0, "ABORT INFO: save core control file failed when ckpt update log point");
                }
            }
            OG_LOG_RUN_INF("[CKPT_TRIGGER_FULL_STANDBY] node: %d, ctrl->lfn: %llu, ctrl->lsn: %llu, applied.lfn: %llu, applied.lsn: %llu",
                           i, (uint64)ctrl->rcy_point.lfn, ctrl->rcy_point.lsn,
                               (uint64)applied->lfn, applied->lsn);
        }
        return;
    }

    if (ogx->queue.count != 0) {
        cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
        curr_node_idx = ogx->queue.first->curr_node_idx;
        dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, curr_node_idx);
        ctrl->rcy_point = ogx->queue.first->trunc_point;
        cm_spin_unlock(&ogx->queue.lock);

        if (dtc_save_ctrl(session, curr_node_idx) != OG_SUCCESS) {
            KNL_SESSION_CLEAR_THREADID(session);
            CM_ABORT(0, "ABORT INFO: save core control file failed when ckpt update log point");
        }
    }
}

void ckpt_reset_point(knl_session_t *session, log_point_t *point)
{
    knl_instance_t *kernel = session->kernel;
    ckpt_context_t *ogx = &kernel->ckpt_ctx;

    dtc_my_ctrl(session)->rcy_point = *point;
    ogx->lrp_point = *point;
    dtc_my_ctrl(session)->lrp_point = *point;

    dtc_my_ctrl(session)->consistent_lfn = point->lfn;
    ckpt_set_rbp_lrp_point(session, point, 0);
    ckpt_set_rbp_reset_point(session, point, 0);
}

static bool32 ckpt_para_page_dirty_unqueued(knl_session_t *session)
{
    buf_context_t *buf_ctx = &session->kernel->buf_ctx;
    uint32 set_id;

    for (set_id = 0; set_id < buf_ctx->buf_set_count; set_id++) {
        buf_set_t *set = &buf_ctx->buf_set[set_id];
        uint32 i;

        for (i = 0; i < set->hwm; i++) {
            buf_ctrl_t *ctrl = &set->ctrls[i];

            if (!ctrl->is_dirty || ctrl->in_ckpt || ctrl->bucket_id == OG_INVALID_ID32) {
                continue;
            }
            if (ctrl->page == NULL || ctrl->page->size_units == 0) {
                continue;
            }
            if (ctrl->page_id.file >= OG_MAX_DATA_FILES) {
                continue;
            }
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static void ckpt_para_requeue_dirty(knl_session_t *session)
{
    buf_context_t *buf_ctx = &session->kernel->buf_ctx;
    uint32 set_id;

    for (set_id = 0; set_id < buf_ctx->buf_set_count; set_id++) {
        buf_set_t *set = &buf_ctx->buf_set[set_id];
        uint32 i;

        for (i = 0; i < set->hwm; i++) {
            buf_ctrl_t *ctrl = &set->ctrls[i];

            if (!ctrl->is_dirty || ctrl->in_ckpt || ctrl->is_marked || ctrl->bucket_id == OG_INVALID_ID32) {
                continue;
            }
            if (ctrl->page == NULL || ctrl->page->size_units == 0) {
                continue;
            }
            if (ctrl->page_id.file >= OG_MAX_DATA_FILES || ctrl->ckpt_prev != NULL || ctrl->ckpt_next != NULL) {
                continue;
            }
            ckpt_enque_one_page(session, ctrl);
        }
    }
}

static bool32 ckpt_para_rcy_publish_safe(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;

    if (ogx->queue.count != 0 || ckpt_para_session_redo_pending(session->kernel)) {
        return OG_FALSE;
    }
    if (ckpt_para_page_dirty_unqueued(session)) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

bool32 ckpt_para_replay_durable(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;

    /*
     * Only crash recovery, before the database is open, may refuse to publish.
     * Partial recovery and shutdown already waited for their own checkpoint and
     * still have to move rcy; a clean-buffer test there drops the new point or
     * trips the shutdown equality check.
     */
    if (!ENABLE_PARA_LOG_FLUSH(session) || !DB_NOT_READY(session)) {
        return OG_TRUE;
    }
    if (!ckpt_para_rcy_publish_safe(session) && !ckpt_para_session_redo_pending(session->kernel)) {
        ckpt_para_requeue_dirty(session);
        ckpt_trigger(session, OG_TRUE, CKPT_TRIGGER_FULL);
    }
    if (!ckpt_para_rcy_publish_safe(session)) {
        /*
         * Pages already in the ckpt queue keep rcy behind their pin after open.
         * Only a dirty page outside that queue still needs a shutdown requeue.
         * Do not freeze rcy here: after open, user atomic ops also look unqueued.
         */
        if (ckpt_para_page_dirty_unqueued(session)) {
            ogx->para_hold_rcy = OG_TRUE;
        }
        return OG_FALSE;
    }
    ogx->para_hold_rcy = OG_FALSE;
    return OG_TRUE;
}

void ckpt_publish_rcy_to_lrp(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    dtc_node_ctrl_t *ctrl = dtc_my_ctrl(session);

    if (ckpt_cmp_point(session, &ctrl->rcy_point, &ogx->lrp_point) > 0) {
        return;
    }

    /*
     * Shutdown is the only caller once the database is open. Background work is
     * already stopped, so stragglers can be queued and flushed before rcy moves.
     */
    if (ENABLE_PARA_LOG_FLUSH(session) && !DB_NOT_READY(session) && ogx->para_hold_rcy &&
        !ckpt_para_session_redo_pending(session->kernel)) {
        ckpt_para_requeue_dirty(session);
        ckpt_trigger(session, OG_TRUE, CKPT_TRIGGER_FULL);
        if (!ckpt_para_page_dirty_unqueued(session)) {
            ogx->para_hold_rcy = OG_FALSE;
        }
    }

    /*
     * lrp may already be recovered_end while the replayed heap page is on disk and the
     * index page is only in the buffer. Publishing that lrp drops the index redo.
     * Flush the leftovers first. If any page is still dirty, keep the old rcy.
     * This refusal applies only while the database is still in recovery.
     */
    if (ENABLE_PARA_LOG_FLUSH(session) && !ckpt_para_replay_durable(session)) {
        OG_LOG_RUN_WAR("[CKPT][PARA] keep rcy=%llu lrp=%llu queue=%u, dirty pages are not durable",
                       ctrl->rcy_point.lsn, ogx->lrp_point.lsn, ogx->queue.count);
        return;
    }

    ckpt_set_rbp_reset_from_lrp(session, &ogx->lrp_point);
    ctrl->rcy_point = ogx->lrp_point;
    ctrl->consistent_lfn = ogx->lrp_point.lfn;
    para_log_ckpt_flush_rcy_off(session);
}

static void ckpt_move_cleaned_pages(knl_session_t *session, buf_set_t *set, buf_lru_list_t *list)
{
    buf_lru_append_list(&set->clean_list, list);
}

static void ckpt_move_cleaned_pages_all_bufset(knl_session_t *session, buf_lru_list_t *list)
{
    buf_context_t *buf_ctx = &session->kernel->buf_ctx;
    buf_ctrl_t *ctrl = list->lru_last;
    buf_ctrl_t *shift = NULL;
    uint32 pool_id = 0;
    buf_lru_list_t temp_list[OG_MAX_BUF_POOL_NUM];

    for (uint32 i = 0; i < buf_ctx->buf_set_count; i++) {
        temp_list[i] = g_init_list_t;
        temp_list[i].type = LRU_LIST_TEMP;
    }

    /* group the cleaned pages by buffer pool, so that each clean list is spliced only once */
    while (ctrl != NULL) {
        pool_id = ctrl->buf_pool_id;
        shift = ctrl;
        ctrl = ctrl->prev;
        buf_lru_add_ctrl(&temp_list[pool_id], shift, BUF_ADD_COLD);
    }

    for (uint32 i = 0; i < buf_ctx->buf_set_count; i++) {
        if (temp_list[i].count == 0) {
            continue;
        }
        buf_lru_append_list(&buf_ctx->buf_set[i].clean_list, &temp_list[i]);
        cm_release_cond(&buf_ctx->buf_set[i].set_cond);
    }
}

static status_t ckpt_save_ctrl(knl_session_t *session)
{
    if (session->kernel->attr.clustered) {
        return dtc_save_ctrl(session, session->kernel->id);
    }

    if (db_save_core_ctrl(session) != OG_SUCCESS) {
        KNL_SESSION_CLEAR_THREADID(session);
        CM_ABORT(0, "[CKPT] ABORT INFO: save core control file failed when perform checkpoint");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}
static void ckpt_remove_clean_page(knl_session_t *session, buf_set_t *set, buf_lru_list_t *page_list)
{
    buf_ctrl_t *shift = NULL;
    cm_spin_lock(&set->write_list.lock, NULL);
    buf_ctrl_t *ctrl = set->write_list.lru_last;
    cm_spin_unlock(&set->write_list.lock);

    while (ctrl != NULL) {
        shift = ctrl;
        ctrl = ctrl->prev;
        if (shift->bucket_id == OG_INVALID_ID32 || (!shift->is_dirty && !shift->is_marked)) {
            buf_stash_marked_page(set, page_list, shift);
        }
    }
    ckpt_move_cleaned_pages(session, set, page_list);
}

static void ckpt_remove_clean_page_all_set(knl_session_t *session)
{
    buf_context_t *ogx = &session->kernel->buf_ctx;
    buf_set_t *set = NULL;
    buf_lru_list_t page_list;
    for (uint32 i = 0; i < ogx->buf_set_count; i++) {
        set = &ogx->buf_set[i];
        if (set->write_list.count == 0) {
            continue;
        }

        page_list = g_init_list_t;
        page_list.type = LRU_LIST_TEMP;
        ckpt_remove_clean_page(session, set, &page_list);
    }
}

static void ckpt_block_and_wait_enable(ckpt_context_t *ogx)
{
    while (!ogx->ckpt_enabled) {
        ogx->ckpt_blocked = OG_TRUE;
        cm_sleep(CKPT_WAIT_ENABLE_MS);
    }

    ogx->ckpt_blocked = OG_FALSE;
}

static void ckpt_wait_enable_update_point(ckpt_context_t *ogx)
{
    while (ogx->ckpt_enable_update_point == OG_FALSE)
    {
        cm_sleep(CKPT_WAIT_ENABLE_MS);
    }
}

static inline void ckpt_wait_flush_group(ckpt_group_t *group)
{
    while (group->status != CKPT_STATUS_IDLE) {
        cm_sleep(1);
    }
}

/*
 * trigger full checkpoint to promote rcy point to current point
 */
static status_t ckpt_full_checkpoint(knl_session_t *session, ckpt_stat_items_t *stat)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    status_t result = OG_ERROR;
    uint32 para_pass = 0;
    ogx->batch_end = NULL;
    OG_LOG_RUN_INF("start trigger full checkpoint, expect process pages %d", ogx->queue.count);
    uint64 curr_flush_count = stat->flush_pages;
    uint64 curr_clean_edp_count = stat->clean_edp_count;
    uint64 task_begin = KNL_NOW(session);
    stat->ckpt_begin_time = (date_t)task_begin;
    for (;;) {
        if (ogx->thread.closed || (!DB_IS_PRIMARY(&session->kernel->db) && !dtc_lrpl_can_recover(session))) {
            break;
        }

        buf_ctrl_t *ckpt_first = ogx->queue.first;
        if (ogx->batch_end == NULL) {
            ogx->batch_end = ogx->queue.last;
        }

        if (ckpt_perform(session, stat) != OG_SUCCESS) {
            KNL_SESSION_CLEAR_THREADID(session);
            CM_ABORT(0, "[CKPT] ABORT INFO: redo log task flush redo file failed.");
        }

        if (!session->kernel->attr.enable_quick_ckpt) {
            ckpt_block_and_wait_enable(ogx);
            ckpt_wait_enable_update_point(ogx);

            if (!DB_IS_PRIMARY(&session->kernel->db)) {
                ckpt_update_log_point_slave_role(session);
            } else {
                ckpt_update_log_point(session);
                // Save log point
                if (ckpt_save_ctrl(session) != OG_SUCCESS) {
                    KNL_SESSION_CLEAR_THREADID(session);
                    CM_ABORT(0, "[CKPT] ABORT INFO: save core control file failed when perform checkpoint");
                }
                para_log_ckpt_flush_rcy_off(session);
            }

            log_recycle_file(session, &dtc_my_ctrl(session)->rcy_point);
            rbp_queue_notify_ckpt_point(session, &dtc_my_ctrl(session)->rcy_point);
            OG_LOG_DEBUG_INF("[CKPT] Set rcy point to [%u-%u/%u/%llu] in ctrl for instance %u",
                            dtc_my_ctrl(session)->rcy_point.rst_id, dtc_my_ctrl(session)->rcy_point.asn,
                            dtc_my_ctrl(session)->rcy_point.block_id, (uint64)dtc_my_ctrl(session)->rcy_point.lfn,
                            session->kernel->id);

            /* backup some core ctrl info on datafile head */
            if (ctrl_backup_core_log_info(session) != OG_SUCCESS) {
                KNL_SESSION_CLEAR_THREADID(session);
                CM_ABORT(0, "[CKPT] ABORT INFO: backup core control info failed when perform checkpoint");
            }
        }
        /* maybe someone has been blocked by full ckpt when alloc buffer ctrl */
        if (ckpt_first == ogx->queue.first) {
            ckpt_page_clean(session, stat);
        }

        if (ogx->batch_end != NULL) {
            if (ogx->edp_group.count != 0) {
                uint32 sleep_time = (ogx->edp_group.count / (OG_CKPT_GROUP_SIZE(session) / 2 + 1) + 1) * 3 *
                    CKPT_WAIT_MS;
                cm_sleep(sleep_time);
            }
            continue;
        }

        if (session->kernel->attr.enable_quick_ckpt) {
            ckpt_wait_flush_group(&ogx->group[ogx->fid]);
        }

        /*
         * batch_end is the tail from the previous pass. Pages queued after that tail
         * are still dirty. A few extra passes cover them. Stop even if the queue is
         * still shrinking: after open, new redo keeps arriving and this checkpoint
         * has to return. Leftover queued pages keep rcy behind their pin.
         */
        if (ENABLE_PARA_LOG_FLUSH(session) && ogx->queue.count != 0 && para_pass < CKPT_PARA_FULL_EXTRA_PASS) {
            para_pass++;
            ogx->batch_end = NULL;
            continue;
        }
        if (ENABLE_PARA_LOG_FLUSH(session) && ogx->queue.count != 0) {
            OG_LOG_RUN_WAR("[CKPT][PARA] full checkpoint left %u pages queued", ogx->queue.count);
        }

        if (ckpt_save_ctrl(session) != OG_SUCCESS) {
            KNL_SESSION_CLEAR_THREADID(session);
            CM_ABORT(0, "[CKPT] ABORT INFO: save core control file failed when perform checkpoint");
        }
        result = OG_SUCCESS;
        break;
    }
    ckpt_remove_clean_page_all_set(session);
    uint64 task_end = KNL_NOW(session);
    stat->task_us += ckpt_stat_time_diff(task_begin, task_end);
    stat->task_count++;
    OG_LOG_RUN_INF("Finish trigger full checkpoint, Flush pages %llu, Clean edp count %llu, cost time(us) %llu",
        stat->flush_pages - curr_flush_count,
        stat->clean_edp_count - curr_clean_edp_count, task_end - task_begin);
    return result;
}

/*
 * trigger inc checkpoint to flush page on ckpt-q as soon as possible
 */
static void ckpt_inc_checkpoint(knl_session_t *session, ckpt_stat_items_t *stat)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    if (!DB_IS_PRIMARY(&session->kernel->db) && !dtc_lrpl_can_recover(session)) {
        return;
    }
    uint64 task_begin = KNL_NOW(session);
    stat->ckpt_begin_time = (date_t)task_begin;
    if (ckpt_perform(session, stat) != OG_SUCCESS) {
        KNL_SESSION_CLEAR_THREADID(session);
        CM_ABORT(0, "[CKPT] ABORT INFO: redo log task flush redo file failed.");
    }

    if (session->kernel->attr.enable_quick_ckpt) {
        return;
    }

    uint64 task_perform = KNL_NOW(session);
    stat->perform_us += ckpt_stat_time_diff(task_begin, task_perform);
    ckpt_block_and_wait_enable(ogx);
    uint64 task_wait = KNL_NOW(session);
    stat->wait_us += ckpt_stat_time_diff(task_perform, task_wait);
    if (ogx->ckpt_enable_update_point == OG_TRUE)
    {
        if (!DB_IS_PRIMARY(&session->kernel->db)) {
            ckpt_update_log_point_slave_role(session);
        } else {
            ckpt_update_log_point(session);
            // save log point first
            if (ckpt_save_ctrl(session) != OG_SUCCESS) {
                KNL_SESSION_CLEAR_THREADID(session);
                CM_ABORT(0, "[CKPT] ABORT INFO: save core control file failed when perform checkpoint");
            }
            para_log_ckpt_flush_rcy_off(session);
        }
    }
    uint64 task_save_ctrl_1 = KNL_NOW(session);
    stat->save_contrl_us += ckpt_stat_time_diff(task_wait, task_save_ctrl_1);
    log_recycle_file(session, &dtc_my_ctrl(session)->rcy_point);
    rbp_queue_notify_ckpt_point(session, &dtc_my_ctrl(session)->rcy_point);
    OG_LOG_DEBUG_INF("[CKPT] Set rcy point to [%u-%u/%u/%llu] in ctrl for instance %u",
                     dtc_my_ctrl(session)->rcy_point.rst_id, dtc_my_ctrl(session)->rcy_point.asn,
                     dtc_my_ctrl(session)->rcy_point.block_id, (uint64)dtc_my_ctrl(session)->rcy_point.lfn,
                     session->kernel->id);
    uint64 task_recycle = KNL_NOW(session);
    stat->recycle_us += ckpt_stat_time_diff(task_save_ctrl_1, task_recycle);
    /* backup some core info on datafile head: only back up core log info for full ckpt and timed task */
    if (NEED_SYNC_LOG_INFO(ogx) && ctrl_backup_core_log_info(session) != OG_SUCCESS) {
        KNL_SESSION_CLEAR_THREADID(session);
        CM_ABORT(0, "[CKPT] ABORT INFO: backup core control info failed when perform checkpoint");
    }
    uint64 task_backup = KNL_NOW(session);
    stat->backup_us += ckpt_stat_time_diff(task_recycle, task_backup);
    if (ckpt_save_ctrl(session) != OG_SUCCESS) {
        KNL_SESSION_CLEAR_THREADID(session);
        CM_ABORT(0, "[CKPT] ABORT INFO: save core control file failed when perform checkpoint");
    }
    uint64 task_end = KNL_NOW(session);
    stat->save_contrl_us += ckpt_stat_time_diff(task_backup, task_end);
    stat->task_us += ckpt_stat_time_diff(task_begin, task_end);
    stat->task_count++;
}

void ckpt_pop_page(knl_session_t *session, ckpt_context_t *ogx, buf_ctrl_t *ctrl)
{
    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        ckpt_para_heap_remove(&ogx->queue, ctrl);
        ctrl->dirty_redo_lsn = 0;
        para_log_retire_page_redo(session, ctrl);
    }
    ogx->queue.count--;

    if (ogx->queue.count == 0) {
        ogx->queue.first = NULL;
        ogx->queue.last = NULL;
    } else {
        if (ctrl->ckpt_prev != NULL) {
            ctrl->ckpt_prev->ckpt_next = ctrl->ckpt_next;
        }

        if (ctrl->ckpt_next != NULL) {
            ctrl->ckpt_next->ckpt_prev = ctrl->ckpt_prev;
        }

        if (ogx->queue.last == ctrl) {
            ogx->queue.last = ctrl->ckpt_prev;
        }

        if (ogx->queue.first == ctrl) {
            ogx->queue.first = ctrl->ckpt_next;
        }
    }

    knl_panic_log(ctrl->in_ckpt == OG_TRUE, "ctrl is not in ckpt, panic info: page %u-%u type %u", ctrl->page_id.file,
                  ctrl->page_id.page, ctrl->page->type);
    ctrl->ckpt_prev = NULL;
    ctrl->ckpt_next = NULL;
    ctrl->in_ckpt = OG_FALSE;

    cm_spin_unlock(&ogx->queue.lock);
}

static void ckpt_assign_trigger_task(knl_session_t *session, trigger_task_t *task_desc,
    ckpt_completion_t *completion)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    uint64_t snap_num = 0;

    if (completion != NULL) {
        completion->result = OG_ERROR;
        __atomic_store_n(&completion->done, OG_FALSE, __ATOMIC_RELEASE);
    }
    /* To ensure the trigger_task action is valid, we use white list for debugging */
    for (;;) {
        cm_spin_lock(&ogx->lock, &session->stat->spin_stat.stat_ckpt);
        if (completion != NULL && (ogx->thread.closed || !ogx->ckpt_enabled ||
            !DB_TO_RECOVERY(session) || (!DB_IS_PRIMARY(&session->kernel->db) && !dtc_lrpl_can_recover(session)))) {
            cm_spin_unlock(&ogx->lock);
            (void)cm_atomic_dec(&ogx->full_trigger_active_num);
            __atomic_store_n(&completion->done, OG_TRUE, __ATOMIC_RELEASE);
            return;
        }
        if (ogx->trigger_task == CKPT_MODE_IDLE && ogx->ckpt_enabled) {
            /* We don not assign inc trigger if there is full_trigger running or waiting */
            if (task_desc->mode != CKPT_TRIGGER_INC || ogx->full_trigger_active_num == 0) {
                snap_num = ogx->trigger_finish_num;
                ogx->trigger_completion = completion;
                ogx->trigger_task = task_desc->mode;
                cm_spin_unlock(&ogx->lock);
                break; // success
            }
        }
        cm_spin_unlock(&ogx->lock);

        if (!task_desc->guarantee) {
            return;
        }

        if (task_desc->join && task_desc->mode == ogx->trigger_task) {
             /* task with join should not be set with wait, so directly return. */
            return;
        }

        /* We will try again until success.
         * Doing the next try when contition satisfied to decrease lock competition.
         */
        while (completion == NULL && (ogx->trigger_task != CKPT_MODE_IDLE || !ogx->ckpt_enabled)) {
            cm_sleep(1);
        }
        if (completion != NULL) { cm_sleep(1); }
    }

    cm_release_cond_signal(&ogx->ckpt_cond); /* send a signal whatever */

    /* Wait for task finished.
     * Note that this is only meaningful for inc and full ckpt task,
     * while clean task always comes with no wait.
     */
    while (task_desc->wait && (completion != NULL ?
        !__atomic_load_n(&completion->done, __ATOMIC_ACQUIRE) : snap_num == ogx->trigger_finish_num)) {
        cm_release_cond_signal(&ogx->ckpt_cond);
        cm_sleep(1);
    }
}

static inline status_t ckpt_assign_timed_task(knl_session_t *session, ckpt_context_t *ogx, ckpt_mode_t mode)
{
    knl_panic (mode == CKPT_TIMED_CLEAN || mode == CKPT_TIMED_INC);

    cm_spin_lock(&ogx->lock, &session->stat->spin_stat.stat_ckpt);
    /* Using lock to ensure corretness in case another
     * thread doing somthing with ckpt_enabled flag.
     */
    if (SECUREC_UNLIKELY(!ogx->ckpt_enabled)) {
        cm_spin_unlock(&ogx->lock);
        return OG_ERROR;
    }
    ogx->timed_task = mode;
    cm_spin_unlock(&ogx->lock);
    return OG_SUCCESS;
}

void ckpt_trigger(knl_session_t *session, bool32 wait, ckpt_mode_t mode)
{
    if (!DB_TO_RECOVERY(session)) {
        return;
    }

    /*
     * The task flags are set to achieve the effects of legacy use.
     * With guarantee flag, we will keep trying until successfully assign the task.
     */
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    trigger_task_t task;
    task.guarantee = OG_FALSE;
    task.join = OG_TRUE;
    task.wait = wait;

    if (mode == CKPT_TRIGGER_FULL || mode == CKPT_TRIGGER_FULL_STANDBY) {
        task.guarantee = OG_TRUE;
        task.join = OG_FALSE;
        (void)cm_atomic_inc(&ogx->full_trigger_active_num);
    }

    task.mode = mode;
    ckpt_assign_trigger_task(session, &task, NULL);
}

/* Completion belongs to this request, not the next global finish counter. */
status_t ckpt_trigger_full_checked(knl_session_t *session, ckpt_mode_t mode)
{
    if (mode != CKPT_TRIGGER_FULL && mode != CKPT_TRIGGER_FULL_STANDBY) { return OG_ERROR; }
    trigger_task_t task;
    task.guarantee = OG_TRUE;
    task.join = OG_FALSE;
    task.wait = OG_TRUE;
    task.mode = mode;
    ckpt_completion_t completion;
    (void)cm_atomic_inc(&session->kernel->ckpt_ctx.full_trigger_active_num);
    ckpt_assign_trigger_task(session, &task, &completion);
    return completion.result;
}

static void ckpt_do_trigger_task(knl_session_t *session, ckpt_context_t *ogx, date_t *clean_time, date_t *ckpt_time)
{
    if (ogx->trigger_task == CKPT_MODE_IDLE) {
        return;
    }

    knl_panic (CKPT_IS_TRIGGER(ogx->trigger_task));
    ckpt_stat_items_t *stat = &ogx->stat.stat_items[ogx->trigger_task];
    status_t result = OG_SUCCESS;
    switch (ogx->trigger_task) {
        case CKPT_TRIGGER_FULL:
            result = ckpt_full_checkpoint(session, stat);

            (void)cm_atomic_dec(&ogx->full_trigger_active_num);
            *ckpt_time = KNL_NOW(session);
            break;
        case CKPT_TRIGGER_FULL_STANDBY:
            result = ckpt_full_checkpoint(session, stat);

            (void)cm_atomic_dec(&ogx->full_trigger_active_num);
            *ckpt_time = KNL_NOW(session);
            break;
        case CKPT_TRIGGER_INC:
            ckpt_inc_checkpoint(session, stat);
            *ckpt_time = KNL_NOW(session);
            break;
        case CKPT_TRIGGER_CLEAN:
            ckpt_page_clean(session, stat);
            *clean_time = KNL_NOW(session);
            stat->task_count++;
            break;
        default:
            /* Not possible, for grammar compliance with switch clause */
            break;
    }

    cm_spin_lock(&ogx->lock, &session->stat->spin_stat.stat_ckpt);
    if (ogx->trigger_completion != NULL) {
        ckpt_completion_t *completion = ogx->trigger_completion;
        ogx->trigger_completion = NULL;
        completion->result = result;
        __atomic_store_n(&completion->done, OG_TRUE, __ATOMIC_RELEASE);
    }
    ogx->trigger_finish_num++;
    ogx->trigger_task = CKPT_MODE_IDLE;
    ogx->group[ogx->wid].trigger_task = CKPT_MODE_IDLE;
    cm_spin_unlock(&ogx->lock);
}


status_t ckpt_request_reuse(knl_session_t *session, uint32 node_id, const log_point_t *target)
{
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;
    dtc_node_ctrl_t saved;
    if (node_id >= OG_MAX_INSTANCES) {
        return OG_ERROR;
    }
    if (target != NULL) {
        OG_RETURN_IFERR(redo_mailbox_read_node(session, node_id, &saved));
    }
    bool32 pending = target != NULL && !ckpt_reuse_covered(session, &saved.rcy_point, target);
    cm_spin_lock(&ckpt->lock, NULL);
    ckpt->reuse_pending[node_id] = pending;
    if (pending) {
        ckpt->reuse_targets[node_id] = *target;
        ckpt->reuse_generations[node_id] = ckpt->source_rcy_generation;
    }
    cm_spin_unlock(&ckpt->lock);
    if (pending) {
        cm_release_cond_signal(&ckpt->ckpt_cond);
    }
    return OG_SUCCESS;
}

static bool32 ckpt_reuse_pending(knl_session_t *session)
{
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;
    bool32 pending = OG_FALSE;
    cm_spin_lock(&ckpt->lock, NULL);
    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        pending |= ckpt->reuse_pending[i] && ckpt->reuse_generations[i] == ckpt->source_rcy_generation;
    }
    cm_spin_unlock(&ckpt->lock);
    return pending;
}

static void ckpt_do_timed_task(knl_session_t *session, ckpt_context_t *ogx, date_t *clean_time, date_t *ckpt_time)
{
    if (!DB_IS_PRIMARY(&session->kernel->db) && !dtc_lrpl_can_recover(session)) {
        return;
    }
    knl_attr_t *attr = &session->kernel->attr;
    ckpt_stat_items_t *stat;
    if (attr->page_clean_period != 0 &&
        KNL_NOW(session) - (*clean_time) >= (date_t)attr->page_clean_period * MILLISECS_PER_SECOND) {
        if (ckpt_assign_timed_task(session, ogx, CKPT_TIMED_CLEAN) == OG_SUCCESS) {
            stat = &ogx->stat.stat_items[CKPT_TIMED_CLEAN];
            ckpt_page_clean(session, stat);
            *clean_time = KNL_NOW(session);
            stat->task_count++;
            ogx->timed_task = CKPT_MODE_IDLE;
            ogx->group[ogx->wid].timed_task = CKPT_MODE_IDLE;
        }
    }

    if ((ckpt_switchover_pp_chase(session) && ogx->queue.count != 0) ||
        ogx->queue.count + ogx->remote_edp_group.count >= attr->ckpt_interval ||
        ogx->remote_edp_group.count + ogx->local_edp_clean_group.count >= OG_CKPT_EDP_GROUP_SIZE(session) ||
        KNL_NOW(session) - (*ckpt_time) >= (date_t)attr->ckpt_timeout * MICROSECS_PER_SECOND ||
        ckpt_source_rcy_pending(session)) {
        if (ckpt_assign_timed_task(session, ogx, CKPT_TIMED_INC) == OG_SUCCESS) {
            stat = &ogx->stat.stat_items[CKPT_TIMED_INC];
            ckpt_inc_checkpoint(session, stat);
            *ckpt_time = KNL_NOW(session);
            ogx->timed_task = CKPT_MODE_IDLE;
            ogx->group[ogx->wid].timed_task = CKPT_MODE_IDLE;
        }
    }
}

/*
 * ckpt thread handles buffer page clean and full/inc ckpt on following condition:
 * 1.trigger of page clean, inc/full ckpt.
 * 2.page clean or inc ckpt timeout.
 * 3.count of dirty pages on ckpt queue is up to threshold.
 */
void ckpt_proc(thread_t *thread)
{
    knl_session_t *session = (knl_session_t *)thread->argument;
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    knl_attr_t *attr = &session->kernel->attr;
    date_t ckpt_time = 0;
    date_t clean_time = 0;

    cm_set_thread_name("ckpt");
    OG_LOG_RUN_INF("ckpt thread started");
    KNL_SESSION_SET_CURR_THREADID(session, cm_get_current_thread_id());
    knl_attach_cpu_core();
    while (!thread->closed) {
        /* If the database has come to recovery stage, we will break and go to normal schedul once
         * a trigger task is received.
         */
        if (DB_TO_RECOVERY(session) && ogx->trigger_task != CKPT_MODE_IDLE) {
            break;
        }
        cm_sleep(CKPT_WAIT_MS);
    }

    while (!thread->closed) {
        /* Retain receiver demand across busy trigger slots. Prioritize its
         * incremental flush over timed cleaning until durable RCY covers it. */
        if (ogx->per_source_rcy_enabled && ckpt_uses_per_source_rcy(session) && ckpt_reuse_pending(session)) {
            ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
            ckpt_do_trigger_task(session, ogx, &clean_time, &ckpt_time);
            (void)cm_wait_cond(&ogx->ckpt_cond, CKPT_WAIT_MS);
            continue;
        }
        ckpt_do_trigger_task(session, ogx, &clean_time, &ckpt_time);
        ckpt_do_timed_task(session, ogx, &clean_time, &ckpt_time);

        /* quickly go to the next schdule if there is trigger task */
        if (ogx->trigger_task != CKPT_MODE_IDLE) {
            continue;
        }

        /* Quicly go the next schedul if dirty queue satisfies timed schedule */
        /* Continue below the normal dirty-page threshold only while work remains. */
        if (ogx->ckpt_enabled && (ogx->queue.count >= attr->ckpt_interval ||
            (ogx->queue.count != 0 && ckpt_switchover_pp_chase(session)))) {
            continue;
        }

         /* For performance consideration,  we may don't want the timed task runing too frequently
          * in large-memory environment.
          * So we wait for a short time (default to 100ms with parameter), in which we can still
          * respond trigger task.
          * If one want the time task scheduled timely, he can set the parameter to 0.
          */
        uint32 timed_task_delay_ms = session->kernel->attr.ckpt_timed_task_delay;
        (void)cm_wait_cond(&ogx->ckpt_cond, timed_task_delay_ms);
        if (ogx->trigger_task != CKPT_MODE_IDLE) {
            continue;
        }

        /*
         * Using condition wait may missing the singal, but can avoid stucking with
         * disordered system time and always return on time out.
         * Besides, we can keep on releasing signal after triggering to make sure
         * the signal is not missed.
         */
        (void)cm_wait_cond(&ogx->ckpt_cond, CKPT_WAIT_MS);
        ogx->stat.proc_wait_cnt++;
    }

    OG_LOG_RUN_INF("ckpt thread closed");
    KNL_SESSION_CLEAR_THREADID(session);
}

bool32 ckpt_try_latch_ctrl(knl_session_t *session, buf_ctrl_t *ctrl)
{
    uint32 times = 0;
    uint32 wait_ticks = 0;
    knl_instance_t *kernel = session->kernel;
    ckpt_context_t *ogx = &kernel->ckpt_ctx;

    for (;;) {
        if (ogx->ckpt_enabled == OG_FALSE) {
            return OG_FALSE;
        }
        while (ctrl->is_readonly) {
            if (ogx->ckpt_enabled == OG_FALSE) {
                return OG_FALSE;
            }
            if (wait_ticks >= CKPT_LATCH_WAIT) {
                return OG_FALSE;
            }
            times++;
            if (times > OG_SPIN_COUNT) {
                cm_spin_sleep();
                times = 0;
                wait_ticks++;
                continue;
            }
        }

        // in checkpoint, we don't increase the ref_num.
        if (!buf_latch_timed_s(session, ctrl, CKPT_LATCH_TIMEOUT, OG_FALSE, OG_TRUE)) {
            return OG_FALSE;
        }

        if (!ctrl->is_readonly) {
            return OG_TRUE;
        }
        buf_unlatch(session, ctrl, OG_FALSE);
    }
}

status_t ckpt_checksum(knl_session_t *session, ckpt_context_t *ogx, ckpt_group_t *group)
{
    uint32 cks_level = session->kernel->attr.db_block_checksum;
    page_head_t *page = (page_head_t *)(group->buf + DEFAULT_PAGE_SIZE(session) * group->count);

    if (cks_level == (uint32)CKS_FULL) {
        if (PAGE_CHECKSUM(page, DEFAULT_PAGE_SIZE(session)) != OG_INVALID_CHECKSUM
            && !page_verify_checksum(page, DEFAULT_PAGE_SIZE(session))) {
            OG_LOG_RUN_ERR("[CKPT] page corrupted(file %u, page %u).checksum level %s, page size %u, cks %u",
                AS_PAGID_PTR(page->id)->file, AS_PAGID_PTR(page->id)->page, knl_checksum_level(cks_level),
                PAGE_SIZE(*page), PAGE_CHECKSUM(page, DEFAULT_PAGE_SIZE(session)));
            return OG_ERROR;
        }
    } else if (cks_level == (uint32)CKS_OFF) {
        PAGE_CHECKSUM(page, DEFAULT_PAGE_SIZE(session)) = OG_INVALID_CHECKSUM;
    } else if (g_crc_verify == OG_TRUE && cks_level == (uint32)CKS_TYPICAL) {
        datafile_t *df = DATAFILE_GET(session, AS_PAGID(page->id).file);
        space_t *space = SPACE_GET(session, df->space_id);
        if (IS_SYSTEM_SPACE(space) || IS_SYSAUX_SPACE(space)) {
            status_t ret = OG_SUCCESS;
            SYNC_POINT_GLOBAL_START(OGRAC_CKPT_CHECKSUM_VERIFY_FAIL, &ret, OG_ERROR);
            ret = !page_verify_checksum(page, DEFAULT_PAGE_SIZE(session));
            SYNC_POINT_GLOBAL_END;
            if (ret != OG_SUCCESS) {
                knl_panic_log(0, "sys or sysaux page checksum verify invalid, panic info: page %u-%u type %u",
                              AS_PAGID(page->id).file, AS_PAGID(page->id).page, page->type);
            }
        }
    } else {
        page_calc_checksum(page, DEFAULT_PAGE_SIZE(session));
    }

    return OG_SUCCESS;
}

static uint32 ckpt_get_neighbors(knl_session_t *session, buf_ctrl_t *ctrl, page_id_t *first)
{
    knl_attr_t *attr = &session->kernel->attr;
    datafile_t *df = NULL;
    space_t *space = NULL;
    page_id_t page_id;
    uint32 start_id;
    uint32 load_count;

    *first = ctrl->page_id;

    if (!attr->ckpt_flush_neighbors) {
        return 1;
    }

    if (ctrl->page->type == PAGE_TYPE_UNDO) {
        return session->kernel->attr.undo_prefetch_page_num;
    }

    page_id = ctrl->page_id;
    df = DATAFILE_GET(session, page_id.file);
    space = SPACE_GET(session, df->space_id);
    start_id = spc_first_extent_id(session, space, page_id);
    if (page_id.page >= start_id) {
        first->page = page_id.page - ((page_id.page - start_id) % space->ctrl->extent_size);
        first->aligned = 0;
        load_count = MAX(space->ctrl->extent_size, BUF_MAX_PREFETCH_NUM / 2);
    } else {
        load_count = 1;
    }

    return load_count;
}

static inline bool32 page_encrypt_enable(knl_session_t *session, space_t *space, page_head_t *page)
{
    if (page->type == PAGE_TYPE_UNDO) {
        return undo_valid_encrypt(session, page);
    }

    if (SPACE_IS_ENCRYPT(space) && page_type_suport_encrypt(page->type)) {
        return OG_TRUE;
    }

    return OG_FALSE;
}

status_t ckpt_encrypt(knl_session_t *session, ckpt_context_t *ogx, ckpt_group_t *group)
{
    page_head_t *page = (page_head_t *)(group->buf + DEFAULT_PAGE_SIZE(session) * group->count);
    space_t *space = SPACE_GET(session, DATAFILE_GET(session, AS_PAGID_PTR(page->id)->file)->space_id);
    if (!page_encrypt_enable(session, space, page)) {
        return OG_SUCCESS;
    }

    if (page_encrypt(session, page, space->ctrl->encrypt_version, space->ctrl->cipher_reserve_size) != OG_SUCCESS) {
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

#ifdef LOG_DIAG
static status_t ckpt_verify_decrypt(knl_session_t *session, ckpt_context_t *ogx, ckpt_group_t *group)
{
    page_head_t *page = (page_head_t *)(group->buf + DEFAULT_PAGE_SIZE(session) * group->count);
    page_id_t page_id = AS_PAGID(page->id);
    space_t *space = SPACE_GET(session, DATAFILE_GET(session, page_id.file)->space_id);

    char *copy_page = (char *)cm_push(session->stack, DEFAULT_PAGE_SIZE(session));
    errno_t ret = memcpy_sp(copy_page, DEFAULT_PAGE_SIZE(session), page, DEFAULT_PAGE_SIZE(session));
    knl_securec_check(ret);

    if (((page_head_t *)copy_page)->encrypted) {
        if (page_decrypt(session, (page_head_t *)copy_page) != OG_SUCCESS) {
            knl_panic_log(0, "decrypt verify failed![AFTER ENCRYPT]AFTER CKPT CHECKSUM! ,DECRYPT IMMEDEATLY ERROR: "
                "page_info: page %u, file %u, page_type %u, encrypted %u,"
                "space->ctrl->cipher_reserve_size: %u ",
                page_id.page, page_id.file, page->type, page->encrypted, space->ctrl->cipher_reserve_size);
        }
    }
    cm_pop(session->stack);
    return OG_SUCCESS;
}
#endif

static void ckpt_unlatch_group(knl_session_t *session, page_id_t first, uint32 start, uint32 end)
{
    page_id_t page_id;
    buf_ctrl_t *to_flush_ctrl = NULL;

    page_id.file = first.file;

    for (uint32 i = start; i < end; i++) {
        page_id.page = first.page + i;
        to_flush_ctrl = buf_find_by_pageid(session, page_id);
        knl_panic_log(to_flush_ctrl != NULL, "ctrl missed in buffer, panic info: group head %u-%u, missed %u-%u",
            first.file, first.page, first.file, first.page + i);
        buf_unlatch(session, to_flush_ctrl, OG_FALSE);
    }
}

page_id_t page_first_group_id(knl_session_t *session, page_id_t page_id)
{
    datafile_t *df = DATAFILE_GET(session, page_id.file);
    space_t *space = SPACE_GET(session, df->space_id);
    page_id_t first;
    uint32 start_id;

    start_id = spc_first_extent_id(session, space, page_id);

    knl_panic_log(page_id.page >= start_id, "page %u-%u before space first extent %u-%u", page_id.file, page_id.page,
        page_id.file, start_id);
    first.page = page_id.page - ((page_id.page - start_id) % PAGE_GROUP_COUNT);
    first.file = page_id.file;
    first.aligned = 0;

    return first;
}

bool32 buf_group_compressible(knl_session_t *session, buf_ctrl_t *ctrl)
{
    buf_ctrl_t *to_compress_ctrl = NULL;
    page_id_t first;
    page_id_t page_id;

    first = page_first_group_id(session, ctrl->page_id);
    if (!IS_SAME_PAGID(first, ctrl->page_id)) {
        OG_LOG_RUN_ERR("group incompressible, first: %d-%d != current: %d-%d", first.file, first.page,
            ctrl->page_id.file, ctrl->page_id.page);
        return OG_FALSE;
    }

    page_id.file = first.file;
    for (uint16 i = 0; i < PAGE_GROUP_COUNT; i++) {
        page_id.page = first.page + i;
        to_compress_ctrl = buf_find_by_pageid(session, page_id);
        /* as a page group is alloc and release as a whole, so we consider a page group
         * which members are not all in buffer is incompressible */
        if (to_compress_ctrl == NULL || !page_compress(session, to_compress_ctrl->page_id)) {
            OG_LOG_RUN_ERR("group incompressible, member: %d, current: %d-%d", i,
                ctrl->page_id.file, ctrl->page_id.page);
            return OG_FALSE;
        }
    }

    return OG_TRUE;
}

bool32 ckpt_try_latch_group(knl_session_t *session, buf_ctrl_t *ctrl)
{
    buf_ctrl_t *to_compress_ctrl = NULL;
    page_id_t first;
    page_id_t page_id;

    first = page_first_group_id(session, ctrl->page_id);
    page_id.file = first.file;

    for (uint16 i = 0; i < PAGE_GROUP_COUNT; i++) {
        page_id.page = first.page + i;
        to_compress_ctrl = buf_find_by_pageid(session, page_id);
        /* in the following scenario, ctrl may be null
         * 1.for noread, PAGE_GROUP_COUNT's pages are added to segment in log_atomic_op
         * 2.page is reused, PAGE_GROUP_COUNT's pages are formatted in log_atomic_op
         * so we consider group has NULL member as an exception */
        knl_panic_log(to_compress_ctrl != NULL, "ctrl missed in buffer, panic info: group head %u-%u, missed %u-%u",
            first.file, first.page, first.file, first.page + i);
        if (!ckpt_try_latch_ctrl(session, to_compress_ctrl)) {
            ckpt_unlatch_group(session, first, 0, i);
            return OG_FALSE;
        }
    }

    return OG_TRUE;
}

static void ckpt_log_pcn_abnormal_diag(knl_session_t *session, buf_ctrl_t *ctrl)
{
    DTC_UB_SCOPE_OR_RETURN();
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    bool32 meta_down = (bool32)(shmem_page_meta != NULL && gbp_meta_home_down(shmem_page_meta));
    uint64 lock_ptr = (shmem_page_meta != NULL && !meta_down) ? shmem_page_meta->lock_ptr : 0;
    int32 atomic_state = 0;
    int32 x_owner_node = -1;
    int32 write_waiters = 0;
    int32 owner_tid = -1;
    int32 readonly = 0;
    int32 readonly_owner_node = -1;
    int32 readonly_owner_tid = -1;
    uint64 remote_head_lsn = 0;
    uint64 remote_tail_lsn = 0;
    uint64 ckpt_state = 0;
    uint32 head_pcn = 0;
    uint32 tail_pcn = 0;

    if (ctrl->page != NULL) {
        head_pcn = (uint32)ctrl->page->pcn;
        tail_pcn = (uint32)PAGE_TAIL(ctrl->page)->pcn;
    }

    if (shmem_page_meta != NULL && !meta_down) {
        remote_head_lsn = shmem_page_meta->head_lsn;
        if (ctrl->shmem_page_addr != NULL) {
            remote_tail_lsn = *gbp_tail_ptr_from_page(ctrl->shmem_page_addr, DEFAULT_PAGE_SIZE(session));
        }
        ckpt_state = gbp_ckpt_get_state(shmem_page_meta);
    }
    drc_gbp_lock_info_debug_snapshot(lock_ptr, &atomic_state, &x_owner_node, &write_waiters, &owner_tid,
        &readonly, &readonly_owner_node, &readonly_owner_tid);

    OG_LOG_RUN_ERR("[DTC-GBP-CKPT-PCN][%u-%u] page pcn abnormal before copy, head_pcn:%u, tail_pcn:%u, type:%u",
        ctrl->page_id.file, ctrl->page_id.page, head_pcn, tail_pcn,
        (ctrl->page != NULL) ? (uint32)ctrl->page->type : 0U);
    OG_LOG_RUN_ERR("[DTC-GBP-CKPT-PCN-DIAG][%u-%u] inst:%u, is_owner:%u, need_check_owner:%u, "
        "load_status:%u, dirty:%u, remote_dirty:%u, edp:%u, in_ckpt:%u, marked:%u, ctrl_readonly:%u, "
        "ctrl_lock_mode:%u, gbp_lock_mode:%u, gbp_s_ref:%d, is_in_gbp:%u, gbp_store_pending:%u, "
        "reload:%u, reload_sid:%u, reload_gen:%u, local_lsn:%llu, remote[%u-%u], "
        "remote_head_lsn:%llu, remote_tail_lsn:%llu, ckpt_marked:%u, ckpt_state_lsn:%llu, "
        "ckpt_state:%llu, lock_ptr:%llu, lock_state:%d, x_owner_node:%d, write_waiters:%d, "
        "owner_tid:%d, readonly:%d, readonly_owner_node:%d, readonly_owner_tid:%d, sid:%u, tid:%d",
        ctrl->page_id.file, ctrl->page_id.page, (uint32)DCS_SELF_INSTID(session),
        (uint32)DCS_BUF_CTRL_IS_OWNER(session, ctrl), (uint32)ckpt_need_check_owner(session, ctrl),
        (uint32)ctrl->load_status, (uint32)ctrl->is_dirty, (uint32)ctrl->is_remote_dirty,
        (uint32)ctrl->is_edp, (uint32)ctrl->in_ckpt, (uint32)ctrl->is_marked,
        (uint32)ctrl->is_readonly, (uint32)ctrl->lock_mode, (uint32)ctrl->gbp_lock_mode,
        (int32)cm_atomic32_get(&ctrl->gbp_lock_local.s_ref), (uint32)ctrl->is_in_gbp,
        (uint32)ctrl->gbp_store_pending, (uint32)ctrl->gbp_reload_in_progress,
        (uint32)ctrl->gbp_reload_sid, ctrl->gbp_reload_generation,
        (ctrl->page != NULL) ? (uint64)ctrl->page->lsn : 0ULL,
        (shmem_page_meta != NULL && !meta_down) ? (uint32)shmem_page_meta->file_id : 0U,
        (shmem_page_meta != NULL && !meta_down) ? shmem_page_meta->page_id : 0U,
        remote_head_lsn, remote_tail_lsn,
        (uint32)gbp_ckpt_state_is_marked(ckpt_state), (uint64)gbp_ckpt_state_lsn(ckpt_state),
        ckpt_state, lock_ptr, atomic_state, x_owner_node, write_waiters, owner_tid,
        readonly, readonly_owner_node, readonly_owner_tid, session->id,
        (int32)cm_get_current_thread_id());
}

typedef struct st_ckpt_src_pre {
    int32 seq;
    uint64 lsn;
    uint32 head_pcn;
    uint32 tail_pcn;
    uint32 type;
    uint32 size_units;
    uint32 load_status;
    bool32 version_valid;
    uint32 version_owner;
    uint64 version_lsn;
} ckpt_src_pre_t;

static uint32 ckpt_page_tail_pcn_safe(page_head_t *page, uint32 max_size)
{
    uint32 size = (uint32)PAGE_SIZE(*page);
    if (size < PAGE_TAIL_SIZE || size > max_size) {
        return 0;
    }
    return (uint32)PAGE_TAIL(page)->pcn;
}

static void ckpt_take_src_pre(knl_session_t *session, buf_ctrl_t *src, ckpt_src_pre_t *pre)
{
    pre->seq = cm_atomic32_get(&src->gbp_version_seq);
    pre->lsn = (src->page != NULL) ? (uint64)src->page->lsn : 0ULL;
    pre->head_pcn = (src->page != NULL) ? (uint32)src->page->pcn : 0U;
    pre->tail_pcn = (src->page != NULL) ? ckpt_page_tail_pcn_safe(src->page, DEFAULT_PAGE_SIZE(session)) : 0U;
    pre->type = (src->page != NULL) ? (uint32)src->page->type : 0U;
    pre->size_units = (src->page != NULL) ? (uint32)src->page->size_units : 0U;
    pre->load_status = (uint32)src->load_status;
    pre->version_valid = src->gbp_version_valid;
    pre->version_owner = (uint32)src->gbp_version_owner;
    pre->version_lsn = src->gbp_version_lsn;
}

/* A checkpoint copies the page under S, so local writers are excluded.  A GBP
 * install also runs under S and rewrites head and tail in separate stores, so a
 * copy overlapping an install can tear.  Log the whole scene: the group image,
 * the source ctrl sampled before and after the copy, its GBP version seqlock,
 * the shared meta and the latches. */
static void ckpt_log_group_pcn_diag(knl_session_t *session, ckpt_context_t *ogx, ckpt_group_t *group,
    uint32 idx, buf_ctrl_t *src, const ckpt_src_pre_t *pre, int32 seq_after, const char *where)
{
    page_head_t *page = (page_head_t *)(group->buf + (uint64)DEFAULT_PAGE_SIZE(session) * idx);
    remote_page_info_t *meta = (src != NULL) ? src->shmem_page_meta : NULL;
    bool32 meta_down = (bool32)(meta != NULL && gbp_meta_home_down(meta));

    OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
        "[CKPT-PCN][%s] group page %u-%u type:%u size_units:%u lsn:%llu head_pcn:%u tail_pcn:%u "
        "fid:%u wid:%u count:%u idx:%u has_src:%u",
        where, AS_PAGID(page).file, AS_PAGID(page).page, (uint32)page->type, (uint32)page->size_units,
        (uint64)page->lsn, (uint32)page->pcn, ckpt_page_tail_pcn_safe(page, DEFAULT_PAGE_SIZE(session)),
        (uint32)ogx->fid, (uint32)ogx->wid, group->count, idx, (uint32)(src != NULL));

    if (src == NULL || pre == NULL) {
        return;
    }

    OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
        "[CKPT-PCN][%s] src ctrl %u-%u pre[seq:%d->%d lsn:%llu head_pcn:%u tail_pcn:%u type:%u "
        "size_units:%u load:%u valid:%u owner:%u version_lsn:%llu] now[lsn:%llu head_pcn:%u "
        "tail_pcn:%u load:%u dirty:%u rdirty:%u in_ckpt:%u marked:%u readonly:%u lock_mode:%u "
        "gbp_lock_mode:%u in_gbp:%u store_pending:%u reload:%u reload_sid:%u reload_gen:%u "
        "valid:%u owner:%u timeline:%llu version_lsn:%llu] meta[owner:%u head_lsn:%llu "
        "ckpt_state:%llu] latch[stat:%u sid:%u shared:%u] ref_num:%u sid:%u tid:%d",
        where, src->page_id.file, src->page_id.page, pre->seq, seq_after,
        pre->lsn, pre->head_pcn, pre->tail_pcn, pre->type, pre->size_units, pre->load_status,
        (uint32)pre->version_valid, pre->version_owner, pre->version_lsn,
        (src->page != NULL) ? (uint64)src->page->lsn : 0ULL,
        (src->page != NULL) ? (uint32)src->page->pcn : 0U,
        (src->page != NULL) ? ckpt_page_tail_pcn_safe(src->page, DEFAULT_PAGE_SIZE(session)) : 0U,
        (uint32)src->load_status, (uint32)src->is_dirty, (uint32)src->is_remote_dirty,
        (uint32)src->in_ckpt, (uint32)src->is_marked, (uint32)src->is_readonly,
        (uint32)src->lock_mode, (uint32)src->gbp_lock_mode, (uint32)src->is_in_gbp,
        (uint32)src->gbp_store_pending, (uint32)src->gbp_reload_in_progress,
        (uint32)src->gbp_reload_sid, src->gbp_reload_generation,
        (uint32)src->gbp_version_valid, (uint32)src->gbp_version_owner,
        src->gbp_version_timeline, src->gbp_version_lsn,
        (meta != NULL && !meta_down) ? (uint32)meta->xlog_owner_node : 0U,
        (meta != NULL && !meta_down) ? meta->head_lsn : 0ULL,
        (meta != NULL) ? gbp_ckpt_get_state(meta) : 0ULL,
        (uint32)src->latch.stat, (uint32)src->latch.sid, (uint32)src->latch.shared_count,
        (uint32)src->ref_num, (uint32)session->id, (int32)cm_get_current_thread_id());
}

static bool32 ckpt_group_page_ok(knl_session_t *session, ckpt_context_t *ogx, ckpt_group_t *group, uint32 idx,
    buf_ctrl_t *src, const ckpt_src_pre_t *pre, int32 seq_after, const char *where)
{
    page_head_t *page = (page_head_t *)(group->buf + (uint64)DEFAULT_PAGE_SIZE(session) * idx);
    uint32 size = (uint32)PAGE_SIZE(*page);

    if (!IS_SAME_PAGID(AS_PAGID(page), src->page_id) || size < PAGE_TAIL_SIZE ||
        size > DEFAULT_PAGE_SIZE(session)) {
        ckpt_log_group_pcn_diag(session, ogx, group, idx, src, pre, seq_after, where);
        return OG_FALSE;
    }

    if ((pre->seq & 1) || pre->seq != seq_after) {
        /* An install was in flight or completed while copying. The image can
         * even look consistent while the version fields describe a newer body;
         * keep the evidence and retry from a clean sample. */
        ckpt_log_group_pcn_diag(session, ogx, group, idx, src, pre, seq_after, where);
        return OG_FALSE;
    }

    if (!CHECK_PAGE_PCN(page)) {
        ckpt_log_group_pcn_diag(session, ogx, group, idx, src, pre, seq_after, where);
        return OG_FALSE;
    }

    return OG_TRUE;
}

static bool32 ckpt_copy_item(knl_session_t *session, buf_ctrl_t *ctrl, buf_ctrl_t *to_flush_ctrl)
{
    rbp_context_t *rbp_ctx = &session->kernel->rbp_context;
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    ckpt_group_t *group = &ogx->group[ogx->wid];
    uint32 rbp_lock_id = OG_INVALID_ID32;
    bool32 local_guard_active = rbp_knl_recovery_local_guard_active(session);

    ckpt_gbp_prepare_result_t gbp_result = CKPT_GBP_PREPARE_FLUSHABLE;
    uint64 gbp_ckpt_lsn = 0;
    uint64 gbp_claimed_state = 0;
    uint64 gbp_old_state = 0;
    errno_t ret;

    /* concurrent with knl_read_page_from_rbp when buf_enter_page with LATCH_S lock */
    if (SECUREC_UNLIKELY(KNL_RECOVERY_WITH_RBP(session->kernel) || local_guard_active)) {
        rbp_lock_id = ctrl->page_id.page % OG_RBP_RD_LOCK_COUNT;
        cm_spin_lock(&rbp_ctx->buf_read_lock[rbp_lock_id], NULL);
    }

    knl_panic_log(IS_SAME_PAGID(to_flush_ctrl->page_id, AS_PAGID(to_flush_ctrl->page->id)),
        "to_flush_ctrl's page_id and to_flush_ctrl page's id are not same, panic info: page_id %u-%u type %u, "
        "page id %u-%u type %u", to_flush_ctrl->page_id.file, to_flush_ctrl->page_id.page,
        to_flush_ctrl->page->type, AS_PAGID(to_flush_ctrl->page->id).file,
        AS_PAGID(to_flush_ctrl->page->id).page, to_flush_ctrl->page->type);
    if (!CHECK_PAGE_PCN(to_flush_ctrl->page)) {
        ckpt_log_pcn_abnormal_diag(session, to_flush_ctrl);
    }
    knl_panic_log(CHECK_PAGE_PCN(to_flush_ctrl->page), "page pcn is abnormal, panic info: page %u-%u type %u",
        to_flush_ctrl->page_id.file, to_flush_ctrl->page_id.page, to_flush_ctrl->page->type);

    if (session->kernel->attr.enable_gbp) {
        knl_begin_session_wait(session, CKPT_GBP_PREPARE_FLUSH, OG_TRUE);
        gbp_result = ckpt_gbp_prepare_flush(session, ogx, to_flush_ctrl, &gbp_ckpt_lsn, &gbp_claimed_state,
            &gbp_old_state);
        knl_end_session_wait(session, CKPT_GBP_PREPARE_FLUSH);
        if (gbp_result == CKPT_GBP_PREPARE_RETRY || gbp_result == CKPT_GBP_PREPARE_SKIP) {
            if (rbp_lock_id != OG_INVALID_ID32) {
                cm_spin_unlock(&rbp_ctx->buf_read_lock[rbp_lock_id]);
            }
            return OG_FALSE;
        }
        if (gbp_result == CKPT_GBP_PREPARE_ERROR) {
            if (rbp_lock_id != OG_INVALID_ID32) {
                cm_spin_unlock(&rbp_ctx->buf_read_lock[rbp_lock_id]);
            }
            return OG_FALSE;
        }
    }

    /* this is not accurate, does not matter */
    if (ogx->trunc_lsn < to_flush_ctrl->page->lsn) {
        ogx->trunc_lsn = to_flush_ctrl->page->lsn;
    }

    if (group->consistent_lfn < to_flush_ctrl->lastest_lfn) {
        group->consistent_lfn = to_flush_ctrl->lastest_lfn;
    }

    /* DEFAULT_PAGE_SIZE is 8192,  ogx->group.count <= OG_CKPT_GROUP_SIZE(4096), integers cannot cross bounds */
    ckpt_src_pre_t src_pre;
    bool32 rc_enabled = dtc_gbp_rc_enabled();
    if (SECUREC_UNLIKELY(rc_enabled)) {
        ckpt_take_src_pre(session, to_flush_ctrl, &src_pre);
    }
    ret = memcpy_sp(group->buf + DEFAULT_PAGE_SIZE(session) * group->count, DEFAULT_PAGE_SIZE(session),
        to_flush_ctrl->page, DEFAULT_PAGE_SIZE(session));
    knl_securec_check(ret);
    int32 gbp_seq_after = SECUREC_UNLIKELY(rc_enabled) ?
        cm_atomic32_get(&to_flush_ctrl->gbp_version_seq) : 0;

    if (SECUREC_UNLIKELY(rc_enabled) && !ckpt_group_page_ok(session, ogx, group, group->count, to_flush_ctrl,
        &src_pre, gbp_seq_after, "copy_item")) {
        /* The group slot is not a publishable image. Release the GBP ckpt claim
         * so peers are not blocked by an item that will never be flushed, and
         * leave the ctrl queued for the next group. */
        if (gbp_result == CKPT_GBP_PREPARE_CLAIMED && to_flush_ctrl->shmem_page_meta != NULL) {
            ckpt_gbp_rollback_claim(to_flush_ctrl->shmem_page_meta, gbp_claimed_state, gbp_old_state);
            dtc_gbp_ckpt_end(to_flush_ctrl->shmem_page_meta);
        }
        if (SECUREC_UNLIKELY(rbp_lock_id != OG_INVALID_ID32)) {
            cm_spin_unlock(&rbp_ctx->buf_read_lock[rbp_lock_id]);
        }
        return OG_FALSE;
    }

    if (SECUREC_UNLIKELY(local_guard_active)) {
        rbp_knl_record_ckpt_local_guard(session, to_flush_ctrl->page_id, PAGE_GET_LSN(to_flush_ctrl->page));
    }

    if (SECUREC_UNLIKELY(rbp_lock_id != OG_INVALID_ID32)) {
        cm_spin_unlock(&rbp_ctx->buf_read_lock[rbp_lock_id]);
        rbp_lock_id = OG_INVALID_ID32;
    }

    if (to_flush_ctrl == ogx->batch_end) {
        ogx->batch_end = to_flush_ctrl->ckpt_prev;
    }

    if (to_flush_ctrl->in_ckpt) {
        ckpt_pop_page(session, ogx, to_flush_ctrl);
    }

    to_flush_ctrl->is_marked = 1;
    CM_MFENCE;
    to_flush_ctrl->is_dirty = 0;
    to_flush_ctrl->is_remote_dirty = 0;
    to_flush_ctrl->is_edp = 0;
    to_flush_ctrl->edp_map = 0;

    group->items[group->count].ctrl = to_flush_ctrl;
    group->items[group->count].buf_id = group->count;
    group->items[group->count].need_punch = OG_FALSE;

    if (session->kernel->attr.enable_gbp) {
        ckpt_init_sort_item(&group->items[group->count], to_flush_ctrl, group->count, OG_FALSE,
            (bool8)(gbp_result == CKPT_GBP_PREPARE_CLAIMED), gbp_ckpt_lsn, gbp_claimed_state, gbp_old_state);
    }
    ckpt_put_to_part_group(session, ogx, to_flush_ctrl);
    return OG_TRUE;
}

static status_t ckpt_ending_prepare(knl_session_t *session, ckpt_context_t *ogx)
{
    ckpt_group_t *group = &ogx->group[ogx->wid];
    /* must before checksum calc */
    if (ckpt_encrypt(session, ogx, group) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (ckpt_checksum(session, ogx, group) != OG_SUCCESS) {
        return OG_ERROR;
    }
#ifdef LOG_DIAG
    if (ckpt_verify_decrypt(session, ogx, group) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("ERROR: ckpt verify decrypt failed. ");
        return OG_ERROR;
    }
#endif

    return OG_SUCCESS;
}

status_t ckpt_prepare_compress(knl_session_t *session, ckpt_context_t *ogx, buf_ctrl_t *curr_ctrl,
    buf_ctrl_t *ctrl_next, bool8 *ctrl_next_is_flushed, bool8 *need_exit)
{
    page_id_t first_page_id;
    page_id_t to_flush_pageid;
    buf_ctrl_t *to_flush_ctrl = NULL;
    ckpt_group_t *group = &ogx->group[ogx->wid];

    group->has_compressed = OG_TRUE;

    if (group->count + PAGE_GROUP_COUNT > OG_CKPT_GROUP_SIZE(session)) {
        *need_exit = OG_TRUE;
        return OG_SUCCESS;
    }

    if (!ckpt_try_latch_group(session, curr_ctrl)) {
        return OG_SUCCESS;
    }

    first_page_id = page_first_group_id(session, curr_ctrl->page_id);
    if (session->kernel->attr.enable_gbp) {
        to_flush_pageid = first_page_id;
        for (uint16 i = 0; i < PAGE_GROUP_COUNT; i++) {
            to_flush_pageid.page = first_page_id.page + i;
            to_flush_ctrl = IS_SAME_PAGID(to_flush_pageid, curr_ctrl->page_id) ?
                curr_ctrl : buf_find_by_pageid(session, to_flush_pageid);
            if (to_flush_ctrl != NULL && to_flush_ctrl->shmem_page_meta != NULL) {
                ckpt_unlatch_group(session, first_page_id, 0, PAGE_GROUP_COUNT);
                return OG_SUCCESS;
            }
        }
    }

    to_flush_pageid = first_page_id;
    for (uint16 i = 0; i < PAGE_GROUP_COUNT; i++) {
        to_flush_pageid.page = first_page_id.page + i;

        /* get ctrl */
        if (IS_SAME_PAGID(to_flush_pageid, curr_ctrl->page_id)) {
            to_flush_ctrl = curr_ctrl;
        } else {
            to_flush_ctrl = buf_find_by_pageid(session, to_flush_pageid);
        }

        /* not a flushable page */
        if (to_flush_ctrl == NULL) {
            continue;
        }

        /* we should retain items for clean pages in page group, as a result, it may lead to lower io capacity */
        if (to_flush_ctrl->is_marked) {
            /* this ctrl has been added to ckpt group, so skip it */
            if (to_flush_ctrl->in_ckpt == OG_FALSE) {
                buf_unlatch(session, to_flush_ctrl, OG_FALSE);
                continue;
            }
            ckpt_unlatch_group(session, first_page_id, i, PAGE_GROUP_COUNT);
            *need_exit = OG_TRUE;
            return OG_SUCCESS;
        }

        if (!ckpt_copy_item(session, curr_ctrl, to_flush_ctrl)) {
            bool32 stale_eagain = (cm_get_error_code() == ERR_GBP_MSG_EAGAIN);
            page_id_t stale_pid = to_flush_ctrl->page_id;
            buf_unlatch(session, to_flush_ctrl, OG_FALSE);
            if (stale_eagain) {
                (void)dtc_buf_retire_stale_gbp_mapping_exclusive(session, stale_pid);
            }
            continue;
        }

        if (to_flush_ctrl == ctrl_next) {
            *ctrl_next_is_flushed = OG_TRUE;
        }

        buf_unlatch(session, to_flush_ctrl, OG_FALSE);

        if (ckpt_ending_prepare(session, ogx) != OG_SUCCESS) {
            ckpt_unlatch_group(session, first_page_id, i + 1, PAGE_GROUP_COUNT);
            return OG_ERROR;
        }

        group->count++;

        if (group->count >= OG_CKPT_GROUP_SIZE(session)) {
            *need_exit = OG_TRUE;
            return OG_SUCCESS;
        }
    }

    return OG_SUCCESS;
}

static status_t ckpt_prepare_normal(knl_session_t *session, ckpt_context_t *ogx, buf_ctrl_t *curr_ctrl,
    buf_ctrl_t *ctrl_next, bool8 *ctrl_next_is_flushed, bool8 *need_exit)
{
    page_id_t first_page_id;
    page_id_t to_flush_pageid;
    buf_ctrl_t *to_flush_ctrl = NULL;
    uint32 count;
    ckpt_group_t *group = &ogx->group[ogx->wid];
    bool32 need_remote_clean = OG_FALSE;

    ogx->stat.ckpt_total_neighbors_times++;
    ogx->stat.ckpt_curr_neighbors_times++;

    count = ckpt_get_neighbors(session, curr_ctrl, &first_page_id);
    to_flush_pageid = first_page_id;
    for (uint32 i = 0; i < count; i++) {
        to_flush_pageid.page = first_page_id.page + i;

        /* get ctrl */
        if (IS_SAME_PAGID(to_flush_pageid, curr_ctrl->page_id)) {
            to_flush_ctrl = curr_ctrl;
        } else {
            to_flush_ctrl = buf_find_by_pageid(session, to_flush_pageid);
        }

        /* not a flushable page */
        if (to_flush_ctrl == NULL || to_flush_ctrl->in_ckpt == OG_FALSE) {
            continue;
        }

        /* skip compress page when flush non-compress page's neighbors */
        if (page_compress(session, to_flush_ctrl->page_id)) {
            continue;
        }

        if (!ckpt_try_latch_ctrl(session, to_flush_ctrl)) {
            continue;
        }

        if (DB_IS_CLUSTER(session)) {
            if (to_flush_ctrl->is_edp) {
                OG_LOG_DEBUG_INF("[CKPT]checkpoint find edp [%u-%u], count(%d)", to_flush_ctrl->page_id.file,
                                 to_flush_ctrl->page_id.page, ogx->edp_group.count);
                knl_panic(DCS_BUF_CTRL_NOT_OWNER(session, to_flush_ctrl));
                buf_unlatch(session, to_flush_ctrl, OG_FALSE);
                if (!dtc_add_to_edp_group(session, &ogx->edp_group, OG_CKPT_GROUP_SIZE(session), to_flush_ctrl->page_id,
                                          to_flush_ctrl->page->lsn)) {
                    *need_exit = OG_TRUE;
                    break;
                }
                to_flush_ctrl->ckpt_enque_time = KNL_NOW(session);
                continue;
            }

            if (to_flush_ctrl->in_ckpt == OG_FALSE) {
                buf_unlatch(session, to_flush_ctrl, OG_FALSE);
                continue;
            }

            if (ckpt_need_check_owner(session, to_flush_ctrl)) {
                knl_panic(DCS_BUF_CTRL_IS_OWNER(session, to_flush_ctrl));
            } else if (!DCS_BUF_CTRL_IS_OWNER(session, to_flush_ctrl)) {
                OG_LOG_DEBUG_INF("[DTC-GBP-CKPT][%u-%u]: flush gbp page without drc owner, lock_mode(%u),"
                    "page_lsn(%llu)", to_flush_ctrl->page_id.file, to_flush_ctrl->page_id.page,
                    (uint32)to_flush_ctrl->lock_mode, (uint64)to_flush_ctrl->page->lsn);
            }

            if (session->kernel->attr.enable_gbp) {
                need_remote_clean = to_flush_ctrl->is_remote_dirty;
                if (need_remote_clean && ogx->remote_edp_clean_group.count >= OG_CKPT_GROUP_SIZE(session)) {
                    buf_unlatch(session, to_flush_ctrl, OG_FALSE);
                    *need_exit = OG_TRUE;
                    break;
                }
            } else if (to_flush_ctrl->is_remote_dirty &&
                !dtc_add_to_edp_group(session, &ogx->remote_edp_clean_group, OG_CKPT_GROUP_SIZE(session),
                    to_flush_ctrl->page_id, to_flush_ctrl->page->lsn)) {
                buf_unlatch(session, to_flush_ctrl, OG_FALSE);
                *need_exit = OG_TRUE;
                break;
            }
        } else {
            need_remote_clean = OG_FALSE;
        }

        /*
        * added to ckpt->queue again during we flush it,
        * end this prepare, we can not handle two copies of same page
        */
        if (to_flush_ctrl->is_marked) {
            buf_unlatch(session, to_flush_ctrl, OG_FALSE);
            *need_exit = OG_TRUE;
            return OG_SUCCESS;
        }

        if (!ckpt_copy_item(session, curr_ctrl, to_flush_ctrl)) {
            bool32 stale_eagain = (cm_get_error_code() == ERR_GBP_MSG_EAGAIN);
            page_id_t stale_pid = to_flush_ctrl->page_id;
            buf_unlatch(session, to_flush_ctrl, OG_FALSE);
            if (stale_eagain) {
                (void)dtc_buf_retire_stale_gbp_mapping_exclusive(session, stale_pid);
            }
            continue;
        }

        if (session->kernel->attr.enable_gbp && need_remote_clean) {
            (void)dtc_add_to_edp_group(session, &ogx->remote_edp_clean_group, OG_CKPT_GROUP_SIZE(session),
                to_flush_ctrl->page_id, to_flush_ctrl->page->lsn);
        }

        if (to_flush_ctrl == ctrl_next) {
            *ctrl_next_is_flushed = OG_TRUE;
        }

        buf_unlatch(session, to_flush_ctrl, OG_FALSE);

        if (ckpt_ending_prepare(session, ogx) != OG_SUCCESS) {
            return OG_ERROR;
        }

        ogx->stat.ckpt_total_neighbors_len++;
        ogx->stat.ckpt_curr_neighbors_len++;
        group->count++;

        if (group->count >= OG_CKPT_GROUP_SIZE(session)) {
            *need_exit = OG_TRUE;
            return OG_SUCCESS;
        }
    }

    return OG_SUCCESS;
}

static inline void ckpt_reset_group(knl_session_t *session, ckpt_group_t *group)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    group->has_compressed = OG_FALSE;
    group->trunc_point_valid = OG_FALSE;
    group->trigger_task = ogx->trigger_task;
    group->timed_task = ogx->timed_task;
}

static inline void ckpt_set_group_trunc_point(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    ckpt_group_t *group = &ogx->group[ogx->wid];
    if (session->kernel->attr.enable_quick_ckpt && ogx->queue.count != 0) {
        cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
        group->trunc_point = ogx->queue.first->trunc_point;
        group->trunc_point_valid = OG_TRUE;
        cm_spin_unlock(&ogx->queue.lock);
    }
}

static status_t ckpt_prepare_pages(knl_session_t *session, ckpt_context_t *ogx, ckpt_stat_items_t *stat)
{
    buf_ctrl_t *ctrl_next = NULL;
    buf_ctrl_t *ctrl = NULL;
    bool8 ctrl_next_is_flushed = OG_FALSE;
    bool8 need_exit = OG_FALSE;
    ckpt_group_t *group = &ogx->group[ogx->wid];

    group->count = 0;
    ogx->edp_group.count = 0;
    init_ckpt_part_group(session);
    if (DB_IS_CLUSTER(session)) {
        dcs_ckpt_remote_edp_prepare(session, ogx);
        dcs_ckpt_clean_local_edp(session, ogx, stat);
        dtc_calculate_rcy_redo_size(session, ctrl);
    }

    if (ogx->queue.count == 0 || group->count >= OG_CKPT_GROUP_SIZE(session)) {
        return OG_SUCCESS;
    }

    ckpt_reset_group(session, group);
    if (!session->kernel->attr.enable_quick_ckpt) {
        group->consistent_lfn = 0;
    }
    ckpt_set_group_trunc_point(session);
    ogx->stat.ckpt_curr_neighbors_times = 0;
    ogx->stat.ckpt_curr_neighbors_len = 0;
    ctrl = ogx->queue.first;
    while (ctrl != NULL) {
        ctrl_next = ctrl->ckpt_next;
        ctrl_next_is_flushed = OG_FALSE;
        if (page_compress(session, ctrl->page_id)) {
            knl_panic(!DB_IS_CLUSTER(session));  // not support compress in cluster for now
            if (ckpt_prepare_compress(session, ogx, ctrl, ctrl_next, &ctrl_next_is_flushed, &need_exit) != OG_SUCCESS) {
                return OG_ERROR;
            }
        } else {
            if (ckpt_prepare_normal(session, ogx, ctrl, ctrl_next, &ctrl_next_is_flushed, &need_exit) != OG_SUCCESS) {
                return OG_ERROR;
            }
        }

        if (need_exit) {
            break;
        }

        ctrl = ctrl_next_is_flushed ? ogx->queue.first : ctrl_next;
        /* prevent that dirty page count is less than OG_CKPT_GROUP_SIZE,
           in the same time there is one page is latched. */
        if (!ogx->ckpt_enabled) {
            break;
        }
    }

    if (ogx->stat.ckpt_curr_neighbors_times != 0) {
        ogx->stat.ckpt_last_neighbors_len = (ogx->stat.ckpt_curr_neighbors_len / ogx->stat.ckpt_curr_neighbors_times);
    }

    return OG_SUCCESS;
}

static inline void ckpt_unlatch_datafiles(datafile_t **df, uint32 count, int32 size)
{
    if (cm_dbs_is_enable_dbs() == OG_TRUE && size == OG_UDFLT_VALUE_BUFFER_SIZE) {
        return;
    }

    for (uint32 i = 0; i < count; i++) {
        cm_unlatch(&df[i]->block_latch, NULL);
    }
}

static void ckpt_latch_datafiles(knl_session_t *session, datafile_t **df, uint64 *offset, int32 size, uint32 count)
{
    // dbstor can ensure that atomicity of read and write when page size is smaller than 8K
    if (cm_dbs_is_enable_dbs() == OG_TRUE && size == OG_UDFLT_VALUE_BUFFER_SIZE) {
        return;
    }

    uint64 end_pos = 0;
    uint32 i = 0;
    for (;;) {
        for (i = 0; i < count; i++) {
            end_pos = offset[i] + (uint64)size;

            if (!cm_latch_timed_s(&df[i]->block_latch, 1, OG_FALSE, NULL)) {
                /* latch fail need release them and try again from first page */
                ckpt_unlatch_datafiles(df, i, size);
                cm_sleep(1);
                break;
            }
            if (spc_datafile_is_blocked(session, df[i], (uint64)offset[i], end_pos)) {
                /* one page is backing up, need try again from fisrt page */
                ckpt_unlatch_datafiles(df, i + 1, size);
                cm_sleep(1);
                break;
            }
        }
        if (i == count) {
            return;
        }
    }
}

void dbwr_compress_checksum(knl_session_t *session, page_head_t *page)
{
    uint32 cks_level = session->kernel->attr.db_block_checksum;

    if (cks_level == (uint32)CKS_OFF) {
        COMPRESS_PAGE_HEAD(page)->checksum = OG_INVALID_CHECKSUM;
    } else {
        page_compress_calc_checksum(page, DEFAULT_PAGE_SIZE(session));
    }
}

static void dbwr_construct_group(knl_session_t *session, dbwr_context_t *dbwr, uint32 begin,
    uint32 compressed_size, const char *zbuf)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    uint32 remaining_size;
    uint32 actual_size;
    uint32 zsize;
    page_head_t *page = NULL;
    buf_ctrl_t *ctrl = NULL;
    uint32 buf_id;
    uint32 offset;
    uint32 slot;
    errno_t ret;
    ckpt_group_t *group = &ogx->group[ogx->fid];

    remaining_size = compressed_size;

    /* +---------+----------+---------------------+
    *  |page_head|group_head| zip data            |
    *  +---------+----------+---------------------+
    *  */
    slot = begin;
    zsize = COMPRESS_PAGE_VALID_SIZE(session);
    offset = 0;
    do {
        if (remaining_size > zsize) {
            actual_size = zsize;
        } else {
            actual_size = remaining_size;
        }

        ctrl = group->items[slot].ctrl;
        buf_id = group->items[slot].buf_id;
        page = (page_head_t *)(group->buf + ((uint64)buf_id) * DEFAULT_PAGE_SIZE(session));
        ret = memcpy_sp((char *)page + DEFAULT_PAGE_SIZE(session) - zsize, actual_size,
                        (char *)zbuf + offset, actual_size);
        knl_securec_check(ret);
        knl_panic_log(IS_SAME_PAGID(ctrl->page_id, AS_PAGID(page->id)), "the ctrl's page_id and page->id are not same, "
            "panic info: ctrl page %u-%u type %u curr page %u-%u", ctrl->page_id.file, ctrl->page_id.page, page->type,
            AS_PAGID(page->id).file, AS_PAGID(page->id).page);
        knl_panic_log(page_compress(session, AS_PAGID(page->id)), "the page is incompressible, panic info: "
            "type %u curr page %u-%u", page->type, AS_PAGID(page->id).file, AS_PAGID(page->id).page);
        COMPRESS_PAGE_HEAD(page)->compressed_size = compressed_size;
        COMPRESS_PAGE_HEAD(page)->compress_algo = COMPRESS_ZSTD;
        COMPRESS_PAGE_HEAD(page)->group_cnt = GROUP_COUNT_8;
        COMPRESS_PAGE_HEAD(page)->unused = 0;
        page->compressed = 1;
        dbwr_compress_checksum(session, page);
        remaining_size -= actual_size;
        offset += actual_size;
        slot++;
    } while (remaining_size != 0);

    while (slot <= begin + PAGE_GROUP_COUNT - 1) {
        group->items[slot].need_punch = OG_TRUE;
        ctrl = group->items[slot].ctrl;
        knl_panic_log(page_compress(session, ctrl->page_id), "the page is incompressible, panic info: "
            "curr page %u-%u", ctrl->page_id.file, ctrl->page_id.page);
        slot++;
    }
}

static status_t dbwr_compress_group(knl_session_t *session, dbwr_context_t *dbwr, uint32 begin, char *zbuf, char *src)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    page_head_t *page = NULL;
    uint32 buf_id;
    uint32 compressed_size;
    errno_t ret;
    ckpt_group_t *group = &ogx->group[ogx->fid];

    for (uint16 i = 0; i < PAGE_GROUP_COUNT; i++) {
        buf_id = group->items[i + begin].buf_id;
        page = (page_head_t *)(group->buf + ((uint64)buf_id) * DEFAULT_PAGE_SIZE(session));
        ret = memcpy_sp(src + DEFAULT_PAGE_SIZE(session) * i, DEFAULT_PAGE_SIZE(session), page,
                        DEFAULT_PAGE_SIZE(session));
        knl_securec_check(ret);
    }
    compressed_size = ZSTD_compress((char *)zbuf, DEFAULT_PAGE_SIZE(session) * PAGE_GROUP_COUNT, src,
        DEFAULT_PAGE_SIZE(session) * PAGE_GROUP_COUNT, ZSTD_DEFAULT_COMPRESS_LEVEL);
    if (ZSTD_isError(compressed_size)) {
        OG_THROW_ERROR(ERR_COMPRESS_ERROR, "zstd", compressed_size, ZSTD_getErrorName(compressed_size));
        return OG_ERROR;
    }

    if (SECUREC_LIKELY(compressed_size <= COMPRESS_GROUP_VALID_SIZE(session))) {
        dbwr_construct_group(session, dbwr, begin, compressed_size, zbuf);
    }

    return OG_SUCCESS;
}

/* we devide ckpt group into two groups,one is pages which would be punched,the other is pages wihch would be submit */
static status_t dbwr_compress_prepare(knl_session_t *session, dbwr_context_t *dbwr)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    page_head_t *page = NULL;
    uint32 buf_id;
    uint32 skip_cnt;
    errno_t ret;
    pcb_assist_t src_pcb_assist;
    pcb_assist_t zbuf_pcb_assist;
    uint16 i;
    ckpt_group_t *group = &ogx->group[ogx->fid];

    if (pcb_get_buf(session, &src_pcb_assist) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (pcb_get_buf(session, &zbuf_pcb_assist) != OG_SUCCESS) {
        pcb_release_buf(session, &src_pcb_assist);
        return OG_ERROR;
    }

    ret = memset_sp(zbuf_pcb_assist.aligned_buf, DEFAULT_PAGE_SIZE(session) * PAGE_GROUP_COUNT, 0,
        DEFAULT_PAGE_SIZE(session) * PAGE_GROUP_COUNT);
    knl_securec_check(ret);

    for (i = dbwr->begin; i <= dbwr->end; i = i + skip_cnt) {
        buf_id = group->items[i].buf_id;
        page = (page_head_t *)(group->buf + ((uint64)buf_id) * DEFAULT_PAGE_SIZE(session));
        skip_cnt = 1;
        if (!page_compress(session, AS_PAGID(page->id))) {
            continue;
        }
        knl_panic(AS_PAGID(page->id).page % PAGE_GROUP_COUNT == 0);
        if (dbwr_compress_group(session, dbwr, i, zbuf_pcb_assist.aligned_buf,
            src_pcb_assist.aligned_buf) != OG_SUCCESS) {
            pcb_release_buf(session, &src_pcb_assist);
            pcb_release_buf(session, &zbuf_pcb_assist);
            return OG_ERROR;
        }
        skip_cnt = PAGE_GROUP_COUNT;
    }

    pcb_release_buf(session, &src_pcb_assist);
    pcb_release_buf(session, &zbuf_pcb_assist);
    return OG_SUCCESS;
}

static status_t dbwr_async_io_write(knl_session_t *session, cm_aio_iocbs_t *aio_cbs, ckpt_context_t *ogx,
                                    dbwr_context_t *dbwr, uint32 size)
{
    struct timespec timeout = { 0, 200 };
    int32 aio_ret;
    uint32 buf_id;
    uint32 cb_id;
    page_head_t *page = NULL;
    ckpt_asyncio_ctx_t *asyncio_ctx = &dbwr->async_ctx;
    cm_aio_lib_t *lib_ctx = &session->kernel->aio_lib;
    int32 event_num = (int32)dbwr->io_cnt;
    ckpt_sort_item *item = NULL;
    cb_id = 0;
    uint32 idx = 0;
    errno_t ret;
    datafile_t *df = NULL;
    uint32 write_size;
    ckpt_group_t *group = &ogx->group[ogx->fid];

    ret = memset_sp(dbwr->flags, sizeof(dbwr->flags), 0, sizeof(dbwr->flags));
    knl_securec_check(ret);

    for (uint16 i = dbwr->begin; i <= dbwr->end; i++) {
        item = &group->items[i];
        if (item->need_punch) {
            if (cm_file_punch_hole(*asyncio_ctx->handles[idx], (int64)asyncio_ctx->offsets[idx], size) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[CKPT] failed to punch datafile %s", asyncio_ctx->datafiles[idx]->ctrl->name);
                return OG_ERROR;
            }
        } else {
            buf_id = group->items[i].buf_id;
            page = (page_head_t *)(group->buf + ((uint64)buf_id) * size);
            knl_panic(item->ctrl != NULL);
            knl_panic(IS_SAME_PAGID(item->ctrl->page_id, AS_PAGID(page->id)));
            if (asyncio_ctx->datafiles[idx]->ctrl->type == DEV_TYPE_RAW) {
                cm_iocb_ex_t *iocb_ex = (cm_iocb_ex_t *)aio_cbs->iocbs;
                iocb_ex[cb_id].handle = *asyncio_ctx->handles[idx];
                iocb_ex[cb_id].offset = (int64)asyncio_ctx->offsets[idx];
                aio_cbs->iocb_ptrs[cb_id] = &iocb_ex[cb_id].obj;
                int ret = cm_aio_dss_prep_write(aio_cbs->iocb_ptrs[cb_id], *asyncio_ctx->handles[idx], (void *)page,
                                                size, (int64)asyncio_ctx->offsets[idx]);
                knl_panic_log(ret == 0, "[CKPT] ABORT INFO:failed to write page by dss aio");
                OG_LOG_DEBUG_INF("[CKPT] prepare write datafile %u handle is %llu.", cb_id, iocb_ex[cb_id].handle);
            } else {
                aio_cbs->iocb_ptrs[cb_id] = &aio_cbs->iocbs[cb_id];
                cm_aio_prep_write(aio_cbs->iocb_ptrs[cb_id], *asyncio_ctx->handles[idx], (void *)page, size,
                                  (int64)asyncio_ctx->offsets[idx]);
            }
            knl_panic(asyncio_ctx->offsets[idx] == (uint64)item->ctrl->page_id.page * PAGE_SIZE(*page));
            cb_id++;

            df = asyncio_ctx->datafiles[idx];
            dbwr->flags[df->ctrl->id] = OG_TRUE;
        }
        idx++;
    }
    knl_panic(cb_id == dbwr->io_cnt);
    aio_ret = lib_ctx->io_submit(dbwr->async_ctx.aio_ctx, (long)event_num, aio_cbs->iocb_ptrs);
    if (aio_ret != event_num) {
        OG_LOG_RUN_ERR("[CKPT] failed to submit by async io, error code: %d, aio_ret: %d", errno, aio_ret);
        return OG_ERROR;
    }

    while (event_num > 0) {
        ret = memset_sp(aio_cbs->events, sizeof(cm_io_event_t) * event_num, 0, sizeof(cm_io_event_t) * event_num);
        knl_securec_check(ret);
        aio_ret = lib_ctx->io_getevents(dbwr->async_ctx.aio_ctx, 1, event_num, aio_cbs->events, &timeout);
        if (aio_ret < 0) {
            if (errno == EINTR || aio_ret == -EINTR) {
                continue;
            }
            OG_LOG_RUN_ERR("[CKPT] failed to getevent by async io, error code: %d, aio_ret: %d", errno, aio_ret);
            return OG_ERROR;
        }
        for (int32 i = 0; i < aio_ret; i++) {
            write_size = aio_cbs->events[i].obj->u.c.nbytes;
            if (aio_cbs->events[i].res != write_size) {
                OG_LOG_RUN_ERR("[CKPT] failed to write by event, res: %ld, size: %u", aio_cbs->events[i].res, write_size);
                return OG_ERROR;
            }
            cm_iocb_ex_t *iocb_ex = (cm_iocb_ex_t *)aio_cbs->events[i].obj;
            OG_LOG_DEBUG_INF("[CKPT] post write datafile %u, aio_ret: %u, handle: %llu, offset: %llu.",
                i, aio_ret, iocb_ex->handle, iocb_ex->offset);
            ret = cm_aio_dss_post_write(&iocb_ex->obj, iocb_ex->handle, aio_cbs->events[i].obj->u.c.nbytes,
                iocb_ex->offset);
            knl_panic_log(ret == 0, "[CKPT] failed to post write by async io, error code: %d, aio_idx: %d", ret, i);
        }
        event_num = event_num - aio_ret;
    }

    return dbwr_fdatasync(session, dbwr);
}

static status_t dbwr_flush_async_io(knl_session_t *session, dbwr_context_t *dbwr)
{
    ckpt_asyncio_ctx_t *asyncio_ctx = &dbwr->async_ctx;
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    page_id_t *page_id = NULL;
    page_head_t *page = NULL;
    uint32 buf_offset;
    uint32 buf_id;
    cm_aio_iocbs_t aio_cbs;
    ckpt_sort_item *item = NULL;
    ckpt_group_t *group = &ogx->group[ogx->fid];

    if (group->has_compressed) {
        if (dbwr_compress_prepare(session, dbwr) != OG_SUCCESS) {
            int32 err_code = cm_get_error_code();
            if (err_code != ERR_ALLOC_MEMORY) {
                return OG_ERROR;
            }
            /* if there is not enough memory, no compression is performed */
            cm_reset_error();
        }
    }

    dbwr->io_cnt = dbwr->end - dbwr->begin + 1; // page count need to io ,init by all page count first.
    uint32 latch_cnt = 0; // to recode page count need to latch.
    for (uint16 i = dbwr->begin; i <= dbwr->end; i++) {
        buf_id = group->items[i].buf_id;
        page = (page_head_t *)(group->buf + ((uint64)buf_id) * DEFAULT_PAGE_SIZE(session));
        item = &group->items[i];
        if (item->need_punch) {
            dbwr->io_cnt--; // remove punch hole page count from all page count.
        }
        knl_panic(item->ctrl != NULL);
        knl_panic(IS_SAME_PAGID(item->ctrl->page_id, AS_PAGID(page->id)));

        page_id = AS_PAGID_PTR(page->id);
        asyncio_ctx->datafiles[latch_cnt] = DATAFILE_GET(session, page_id->file);
        asyncio_ctx->handles[latch_cnt] = &dbwr->datafiles[page_id->file];
        asyncio_ctx->offsets[latch_cnt] = (uint64)page_id->page * DEFAULT_PAGE_SIZE(session);
        if (!page_compress(session, AS_PAGID(page)) && !CHECK_PAGE_PCN(page)) {
            ckpt_log_group_pcn_diag(session, ogx, group, buf_id, item->ctrl, NULL, 0, "flush");
            knl_panic_log(0, "[CKPT-PCN][flush] page pcn is abnormal, page %u-%u type:%u size_units:%u lsn:%llu "
                "head_pcn:%u tail_pcn:%u fid:%u wid:%u count:%u i:%u buf_id:%u need_punch:%u gbp_mark:%u "
                "gbp_lsn:%llu ctrl:%u-%u in_ckpt:%u marked:%u load:%u version_seq:%d",
                page_id->file, page_id->page, (uint32)page->type, (uint32)page->size_units, (uint64)page->lsn,
                (uint32)page->pcn, ckpt_page_tail_pcn_safe(page, DEFAULT_PAGE_SIZE(session)),
                (uint32)ogx->fid, (uint32)ogx->wid, group->count, (uint32)i, buf_id,
                (uint32)item->need_punch, (uint32)item->gbp_ckpt_mark, item->gbp_ckpt_lsn,
                item->ctrl->page_id.file, item->ctrl->page_id.page, (uint32)item->ctrl->in_ckpt,
                (uint32)item->ctrl->is_marked, (uint32)item->ctrl->load_status,
                cm_atomic32_get(&item->ctrl->gbp_version_seq));
        }

        if (*asyncio_ctx->handles[latch_cnt] == -1) {
            if (spc_open_datafile(session, asyncio_ctx->datafiles[latch_cnt],
                asyncio_ctx->handles[latch_cnt]) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[CKPT] failed to open datafile %s", asyncio_ctx->datafiles[latch_cnt]->ctrl->name);
                return OG_ERROR;
            }
        }
        latch_cnt++;
    }

    if (DB_IS_CLUSTER(session)) {
        buf_offset = dbwr->begin * CM_IOCB_LENTH_EX;
        aio_cbs.iocbs = (cm_iocb_t *)(group->iocbs_buf + buf_offset);
        buf_offset += sizeof(cm_iocb_ex_t) * dbwr->io_cnt;
    } else {
        buf_offset = dbwr->begin * CM_IOCB_LENTH;
        aio_cbs.iocbs = (cm_iocb_t *)(group->iocbs_buf + buf_offset);
        buf_offset += sizeof(cm_iocb_t) * dbwr->io_cnt;
    }

    aio_cbs.events = (cm_io_event_t *)(group->iocbs_buf + buf_offset);
    buf_offset += sizeof(cm_io_event_t) * dbwr->io_cnt;
    aio_cbs.iocb_ptrs = (cm_iocb_t**)(group->iocbs_buf + buf_offset);

    ckpt_latch_datafiles(session, asyncio_ctx->datafiles, asyncio_ctx->offsets, DEFAULT_PAGE_SIZE(session), latch_cnt);
    if (dbwr_async_io_write(session, &aio_cbs, ogx, dbwr, DEFAULT_PAGE_SIZE(session)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CKPT] failed to write datafile by async io");
        ckpt_unlatch_datafiles(asyncio_ctx->datafiles, latch_cnt, DEFAULT_PAGE_SIZE(session));
        return OG_ERROR;
    }

    for (uint16 i = dbwr->begin; i <= dbwr->end; i++) {
        if (!group->items[i].need_punch) {
            buf_id = group->items[i].buf_id;
            page = (page_head_t *)(group->buf + ((uint64)buf_id) * DEFAULT_PAGE_SIZE(session));
            ckpt_verify_written_page(session, dbwr, group->items[i].ctrl, page, "ckpt_aio_write");
        }
    }
    ckpt_unlatch_datafiles(asyncio_ctx->datafiles, latch_cnt, DEFAULT_PAGE_SIZE(session));

    for (uint16 i = dbwr->begin; i <= dbwr->end; i++) {
        group->items[i].ctrl->is_marked = 0;
    }

    ckpt_finish_flushed_range(session, ogx, dbwr->begin, dbwr->end);

    return OG_SUCCESS;
}

static status_t dbwr_sync_pg_pool(knl_session_t *session, dbwr_context_t *dbwr, uint32 part_id)
{
    database_t *db = &session->kernel->db;

    for (uint32 i = 0; i < OG_MAX_DATA_FILES; i++) {
        if (dbwr->flags[i]) {
            if (cm_sync_device_by_part(dbwr->datafiles[i], part_id) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("failed to fdatasync datafile %s, part_id %d", db->datafiles[i].ctrl->name, part_id);
                return OG_ERROR;
            }
        }
    }
    return OG_SUCCESS;
}

static status_t dbwr_async_io_write_dbs(knl_session_t *session, ckpt_context_t *ogx, dbwr_context_t *dbwr, uint32 size)
{
    uint32 buf_id;
    page_head_t *page = NULL;
    ckpt_asyncio_ctx_t *asyncio_ctx = &dbwr->async_ctx;
    errno_t ret;
    datafile_t *df = NULL;
    uint32 begin = 0;
    uint32 end = 0;
    ckpt_group_t *group = &ogx->group[ogx->fid];

    ret = memset_sp(dbwr->flags, sizeof(dbwr->flags), 0, sizeof(dbwr->flags));
    knl_securec_check(ret);
    while (begin < dbwr->io_cnt) {
        end = MIN(begin + session->kernel->attr.batch_flush_capacity, dbwr->io_cnt);
        for (uint16 i = begin; i < end; i++) {
            uint32 group_idx = ogx->ckpt_part_group[dbwr->id].item_index[i];
            buf_id = group->items[group_idx].buf_id;
            page = (page_head_t *)(group->buf + ((uint64)buf_id) * size);
            if (cm_aio_prep_write_by_part(*asyncio_ctx->handles[i], (int64)asyncio_ctx->offsets[i], page, size,
                dbwr->id)) {
                return OG_ERROR;
            }

            df = asyncio_ctx->datafiles[i];
            dbwr->flags[df->ctrl->id] = OG_TRUE;
        }
        if (dbwr_sync_pg_pool(session, dbwr, dbwr->id) != OG_SUCCESS) {
            return OG_ERROR;
        }
        for (uint16 i = begin; i < end; i++) {
            uint32 group_index = ogx->ckpt_part_group[dbwr->id].item_index[i];
            buf_id = group->items[group_index].buf_id;
            page = (page_head_t *)(group->buf + ((uint64)buf_id) * size);
            ckpt_verify_written_page(session, dbwr, group->items[group_index].ctrl, page, "ckpt_dbs_write");
            group->items[group_index].ctrl->is_marked = 0;
            ckpt_finish_flushed_item(session, &group->items[group_index]);
        }
        begin = end;
    }

    return OG_SUCCESS;
}

static status_t dbwr_flush_async_dbs(knl_session_t *session, dbwr_context_t *dbwr)
{
    ckpt_asyncio_ctx_t *asyncio_ctx = &dbwr->async_ctx;
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    ckpt_group_t *group = &ogx->group[ogx->fid];
    page_id_t *page_id = NULL;
    page_head_t *page = NULL;
    uint32 buf_id;
    uint32 group_index;
    if (group->has_compressed) {
        knl_panic_log(0, "not support page compressed when flush dbs");
    }

    dbwr->io_cnt = ogx->ckpt_part_group[dbwr->id].count; // page count need to io ,init by all page count first.
    uint32 latch_cnt = 0;                                // to recode page count need to latch.
    for (uint16 i = 0; i < dbwr->io_cnt; i++) {
        group_index = ogx->ckpt_part_group[dbwr->id].item_index[i];
        buf_id = group->items[group_index].buf_id;
        page = (page_head_t *)(group->buf + ((uint64)buf_id) * DEFAULT_PAGE_SIZE(session));

        page_id = AS_PAGID_PTR(page->id);
        asyncio_ctx->datafiles[latch_cnt] = DATAFILE_GET(session, page_id->file);
        asyncio_ctx->handles[latch_cnt] = &dbwr->datafiles[page_id->file];
        asyncio_ctx->offsets[latch_cnt] = (uint64)page_id->page * DEFAULT_PAGE_SIZE(session);
        knl_panic(CHECK_PAGE_PCN(page));

        if (spc_open_datafile(session, asyncio_ctx->datafiles[latch_cnt], asyncio_ctx->handles[latch_cnt]) !=
            OG_SUCCESS) {
            OG_LOG_RUN_ERR("[CKPT] failed to open datafile %s", asyncio_ctx->datafiles[latch_cnt]->ctrl->name);
            return OG_ERROR;
        }
        latch_cnt++;
    }

    ckpt_latch_datafiles(session, asyncio_ctx->datafiles, asyncio_ctx->offsets, DEFAULT_PAGE_SIZE(session), latch_cnt);
    if (dbwr_async_io_write_dbs(session, ogx, dbwr, DEFAULT_PAGE_SIZE(session)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CKPT] failed to write datafile by async io");
        ckpt_unlatch_datafiles(asyncio_ctx->datafiles, latch_cnt, DEFAULT_PAGE_SIZE(session));
        return OG_ERROR;
    }
    ckpt_unlatch_datafiles(asyncio_ctx->datafiles, latch_cnt, DEFAULT_PAGE_SIZE(session));
    return OG_SUCCESS;
}

static status_t ckpt_double_write(knl_session_t *session, ckpt_context_t *ogx)
{
    database_t *db = &session->kernel->db;
    datafile_t *df = DATAFILE_GET(session, db->ctrl.core.dw_file_id);
    timeval_t tv_begin;
    timeval_t tv_end;
    int64 offset;
    dtc_node_ctrl_t *node = dtc_my_ctrl(session);
    ckpt_group_t *group = &ogx->group[ogx->fid];

    (void)cm_gettimeofday(&tv_begin);

    if (ogx->dw_ckpt_start + group->count > DW_DISTRICT_END(session->kernel->id)) {
        ogx->dw_ckpt_start = DW_DISTRICT_BEGIN(session->kernel->id);
    }

    ogx->dw_ckpt_end = ogx->dw_ckpt_start + group->count;
    knl_panic(ogx->dw_ckpt_start >= DW_DISTRICT_BEGIN(session->kernel->id));
    knl_panic(ogx->dw_ckpt_end <= DW_DISTRICT_END(session->kernel->id));
    knl_panic(df->file_no == 0);  // first sysaux file

    offset = (uint64)ogx->dw_ckpt_start * DEFAULT_PAGE_SIZE(session);
    /* DEFAULT_PAGE_SIZE is 8192, ogx->group.count <= OG_CKPT_GROUP_SIZE(4096), can not cross bounds */
    if (spc_write_datafile(session, df, &ogx->dw_file, offset, group->buf,
                           group->count * DEFAULT_PAGE_SIZE(session)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CKPT] failed to write datafile %s", df->ctrl->name);
        return OG_ERROR;
    }

    if (db_fdatasync_file(session, ogx->dw_file) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CKPT] failed to fdatasync datafile %s", (char *)DATAFILE_GET(session, 0));
        return OG_ERROR;
    }

    cm_spin_lock(&db->ctrl_lock, NULL);
    node->dw_start = ogx->dw_ckpt_start;
    node->dw_end = ogx->dw_ckpt_end;
    cm_spin_unlock(&db->ctrl_lock);

    (void)cm_gettimeofday(&tv_end);
    ogx->stat.double_writes++;
    ogx->stat.double_write_time += (uint64)TIMEVAL_DIFF_US(&tv_begin, &tv_end);

    return OG_SUCCESS;
}

static int32 ckpt_buforder_comparator(const void *pa, const void *pb)
{
    const ckpt_sort_item *a = (const ckpt_sort_item *) pa;
    const ckpt_sort_item *b = (const ckpt_sort_item *) pb;

    /* compare fileid */
    if (a->ctrl->page_id.file < b->ctrl->page_id.file) {
        return -1;
    } else if (a->ctrl->page_id.file > b->ctrl->page_id.file) {
        return 1;
    }

    /* compare page */
    if (a->ctrl->page_id.page < b->ctrl->page_id.page) {
        return -1;
    } else if (a->ctrl->page_id.page > b->ctrl->page_id.page) {
        return 1;
    }

    /* equal pageid is impossible */
    return 0;
}

static inline void ckpt_flush_sort(knl_session_t *session, ckpt_context_t *ogx)
{
    qsort(ogx->group[ogx->fid].items, ogx->group[ogx->fid].count, sizeof(ckpt_sort_item), ckpt_buforder_comparator);
}


static uint32 ckpt_adjust_dbwr(knl_session_t *session, buf_ctrl_t *ctrl)
{
    page_id_t first;

    first = page_first_group_id(session, ctrl->page_id);

    return (PAGE_GROUP_COUNT - (ctrl->page_id.page - first.page + 1));
}

/* flush [begin, end - 1] */
static inline status_t ckpt_flush(knl_session_t *session, ckpt_context_t *ogx, uint32 begin, uint32 end)
{
    uint32 pages_each_wr = (end - begin - 1) / ogx->dbwr_count + 1;
    uint32 curr_page = begin;
    uint32 i;
    uint32 trigger_count = 0;
    buf_ctrl_t *ctrl = NULL;
    uint32 cnt;
    for (i = 0; i < ogx->dbwr_count; i++) {
        ogx->dbwr[i].begin = curr_page;
        curr_page += pages_each_wr;
        if (curr_page >= end) {
            curr_page = end;
        }

        /* if the last page is compressed page, take all its grouped pages to this dbwr  */
        ctrl = ogx->group[ogx->fid].items[curr_page - 1].ctrl;
        if (page_compress(session, ctrl->page_id)) {
            cnt = ckpt_adjust_dbwr(session, ctrl);
            curr_page += cnt;
            knl_panic(curr_page <= end);
        }

        ogx->dbwr[i].end = curr_page - 1;
        ogx->dbwr[i].dbwr_trigger = OG_TRUE;
        trigger_count++;
#ifdef WIN32
        ReleaseSemaphore(ogx->dbwr[i].sem, 1, NULL);
#else
        (void)sem_post(&ogx->dbwr[i].sem);
#endif  // WIN32

        if (curr_page >= end) {
            break;
        }
    }

    for (i = 0; i < trigger_count; i++) {
        while (ogx->dbwr[i].dbwr_trigger) {
            cm_sleep(1);
        }
    }
    return OG_SUCCESS;
}

static inline void ckpt_delay(knl_session_t *session, uint32 ckpt_io_capacity)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    uint32 waited = 0;

    /* max capacity, skip sleep */
    if (ogx->group[ogx->fid].count == ckpt_io_capacity) {
        return;
    }

    /* Normal capacity keeps the original 1000ms sleep. */
    if (ckpt_io_capacity >= CKPT_URGENT_IO_CAPACITY) {
        cm_sleep(1000); /* 1000ms */
        return;
    }

    while (waited < 1000) {
        if (ogx->dcs_urgent_flush) {
            return;
        }
        cm_sleep(100);
        waited += 100;
    }
}

static uint32 ckpt_get_dirty_ratio(knl_session_t *session)
{
    ckpt_context_t *ckpt_ctx = &session->kernel->ckpt_ctx;
    buf_context_t *buf_ctx = &session->kernel->buf_ctx;
    buf_set_t *set = NULL;
    uint64 total_pages;

    set = &buf_ctx->buf_set[0];
    total_pages = (uint64)set->capacity * buf_ctx->buf_set_count;

    return (uint32)ceil((double)ckpt_ctx->queue.count / ((double)total_pages) * OG_PERCENT);
}

static uint32 ckpt_adjust_io_capacity(knl_session_t *session, ckpt_group_t *group)
{
    knl_attr_t *attr = &session->kernel->attr;
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    uint32 ckpt_io_capacity = attr->ckpt_io_capacity;
    atomic_t curr_io_read = cm_atomic_get(&session->kernel->total_io_read);

    /* adjust io capacity */
    if (group->trigger_task != CKPT_MODE_IDLE || ckpt_switchover_pp_chase(session)) {
        /* triggered, max capacity */
        ckpt_io_capacity = group->count;
    } else if (ogx->prev_io_read == curr_io_read || /* no read, max capacity */
               ckpt_get_dirty_ratio(session) > OG_MAX_BUF_DIRTY_PCT) {
        ckpt_io_capacity = group->count;
    } else {
        /* normal case */
        ckpt_io_capacity = attr->ckpt_io_capacity;
    }

    ogx->prev_io_read = curr_io_read;

    return ckpt_io_capacity;
}

static status_t ckpt_flush_by_part(knl_session_t *session, ckpt_context_t *ogx)
{
    for (uint32 i = 0; i < cm_dbs_get_part_num(); i++) {
        if (ogx->ckpt_part_group[i].count == 0) {
            continue;
        }
        ogx->dbwr[i].dbwr_trigger = OG_TRUE;
        ogx->dbwr[i].id = i;
        (void)sem_post(&ogx->dbwr[i].sem);
    }

    for (uint32 i = 0; i < cm_dbs_get_part_num(); i++) {
        ogx->stat.part_stat[i].cur_flush_pages = ogx->ckpt_part_group[i].count;
        ogx->stat.part_stat[i].flush_pagaes += ogx->ckpt_part_group[i].count;
        if (ogx->ckpt_part_group[i].count > ogx->stat.part_stat[i].max_flush_pages) {
            ogx->stat.part_stat[i].max_flush_pages = ogx->ckpt_part_group[i].count;
        } else if (ogx->ckpt_part_group[i].count < ogx->stat.part_stat[i].max_flush_pages) {
            ogx->stat.part_stat[i].min_flush_pages = ogx->ckpt_part_group[i].count;
        }
        if (ogx->ckpt_part_group[i].count == 0) {
            ogx->stat.part_stat[i].zero_flush_times += 1;
            continue;
        }
        while (ogx->dbwr[i].dbwr_trigger) {
            cm_sleep(1);
        }
        ogx->stat.part_stat[i].flush_times++;
    }
    return OG_SUCCESS;
}

static status_t ckpt_flush_pages(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    uint32 ckpt_io_capacity;
    uint32 begin;
    uint32 end;
    timeval_t tv_begin;
    timeval_t tv_end;
    buf_ctrl_t *ctrl_border = NULL;
    ckpt_group_t *group = &ogx->group[ogx->fid];

    if (group->count == 0) {
        ogx->dcs_urgent_flush = OG_FALSE;
        return OG_SUCCESS;
    }

    if (cm_dbs_is_enable_dbs() && cm_dbs_is_enable_batch_flush()) {
        (void)cm_gettimeofday(&tv_begin);
        status_t ret = ckpt_flush_by_part(session, ogx);
        ogx->stat.disk_writes += group->count;
        (void)cm_gettimeofday(&tv_end);
        ogx->stat.disk_write_time += (uint64)TIMEVAL_DIFF_US(&tv_begin, &tv_end);
        ogx->dcs_urgent_flush = OG_FALSE;
        return ret;
    }

    ckpt_io_capacity = ckpt_adjust_io_capacity(session, group);
    ckpt_flush_sort(session, ogx);

    begin = 0;
    while (begin < group->count) {
        uint32 flush_capacity = ckpt_io_capacity;
        /* Accelerate only when this flush is still rate-limited. Live parameter
         * may already be restored while the in-progress flush still uses 1. */
        bool32 urgent_flush = (ogx->dcs_urgent_flush &&
                               flush_capacity < CKPT_URGENT_IO_CAPACITY &&
                               flush_capacity < group->count);
        if (urgent_flush) {
            flush_capacity = group->count;
        }

        end = MIN(begin + flush_capacity, group->count);

        ctrl_border = group->items[end - 1].ctrl; // if compressed, taking all the group
        if (page_compress(session, ctrl_border->page_id)) {
            end += ckpt_adjust_dbwr(session, ctrl_border);
            knl_panic(end <= group->count);
        }

        (void)cm_gettimeofday(&tv_begin);
        if (ckpt_flush(session, ogx, begin, end) != OG_SUCCESS) {
            ogx->dcs_urgent_flush = OG_FALSE;
            return OG_ERROR;
        }

        (void)cm_gettimeofday(&tv_end);
        ogx->stat.disk_writes += end - begin;
        ogx->stat.disk_write_time += (uint64)TIMEVAL_DIFF_US(&tv_begin, &tv_end);
        if (!urgent_flush) {
            ckpt_delay(session, flush_capacity);
        }

        begin  = end;
    }
    ogx->dcs_urgent_flush = OG_FALSE;

    /* check */
#ifdef LOG_DIAG
    buf_ctrl_t *ctrl = NULL;

    for (uint32 i = 0; i < group->count; i++) {
        ctrl =group->items[i].ctrl;
        knl_panic_log(ctrl->is_marked == 0, "ctrl is marked, panic info: page %u-%u type %u", ctrl->page_id.file,
                      ctrl->page_id.page, ctrl->page->type);
    }
#endif

    return OG_SUCCESS;
}

/*
 * we need to do following jobs before flushing pages:
 * 1.flush redo log to update lrp point.
 * 2.double write pages to be flushed if need.
 * 3.back up log info in core ctrl to log file.
 */
static status_t ckpt_flush_save_ctrl_info(knl_session_t *session, ckpt_context_t *ogx, ckpt_group_t *group)
{
    core_ctrl_t *core = &session->kernel->db.ctrl.core;
    if (DB_IS_PRIMARY(&session->kernel->db)) {
        dtc_node_ctrl_t *ctrl = dtc_my_ctrl(session);
        ctrl->lrp_point = ogx->lrp_point;
        ctrl->scn = ogx->lrp_scn;
        ctrl->lsn = DB_CURR_LSN(session);
        ctrl->lfn = session->kernel->lfn;
        if (ctrl->consistent_lfn < group->consistent_lfn) {
            ctrl->consistent_lfn = group->consistent_lfn;
        }

        if (DB_IS_RAFT_ENABLED(session->kernel) && (session->kernel->raft_ctx.status >= RAFT_STATUS_INITED)) {
            raft_context_t *raft_ctx = &session->kernel->raft_ctx;
            cm_spin_lock(&raft_ctx->raft_write_disk_lock, NULL);
            core->raft_flush_point = raft_ctx->raft_flush_point;
            cm_spin_unlock(&raft_ctx->raft_write_disk_lock);

            if (db_save_core_ctrl(session) != OG_SUCCESS) {
                return OG_ERROR;
            }

            knl_panic(session->kernel->raft_ctx.saved_raft_flush_point.lfn <= core->raft_flush_point.lfn &&
                session->kernel->raft_ctx.saved_raft_flush_point.raft_index <= core->raft_flush_point.raft_index);
                session->kernel->raft_ctx.saved_raft_flush_point = core->raft_flush_point;
        } else {
            if (dtc_save_ctrl(session, session->kernel->id) != OG_SUCCESS) {
                return OG_ERROR;
            }
        }

        /* backup some core info on datafile head: only back up core log info for full ckpt & timed task */
        if (NEED_SYNC_LOG_INFO(ogx) && ctrl_backup_core_log_info(session) != OG_SUCCESS) {
            KNL_SESSION_CLEAR_THREADID(session);
            CM_ABORT(0, "[CKPT] ABORT INFO: backup core control info failed when perform checkpoint");
        }
    }

    return OG_SUCCESS;
}

static status_t ckpt_flush_prepare(knl_session_t *session, ckpt_context_t *ogx)
{
    ckpt_group_t *group = &ogx->group[ogx->fid];
    uint64 rbp_lrp_lsn = 0;
    uint64 *flush_lsn = ckpt_rbp_private_lsn_enabled(session) ? &rbp_lrp_lsn : NULL;

    if (log_flush(session, &ogx->lrp_point, &ogx->lrp_scn, flush_lsn, NULL) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (flush_lsn != NULL) {
        ckpt_set_rbp_lrp_point(session, &ogx->lrp_point, rbp_lrp_lsn);
    }

    if (!DB_NOT_READY(session) && !DB_IS_READONLY(session) && !ENABLE_PARA_LOG_FLUSH(session)) {
        if (DB_IS_RAFT_ENABLED(session->kernel)) {
            raft_wait_for_log_flush(session, (uint64)ogx->lrp_point.lfn);
        } else if (session->kernel->lsnd_ctx.standby_num > 0) {
            lsnd_wait(session, (uint64)ogx->lrp_point.lfn, NULL);
        }
    }

    if (DB_IS_CLUSTER(session) && KNL_RBP_ENABLE(session->kernel)) {
        /* Peer RBPS must learn this disk version before the page can overwrite the shared datafile. */
        rbp_knl_notify_disk_guard_before_ckpt(session, group);
    }

    bool32 doublewrite = group->count != 0 && ogx->double_write;
    if (doublewrite) {
        if (ckpt_double_write(session, ogx) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    /* The DW copy is durable. Publish its window with the recovery target
     * before DBWR can overwrite any of this group's data pages. */
    if (dtc_rcy_uses_standby_recovery_lrp(session) && dtc_lrpl_can_recover(session)) {
        OG_RETURN_IFERR(dtc_ckpt_publish_standby_lrp(session, doublewrite));
    }

    return ckpt_flush_save_ctrl_info(session, ogx, group);
}

static void ckpt_switch_group(knl_session_t *session, ckpt_context_t *ogx)
{
    ogx->group[ogx->wid].status = CKPT_STATUS_PENDING;
    ckpt_wait_flush_group(&ogx->group[ogx->fid]);
    ogx->wid = !ogx->wid;
    ogx->fid = !ogx->fid;
    (void)sem_post(&ogx->flush_sem);
}

static void ckpt_update_write_list(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    ckpt_group_t *group = &ogx->group[ogx->fid];
    for (uint32 i = 0; i < group->count; i++) {
        buf_ctrl_t *item = group->items[i].ctrl;
        if (item->list_id == LRU_LIST_WRITE) {
            page_id_t page_id = item->page_id;
            uint32 buf_pool_id = buf_get_pool_id(page_id, session->kernel->buf_ctx.buf_set_count);
            buf_set_t *set = &session->kernel->buf_ctx.buf_set[buf_pool_id];
            set->write_list.clean_page_count++;
        }
    }
}

static status_t ckpt_flush_group(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    ckpt_group_t *group = &ogx->group[ogx->fid];
    if (DB_IS_PRIMARY(&session->kernel->db)) {
        ckpt_get_queue_trunc_point(session, &group->trunc_point_snapshot, OG_TRUE);
    } else {
        ckpt_get_trunc_point_slave_role(session, &group->trunc_point_snapshot, &ogx->curr_node_idx);
    }

    if ((group->count == 0) && !dtc_need_empty_ckpt(session)) {
        if (dtc_rcy_uses_standby_recovery_lrp(session) && dtc_lrpl_can_recover(session)) {
            OG_RETURN_IFERR(dtc_ckpt_save_standby_recovery_lrp(session));
        }
        if (DB_IS_CLUSTER(session) && KNL_RBP_ENABLE(session->kernel)) {
            rbp_knl_notify_disk_guard_before_ckpt(session, group);
        }
        dcs_clean_edp(session, ogx);
        ckpt_stage_flushed_source_rcy(session, group);
        return OG_SUCCESS;
    }

    if (ckpt_flush_prepare(session, ogx) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (group->count != 0) {
        if (ckpt_flush_pages(session) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    dcs_clean_edp(session, ogx);
    ckpt_update_write_list(session);
    group->count = 0;
    ogx->dw_ckpt_start = ogx->dw_ckpt_end;
    dtc_my_ctrl(session)->ckpt_id++;
    dtc_my_ctrl(session)->dw_start = ogx->dw_ckpt_start;

    if (dtc_save_ctrl(session, session->kernel->id) != OG_SUCCESS) {
        KNL_SESSION_CLEAR_THREADID(session);
        CM_ABORT(0, "[CKPT] ABORT INFO: save core control file failed when perform checkpoint");
    }

    ckpt_stage_flushed_source_rcy(session, group);
    return OG_SUCCESS;
}

/*
 * steps to perform checkpoint:
 * 1.prepare dirty pages and copy to ckpt group.
 * 2.flush redo log and double write dirty pages.
 * 3.flush pages to disk.
 */
static status_t ckpt_perform(knl_session_t *session, ckpt_stat_items_t *stat)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    ckpt_group_t *group = &ogx->group[ogx->wid];

    if (ckpt_prepare_pages(session, ogx, stat) != OG_SUCCESS) {
        return OG_ERROR;
    }

    dcs_notify_owner_for_ckpt(session, ogx);
    stat->flush_pages += group->count;

    ckpt_capture_source_rcy(session, group);
    if (session->kernel->attr.enable_quick_ckpt) {
        ckpt_switch_group(session, ogx);
        return OG_SUCCESS;
    }

    return ckpt_flush_group(session);
}

void ckpt_enque_page(knl_session_t *session)
{
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;
    ckpt_queue_t *queue = &ckpt->queue;
    uint32 i;
    date_t enque_time = KNL_NOW(session);

    knl_panic_log(session->dirty_count > 0 && session->dirty_count <= KNL_MAX_ATOMIC_PAGES,
                  "[CKPT] dirty_count is abnormal before enqueue, sid=%u dtc_type=%u dirty_count=%u "
                  "changed_count=%u rbp_dirty_count=%u",
                  session->id, (uint32)session->dtc_session_type, session->dirty_count, session->changed_count,
                  session->rbp_dirty_count);
    for (i = 0; i < session->dirty_count; i++) {
        ckpt_validate_enque_ctrl(session, session->dirty_pages[i], "dirty_pages", i);
    }

    cm_spin_lock(&queue->lock, &session->stat->spin_stat.stat_ckpt_queue);

    /*
     * A dirty page preserved by the server-fault detach keeps the checkpoint
     * queue entry it had before the fault.  Recovery replay may still modify
     * that page and add it to this batch; enqueueing it twice breaks the
     * queue and trips the assertion below.  The existing entry already
     * guarantees the dirty image is flushed, so drop the duplicates under the
     * queue lock (one-page enqueue uses the same lock to set in_ckpt).
     */
    if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) && OGRAC_SESSION_IN_RECOVERY(session)) {
        uint32 keep = 0;
        for (i = 0; i < session->dirty_count; i++) {
            buf_ctrl_t *ctrl = session->dirty_pages[i];
            if (ctrl->in_ckpt) {
                continue;
            }
            session->dirty_pages[keep] = ctrl;
            ctrl->ckpt_prev = (keep == 0) ? NULL : session->dirty_pages[keep - 1];
            if (keep > 0) {
                session->dirty_pages[keep - 1]->ckpt_next = ctrl;
            }
            keep++;
        }
        if (keep == 0) {
            cm_spin_unlock(&queue->lock);
            session->dirty_count = 0;
            return;
        }
        session->dirty_pages[keep - 1]->ckpt_next = NULL;
        session->dirty_count = keep;
    }

    if (queue->count == 0) {
        queue->first = session->dirty_pages[0];
        session->dirty_pages[0]->ckpt_prev = NULL;
    } else {
        queue->last->ckpt_next = session->dirty_pages[0];
        session->dirty_pages[0]->ckpt_prev = queue->last;
    }

    queue->last = session->dirty_pages[session->dirty_count - 1];
    queue->last->ckpt_next = NULL;
    queue->count += session->dirty_count;

    /*
     * buf_leave_page records session->curr_lsn, which is this session's previous
     * redo. These pages are not on the queue until now, and log_write assigns
     * their redo just after this enqueue. Pin to the kernel lsn already issued:
     * the record about to be written is above it, and rcy already published from
     * other pages stays put.
     */
    if (ENABLE_PARA_LOG_FLUSH(session) && !DB_NOT_READY(session)) {
        uint64 issued = (uint64)cm_atomic_get(&session->kernel->lsn);

        for (i = 0; i < session->dirty_count; i++) {
            if (issued > session->dirty_pages[i]->dirty_redo_lsn) {
                session->dirty_pages[i]->dirty_redo_lsn = issued;
            }
        }
    }

    /** set log truncate point for every dirty page in current session */
    for (i = 0; i < session->dirty_count; i++) {
        knl_panic_log(session->dirty_pages[i]->in_ckpt == OG_FALSE,
                      "[CKPT] dirty page already in ckpt before batch enqueue, index=%u ctrl=%p page=%u-%u "
                      "sid=%u dtc_type=%u dirty=%u remote_dirty=%u",
                      i, session->dirty_pages[i], session->dirty_pages[i]->page_id.file,
                      session->dirty_pages[i]->page_id.page, session->id, (uint32)session->dtc_session_type,
                      (uint32)session->dirty_pages[i]->is_dirty, (uint32)session->dirty_pages[i]->is_remote_dirty);
        if (!DB_IS_PRIMARY(&session->kernel->db)) {
            session->dirty_pages[i]->curr_node_idx = queue->curr_node_idx;
        }
        session->dirty_pages[i]->ckpt_enqueue_seq = ckpt->per_source_rcy_enabled ? ++queue->enqueue_seq : 0;
        ckpt_assign_page_trunc_point(session, session->dirty_pages[i], &queue->trunc_point);
        if (ENABLE_PARA_LOG_FLUSH(session)) {
            ckpt_para_heap_push(queue, session->dirty_pages[i]);
        }
        session->dirty_pages[i]->ckpt_enque_time = enque_time;
        session->dirty_pages[i]->in_ckpt = OG_TRUE;
    }

    cm_spin_unlock(&queue->lock);

    session->stat->disk_writes += session->dirty_count;
    session->dirty_count = 0;
}

void ckpt_enque_one_page(knl_session_t *session, buf_ctrl_t *ctrl)
{
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;
    ckpt_queue_t *queue = &ckpt->queue;

    ckpt_validate_enque_ctrl(session, ctrl, "single_page", 0);
    knl_panic_log(ctrl->in_ckpt == OG_FALSE,
                  "[CKPT] ctrl already in ckpt before single enqueue, ctrl=%p page=%u-%u sid=%u dtc_type=%u "
                  "dirty=%u remote_dirty=%u lock_mode=%u",
                  ctrl, ctrl->page_id.file, ctrl->page_id.page, session->id, (uint32)session->dtc_session_type,
                  (uint32)ctrl->is_dirty, (uint32)ctrl->is_remote_dirty, (uint32)ctrl->lock_mode);

    cm_spin_lock(&queue->lock, &session->stat->spin_stat.stat_ckpt_queue);

    if (queue->count == 0) {
        queue->first = ctrl;
        ctrl->ckpt_prev = NULL;
    } else {
        queue->last->ckpt_next = ctrl;
        ctrl->ckpt_prev = queue->last;
    }

    queue->last = ctrl;
    queue->last->ckpt_next = NULL;
    queue->count++;

    if (!DB_IS_PRIMARY(&session->kernel->db)) {
        ctrl->curr_node_idx = queue->curr_node_idx;
    }
    ctrl->ckpt_enqueue_seq = ckpt->per_source_rcy_enabled ? ++queue->enqueue_seq : 0;
    ckpt_assign_page_trunc_point(session, ctrl, &queue->trunc_point);
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        ckpt_para_heap_push(queue, ctrl);
    }
    ctrl->in_ckpt = OG_TRUE;
    cm_spin_unlock(&queue->lock);
}

bool32 ckpt_check(knl_session_t *session)
{
    ckpt_context_t *ckpt_ctx = &session->kernel->ckpt_ctx;

    if (ckpt_ctx->trigger_task == CKPT_MODE_IDLE &&
        ckpt_ctx->group[ckpt_ctx->fid].trigger_task == CKPT_MODE_IDLE &&
        ckpt_ctx->queue.count == 0) {
        return OG_TRUE;
    } else {
        return OG_FALSE;
    }
}

void ckpt_set_trunc_point(knl_session_t *session, log_point_t *point)
{
    ckpt_set_trunc_point_with_rbp_lsn(session, point, 0);
}

void ckpt_set_trunc_point_with_rbp_lsn(knl_session_t *session, log_point_t *point, uint64 rbp_lsn)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    log_point_t trunc_point = *point;

    /* do not move forward trunc point if RBP_RECOVERY is not completed */
    if (KNL_RECOVERY_WITH_RBP(session->kernel)) {
        return;
    }
    if (ckpt_rbp_private_lsn_enabled(session)) {
        trunc_point.lsn = rbp_lsn;
    }
    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    if (ENABLE_PARA_LOG_FLUSH(session) && ckpt_cmp_point(session, &ogx->queue.trunc_point, point) > 0) {
        cm_spin_unlock(&ogx->queue.lock);
        return;
    }

    ogx->queue.trunc_point = trunc_point;
    cm_spin_unlock(&ogx->queue.lock);
}

void ckpt_set_trunc_point_slave_role(knl_session_t *session, log_point_t *point, uint32 curr_node_idx)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    if (ckpt_cmp_point(session, &ogx->queue.trunc_point, point) > 0) {
        return;
    }

    /* do not move forward trunc point if RBP_RECOVERY is not completed */
    if (KNL_RECOVERY_WITH_RBP(session->kernel)) {
        return;
    }

    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    ogx->queue.trunc_point = *point;
    ogx->queue.curr_node_idx = curr_node_idx;
    {
        log_point_t *applied = &session->kernel->rcy_ctx.node_applied_point[curr_node_idx];

        if (log_cmp_point(applied, point) <= 0) {
            *applied = *point;
        }
    }
    cm_spin_unlock(&ogx->queue.lock);
}

void ckpt_get_trunc_point(knl_session_t *session, log_point_t *point)
{
    ckpt_get_queue_trunc_point(session, point, OG_FALSE);
}

bool32 ckpt_get_rbp_reset_lsn(knl_session_t *session, log_point_t *point, uint64 *rbp_lsn)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    bool32 matched = OG_FALSE;

    *rbp_lsn = 0;
    if (!KNL_RBP_ENABLE(session->kernel)) {
        return OG_FALSE;
    }
    if (cm_dbs_is_enable_dbs()) {
        /* DBStor points already carry their authoritative LSN; keep the existing wire semantics unchanged. */
        *rbp_lsn = point->lsn;
        return (bool32)(*rbp_lsn != 0);
    }

    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    if (ckpt_same_log_point(&ogx->rbp_ckpt_reset_point, point) && ogx->rbp_ckpt_reset_point.lsn != 0) {
        *rbp_lsn = ogx->rbp_ckpt_reset_point.lsn;
        matched = OG_TRUE;
    }
    cm_spin_unlock(&ogx->queue.lock);
    return matched;
}

void ckpt_get_trunc_point_slave_role(knl_session_t *session, log_point_t *point, uint32 *curr_node_idx)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;

    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    *point = ogx->queue.trunc_point;
    *curr_node_idx = ogx->queue.curr_node_idx;
    cm_spin_unlock(&ogx->queue.lock);
}

status_t dbwr_save_page(knl_session_t *session, dbwr_context_t *dbwr, page_head_t *page)
{
    page_id_t *page_id = AS_PAGID_PTR(page->id);
    datafile_t *df = DATAFILE_GET(session, page_id->file);
    int32 *handle = &dbwr->datafiles[page_id->file];
    int64 offset = (int64)page_id->page * PAGE_SIZE(*page);

    knl_panic (!page_compress(session, *page_id));
    knl_panic (page->type != PAGE_TYPE_PUNCH_PAGE);
    knl_panic_log(CHECK_PAGE_PCN(page), "page pcn is abnormal, panic info: page %u-%u type %u", page_id->file,
        page_id->page, page->type);

    if (spc_write_datafile(session, df, handle, offset, page, PAGE_SIZE(*page)) != OG_SUCCESS) {
        spc_close_datafile(df, handle);
        OG_LOG_RUN_ERR("[CKPT] failed to write datafile %s", df->ctrl->name);
        return OG_ERROR;
    }
    ckpt_verify_written_page(session, dbwr, NULL, page, "ckpt_dbwr_save_page");

    if (!dbwr->flags[page_id->file]) {
        dbwr->flags[page_id->file] = OG_TRUE;
    }

    return OG_SUCCESS;
}

status_t dbwr_fdatasync(knl_session_t *session, dbwr_context_t *dbwr)
{
    database_t *db = &session->kernel->db;

    for (uint32 i = 0; i < OG_MAX_DATA_FILES; i++) {
        if (dbwr->flags[i]) {
            if (cm_fdatasync_device(db->datafiles[i].ctrl->type, dbwr->datafiles[i]) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("failed to fdatasync datafile %s", db->datafiles[i].ctrl->name);
                return OG_ERROR;
            }
        }
    }

    return OG_SUCCESS;
}

static status_t dbwr_write_or_punch(knl_session_t *session, ckpt_sort_item *item, int32 *handle, datafile_t *df,
    page_head_t *page)
{
    page_id_t *page_id = AS_PAGID_PTR(page->id);
    int64 offset = (int64)page_id->page * PAGE_SIZE(*page);

    if (!page_compress(session, *page_id)) {
        knl_panic_log(CHECK_PAGE_PCN(page), "page pcn is abnormal, panic info: page %u-%u type %u", page_id->file,
            page_id->page, page->type);
    }

    if (item->need_punch) {
        knl_panic(page_compress(session, *page_id));
        if (cm_file_punch_hole(*handle, (uint64)offset, PAGE_SIZE(*page)) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[CKPT] failed to punch datafile compress %s", df->ctrl->name);
            return OG_ERROR;
        }
    } else if (page->type == PAGE_TYPE_PUNCH_PAGE) {
        knl_panic(!page_compress(session, *page_id));
        if (cm_file_punch_hole(*handle, (uint64)offset, PAGE_SIZE(*page)) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[CKPT] failed to punch datafile normal %s", df->ctrl->name);
            return OG_ERROR;
        }
    } else {
        if (cm_write_device(df->ctrl->type, *handle, offset, page, PAGE_SIZE(*page)) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[CKPT] failed to write datafile %s", df->ctrl->name);
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

static status_t dbwr_save_page_by_id(knl_session_t *session, dbwr_context_t *dbwr, uint16 begin, uint16 *saved_cnt)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    ckpt_group_t *group = &ogx->group[ogx->fid];
    uint32 buf_id = group->items[begin].buf_id;
    page_head_t *page = (page_head_t *)(group->buf + ((uint64)buf_id) * DEFAULT_PAGE_SIZE(session));

    page_id_t *page_id = AS_PAGID_PTR(page->id);
    datafile_t *df = DATAFILE_GET(session, page_id->file);
    int32 *handle = &dbwr->datafiles[page_id->file];
    int64 offset = (int64)page_id->page * DEFAULT_PAGE_SIZE(session);
    uint16 sequent_cnt = page_compress(session, *page_id) ? PAGE_GROUP_COUNT : 1;
    uint64 end_pos = (uint64)offset + sequent_cnt * DEFAULT_PAGE_SIZE(session);
    *saved_cnt = 0;

    if (*handle == -1) {
        if (spc_open_datafile(session, df, handle) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[SPACE] failed to open datafile %s", df->ctrl->name);
            return OG_ERROR;
        }
    }

    for (;;) {
        cm_latch_s(&df->block_latch, OG_INVALID_ID32, OG_FALSE, NULL);
        if (!spc_datafile_is_blocked(session, df, (uint64)offset, end_pos)) {
            break;
        }
        cm_unlatch(&df->block_latch, NULL);
        cm_sleep(1);
    }

    for (uint16 i = begin; i < begin + sequent_cnt; i++) {
        buf_ctrl_t *ctrl = group->items[i].ctrl;
        buf_id = group->items[i].buf_id;
        page = (page_head_t *)(group->buf + ((uint64)buf_id) * DEFAULT_PAGE_SIZE(session));
        knl_panic_log(ctrl != NULL, "ctrl is NULL, panic info: page %u-%u type %u", AS_PAGID(page->id).file,
            AS_PAGID(page->id).page, page->type);
        knl_panic_log(IS_SAME_PAGID(ctrl->page_id, AS_PAGID(page->id)), "ctrl's page_id and page's id are not same, "
            "panic info: ctrl_page %u-%u type %u, page %u-%u type %u", ctrl->page_id.file,
            ctrl->page_id.page, ctrl->page->type, AS_PAGID(page->id).file, AS_PAGID(page->id).page, page->type);

        if (dbwr_write_or_punch(session, &group->items[i], handle, df, page) != OG_SUCCESS) {
            cm_unlatch(&df->block_latch, NULL);
            spc_close_datafile(df, handle);
            return OG_ERROR;
        }

        ckpt_verify_written_page(session, dbwr, ctrl, page, "ckpt_sync_write");
        ctrl->is_marked = 0;
    }

    if (!dbwr->flags[page_id->file]) {
        dbwr->flags[page_id->file] = OG_TRUE;
    }

    cm_unlatch(&df->block_latch, NULL);
    *saved_cnt = sequent_cnt;
    return OG_SUCCESS;
}

static status_t dbwr_flush_sync_io(knl_session_t *session, dbwr_context_t *dbwr)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    uint16 saved_cnt;

    errno_t ret = memset_sp(dbwr->flags, sizeof(dbwr->flags), 0, sizeof(dbwr->flags));
    knl_securec_check(ret);

    if (ogx->group[ogx->fid].has_compressed) {
        if (dbwr_compress_prepare(session, dbwr) != OG_SUCCESS) {
            int32 err_code = cm_get_error_code();
            if (err_code != ERR_ALLOC_MEMORY) {
                return OG_ERROR;
            }
            /* if there is not enough memory, no compression is performed */
            cm_reset_error();
        }
    }

    for (uint16 i = dbwr->begin; i <= dbwr->end; i += saved_cnt) {
        if (dbwr_save_page_by_id(session, dbwr, i, &saved_cnt) != OG_SUCCESS) {
            return OG_ERROR;
        }
        knl_panic(saved_cnt == 1 || saved_cnt == PAGE_GROUP_COUNT);
    }

    if (session->kernel->attr.enable_fdatasync) {
        if (dbwr_fdatasync(session, dbwr) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    ckpt_finish_flushed_range(session, ogx, dbwr->begin, dbwr->end);
    return OG_SUCCESS;
}

static status_t dbwr_flush(knl_session_t *session, dbwr_context_t *dbwr)
{
    if (cm_dbs_is_enable_dbs() && cm_dbs_is_enable_batch_flush()) {
        if (dbwr_flush_async_dbs(session, dbwr) != OG_SUCCESS) {
            return OG_ERROR;
        }
        return OG_SUCCESS;
    }
#ifndef WIN32
    if (session->kernel->attr.enable_asynch) {
        if (dbwr_flush_async_io(session, dbwr) != OG_SUCCESS) {
            return OG_ERROR;
        }
        return OG_SUCCESS;
    }
#endif

    if (dbwr_flush_sync_io(session, dbwr) != OG_SUCCESS) {
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

void dbwr_end(knl_session_t *session, dbwr_context_t *dbwr)
{
    cm_aligned_free(&dbwr->verify_buf);
    for (uint32 i = 0; i < OG_MAX_DATA_FILES; i++) {
        datafile_t *df = DATAFILE_GET(session, i);
        cm_close_device(df->ctrl->type, &dbwr->datafiles[i]);
        dbwr->datafiles[i] = OG_INVALID_HANDLE;
    }
}

static void dbwr_aio_destroy(knl_session_t *session, dbwr_context_t *dbwr)
{
#ifndef WIN32
    knl_instance_t *kernel = session->kernel;

    if (!session->kernel->attr.enable_asynch) {
        return;
    }

    (void)cm_aio_destroy(&kernel->aio_lib, dbwr->async_ctx.aio_ctx);
#endif
}

void dbwr_proc(thread_t *thread)
{
    dbwr_context_t *dbwr = (dbwr_context_t *)thread->argument;
    knl_session_t *session = dbwr->session;
    status_t status;

    cm_set_thread_name("dbwr");
    OG_LOG_RUN_INF("dbwr thread started");
    KNL_SESSION_SET_CURR_THREADID(session, cm_get_current_thread_id());
    knl_attach_cpu_core();
    while (!thread->closed) {
#ifdef WIN32
        if (WaitForSingleObject(dbwr->sem, 5000) == WAIT_TIMEOUT) {
            continue;
        }
#else
        struct timespec wait_time;
        long nsecs;
        (void)clock_gettime(CLOCK_REALTIME, &wait_time);
        nsecs = wait_time.tv_nsec + 500 * NANOSECS_PER_MILLISEC; // 500ms
        wait_time.tv_sec += nsecs / (int32)NANOSECS_PER_SECOND;
        wait_time.tv_nsec = nsecs % (int32)NANOSECS_PER_SECOND;

        if (sem_timedwait(&dbwr->sem, &wait_time) == -1) {
            continue;
        }
#endif  // WIN32
        if (thread->closed) {
            break;
        }
        // if enable dbstor batch flush, dbwr->begin and dbwr->end will unuse
        knl_panic(dbwr->end >= dbwr->begin || (cm_dbs_is_enable_dbs() && cm_dbs_is_enable_batch_flush()));
        knl_panic(dbwr->dbwr_trigger);

        status = dbwr_flush(session, dbwr);
        if (status != OG_SUCCESS) {
            OG_LOG_ALARM(WARN_FLUSHBUFFER, "'instance-name':'%s'}", session->kernel->instance_name);
            KNL_SESSION_CLEAR_THREADID(session);
            CM_ABORT_REASONABLE(0, "[CKPT] ABORT INFO: db flush fail");
        }
        dbwr->dbwr_trigger = OG_FALSE;
    }

    dbwr_end(session, dbwr);
    dbwr_aio_destroy(session, dbwr);
    OG_LOG_RUN_INF("dbwr thread closed");
    KNL_SESSION_CLEAR_THREADID(session);
}

static status_t ckpt_read_doublewrite_pages(knl_session_t *session, uint32 node_id)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    int64 offset;
    datafile_t *df;
    uint32 dw_file_id = knl_get_dbwrite_file_id(session);
    ckpt_group_t *group = &ogx->group[0];

    offset = (int64)ogx->dw_ckpt_start * DEFAULT_PAGE_SIZE(session);
    df = DATAFILE_GET(session, dw_file_id);

    knl_panic(ogx->dw_ckpt_start >= DW_DISTRICT_BEGIN(node_id));
    knl_panic(ogx->dw_ckpt_end <= DW_DISTRICT_END(node_id));
    knl_panic(df->ctrl->id == dw_file_id);  // first sysware file

    group->count = ogx->dw_ckpt_end - ogx->dw_ckpt_start;
    /* DEFAULT_PAGE_SIZE is 8192, ogx->group.count <= OG_CKPT_GROUP_SIZE(4096), can not cross bounds */
    if (spc_read_datafile(session, df, &ogx->dw_file, offset, group->buf,
        group->count * DEFAULT_PAGE_SIZE(session)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CKPT] failed to open datafile %s", df->ctrl->name);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t ckpt_recover_decompress(knl_session_t *session, int32 *handle, page_head_t *page,
    const char *read_buf, char *org_group)
{
    const uint32 group_size = DEFAULT_PAGE_SIZE(session) * PAGE_GROUP_COUNT;
    page_id_t *page_id = AS_PAGID_PTR(page->id);
    datafile_t *df = DATAFILE_GET(session, page_id->file);
    status_t status = OG_SUCCESS;
    page_head_t *org_page = NULL;
    uint32 size;
    errno_t ret;

    if (((page_head_t *)read_buf)->compressed) {
        if (buf_check_load_compress_group(session, *page_id, read_buf) != OG_SUCCESS) {
            return OG_ERROR;
        }
        if (buf_decompress_group(session, org_group, read_buf, &size) != OG_SUCCESS) {
            return OG_ERROR;
        }
        if (size != group_size) {
            return OG_ERROR;
        }
    } else {
        ret = memcpy_s(org_group, group_size, read_buf, group_size);
        knl_securec_check(ret);
    }

    for (uint32 i = 0; i < PAGE_GROUP_COUNT; i++) {
        org_page = (page_head_t *)((char *)org_group + i * DEFAULT_PAGE_SIZE(session));
        if (!CHECK_PAGE_PCN(org_page) || (PAGE_CHECKSUM(org_page, DEFAULT_PAGE_SIZE(session)) == OG_INVALID_CHECKSUM) ||
            !page_verify_checksum(org_page, DEFAULT_PAGE_SIZE(session))) {
            OG_LOG_RUN_INF("[CKPT] datafile %s page corrupted(file %u, page %u), recover from doublewrite page",
                df->ctrl->name, page_id->file, page_id->page + i);
            status = OG_ERROR;
        }
    }

    return status;
}

static status_t ckpt_recover_one(knl_session_t *session, int32 *handle, page_head_t *page, page_head_t *org_page,
    bool32 force_recover)
{
    page_id_t *page_id = AS_PAGID_PTR(page->id);
    int64 offset = (int64)page_id->page * PAGE_SIZE(*page);
    datafile_t *df = DATAFILE_GET(session, page_id->file);
    space_t *space = SPACE_GET(session, df->space_id);
    status_t status;

    if (!force_recover) {
        if (CHECK_PAGE_PCN(org_page) && (PAGE_CHECKSUM(org_page, DEFAULT_PAGE_SIZE(session)) != OG_INVALID_CHECKSUM) &&
            page_verify_checksum(org_page, DEFAULT_PAGE_SIZE(session))) {
            if (org_page->lsn >= page->lsn) {
                return OG_SUCCESS;
            }
            OG_LOG_RUN_INF(
                "[CKPT] datafile %s page (file %u, page %u) found older data with lsn %llu than doublewrite %llu",
                df->ctrl->name, page_id->file, page_id->page, org_page->lsn, page->lsn);

            if (!(CHECK_PAGE_PCN(page) && (PAGE_CHECKSUM(page, DEFAULT_PAGE_SIZE(session)) != OG_INVALID_CHECKSUM) &&
                  page_verify_checksum(page, DEFAULT_PAGE_SIZE(session)))) {
                OG_LOG_RUN_INF("[CKPT] datafile %s page (file %u, page %u) is newer in dbwr but is corrupted.",
                               df->ctrl->name, page_id->file, page_id->page);
                return OG_SUCCESS;
            }
        }
        OG_LOG_RUN_INF("[CKPT] datafile %s page corrupted(file %u, page %u), recover from doublewrite page",
            df->ctrl->name, page_id->file, page_id->page);
    }

    knl_panic_log(CHECK_PAGE_PCN(page), "page pcn is abnormal, panic info: page %u-%u type %u", page_id->file,
        page_id->page, page->type);
    knl_panic_log((PAGE_CHECKSUM(page, DEFAULT_PAGE_SIZE(session)) == OG_INVALID_CHECKSUM) ||
        page_verify_checksum(page, DEFAULT_PAGE_SIZE(session)), "checksum is wrong, panic info: page %u-%u type %u",
        page_id->file, page_id->page, page->type);

    status = spc_write_datafile(session, df, handle, offset, page, DEFAULT_PAGE_SIZE(session));
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CKPT] failed to write datafile %s, file %u, page %u", df->ctrl->name, page_id->file,
            page_id->page);
    } else {
        status = db_fdatasync_file(session, *handle);
        if (status != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[CKPT] failed to fdatasync datafile %s", df->ctrl->name);
        }
    }

    if (status != OG_SUCCESS) {
        if (spc_auto_offline_space(session, space, df)) {
            status = OG_SUCCESS;
        }
    }

    return status;
}

static status_t ckpt_recover_compress_group(knl_session_t *session, ckpt_context_t *ogx, uint32 slot)
{
    rcy_sort_item_t *item = &ogx->rcy_items[slot];
    page_head_t *page = item->page;
    page_id_t *page_id = AS_PAGID_PTR(page->id);
    int64 offset = (int64)page_id->page * PAGE_SIZE(*page);
    datafile_t *df = DATAFILE_GET(session, page_id->file);
    space_t *space = SPACE_GET(session, df->space_id);
    int32 handle = -1;
    char *read_buf = NULL;
    char *src = NULL;
    char *org_group = NULL;
    uint32 size;
    status_t status = OG_SUCCESS;

    knl_panic_log(page_id->page % PAGE_GROUP_COUNT == 0, "panic info: page %u-%u not the group head", page_id->file,
        page_id->page);
    size = DEFAULT_PAGE_SIZE(session) * PAGE_GROUP_COUNT;
    src = (char *)malloc(size + OG_MAX_ALIGN_SIZE_4K);
    if (src == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, size + OG_MAX_ALIGN_SIZE_4K, "recover compress group");
        return OG_ERROR;
    }
    org_group = (char *)malloc(size);
    if (org_group == NULL) {
        free(src);
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, size, "recover compress group");
        return OG_ERROR;
    }
    read_buf = (char *)cm_aligned_buf(src);
    if (spc_read_datafile(session, df, &handle, offset, read_buf, size) != OG_SUCCESS) {
        spc_close_datafile(df, &handle);
        OG_LOG_RUN_ERR("[CKPT] failed to read datafile %s, file %u, page %u", df->ctrl->name, page_id->file,
            page_id->page);

        if (spc_auto_offline_space(session, space, df)) {
            OG_LOG_RUN_INF("[CKPT] skip recover offline space %s and datafile %s", space->ctrl->name, df->ctrl->name);
            free(org_group);
            free(src);
            return OG_SUCCESS;
        }

        free(org_group);
        free(src);
        return OG_ERROR;
    }

    if (ckpt_recover_decompress(session, &handle, page, read_buf, org_group) != OG_SUCCESS) {
        OG_LOG_RUN_INF("[CKPT] datafile %s decompress group failed(file %u, page %u), recover from doublewrite",
            df->ctrl->name, page_id->file, page_id->page);
        /* we need to recover the compress group as a whole */
        for (uint32 i = 0; i < PAGE_GROUP_COUNT; i++) {
            if (ckpt_recover_one(session, &handle, ogx->rcy_items[slot + i].page,
                (page_head_t *)((char *)org_group + i * DEFAULT_PAGE_SIZE(session)), OG_TRUE) != OG_SUCCESS) {
                status = OG_ERROR;
                break;
            }
        }
    }

    free(org_group);
    free(src);
    spc_close_datafile(df, &handle);
    return status;
}

static status_t ckpt_recover_normal(knl_session_t *session, ckpt_context_t *ogx, uint32 slot, page_head_t *org_page)
{
    rcy_sort_item_t *item = &ogx->rcy_items[slot];
    page_head_t *page = item->page;
    page_id_t *page_id = AS_PAGID_PTR(page->id);
    int64 offset = (int64)page_id->page * PAGE_SIZE(*page);
    datafile_t *df = DATAFILE_GET(session, page_id->file);
    space_t *space = SPACE_GET(session, df->space_id);
    int32 handle = -1;
    status_t status;

    if (spc_read_datafile(session, df, &handle, offset, org_page, DEFAULT_PAGE_SIZE(session)) != OG_SUCCESS) {
        spc_close_datafile(df, &handle);
        OG_LOG_RUN_ERR("[CKPT] failed to read datafile %s, file %u, page %u", df->ctrl->name, page_id->file,
            page_id->page);

        if (spc_auto_offline_space(session, space, df)) {
            OG_LOG_RUN_INF("[CKPT] skip recover offline space %s and datafile %s", space->ctrl->name, df->ctrl->name);
            return OG_SUCCESS;
        }

        return OG_ERROR;
    }

    status = ckpt_recover_one(session, &handle, page, org_page, OG_FALSE);
    spc_close_datafile(df, &handle);
    return status;
}

static status_t ckpt_recover_page(knl_session_t *session, ckpt_context_t *ogx, uint32 slot, page_head_t *org_page,
    uint32 *skip_cnt)
{
    rcy_sort_item_t *item = &ogx->rcy_items[slot];
    page_head_t *page = item->page;
    page_id_t *page_id = AS_PAGID_PTR(page->id);
    datafile_t *df = DATAFILE_GET(session, page_id->file);
    space_t *space = SPACE_GET(session, df->space_id);
    status_t status;

    if (!SPACE_IS_ONLINE(space) || !DATAFILE_IS_ONLINE(df)) {
        OG_LOG_RUN_INF("[CKPT] skip recover offline space %s and datafile %s", space->ctrl->name, df->ctrl->name);
        return OG_SUCCESS;
    }

    if (page_compress(session, *page_id)) {
        *skip_cnt = PAGE_GROUP_COUNT;
        status = ckpt_recover_compress_group(session, ogx, slot);
    } else {
        *skip_cnt = 1;
        status = ckpt_recover_normal(session, ogx, slot, org_page);
    }

    return status;
}

static int32 ckpt_rcyorder_comparator(const void *pa, const void *pb)
{
    const rcy_sort_item_t *a = (const rcy_sort_item_t *)pa;
    const rcy_sort_item_t *b = (const rcy_sort_item_t *)pb;

    /* compare fileid */
    if (AS_PAGID(a->page->id).file < AS_PAGID(b->page->id).file) {
        return -1;
    } else if (AS_PAGID(a->page->id).file > AS_PAGID(b->page->id).file) {
        return 1;
    }

    /* compare page */
    if (AS_PAGID(a->page->id).page < AS_PAGID(b->page->id).page) {
        return -1;
    } else if (AS_PAGID(a->page->id).page > AS_PAGID(b->page->id).page) {
        return 1;
    }

    /* equal pageid is impossible */
    return 0;
}

static void ckpt_recover_prepare(knl_session_t *session, ckpt_context_t *ogx)
{
    page_head_t *page = NULL;
    ckpt_group_t *group = &ogx->group[0];

    for (uint32 i = 0; i < group->count; i++) {
        page = (page_head_t *)(group->buf + i * DEFAULT_PAGE_SIZE(session));
        ogx->rcy_items[i].page = page;
        ogx->rcy_items[i].buf_id = i;
    }
    qsort(ogx->rcy_items, group->count, sizeof(rcy_sort_item_t), ckpt_rcyorder_comparator);
}

static status_t ckpt_recover_pages(knl_session_t *session, ckpt_context_t *ogx, uint32 node_id)
{
    uint32 i;
    page_head_t *page = NULL;
    char *page_buf = (char *)cm_push(session->stack, DEFAULT_PAGE_SIZE(session) + OG_MAX_ALIGN_SIZE_4K);
    char *head = (char *)cm_aligned_buf(page_buf);
    dtc_node_ctrl_t *node = dtc_get_ctrl(session, node_id);
    uint16 swap_file_head = SPACE_GET(session, node->swap_space)->ctrl->files[0];
    uint32 skip_cnt;
    ckpt_group_t *group = &ogx->group[0];

    ckpt_recover_prepare(session, ogx);
    for (i = 0; i < group->count; i = i + skip_cnt) {
        page = ogx->rcy_items[i].page;
        page_id_t *page_id = AS_PAGID_PTR(page->id);
        skip_cnt = 1;

        if (page_id->file == swap_file_head) {
            OG_LOG_RUN_INF("[CKPT] skip recover swap datafile %s", DATAFILE_GET(session, swap_file_head)->ctrl->name);
            continue;
        }

        if (ckpt_recover_page(session, ogx, i, (page_head_t *)head, &skip_cnt) != OG_SUCCESS) {
            cm_pop(session->stack);
            return OG_ERROR;
        }
    }

    cm_pop(session->stack);
    group->count = 0;
    uint32 dw_start = ogx->dw_ckpt_start;
    ogx->dw_ckpt_start = ogx->dw_ckpt_end;
    if (dtc_use_shared_standby_ctrl(session)) {
        if (dtc_finish_standby_doublewrite(session, node_id, dw_start, ogx->dw_ckpt_end) != OG_SUCCESS) {
            CM_ABORT(0, "[CKPT] ABORT INFO: failed to save standby doublewrite recovery");
        }
        return OG_SUCCESS;
    }
    node->dw_start = ogx->dw_ckpt_end;

    if (dtc_save_ctrl(session, node_id) != OG_SUCCESS) {
        CM_ABORT(0, "[CKPT] ABORT INFO: save core control file failed when checkpoint recover pages");
    }

    return OG_SUCCESS;
}

status_t ckpt_recover_partial_write_node(knl_session_t *session, uint32 node_id)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    dtc_node_ctrl_t *node = dtc_get_ctrl(session, node_id);

    if (dtc_use_shared_standby_ctrl(session)) {
        dtc_node_ctrl_t persisted;
        if (redo_mailbox_read_node(session, node_id, &persisted) != OG_SUCCESS) {
            CM_ABORT(0, "[CKPT] ABORT INFO: failed to read standby doublewrite range");
        }
        ogx->dw_ckpt_start = persisted.dw_start;
        ogx->dw_ckpt_end = persisted.dw_end;
    } else {
        ogx->dw_ckpt_start = node->dw_start;
        ogx->dw_ckpt_end = node->dw_end;
    }

    if (ogx->dw_ckpt_start == ogx->dw_ckpt_end) {
        return OG_SUCCESS;
    }

    if (ckpt_read_doublewrite_pages(session, node_id) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (ckpt_recover_pages(session, ogx, node_id) != OG_SUCCESS) {
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[CKPT] ckpt recover doublewrite finish for node %u", node_id);
    return OG_SUCCESS;
}

status_t ckpt_recover_partial_write(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    dtc_node_ctrl_t *node = dtc_my_ctrl(session);
    uint32 node_count = session->kernel->db.ctrl.core.node_count;

    if (DB_ATTR_CLUSTER(session) && !rc_is_master()) {
        ogx->dw_ckpt_start = node->dw_start;
        ogx->dw_ckpt_end = node->dw_start;
        OG_LOG_RUN_INF("[CKPT] ckpt doublewrite recover has been done on master node.");
        return OG_SUCCESS;
    }

    for (uint32 i = 0; i < node_count; i++) {
        status_t status = ckpt_recover_partial_write_node(session, i);
        if (status != OG_SUCCESS && dtc_has_shared_standby_ctrl(session)) {
            return status;
        }
    }

    ogx->dw_ckpt_start = node->dw_start;
    ogx->dw_ckpt_end = node->dw_start;

    OG_LOG_RUN_INF("[CKPT] ckpt recover finish, memory usage=%lu", cm_print_memory_usage());
    return OG_SUCCESS;
}

/* Forbidden others to set new task, and then wait the running task to finish */
void ckpt_disable_with_hold(knl_session_t *session, bool32 *held)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    cm_spin_lock(&ogx->disable_lock, NULL);
    if (held == NULL || !*held) {
        ogx->disable_cnt++;
    }
    if (held != NULL) {
        *held = OG_TRUE;
    }
    ogx->ckpt_enabled = OG_FALSE;
    cm_spin_unlock(&ogx->disable_lock);
    while ((ogx->trigger_task != CKPT_MODE_IDLE ||
            ogx->timed_task != CKPT_MODE_IDLE ||
            ogx->group[ogx->fid].trigger_task != CKPT_MODE_IDLE ||
            ogx->group[ogx->fid].timed_task != CKPT_MODE_IDLE) && !ogx->ckpt_blocked) {
        cm_sleep(10);
    }
}

void ckpt_disable(knl_session_t *session)
{
    ckpt_disable_with_hold(session, NULL);
}

/*
 * Block future checkpoint scheduling without waiting for an already running
 * CKPT/DBWR task.  This is used by the DSS_LOST exit path: the task that is
 * already inside DSS may be uninterruptible, so joining it is unsafe.
 */
void ckpt_block_new_tasks(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    cm_spin_lock(&ogx->disable_lock, NULL);
    ogx->disable_cnt++;
    ogx->ckpt_enabled = OG_FALSE;
    cm_spin_unlock(&ogx->disable_lock);
}

void ckpt_enable(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    cm_spin_lock(&ogx->disable_lock, NULL);
    if (ogx->disable_cnt > 0) {
        ogx->disable_cnt--;
    }
    if (ogx->disable_cnt == 0) {
        ogx->ckpt_enabled = OG_TRUE;
    }
    cm_spin_unlock(&ogx->disable_lock);
}

void ckpt_release_hold(knl_session_t *session, bool32 *held)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    cm_spin_lock(&ogx->disable_lock, NULL);
    if (*held) {
        *held = OG_FALSE;
        knl_panic(ogx->disable_cnt > 0);
        if (--ogx->disable_cnt == 0) {
            ogx->ckpt_enabled = OG_TRUE;
        }
    }
    cm_spin_unlock(&ogx->disable_lock);
}

void ckpt_disable_update_point(knl_session_t *session)
{
    ckpt_disable(session);
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    cm_spin_lock(&ogx->disable_lock, NULL);
    ogx->disable_update_point_cnt++;
    ogx->ckpt_enable_update_point = OG_FALSE;
    cm_spin_unlock(&ogx->disable_lock);
    ckpt_enable(session);
}

void ckpt_enable_update_point(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    cm_spin_lock(&ogx->disable_lock, NULL);
    if (ogx->disable_update_point_cnt > 0)
    {
        ogx->disable_update_point_cnt--;
    }
    bool32 resume = !ogx->ckpt_enable_update_point && ogx->disable_update_point_cnt == 0;
    if (ogx->disable_update_point_cnt == 0)
    {
        ogx->ckpt_enable_update_point = OG_TRUE;
    }
    cm_spin_unlock(&ogx->disable_lock);
    if (resume && ckpt_uses_per_source_rcy(session)) {
        ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
    }
}

/*
 * disable ckpt and remove page of df to be removed from ckpt queue
 */
void ckpt_remove_df_page(knl_session_t *session, datafile_t *df, bool32 need_disable)
{
    knl_instance_t *kernel = session->kernel;
    ckpt_context_t *ogx = &kernel->ckpt_ctx;
    uint32 pop_count = 0;

    if (need_disable) {
        ckpt_disable(session);
    }

    /* remove page from queue base on file id */
    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    buf_ctrl_t *curr = ogx->queue.first;
    buf_ctrl_t *last = ogx->queue.last;
    cm_spin_unlock(&ogx->queue.lock);

    buf_ctrl_t *next = NULL;
    while (ogx->queue.count != 0 && curr != NULL && curr != last->ckpt_next) {
        next = curr->ckpt_next;
        if (curr->page_id.file == df->ctrl->id) {
            ckpt_pop_page(session, ogx, curr);
            curr->is_dirty = 0;
            curr->is_remote_dirty = 0;
            curr->is_edp = 0;
            curr->edp_map = 0;
            buf_expire_page(session, curr->page_id);
            pop_count++;
        }
        curr = next;
    }

    if (need_disable) {
        ckpt_enable(session);
    }

    OG_LOG_RUN_INF("[CKPT] remove df page, count=%u, df=%s.", pop_count, df->ctrl->name);
}

static status_t ckpt_clean_try_latch_group(knl_session_t *session, buf_ctrl_t *ctrl, buf_ctrl_t **ctrl_group)
{
    page_id_t page_id;
    uint32 i;
    uint32 j;
    buf_ctrl_t *cur_ctrl = NULL;

    page_id = page_first_group_id(session, ctrl->page_id);

    for (i = 0; i < PAGE_GROUP_COUNT; i++, page_id.page++) {
        cur_ctrl = buf_find_by_pageid(session, page_id);
        knl_panic(cur_ctrl != NULL);
        if (!ckpt_try_latch_ctrl(session, cur_ctrl)) {
            for (j = 0; j < i; j++) {
                buf_unlatch(session, ctrl_group[j], OG_FALSE);
            }
            return OG_ERROR;
        }
        ctrl_group[i] = cur_ctrl;
    }

    return OG_SUCCESS;
}

static status_t ckpt_clean_prepare_compress(knl_session_t *session, ckpt_context_t *ogx, buf_ctrl_t *head)
{
    buf_ctrl_t *ctrl_group[PAGE_GROUP_COUNT];
    ckpt_group_t *group = &ogx->group[ogx->wid];
    int32 i;
    int32 j;
    group->has_compressed = OG_TRUE;

    if (group->count + PAGE_GROUP_COUNT > OG_CKPT_GROUP_SIZE(session)) {
        return OG_SUCCESS; // continue the next
    }

    if (ckpt_clean_try_latch_group(session, head, ctrl_group) != OG_SUCCESS) {
        return OG_SUCCESS; // continue the next
    }

    if (session->kernel->attr.enable_gbp) {
        for (i = 0; i < PAGE_GROUP_COUNT; i++) {
            if (ctrl_group[i]->shmem_page_meta != NULL) {
                for (j = 0; j < PAGE_GROUP_COUNT; j++) {
                    buf_unlatch(session, ctrl_group[j], OG_FALSE);
                }
                return OG_SUCCESS;
            }
        }
        /* All meta NULL: still enforce DRC buf_res->lsn before baseline compress flush (§6). */
        for (i = 0; i < PAGE_GROUP_COUNT; i++) {
            if (ckpt_gbp_enforce_drc_barrier(session, ogx, ctrl_group[i], OG_FALSE) !=
                CKPT_GBP_PREPARE_FLUSHABLE) {
                for (j = 0; j < PAGE_GROUP_COUNT; j++) {
                    buf_unlatch(session, ctrl_group[j], OG_FALSE);
                }
                return OG_SUCCESS;
            }
        }
    }

    knl_panic(!head->is_marked);
    knl_panic(head->in_ckpt);

    /* Copy all the compression group pages to ckpt group.
     * If a page is dirty (in ckpt queue), we will pop it and update its flags.
     */
    for (i = 0; i < PAGE_GROUP_COUNT; i++) {
        knl_panic_log(IS_SAME_PAGID(ctrl_group[i]->page_id, AS_PAGID(ctrl_group[i]->page->id)),
            "ctrl_group[%d]'s page_id and page's id are not same, panic info: page_id %u-%u type %u, page id %u-%u "
            "type %u", i, ctrl_group[i]->page_id.file, ctrl_group[i]->page_id.page, ctrl_group[i]->page->type,
            AS_PAGID(ctrl_group[i]->page->id).file, AS_PAGID(ctrl_group[i]->page->id).page, ctrl_group[i]->page->type);

        errno_t ret = memcpy_sp(group->buf + DEFAULT_PAGE_SIZE(session) * group->count,
            DEFAULT_PAGE_SIZE(session), ctrl_group[i]->page, DEFAULT_PAGE_SIZE(session));
        knl_securec_check(ret);

        if (ctrl_group[i]->is_dirty) {
            knl_panic(ctrl_group[i]->in_ckpt);
            ckpt_pop_page(session, ogx, ctrl_group[i]);
            if (group->consistent_lfn < ctrl_group[i]->lastest_lfn) {
                group->consistent_lfn = ctrl_group[i]->lastest_lfn;
            }
            ctrl_group[i]->is_marked = 1;
            CM_MFENCE;
            ctrl_group[i]->is_dirty = 0;
        }

        buf_unlatch(session, ctrl_group[i], OG_FALSE);

        group->items[group->count].ctrl = ctrl_group[i];
        group->items[group->count].buf_id = group->count;
        group->items[group->count].need_punch = OG_FALSE;

        if (session->kernel->attr.enable_gbp) {
            ckpt_init_sort_item(&group->items[group->count], ctrl_group[i], group->count, OG_FALSE,
                OG_FALSE, 0, 0, 0);
        }

        if (ckpt_encrypt(session, ogx, group) != OG_SUCCESS) {
            for (j = i + 1; j < PAGE_GROUP_COUNT; j++) {
                buf_unlatch(session, ctrl_group[j], OG_FALSE);
            }
            return OG_ERROR;
        }
        if (ckpt_checksum(session, ogx, group) != OG_SUCCESS) {
            for (j = i + 1; j < PAGE_GROUP_COUNT; j++) {
                buf_unlatch(session, ctrl_group[j], OG_FALSE);
            }
            return OG_ERROR;
        }

        group->count++;
    }

    return OG_SUCCESS;
}

static status_t ckpt_clean_prepare_normal(knl_session_t *session, ckpt_context_t *ogx, buf_ctrl_t *shift)
{
    ckpt_gbp_prepare_result_t gbp_result = CKPT_GBP_PREPARE_FLUSHABLE;
    uint64 gbp_ckpt_lsn = 0;
    uint64 gbp_claimed_state = 0;
    uint64 gbp_old_state = 0;
    bool32 need_remote_clean = OG_FALSE;

    if (!ckpt_try_latch_ctrl(session, shift)) {
        return OG_SUCCESS; // continue the next
    }

    ckpt_group_t *group = &ogx->group[ogx->wid];
    if (DB_IS_CLUSTER(session)) {
        if (shift->is_edp) {
            OG_LOG_DEBUG_INF("[CKPT]checkpoint find edp [%u-%u], count(%d)", shift->page_id.file, shift->page_id.page,
                             ogx->edp_group.count);
            knl_panic(DCS_BUF_CTRL_NOT_OWNER(session, shift));
            buf_unlatch(session, shift, OG_FALSE);
            if (dtc_add_to_edp_group(session, &ogx->edp_group, OG_CKPT_GROUP_SIZE(session), shift->page_id,
                                     shift->page->lsn)) {
                shift->ckpt_enque_time = KNL_NOW(session);
            }
            return OG_SUCCESS;
        }

        if (shift->in_ckpt == OG_FALSE) {
            buf_unlatch(session, shift, OG_FALSE);
            return OG_SUCCESS;
        }

        if (ckpt_need_check_owner(session, shift)) {
            knl_panic(DCS_BUF_CTRL_IS_OWNER(session, shift));
        } else if (!DCS_BUF_CTRL_IS_OWNER(session, shift)) {
            OG_LOG_DEBUG_INF("[DTC-GBP-CKPT][%u-%u]: clean flush gbp page without drc owner, lock_mode(%u),"
                "page_lsn(%llu)", shift->page_id.file, shift->page_id.page, (uint32)shift->lock_mode,
                (uint64)shift->page->lsn);
        }
        if (session->kernel->attr.enable_gbp) {
            need_remote_clean = shift->is_remote_dirty;
            if (need_remote_clean && ogx->remote_edp_clean_group.count >= OG_CKPT_GROUP_SIZE(session)) {
                buf_unlatch(session, shift, OG_FALSE);
                return OG_SUCCESS;
            }
        } else if (shift->is_remote_dirty && !dtc_add_to_edp_group(session, &ogx->remote_edp_clean_group,
            OG_CKPT_GROUP_SIZE(session), shift->page_id, shift->page->lsn)) {
            buf_unlatch(session, shift, OG_FALSE);
            return OG_SUCCESS;
        }
    }

    knl_panic(!shift->is_marked);
    knl_panic(shift->in_ckpt);

    knl_panic_log(IS_SAME_PAGID(shift->page_id, AS_PAGID(shift->page->id)),
        "shift's page_id and shift page's id are not same, panic info: page_id %u-%u type %u, "
        "page id %u-%u type %u", shift->page_id.file, shift->page_id.page,
        shift->page->type, AS_PAGID(shift->page->id).file,
        AS_PAGID(shift->page->id).page, shift->page->type);

    if (session->kernel->attr.enable_gbp) {
        knl_begin_session_wait(session, CKPT_GBP_PREPARE_FLUSH, OG_TRUE);
        gbp_result = ckpt_gbp_prepare_flush(session, ogx, shift, &gbp_ckpt_lsn, &gbp_claimed_state, &gbp_old_state);
        knl_end_session_wait(session, CKPT_GBP_PREPARE_FLUSH);
        if (gbp_result == CKPT_GBP_PREPARE_RETRY || gbp_result == CKPT_GBP_PREPARE_SKIP) {
            bool32 stale_eagain = (gbp_result == CKPT_GBP_PREPARE_RETRY &&
                cm_get_error_code() == ERR_GBP_MSG_EAGAIN);
            page_id_t stale_pid = shift->page_id;
            buf_unlatch(session, shift, OG_FALSE);
            if (stale_eagain) {
                (void)dtc_buf_retire_stale_gbp_mapping_exclusive(session, stale_pid);
            }
            return OG_SUCCESS;
        }
        if (gbp_result == CKPT_GBP_PREPARE_ERROR) {
            buf_unlatch(session, shift, OG_FALSE);
            return OG_ERROR;
        }
    }

    /* copy page from buffer to ckpt group */
    ckpt_src_pre_t src_pre;
    bool32 rc_enabled = dtc_gbp_rc_enabled();
    if (SECUREC_UNLIKELY(rc_enabled)) {
        ckpt_take_src_pre(session, shift, &src_pre);
    }
    errno_t ret = memcpy_sp(group->buf + DEFAULT_PAGE_SIZE(session) * group->count,
        DEFAULT_PAGE_SIZE(session), shift->page, DEFAULT_PAGE_SIZE(session));
    knl_securec_check(ret);
    int32 gbp_seq_after = SECUREC_UNLIKELY(rc_enabled) ? cm_atomic32_get(&shift->gbp_version_seq) : 0;

    if (SECUREC_UNLIKELY(rc_enabled) && !ckpt_group_page_ok(session, ogx, group, group->count, shift, &src_pre,
        gbp_seq_after, "clean_normal")) {
        if (gbp_result == CKPT_GBP_PREPARE_CLAIMED && shift->shmem_page_meta != NULL) {
            ckpt_gbp_rollback_claim(shift->shmem_page_meta, gbp_claimed_state, gbp_old_state);
            dtc_gbp_ckpt_end(shift->shmem_page_meta);
        }
        buf_unlatch(session, shift, OG_FALSE);
        return OG_SUCCESS;
    }

    ckpt_pop_page(session, ogx, shift);

    if (group->consistent_lfn < shift->lastest_lfn) {
        group->consistent_lfn = shift->lastest_lfn;
    }

    shift->is_marked = 1;
    CM_MFENCE;
    shift->is_dirty = 0;
    shift->is_remote_dirty = 0;
    buf_unlatch(session, shift, OG_FALSE);

    group->items[group->count].ctrl = shift;
    group->items[group->count].buf_id = group->count;
    group->items[group->count].need_punch = OG_FALSE;

    if (session->kernel->attr.enable_gbp) {
        ckpt_init_sort_item(&group->items[group->count], shift, group->count, OG_FALSE,
            (bool8)(gbp_result == CKPT_GBP_PREPARE_CLAIMED), gbp_ckpt_lsn, gbp_claimed_state, gbp_old_state);
    }

    if (session->kernel->attr.enable_gbp && need_remote_clean) {
        (void)dtc_add_to_edp_group(session, &ogx->remote_edp_clean_group, OG_CKPT_GROUP_SIZE(session),
            shift->page_id, shift->page->lsn);
    }

    if (ckpt_encrypt(session, ogx, group) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (ckpt_checksum(session, ogx, group) != OG_SUCCESS) {
        return OG_ERROR;
    }
    ckpt_put_to_part_group(session, ogx, shift);
    group->count++;
    return OG_SUCCESS;
}

/*
 * prepare pages to be cleaned
 * 1.search dirty page from write list of buffer set and copy to ckpt group
 * 2.stash dirty pages for releasing after flushing.
 */
static status_t ckpt_clean_prepare_pages(knl_session_t *session, ckpt_context_t *ogx, buf_set_t *set,
    buf_lru_list_t *page_list, ckpt_stat_items_t *stat)
{
    buf_ctrl_t *ctrl = NULL;
    buf_ctrl_t *shift = NULL;
    ckpt_group_t *group = &ogx->group[ogx->wid];
    ckpt_reset_group(session, group);
    ckpt_set_group_trunc_point(session);
    if (ogx->clean_end != NULL) {
        ctrl = ogx->clean_end;
    } else {
        cm_spin_lock(&set->write_list.lock, NULL);
        ctrl = set->write_list.lru_last;
        cm_spin_unlock(&set->write_list.lock);
    }
    init_ckpt_part_group(session);
    group->count = 0;
    ogx->edp_group.count = 0;
    if (DB_IS_CLUSTER(session)) {
        dcs_ckpt_remote_edp_prepare(session, ogx);
        dcs_ckpt_clean_local_edp(session, ogx, stat);
    }

    if (group->count >= OG_CKPT_GROUP_SIZE(session)) {
        return OG_SUCCESS;
    }

    while (ctrl != NULL) {
        shift = ctrl;
        ctrl = ctrl->prev;

        /* page has been expired */
        if (shift->bucket_id == OG_INVALID_ID32) {
            buf_stash_marked_page(set, page_list, shift);
            continue;
        }
        /* page has alreay add to group by dcs_ckpt_remote_edp_prepare */
        if (DB_IS_CLUSTER(session) && shift->is_marked) {
            continue;
        }

        /* page has already been flushed by checkpoint.
         * We need not hold lock to the ctrl when tesing dirty, since there is no harm
         * if it is set to dirty by others again after we get a not-dirty result.
         */
        if (!shift->is_dirty) {
            buf_stash_marked_page(set, page_list, shift);
            continue;
        }

        /* because page clean doesn't modify batch_end, therefore we skip ctrl which equals batch_end,
         * otherwise checkpoint full will not end */
        if (shift == ogx->batch_end) {
            buf_stash_marked_page(set, page_list, shift);
            continue;
        }

        status_t status;
        if (page_compress(session, shift->page_id)) {
            status = ckpt_clean_prepare_compress(session, ogx, shift);
        } else {
            status = ckpt_clean_prepare_normal(session, ogx, shift);
        }
        if (status != OG_SUCCESS) {
            return OG_ERROR;
        }

        buf_stash_marked_page(set, page_list, shift);

        if (group->count >= OG_CKPT_GROUP_SIZE(session) || ogx->edp_group.count >= OG_CKPT_GROUP_SIZE(session) ||
            ogx->remote_edp_clean_group.count >= OG_CKPT_GROUP_SIZE(session)) {
            ogx->clean_end = ctrl;
            return OG_SUCCESS;
        }
    }

    ogx->clean_end = NULL;
    return OG_SUCCESS;
}

/*
 * clean dirty page on write list of given buffer set.
 * 1.only flush a part of dirty page to release clean page of other buffer set.
 * 2.need to flush one more time because of ckpt group size limitation.
 */
static status_t ckpt_clean_single_set(knl_session_t *session, ckpt_context_t *ckpt_ctx,
                                      buf_set_t *set, ckpt_stat_items_t *stat)
{
    buf_lru_list_t page_list;
    int64 clean_cnt = (int64)(set->write_list.count * CKPT_PAGE_CLEAN_RATIO(session));
    ckpt_ctx->clean_end = NULL;

    for (;;) {
        page_list = g_init_list_t;
        page_list.type = LRU_LIST_TEMP;
        if (ckpt_clean_prepare_pages(session, ckpt_ctx, set, &page_list, stat) != OG_SUCCESS) {
            return OG_ERROR;
        }

        ckpt_group_t *w_group = &ckpt_ctx->group[ckpt_ctx->wid];
        dcs_notify_owner_for_ckpt(session, ckpt_ctx);
        stat->flush_pages += w_group->count;

        if (w_group->count == 0) {
            dcs_clean_edp(session, ckpt_ctx);
            ckpt_move_cleaned_pages(session, set, &page_list);
            return OG_SUCCESS;
        }

        ckpt_group_t *flushed_group = w_group;
        if (session->kernel->attr.enable_quick_ckpt) {
            w_group->is_page_clean = OG_TRUE;
            ckpt_switch_group(session, ckpt_ctx);
            ckpt_wait_flush_group(w_group);
            w_group->is_page_clean = OG_FALSE;
        } else {
            if (ckpt_flush_prepare(session, ckpt_ctx) != OG_SUCCESS) {
                return OG_ERROR;
            }

            if (ckpt_flush_pages(session) != OG_SUCCESS) {
                CM_ABORT(0, "[CKPT] ABORT INFO: flush page failed when clean page.");
            }
            flushed_group = &ckpt_ctx->group[ckpt_ctx->fid];
        }

        dcs_clean_edp(session, ckpt_ctx);
        ckpt_move_cleaned_pages(session, set, &page_list);

        clean_cnt -= flushed_group->count;
        flushed_group->count = 0;
        ckpt_ctx->dw_ckpt_start = ckpt_ctx->dw_ckpt_end;
        dtc_my_ctrl(session)->dw_start = ckpt_ctx->dw_ckpt_end;

        if (dtc_save_ctrl(session, session->kernel->id) != OG_SUCCESS) {
            KNL_SESSION_CLEAR_THREADID(session);
            CM_ABORT(0, "[CKPT] ABORT INFO: save core control file failed when perform checkpoint");
        }

        /* only clean a part of pages when generate by trigger */
        if (clean_cnt <= 0 || ckpt_ctx->clean_end == NULL) {
            return OG_SUCCESS;
        }
    }
    return OG_SUCCESS;
}

static inline void ckpt_bitmap_set(uint8 *bitmap, uint8 num)
{
    uint8 position;
    position = (uint8)1 << (num % CKPT_BITS_PER_BYTE);

    bitmap[num / CKPT_BITS_PER_BYTE] |= position;
}

static inline void ckpt_bitmap_clear(uint8 *bitmap, uint8 num)
{
    uint8 position;
    position = ~((uint8)1 << (num % CKPT_BITS_PER_BYTE));

    bitmap[num / CKPT_BITS_PER_BYTE] &= position;
}

static inline bool32 ckpt_bitmap_exist(uint8 *bitmap, uint8 num)
{
    uint8 position;
    position = (uint8)1 << (num % CKPT_BITS_PER_BYTE);
    position = bitmap[num / CKPT_BITS_PER_BYTE] & position;

    return 0 != position;
}

static status_t ckpt_clean_prepare_pages_all_set(knl_session_t *session, ckpt_context_t *ogx, buf_lru_list_t *page_list,
    ckpt_clean_ctx_t *page_clean_ctx, ckpt_stat_items_t *stat)
{
    buf_context_t *buf_ctx = &session->kernel->buf_ctx;
    buf_ctrl_t *shift = NULL;
    ckpt_group_t *group = &ogx->group[ogx->wid];
    ckpt_reset_group(session, group);
    ckpt_set_group_trunc_point(session);
    group->count = 0;
    ogx->edp_group.count = 0;
    init_ckpt_part_group(session);
    if (DB_IS_CLUSTER(session)) {
        dcs_ckpt_remote_edp_prepare(session, ogx);
        dcs_ckpt_clean_local_edp(session, ogx, stat);
    }

    if (group->count >= OG_CKPT_GROUP_SIZE(session)) {
        return OG_SUCCESS;
    }

    uint32 index = page_clean_ctx->next_index;
    while (memcmp(page_clean_ctx->bitmap, g_page_clean_finish_flag, PAGE_CLEAN_MAX_BYTES) != 0) {
        index = page_clean_ctx->next_index;
        page_clean_ctx->next_index = (index + 1) % buf_ctx->buf_set_count;
        if (!ckpt_bitmap_exist(page_clean_ctx->bitmap, index)) {
            continue;
        }
        shift = page_clean_ctx->ctrl[index];
        if (shift == NULL) {
            ckpt_bitmap_clear(page_clean_ctx->bitmap, index);
            continue;
        }
        page_clean_ctx->ctrl[index] = shift->prev;
        page_clean_ctx->clean_count[index] -= 1;
        if (page_clean_ctx->clean_count[index] == 0) {
            ckpt_bitmap_clear(page_clean_ctx->bitmap, index);
        }
        /* page has been expired */
        if (shift->bucket_id == OG_INVALID_ID32) {
            buf_stash_marked_page(&buf_ctx->buf_set[index], page_list, shift);
            continue;
        }

        /* page has alreay add to group by dcs_ckpt_remote_edp_prepare */
        if (DB_IS_CLUSTER(session) && shift->is_marked) {
            continue;
        }
        /* page has already been flushed by checkpoint.
         * We need not hold lock to the ctrl when tesing dirty, since there is no harm
         * if it is set to dirty by others again after we get a not-dirty result.
         */
        if (!shift->is_dirty) {
            buf_stash_marked_page(&buf_ctx->buf_set[index], page_list, shift);
            continue;
        }

        /* because page clean doesn't modify batch_end, therefore we skip ctrl which equals batch_end,
         * otherwise checkpoint full will not end */
        if (shift == ogx->batch_end) {
            buf_stash_marked_page(&buf_ctx->buf_set[index], page_list, shift);
            continue;
        }

        status_t status;
        if (page_compress(session, shift->page_id)) {
            status = ckpt_clean_prepare_compress(session, ogx, shift);
        } else {
            status = ckpt_clean_prepare_normal(session, ogx, shift);
        }
        if (status != OG_SUCCESS) {
            return OG_ERROR;
        }

        buf_stash_marked_page(&buf_ctx->buf_set[index], page_list, shift);
        if (group->count >= OG_CKPT_GROUP_SIZE(session) || ogx->edp_group.count >= OG_CKPT_GROUP_SIZE(session) ||
            ogx->remote_edp_clean_group.count >= OG_CKPT_GROUP_SIZE(session)) {
            return OG_SUCCESS;
        }
    }
    return OG_SUCCESS;
}

static void ckpt_clean_prepare_buf_list(buf_context_t *buf_ctx, ckpt_clean_ctx_t *page_clean_ctx, double clean_ratio)
{
    for (uint32 i = 0; i < buf_ctx->buf_set_count; i++) {
        page_clean_ctx->clean_count[i] = buf_ctx->buf_set[i].write_list.count * clean_ratio;
        cm_spin_lock(&buf_ctx->buf_set[i].write_list.lock, NULL);
        page_clean_ctx->ctrl[i] = buf_ctx->buf_set[i].write_list.lru_last;
        cm_spin_unlock(&buf_ctx->buf_set[i].write_list.lock);
        ckpt_bitmap_set(page_clean_ctx->bitmap, i);
    }
}

/*
 * clean dirty page on write list of all buffer set.
 * 1.only flush a part of dirty page to release clean page of buffer set.
 * 2.need to flush one more time because of ckpt group size limitation.
 * 3.when flush once will get page from all off the buffer set
 */
static status_t ckpt_clean_all_set(knl_session_t *session, ckpt_stat_items_t *stat)
{
    buf_context_t *buf_ctx = &session->kernel->buf_ctx;
    ckpt_context_t *ckpt_ctx = &session->kernel->ckpt_ctx;
    ckpt_clean_ctx_t page_clean_ctx = {0};
    ckpt_clean_prepare_buf_list(buf_ctx, &page_clean_ctx, CKPT_PAGE_CLEAN_RATIO(session));
    buf_lru_list_t page_list;
    for (;;) {
        page_list = g_init_list_t;
        page_list.type = LRU_LIST_TEMP;
        if (ckpt_clean_prepare_pages_all_set(session, ckpt_ctx, &page_list, &page_clean_ctx, stat) != OG_SUCCESS) {
            return OG_ERROR;
        }

        ckpt_group_t *w_group = &ckpt_ctx->group[ckpt_ctx->wid];
        dcs_notify_owner_for_ckpt(session, ckpt_ctx);
        stat->flush_pages += w_group->count;
        if (w_group->count == 0) {
            dcs_clean_edp(session, ckpt_ctx);
            ckpt_move_cleaned_pages_all_bufset(session, &page_list);
            return OG_SUCCESS;
        }

        ckpt_group_t *flushed_group = w_group;
        if (session->kernel->attr.enable_quick_ckpt) {
            w_group->is_page_clean = OG_TRUE;
            ckpt_switch_group(session, ckpt_ctx);
            ckpt_wait_flush_group(w_group);
            w_group->is_page_clean = OG_FALSE;
        } else {
            if (ckpt_flush_prepare(session, ckpt_ctx) != OG_SUCCESS) {
                return OG_ERROR;
            }

            if (ckpt_flush_pages(session) != OG_SUCCESS) {
                CM_ABORT(0, "[CKPT] ABORT INFO: flush page failed when clean page.");
            }
            flushed_group = &ckpt_ctx->group[ckpt_ctx->fid];
        }

        dcs_clean_edp(session, ckpt_ctx);
        ckpt_move_cleaned_pages_all_bufset(session, &page_list);

        flushed_group->count = 0;
        ckpt_ctx->dw_ckpt_start = ckpt_ctx->dw_ckpt_end;
        dtc_my_ctrl(session)->dw_start = ckpt_ctx->dw_ckpt_end;

        if (dtc_save_ctrl(session, session->kernel->id) != OG_SUCCESS) {
            KNL_SESSION_CLEAR_THREADID(session);
            CM_ABORT(0, "[CKPT] ABORT INFO: save core control file failed when perform checkpoint");
        }

        /* only clean a part of pages when generate by trigger */
        if (memcmp(page_clean_ctx.bitmap, g_page_clean_finish_flag, PAGE_CLEAN_MAX_BYTES) == 0) {
            return OG_SUCCESS;
        }
    }
    return OG_SUCCESS;
}

/*
 * clean dirty page on buffer write list of each buffer set
 */
static void ckpt_page_clean(knl_session_t *session, ckpt_stat_items_t *stat)
{
    buf_context_t *buf_ctx = &session->kernel->buf_ctx;
    ckpt_context_t *ckpt_ctx = &session->kernel->ckpt_ctx;
    page_clean_t clean_mode = session->kernel->attr.page_clean_mode;
    if (!DB_IS_PRIMARY(&session->kernel->db) && !dtc_lrpl_can_recover(session)) {
        return;
    }
    uint64 task_begin = KNL_NOW(session);
    ckpt_ctx->page_cleanning = OG_TRUE;
    stat->ckpt_begin_time = (date_t)task_begin;
    if (clean_mode == PAGE_CLEAN_MODE_ALLSET) {
        ckpt_block_and_wait_enable(&session->kernel->ckpt_ctx);
        uint64 task_wait = KNL_NOW(session);
        stat->wait_us += ckpt_stat_time_diff(task_begin, task_wait);
        if (ckpt_clean_all_set(session, stat) != OG_SUCCESS) {
            KNL_SESSION_CLEAR_THREADID(session);
            CM_ABORT(0, "[CKPT] ABORT INFO: flush page failed when clean dirty page");
        }
        uint64 task_clean = KNL_NOW(session);
        stat->clean_edp_us += ckpt_stat_time_diff(task_wait, task_clean);
    } else if (clean_mode == PAGE_CLEAN_MODE_SINGLESET) {
        for (uint32 i = 0; i < buf_ctx->buf_set_count; i++) {
            uint64 task_buf_set_begin = KNL_NOW(session);
            ckpt_block_and_wait_enable(&session->kernel->ckpt_ctx);
            uint64 task_wait = KNL_NOW(session);
            stat->wait_us += ckpt_stat_time_diff(task_buf_set_begin, task_wait);
            if (ckpt_clean_single_set(session, ckpt_ctx, &buf_ctx->buf_set[i], stat) != OG_SUCCESS) {
                KNL_SESSION_CLEAR_THREADID(session);
                CM_ABORT(0, "[CKPT] ABORT INFO: flush page failed when clean dirty page");
            }
            uint64 task_clean = KNL_NOW(session);
            stat->clean_edp_us += ckpt_stat_time_diff(task_wait, task_clean);
        }
    } else {
        CM_ABORT(0, "[CKPT] ABORT INFO: Not support this mode %d", session->kernel->attr.page_clean_mode);
    }
    uint64 task_end = KNL_NOW(session);
    stat->task_us += ckpt_stat_time_diff(task_begin, task_end);
    ckpt_ctx->page_cleanning = OG_FALSE;
}

void ckpt_put_to_part_group(knl_session_t *session, ckpt_context_t *ogx, buf_ctrl_t *to_flush_ctrl)
{
    if (cm_dbs_is_enable_dbs() == OG_FALSE || cm_dbs_is_enable_batch_flush() == OG_FALSE) {
        return;
    }
    uint32 part_id = 0;
    (void)cm_cal_partid_by_pageid(to_flush_ctrl->page_id.page, DEFAULT_PAGE_SIZE(session), &part_id);
    uint32 index = ogx->ckpt_part_group[part_id].count;
    ogx->ckpt_part_group[part_id].count++;
    ogx->ckpt_part_group[part_id].item_index[index] = ogx->group[ogx->wid].count;
}

static status_t ckpt_perform_flush_group(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;

    if (ckpt_flush_group(session) != OG_SUCCESS) {
        KNL_SESSION_CLEAR_THREADID(session);
        CM_ABORT(0, "[CKPT] ABORT INFO: redo log task flush redo file failed.");
    }

    ckpt_block_and_wait_enable(ogx);
    ckpt_wait_enable_update_point(ogx);

    if (!DB_IS_PRIMARY(&session->kernel->db)) {
        ckpt_update_log_point_slave_role(session);
    } else {
        ckpt_update_log_point(session);
        // Save log point
        if (ckpt_save_ctrl(session) != OG_SUCCESS) {
            KNL_SESSION_CLEAR_THREADID(session);
            CM_ABORT(0, "[CKPT] ABORT INFO: save core control file failed when perform checkpoint");
        }
        para_log_ckpt_flush_rcy_off(session);
    }

    log_recycle_file(session, &dtc_my_ctrl(session)->rcy_point);
    rbp_queue_notify_ckpt_point(session, &dtc_my_ctrl(session)->rcy_point);
    OG_LOG_DEBUG_INF("[CKPT] Set rcy point to [%u-%u/%u/%llu] in ctrl for instance %u",
                    dtc_my_ctrl(session)->rcy_point.rst_id, dtc_my_ctrl(session)->rcy_point.asn,
                    dtc_my_ctrl(session)->rcy_point.block_id, (uint64)dtc_my_ctrl(session)->rcy_point.lfn,
                    session->kernel->id);

    /* backup some core ctrl info on datafile head */
    if (ctrl_backup_core_log_info(session) != OG_SUCCESS) {
        KNL_SESSION_CLEAR_THREADID(session);
        CM_ABORT(0, "[CKPT] ABORT INFO: backup core control info failed when perform checkpoint");
    }

    if (ckpt_save_ctrl(session) != OG_SUCCESS) {
        KNL_SESSION_CLEAR_THREADID(session);
        CM_ABORT(0, "[CKPT] ABORT INFO: save core control file failed when perform checkpoint");
    }

    return OG_SUCCESS;
}

static status_t ckpt_perform_clean_page(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    if (ckpt_flush_prepare(session, ogx) != OG_SUCCESS) {
        return OG_ERROR;
    }

    status_t status = ckpt_flush_pages(session);
    return ogx->per_source_rcy_enabled ? status : OG_SUCCESS;
}

void ckpt_prepare_proc(thread_t *thread)
{
    knl_session_t *session = (knl_session_t *)thread->argument;
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    ckpt_group_t *group = NULL;
    status_t ret;

    cm_set_thread_name("ckpt_prepare_proc");
    OG_LOG_RUN_INF("ckpt prepare thread started");
    KNL_SESSION_SET_CURR_THREADID(session, cm_get_current_thread_id());
    while (!thread->closed) {
        /* If the database has come to recovery stage, we will break and go to normal schedul once
         * a trigger task is received.
         */
        if (DB_TO_RECOVERY(session) && ogx->trigger_task != CKPT_MODE_IDLE) {
            break;
        }
        cm_sleep(CKPT_WAIT_MS);
    }

    while (!thread->closed) {
        struct timespec wait_time;
        long nsecs;
        (void)clock_gettime(CLOCK_REALTIME, &wait_time);
        nsecs = wait_time.tv_nsec + 500 * NANOSECS_PER_MILLISEC; // 500ms
        wait_time.tv_sec += nsecs / (int32)NANOSECS_PER_SECOND;
        wait_time.tv_nsec = nsecs % (int32)NANOSECS_PER_SECOND;

        if (sem_timedwait(&ogx->flush_sem, &wait_time) == -1) {
            continue;
        }

        group = &ogx->group[ogx->fid];
        if (thread->closed) {
            OG_LOG_RUN_INF("ckpt prepare thread closed!");
            KNL_SESSION_CLEAR_THREADID(session);
            return;
        }

        if (group->is_page_clean) {
            ret = ckpt_perform_clean_page(session);
        } else {
            ret = ckpt_perform_flush_group(session);
        }

        if (ret != OG_SUCCESS) {
            CM_ABORT(0, "[CKPT] ABORT INFO: ckpt flush perform failde!");
        }

        group->trunc_point_valid = OG_FALSE;
        group->trigger_task = CKPT_MODE_IDLE;
        group->timed_task = CKPT_MODE_IDLE;
        CM_MFENCE;
        group->status = CKPT_STATUS_IDLE;
    }

    OG_LOG_RUN_INF("ckpt prepare thread closed");
    KNL_SESSION_CLEAR_THREADID(session);
}

void ckpt_wait_group_fid_idle(knl_session_t *session, ckpt_context_t *ogx)
{
    if (session->kernel->attr.enable_quick_ckpt && DB_IS_PRIMARY(&session->kernel->db) && RC_REFORM_IN_PROGRESS) {
        uint16 fid = ogx->fid;
        if (fid == ogx->fid && ogx->group[ogx->fid].status != CKPT_STATUS_IDLE) {
            cm_sleep(CKPT_REFORM_WAIT_GROUP_IDLE_MS);
        }
    }
}
