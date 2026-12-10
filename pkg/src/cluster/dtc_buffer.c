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
#include "knl_cluster_module.h"
#include <string.h>
#include <knl_buffer.h>
#include "dtc_buffer.h"
#include "dtc_drc.h"
#include "dtc_dcs.h"
#include "dtc_context.h"
#include "dtc_trace.h"
#include "dtc_database.h"
#include "dtc_remote_buffer.h"
#include "knl_datafile.h"
#include "knl_buflatch.h"
#include "knl_rbp.h"
#include "knl_redo_source.h"
#include "cm_ubs_mem.h"
#include "dtc_remote_lock.h"
#include "knl_ckpt.h"
#include "dtc_gbp_recovery.h"
#include "dtc_gbp_server_fault.h"
#include "cm_ub_fault.h"
#include "ub_pool_lifecycle.h"

/*
 * A GBP page-read error is retryable when it was caused by an in-flight
 * recovery/reform or by the page's log owner leaving the cluster.  In those
 * states the page must be re-fetched through the recovery path; propagating a
 * plain OG_ERROR reaches buf_enter_page() and turns the failure into a
 * process-wide CM_ABORT.  Keep genuinely unrecoverable errors (corruption,
 * checksum failure, exhausted resources) fatal.
 */
static bool32 dtc_buf_gbp_error_is_retryable(knl_session_t *session, uint16 peer, status_t ret)
{
    if (ret == DTC_GBP_RETRY) {
        return OG_TRUE;
    }
    /*
     * _ENABLE_GBP_RC=FALSE keeps the internal retry status and the ordinary
     * reform retry, but disables the recovery-specific classification: an
     * interrupted lock wait or a departed log owner is no longer converted
     * into a recovery retry when the recovery engine is off.
     */
    if (session->kernel->attr.enable_gbp_rc) {
        if (dtc_gbp_recovery_take_interrupted()) {
            return OG_TRUE;
        }
        if (dtc_gbp_recovery_active()) {
            return OG_TRUE;
        }
        if (peer < OG_MAX_INSTANCES && peer != DCS_SELF_INSTID(session)) {
            cluster_view_t view;
            rc_get_cluster_view(&view, OG_FALSE);
            if (!rc_bitmap64_exist(&view.bitmap, peer)) {
                return OG_TRUE;
            }
        }
    }
    if (RC_REFORM_IN_PROGRESS) {
        return OG_TRUE;
    }
    return OG_FALSE;
}

static inline uint16 dtc_buf_gbp_error_peer(buf_ctrl_t *ctrl)
{
    remote_page_info_t *meta;
    uint32 home;
    uint16 owner = OG_INVALID_ID16;

    if (ctrl == NULL || ctrl->shmem_page_meta == NULL) {
        return OG_INVALID_ID16;
    }
    meta = ctrl->shmem_page_meta;
    if (SECUREC_LIKELY(g_instance == NULL || !g_instance->kernel.attr.enable_gbp_rc)) {
        return meta->xlog_owner_node;
    }
    home = dtc_ub_address_node(meta);
    if (home < DTC_UB_POOL_NODES && dtc_ub_pool_is_down(home)) {
        return OG_INVALID_ID16;
    }
    if (!dtc_gbp_sf_enabled() || home >= DTC_UB_POOL_NODES ||
        (g_instance != NULL && home == (uint32)g_instance->kernel.id)) {
        return meta->xlog_owner_node;
    }
    {
        bool32 fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) =
            cm_ub_guard_enter(CM_UB_OBJ_LO(meta), CM_UB_OBJ_HI(meta, sizeof(remote_page_info_t)));
        if (guard == NULL) {
            return OG_INVALID_ID16;
        }
        if (sigsetjmp(guard->jb, 1) != 0) {
            cm_ub_guard_leave();
            guard = NULL;
            fault = OG_TRUE;
        }
        if (fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(home, "GBP error peer SIGBUS");
            return OG_INVALID_ID16;
        }
        owner = meta->xlog_owner_node;
    }
    return owner;
}

/*
 * Every retryable GBP load failure must publish BUF_LOAD_FAILED before the
 * ctrl is unlatched.  Otherwise the next S reader finds NEED_LOAD with no
 * loader and spins forever in buf_latch_ctrl while holding the page latch
 * against recovery's retire pass.  The disk/DCS paths already arbitrate loads
 * through this state; keep the GBP path on the same contract.
 */
static void dtc_buf_publish_load_failed(knl_session_t *session, buf_ctrl_t *ctrl)
{
    buf_bucket_t *bucket = buf_find_bucket(session, ctrl->page_id);

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    if (ctrl->load_status == (uint8)BUF_NEED_LOAD ||
        ctrl->load_status == (uint8)BUF_NEED_LOAD_FROM_GBP) {
        ctrl->load_status = (uint8)BUF_LOAD_FAILED;
    }
    cm_spin_unlock(&bucket->lock);
}

/*
 * Single exit for a failed page installation.  It releases every hold the
 * frame owns (GBP lock reference and buffer latch), publishes the load failure
 * so another reader can take over, and keeps the retryable-error translation
 * in one place.  Callers must not release the same holds themselves.
 */
static status_t dtc_buf_finish_fail(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode,
                                    bool32 gbp_held, status_t status)
{
    uint16 peer = dtc_buf_gbp_error_peer(ctrl);
    status_t unhold_status = OG_SUCCESS;

    if (gbp_held) {
        unhold_status = dtc_buf_gbp_unhold(session, ctrl, mode);
    }
    dtc_buf_publish_load_failed(session, ctrl);
    if (session->curr_page_ctrl == ctrl) {
        session->curr_page = NULL;
        session->curr_page_ctrl = NULL;
    }
    buf_unlatch(session, ctrl, OG_TRUE);

    if (unhold_status != OG_SUCCESS) {
        return unhold_status;
    }
    return dtc_buf_gbp_error_is_retryable(session, peer, status) ? DTC_GBP_RETRY : status;
}

static inline bool32 dtc_buf_prepare_ctrl(knl_session_t *session, buf_read_assist_t *ra, buf_ctrl_t **ctrl)
{
    *ctrl = buf_alloc_ctrl(session, ra->page_id, ra->mode, ra->options, OG_FALSE);
    if (SECUREC_UNLIKELY(*ctrl == NULL)) {
        knl_panic(ra->options & ENTER_PAGE_TRY);
        session->curr_page = NULL;
        session->curr_page_ctrl = NULL;
        return OG_FALSE;
    }
    return OG_TRUE;
}

/*
 * Local GBP leftover flags on a data ctrl (is_in_gbp / is_hot / disk_expect_lsn), typically
 * with shmem_page_meta == NULL. Two distinct origins — both share this gate:
 *
 * 1) Post-migrate / promote leftover (page still hot in GBP):
 *    Owner copy-to-GBP sets ctrl->is_in_gbp without attaching shmem_page_meta, and may keep
 *    local dirty; DRC page_hot_stat.is_in_gbp is already true. Not an eviction remnant.
 *
 * 2) Post-eviction leftover (page already cold):
 *    Mapping cleared / dcs_gbp_apply_evict_flush_lsn; disk_expect_lsn or stale is_in_gbp/is_hot may
 *    remain until the body is proven against the eviction floor (barrier_lsn / reload).
 *
 * Ordinary dirty pages have none of these flags and must not take the DRC barrier path.
 */
static inline bool32 dtc_buf_gbp_leftover(buf_ctrl_t *ctrl)
{
    return (bool32)(ctrl->is_in_gbp || ctrl->is_hot || ctrl->disk_expect_lsn != 0);
}

/* Local body is behind GBP or still hot without a mapping. Caller must reload. */
static inline void dtc_buf_gbp_drop_stale_local(knl_session_t *session, buf_ctrl_t *ctrl)
{
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;

    if (ctrl->in_ckpt && (ctrl->is_dirty || ctrl->is_remote_dirty)) {
        if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc)) {
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[GBP-DROP-STALE-LOCAL][%u-%u] pop dirty local_lsn=%llu in_ckpt=%u dirty=%u rdirty=%u "
                "gbp_mode=%u pending=%u", ctrl->page_id.file, ctrl->page_id.page,
                ctrl->page == NULL ? 0 : (uint64)ctrl->page->lsn, (uint32)ctrl->in_ckpt,
                (uint32)ctrl->is_dirty, (uint32)ctrl->is_remote_dirty, (uint32)ctrl->gbp_lock_mode,
                (uint32)ctrl->gbp_store_pending);
        }
        if (ckpt->batch_end == ctrl) {
            ckpt->batch_end = ctrl->ckpt_prev;
        }
        ckpt_pop_page(session, ckpt, ctrl);
    }
    ctrl->is_dirty = 0;
    ctrl->is_remote_dirty = 0;
    ctrl->lock_mode = DRC_LOCK_NULL;
    ctrl->force_request = 1;
}

/*
 * UB only. Live hot hit (shmem_page_meta != NULL) and ordinary pages return after the latch check.
 * DRC barrier runs only when the mapping is gone and a GBP leftover flag remains.
 */
static inline bool32 dtc_buf_gbp_try_local(knl_session_t *session, buf_read_assist_t *ra, buf_ctrl_t *ctrl)
{
    uint64 barrier_lsn = 0;
    bool32 page_in_gbp = OG_FALSE;

    if (!dcs_local_page_usable(session, ctrl, ra->mode)) {
        return OG_FALSE;
    }
    if (ctrl->page == NULL || ctrl->shmem_page_meta != NULL || !dtc_buf_gbp_leftover(ctrl)) {
        return OG_TRUE;
    }
    if (dcs_gbp_get_page_ckpt_guard(session, ctrl->page_id, &barrier_lsn, &page_in_gbp) != OG_SUCCESS) {
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DCS][%u-%u]: try_local guard query failed, force remote local_lsn(%llu)",
            ctrl->page_id.file, ctrl->page_id.page, (uint64)ctrl->page->lsn);
        ctrl->lock_mode = DRC_LOCK_NULL;
        ctrl->force_request = 1;
        return OG_FALSE;
    }
    /* Cold and not behind the eviction floor: local body is usable. */
    if (!page_in_gbp && (barrier_lsn == 0 || ctrl->page->lsn >= barrier_lsn)) {
        return OG_TRUE;
    }
    if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc)) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[GBP-DROP-STALE-LOCAL][%u-%u] drop page_in_gbp=%u barrier=%llu local_lsn=%llu in_ckpt=%u dirty=%u",
            ctrl->page_id.file, ctrl->page_id.page, (uint32)page_in_gbp, barrier_lsn,
            ctrl->page == NULL ? 0 : (uint64)ctrl->page->lsn, (uint32)ctrl->in_ckpt,
            (uint32)ctrl->is_dirty);
    }
    dtc_buf_gbp_drop_stale_local(session, ctrl);
    return OG_FALSE;
}

static inline bool32 dtc_buf_try_local(knl_session_t *session, buf_read_assist_t *ra, buf_ctrl_t *ctrl)
{
    if (!session->kernel->attr.enable_gbp || !DB_IS_CLUSTER(session)) {
        return dcs_local_page_usable(session, ctrl, ra->mode);
    }
    return dtc_buf_gbp_try_local(session, ra, ctrl);
}

static inline bool32 dtc_buf_try_edp(knl_session_t *session, buf_read_assist_t *ra, buf_ctrl_t *ctrl)
{
    if (ra->try_edp) {
        if (ctrl->is_edp && ra->query_scn <= ctrl->edp_scn) {
            DTC_DCS_DEBUG_INF(
                "dtc_buf_try_edp, [%u-%llu], query_scn:%llu, edp_scn:%llu, load_status:%d, lock_mode:%d, pcn:%u, lsn:%llu",
                (uint32)ctrl->page_id.file, (uint64)ctrl->page_id.page, ra->query_scn, ctrl->edp_scn, ctrl->load_status,
                ctrl->lock_mode, ctrl->page->pcn, ctrl->page->lsn);
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

/*
 * ENTER_PAGE_NO_READ is used by RBP recovery because the response already carries a page body.
 * Preserve a local body only when its identity and page metadata are still valid; is_edp alone is
 * not sufficient because an EDP can be stale, cleaned, or already invalidated.
 */
static inline bool32 dtc_rbp_local_page_valid_for_no_read(knl_session_t *session, buf_read_assist_t *ra,
    buf_ctrl_t *ctrl)
{
    if (!KNL_RECOVERY_WITH_RBP(session->kernel) || !SESSION_IS_RBP_BG(session) ||
        !(ra->options & ENTER_PAGE_NO_READ) || ctrl == NULL || ctrl->page == NULL ||
        !IS_SAME_PAGID(ctrl->page_id, ra->page_id) ||
        !IS_SAME_PAGID(AS_PAGID(ctrl->page->id), ra->page_id) ||
        (ctrl->load_status != (uint8)BUF_IS_LOADED && ctrl->load_status != (uint8)BUF_LOAD_FAILED) ||
        PAGE_GET_LSN(ctrl->page) == OG_INVALID_LSN || !CHECK_PAGE_PCN(ctrl->page)) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

static inline bool32 dtc_buf_give_up_try(knl_session_t *session, buf_read_assist_t *ra, buf_ctrl_t *ctrl)
{
    if ((ra->options & ENTER_PAGE_TRY) && !ctrl->force_request) {
        if (ctrl->load_status == (uint8)BUF_NEED_LOAD) {
            ctrl->load_status = (uint8)BUF_LOAD_FAILED;
        }
        buf_unlatch(session, ctrl, OG_TRUE);
        session->curr_page = NULL;
        session->curr_page_ctrl = NULL;
        return OG_TRUE;
    }
    return OG_FALSE;
}

static inline bool32 dtc_buf_try_remote(knl_session_t *session, buf_read_assist_t *ra, buf_ctrl_t *ctrl)
{
    drc_lock_mode_e req_mode = (ra->mode == LATCH_MODE_S ? DRC_LOCK_SHARE : DRC_LOCK_EXCLUSIVE);
    ctrl->transfer_status = BUF_TRANS_TRY_REMOTE;

    if (dcs_request_page(session, ctrl, ra->page_id, req_mode) == OG_SUCCESS) {
        ctrl->transfer_status = BUF_TRANS_NONE;
        return OG_TRUE;
    }

    ctrl->transfer_status = BUF_TRANS_NONE;
    if (ctrl->load_status != BUF_IS_LOADED) {
        ctrl->load_status = (uint8)BUF_LOAD_FAILED;
    }
    buf_unlatch(session, ctrl, OG_TRUE);
    return OG_FALSE;
}

static status_t dtc_buf_try_prefetch(knl_session_t *session, buf_read_assist_t *ra, buf_ctrl_t *ctrl)
{
    if (DTC_BUF_NO_PREFETCH(ra->read_num)) {
        if (buf_load_page(session, ctrl, ra->page_id) != OG_SUCCESS) {
            ctrl->load_status = (uint8)BUF_LOAD_FAILED;
            buf_unlatch(session, ctrl, OG_TRUE);
            return OG_ERROR;
        }
        ctrl->force_request = 0;
        ctrl->load_status = (uint8)BUF_IS_LOADED;
    } else if (DTC_BUF_PREFETCH_EXTENT(ra->read_num)) {
        if (buf_read_prefetch_normal(session, ctrl, ra->page_id, LATCH_MODE_S, ra->options) != OG_SUCCESS) {
            buf_unlatch(session, ctrl, OG_TRUE);
            return OG_ERROR;
        }
    } else {
        // may be not at extent boundary
        if (buf_read_prefetch_num_normal(session, ctrl, ra->page_id, ra->read_num, LATCH_MODE_S, ra->options) !=
            OG_SUCCESS) {
            buf_unlatch(session, ctrl, OG_TRUE);
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

static inline status_t dcs_copy_page_from_shmem(knl_session_t *session, buf_ctrl_t *ctrl)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    char *page = (char *)ctrl->shmem_page_addr;
    errno_t err = memcpy_s(ctrl->page, DEFAULT_PAGE_SIZE(session), page, DEFAULT_PAGE_SIZE(session));
    knl_securec_check(err);

    return OG_SUCCESS;
}

#define DTC_WAIT_PEER_FLUSH_INTERVAL 1  // unit: ms

status_t dtc_buf_wait_peer_flush_lsn(knl_session_t *session, buf_ctrl_t *ctrl, uint64 page_lsn)
{
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        /* Switch-off body. The switch is resolved inside
         * this function so the interface and its caller stay unchanged. */
        if (ctrl->shmem_page_meta == NULL) {
            return OG_SUCCESS;
        }

        uint16 peer_id = ctrl->shmem_page_meta->xlog_owner_node;
        uint64 base_page_lsn = ctrl->page->lsn;
        remote_sga_t *rsga = &DRC_RES_CTX->remote_sga;

        if (peer_id >= OG_MAX_INSTANCES || peer_id == DCS_SELF_INSTID(session)) {
            return OG_SUCCESS;
        }

        /* peer flush lsn wait is not supported in no-CMS mode */
        if (DB_CLUSTER_NO_CMS) {
            return OG_SUCCESS;
        }

        cluster_view_t view;
        rc_get_cluster_view(&view, OG_FALSE);

        if (!rc_bitmap64_exist(&view.bitmap, peer_id)) {
            OG_LOG_RUN_WAR("[DTC_BUFFER][%u-%u] peer node %u is not alive, wait for reform", ctrl->page_id.file,
                           ctrl->page_id.page, peer_id);
            return OG_ERROR;
        }

        if (rsga->map_success[peer_id] != OG_TRUE) {
            int mmap_ret = dtc_mmap_remote_data_buf(rsga, peer_id);
            if (mmap_ret != UBSM_OK || rsga->map_success[peer_id] != OG_TRUE) {
                OG_LOG_RUN_ERR("[DTC_BUFFER][%u-%u] failed to mmap remote data buf for node %u, ret: %d",
                               ctrl->page_id.file, ctrl->page_id.page, peer_id, mmap_ret);
                return OG_ERROR;
            }
        }

        uint64 page_timeline_id = remote_page_info_get_timeline_id(ctrl->shmem_page_meta);
        uint64 peer_timeline_id = drc_get_node_timeline_id(rsga, peer_id);

        if (peer_timeline_id == 0) {
            OG_LOG_RUN_WAR("[DTC_BUFFER][%u-%u] peer %u timeline id not initialized yet, wait aborted",
                           ctrl->page_id.file, ctrl->page_id.page, peer_id);
            return OG_ERROR;
        }

        if (peer_timeline_id != page_timeline_id) {
            OG_LOG_RUN_WAR("[DTC_BUFFER][%u-%u] peer %u timeline id mismatch "
                           "(peer=%llu, page=%llu), old incarnation detected",
                           ctrl->page_id.file, ctrl->page_id.page, peer_id, peer_timeline_id, page_timeline_id);
            return OG_ERROR;
        }

        knl_begin_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN, OG_TRUE);
        for (uint32 i = 0; i < g_instance->kernel.attr.peer_flush_lsn_timeout_ms; i++) {
            uint64 peer_flush_lsn = drc_get_node_flush_lsn(rsga, peer_id);

            if (peer_flush_lsn >= base_page_lsn) {
                OG_LOG_DEBUG_INF("[DTC_BUFFER][%u-%u] wait peer %u flush lsn success, page_lsn=%llu, cost_ms=%u",
                                 ctrl->page_id.file, ctrl->page_id.page, peer_id, base_page_lsn, i);
                knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
                return OG_SUCCESS;
            }

            if (RC_REFORM_IN_PROGRESS) {
                OG_LOG_RUN_WAR("[DTC_BUFFER][%u-%u] reform in progress while waiting peer %u flush lsn",
                               ctrl->page_id.file, ctrl->page_id.page, peer_id);
                knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
                return OG_ERROR;
            }

            rc_get_cluster_view(&view, OG_FALSE);
            if (!rc_bitmap64_exist(&view.bitmap, peer_id)) {
                OG_LOG_RUN_WAR("[DTC_BUFFER][%u-%u] peer node %u became not alive while waiting", ctrl->page_id.file,
                               ctrl->page_id.page, peer_id);
                knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
                return OG_ERROR;
            }

            cm_sleep(DTC_WAIT_PEER_FLUSH_INTERVAL);
        }

        OG_LOG_RUN_ERR("[DTC_BUFFER][%u-%u] timeout waiting peer %u flush lsn, page_lsn=%llu", ctrl->page_id.file,
                       ctrl->page_id.page, peer_id, base_page_lsn);
        knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
        return OG_ERROR;
    }
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    remote_page_info_t *meta = ctrl->shmem_page_meta;
    uint16 peer_id;
    uint64 page_timeline_id;
    bool32 covered;
    uint32 meta_home;

    if (meta == NULL) {
        return OG_SUCCESS;
    }
    meta_home = dtc_gbp_sf_addr_home(meta);
    if (meta_home < DTC_UB_POOL_NODES && dtc_gbp_sf_is_down(meta_home)) {
        return DTC_GBP_RETRY;
    }
    {
        bool32 guarded = (bool32)(dtc_gbp_sf_enabled() && meta_home < DTC_UB_POOL_NODES &&
            meta_home != (uint32)DCS_SELF_INSTID(session));
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(meta), CM_UB_OBJ_HI(meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                return DTC_GBP_RETRY;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(meta_home, "peer flush wait SIGBUS");
                return DTC_GBP_RETRY;
            }
        }
        peer_id = meta->xlog_owner_node;
        page_timeline_id = remote_page_info_get_timeline_id(meta);
        covered = dtc_gbp_recovery_log_covered(meta, page_lsn);
    }
    if (covered) {
        return OG_SUCCESS;
    }
    if (peer_id == GBP_LOG_OWNER_RECOVERED) {
        /* Crash recovery replaced the failed log owner with a coverage
         * certificate.  Once handoff completed and the retired pool was
         * reclaimed (phase OFF), the handoff checkpoint has flushed every
         * inherited image, so the certificate is durable and the page needs no
         * peer flush.  While recovery is still running, wait for replay or the
         * handoff instead of failing the read: the old OG_ERROR surfaced as
         * "failed to read page" and aborted the session (observed right after
         * the epoch-3 pool reset). */
        if (!dtc_gbp_recovery_active()) {
            return OG_SUCCESS;
        }
        return DTC_GBP_RETRY;
    }
    remote_sga_t *rsga = &DRC_RES_CTX->remote_sga;

    if (peer_id >= OG_MAX_INSTANCES || peer_id == DCS_SELF_INSTID(session)) {
        return OG_SUCCESS;
    }

    /* peer flush lsn wait is not supported in no-CMS mode */
    if (DB_CLUSTER_NO_CMS) {
        return OG_SUCCESS;
    }

    cluster_view_t view;
    rc_get_cluster_view(&view, OG_FALSE);

    if (!rc_bitmap64_exist(&view.bitmap, peer_id)) {
        /* The peer is gone.  Once its recovery is complete the page is already
         * certified by this node; do not wait for a reform that may never come. */
        if (dtc_gbp_recovery_admit_departed_peer(session, ctrl, page_lsn)) {
            return OG_SUCCESS;
        }
        OG_LOG_RUN_WAR("[DTC_BUFFER][%u-%u] peer node %u is not alive, wait for reform", ctrl->page_id.file,
                       ctrl->page_id.page, peer_id);
        return DTC_GBP_RETRY;
    }

    if (rsga->map_success[peer_id] != OG_TRUE) {
        int mmap_ret = dtc_mmap_remote_data_buf(rsga, peer_id);
        if (mmap_ret != UBSM_OK || rsga->map_success[peer_id] != OG_TRUE) {
            /*
             * Not a fatal page error.  dtc_mmap_remote_data_buf returns
             * DTC_GBP_RETRY while the peer pool is (re)joining or was reclaimed;
             * this page may still bind the old incarnation of a restarted peer.
             * The buffer read path retires the stale binding and retries; keep the
             * status retryable instead of letting CM_ABORT kill the process.
             */
            OG_LOG_RUN_ERR("[DTC_BUFFER][%u-%u] failed to mmap remote data buf for node %u, ret: %d",
                           ctrl->page_id.file, ctrl->page_id.page, peer_id, mmap_ret);
            return DTC_GBP_RETRY;
        }
    }

    bool32 peer_tl_fault = OG_FALSE;
    uint64 peer_timeline_id = dtc_gbp_sf_peer_timeline(peer_id, &peer_tl_fault);
    if (peer_tl_fault) {
        return DTC_GBP_RETRY;
    }

    /*
     * A restarted peer reports a new instance timeline while the slot still
     * carries the old incarnation's value.  This binding is stale, not an
     * unrecoverable error: the GBP check path retires it on the next attempt,
     * so keep the wait retryable instead of aborting the reader (buf_enter_page
     * turns a hard error into CM_ABORT).
     */
    if (peer_timeline_id == 0) {
        OG_LOG_RUN_WAR("[DTC_BUFFER][%u-%u] peer %u timeline id not initialized yet",
                       ctrl->page_id.file, ctrl->page_id.page, peer_id);
        return session->kernel->attr.enable_gbp_rc ? DTC_GBP_RETRY : OG_ERROR;
    }

    if (peer_timeline_id != page_timeline_id) {
        OG_LOG_RUN_WAR("[DTC_BUFFER][%u-%u] peer %u timeline id mismatch "
                       "(peer=%llu, page=%llu), old incarnation detected",
                       ctrl->page_id.file, ctrl->page_id.page, peer_id, peer_timeline_id, page_timeline_id);
        /*
         * Only a recorded page timeline proves an old incarnation; a zero page
         * timeline has no retire path in the GBP check (it skips the compare),
         * so retrying it would spin.  Keep the base hard error for that case.
         * With the recovery switch off the upstream hard error is preserved.
         */
        return (session->kernel->attr.enable_gbp_rc && page_timeline_id != 0) ? DTC_GBP_RETRY : OG_ERROR;
    }

    knl_begin_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN, OG_TRUE);
    uint64 peer_flush_lsn = 0;
    for (uint32 i = 0; i < g_instance->kernel.attr.peer_flush_lsn_timeout_ms; i++) {
        bool32 peer_fl_fault = OG_FALSE;
        peer_flush_lsn = dtc_gbp_sf_peer_flush_lsn(peer_id, &peer_fl_fault);
        if (peer_fl_fault) {
            knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
            return DTC_GBP_RETRY;
        }

        if (peer_flush_lsn >= page_lsn) {
            /* Recovery orders serial redo batches by their maximum group LSN. A page transfer
             * must therefore observe the flushed batch's maximum, not just this page's LSN,
             * before the next writer generates redo. Otherwise dependent batches can reverse. */
            dtc_update_lsn(session, peer_flush_lsn);
            OG_LOG_DEBUG_INF("[DTC_BUFFER][%u-%u] wait peer %u flush lsn success, page_lsn=%llu, cost_ms=%u",
                             ctrl->page_id.file, ctrl->page_id.page, peer_id, page_lsn, i);
            knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
            return OG_SUCCESS;
        }

        if (RC_REFORM_IN_PROGRESS || dtc_gbp_recovery_active()) {
            OG_LOG_RUN_WAR("[DTC_BUFFER][%u-%u] reform in progress while waiting peer %u flush lsn", ctrl->page_id.file,
                           ctrl->page_id.page, peer_id);
            knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
            return DTC_GBP_RETRY;
        }

        rc_get_cluster_view(&view, OG_FALSE);
        if (!rc_bitmap64_exist(&view.bitmap, peer_id)) {
            knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
            if (dtc_gbp_recovery_admit_departed_peer(session, ctrl, page_lsn)) {
                return OG_SUCCESS;
            }
            OG_LOG_RUN_WAR("[DTC_BUFFER][%u-%u] peer node %u became not alive while waiting", ctrl->page_id.file,
                           ctrl->page_id.page, peer_id);
            return DTC_GBP_RETRY;
        }

        cm_sleep(DTC_WAIT_PEER_FLUSH_INTERVAL);
    }

    /* CMS may not have published the failure yet. Release this page and retry; a timeout is not WAL coverage. */
    OG_LOG_RUN_WAR("[DTC_BUFFER][%u-%u] timeout waiting peer %u flush lsn, page_lsn=%llu "
                   "peer_flush_lsn=%llu; retry page after releasing locks", ctrl->page_id.file,
                   ctrl->page_id.page, peer_id, page_lsn, peer_flush_lsn);
    knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
    return DTC_GBP_RETRY;
}

static status_t dtc_buf_finish_peer_flush(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode, bool32 gbp_held)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    remote_page_info_t *meta = ctrl->shmem_page_meta;
    uint16 owner;
    uint32 meta_home;

    if (mode != LATCH_MODE_X || meta == NULL || ctrl->page == NULL || ctrl->page->lsn == 0) {
        return OG_SUCCESS;
    }
    meta_home = dtc_gbp_sf_addr_home(meta);
    if (meta_home < DTC_UB_POOL_NODES && dtc_gbp_sf_is_down(meta_home)) {
        return DTC_GBP_RETRY;
    }
    {
        bool32 guarded = (bool32)(meta_home < DTC_UB_POOL_NODES &&
            meta_home != (uint32)DCS_SELF_INSTID(session));
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(meta), CM_UB_OBJ_HI(meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                return DTC_GBP_RETRY;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(meta_home, "peer flush finish SIGBUS");
                return DTC_GBP_RETRY;
            }
        }
        owner = meta->xlog_owner_node;
    }
    if (owner == DCS_SELF_INSTID(session)) {
        return OG_SUCCESS;
    }
    if (gbp_held && !dtc_buf_gbp_should_unlock_on_leave(session, ctrl, session->page_stack.depth, mode)) {
        /* The outer X frame passed this WAL check before admission and still excludes peer writers. */
        return OG_SUCCESS;
    }
    if (dtc_gbp_recovery_try_local_image(session, ctrl)) {
        return OG_SUCCESS;
    }
    status_t status = dtc_buf_wait_peer_flush_lsn(session, ctrl, ctrl->page->lsn);
    if (status == OG_SUCCESS) {
        return OG_SUCCESS;
    }

    /* The caller owns the ctrl latch and the GBP reference; its single failure
     * exit releases both and publishes LOAD_FAILED. */
    return status;
}

/*
 * Shared disk-load step: prefetch or NO_READ setup and the LOAD_FROM_DISK
 * statistics.  Both finish implementations use the same body.
 */
static status_t dtc_buf_finish_load_disk(knl_session_t *session, buf_read_assist_t *ra, buf_ctrl_t *ctrl)
{
    bool32 try_load = OG_TRUE;
    if (ra->options & ENTER_PAGE_NO_READ) {
        if (ra->options & ENTER_PAGE_TRY_PREFETCH) {
            ra->read_num = DTC_BUF_PREFETCH_EXT_NUM;
        } else {
            try_load = OG_FALSE;
        }
    }
    if (try_load && dtc_buf_try_prefetch(session, ra, ctrl) != OG_SUCCESS) {
        session->curr_page_ctrl = ctrl;
        OG_LOG_RUN_ERR("[DTC_BNUFFER][%u-%u][dtc buf try prefetch] failed, read num:%u", ctrl->page_id.file,
                       ctrl->page_id.page, ra->read_num);
        return OG_ERROR;
    }
    if (ra->options & ENTER_PAGE_NO_READ) {
        ctrl->load_status = (uint8)BUF_IS_LOADED;
        if (SECUREC_UNLIKELY(KNL_RBP_ENABLE(session->kernel))) {
            ctrl->rbp_ctrl->page_status = ra->rbp_keep_local ? RBP_PAGE_NONE : RBP_PAGE_NOREAD;
            ctrl->rbp_ctrl->guard_lsn = 0;
        }
    }
    if (try_load && GBP_STATS_ENABLED(session)) {
        session->ub_page_req_kind = (uint8)UB_PAGE_REQ_LOAD_FROM_DISK;
    }
    return OG_SUCCESS;
}

/*
 * Shared GBP hit step: check the local binding, wait for an in-flight reload
 * and validate the local PCN.  The helper never picks a caller's failure
 * policy; it reports the raw status and, when the GBP lock is held, that in
 * *gbp_held.  A PCN corruption is terminal: it has already released the GBP
 * lock and the page latch, so *terminal is set and the caller must return
 * without another release.
 */
static status_t dtc_buf_finish_gbp_hit(knl_session_t *session, buf_read_assist_t *ra, buf_ctrl_t *ctrl,
                                       bool32 *gbp_held, bool32 *is_load_from_gbp, bool32 *terminal)
{
    bool32 rc_on = session->kernel->attr.enable_gbp_rc;
    status_t ret = rc_on ?
        dtc_buf_check_local_page(session, ctrl, ra->mode, is_load_from_gbp) :
        dtc_buf_check_local_page_base(session, ctrl, ra->mode, is_load_from_gbp);
    if (ret != OG_SUCCESS) {
        /* Generation retire returns EAGAIN by design; do not flood run log. */
        if (ret != DTC_GBP_RETRY && cm_get_error_code() != ERR_GBP_MSG_EAGAIN) {
            OG_LOG_RUN_ERR("[DTC-GBP][%u-%u] failed to check gbp page.", ctrl->page_id.file, ctrl->page_id.page);
        }
        return ret;
    }
    *gbp_held = OG_TRUE;

    if (!*is_load_from_gbp && ctrl->gbp_reload_in_progress &&
        !dtc_buf_gbp_reload_owned_by_session(session, ctrl)) {
        date_t reload_wait_start = 0;
        bool32 gbp_stats = GBP_STATS_ENABLED(session);
        if (gbp_stats) {
            reload_wait_start = cm_monotonic_now();
        }
        ret = dtc_buf_gbp_wait_reload_done(session, ctrl);
        if (gbp_stats) {
            session->ub_req_reload_wait_us += (uint64)(cm_monotonic_now() - reload_wait_start);
        }
        if (ret != OG_SUCCESS) {
            return ret;
        }
    }

    if (!*is_load_from_gbp && !CHECK_PAGE_PCN(ctrl->page)) {
        OG_LOG_RUN_ERR("[DTC-GBP-COPY][%u-%u] page pcn still mismatch after check page, head pcn:%u, "
            "tail pcn:%u", ctrl->page_id.file, ctrl->page_id.page, (uint32)ctrl->page->pcn,
            (uint32)PAGE_TAIL(ctrl->page)->pcn);
        if (*gbp_held) {
            if (rc_on) {
                (void)dtc_buf_gbp_unhold(session, ctrl, ra->mode);
            } else {
                (void)dtc_buf_gbp_unhold_base(session, ctrl, ra->mode);
            }
        }
        OG_THROW_ERROR(ERR_PAGE_CORRUPTED, ctrl->page_id.file, ctrl->page_id.page);
        buf_unlatch(session, ctrl, OG_TRUE);
        *terminal = OG_TRUE;
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

/*
 * Shared tail: validate the resolved ctrl, apply RBP revalidation, publish the
 * page to the session and enter it.  The peer-flush check stays in each
 * implementation because its failure policy differs.
 */
static status_t dtc_buf_finish_admit(knl_session_t *session, buf_read_assist_t *ra, buf_ctrl_t *ctrl,
                                     bool32 gbp_held)
{
    knl_panic_log(IS_SAME_PAGID(ra->page_id, ctrl->page_id),
                  "page_id and ctrl's page_id are not same, panic info: page %u-%u ctrl page %u-%u type %u",
                  ra->page_id.file, ra->page_id.page, ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);

    /*
     * Cluster recovery with RBP: local page may be stale.
     * Mirror the non-cluster buf_read_page tail (buf_try_read_rbp_page) so that
     * on-demand RBP pull is also triggered through the DCS path.
     */
    if (SECUREC_UNLIKELY(KNL_RBP_ENABLE(session->kernel))) {
        if (ctrl->rbp_ctrl->page_status == RBP_PAGE_NOREAD) {
            if (!ra->rbp_keep_local) {
                ctrl->page->lsn = OG_INVALID_LSN;
            }
            ctrl->rbp_ctrl->page_status = RBP_PAGE_NONE;
            ctrl->rbp_ctrl->guard_lsn = 0;
        }
        if (KNL_RECOVERY_WITH_RBP(session->kernel) &&
            !SESSION_IS_LOG_ANALYZE(session) && !SESSION_IS_RBP_BG(session)) {
            if (buf_check_page_version(session, ctrl) != OG_SUCCESS) {
                buf_unlatch(session, ctrl, OG_TRUE);
                return OG_ERROR;
            }
        }
    }

    session->curr_page = (char *)ctrl->page;
    session->curr_page_ctrl = ctrl;
    session->stat->buffer_gets++;

    if (SECUREC_UNLIKELY(ctrl->page->type == PAGE_TYPE_UNDO)) {
        session->stat->undo_buf_reads++;
    }

#ifdef __PROTECT_BUF__
    if (mode != LATCH_MODE_X && !ctrl->is_readonly) {
        BUF_PROTECT_PAGE(ctrl->page);
    }
#endif

    //    stats_buf_record(session, &temp_stat, ctrl);
    buf_push_page(session, ctrl, ra->mode);
    if (session->kernel->attr.enable_gbp && gbp_held) {
        session->page_stack.gbp_lock_modes[session->page_stack.depth - 1] = (uint8)ra->mode;
    }
    buf_log_enter_page(session, ctrl, ra->mode, ra->options);

    if (DTC_BUF_PREFETCH_EXTENT(ra->read_num) && session->kernel->attr.enable_asynch &&
        !session->kernel->attr.enable_dss) {
        if (buf_try_prefetch_next_ext(session, ctrl) != OG_SUCCESS) {
            OG_LOG_RUN_WAR("failed to prefetch next extent file : %u , page: %llu", (uint32)ctrl->page_id.file,
                           (uint64)ctrl->page_id.page);
        }
    }

    return OG_SUCCESS;
}

/*
 * Switch-off implementation: the base GBP page-finish flow.  Failure statuses
 * keep the base semantics (a plain return, or ERROR plus unlatch where the
 * base did so); only the shared steps come from the helpers above.
 */
static status_t dtc_buf_finish_base(knl_session_t *session, buf_read_assist_t *ra, buf_ctrl_t *ctrl)
{
    bool32 gbp_held = OG_FALSE;
    bool32 terminal = OG_FALSE;

    BUF_UNPROTECT_PAGE(ctrl->page);
    if (ctrl->load_status == (uint8)BUF_NEED_LOAD) {
        status_t load_status = dtc_buf_finish_load_disk(session, ra, ctrl);
        if (load_status != OG_SUCCESS) {
            return load_status;
        }
    } else {
        /* case enter
         * 1.lbp page transfer to gbp
         * 2.lock mode upgrade: for example, S latch lock at last time, now this session fetch X lock
         * 3.always fetch this page in this node
         */
        bool32 is_load_from_gbp = OG_FALSE;
        status_t ret;
        if (session->kernel->attr.enable_gbp && ctrl->shmem_page_meta != NULL) {
            ret = dtc_buf_finish_gbp_hit(session, ra, ctrl, &gbp_held, &is_load_from_gbp, &terminal);
            if (ret != OG_SUCCESS) {
                if (!terminal && gbp_held) {
                    (void)dtc_buf_gbp_unhold_base(session, ctrl, ra->mode);
                }
                return ret;
            }
        }

        if (session->kernel->attr.enable_gbp &&
            (ctrl->load_status == (uint8)BUF_NEED_LOAD_FROM_GBP || is_load_from_gbp)) {
            ret = dtc_buf_try_load_from_gbp_base(session, ctrl, ra->mode);
            if (ret != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC-GBP][%u-%u] failed to load page from gbp.",
                               ctrl->page_id.file, ctrl->page_id.page);
                return ret;
            }

            if (GBP_STATS_ENABLED(session) &&
                session->ub_page_req_kind != (uint8)UB_PAGE_REQ_COLD_PROMOTE &&
                session->ub_page_req_kind != (uint8)UB_PAGE_REQ_HOT_FIRST_COPY) {
                session->ub_page_req_kind = (uint8)UB_PAGE_REQ_HOT_REFRESH;
            }
        } else if (GBP_STATS_ENABLED(session) && session->kernel->attr.enable_gbp &&
            ctrl->shmem_page_meta != NULL) {
            session->ub_page_req_kind = (uint8)UB_PAGE_REQ_HOT_VALIDATED_HIT;
        }

        if (!buf_check_loaded_page_checksum(session, ctrl, ra->mode, ra->options)) {
            OG_LOG_RUN_WAR("[DTC-BUFFER][%u-%u] page is mismatch",
                               ctrl->page_id.file, ctrl->page_id.page);
            if (session->kernel->attr.enable_gbp && gbp_held) {
                (void)dtc_buf_gbp_unhold_base(session, ctrl, ra->mode);
            }
            OG_THROW_ERROR(ERR_PAGE_CORRUPTED, ctrl->page_id.file, ctrl->page_id.page);
            if (session->kernel->attr.enable_gbp && ctrl->shmem_page_meta != NULL &&
                ctrl->gbp_lock_mode != DRC_LOCK_NULL) {
                drc_gbp_distribute_unlock(session, ctrl->shmem_page_meta->lock_ptr, ctrl->page_id,
                                          ctrl->gbp_lock_mode);
                ctrl->gbp_lock_mode = DRC_LOCK_NULL;
            }
            buf_unlatch(session, ctrl, OG_TRUE);
            return OG_ERROR;
        }
    }

    if (session->kernel->attr.enable_gbp && ra->mode == LATCH_MODE_X && ctrl->shmem_page_meta != NULL &&
        ctrl->shmem_page_meta->xlog_owner_node != DCS_SELF_INSTID(session) && ctrl->page->lsn != 0) {
        status_t wait_ret = dtc_buf_wait_peer_flush_lsn(session, ctrl, ctrl->page->lsn);
        if (wait_ret != OG_SUCCESS) {
            if (session->kernel->attr.enable_gbp && ctrl->shmem_page_meta != NULL &&
                ctrl->gbp_lock_mode != DRC_LOCK_NULL) {
                drc_gbp_distribute_unlock(session, ctrl->shmem_page_meta->lock_ptr, ctrl->page_id,
                                          ctrl->gbp_lock_mode);
                ctrl->gbp_lock_mode = DRC_LOCK_NULL;
            }
            buf_unlatch(session, ctrl, OG_TRUE);
            session->curr_page = NULL;
            session->curr_page_ctrl = NULL;
            return OG_ERROR;
        }
    }

    return dtc_buf_finish_admit(session, ra, ctrl, gbp_held);
}

/*
 * Switch-on implementation: the process-crash recovery flow.  It owns the UB
 * scope and the recovery admission, reuses the shared load/hit/admit helpers,
 * and routes every failure through dtc_buf_finish_fail so the latch and the
 * GBP reference are released exactly once.
 */
static status_t dtc_buf_finish_rc(knl_session_t *session, buf_read_assist_t *ra, buf_ctrl_t *ctrl)
{
    /*
     * The caller already holds the page latch.  Do not use the early-return
     * macro here: if the UB scope cannot be entered it would return without
     * releasing that latch, leaving the page permanently unretirable.
     */
    ub_access_scope_t finish_scope __attribute__((cleanup(dtc_ub_scope_leave))) = dtc_ub_scope_all();
    bool32 gbp_held = OG_FALSE;
    bool32 terminal = OG_FALSE;

    if (!finish_scope.entered) {
        return dtc_buf_finish_fail(session, ctrl, ra->mode, gbp_held, DTC_GBP_RETRY);
    }

    BUF_UNPROTECT_PAGE(ctrl->page);
    bool32 recovery_handled = OG_FALSE;
    status_t recovery_status = dtc_gbp_recovery_prepare_ctrl(session, ctrl, ra->options, &recovery_handled);
    if (recovery_status != OG_SUCCESS) {
        return dtc_buf_finish_fail(session, ctrl, ra->mode, gbp_held, recovery_status);
    }
    if (recovery_handled) {
        /* The recovery entrance supplied a validated private base, without the failed GBP route. */
    } else if (ctrl->load_status == (uint8)BUF_NEED_LOAD && ctrl->shmem_page_meta == NULL &&
        ctrl->gbp_sf_detached && dtc_gbp_sf_local_authority(ctrl)) {
        /*
         * Server fault: this ctrl keeps the survivor's own LBP image (possibly
         * carrying its unflushed acknowledged writes).  A DRC grant after
         * remaster resets load_status to NEED_LOAD; never replace that image
         * with an older disk copy here.
         */
        ctrl->load_status = (uint8)BUF_IS_LOADED;
    } else if (ctrl->load_status == (uint8)BUF_NEED_LOAD &&
        (!session->kernel->attr.enable_gbp || ctrl->shmem_page_meta == NULL)) {
        /*
         * A concurrent stale-mapping retire can clear the DRC grant this read
         * just acquired: the ctrl is protected only by the caller's shared
         * latch, and dtc_buf_clear_stale_gbp_mapping() rewrites lock_mode /
         * shmem_page_meta / load_status underneath it.  Loading a clean page
         * this node does not own would violate buf_load_page()'s ownership
         * invariant; retry the read through the ordinary DRC grant path
         * instead of panicking.  Cases buf_load_page() accepts keep their
         * existing behaviour.
         */
        if (SECUREC_UNLIKELY(!(!(ctrl->is_edp || ctrl->is_dirty) &&
            (!DB_IS_CLUSTER(session) || DCS_BUF_CTRL_IS_OWNER(session, ctrl))))) {
            return dtc_buf_finish_fail(session, ctrl, ra->mode, gbp_held, DTC_GBP_RETRY);
        }
        status_t load_status = dtc_buf_finish_load_disk(session, ra, ctrl);
        if (load_status != OG_SUCCESS) {
            return load_status;
        }
    } else {
        /* case enter
         * 1.lbp page transfer to gbp
         * 2.lock mode upgrade: for example, S latch lock at last time, now this session fetch X lock
         * 3.always fetch this page in this node
         */
        bool32 is_load_from_gbp = OG_FALSE;
        status_t ret;

        /*
         * Recovery owns inventory pages until its retire pass completes.  A
         * foreground reader must not enter the GBP lock/peer-flush path while
         * holding the page latch: the retire worker needs that latch in X mode
         * and the load would only be refused for the whole recovery anyway.
         * Serve a local image that recovery already certified; otherwise yield
         * the latch and retry after the page has been retired.
         *
         * The certified image is the recovery base, so it is safe (and
         * deliberate) to use it without taking the GBP S lock: the page latch
         * excludes local writers and the reform excludes remote writers, while
         * taking the lock could block on the departed peer's ownership.
         */
        bool32 recovery_served = OG_FALSE;
        if (ra->mode != LATCH_MODE_X &&
            (ctrl->load_status == (uint8)BUF_NEED_LOAD || ctrl->load_status == (uint8)BUF_LOAD_FAILED) &&
            dtc_gbp_recovery_try_local_image(session, ctrl)) {
            recovery_served = OG_TRUE;
        } else if (ctrl->load_status != (uint8)BUF_IS_LOADED &&
                   dtc_gbp_recovery_foreground_defer(session, ctrl)) {
            return dtc_buf_finish_fail(session, ctrl, ra->mode, gbp_held, DTC_GBP_RETRY);
        }

        if (!recovery_served && session->kernel->attr.enable_gbp && ctrl->shmem_page_meta != NULL) {
            ret = dtc_buf_finish_gbp_hit(session, ra, ctrl, &gbp_held, &is_load_from_gbp, &terminal);
            if (ret != OG_SUCCESS) {
                if (terminal) {
                    return OG_ERROR;
                }
                return dtc_buf_finish_fail(session, ctrl, ra->mode, gbp_held, ret);
            }
            // OG_LOG_DEBUG_INF("[DTC_GBP_BUF][%u-%u][buf try from gbp] read num:%u, options: %u,"
            //                "is_load_from_gbp: %d, mode: %u", ctrl->page_id.file, ctrl->page_id.page, ra->read_num,
            //                (unsigned int)ra->options, is_load_from_gbp, ctrl->gbp_lock_mode);
        }

        /* buf_latch_ctrl changes a promoted old owner's LOAD_FAILED to
         * NEED_LOAD. Its dirty pin still belongs to GBP, so reload through the
         * bound shared page rather than the ordinary disk/prefetch path. */
        knl_panic_log(!ctrl->gbp_store_pending || ctrl->load_status == (uint8)BUF_IS_LOADED,
            "[DTC-GBP] pending local page has invalid load status: page=%u-%u status=%u sid=%u",
            ctrl->page_id.file, ctrl->page_id.page, (uint32)ctrl->load_status, (uint32)session->id);
        if (ctrl->load_status == (uint8)BUF_NEED_LOAD ||
            ctrl->load_status == (uint8)BUF_NEED_LOAD_FROM_GBP || is_load_from_gbp) {
            ret = dtc_buf_try_load_from_gbp(session, ctrl, ra->mode);
            if (ret != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC-GBP][%u-%u] failed to load page from gbp.",
                               ctrl->page_id.file, ctrl->page_id.page);
                return dtc_buf_finish_fail(session, ctrl, ra->mode, gbp_held, ret);
            }

            if (GBP_STATS_ENABLED(session) &&
                session->ub_page_req_kind != (uint8)UB_PAGE_REQ_COLD_PROMOTE &&
                session->ub_page_req_kind != (uint8)UB_PAGE_REQ_HOT_FIRST_COPY) {
                session->ub_page_req_kind = (uint8)UB_PAGE_REQ_HOT_REFRESH;
            }
        } else if (GBP_STATS_ENABLED(session) && session->kernel->attr.enable_gbp &&
            ctrl->shmem_page_meta != NULL) {
            session->ub_page_req_kind = (uint8)UB_PAGE_REQ_HOT_VALIDATED_HIT;
        }

        if (!buf_check_loaded_page_checksum(session, ctrl, ra->mode, ra->options)) {
            OG_LOG_RUN_WAR("[DTC-BUFFER][%u-%u] page is mismatch",
                               ctrl->page_id.file, ctrl->page_id.page);
            if (session->kernel->attr.enable_gbp && gbp_held) {
                (void)dtc_buf_gbp_unhold(session, ctrl, ra->mode);
            }
            OG_THROW_ERROR(ERR_PAGE_CORRUPTED, ctrl->page_id.file, ctrl->page_id.page);
            if (session->kernel->attr.enable_gbp && ctrl->shmem_page_meta != NULL &&
                ctrl->gbp_lock_mode != DRC_LOCK_NULL) {
                uint64 bad_lock = 0;
                uint32 bad_home = dtc_ub_address_node(ctrl->shmem_page_meta);
                bool32 bad_guarded = (bool32)(bad_home < DTC_UB_POOL_NODES &&
                    bad_home != (uint32)DCS_SELF_INSTID(session));
                bool32 bad_fault = OG_FALSE;
                cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
                if (bad_home < DTC_UB_POOL_NODES && dtc_ub_pool_is_down(bad_home)) {
                    bad_fault = OG_TRUE;
                } else if (bad_guarded) {
                    guard = cm_ub_guard_enter(CM_UB_OBJ_LO(ctrl->shmem_page_meta),
                        CM_UB_OBJ_HI(ctrl->shmem_page_meta, sizeof(remote_page_info_t)));
                    if (guard == NULL) {
                        bad_fault = OG_TRUE;
                    } else if (sigsetjmp(guard->jb, 1) != 0) {
                        cm_ub_guard_leave();
                        guard = NULL;
                        bad_fault = OG_TRUE;
                    } else {
                        bad_lock = ctrl->shmem_page_meta->lock_ptr;
                    }
                } else {
                    bad_lock = ctrl->shmem_page_meta->lock_ptr;
                }
                if (bad_fault) {
                    dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                    dtc_gbp_sf_mark_down(bad_home, "GBP corrupt page unlock SIGBUS");
                    (void)dtc_buf_gbp_unhold(session, ctrl, ra->mode);
                    ctrl->gbp_lock_mode = DRC_LOCK_NULL;
                } else if (bad_lock != 0) {
                    bool32 unlock_fault = OG_FALSE;
                    cm_ub_guard_frame_t *lock_guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
                    if (bad_guarded) {
                        lock_guard = cm_ub_guard_enter(CM_UB_OBJ_LO((const void *)(uintptr_t)bad_lock),
                            CM_UB_OBJ_HI((const void *)(uintptr_t)bad_lock, UB_RW_LOCK_SIZE));
                        if (lock_guard == NULL) {
                            unlock_fault = OG_TRUE;
                        } else if (sigsetjmp(lock_guard->jb, 1) != 0) {
                            cm_ub_guard_leave();
                            lock_guard = NULL;
                            unlock_fault = OG_TRUE;
                        }
                    }
                    if (unlock_fault) {
                        dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                        dtc_gbp_sf_mark_down(bad_home, "GBP corrupt page unlock lock SIGBUS");
                        (void)dtc_buf_gbp_unhold(session, ctrl, ra->mode);
                    } else {
                        drc_gbp_distribute_unlock(session, bad_lock, ctrl->page_id, ctrl->gbp_lock_mode);
                    }
                    ctrl->gbp_lock_mode = DRC_LOCK_NULL;
                }
            }
            buf_unlatch(session, ctrl, OG_TRUE);
            return OG_ERROR;
        }
    }

    status_t flush_status = dtc_buf_finish_peer_flush(session, ctrl, ra->mode, gbp_held);
    if (flush_status != OG_SUCCESS) {
        return dtc_buf_finish_fail(session, ctrl, ra->mode, gbp_held, flush_status);
    }

    return dtc_buf_finish_admit(session, ra, ctrl, gbp_held);
}

static status_t dtc_buf_finish(knl_session_t *session, buf_read_assist_t *ra, buf_ctrl_t *ctrl,
                               knl_buf_wait_t *temp_stat)
{
    (void)temp_stat;
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        return dtc_buf_finish_base(session, ra, ctrl);
    }
    return dtc_buf_finish_rc(session, ra, ctrl);
}

// unit: ms
#define DCS_LOG_LIMIT_INTERVAL (500)

static inline void dtc_read_page_record_stat(knl_session_t *session, date_t elapsed_us) // UB-stats
{ // UB-stats
    if (!GBP_STATS_ENABLED(session)) {
        return;
    }
    switch ((ub_page_req_kind_t)session->ub_page_req_kind) { // UB-stats
        case UB_PAGE_REQ_LOCAL_HIT: // UB-stats
            session->stat->ub_local_hit_count++; // UB-stats
            session->stat->ub_local_hit_time += (uint64)elapsed_us; // UB-stats
            break; // UB-stats
        case UB_PAGE_REQ_OLD_ROUTE: // UB-stats
            session->stat->ub_cold_old_route_count++; // UB-stats
            session->stat->ub_cold_old_route_time += (uint64)elapsed_us; // UB-stats
            break; // UB-stats
        case UB_PAGE_REQ_HOT_FIRST_COPY: // UB-stats
            session->stat->ub_hot_first_copy_count++; // UB-stats
            session->stat->ub_hot_first_copy_time += (uint64)elapsed_us; // UB-stats
            break; // UB-stats
        case UB_PAGE_REQ_HOT_VALIDATED_HIT: // UB-stats
            session->stat->ub_hot_validated_hit_count++; // UB-stats
            session->stat->ub_hot_validated_hit_time += (uint64)elapsed_us; // UB-stats
            /* fold in the per-request breakdown scratch (see dtc_buf_check_local_page) */ // UB-stats
            if (session->ub_req_gbp_lock_mode == (uint8)LATCH_MODE_X) { // UB-stats
                session->stat->ub_vhit_gbp_lock_x_count++; // UB-stats
                session->stat->ub_vhit_gbp_lock_x_time += session->ub_req_gbp_lock_us; // UB-stats
            } else if (session->ub_req_gbp_lock_mode != OG_INVALID_ID8) { // UB-stats
                session->stat->ub_vhit_gbp_lock_s_count++; // UB-stats
                session->stat->ub_vhit_gbp_lock_s_time += session->ub_req_gbp_lock_us; // UB-stats
            } // UB-stats
            if (session->ub_req_reload_wait_us > 0) { // UB-stats
                session->stat->ub_vhit_reload_wait_count++; // UB-stats
                session->stat->ub_vhit_reload_wait_time += session->ub_req_reload_wait_us; // UB-stats
            } // UB-stats
            break; // UB-stats
        case UB_PAGE_REQ_COLD_PROMOTE: // UB-stats
            session->stat->ub_cold_promote_count++; // UB-stats
            session->stat->ub_cold_promote_time += (uint64)elapsed_us; // UB-stats
            break; // UB-stats
        case UB_PAGE_REQ_HOT_REFRESH: // UB-stats
            session->stat->ub_hot_refresh_count++; // UB-stats
            session->stat->ub_hot_refresh_time += (uint64)elapsed_us; // UB-stats
            if (session->ub_req_gbp_lock_mode == (uint8)LATCH_MODE_X) { // UB-stats
                session->stat->ub_refresh_gbp_lock_x_count++; // UB-stats
                session->stat->ub_refresh_gbp_lock_x_time += session->ub_req_gbp_lock_us; // UB-stats
            } else if (session->ub_req_gbp_lock_mode != OG_INVALID_ID8) { // UB-stats
                session->stat->ub_refresh_gbp_lock_s_count++; // UB-stats
                session->stat->ub_refresh_gbp_lock_s_time += session->ub_req_gbp_lock_us; // UB-stats
            } // UB-stats
            if (session->ub_req_reload_wait_us > 0) { // UB-stats
                session->stat->ub_refresh_reload_wait_count++; // UB-stats
                session->stat->ub_refresh_reload_wait_time += session->ub_req_reload_wait_us; // UB-stats
            } // UB-stats
            if (session->ub_req_readonly_wait_us > 0) { // UB-stats
                session->stat->ub_refresh_readonly_wait_count++; // UB-stats
                session->stat->ub_refresh_readonly_wait_time += session->ub_req_readonly_wait_us; // UB-stats
            } // UB-stats
            break; // UB-stats
        case UB_PAGE_REQ_LOAD_FROM_DISK: // UB-stats
            session->stat->ub_load_from_disk_count++; // UB-stats
            session->stat->ub_load_from_disk_time += (uint64)elapsed_us; // UB-stats
            break; // UB-stats
        default: // UB-stats
            break; // UB-stats
    } // UB-stats
} // UB-stats

/*
 * Only eviction-reuse EAGAIN may remaster inside dtc_read_page.
 * HOT_FIRST_COPY / ask-master EAGAIN stay in dcs_request_page (baseline).
 * All other finish failures return like baseline — no outer retry.
 */
static inline bool32 dtc_is_gbp_evict_reuse_eagain(void)
{
    return (bool32)(cm_get_error_code() == ERR_GBP_MSG_EAGAIN);
}

static inline bool32 dtc_read_page_retry_after_eagain(knl_session_t *session, buf_ctrl_t *ctrl)
{
    if (!session->kernel->attr.enable_gbp || !dtc_is_gbp_evict_reuse_eagain()) {
        return OG_FALSE;
    }

    bool32 clear_busy = (bool32)(ctrl->shmem_page_meta != NULL);
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        /* Switch-off path: the finish path did not release the latch on EAGAIN. */
        buf_unlatch(session, ctrl, OG_TRUE);
        cm_reset_error();
        if (clear_busy) {
            cm_sleep(DCS_RESEND_MSG_INTERVAL);
        }
        return OG_TRUE;
    }
    /*
     * Do not unlatch here.  After the merge, every failure exit of
     * dtc_buf_finish() (generation retire, load-from-gbp, reload wait, peer
     * flush) already releases the ctrl through dtc_buf_finish_fail(); that
     * helper also drops the GBP lock.  Releasing again in this retry predicate
     * underflows ref_num and panics in buf_unlatch (seen at recovery end when
     * the retire pass bumps slot generations).  Only re-arm the retry; the next
     * loop iteration re-allocates and re-latches the ctrl.
     */
    cm_reset_error();
    if (clear_busy) {
        cm_sleep(DCS_RESEND_MSG_INTERVAL);
    }
    return OG_TRUE;
}

/*
 * dtc_read_page_base — one pass: four resolve scenarios, then finish.
 *
 * Scenario A: local DRC lock already usable
 * Scenario B: ENTER_PAGE_TRY soft miss (do not force remote)
 * Scenario C: UB + local gbp mapping still set → do not ask master this round;
 *             finish -> check_local_page does same-gen hit or generation retire
 * Scenario D: no local gbp mapping → classic remote DRC, then finish
 *
 * After generation retire only, finish returns EAGAIN with shmem cleared; the
 * next loop iteration falls into Scenario D and asks master (design 3.1 / 3.2).
 * Non-eviction finish failures do not retry — same as baseline.
 */
static status_t dtc_read_page_base(knl_session_t *session, buf_read_assist_t *ra)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    buf_ctrl_t *ctrl = NULL;
    knl_buf_wait_t temp_stat;
    date_t req_start_time = 0;
    date_t last_time = 0;
    status_t ret;
    bool32 gbp_stats = GBP_STATS_ENABLED(session);

    if (gbp_stats) {
        req_start_time = cm_monotonic_now();
        session->ub_page_req_kind = (uint8)UB_PAGE_REQ_LOCAL_HIT;
        session->ub_req_gbp_lock_mode = OG_INVALID_ID8;
        session->ub_req_gbp_lock_us = 0;
        session->ub_req_reload_wait_us = 0;
        session->ub_req_readonly_wait_us = 0;
    }
    stats_buf_init(session, &temp_stat);

    for (;;) {
        if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) && dtc_ub_scope_should_retry()) {
            return DTC_GBP_RETRY;
        }
        if (!dtc_dcs_readable(session, ra->page_id)) {
            if (last_time + DCS_LOG_LIMIT_INTERVAL * MICROSECS_PER_MILLISEC <= KNL_NOW(session)) {
                last_time = KNL_NOW(session);
                OG_LOG_DEBUG_ERR("[DCS][%u-%u] dcs not readable, session is hanging.", ra->page_id.file,
                                 ra->page_id.page);
            }
            cm_sleep(DCS_RESEND_MSG_INTERVAL);
            continue;
        }

        if (dtc_gbp_recovery_force(ra->page_id) && OGRAC_SESSION_IN_RECOVERY(session)) {
            ctrl = buf_try_latch_gbp_recovery(session, ra->page_id, OG_TRUE);
            if (ctrl == NULL) {
                return DTC_GBP_RETRY;
            }
            ra->rbp_keep_local = dtc_rbp_local_page_valid_for_no_read(session, ra, ctrl);
            ret = dtc_buf_finish(session, ra, ctrl, &temp_stat);
            if (ret == OG_SUCCESS && gbp_stats && session->kernel->attr.enable_gbp) {
                dtc_read_page_record_stat(session, cm_monotonic_now() - req_start_time);
            }
            return ret;
        }
        if (!dtc_buf_prepare_ctrl(session, ra, &ctrl)) {
            return OG_SUCCESS;
        }

        /* -------- resolve ownership (A/B/C/D) -------- */
        if (dtc_buf_try_local(session, ra, ctrl)) {
            /* A: local lock hit */
        } else if (dtc_buf_give_up_try(session, ra, ctrl)) {
            /* B: ENTER_PAGE_TRY — caller accepts miss */
            return OG_SUCCESS;
        } else if (session->kernel->attr.enable_gbp && ctrl->shmem_page_meta != NULL) {
            /*
             * C: UB mapping present. Skip try_remote this round.
             * finish -> check_local_page: still-this-gen holds gbp lock;
             * retired gen clears local only and returns EAGAIN.
             */
        } else {
            /* D: cold miss */
            if (gbp_stats) {
                session->ub_page_req_kind = (uint8)UB_PAGE_REQ_OLD_ROUTE;
            }
            if (!dtc_buf_try_remote(session, ra, ctrl)) {
                cm_sleep(DCS_RESEND_MSG_INTERVAL);
                continue;
            }
        }

        /* -------- finish: disk load / gbp check+hold / reload -------- */
        /* RBP NO_READ validity must see the ctrl after local/DCS resolution. */
        ra->rbp_keep_local = dtc_rbp_local_page_valid_for_no_read(session, ra, ctrl);
        ret = dtc_buf_finish(session, ra, ctrl, &temp_stat);
        if (ret == OG_SUCCESS) {
            if (gbp_stats && session->kernel->attr.enable_gbp) {
                dtc_read_page_record_stat(session, cm_monotonic_now() - req_start_time);
            }
            return OG_SUCCESS;
        }

        /* -------- only eviction-reuse EAGAIN → remaster; else other condition return -------- */
        if (dtc_read_page_retry_after_eagain(session, ctrl)) {
            continue;
        }
        return ret;
    }
}

/*
 * Outer retry wrapper.  Any internal path may yield DTC_GBP_RETRY while a
 * reform / GBP process-crash recovery owns the page.  Callers of
 * dtc_read_page() only understand OG_SUCCESS/OG_ERROR, and DTC_GBP_RETRY is
 * a positive status (1), so it must be consumed here: leaking it both trips
 * the "has error info" assert in the SQL layer and lets status-1-as-success
 * callers continue with an unloaded page.  This wrapper is part of the GBP
 * feature and must be kept when merging onto the original single-pass read path.
 */
status_t dtc_read_page(knl_session_t *session, buf_read_assist_t *ra)
{
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        /* Switch-off path: single loop, no DTC_GBP_RETRY consumption wrapper. */
        return dtc_read_page_base(session, ra);
    }
    date_t retry_begin = cm_monotonic_now();
    for (;;) {
        (void)dtc_gbp_recovery_take_interrupted();
        status_t status = dtc_read_page_base(session, ra);
        if (status != DTC_GBP_RETRY) {
            return status;
        }
        if (OGRAC_SESSION_IN_RECOVERY(session)) {
            OG_RETVALUE_IFTRUE(rc_reform_cancled(), OG_ERROR);
            uint64 wait_us = (uint64)(cm_monotonic_now() - retry_begin);
            /* A covered live page must skip replay; a page that needs recovery must become available. */
            knl_panic_log(wait_us <= 60ULL * MICROSECS_PER_SECOND,
                "[GBP-RCY] unexpected page wait timeout during redo replay: page=%u-%u sid=%u wait_us=%llu "
                "reform_status=%u", ra->page_id.file, ra->page_id.page, (uint32)session->id, wait_us,
                (uint32)g_rc_ctx->status);
        }
        session->curr_page = NULL;
        session->curr_page_ctrl = NULL;
        cm_sleep(1);
    }
}

status_t dtc_get_exclusive_owner_pages(knl_session_t *session, buf_ctrl_t **ctrl_array, buf_ctrl_t *ctrl, uint32 count)
{
    uint32 i;
    uint8 master_id = OG_INVALID_ID8;
    page_id_t *page_ids = (page_id_t *)cm_push(session->stack, sizeof(page_id_t) * count);
    if (NULL == page_ids) {
        OG_LOG_RUN_ERR("[BUFFER] page_ids failed to malloc memory");
        return OG_ERROR;
    }
    uint32 valid_count = 0;

    for (i = 0; i < count; i++) {
        page_ids[i] = INVALID_PAGID;
    }

    /* The ownership of target ctrl has been fetched through dtc_buf_try_remote, here we will prefetch all the left
     * ctrls in the extent. */
    for (i = 0; i < count; i++) {
        if (ctrl_array[i] != NULL && ctrl_array[i] != ctrl) {
            if (master_id == OG_INVALID_ID8) {
                (void)drc_get_page_master_id(ctrl_array[i]->page_id, &master_id);
            }
            uint8 master_id_tmp = OG_INVALID_ID8;
            (void)drc_get_page_master_id(ctrl_array[i]->page_id, &master_id_tmp);
            knl_panic(master_id != OG_INVALID_ID8 && ctrl_array[i]->lock_mode == DRC_LOCK_NULL);
            if (master_id_tmp != master_id) {
                break;  // master has changed
            }
            ctrl_array[i]->transfer_status = BUF_TRANS_TRY_REMOTE;
            page_ids[i] = ctrl_array[i]->page_id;
            valid_count++;
        }
    }

    if (valid_count > 0) {
        (void)dcs_try_get_page_exclusive_owner(session, ctrl_array, page_ids, count, master_id, &valid_count);
    }

    for (i = 0; i < count; i++) {
        if (ctrl_array[i] != NULL && (ctrl_array[i] != ctrl) && (ctrl_array[i]->lock_mode == DRC_LOCK_NULL)) {
            knl_panic(!DB_IS_CLUSTER(session) || (!(ctrl_array[i]->is_edp || ctrl_array[i]->is_dirty) &&
                                                  (ctrl_array[i]->load_status == (uint8)(BUF_NEED_LOAD))));
            ctrl_array[i]->load_status = BUF_LOAD_FAILED;
            buf_unlatch(session, ctrl_array[i], OG_TRUE);
            ctrl_array[i]->transfer_status = BUF_TRANS_NONE;
            ctrl_array[i] = NULL;
        }
    }

    if (valid_count > 0) {
        (void)dcs_claim_page_exclusive_owners(session, page_ids, count, master_id);
    }
    cm_pop(session->stack);
    return OG_SUCCESS;
}

static bool32 dtc_lock_in_rcy_space_set(uint16 uid)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    for (uint32 i = 0; i < rcy_set->space_set_size; i++) {
        if (uid == rcy_set->space_id_set[i]) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

/* Previous recovery leaves RECOVERY_FINISH and then frees buckets without the next
 * partial restart having rebuilt the set. in_progress becomes true before that rebuild,
 * so a page or lock read must wait instead of indexing the freed set. */
static bool32 dtc_rcy_set_published(void)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;

    CM_MFENCE;
    if (dtc_rcy->recovery_status <= RECOVERY_ANALYSIS) {
        return OG_FALSE;
    }
    if (rcy_set->buckets == NULL || rcy_set->bucket_num == 0) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

bool32 dtc_dcs_readable(knl_session_t *session, page_id_t page_id)
{
    if (!dtc_gbp_recovery_readable(session, page_id)) {
        return OG_FALSE;
    }
    drc_part_mngr_t *part_mngr = (&g_drc_res_ctx.part_mngr);
    if (part_mngr->remaster_status != REMASTER_DONE) {
        return OG_FALSE;
    }

    bool32 readable = (part_mngr->remaster_status == REMASTER_DONE &&
                       (g_rc_ctx->status >= REFORM_RECOVER_DONE || OGRAC_SESSION_IN_RECOVERY(session) ||
                        g_rc_ctx->status == REFORM_MOUNTING));

    // only check page_rcy_set in primary and partial recovery
    if (readable == OG_TRUE || !OGRAC_PART_RECOVERY(session) || !DB_IS_PRIMARY(&session->kernel->db)) {
        return readable;
    }

    if (!dtc_rcy_set_published()) {
        return OG_FALSE;
    }

    if (IS_INVALID_PAGID(page_id)) {
        return OG_FALSE;
    }
    bool32 page_need_recover = dtc_page_in_rcyset(session, page_id);
    return !page_need_recover;
}

static bool32 is_df_ctrl_lock(knl_session_t *session, drid_t *lock_id)
{
    knl_instance_t *kernel = (knl_instance_t *)session->kernel;
    database_t *db = &kernel->db;
    drlock_t *df_ctrl_lock = &(db->df_ctrl_lock);
    drid_t *df_ctrl_lock_id = &(df_ctrl_lock->drid);
    if (df_ctrl_lock_id->type == lock_id->type && df_ctrl_lock_id->id == lock_id->id &&
        df_ctrl_lock_id->uid == lock_id->uid) {
        return OG_TRUE;
    }
    return OG_FALSE;
}

bool32 dtc_dls_readable(knl_session_t *session, drid_t *lock_id)
{
    drc_part_mngr_t *part_mngr = (&g_drc_res_ctx.part_mngr);
    if (part_mngr->remaster_status != REMASTER_DONE) {
        return OG_FALSE;
    }

    /* The source writer must publish durable redo and drain certificates while
     * standby recovery is waiting for them. These metadata locks do not depend
     * on recovered data pages. Keep distributed ownership (and the caller's
     * reform-version check), but do not wait for redo recovery to finish after
     * remaster has already made the lock map usable. */
    if (db_dual_cluster_enabled(session) && !DB_IS_PRIMARY(&session->kernel->db) &&
        DB_STATUS(session) >= DB_STATUS_MOUNT &&
        lock_id->uid >= 2 && lock_id->uid < OG_MAX_INSTANCES + 2 &&
        memcmp(lock_id, &session->kernel->redo_source_ctx.writer_lock[lock_id->uid - 2].drid,
               sizeof(*lock_id)) == 0) {
        return OG_TRUE;
    }

    /* RFS can need to rewind a log slot to supply redo before startup recovery finishes. */
    if (lock_id->uid >= OG_MAX_INSTANCES + 2 && lock_id->uid < 2 * OG_MAX_INSTANCES + 2 &&
        DB_STATUS(session) >= DB_STATUS_MOUNT && redo_source_uses_recovery_lrp(session) &&
        memcmp(lock_id, &session->kernel->redo_source_ctx.recovery_lrp_latch[lock_id->uid - OG_MAX_INSTANCES - 2].drid,
               sizeof(*lock_id)) == 0) {
        return OG_TRUE;
    }

    bool32 readable = (part_mngr->remaster_status == REMASTER_DONE &&
                       (g_rc_ctx->status >= REFORM_RECOVER_DONE || OGRAC_SESSION_IN_RECOVERY(session) ||
                        g_rc_ctx->status == REFORM_MOUNTING));

    // only check lock_space_set in primary and partial recovery
    if (readable == OG_TRUE || !OGRAC_PART_RECOVERY(session) || !DB_IS_PRIMARY(&session->kernel->db)) {
        return readable;
    }

    if (!dtc_rcy_set_published()) {
        return OG_FALSE;
    }

    if (is_df_ctrl_lock(session, lock_id)) {
        return OG_TRUE;
    }

    uint16 uid = lock_id->uid;
    if (uid == OG_INVALID_ID16) {
        return OG_FALSE;
    }
    bool32 lock_need_recover = dtc_lock_in_rcy_space_set(uid);
    return !lock_need_recover;
}

bool32 update_consecutive_same_writer_stat(knl_session_t *session, buf_ctrl_t *ctrl)
{
    DTC_UB_SCOPE_OR_RETURN(0);
    // This function should be called when this remote page is locked
    // TOODO: use shmem API to load the last writer's node id and page_id from shared_mem
    uint8 last_writer = ctrl->shmem_page_meta->claimed_owner;
    // we need to check page_id to make sure this page hasn't been evicted already
    uint16 raw_remote_file_id = ctrl->shmem_page_meta->file_id;
    uint32 raw_remote_page_id = ctrl->shmem_page_meta->page_id;
    uint16 raw_local_file_id = ctrl->page_id.file;
    uint32 raw_local_page_id = ctrl->page_id.page;

    if (DCS_SELF_INSTID(session) == last_writer && raw_remote_file_id == raw_local_file_id &&
        raw_remote_page_id == raw_local_page_id) {
        ctrl->consecutive_same_writer_count++;
        if (ctrl->consecutive_same_writer_count == SAME_WRITER_COUNT_TRIGGER) {
            return (KNL_NOW(session) - ctrl->consecutive_same_writer_start_time) > SAME_WRITER_THRESHOLD;
        }
    } else {
        ctrl->consecutive_same_writer_start_time = KNL_NOW(session);
        ctrl->consecutive_same_writer_count = 0;
    }
    return false;
}
bool32 update_consecutive_read_stat(knl_session_t *session, buf_ctrl_t *ctrl)
{
    DTC_UB_SCOPE_OR_RETURN(0);
    // TOODO: use UB API to load the lsn and page_id from remote
    uint16 raw_remote_file_id = ctrl->shmem_page_meta->file_id;
    uint32 raw_remote_page_id = ctrl->shmem_page_meta->page_id;
    uint16 raw_local_file_id = ctrl->page_id.file;
    uint32 raw_local_page_id = ctrl->page_id.page;
    // we need to check page_id to make sure this page hasn't been evicted already
    uint64 remote_head_lsn = ctrl->shmem_page_meta->head_lsn;
    if (remote_head_lsn == ctrl->page->lsn && raw_remote_file_id == raw_local_file_id &&
        raw_remote_page_id == raw_local_page_id) {
        ctrl->consecutive_read_count++;
        if (ctrl->consecutive_read_count == READ_COUNT_TRIGGER) {
            return (KNL_NOW(session) - ctrl->consecutive_read_start_time) > READ_THRESHOLD;
        }
    } else {
        ctrl->consecutive_read_count = 0;
        ctrl->consecutive_read_start_time = KNL_NOW(session);
    }
    return false;
}
