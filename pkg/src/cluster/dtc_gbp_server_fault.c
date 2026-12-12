/* Copyright (c) 2026 Huawei Technologies Co., Ltd. All rights reserved.
 * Licensed under Mulan PSL v2.
 *
 * Server-fault support for the GBP shared pools.
 *
 * A peer server that fails leaves the survivor's mapping intact
 * (map_success=true, remote_buf_addr!=NULL, state OPEN) while every access
 * raises SIGBUS.  The generic cm_ub_fault dispatcher turns a guarded access
 * into a recoverable longjmp; this module owns the mode/decision state, the
 * pool probe and the preserving detach of stale local bindings.
 */
#include "knl_cluster_module.h"
#include "dtc_gbp_server_fault.h"
#include "dtc_gbp_recovery.h"
#include "dtc_remote_buffer.h"
#include "dtc_drc.h"
#include "dtc_context.h"
#include "dtc_ub_reclaim.h"
#include "cm_ub_fault.h"
#include "ub_pool_lifecycle.h"
#include "knl_ckpt.h"
#include "knl_buffer.h"
#include "knl_buffer_access.h"
#include "knl_buflatch.h"
#include "dtc_shmem_scn.h"

static uint32 g_gbp_sf_done;

bool32 dtc_gbp_sf_enabled(void)
{
    return g_instance != NULL && g_instance->kernel.attr.enable_gbp && g_instance->kernel.attr.enable_gbp_rc;
}

uint32 dtc_gbp_sf_addr_home(const void *address)
{
    /* Switch-off path: no caller uses the home for anything but the
     * server-fault checks, so skip the pool walk entirely. */
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        return DTC_UB_POOL_NODES;
    }
    if (address == NULL) {
        return DTC_UB_POOL_NODES;
    }
    return dtc_ub_address_node(address);
}

bool32 dtc_gbp_sf_addr_down(const void *address)
{
    uint32 node = dtc_gbp_sf_addr_home(address);
    return node < DTC_UB_POOL_NODES && dtc_ub_pool_is_down(node);
}

bool32 dtc_gbp_sf_is_down(uint32 node)
{
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        return OG_FALSE;
    }
    return node < DTC_UB_POOL_NODES && dtc_ub_pool_is_down(node);
}

void dtc_gbp_sf_mark_down(uint32 node, const char *reason)
{
    if (!dtc_gbp_sf_enabled() || node >= DTC_UB_POOL_NODES || g_instance == NULL ||
        node == (uint32)g_instance->kernel.id) {
        return;
    }
    if (dtc_ub_pool_is_down(node)) {
        return;
    }
    /* Publish the decision before revoking admissions: a thread that already
     * observed the old bit must not be able to re-enter. */
    dtc_ub_pool_set_down(node);
    dtc_ub_scope_revoke(node);
    OG_LOG_RUN_ERR("[GBP-SF] peer pool node=%u marked down: %s; admission revoked, no further dereference",
        node, reason != NULL ? reason : "SIGBUS");
}

status_t dtc_gbp_sf_probe_pool(knl_session_t *session, uint32 node, bool32 *readable)
{
    remote_sga_t *sga = NULL;
    char *base = NULL;
    uintptr_t lo;
    uintptr_t hi;
    cm_ub_guard_frame_t *guard = NULL;

    if (readable == NULL) {
        return OG_ERROR;
    }
    *readable = OG_FALSE;
    if (!dtc_gbp_sf_enabled() || node >= DTC_UB_POOL_NODES || g_instance == NULL ||
        node == (uint32)session->kernel->id) {
        return OG_ERROR;
    }
    sga = &DRC_RES_CTX->remote_sga;
    base = sga->remote_buf_addr[node];
    if (!sga->map_success[node] || base == NULL) {
        OG_LOG_RUN_WAR("[GBP-SF] probe node=%u: no mapping (map_success=%u addr=%p)",
            node, (uint32)sga->map_success[node], (void *)base);
        return OG_SUCCESS;
    }
    lo = (uintptr_t)base;
    hi = lo + (uintptr_t)sga->remote_total_pool_size;
    if (sga->remote_total_pool_size < DTC_UB_POOL_HEADER_BYTES || hi <= lo) {
        return OG_ERROR;
    }
    guard = cm_ub_guard_enter(lo, hi);
    if (guard == NULL) {
        OG_LOG_RUN_ERR("[GBP-SF] probe node=%u: no guard frame available", node);
        return DTC_GBP_GUARD_UNAVAILABLE;
    }
    if (sigsetjmp(guard->jb, 1) != 0) {
        /* The handler disarmed the frame; leave pops it and unwinds nothing. */
        cm_ub_guard_leave();
        OG_LOG_RUN_WAR("[GBP-SF] probe node=%u unreadable: sig=%d code=%d addr=0x%llx (server fault)",
            node, cm_ub_guard_fault_sig(), cm_ub_guard_fault_code(),
            (unsigned long long)cm_ub_guard_fault_addr());
        return OG_SUCCESS;
    }
    ub_pool_header_t *header = (ub_pool_header_t *)base;
    uint64 ready = dtc_ub_control_load(&header->ready);
    uint64 format = header->format;
    uint64 header_bytes = header->header_bytes;
    uint64 owner = header->owner;
    uint64 generation = header->generation;
    cm_ub_guard_leave();
    if (ready != DTC_UB_POOL_READY || format != DTC_UB_POOL_FORMAT ||
        header_bytes != DTC_UB_POOL_HEADER_BYTES || owner != node || generation == 0) {
        OG_LOG_RUN_WAR("[GBP-SF] probe node=%u invalid header: ready=%llu format=%llu bytes=%llu "
            "owner=%llu generation=%llu", node, ready, format, header_bytes, owner, generation);
        return OG_SUCCESS;
    }
    *readable = OG_TRUE;
    OG_LOG_RUN_INF("[GBP-SF] probe node=%u readable generation=%llu: process-crash recovery", node, generation);
    return OG_SUCCESS;
}

/*
 * Read only the durable header of one page into a stack-local control block.
 * A GBP page homed in the dead pool may have been flushed to disk by either
 * node's checkpoint after this node cached its copy; in that case the disk
 * image is strictly newer than the LBP body and must be the recovery base.
 * The read is bounded to the page header/dir validation done by the buffer
 * loader and never touches the dead pool.
 */
static bool32 dtc_gbp_sf_disk_lsn(knl_session_t *session, const buf_ctrl_t *ctrl, uint64 *disk_lsn)
{
    uint32 size = (uint32)sizeof(buf_ctrl_t) + (uint32)(DEFAULT_PAGE_SIZE(session) + OG_MAX_ALIGN_SIZE_4K);
    buf_ctrl_t *tmp = (buf_ctrl_t *)cm_push(session->stack, size);
    bool32 ok = OG_FALSE;

    *disk_lsn = 0;
    if (tmp == NULL) {
        return OG_FALSE;
    }
    *tmp = *ctrl;
    tmp->lock_mode = DRC_LOCK_SHARE;
    tmp->is_edp = 0;
    tmp->is_dirty = 0;
    tmp->is_remote_dirty = 0;
    tmp->disk_expect_lsn = 0;
    tmp->page = (page_head_t *)cm_aligned_buf((char *)tmp + (uint64)sizeof(buf_ctrl_t));
    TO_PAGID_DATA(tmp->page_id, tmp->page->id);
    tmp->page->lsn = 0;
    if (buf_load_page_from_disk(session, tmp, ctrl->page_id) == OG_SUCCESS &&
        IS_SAME_PAGID(AS_PAGID(tmp->page->id), ctrl->page_id) && tmp->page->lsn != 0) {
        *disk_lsn = (uint64)tmp->page->lsn;
        ok = OG_TRUE;
    }
    cm_pop(session->stack);
    return ok;
}

status_t dtc_gbp_sf_detach_ctrl(knl_session_t *session, buf_ctrl_t *ctrl, uint32 home, const char *reason)
{
    remote_page_info_t *meta = NULL;
    uint32 bound_home;
    bool32 dirty;
    bool32 disk_newer = OG_FALSE;

    if (SECUREC_LIKELY(!dtc_gbp_sf_enabled()) || ctrl == NULL) {
        return OG_SUCCESS;
    }
    meta = ctrl->shmem_page_meta;
    if (meta == NULL) {
        return OG_SUCCESS;
    }
    bound_home = dtc_ub_address_node(meta);
    if (home < DTC_UB_POOL_NODES && bound_home != home) {
        return OG_SUCCESS;
    }
    /*
     * A ctrl can outlive the pool mapping that backed its binding: after a
     * peer rejoin the stale address resolves to no locally mapped pool.  The
     * UB guard cannot be armed for such an address either, so every remaining
     * reader would dereference the raw pointer and die on SIGSEGV.  Treat the
     * binding as dead -- exactly like a down pool -- and drop it here instead
     * of returning an error that leaves it in place.  No metadata is read on
     * this path.
     */
    if (bound_home >= DTC_UB_POOL_NODES) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[GBP-SF] detach %u-%u: binding %p resolves to no mapped pool; drop stale binding",
            ctrl->page_id.file, ctrl->page_id.page, (void *)meta);
    } else if (!dtc_ub_pool_is_down(bound_home)) {
        /*
         * A slot in the survivor's own pool may still be bound to an image
         * whose last writer is the dead node.  That writer can never attest or
         * complete the image, so allow retiring the local binding (the shared
         * memory itself stays intact) instead of waiting for it forever.
         */
        if (bound_home != (uint32)g_instance->kernel.id ||
            meta->xlog_owner_node >= DTC_UB_POOL_NODES ||
            !dtc_ub_pool_is_down(meta->xlog_owner_node)) {
            OG_LOG_RUN_ERR("[GBP-SF] detach %u-%u: home %u is not down", ctrl->page_id.file,
                ctrl->page_id.page, bound_home);
            return OG_ERROR;
        }
    }
    /* A reload leader owns a lease that other readers are waiting on; forcing
     * the binding away here would strand them.  Retry after the lease ends. */
    if (ctrl->gbp_reload_in_progress) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[GBP-SF] detach %u-%u pending: reload=%u transfer=%u", ctrl->page_id.file, ctrl->page_id.page,
            (uint32)ctrl->gbp_reload_in_progress, (uint32)ctrl->transfer_status);
        return DTC_GBP_RETRY;
    }
    if (ctrl->transfer_status != BUF_TRANS_NONE) {
        /* Admission is revoked and the home is down, so no remote transfer can
         * ever complete: BUF_TRANS_REL_OWNER is left over when the departed
         * peer was the requester, and BUF_TRANS_TRY_REMOTE can be left behind
         * by a guarded local request that long-jumped out.  Waiting here only
         * turns the page into a 60s replay-wait panic; keep the local image
         * and drop the meaningless transfer marker. */
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[GBP-SF] detach %u-%u: discard stale transfer status=%u", ctrl->page_id.file, ctrl->page_id.page,
            (uint32)ctrl->transfer_status);
        ctrl->transfer_status = BUF_TRANS_NONE;
    }
    int32 s_ref = cm_atomic32_get(&ctrl->gbp_lock_local.s_ref);
    int32 ww_ref = cm_atomic32_get(&ctrl->gbp_lock_local.ww_ref);
    /*
     * A ub_rw_lock is a read-write lock: whoever still holds it (X, an S
     * reference, or the readonly store fence) is guaranteed to hold the
     * latest page image, so this node may declare itself owner.  A page with
     * no surviving lock reference is not authoritative here; leave it to the
     * fault recovery instead of claiming an owner for a possibly stale copy.
     */
    bool32 lock_evidence = (bool32)(ctrl->gbp_lock_mode != DRC_LOCK_NULL || s_ref > 0 || ww_ref > 0 ||
        ctrl->gbp_store_pending != 0);

    if (s_ref != 0 || ww_ref != 0) {
        /* Admission was revoked when the pool died.  Any surviving local ref
         * can no longer be paired with a remote unlock, and a frozen holder
         * would otherwise block replay forever.  Keep only the local page and
         * drop the meaningless counters; later local-only unhold calls no-op. */
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[GBP-SF] detach %u-%u: discard stale refs s_ref=%d ww_ref=%d mode=%u", ctrl->page_id.file,
            ctrl->page_id.page, s_ref, ww_ref, (uint32)ctrl->gbp_lock_mode);
        cm_atomic32_set(&ctrl->gbp_lock_local.s_ref, 0);
        cm_atomic32_set(&ctrl->gbp_lock_local.ww_ref, 0);
    }
    dirty = (bool32)(ctrl->is_dirty || ctrl->is_remote_dirty);
    if (ctrl->page != NULL) {
        uint64 disk_lsn = 0;

        /* The durable image may be ahead of this node's cached shared copy:
         * the other node's checkpoint can have flushed a later version to disk
         * while this ctrl still holds the image it read earlier.  This applies
         * to a clean cached copy too: a clean GBP ctrl only means the shared
         * slot held the latest version, not that the local body matches what
         * the dead home later checkpointed.  Prefer the newer side; only keep
         * the local body when it is at least as new. */
        if (dtc_gbp_sf_disk_lsn(session, ctrl, &disk_lsn) && disk_lsn > (uint64)ctrl->page->lsn) {
            OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[GBP-SF] detach %u-%u: disk image lsn=%llu newer than local lsn=%llu dirty=%u; "
                "reload from disk", ctrl->page_id.file, ctrl->page_id.page, disk_lsn,
                (uint64)ctrl->page->lsn, (uint32)dirty);
            ctrl->is_dirty = OG_FALSE;
            ctrl->is_remote_dirty = OG_FALSE;
            ctrl->is_edp = OG_FALSE;
            /*
             * Leave the durable floor on the ctrl.  Recovery base selection
             * must not fall back to the stale local/shared body for this
             * page, otherwise replay starts from a PCN the redo no longer
             * matches.  gbp_prepare_ctrl() honors the floor on the replay
             * entrance and clears it once a base at/above the floor is in place.
             */
            ctrl->disk_expect_lsn = disk_lsn;
            dirty = OG_FALSE;
            disk_newer = OG_TRUE;
        }
    }
    if (dirty && ctrl->page != NULL && !lock_evidence) {
        /*
         * No surviving lock reference: do not claim ownership for a body that
         * may lag the shared page.  But never discard the LBP image either:
         * it may carry this node's own unflushed, already-acknowledged writes,
         * which no replay of the departed node's redo can reconstruct.  Keep
         * the image and let the fault recovery validate/rebuild from it.
         */
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[GBP-SF] detach %u-%u: no surviving GBP lock (local_dirty=%u remote_dirty=%u "
            "gbp_mode=%u s_ref=%d ww_ref=%d store_pending=%u); keep local image, no owner claim",
            ctrl->page_id.file, ctrl->page_id.page, (uint32)ctrl->is_dirty, (uint32)ctrl->is_remote_dirty,
            (uint32)ctrl->gbp_lock_mode, s_ref, ww_ref, (uint32)ctrl->gbp_store_pending);
    }
    if (dirty && ctrl->page != NULL && lock_evidence) {
        /* The dead home can no longer arbitrate ownership: keep the survivor's
         * dirty image authoritative or a later remaster/disk load overwrites
         * changes that were already acknowledged. */
        status_t status = drc_adopt_gbp_page(session, ctrl->page_id, ctrl->page->lsn);
        if (status == DTC_GBP_RETRY) {
            return status;
        }
        if (status != OG_SUCCESS) {
            /* The page's DRC resource may not exist locally yet (it was mastered
             * by the failed node, or recycled while hot).  Rebuild a private
             * claim, then retry the adopt; without this a replay read of the
             * page retries until its 60s wait turns into a panic. */
            status = drc_rebuild_gbp_page(session, ctrl->page_id, NULL, NULL);
            if (status == OG_SUCCESS) {
                status = drc_adopt_gbp_page(session, ctrl->page_id, ctrl->page->lsn);
            }
            if (status != OG_SUCCESS) {
                OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                    "[GBP-SF] detach %u-%u: cannot claim dirty page, status=%d", ctrl->page_id.file,
                    ctrl->page_id.page, status);
                return status;
            }
        }
        ctrl->lock_mode = DRC_LOCK_EXCLUSIVE;
        ctrl->is_edp = OG_FALSE;
    }
    ctrl->shmem_page_meta = NULL;
    ctrl->shmem_page_addr = NULL;
    ctrl->gbp_slot_generation = 0;
    ctrl->is_in_gbp = OG_FALSE;
    ctrl->is_hot = OG_FALSE;
    ctrl->gbp_store_pending = 0;
    ctrl->gbp_dml_base_lsn = 0;
    ctrl->gbp_store_owner_sid = 0;
    ctrl->gbp_lock_mode = DRC_LOCK_NULL;
    ctrl->force_request = OG_TRUE;
    ctrl->gbp_sf_detached = OG_TRUE;
    if (!disk_newer && ctrl->page != NULL &&
        (dirty || ctrl->load_status == (uint8)BUF_IS_LOADED)) {
        ctrl->load_status = (uint8)BUF_IS_LOADED;
    } else {
        /* A clean ctrl that was still waiting for its GBP load has no valid
         * local image; force the ordinary disk/MES load path.  A disk image
         * newer than the cached body, or a body without X-lock evidence, is
         * rebuilt the same way. */
        ctrl->load_status = (uint8)BUF_LOAD_FAILED;
    }
    if (dirty && ctrl->page != NULL) {
        ctrl->is_dirty = OG_TRUE;
        /*
         * Do not enqueue here: the ctrl may still sit in another session's
         * dirty_pages[] batch, and a direct enqueue would make that session's
         * later batch enqueue trip "dirty page already in ckpt".  The ordinary
         * leave-page/checkpoint path enqueues this dirty image.
         */
    }
    return OG_SUCCESS;
}

bool32 dtc_gbp_sf_local_authority(const buf_ctrl_t *ctrl)
{
    if (!dtc_gbp_sf_enabled() || ctrl == NULL || g_instance == NULL) {
        return OG_FALSE;
    }
    if (ctrl->shmem_page_meta != NULL || ctrl->is_in_gbp) {
        return OG_FALSE;
    }
    /* The local image may only stand in for the missing shared owner when the
     * node has X-lock evidence: a locally dirty image (the X writer) or the
     * cached X lock.  A body without that evidence must not bypass the owner
     * checks. */
    if (ctrl->is_dirty == 0 && ctrl->lock_mode != DRC_LOCK_EXCLUSIVE) {
        return OG_FALSE;
    }
    for (uint32 node = 0; node < DTC_UB_POOL_NODES; node++) {
        if (node != (uint32)g_instance->kernel.id && dtc_ub_pool_is_down(node)) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

status_t dtc_gbp_sf_detach_all(knl_session_t *session, uint32 home)
{
    status_t result = OG_SUCCESS;

    if (SECUREC_LIKELY(!dtc_gbp_sf_enabled())) {
        return OG_ERROR;
    }

    for (uint32 part = 0; part < session->kernel->buf_ctx.buf_set_count; part++) {
        buf_set_t *set = &session->kernel->buf_ctx.buf_set[part];
        for (uint32 slot = 0; slot < set->hwm; slot++) {
            buf_ctrl_t *ctrl = &set->ctrls[slot];
            buf_ctrl_t *latched;
            status_t status;

            if (ctrl->bucket_id == OG_INVALID_ID32 || ctrl->shmem_page_meta == NULL ||
                dtc_ub_address_node(ctrl->shmem_page_meta) != home) {
                continue;
            }
            /* Serialize with readers/writers of this page.  The recovery latch
             * refuses an active/readonly/marked ctrl, so a retry means "still in
             * use" rather than a torn detach. */
            latched = buf_try_latch_gbp_recovery(session, ctrl->page_id, OG_FALSE);
            if (latched != ctrl) {
                result = DTC_GBP_RETRY;
                continue;
            }
            status = dtc_gbp_sf_detach_ctrl(session, ctrl, home, "cleanup scan");
            buf_unlatch(session, latched, OG_TRUE);
            if (status != OG_SUCCESS && result == OG_SUCCESS) {
                result = status;
            }
        }
    }
    return result;
}

/*
 * A slot in the survivor's own pool can still be bound to an image whose last
 * writer was the departed node.  The dead node can no longer attest or complete
 * that image, so foreground reads would wait for its flush forever.  Retire the
 * local binding during cleanup; the local image (or disk) stays authoritative,
 * and a later store re-binds the slot with a fresh version.
 */
status_t dtc_gbp_sf_detach_dead_writer(knl_session_t *session, uint32 dead)
{
    status_t result = OG_SUCCESS;
    uint32 self = (uint32)g_instance->kernel.id;

    if (!dtc_gbp_sf_enabled() || dead >= DTC_UB_POOL_NODES) {
        return OG_ERROR;
    }
    for (uint32 part = 0; part < session->kernel->buf_ctx.buf_set_count; part++) {
        buf_set_t *set = &session->kernel->buf_ctx.buf_set[part];
        for (uint32 slot = 0; slot < set->hwm; slot++) {
            buf_ctrl_t *ctrl = &set->ctrls[slot];
            buf_ctrl_t *latched;
            status_t status;

            if (ctrl->bucket_id == OG_INVALID_ID32 || ctrl->shmem_page_meta == NULL ||
                dtc_ub_address_node(ctrl->shmem_page_meta) != self ||
                ctrl->shmem_page_meta->xlog_owner_node != (uint16)dead) {
                continue;
            }
            latched = buf_try_latch_gbp_recovery(session, ctrl->page_id, OG_FALSE);
            if (latched != ctrl) {
                result = DTC_GBP_RETRY;
                continue;
            }
            status = dtc_gbp_sf_detach_ctrl(session, ctrl, self, "dead writer");
            buf_unlatch(session, latched, OG_TRUE);
            if (status != OG_SUCCESS && result == OG_SUCCESS) {
                result = status;
            }
        }
    }
    return result;
}

bool32 dtc_gbp_sf_remap_needed(uint32 node)
{
    ub_local_state_t state;

    if (!dtc_gbp_sf_enabled() || node >= DTC_UB_POOL_NODES || g_instance == NULL ||
        node == (uint32)g_instance->kernel.id || !dtc_ub_pool_is_down(node)) {
        return OG_FALSE;
    }
    state = dtc_ub_local_state(node);
    return state == UB_LOCAL_UNMAPPED || state == UB_LOCAL_DEALLOCATED;
}

/*
 * Must be called with g_ub_reclaim_lock held: its only caller is
 * dtc_mmap_remote_data_buf_inner(), which runs inside the mapping critical
 * section.  The reset helper is the _locked variant so the non-recursive
 * mutex is not re-acquired (see dtc_ub_server_fault_reset_node_locked).
 */
status_t dtc_gbp_sf_prepare_remap(uint32 node)
{
    if (!dtc_gbp_sf_remap_needed(node)) {
        return OG_ERROR;
    }
    return dtc_ub_server_fault_reset_node_locked(node);
}

status_t dtc_gbp_sf_try_remap(knl_session_t *session, uint32 node)
{
    status_t status;

    (void)session;
    if (!dtc_gbp_sf_remap_needed(node)) {
        return OG_ERROR;
    }
    status = dtc_mmap_remote_data_buf(&DRC_RES_CTX->remote_sga, node);
    if (status == OG_SUCCESS) {
        OG_LOG_RUN_INF("[GBP-SF] node=%u rejoined; new pool mapped on demand", node);
    }
    return status;
}

void dtc_gbp_sf_mark_recovered(uint32 node)
{
    if (SECUREC_LIKELY(!dtc_gbp_sf_enabled())) {
        return;
    }
    if (node < DTC_UB_POOL_NODES) {
        (void)__atomic_fetch_or(&g_gbp_sf_done, 1U << node, __ATOMIC_SEQ_CST);
    }
}

bool32 dtc_gbp_sf_was_recovered(uint32 node)
{
    if (SECUREC_LIKELY(!dtc_gbp_sf_enabled())) {
        return OG_FALSE;
    }
    return node < DTC_UB_POOL_NODES && (__atomic_load_n(&g_gbp_sf_done, __ATOMIC_SEQ_CST) & (1U << node)) != 0;
}

void dtc_gbp_sf_on_pool_mapped(uint32 node)
{
    if (SECUREC_LIKELY(!dtc_gbp_sf_enabled()) || node >= DTC_UB_POOL_NODES) {
        return;
    }
    dtc_ub_pool_clear_down(node);
    (void)__atomic_fetch_and(&g_gbp_sf_done, ~(1U << node), __ATOMIC_SEQ_CST);
    for (uint32 n = 0; n < DTC_UB_POOL_NODES; n++) {
        if (n != (uint32)g_instance->kernel.id && dtc_ub_pool_is_down(n)) {
            /* Another peer is still down: its preserved images must stay. */
            OG_LOG_RUN_INF("[GBP-SF] node=%u rejoined with a new pool generation; admission restored", node);
            return;
        }
    }
    for (uint32 part = 0; part < g_instance->kernel.buf_ctx.buf_set_count; part++) {
        buf_set_t *set = &g_instance->kernel.buf_ctx.buf_set[part];
        for (uint32 slot = 0; slot < set->hwm; slot++) {
            set->ctrls[slot].gbp_sf_detached = OG_FALSE;
        }
    }
    OG_LOG_RUN_INF("[GBP-SF] node=%u rejoined with a new pool generation; admission restored", node);
}

static uint64 dtc_gbp_sf_peer_word(uint32 node, bool32 timeline, bool32 *faulted)
{
    remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
    uint64 retired;
    uintptr_t word;
    cm_ub_guard_frame_t *guard;
    uint64 value;

    *faulted = OG_FALSE;
    if (node >= DTC_UB_POOL_NODES) {
        return 0;
    }
    /* Switch-off path: use exactly the master accessors (same scope handling
     * and the same retired-value fallback); the server-fault path below adds
     * the down check and a guard window on top. */
    if (!dtc_gbp_sf_enabled()) {
        return timeline ? drc_get_node_timeline_id(sga, node) : drc_get_node_flush_lsn(sga, node);
    }
    retired = timeline ? sga->retired_timeline[node] : sga->retired_flush_lsn[node];
    if (!sga->map_success[node] || sga->remote_buf_addr[node] == NULL) {
        return retired;
    }
    if (dtc_ub_pool_is_down(node)) {
        *faulted = OG_TRUE;
        return retired;
    }
    word = (uintptr_t)sga->remote_buf_addr[node] + drc_get_node_flush_lsn_offset(sga);
    if (timeline) {
        word += sizeof(atomic_t);
    }
    guard = cm_ub_guard_enter(CM_UB_PAGE_LO(word), CM_UB_PAGE_HI(word));
    if (guard == NULL) {
        *faulted = OG_TRUE;
        return retired;
    }
    if (sigsetjmp(guard->jb, 1) != 0) {
        cm_ub_guard_leave();
        dtc_gbp_sf_mark_down(node, timeline ? "peer timeline SIGBUS" : "peer flush_lsn SIGBUS");
        *faulted = OG_TRUE;
        return retired;
    }
    value = (uint64)cm_atomic_get((atomic_t *)word);
    cm_ub_guard_leave();
    return value;
}

uint64 dtc_gbp_sf_peer_flush_lsn(uint32 node, bool32 *faulted)
{
    return dtc_gbp_sf_peer_word(node, OG_FALSE, faulted);
}

uint64 dtc_gbp_sf_peer_timeline(uint32 node, bool32 *faulted)
{
    return dtc_gbp_sf_peer_word(node, OG_TRUE, faulted);
}

status_t dtc_gbp_sf_cleanup(knl_session_t *session, uint32 home)
{
    ub_local_state_t state;
    status_t status;

    if (!dtc_gbp_sf_enabled() || home >= DTC_UB_POOL_NODES) {
        return OG_ERROR;
    }
    status = dtc_gbp_sf_detach_all(session, home);
    if (status == OG_SUCCESS) {
        status = dtc_gbp_sf_detach_dead_writer(session, home);
    }
    if (status != OG_SUCCESS) {
        return status;
    }
    if (!dtc_gbp_ckpt_idle()) {
        return DTC_GBP_RETRY;
    }
    /* Stop the SCN commit fanout before the slot disappears with the mapping. */
    shmem_scn_forget_node(home);
    dtc_ub_pool_set_down(home);
    dtc_ub_scope_revoke(home);
    state = dtc_ub_local_state(home);
    if (state == UB_LOCAL_OPEN && !dtc_ub_local_close(home)) {
        return OG_ERROR;
    }
    if (!dtc_ub_local_idle(home)) {
        return DTC_GBP_RETRY;
    }
    state = dtc_ub_local_state(home);
    if (state == UB_LOCAL_DRAINING) {
        dtc_ub_local_seal(home);
    } else if (state != UB_LOCAL_SEALED && state != UB_LOCAL_UNMAPPED && state != UB_LOCAL_DEALLOCATED) {
        OG_LOG_RUN_ERR("[GBP-SF] cleanup node=%u: unexpected local state %u", home, (uint32)state);
        return OG_ERROR;
    }
    status = dtc_ub_server_fault_unmap(home);
    if (status == OG_SUCCESS) {
        OG_LOG_RUN_INF("[GBP-SF] node=%u pool physically unmapped; object retained for rejoin", home);
    }
    return status;
}
