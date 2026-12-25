/* -------------------------------------------------------------------------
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
 */
#include "knl_cluster_module.h"
#include "dtc_gbp_recovery.h"
#include "dtc_gbp_server_fault.h"
#include "cm_ub_fault.h"
#include "dtc_ub_reclaim.h"
#include "dtc_drc.h"
#include "dtc_context.h"
#include "dtc_recovery.h"
#include "dtc_remote_lock.h"
#include "dtc_remote_buffer.h"
#include "knl_buffer_access.h"
#include "knl_buflatch.h"
#include "knl_ckpt.h"
#include "knl_log.h"
#include "cm_malloc.h"

enum {
    GBP_RCY_OFF = 0,
    GBP_RCY_FREEZING,
    GBP_RCY_ANALYSIS,
    GBP_RCY_REPLAY,
    GBP_RCY_READY,
    GBP_RCY_RETIRING,
    GBP_RCY_RETIRED
};
enum {
    GBP_SLOT_CHECKING = 0, GBP_SLOT_READY, GBP_SLOT_PRIVATE, GBP_SLOT_DETACHED,
    GBP_SLOT_REPAIRED, GBP_SLOT_LIVE, GBP_SLOT_RETIRED
};

typedef struct st_gbp_recovery_page {
    page_id_t id;
    remote_page_info_t *meta;
    page_head_t *page;
    ub_rw_lock_t *lock;
    ub_rw_lock_snapshot_t original;
    buf_ctrl_t *shared_ctrl;
    uint32 next;
    uint32 lock_next;
    uint8 home;
    bool8 suspect;
    bool8 pending;
    bool8 analyzed;
    atomic32_t state;
    uint64 required_lsn;
    uint64 base_lsn;
    uint64 recovered_lsn;
    /* First time a survivor-owned LIVE image failed certification; 0 means not retried yet. */
    uint64 retire_retry_start;
} gbp_recovery_page_t;

typedef struct st_gbp_recovery_context {
    atomic32_t phase;
    atomic32_t failed;
    /* Cleared while dtc_gbp_recovery_prepare rewrites the crash context below.
     * Lock-free readers must never certify a page from a zero-initialized or
     * half-updated epoch (a fresh process has self=0 and abort_node=0). */
    atomic32_t ctx_ready;
    uint8 abort_node;
    uint8 self;
    uint64 epoch;
    uint64 abort_timeline;
    uint64 analysis_end_lsn;
    gbp_recovery_page_t *pages;
    uint32 *buckets;
    uint32 *lock_buckets;
    uint32 count;
    uint32 capacity;
    uint32 bucket_count;
    knl_session_t *worker_session;
    thread_t worker;
    bool32 worker_started;
    bool32 normal_leave;
    /* The aborted node's shared pool is no longer backed by a live server.
     * Recovery scans the survivor pool only and finishes with a physical
     * unmap instead of a retire/handoff. */
    bool32 server_fault;
    bool32 timeline_unknown;
    atomic32_t handoff_complete;
    /* Set once every inventory binding of the aborted home is detached and the
     * retired pool object is safe to forget.  Guards the quarantine reset. */
    atomic32_t pool_forgotten;
} gbp_recovery_context_t;

static gbp_recovery_context_t g_gbp_rcy;
static atomic32_t g_gbp_ckpt_refs;
static atomic32_t g_gbp_retire_gate;
static __thread bool32 g_gbp_recovery_worker;

/* The page region starts after a 4 KiB alignment gap. This word survives a DB process exit. */
#define GBP_POOL_NORMAL ((int64)0x4742505200000001ULL)
#define GBP_POOL_QUARANTINED ((int64)0x4742505200000002ULL)
#define GBP_RECOVERY_WAIT_US (60ULL * MICROSECS_PER_SECOND)
/*
 * A page owned by the surviving node can be modified by an ordinary writer
 * while the retire worker scans the inventory.  Its LSN then moves past the
 * last log flush, and for a short window neither the shared image nor the
 * local version bookkeeping is certified.  That is transient, not corruption:
 * flush and re-evaluate instead of failing the whole recovery on the first
 * such page.  Pages owned by the aborted node are quiescent, so their failure
 * remains fatal after this bound.
 */
#define GBP_RCY_SELF_IMAGE_RETRY_US (120ULL * MICROSECS_PER_SECOND)

bool32 dtc_gbp_rc_enabled(void)
{
    return g_instance != NULL && g_instance->kernel.attr.enable_gbp_rc;
}

status_t dtc_gbp_pool_init_guard(char *pool_base)
{
    if (pool_base == NULL || cm_atomic_get((atomic_t *)pool_base) == GBP_POOL_QUARANTINED) {
        OG_LOG_RUN_ERR("[GBP-RCY] shared pool is quarantined by a surviving node; refusing reinitialization");
        return OG_ERROR;
    }
    (void)cm_atomic_set((atomic_t *)pool_base, GBP_POOL_NORMAL);
    return OG_SUCCESS;
}

void dtc_gbp_pool_publish_layout(char *pool_base)
{
    uint64 layout = sizeof(buf_ctrl_t);
    layout = layout * 1099511628211ULL ^ g_dtc->kernel->attr.page_size;
    layout = layout * 1099511628211ULL ^ DRC_GBP_BUF_CTX->buf_set_count;
    layout = layout * 1099511628211ULL ^ g_dtc->profile.remote_data_buf_part_size;
    layout = layout * 1099511628211ULL ^ g_dtc->profile.remote_data_buf_part_align_size;
    (void)cm_atomic_set((atomic_t *)(pool_base + sizeof(atomic_t)), (int64)layout);
}

static uint32 gbp_page_hash(page_id_t id)
{
    return (id.page * 2654435761U + id.file) % g_gbp_rcy.bucket_count;
}

#if USE_ATOMIC_LOCK
static uint32 gbp_lock_hash(const ub_rw_lock_t *lock)
{
    return (uint32)(((uint64)(uintptr_t)lock >> 6) % g_gbp_rcy.bucket_count);
}
#endif

static gbp_recovery_page_t *gbp_find(page_id_t id)
{
    /*
     * A completed recovery keeps its inventory for later readers even though
     * the phase has returned to OFF; only the pre-ANALYSIS phases have no
     * usable inventory to search.
     */
    int32 phase = cm_atomic32_get(&g_gbp_rcy.phase);
    if ((phase != GBP_RCY_OFF && phase < GBP_RCY_ANALYSIS) || g_gbp_rcy.buckets == NULL) {
        return NULL;
    }
    uint32 i = g_gbp_rcy.buckets[gbp_page_hash(id)];
    while (i != OG_INVALID_ID32) {
        gbp_recovery_page_t *p = &g_gbp_rcy.pages[i];
        if (IS_SAME_PAGID(p->id, id)) {
            return p;
        }
        i = p->next;
    }
    return NULL;
}

#if USE_ATOMIC_LOCK
static gbp_recovery_page_t *gbp_find_lock(const ub_rw_lock_t *lock)
{
    uint32 i = g_gbp_rcy.lock_buckets[gbp_lock_hash(lock)];
    while (i != OG_INVALID_ID32) {
        gbp_recovery_page_t *p = &g_gbp_rcy.pages[i];
        if (p->lock == lock) {
            return p;
        }
        i = p->lock_next;
    }
    return NULL;
}
#endif

bool32 dtc_gbp_recovery_active(void)
{
    return SECUREC_UNLIKELY(dtc_gbp_rc_enabled()) && cm_atomic32_get(&g_gbp_rcy.phase) != GBP_RCY_OFF;
}

/* The retired epoch is safe to forget only after the handoff checkpoint, a
 * successful retire pass, the binding cleanup, and local teardown.  The object
 * itself is released by the failed node's next incarnation before it creates
 * a new generation, so for the survivor an unmapped local view is sufficient.
 * Any earlier state must keep the new-reform quarantine. */
static bool32 dtc_gbp_recovery_retired_ready(void)
{
    if (cm_atomic32_get(&g_gbp_rcy.phase) != GBP_RCY_RETIRED ||
        !cm_atomic32_get(&g_gbp_rcy.handoff_complete) ||
        cm_atomic32_get(&g_gbp_rcy.failed) || !cm_atomic32_get(&g_gbp_rcy.pool_forgotten)) {
        return OG_FALSE;
    }
    uint8 home = g_gbp_rcy.abort_node;
    if (home >= DTC_UB_POOL_NODES) {
        return OG_FALSE;
    }
    ub_local_state_t state = dtc_ub_local_state(home);
    return state == UB_LOCAL_UNUSED || state == UB_LOCAL_UNMAPPED || state == UB_LOCAL_DEALLOCATED;
}

/* Drop the post-recovery quarantine so a later reform can initialize a fresh
 * epoch.  Without this, phase stays RETIRED until process exit and every
 * subsequent planned reform (node rejoin / view update) is rejected forever,
 * leaving readers spinning in dtc_read_page's retry loop (dtc_buffer.c:718). */
void dtc_gbp_recovery_reset(void)
{
    if (!dtc_gbp_recovery_retired_ready()) {
        return;
    }
    if (!cm_atomic32_cas(&g_gbp_rcy.phase, GBP_RCY_RETIRED, GBP_RCY_OFF)) {
        return;
    }
    /* Phase can only become RETIRED after gbp_retire_proc left its loop; join
     * it before releasing the session it ran on. */
    if (g_gbp_rcy.worker_started) {
        cm_close_thread(&g_gbp_rcy.worker);
        g_gbp_rcy.worker_started = OG_FALSE;
    }
    if (g_gbp_rcy.worker_session != NULL) {
        g_knl_callback.release_knl_session(g_gbp_rcy.worker_session);
        g_gbp_rcy.worker_session = NULL;
    }
    ub_rw_lock_set_wait_hook(NULL);
    OG_LOG_RUN_INF("[GBP-RCY] epoch=%llu old pool reclaimed; recovery state reset to idle", g_gbp_rcy.epoch);
}

bool32 dtc_gbp_recovery_take_interrupted(void)
{
#if USE_ATOMIC_LOCK
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        return OG_FALSE;
    }
    return ub_rw_lock_take_interrupted();
#else
    return OG_FALSE;
#endif
}

bool32 dtc_gbp_recovery_allocation_allowed(void)
{
    return !dtc_gbp_recovery_active() && dtc_ub_pool_allocation_allowed();
}

bool32 dtc_gbp_recovery_force(page_id_t id)
{
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        return OG_FALSE;
    }
    int32 phase = cm_atomic32_get(&g_gbp_rcy.phase);
    return phase >= GBP_RCY_ANALYSIS && phase <= GBP_RCY_REPLAY && gbp_find(id) != NULL;
}

bool32 dtc_gbp_recovery_keep_local(page_id_t id)
{
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        return OG_FALSE;
    }
    int32 phase = cm_atomic32_get(&g_gbp_rcy.phase);
    if (phase == GBP_RCY_OFF) {
        return OG_FALSE;
    }
    if (phase == GBP_RCY_FREEZING) {
        return OG_TRUE;
    }
    gbp_recovery_page_t *p = gbp_find(id);
    return p != NULL && (phase < GBP_RCY_READY || cm_atomic32_get(&p->state) == GBP_SLOT_LIVE);
}

bool32 dtc_gbp_recovery_readable(knl_session_t *session, page_id_t id)
{
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        return OG_TRUE;
    }
    int32 phase = cm_atomic32_get(&g_gbp_rcy.phase);
    if (phase == GBP_RCY_OFF || phase >= GBP_RCY_READY || g_gbp_recovery_worker) {
        return OG_TRUE;
    }
    if (OGRAC_SESSION_IN_RECOVERY(session) && phase >= GBP_RCY_REPLAY) {
        return OG_TRUE;
    }
    /* Until the inventory is published, gate all GBP-era requests. */
    return phase >= GBP_RCY_ANALYSIS && gbp_find(id) == NULL;
}

bool32 dtc_gbp_ckpt_begin(remote_page_info_t *meta)
{
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        return OG_TRUE;
    }
    DTC_UB_SCOPE_OR_RETURN(OG_FALSE);
    if (meta == NULL) {
        return OG_TRUE;
    }
    uint32 home = dtc_ub_address_node(meta);
    if (home < DTC_UB_POOL_NODES && dtc_ub_pool_is_down(home)) {
        return OG_FALSE;
    }
    (void)cm_atomic32_add(&g_gbp_ckpt_refs, 1);
    int32 phase = cm_atomic32_get(&g_gbp_rcy.phase);
    if ((phase != GBP_RCY_OFF && phase < GBP_RCY_READY) || cm_atomic32_get(&g_gbp_retire_gate)) {
        (void)cm_atomic32_add(&g_gbp_ckpt_refs, -1);
        return OG_FALSE;
    }
    return OG_TRUE;
}

void dtc_gbp_ckpt_end(remote_page_info_t *meta)
{
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        return;
    }
    if (meta != NULL) {
        (void)cm_atomic32_add(&g_gbp_ckpt_refs, -1);
    }
}

bool32 dtc_gbp_ckpt_idle(void)
{
    return cm_atomic32_get(&g_gbp_ckpt_refs) == 0;
}

#if USE_ATOMIC_LOCK
static bool32 gbp_cancel_wait(const ub_rw_lock_t *lock)
{
    int32 phase = cm_atomic32_get(&g_gbp_rcy.phase);
    if (g_gbp_recovery_worker || phase == GBP_RCY_OFF || phase == GBP_RCY_RETIRED) {
        return OG_FALSE;
    }
    if (phase == GBP_RCY_FREEZING) {
        return OG_TRUE;
    }
    if (gbp_find_lock(lock) == NULL) {
        return OG_FALSE;
    }
    /*
     * During ANALYSIS/REPLAY/RETIRING only the aborted node's ownership (X or
     * store fence) may be cancelled.  In RETIRING the retire worker clears it
     * after taking the slot, but it first needs the buffer ctrl latch held by
     * the waiting reader (buf_try_latch_gbp_recovery fails -> DTC_GBP_RETRY).
     * Cancelling the reader releases the latch so the worker can adopt the page
     * and clear the lock; the reader retries afterwards.  A live node's lock
     * must be waited out, otherwise every in-flight store would spuriously
     * cancel readers.
     */
    ub_rw_lock_snapshot_t snapshot;
    if (!ub_rw_lock_read_snapshot(lock, &snapshot)) {
        return OG_FALSE;
    }
    return (snapshot.x_held || snapshot.readonly) && snapshot.x_node == (uint8)g_gbp_rcy.abort_node;
}

static ub_location_t gbp_location(knl_session_t *session)
{
    ub_location_t location = { .node_id = (uint8)session->kernel->id,
        .tid = (int32)cm_get_current_thread_id() };
    return location;
}

static bool32 gbp_take_slot(gbp_recovery_page_t *p, knl_session_t *session)
{
    if (p->lock == NULL) {
        return OG_TRUE;
    }
    ub_location_t location = gbp_location(session);
    return (!g_gbp_rcy.normal_leave && ub_rw_lock_try_recover_x(p->lock, g_gbp_rcy.abort_node, &location)) ||
        ub_rw_lock_try_x(p->lock, &location);
}

static void gbp_release_slot(gbp_recovery_page_t *p, knl_session_t *session)
{
    if (p->lock == NULL) {
        return;
    }
    ub_location_t location = gbp_location(session);
    /* Clear the recovery fence while X still excludes readers and writers. */
    ub_rw_lock_end_page_store(p->lock);
    (void)ub_rw_lock_x_unlock(p->lock, NULL, &location);
}

/*
 * Adopt a recovered page into the local DRC under this node's ownership.  The
 * resource can be absent after remaster cleaned the aborted node's resource
 * table, so rebuild an empty local entry before retrying the adopt instead of
 * failing the whole recovery with an unlogged error.
 */
static status_t gbp_drc_adopt_page(knl_session_t *session, page_id_t id, uint64 lsn)
{
    status_t status = drc_adopt_gbp_page(session, id, lsn);
    if (status == OG_SUCCESS || status == DTC_GBP_RETRY) {
        return status;
    }
    status_t rebuild = drc_rebuild_gbp_page(session, id, NULL, NULL);
    if (rebuild != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[GBP-RCY] rebuild DRC page before adopt failed: page=%u-%u adopt=%d rebuild=%d",
            id.file, id.page, status, rebuild);
        return rebuild;
    }
    status = drc_adopt_gbp_page(session, id, lsn);
    if (status != OG_SUCCESS && status != DTC_GBP_RETRY) {
        OG_LOG_RUN_ERR("[GBP-RCY] adopt DRC page failed: page=%u-%u status=%d", id.file, id.page, status);
    }
    return status;
}

static status_t gbp_index_page(uint32 i)
{
    gbp_recovery_page_t *p = &g_gbp_rcy.pages[i];
    uint32 hash = gbp_page_hash(p->id);
    for (uint32 j = g_gbp_rcy.buckets[hash]; j != OG_INVALID_ID32; j = g_gbp_rcy.pages[j].next) {
        if (IS_SAME_PAGID(g_gbp_rcy.pages[j].id, p->id)) {
            OG_LOG_RUN_ERR("[GBP-RCY] duplicate shared identity %u-%u", p->id.file, p->id.page);
            return OG_ERROR;
        }
    }
    p->next = g_gbp_rcy.buckets[hash];
    g_gbp_rcy.buckets[hash] = i;
    p->lock_next = OG_INVALID_ID32;
    if (p->lock != NULL) {
        hash = gbp_lock_hash(p->lock);
        p->lock_next = g_gbp_rcy.lock_buckets[hash];
        g_gbp_rcy.lock_buckets[hash] = i;
    }
    return OG_SUCCESS;
}

static status_t gbp_slot_is_published(buf_ctrl_t *shared, buf_ctrl_t *ctrls, uint32 capacity,
    buf_bucket_t *buckets, uint32 bucket_count, bool32 *published)
{
    *published = OG_FALSE;
    if (shared->bucket_id == OG_INVALID_ID32) {
        return OG_SUCCESS;
    }
    if (shared->bucket_id >= bucket_count) {
        return OG_ERROR;
    }
    uintptr_t begin = (uintptr_t)ctrls;
    uint64 bytes = (uint64)capacity * sizeof(buf_ctrl_t);
    buf_ctrl_t *entry = buckets[shared->bucket_id].first;
    for (uint32 visited = 0; entry != NULL && visited < capacity; visited++) {
        uintptr_t addr = (uintptr_t)entry;
        if (addr < begin || addr - begin >= bytes || (addr - begin) % sizeof(buf_ctrl_t) != 0) {
            return OG_ERROR;
        }
        if (entry == shared) {
            *published = OG_TRUE;
            return OG_SUCCESS;
        }
        entry = entry->hash_next;
    }
    return entry == NULL ? OG_SUCCESS : OG_ERROR;
}

static status_t gbp_inventory(knl_session_t *session)
{
    remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
    char *local_base = sga->remote_buf_addr[g_gbp_rcy.self];
    for (uint32 home = 0; home < 2; home++) {
        char *base = sga->remote_buf_addr[home];
        if (base == NULL || !sga->map_success[home]) {
            OG_LOG_RUN_ERR("[GBP-RCY] UB pool %u is unavailable; process-crash recovery requires both mappings", home);
            return OG_ERROR;
        }
        for (uint32 part = 0; part < DRC_GBP_BUF_CTX->buf_set_count; part++) {
            buf_set_t *set = &DRC_GBP_BUF_CTX->buf_set[part];
            remote_page_info_t *metas = (remote_page_info_t *)(base + (set->meta_buf - local_base));
            buf_ctrl_t *ctrls = (buf_ctrl_t *)(base + ((char *)set->ctrls - local_base));
            buf_bucket_t *buckets = (buf_bucket_t *)(base + ((char *)set->buckets - local_base));
            for (uint32 slot = 0; slot < set->capacity; slot++) {
                remote_page_info_t *meta = &metas[slot];
                page_head_t *page = (page_head_t *)(base + (set->page_buf - local_base) +
                    (uint64)slot * gbp_page_slot_size(DEFAULT_PAGE_SIZE(session)));
                uint64 lock_offset = drc_get_dist_lck_offset(sga) + drc_gbp_lock_offset(part, set->capacity, slot);
                ub_rw_lock_t *lock = (ub_rw_lock_t *)(base + lock_offset);
                ub_rw_lock_snapshot_t snapshot;
                (void)ub_rw_lock_read_snapshot(lock, &snapshot);
                if (!g_gbp_rcy.normal_leave) {
                    (void)ub_rw_lock_recover_abort_node(lock, g_gbp_rcy.abort_node, UB_RW_RECOVER_S_ONLY);
                }
                /* Unallocated slots have no compound binding. Do not interpret zero-filled metadata as page 0-0. */
                buf_ctrl_t *shared = &ctrls[slot];
                if (shared->page != page || shared->shmem_page_addr != page ||
                    shared->shmem_page_meta != meta || shared->bucket_id == OG_INVALID_ID32 || !shared->is_hot) {
                    if ((snapshot.x_held || snapshot.readonly) && snapshot.x_node == g_gbp_rcy.abort_node) {
                        OG_LOG_RUN_ERR("[GBP-RCY] ambiguous allocated slot home=%u part=%u slot=%u", home, part, slot);
                        return OG_ERROR;
                    }
                    continue;
                }
                if (IS_INVALID_PAGID(shared->page_id) || g_gbp_rcy.count == g_gbp_rcy.capacity) {
                    return OG_ERROR;
                }
                /* Slot bytes can outlive their old process/binding. Only the current hash
                 * directory publishes a route; retained identity fields alone are insufficient. */
                bool32 published;
                if (gbp_slot_is_published(shared, ctrls, set->capacity, buckets, set->bucket_num,
                    &published) != OG_SUCCESS) {
                    OG_LOG_RUN_ERR("[GBP-RCY] invalid GBP bucket chain home=%u part=%u slot=%u", home, part, slot);
                    return OG_ERROR;
                }
                if (!published) {
                    if (!g_gbp_rcy.normal_leave) {
                        (void)ub_rw_lock_recover_abort_node(lock, g_gbp_rcy.abort_node, UB_RW_RECOVER_ALL);
                    }
                    continue;
                }
                if (page_compress(session, shared->page_id) || DATAFILE_GET(session, shared->page_id.file)->in_memory) {
                    OG_LOG_RUN_ERR("[GBP-RCY] compressed/in-memory GBP page is not supported: %u-%u",
                        shared->page_id.file, shared->page_id.page);
                    return OG_ERROR;
                }
                gbp_recovery_page_t *p = &g_gbp_rcy.pages[g_gbp_rcy.count++];
                p->id = shared->page_id;
                p->meta = meta;
                p->page = page;
                p->lock = lock;
                p->home = (uint8)home;
                p->original = snapshot;
                p->shared_ctrl = shared;
                p->suspect = snapshot.x_held && snapshot.x_node == g_gbp_rcy.abort_node;
                p->pending = snapshot.readonly && snapshot.x_node == g_gbp_rcy.abort_node;
                OG_RETURN_IFERR(gbp_index_page(g_gbp_rcy.count - 1));
            }
        }
    }
    /* Cross-check every survivor binding, including NULL DRC modes and bindings whose old slot
     * has already been recycled. Such stale bindings get a private-base recovery entry. */
    for (uint32 part = 0; part < session->kernel->buf_ctx.buf_set_count; part++) {
        buf_set_t *set = &session->kernel->buf_ctx.buf_set[part];
        for (uint32 slot = 0; slot < set->hwm; slot++) {
            buf_ctrl_t *ctrl = &set->ctrls[slot];
            if (ctrl->bucket_id == OG_INVALID_ID32 || ctrl->shmem_page_meta == NULL) {
                continue;
            }
            buf_bucket_t *bucket = buf_find_bucket(session, ctrl->page_id);
            cm_spin_lock(&bucket->lock, NULL);
            page_id_t id = ctrl->page_id;
            remote_page_info_t *meta = ctrl->shmem_page_meta;
            page_head_t *page = ctrl->shmem_page_addr;
            bool32 bound = ctrl->bucket_id != OG_INVALID_ID32 && meta != NULL;
            cm_spin_unlock(&bucket->lock);
            if (!bound) {
                continue;
            }
            bool32 found = OG_FALSE;
            for (uint32 i = g_gbp_rcy.buckets[gbp_page_hash(id)]; i != OG_INVALID_ID32;
                i = g_gbp_rcy.pages[i].next) {
                gbp_recovery_page_t *p = &g_gbp_rcy.pages[i];
                if (IS_SAME_PAGID(p->id, id)) {
                    if (p->meta != meta || p->page != page) {
                        OG_LOG_RUN_ERR("[GBP-RCY] survivor binding conflicts with shared slot %u-%u", id.file, id.page);
                        return OG_ERROR;
                    }
                    found = OG_TRUE;
                    break;
                }
            }
            if (found) {
                continue;
            }
            if (g_gbp_rcy.count == g_gbp_rcy.capacity) {
                uint32 capacity = g_gbp_rcy.capacity * 2;
                if (capacity <= g_gbp_rcy.capacity) {
                    return OG_ERROR;
                }
                gbp_recovery_page_t *pages = realloc(g_gbp_rcy.pages, (size_t)capacity * sizeof(*pages));
                if (pages == NULL) {
                    return OG_ERROR;
                }
                memset(pages + g_gbp_rcy.capacity, 0, (size_t)(capacity - g_gbp_rcy.capacity) * sizeof(*pages));
                g_gbp_rcy.pages = pages;
                g_gbp_rcy.capacity = capacity;
            }
            gbp_recovery_page_t *p = &g_gbp_rcy.pages[g_gbp_rcy.count++];
            p->id = id;
            p->home = OG_INVALID_ID8;
            p->suspect = OG_TRUE;
            OG_RETURN_IFERR(gbp_index_page(g_gbp_rcy.count - 1));
        }
    }
    return OG_SUCCESS;
}

/*
 * Server-fault recovery never dereferences the aborted pool.  The timeline
 * that certifies abort-owned images is therefore derived from copies that
 * already live on the survivor: shared slots of the survivor pool written by
 * the aborted node, local ctrl version records, or the cached DRC retired
 * timeline.  Without a trustworthy timeline no abort-owned image is accepted.
 */
static uint64 gbp_sf_timeline_from_self_pool(void)
{
    remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
    char *base = sga->remote_buf_addr[g_gbp_rcy.self];
    uint64 timeline = 0;

    if (base == NULL || !sga->map_success[g_gbp_rcy.self]) {
        return 0;
    }
    for (uint32 part = 0; part < DRC_GBP_BUF_CTX->buf_set_count; part++) {
        buf_set_t *set = &DRC_GBP_BUF_CTX->buf_set[part];
        remote_page_info_t *metas = (remote_page_info_t *)(base + (set->meta_buf - base));
        for (uint32 slot = 0; slot < set->capacity; slot++) {
            remote_page_info_t *meta = &metas[slot];
            uint64 candidate;
            if (meta->xlog_owner_node != g_gbp_rcy.abort_node) {
                continue;
            }
            candidate = remote_page_info_get_timeline_id(meta) & 0xFFFFFFFFFFFFULL;
            if (candidate == 0) {
                continue;
            }
            if (timeline != 0 && timeline != candidate) {
                OG_LOG_RUN_ERR("[GBP-SF] conflicting abort timelines in survivor pool: %llu vs %llu",
                    timeline, candidate);
                return 0;
            }
            timeline = candidate;
        }
    }
    return timeline;
}

static uint64 gbp_sf_timeline_from_local(knl_session_t *session)
{
    uint64 timeline = 0;

    for (uint32 part = 0; part < session->kernel->buf_ctx.buf_set_count; part++) {
        buf_set_t *set = &session->kernel->buf_ctx.buf_set[part];
        for (uint32 slot = 0; slot < set->hwm; slot++) {
            buf_ctrl_t *ctrl = &set->ctrls[slot];
            uint64 candidate;
            if (!ctrl->gbp_version_valid || ctrl->gbp_version_owner != g_gbp_rcy.abort_node) {
                continue;
            }
            candidate = ctrl->gbp_version_timeline & 0xFFFFFFFFFFFFULL;
            if (candidate == 0) {
                continue;
            }
            if (timeline != 0 && timeline != candidate) {
                OG_LOG_RUN_ERR("[GBP-SF] conflicting abort timelines in local ctrls: %llu vs %llu",
                    timeline, candidate);
                return 0;
            }
            timeline = candidate;
        }
    }
    return timeline;
}

static status_t gbp_sf_capture_abort_timeline(knl_session_t *session, remote_sga_t *sga)
{
    uint64 timeline = sga->retired_timeline[g_gbp_rcy.abort_node] & 0xFFFFFFFFFFFFULL;
    if (timeline == 0) {
        timeline = gbp_sf_timeline_from_self_pool();
    }
    if (timeline == 0) {
        timeline = gbp_sf_timeline_from_local(session);
    }
    g_gbp_rcy.abort_timeline = timeline;
    g_gbp_rcy.timeline_unknown = (timeline == 0);
    if (timeline == 0) {
        OG_LOG_RUN_WAR("[GBP-SF] no trustworthy timeline for aborted node %u; "
            "abort-owned shared/local images will not be certified", (uint32)g_gbp_rcy.abort_node);
    } else {
        OG_LOG_RUN_INF("[GBP-SF] abort timeline=%llu derived without reading the dead pool", timeline);
    }
    return OG_SUCCESS;
}

/*
 * Survivor-pool-only inventory.  A slot is polluted when the aborted node
 * still owns a lock/readonly/fence bit or when its payload was last published
 * by the aborted node.  Abort S/WW presence bits are cleared in place (they
 * cannot be released by their dead owner); X/fence takeover happens later
 * through gbp_take_slot().  Slots unrelated to the aborted node are left
 * untouched and need no recovery entry.
 */
static status_t gbp_sf_inventory(knl_session_t *session)
{
    remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
    char *base = sga->remote_buf_addr[g_gbp_rcy.self];
    char *local_base = base;
    uint32 abort_bit = 1U << g_gbp_rcy.abort_node;

    if (base == NULL || !sga->map_success[g_gbp_rcy.self]) {
        OG_LOG_RUN_ERR("[GBP-SF] survivor pool is not mapped");
        return OG_ERROR;
    }
    for (uint32 part = 0; part < DRC_GBP_BUF_CTX->buf_set_count; part++) {
        buf_set_t *set = &DRC_GBP_BUF_CTX->buf_set[part];
        remote_page_info_t *metas = (remote_page_info_t *)(base + (set->meta_buf - local_base));
        buf_ctrl_t *ctrls = (buf_ctrl_t *)(base + ((char *)set->ctrls - local_base));
        buf_bucket_t *buckets = (buf_bucket_t *)(base + ((char *)set->buckets - local_base));
        for (uint32 slot = 0; slot < set->capacity; slot++) {
            remote_page_info_t *meta = &metas[slot];
            page_head_t *page = (page_head_t *)(base + (set->page_buf - local_base) +
                (uint64)slot * gbp_page_slot_size(DEFAULT_PAGE_SIZE(session)));
            uint64 lock_offset = drc_get_dist_lck_offset(sga) + drc_gbp_lock_offset(part, set->capacity, slot);
            ub_rw_lock_t *lock = (ub_rw_lock_t *)(base + lock_offset);
            ub_rw_lock_snapshot_t snapshot;
            buf_ctrl_t *shared = &ctrls[slot];
            bool32 abort_lock;
            bool32 published;

            (void)ub_rw_lock_read_snapshot(lock, &snapshot);
            if (!g_gbp_rcy.normal_leave) {
                (void)ub_rw_lock_recover_abort_node(lock, g_gbp_rcy.abort_node, UB_RW_RECOVER_S_ONLY);
            }
            if (shared->page != page || shared->shmem_page_addr != page ||
                shared->shmem_page_meta != meta || shared->bucket_id == OG_INVALID_ID32 || !shared->is_hot) {
                continue;
            }
            if (gbp_slot_is_published(shared, ctrls, set->capacity, buckets, set->bucket_num, &published) !=
                OG_SUCCESS) {
                OG_LOG_RUN_ERR("[GBP-SF] invalid GBP bucket chain part=%u slot=%u", part, slot);
                return OG_ERROR;
            }
            if (!published) {
                continue;
            }
            abort_lock = ((snapshot.s_bitmap & abort_bit) != 0) || ((snapshot.ww_bitmap & abort_bit) != 0) ||
                (snapshot.x_held && snapshot.x_node == g_gbp_rcy.abort_node) ||
                (snapshot.readonly && snapshot.x_node == g_gbp_rcy.abort_node);
            if (!abort_lock && meta->xlog_owner_node != g_gbp_rcy.abort_node) {
                continue;
            }
            if (IS_INVALID_PAGID(shared->page_id) || g_gbp_rcy.count == g_gbp_rcy.capacity) {
                return OG_ERROR;
            }
            if (page_compress(session, shared->page_id) || DATAFILE_GET(session, shared->page_id.file)->in_memory) {
                OG_LOG_RUN_ERR("[GBP-SF] compressed/in-memory GBP page is not supported: %u-%u",
                    shared->page_id.file, shared->page_id.page);
                return OG_ERROR;
            }
            gbp_recovery_page_t *p = &g_gbp_rcy.pages[g_gbp_rcy.count++];
            p->id = shared->page_id;
            p->meta = meta;
            p->page = page;
            p->lock = lock;
            p->home = (uint8)g_gbp_rcy.self;
            p->original = snapshot;
            p->shared_ctrl = shared;
            p->suspect = (snapshot.x_held && snapshot.x_node == g_gbp_rcy.abort_node);
            p->pending = (snapshot.readonly && snapshot.x_node == g_gbp_rcy.abort_node);
            OG_RETURN_IFERR(gbp_index_page(g_gbp_rcy.count - 1));
        }
    }
    OG_LOG_RUN_INF("[GBP-SF] survivor inventory: epoch=%llu abort=%u entries=%u abort_timeline=%llu",
        g_gbp_rcy.epoch, (uint32)g_gbp_rcy.abort_node, g_gbp_rcy.count, g_gbp_rcy.abort_timeline);
    return OG_SUCCESS;
}
#endif

#if USE_ATOMIC_LOCK
static status_t gbp_capture_abort_timeline(knl_session_t *session, remote_sga_t *sga)
{
    uint8 node = g_gbp_rcy.abort_node;
    if (!sga->map_success[node] || sga->remote_buf_addr[node] == NULL) {
        return OG_ERROR;
    }
    /* The peer publishes its incarnation in its own SGA at startup. This node's
     * cached core control page can predate a peer join/restart. The quarantined,
     * still-accessible peer SGA is authoritative for the pages being recovered. */
    bool32 tl_fault = OG_FALSE;
    uint64 timeline = dtc_gbp_sf_peer_timeline(node, &tl_fault);
    if (tl_fault) {
        OG_LOG_RUN_ERR("[GBP-RCY] aborted pool timeline read faulted; retry as server fault");
        return OG_ERROR;
    }
    if (timeline == OG_INVALID_ID64 || (timeline & 0xFFFFFFFFFFFFULL) == 0) {
        OG_LOG_RUN_ERR("[GBP-RCY] aborted node %u has invalid UB timeline %llu", (uint32)node, timeline);
        return OG_ERROR;
    }
    g_gbp_rcy.abort_timeline = timeline & 0xFFFFFFFFFFFFULL;
    return OG_SUCCESS;
}
#endif

status_t dtc_gbp_recovery_prepare(knl_session_t *session, reform_info_t *info)
{
    if (!dtc_gbp_rc_enabled() || info->full_restart) {
        return OG_SUCCESS;
    }
    instance_list_t *leaving = &info->reform_list[REFORM_LIST_LEAVE];
    if (leaving->inst_id_count == 1 && leaving->inst_id_list[0] == session->kernel->id &&
        info->reform_list[REFORM_LIST_ABORT].inst_id_count == 0) {
        return OG_SUCCESS;
    }
    if (dtc_gbp_recovery_active()) {
        /* The quarantine must cover only an in-flight retire/reclaim.  Once the
         * old pool has been handed off, detached and locally unmapped (the
         * failed node releases the old object before its next generation),
         * allow the next reform to initialize a fresh epoch instead of
         * rejecting it until process exit (which would wedge every later
         * join/view-update reform and hang every reader waiting for its
         * remaster). */
        dtc_gbp_recovery_reset();
    }
    if (dtc_gbp_recovery_active()) {
        /* A retried reform may arrive before the previous server-fault epoch
         * reached its cleanup.  There is no retire worker to join and the new
         * prepare rebuilds the inventory from scratch; drop the unfinished
         * epoch instead of wedging every later reform behind it. */
        if (g_gbp_rcy.server_fault) {
            OG_LOG_RUN_WAR("[GBP-SF] aborting unfinished server-fault epoch %llu for a new reform",
                g_gbp_rcy.epoch);
            cm_atomic32_set(&g_gbp_rcy.phase, GBP_RCY_OFF);
        }
    }
    if (dtc_gbp_recovery_active()) {
        OG_LOG_RUN_ERR("[GBP-RCY] old pool epoch %llu is quarantined; a new reform cannot reinitialize it",
            g_gbp_rcy.epoch);
        return OG_ERROR;
    }
    /*
     * A completed epoch's inventory certifies local images only while the failed
     * node stays departed.  When that node rejoins, its new incarnation publishes
     * into the same GBP slots with live-certified versions; keeping the old
     * certificates would make the GBP reload path discard those newer shared
     * images and republish the stale local lineage over them, dropping the
     * rejoined node's active ITLs (invalid itl / undo page mismatch).  Retire the
     * certification before the new view takes effect.
     */
    {
        instance_list_t *joining = &info->reform_list[REFORM_LIST_JOIN];
        bool32 abort_rejoins = OG_FALSE;
        for (uint8 i = 0; i < joining->inst_id_count; i++) {
            if (joining->inst_id_list[i] == g_gbp_rcy.abort_node) {
                abort_rejoins = OG_TRUE;
                break;
            }
        }
        if (abort_rejoins && (cm_atomic32_get(&g_gbp_rcy.ctx_ready) || g_gbp_rcy.epoch != 0)) {
            OG_LOG_RUN_INF("[GBP-RCY] abort node %u rejoins: retire epoch=%llu image certification",
                (uint32)g_gbp_rcy.abort_node, g_gbp_rcy.epoch);
            cm_atomic32_set(&g_gbp_rcy.ctx_ready, 0);
            g_gbp_rcy.epoch = 0;
        }
    }
    instance_list_t *aborts = &info->reform_list[REFORM_LIST_ABORT];
    bool32 normal_leave = aborts->inst_id_count == 0 &&
        info->reform_list[REFORM_LIST_LEAVE].inst_id_count == 1;
    if (normal_leave) {
        aborts = &info->reform_list[REFORM_LIST_LEAVE];
        if (aborts->inst_id_list[0] == session->kernel->id) {
            return OG_SUCCESS;
        }
    }
    if (aborts->inst_id_count == 0) {
        return OG_SUCCESS;
    }
#if !USE_ATOMIC_LOCK
    OG_LOG_RUN_ERR("[GBP-RCY] process-crash recovery requires USE_ATOMIC_LOCK");
    return OG_ERROR;
#else
    if (!DB_IS_PRIMARY(&session->kernel->db) || g_dtc->profile.node_count != 2 || aborts->inst_id_count != 1 ||
        session->kernel->id >= 2 || aborts->inst_id_list[0] >= 2 ||
        info->master_id != session->kernel->id || aborts->inst_id_list[0] == session->kernel->id) {
        OG_LOG_RUN_ERR("[GBP-RCY] first version requires one survivor and one aborted node");
        return OG_ERROR;
    }
    remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
    /* A later view-update reform can still carry the same aborted node after the
     * first process-crash recovery retired every binding and reclaimed (unmapped
     * and deallocated) the old pool.  There is no shared pool left to quarantine
     * and no binding left to recover; failing here wedges the reform in a retry
     * loop and hangs every foreground reader waiting for its remaster. */
    uint8 abort_node = (uint8)aborts->inst_id_list[0];
    ub_local_state_t abort_state = dtc_ub_local_state(abort_node);
    if (!sga->map_success[abort_node] || sga->remote_buf_addr[abort_node] == NULL ||
        abort_state == UB_LOCAL_UNMAPPED || abort_state == UB_LOCAL_DEALLOCATED || abort_state == UB_LOCAL_UNUSED) {
        OG_LOG_RUN_WAR("[GBP-RCY] abort node %u pool already reclaimed (map_success=%u addr=%p state=%u); "
            "skip GBP recovery for this reform", (uint32)abort_node, (uint32)sga->map_success[abort_node],
            sga->remote_buf_addr[abort_node], (uint32)abort_state);
        return OG_SUCCESS;
    }
    if (dtc_gbp_sf_was_recovered(abort_node) && !dtc_ub_pool_is_down(abort_node)) {
        /* The server-fault recovery already completed and the node rejoined with
         * a new pool generation.  This reform must not quarantine that pool or
         * treat its empty slots as crash inventory. */
        OG_LOG_RUN_INF("[GBP-SF] abort node %u rejoined after server-fault recovery; skip GBP recovery",
            (uint32)abort_node);
        return OG_SUCCESS;
    }
    /*
     * Distinguish a process crash (shared memory survived) from a server
     * failure (every access raises SIGBUS).  The probe itself is guarded; an
     * unreadable or already-down pool selects survivor-only recovery.
     */
    bool32 server_fault = dtc_gbp_sf_is_down(abort_node);
    if (!server_fault) {
        bool32 readable = OG_FALSE;
        status_t probe_status = dtc_gbp_sf_probe_pool(session, abort_node, &readable);
        if (probe_status == DTC_GBP_GUARD_UNAVAILABLE) {
            OG_LOG_RUN_ERR("[GBP-RCY] no guard frame for the aborted pool probe");
            return OG_ERROR;
        }
        if (probe_status != OG_SUCCESS) {
            return probe_status;
        }
        if (!readable) {
            dtc_gbp_sf_mark_down(abort_node, "reform probe unreadable");
            server_fault = OG_TRUE;
        }
    }
    /* Unpublish the old epoch before touching any field.  Otherwise a reader that
     * lost the peer between the view update and phase=FREEZING can certify a page
     * with a zero-initialized or half-updated context. */
    cm_atomic32_set(&g_gbp_rcy.ctx_ready, 0);
    g_gbp_rcy.normal_leave = normal_leave;
    cm_atomic32_set(&g_gbp_rcy.handoff_complete, 0);
    cm_atomic32_set(&g_gbp_rcy.pool_forgotten, 0);
    g_gbp_rcy.count = 0;
    g_gbp_rcy.analysis_end_lsn = 0;
    cm_atomic32_set(&g_gbp_rcy.failed, 0);
    g_gbp_rcy.self = (uint8)session->kernel->id;
    g_gbp_rcy.abort_node = aborts->inst_id_list[0];
    g_gbp_rcy.epoch = info->trigger_version;
    g_gbp_rcy.server_fault = server_fault;
    g_gbp_rcy.timeline_unknown = OG_FALSE;
    if (server_fault) {
        /* Never touch the dead pool: no quarantine word, no timeline read. */
        OG_LOG_RUN_WAR("[GBP-SF] server-fault recovery: epoch=%llu abort=%u; survivor-only inventory",
            g_gbp_rcy.epoch, (uint32)g_gbp_rcy.abort_node);
        OG_RETURN_IFERR(gbp_sf_capture_abort_timeline(session, sga));
    } else {
        if (!sga->map_success[g_gbp_rcy.abort_node] || sga->remote_buf_addr[g_gbp_rcy.abort_node] == NULL ||
            cm_atomic_get((atomic_t *)(sga->remote_buf_addr[g_gbp_rcy.abort_node] + sizeof(atomic_t))) !=
                cm_atomic_get((atomic_t *)(sga->remote_buf_addr[g_gbp_rcy.self] + sizeof(atomic_t))) ||
            !cm_atomic_cas((atomic_t *)sga->remote_buf_addr[g_gbp_rcy.abort_node], GBP_POOL_NORMAL,
                GBP_POOL_QUARANTINED)) {
            OG_LOG_RUN_ERR("[GBP-RCY] aborted UB pool cannot be quarantined");
            return OG_ERROR;
        }
        OG_RETURN_IFERR(gbp_capture_abort_timeline(session, sga));
    }
    cm_atomic32_set(&g_gbp_rcy.phase, GBP_RCY_FREEZING);
    /* Publish the epoch after self/abort/timeline are final.  analysis_end_lsn is
     * finalized by dtc_gbp_recovery_analysis_done, but admit is phase-gated until
     * this recovery completes, so no reader can observe the intermediate zero. */
    cm_atomic32_set(&g_gbp_rcy.ctx_ready, 1);
    ub_rw_lock_set_wait_hook(gbp_cancel_wait);
    uint64 capacity = 0;
    for (uint32 i = 0; i < DRC_GBP_BUF_CTX->buf_set_count; i++) {
        capacity += (uint64)DRC_GBP_BUF_CTX->buf_set[i].capacity * 2;
    }
    if (capacity == 0 || capacity > (OG_INVALID_ID32 - 1) / 2) {
        return OG_ERROR;
    }
    g_gbp_rcy.capacity = (uint32)capacity;
    g_gbp_rcy.bucket_count = (uint32)capacity * 2 + 1;
    g_gbp_rcy.pages = (gbp_recovery_page_t *)calloc((size_t)capacity, sizeof(gbp_recovery_page_t));
    g_gbp_rcy.buckets = (uint32 *)malloc((size_t)g_gbp_rcy.bucket_count * sizeof(uint32));
    g_gbp_rcy.lock_buckets = (uint32 *)malloc((size_t)g_gbp_rcy.bucket_count * sizeof(uint32));
    if (g_gbp_rcy.pages == NULL || g_gbp_rcy.buckets == NULL || g_gbp_rcy.lock_buckets == NULL) {
        return OG_ERROR;
    }
    for (uint32 i = 0; i < g_gbp_rcy.bucket_count; i++) {
        g_gbp_rcy.buckets[i] = OG_INVALID_ID32;
        g_gbp_rcy.lock_buckets[i] = OG_INVALID_ID32;
    }
    if (server_fault) {
        OG_RETURN_IFERR(gbp_sf_inventory(session));
    } else {
        OG_RETURN_IFERR(gbp_inventory(session));
    }
    /* Drain completions that acquired a pin before the gate was installed. */
    date_t drain_start = cm_monotonic_now();
    while (!dtc_gbp_ckpt_idle()) {
        OG_RETVALUE_IFTRUE(rc_reform_cancled(), OG_ERROR);
        if ((uint64)(cm_monotonic_now() - drain_start) > GBP_RECOVERY_WAIT_US) {
            OG_LOG_RUN_ERR("[GBP-RCY] checkpoint callback drain timed out");
            return OG_ERROR;
        }
        cm_sleep(1);
    }
    for (uint32 i = 0; i < g_gbp_rcy.count; i++) {
        /* No live callback can own a mark now. Do not turn a claim target into a flushed LSN. */
        if (g_gbp_rcy.pages[i].meta == NULL) {
            continue;
        }
        uint64 state = gbp_ckpt_get_state(g_gbp_rcy.pages[i].meta);
        if (gbp_ckpt_state_is_marked(state)) {
            (void)gbp_ckpt_cas_state(g_gbp_rcy.pages[i].meta, state, 0);
        }
    }
    if (normal_leave) {
        bool32 fl_fault = OG_FALSE;
        g_gbp_rcy.analysis_end_lsn = dtc_gbp_sf_peer_flush_lsn(g_gbp_rcy.abort_node, &fl_fault);
        if (fl_fault) {
            OG_LOG_RUN_ERR("[GBP-RCY] aborted pool flush lsn read faulted; retry as server fault");
            return OG_ERROR;
        }
        cm_atomic32_set(&g_gbp_rcy.phase, GBP_RCY_READY);
    } else {
        cm_atomic32_set(&g_gbp_rcy.phase, GBP_RCY_ANALYSIS);
    }
    return OG_SUCCESS;
#endif
}

status_t dtc_gbp_recovery_rebuild(knl_session_t *session)
{
    if (!dtc_gbp_recovery_active()) {
        return OG_SUCCESS;
    }
    for (uint32 i = 0; i < g_gbp_rcy.count; i++) {
        gbp_recovery_page_t *p = &g_gbp_rcy.pages[i];
        OG_RETURN_IFERR(drc_rebuild_gbp_page(session, p->id, p->meta, p->page));
    }
    return OG_SUCCESS;
}

bool32 dtc_gbp_recovery_log_covered(remote_page_info_t *meta, uint64 lsn)
{
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        return OG_FALSE;
    }
    /*
     * OFF means the recovery completed: the analysis cursor, abort timeline
     * and inventory certificates stay valid and must keep covering post-
     * recovery reads.  Rejecting OFF here made every shared image look
     * uncertified after recovery and sent readers to wait for the dead peer.
     */
    int32 phase = cm_atomic32_get(&g_gbp_rcy.phase);
    if (meta == NULL || (phase != GBP_RCY_OFF && phase < GBP_RCY_REPLAY) ||
        !cm_atomic32_get(&g_gbp_rcy.ctx_ready) || g_gbp_rcy.epoch == 0) {
        return OG_FALSE;
    }
    page_id_t id = { .file = meta->file_id, .page = meta->page_id };
    gbp_recovery_page_t *p = gbp_find(id);
    if (p == NULL || p->meta != meta) {
        return OG_FALSE;
    }
    if (meta->xlog_owner_node == GBP_LOG_OWNER_RECOVERED) {
        return cm_atomic32_get(&p->state) == GBP_SLOT_REPAIRED && lsn <= p->recovered_lsn &&
            remote_page_info_get_timeline_id(meta) == (g_gbp_rcy.epoch & 0xFFFFFFFFFFFFULL);
    }
    if (meta->xlog_owner_node == g_gbp_rcy.abort_node) {
        /* A server-fault recovery may have no trustworthy abort timeline; an
         * image owned by that node then has no coverage certificate at all. */
        if (g_gbp_rcy.abort_timeline == 0) {
            return OG_FALSE;
        }
        return remote_page_info_get_timeline_id(meta) == g_gbp_rcy.abort_timeline &&
            lsn <= g_gbp_rcy.analysis_end_lsn;
    }
    if (meta->xlog_owner_node == g_gbp_rcy.self) {
        return remote_page_info_get_timeline_id(meta) ==
            (g_instance->kernel.db.ctrl.core.instance_timeline_id[g_gbp_rcy.self] & 0xFFFFFFFFFFFFULL) &&
            lsn <= drc_get_node_flush_lsn(&DRC_RES_CTX->remote_sga, g_gbp_rcy.self);
    }
    return OG_FALSE;
}

bool32 dtc_gbp_recovery_private(buf_ctrl_t *ctrl)
{
    if (!dtc_gbp_rc_enabled()) {
        return OG_FALSE;
    }
    gbp_recovery_page_t *p = gbp_find(ctrl->page_id);
    return p != NULL && cm_atomic32_get(&p->state) == GBP_SLOT_PRIVATE;
}

#if USE_ATOMIC_LOCK
static bool32 gbp_valid_image(knl_session_t *session, page_head_t *page, page_id_t id)
{
    uint32 size = DEFAULT_PAGE_SIZE(session);
    if (PAGE_SIZE(*page) != size || !IS_SAME_PAGID(AS_PAGID(page->id), id) || !CHECK_PAGE_PCN(page) ||
        PAGE_IS_HARD_DAMAGE(page)) {
        return OG_FALSE;
    }
    if (g_cks_level != CKS_FULL) {
        return OG_TRUE;
    }
    /* page_verify_checksum temporarily replaces the checksum field. Never invoke it on a
     * shared image under S: every write to a GBP image must remain inside X. */
    page_head_t *copy = (page_head_t *)malloc(size);
    if (copy == NULL) {
        return OG_FALSE;
    }
    memcpy(copy, page, size);
    bool32 valid = page_verify_checksum(copy, size);
    free(copy);
    return valid;
}

static bool32 gbp_valid_shared(knl_session_t *session, gbp_recovery_page_t *p)
{
    bool32 repaired = cm_atomic32_get(&p->state) == GBP_SLOT_REPAIRED && p->meta != NULL &&
        (p->meta->xlog_owner_node == GBP_LOG_OWNER_RECOVERED || p->meta->xlog_owner_node == g_gbp_rcy.self);
    return (!p->suspect || repaired) && p->meta != NULL && p->meta->lock_ptr == (uint64)(uintptr_t)p->lock &&
        p->meta->file_id == p->id.file && p->meta->page_id == p->id.page &&
        p->meta->head_lsn == *gbp_tail_ptr_from_page(p->page, DEFAULT_PAGE_SIZE(session)) &&
        p->meta->head_lsn == p->page->lsn && gbp_valid_image(session, p->page, p->id) &&
        dtc_gbp_recovery_log_covered(p->meta, p->page->lsn);
}

static bool32 gbp_valid_local_origin(knl_session_t *session, gbp_recovery_page_t *p, buf_ctrl_t *ctrl)
{
    if (!ctrl->gbp_version_valid || ctrl->gbp_version_lsn != ctrl->page->lsn) {
        return OG_FALSE;
    }
    uint16 origin = ctrl->gbp_version_owner;
    uint64 timeline = ctrl->gbp_version_timeline & 0xFFFFFFFFFFFFULL;
    if (origin == g_gbp_rcy.abort_node) {
        return g_gbp_rcy.abort_timeline != 0 && timeline == g_gbp_rcy.abort_timeline &&
            ctrl->page->lsn <= g_gbp_rcy.analysis_end_lsn;
    }
    if (origin == g_gbp_rcy.self) {
        return timeline == (session->kernel->db.ctrl.core.instance_timeline_id[g_gbp_rcy.self] &
            0xFFFFFFFFFFFFULL) && ctrl->page->lsn <= drc_get_node_flush_lsn(&DRC_RES_CTX->remote_sga, g_gbp_rcy.self);
    }
    return origin == GBP_LOG_OWNER_RECOVERED && ctrl->page->lsn <= p->recovered_lsn &&
        timeline == (g_gbp_rcy.epoch & 0xFFFFFFFFFFFFULL);
}

/*
 * BUF_LOAD_FAILED/BUF_NEED_LOAD are load-arbitration/ownership-migration states, not proof
 * that the local image is missing.  During the failed node's departure the buffer layer can
 * leave a dirty ctrl with a valid, version-certified image in one of these states; a PCR
 * master request then waits forever for a load that no one owns.  The caller holds the page
 * latch, so validate the image and its provenance before restoring the loaded state;
 * otherwise both the replay/prepare path and the retire path reject a healthy recovery base.
 */
static bool32 gbp_restore_loaded_status(knl_session_t *session, gbp_recovery_page_t *p, buf_ctrl_t *ctrl)
{
    if ((ctrl->load_status != (uint8)BUF_LOAD_FAILED && ctrl->load_status != (uint8)BUF_NEED_LOAD) ||
        ctrl->page == NULL) {
        return OG_FALSE;
    }
    if (!gbp_valid_image(session, ctrl->page, p->id) || !gbp_valid_local_origin(session, p, ctrl)) {
        return OG_FALSE;
    }
    ctrl->load_status = (uint8)BUF_IS_LOADED;
    return OG_TRUE;
}

/*
 * A page published to GBP at commit can be one log-flush group ahead of the writer's durable
 * redo.  If that writer dies, the shared image can never be certified: the recovery analysis
 * ends before its LSN.  Waiting for the peer flush then blocks every reader while the peer is
 * gone, and those readers keep the page latch busy so the retire worker cannot adopt the page.
 *
 * The survivor usually still holds an older LBP image that is covered by its own flush (or by
 * the aborted node's analyzed redo).  When that image also satisfies the recovery demand
 * (page_lsn >= required_lsn), restore the load-arbitration state and let the caller use the LBP
 * image instead of installing the uncertified shared version.  The caller must hold the page
 * latch; the retire worker later adopts the page and discards the shared suffix.
 *
 * The page's home (the GBP pool that currently hosts it) is irrelevant here: the aborted
 * writer may have published a page owned by the survivor pool, which is exactly the round-8
 * live home=self case.  Provenance is what certifies the image, so accept every inventory
 * state that can still carry a certified local version and let gbp_valid_local_origin()
 * decide whether the image is covered.
 */
bool32 dtc_gbp_recovery_try_local_image(knl_session_t *session, buf_ctrl_t *ctrl)
{
    if (session == NULL || SECUREC_LIKELY(!dtc_gbp_rc_enabled()) || ctrl == NULL || ctrl->page == NULL ||
        ctrl->shmem_page_meta == NULL || !cm_atomic32_get(&g_gbp_rcy.ctx_ready) || g_gbp_rcy.epoch == 0) {
        return OG_FALSE;
    }
    /* required_lsn and analysis_end_lsn are only final once ANALYSIS completes.
     * Serving an image before that could accept one that misses redo still in
     * the failed node's log.  Foreground accesses simply wait for REPLAY.
     * OFF means this recovery already completed successfully: the certified
     * inventory is still the right base and must stay usable, otherwise a
     * later read of an uncertified shared suffix would wait for a peer that
     * will never return. */
    int32 phase = cm_atomic32_get(&g_gbp_rcy.phase);
    if (phase != GBP_RCY_OFF && phase < GBP_RCY_REPLAY) {
        return OG_FALSE;
    }
    /*
     * A reload leader must be able to fall back to the certified local image
     * for the very attempt that opened the reload; otherwise it bails here,
     * waits for the departed peer, and the retry opens the same reload again.
     * Followers still wait for their leader.
     */
    if (ctrl->gbp_store_pending ||
        (ctrl->gbp_reload_in_progress && ctrl->gbp_reload_sid != session->id) || ctrl->is_readonly) {
        return OG_FALSE;
    }
    /*
     * An already-loaded local image can be the certified recovery base too.
     * An uncertified shared suffix must not replace it just because the GBP
     * load path was entered; the image/provenance/required_lsn checks below
     * still decide whether it may be served.
     */
    if (ctrl->load_status != (uint8)BUF_LOAD_FAILED && ctrl->load_status != (uint8)BUF_NEED_LOAD &&
        ctrl->load_status != (uint8)BUF_IS_LOADED) {
        return OG_FALSE;
    }
    gbp_recovery_page_t *p = gbp_find(ctrl->page_id);
    uint32 state = (p != NULL) ? (uint32)cm_atomic32_get(&p->state) : 0;
    if (p == NULL || p->meta != ctrl->shmem_page_meta || p->suspect ||
        (state != GBP_SLOT_LIVE && state != GBP_SLOT_READY && state != GBP_SLOT_REPAIRED)) {
        return OG_FALSE;
    }
    uint32 meta_home = dtc_ub_address_node(p->meta);
    if (meta_home < DTC_UB_POOL_NODES && dtc_ub_pool_is_down(meta_home)) {
        /* The inventory metadata itself lives in a dead (possibly unmapped)
         * pool; such bindings must already have been detached by cleanup. */
        return OG_FALSE;
    }
    /*
     * Do not bypass a departed owner's GBP lock: the foreground wait path is
     * what invokes gbp_cancel_wait() for it, and without that cancellation the
     * retire worker can never take the slot.  Let the normal path run first.
     */
    ub_rw_lock_snapshot_t snapshot;
    if (p->lock != NULL && ub_rw_lock_read_snapshot(p->lock, &snapshot) &&
        (snapshot.x_held || snapshot.readonly) && snapshot.x_node == (uint8)g_gbp_rcy.abort_node) {
        return OG_FALSE;
    }
    /* If the shared version is already covered, the normal path must keep using it. */
    if (dtc_gbp_recovery_log_covered(p->meta, p->meta->head_lsn)) {
        return OG_FALSE;
    }
    if (!gbp_valid_image(session, ctrl->page, p->id) || !gbp_valid_local_origin(session, p, ctrl) ||
        ctrl->page->lsn < p->required_lsn) {
        return OG_FALSE;
    }
    ctrl->load_status = (uint8)BUF_IS_LOADED;
    return OG_TRUE;
}

/*
 * A foreground access to an inventory page must not wait for the normal GBP
 * load gates while holding the page latch.  Those gates are closed for the
 * whole recovery (the departed peer's flush and departure admission), and the
 * retire worker needs the same latch in X mode to finish the handoff.  When a
 * certified local image is not available, make the foreground caller release
 * the latch and retry; the recovery worker then owns the page and can make
 * progress.  Recovery sessions and the retire/analysis workers keep the
 * normal path.
 */
bool32 dtc_gbp_recovery_foreground_defer(knl_session_t *session, buf_ctrl_t *ctrl)
{
#if USE_ATOMIC_LOCK
    if (session == NULL || SECUREC_LIKELY(!dtc_gbp_rc_enabled()) || ctrl == NULL || g_gbp_recovery_worker ||
        OGRAC_SESSION_IN_RECOVERY(session) || !dtc_gbp_recovery_active()) {
        return OG_FALSE;
    }
    gbp_recovery_page_t *p = gbp_find(ctrl->page_id);
    if (p == NULL || p->meta != ctrl->shmem_page_meta) {
        return OG_FALSE;
    }
    /* A shared image already covered by the analyzed redo can be loaded through
     * the ordinary path; only the uncertified suffix must wait for retire. */
    if (dtc_gbp_recovery_log_covered(p->meta, p->meta->head_lsn)) {
        return OG_FALSE;
    }
    /*
     * The normal GBP wait path owns gbp_cancel_wait() for abort-node ownership.
     * Yielding here would skip that hook and leave an X/readonly fence that the
     * retire worker can never take a slot on, so let the foreground path run and
     * cancel the departed owner first.
     */
    ub_rw_lock_snapshot_t snapshot;
    if (p->lock != NULL && ub_rw_lock_read_snapshot(p->lock, &snapshot) &&
        (snapshot.x_held || snapshot.readonly) && snapshot.x_node == (uint8)g_gbp_rcy.abort_node) {
        return OG_FALSE;
    }
    return OG_TRUE;
#else
    (void)session;
    (void)ctrl;
    return OG_FALSE;
#endif
}

/*
 * After process-crash recovery, a page can remain bound to a GBP meta whose log owner is the
 * dead peer.  Waiting for that peer's flush is a dead end once recovery is complete.  The page
 * is safe to serve when recovery certified it (inventory READY/LIVE/REPAIRED) or when its local
 * version proves it is covered by the survivor.  For an inventory page still bound to the
 * survivor pool, lazily replace the stale owner with a RECOVERED certificate so later reads
 * take the fast path too.  The caller holds the page latch; the GBP lock is held whenever
 * gbp_lock_mode is not NULL, which serializes the meta update with stores.
 */
bool32 dtc_gbp_recovery_admit_departed_peer(knl_session_t *session, buf_ctrl_t *ctrl, uint64 page_lsn)
{
    if (session == NULL || SECUREC_LIKELY(!dtc_gbp_rc_enabled()) || ctrl == NULL ||
        ctrl->shmem_page_meta == NULL || dtc_gbp_recovery_active() || RC_REFORM_IN_PROGRESS) {
        return OG_FALSE;
    }
    /* The crash context is rewritten by dtc_gbp_recovery_prepare.  Never certify from a
     * zero-initialized or half-updated epoch: a fresh process has self=0, abort_node=0
     * and analysis_end_lsn=0, which made the aborted node's version look self-owned
     * when a reader lost the peer just as the next recovery was starting. */
    if (!cm_atomic32_get(&g_gbp_rcy.ctx_ready)) {
        return OG_FALSE;
    }
    uint8 self = g_gbp_rcy.self;
    uint8 abort_node = g_gbp_rcy.abort_node;
    uint64 abort_timeline = g_gbp_rcy.abort_timeline;
    uint64 analysis_end_lsn = g_gbp_rcy.analysis_end_lsn;
    uint64 epoch = g_gbp_rcy.epoch;
    if (epoch == 0 || self != (uint8)session->kernel->id || abort_node == self) {
        return OG_FALSE;
    }
    remote_page_info_t *meta = ctrl->shmem_page_meta;
    uint32 depart_home = dtc_ub_address_node(meta);
    uint16 depart_owner = OG_INVALID_ID16;
    if (depart_home < DTC_UB_POOL_NODES && dtc_ub_pool_is_down(depart_home)) {
        return OG_FALSE;
    }
    {
        bool32 guarded = (bool32)(depart_home < DTC_UB_POOL_NODES &&
            depart_home != (uint32)session->kernel->id);
        bool32 fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(meta), CM_UB_OBJ_HI(meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                return OG_FALSE;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                fault = OG_TRUE;
            }
        }
        if (fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(depart_home, "departed peer admit SIGBUS");
            return OG_FALSE;
        }
        depart_owner = meta->xlog_owner_node;
    }
    if (depart_owner != abort_node) {
        return OG_FALSE;
    }
    gbp_recovery_page_t *p = gbp_find(ctrl->page_id);
    bool32 certified = OG_FALSE;
    if (p != NULL && p->meta == meta && p->page != NULL) {
        uint32 state = (uint32)cm_atomic32_get(&p->state);
        if ((state == GBP_SLOT_READY || state == GBP_SLOT_LIVE || state == GBP_SLOT_REPAIRED) &&
            gbp_valid_image(session, p->page, p->id) && page_lsn <= p->page->lsn) {
            certified = OG_TRUE;
            if (ctrl->gbp_lock_mode != DRC_LOCK_NULL) {
                remote_page_info_set_timeline_id(meta, epoch);
                meta->xlog_owner_node = GBP_LOG_OWNER_RECOVERED;
                p->recovered_lsn = p->page->lsn;
                cm_atomic32_set(&p->state, GBP_SLOT_REPAIRED);
                if (ctrl->page->lsn <= p->page->lsn) {
                    ctrl->gbp_version_owner = GBP_LOG_OWNER_RECOVERED;
                    ctrl->gbp_version_timeline = epoch;
                    ctrl->gbp_version_lsn = ctrl->page->lsn;
                    ctrl->gbp_version_valid = OG_TRUE;
                }
            }
        }
    }
    if (!certified) {
        /* A binding created after the inventory snapshot is admitted only when its
         * provenance is covered by this recovery. */
        if (remote_page_info_get_timeline_id(meta) == abort_timeline &&
            page_lsn <= analysis_end_lsn) {
            certified = OG_TRUE;
        } else if (page_lsn == ctrl->page->lsn &&
                   ctrl->load_status == (uint8)BUF_IS_LOADED && ctrl->gbp_version_valid) {
            /* The checks below describe ctrl->page.  The caller installs the shared
             * page at page_lsn over it, so they may only vouch for that exact
             * version; otherwise a valid local image would admit a newer, possibly
             * unflushed peer version that its provenance does not cover. */
            uint64 timeline = ctrl->gbp_version_timeline & 0xFFFFFFFFFFFFULL;
            if (ctrl->gbp_version_owner == abort_node &&
                timeline == abort_timeline &&
                ctrl->gbp_version_lsn == ctrl->page->lsn &&
                ctrl->page->lsn <= analysis_end_lsn) {
                certified = OG_TRUE;
            } else if (ctrl->gbp_version_owner == self &&
                timeline == (session->kernel->db.ctrl.core.instance_timeline_id[self] &
                    0xFFFFFFFFFFFFULL) &&
                ctrl->gbp_version_lsn == ctrl->page->lsn &&
                ctrl->page->lsn <= drc_get_node_flush_lsn(&DRC_RES_CTX->remote_sga, self)) {
                certified = OG_TRUE;
            } else if (ctrl->gbp_version_owner == GBP_LOG_OWNER_RECOVERED &&
                timeline == (epoch & 0xFFFFFFFFFFFFULL)) {
                certified = OG_TRUE;
            }
        }
    }
    if (certified) {
    }
    return certified;
}

/* A completed, certified prefix remains included while a live writer changes the same LBP page.
 * This reads only version bookkeeping, never a concurrently modified page payload. */
static bool32 gbp_live_copy_covers(knl_session_t *session, gbp_recovery_page_t *p, uint64 required)
{
    buf_bucket_t *bucket = buf_find_bucket(session, p->id);
    cm_spin_lock(&bucket->lock, NULL);
    buf_ctrl_t *ctrl = buf_find_from_bucket(bucket, p->id);
    bool32 covered = OG_FALSE;
    if (ctrl != NULL && ctrl->shmem_page_meta == p->meta && !ctrl->gbp_reload_in_progress) {
        int32 seq = cm_atomic32_get(&ctrl->gbp_version_seq);
        uint64 lsn = ctrl->gbp_version_lsn;
        uint64 timeline = ctrl->gbp_version_timeline & 0xFFFFFFFFFFFFULL;
        uint16 owner = ctrl->gbp_version_owner;
        bool32 valid = ctrl->gbp_version_valid;
        if (!(seq & 1) && valid && lsn >= required && seq == cm_atomic32_get(&ctrl->gbp_version_seq)) {
            covered = (owner == g_gbp_rcy.abort_node && timeline == g_gbp_rcy.abort_timeline &&
                lsn <= g_gbp_rcy.analysis_end_lsn) ||
                (owner == g_gbp_rcy.self && timeline ==
                    (session->kernel->db.ctrl.core.instance_timeline_id[g_gbp_rcy.self] & 0xFFFFFFFFFFFFULL) &&
                    lsn <= drc_get_node_flush_lsn(&DRC_RES_CTX->remote_sga, g_gbp_rcy.self));
        }
    }
    cm_spin_unlock(&bucket->lock);
    return covered;
}

/* Validate an untouched image under S, folding into the survivor's existing S reference if present.
 * Taking local X here would create an OPEN dependency for old readers waiting on transaction state. */
static bool32 gbp_check_shared_with_s(knl_session_t *session, gbp_recovery_page_t *p)
{
    ub_rw_lock_local_t temporary = {0};
    ub_rw_lock_local_t *local = &temporary;
    buf_bucket_t *bucket = buf_find_bucket(session, p->id);
    cm_spin_lock(&bucket->lock, NULL);
    buf_ctrl_t *ctrl = buf_find_from_bucket(bucket, p->id);
    if (ctrl != NULL) {
        if (ctrl->shmem_page_meta != p->meta) {
            cm_spin_unlock(&bucket->lock);
            return OG_FALSE;
        }
        ctrl->ref_num++;
        local = &ctrl->gbp_lock_local;
    }
    cm_spin_unlock(&bucket->lock);
    ub_location_t location = gbp_location(session);
    bool32 acquired = ub_rw_lock_try_s(p->lock, &location, local);
    bool32 valid = acquired && gbp_valid_shared(session, p);
    if (valid) {
        if (!g_gbp_rcy.normal_leave) {
            (void)ub_rw_lock_recover_abort_node(p->lock, g_gbp_rcy.abort_node, UB_RW_RECOVER_ALL);
        }
    }
    if (acquired) {
        (void)ub_rw_lock_s_unlock_local(p->lock, NULL, &location, local);
    }
    if (ctrl != NULL) {
        cm_spin_lock(&bucket->lock, NULL);
        ctrl->ref_num--;
        cm_spin_unlock(&bucket->lock);
    }
    return valid;
}

/*
 * An untouched inventory page can still hold a complete, self-consistent image
 * whose version provenance is no longer certified (for example a slot last
 * written by the peer's previous incarnation).  When the durable disk page is
 * empty/uninitialized and this recovery has no redo for the page, that shared
 * body is the only surviving copy; adopt it as a base and let the handoff
 * checkpoint persist it instead of failing the recovery.
 */
static bool32 gbp_try_uncertified_shared_base(knl_session_t *session, gbp_recovery_page_t *p,
    buf_ctrl_t *ctrl)
{
    if (SECUREC_UNLIKELY(g_gbp_rcy.server_fault) || p->analyzed || p->suspect || p->pending ||
        p->home >= DTC_UB_POOL_NODES || p->meta == NULL || p->page == NULL ||
        p->meta->lock_ptr != (uint64)(uintptr_t)p->lock ||
        p->meta->file_id != p->id.file || p->meta->page_id != p->id.page ||
        p->meta->head_lsn == 0) {
        return OG_FALSE;
    }
    if (dtc_ub_pool_is_down(p->home)) {
        return OG_FALSE;
    }
    uint64 tail_lsn = 0;
    bool32 copy_fault = OG_FALSE;
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        guard = cm_ub_guard_enter(CM_UB_PAGE_LO(p->page),
            CM_UB_PAGE_HI((uintptr_t)p->page + DEFAULT_PAGE_SIZE(session) - 1));
        if (guard == NULL) {
            return OG_FALSE;
        }
        if (sigsetjmp(guard->jb, 1) != 0) {
            cm_ub_guard_leave();
            guard = NULL;
            copy_fault = OG_TRUE;
        }
        if (!copy_fault) {
            errno_t err = memcpy_s(ctrl->page, DEFAULT_PAGE_SIZE(session), p->page, DEFAULT_PAGE_SIZE(session));
            knl_securec_check(err);
            tail_lsn = *gbp_tail_ptr_from_page(ctrl->page, DEFAULT_PAGE_SIZE(session));
        }
    }
    if (copy_fault) {
        dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
        dtc_gbp_sf_mark_down(p->home, "GBP recovery stale shared base SIGBUS");
        return OG_FALSE;
    }
    if (ctrl->page->lsn != p->meta->head_lsn || tail_lsn != p->meta->head_lsn ||
        !gbp_valid_image(session, ctrl->page, p->id)) {
        return OG_FALSE;
    }
    ctrl->gbp_version_valid = OG_FALSE;
    ctrl->gbp_version_lsn = 0;
    OG_LOG_RUN_WAR("[GBP-RCY] recovered page %u-%u from uncertified shared image: lsn=%llu pcn=%u",
        (uint32)p->id.file, (uint32)p->id.page, p->meta->head_lsn, (uint32)ctrl->page->pcn);
    return OG_TRUE;
}

static status_t gbp_prepare_ctrl(knl_session_t *session, gbp_recovery_page_t *p, buf_ctrl_t *ctrl, uint8 options,
    bool32 honor_disk_floor)
{
    /*
     * Replay may re-enter a page it changed and left earlier in the same replay
     * group: buf_leave_page() marks it is_readonly and the pin is cleared only
     * at group end.  buf_try_latch_gbp_recovery() already allows that self-held
     * readonly pin; applying the same rule here prevents spinning on our own
     * pin until the 60s replay wait timeout.  Foreign readonly pins still wait.
     */
    bool32 self_readonly = (bool32)(ctrl->is_readonly && ctrl->latch.xsid == session->id);
    if (ctrl->gbp_store_pending || ctrl->gbp_reload_in_progress || (ctrl->is_readonly && !self_readonly) ||
        ctrl->is_marked ||
        cm_atomic32_get(&ctrl->gbp_lock_local.s_ref) != 0 ||
        cm_atomic32_get(&ctrl->gbp_lock_local.ww_ref) != 0 || !dtc_gbp_ckpt_idle()) {
        return DTC_GBP_RETRY;
    }
    if (cm_atomic32_get(&p->state) == GBP_SLOT_PRIVATE) {
        (void)gbp_restore_loaded_status(session, p, ctrl);
        if (honor_disk_floor && ctrl->disk_expect_lsn != 0 &&
            ctrl->disk_expect_lsn > (uint64)ctrl->page->lsn) {
            /* Same server-fault floor as below: never keep a body older than
             * the durable image the detach proved. */
            ctrl->gbp_version_valid = OG_FALSE;
            ctrl->load_status = (uint8)BUF_LOAD_FAILED;
        }
        bool32 image_valid = (ctrl->page != NULL) && gbp_valid_image(session, ctrl->page, p->id);
        if (ctrl->load_status != BUF_IS_LOADED) {
            status_t load_status = buf_load_page_from_disk(session, ctrl, p->id);
            if (load_status != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[GBP-RCY] private page %u-%u disk reload failed: status=%d",
                    p->id.file, p->id.page, load_status);
                return load_status;
            }
            image_valid = gbp_valid_image(session, ctrl->page, p->id);
            if (!image_valid) {
                OG_LOG_RUN_ERR("[GBP-RCY] private page %u-%u invalid image after disk reload: size=%u lsn=%llu",
                    p->id.file, p->id.page, (uint32)PAGE_SIZE(*ctrl->page), (uint64)ctrl->page->lsn);
                return OG_ERROR;
            }
            ctrl->load_status = BUF_IS_LOADED;
            ctrl->lock_mode = DRC_LOCK_EXCLUSIVE;
            ctrl->gbp_version_valid = OG_FALSE;
            ctrl->gbp_version_lsn = 0;
        } else if (!honor_disk_floor && !image_valid) {
            /*
             * before_publish sees pages prepared earlier in this recovery.  A
             * page prepared NO_READ during replay may still hold the zeroed
             * placeholder with load_status already IS_LOADED; reload a valid
             * durable base when no local dirty update would be lost, otherwise
             * report the exact page/slot state instead of failing silently.
             */
            if (ctrl->is_dirty || ctrl->is_remote_dirty) {
                OG_LOG_RUN_ERR("[GBP-RCY] invalid dirty private page %u-%u: lsn=%llu size=%u",
                    p->id.file, p->id.page, (uint64)ctrl->page->lsn, (uint32)PAGE_SIZE(*ctrl->page));
                return OG_ERROR;
            }
            status_t load_status = buf_load_page_from_disk(session, ctrl, p->id);
            if (load_status != OG_SUCCESS) {
                return load_status;
            }
            if (!gbp_valid_image(session, ctrl->page, p->id)) {
                OG_LOG_RUN_ERR("[GBP-RCY] private page %u-%u invalid image after reload: size=%u lsn=%llu",
                    p->id.file, p->id.page, (uint32)PAGE_SIZE(*ctrl->page), (uint64)ctrl->page->lsn);
                return OG_ERROR;
            }
            ctrl->load_status = BUF_IS_LOADED;
            ctrl->lock_mode = DRC_LOCK_EXCLUSIVE;
            ctrl->gbp_version_valid = OG_FALSE;
            ctrl->gbp_version_lsn = 0;
            status_t adopt_status = gbp_drc_adopt_page(session, p->id, ctrl->page->lsn);
            if (adopt_status != OG_SUCCESS) {
                return adopt_status;
            }
        }
        if (honor_disk_floor && ctrl->disk_expect_lsn != 0 &&
            ctrl->page->lsn >= ctrl->disk_expect_lsn) {
            ctrl->disk_expect_lsn = 0;
        }
        return OG_SUCCESS;
    }
    if (!gbp_take_slot(p, session)) {
        return DTC_GBP_RETRY;
    }
    (void)gbp_restore_loaded_status(session, p, ctrl);
    uint64 local_base_lsn = ctrl->page->lsn;
    uint32 local_base_pcn = ctrl->page->pcn;
    bool32 local_image_valid = ctrl->load_status == BUF_IS_LOADED && gbp_valid_image(session, ctrl->page, p->id);
    bool32 local_origin_valid = ctrl->load_status == BUF_IS_LOADED && gbp_valid_local_origin(session, p, ctrl);
    bool32 local_valid = local_image_valid && local_origin_valid;
    bool32 shared_valid = gbp_valid_shared(session, p);
    if (shared_valid && (!local_valid || p->page->lsn > ctrl->page->lsn)) {
        errno_t err = memcpy_s(ctrl->page, DEFAULT_PAGE_SIZE(session), p->page, DEFAULT_PAGE_SIZE(session));
        knl_securec_check(err);
        (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
        ctrl->gbp_version_owner = p->meta->xlog_owner_node;
        ctrl->gbp_version_timeline = remote_page_info_get_timeline_id(p->meta);
        ctrl->gbp_version_lsn = ctrl->page->lsn;
        ctrl->gbp_version_valid = OG_TRUE;
        (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
        local_valid = OG_TRUE;
    }
    /*
     * A dirty survivor page is still a valid recovery base when its local
     * image is valid and its LSN is already covered by this node's log
     * flush.  local_origin_valid can be false only because a normal writer
     * advanced the page after the last certified version was recorded
     * (version_lsn < page->lsn).  Certify that durable suffix instead of
     * aborting the whole recovery; redo replay still covers failed-node
     * records up to required_lsn.
     */
    if (!local_valid && local_image_valid && (ctrl->is_dirty || ctrl->is_remote_dirty) &&
        ctrl->gbp_version_valid && ctrl->gbp_version_owner == g_gbp_rcy.self &&
        (ctrl->gbp_version_timeline & 0xFFFFFFFFFFFFULL) ==
            (session->kernel->db.ctrl.core.instance_timeline_id[g_gbp_rcy.self] & 0xFFFFFFFFFFFFULL)) {
        uint64 self_flush = drc_get_node_flush_lsn(&DRC_RES_CTX->remote_sga, g_gbp_rcy.self);
        if (ctrl->page->lsn > self_flush) {
            gbp_release_slot(p, session);
            return DTC_GBP_RETRY;
        }
        (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
        ctrl->gbp_version_owner = g_gbp_rcy.self;
        ctrl->gbp_version_timeline =
            session->kernel->db.ctrl.core.instance_timeline_id[g_gbp_rcy.self] & 0xFFFFFFFFFFFFULL;
        ctrl->gbp_version_lsn = ctrl->page->lsn;
        ctrl->gbp_version_valid = OG_TRUE;
        (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
        local_valid = OG_TRUE;
    }
    /*
     * Server-fault floor: dtc_gbp_sf_detach_ctrl() leaves the durable disk LSN
     * in disk_expect_lsn when it proves the cached body is older than the disk
     * image.  Replaying from that body would start at a PCN the redo no longer
     * matches, so honor the floor here.  Only the replay entrance asks for
     * this; the retire path keeps its historical image selection.
     */
    bool32 disk_floor_forced = OG_FALSE;
    if (honor_disk_floor && ctrl->disk_expect_lsn != 0) {
        if (shared_valid && p->page != NULL && p->page->lsn >= ctrl->disk_expect_lsn) {
            /* The shared image already covers the durable floor. */
            ctrl->disk_expect_lsn = 0;
        } else if (ctrl->disk_expect_lsn > (uint64)ctrl->page->lsn) {
            if (!ctrl->is_dirty && !ctrl->is_remote_dirty) {
                /* The body below the floor is stale; the disk-load branch
                 * below replaces it, so its version certificate describes an
                 * image this base no longer uses. */
                ctrl->gbp_version_valid = OG_FALSE;
                local_valid = OG_FALSE;
                disk_floor_forced = OG_TRUE;
            }
        } else {
            /* The selected body already meets the durable floor. */
            ctrl->disk_expect_lsn = 0;
        }
    }
    /* A dirty survivor page cannot be discarded merely because validation failed. */
    if (!local_valid && (ctrl->is_dirty || ctrl->is_remote_dirty)) {
        /* Keep the slot protected until the diagnostic snapshot has been captured. */
        remote_page_info_t *meta = p->meta;
        OG_LOG_RUN_ERR("[GBP-RCY] invalid dirty survivor page %u-%u: epoch=%llu abort=%u abort_timeline=%llu "
            "analysis_end_lsn=%llu load=%u dirty=%u remote_dirty=%u local_image_valid=%u local_origin_valid=%u "
            "local_lsn=%llu local_pcn=%u version_valid=%u version_owner=%u version_timeline=%llu version_lsn=%llu "
            "self_flush_lsn=%llu shared_valid=%u home=%u suspect=%u pending=%u meta_present=%u "
            "shared_id=%u-%u shared_owner=%u shared_timeline=%llu head_lsn=%llu tail_lsn=%llu "
            "shared_lsn=%llu shared_pcn=%u lock_matches=%u shared_image_valid=%u shared_log_covered=%u "
            "local_size=%u local_tail_pcn=%u shared_size=%u shared_tail_pcn=%u",
            p->id.file, p->id.page, g_gbp_rcy.epoch, (uint32)g_gbp_rcy.abort_node, g_gbp_rcy.abort_timeline,
            g_gbp_rcy.analysis_end_lsn, (uint32)ctrl->load_status, (uint32)ctrl->is_dirty,
            (uint32)ctrl->is_remote_dirty, local_image_valid, local_origin_valid, (uint64)ctrl->page->lsn,
            (uint32)ctrl->page->pcn, (uint32)ctrl->gbp_version_valid, (uint32)ctrl->gbp_version_owner,
            ctrl->gbp_version_timeline, ctrl->gbp_version_lsn,
            drc_get_node_flush_lsn(&DRC_RES_CTX->remote_sga, g_gbp_rcy.self), shared_valid, (uint32)p->home,
            (uint32)p->suspect, (uint32)p->pending, (uint32)(meta != NULL),
            meta == NULL ? 0 : (uint32)meta->file_id, meta == NULL ? 0 : meta->page_id,
            meta == NULL ? 0 : (uint32)meta->xlog_owner_node,
            meta == NULL ? 0 : remote_page_info_get_timeline_id(meta), meta == NULL ? 0 : meta->head_lsn,
            p->page == NULL ? 0 : *gbp_tail_ptr_from_page(p->page, DEFAULT_PAGE_SIZE(session)),
            p->page == NULL ? 0 : (uint64)p->page->lsn, p->page == NULL ? 0 : (uint32)p->page->pcn,
            (uint32)(meta != NULL && meta->lock_ptr == (uint64)(uintptr_t)p->lock),
            (uint32)(p->page != NULL && gbp_valid_image(session, p->page, p->id)),
            (uint32)(p->page != NULL && dtc_gbp_recovery_log_covered(meta, p->page->lsn)),
            (uint32)PAGE_SIZE(*ctrl->page), PAGE_SIZE(*ctrl->page) == DEFAULT_PAGE_SIZE(session) ?
                (uint32)PAGE_TAIL(ctrl->page)->pcn : 0,
            p->page == NULL ? 0 : (uint32)PAGE_SIZE(*p->page),
            p->page != NULL && PAGE_SIZE(*p->page) == DEFAULT_PAGE_SIZE(session) ?
                (uint32)PAGE_TAIL(p->page)->pcn : 0);
        gbp_release_slot(p, session);
        return OG_ERROR;
    }
    bool32 loaded_from_disk = OG_FALSE;
    bool32 loaded_from_shared_fallback = OG_FALSE;
    uint64 disk_lsn = 0;
    uint32 disk_pcn = 0;
    if (!local_valid) {
        if (options & ENTER_PAGE_NO_READ) {
            errno_t err = memset_s(ctrl->page, DEFAULT_PAGE_SIZE(session), 0, DEFAULT_PAGE_SIZE(session));
            knl_securec_check(err);
            TO_PAGID_DATA(p->id, ctrl->page->id);
        } else {
            status_t load_status = buf_load_page_from_disk(session, ctrl, p->id);
            if (load_status != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[GBP-RCY] disk base load failed for %u-%u: state=%u load=%u status=%d",
                    p->id.file, p->id.page, (uint32)cm_atomic32_get(&p->state), (uint32)ctrl->load_status,
                    load_status);
                gbp_release_slot(p, session);
                return OG_ERROR;
            }
            if (!gbp_valid_image(session, ctrl->page, p->id) &&
                gbp_try_uncertified_shared_base(session, p, ctrl)) {
                loaded_from_shared_fallback = OG_TRUE;
            } else if (!gbp_valid_image(session, ctrl->page, p->id)) {
                OG_LOG_RUN_ERR("[GBP-RCY] disk base invalid for %u-%u: home=%u state=%u suspect=%u "
                    "analyzed=%u load=%u dirty=%u size=%u lsn=%llu", p->id.file, p->id.page,
                    (uint32)p->home, (uint32)cm_atomic32_get(&p->state), (uint32)p->suspect,
                    (uint32)p->analyzed, (uint32)ctrl->load_status, (uint32)ctrl->is_dirty,
                    (uint32)PAGE_SIZE(*ctrl->page), (uint64)ctrl->page->lsn);
                gbp_release_slot(p, session);
                return OG_ERROR;
            }
            if (!loaded_from_shared_fallback) {
                loaded_from_disk = OG_TRUE;
                disk_lsn = ctrl->page->lsn;
                disk_pcn = ctrl->page->pcn;
            }
        }
    }
    if (disk_floor_forced) {
        if ((loaded_from_disk || loaded_from_shared_fallback) &&
            ctrl->page->lsn < ctrl->disk_expect_lsn) {
            uint64 floor = ctrl->disk_expect_lsn;
            gbp_release_slot(p, session);
            OG_LOG_RUN_ERR("[GBP-RCY] disk base %u-%u lsn=%llu below server-fault floor %llu",
                p->id.file, p->id.page, (uint64)ctrl->page->lsn, floor);
            return OG_ERROR;
        }
        /* A base at/above the floor is in place (or the caller asked for a
         * no-read page, whose content is initialized by the caller). */
        ctrl->disk_expect_lsn = 0;
    }
    rcy_set_item_t *item = dtc_rcy_get_item_internal(p->id);
    if (!(options & ENTER_PAGE_NO_READ) && item != NULL && ctrl->page->lsn < item->first_dirty_lsn &&
        ctrl->page->pcn != item->pcn) {
        /*
         * The local image is internally valid but older than the first redo record that
         * the recovery still has.  Its unflushed suffix was already checkpointed by the
         * owner that advanced the page; use the shared image when it covers that point,
         * otherwise use the checkpointed disk image.  Both bases must be at least as new
         * as the stale local image so no survivor change is discarded.
         */
        uint64 stale_lsn = ctrl->page->lsn;
        uint32 stale_pcn = ctrl->page->pcn;
        bool32 rebased = OG_FALSE;
        if (shared_valid && p->page->lsn >= stale_lsn &&
            (p->page->lsn >= item->first_dirty_lsn || p->page->pcn == item->pcn)) {
            errno_t err = memcpy_s(ctrl->page, DEFAULT_PAGE_SIZE(session), p->page, DEFAULT_PAGE_SIZE(session));
            knl_securec_check(err);
            (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
            ctrl->gbp_version_owner = p->meta->xlog_owner_node;
            ctrl->gbp_version_timeline = remote_page_info_get_timeline_id(p->meta);
            ctrl->gbp_version_lsn = ctrl->page->lsn;
            ctrl->gbp_version_valid = OG_TRUE;
            (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
            ctrl->load_status = BUF_IS_LOADED;
            local_valid = OG_TRUE;
            rebased = OG_TRUE;
        }
        if (!rebased && !loaded_from_disk && !loaded_from_shared_fallback) {
            if (buf_load_page_from_disk(session, ctrl, p->id) == OG_SUCCESS &&
                gbp_valid_image(session, ctrl->page, p->id)) {
                loaded_from_disk = OG_TRUE;
                disk_lsn = ctrl->page->lsn;
                disk_pcn = ctrl->page->pcn;
                if (disk_lsn >= local_base_lsn && disk_pcn >= local_base_pcn &&
                    (disk_lsn >= item->first_dirty_lsn || disk_pcn == item->pcn)) {
                    /* The disk image is a newer, complete base; the stale local version
                     * bookkeeping no longer describes this page content. */
                    ctrl->load_status = BUF_IS_LOADED;
                    ctrl->gbp_version_valid = OG_FALSE;
                    local_valid = OG_TRUE;
                    rebased = OG_TRUE;
                }
            }
        }
        if (!rebased) {
            remote_page_info_t *fail_meta = p->meta;
            uint64 fail_state = (fail_meta != NULL && !gbp_meta_home_down(fail_meta)) ?
                gbp_ckpt_get_state(fail_meta) : 0;
            gbp_release_slot(p, session);
            OG_LOG_RUN_ERR("[GBP-RCY] base for %u-%u precedes available redo: base lsn=%llu pcn=%u "
                "stale lsn=%llu pcn=%u local lsn=%llu pcn=%u first lsn=%llu pcn=%u shared_valid=%u "
                "shared_lsn=%llu shared_pcn=%u "
                "loaded_from_disk=%u disk_lsn=%llu disk_pcn=%u load=%u dirty=%u version_valid=%u "
                "version_owner=%u version_lsn=%llu in_ckpt=%u trunc_lsn=%llu pending=%u in_gbp=%u hot=%u "
                "meta_state=%llu", p->id.file, p->id.page,
                (uint64)ctrl->page->lsn, (uint32)ctrl->page->pcn, stale_lsn, stale_pcn,
                local_base_lsn, local_base_pcn, item->first_dirty_lsn, item->pcn,
                (uint32)shared_valid, p->page == NULL ? 0 : (uint64)p->page->lsn,
                p->page == NULL ? 0 : (uint32)p->page->pcn, (uint32)loaded_from_disk, disk_lsn, disk_pcn,
                (uint32)ctrl->load_status, (uint32)ctrl->is_dirty, (uint32)ctrl->gbp_version_valid,
                (uint32)ctrl->gbp_version_owner, ctrl->gbp_version_lsn, (uint32)ctrl->in_ckpt,
                (uint64)ctrl->trunc_point.lsn, (uint32)ctrl->gbp_store_pending,
                (uint32)ctrl->is_in_gbp, (uint32)ctrl->is_hot, (uint64)fail_state);
            return OG_ERROR;
        }
    }
    /* A valid local copy contains the survivor's last updates; disk fallback is permitted only when no
     * such dirty copy was lost. Normal buffer eviction must have flushed every earlier survivor update. */
    p->base_lsn = ctrl->page->lsn;
    status_t status = gbp_drc_adopt_page(session, p->id, ctrl->page->lsn);
    if (status != OG_SUCCESS) {
        gbp_release_slot(p, session);
        return status;
    }
    ctrl->shmem_page_meta = NULL;
    ctrl->shmem_page_addr = NULL;
    ctrl->is_in_gbp = OG_FALSE;
    ctrl->gbp_lock_mode = DRC_LOCK_NULL;
    ctrl->lock_mode = DRC_LOCK_EXCLUSIVE;
    ctrl->is_edp = OG_FALSE;
    ctrl->load_status = BUF_IS_LOADED;
    ctrl->transfer_status = BUF_TRANS_NONE;
    cm_atomic32_set(&p->state, GBP_SLOT_PRIVATE);
    /* The original slot is inaccessible through the recovery gate until its final publication. */
    gbp_release_slot(p, session);
    if (!(options & ENTER_PAGE_NO_READ)) {
        /* The inherited page now has a local dirty owner; make sure the handoff full
         * checkpoint sees it even when the old dirty flag was not backed by a queue entry
         * (for example after a disk rebase replaced a stale image). */
        ctrl->is_dirty = OG_TRUE;
        if (!ctrl->in_ckpt) {
            ckpt_enque_one_page(session, ctrl);
        }
    }
    return OG_SUCCESS;
}
#endif

#if !USE_ATOMIC_LOCK
bool32 dtc_gbp_recovery_admit_departed_peer(knl_session_t *session, buf_ctrl_t *ctrl, uint64 page_lsn)
{
    (void)session;
    (void)ctrl;
    (void)page_lsn;
    return OG_FALSE;
}

bool32 dtc_gbp_recovery_try_local_image(knl_session_t *session, buf_ctrl_t *ctrl)
{
    (void)session;
    (void)ctrl;
    return OG_FALSE;
}

bool32 dtc_gbp_recovery_foreground_defer(knl_session_t *session, buf_ctrl_t *ctrl)
{
    (void)session;
    (void)ctrl;
    return OG_FALSE;
}
#endif

status_t dtc_gbp_recovery_prepare_ctrl(knl_session_t *session, buf_ctrl_t *ctrl, uint8 options, bool32 *handled)
{
    *handled = OG_FALSE;
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        return OG_SUCCESS;
    }
#if USE_ATOMIC_LOCK
    gbp_recovery_page_t *p = gbp_find(ctrl->page_id);
    if (p == NULL || cm_atomic32_get(&g_gbp_rcy.phase) != GBP_RCY_REPLAY ||
        (!g_gbp_recovery_worker && !OGRAC_SESSION_IN_RECOVERY(session))) {
        return OG_SUCCESS;
    }
    *handled = OG_TRUE;
    bool32 worker = g_gbp_recovery_worker;
    g_gbp_recovery_worker = OG_TRUE;
    status_t status = gbp_prepare_ctrl(session, p, ctrl, options, OG_TRUE);
    g_gbp_recovery_worker = worker;
    return status;
#else
    (void)session;
    (void)ctrl;
    (void)options;
    return OG_SUCCESS;
#endif
}

bool32 dtc_gbp_recovery_skip_redo(knl_session_t *session, page_id_t id)
{
#if USE_ATOMIC_LOCK
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled()) || !dtc_gbp_recovery_force(id)) {
        return OG_FALSE;
    }
    gbp_recovery_page_t *p = gbp_find(id);
    rcy_set_item_t *item = dtc_rcy_get_item_internal(id);
    return p != NULL && item != NULL && !p->suspect &&
        cm_atomic32_get(&p->state) != GBP_SLOT_PRIVATE && gbp_live_copy_covers(session, p, item->last_dirty_lsn);
#else
    return OG_FALSE;
#endif
}

status_t dtc_gbp_recovery_analysis_done(knl_session_t *session)
{
    if (!dtc_gbp_recovery_active()) {
        return OG_SUCCESS;
    }
#if USE_ATOMIC_LOCK
    dtc_rcy_context_t *rcy = DTC_RCY_CONTEXT;
    bool32 found = OG_FALSE;
    for (uint32 i = 0; i < rcy->node_count; i++) {
        if (rcy->rcy_nodes[i].node_id == g_gbp_rcy.abort_node) {
            /* This cursor is captured before replay rewinds it. Its LSN is batch->lsn (or group->lsn
             * for parallel log flush), in the same domain as page->lsn. The address point's LSN
             * is unspecified for serial DSS and is a node-local commit_lsn for parallel flush. */
            reform_rcy_node_t *point = &rcy->rcy_log_points[i];
            if (point->node_id != g_gbp_rcy.abort_node || point->lsn == OG_INVALID_ID64) {
                OG_LOG_RUN_ERR("[GBP-RCY] invalid analysis cursor: abort=%u index=%u node=%u lsn=%llu",
                    (uint32)g_gbp_rcy.abort_node, i, (uint32)point->node_id, point->lsn);
                return OG_ERROR;
            }
            g_gbp_rcy.analysis_end_lsn = point->lsn;
            found = OG_TRUE;
            OG_LOG_RUN_INF("[GBP-RCY] analysis complete: epoch=%llu abort=%u timeline=%llu "
                "analysis_end_lsn=%llu address_point_lsn=%llu",
                g_gbp_rcy.epoch, (uint32)g_gbp_rcy.abort_node, g_gbp_rcy.abort_timeline,
                g_gbp_rcy.analysis_end_lsn, rcy->rcy_nodes[i].analysis_read_end_point.lsn);
            break;
        }
    }
    if (!found) {
        OG_LOG_RUN_ERR("[GBP-RCY] missing analysis cursor for abort node %u", (uint32)g_gbp_rcy.abort_node);
        return OG_ERROR;
    }
    /* The survivor is alive; make its already-published images usable as durable recovery bases. */
    OG_RETURN_IFERR(log_flush(session, NULL, NULL, NULL, NULL));
    for (uint32 i = 0; i < g_gbp_rcy.count; i++) {
        gbp_recovery_page_t *p = &g_gbp_rcy.pages[i];
        rcy_set_item_t *item = dtc_rcy_get_item_internal(p->id);
        if (item != NULL) {
            item->gbp_force_replay = OG_TRUE;
            item->need_replay = OG_TRUE;
            p->analyzed = OG_TRUE;
            p->required_lsn = item->last_dirty_lsn;
        }
    }
    cm_atomic32_set(&g_gbp_rcy.phase, GBP_RCY_REPLAY);
    return OG_SUCCESS;
#else
    return OG_ERROR;
#endif
}

#if USE_ATOMIC_LOCK
/* The caller holds local X and the slot's recovery X. Publish only a certified
 * complete image; resetting the checkpoint stamp does not claim a disk flush. */
static status_t gbp_publish_recovered_shared(knl_session_t *session, gbp_recovery_page_t *p, buf_ctrl_t *ctrl)
{
    uint64 lsn = ctrl->page->lsn;
    uint64 self_timeline = session->kernel->db.ctrl.core.instance_timeline_id[g_gbp_rcy.self] &
        0xFFFFFFFFFFFFULL;
    uint32 generation = p->meta->generation;
    uint64 self_flush_lsn = drc_get_node_flush_lsn(&DRC_RES_CTX->remote_sga, g_gbp_rcy.self);
    remote_page_info_t meta = {0};

    if (generation == 0 || generation == UINT32_MAX) {
        generation = ctrl->gbp_slot_generation;
    }
    if (generation == 0 || generation == UINT32_MAX) {
        generation = 1;
    }
    if (lsn > self_flush_lsn) {
        /* A recovered image may only be attributed to this node once its own
         * log flush covers the image LSN.  Do not publish self ownership when
         * flush fails: a later reload would fail self certification and could
         * drop the recovered image. */
        status_t flush_status = log_flush(session, NULL, NULL, NULL, NULL);
        if (flush_status != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[GBP-RCY] flush before publish recovered page %u-%u failed: status=%d lsn=%llu",
                p->id.file, p->id.page, flush_status, lsn);
            return flush_status;
        }
    }
    meta.lock_ptr = (uint64)(uintptr_t)p->lock;
    meta.file_id = p->id.file;
    meta.page_id = p->id.page;
    meta.claimed_owner = p->home;
    meta.head_lsn = lsn;
    meta.generation = generation;
    /* Attribute the recovered image to this node with its persistent timeline
     * rather than the per-reform recovery epoch, so a later recovery of this
     * node can still certify the slot. */
    meta.xlog_owner_node = g_gbp_rcy.self;
    remote_page_info_set_timeline_id(&meta, self_timeline);
    errno_t err = memcpy_s(p->page, DEFAULT_PAGE_SIZE(session), ctrl->page, DEFAULT_PAGE_SIZE(session));
    knl_securec_check(err);
    err = memcpy_s(p->meta, offsetof(remote_page_info_t, ckpt_flush_state), &meta,
        offsetof(remote_page_info_t, ckpt_flush_state));
    knl_securec_check(err);
    *gbp_tail_ptr_from_page(p->page, DEFAULT_PAGE_SIZE(session)) = lsn;
    gbp_ckpt_set_state(p->meta, 0);
    p->recovered_lsn = lsn;
    (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
    ctrl->gbp_version_owner = g_gbp_rcy.self;
    ctrl->gbp_version_timeline = self_timeline;
    ctrl->gbp_version_lsn = lsn;
    ctrl->gbp_version_valid = OG_TRUE;
    (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
    ctrl->shmem_page_meta = p->meta;
    ctrl->shmem_page_addr = p->page;
    ctrl->is_in_gbp = OG_TRUE;
    ctrl->lock_mode = DRC_LOCK_NULL;
    ctrl->gbp_slot_generation = generation;
    /* The published image must become durable through the handoff checkpoint
     * instead of depending solely on the volatile shared slot. */
    ctrl->is_dirty = OG_TRUE;
    if (!ctrl->in_ckpt) {
        ckpt_enque_one_page(session, ctrl);
    }
    cm_atomic32_set(&p->state, GBP_SLOT_REPAIRED);
    return OG_SUCCESS;
}

static status_t gbp_finish_page(knl_session_t *session, gbp_recovery_page_t *p)
{
    if (cm_atomic32_get(&p->state) == GBP_SLOT_CHECKING && !p->suspect && !p->analyzed) {
        bool32 foreign_owner = (bool32)(p->home == g_gbp_rcy.self && p->meta != NULL &&
            p->meta->xlog_owner_node != g_gbp_rcy.self);
        if (!foreign_owner && gbp_check_shared_with_s(session, p)) {
            cm_atomic32_set(&p->state, GBP_SLOT_READY);
            return OG_SUCCESS;
        }
    }
    if (cm_atomic32_get(&p->state) == GBP_SLOT_CHECKING && !p->suspect) {
        rcy_set_item_t *item = dtc_rcy_get_item_internal(p->id);
        if (gbp_live_copy_covers(session, p, item == NULL ? 0 : item->last_dirty_lsn)) {
            cm_atomic32_set(&p->state, GBP_SLOT_LIVE);
            return OG_SUCCESS;
        }
    }
    buf_ctrl_t *ctrl = buf_try_latch_gbp_recovery(session, p->id, OG_TRUE);
    if (ctrl == NULL) {
        return DTC_GBP_RETRY;
    }
    status_t status = gbp_prepare_ctrl(session, p, ctrl, ENTER_PAGE_NORMAL, OG_FALSE);
    if (status == OG_SUCCESS && !gbp_valid_image(session, ctrl->page, p->id)) {
        OG_LOG_RUN_ERR("[GBP-RCY] invalid page image after prepare: page=%u-%u home=%u size=%u lsn=%llu",
            p->id.file, p->id.page, (uint32)p->home, (uint32)PAGE_SIZE(*ctrl->page),
            (uint64)ctrl->page->lsn);
        buf_unlatch(session, ctrl, OG_TRUE);
        return OG_ERROR;
    }
    if (status == OG_SUCCESS && p->home == g_gbp_rcy.self) {
        if (!gbp_take_slot(p, session)) {
            status = DTC_GBP_RETRY;
        } else {
            status = gbp_publish_recovered_shared(session, p, ctrl);
            if (status == OG_SUCCESS) {
                status = drc_rebuild_gbp_page(session, p->id, p->meta, p->page);
            }
            gbp_release_slot(p, session);
        }
    } else if (status == OG_SUCCESS) {
        p->recovered_lsn = ctrl->page->lsn;
        cm_atomic32_set(&p->state, GBP_SLOT_DETACHED);
    }
    buf_unlatch(session, ctrl, OG_TRUE);
    return status;
}
#endif

status_t dtc_gbp_recovery_before_publish(knl_session_t *session)
{
    if (!dtc_gbp_recovery_active()) {
        return OG_SUCCESS;
    }
#if USE_ATOMIC_LOCK
    g_gbp_recovery_worker = OG_TRUE;
    for (uint32 i = 0; i < g_gbp_rcy.count; i++) {
        status_t status;
        date_t begin = cm_monotonic_now();
        do {
            status = gbp_finish_page(session, &g_gbp_rcy.pages[i]);
            if (status == DTC_GBP_RETRY) {
                if (rc_reform_cancled()) {
                    g_gbp_recovery_worker = OG_FALSE;
                    return OG_ERROR;
                }
                uint64 wait_us = (uint64)(cm_monotonic_now() - begin);
                /* Failure to finish a required page is an invariant violation, not a reform retry. */
                knl_panic_log(wait_us <= GBP_RECOVERY_WAIT_US,
                    "[GBP-RCY] unexpected page wait timeout before publication: page=%u-%u sid=%u "
                    "wait_us=%llu reform_status=%u home=%u state=%u",
                    g_gbp_rcy.pages[i].id.file, g_gbp_rcy.pages[i].id.page, (uint32)session->id, wait_us,
                    (uint32)g_rc_ctx->status, (uint32)g_gbp_rcy.pages[i].home,
                    (uint32)cm_atomic32_get(&g_gbp_rcy.pages[i].state));
                cm_sleep(1);
            }
        } while (status == DTC_GBP_RETRY);
        if (status != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[GBP-RCY] before publish failed: page=%u-%u home=%u state=%u status=%d",
                g_gbp_rcy.pages[i].id.file, g_gbp_rcy.pages[i].id.page, (uint32)g_gbp_rcy.pages[i].home,
                (uint32)cm_atomic32_get(&g_gbp_rcy.pages[i].state), status);
            g_gbp_recovery_worker = OG_FALSE;
            return status;
        }
    }
    g_gbp_recovery_worker = OG_FALSE;
    cm_atomic32_set(&g_gbp_rcy.phase, GBP_RCY_READY);
    return OG_SUCCESS;
#else
    return OG_ERROR;
#endif
}

#if USE_ATOMIC_LOCK
typedef enum en_gbp_retire_source {
    GBP_RETIRE_INVALID, GBP_RETIRE_SHARED, GBP_RETIRE_LOCAL, GBP_RETIRE_REPUBLISH_LOCAL
} gbp_retire_source_t;

static gbp_retire_source_t gbp_choose_retiring_source(knl_session_t *session, gbp_recovery_page_t *p,
    buf_ctrl_t *ctrl)
{
    bool32 local_valid = ctrl->load_status == BUF_IS_LOADED && gbp_valid_image(session, ctrl->page, p->id) &&
        gbp_valid_local_origin(session, p, ctrl);
    bool32 shared_valid = gbp_valid_shared(session, p);
    if (shared_valid && p->page->lsn >= p->required_lsn) {
        if (!local_valid && (ctrl->is_dirty || ctrl->is_remote_dirty)) {
            return GBP_RETIRE_INVALID;
        }
        if (!local_valid || ctrl->page->lsn < p->page->lsn) {
            return GBP_RETIRE_SHARED;
        }
        return ctrl->page->lsn == p->page->lsn ? GBP_RETIRE_LOCAL : GBP_RETIRE_REPUBLISH_LOCAL;
    }
    if (!local_valid || ctrl->page->lsn < p->required_lsn) {
        return GBP_RETIRE_INVALID;
    }
    if (shared_valid) {
        /* The certified local copy also covers redo absent from the older shared image. */
        return GBP_RETIRE_REPUBLISH_LOCAL;
    }
    /* A LIVE copy was retained because it covers all durable failed-node changes.
     * Discard only a complete, identified suffix beyond that node's durable WAL;
     * other corruption or a live node's unflushed changes must not be overwritten. */
    remote_page_info_t *meta = p->meta;
    if (cm_atomic32_get(&p->state) == GBP_SLOT_LIVE && meta != NULL && !p->suspect &&
        meta->xlog_owner_node == g_gbp_rcy.abort_node &&
        remote_page_info_get_timeline_id(meta) == g_gbp_rcy.abort_timeline &&
        meta->file_id == p->id.file && meta->page_id == p->id.page &&
        meta->lock_ptr == (uint64)(uintptr_t)p->lock && meta->head_lsn == p->page->lsn &&
        meta->head_lsn == *gbp_tail_ptr_from_page(p->page, DEFAULT_PAGE_SIZE(session)) &&
        p->page->lsn > g_gbp_rcy.analysis_end_lsn && gbp_valid_image(session, p->page, p->id)) {
        return GBP_RETIRE_REPUBLISH_LOCAL;
    }
    return GBP_RETIRE_INVALID;
}

static status_t gbp_adopt_retiring(knl_session_t *session, gbp_recovery_page_t *p)
{
    if (cm_atomic32_get(&p->state) == GBP_SLOT_RETIRED) {
        return OG_SUCCESS;
    }
    if (cm_atomic32_get(&p->state) == GBP_SLOT_DETACHED) {
        if (gbp_take_slot(p, session)) {
            p->meta->file_id = OG_INVALID_ID16;
            p->meta->page_id = OG_INVALID_ID32;
            p->shared_ctrl->is_hot = OG_FALSE;
            p->shared_ctrl->bucket_id = OG_INVALID_ID32;
            cm_atomic32_set(&p->state, GBP_SLOT_RETIRED);
            gbp_release_slot(p, session);
        } else {
            return DTC_GBP_RETRY;
        }
        return OG_SUCCESS;
    }
    buf_ctrl_t *ctrl = buf_try_latch_gbp_recovery(session, p->id, OG_TRUE);
    if (ctrl == NULL) {
        return DTC_GBP_RETRY;
    }
    status_t status = DTC_GBP_RETRY;
    bool32 same_route = drc_gbp_binding_matches(p->id, p->meta, p->page);
    if (!same_route && ctrl->shmem_page_meta != p->meta) {
        if (gbp_take_slot(p, session)) {
            /* A foreground operation has already removed or replaced this resource. Do not
             * recreate its old directory entry or overwrite a newly formatted page. */
            if (p->home == g_gbp_rcy.abort_node) {
                p->meta->file_id = OG_INVALID_ID16;
                p->meta->page_id = OG_INVALID_ID32;
                p->shared_ctrl->is_hot = OG_FALSE;
                p->shared_ctrl->bucket_id = OG_INVALID_ID32;
            }
            cm_atomic32_set(&p->state, p->home == g_gbp_rcy.abort_node ? GBP_SLOT_RETIRED : GBP_SLOT_READY);
            gbp_release_slot(p, session);
            status = OG_SUCCESS;
        }
        buf_unlatch(session, ctrl, OG_TRUE);
        return status;
    }
    if (!same_route) {
        buf_unlatch(session, ctrl, OG_TRUE);
        return OG_ERROR;
    }
    if (!ctrl->is_readonly && !ctrl->is_marked && !ctrl->gbp_store_pending &&
        !ctrl->gbp_reload_in_progress && dtc_gbp_ckpt_idle() &&
        cm_atomic32_get(&ctrl->gbp_lock_local.s_ref) == 0 && gbp_take_slot(p, session)) {
        if (p->meta->xlog_owner_node == g_gbp_rcy.self && p->page->lsn >
            drc_get_node_flush_lsn(&DRC_RES_CTX->remote_sga, g_gbp_rcy.self)) {
            /* A normal writer may publish after this worker's last log_flush. Retry with a new
             * flush instead of treating that legitimate version as corruption. */
            status = DTC_GBP_RETRY;
        } else {
            (void)gbp_restore_loaded_status(session, p, ctrl);
            gbp_retire_source_t source = gbp_choose_retiring_source(session, p, ctrl);
            if (source == GBP_RETIRE_INVALID) {
                if (p->home != g_gbp_rcy.abort_node) {
                    date_t now = cm_monotonic_now();
                    if (p->retire_retry_start == 0) {
                        p->retire_retry_start = now;
                    }
                    if (now - p->retire_retry_start < GBP_RCY_SELF_IMAGE_RETRY_US) {
                        gbp_release_slot(p, session);
                        buf_unlatch(session, ctrl, OG_TRUE);
                        return DTC_GBP_RETRY;
                    }
                }
                OG_LOG_RUN_ERR("[GBP-RCY] no certified retiring image %u-%u required_lsn=%llu page_lsn=%llu "
                    "flush_lsn=%llu home=%u state=%d retry_ms=%llu",
                    p->id.file, p->id.page, p->required_lsn, p->page->lsn,
                    drc_get_node_flush_lsn(&DRC_RES_CTX->remote_sga, g_gbp_rcy.self),
                    (uint32)p->home, cm_atomic32_get(&p->state),
                    p->retire_retry_start == 0 ? 0 :
                        (uint64)((cm_monotonic_now() - p->retire_retry_start) / 1000));
                gbp_release_slot(p, session);
                buf_unlatch(session, ctrl, OG_TRUE);
                return OG_ERROR;
            }
            if (source == GBP_RETIRE_SHARED) {
                errno_t err = memcpy_s(ctrl->page, DEFAULT_PAGE_SIZE(session), p->page, DEFAULT_PAGE_SIZE(session));
                knl_securec_check(err);
                (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
                ctrl->gbp_version_owner = p->meta->xlog_owner_node;
                ctrl->gbp_version_timeline = remote_page_info_get_timeline_id(p->meta);
                ctrl->gbp_version_lsn = ctrl->page->lsn;
                ctrl->gbp_version_valid = OG_TRUE;
                (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
            }
            ctrl->load_status = BUF_IS_LOADED;
            if (!ctrl->is_dirty) {
                ctrl->is_dirty = OG_TRUE;
                ckpt_enque_one_page(session, ctrl);
            }
            if (p->home == g_gbp_rcy.abort_node) {
                status = gbp_drc_adopt_page(session, p->id, ctrl->page->lsn);
                if (status != OG_SUCCESS) {
                    gbp_release_slot(p, session);
                    buf_unlatch(session, ctrl, OG_TRUE);
                    return status;
                }
                ctrl->lock_mode = DRC_LOCK_EXCLUSIVE;
                ctrl->is_edp = OG_FALSE;
                ctrl->is_in_gbp = OG_FALSE;
                ctrl->shmem_page_meta = NULL;
                ctrl->shmem_page_addr = NULL;
                ctrl->gbp_lock_mode = DRC_LOCK_NULL;
            } else {
                if (source == GBP_RETIRE_REPUBLISH_LOCAL) {
                    status = gbp_publish_recovered_shared(session, p, ctrl);
                    if (status != OG_SUCCESS) {
                        gbp_release_slot(p, session);
                        buf_unlatch(session, ctrl, OG_TRUE);
                        return status;
                    }
                }
                ctrl->shmem_page_meta = p->meta;
                ctrl->shmem_page_addr = p->page;
                ctrl->is_in_gbp = OG_TRUE;
                ctrl->lock_mode = DRC_LOCK_NULL;
                status = OG_SUCCESS;
            }
            if (status == OG_SUCCESS) {
                p->recovered_lsn = ctrl->page->lsn;
                if (p->home == g_gbp_rcy.abort_node) {
                    p->meta->file_id = OG_INVALID_ID16;
                    p->meta->page_id = OG_INVALID_ID32;
                    p->shared_ctrl->is_hot = OG_FALSE;
                    p->shared_ctrl->bucket_id = OG_INVALID_ID32;
                }
                cm_atomic32_set(&p->state, p->home == g_gbp_rcy.abort_node ? GBP_SLOT_RETIRED :
                    (source == GBP_RETIRE_REPUBLISH_LOCAL ? GBP_SLOT_REPAIRED : GBP_SLOT_READY));
            }
        }
        gbp_release_slot(p, session);
    }
    buf_unlatch(session, ctrl, OG_TRUE);
    return status;
}

static void gbp_retire_proc(thread_t *thread)
{
    knl_session_t *session = (knl_session_t *)thread->argument;
    cm_set_thread_name("gbp retire");
    KNL_SESSION_SET_CURR_THREADID(session, cm_get_current_thread_id());
    g_gbp_recovery_worker = OG_TRUE;
    while (!thread->closed) {
        if (log_flush(session, NULL, NULL, NULL, NULL) != OG_SUCCESS) {
            cm_atomic32_set(&g_gbp_rcy.failed, 1);
            break;
        }
        bool32 finished = OG_TRUE;
        for (uint32 i = 0; i < g_gbp_rcy.count && !thread->closed; i++) {
            gbp_recovery_page_t *p = &g_gbp_rcy.pages[i];
            if (cm_atomic32_get(&p->state) == GBP_SLOT_RETIRED) {
                continue;
            }
            if (p->home != g_gbp_rcy.abort_node && cm_atomic32_get(&p->state) != GBP_SLOT_LIVE) {
                continue;
            }
            cm_atomic32_set(&g_gbp_retire_gate, 1);
            while (!dtc_gbp_ckpt_idle() && !thread->closed) {
                cm_sleep(1);
            }
            if (thread->closed) {
                cm_atomic32_set(&g_gbp_retire_gate, 0);
                break;
            }
            status_t status = gbp_adopt_retiring(session, p);
            cm_atomic32_set(&g_gbp_retire_gate, 0);
            if (status == OG_ERROR) {
                cm_atomic32_set(&g_gbp_rcy.failed, 1);
                g_gbp_recovery_worker = OG_FALSE;
                return;
            }
            finished = finished && status == OG_SUCCESS;
        }
        if (finished) {
            cm_atomic32_set(&g_gbp_rcy.phase, GBP_RCY_RETIRED);
            OG_LOG_RUN_INF("[GBP-RCY] A-pool bindings retired, epoch=%llu; SGA mapping remains quarantined",
                g_gbp_rcy.epoch);
            break;
        }
        ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_CLEAN);
        cm_sleep(10);
    }
    g_gbp_recovery_worker = OG_FALSE;
}
#endif

#if USE_ATOMIC_LOCK
static status_t gbp_sf_finish(knl_session_t *session)
{
    uint8 home = g_gbp_rcy.abort_node;
    date_t begin = cm_monotonic_now();

    for (;;) {
        int32 phase = cm_atomic32_get(&g_gbp_rcy.phase);
        status_t status;

        if (phase == GBP_RCY_OFF) {
            return OG_SUCCESS;
        }
        if (cm_atomic32_get(&g_gbp_rcy.failed) || rc_reform_cancled()) {
            return OG_ERROR;
        }
        if (phase != GBP_RCY_READY) {
            if ((uint64)(cm_monotonic_now() - begin) > GBP_RECOVERY_WAIT_US) {
                OG_LOG_RUN_ERR("[GBP-SF] recovery wait timed out in phase %d", phase);
                return OG_ERROR;
            }
            cm_sleep(1);
            continue;
        }
        status = dtc_gbp_sf_cleanup(session, home);
        if (status == OG_SUCCESS) {
            dtc_gbp_sf_mark_recovered(home);
            /* No retire/handoff work remains and every binding is detached;
             * leaving the recovery gate on would only serialize readers. */
            cm_atomic32_set(&g_gbp_rcy.phase, GBP_RCY_OFF);
            OG_LOG_RUN_INF("[GBP-SF] server-fault recovery complete: epoch=%llu abort=%u inventory=%u "
                "timeline=%llu unknown=%u", g_gbp_rcy.epoch, (uint32)home, g_gbp_rcy.count,
                g_gbp_rcy.abort_timeline, (uint32)g_gbp_rcy.timeline_unknown);
            return OG_SUCCESS;
        }
        if (status != DTC_GBP_RETRY) {
            OG_LOG_RUN_ERR("[GBP-SF] cleanup failed: status=%d", status);
            cm_atomic32_set(&g_gbp_rcy.failed, 1);
            return status;
        }
        if ((uint64)(cm_monotonic_now() - begin) > GBP_RECOVERY_WAIT_US) {
            OG_LOG_RUN_ERR("[GBP-SF] cleanup drain timed out");
            cm_atomic32_set(&g_gbp_rcy.failed, 1);
            return OG_ERROR;
        }
        cm_sleep(1);
    }
}
#endif

status_t dtc_gbp_recovery_open(void)
{
    if (!dtc_gbp_recovery_active() || g_gbp_rcy.worker_started) {
        return OG_SUCCESS;
    }
    if (g_gbp_rcy.server_fault) {
        /* No retire/handoff exists for a dead server: the wait_handoff step
         * detaches dead bindings and performs the physical unmap. */
        return OG_SUCCESS;
    }
#if USE_ATOMIC_LOCK
    OG_RETURN_IFERR(g_knl_callback.alloc_knl_session(OG_TRUE, (knl_handle_t *)&g_gbp_rcy.worker_session));
    cm_atomic32_set(&g_gbp_rcy.phase, GBP_RCY_RETIRING);
    if (cm_create_thread(gbp_retire_proc, 0, g_gbp_rcy.worker_session, &g_gbp_rcy.worker) != OG_SUCCESS) {
        g_knl_callback.release_knl_session(g_gbp_rcy.worker_session);
        g_gbp_rcy.worker_session = NULL;
        return OG_ERROR;
    }
    g_gbp_rcy.worker_started = OG_TRUE;
    return OG_SUCCESS;
#else
    return OG_ERROR;
#endif
}

status_t dtc_gbp_recovery_wait_handoff(knl_session_t *session)
{
    if (!dtc_gbp_recovery_active()) {
        return OG_SUCCESS;
    }
#if USE_ATOMIC_LOCK
    if (g_gbp_rcy.server_fault) {
        return gbp_sf_finish(session);
    }
#endif
    while (cm_atomic32_get(&g_gbp_rcy.phase) != GBP_RCY_RETIRED) {
        OG_RETVALUE_IFTRUE(cm_atomic32_get(&g_gbp_rcy.failed) || rc_reform_cancled(), OG_ERROR);
        cm_sleep(10);
    }
    /* Every inherited image has an ordinary dirty-page owner before releasing the old redo boundary. */
    ckpt_trigger(session, OG_TRUE, CKPT_TRIGGER_FULL);
    while (!dtc_gbp_ckpt_idle()) {
        OG_RETVALUE_IFTRUE(rc_reform_cancled(), OG_ERROR);
        cm_sleep(1);
    }
    cm_atomic32_set(&g_gbp_rcy.handoff_complete, 1);
    return OG_SUCCESS;
}

uint64 dtc_gbp_recovery_epoch(void)
{
    return g_gbp_rcy.epoch;
}

bool32 dtc_gbp_recovery_release_ready(uint32 *home, bool32 *leave)
{
    if (!cm_atomic32_get(&g_gbp_rcy.handoff_complete) || cm_atomic32_get(&g_gbp_rcy.failed) ||
        cm_atomic32_get(&g_gbp_rcy.phase) != GBP_RCY_RETIRED) {
        return OG_FALSE;
    }
    *home = g_gbp_rcy.abort_node;
    *leave = g_gbp_rcy.normal_leave;
    return OG_TRUE;
}

status_t dtc_gbp_recovery_forget_pool(uint32 home)
{
    if (!dtc_gbp_recovery_active()) {
        return OG_SUCCESS;
    }
    if (!cm_atomic32_get(&g_gbp_rcy.handoff_complete) || cm_atomic32_get(&g_gbp_rcy.phase) != GBP_RCY_RETIRED) {
        return OG_ERROR;
    }
    for (uint32 i = 0; i < g_gbp_rcy.count; i++) {
        gbp_recovery_page_t *page = &g_gbp_rcy.pages[i];
        if (page->home != home) {
            continue;
        }
        if (cm_atomic32_get(&page->state) != GBP_SLOT_RETIRED &&
            !(home == g_gbp_rcy.self && !dtc_ub_pool_allocation_allowed())) {
            return OG_ERROR;
        }
        page->meta = NULL;
        page->page = NULL;
        page->lock = NULL;
        page->shared_ctrl = NULL;
    }
    if (home == g_gbp_rcy.abort_node) {
        /* All inventory bindings of the retired home are gone.  The reclaim
         * worker still has to unmap the local view; reset waits for that local
         * teardown via dtc_ub_local_state(). */
        cm_atomic32_set(&g_gbp_rcy.pool_forgotten, 1);
    }
    return OG_SUCCESS;
}

void dtc_gbp_recovery_close(void)
{
    if (dtc_gbp_recovery_active() && cm_atomic32_get(&g_gbp_rcy.phase) != GBP_RCY_RETIRED) {
        cm_atomic32_set(&g_gbp_rcy.failed, 1);
    }
    if (g_gbp_rcy.worker_started) {
        cm_close_thread(&g_gbp_rcy.worker);
        g_gbp_rcy.worker_started = OG_FALSE;
    }
    if (g_gbp_rcy.worker_session != NULL) {
        g_knl_callback.release_knl_session(g_gbp_rcy.worker_session);
        g_gbp_rcy.worker_session = NULL;
    }
#if USE_ATOMIC_LOCK
    ub_rw_lock_set_wait_hook(NULL);
#endif
    cm_atomic32_set(&g_gbp_rcy.phase, GBP_RCY_OFF);
    /* The inventory is bounded to one two-node failure. Keep it until process exit: a reader
     * that entered before shutdown may still be completing a lock/coverage lookup. */
}
