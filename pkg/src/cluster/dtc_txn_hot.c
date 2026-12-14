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

#include "knl_tran.h"
#include "cm_date.h"
#include "dtc_txn_hot.h"
#include "dtc_drc.h"
#include "dtc_context.h"
#include "dtc_remote_buffer.h"
#include "dtc_shmem_scn.h"
#include "knl_database.h"
#include "rc_reform.h"
#include "ub_pool_lifecycle.h"
#include "dtc_gbp_recovery.h"
#include "dtc_gbp_server_fault.h"
#include "cm_ub_fault.h"
#include "mes_func.h"
#include "dtc_tran.h"

#define DTC_TXN_HOT_WAIT_FLUSH_INTERVAL 1  /* unit: ms */
#define DTC_TXN_HOT_LAG_RETRY 8

/* txn_hot_offset is 64B aligned; header and slot must each be exactly one cache line */
CM_STATIC_ASSERT(sizeof(dtc_txn_hot_t) == 64);
CM_STATIC_ASSERT(sizeof(dtc_txn_hot_hdr_t) == 64);

typedef struct st_dtc_txn_hot_stat_internal {
    atomic_t info_hot;
    atomic_t info_remote;
    atomic_t snapshot_hot;
    atomic_t snapshot_remote;
    atomic_t info_resolve_fail;
    atomic_t wait_end;
    atomic_t wait_ub_wake;
    atomic_t wait_mes_fallback;
} dtc_txn_hot_stat_internal_t;

static dtc_txn_hot_stat_internal_t g_dtc_txn_hot_stat;

void dtc_txn_hot_stat_inc(dtc_txn_hot_stat_type_t type)
{
    switch (type) {
        case DTC_TXN_HOT_STAT_INFO_HOT:
            (void)cm_atomic_inc(&g_dtc_txn_hot_stat.info_hot);
            break;
        case DTC_TXN_HOT_STAT_INFO_REMOTE:
            (void)cm_atomic_inc(&g_dtc_txn_hot_stat.info_remote);
            break;
        case DTC_TXN_HOT_STAT_SNAPSHOT_HOT:
            (void)cm_atomic_inc(&g_dtc_txn_hot_stat.snapshot_hot);
            break;
        case DTC_TXN_HOT_STAT_SNAPSHOT_REMOTE:
            (void)cm_atomic_inc(&g_dtc_txn_hot_stat.snapshot_remote);
            break;
        case DTC_TXN_HOT_STAT_INFO_RESOLVE_FAIL:
            (void)cm_atomic_inc(&g_dtc_txn_hot_stat.info_resolve_fail);
            break;
        case DTC_TXN_HOT_STAT_WAIT_END:
            (void)cm_atomic_inc(&g_dtc_txn_hot_stat.wait_end);
            break;
        case DTC_TXN_HOT_STAT_WAIT_UB_WAKE:
            (void)cm_atomic_inc(&g_dtc_txn_hot_stat.wait_ub_wake);
            break;
        case DTC_TXN_HOT_STAT_WAIT_MES_FALLBACK:
            (void)cm_atomic_inc(&g_dtc_txn_hot_stat.wait_mes_fallback);
            break;
        default:
            break;
    }
}

void dtc_txn_hot_stat_get(dtc_txn_hot_stat_t *stat)
{
    if (stat == NULL) {
        return;
    }
    stat->info_hot = (uint64)cm_atomic_get(&g_dtc_txn_hot_stat.info_hot);
    stat->info_remote = (uint64)cm_atomic_get(&g_dtc_txn_hot_stat.info_remote);
    stat->snapshot_hot = (uint64)cm_atomic_get(&g_dtc_txn_hot_stat.snapshot_hot);
    stat->snapshot_remote = (uint64)cm_atomic_get(&g_dtc_txn_hot_stat.snapshot_remote);
    stat->info_resolve_fail = (uint64)cm_atomic_get(&g_dtc_txn_hot_stat.info_resolve_fail);
    stat->wait_end = (uint64)cm_atomic_get(&g_dtc_txn_hot_stat.wait_end);
    stat->wait_ub_wake = (uint64)cm_atomic_get(&g_dtc_txn_hot_stat.wait_ub_wake);
    stat->wait_mes_fallback = (uint64)cm_atomic_get(&g_dtc_txn_hot_stat.wait_mes_fallback);
}

static inline dtc_txn_hot_hdr_t *hot_hdr(remote_sga_t *sga, uint32 inst)
{
    if (inst >= OG_MAX_INSTANCES || sga->remote_buf_addr[inst] == NULL || sga->txn_hot_offset == 0) return NULL;
    return (dtc_txn_hot_hdr_t *)(sga->remote_buf_addr[inst] + sga->txn_hot_offset);
}

/*
 * Layout filled once per owner (region_init or first resolve). Hot path trusts
 * g_hot_layout[inst].base != NULL and does not re-validate mapping/header.
 * store still publishes base last for the one-time writer.
 */
typedef struct st_hot_layout {
    char *base;
    uint64 offset;
    uint32 undo_segments;
    uint32 capacity_per_seg;
    uint32 txn_cap;
    uint32 header_size;
} hot_layout_t;

static hot_layout_t g_hot_layout[OG_MAX_INSTANCES];

static void hot_layout_clear(uint32 inst)
{
    if (inst >= OG_MAX_INSTANCES) {
        return;
    }
    g_hot_layout[inst].base = NULL;
    CM_MFENCE;
}

static void hot_layout_store(uint32 inst, char *base, uint64 offset, uint32 segs, uint32 cap, uint32 txn_cap,
    uint32 header_size)
{
    hot_layout_t *view;

    if (inst >= OG_MAX_INSTANCES || base == NULL || offset == 0) {
        return;
    }
    view = &g_hot_layout[inst];
    view->base = NULL;
    CM_MFENCE;
    view->offset = offset;
    view->undo_segments = segs;
    view->capacity_per_seg = cap;
    view->txn_cap = txn_cap;
    view->header_size = header_size;
    CM_MFENCE;
    view->base = base;
}

/*
 * Fast path: trust cache after init/first resolve.
 * No base/offset re-check, no remote header read (reliability deferred).
 */
static inline bool32 hot_layout_hit(uint32 inst, hot_layout_t *out)
{
    if (inst >= OG_MAX_INSTANCES || g_hot_layout[inst].base == NULL) {
        return OG_FALSE;
    }
    *out = g_hot_layout[inst];
    return OG_TRUE;
}

static inline uint64 hot_ow_scn_bytes(uint32 undo_segments)
{
    return CM_CALC_ALIGN((uint64)undo_segments * sizeof(atomic_t), 64);
}

static inline uint32 hot_prefix_size(uint32 undo_segments)
{
    return (uint32)(sizeof(dtc_txn_hot_hdr_t) + hot_ow_scn_bytes(undo_segments));
}

static inline atomic_t *hot_ow_scn_vec(const hot_layout_t *lay)
{
    return (atomic_t *)(lay->base + lay->offset + sizeof(dtc_txn_hot_hdr_t));
}

static inline knl_scn_t hot_load_ow_scn(const hot_layout_t *lay, uint32 seg_id)
{
    if (seg_id >= lay->undo_segments) {
        return 0;
    }
    return (knl_scn_t)cm_atomic_get(&hot_ow_scn_vec(lay)[seg_id]);
}

/*
 * Peer-pool ow_scn read.  The owner's down bit is published only by the first
 * fault on that pool, so a reader racing the fault (or the fault-injection
 * overlay being applied region by region) can still dereference a dead vector.
 * Guard the leaf read and fall back to the MES path when it faults.
 */
static bool32 hot_load_ow_scn_checked(knl_session_t *session, uint32 owner, const hot_layout_t *lay,
    uint32 seg_id, knl_scn_t *out)
{
    atomic_t *cell;
    bool32 guarded;
    bool32 fault = OG_FALSE;
    cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;

    *out = 0;
    if (seg_id >= lay->undo_segments) {
        return OG_TRUE;
    }
    cell = &hot_ow_scn_vec(lay)[seg_id];
    guarded = (bool32)(dtc_gbp_sf_enabled() && owner != (uint32)session->kernel->id);
    if (guarded) {
        guard = cm_ub_guard_enter(CM_UB_OBJ_LO(cell), CM_UB_OBJ_HI(cell, sizeof(atomic_t)));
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
        dtc_gbp_sf_mark_down(owner, "txn-hot ow_scn SIGBUS");
        return OG_FALSE;
    }
    *out = (knl_scn_t)cm_atomic_get(cell);
    return OG_TRUE;
}

static inline dtc_txn_hot_t *hot_slot_from_layout(const hot_layout_t *lay, uint32 index)
{
    if (index >= lay->txn_cap) {
        return NULL;
    }
    return (dtc_txn_hot_t *)(lay->base + lay->offset + lay->header_size) + index;
}

static inline uint64 hot_layout_fingerprint(uint64 offset, uint64 size, uint32 segs, uint32 cap, uint32 page_size)
{
    return offset ^ (size << 7) ^ ((uint64)segs << 32) ^ cap ^ ((uint64)page_size << 16);
}

static bool32 hot_header_valid(knl_session_t *session, remote_sga_t *sga, dtc_txn_hot_hdr_t *h)
{
    uint32 segs = session->kernel->attr.undo_segments;
    uint32 total_cap = (uint32)(session->kernel->attr.tran_buf_size / sizeof(tx_item_t));
    uint32 cap;
    uint64 offset;
    uint64 size;

    if (h == NULL || segs == 0 || total_cap == 0 || total_cap % segs != 0) {
        return OG_FALSE;
    }
    cap = total_cap / segs;
    offset = CM_CALC_ALIGN(drc_get_shmem_scn_offset(sga) + drc_get_gbp_shmem_scn_size(), 64);
    size = (uint64)hot_prefix_size(segs) + (uint64)total_cap * sizeof(dtc_txn_hot_t);

    return h->magic == DTC_TXN_HOT_MAGIC && h->layout_ver == DTC_TXN_HOT_LAYOUT_VER &&
        h->header_size == sizeof(dtc_txn_hot_hdr_t) && h->hot_slot_size == sizeof(dtc_txn_hot_t) &&
        h->undo_segments == segs && h->capacity_per_seg == cap && h->txn_cap_per_inst == total_cap &&
        h->page_size == session->kernel->attr.page_size && h->txn_hot_offset == offset &&
        h->region_size == size && sga->txn_hot_offset == offset && sga->txn_hot_region_size == size &&
        h->layout_fingerprint == hot_layout_fingerprint(offset, size, segs, cap,
            session->kernel->attr.page_size);
}

/*
 * Miss-only: read remote header once, then publish local cache.
 * After that, hot paths use hot_layout_hit / hot_layout_get without re-validate.
 */
static bool32 hot_layout_resolve(knl_session_t *session, remote_sga_t *sga, uint32 inst, hot_layout_t *out)
{
    dtc_txn_hot_hdr_t *h;
    uint32 segs = 0;
    uint32 cap = 0;
    uint32 txn_cap = 0;
    bool32 valid = OG_FALSE;

    if (inst >= OG_MAX_INSTANCES || sga->remote_buf_addr[inst] == NULL || sga->txn_hot_offset == 0) {
        return OG_FALSE;
    }
    if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) &&
        g_instance != NULL && inst != (uint32)session->kernel->id && dtc_ub_pool_is_down(inst)) {
        hot_layout_clear(inst);
        return OG_FALSE;
    }
    h = hot_hdr(sga, inst);
    if (h == NULL) {
        return OG_FALSE;
    }
    /* The header itself lives in the owner's pool: a resolve that races the
     * owner's failure must not take the process down with it. */
    {
        bool32 guarded = (bool32)(SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) &&
            dtc_gbp_sf_enabled() && inst != (uint32)session->kernel->id);
        bool32 fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(h), CM_UB_OBJ_HI(h, sizeof(dtc_txn_hot_hdr_t)));
            if (guard == NULL) {
                hot_layout_clear(inst);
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
            dtc_gbp_sf_mark_down(inst, "txn-hot header SIGBUS");
            hot_layout_clear(inst);
            return OG_FALSE;
        }
        valid = hot_header_valid(session, sga, h);
        if (valid) {
            segs = h->undo_segments;
            cap = h->capacity_per_seg;
            txn_cap = h->txn_cap_per_inst;
        }
    }
    if (!valid) {
        hot_layout_clear(inst);
        return OG_FALSE;
    }
    hot_layout_store(inst, sga->remote_buf_addr[inst], sga->txn_hot_offset, segs, cap, txn_cap,
        hot_prefix_size(segs));
    return hot_layout_hit(inst, out);
}

/* Cache hit → direct use; resolve only when base still NULL (init/first peer touch). */
static inline bool32 hot_layout_get(knl_session_t *session, remote_sga_t *sga, uint32 inst, hot_layout_t *out)
{
    if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) &&
        g_instance != NULL && inst != (uint32)session->kernel->id && dtc_ub_pool_is_down(inst)) {
        hot_layout_clear(inst);
        return OG_FALSE;
    }
    if (hot_layout_hit(inst, out)) {
        return OG_TRUE;
    }
    return hot_layout_resolve(session, sga, inst, out);
}

bool32 dtc_txn_hot_enabled(knl_session_t *session)
{
    return (session != NULL && DB_IS_CLUSTER(session) && session->kernel->attr.enable_gbp) ? OG_TRUE : OG_FALSE;
}

static inline uint64 hot_pack(uint32 xnum, uint16 rmid, uint8 status, uint8 progress)
{
    return (uint64)xnum | ((uint64)rmid << 32) | ((uint64)status << 48) | ((uint64)progress << 56);
}

static inline void hot_wait_mask_or(atomic_t *mask, uint64 bit)
{
    int64 old_v;
    int64 new_v;

    do {
        old_v = cm_atomic_get(mask);
        new_v = old_v | (int64)bit;
        if (old_v == new_v) {
            return;
        }
    } while (!cm_atomic_cas(mask, old_v, new_v));
}

static inline int64 hot_wait_mask_xchg0(atomic_t *mask)
{
    int64 old_v;

    do {
        old_v = cm_atomic_get(mask);
        if (old_v == 0) {
            return 0;
        }
    } while (!cm_atomic_cas(mask, old_v, 0));
    return old_v;
}

static void hot_publish_locked(dtc_txn_hot_t *slot, txn_t *txn, tx_item_t *item, uint64 end_lsn)
{
    uint64 slot_end_lsn;

    if (txn->status == (uint8)XACT_BEGIN) {
        slot_end_lsn = 0;
    } else if (end_lsn != 0) {
        slot_end_lsn = end_lsn;
    } else {
        slot_end_lsn = (uint64)cm_atomic_get(&slot->end_lsn);
    }

    (void)cm_atomic_inc(&slot->seq);
    CM_MFENCE;
    (void)cm_atomic_set(&slot->scn, (int64)txn->scn);
    (void)cm_atomic_set(&slot->pack, (int64)hot_pack(txn->xnum, item->rmid, txn->status, item->in_progress));
    (void)cm_atomic_set(&slot->end_lsn, (int64)slot_end_lsn);
    if (txn->status == (uint8)XACT_BEGIN) {
        /* slot reuse: drop stale waiters */
        (void)cm_atomic_set(&slot->wait_mask, 0);
    } else if (txn->status == (uint8)XACT_END) {
        /* kick generation for Phase-C waiters (MES AWAKE follows in kick_ub_waiters) */
        (void)cm_atomic32_inc(&slot->wake_seq);
    }
    CM_MFENCE;
    (void)cm_atomic_inc(&slot->seq);
}

void dtc_txn_hot_publish_item_locked(knl_session_t *session, tx_item_t *item, txn_t *txn, uint64 end_lsn)
{
    remote_sga_t *sga;
    hot_layout_t lay;
    undo_set_t *set;
    undo_t *undo;
    tx_id_t id;
    uint32 index;
    if (!dtc_txn_hot_enabled(session) || item == NULL || txn == NULL ||
        XMAP_INST_ID(item->xmap) != session->kernel->id) {
        return;
    }
    sga = &DRC_RES_CTX->remote_sga;
    if (!hot_layout_get(session, sga, session->kernel->id, &lay)) {
        OG_LOG_RUN_ERR("[TXN_HOT] publish skipped: invalid header, inst_id=%u", session->kernel->id);
        return;
    }
    set = UNDO_SET(session, session->kernel->id);
    id = tx_xmap_get_txid(session, item->xmap);
    if (id.seg_id >= lay.undo_segments) {
        OG_LOG_RUN_ERR("[TXN_HOT] publish skipped: invalid seg_id=%u, undo_segments=%u",
            id.seg_id, lay.undo_segments);
        return;
    }
    undo = &set->undos[id.seg_id];
    if (undo->capacity != lay.capacity_per_seg || id.item_id >= lay.capacity_per_seg) {
        OG_LOG_RUN_ERR("[TXN_HOT] publish skipped: capacity mismatch or invalid item_id, seg_id=%u, "
            "item_id=%u, undo_capacity=%u, hot_capacity=%u",
            id.seg_id, id.item_id, undo->capacity, lay.capacity_per_seg);
        return;
    }
    index = id.seg_id * lay.capacity_per_seg + id.item_id;
    dtc_txn_hot_t *slot = hot_slot_from_layout(&lay, index);
    if (slot == NULL) return;
    hot_publish_locked(slot, txn, item, end_lsn);
}

void dtc_txn_hot_publish_item(knl_session_t *session, tx_item_t *item, txn_t *txn, uint64 end_lsn)
{
    if (!dtc_txn_hot_enabled(session) || item == NULL || txn == NULL) {
        return;
    }
    cm_spin_lock(&item->lock, &session->stat->spin_stat.stat_txn);
    dtc_txn_hot_publish_item_locked(session, item, txn, end_lsn);
    cm_spin_unlock(&item->lock);
}

static dtc_txn_hot_t *hot_resolve_local_item(knl_session_t *session, tx_item_t *item)
{
    remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
    hot_layout_t lay;
    undo_set_t *set;
    undo_t *undo;
    tx_id_t id;
    uint32 index;

    if (!hot_layout_get(session, sga, session->kernel->id, &lay)) {
        return NULL;
    }
    set = UNDO_SET(session, session->kernel->id);
    id = tx_xmap_get_txid(session, item->xmap);
    if (id.seg_id >= lay.undo_segments) {
        return NULL;
    }
    undo = &set->undos[id.seg_id];
    if (undo->capacity != lay.capacity_per_seg || id.item_id >= lay.capacity_per_seg) {
        return NULL;
    }
    index = id.seg_id * lay.capacity_per_seg + id.item_id;
    return hot_slot_from_layout(&lay, index);
}

/* Hold item->lock; the next publication closes the unreadable commit epoch. */
void dtc_txn_hot_invalidate_item_locked(knl_session_t *session, tx_item_t *item)
{
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        return;
    }
    DTC_UB_SELF_SCOPE_OR_RETURN();
    dtc_txn_hot_t *slot = hot_resolve_local_item(session, item);

    if (slot == NULL) {
        return;
    }
    /*
     * The owner holds item->lock. Keep HOT unreadable from BEFORE commit SCN
     * allocation until the new END/PHASE1 snapshot is published. Another SCN
     * publisher can overtake this commit, so delaying its own fan-out is not
     * sufficient. Readers of an odd epoch fall back to the locked owner path.
     */
    if (((uint64)cm_atomic_get(&slot->seq) & 1) == 0) {
        (void)cm_atomic_inc(&slot->seq);
    }
    CM_MFENCE;
    /* A previous XA prepare record cannot certify the upcoming END record. */
    (void)cm_atomic_set(&slot->end_lsn, 0);
    CM_MFENCE;
}

void dtc_txn_hot_raise_ow_scn(knl_session_t *session, uint32 seg_id, knl_scn_t scn)
{
    remote_sga_t *sga;
    hot_layout_t lay;
    atomic_t *cell;
    int64 old_v;

    if (!dtc_txn_hot_enabled(session) || scn == 0) {
        return;
    }
    sga = &DRC_RES_CTX->remote_sga;
    if (!hot_layout_get(session, sga, session->kernel->id, &lay) || seg_id >= lay.undo_segments) {
        return;
    }
    cell = &hot_ow_scn_vec(&lay)[seg_id];
    do {
        old_v = cm_atomic_get(cell);
        if ((int64)scn <= old_v) {
            return;
        }
    } while (!cm_atomic_cas(cell, old_v, (int64)scn));
}

static uint64 hot_region_size_bytes(uint32 undo_segments, uint64 tran_buf_size)
{
    uint32 total_cap;
    uint32 cap;

    if (undo_segments == 0 || tran_buf_size < sizeof(tx_item_t)) {
        return 0;
    }
    total_cap = (uint32)(tran_buf_size / sizeof(tx_item_t));
    if (total_cap == 0 || total_cap % undo_segments != 0) {
        return 0;
    }
    cap = total_cap / undo_segments;
    return (uint64)hot_prefix_size(undo_segments) + (uint64)cap * undo_segments * sizeof(dtc_txn_hot_t);
}

uint64 dtc_txn_hot_pool_layout_end(const remote_sga_t *sga, uint32 undo_segments, uint64 tran_buf_size)
{
    uint64 layout_end = drc_get_shmem_scn_offset(sga) + drc_get_gbp_shmem_scn_size();
    uint64 hot_size = hot_region_size_bytes(undo_segments, tran_buf_size);

    if (hot_size == 0) {
        return layout_end;
    }
    return CM_CALC_ALIGN(layout_end, 64) + hot_size;
}

void dtc_txn_hot_rebuild(knl_session_t *session, undo_set_t *set, uint32 lseg_no, uint32 rseg_no)
{
    uint32 seg, id;
    remote_sga_t *sga;
    hot_layout_t lay;
    if (!dtc_txn_hot_enabled(session) || set == NULL || set->inst_id != session->kernel->id) {
        return;
    }
    sga = &DRC_RES_CTX->remote_sga;
    if (!hot_layout_get(session, sga, session->kernel->id, &lay)) {
        return;
    }
    for (seg = lseg_no; seg < rseg_no; seg++) {
        undo_t *undo = &set->undos[seg];
        for (id = 0; id < undo->capacity; id++) {
            dtc_txn_hot_t *slot;
            txn_t *txn = txn_addr(session, undo->items[id].xmap);

            slot = hot_slot_from_layout(&lay, seg * undo->capacity + id);
            if (slot != NULL) {
                hot_publish_locked(slot, txn, &undo->items[id], 0);
            }
        }
        dtc_txn_hot_raise_ow_scn(session, seg, undo->ow_scn);
    }
    if (rseg_no == session->kernel->attr.undo_segments) {
        (void)shmem_scn_rebind_if_needed();
    }
}

typedef struct st_txn_hot_read {
    txn_snapshot_t snap;
    uint64 end_lsn;
    dtc_txn_hot_t *slot;
} txn_hot_read_t;

/*
 * Switch-off body: the master seqlock read, no guard window.
 */
static status_t hot_read_base(dtc_txn_hot_t *slot, txn_hot_read_t *out)
{
    uint64 s0, s1, pack;
    uint32 retry = 0;
    do {
        s0 = cm_atomic_get(&slot->seq);
        if (s0 & 1) continue;
        CM_MFENCE;
        out->snap.scn = cm_atomic_get(&slot->scn);
        pack = cm_atomic_get(&slot->pack);
        out->end_lsn = (uint64)cm_atomic_get(&slot->end_lsn);
        CM_MFENCE;
        s1 = cm_atomic_get(&slot->seq);
        if (s0 == s1) {
            out->snap.xnum = (uint32)pack;
            out->snap.rmid = (uint16)(pack >> 32);
            out->snap.status = (uint8)(pack >> 48);
            out->snap.in_progress = (uint8)(pack >> 56);
            return OG_SUCCESS;
        }
    } while (++retry <= DTC_TXN_HOT_MAX_RETRY);
    return OG_ERROR;
}

static status_t hot_read_rc(dtc_txn_hot_t *slot, txn_hot_read_t *out)
{
    uint64 s0, s1, pack;
    uint32 retry = 0;
    bool32 rc_on = (bool32)(g_instance != NULL && g_instance->kernel.attr.enable_gbp_rc);
    uint32 home = SECUREC_UNLIKELY(rc_on) ? dtc_ub_address_node(slot) : DTC_UB_POOL_NODES;
    bool32 guarded = OG_FALSE;
    bool32 fault = OG_FALSE;
    cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;

    if (SECUREC_UNLIKELY(rc_on) && home < DTC_UB_POOL_NODES && dtc_ub_pool_is_down(home)) {
        return OG_ERROR;
    }
    guarded = (bool32)(SECUREC_UNLIKELY(rc_on) && dtc_gbp_sf_enabled() && home < DTC_UB_POOL_NODES &&
        home != (uint32)g_instance->kernel.id);
    if (guarded) {
        guard = cm_ub_guard_enter(CM_UB_OBJ_LO(slot), CM_UB_OBJ_HI(slot, sizeof(dtc_txn_hot_t)));
        if (guard == NULL) {
            return OG_ERROR;
        }
        if (sigsetjmp(guard->jb, 1) != 0) {
            cm_ub_guard_leave();
            guard = NULL;
            fault = OG_TRUE;
        }
    }
    if (fault) {
        dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
        dtc_gbp_sf_mark_down(home, "txn-hot slot SIGBUS");
        return OG_ERROR;
    }
    do {
        s0 = cm_atomic_get(&slot->seq);
        if (s0 & 1) continue;
        CM_MFENCE;
        out->snap.scn = cm_atomic_get(&slot->scn);
        pack = cm_atomic_get(&slot->pack);
        out->end_lsn = (uint64)cm_atomic_get(&slot->end_lsn);
        CM_MFENCE;
        s1 = cm_atomic_get(&slot->seq);
        if (s0 == s1) {
            out->snap.xnum = (uint32)pack;
            out->snap.rmid = (uint16)(pack >> 32);
            out->snap.status = (uint8)(pack >> 48);
            out->snap.in_progress = (uint8)(pack >> 56);
            return OG_SUCCESS;
        }
    } while (++retry <= DTC_TXN_HOT_MAX_RETRY);
    return OG_ERROR;
}

static status_t hot_read(dtc_txn_hot_t *slot, txn_hot_read_t *out)
{
    if (SECUREC_LIKELY(g_instance == NULL || !g_instance->kernel.attr.enable_gbp_rc)) {
        return hot_read_base(slot, out);
    }
    return hot_read_rc(slot, out);
}

static bool32 hot_need_wait_flush_log(xid_t xid, const txn_snapshot_t *snap, const txn_info_t *info)
{
    if (info->status == (uint8)XACT_BEGIN || info->is_owscn) {
        return OG_FALSE;
    }
    /* one-generation reuse: old xid END is inferred from the next BEGIN slot. */
    if (xid.xnum + 1 == snap->xnum && snap->status == (uint8)XACT_BEGIN) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

typedef enum en_hot_flush_wait {
    HOT_FLUSH_OK = 0,
    HOT_FLUSH_RETRY,
    HOT_FLUSH_FAIL
} hot_flush_wait_t;

static bool32 hot_owner_reachable(uint8 owner)
{
    cluster_view_t view;

    if (RC_REFORM_IN_PROGRESS) {
        return OG_FALSE;
    }
    rc_get_cluster_view(&view, OG_FALSE);
    return rc_bitmap64_exist(&view.bitmap, owner);
}

/* Wait T2→T3 for a real end_lsn, then wait owner node_flush_lsn. */
static hot_flush_wait_t hot_wait_same_gen_redo(knl_session_t *session, uint8 owner, dtc_txn_hot_t *slot,
    uint32 expect_xnum, uint64 end_lsn)
{
    remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
    txn_hot_read_t cur;
    date_t begin;
    uint64 flush_lsn;

    if (slot == NULL) {
        return HOT_FLUSH_FAIL;
    }
    if (DB_CLUSTER_NO_CMS) {
        return HOT_FLUSH_FAIL;
    }
    if (!sga->map_success[owner] && dtc_mmap_remote_data_buf(sga, owner) != OG_SUCCESS) {
        return HOT_FLUSH_FAIL;
    }
    bool32 rc_on = SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc);
    if (!hot_owner_reachable(owner) || (rc_on && dtc_ub_pool_is_down(owner))) {
        return HOT_FLUSH_FAIL;
    }

    begin = cm_monotonic_now();
    knl_begin_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN, OG_TRUE);
    while (end_lsn == 0) {
        if ((uint64)(cm_monotonic_now() - begin) >= (uint64)TXN_REQ_TIMEOUT * MICROSECS_PER_MILLISEC) {
            knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
            return HOT_FLUSH_FAIL;
        }
        if (!hot_owner_reachable(owner) || (rc_on && dtc_ub_pool_is_down(owner))) {
            knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
            return HOT_FLUSH_FAIL;
        }
        if (hot_read(slot, &cur) != OG_SUCCESS) {
            knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
            return HOT_FLUSH_FAIL;
        }
        if (cur.snap.xnum != expect_xnum) {
            knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
            return HOT_FLUSH_RETRY;
        }
        end_lsn = cur.end_lsn;
        if (end_lsn == 0) {
            cm_sleep(DTC_TXN_HOT_WAIT_FLUSH_INTERVAL);
        }
    }

    for (;;) {
        if (SECUREC_UNLIKELY(rc_on)) {
            bool32 fl_fault = OG_FALSE;
            flush_lsn = dtc_gbp_sf_peer_flush_lsn(owner, &fl_fault);
            if (fl_fault) {
                knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
                return HOT_FLUSH_FAIL;
            }
        } else {
            flush_lsn = drc_get_node_flush_lsn(sga, owner);
        }
        if (flush_lsn >= end_lsn) {
            knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
            return HOT_FLUSH_OK;
        }
        if (!hot_owner_reachable(owner) || (rc_on && dtc_ub_pool_is_down(owner)) ||
            (uint64)(cm_monotonic_now() - begin) >= (uint64)TXN_REQ_TIMEOUT * MICROSECS_PER_MILLISEC) {
            knl_end_session_wait(session, DTC_WAIT_PEER_FLUSH_LSN);
            return HOT_FLUSH_FAIL;
        }
        cm_sleep(DTC_TXN_HOT_WAIT_FLUSH_INTERVAL);
    }
}

status_t dtc_txn_hot_region_init(remote_sga_t *sga)
{
    uint32 self = g_instance->kernel.id;
    uint32 segs = g_instance->kernel.attr.undo_segments;
    uint32 total_cap = (uint32)(g_instance->kernel.attr.tran_buf_size / sizeof(tx_item_t));
    uint32 cap = (segs == 0) ? 0 : total_cap / segs;
    uint64 size = hot_region_size_bytes(segs, g_instance->kernel.attr.tran_buf_size);
    dtc_txn_hot_hdr_t *h;
    if (sga == NULL || sga->remote_buf_addr[self] == NULL || segs == 0 || cap == 0 || cap * segs != total_cap) return OG_ERROR;
    hot_layout_clear(self);
    sga->txn_hot_offset = CM_CALC_ALIGN(drc_get_shmem_scn_offset(sga) + drc_get_gbp_shmem_scn_size(), 64);
    if (sga->txn_hot_offset + size > sga->remote_total_pool_size) return OG_ERROR;
    h = hot_hdr(sga, self);
    knl_reset_large_memory((char *)h, size);
    h->magic = DTC_TXN_HOT_MAGIC; h->layout_ver = DTC_TXN_HOT_LAYOUT_VER;
    h->header_size = sizeof(dtc_txn_hot_hdr_t); h->hot_slot_size = sizeof(dtc_txn_hot_t);
    h->undo_segments = segs; h->capacity_per_seg = cap; h->txn_cap_per_inst = cap * segs;
    h->page_size = g_instance->kernel.attr.page_size; h->txn_hot_offset = sga->txn_hot_offset; h->region_size = size;
    h->layout_fingerprint = hot_layout_fingerprint(sga->txn_hot_offset, size, segs, cap, h->page_size);
    sga->txn_hot_region_size = size;
    hot_layout_store(self, sga->remote_buf_addr[self], sga->txn_hot_offset, segs, cap, cap * segs,
        hot_prefix_size(segs));
    {
        hot_layout_t lay;
        uint32 i;
        if (hot_layout_hit(self, &lay)) {
            undo_set_t *uset = &g_instance->kernel.undo_ctx.undo_sets[self];
            for (i = 0; i < segs; i++) {
                (void)cm_atomic_set(&hot_ow_scn_vec(&lay)[i], (int64)uset->undos[i].ow_scn);
            }
        }
    }
    sga->remote_pool_reserve_offset = sga->txn_hot_offset + size;
    (void)shmem_scn_rebind_if_needed();
    return OG_SUCCESS;
}

static status_t hot_get_info_from_snapshot(knl_session_t *session, bool32 is_scan, xid_t xid,
    const txn_snapshot_t *snapshot, knl_scn_t ow_scn, txn_info_t *info)
{
    info->xid.xmap = xid.xmap;
    info->xid.xnum = snapshot->xnum;
    info->is_owscn = OG_FALSE;

    if (xid.xnum == snapshot->xnum) {
        if (snapshot->status == (uint8)XACT_PHASE1 || snapshot->status == (uint8)XACT_PHASE2) {
            info->scn = snapshot->scn;
            info->status = (uint8)snapshot->status;
        } else if (snapshot->status != (uint8)XACT_END || (snapshot->in_progress && !is_scan)) {
            info->scn = DB_CURR_SCN(session);
            info->status = (uint8)XACT_BEGIN;
        } else {
            info->scn = snapshot->scn;
            info->status = (uint8)XACT_END;
        }
    } else if (xid.xnum + 1 == snapshot->xnum && snapshot->status == (uint8)XACT_BEGIN) {
        info->scn = snapshot->scn;
        info->status = (uint8)XACT_END;
    } else {
        /* >=2-gen reuse: same as tx_get_info else (END + is_owscn + undo->ow_scn). */
        info->status = (uint8)XACT_END;
        info->is_owscn = OG_TRUE;
        info->scn = ow_scn;
    }
    return OG_SUCCESS;
}

static status_t hot_fetch_by_xmap(knl_session_t *session, xmap_t xmap, uint8 owner, txn_hot_read_t *out)
{
    remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
    hot_layout_t lay;
    dtc_txn_hot_t *slot;
    tx_id_t id = tx_xmap_get_txid(session, xmap);

    if (!dtc_txn_hot_enabled(session) || owner >= OG_MAX_INSTANCES) {
        return OG_ERROR;
    }
    bool32 rc_on = SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc);
    if (rc_on && owner != (uint8)session->kernel->id && dtc_ub_pool_is_down(owner)) {
        (void)dtc_gbp_sf_try_remap(session, owner);
        if (dtc_ub_pool_is_down(owner)) {
            return OG_ERROR;
        }
    }
    (void)shmem_scn_rebind_if_needed();
    if (!sga->map_success[owner] && dtc_mmap_remote_data_buf(sga, owner) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (!hot_layout_get(session, sga, owner, &lay) || id.seg_id >= lay.undo_segments ||
        id.item_id >= lay.capacity_per_seg) {
        return OG_ERROR;
    }
    slot = hot_slot_from_layout(&lay, id.seg_id * lay.capacity_per_seg + id.item_id);
    if (slot == NULL) {
        return OG_ERROR;
    }
    {
        uint32 slot_home = rc_on ? dtc_ub_address_node(slot) : DTC_UB_POOL_NODES;
        bool32 guarded = (bool32)(rc_on && dtc_gbp_sf_enabled() && slot_home < DTC_UB_POOL_NODES &&
            slot_home != (uint32)session->kernel->id);
        bool32 fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(slot), CM_UB_OBJ_HI(slot, sizeof(dtc_txn_hot_t)));
            if (guard == NULL) {
                return OG_ERROR;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                fault = OG_TRUE;
            }
        }
        if (fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(slot_home, "txn-hot read SIGBUS");
            return OG_ERROR;
        }
        if (hot_read(slot, out) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    out->slot = slot;
    return OG_SUCCESS;
}

status_t dtc_get_txn_snapshot_from_hot(knl_session_t *session, xmap_t xmap, uint8 owner,
    txn_snapshot_t *snapshot)
{
    txn_hot_read_t hot_read_out;

    if (hot_fetch_by_xmap(session, xmap, owner, &hot_read_out) != OG_SUCCESS) {
        return OG_ERROR;
    }
    *snapshot = hot_read_out.snap;
    dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_SNAPSHOT_HOT);
    return OG_SUCCESS;
}

status_t dtc_get_txn_info_from_hot(knl_session_t *session, bool32 is_scan, xid_t xid, uint8 owner, txn_info_t *info)
{
    txn_hot_read_t hot_read_out;
    txn_snapshot_t *snap;
    hot_layout_t lay;
    remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
    knl_scn_t ow_scn;
    uint32 lag = 0;
    hot_flush_wait_t wret;

    for (;;) {
        if (hot_fetch_by_xmap(session, xid.xmap, owner, &hot_read_out) != OG_SUCCESS) {
            return OG_ERROR;
        }
        snap = &hot_read_out.snap;
        /* Slot lag: xid not published yet. Retry; do not use ow_scn (would fake END). */
        if (xid.xnum > snap->xnum) {
            if (lag++ < DTC_TXN_HOT_LAG_RETRY) {
                continue;
            }
            return OG_ERROR;
        }
        if (!hot_layout_get(session, sga, owner, &lay)) {
            return OG_ERROR;
        }
        if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) &&
            owner != (uint8)session->kernel->id && dtc_ub_pool_is_down(owner)) {
            return OG_ERROR;
        }
        if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc)) {
            if (!hot_load_ow_scn_checked(session, owner, &lay, XID_SEG_ID(xid), &ow_scn)) {
                return OG_ERROR;
            }
        } else {
            ow_scn = hot_load_ow_scn(&lay, XID_SEG_ID(xid));
        }
        if (hot_get_info_from_snapshot(session, is_scan, xid, snap, ow_scn, info) != OG_SUCCESS) {
            return OG_ERROR;
        }
        if (!hot_need_wait_flush_log(xid, snap, info)) {
            break;
        }
        wret = hot_wait_same_gen_redo(session, owner, hot_read_out.slot, xid.xnum, hot_read_out.end_lsn);
        if (wret == HOT_FLUSH_OK) {
            break;
        }
        if (wret == HOT_FLUSH_RETRY && lag++ < DTC_TXN_HOT_LAG_RETRY) {
            continue;
        }
        return OG_ERROR;
    }
    if (info->status == XACT_BEGIN) {
        info->scn = DB_CURR_SCN(session);
    } else if (DB_IS_PRIMARY(&session->kernel->db) && info->status == XACT_END && !info->is_owscn) {
        DB_SET_CURR_SCN(session, info->scn);
    }
    dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_INFO_HOT);
    return OG_SUCCESS;
}

static dtc_txn_hot_t *hot_slot_by_xid(knl_session_t *session, xid_t xid, uint8 owner)
{
    remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
    hot_layout_t lay;
    tx_id_t id;

    if (!dtc_txn_hot_enabled(session) || owner >= OG_MAX_INSTANCES) {
        return NULL;
    }
    if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) &&
        owner != (uint8)session->kernel->id && dtc_ub_pool_is_down(owner)) {
        (void)dtc_gbp_sf_try_remap(session, owner);
        if (dtc_ub_pool_is_down(owner)) {
            return NULL;
        }
    }
    (void)shmem_scn_rebind_if_needed();
    if (!sga->map_success[owner] && dtc_mmap_remote_data_buf(sga, owner) != OG_SUCCESS) {
        return NULL;
    }
    id = tx_xmap_get_txid(session, xid.xmap);
    if (!hot_layout_get(session, sga, owner, &lay) || id.seg_id >= lay.undo_segments ||
        id.item_id >= lay.capacity_per_seg) {
        return NULL;
    }
    return hot_slot_from_layout(&lay, id.seg_id * lay.capacity_per_seg + id.item_id);
}

static bool32 hot_try_observe_end(knl_session_t *session, xid_t xid, uint8 owner, bool32 count_info_hot)
{
    txn_info_t info;

    if (dtc_get_txn_info_from_hot(session, OG_FALSE, xid, owner, &info) != OG_SUCCESS) {
        return OG_FALSE;
    }
    if (info.status != (uint8)XACT_END) {
        return OG_FALSE;
    }
    (void)count_info_hot; /* info_hot already counted inside get_txn_info_from_hot */
    return OG_TRUE;
}

/*
 * Phase-C waiter: enroll on owner wait_mask, sleep on local cond (kicked by MES AWAKE
 * from kick_ub_waiters, or TX_WAIT_INTERVEL timeout), then re-read hot.
 * Does not send MES WAIT_TXN / wait for TXN_ACK.
 */
dtc_txn_hot_ub_wait_result_t dtc_txn_hot_ub_wait(knl_session_t *session, xid_t xid, uint8 owner)
{
    dtc_txn_hot_t *slot;
    uint64 my_bit;
    int32 seq0;
    uint8 self;

    if (!dtc_txn_hot_enabled(session) || owner >= OG_MAX_INSTANCES || RC_REFORM_IN_PROGRESS) {
        dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_WAIT_MES_FALLBACK);
        return DTC_TXN_HOT_UB_FALLBACK;
    }

    if (hot_try_observe_end(session, xid, owner, OG_TRUE)) {
        dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_WAIT_END);
        return DTC_TXN_HOT_UB_ENDED;
    }

    slot = hot_slot_by_xid(session, xid, owner);
    if (slot == NULL) {
        dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_WAIT_MES_FALLBACK);
        return DTC_TXN_HOT_UB_FALLBACK;
    }

    self = (uint8)session->kernel->id;
    if (self >= OG_MAX_INSTANCES) {
        dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_WAIT_MES_FALLBACK);
        return DTC_TXN_HOT_UB_FALLBACK;
    }
    my_bit = 1ULL << self;

    /* Ensure local wait object exists before enroll (avoid lost AWAKE). */
    if (!drc_local_txn_ensure(&xid)) {
        dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_WAIT_MES_FALLBACK);
        return DTC_TXN_HOT_UB_FALLBACK;
    }

    bool32 rc_on = SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc);
    if (rc_on && dtc_ub_pool_is_down(owner)) {
        dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_WAIT_MES_FALLBACK);
        return DTC_TXN_HOT_UB_FALLBACK;
    }

    {
        uint32 slot_home = rc_on ? dtc_ub_address_node(slot) : DTC_UB_POOL_NODES;
        bool32 guarded = (bool32)(rc_on && dtc_gbp_sf_enabled() && slot_home < DTC_UB_POOL_NODES &&
            slot_home != (uint32)session->kernel->id);
        bool32 fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(slot), CM_UB_OBJ_HI(slot, sizeof(dtc_txn_hot_t)));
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
            dtc_gbp_sf_mark_down(slot_home, "txn-hot wait enroll SIGBUS");
            dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_WAIT_MES_FALLBACK);
            return DTC_TXN_HOT_UB_FALLBACK;
        }
        seq0 = cm_atomic32_get(&slot->wake_seq);
        hot_wait_mask_or(&slot->wait_mask, my_bit);
        CM_MFENCE;
    }

    /* Lost-wakeup / already-ended checks after enroll. */
    if (hot_try_observe_end(session, xid, owner, OG_TRUE)) {
        dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_WAIT_UB_WAKE);
        return DTC_TXN_HOT_UB_ENDED;
    }
    int32 wake_seq_now;
    {
        uint32 slot_home = rc_on ? dtc_ub_address_node(slot) : DTC_UB_POOL_NODES;
        bool32 guarded = (bool32)(rc_on && dtc_gbp_sf_enabled() && slot_home < DTC_UB_POOL_NODES &&
            slot_home != (uint32)session->kernel->id);
        bool32 fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(slot), CM_UB_OBJ_HI(slot, sizeof(dtc_txn_hot_t)));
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
            dtc_gbp_sf_mark_down(slot_home, "txn-hot wait recheck SIGBUS");
            dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_WAIT_MES_FALLBACK);
            return DTC_TXN_HOT_UB_FALLBACK;
        }
        wake_seq_now = cm_atomic32_get(&slot->wake_seq);
    }
    if (wake_seq_now != seq0) {
        if (hot_try_observe_end(session, xid, owner, OG_TRUE)) {
            dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_WAIT_UB_WAKE);
            return DTC_TXN_HOT_UB_ENDED;
        }
    }

    if (RC_REFORM_IN_PROGRESS) {
        dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_WAIT_MES_FALLBACK);
        return DTC_TXN_HOT_UB_FALLBACK;
    }

    (void)drc_local_txn_wait(&xid);

    if (hot_try_observe_end(session, xid, owner, OG_TRUE)) {
        dtc_txn_hot_stat_inc(DTC_TXN_HOT_STAT_WAIT_UB_WAKE);
        return DTC_TXN_HOT_UB_ENDED;
    }

    /* Still ACTIVE: stay on UB path (caller retries). No MES tax. */
    return DTC_TXN_HOT_UB_PENDING;
}

void dtc_txn_hot_kick_ub_waiters(knl_session_t *session, xid_t *xid, knl_scn_t scn,
    dtc_txn_hot_send_awake_t send_func)
{
    dtc_txn_hot_t *slot;
    int64 mask;
    uint8 i;

    if (session == NULL || xid == NULL || send_func == NULL || !dtc_txn_hot_enabled(session)) {
        return;
    }
    if (xid_get_inst_id(session, *xid) != session->kernel->id) {
        return;
    }

    slot = hot_slot_by_xid(session, *xid, (uint8)session->kernel->id);
    if (slot == NULL) {
        return;
    }

    /* wake_seq already bumped in hot_publish_locked on END; take enrolled mask. */
    mask = hot_wait_mask_xchg0(&slot->wait_mask);
    if (mask == 0) {
        return;
    }

    for (i = 0; i < OG_MAX_INSTANCES; i++) {
        if (((uint64)mask & (1ULL << i)) == 0) {
            continue;
        }
        if (i == session->kernel->id) {
            continue;
        }
        send_func(session, xid, scn, i, MES_CMD_AWAKE_TXN);
    }
}
