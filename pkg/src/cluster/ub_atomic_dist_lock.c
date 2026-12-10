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
 * -------------------------------------------------------------------------
 *
 * ub_atomic_dist_lock.c
 *
 *
 * IDENTIFICATION
 * src/cluster/ub_atomic_dist_lock.c
 *
 * Design overview
 * ---------------
 * The cluster supports at most 8 nodes. S "presence" and write-waiter
 * "presence" for every node are encoded as two 8-bit bitmaps and packed
 * into the SAME atomic word as the writer owner fields and the
 * readonly (store-fence) flag. This keeps every state transition a single
 * CAS, which guarantees "S held" and "X held" can never both be observed
 * true at the same time, and eliminates the TOCTOU between readonly and
 * lock acquisition.
 * The writer owner remains valid while either X or readonly is set, so
 * releasing X before store does not lose the store-fence owner's identity.
 *
 * The EXACT number of S (or X-waiter) holders per node is intentionally
 * NOT stored in the shared word - only "does this node have at least
 * one" (a presence bit). The exact count is kept in ub_rw_lock_local_t,
 * which is node-local, non-shared-memory bookkeeping stored in
 * buf_ctrl_t. Only the 0<->non-zero edge transitions touch the shared
 * word; steady-state lock/unlock calls that are already "non-zero" do
 * not touch the cross-node atomic at all.
 *
 * Crash recovery uses a single CAS after fencing the aborted node. S/WW
 * cleanup preserves the writer owner; clearing the aborted writer's X
 * and readonly requires page recovery to be complete and ordinary page
 * access to remain gated until publication finishes.
 * -------------------------------------------------------------------------
 */

#include <stdatomic.h>
#include <sched.h>
#include <limits.h>
#include <stdint.h>
#include <stdbool.h>
#include "cm_defs.h"
#include "cm_log.h"
#include "cm_thread.h"
#include "cm_spinlock.h"
#include "cm_ub_fault.h"
#include "knl_cluster_module.h"
#include "cm_ub_sdk.h"
#include "ub_rw_lock_local.h"
#include "ub_rw_lock_recovery.h"

static _Atomic(ub_rw_lock_wait_hook_t) g_gbp_wait_hook;
static __thread bool32 g_gbp_wait_interrupted;
/* Reboot-only _ENABLE_GBP_RC. FALSE keeps the base lock semantics; the word
 * layout itself is an internal ABI and is shared by both modes. */
static bool32 g_gbp_rc_enabled = OG_FALSE;

void ub_rw_lock_set_gbp_rc(bool32 enabled)
{
    __atomic_store_n(&g_gbp_rc_enabled, enabled, __ATOMIC_RELEASE);
}

static inline bool32 gbp_rc_enabled(void)
{
    return __atomic_load_n(&g_gbp_rc_enabled, __ATOMIC_ACQUIRE);
}

/*
 * edge_lock is held while the shared lock word is read/CASed.  Record it in
 * the UB guard undo stack so a SIGBUS captured by the enclosing GBP guard is
 * unwound by releasing this spinlock instead of leaking it.  Pop before the
 * unlock: no shared-memory access may happen between the pop and the unlock,
 * otherwise a fault in that gap would see the record and the real state
 * disagree.
 *
 * track is the operation's single read of the reboot-only switch.  The value
 * is stable for the whole lock operation, so pass it down instead of reloading
 * it for every edge lock (RC=off keeps one load per lock operation).
 */
#define UB_EDGE_LOCK(local, track)              \
    do {                                        \
        cm_spin_lock(&(local)->edge_lock, NULL); \
        if (SECUREC_UNLIKELY(track)) {          \
            cm_ub_undo_push_lock(&(local)->edge_lock, (uint32_t)__LINE__); \
        }                                       \
    } while (0)

#define UB_EDGE_UNLOCK(local, track)            \
    do {                                        \
        if (SECUREC_UNLIKELY(track)) {          \
            cm_ub_undo_pop_lock(&(local)->edge_lock); \
        }                                       \
        cm_spin_unlock(&(local)->edge_lock);    \
    } while (0)

void ub_rw_lock_set_wait_hook(ub_rw_lock_wait_hook_t hook)
{
    atomic_store_explicit(&g_gbp_wait_hook, hook, memory_order_release);
}

bool32 ub_rw_lock_take_interrupted(void)
{
    bool32 interrupted = g_gbp_wait_interrupted;
    g_gbp_wait_interrupted = OG_FALSE;
    return interrupted;
}

static inline bool32 gbp_wait_cancelled(const ub_rw_lock_t *lock)
{
    ub_rw_lock_wait_hook_t hook = atomic_load_explicit(&g_gbp_wait_hook, memory_order_acquire);
    if (SECUREC_UNLIKELY(hook != NULL) && hook(lock)) {
        g_gbp_wait_interrupted = OG_TRUE;
        return OG_TRUE;
    }
    return OG_FALSE;
}

#if defined(__x86_64__)
#include <immintrin.h>
#define cpu_pause()  \
    {                \
        _mm_pause(); \
    }
#elif defined(__aarch64__)
#define cpu_pause()                    \
    {                                  \
        __asm__ __volatile__("yield"); \
    }
#else
#define cpu_pause() \
    {               \
    }
#endif

#define SPIN_YIELD_THRESHOLD 100

/* ================= lock_word layout =================
 *
 * [7:0]   s_bitmap  - bit i set => node i currently holds >=1 S
 * [15:8]  ww_bitmap - bit i set => node i currently has >=1 pending X waiter
 * [16]    x_held    - 1 if X is currently held
 * [20:17] x_node    - writer node id (0..7), 0xF if neither X nor readonly is set
 * [52:21] x_tid     - writer tid, valid if x_held || readonly
 * [53]    readonly  - store-fence flag (begin_page_store/end_page_store)
 * [63:54] reserved
 */

#ifndef UB_RW_LOCK_MAX_NODES
#define UB_RW_LOCK_MAX_NODES 8U
#endif

/* Recovery modes for ub_rw_lock_recover_abort_node */
#ifndef UB_RW_RECOVER_S_ONLY
#define UB_RW_RECOVER_S_ONLY  0U
#define UB_RW_RECOVER_ALL     1U
#endif

#define GBP_S_BITMAP_SHIFT   0U
#define GBP_S_BITMAP_MASK    0xFFULL
#define GBP_WW_BITMAP_SHIFT  8U
#define GBP_WW_BITMAP_MASK   0xFFULL
#define GBP_X_HELD_SHIFT     16U
#define GBP_X_HELD_MASK      0x1ULL
#define GBP_X_NODE_SHIFT     17U
#define GBP_X_NODE_MASK      0xFULL
#define GBP_X_TID_SHIFT      21U
#define GBP_X_TID_MASK       0xFFFFFFFFULL
#define GBP_READONLY_SHIFT   53U
#define GBP_READONLY_MASK    0x1ULL
#define GBP_LOCK_NODE_INVALID_VALUE 0xFU
#define GBP_LOCK_TID_INVALID_VALUE (-1)

struct ub_rw_lock {
    atomic_uint_fast64_t lock_word;
    char padding[UB_RW_LOCK_SIZE - sizeof(atomic_uint_fast64_t)];
};

static inline bool32 gbp_node_id_valid(uint8_t node_id)
{
    return (bool32)(node_id < UB_RW_LOCK_MAX_NODES);
}

static inline uint64_t gbp_lock_pack(uint8_t s_bitmap, uint8_t ww_bitmap, bool32 x_held, uint8_t x_node,
    int32 x_tid, bool32 readonly)
{
    uint64_t w = 0;

    if (!x_held && !readonly) {
        x_node = GBP_LOCK_NODE_INVALID_VALUE;
        x_tid = GBP_LOCK_TID_INVALID_VALUE;
    }

    w |= ((uint64_t)s_bitmap & GBP_S_BITMAP_MASK) << GBP_S_BITMAP_SHIFT;
    w |= ((uint64_t)ww_bitmap & GBP_WW_BITMAP_MASK) << GBP_WW_BITMAP_SHIFT;
    w |= (x_held ? 1ULL : 0ULL) << GBP_X_HELD_SHIFT;
    w |= ((uint64_t)x_node & GBP_X_NODE_MASK) << GBP_X_NODE_SHIFT;
    w |= ((uint64_t)(uint32_t)x_tid & GBP_X_TID_MASK) << GBP_X_TID_SHIFT;
    w |= (readonly ? 1ULL : 0ULL) << GBP_READONLY_SHIFT;
    return w;
}

static inline void gbp_lock_unpack(uint64_t w, uint8_t *s_bitmap, uint8_t *ww_bitmap, bool32 *x_held,
    uint8_t *x_node, int32 *x_tid, bool32 *readonly)
{
    *s_bitmap = (uint8_t)((w >> GBP_S_BITMAP_SHIFT) & GBP_S_BITMAP_MASK);
    *ww_bitmap = (uint8_t)((w >> GBP_WW_BITMAP_SHIFT) & GBP_WW_BITMAP_MASK);
    *x_held = (bool32)((w >> GBP_X_HELD_SHIFT) & GBP_X_HELD_MASK);
    *x_node = (uint8_t)((w >> GBP_X_NODE_SHIFT) & GBP_X_NODE_MASK);
    *x_tid = (int32)(uint32_t)((w >> GBP_X_TID_SHIFT) & GBP_X_TID_MASK);
    *readonly = (bool32)((w >> GBP_READONLY_SHIFT) & GBP_READONLY_MASK);
}

static inline uint64_t gbp_lock_word_empty(void)
{
    return gbp_lock_pack(0, 0, OG_FALSE, GBP_LOCK_NODE_INVALID_VALUE, GBP_LOCK_TID_INVALID_VALUE, OG_FALSE);
}

static inline bool32 gbp_lock_cas(atomic_uint_fast64_t *lock_word, uint64_t *expected, uint64_t desired)
{
    return atomic_compare_exchange_weak_explicit(lock_word, expected, desired, memory_order_acq_rel,
        memory_order_relaxed);
}

static inline bool32 gbp_lock_is_x_held_word(uint64_t w, uint8_t node_id, int32 tid)
{
    uint8_t s_bitmap, ww_bitmap, x_node;
    bool32 x_held, readonly;
    int32 x_tid;

    gbp_lock_unpack(w, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);
    (void)s_bitmap;
    (void)ww_bitmap;
    (void)readonly;
    return (bool32)(x_held && x_node == node_id && x_tid == tid);
}

static inline bool32 gbp_lock_get_readonly_word(uint64_t w)
{
    return (bool32)((w >> GBP_READONLY_SHIFT) & GBP_READONLY_MASK);
}

static inline uint64_t gbp_lock_make_x(uint8_t node_id, int32 tid)
{
    return gbp_lock_pack(0, 0, OG_TRUE, node_id, tid, OG_FALSE);
}

/* ================= S presence bit: open/close on local edge =================
 *
 * The "opener" is the thread whose local fetch_add crossed 0->1.
 * It CASes the shared S bit for this node, honoring writer priority
 * (does not set the bit while X is held or a write-waiter is pending).
 *
 * The "follower" is a concurrent thread whose local fetch_add returned >0.
 * It must NOT assume the opener already published the bit - it waits
 * for the actual observation (gbp_s_bit_wait_open).
 */

static bool32 gbp_s_bit_open(struct ub_rw_lock *lock, ub_rw_lock_local_t *local, uint8_t node_id,
    bool32 track)
{
    uint32_t spin = 0;

    for (;;) {
        if (gbp_wait_cancelled(lock)) {
            return OG_FALSE;
        }
        UB_EDGE_LOCK(local, track);
        uint64_t old = atomic_load_explicit(&lock->lock_word, memory_order_acquire);
        uint8_t s_bitmap, ww_bitmap, x_node;
        bool32 x_held, readonly;
        int32 x_tid;

        gbp_lock_unpack(old, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);

        if (s_bitmap & (1U << node_id)) {
            UB_EDGE_UNLOCK(local, track);
            return OG_TRUE; /* already visible - idempotent */
        }
        /*
         * S may be acquired while the store fence is active.  The read path
         * treats readonly as "publication pending": after acquiring S it
         * re-checks the fence/page, drops the S reference and retries, so the
         * writer can drain S and finish the store.  Keeping this semantic
         * preserves the recovery and unit-test expectations around S during
         * a fence.
         */
        if (!x_held && ww_bitmap == 0) {
            uint64_t neww = gbp_lock_pack((uint8_t)(s_bitmap | (1U << node_id)), ww_bitmap, x_held, x_node,
                x_tid, readonly);
            uint64_t expected = old;
            if (gbp_lock_cas(&lock->lock_word, &expected, neww)) {
                UB_EDGE_UNLOCK(local, track);
                return OG_TRUE;
            }
        }
        UB_EDGE_UNLOCK(local, track);
        cpu_pause();
        spin++;
        if (spin > SPIN_YIELD_THRESHOLD) {
            sched_yield();
            spin = 0;
        }
    }
}

static bool32 gbp_s_bit_wait_open(struct ub_rw_lock *lock, uint8_t node_id)
{
    uint32_t spin = 0;

    for (;;) {
        if (gbp_wait_cancelled(lock)) {
            return OG_FALSE;
        }
        uint64_t w = atomic_load_explicit(&lock->lock_word, memory_order_acquire);
        uint8_t s_bitmap = (uint8_t)((w >> GBP_S_BITMAP_SHIFT) & GBP_S_BITMAP_MASK);

        if (s_bitmap & (1U << node_id)) {
            return OG_TRUE;
        }
        cpu_pause();
        spin++;
        if (spin > SPIN_YIELD_THRESHOLD) {
            sched_yield();
            spin = 0;
        }
    }
}

/* Return true if any node has a pending X waiter (advisory; stale OK). */
static inline bool32 gbp_s_writer_pending(struct ub_rw_lock *lock)
{
    uint64_t w = atomic_load_explicit(&lock->lock_word, memory_order_acquire);
    uint8_t ww_bitmap = (uint8_t)((w >> GBP_WW_BITMAP_SHIFT) & GBP_WW_BITMAP_MASK);

    return (ww_bitmap != 0);
}

/* Block until no write-waiter is pending (ww_bitmap == 0). */
static bool32 gbp_s_wait_writer_drain(struct ub_rw_lock *lock)
{
    uint32_t spin = 0;

    for (;;) {
        if (gbp_wait_cancelled(lock)) {
            return OG_FALSE;
        }
        if (!gbp_s_writer_pending(lock)) {
            return OG_TRUE;
        }
        cpu_pause();
        spin++;
        if (spin > SPIN_YIELD_THRESHOLD) {
            sched_yield();
            spin = 0;
        }
    }
}

/*
 * Called by the thread whose local fetch_sub brought the count to 0.
 * Must re-verify under the local edge lock that the count is STILL 0
 * before clearing the shared bit, otherwise a concurrent new acquirer
 * could be left with the bit cleared while it genuinely holds S.
 */
static void gbp_s_bit_close(struct ub_rw_lock *lock, ub_rw_lock_local_t *local, uint8_t node_id,
    bool32 track)
{
    uint32_t spin = 0;

    for (;;) {
        UB_EDGE_LOCK(local, track);
        if (SECUREC_UNLIKELY(cm_atomic32_get(&local->s_ref) != 0)) {
            UB_EDGE_UNLOCK(local, track);
            return; /* someone re-acquired locally in the meantime; leave bit as-is */
        }
        uint64_t old = atomic_load_explicit(&lock->lock_word, memory_order_acquire);
        uint8_t s_bitmap, ww_bitmap, x_node;
        bool32 x_held, readonly;
        int32 x_tid;

        gbp_lock_unpack(old, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);
        if (!(s_bitmap & (1U << node_id))) {
            UB_EDGE_UNLOCK(local, track);
            break; /* already cleared */
        }
        uint64_t neww = gbp_lock_pack((uint8_t)(s_bitmap & (uint8_t)~(1U << node_id)), ww_bitmap, x_held, x_node,
            x_tid, readonly);
        uint64_t expected = old;
        if (gbp_lock_cas(&lock->lock_word, &expected, neww)) {
            UB_EDGE_UNLOCK(local, track);
            break;
        }
        UB_EDGE_UNLOCK(local, track);
        cpu_pause();
        spin++;
        if (spin > SPIN_YIELD_THRESHOLD) {
            sched_yield();
            spin = 0;
        }
    }
}

/* ================= write-waiter presence bit =================
 *
 * Advisory only: consulted by S acquirers as a "back off, a writer is
 * waiting" hint. It does not participate in the S/X mutual-exclusion CAS,
 * so staleness here only affects fairness, never safety.
 */
static void gbp_ww_bit_open(struct ub_rw_lock *lock, ub_rw_lock_local_t *local, uint8_t node_id,
    bool32 track)
{
    uint32_t spin = 0;

    for (;;) {
        UB_EDGE_LOCK(local, track);
        uint64_t old = atomic_load_explicit(&lock->lock_word, memory_order_acquire);
        uint8_t s_bitmap, ww_bitmap, x_node;
        bool32 x_held, readonly;
        int32 x_tid;

        gbp_lock_unpack(old, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);
        if (ww_bitmap & (1U << node_id)) {
            UB_EDGE_UNLOCK(local, track);
            break;
        }
        uint64_t neww = gbp_lock_pack(s_bitmap, (uint8_t)(ww_bitmap | (1U << node_id)), x_held, x_node,
            x_tid, readonly);
        uint64_t expected = old;
        if (gbp_lock_cas(&lock->lock_word, &expected, neww)) {
            UB_EDGE_UNLOCK(local, track);
            break;
        }
        UB_EDGE_UNLOCK(local, track);
        cpu_pause();
        spin++;
        if (spin > SPIN_YIELD_THRESHOLD) {
            sched_yield();
            spin = 0;
        }
    }
}

static void gbp_ww_bit_close(struct ub_rw_lock *lock, ub_rw_lock_local_t *local, uint8_t node_id,
    bool32 track)
{
    uint32_t spin = 0;

    for (;;) {
        UB_EDGE_LOCK(local, track);
        if (SECUREC_UNLIKELY(cm_atomic32_get(&local->ww_ref) != 0)) {
            UB_EDGE_UNLOCK(local, track);
            return;
        }
        uint64_t old = atomic_load_explicit(&lock->lock_word, memory_order_acquire);
        uint8_t s_bitmap, ww_bitmap, x_node;
        bool32 x_held, readonly;
        int32 x_tid;

        gbp_lock_unpack(old, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);
        if (!(ww_bitmap & (1U << node_id))) {
            UB_EDGE_UNLOCK(local, track);
            break;
        }
        uint64_t neww = gbp_lock_pack(s_bitmap, (uint8_t)(ww_bitmap & (uint8_t)~(1U << node_id)), x_held, x_node,
            x_tid, readonly);
        uint64_t expected = old;
        if (gbp_lock_cas(&lock->lock_word, &expected, neww)) {
            UB_EDGE_UNLOCK(local, track);
            break;
        }
        UB_EDGE_UNLOCK(local, track);
        cpu_pause();
        spin++;
        if (spin > SPIN_YIELD_THRESHOLD) {
            sched_yield();
            spin = 0;
        }
    }
}

static void gbp_ww_open(struct ub_rw_lock *lock, ub_rw_lock_local_t *local, uint8_t node_id,
    bool32 track)
{
    int32 prev = cm_atomic32_add(&local->ww_ref, 1) - 1;
    /* Keep the local ref recoverable until the matching close: a fault inside
     * the edge-locked bit update must not leave a writer counted forever.
     * Only tracked when the recovery engine can arm guard frames. */
    if (SECUREC_UNLIKELY(track)) {
        cm_ub_undo_push_ref(&local->ww_ref, -1, (uint32_t)__LINE__);
    }
    if (prev == 0) {
        gbp_ww_bit_open(lock, local, node_id, track);
    }
}

static void gbp_ww_close(struct ub_rw_lock *lock, ub_rw_lock_local_t *local, uint8_t node_id,
    bool32 track)
{
    int32 remaining = cm_atomic32_add(&local->ww_ref, -1);
    if (SECUREC_UNLIKELY(track)) {
        cm_ub_undo_pop_ref(&local->ww_ref, -1);
    }
    if (remaining == 0) {
        gbp_ww_bit_close(lock, local, node_id, track);
    }
}

/* ================= readonly (store-fence) ================= */

bool32 ub_rw_lock_get_readonly(ub_rw_lock_t *lock);
int32 ub_rw_lock_get_state(ub_rw_lock_t *lock);

void ub_rw_lock_set_readonly(ub_rw_lock_t *lock, bool32 readonly, const char *phase)
{
    bool32 oldv;
    int32 state;
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;

    if (SECUREC_UNLIKELY(lock == NULL)) {
        OG_LOG_DEBUG_INF("[GBP-LOCK-READONLY-DIAG][%s] lock is NULL, want:%d tid:%d",
            phase != NULL ? phase : "unknown", (int32)readonly, (int32)cm_get_current_thread_id());
        return;
    }

    oldv = ub_rw_lock_get_readonly(lock);
    state = ub_rw_lock_get_state(lock);

    if (SECUREC_LIKELY(!gbp_rc_enabled())) {
        /* Switch-off semantics: the fence is a raw bit toggle and does not
         * require X or an existing owner. */
        for (;;) {
            uint64_t old = atomic_load_explicit(&l->lock_word, memory_order_acquire);
            uint64_t neww = readonly ? (old | (1ULL << GBP_READONLY_SHIFT)) :
                (old & ~(1ULL << GBP_READONLY_SHIFT));
            uint64_t expected = old;
            if (gbp_lock_cas(&l->lock_word, &expected, neww)) {
                break;
            }
        }
        OG_LOG_DEBUG_INF("[GBP-LOCK-READONLY-DIAG][%s] lock_ptr:%llu old:%d want:%d after:%d lock_state:%d "
            "tid:%d (base semantics)", phase != NULL ? phase : "unknown", (uint64)(uintptr_t)lock, (int32)oldv,
            (int32)readonly, (int32)readonly, state, (int32)cm_get_current_thread_id());
        return;
    }

    for (;;) {
        uint64_t old = atomic_load_explicit(&l->lock_word, memory_order_acquire);
        uint8_t s_bitmap, ww_bitmap, x_node;
        bool32 x_held, old_readonly;
        int32 x_tid;

        gbp_lock_unpack(old, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &old_readonly);
        /* A new fence inherits its owner from X; an existing fence may be reasserted. */
        if (SECUREC_UNLIKELY(readonly && !x_held && !old_readonly)) {
            OG_LOG_RUN_ERR("[GBP-LOCK] cannot begin page store without X, phase:%s",
                phase != NULL ? phase : "unknown");
            return;
        }
        /* pack clears the owner only after both X and the fence have been released. */
        uint64_t neww = gbp_lock_pack(s_bitmap, ww_bitmap, x_held, x_node, x_tid, readonly);
        uint64_t expected = old;
        if (gbp_lock_cas(&l->lock_word, &expected, neww)) {
            break;
        }
    }

    OG_LOG_DEBUG_INF("[GBP-LOCK-READONLY-DIAG][%s] lock_ptr:%llu old:%d want:%d after:%d lock_state:%d tid:%d",
        phase != NULL ? phase : "unknown", (uint64)(uintptr_t)lock, (int32)oldv, (int32)readonly, (int32)readonly,
        state, (int32)cm_get_current_thread_id());
}

bool32 ub_rw_lock_get_readonly(ub_rw_lock_t *lock)
{
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;
    uint64_t w = atomic_load_explicit(&l->lock_word, memory_order_acquire);
    return gbp_lock_get_readonly_word(w);
}

/* ================= X lock helpers ================= */

static inline bool32 gbp_lock_x_try_rollback(ub_rw_lock_t *lock, const ub_location_t *location)
{
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;
    uint64_t oldw = atomic_load_explicit(&l->lock_word, memory_order_acquire);
    uint8_t s_bitmap, ww_bitmap, x_node;
    bool32 x_held, readonly;
    int32 x_tid;
    uint64_t neww;
    bool32 track;

    if (SECUREC_UNLIKELY(!gbp_lock_is_x_held_word(oldw, location->node_id, location->tid))) {
        return OG_FALSE;
    }
    track = gbp_rc_enabled();
    gbp_lock_unpack(oldw, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);
    neww = gbp_lock_pack(s_bitmap, ww_bitmap, OG_FALSE, track ? x_node : 0,
        track ? x_tid : GBP_LOCK_TID_INVALID_VALUE, readonly);
    return gbp_lock_cas(&l->lock_word, &oldw, neww);
}

/*
 * Now that readonly is in the same lock_word, the CAS itself atomically
 * checks readonly: if someone sets readonly between our load and CAS,
 * the expected value won't match and the CAS fails - no rollback needed.
 */
static inline bool32 gbp_lock_x_cas_after_readonly_check(ub_rw_lock_t *lock,
    uint64_t expected, uint64_t neww)
{
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;

    if (SECUREC_UNLIKELY(gbp_lock_get_readonly_word(expected))) {
        return OG_FALSE;
    }

    return gbp_lock_cas(&l->lock_word, &expected, neww);
}

uint64 ub_rw_lock_get_owner_node(ub_rw_lock_t *lock)
{
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;
    uint64_t w = atomic_load_explicit(&l->lock_word, memory_order_acquire);
    uint8_t s_bitmap, ww_bitmap, x_node;
    bool32 x_held, readonly;
    int32 x_tid;

    gbp_lock_unpack(w, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);
    (void)s_bitmap;
    (void)ww_bitmap;
    if (!x_held && !(readonly && gbp_rc_enabled())) {
        return UINT64_MAX;
    }
    return ((uint64)x_node << 32) | (uint32)x_tid;
}

int32 ub_rw_lock_get_state(ub_rw_lock_t *lock)
{
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;
    uint64_t w = atomic_load_explicit(&l->lock_word, memory_order_relaxed);
    uint8_t s_bitmap, ww_bitmap, x_node;
    bool32 x_held, readonly;
    int32 x_tid;

    gbp_lock_unpack(w, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);
    (void)ww_bitmap;
    (void)x_node;
    (void)x_tid;
    (void)readonly;
    if (x_held) {
        return INT32_MIN;
    }
    return __builtin_popcount((uint32_t)s_bitmap);
}

/* ================= create / free ================= */

void ub_rw_lock_create(ub_rw_lock_t *lock, const ub_lock_config_t *config, const ub_location_t *location)
{
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;

    (void)config;
    (void)location;

    atomic_store_explicit(&l->lock_word, gbp_lock_word_empty(), memory_order_relaxed);
}

void ub_rw_lock_free(ub_rw_lock_t *lock, const ub_location_t *location)
{
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;

    (void)location;

    atomic_store_explicit(&l->lock_word, gbp_lock_word_empty(), memory_order_relaxed);
}

/* ================= S lock / unlock ================= */

ub_lock_result_t ub_rw_lock_s_lock_local(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location, ub_rw_lock_local_t *local)
{
    (void)policy;
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;
    uint8_t node_id = location->node_id;
    int32 prev;

    if (SECUREC_UNLIKELY(!gbp_node_id_valid(node_id) || local == NULL)) {
        OG_LOG_RUN_ERR("[GBP-LOCK] S lock fail, invalid node_id:%u or null local", node_id);
        return UB_LOCK_ERROR;
    }

    bool32 track = gbp_rc_enabled();

    /*
     * Write-priority fairness: a follower must not bump s_ref while a writer
     * is waiting (ww_bitmap != 0). Opener path (s_ref == 0) skips this loop
     * and relies on gbp_s_bit_open to gate on ww_bitmap instead.
     * Re-check s_ref after each drain: holders may release while we wait,
     * promoting us from follower to opener candidate.
     */
    for (;;) {
        if (cm_atomic32_get(&local->s_ref) == 0) {
            break; /* opener: gbp_s_bit_open handles ww_bitmap */
        }
        if (!gbp_s_writer_pending(l)) {
            break; /* follower OK: no writer waiting globally */
        }
        if (!gbp_s_wait_writer_drain(l)) {
            return UB_LOCK_ERROR;
        }
    }

    prev = cm_atomic32_add(&local->s_ref, 1) - 1;
    if (SECUREC_UNLIKELY(track)) {
        cm_ub_undo_push_ref(&local->s_ref, -1, (uint32_t)__LINE__);
    }
    bool32 opened = prev != 0 ? gbp_s_bit_wait_open(l, node_id) : gbp_s_bit_open(l, local, node_id, track);
    if (SECUREC_UNLIKELY(track)) {
        cm_ub_undo_pop_ref(&local->s_ref, -1);
    }
    if (!opened) {
        if (cm_atomic32_add(&local->s_ref, -1) == 0) {
            gbp_s_bit_close(l, local, node_id, track);
        }
        return UB_LOCK_ERROR;
    }
    return UB_LOCK_SUCCESS;
}

ub_lock_result_t ub_rw_lock_s_unlock_local(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location, ub_rw_lock_local_t *local)
{
    (void)policy;
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;
    uint8_t node_id = location->node_id;
    int32 remaining;

    if (SECUREC_UNLIKELY(!gbp_node_id_valid(node_id) || local == NULL)) {
        OG_LOG_RUN_ERR("[GBP-LOCK] S unlock fail, invalid node_id:%u or null local", node_id);
        return UB_LOCK_ERROR;
    }

    if (SECUREC_UNLIKELY(cm_atomic32_get(&local->s_ref) == 0)) {
        OG_LOG_RUN_ERR("[GBP-LOCK] S unlock fail, node:%u tid:%d has no local S ref", node_id, location->tid);
        return UB_LOCK_ERROR;
    }

    /* cm_atomic32_add is add_fetch (returns NEW). Match gbp_ww_close. */
    remaining = cm_atomic32_add(&local->s_ref, -1);
    if (remaining == 0) {
        /* The switch is only needed when the shared S bit is actually closed. */
        gbp_s_bit_close(l, local, node_id, gbp_rc_enabled());
    }
    return UB_LOCK_SUCCESS;
}

/* ================= page store (readonly fence) ================= */

void ub_rw_lock_begin_page_store(ub_rw_lock_t *lock)
{
    ub_rw_lock_set_readonly(lock, OG_TRUE, "begin_page_store");
}

void ub_rw_lock_end_page_store(ub_rw_lock_t *lock)
{
    ub_rw_lock_set_readonly(lock, OG_FALSE, "end_page_store");
}

/* ================= X lock (privileged, for store / reenter) =================
 *
 * Unified privileged X acquisition path for two scenarios that are both
 * legally allowed to bypass the readonly store fence and do not need to
 * publish a write-waiter bit:
 *   - drc_gbp_distribute_lock_for_store: caller is the redo-apply store
 *     itself, so waiting on the fence would deadlock against itself.
 *   - drc_gbp_distribute_lock_reenter: caller is the session that owns
 *     the current store fence, reentering after buf_leave_page(changed).
 * Both cases must match the retained fence owner before bypassing readonly.
 * Recovery must finish or explicitly transfer the old fence before another
 * writer may acquire X here. This function does not open the local ww_ref.
 */

ub_lock_result_t ub_rw_lock_x_lock_reenter(ub_rw_lock_t *lock, const ub_location_t *location)
{
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;
    uint32_t spinCount = 0;
    uint64_t oldw = atomic_load_explicit(&l->lock_word, memory_order_acquire);

    if (SECUREC_UNLIKELY(!gbp_node_id_valid(location->node_id))) {
        OG_LOG_RUN_ERR("[GBP-LOCK] reenter X lock fail, invalid node_id:%u", location->node_id);
        return UB_LOCK_ERROR;
    }

    if (SECUREC_UNLIKELY(gbp_lock_is_x_held_word(oldw, location->node_id, location->tid))) {
        return UB_LOCK_SUCCESS;
    }

    bool32 track = gbp_rc_enabled();

    for (;;) {
        uint8_t s_bitmap, ww_bitmap, x_node;
        bool32 x_held, readonly;
        int32 x_tid;

        oldw = atomic_load_explicit(&l->lock_word, memory_order_acquire);
        gbp_lock_unpack(oldw, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);
        if (SECUREC_UNLIKELY(track && readonly &&
            (x_node != location->node_id || x_tid != location->tid))) {
            OG_LOG_RUN_ERR("[GBP-LOCK] reenter X lock fail, fence owner:%u/%d caller:%u/%d",
                x_node, x_tid, location->node_id, location->tid);
            return UB_LOCK_ERROR;
        }

        if (!x_held && s_bitmap == 0) {
            uint64_t neww = gbp_lock_pack(0, ww_bitmap, OG_TRUE, location->node_id, location->tid, readonly);
            uint64_t expected = oldw;

            if (gbp_lock_cas(&l->lock_word, &expected, neww)) {
                return UB_LOCK_SUCCESS;
            }
        }

        cpu_pause();
        spinCount++;
        if (spinCount > SPIN_YIELD_THRESHOLD) {
            sched_yield();
            spinCount = 0;
        }
    }
}

/* ================= X lock (main path, with write-waiter + readonly) ================= */

ub_lock_result_t ub_rw_lock_x_lock_local(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location, ub_rw_lock_local_t *local)
{
    (void)policy;
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;
    uint8_t node_id = location->node_id;
    uint32 times = 0;
    uint32_t spinCount = 0;
    uint64_t oldw = atomic_load_explicit(&l->lock_word, memory_order_acquire);
    /*
     * ww_opened tracks whether THIS call has already published (opened) the
     * local write-waiter ref for node_id, so that gbp_ww_open is invoked at
     * most once per call no matter how many times the outer loop retries
     * (e.g. due to readonly toggling). Every exit path below must close it
     * exactly once iff it was opened - open/close must be strictly paired,
     * otherwise local->ww_ref leaks and the shared ww_bit for this node can
     * never be cleared again, permanently blocking all S-lock acquirers
     * (gbp_s_bit_open gates on ww_bitmap == 0).
     */
    bool32 ww_opened = OG_FALSE;

    if (SECUREC_UNLIKELY(!gbp_node_id_valid(node_id))) {
        OG_LOG_RUN_ERR("[GBP-LOCK] X lock fail, invalid node_id:%u (max %u)", node_id, UB_RW_LOCK_MAX_NODES);
        return UB_LOCK_ERROR;
    }

    if (SECUREC_UNLIKELY(gbp_lock_is_x_held_word(oldw, node_id, location->tid))) {
        return UB_LOCK_SUCCESS;
    }

    bool32 track = gbp_rc_enabled();

    for (;;) {
        while (ub_rw_lock_get_readonly(lock)) {
            if (gbp_wait_cancelled(lock)) {
                if (local != NULL && ww_opened) {
                    gbp_ww_close(l, local, node_id, track);
                }
                return UB_LOCK_ERROR;
            }
            oldw = atomic_load_explicit(&l->lock_word, memory_order_acquire);
            if (gbp_lock_is_x_held_word(oldw, node_id, location->tid)) {
                /* May have published ww on a prior outer-loop iteration. */
                if (local != NULL && ww_opened) {
                    gbp_ww_close(l, local, node_id, track);
                    ww_opened = OG_FALSE;
                }
                return UB_LOCK_SUCCESS;
            }

            times++;
            if (SECUREC_UNLIKELY(times > OG_SPIN_COUNT)) {
                times = 0;
                cm_spin_sleep();
            }
        }

        if (local != NULL && !ww_opened) {
            gbp_ww_open(l, local, node_id, track);
            ww_opened = OG_TRUE;
        }
        /*
         * Once ww_bit is published, keep it until X is actually acquired.
         * Clearing it on a readonly retry would let new S acquirers publish
         * their bit (they gate on ww_bitmap==0), defeating write-priority.
         */
        if (ub_rw_lock_get_readonly(lock)) {
            continue;
        }

        for (;;) {
            uint8_t s_bitmap, ww_bitmap, x_node;
            bool32 x_held, readonly;
            int32 x_tid;

            if (gbp_wait_cancelled(lock)) {
                if (local != NULL && ww_opened) {
                    gbp_ww_close(l, local, node_id, track);
                }
                return UB_LOCK_ERROR;
            }

            oldw = atomic_load_explicit(&l->lock_word, memory_order_acquire);
            if (gbp_lock_is_x_held_word(oldw, node_id, location->tid)) {
                if (local != NULL && ww_opened) {
                    gbp_ww_close(l, local, node_id, track);
                    ww_opened = OG_FALSE;
                }
                return UB_LOCK_SUCCESS;
            }

            gbp_lock_unpack(oldw, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);
            (void)x_node;
            (void)x_tid;

            if (!x_held && s_bitmap == 0) {
                uint64_t neww = gbp_lock_pack(0, ww_bitmap, OG_TRUE, node_id, location->tid, readonly);
                uint64_t expected = oldw;

                if (gbp_lock_x_cas_after_readonly_check(lock, expected, neww)) {
                    if (local != NULL && ww_opened) {
                        gbp_ww_close(l, local, node_id, track);
                        ww_opened = OG_FALSE;
                    }
                    return UB_LOCK_SUCCESS;
                }
            }

            if (ub_rw_lock_get_readonly(lock)) {
                break;
            }

            cpu_pause();
            spinCount++;
            if (spinCount > SPIN_YIELD_THRESHOLD) {
                sched_yield();
                spinCount = 0;
            }
        }
    }
}

ub_lock_result_t ub_rw_lock_x_unlock(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location)
{
    (void)policy;
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;
    uint8_t s_bitmap, ww_bitmap, x_node;
    bool32 x_held, readonly;
    int32 x_tid;
    uint64_t oldw = atomic_load_explicit(&l->lock_word, memory_order_acquire);

    gbp_lock_unpack(oldw, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);

    if (!x_held && s_bitmap == 0) {
        return UB_LOCK_SUCCESS;
    }

    if (SECUREC_UNLIKELY(!gbp_lock_is_x_held_word(oldw, location->node_id, location->tid))) {
        OG_LOG_RUN_ERR("[GBP-LOCK] X unlock fail, node:%u tid:%d x_held:%d x_node:%u x_tid:%d s_bitmap:0x%x "
                       "ww_bitmap:0x%x",
            location->node_id, location->tid, (int32)x_held, x_node, x_tid, s_bitmap, ww_bitmap);
        return UB_LOCK_ERROR;
    }

    bool32 track = gbp_rc_enabled();

    for (;;) {
        /* The switch-off path cleared the owner on X release; the recovery engine keeps
         * it while the surviving readonly fence needs the writer identity. */
        uint8_t owner_node = SECUREC_UNLIKELY(track) ? x_node : 0;
        int32 owner_tid = SECUREC_UNLIKELY(track) ? x_tid : GBP_LOCK_TID_INVALID_VALUE;
        uint64_t neww = gbp_lock_pack(s_bitmap, ww_bitmap, OG_FALSE, owner_node, owner_tid, readonly);
        uint64_t expected = oldw;

        if (gbp_lock_cas(&l->lock_word, &expected, neww)) {
            break;
        }
        oldw = atomic_load_explicit(&l->lock_word, memory_order_acquire);
        if (SECUREC_UNLIKELY(!gbp_lock_is_x_held_word(oldw, location->node_id, location->tid))) {
            OG_LOG_RUN_ERR("[GBP-LOCK] X unlock CAS fail, node:%u tid:%d", location->node_id, location->tid);
            return UB_LOCK_ERROR;
        }
        gbp_lock_unpack(oldw, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);
        cpu_pause();
    }
    return UB_LOCK_SUCCESS;
}

ub_lock_result_t ub_rw_lock_sx_lock_local(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location, ub_rw_lock_local_t *local)
{
    return ub_rw_lock_x_lock_local(lock, policy, location, local);
}

ub_lock_result_t ub_rw_lock_sx_unlock(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location)
{
    return ub_rw_lock_x_unlock(lock, policy, location);
}

bool32 ub_rw_lock_is_x_held_by_current_thread(ub_rw_lock_t *lock, uint8_t node_id, int32_t tid)
{
    const struct ub_rw_lock *l = (const struct ub_rw_lock *)lock;
    uint64_t w = atomic_load_explicit(&l->lock_word, memory_order_acquire);

    return gbp_lock_is_x_held_word(w, node_id, tid);
}

void ub_rw_lock_debug_read(const ub_rw_lock_t *lock, int32 *out_state, int32 *out_owner_node,
    int32 *out_write_waiters, int32 *out_owner_tid, int32 *out_readonly, int32 *out_readonly_owner_node,
    int32 *out_readonly_owner_tid)
{
    const struct ub_rw_lock *l = (const struct ub_rw_lock *)lock;
    uint64_t w = atomic_load_explicit(&l->lock_word, memory_order_relaxed);
    uint8_t s_bitmap, ww_bitmap, x_node;
    bool32 x_held, readonly;
    int32 x_tid;

    gbp_lock_unpack(w, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);
    *out_state = x_held ? INT32_MIN : __builtin_popcount((uint32_t)s_bitmap);
    *out_write_waiters = __builtin_popcount((uint32_t)ww_bitmap);
    *out_readonly = (int32)readonly;
    *out_owner_node = -1;
    *out_owner_tid = -1;
    *out_readonly_owner_node = -1;
    *out_readonly_owner_tid = -1;
    if (x_held) {
        *out_owner_node = (int32)x_node;
        *out_owner_tid = x_tid;
    }
    if (readonly) {
        *out_readonly_owner_node = (int32)x_node;
        *out_readonly_owner_tid = x_tid;
    }
}

/* ================= crash recovery =================
 *
 * Single-CAS crash recovery: clear the aborted node's S-presence bit,
 * write-waiter-presence bit, and optionally clear X and the store fence if they
 * belonged to the aborted node. Never needs a freeze: the aborted node
 * is fenced and cannot race with this CAS on its own bits, and every
 * other node's bits are bitwise-independent.
 *
 * Recovery is split into two phases:
 *   - UB_RW_RECOVER_S_ONLY: clear S + WW bits during remaster, before
 *     log replay. This unblocks other nodes' S/X waiters without
 *     touching the abort node's X lock or store fence.
 *   - UB_RW_RECOVER_ALL: also clear X and the store fence, called after log
 *     replay is complete so that the page is safe for new writers.
 */
bool32 ub_rw_lock_recover_abort_node(ub_rw_lock_t *lock, uint8 abort_node_id, uint8 mode)
{
    struct ub_rw_lock *l = (struct ub_rw_lock *)lock;
    bool32 changed = OG_FALSE;

    if (SECUREC_UNLIKELY(lock == NULL || !gbp_node_id_valid(abort_node_id))) {
        return OG_FALSE;
    }

    for (;;) {
        uint64_t old = atomic_load_explicit(&l->lock_word, memory_order_acquire);
        uint8_t s_bitmap, ww_bitmap, x_node;
        bool32 x_held, readonly;
        int32 x_tid;
        uint8_t new_s;
        uint8_t new_ww;
        bool32 new_x_held;
        bool32 new_readonly;
        uint8_t new_x_node;
        int32 new_x_tid;

        gbp_lock_unpack(old, &s_bitmap, &ww_bitmap, &x_held, &x_node, &x_tid, &readonly);

        new_s = (uint8_t)(s_bitmap & (uint8_t)~(1U << abort_node_id));
        new_ww = (uint8_t)(ww_bitmap & (uint8_t)~(1U << abort_node_id));
        new_x_held = x_held;
        new_readonly = readonly;
        new_x_node = x_node;
        new_x_tid = x_tid;
        if (mode == UB_RW_RECOVER_ALL && (x_held || readonly) && x_node == abort_node_id) {
            new_x_held = OG_FALSE;
            new_readonly = OG_FALSE;
            new_x_node = GBP_LOCK_NODE_INVALID_VALUE;
            new_x_tid = GBP_LOCK_TID_INVALID_VALUE;
        }

        if (new_s == s_bitmap && new_ww == ww_bitmap && new_x_held == x_held && new_readonly == readonly) {
            break; /* nothing to clean, idempotent stop */
        }

        uint64_t neww = gbp_lock_pack(new_s, new_ww, new_x_held, new_x_node, new_x_tid, new_readonly);
        uint64_t expected = old;
        if (gbp_lock_cas(&l->lock_word, &expected, neww)) {
            changed = OG_TRUE;
            OG_LOG_RUN_INF("[GBP-LOCK-RECOVERY] cleared node %u (mode=%u): s_bit=%d ww_bit=%d x_cleared=%d "
                "readonly_cleared=%d",
                abort_node_id, mode, (s_bitmap & (1U << abort_node_id)) != 0,
                (ww_bitmap & (1U << abort_node_id)) != 0,
                (x_held && !new_x_held), (readonly && !new_readonly));
            break;
        }
        /* lost the CAS race against a live node's own bit; retry with a fresh snapshot */
    }

    return changed;
}

bool32 ub_rw_lock_read_snapshot(const ub_rw_lock_t *lock, ub_rw_lock_snapshot_t *snapshot)
{
    if (lock == NULL || snapshot == NULL) {
        return OG_FALSE;
    }
    const struct ub_rw_lock *l = (const struct ub_rw_lock *)lock;
    snapshot->word = atomic_load_explicit(&l->lock_word, memory_order_acquire);
    gbp_lock_unpack(snapshot->word, &snapshot->s_bitmap, &snapshot->ww_bitmap, &snapshot->x_held,
        &snapshot->x_node, &snapshot->x_tid, &snapshot->readonly);
    return OG_TRUE;
}

bool32 ub_rw_lock_try_x(ub_rw_lock_t *lock, const ub_location_t *location)
{
    ub_rw_lock_snapshot_t s;
    if (location == NULL || !gbp_node_id_valid(location->node_id) || !ub_rw_lock_read_snapshot(lock, &s)) {
        return OG_FALSE;
    }
    if (s.x_held || s.readonly || s.s_bitmap != 0) {
        return OG_FALSE;
    }
    uint64_t expected = s.word;
    return gbp_lock_cas(&((struct ub_rw_lock *)lock)->lock_word, &expected,
        gbp_lock_pack(0, s.ww_bitmap, OG_TRUE, location->node_id, location->tid, OG_FALSE));
}

bool32 ub_rw_lock_try_s(ub_rw_lock_t *lock, const ub_location_t *location, ub_rw_lock_local_t *local)
{
    if (lock == NULL || location == NULL || local == NULL || !gbp_node_id_valid(location->node_id)) {
        return OG_FALSE;
    }
    bool32 track = gbp_rc_enabled();
    UB_EDGE_LOCK(local, track);
    ub_rw_lock_snapshot_t s;
    (void)ub_rw_lock_read_snapshot(lock, &s);
    if (s.x_held || s.ww_bitmap != 0) {
        UB_EDGE_UNLOCK(local, track);
        return OG_FALSE;
    }
    uint64_t expected = s.word;
    uint64_t desired = gbp_lock_pack(s.s_bitmap | (1U << location->node_id), s.ww_bitmap,
        s.x_held, s.x_node, s.x_tid, s.readonly);
    (void)cm_atomic32_add(&local->s_ref, 1);
    if (SECUREC_UNLIKELY(track)) {
        cm_ub_undo_push_ref(&local->s_ref, -1, (uint32_t)__LINE__);
    }
    bool32 acquired = gbp_lock_cas(&((struct ub_rw_lock *)lock)->lock_word, &expected, desired);
    if (SECUREC_UNLIKELY(track)) {
        cm_ub_undo_pop_ref(&local->s_ref, -1);
    }
    if (!acquired) {
        (void)cm_atomic32_add(&local->s_ref, -1);
    }
    UB_EDGE_UNLOCK(local, track);
    return acquired;
}

bool32 ub_rw_lock_try_recover_x(ub_rw_lock_t *lock, uint8 abort_node, const ub_location_t *location)
{
    ub_rw_lock_snapshot_t s;
    if (!gbp_node_id_valid(abort_node) || location == NULL || !gbp_node_id_valid(location->node_id) ||
        location->node_id == abort_node || !ub_rw_lock_read_snapshot(lock, &s)) {
        return OG_FALSE;
    }
    uint8 live_s = s.s_bitmap & (uint8)~(1U << abort_node);
    if (live_s != 0 || ((s.x_held || s.readonly) && s.x_node != abort_node)) {
        return OG_FALSE;
    }
    uint64_t expected = s.word;
    return gbp_lock_cas(&((struct ub_rw_lock *)lock)->lock_word, &expected,
        gbp_lock_pack(0, s.ww_bitmap & (uint8)~(1U << abort_node), OG_TRUE,
            location->node_id, location->tid, OG_TRUE));
}
