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
#include "ub_pool_lifecycle.h"
#include <pthread.h>
#include <stdlib.h>

CM_STATIC_ASSERT(sizeof(ub_release_slot_t) == 64);
CM_STATIC_ASSERT(sizeof(ub_pool_header_t) <= DTC_UB_POOL_HEADER_BYTES);
CM_STATIC_ASSERT(offsetof(ub_pool_header_t, layout) == sizeof(atomic_t));

typedef struct st_ub_reader_record {
    uint32 active;
    uint32 depth[DTC_UB_POOL_NODES];
    struct st_ub_reader_record *next;
    uint8 padding[40];
} ub_reader_record_t;
CM_STATIC_ASSERT(sizeof(ub_reader_record_t) == 64);

typedef struct st_ub_local_pool {
    uint32 state;
    uintptr_t base;
    uint64 bytes;
    uint64 generation;
} ub_local_pool_t;

static ub_local_pool_t g_ub_local[DTC_UB_POOL_NODES];
static uint32 g_ub_self = DTC_UB_POOL_NODES;
static uint32 g_ub_down;
/* Reboot-only _ENABLE_GBP_RC. When FALSE the whole UB lifetime machinery is
 * inert so the common code follows the switch-off paths.  Non-static so the
 * inline accessor in ub_pool_lifecycle.h can test it without a cross-TU call. */
bool32 g_ub_gbp_rc_enabled = OG_FALSE;

void dtc_ub_set_gbp_rc(bool32 enabled)
{
    __atomic_store_n(&g_ub_gbp_rc_enabled, enabled, __ATOMIC_RELEASE);
}

void dtc_ub_local_set_self(uint32 node) { __atomic_store_n(&g_ub_self, node, __ATOMIC_RELEASE); }
static pthread_mutex_t g_ub_readers_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t g_ub_reader_key_once = PTHREAD_ONCE_INIT;
static pthread_key_t g_ub_reader_key;
static int g_ub_reader_key_error;
static ub_reader_record_t *g_ub_readers;
static __thread ub_reader_record_t *g_ub_reader;

static void ub_reader_destroy(void *value)
{
    ub_reader_record_t *record = value;
    /* An unbalanced exit is not a quiescence proof. Keep it visible to the closer. */
    if (__atomic_load_n(&record->active, __ATOMIC_SEQ_CST) != 0) {
        return;
    }
    pthread_mutex_lock(&g_ub_readers_lock);
    ub_reader_record_t **cursor = &g_ub_readers;
    while (*cursor != NULL && *cursor != record) {
        cursor = &(*cursor)->next;
    }
    if (*cursor != NULL) {
        *cursor = record->next;
    }
    pthread_mutex_unlock(&g_ub_readers_lock);
    free(record);
}

static void ub_reader_key_init(void)
{
    g_ub_reader_key_error = pthread_key_create(&g_ub_reader_key, ub_reader_destroy);
}

static ub_reader_record_t *ub_reader_get(void)
{
    if (g_ub_reader != NULL) {
        return g_ub_reader;
    }
    if (pthread_once(&g_ub_reader_key_once, ub_reader_key_init) != 0 || g_ub_reader_key_error != 0) {
        return NULL;
    }
    ub_reader_record_t *record = NULL;
    if (posix_memalign((void **)&record, 64, sizeof(*record)) != 0) {
        return NULL;
    }
    (void)memset(record, 0, sizeof(*record));
    if (pthread_setspecific(g_ub_reader_key, record) != 0) {
        free(record);
        return NULL;
    }
    pthread_mutex_lock(&g_ub_readers_lock);
    record->next = g_ub_readers;
    g_ub_readers = record;
    pthread_mutex_unlock(&g_ub_readers_lock);
    g_ub_reader = record;
    return record;
}

ub_local_state_t dtc_ub_local_state(uint32 node)
{
    return node < DTC_UB_POOL_NODES ?
        (ub_local_state_t)__atomic_load_n(&g_ub_local[node].state, __ATOMIC_SEQ_CST) : UB_LOCAL_SEALED;
}

bool32 dtc_ub_map_allowed(uint32 node)
{
    if (!dtc_ub_gbp_rc_enabled()) {
        return OG_TRUE;
    }
    ub_local_state_t state = dtc_ub_local_state(node);
    return !dtc_ub_pool_is_down(node) &&
        ((state == UB_LOCAL_UNUSED && dtc_ub_pool_allocation_allowed()) || state == UB_LOCAL_OPEN);
}

void dtc_ub_pool_set_down(uint32 node)
{
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled())) {
        return;
    }
    if (node < DTC_UB_POOL_NODES) {
        (void)__atomic_fetch_or(&g_ub_down, 1U << node, __ATOMIC_SEQ_CST);
    }
}

void dtc_ub_pool_clear_down(uint32 node)
{
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled())) {
        return;
    }
    if (node < DTC_UB_POOL_NODES) {
        (void)__atomic_fetch_and(&g_ub_down, ~(1U << node), __ATOMIC_SEQ_CST);
    }
}

bool32 dtc_ub_pool_is_down(uint32 node)
{
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled())) {
        return OG_FALSE;
    }
    return node < DTC_UB_POOL_NODES &&
        (__atomic_load_n(&g_ub_down, __ATOMIC_SEQ_CST) & (1U << node)) != 0;
}

void dtc_ub_scope_revoke(uint32 node)
{
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled()) || node >= DTC_UB_POOL_NODES) {
        return;
    }
    pthread_mutex_lock(&g_ub_readers_lock);
    for (ub_reader_record_t *record = g_ub_readers; record != NULL; record = record->next) {
        (void)__atomic_fetch_and(&record->active, ~(1U << node), __ATOMIC_SEQ_CST);
    }
    pthread_mutex_unlock(&g_ub_readers_lock);
}

bool32 dtc_ub_local_reset_quiesced(uint32 node)
{
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled()) || node >= DTC_UB_POOL_NODES) {
        return OG_FALSE;
    }
    ub_local_state_t state = dtc_ub_local_state(node);
    if (state != UB_LOCAL_UNMAPPED && state != UB_LOCAL_DEALLOCATED) {
        return OG_FALSE;
    }
    /* A reset ends the old generation.  Quiescence is required before the
     * range disappears, because address->home resolution must keep working
     * for every reader that is still inside a scope. */
    if (!dtc_ub_local_idle(node)) {
        return OG_FALSE;
    }
    g_ub_local[node].base = 0;
    g_ub_local[node].bytes = 0;
    g_ub_local[node].generation = 0;
    uint32 expected = (uint32)state;
    return __atomic_compare_exchange_n(&g_ub_local[node].state, &expected, UB_LOCAL_UNUSED,
        OG_FALSE, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

ub_access_scope_t dtc_ub_scope_enter(uint32 mask)
{
    ub_access_scope_t result = {0, OG_TRUE};
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled()) || mask == 0) {
        return result;
    }
    ub_reader_record_t *reader = ub_reader_get();
    if (reader == NULL) {
        result.entered = OG_FALSE;
        return result;
    }
    uint32 down = __atomic_load_n(&g_ub_down, __ATOMIC_SEQ_CST);
    for (uint32 node = 0; node < DTC_UB_POOL_NODES; node++) {
        uint32 bit = 1U << node;
        if ((mask & bit) == 0) {
            continue;
        }
        /* A down pool keeps its old base range until reset, so its bit must be
         * denied before any state test: the mapping is no longer backed. */
        if ((down & bit) != 0) {
            dtc_ub_scope_leave(&result);
            result.entered = OG_FALSE;
            return result;
        }
        if (reader->depth[node] == 0) {
            /* Publish BEFORE testing admission. The closer uses the opposite order. */
            (void)__atomic_fetch_or(&reader->active, bit, __ATOMIC_SEQ_CST);
            ub_local_state_t state = dtc_ub_local_state(node);
            if (state != UB_LOCAL_OPEN && state != UB_LOCAL_UNUSED) {
                (void)__atomic_fetch_and(&reader->active, ~bit, __ATOMIC_SEQ_CST);
                dtc_ub_scope_leave(&result);
                result.entered = OG_FALSE;
                return result;
            }
        }
        reader->depth[node]++;
        result.mask |= bit;
    }
    return result;
}

ub_access_scope_t dtc_ub_scope_all(void)
{
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled())) {
        ub_access_scope_t off = {0, OG_TRUE};
        return off;
    }
    uint32 mask = 0;
    uint32 unused = 0;
    uint32 self = __atomic_load_n(&g_ub_self, __ATOMIC_ACQUIRE);
    uint32 down = __atomic_load_n(&g_ub_down, __ATOMIC_SEQ_CST);
    for (uint32 node = 0; node < DTC_UB_POOL_NODES; node++) {
        uint32 bit = 1U << node;
        if ((down & bit) != 0) {
            /* A dead pool cannot be drained; including it would deny every
             * all-pools operation until its physical unmap completes. */
            continue;
        }
        ub_local_state_t state = dtc_ub_local_state(node);
        if (state == UB_LOCAL_UNUSED) {
            unused |= bit;
        }
        if (state == UB_LOCAL_OPEN || state == UB_LOCAL_DRAINING ||
            (node == self && state >= UB_LOCAL_SEALED)) {
            mask |= bit;
        }
    }
    /* A guarded operation can lazily map a previously unused peer. Publish its
     * bit now, so that the newly opened pool cannot close underneath the caller. */
    return dtc_ub_scope_enter(mask == 0 ? 0 : mask | unused);
}

ub_access_scope_t dtc_ub_scope_self(void)
{
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled())) {
        ub_access_scope_t off = {0, OG_TRUE};
        return off;
    }
    uint32 self = __atomic_load_n(&g_ub_self, __ATOMIC_ACQUIRE);
    return dtc_ub_scope_enter(self < DTC_UB_POOL_NODES ? 1U << self : 0);
}

ub_access_scope_t dtc_ub_scope_address(const void *address)
{
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled())) {
        ub_access_scope_t off = {0, OG_TRUE};
        return off;
    }
    if (address == NULL) {
        return dtc_ub_scope_enter(0); /* Null handling belongs to the caller. */
    }
    uint32 node = dtc_ub_address_node(address);
    if (node < DTC_UB_POOL_NODES) {
        if (dtc_ub_pool_is_down(node)) {
            ub_access_scope_t denied = {0, OG_FALSE};
            return denied;
        }
        /* Closed allocations keep their local address range, so stale pointers
         * still reach the closed gate without reading the old mapping. */
        return dtc_ub_scope_enter(1U << node);
    }
    /* Before UB initialization there is no shared allocation to protect.
     * Once a pool exists, an unknown address must not bypass its lifetime. */
    for (node = 0; node < DTC_UB_POOL_NODES; node++) {
        if (dtc_ub_local_state(node) != UB_LOCAL_UNUSED) {
            ub_access_scope_t denied = {0, OG_FALSE};
            return denied;
        }
    }
    return dtc_ub_scope_enter(0);
}

void dtc_ub_scope_leave(ub_access_scope_t *scope)
{
    ub_reader_record_t *reader = g_ub_reader;
    for (uint32 node = 0; node < DTC_UB_POOL_NODES; node++) {
        uint32 bit = 1U << node;
        if ((scope->mask & bit) != 0 && reader != NULL && --reader->depth[node] == 0) {
            (void)__atomic_fetch_and(&reader->active, ~bit, __ATOMIC_SEQ_CST);
        }
    }
    scope->mask = 0;
}

uint32 dtc_ub_scope_pin(void)
{
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled())) {
        return 0;
    }
    ub_access_scope_t scope = dtc_ub_scope_all();
    return scope.entered ? scope.mask : UINT32_MAX;
}

void dtc_ub_scope_unpin(uint32 mask)
{
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled())) {
        return;
    }
    ub_access_scope_t scope = {mask, OG_TRUE};
    dtc_ub_scope_leave(&scope);
}

bool32 dtc_ub_scope_should_retry(void)
{
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled())) {
        return OG_FALSE;
    }
    /* A retrying top-level read must relinquish its pin to the closer. Nested
     * reads must finish: their caller still owns an admitted parent page. */
    ub_reader_record_t *reader = g_ub_reader;
    for (uint32 node = 0; node < DTC_UB_POOL_NODES; node++) {
        /* A down pool has already been scope-revoked; its DRAINING state waits
         * for physical unmap, not for readers.  Retrying on it would spin every
         * top-level read until the (possibly stuck) cleanup finishes. */
        if (dtc_ub_pool_is_down(node)) {
            continue;
        }
        if (dtc_ub_local_state(node) == UB_LOCAL_DRAINING && reader != NULL && reader->depth[node] == 1) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

bool32 dtc_ub_local_close(uint32 node)
{
    if (node >= DTC_UB_POOL_NODES) {
        return OG_FALSE;
    }
    uint32 expected = UB_LOCAL_OPEN;
    return __atomic_compare_exchange_n(&g_ub_local[node].state, &expected, UB_LOCAL_DRAINING,
        OG_FALSE, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) || expected == UB_LOCAL_DRAINING;
}

bool32 dtc_ub_local_idle(uint32 node)
{
    bool32 idle = OG_TRUE;
    pthread_mutex_lock(&g_ub_readers_lock);
    for (ub_reader_record_t *record = g_ub_readers; record != NULL; record = record->next) {
        if (__atomic_load_n(&record->active, __ATOMIC_SEQ_CST) & (1U << node)) {
            idle = OG_FALSE;
            break;
        }
    }
    pthread_mutex_unlock(&g_ub_readers_lock);
    return idle;
}

bool32 dtc_ub_local_attach(uint32 node, void *base, uint64 bytes, uint64 generation)
{
    if (node >= DTC_UB_POOL_NODES || base == NULL || bytes == 0 || generation == 0 ||
        dtc_ub_local_state(node) != UB_LOCAL_UNUSED) {
        return OG_FALSE;
    }
    g_ub_local[node].base = (uintptr_t)base;
    g_ub_local[node].bytes = bytes;
    g_ub_local[node].generation = generation;
    __atomic_store_n(&g_ub_local[node].state, UB_LOCAL_OPEN, __ATOMIC_SEQ_CST);
    return OG_TRUE;
}

uint32 dtc_ub_address_node(const void *address)
{
    uintptr_t addr = (uintptr_t)address;
    for (uint32 node = 0; node < DTC_UB_POOL_NODES; node++) {
        if (dtc_ub_local_state(node) == UB_LOCAL_UNUSED) {
            continue;
        }
        uintptr_t base = g_ub_local[node].base;
        if (base != 0 && addr >= base && addr - base < g_ub_local[node].bytes) {
            return node;
        }
    }
    return DTC_UB_POOL_NODES;
}

void dtc_ub_local_seal(uint32 node)
{
    __atomic_store_n(&g_ub_local[node].state, UB_LOCAL_SEALED, __ATOMIC_SEQ_CST);
}
void dtc_ub_local_unmapped(uint32 node)
{
    __atomic_store_n(&g_ub_local[node].state, UB_LOCAL_UNMAPPED, __ATOMIC_SEQ_CST);
}
void dtc_ub_local_deleted(uint32 node)
{
    __atomic_store_n(&g_ub_local[node].state, UB_LOCAL_DEALLOCATED, __ATOMIC_SEQ_CST);
}

/*
 * A node that rejoined allocates a brand-new pool object, but this process may
 * still hold the tombstone of the previous generation (UNMAPPED/DEALLOCATED).
 * Reset the slot so the lazy mmap path can attach the new pool; the caller must
 * have dropped every page binding and must hold the reclaim lock.
 */
void dtc_ub_local_reset(uint32 node)
{
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled()) || node >= DTC_UB_POOL_NODES) {
        return;
    }
    g_ub_local[node].base = 0;
    g_ub_local[node].bytes = 0;
    g_ub_local[node].generation = 0;
    __atomic_store_n(&g_ub_local[node].state, UB_LOCAL_UNUSED, __ATOMIC_SEQ_CST);
}

static uint32 g_ub_local_shutdown;
bool32 dtc_ub_pool_allocation_allowed(void)
{
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled())) {
        return OG_TRUE;
    }
    return __atomic_load_n(&g_ub_local_shutdown, __ATOMIC_SEQ_CST) == 0;
}
void dtc_ub_local_shutdown(void)
{
    __atomic_store_n(&g_ub_local_shutdown, 1, __ATOMIC_SEQ_CST);
}
