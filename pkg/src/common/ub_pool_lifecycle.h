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
#ifndef DTC_UB_LIFECYCLE_H
#define DTC_UB_LIFECYCLE_H

#include <stdbool.h>
#include "cm_defs.h"
#include "cm_atomic.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DTC_UB_POOL_NODES 2U
#define DTC_UB_POOL_HEADER_BYTES 4096U
#define DTC_UB_POOL_NAME_BYTES 129U
#define DTC_UB_POOL_FORMAT 1ULL
#define DTC_UB_POOL_READY 0x55425245434C3031ULL

typedef struct st_ub_release_slot {
    uint64 incarnation;
    atomic_t request_epoch;
    atomic_t quiesced_epoch;
    atomic_t no_access_epoch;
    atomic_t fenced_epoch;
    atomic_t departed_epoch;          /* This incarnation left an otherwise live pool. */
    uint64 padding[2];
} ub_release_slot_t;

typedef struct st_ub_pool_header {
    atomic_t guard;                  /* Existing quarantine word; retain its offset. */
    atomic_t layout;                 /* Existing layout fingerprint. */
    uint64 format;
    uint64 header_bytes;
    uint64 generation;
    uint64 owner;
    uint64 mapping_bytes;
    uint64 collector;
    char object_name[DTC_UB_POOL_NAME_BYTES];
    uint8 padding[7];
    atomic_t ready;
    atomic_t data_safe_epoch;
    atomic_t close_epoch;
    ub_release_slot_t slots[DTC_UB_POOL_NODES] __attribute__((aligned(64)));
} ub_pool_header_t;

typedef enum en_ub_local_state {
    UB_LOCAL_UNUSED = 0,
    UB_LOCAL_OPEN,
    UB_LOCAL_DRAINING,
    UB_LOCAL_SEALED,
    UB_LOCAL_UNMAPPED,
    UB_LOCAL_DEALLOCATED
} ub_local_state_t;

typedef struct st_ub_access_scope {
    uint32 mask;
    bool32 entered;
} ub_access_scope_t;

/* Reboot-only _ENABLE_GBP_RC. FALSE makes every lifetime/scope entry inert.
 * The flag is external so hot-path headers can test it without a cross-TU
 * call: OFF costs one load and a branch. */
extern bool32 g_ub_gbp_rc_enabled;
static inline bool32 dtc_ub_gbp_rc_enabled(void)
{
    return __atomic_load_n(&g_ub_gbp_rc_enabled, __ATOMIC_ACQUIRE) != OG_FALSE;
}
void dtc_ub_set_gbp_rc(bool32 enabled);

/* Each reader writes only its own local record. Registration/scanning are cold. */
ub_access_scope_t dtc_ub_scope_enter(uint32 mask);
ub_access_scope_t dtc_ub_scope_all(void);
ub_access_scope_t dtc_ub_scope_self(void);
ub_access_scope_t dtc_ub_scope_address(const void *address);
void dtc_ub_scope_leave(ub_access_scope_t *scope);
uint32 dtc_ub_scope_pin(void);
void dtc_ub_scope_unpin(uint32 mask);
bool32 dtc_ub_local_idle(uint32 node);
bool32 dtc_ub_local_reset_quiesced(uint32 node);
bool32 dtc_ub_local_close(uint32 node);
bool32 dtc_ub_local_attach(uint32 node, void *base, uint64 bytes, uint64 generation);
void dtc_ub_local_seal(uint32 node);
void dtc_ub_local_unmapped(uint32 node);
void dtc_ub_local_deleted(uint32 node);
void dtc_ub_local_reset(uint32 node);
ub_local_state_t dtc_ub_local_state(uint32 node);
uint32 dtc_ub_address_node(const void *address);
bool32 dtc_ub_map_allowed(uint32 node);
bool32 dtc_ub_scope_should_retry(void);
void dtc_ub_local_set_self(uint32 node);
bool32 dtc_ub_pool_allocation_allowed(void);
void dtc_ub_local_shutdown(void);

/* A peer pool whose backing server/memory is gone.  Every dereference of the
 * stale mapping now raises SIGBUS, so admission must be denied by address
 * range (never by reading the pool) until a rejoin maps a new generation. */
void dtc_ub_pool_set_down(uint32 node);
void dtc_ub_pool_clear_down(uint32 node);
bool32 dtc_ub_pool_is_down(uint32 node);
/* Retire every reader's admission bit for a down pool.  Depths are kept so
 * the still-running scopes leave balanced; the closer no longer waits for
 * those threads because idle is judged from the active mask. */
void dtc_ub_scope_revoke(uint32 node);

/* Control words use aligned RMW plus system completion, never volatile alone.
 * The PRE-store fence is essential: publishing NO_ACCESS must not overtake
 * the last data access merely because a post-store fence has not yet returned. */
static inline void dtc_ub_control_fence(void)
{
#ifdef __aarch64__
    __asm__ __volatile__("dsb sy" ::: "memory");
#else
    __sync_synchronize();
#endif
}
static inline uint64 dtc_ub_control_load(atomic_t *word)
{
    uint64 value = (uint64)__sync_val_compare_and_swap(word, 0, 0);
    dtc_ub_control_fence();
    return value;
}
static inline void dtc_ub_control_publish(atomic_t *word, uint64 value)
{
    dtc_ub_control_fence();
    (void)cm_atomic_set(word, (int64)value);
    dtc_ub_control_fence();
}

#define DTC_UB_SCOPE_OR_RETURN(result) \
    ub_access_scope_t ub_scope __attribute__((cleanup(dtc_ub_scope_leave))) = dtc_ub_scope_all(); \
    do { if (!ub_scope.entered) { return result; } } while (0)

#define DTC_UB_SELF_SCOPE_OR_RETURN(result) \
    ub_access_scope_t ub_scope __attribute__((cleanup(dtc_ub_scope_leave))) = dtc_ub_scope_self(); \
    do { if (!ub_scope.entered) { return result; } } while (0)

#define DTC_UB_ADDRESS_SCOPE_OR_RETURN(address, result) \
    ub_access_scope_t ub_scope __attribute__((cleanup(dtc_ub_scope_leave))) = dtc_ub_scope_address(address); \
    do { if (!ub_scope.entered) { return result; } } while (0)

#ifdef __cplusplus
}
#endif
#endif
