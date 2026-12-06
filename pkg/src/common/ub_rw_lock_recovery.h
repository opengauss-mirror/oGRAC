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
#ifndef UB_RW_LOCK_RECOVERY_H
#define UB_RW_LOCK_RECOVERY_H

#include "cm_ub_sdk.h"
#include "cm_defs.h"
#include "ub_rw_lock_local.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The node-aware lock implementation is part of the base build. Recovery code
 * guarded by USE_ATOMIC_LOCK is therefore always compiled; keep the definition
 * in this feature header so the base build files stay unchanged.
 */
#ifndef USE_ATOMIC_LOCK
#define USE_ATOMIC_LOCK 1
#endif

typedef struct st_ub_rw_lock_snapshot {
    uint64 word;
    uint8 s_bitmap;
    uint8 ww_bitmap;
    bool32 x_held;
    uint8 x_node;
    int32 x_tid;
    bool32 readonly;
} ub_rw_lock_snapshot_t;

/* Reboot-only _ENABLE_GBP_RC. FALSE keeps the base lock semantics. */
void ub_rw_lock_set_gbp_rc(bool32 enabled);

/* The hook must not wait, acquire a page latch, or access the page payload. */
typedef bool32 (*ub_rw_lock_wait_hook_t)(const ub_rw_lock_t *lock);
void ub_rw_lock_set_wait_hook(ub_rw_lock_wait_hook_t hook);
bool32 ub_rw_lock_take_interrupted(void);
bool32 ub_rw_lock_read_snapshot(const ub_rw_lock_t *lock, ub_rw_lock_snapshot_t *snapshot);
bool32 ub_rw_lock_try_x(ub_rw_lock_t *lock, const ub_location_t *location);
bool32 ub_rw_lock_try_s(ub_rw_lock_t *lock, const ub_location_t *location, ub_rw_lock_local_t *local);
/* Caller has fenced abort_node and owns the page recovery gate. Never steals a live writer or S. */
bool32 ub_rw_lock_try_recover_x(ub_rw_lock_t *lock, uint8 abort_node, const ub_location_t *location);

#ifdef __cplusplus
}
#endif

#endif
