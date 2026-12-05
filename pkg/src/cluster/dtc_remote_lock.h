/* -------------------------------------------------------------------------
 *  This file is part of the oGRAC project.
 * Copyright (c) 2024 Huawei Technologies Co., Ltd. All rights reserved.
 *
 * oGRAC is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *
 *          http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 * -------------------------------------------------------------------------
 *
 * dtc_remote_lock.h
 *
 *
 * IDENTIFICATION
 * src/cluster/dtc_remote_lock.h
 *
 * -------------------------------------------------------------------------
 */

#ifndef DTC_REMOTE_LOCK_H
#define DTC_REMOTE_LOCK_H

#include "knl_session.h"
#include "dtc_remote_buffer.h"
#include "cm_ub_sdk.h"
#include "ub_rw_lock_local.h"
#include "ub_rw_lock_recovery.h"
#ifdef __cplusplus
extern "C" {
#endif

#ifndef UB_RW_LOCK_MAX_NODES
#define UB_RW_LOCK_MAX_NODES 8U
#endif

/* The lock region can exceed 4 GiB even when each data partition is small. */
static inline uint64 drc_gbp_lock_offset(uint32 part, uint32 capacity, uint32 slot)
{
    return ((uint64)part * capacity + slot) * UB_RW_LOCK_SIZE;
}

status_t drc_gbp_distribute_lock(knl_session_t *session, uint64 lock_ptr, page_id_t page_id, latch_mode_t mode);
status_t drc_gbp_distribute_lock_for_store(knl_session_t *session, uint64 lock_ptr, page_id_t page_id);
status_t drc_gbp_distribute_lock_reenter(knl_session_t *session, uint64 lock_ptr, page_id_t page_id);
void drc_gbp_begin_page_store(knl_session_t *session, uint64 lock_ptr);
void drc_gbp_end_page_store(knl_session_t *session, uint64 lock_ptr);
status_t drc_gbp_distribute_unlock(knl_session_t *session, uint64 lock_ptr, page_id_t page_id, latch_mode_t mode);

/* A new store fence must be set while holding X; its owner survives X unlock. */
void ub_rw_lock_set_readonly(ub_rw_lock_t *lock, bool32 readonly, const char *phase);
bool32 ub_rw_lock_get_readonly(ub_rw_lock_t *lock);
void ub_rw_lock_begin_page_store(ub_rw_lock_t *lock);
void ub_rw_lock_end_page_store(ub_rw_lock_t *lock);
/* Bypassing readonly requires the caller to match the retained fence owner. */
ub_lock_result_t ub_rw_lock_x_lock_reenter(ub_rw_lock_t *lock, const ub_location_t *location);
ub_lock_result_t ub_rw_lock_s_lock(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location);
ub_lock_result_t ub_rw_lock_s_unlock(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location);
ub_lock_result_t ub_rw_lock_x_lock(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location);
ub_lock_result_t ub_rw_lock_x_unlock(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location);
void ub_rw_lock_create(ub_rw_lock_t *lock, const ub_lock_config_t *config, const ub_location_t *location);
void ub_rw_lock_free(ub_rw_lock_t *lock, const ub_location_t *location);
uint64 ub_rw_lock_get_owner_node(ub_rw_lock_t *lock);
int32 ub_rw_lock_get_state(ub_rw_lock_t *lock);
bool32 ub_rw_lock_is_x_held_by_current_thread(ub_rw_lock_t *lock, uint8_t node_id, int32_t tid);

/* GBP lock home node by lock_ptr address (DRC_BASE_ADDR_0/1). */
uint8 drc_gbp_lock_home_node(uint64 lock_ptr);
void drc_gbp_lock_lat_record(bool32 is_x, uint64 time_us);
void drc_gbp_lock_lat_percentile(bool32 is_x, uint64 *p80_us, uint64 *p90_us, uint64 *p80_count, uint64 *p90_count);
/* Overall path latency: hot refresh / hot validated hit. */
void drc_ub_path_lat_record(bool32 is_hot_refresh, uint64 time_us);
void drc_ub_path_lat_percentile(bool32 is_hot_refresh, uint64 *p80_us, uint64 *p90_us, uint64 *p80_count,
    uint64 *p90_count);

ub_lock_result_t ub_rw_lock_s_lock_local(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location, ub_rw_lock_local_t *local);
ub_lock_result_t ub_rw_lock_s_unlock_local(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location, ub_rw_lock_local_t *local);
ub_lock_result_t ub_rw_lock_x_lock_local(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location, ub_rw_lock_local_t *local);
ub_lock_result_t ub_rw_lock_sx_lock_local(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location, ub_rw_lock_local_t *local);
ub_lock_result_t ub_rw_lock_sx_unlock(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location);
ub_lock_result_t ub_rw_lock_x_unlock(ub_rw_lock_t *lock, const ub_lock_policy_t *policy,
    const ub_location_t *location);

/*
 * Crash recovery modes:
 *   UB_RW_RECOVER_S_ONLY - clear S + WW bits, preserve X/fence owner (before replay)
 *   UB_RW_RECOVER_ALL     - also clear the aborted writer's X and readonly (after replay)
 */
#ifndef UB_RW_RECOVER_S_ONLY
#define UB_RW_RECOVER_S_ONLY  0U
#define UB_RW_RECOVER_ALL     1U
#endif

bool32 ub_rw_lock_recover_abort_node(ub_rw_lock_t *lock, uint8 abort_node_id, uint8 mode);

void drc_gbp_lock_info_debug_snapshot(uint64 lock_ptr, int32 *atomic_state, int32 *x_owner_node,
    int32 *write_waiters, int32 *owner_tid, int32 *readonly, int32 *readonly_owner_node,
    int32 *readonly_owner_tid);
status_t init_lock_comm_queue();
void drc_init_remote_lock(ub_rw_lock_t **ub_lock, ub_lock_config_t *config, ub_location_t *creator);

#ifdef __cplusplus
}
#endif
#endif
