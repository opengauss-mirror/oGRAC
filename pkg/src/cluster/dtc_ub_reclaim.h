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
#ifndef DTC_UB_RECLAIM_H
#define DTC_UB_RECLAIM_H
#include "ub_pool_lifecycle.h"
#include "knl_session.h"
#include "rc_reform.h"

struct st_remote_sga;
status_t dtc_ub_pool_initialize(struct st_remote_sga *sga, const char *name);
status_t dtc_ub_pool_attach(struct st_remote_sga *sga, uint32 node, const char *name);
status_t dtc_ub_pool_attach_locked(struct st_remote_sga *sga, uint32 node, const char *name);
void dtc_ub_mapping_begin(void);
void dtc_ub_mapping_end(void);
void dtc_ub_reclaim_reset_slot(uint32 node);
status_t dtc_ub_reclaim_start(void);
void dtc_ub_reclaim_stop(void);
void dtc_ub_reclaim_reform_done(knl_session_t *session, reform_info_t *info);
status_t dtc_ub_reclaim_shutdown(knl_session_t *session, bool32 graceful);
bool32 dtc_ub_pool_allocation_allowed(void);
void dtc_ub_reclaim_poll(knl_session_t *session);
void dtc_ub_reclaim_prepare_shutdown(void);
status_t dtc_ub_reclaim_last_leave(knl_session_t *session, reform_info_t *info);
/* Physically unmap a peer pool whose server failed.  Never deallocates the
 * object, never reads the pool header, and leaves the local state UNMAPPED so
 * a later rejoin can reset and map a new generation. */
status_t dtc_ub_server_fault_unmap(uint32 node);
/* After a server-fault unmap, prepare the slot for a new pool generation:
 * UNMAPPED/DEALLOCATED -> UNUSED and clear the old task/name.
 * Requires g_ub_reclaim_lock (dtc_ub_mapping_begin); it is non-recursive, so
 * this helper must not take it again (self-deadlock). */
status_t dtc_ub_server_fault_reset_node_locked(uint32 node);
#endif
