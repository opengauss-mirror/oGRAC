/* Copyright (c) 2026 Huawei Technologies Co., Ltd. All rights reserved.
 * Licensed under Mulan PSL v2. */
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
status_t dtc_ub_reclaim_start(void);
void dtc_ub_reclaim_stop(void);
void dtc_ub_reclaim_reform_done(knl_session_t *session, reform_info_t *info);
status_t dtc_ub_reclaim_shutdown(knl_session_t *session, bool32 graceful);
bool32 dtc_ub_pool_allocation_allowed(void);
void dtc_ub_reclaim_poll(knl_session_t *session);
void dtc_ub_reclaim_prepare_shutdown(void);
status_t dtc_ub_reclaim_last_leave(knl_session_t *session, reform_info_t *info);
#endif
