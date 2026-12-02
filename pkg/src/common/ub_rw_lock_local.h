/* -------------------------------------------------------------------------
 *  This file is part of the oGRAC project.
 * Copyright (c) 2026 Huawei Technologies Co.,Ltd.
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
 * ub_rw_lock_local.h
 *
 * Node-local (non-shared-memory) bookkeeping for the distributed rw-lock.
 * One instance per buf_ctrl_t. Only the node that owns the buf_ctrl_t
 * writes to it; other nodes never touch it. It folds that node's own
 * concurrent/reentrant S (and write-waiter) requests into a single
 * edge-triggered (0<->non-zero) update of the shared bitmap bit, so that
 * the expensive cross-node atomic is touched only at those edges.
 *
 * IDENTIFICATION
 * src/cluster/ub_rw_lock_local.h
 * -------------------------------------------------------------------------
 */
#ifndef UB_RW_LOCK_LOCAL_H
#define UB_RW_LOCK_LOCAL_H

#include "cm_defs.h"
#include "cm_spinlock.h"
#include "cm_atomic.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct st_ub_rw_lock_local {
    atomic32_t s_ref;        /* local outstanding S holders on this node */
    atomic32_t ww_ref;      /* local outstanding X-waiters on this node */
    spinlock_t edge_lock;    /* serializes S and WW 0<->non-0 edge transitions */
} ub_rw_lock_local_t;

#ifdef __cplusplus
}
#endif

#endif /* UB_RW_LOCK_LOCAL_H */
