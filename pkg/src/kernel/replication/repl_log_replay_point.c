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
 * repl_log_replay_point.c
 *
 *
 * IDENTIFICATION
 * src/kernel/replication/repl_log_replay_point.c
 *
 * -------------------------------------------------------------------------
 */
#include "knl_context.h"
#include "repl_log_replay.h"

void lrpl_publish_dtc_curr_point(knl_session_t *session, uint32 node_id, const log_point_t *point)
{
    lrpl_context_t *lrpl;
    volatile uint64 *seq;
    uint64 old;

    if (session == NULL || session->kernel == NULL || node_id >= OG_MAX_INSTANCES || point == NULL) {
        return;
    }
    lrpl = &session->kernel->lrpl_ctx;
    seq = &lrpl->dtc_curr_point_seq[node_id];
    for (;;) {
        /* Reload on every retry so an observed writer can finish and release the sequence. */
        old = __atomic_load_n(seq, __ATOMIC_ACQUIRE);
        if ((old & 1) != 0) {
            continue;
        }
        if (__atomic_compare_exchange_n(seq, &old, old + 1, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            break;
        }
    }
    lrpl->dtc_curr_point[node_id] = *point;
    __atomic_store_n(seq, old + 2, __ATOMIC_RELEASE);
}

void lrpl_read_dtc_curr_point(knl_session_t *session, uint32 node_id, log_point_t *point)
{
    lrpl_context_t *lrpl;
    volatile uint64 *seq;
    uint64 before;
    uint64 after;

    if (session == NULL || session->kernel == NULL || node_id >= OG_MAX_INSTANCES || point == NULL) {
        return;
    }
    lrpl = &session->kernel->lrpl_ctx;
    seq = &lrpl->dtc_curr_point_seq[node_id];
    for (;;) {
        before = __atomic_load_n(seq, __ATOMIC_ACQUIRE);
        if ((before & 1) != 0) {
            continue;
        }
        *point = lrpl->dtc_curr_point[node_id];
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        after = __atomic_load_n(seq, __ATOMIC_ACQUIRE);
        if (before == after) {
            break;
        }
    }
}
