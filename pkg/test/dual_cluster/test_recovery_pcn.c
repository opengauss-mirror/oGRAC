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
 * test_recovery_pcn.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_recovery_pcn.c
 *
 * -------------------------------------------------------------------------
 */
#include "knl_context.h"
#include "knl_recovery.h"
#include "knl_buffer.h"
#include <assert.h>

static void test_pp_admission_order(void)
{
    knl_session_t session = {0};
    knl_instance_t *kernel = calloc(1, sizeof(knl_instance_t));
    rcy_pp_ctx_t *pp;

    assert(kernel != NULL);
    session.kernel = kernel;
    pp = &kernel->rcy_ctx.pp;
    pp->on = OG_TRUE;
    pp->parser_num = 1;
    pp->batch_ring_depth = 4;
    pp->batch_ring = calloc(pp->batch_ring_depth, sizeof(rcy_pp_batch_slot_t));
    assert(pp->batch_ring != NULL);
    for (uint32 i = 0; i < pp->batch_ring_depth; i++) {
        pp->batch_ring[i].state = RCY_PP_BATCH_RETIRED;
    }

    pp->batch_ring[0].trace.node_id = 0;
    pp->batch_ring[0].trace.lsn = 100;
    assert(rcy_pp_dispatch_batch(&session, &pp->batch_ring[0]));
    assert(__atomic_load_n(&pp->admit_lsn, __ATOMIC_ACQUIRE) == 100);
    assert(__atomic_load_n(&pp->pub_seq, __ATOMIC_ACQUIRE) == 1);

    /* A lower-LSN batch can no longer be inserted behind an admitted batch. */
    pp->batch_ring[1].trace.node_id = 1;
    pp->batch_ring[1].trace.lsn = 90;
    assert(!rcy_pp_dispatch_batch(&session, &pp->batch_ring[1]));
    assert(__atomic_load_n(&pp->pipeline_error, __ATOMIC_ACQUIRE) == OG_ERROR);
    assert(__atomic_load_n(&pp->pub_seq, __ATOMIC_ACQUIRE) == 1);

    free(pp->batch_ring);
    free(kernel);
}

int main(void)
{
    knl_session_t session = {0};
    knl_instance_t *kernel = calloc(1, sizeof(knl_instance_t));
    knl_rm_t *rm = calloc(1, sizeof(knl_rm_t));
    buf_ctrl_t ctrl = {0};
    page_head_t page = {0};
    pcn_verify_t pcn = {0};

    assert(kernel != NULL && rm != NULL);
    session.kernel = kernel;
    session.rm = rm;
    session.page_stack.depth = 1;
    session.curr_page = (char *)&page;
    session.curr_page_ctrl = &ctrl;
    session.curr_lsn = 200;
    session.rcy_pp_page_lsn[0] = 300;
    session.rcy_pp_skip_reason[0] = 5;
    ctrl.page = (page_head_t *)&page;
    ctrl.page_id.file = 12;
    ctrl.page_id.page = 7;
    page.pcn = 17;
    page.lsn = 300;
    pcn.pcn = 23;

    /*
     * A normal entry remains eligible for PCN verification.
     */
    assert(!rcy_pcn_verify_skip_page(&session, &pcn));
    assert(!pcn.skip);

    /*
     * BUILD's fuzzy page image is newer than this redo.  The page is skipped
     * as a whole, so the verifier must not treat the missing PCN increments
     * as corruption.
     */
    session.page_stack.is_skip[0] = OG_TRUE;
    assert(rcy_pcn_verify_skip_page(&session, &pcn));
    assert(pcn.skip);

    /*
     * A fresh enter-page interval resets the decision.
     */
    session.page_stack.is_skip[0] = OG_FALSE;
    pcn.skip = OG_FALSE;
    assert(!rcy_pcn_verify_skip_page(&session, &pcn));

    test_pp_admission_order();

    free(rm);
    free(kernel);
    puts("recovery pcn: fuzzy-page and global batch admission checks passed");
    return 0;
}
