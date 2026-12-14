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
 * test_switchover_frontier.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_switchover_frontier.c
 *
 * -------------------------------------------------------------------------
 */
/* Verify final publication failures cannot expose a promotion approval. */
#include "dtc_switchover.c"
#include <assert.h>

static uint32 g_fail_source = OG_INVALID_ID32;
static uint32 g_publications;
static lrcv_context_t g_live_source;
static uint32 g_live_id = OG_INVALID_ID32;

lrcv_context_t *lrcv_get_stream(knl_session_t *session, uint32 node_id)
{
    (void)session;
    return node_id == g_live_id ? &g_live_source : NULL;
}

status_t redo_source_publish_frontier(knl_session_t *session, uint32 node_id, uint64 lsn, bool32 valid)
{
    (void)session;
    assert(lsn == OG_INVALID_ID64 && valid);
    assert(g_dtc_switch.resp_state == REP_STATE_NORMAL); /* approval is still hidden */
    g_publications++;
    return node_id == g_fail_source ? OG_ERROR : OG_SUCCESS;
}

int main(void)
{
    knl_session_t session = {0};
    session.kernel = calloc(1, sizeof(knl_instance_t));
    assert(session.kernel != NULL);
    session.kernel->db.ctrl.core.node_count = 2;
    dtc_switch_init();
    g_fail_source = 1;
    assert(dtc_switch_set_resp(&session, REP_STATE_PROMOTE_APPROVE, 3) == OG_ERROR);
    assert(g_publications == 2);
    assert(g_dtc_switch.resp_state == REP_STATE_DEMOTE_FAILED && g_dtc_switch.frontier_failed);

    dtc_switch_reset();
    g_publications = 0;
    g_fail_source = OG_INVALID_ID32;
    assert(dtc_switch_set_resp(&session, REP_STATE_PROMOTE_APPROVE, 3) == OG_SUCCESS);
    assert(g_publications == 2);
    assert(g_dtc_switch.resp_state == REP_STATE_PROMOTE_APPROVE && !g_dtc_switch.frontier_failed);

    dtc_switch_reset();
    g_publications = 0;
    g_live_id = 1;
    g_live_source.stream_bound = OG_TRUE;
    assert(dtc_switch_set_resp(&session, REP_STATE_PROMOTE_APPROVE, 1) == OG_SUCCESS);
    assert(g_publications == 1); /* non-demoted live source is not finalized */
    dtc_switch_reset();
    g_publications = 0;
    g_live_id = OG_INVALID_ID32;
    assert(dtc_switch_set_resp(&session, REP_STATE_PROMOTE_APPROVE, 1) == OG_SUCCESS);
    assert(g_publications == 1);
    free(session.kernel);
    puts("switchover frontier regression tests passed");
    return 0;
}
