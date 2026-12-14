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
 * test_failover_phases.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_failover_phases.c
 *
 * -------------------------------------------------------------------------
 */
/* Exercise the production phase helpers; discard unused orchestration at link time. */
#include "dtc_switchover.c"
#include <assert.h>

static msg_dtc_switch_promote_notify_t last_report;
static bool32 send_fails;

uint32 mes_get_rsn(uint32 sid)
{
    (void)sid;
    return 1;
}

status_t mes_send_data(const void *data)
{
    last_report = *(const msg_dtc_switch_promote_notify_t *)data;
    return send_fails ? OG_ERROR : OG_SUCCESS;
}

int main(void)
{
    knl_instance_t *kernel = calloc(1, sizeof(*kernel));
    assert(kernel != NULL);
    knl_session_t session = {0};
    session.kernel = kernel;
    kernel->db.ctrl.core.cluster_epoch = 7;

    /* The shared hooks must not change legacy/storage callback promotions. */
    assert(dtc_failover_prepared(&session) == OG_SUCCESS);
    dtc_failover_commit_epoch(&session);
    assert(kernel->db.ctrl.core.cluster_epoch == 7);
    assert(dtc_failover_done(&session) == OG_SUCCESS);

    g_failover.epoch = 7;
    g_failover.coordinator = 0;
    g_failover.members = 3;
    g_failover.active = OG_TRUE;
    kernel->id = 1;
    assert(dtc_failover_prepared(&session) == OG_SUCCESS);
    assert(kernel->db.ctrl.core.cluster_epoch == 7); /* adoption retains old identity */
    assert(last_report.phase == 2 && last_report.epoch == 7 && last_report.members == 3);
    dtc_failover_commit_epoch(&session);
    assert(kernel->db.ctrl.core.cluster_epoch == 8);
    assert(dtc_failover_done(&session) == OG_SUCCESS && last_report.phase == 3);

    /* An incomplete member set cannot be reported as successful completion. */
    kernel->id = 0;
    g_failover.active = OG_TRUE;
    g_failover.ready = 0;
    session.killed = OG_TRUE;
    assert(dtc_failover_prepared(&session) == OG_ERROR);
    g_failover.ready = 2;
    session.killed = OG_FALSE;
    assert(dtc_failover_prepared(&session) == OG_SUCCESS && g_failover.ready == 3);
    g_failover.done = 0;
    session.killed = OG_TRUE;
    assert(dtc_failover_done(&session) == OG_ERROR && dtc_failover_active());
    g_failover.done = 2;
    session.killed = OG_FALSE;
    assert(dtc_failover_done(&session) == OG_SUCCESS && !dtc_failover_active());

    kernel->id = 1;
    g_failover.active = OG_TRUE;
    send_fails = OG_TRUE;
    assert(dtc_failover_prepared(&session) == OG_ERROR);
    assert(dtc_failover_done(&session) == OG_ERROR && dtc_failover_active());
    free(kernel);
    puts("PASS: legacy isolation, old/new history, member barriers and report failures");
    return 0;
}
