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
 * test_promote_redo_wait.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_promote_redo_wait.c
 *
 * -------------------------------------------------------------------------
 */
/* Include the real caller so retry behavior is tested independently of the
 * storage doubles in test_promote_redo_layout.c. */
#include "knl_database.c"
#include <assert.h>

static uint32 attempts, retries;
static bool32 change_epoch;
static status_t final_status;

status_t arch_pause_primary(knl_session_t *session) { (void)session; return OG_SUCCESS; }

status_t lrpl_reset_logfile_for_promote(knl_session_t *session)
{
    attempts++;
    if (change_epoch) { session->kernel->db.ctrl.core.cluster_epoch++; return OG_EAGAIN; }
    return attempts <= retries ? OG_EAGAIN : final_status;
}

int main(void)
{
    knl_session_t session = {0};
    session.kernel = calloc(1, sizeof(knl_instance_t));
    assert(session.kernel != NULL);
    session.kernel->db.ctrl.core.db_role = REPL_ROLE_PHYSICAL_STANDBY;
    retries = 2;
    final_status = OG_SUCCESS;
    assert(db_adopt_promote_redo(&session) == OG_SUCCESS && attempts == 3);
    attempts = 0;
    final_status = OG_ERROR;
    assert(db_adopt_promote_redo(&session) == OG_ERROR && attempts == 3);
    attempts = 0;
    change_epoch = OG_TRUE;
    assert(db_adopt_promote_redo(&session) == OG_ERROR && attempts == 1);
    attempts = 0;
    change_epoch = OG_FALSE;
    session.killed = OG_TRUE;
    assert(db_adopt_promote_redo(&session) == OG_ERROR && attempts == 0);
    free(session.kernel);
    puts("promote redo wait: retry, permanent error and history/cancellation checks passed");
    return 0;
}
