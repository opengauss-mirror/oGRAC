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
 * test_redo_writer_lock.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_redo_writer_lock.c
 *
 * -------------------------------------------------------------------------
 */
#include "dtc_buffer.c"
#include "dtc_dls.h"
#define REDO_TEST_NO_MAIN
#include "test_redo_source.c"

drc_res_ctx_t g_drc_res_ctx;
reform_ctx_t *g_rc_ctx;

int main(void)
{
    source_fixture_t fixture;
    source_fixture_open(&fixture);
    knl_session_t *session = &fixture.session;
    reform_ctx_t reform = {0};
    g_rc_ctx = &reform;
    g_dtc = calloc(1, sizeof(*g_dtc));
    assert(g_dtc != NULL);
    reform.status = REFORM_RECOVERING;
    session->kernel->db.status = DB_STATUS_RECOVERY;
    g_drc_res_ctx.part_mngr.remaster_status = REMASTER_DONE;

    for (uint32 id = 0; id < OG_MAX_INSTANCES; id++) {
        drid_t lock = session->kernel->redo_source_ctx.writer_lock[id].drid;
        assert(dtc_dls_readable(session, &lock));
        lock.idx = 0; /* A different resource never inherits the exemption. */
        assert(!dtc_dls_readable(session, &lock));
    }
    drid_t *writer = &session->kernel->redo_source_ctx.writer_lock[0].drid;
    g_drc_res_ctx.part_mngr.remaster_status = REMASTER_DONE - 1;
    assert(!dtc_dls_readable(session, writer));
    g_drc_res_ctx.part_mngr.remaster_status = REMASTER_DONE;
    session->kernel->db.ctrl.core.db_role = REPL_ROLE_PRIMARY;
    assert(!dtc_dls_readable(session, writer));
    session->kernel->db.ctrl.core.db_role = REPL_ROLE_PHYSICAL_STANDBY;
    drid_t unrelated = {0};
    dls_init_spinlock(&session->kernel->db.df_ctrl_lock, DR_TYPE_DATABASE, DR_ID_DATABASE_CTRL, 0);
    unrelated = session->kernel->db.df_ctrl_lock.drid;
    assert(!dtc_dls_readable(session, &unrelated));
    session->dtc_session_type = DTC_FULL_RCY;
    assert(dtc_dls_readable(session, &unrelated));
    free(g_dtc);
    source_fixture_close(&fixture);
    test_kernel_mailbox();
    puts("redo writer lock: standby recovery can publish without bypassing remaster or resource ownership");
    return 0;
}
