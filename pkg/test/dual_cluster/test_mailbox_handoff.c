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
 * test_mailbox_handoff.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_mailbox_handoff.c
 *
 * -------------------------------------------------------------------------
 */
/* A new standby consumer must not save its former-primary peer cache. */
#define REDO_TEST_NO_MAIN
#include "test_redo_source.c"

static void test_peer_checkpoint_handoff(void)
{
    source_fixture_t fixture;
    source_fixture_open(&fixture);
    knl_session_t *session = &fixture.session;
    dtc_node_ctrl_t *peer = dtc_get_ctrl(session, 1);
    ctrlfile_t *control = &session->kernel->db.ctrlfiles.items[0];
    logfile_set_t *files = LOGFILE_SET(session, 1);
    uint64 tails[OG_MAX_LOG_FILES] = {0};
    dtc_node_ctrl_t saved;
    redo_mb_snapshot_t snapshot;
    bool32 exists;

    for (uint32 round = 1; round <= 2; round++) {
        /* The peer checkpoint is durable before it hands over its mailbox. */
        peer->rcy_point.block_id = 2 + round;
        peer->rcy_point.lfn = 10 * round;
        peer->rcy_point.lsn = 100 * round;
        peer->lrp_point = peer->rcy_point;
        peer->consistent_lfn = peer->rcy_point.lfn;
        peer->lsn = peer->rcy_point.lsn;
        assert(cm_open_device(control->name, control->type, knl_io_flag(session), &control->handle) == OG_SUCCESS);
        assert(db_save_ctrl_page(session, control, CTRL_LOG_SEGMENT + 1) == OG_SUCCESS);
        log_point_t checkpoint = peer->rcy_point;
        files->items[0].head.write_pos = (uint64)checkpoint.block_id * 512;
        tails[0] = checkpoint.lfn;
        assert(redo_source_publish_switchover_layout(session, 1, 0, files, 0, 0,
            &checkpoint, tails) == OG_SUCCESS);
        assert(redo_mailbox_load(session, 1, &snapshot, &exists) == OG_SUCCESS && exists);
        assert(snapshot.files[0].valid_begin == checkpoint.block_id);

        /* The reformer still has the peer's startup page in its own cache. */
        peer->rcy_point.block_id = 1;
        peer->rcy_point.lfn = peer->rcy_point.lsn = 0;
        peer->consistent_lfn = peer->lsn = 0;
        assert(redo_source_reset_frontiers(session) == OG_SUCCESS);
        assert(!redo_mailbox_is_visible(session, &snapshot));
        assert(redo_mailbox_poll(session) == OG_SUCCESS);
        assert(redo_mailbox_is_visible(session, &snapshot));
        assert(redo_mailbox_read_node(session, 1, &saved) == OG_SUCCESS);
        assert(memcmp(&saved.rcy_point, &checkpoint, sizeof(checkpoint)) == 0);
        assert(memcmp(&peer->rcy_point, &checkpoint, sizeof(checkpoint)) == 0);
        assert(saved.consistent_lfn == checkpoint.lfn && saved.lsn == checkpoint.lsn);
        assert(redo_source_enter_read(session, 1, &checkpoint) == OG_SUCCESS);
        redo_source_leave_read(session, 1);
    }

    /* A failed control read must not publish the stale page or visibility. */
    assert(redo_source_reset_frontiers(session) == OG_SUCCESS);
    char saved_path[sizeof(control->name)];
    strcpy(saved_path, control->name);
    cm_close_device(control->type, &control->handle);
    strcpy(control->name, "/no-such-ograc-handoff/control");
    assert(redo_mailbox_apply(session, &snapshot) == OG_ERROR);
    assert(session->kernel->redo_source_ctx.consumer_sequence[1] == 0);
    strcpy(control->name, saved_path);
    assert(redo_mailbox_poll(session) == OG_SUCCESS);
    assert(redo_mailbox_read_node(session, 1, &saved) == OG_SUCCESS && saved.rcy_point.lfn == 20);
    source_fixture_close(&fixture);
}

int main(void)
{
    (void)test_kernel_mailbox; /* The shared fixture's general regression has its own executable. */
    test_peer_checkpoint_handoff();
    puts("mailbox handoff: durable peer checkpoint survives stale cache, repeated demote and read failure");
    return 0;
}
