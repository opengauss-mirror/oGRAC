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
 * test_mailbox_promote_barrier.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_mailbox_promote_barrier.c
 *
 * -------------------------------------------------------------------------
 */
/* Promotion must drain old mailbox work before it installs a primary layout. */
#define REDO_TEST_NO_MAIN
#define db_save_ctrl_page test_save_ctrl_page
#include "test_redo_source.c"
#undef db_save_ctrl_page

enum { HOLD_NONE, HOLD_LOAD, HOLD_APPLY };
static pthread_mutex_t g_hold_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_hold_cond = PTHREAD_COND_INITIALIZER;
static int g_hold_mode;
static bool32 g_hold_entered;
static bool32 g_hold_release;
static bool32 g_pause_done;

static void hold_merge(int mode)
{
    pthread_mutex_lock(&g_hold_lock);
    if (g_hold_mode == mode && !g_hold_entered) {
        g_hold_entered = OG_TRUE;
        pthread_cond_broadcast(&g_hold_cond);
        while (!g_hold_release) {
            pthread_cond_wait(&g_hold_cond, &g_hold_lock);
        }
    }
    pthread_mutex_unlock(&g_hold_lock);
}

status_t __real_cm_read_device(device_type_t type, int32 handle, int64 offset, void *buf, int32 size);
status_t __wrap_cm_read_device(device_type_t type, int32 handle, int64 offset, void *buf, int32 size)
{
    status_t status = __real_cm_read_device(type, handle, offset, buf, size);
    if (offset == (int64)REDO_MB_PAGE_BEGIN * REDO_MB_PAGE_SIZE && size == REDO_MB_BANK_SIZE) {
        hold_merge(HOLD_LOAD);
    }
    return status;
}

status_t db_save_ctrl_page(knl_session_t *session, ctrlfile_t *file, uint32 page_id)
{
    if (page_id >= session->kernel->db.ctrl.log_segment) {
        hold_merge(HOLD_APPLY);
    }
    return test_save_ctrl_page(session, file, page_id);
}

static void *poll_thread(void *argument)
{
    assert(redo_mailbox_poll(argument) == OG_SUCCESS);
    return NULL;
}

static void *pause_thread(void *argument)
{
    redo_mailbox_pause_merge(argument);
    __atomic_store_n(&g_pause_done, OG_TRUE, __ATOMIC_RELEASE);
    return NULL;
}

static void drain_blocked_merge(knl_session_t *session, int mode)
{
    pthread_t poll, pause;
    g_hold_mode = mode;
    g_hold_entered = g_hold_release = OG_FALSE;
    __atomic_store_n(&g_pause_done, OG_FALSE, __ATOMIC_RELEASE);
    assert(pthread_create(&poll, NULL, poll_thread, session) == 0);
    pthread_mutex_lock(&g_hold_lock);
    while (!g_hold_entered) {
        pthread_cond_wait(&g_hold_cond, &g_hold_lock);
    }
    pthread_mutex_unlock(&g_hold_lock);
    assert(pthread_create(&pause, NULL, pause_thread, session) == 0);

    /* Observe the writer waiting on the actual merge latch, not a sleep-based guess. */
    latch_t *latch = &session->kernel->redo_source_ctx.mailbox_merge_latch;
    for (;;) {
        cm_spin_lock(&latch->lock, NULL);
        uint16 state = latch->stat;
        cm_spin_unlock(&latch->lock);
        if (state == LATCH_STATUS_IX || __atomic_load_n(&g_pause_done, __ATOMIC_ACQUIRE)) {
            break;
        }
        usleep(1000);
    }
    assert(!__atomic_load_n(&g_pause_done, __ATOMIC_ACQUIRE));
    assert(redo_mailbox_poll(session) == OG_SUCCESS); /* admission is already closed */
    pthread_mutex_lock(&g_hold_lock);
    g_hold_release = OG_TRUE;
    pthread_cond_broadcast(&g_hold_cond);
    pthread_mutex_unlock(&g_hold_lock);
    assert(pthread_join(poll, NULL) == 0);
    assert(pthread_join(pause, NULL) == 0);
    assert(__atomic_load_n(&g_pause_done, __ATOMIC_ACQUIRE));
    g_hold_mode = HOLD_NONE;
}

int main(void)
{
    (void)test_kernel_mailbox; /* The shared fixture has a separate regression executable. */
    source_fixture_t fixture;
    source_fixture_open(&fixture);
    knl_session_t *session = &fixture.session;
    knl_instance_t *kernel = session->kernel;
    logfile_set_t *files = MY_LOGFILE_SET(session);
    uint64 tails[OG_MAX_LOG_FILES] = {0};
    log_point_t end = {.rst_id = 1, .asn = 3, .block_id = 1};
    assert(redo_source_publish_layout(session, 0, 0, files, 0, 0, &end, tails) == OG_SUCCESS);
    kernel->lrpl_ctx.is_promoting = OG_TRUE;
    /* Final catch-up still consumes mailbox layouts until the explicit barrier. */
    assert(redo_mailbox_poll(session) == OG_SUCCESS);

    for (uint32 round = 0; round < 2; round++) {
        uint32 next = (round + 1) % 2;
        kernel->redo_source_ctx.consumer_sequence[0] = 0;
        kernel->redo_source_ctx.consumer_layout_dirty[0] = OG_TRUE;
        drain_blocked_merge(session, round == 0 ? HOLD_LOAD : HOLD_APPLY);
        redo_mb_snapshot_t old;
        bool32 exists;
        assert(redo_mailbox_load(session, 0, &old, &exists) == OG_SUCCESS && exists);
        /* The actual adoption changes the CURRENT slot while db_role is still standby. */
        files->items[next].head.rst_id = 1;
        files->items[next].head.asn = end.asn + 1;
        files->items[next].head.write_pos = 512;
        files->items[next].ctrl->status = LOG_FILE_CURRENT;
        files->items[next ^ 1].ctrl->status = LOG_FILE_INACTIVE;
        kernel->redo_ctx.curr_file = next;
        dtc_my_ctrl(session)->log_last = next;
        assert(redo_mailbox_poll(session) == OG_SUCCESS);
        assert(redo_mailbox_apply(session, &old) == OG_ERROR);
        redo_frontier_snapshot_t frontiers;
        memset(&frontiers, 0xff, sizeof(frontiers));
        assert(redo_mailbox_poll_frontiers(session, &frontiers) == OG_EAGAIN);
        assert(!frontiers.sources[0].present);
        assert(files->items[next].ctrl->status == LOG_FILE_CURRENT);
        assert(dtc_my_ctrl(session)->log_last == next);

        /* A failed/interrupted promotion stays fenced until explicit standby initialization. */
        redo_mailbox_pause_merge(session);
        assert(kernel->redo_source_ctx.mailbox_merge_paused);
        kernel->db.ctrl.core.db_role = REPL_ROLE_PRIMARY;
        assert(redo_mailbox_poll(session) == OG_SUCCESS);
        assert(kernel->redo_source_ctx.mailbox_merge_paused);
        end.asn++;
        end.lfn += 10;
        assert(redo_source_publish_switchover_layout(session, 0, 0, files, next, next, &end, tails) == OG_SUCCESS);
        assert(redo_source_reset_frontiers(session) == OG_SUCCESS);
        kernel->db.ctrl.core.db_role = REPL_ROLE_PHYSICAL_STANDBY;
        redo_mailbox_resume_merge(session);
        assert(redo_mailbox_poll(session) == OG_SUCCESS);
        assert(files->items[next].ctrl->status == LOG_FILE_CURRENT);
        assert(kernel->redo_source_ctx.consumer_sequence[0] != 0);
    }

    /* Apply failures must release the lifecycle latch too. */
    g_fail_node_save = 1;
    kernel->redo_source_ctx.consumer_sequence[0] = 0;
    kernel->redo_source_ctx.consumer_layout_dirty[0] = OG_TRUE;
    assert(redo_mailbox_poll(session) == OG_ERROR);
    redo_mailbox_pause_merge(session);
    g_fail_node_save = 0;
    redo_mailbox_resume_merge(session);
    assert(redo_mailbox_poll(session) == OG_SUCCESS);
    source_fixture_close(&fixture);
    puts("mailbox promotion barrier: in-flight load/apply drain, stale-layout fencing and repeated demote passed");
    return 0;
}
