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
 * test_switchover_cancel.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_switchover_cancel.c
 *
 * -------------------------------------------------------------------------
 */
/* Test the extracted production functions, with I/O and peer decisions controlled here. */
#include "switch_headers.inc"
#include <assert.h>

static status_t dtc_switch_common_check(knl_session_t *session);
static status_t dtc_switch_check_standby_cluster(knl_session_t *session);
static status_t dtc_switch_gate_check(knl_session_t *session);
static lrcv_context_t *dtc_switch_pick_handshake_stream(knl_session_t *session);
static status_t dtc_switch_broadcast_promote(knl_session_t *session);
static status_t dtc_failover_receivers(knl_session_t *session, bool32 freeze) { return OG_SUCCESS; }
static status_t dtc_switch_primary_view(knl_session_t *session, cluster_view_t *view, uint32 *reformer);
static bool32 dtc_switch_primary_view_changed(void);
static status_t dtc_switch_publish_finals(knl_session_t *session, uint64 nodes);
static status_t test_create_thread(thread_entry_t entry, uint32 size, void *arg, thread_t *thread);

static status_t (*real_create_thread)(thread_entry_t, uint32, void *, thread_t *) = cm_create_thread;
#define cm_create_thread test_create_thread
#undef OG_LOG_RUN_INF
#undef OG_LOG_RUN_WAR
#undef OG_LOG_RUN_ERR
#define OG_LOG_RUN_INF(...) ((void)0)
#define OG_LOG_RUN_WAR(...) ((void)0)
#define OG_LOG_RUN_ERR(...) ((void)0)
#include "switch_functions.inc"

knl_callback_t g_knl_callback;
bool32 dtc_failover_active(void) { return OG_FALSE; }
bool32 dtc_failover_same_view(void) { return OG_TRUE; }
status_t dtc_failover_done(knl_session_t *session) { return OG_SUCCESS; }
bool32 dtc_lrpl_async_checkpoint_active(void) { return OG_FALSE; }
void ckpt_trigger(knl_session_t *session, bool32 wait, ckpt_mode_t mode) {}
void lrpl_close(knl_session_t *session) {}
static knl_instance_t *test_kernel;
static lrcv_context_t receiver;
static knl_session_t receiver_session;
static bool32 fail_alloc, fail_thread, cancel_in_broadcast, cancel_after_precheck;
static volatile bool32 hold_promote;
static uint32 allocated, released, closed_receivers, started_senders;
static uint32 forwarded_cancel;
static uint32 finals_retries;

static status_t alloc_session(bool32 reserved, knl_handle_t *handle)
{
    assert(reserved);
    if (fail_alloc) {
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "test session allocation failure");
        return OG_ERROR;
    }
    knl_session_t *session = calloc(1, sizeof(*session));
    assert(session != NULL);
    session->kernel = test_kernel;
    session->id = 20;
    *handle = session;
    allocated++;
    return OG_SUCCESS;
}

static void release_session(knl_handle_t handle)
{
    assert(handle != NULL);
    assert(((knl_session_t *)handle)->id == 20);
    released++;
    free(handle);
}

static status_t dtc_switch_common_check(knl_session_t *session)
{
    assert(session->kernel == test_kernel);
    if (!dtc_switch_try_begin()) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t dtc_switch_check_standby_cluster(knl_session_t *session) { return OG_SUCCESS; }
static status_t dtc_switch_gate_check(knl_session_t *session) { return OG_SUCCESS; }
static lrcv_context_t *dtc_switch_pick_handshake_stream(knl_session_t *session) { return &receiver; }
static status_t dtc_switch_broadcast_promote(knl_session_t *session) { assert(!session->killed); return OG_SUCCESS; }
static bool32 dtc_switch_primary_view_changed(void)
{
    if (cancel_after_precheck) {
        cancel_after_precheck = OG_FALSE;
        knl_session_t session = { .kernel = test_kernel };
        msg_dtc_switch_cancel_t cancel = {
            .head = { .src_inst = 1 }, .request_id = 100, .view_version = 5, .epoch = 7, .request_inst = 1
        };
        assert(dtc_switch_cancel_on_coordinator(&session, &cancel) == OG_SUCCESS);
    }
    return OG_FALSE;
}

static status_t dtc_switch_primary_view(knl_session_t *session, cluster_view_t *view, uint32 *reformer)
{
    assert(DB_IS_PRIMARY(&session->kernel->db));
    *reformer = 0;
    view->version = 5;
    view->bitmap = 3;
    view->is_stable = OG_TRUE;
    return OG_SUCCESS;
}

static status_t dtc_switch_publish_finals(knl_session_t *session, uint64 nodes)
{
    assert(session != receiver.session && !session->killed && nodes == 3);
    if (finals_retries > 0) {
        finals_retries--;
        return OG_EAGAIN;
    }
    return OG_SUCCESS;
}

status_t db_save_core_ctrl(knl_session_t *session) { return OG_SUCCESS; }
void lrcv_close(knl_session_t *session) { closed_receivers++; }
status_t lsnd_init(knl_session_t *session) { started_senders++; return OG_SUCCESS; }
uint32 mes_get_rsn(uint32 sid) { return 1; }

status_t mes_send_data(const void *data)
{
    const msg_dtc_switch_cancel_t *cancel = data;
    assert(cancel->head.cmd == MES_CMD_DTC_SWITCH_CANCEL);
    assert(cancel->head.dst_inst == 0 && cancel->request_inst == 1);
    forwarded_cancel++;
    return OG_SUCCESS;
}

status_t mes_broadcast_and_wait(uint32 sid, uint64 bits, const void *data, uint32 timeout, uint64 *succeeded)
{
    const mes_message_head_t *head = data;
    *succeeded = bits;
    if (head->cmd == MES_CMD_DTC_SWITCH_DEMOTE_REQ && cancel_in_broadcast) {
        msg_dtc_switch_cancel_t cancel = {0};
        cancel.head.src_inst = 1;
        cancel.request_inst = 1;
        cancel.request_id = g_dtc_switch.request_id;
        cancel.epoch = 7;
        cancel.view_version = 5;
        knl_session_t session = { .kernel = test_kernel };
        assert(dtc_switch_cancel_on_coordinator(&session, &cancel) == OG_SUCCESS);
        assert(g_dtc_switch.state == DTC_SWITCH_GATE_CHECK && g_dtc_switch.demote_decision == 0);
    }
    return OG_SUCCESS;
}

void db_promote_cluster_role(thread_t *thread)
{
    test_kernel->lrpl_ctx.is_promoting = OG_TRUE;
    while (__atomic_load_n(&hold_promote, __ATOMIC_ACQUIRE)) {
        cm_sleep(1);
    }
    test_kernel->db.ctrl.core.db_role = REPL_ROLE_PRIMARY;
    test_kernel->lrpl_ctx.is_promoting = OG_FALSE;
}

static status_t test_create_thread(thread_entry_t entry, uint32 size, void *arg, thread_t *thread)
{
    if (entry == dtc_switch_task_proc && fail_thread) {
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "test worker creation failure");
        return OG_ERROR;
    }
    return real_create_thread(entry, size, arg, thread);
}

static void reset_test(void)
{
    assert(!g_dtc_switch_task.started && !g_dtc_switch_task.attached);
    memset(test_kernel, 0, sizeof(*test_kernel));
    memset(&receiver, 0, sizeof(receiver));
    memset(g_dtc_switch_cancelled, 0, sizeof(g_dtc_switch_cancelled));
    dtc_switch_init();
    test_kernel->db.ctrl.core.db_role = REPL_ROLE_PHYSICAL_STANDBY;
    test_kernel->db.ctrl.core.cluster_epoch = 7;
    test_kernel->db.ctrl.core.node_count = 2;
    test_kernel->db.ctrl.core.reset_log_scn = OG_INVALID_ID64;
    receiver_session.kernel = test_kernel;
    receiver.session = &receiver_session;
    receiver.status = LRCV_READY;
    fail_alloc = fail_thread = cancel_in_broadcast = cancel_after_precheck = OG_FALSE;
    hold_promote = OG_FALSE;
    allocated = released = closed_receivers = started_senders = forwarded_cancel = finals_retries = 0;
    cm_reset_error();
}

static bool32 task_done(void)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 done = g_dtc_switch_task.done;
    cm_spin_unlock(&g_dtc_switch.lock);
    return done;
}

static void wait_state(dtc_switch_state_t state)
{
    for (uint32 i = 0; i < 5000; i++) {
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        bool32 reached = g_dtc_switch.state == state;
        cm_spin_unlock(&g_dtc_switch.lock);
        if (reached) { return; }
        cm_sleep(1);
    }
    assert(0 && "switch phase was not reached");
}

static void finish_worker(void)
{
    for (uint32 i = 0; i < 5000 && !task_done(); i++) { cm_sleep(1); }
    assert(task_done());
    dtc_switch_close();
    assert(allocated == released && g_dtc_switch_task.session == NULL);
    assert(g_dtc_switch.state == DTC_SWITCH_IDLE);
}

typedef struct st_sql_observer {
    knl_session_t *session;
    status_t result;
    int32 error_code;
} sql_observer_t;

static void *sql_command(void *arg)
{
    sql_observer_t *observer = arg;
    observer->result = dtc_alter_switchover(observer->session, NULL);
    observer->error_code = cm_get_error_code();
    return NULL;
}

static void reply_primary(rep_state_t state)
{
    knl_session_t source = { .kernel = test_kernel };
    if (state == REP_STATE_REJECTED) { receiver.state = REP_STATE_NORMAL; }
    assert(dtc_switch_set_resp(&source, state, 3) == OG_SUCCESS);
}

static void test_detached_command(uint32 phase, bool32 committed)
{
    reset_test();
    knl_session_t *command = calloc(1, sizeof(*command));
    assert(command != NULL);
    command->kernel = test_kernel;
    sql_observer_t observer = { .session = command };
    pthread_t sql;
    hold_promote = phase == DTC_SWITCH_PROMOTE;
    assert(pthread_create(&sql, NULL, sql_command, &observer) == 0);
    wait_state(DTC_SWITCH_DEMOTE_WAIT);
    uint64 request = g_dtc_switch.request_id;
    assert(request != 0 && dtc_switch_response_matches(request, 7));
    assert(!dtc_switch_response_matches(request + 1, 7) && !dtc_switch_response_matches(request, 8));
    if (phase == DTC_SWITCH_DRAIN_WAIT) { test_kernel->lrpl_ctx.pending_gated_redo = OG_TRUE; }
    if (phase != DTC_SWITCH_DEMOTE_WAIT) {
        reply_primary(REP_STATE_PROMOTE_APPROVE);
        wait_state((dtc_switch_state_t)phase);
    }
    __atomic_store_n(&command->killed, OG_TRUE, __ATOMIC_RELEASE);
    assert(pthread_join(sql, NULL) == 0);
    assert(observer.result == OG_ERROR && observer.error_code == ERR_OPERATION_KILLED);
    /* The SQL session is gone while the real production worker is still running. */
    free(command);
    assert(!task_done() && !dtc_switch_try_begin());
    if (phase == DTC_SWITCH_DEMOTE_WAIT) {
        rep_cluster_switch_cancel_t cancel;
        lrcv_context_t other = {0};
        assert(!dtc_switch_get_cancel(&other, &cancel));
        assert(dtc_switch_get_cancel(&receiver, &cancel));
        assert(cancel.request_id == request && cancel.epoch == 7);
        assert(!dtc_switch_get_cancel(&receiver, &cancel));
        g_timer()->now += MICROSECS_PER_SECOND;
        assert(dtc_switch_get_cancel(&receiver, &cancel));
        if (committed) { finals_retries = 2; }
        reply_primary(committed ? REP_STATE_PROMOTE_APPROVE : REP_STATE_REJECTED);
    } else {
        test_kernel->lrpl_ctx.pending_gated_redo = OG_FALSE;
        __atomic_store_n(&hold_promote, OG_FALSE, __ATOMIC_RELEASE);
    }
    finish_worker();
    if (phase == DTC_SWITCH_DEMOTE_WAIT && !committed) {
        assert(!DB_IS_PRIMARY(&test_kernel->db) && started_senders == 0);
    } else {
        cm_close_thread(&test_kernel->lrpl_ctx.promote_thread);
        assert(DB_IS_PRIMARY(&test_kernel->db) && closed_receivers == 1 && started_senders == 1);
    }
}

static void test_observed_command(bool32 approve)
{
    reset_test();
    knl_session_t command = { .kernel = test_kernel };
    sql_observer_t observer = { .session = &command };
    pthread_t sql;
    assert(pthread_create(&sql, NULL, sql_command, &observer) == 0);
    wait_state(DTC_SWITCH_DEMOTE_WAIT);
    reply_primary(approve ? REP_STATE_PROMOTE_APPROVE : REP_STATE_REJECTED);
    assert(pthread_join(sql, NULL) == 0);
    assert(observer.result == (approve ? OG_SUCCESS : OG_ERROR));
    if (!approve) { assert(observer.error_code == ERR_INVALID_SWITCH_REQUEST); }
    finish_worker();
    if (approve) { cm_close_thread(&test_kernel->lrpl_ctx.promote_thread); }
}

static void test_shutdown_waiter(void)
{
    reset_test();
    knl_session_t command = { .kernel = test_kernel };
    sql_observer_t observer = { .session = &command };
    pthread_t sql;
    assert(pthread_create(&sql, NULL, sql_command, &observer) == 0);
    wait_state(DTC_SWITCH_DEMOTE_WAIT);
    dtc_switch_close();
    assert(pthread_join(sql, NULL) == 0);
    assert(observer.result == OG_ERROR && allocated == released);
    assert(!g_dtc_switch_task.attached && task_done() && g_dtc_switch_task.session == NULL);
}

static void *close_switch_task(void *arg)
{
    dtc_switch_close();
    return NULL;
}

static void test_shutdown_during_promote(void)
{
    reset_test();
    knl_session_t command = { .kernel = test_kernel };
    sql_observer_t observer = { .session = &command };
    pthread_t sql, closer;
    hold_promote = OG_TRUE;
    assert(pthread_create(&sql, NULL, sql_command, &observer) == 0);
    wait_state(DTC_SWITCH_DEMOTE_WAIT);
    reply_primary(REP_STATE_PROMOTE_APPROVE);
    wait_state(DTC_SWITCH_PROMOTE);
    for (uint32 i = 0; i < 5000 && !test_kernel->lrpl_ctx.is_promoting; i++) { cm_sleep(1); }
    assert(test_kernel->lrpl_ctx.is_promoting);
    assert(pthread_create(&closer, NULL, close_switch_task, NULL) == 0);
    for (uint32 i = 0; i < 5000 && !g_dtc_switch_task.thread.closed; i++) { cm_sleep(1); }
    assert(g_dtc_switch_task.thread.closed && !task_done());
    __atomic_store_n(&hold_promote, OG_FALSE, __ATOMIC_RELEASE);
    assert(pthread_join(closer, NULL) == 0 && pthread_join(sql, NULL) == 0);
    assert(task_done() && allocated == released && g_dtc_switch_task.session == NULL);
    assert(test_kernel->lrpl_ctx.promote_thread.id == 0 && started_senders == 0);
}

static void test_task_reuse(void)
{
    reset_test();
    uint64 previous = 0;
    for (uint32 attempt = 0; attempt < 2; attempt++) {
        knl_session_t command = { .kernel = test_kernel };
        sql_observer_t observer = { .session = &command };
        pthread_t sql;
        assert(pthread_create(&sql, NULL, sql_command, &observer) == 0);
        wait_state(DTC_SWITCH_DEMOTE_WAIT);
        assert(g_dtc_switch.request_id > previous);
        previous = g_dtc_switch.request_id;
        __atomic_store_n(&command.killed, OG_TRUE, __ATOMIC_RELEASE);
        assert(pthread_join(sql, NULL) == 0);
        reply_primary(REP_STATE_REJECTED);
        for (uint32 i = 0; i < 5000 && !task_done(); i++) { cm_sleep(1); }
        assert(task_done() && allocated == attempt + 1 && released == allocated);
    }
    dtc_switch_close();
}

static void setup_primary(knl_session_t *session, uint64 id)
{
    test_kernel->db.ctrl.core.db_role = REPL_ROLE_PRIMARY;
    msg_dtc_switch_coordinate_req_t req = {0};
    req.request_id = id;
    req.view_version = 5;
    req.epoch = 7;
    req.request_inst = 1;
    assert(dtc_switch_coordinate(session, &req) == OG_SUCCESS);
}

static msg_dtc_switch_cancel_t cancel_request(uint64 id)
{
    msg_dtc_switch_cancel_t req = {0};
    req.head.src_inst = 1;
    req.request_inst = 1;
    req.request_id = id;
    req.view_version = 5;
    req.epoch = 7;
    return req;
}

static pthread_barrier_t decision_barrier;
static status_t commit_result;
static void *commit_race(void *arg)
{
    pthread_barrier_wait(&decision_barrier);
    commit_result = dtc_switch_release_peers(arg, OG_TRUE);
    return NULL;
}

static void *cancel_race(void *arg)
{
    msg_dtc_switch_cancel_t cancel = cancel_request(100);
    pthread_barrier_wait(&decision_barrier);
    assert(dtc_switch_cancel_on_coordinator(arg, &cancel) == OG_SUCCESS);
    return NULL;
}

static void test_primary_decisions(void)
{
    knl_session_t session = { .kernel = test_kernel };
    msg_dtc_switch_cancel_t cancel = cancel_request(100);
    reset_test();
    test_kernel->db.ctrl.core.db_role = REPL_ROLE_PRIMARY;
    assert(dtc_switch_cancel_on_coordinator(&session, &cancel) == OG_SUCCESS);
    msg_dtc_switch_coordinate_req_t req = { .request_id = 100, .view_version = 5, .epoch = 7, .request_inst = 1 };
    assert(dtc_switch_coordinate(&session, &req) == OG_ERROR);
    assert(test_kernel->switch_ctrl.request == SWITCH_REQ_NONE);

    reset_test();
    cancel_in_broadcast = OG_TRUE;
    setup_primary(&session, 100);
    assert(g_dtc_switch.demote_decision == 2 && !g_dtc_switch.committed);
    assert(dtc_switch_release_peers(&session, OG_TRUE) == OG_ERROR);

    reset_test();
    setup_primary(&session, 100);
    assert(dtc_switch_cancel_on_coordinator(&session, &cancel) == OG_SUCCESS);
    assert(dtc_switch_release_peers(&session, OG_TRUE) == OG_ERROR);
    assert(dtc_switch_release_peers(&session, OG_FALSE) == OG_SUCCESS);

    reset_test();
    setup_primary(&session, 100);
    cancel_after_precheck = OG_TRUE;
    assert(dtc_switch_release_peers(&session, OG_TRUE) == OG_ERROR);
    assert(!g_dtc_switch.committed && g_dtc_switch.demote_decision == 2);

    reset_test();
    setup_primary(&session, 100);
    assert(dtc_switch_release_peers(&session, OG_TRUE) == OG_SUCCESS);
    assert(dtc_switch_cancel_on_coordinator(&session, &cancel) == OG_SUCCESS);
    assert(g_dtc_switch.committed && g_dtc_switch.demote_decision == 1);
    assert(dtc_switch_release_peers(&session, OG_FALSE) == OG_ERROR);

    reset_test();
    setup_primary(&session, 101);
    assert(dtc_switch_cancel_on_coordinator(&session, &cancel) == OG_SUCCESS);
    assert(g_dtc_switch.demote_decision == 0);

    test_kernel->id = 1;
    assert(dtc_switch_cancel_primary_demote(&session, 7, 100) == OG_SUCCESS && forwarded_cancel == 0);
    assert(dtc_switch_cancel_primary_demote(&session, 7, 101) == OG_SUCCESS && forwarded_cancel == 1);
    g_dtc_switch.committed = OG_TRUE;
    assert(dtc_switch_cancel_primary_demote(&session, 7, 101) == OG_SUCCESS && forwarded_cancel == 1);
    cancel.request_id = 101;
    cancel.epoch = 8;
    assert(dtc_switch_cancel_on_coordinator(&session, &cancel) == OG_ERROR);
    assert(g_dtc_switch.demote_decision == 0);

    for (uint32 i = 0; i < 100; i++) {
        reset_test();
        setup_primary(&session, 100);
        pthread_t commit, abort;
        assert(pthread_barrier_init(&decision_barrier, NULL, 3) == 0);
        assert(pthread_create(&commit, NULL, commit_race, &session) == 0);
        assert(pthread_create(&abort, NULL, cancel_race, &session) == 0);
        pthread_barrier_wait(&decision_barrier);
        pthread_join(commit, NULL);
        pthread_join(abort, NULL);
        pthread_barrier_destroy(&decision_barrier);
        assert((commit_result == OG_SUCCESS && g_dtc_switch.committed && g_dtc_switch.demote_decision == 1) ||
            (commit_result == OG_ERROR && !g_dtc_switch.committed && g_dtc_switch.demote_decision == 2));
    }
}

int main(void)
{
    test_kernel = calloc(1, sizeof(*test_kernel));
    assert(test_kernel != NULL);
    g_knl_callback.alloc_knl_session = alloc_session;
    g_knl_callback.release_knl_session = release_session;
    test_detached_command(DTC_SWITCH_DEMOTE_WAIT, OG_FALSE);
    test_detached_command(DTC_SWITCH_DEMOTE_WAIT, OG_TRUE);
    test_detached_command(DTC_SWITCH_DRAIN_WAIT, OG_TRUE);
    test_detached_command(DTC_SWITCH_PROMOTE, OG_TRUE);
    test_observed_command(OG_TRUE);
    test_observed_command(OG_FALSE);
    test_shutdown_waiter();
    test_shutdown_during_promote();
    test_task_reuse();
    test_primary_decisions();
    reset_test();
    knl_session_t command = { .kernel = test_kernel, .killed = OG_TRUE };
    assert(dtc_alter_switchover(&command, NULL) == OG_ERROR);
    finish_worker();
    assert(receiver.state == REP_STATE_NORMAL);
    reset_test();
    command.killed = OG_FALSE;
    fail_thread = OG_TRUE;
    assert(dtc_alter_switchover(&command, NULL) == OG_ERROR && allocated == released);
    assert(g_dtc_switch.state == DTC_SWITCH_IDLE && !g_dtc_switch_task.attached);
    fail_thread = OG_FALSE;
    fail_alloc = OG_TRUE;
    assert(dtc_alter_switchover(&command, NULL) == OG_ERROR);
    assert(g_dtc_switch.state == DTC_SWITCH_IDLE && !g_dtc_switch_task.started);
    free(test_kernel);
    puts("PASS: detached SQL, independent worker session, cancellation retry/identity, drain/promote completion,");
    puts("      cancellation ordering, stale messages, 100 concurrent COMMIT/CANCEL races, allocation cleanup");
    return 0;
}
