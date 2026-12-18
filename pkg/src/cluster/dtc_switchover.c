/* -------------------------------------------------------------------------
 * Copyright (c) 2026 Huawei Technologies Co., Ltd.
 * oGRAC is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *         http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 * -------------------------------------------------------------------------
 *
 * dtc_switchover.c
 *
 * Cluster-level switchover / failover orchestration for N-to-M redo stream
 * replication between two oGRAC clusters.
 *
 * Reuse strategy:
 *  - per-node demote  : srv_process_demote_request (trigger + completion hook only)
 *  - cluster promote  : db_promote_cluster_role (reformer + follower paths)
 *  - cross-cluster msg: existing REP_* link over the ready handshake stream
 *    (stream 0 preferred), new message types
 *  - in-cluster coord : MES broadcast / unicast ack
 *
 * Isolation:
 *  - single-node switchover path in knl_db_alter.c / srv_instance.c untouched
 *  - storage-DR (dbstor/DBS) role callback path untouched
 *  - all new state lives in this module (g_dtc_switch)
 *
 * IDENTIFICATION
 * src/cluster/dtc_switchover.c
 *
 * -------------------------------------------------------------------------
 */
#include "knl_cluster_module.h"
#include "knl_database.h"
#include "knl_context.h"
#include "knl_log.h"
#include "knl_ckpt.h"
#include "repl_log_recv.h"
#include "knl_redo_source.h"
#include "repl_log_send.h"
#include "repl_log_replay.h"
#include "dtc_database.h"
#include "dtc_recovery.h"
#include "rc_reform.h"
#include "mes_func.h"
#include "dtc_switchover.h"

/* --------------------------------------------------------------------- */
/*  MES message payloads                                                 */
/* --------------------------------------------------------------------- */
typedef struct st_msg_dtc_switch_demote_req {
    mes_message_head_t head;
    uint64 request_id;
    uint64 view_version;
    uint32 epoch;
    uint32 request_inst;
    uint64 expected_nodes;
} msg_dtc_switch_demote_req_t;

typedef struct st_msg_dtc_switch_demote_ack {
    mes_message_head_t head;
    uint64 request_id;
    uint32 epoch;
    uint32 node_id;
    bool32 result;
} msg_dtc_switch_demote_ack_t;

typedef struct st_msg_dtc_switch_prepare_ack {
    mes_message_head_t head;
    uint64 request_id;
    uint32 epoch;
    uint32 node_id;
    bool32 result;
} msg_dtc_switch_prepare_ack_t;

typedef struct st_msg_dtc_switch_demote_decision {
    mes_message_head_t head;
    uint64 request_id;
    uint32 epoch;
    bool32 commit;
} msg_dtc_switch_demote_decision_t;

typedef struct st_msg_dtc_switch_coordinate_req {
    mes_message_head_t head;
    uint64 request_id;
    uint64 view_version;
    uint32 epoch;
    uint32 request_inst;
} msg_dtc_switch_coordinate_req_t;

typedef struct st_msg_dtc_switch_request_reply {
    mes_message_head_t head;
    uint64 request_id;
    uint64 view_version;
    uint64 expected_nodes;
    uint32 epoch;
    rep_state_t state;
} msg_dtc_switch_request_reply_t;

typedef struct st_msg_dtc_switch_promote_notify {
    mes_message_head_t head;
    uint32 epoch;
    uint32 phase; /* 0: legacy, 1: prepare, 2: ready, 3: done, 4: freeze, 5: thaw, 6: release, 7: committed */
    uint32 coordinator;
    uint64 members;
} msg_dtc_switch_promote_notify_t;

typedef struct st_msg_dtc_failover_receiver {
    msg_dtc_switch_promote_notify_t notify;
    uint64 request_id;
} msg_dtc_failover_receiver_t;

typedef struct st_msg_dtc_failover_step {
    msg_dtc_switch_promote_notify_t notify;
    uint64 request_id;
    uint64 view_version;
    uint32 reformer;
} msg_dtc_failover_step_t;

enum {
    DTC_FAILOVER_DDL_DRAINED = 8,
    DTC_FAILOVER_DDL_RELEASE = 9,
    DTC_FAILOVER_WRITE_RELEASE = 10,
    DTC_FAILOVER_DDL_IDLE = 11,
    DTC_FAILOVER_ADOPT_RELEASE = 12,
};

typedef struct st_msg_dtc_switch_standby_check {
    mes_message_head_t head;
    uint64 view_version;
    uint64 expected_nodes;
    uint32 epoch;
} msg_dtc_switch_standby_check_t;

typedef struct st_msg_dtc_switch_cancel {
    mes_message_head_t head;
    uint64 request_id;
    uint64 view_version;
    uint32 epoch;
    uint32 request_inst;
} msg_dtc_switch_cancel_t;

/* --------------------------------------------------------------------- */
/*  Local state                                                          */
/* --------------------------------------------------------------------- */
static dtc_switch_ctrl_t g_dtc_switch;
static struct {
    bool32 active;
    bool32 draining;
    bool32 drain_finished;
    bool32 replay_busy;
    uint64 receiver_request; /* retained until all receiver thaw ACKs arrive */
    uint64 thaw_pending;
    uint32 epoch; /* old history remains installed until redo adoption finishes */
    uint32 coordinator;
    uint32 reformer;
    uint64 view_version;
    bool32 released;
    bool32 core_committed;
    bool32 promote_started;
    uint64 members;
    uint64 ready;
    uint64 done;
    uint64 ddl_drained;
    uint64 ddl_idle;
    bool32 ddl_release;
    bool32 adopt_release;
    bool32 write_release;
    bool32 ddl_receiver_ready;
} g_failover;
static uint32 g_failover_ddl_inflight;
/* A thaw may be processed before a delayed freeze on another MES worker. */
static uint64 g_failover_thawed[OG_MAX_INSTANCES];

bool32 dtc_failover_active(void)
{
    return __atomic_load_n(&g_failover.active, __ATOMIC_ACQUIRE);
}

bool32 dtc_failover_is_reformer(knl_session_t *session)
{
    return session->kernel->id == g_failover.reformer;
}

bool32 dtc_failover_same_view(void)
{
    cluster_view_t view;
    rc_get_cluster_view(&view, OG_FALSE);
    return view.is_stable && view.version == g_failover.view_version && view.bitmap == g_failover.members &&
        g_rc_ctx->info.master_id == g_failover.reformer;
}

static void dtc_failover_init_step(knl_session_t *session, msg_dtc_failover_step_t *step, uint32 phase, uint32 dest)
{
    msg_dtc_switch_promote_notify_t *req = &step->notify;
    mes_init_send_head(&req->head, MES_CMD_DTC_SWITCH_PROMOTE_NOTIFY, sizeof(*step),
        OG_INVALID_ID32, session->kernel->id, dest, session->id, OG_INVALID_ID16);
    req->phase = phase;
    req->epoch = g_failover.epoch;
    req->coordinator = g_failover.coordinator;
    req->members = g_failover.members;
    step->request_id = g_failover.receiver_request;
    step->view_version = g_failover.view_version;
    step->reformer = g_failover.reformer;
}

bool32 dtc_failover_draining(void)
{
    return __atomic_load_n(&g_failover.draining, __ATOMIC_ACQUIRE);
}

bool32 dtc_failover_drain_finished(void)
{
    return __atomic_load_n(&g_failover.drain_finished, __ATOMIC_ACQUIRE);
}

static bool32 dtc_failover_replay_busy(void)
{
    return __atomic_load_n(&g_failover.replay_busy, __ATOMIC_ACQUIRE);
}

bool32 dtc_failover_drain_begin(void)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 begin = dtc_failover_draining() && !dtc_failover_drain_finished() &&
        !dtc_failover_replay_busy();
    if (begin) {
        __atomic_store_n(&g_failover.replay_busy, OG_TRUE, __ATOMIC_RELEASE);
    }
    cm_spin_unlock(&g_dtc_switch.lock);
    return begin;
}

void dtc_failover_drain_complete(bool32 completed)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    if (dtc_failover_replay_busy()) {
        /* A replay retry leaves the drain open for the next cycle. */
        __atomic_store_n(&g_failover.drain_finished, completed && dtc_failover_draining(), __ATOMIC_RELEASE);
        __atomic_store_n(&g_failover.replay_busy, OG_FALSE, __ATOMIC_RELEASE);
    }
    cm_spin_unlock(&g_dtc_switch.lock);
}

/* Freeze/thaw does not stop listeners or disconnect established sockets. */
static status_t dtc_failover_receivers(knl_session_t *session, bool32 freeze)
{
    msg_dtc_failover_receiver_t packet = {0};
    msg_dtc_switch_promote_notify_t *req = &packet.notify;
    uint64 peers = g_failover.members & ~((uint64)1 << session->kernel->id);
    uint64 sent = 0;
    if (!freeze) {
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        __atomic_store_n(&g_failover.draining, OG_FALSE, __ATOMIC_RELEASE);
        __atomic_store_n(&g_failover.active, OG_FALSE, __ATOMIC_RELEASE);
        g_failover.thaw_pending = peers;
        cm_spin_unlock(&g_dtc_switch.lock);
    }
    mes_init_send_head(&req->head, MES_CMD_DTC_SWITCH_PROMOTE_NOTIFY, sizeof(packet), OG_INVALID_ID32,
        session->kernel->id, 0, session->id, OG_INVALID_ID16);
    req->epoch = g_failover.epoch;
    req->phase = freeze ? 4 : 5;
    req->coordinator = g_failover.coordinator;
    req->members = g_failover.members;
    packet.request_id = g_failover.receiver_request;
    if (peers != 0 && mes_broadcast_and_wait(session->id, peers, &packet,
        DTC_SWITCH_TIMEOUT_DEFAULT, &sent) != OG_SUCCESS) {
        if (!freeze) {
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster failover receiver thaw is incomplete; retry cleanup");
        }
        return OG_ERROR;
    }
    if ((sent & peers) != peers) {
        OG_LOG_RUN_ERR("[CLUSTER FAILOVER] receiver broadcast incomplete: freeze=%u expected=%llu sent=%llu",
            (uint32)freeze, (uint64)peers, (uint64)sent);
        if (!freeze) {
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster failover receiver thaw is incomplete; retry cleanup");
        }
        return OG_ERROR;
    }
    if (freeze) {
        return lrcv_failover_freeze(session);
    }
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    g_failover.thaw_pending = 0;
    cm_spin_unlock(&g_dtc_switch.lock);
    return OG_SUCCESS;
}

static status_t dtc_failover_report(knl_session_t *session, uint32 phase)
{
    uint64 bit = (uint64)1 << session->kernel->id;
    if (session->kernel->id == g_failover.coordinator) {
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        if (phase == 2) {
            g_failover.ready |= bit;
        } else if (phase == DTC_FAILOVER_DDL_DRAINED) {
            g_failover.ddl_drained |= bit;
        } else if (phase == DTC_FAILOVER_DDL_IDLE) {
            g_failover.ddl_idle |= bit;
        } else {
            g_failover.done |= bit;
        }
        cm_spin_unlock(&g_dtc_switch.lock);
        return OG_SUCCESS;
    }
    msg_dtc_failover_step_t step = {0};
    dtc_failover_init_step(session, &step, phase, g_failover.coordinator);
    return mes_send_data(&step);
}

static status_t dtc_failover_release_members(knl_session_t *session, uint32 phase)
{
    uint64 peers = g_failover.members & ~((uint64)1 << session->kernel->id);
    if (peers == 0) {
        return OG_SUCCESS;
    }
    msg_dtc_failover_step_t step = {0};
    uint64 sent = 0;
    dtc_failover_init_step(session, &step, phase, 0);
    OG_RETURN_IFERR(mes_broadcast_and_wait(session->id, peers, &step, DTC_SWITCH_TIMEOUT_DEFAULT, &sent));
    return (sent & peers) == peers ? OG_SUCCESS : OG_ERROR;
}

static status_t dtc_failover_wait_release(bool32 *released)
{
    date_t begin = cm_monotonic_now();
    while (!__atomic_load_n(released, __ATOMIC_ACQUIRE)) {
        if (!dtc_failover_same_view() ||
            cm_monotonic_now() - begin >= (date_t)DTC_SWITCH_PROMOTE_TIMEOUT * MICROSECS_PER_SECOND) {
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster failover release interrupted");
            return OG_ERROR;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
    return OG_SUCCESS;
}

static status_t dtc_failover_ddl_barrier(knl_session_t *session, uint32 report, uint64 *completed,
    uint32 release, bool32 *released)
{
    OG_RETURN_IFERR(dtc_failover_report(session, report));
    if (session->kernel->id != g_failover.coordinator) {
        return dtc_failover_wait_release(released);
    }
    date_t begin = cm_monotonic_now();
    for (;;) {
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        bool32 reached = *completed == g_failover.members;
        cm_spin_unlock(&g_dtc_switch.lock);
        if (!dtc_failover_same_view() ||
            cm_monotonic_now() - begin >= (date_t)DTC_SWITCH_PROMOTE_TIMEOUT * MICROSECS_PER_SECOND) {
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster failover DDL drain interrupted");
            return OG_ERROR;
        }
        if (reached) {
            __atomic_store_n(released, OG_TRUE, __ATOMIC_RELEASE);
            return dtc_failover_release_members(session, release);
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
}

status_t dtc_failover_drain_ddl(knl_session_t *session)
{
    OG_RETURN_IFERR(dtc_failover_ddl_barrier(session, DTC_FAILOVER_DDL_DRAINED, &g_failover.ddl_drained,
        DTC_FAILOVER_DDL_RELEASE, &g_failover.ddl_release));
    date_t begin = cm_monotonic_now();
    for (;;) {
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        bool32 idle = g_failover_ddl_inflight == 0;
        cm_spin_unlock(&g_dtc_switch.lock);
        if (!dtc_failover_same_view() ||
            cm_monotonic_now() - begin >= (date_t)DTC_SWITCH_PROMOTE_TIMEOUT * MICROSECS_PER_SECOND) {
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster failover DDL receiver did not drain");
            return OG_ERROR;
        }
        if (idle) {
            return dtc_failover_ddl_barrier(session, DTC_FAILOVER_DDL_IDLE, &g_failover.ddl_idle,
                DTC_FAILOVER_ADOPT_RELEASE, &g_failover.adopt_release);
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
}

bool32 dtc_failover_enter_ddl(knl_session_t *session, uint64 standby_epoch)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 allowed = (!dtc_failover_active() || !__atomic_load_n(&g_failover.ddl_release, __ATOMIC_ACQUIRE)) &&
        standby_epoch == (uint64)session->kernel->db.ctrl.core.cluster_epoch + 1;
    if (allowed) {
        g_failover_ddl_inflight++;
    }
    cm_spin_unlock(&g_dtc_switch.lock);
    return allowed;
}

status_t dtc_failover_wait_ddl_receiver(knl_session_t *session)
{
    if (!dtc_failover_active() || !__atomic_load_n(&g_failover.ddl_release, __ATOMIC_ACQUIRE)) {
        return OG_SUCCESS;
    }
    if (!__atomic_load_n(&g_failover.ddl_receiver_ready, __ATOMIC_ACQUIRE)) {
        return OG_ERROR;
    }
    /* A peer may open for writes as soon as it receives the coordinator's
     * release. Wait for our promote worker to open locally before replay. */
    date_t begin = cm_monotonic_now();
    while (DB_IS_READONLY(session)) {
        if (cm_monotonic_now() - begin >= (date_t)DTC_SWITCH_PROMOTE_TIMEOUT * MICROSECS_PER_SECOND) {
            return OG_ERROR;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
    return OG_SUCCESS;
}

void dtc_failover_leave_ddl(void)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    g_failover_ddl_inflight--;
    cm_spin_unlock(&g_dtc_switch.lock);
}

static bool32 dtc_failover_wait_single_survivor(void)
{
    if (!dtc_failover_core_committed() || g_failover.coordinator != g_failover.reformer) {
        return OG_FALSE;
    }

    /* The coordinator has committed and finished its local promotion. If every
     * other participant has left, reform can finish without their DONE reports. */
    uint64 coordinator_bit = (uint64)1 << g_failover.coordinator;
    date_t begin = cm_monotonic_now();
    for (;;) {
        cluster_view_t view;
        rc_get_cluster_view(&view, OG_FALSE);
        if (view.bitmap != coordinator_bit || view.version <= g_failover.view_version ||
            g_rc_ctx->info.master_id != g_failover.reformer) {
            return OG_FALSE;
        }
        if (view.is_stable && g_rc_ctx->status >= REFORM_DONE) {
            OG_LOG_RUN_INF("[CLUSTER FAILOVER] committed promotion completed after reform to sole member %u, view=%llu",
                g_failover.coordinator, view.version);
            return OG_TRUE;
        }
        if (cm_monotonic_now() - begin >= (date_t)DTC_SWITCH_PROMOTE_TIMEOUT * MICROSECS_PER_SECOND) {
            return OG_FALSE;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
}

static status_t dtc_failover_wait(bool32 prepared)
{
    /* Redo adoption has started: wait for the member barrier, as in switchover. */
    for (;;) {
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        uint64 completed = prepared ? g_failover.ready : g_failover.done;
        bool32 complete = (completed & g_failover.members) == g_failover.members;
        cm_spin_unlock(&g_dtc_switch.lock);
        if (!dtc_failover_same_view()) {
            if (!prepared && dtc_failover_wait_single_survivor()) {
                return OG_SUCCESS;
            }
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster failover membership or reformer changed");
            return OG_ERROR;
        }
        if (complete) {
            return OG_SUCCESS;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
}

status_t dtc_failover_prepared(knl_session_t *session)
{
    if (!dtc_failover_active()) {
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(dtc_failover_report(session, 2));
    if (session->kernel->id == g_failover.coordinator) {
        OG_RETURN_IFERR(dtc_failover_wait(OG_TRUE));
        if (!dtc_failover_is_reformer(session)) {
            msg_dtc_failover_step_t step = {0};
            uint64 peers = (uint64)1 << g_failover.reformer;
            uint64 sent = 0;
            dtc_failover_init_step(session, &step, 6, g_failover.reformer);
            OG_RETURN_IFERR(mes_broadcast_and_wait(session->id, peers, &step, DTC_SWITCH_TIMEOUT_DEFAULT, &sent));
            if ((sent & peers) != peers) {
                return OG_ERROR;
            }
        }
        __atomic_store_n(&g_failover.released, OG_TRUE, __ATOMIC_RELEASE);
    } else if (dtc_failover_is_reformer(session)) {
        while (!__atomic_load_n(&g_failover.released, __ATOMIC_ACQUIRE)) {
            if (!dtc_failover_same_view()) {
                return OG_ERROR;
            }
            cm_sleep(DTC_SWITCH_POLL_INTERVAL);
        }
    }
    return OG_SUCCESS;
}

bool32 dtc_failover_commit_allowed(knl_session_t *session)
{
    return dtc_failover_active() && dtc_failover_is_reformer(session) &&
        __atomic_load_n(&g_failover.released, __ATOMIC_ACQUIRE) && dtc_failover_same_view();
}

bool32 dtc_failover_core_committed(void)
{
    return __atomic_load_n(&g_failover.core_committed, __ATOMIC_ACQUIRE);
}

status_t dtc_failover_publish_commit(knl_session_t *session)
{
    if (!dtc_failover_commit_allowed(session)) {
        return OG_ERROR;
    }
    uint64 peers = g_failover.members & ~((uint64)1 << session->kernel->id);
    if (peers != 0) {
        msg_dtc_failover_step_t step = {0};
        uint64 sent = 0;
        dtc_failover_init_step(session, &step, 7, 0);
        OG_RETURN_IFERR(mes_broadcast_and_wait(session->id, peers, &step, DTC_SWITCH_TIMEOUT_DEFAULT, &sent));
        if ((sent & peers) != peers) {
            return OG_ERROR;
        }
    }
    __atomic_store_n(&g_failover.core_committed, OG_TRUE, __ATOMIC_RELEASE);
    return OG_SUCCESS;
}

void dtc_failover_commit_epoch(knl_session_t *session)
{
    if (dtc_failover_active()) {
        session->kernel->db.ctrl.core.cluster_epoch = g_failover.epoch + 1;
    }
}

status_t dtc_failover_done(knl_session_t *session)
{
    if (!dtc_failover_active()) {
        return OG_SUCCESS;
    }
    __atomic_store_n(&g_failover.ddl_receiver_ready, OG_TRUE, __ATOMIC_RELEASE);
    OG_RETURN_IFERR(dtc_failover_report(session, 3));
    if (session->kernel->id == g_failover.coordinator) {
        OG_RETURN_IFERR(dtc_failover_wait(OG_FALSE));
        if (dtc_failover_same_view()) {
            OG_RETURN_IFERR(dtc_failover_release_members(session, DTC_FAILOVER_WRITE_RELEASE));
        } else if (!dtc_failover_wait_single_survivor()) {
            return OG_ERROR;
        }
    } else {
        OG_RETURN_IFERR(dtc_failover_wait_release(&g_failover.write_release));
    }
    database_t *db = &session->kernel->db;
    cm_spin_lock(&db->ctrl_lock, NULL);
    db->readonly_reason = PRIMARY_SET;
    db->is_readonly = OG_FALSE;
    cm_spin_unlock(&db->ctrl_lock);
    __atomic_store_n(&g_failover.draining, OG_FALSE, __ATOMIC_RELEASE);
    __atomic_store_n(&g_failover.active, OG_FALSE, __ATOMIC_RELEASE);
    return OG_SUCCESS;
}
static uint64 g_dtc_switch_last_request;
/* Cancel may reach a MES worker before the corresponding COORDINATE_REQ. */
static uint64 g_dtc_switch_cancelled[OG_MAX_INSTANCES];

typedef struct st_dtc_switch_task {
    spinlock_t lifecycle_lock; /* serialize thread creation/reaping with shutdown */
    thread_t thread;
    knl_session_t *session;
    lrcv_context_t *handshake;
    knl_session_t *handshake_session;
    bool32 handshake_lost;
    bool32 started;
    bool32 closing;
    bool32 attached;
    bool32 done;
    bool32 cancel_requested;
    bool32 cancel_sent;
    date_t cancel_time;
    status_t result;
    int32 error_code;
    char error_message[OG_MESSAGE_BUFFER_SIZE];
} dtc_switch_task_t;

/* Operation state uses g_dtc_switch.lock; SQL never owns the worker session. */
static dtc_switch_task_t g_dtc_switch_task;

static bool32 dtc_switch_task_stopping(knl_session_t *session)
{
    return session == g_dtc_switch_task.session && g_dtc_switch_task.thread.closed;
}

static void dtc_switch_reset_locked(void)
{
    g_dtc_switch.state = DTC_SWITCH_IDLE;
    g_dtc_switch.epoch = 0;
    g_dtc_switch.self_id = 0;
    g_dtc_switch.request_id = 0;
    g_dtc_switch.view_version = 0;
    g_dtc_switch.request_inst = OG_INVALID_ID32;
    g_dtc_switch.reply_state = REP_STATE_NORMAL;
    g_dtc_switch.reply_released = OG_FALSE;
    g_dtc_switch.committed = OG_FALSE;
    g_dtc_switch.expected_nodes = 0;
    g_dtc_switch.demoted_nodes = 0;
    g_dtc_switch.prepared_nodes = 0;
    g_dtc_switch.coordinator_inst = 0;
    g_dtc_switch.coordinator_rsn = 0;
    g_dtc_switch.coordinator_sid = 0;
    g_dtc_switch.resp_state = REP_STATE_NORMAL;
    g_dtc_switch.frontier_failed = OG_FALSE;
    g_dtc_switch.finals_pending = OG_FALSE;
    g_dtc_switch.finalized_nodes = 0;
    g_dtc_switch.prepare_failed = OG_FALSE;
    g_dtc_switch.demote_decision = 0;
    g_dtc_switch.demote_in_progress = OG_FALSE;
    g_dtc_switch.am_coordinator = OG_FALSE;
    g_dtc_switch.saved_readonly = OG_FALSE;
    g_dtc_switch.saved_readonly_reason = 0;
    g_dtc_switch.saved_readonly_valid = OG_FALSE;
}

static void dtc_switch_reset(void)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    dtc_switch_reset_locked();
    cm_spin_unlock(&g_dtc_switch.lock);
}

void dtc_switch_init(void)
{
    g_dtc_switch.lock = 0;
    dtc_switch_reset();
    g_dtc_switch_task.closing = OG_FALSE;
}

void dtc_switch_close(void)
{
    cm_spin_lock(&g_dtc_switch_task.lifecycle_lock, NULL);
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    g_dtc_switch_task.closing = OG_TRUE;
    cm_spin_unlock(&g_dtc_switch.lock);
    if (g_dtc_switch_task.started) {
        cm_close_thread(&g_dtc_switch_task.thread);
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        g_dtc_switch_task.started = OG_FALSE;
        cm_spin_unlock(&g_dtc_switch.lock);
    }
    cm_spin_unlock(&g_dtc_switch_task.lifecycle_lock);
}

bool32 dtc_switch_in_progress(void)
{
    return g_dtc_switch.demote_in_progress;
}

bool32 dtc_switch_in_demote_wait(void)
{
    bool32 in_wait;

    cm_spin_lock(&g_dtc_switch.lock, NULL);
    in_wait = (g_dtc_switch.state == DTC_SWITCH_DEMOTE_WAIT &&
               g_dtc_switch.resp_state == REP_STATE_NORMAL);
    cm_spin_unlock(&g_dtc_switch.lock);
    return in_wait;
}

bool32 dtc_switch_source_approved(uint32 node_id)
{
    if (node_id >= OG_MAX_INSTANCES) {
        return OG_FALSE;
    }
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 finished = (g_dtc_switch.finals_pending || g_dtc_switch.resp_state == REP_STATE_PROMOTE_APPROVE) &&
        (g_dtc_switch.demoted_nodes & ((uint64)1 << node_id)) != 0;
    cm_spin_unlock(&g_dtc_switch.lock);
    return finished;
}

bool32 dtc_switch_am_coordinator(void)
{
    return g_dtc_switch.am_coordinator;
}

bool32 dtc_switch_is_requester(void)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 requester = g_dtc_switch.request_inst == g_dtc_switch.self_id;
    cm_spin_unlock(&g_dtc_switch.lock);
    return requester;
}

bool32 dtc_switch_demote_committed(void)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 committed = g_dtc_switch.committed;
    cm_spin_unlock(&g_dtc_switch.lock);
    return committed;
}

uint64 dtc_switch_request_id(void)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    uint64 request_id = g_dtc_switch.request_id;
    cm_spin_unlock(&g_dtc_switch.lock);
    return request_id;
}

static bool32 dtc_switch_try_begin(void)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    if (g_dtc_switch.state != DTC_SWITCH_IDLE || g_dtc_switch_task.closing ||
        g_dtc_switch_task.attached || (g_dtc_switch_task.started && !g_dtc_switch_task.done)) {
        cm_spin_unlock(&g_dtc_switch.lock);
        return OG_FALSE;
    }
    g_dtc_switch.state = DTC_SWITCH_GATE_CHECK;
    g_dtc_switch.resp_state = REP_STATE_NORMAL;
    g_dtc_switch.demoted_nodes = 0;
    g_dtc_switch.prepared_nodes = 0;
    g_dtc_switch.prepare_failed = OG_FALSE;
    g_dtc_switch.demote_decision = 0;
    g_dtc_switch.demote_in_progress = OG_FALSE;
    g_dtc_switch.am_coordinator = OG_FALSE;
    cm_spin_unlock(&g_dtc_switch.lock);
    return OG_TRUE;
}

/* --------------------------------------------------------------------- */
/*  Gate A: all expected redo streams must be connected and ready        */
/* --------------------------------------------------------------------- */
/*
 * Pick the redo stream used for the cross-cluster control handshake.
 *
 * Any connected, ready stream can carry the handshake. Its sender retains
 * the cross-cluster connection and forwards coordination to the primary
 * reformer. Prefer the lowest ready source id; it need not be the reformer.
 */
static lrcv_context_t *dtc_switch_pick_handshake_stream(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    uint32 node_count = kernel->db.ctrl.core.node_count;
    uint32 i;

    for (i = 0; i < node_count; i++) {
        lrcv_context_t *lrcv = lrcv_get_stream(session, i);
        if (lrcv != NULL && lrcv->stream_bound && lrcv->session != NULL &&
            (lrcv->status == LRCV_READY || lrcv->status == LRCV_PREPARE)) {
            return lrcv;
        }
    }
    return NULL;
}

/*
 * Is any redo stream to the old primary cluster still connected?
 *
 * Failover is only safe without FORCE when the old primary is fully
 * unreachable; a live connection on any stream means a primary node may
 * still be serving writes, so the caller must require FORCE.
 */
static bool32 dtc_switch_any_stream_connected(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    uint32 node_count = kernel->db.ctrl.core.node_count;
    uint32 i;

    for (i = 0; i < node_count; i++) {
        lrcv_context_t *lrcv = lrcv_get_stream(session, i);
        if (lrcv != NULL && lrcv->stream_bound && lrcv->session != NULL) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static status_t dtc_switch_standby_ready(knl_session_t *session, const msg_dtc_switch_standby_check_t *req)
{
    knl_instance_t *kernel = session->kernel;
    database_t *db = &kernel->db;
    cluster_view_t view;
    rc_get_cluster_view(&view, OG_FALSE);
    if (!view.is_stable || view.bitmap != req->expected_nodes || view.version != req->view_version ||
        kernel->id >= OG_MAX_INSTANCES || (view.bitmap & ((uint64)1 << kernel->id)) == 0 ||
        db->ctrl.core.cluster_epoch != req->epoch || !DB_IS_PHYSICAL_STANDBY(db) ||
        db->status != DB_STATUS_OPEN || db->terminate_lfn != OG_INVALID_LFN ||
        !db->ctrl.core.build_completed || kernel->backup_ctx.bak.is_building) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] standby node %u not ready: status=%u role=%u build_completed=%u "
                       "building=%u stable=%u view=%llu members=%llx epoch=%u",
            kernel->id, db->status, db->ctrl.core.db_role, db->ctrl.core.build_completed,
            kernel->backup_ctx.bak.is_building, view.is_stable, view.version, view.bitmap,
            db->ctrl.core.cluster_epoch);
        return OG_ERROR;
    }
    cm_spin_lock(&kernel->switch_ctrl.lock, NULL);
    bool32 switching = kernel->switch_ctrl.request != SWITCH_REQ_NONE;
    cm_spin_unlock(&kernel->switch_ctrl.lock);
    if (switching) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] standby node %u is handling another switch request", kernel->id);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

void dtc_switch_process_standby_check(void *sess, mes_message_t *msg)
{
    knl_session_t *session = (knl_session_t *)sess;
    mes_message_head_t ack;
    status_t status = OG_ERROR;
    if (db_dual_cluster_standby(session) && msg->head->size == sizeof(msg_dtc_switch_standby_check_t) &&
        msg->head->src_inst == g_rc_ctx->info.master_id) {
        status = dtc_switch_standby_ready(session, (msg_dtc_switch_standby_check_t *)msg->buffer);
    }
    mes_init_ack_head(msg->head, &ack, MES_CMD_BROADCAST_ACK, sizeof(ack), OG_INVALID_ID16);
    ack.status = status;
    mes_release_message_buf(msg->buffer);
    (void)mes_send_data(&ack);
}

static status_t dtc_switch_check_standby_cluster(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    cluster_view_t view;
    rc_get_cluster_view(&view, OG_FALSE);
    uint32 count = kernel->db.ctrl.core.node_count;
    uint64 valid = count >= 64 ? ~(uint64)0 : (((uint64)1 << count) - 1);
    if (!view.is_stable || view.bitmap == 0 || (view.bitmap & ~valid) != 0 || !rc_is_master()) {
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "standby cluster view is not stable for switchover");
        return OG_ERROR;
    }

    msg_dtc_switch_standby_check_t req = {0};
    req.view_version = view.version;
    req.expected_nodes = view.bitmap;
    req.epoch = kernel->db.ctrl.core.cluster_epoch;

    if (dtc_switch_standby_ready(session, &req) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "local standby node is not ready for switchover");
        return OG_ERROR;
    }
    uint64 peers = view.bitmap & ~((uint64)1 << kernel->id);
    uint64 sent = 0;
    mes_init_send_head(&req.head, MES_CMD_DTC_SWITCH_STANDBY_CHECK, sizeof(req), OG_INVALID_ID32,
        kernel->id, 0, session->id, OG_INVALID_ID16);
    if (peers != 0 &&
        mes_broadcast_and_wait(session->id, peers, &req, DTC_SWITCH_TIMEOUT_DEFAULT, &sent) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] standby readiness check failed, peers=%llx sent=%llx", peers, sent);
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "standby cluster members are not ready for switchover");
        return OG_ERROR;
    }
    /* Reject a membership or local-state change while peers were answering. */
    if (!rc_is_master() || dtc_switch_standby_ready(session, &req) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "standby cluster changed during switchover readiness check");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t dtc_switch_gate_check(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    uint32 node_count = kernel->db.ctrl.core.node_count;
    uint32 i;

    for (i = 0; i < node_count; i++) {
        lrcv_context_t *lrcv = lrcv_get_stream(session, i);
        /*
         * A missing stream (no bound receiver) is allowed: the source cluster
         * may legitimately run fewer nodes than the logical node_count (e.g.
         * the simulated standby cluster runs node0 only).  The demote set is
         * derived from the actually-bound streams (see
         * lrcv_send_cluster_switch_request), and the primary coordinator
         * validates it against its own cluster view.
         */
        if (lrcv == NULL || !lrcv->stream_bound || lrcv->session == NULL) {
            OG_LOG_RUN_WAR("[CLUSTER SWITCHOVER] stream %u not bound, skip gate check (source cluster may run fewer nodes)",
                i);
            continue;
        }
        if (lrcv->status != LRCV_READY && lrcv->status != LRCV_PREPARE) {
            OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] stream %u not ready for switchover "
                           "(bound=%d session=%d status=%d)",
                i, lrcv != NULL ? (int)lrcv->stream_bound : 0,
                lrcv != NULL && lrcv->session != NULL, lrcv != NULL ? (int)lrcv->status : -1);
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster switchover requires all redo streams ready");
            return OG_ERROR;
        }
    }

    /* the handshake link: at least one connected, ready stream is required */
    if (dtc_switch_pick_handshake_stream(session) == NULL) {
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST,
            "cluster switchover requires at least one connected redo stream for the handshake");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

/* --------------------------------------------------------------------- */
/*  Gate B: drain wait - no replay cycle in flight and barrier opened    */
/* --------------------------------------------------------------------- */
static status_t dtc_switch_wait_drained(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    lrpl_context_t *lrpl = &kernel->lrpl_ctx;

    while (__atomic_load_n(&lrpl->retry_recovery_lrp, __ATOMIC_ACQUIRE) ||
           lrpl->is_replaying || lrpl->pending_gated_redo) {
        if (dtc_switch_task_stopping(session)) {
            return OG_ERROR;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
    OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] standby drained, no pending gated redo");
    return OG_SUCCESS;
}

/* --------------------------------------------------------------------- */
/*  Promote: reuse db_promote_cluster_role, then cleanup for redo-stream  */
/* --------------------------------------------------------------------- */
static status_t dtc_switch_broadcast_promote(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    uint32 node_count = kernel->db.ctrl.core.node_count;
    uint64 all_bits = (node_count >= 64) ? ~(uint64)0 : (((uint64)1 << node_count) - 1);
    uint64 peer_bits = (dtc_failover_active() ? g_failover.members : all_bits) &
        ~((uint64)1 << kernel->id);
    uint64 suc_inst = 0;
    msg_dtc_switch_promote_notify_t req;

    if (peer_bits == 0) {
        return OG_SUCCESS;
    }
    if (dtc_failover_active()) {
        msg_dtc_failover_step_t step = {0};
        dtc_failover_init_step(session, &step, 1, 0);
        OG_RETURN_IFERR(mes_broadcast_and_wait(session->id, peer_bits, &step, DTC_SWITCH_TIMEOUT_DEFAULT, &suc_inst));
        return (suc_inst & peer_bits) == peer_bits ? OG_SUCCESS : OG_ERROR;
    }

    mes_init_send_head(&req.head, MES_CMD_DTC_SWITCH_PROMOTE_NOTIFY,
        sizeof(msg_dtc_switch_promote_notify_t), OG_INVALID_ID32, kernel->id, 0,
        session->id, OG_INVALID_ID16);
    req.epoch = kernel->db.ctrl.core.cluster_epoch;
    req.phase = 0;
    req.coordinator = kernel->id;
    req.members = 0;

    if (mes_broadcast_and_wait(session->id, peer_bits, &req, DTC_SWITCH_TIMEOUT_DEFAULT, &suc_inst) != OG_SUCCESS) {
        OG_LOG_RUN_WAR("[CLUSTER SWITCHOVER] promote notify broadcast partial, suc=%llx peer=%llx",
            suc_inst, peer_bits);
    }
    return OG_SUCCESS;
}

static status_t dtc_switch_promote(knl_session_t *session, bool32 switchover)
{
    knl_instance_t *kernel = session->kernel;
    lrpl_context_t *lrpl = &kernel->lrpl_ctx;
    database_t *db = &kernel->db;
    date_t begin_time = g_timer()->now;
    bool32 explicit_failover = dtc_failover_active();
    bool32 wait_for_completion = switchover || explicit_failover;

    /*
     * Let the current replay cycle settle before starting the promote engine.
     * The engine joins LRPL before adopting each node's writer layout.
     * Switchover and explicit cluster failover wait for replay to settle
     * without a deadline before handing over the writer layout.
     */
    while (lrpl->is_replaying && (wait_for_completion ||
           (g_timer()->now - begin_time) / MICROSECS_PER_SECOND < DTC_SWITCH_DRAIN_TIMEOUT)) {
        if (switchover && dtc_switch_task_stopping(session)) {
            return OG_ERROR;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }

    /*
     * The single-node failover path persists reset_log_scn = curr_scn when the
     * replayer drains; the cluster LRPL path does not, so do it here.
     */
    if (OG_INVALID_SCN(db->ctrl.core.reset_log_scn)) {
        db->ctrl.core.reset_log_scn = kernel->redo_ctx.curr_scn;
        if (db_save_core_ctrl(session) != OG_SUCCESS) {
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "failed to save reset_log_scn before promote");
            return OG_ERROR;
        }
    }

    /* Freeze the applied boundary before followers can adopt their files. */
    bool32 failover = dtc_failover_active();
    if (failover || (switchover && dtc_lrpl_async_checkpoint_active())) {
        ckpt_trigger(session, OG_TRUE, CKPT_TRIGGER_FULL_STANDBY);
    }
    if (failover) {
        if (!dtc_failover_same_view()) {
            OG_RETURN_IFERR(dtc_failover_receivers(session, OG_FALSE));
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster failover view changed before redo adoption");
            return OG_ERROR;
        }
        lrpl_close(session);
    }
    /* standby cluster followers run the same promote engine */
    if (dtc_switch_broadcast_promote(session) != OG_SUCCESS) {
        CM_ABORT_REASONABLE(0, "[CLUSTER FAILOVER] promote notification did not reach every member");
    }

    if (switchover && dtc_switch_task_stopping(session)) {
        return OG_ERROR;
    }

    __atomic_store_n(&lrpl->promote_failed, OG_FALSE, __ATOMIC_RELEASE);
    if (cm_create_thread(db_promote_cluster_role, 0, NULL, &lrpl->promote_thread) != OG_SUCCESS) {
        if (explicit_failover) {
            CM_ABORT_REASONABLE(0, "[CLUSTER FAILOVER] could not start local promote after notifying members");
        }
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "failed to create cluster promote thread");
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] cluster promote thread started");

    while (!DB_IS_PRIMARY(db) || lrpl->is_promoting) {
        if (__atomic_load_n(&lrpl->promote_failed, __ATOMIC_ACQUIRE)) {
            cm_close_thread(&lrpl->promote_thread);
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST,
                "local promotion did not complete; remote demote may be committed, database remains read-only");
            return OG_ERROR;
        }
        if (!wait_for_completion && session->killed) {
            OG_THROW_ERROR(ERR_OPERATION_KILLED);
            return OG_ERROR;
        }
        if (!wait_for_completion &&
            (g_timer()->now - begin_time) / MICROSECS_PER_SECOND >= DTC_SWITCH_PROMOTE_TIMEOUT) {
            OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] promote timeout, role=%u is_promoting=%d",
                (uint32)db->ctrl.core.db_role, (int)lrpl->is_promoting);
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster promote timeout");
            return OG_ERROR;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }

    if (wait_for_completion) {
        /* Once started, the promote engine must exit before its owner or
         * shutdown can release the database resources it still uses. */
        cm_close_thread(&lrpl->promote_thread);
        if (switchover && dtc_switch_task_stopping(session)) {
            return OG_SUCCESS;
        }
    }
    if (explicit_failover) {
        return OG_SUCCESS; /* The explicit promote worker reports completion for every participant. */
    }

    /*
     * Close any remaining receiver lifecycle (file-backed nodes already stop
     * it before adopting their writer layout), then push redo to the old
     * primary, which is now the standby.
     */
    lrcv_close(session);
    if (lsnd_init(session) != OG_SUCCESS) {
        OG_LOG_RUN_WAR("[CLUSTER SWITCHOVER] failed to start log sender after promote");
    }
    OG_RETURN_IFERR(dtc_failover_done(session));
    return OG_SUCCESS;
}

/* --------------------------------------------------------------------- */
/*  RPO recording for failover                                           */
/* --------------------------------------------------------------------- */
static void dtc_switch_record_rpo(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    uint32 node_count = kernel->db.ctrl.core.node_count;
    uint32 i;

    for (i = 0; i < node_count; i++) {
        lrcv_context_t *lrcv = lrcv_get_stream(session, i);
        if (lrcv == NULL || !lrcv->stream_bound) {
            continue;
        }
        OG_LOG_RUN_WAR("[CLUSTER FAILOVER] stream %u RPO: local flush lfn=%llu, peer curr lfn=%llu",
            i, (uint64)lrcv->flush_point.lfn, (uint64)lrcv->primary_curr_point.lfn);
    }
}

/* --------------------------------------------------------------------- */
/*  Primary side: coordinator starts in-cluster demote broadcast         */
/* --------------------------------------------------------------------- */
static status_t dtc_switch_primary_view(knl_session_t *session, cluster_view_t *view, uint32 *reformer)
{
    /* The no-CMS view is an all-ones sentinel, not an authoritative member set. */
    if (!db_dual_cluster_primary(session) || !DB_IS_CLUSTER(session) || DB_CLUSTER_NO_CMS) {
        return OG_ERROR;
    }
    rc_get_cluster_view(view, OG_FALSE);
    *reformer = g_rc_ctx->info.master_id;
    uint32 count = session->kernel->db.ctrl.core.node_count;
    uint64 valid = count >= 64 ? ~(uint64)0 : (((uint64)1 << count) - 1);
    if (!view->is_stable || view->bitmap == 0 || (view->bitmap & ~valid) != 0 ||
        *reformer >= OG_MAX_INSTANCES || (view->bitmap & ((uint64)1 << *reformer)) == 0 ||
        (view->bitmap & ((uint64)1 << session->kernel->id)) == 0 || rc_is_cluster_changed(view)) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static bool32 dtc_switch_primary_view_changed(void)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    uint64 version = g_dtc_switch.view_version;
    uint64 members = g_dtc_switch.expected_nodes;
    uint32 coordinator = g_dtc_switch.coordinator_inst;
    cm_spin_unlock(&g_dtc_switch.lock);
    cluster_view_t view;
    rc_get_cluster_view(&view, OG_FALSE);
    return !view.is_stable || view.version != version || view.bitmap != members ||
        g_rc_ctx->info.master_id != coordinator;
}

static status_t dtc_switch_coordinate(knl_session_t *session, const msg_dtc_switch_coordinate_req_t *request)
{
    cluster_view_t view;
    uint32 reformer;
    switch_ctrl_t *ctrl = &session->kernel->switch_ctrl;
    if (dtc_switch_primary_view(session, &view, &reformer) != OG_SUCCESS || reformer != session->kernel->id ||
        request->request_id == 0 || request->view_version != view.version ||
        request->epoch != session->kernel->db.ctrl.core.cluster_epoch ||
        request->request_inst >= OG_MAX_INSTANCES ||
        (view.bitmap & ((uint64)1 << request->request_inst)) == 0) {
        return OG_ERROR;
    }

    cm_spin_lock(&ctrl->lock, NULL);
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 local_request = request->request_inst == session->kernel->id &&
        g_dtc_switch.state == DTC_SWITCH_GATE_CHECK && g_dtc_switch.request_id == request->request_id;
    if (request->request_id <= g_dtc_switch_cancelled[request->request_inst] ||
        ctrl->request != SWITCH_REQ_NONE || (g_dtc_switch.state != DTC_SWITCH_IDLE && !local_request)) {
        cm_spin_unlock(&g_dtc_switch.lock);
        cm_spin_unlock(&ctrl->lock);
        return OG_ERROR;
    }
    /* GATE_CHECK keeps the prepare barrier closed until the broadcast returns. */
    g_dtc_switch.state = DTC_SWITCH_GATE_CHECK;
    g_dtc_switch.epoch = request->epoch;
    g_dtc_switch.request_id = request->request_id;
    g_dtc_switch.view_version = view.version;
    g_dtc_switch.self_id = session->kernel->id;
    g_dtc_switch.request_inst = request->request_inst;
    g_dtc_switch.coordinator_inst = reformer;
    g_dtc_switch.expected_nodes = view.bitmap;
    g_dtc_switch.demoted_nodes = 0;
    g_dtc_switch.prepared_nodes = 0;
    g_dtc_switch.prepare_failed = OG_FALSE;
    g_dtc_switch.demote_decision = 0;
    g_dtc_switch.reply_state = REP_STATE_NORMAL;
    g_dtc_switch.reply_released = OG_FALSE;
    g_dtc_switch.committed = OG_FALSE;
    g_dtc_switch.am_coordinator = OG_TRUE;
    g_dtc_switch.demote_in_progress = OG_TRUE;
    g_dtc_switch.saved_readonly_valid = OG_FALSE;
    ctrl->request = SWITCH_REQ_DEMOTE;
    cm_spin_unlock(&g_dtc_switch.lock);
    cm_spin_unlock(&ctrl->lock);

    uint64 peer_bits = view.bitmap & ~((uint64)1 << session->kernel->id);
    uint64 succeeded = 0;
    status_t status = OG_SUCCESS;
    msg_dtc_switch_demote_req_t req;
    mes_init_send_head(&req.head, MES_CMD_DTC_SWITCH_DEMOTE_REQ, sizeof(req), OG_INVALID_ID32,
        session->kernel->id, 0, session->id, OG_INVALID_ID16);
    req.request_id = request->request_id;
    req.view_version = view.version;
    req.epoch = request->epoch;
    req.request_inst = request->request_inst;
    req.expected_nodes = view.bitmap;
    if (peer_bits != 0) {
        status = mes_broadcast_and_wait(session->id, peer_bits, &req, DTC_SWITCH_TIMEOUT_DEFAULT, &succeeded);
    }
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    if (g_dtc_switch.request_id == request->request_id) {
        g_dtc_switch.state = DTC_SWITCH_DEMOTE_WAIT;
        if (request->request_id <= g_dtc_switch_cancelled[request->request_inst]) {
            g_dtc_switch.demote_decision = 2;
        }
        if (status != OG_SUCCESS) {
            g_dtc_switch.prepare_failed = OG_TRUE;
        }
    }
    cm_spin_unlock(&g_dtc_switch.lock);
    OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] reformer %u coordinates request %llu from node %u, members=%llx view=%llu",
        reformer, request->request_id, request->request_inst, view.bitmap, view.version);
    return OG_SUCCESS; /* The local demote engine coordinates any broadcast failure. */
}

status_t dtc_switch_start_primary_demote(knl_session_t *session, uint32 epoch, uint64 *request_id)
{
    *request_id = 0;
    cluster_view_t view;
    uint32 reformer;
    if (dtc_switch_primary_view(session, &view, &reformer) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] no stable primary membership for switchover");
        return OG_ERROR;
    }
    msg_dtc_switch_coordinate_req_t req;
    mes_init_send_head(&req.head, MES_CMD_DTC_SWITCH_COORDINATE_REQ, sizeof(req), OG_INVALID_ID32,
        session->kernel->id, (uint8)reformer, session->id, OG_INVALID_ID16);
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    if (g_dtc_switch.state != DTC_SWITCH_IDLE) {
        cm_spin_unlock(&g_dtc_switch.lock);
        return OG_ERROR;
    }
    g_dtc_switch_last_request = MAX(g_dtc_switch_last_request + 1, (uint64)g_timer()->now);
    req.request_id = g_dtc_switch_last_request * OG_MAX_INSTANCES + session->kernel->id;
    *request_id = req.request_id;
    req.view_version = view.version;
    req.epoch = epoch;
    req.request_inst = session->kernel->id;
    g_dtc_switch.state = DTC_SWITCH_GATE_CHECK;
    g_dtc_switch.request_id = req.request_id;
    g_dtc_switch.epoch = epoch;
    g_dtc_switch.view_version = view.version;
    g_dtc_switch.self_id = req.request_inst;
    g_dtc_switch.request_inst = req.request_inst;
    g_dtc_switch.coordinator_inst = reformer;
    cm_spin_unlock(&g_dtc_switch.lock);

    status_t status = reformer == session->kernel->id ? dtc_switch_coordinate(session, &req) : mes_send_data(&req);
    if (status != OG_SUCCESS) {
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        if (g_dtc_switch.request_id == req.request_id && g_dtc_switch.demote_in_progress) {
            status = OG_SUCCESS; /* The reformer already accepted it; finish through the demote engine. */
        } else if (g_dtc_switch.request_id == req.request_id) {
            dtc_switch_reset_locked();
        }
        cm_spin_unlock(&g_dtc_switch.lock);
    }
    return status;
}

static status_t dtc_switch_cancel_on_coordinator(knl_session_t *session, const msg_dtc_switch_cancel_t *req)
{
    cluster_view_t view;
    uint32 reformer;
    if (dtc_switch_primary_view(session, &view, &reformer) != OG_SUCCESS || reformer != session->kernel->id ||
        req->request_id == 0 || req->epoch != session->kernel->db.ctrl.core.cluster_epoch ||
        req->view_version != view.version || req->request_inst >= OG_MAX_INSTANCES ||
        req->head.src_inst != req->request_inst || (view.bitmap & ((uint64)1 << req->request_inst)) == 0) {
        return OG_ERROR;
    }
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    g_dtc_switch_cancelled[req->request_inst] = MAX(g_dtc_switch_cancelled[req->request_inst], req->request_id);
    bool32 active = g_dtc_switch.am_coordinator && g_dtc_switch.request_id == req->request_id &&
        g_dtc_switch.epoch == req->epoch && g_dtc_switch.view_version == req->view_version &&
        g_dtc_switch.request_inst == req->request_inst;
    /* This lock also protects the irreversible COMMIT in release_peers. */
    bool32 cancelled = active && !g_dtc_switch.committed && g_dtc_switch.demote_decision != 1;
    /* Finish delivering DEMOTE_REQ before ABORT can overtake it on peers. */
    if (cancelled && g_dtc_switch.state != DTC_SWITCH_GATE_CHECK) {
        g_dtc_switch.demote_decision = 2;
    }
    cm_spin_unlock(&g_dtc_switch.lock);
    OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] cancel request %llu: active=%u cancelled=%u",
        req->request_id, (uint32)active, (uint32)cancelled);
    return OG_SUCCESS;
}

status_t dtc_switch_cancel_primary_demote(knl_session_t *session, uint32 epoch, uint64 request_id)
{
    msg_dtc_switch_cancel_t req;
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    if (request_id == 0 || request_id != g_dtc_switch.request_id || epoch != g_dtc_switch.epoch ||
        g_dtc_switch.request_inst != session->kernel->id || g_dtc_switch.committed) {
        cm_spin_unlock(&g_dtc_switch.lock);
        return OG_SUCCESS; /* A late cancel cannot undo a committed demote. */
    }
    uint32 reformer = g_dtc_switch.coordinator_inst;
    req.request_id = request_id;
    req.view_version = g_dtc_switch.view_version;
    req.epoch = epoch;
    req.request_inst = session->kernel->id;
    cm_spin_unlock(&g_dtc_switch.lock);
    mes_init_send_head(&req.head, MES_CMD_DTC_SWITCH_CANCEL, sizeof(req), OG_INVALID_ID32,
        session->kernel->id, (uint8)reformer, session->id, OG_INVALID_ID16);
    return reformer == session->kernel->id ? dtc_switch_cancel_on_coordinator(session, &req) : mes_send_data(&req);
}

bool32 dtc_switch_forwarding_failed(uint64 request_id)
{
    cluster_view_t view;
    rc_get_cluster_view(&view, OG_FALSE);
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 failed = g_dtc_switch.request_id == request_id && !g_dtc_switch.demote_in_progress &&
        g_dtc_switch.state == DTC_SWITCH_GATE_CHECK &&
        (g_dtc_switch.demote_decision == 2 || !view.is_stable ||
         view.version != g_dtc_switch.view_version || g_rc_ctx->info.master_id != g_dtc_switch.coordinator_inst ||
         !mes_connection_ready(g_dtc_switch.coordinator_inst));
    if (failed) {
        /* A delayed DEMOTE_REQ must not revive a request already rejected. */
        g_dtc_switch.demote_decision = 2;
    }
    cm_spin_unlock(&g_dtc_switch.lock);
    return failed;
}

void dtc_switch_finish_forwarded_request(uint64 request_id)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 reset = g_dtc_switch.request_id == request_id && !g_dtc_switch.demote_in_progress &&
        g_dtc_switch.state == DTC_SWITCH_GATE_CHECK;
    if (reset) {
        dtc_switch_reset_locked();
    }
    cm_spin_unlock(&g_dtc_switch.lock);
}

/* --------------------------------------------------------------------- */
/*  Primary side: coordinator waits for all peer demote acks             */
/* --------------------------------------------------------------------- */
status_t dtc_switch_wait_peers_demoted(void)
{
    uint64 peer_mask;
    uint64 done = 0;

    for (;;) {
        if (dtc_switch_demote_aborted()) {
            return OG_ERROR;
        }
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        peer_mask = g_dtc_switch.expected_nodes & ~((uint64)1 << g_dtc_switch.self_id);
        /* The remote request owner must keep its LSND until approval is sent. */
        if (!g_dtc_switch.reply_released) {
            peer_mask &= ~((uint64)1 << g_dtc_switch.request_inst);
        }
        done = g_dtc_switch.demoted_nodes & peer_mask;
        bool32 failed = g_dtc_switch.prepare_failed;
        cm_spin_unlock(&g_dtc_switch.lock);
        if (failed) {
            OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] a primary peer aborted after prepare");
            return OG_ERROR;
        }

        if (done == peer_mask) {
            OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] all peers demoted, bitmap=%llx", done);
            return OG_SUCCESS;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
}

status_t dtc_switch_report_prepared(knl_session_t *session, bool32 prepared)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    if (prepared) {
        g_dtc_switch.prepared_nodes |= ((uint64)1 << g_dtc_switch.self_id);
    } else {
        g_dtc_switch.prepare_failed = OG_TRUE;
    }
    if (g_dtc_switch.am_coordinator) {
        cm_spin_unlock(&g_dtc_switch.lock);
        return OG_SUCCESS;
    }
    msg_dtc_switch_prepare_ack_t ack;
    errno_t err = memset_sp(&ack, sizeof(ack), 0, sizeof(ack));
    knl_securec_check(err);
    uint32 coordinator = g_dtc_switch.coordinator_inst;
    ack.epoch = g_dtc_switch.epoch;
    ack.request_id = g_dtc_switch.request_id;
    cm_spin_unlock(&g_dtc_switch.lock);
    mes_init_send_head(&ack.head, MES_CMD_DTC_SWITCH_PREPARE_ACK, sizeof(ack),
        OG_INVALID_ID32, session->kernel->id, (uint8)coordinator, session->id, OG_INVALID_ID16);
    ack.node_id = session->kernel->id;
    ack.result = prepared;
    status_t status = mes_send_data(&ack);
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] node %u failed to report mailbox prepare result to coordinator %u",
            session->kernel->id, coordinator);
    }
    /* After reporting READY, a local error can race the reformer's COMMIT.
     * Keep writes fenced until an explicit decision resolves that race. */
    while (!prepared) {
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        bool32 undecided = (g_dtc_switch.prepared_nodes & ((uint64)1 << g_dtc_switch.self_id)) != 0 &&
            g_dtc_switch.demote_decision == 0;
        cm_spin_unlock(&g_dtc_switch.lock);
        if (!undecided) {
            break;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
    return status;
}

status_t dtc_switch_wait_peers_prepared(void)
{
    for (;;) {
        if (dtc_switch_demote_aborted()) {
            return OG_ERROR;
        }
        uint64 peer_mask;
        uint64 prepared;
        bool32 failed;
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        peer_mask = g_dtc_switch.expected_nodes & ~((uint64)1 << g_dtc_switch.self_id);
        prepared = g_dtc_switch.prepared_nodes & peer_mask;
        failed = g_dtc_switch.prepare_failed;
        bool32 broadcast_done = g_dtc_switch.state != DTC_SWITCH_GATE_CHECK;
        cm_spin_unlock(&g_dtc_switch.lock);
        if (failed) {
            OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] a primary node failed mailbox preparation");
            return OG_ERROR;
        }
        if (broadcast_done && prepared == peer_mask) {
            OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] all primary nodes prepared mailbox baseline, bitmap=%llx",
                prepared | ((uint64)1 << g_dtc_switch.self_id));
            return OG_SUCCESS;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
}

status_t dtc_switch_release_peers(knl_session_t *session, bool32 commit)
{
    if (commit && dtc_switch_demote_aborted()) {
        return OG_ERROR;
    }
    uint64 peer_bits;
    uint64 suc_inst = 0;
    msg_dtc_switch_demote_decision_t decision;
    uint32 epoch;
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    if ((commit && (g_dtc_switch.demote_decision == 2 || g_dtc_switch.prepare_failed)) ||
        (!commit && g_dtc_switch.committed)) {
        cm_spin_unlock(&g_dtc_switch.lock);
        return OG_ERROR;
    }
    peer_bits = g_dtc_switch.expected_nodes & ~((uint64)1 << g_dtc_switch.self_id);
    epoch = g_dtc_switch.epoch;
    decision.request_id = g_dtc_switch.request_id;
    g_dtc_switch.committed = g_dtc_switch.committed || commit;
    g_dtc_switch.demote_decision = commit ? 1 : 2;
    cm_spin_unlock(&g_dtc_switch.lock);
    if (peer_bits == 0) {
        return OG_SUCCESS;
    }
    mes_init_send_head(&decision.head, MES_CMD_DTC_SWITCH_DEMOTE_DECISION,
        sizeof(msg_dtc_switch_demote_decision_t), OG_INVALID_ID32, session->kernel->id, 0,
        session->id, OG_INVALID_ID16);
    decision.epoch = epoch;
    decision.commit = commit;
    if (mes_broadcast_and_wait(session->id, peer_bits, &decision, DTC_SWITCH_TIMEOUT_DEFAULT, &suc_inst) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] failed to deliver demote %s decision, suc=%llx peers=%llx",
            commit ? "commit" : "abort", suc_inst, peer_bits);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t dtc_switch_wait_demote_decision(void)
{
    for (;;) {
        if (dtc_switch_demote_aborted()) {
            return OG_ERROR;
        }
        uint32 decision;
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        decision = g_dtc_switch.demote_decision;
        cm_spin_unlock(&g_dtc_switch.lock);
        if (decision == 1) {
            return OG_SUCCESS;
        }
        if (decision == 2) {
            OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] coordinator aborted demote after prepare");
            return OG_ERROR;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
}

bool32 dtc_switch_demote_aborted(void)
{
    bool32 aborted;
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    aborted = g_dtc_switch.demote_decision == 2 || g_dtc_switch.prepare_failed;
    cm_spin_unlock(&g_dtc_switch.lock);
    return aborted || dtc_switch_primary_view_changed();
}

status_t dtc_switch_reply_requester(knl_session_t *session, bool32 approve)
{
    if (approve && dtc_switch_demote_aborted()) {
        return OG_ERROR;
    }
    msg_dtc_switch_request_reply_t reply;
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    uint32 requester = g_dtc_switch.request_inst;
    reply.request_id = g_dtc_switch.request_id;
    reply.view_version = g_dtc_switch.view_version;
    reply.expected_nodes = g_dtc_switch.expected_nodes;
    reply.epoch = g_dtc_switch.epoch;
    reply.state = approve ? REP_STATE_PROMOTE_APPROVE : REP_STATE_REJECTED;
    if (approve) {
        g_dtc_switch.reply_released = OG_TRUE;
    }
    cm_spin_unlock(&g_dtc_switch.lock);
    mes_init_send_head(&reply.head, MES_CMD_DTC_SWITCH_REQUEST_REPLY, sizeof(reply), OG_INVALID_ID32,
        session->kernel->id, (uint8)requester, session->id, OG_INVALID_ID16);
    uint64 succeeded = 0;
    return mes_broadcast_and_wait(session->id, (uint64)1 << requester, &reply,
        DTC_SWITCH_TIMEOUT_DEFAULT, &succeeded);
}

status_t dtc_switch_wait_request_reply(void)
{
    for (;;) {
        if (dtc_switch_demote_aborted()) {
            return OG_ERROR;
        }
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        rep_state_t state = g_dtc_switch.reply_state;
        cm_spin_unlock(&g_dtc_switch.lock);
        if (state == REP_STATE_PROMOTE_APPROVE) {
            return OG_SUCCESS;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
}

void dtc_switch_reset_local(void)
{
    dtc_switch_reset();
}

void dtc_switch_save_readonly(knl_session_t *session)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    if (!g_dtc_switch.saved_readonly_valid) {
        g_dtc_switch.saved_readonly = session->kernel->db.is_readonly;
        g_dtc_switch.saved_readonly_reason = session->kernel->db.readonly_reason;
        g_dtc_switch.saved_readonly_valid = OG_TRUE;
    }
    cm_spin_unlock(&g_dtc_switch.lock);
}

void dtc_switch_restore_readonly(knl_session_t *session)
{
    bool32 saved;
    bool32 readonly;
    uint32 reason;
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    saved = g_dtc_switch.saved_readonly_valid;
    readonly = g_dtc_switch.saved_readonly;
    reason = g_dtc_switch.saved_readonly_reason;
    g_dtc_switch.saved_readonly_valid = OG_FALSE;
    cm_spin_unlock(&g_dtc_switch.lock);
    if (saved) {
        session->kernel->db.is_readonly = readonly;
        session->kernel->db.readonly_reason = reason;
    }
}

/* --------------------------------------------------------------------- */
/*  Primary side: wait until every active stream is caught up            */
/* --------------------------------------------------------------------- */
status_t dtc_switch_wait_local_sync(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    lsnd_context_t *ogx = &kernel->lsnd_ctx;

    for (;;) {
        if (dtc_switch_demote_aborted()) {
            return OG_ERROR;
        }
        bool32 synced = OG_TRUE;
        bool32 has_stream = OG_FALSE;
        uint16 i;

        cm_latch_s(&ogx->latch, session->id, OG_FALSE, NULL);
        for (i = 0; i < ogx->standby_num; i++) {
            lsnd_t *lsnd = ogx->lsnd[i];
            has_stream = has_stream || (lsnd != NULL && !lsnd->is_disable);
            if (lsnd == NULL || lsnd->is_disable || lsnd->status < LSND_STATUS_QUERYING) {
                /*
                 * A stream that was expected to sync for this demote must not
                 * silently disappear: if its sender drops before the peer
                 * replay point has reached the local redo tail, the peer can
                 * never report a sync certificate and continuing would risk
                 * losing the unreplicated tail.  The last known peer rcy
                 * point survives a disconnect (lsnd_set_conn_error does not
                 * clear it), so a stream that synced before dropping is
                 * accepted, while one that never reached the tail fails the
                 * demote (the coordinator then rejects the handshake).
                 */
                if (lsnd != NULL && !lsnd->is_disable && lsnd->status < LSND_STATUS_QUERYING &&
                    lsnd->peer_rcy_point.lfn < kernel->redo_ctx.lfn) {
                    cm_unlatch(&ogx->latch, NULL);
                    OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] stream %u sender disconnected before sync "
                                   "(peer rcy lfn %llu < local lfn %llu), abort demote",
                                   i, (uint64)lsnd->peer_rcy_point.lfn, (uint64)kernel->redo_ctx.lfn);
                    return OG_ERROR;
                }
                continue;
            }
            if (lsnd->peer_rcy_point.lfn < kernel->redo_ctx.lfn) {
                synced = OG_FALSE;
                OG_LOG_DEBUG_INF("[CLUSTER SWITCHOVER] stream %u not synced: peer lfn=%llu local lfn=%llu",
                    i, (uint64)lsnd->peer_rcy_point.lfn, (uint64)kernel->redo_ctx.lfn);
                break;
            }
        }
        cm_unlatch(&ogx->latch, NULL);

        if (!has_stream) {
            OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] primary node %u has no redo sender for synchronization",
                kernel->id);
            return OG_ERROR;
        }
        if (synced) {
            OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] local redo streams synced, lfn=%llu",
                (uint64)kernel->redo_ctx.lfn);
            return OG_SUCCESS;
        }
        if (dtc_switch_demote_aborted()) {
            OG_LOG_RUN_WAR("[CLUSTER SWITCHOVER] local sync stopped after coordinator abort");
            return OG_ERROR;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
}

/* --------------------------------------------------------------------- */
/*  Primary side: demote completion hook (called by srv_instance.c)      */
/* --------------------------------------------------------------------- */
void dtc_switch_notify_demote_done(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    uint32 self_id = kernel->id;
    bool32 is_coord = OG_FALSE;
    uint32 coord_inst;
    msg_dtc_switch_demote_ack_t ack;

    if (!g_dtc_switch.demote_in_progress) {
        return;
    }

    cm_spin_lock(&g_dtc_switch.lock, NULL);
    g_dtc_switch.demoted_nodes |= ((uint64)1 << self_id);
    is_coord = g_dtc_switch.am_coordinator;
    coord_inst = g_dtc_switch.coordinator_inst;
    ack.request_id = g_dtc_switch.request_id;
    ack.epoch = g_dtc_switch.epoch;
    cm_spin_unlock(&g_dtc_switch.lock);

    OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] node %u demote done, coordinator=%d", self_id, (int)is_coord);

    if (!is_coord) {
        mes_init_send_head(&ack.head, MES_CMD_DTC_SWITCH_DEMOTE_ACK,
            sizeof(ack), OG_INVALID_ID32, self_id, (uint8)coord_inst,
            session->id, OG_INVALID_ID16);
        ack.node_id = self_id;
        ack.result = OG_TRUE;
        if (mes_send_data(&ack) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] failed to send demote ack to coordinator %u", coord_inst);
        }
    }

    /* local demote is complete; release the state for future operations */
    dtc_switch_reset();
}

/* --------------------------------------------------------------------- */
/*  MES handlers                                                         */
/* --------------------------------------------------------------------- */
void dtc_switch_process_cancel(void *sess, mes_message_t *msg)
{
    if (msg->head->size != sizeof(msg_dtc_switch_cancel_t)) {
        mes_release_message_buf(msg->buffer);
        return;
    }
    msg_dtc_switch_cancel_t req = *(msg_dtc_switch_cancel_t *)msg->buffer;
    mes_release_message_buf(msg->buffer);
    (void)dtc_switch_cancel_on_coordinator((knl_session_t *)sess, &req);
}

void dtc_switch_process_coordinate_req(void *sess, mes_message_t *msg)
{
    knl_session_t *session = (knl_session_t *)sess;
    if (msg->head->size != sizeof(msg_dtc_switch_coordinate_req_t)) {
        mes_release_message_buf(msg->buffer);
        return;
    }
    msg_dtc_switch_coordinate_req_t req = *(msg_dtc_switch_coordinate_req_t *)msg->buffer;
    mes_release_message_buf(msg->buffer);
    if (req.head.src_inst == req.request_inst && dtc_switch_coordinate(session, &req) == OG_SUCCESS) {
        return;
    }
    /* Do not overwrite another operation's context while rejecting this request. */
    msg_dtc_switch_request_reply_t reply;
    mes_init_send_head(&reply.head, MES_CMD_DTC_SWITCH_REQUEST_REPLY, sizeof(reply), OG_INVALID_ID32,
        session->kernel->id, req.head.src_inst, session->id, OG_INVALID_ID16);
    reply.request_id = req.request_id;
    reply.view_version = req.view_version;
    reply.expected_nodes = 0;
    reply.epoch = req.epoch;
    reply.state = REP_STATE_REJECTED;
    uint64 succeeded = 0;
    if (mes_broadcast_and_wait(session->id, (uint64)1 << req.head.src_inst, &reply,
        DTC_SWITCH_TIMEOUT_DEFAULT, &succeeded) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] could not reject forwarded request %llu", req.request_id);
    }
}

void dtc_switch_process_request_reply(void *sess, mes_message_t *msg)
{
    knl_session_t *session = (knl_session_t *)sess;
    mes_message_head_t ack;
    if (msg->head->size != sizeof(msg_dtc_switch_request_reply_t)) {
        mes_release_message_buf(msg->buffer);
        return;
    }
    msg_dtc_switch_request_reply_t *reply = (msg_dtc_switch_request_reply_t *)msg->buffer;
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 valid = g_dtc_switch.request_inst == session->kernel->id &&
        g_dtc_switch.request_id == reply->request_id && g_dtc_switch.epoch == reply->epoch &&
        g_dtc_switch.view_version == reply->view_version &&
        g_dtc_switch.coordinator_inst == msg->head->src_inst;
    bool32 pending = !g_dtc_switch.demote_in_progress;
    if (valid && reply->state == REP_STATE_PROMOTE_APPROVE && g_dtc_switch.committed &&
        reply->expected_nodes == g_dtc_switch.expected_nodes) {
        /* Every member is prepared and fenced; the reformer releases the
         * request owner last so its replication connection remains usable. */
        g_dtc_switch.demoted_nodes = reply->expected_nodes;
        g_dtc_switch.reply_state = reply->state;
    } else if (valid && reply->state == REP_STATE_REJECTED && !g_dtc_switch.committed) {
        g_dtc_switch.reply_state = reply->state;
        g_dtc_switch.demote_decision = 2;
    } else {
        valid = OG_FALSE;
    }
    uint64 request_id = g_dtc_switch.request_id;
    cm_spin_unlock(&g_dtc_switch.lock);
    mes_init_ack_head(msg->head, &ack, MES_CMD_BROADCAST_ACK, sizeof(ack), OG_INVALID_ID16);
    ack.status = valid ? OG_SUCCESS : OG_ERROR;
    mes_release_message_buf(msg->buffer);
    (void)mes_send_data(&ack);
    if (valid && pending && lsnd_reject_cluster_switch(session, request_id) == OG_SUCCESS) {
        dtc_switch_finish_forwarded_request(request_id);
    }
}

void dtc_switch_process_demote_req(void *sess, mes_message_t *msg)
{
    knl_session_t *session = (knl_session_t *)sess;
    mes_message_head_t head;
    msg_dtc_switch_demote_req_t *req;

    if (msg->head->size != sizeof(msg_dtc_switch_demote_req_t)) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] invalid demote req size %u", msg->head->size);
        mes_release_message_buf(msg->buffer);
        return;
    }
    req = (msg_dtc_switch_demote_req_t *)msg->buffer;

    cluster_view_t view;
    uint32 reformer;
    switch_ctrl_t *ctrl = &session->kernel->switch_ctrl;
    status_t status = dtc_switch_primary_view(session, &view, &reformer);
    if (status != OG_SUCCESS || req->request_id == 0 || req->epoch != session->kernel->db.ctrl.core.cluster_epoch ||
        req->view_version != view.version || req->expected_nodes != view.bitmap ||
        msg->head->src_inst != reformer || req->request_inst >= OG_MAX_INSTANCES ||
        (view.bitmap & ((uint64)1 << req->request_inst)) == 0) {
        status = OG_ERROR;
        goto reply;
    }
    cm_spin_lock(&ctrl->lock, NULL);
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 reserved = !g_dtc_switch.demote_in_progress && g_dtc_switch.state == DTC_SWITCH_GATE_CHECK &&
        g_dtc_switch.demote_decision != 2 && g_dtc_switch.request_id == req->request_id &&
        g_dtc_switch.request_inst == session->kernel->id;
    if (ctrl->request != SWITCH_REQ_NONE || (g_dtc_switch.state != DTC_SWITCH_IDLE && !reserved) ||
        (req->request_inst == session->kernel->id && !reserved)) {
        status = OG_ERROR;
        cm_spin_unlock(&g_dtc_switch.lock);
        cm_spin_unlock(&ctrl->lock);
        goto reply;
    }
    g_dtc_switch.state = DTC_SWITCH_DEMOTE_WAIT;
    g_dtc_switch.epoch = req->epoch;
    g_dtc_switch.request_id = req->request_id;
    g_dtc_switch.view_version = req->view_version;
    g_dtc_switch.request_inst = req->request_inst;
    g_dtc_switch.self_id = session->kernel->id;
    g_dtc_switch.expected_nodes = req->expected_nodes;
    g_dtc_switch.demoted_nodes = 0;
    g_dtc_switch.prepared_nodes = 0;
    g_dtc_switch.prepare_failed = OG_FALSE;
    g_dtc_switch.demote_decision = 0;
    g_dtc_switch.reply_state = REP_STATE_NORMAL;
    g_dtc_switch.reply_released = OG_FALSE;
    g_dtc_switch.committed = OG_FALSE;
    g_dtc_switch.saved_readonly_valid = OG_FALSE;
    g_dtc_switch.am_coordinator = OG_FALSE;
    g_dtc_switch.demote_in_progress = OG_TRUE;
    g_dtc_switch.coordinator_inst = msg->head->src_inst;
    g_dtc_switch.coordinator_rsn = msg->head->rsn;
    g_dtc_switch.coordinator_sid = msg->head->src_sid;
    ctrl->request = SWITCH_REQ_DEMOTE;
    cm_spin_unlock(&g_dtc_switch.lock);
    cm_spin_unlock(&ctrl->lock);
    OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] node %u received demote req from coordinator %u",
        session->kernel->id, msg->head->src_inst);

reply:
    mes_init_ack_head(msg->head, &head, MES_CMD_BROADCAST_ACK, sizeof(mes_message_head_t), OG_INVALID_ID16);
    head.status = status;
    mes_release_message_buf(msg->buffer);
    if (mes_send_data(&head) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] failed to ack demote req");
    }
}

void dtc_switch_process_demote_ack(void *sess, mes_message_t *msg)
{
    msg_dtc_switch_demote_ack_t *ack;

    if (msg->head->size != sizeof(msg_dtc_switch_demote_ack_t)) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] invalid demote ack size %u", msg->head->size);
        mes_release_message_buf(msg->buffer);
        return;
    }
    ack = (msg_dtc_switch_demote_ack_t *)msg->buffer;

    cm_spin_lock(&g_dtc_switch.lock, NULL);
    if (g_dtc_switch.am_coordinator && ack->request_id == g_dtc_switch.request_id &&
        ack->epoch == g_dtc_switch.epoch && msg->head->src_inst == ack->node_id &&
        ack->node_id < OG_MAX_INSTANCES &&
        (g_dtc_switch.expected_nodes & ((uint64)1 << ack->node_id)) != 0) {
        if (ack->result && g_dtc_switch.committed) {
            g_dtc_switch.demoted_nodes |= ((uint64)1 << ack->node_id);
        } else if (!ack->result) {
            g_dtc_switch.prepare_failed = OG_TRUE;
        }
    }
    cm_spin_unlock(&g_dtc_switch.lock);
    OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] peer node %u demote ack received result=%u", ack->node_id,
        (uint32)ack->result);
    mes_release_message_buf(msg->buffer);
}

void dtc_switch_process_prepare_ack(void *sess, mes_message_t *msg)
{
    (void)sess;
    msg_dtc_switch_prepare_ack_t *ack;
    if (msg->head->size != sizeof(msg_dtc_switch_prepare_ack_t)) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] invalid prepare ack size %u", msg->head->size);
        mes_release_message_buf(msg->buffer);
        return;
    }
    ack = (msg_dtc_switch_prepare_ack_t *)msg->buffer;
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    if (g_dtc_switch.am_coordinator && ack->request_id == g_dtc_switch.request_id &&
        ack->epoch == g_dtc_switch.epoch &&
        msg->head->src_inst == ack->node_id &&
        ack->node_id < OG_MAX_INSTANCES &&
        (g_dtc_switch.expected_nodes & ((uint64)1 << ack->node_id)) != 0) {
        if (ack->result) {
            g_dtc_switch.prepared_nodes |= ((uint64)1 << ack->node_id);
        } else {
            g_dtc_switch.prepare_failed = OG_TRUE;
        }
    }
    cm_spin_unlock(&g_dtc_switch.lock);
    OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] peer node %u mailbox prepare ack result=%u epoch=%u",
        ack->node_id, (uint32)ack->result, ack->epoch);
    mes_release_message_buf(msg->buffer);
}

void dtc_switch_process_demote_decision(void *sess, mes_message_t *msg)
{
    knl_session_t *session = (knl_session_t *)sess;
    msg_dtc_switch_demote_decision_t *decision;
    mes_message_head_t ack_head;
    if (msg->head->size != sizeof(msg_dtc_switch_demote_decision_t)) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] invalid demote decision size %u", msg->head->size);
        mes_release_message_buf(msg->buffer);
        return;
    }
    decision = (msg_dtc_switch_demote_decision_t *)msg->buffer;
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 valid = g_dtc_switch.demote_in_progress && decision->request_id == g_dtc_switch.request_id &&
        decision->epoch == g_dtc_switch.epoch &&
        g_dtc_switch.self_id == session->kernel->id &&
        msg->head->src_inst == g_dtc_switch.coordinator_inst &&
        (!g_dtc_switch.committed || decision->commit);
    if (valid) {
        g_dtc_switch.committed = g_dtc_switch.committed || decision->commit;
        g_dtc_switch.demote_decision = decision->commit ? 1 : 2;
    } else {
        OG_LOG_RUN_WAR("[CLUSTER SWITCHOVER] ignore stale demote decision epoch=%u active_epoch=%u in_progress=%u",
            decision->epoch, g_dtc_switch.epoch, (uint32)g_dtc_switch.demote_in_progress);
    }
    cm_spin_unlock(&g_dtc_switch.lock);
    mes_init_ack_head(msg->head, &ack_head, MES_CMD_BROADCAST_ACK, sizeof(mes_message_head_t), OG_INVALID_ID16);
    ack_head.status = valid ? OG_SUCCESS : OG_ERROR;
    mes_release_message_buf(msg->buffer);
    if (mes_send_data(&ack_head) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] failed to ack demote decision");
    }
}

void dtc_switch_process_promote_notify(void *sess, mes_message_t *msg)
{
    knl_session_t *session = (knl_session_t *)sess;
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
    mes_message_head_t head;

    if (msg->head->size != sizeof(msg_dtc_switch_promote_notify_t) &&
        msg->head->size != sizeof(msg_dtc_failover_receiver_t) &&
        msg->head->size != sizeof(msg_dtc_failover_step_t)) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] invalid promote notify size %u", msg->head->size);
        mes_release_message_buf(msg->buffer);
        return;
    }

    if (!db_dual_cluster_enabled(session)) {
        mes_init_ack_head(msg->head, &head, MES_CMD_BROADCAST_ACK, sizeof(head), OG_INVALID_ID16);
        head.status = OG_ERROR;
        mes_release_message_buf(msg->buffer);
        (void)mes_send_data(&head);
        return;
    }

    msg_dtc_switch_promote_notify_t *req = (msg_dtc_switch_promote_notify_t *)msg->buffer;
    if (req->phase == 4 || req->phase == 5) {
        status_t result = OG_ERROR;
        uint64 request_id = msg->head->size == sizeof(msg_dtc_failover_receiver_t) ?
            ((msg_dtc_failover_receiver_t *)req)->request_id : 0;
        bool32 freeze = OG_FALSE;
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        if (request_id != 0 && req->coordinator < OG_MAX_INSTANCES &&
            req->coordinator == msg->head->src_inst &&
            req->epoch == session->kernel->db.ctrl.core.cluster_epoch &&
            DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
            if (req->phase == 4 && request_id > g_failover_thawed[req->coordinator] &&
                !dtc_failover_active() && g_failover.thaw_pending == 0 && !dtc_failover_replay_busy()) {
                g_failover.epoch = req->epoch;
                g_failover.coordinator = req->coordinator;
                g_failover.members = req->members;
                g_failover.receiver_request = request_id;
                g_failover.ready = 0;
                g_failover.done = 0;
                g_failover.ddl_drained = 0;
                g_failover.ddl_idle = 0;
                __atomic_store_n(&g_failover.ddl_release, OG_FALSE, __ATOMIC_RELEASE);
                __atomic_store_n(&g_failover.adopt_release, OG_FALSE, __ATOMIC_RELEASE);
                __atomic_store_n(&g_failover.write_release, OG_FALSE, __ATOMIC_RELEASE);
                __atomic_store_n(&g_failover.ddl_receiver_ready, OG_FALSE, __ATOMIC_RELEASE);
                g_failover.promote_started = OG_FALSE;
                __atomic_store_n(&g_failover.released, OG_FALSE, __ATOMIC_RELEASE);
                __atomic_store_n(&g_failover.core_committed, OG_FALSE, __ATOMIC_RELEASE);
                __atomic_store_n(&g_failover.active, OG_TRUE, __ATOMIC_RELEASE);
                freeze = OG_TRUE;
            } else if (req->phase == 5 && (!dtc_failover_active() ||
                (req->coordinator == g_failover.coordinator && req->members == g_failover.members &&
                request_id == g_failover.receiver_request))) {
                g_failover_thawed[req->coordinator] = MAX(g_failover_thawed[req->coordinator], request_id);
                __atomic_store_n(&g_failover.draining, OG_FALSE, __ATOMIC_RELEASE);
                __atomic_store_n(&g_failover.active, OG_FALSE, __ATOMIC_RELEASE);
                result = OG_SUCCESS;
            }
        }
        cm_spin_unlock(&g_dtc_switch.lock);
        if (freeze) {
            result = lrcv_failover_freeze(session);
        }
        mes_init_ack_head(msg->head, &head, MES_CMD_BROADCAST_ACK, sizeof(head), OG_INVALID_ID16);
        head.status = result;
        mes_release_message_buf(msg->buffer);
        (void)mes_send_data(&head);
        return;
    }
    if (req->phase != 0) {
        if (msg->head->size != sizeof(msg_dtc_failover_step_t)) {
            mes_release_message_buf(msg->buffer);
            return;
        }
        msg_dtc_failover_step_t *step = (msg_dtc_failover_step_t *)msg->buffer;
        uint32 src = msg->head->src_inst;
        bool32 from_coordinator = src == req->coordinator;
        status_t result = OG_ERROR;
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        bool32 matches = dtc_failover_active() && req->epoch == g_failover.epoch &&
            req->coordinator == g_failover.coordinator && req->members == g_failover.members &&
            step->request_id == g_failover.receiver_request && src < OG_MAX_INSTANCES &&
            (req->members & ((uint64)1 << src)) != 0;
        if (matches && req->phase == 1 && from_coordinator && !g_failover.promote_started &&
            DB_IS_PHYSICAL_STANDBY(&session->kernel->db) && step->reformer < OG_MAX_INSTANCES &&
            (req->members & ((uint64)1 << step->reformer)) != 0 &&
            (req->members & ((uint64)1 << session->kernel->id)) != 0) {
            g_failover.view_version = step->view_version;
            g_failover.reformer = step->reformer;
            g_failover.promote_started = OG_TRUE;
            result = OG_SUCCESS;
        } else if (matches && g_failover.promote_started && step->reformer == g_failover.reformer &&
            step->view_version == g_failover.view_version) {
            if ((req->phase == 2 || req->phase == 3 || req->phase == DTC_FAILOVER_DDL_DRAINED ||
                req->phase == DTC_FAILOVER_DDL_IDLE) &&
                session->kernel->id == g_failover.coordinator) {
                if (req->phase == 2) {
                    g_failover.ready |= (uint64)1 << src;
                } else if (req->phase == DTC_FAILOVER_DDL_DRAINED) {
                    g_failover.ddl_drained |= (uint64)1 << src;
                } else if (req->phase == DTC_FAILOVER_DDL_IDLE) {
                    g_failover.ddl_idle |= (uint64)1 << src;
                } else {
                    g_failover.done |= (uint64)1 << src;
                }
            } else if (req->phase == 6 && from_coordinator && dtc_failover_is_reformer(session)) {
                __atomic_store_n(&g_failover.released, OG_TRUE, __ATOMIC_RELEASE);
                result = OG_SUCCESS;
            } else if (req->phase == 7 && src == g_failover.reformer) {
                __atomic_store_n(&g_failover.core_committed, OG_TRUE, __ATOMIC_RELEASE);
                result = OG_SUCCESS;
            } else if (req->phase == DTC_FAILOVER_DDL_RELEASE && from_coordinator) {
                __atomic_store_n(&g_failover.ddl_release, OG_TRUE, __ATOMIC_RELEASE);
                result = OG_SUCCESS;
            } else if (req->phase == DTC_FAILOVER_ADOPT_RELEASE && from_coordinator) {
                __atomic_store_n(&g_failover.adopt_release, OG_TRUE, __ATOMIC_RELEASE);
                result = OG_SUCCESS;
            } else if (req->phase == DTC_FAILOVER_WRITE_RELEASE && from_coordinator) {
                __atomic_store_n(&g_failover.write_release, OG_TRUE, __ATOMIC_RELEASE);
                result = OG_SUCCESS;
            }
        }
        cm_spin_unlock(&g_dtc_switch.lock);
        if (req->phase == 1 || req->phase == 6 || req->phase == 7 ||
            req->phase == DTC_FAILOVER_DDL_RELEASE || req->phase == DTC_FAILOVER_ADOPT_RELEASE ||
            req->phase == DTC_FAILOVER_WRITE_RELEASE) {
            if (result == OG_SUCCESS && req->phase == 1) {
                result = cm_create_thread(db_promote_cluster_role, 0, NULL, &lrpl->promote_thread);
            }
            mes_init_ack_head(msg->head, &head, MES_CMD_BROADCAST_ACK, sizeof(head), OG_INVALID_ID16);
            head.status = result;
            mes_release_message_buf(msg->buffer);
            (void)mes_send_data(&head);
            return;
        }
        mes_release_message_buf(msg->buffer);
        return;
    }
    OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] node %u received promote notify, start cluster promote",
        session->kernel->id);
    if (cm_create_thread(db_promote_cluster_role, 0, NULL, &lrpl->promote_thread) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] follower failed to start promote thread");
    }

    mes_init_ack_head(msg->head, &head, MES_CMD_BROADCAST_ACK, sizeof(mes_message_head_t), OG_INVALID_ID16);
    mes_release_message_buf(msg->buffer);
    if (mes_send_data(&head) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] failed to ack promote notify");
    }
}

/* --------------------------------------------------------------------- */
/*  Cross-cluster response path (lrcv thread -> background task)          */
/* --------------------------------------------------------------------- */
bool32 dtc_switch_response_matches(uint64 request_id, uint32 epoch)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 matches = g_dtc_switch_task.session != NULL && !g_dtc_switch_task.done &&
        request_id != 0 && g_dtc_switch.request_id == request_id &&
        g_dtc_switch.epoch == epoch && g_dtc_switch.state == DTC_SWITCH_DEMOTE_WAIT &&
        g_dtc_switch.resp_state == REP_STATE_NORMAL && !g_dtc_switch.finals_pending;
    cm_spin_unlock(&g_dtc_switch.lock);
    return matches;
}

/* Called before connection cleanup/reuse. Losing transport is not a demote rejection. */
void dtc_switch_handshake_lost(lrcv_context_t *lrcv)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    if (g_dtc_switch_task.session != NULL && !g_dtc_switch_task.done &&
        g_dtc_switch_task.handshake == lrcv && g_dtc_switch_task.handshake_session == lrcv->session &&
        g_dtc_switch.state == DTC_SWITCH_DEMOTE_WAIT &&
        g_dtc_switch.resp_state == REP_STATE_NORMAL && !g_dtc_switch.finals_pending) {
        g_dtc_switch_task.handshake_lost = OG_TRUE;
    }
    cm_spin_unlock(&g_dtc_switch.lock);
}

bool32 dtc_switch_get_cancel(lrcv_context_t *lrcv, rep_cluster_switch_cancel_t *cancel)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 send = g_dtc_switch_task.session != NULL && !g_dtc_switch_task.done &&
        g_dtc_switch_task.cancel_requested && g_dtc_switch_task.handshake == lrcv &&
        g_dtc_switch.state == DTC_SWITCH_DEMOTE_WAIT && g_dtc_switch.resp_state == REP_STATE_NORMAL &&
        !g_dtc_switch.finals_pending && (!g_dtc_switch_task.cancel_sent ||
        g_timer()->now - g_dtc_switch_task.cancel_time >= MICROSECS_PER_SECOND);
    if (send) {
        cancel->request_id = g_dtc_switch.request_id;
        cancel->epoch = g_dtc_switch.epoch;
        cancel->reserved = 0;
        g_dtc_switch_task.cancel_sent = OG_TRUE;
        g_dtc_switch_task.cancel_time = g_timer()->now;
    }
    cm_spin_unlock(&g_dtc_switch.lock);
    return send;
}

static status_t dtc_switch_publish_finals(knl_session_t *session, uint64 demoted_nodes)
{
    bool32 pending = OG_FALSE;
    for (uint32 i = 0; i < session->kernel->db.ctrl.core.node_count; i++) {
        if ((demoted_nodes & ((uint64)1 << i)) == 0) {
            continue;
        }
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        bool32 done = (g_dtc_switch.finalized_nodes & ((uint64)1 << i)) != 0;
        cm_spin_unlock(&g_dtc_switch.lock);
        if (done) {
            continue;
        }
        /* Receiver synchronization belongs to the orchestration layer. A
         * reconnect must finish initializing before FINAL inspects its state. */
        latch_t *bind = &session->kernel->lrcv_mgr.bind_latch[i];
        cm_latch_s(bind, session->id, OG_FALSE, NULL);
        status_t status = redo_source_try_finish_switchover(session, i);
        cm_unlatch(bind, NULL);
        if (status == OG_EAGAIN) {
            pending = OG_TRUE;
            continue;
        }
        if (status != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] failed to publish final frontier for source %u", i);
            return OG_ERROR;
        }
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        g_dtc_switch.finalized_nodes |= ((uint64)1 << i);
        cm_spin_unlock(&g_dtc_switch.lock);
        OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] final redo frontier published, source %u", i);
    }
    return pending ? OG_EAGAIN : OG_SUCCESS;
}

static status_t dtc_switch_complete_finals(knl_session_t *session)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    bool32 pending = g_dtc_switch.finals_pending;
    uint64 demoted_nodes = g_dtc_switch.demoted_nodes;
    uint32 epoch = g_dtc_switch.epoch;
    cm_spin_unlock(&g_dtc_switch.lock);
    if (!pending) {
        return OG_SUCCESS;
    }
    status_t status = !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        session->kernel->db.ctrl.core.cluster_epoch != epoch ? OG_ERROR :
        dtc_switch_publish_finals(session, demoted_nodes);
    if (status == OG_EAGAIN) {
        return status;
    }
    /* Keep the response, drain and promotion gates closed until every source
     * has a durable FINAL. Receiver threads remain free to finish teardown. */
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    g_dtc_switch.finals_pending = OG_FALSE;
    g_dtc_switch.frontier_failed = status != OG_SUCCESS;
    __atomic_store_n(&g_dtc_switch.resp_state,
        status == OG_SUCCESS ? REP_STATE_PROMOTE_APPROVE : REP_STATE_DEMOTE_FAILED, __ATOMIC_RELEASE);
    cm_spin_unlock(&g_dtc_switch.lock);
    return status;
}

status_t dtc_switch_set_resp(knl_session_t *session, rep_state_t state, uint64 demoted_nodes)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    if (g_dtc_switch.state != DTC_SWITCH_DEMOTE_WAIT || g_dtc_switch.resp_state != REP_STATE_NORMAL ||
        g_dtc_switch.finals_pending) {
        cm_spin_unlock(&g_dtc_switch.lock);
        return OG_SUCCESS;
    }
    g_dtc_switch.demoted_nodes = demoted_nodes;
    if (state == REP_STATE_PROMOTE_APPROVE) {
        uint32 count = session->kernel->db.ctrl.core.node_count;
        uint64 valid = count >= 64 ? ~(uint64)0 : (((uint64)1 << count) - 1);
        if (count > OG_MAX_INSTANCES || demoted_nodes == 0 || (demoted_nodes & ~valid) != 0) {
            g_dtc_switch.frontier_failed = OG_TRUE;
            __atomic_store_n(&g_dtc_switch.resp_state, REP_STATE_DEMOTE_FAILED, __ATOMIC_RELEASE);
            cm_spin_unlock(&g_dtc_switch.lock);
            return OG_SUCCESS;
        }
        g_dtc_switch.epoch = session->kernel->db.ctrl.core.cluster_epoch;
        g_dtc_switch.finals_pending = OG_TRUE;
        g_dtc_switch.finalized_nodes = 0;
    } else {
        __atomic_store_n(&g_dtc_switch.resp_state, state, __ATOMIC_RELEASE);
    }
    cm_spin_unlock(&g_dtc_switch.lock);
    OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] cross-cluster response: state=%d demoted=%llx",
        (int)state, demoted_nodes);
    return OG_SUCCESS;
}

void dtc_switch_fill_resp(rep_cluster_switch_resp_t *resp)
{
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    resp->demoted_nodes = g_dtc_switch.demoted_nodes;
    if (g_dtc_switch.am_coordinator && g_dtc_switch.demote_decision == 1 &&
        (g_dtc_switch.prepared_nodes & ((uint64)1 << g_dtc_switch.self_id)) != 0) {
        /* The coordinator responds just before it changes role. It has
         * already frozen and published its final local redo boundary. */
        resp->demoted_nodes |= ((uint64)1 << g_dtc_switch.self_id);
    }
    resp->epoch = g_dtc_switch.epoch;
    cm_spin_unlock(&g_dtc_switch.lock);
}

/* --------------------------------------------------------------------- */
/*  Command entries (standby cluster master only)                        */
/* --------------------------------------------------------------------- */
static status_t dtc_switch_common_check(knl_session_t *session)
{
    if (ENABLE_PARA_LOG_FLUSH(session) && db_dual_cluster_enabled(session)) {
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "switchover/failover with parallel dual-cluster replication");
        return OG_ERROR;
    }
    knl_instance_t *kernel = session->kernel;
    database_t *db = &kernel->db;

    if (!db_dual_cluster_enabled(session)) {
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "ENABLE_DUAL_CLUSTER must be TRUE for cluster switchover/failover");
        return OG_ERROR;
    }
    if (db->status != DB_STATUS_OPEN) {
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster switchover/failover can only be issued in OPEN status");
        return OG_ERROR;
    }
    if (db->terminate_lfn != OG_INVALID_LFN) {
        OG_THROW_ERROR(ERR_OPERATIONS_NOT_ALLOW, "switchover with terminated lfn");
        return OG_ERROR;
    }
    if (DB_IS_RAFT_ENABLED(kernel)) {
        OG_THROW_ERROR(ERR_RAFT_ENABLED);
        return OG_ERROR;
    }
    if (!DB_IS_PHYSICAL_STANDBY(db)) {
        OG_THROW_ERROR(ERR_DATABASE_ROLE, "cluster switchover/failover", "not in standby mode");
        return OG_ERROR;
    }
    if (!rc_is_master()) {
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST,
            "cluster switchover/failover must be issued on the standby cluster master");
        return OG_ERROR;
    }
    if (__atomic_load_n(&kernel->lrpl_ctx.promote_failed, __ATOMIC_ACQUIRE)) {
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST,
            "previous local promotion failed after remote demote may have committed; recover before another switch");
        return OG_ERROR;
    }
    if (!dtc_switch_try_begin()) {
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST,
            "another cluster switch is active or its demote outcome requires recovery");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t dtc_switch_wait_primary_demote(knl_session_t *session)
{
    while (__atomic_load_n(&g_dtc_switch.resp_state, __ATOMIC_ACQUIRE) == REP_STATE_NORMAL) {
        if (dtc_switch_task_stopping(session)) {
            dtc_switch_reset();
            return OG_ERROR;
        }
        (void)dtc_switch_complete_finals(session);
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        /* Serialize with approval: an accepted approval must finish FINAL, not be cancelled. */
        /* A healthy handshake may wait for redo catch-up without a business deadline. */
        bool32 uncertain = g_dtc_switch.resp_state == REP_STATE_NORMAL && !g_dtc_switch.finals_pending &&
            g_dtc_switch_task.handshake_lost;
        uint64 request_id = g_dtc_switch.request_id;
        uint32 epoch = g_dtc_switch.epoch;
        if (uncertain) {
            g_dtc_switch.state = DTC_SWITCH_RECOVERY_REQUIRED;
        }
        cm_spin_unlock(&g_dtc_switch.lock);
        if (uncertain) {
            OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] request %llu epoch=%u outcome unknown after handshake loss; "
                           "request retained, verify primary demote decision before recovery",
                           (unsigned long long)request_id, epoch);
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST,
                "primary demote outcome unknown; request retained for recovery, do not retry or force promote");
            return OG_ERROR;
        }
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }

    return OG_SUCCESS;
}

static status_t dtc_switch_run(knl_session_t *session)
{
    lrcv_context_t *lrcv;
    status_t status;

    /* trigger the cross-cluster handshake over the chosen stream */
    lrcv = dtc_switch_pick_handshake_stream(session);
    if (lrcv == NULL) {
        dtc_switch_reset();
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "no connected redo stream for cluster switchover handshake");
        return OG_ERROR;
    }
    cm_spin_lock(&lrcv->lock, NULL);
    if (lrcv->session == NULL || (lrcv->status != LRCV_PREPARE && lrcv->status != LRCV_READY)) {
        cm_spin_unlock(&lrcv->lock);
        dtc_switch_reset();
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "could not issue cluster switchover when primary isn't connected");
        return OG_ERROR;
    }
    if (lrcv->state != REP_STATE_NORMAL) {
        cm_spin_unlock(&lrcv->lock);
        dtc_switch_reset();
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster switchover aborted by other request");
        return OG_ERROR;
    }
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    /* Serialize local cancellation with publishing the request to LRCV. */
    if (g_dtc_switch_task.cancel_requested || dtc_switch_task_stopping(session)) {
        cm_spin_unlock(&g_dtc_switch.lock);
        cm_spin_unlock(&lrcv->lock);
        dtc_switch_reset();
        OG_THROW_ERROR(ERR_OPERATION_KILLED);
        return OG_ERROR;
    }
    g_dtc_switch.state = DTC_SWITCH_DEMOTE_WAIT;
    g_dtc_switch_task.handshake = lrcv;
    g_dtc_switch_task.handshake_session = lrcv->session;
    cm_spin_unlock(&g_dtc_switch.lock);
    lrcv->state = REP_STATE_CLUSTER_DEMOTE_REQUEST;
    cm_spin_unlock(&lrcv->lock);

    OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] switchover started, waiting primary cluster demote");

    /*
     * Once dispatched, the primary may commit demote at any time. A killed
     * SQL command only detaches. Normal redo catch-up has no business deadline;
     * a lost handshake leaves the request reserved for recovery rather than assuming demote failed.
     */
    OG_RETURN_IFERR(dtc_switch_wait_primary_demote(session));

    rep_state_t response = __atomic_load_n(&g_dtc_switch.resp_state, __ATOMIC_ACQUIRE);
    if (response != REP_STATE_PROMOTE_APPROVE) {
        bool32 frontier_failed = g_dtc_switch.frontier_failed;
        dtc_switch_reset();
        if (frontier_failed) {
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster switchover failed to publish final redo frontiers");
            return OG_ERROR;
        }
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] primary rejected switchover, resp=%d",
            (int)response);
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster switchover rejected by primary");
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] primary cluster demoted, bitmap=%llx",
        g_dtc_switch.demoted_nodes);

    /* Gate B: drain the standby replay */
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    g_dtc_switch.state = DTC_SWITCH_DRAIN_WAIT;
    cm_spin_unlock(&g_dtc_switch.lock);
    status = dtc_switch_wait_drained(session);
    if (status != OG_SUCCESS) {
        dtc_switch_reset();
        return status;
    }

    /* promote the standby cluster */
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    g_dtc_switch.state = DTC_SWITCH_PROMOTE;
    cm_spin_unlock(&g_dtc_switch.lock);
    status = dtc_switch_promote(session, OG_TRUE);
    if (status != OG_SUCCESS) {
        dtc_switch_reset();
        return status;
    }

    dtc_switch_reset();
    OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] switchover completed, running as primary");
    return OG_SUCCESS;
}

static void dtc_switch_task_proc(thread_t *thread)
{
    knl_session_t *session = (knl_session_t *)thread->argument;
    cm_set_thread_name("cluster_switch");
    KNL_SESSION_SET_CURR_THREADID(session, cm_get_current_thread_id());
    status_t result = dtc_switch_run(session);
    int32 code = 0;
    const char *message = "";
    if (result != OG_SUCCESS) {
        cm_get_error(&code, &message, NULL);
        OG_LOG_RUN_ERR("[CLUSTER SWITCHOVER] background task failed: %s", message);
    }
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    g_dtc_switch_task.result = result;
    g_dtc_switch_task.error_code = code;
    errno_t err = strcpy_s(g_dtc_switch_task.error_message, sizeof(g_dtc_switch_task.error_message), message);
    knl_securec_check(err);
    cm_spin_unlock(&g_dtc_switch.lock);
    /* Release the private session before publishing completion to its observer. */
    g_knl_callback.release_knl_session(session);
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    g_dtc_switch_task.session = NULL;
    g_dtc_switch_task.done = OG_TRUE;
    cm_spin_unlock(&g_dtc_switch.lock);
}

static status_t dtc_switch_start_task(knl_session_t *command)
{
    knl_session_t *session = NULL;
    cm_spin_lock(&g_dtc_switch_task.lifecycle_lock, NULL);
    if (g_dtc_switch_task.closing) {
        cm_spin_unlock(&g_dtc_switch_task.lifecycle_lock);
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster is shutting down");
        return OG_ERROR;
    }
    if (g_dtc_switch_task.started) {
        cm_close_thread(&g_dtc_switch_task.thread);
    }
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    g_dtc_switch_task.started = OG_FALSE;
    cm_spin_unlock(&g_dtc_switch.lock);
    if (g_knl_callback.alloc_knl_session(OG_TRUE, (knl_handle_t *)&session) != OG_SUCCESS) {
        cm_spin_unlock(&g_dtc_switch_task.lifecycle_lock);
        return OG_ERROR;
    }
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    g_dtc_switch_task.session = session;
    g_dtc_switch_task.handshake = NULL;
    g_dtc_switch_task.handshake_session = NULL;
    g_dtc_switch_task.handshake_lost = OG_FALSE;
    g_dtc_switch_task.attached = OG_TRUE;
    g_dtc_switch_task.done = OG_FALSE;
    g_dtc_switch_task.cancel_requested = command->killed;
    g_dtc_switch_task.cancel_sent = OG_FALSE;
    g_dtc_switch_last_request = MAX(g_dtc_switch_last_request + 1, (uint64)g_timer()->now);
    g_dtc_switch.request_id = g_dtc_switch_last_request * OG_MAX_INSTANCES + command->kernel->id;
    g_dtc_switch.epoch = command->kernel->db.ctrl.core.cluster_epoch;
    cm_spin_unlock(&g_dtc_switch.lock);
    status_t status = cm_create_thread(dtc_switch_task_proc, 0, session, &g_dtc_switch_task.thread);
    if (status != OG_SUCCESS) {
        g_knl_callback.release_knl_session(session);
    }
    cm_spin_lock(&g_dtc_switch.lock, NULL);
    g_dtc_switch_task.started = status == OG_SUCCESS;
    if (status != OG_SUCCESS) {
        g_dtc_switch_task.session = NULL;
        g_dtc_switch_task.attached = OG_FALSE;
        g_dtc_switch_task.done = OG_TRUE;
    }
    cm_spin_unlock(&g_dtc_switch.lock);
    cm_spin_unlock(&g_dtc_switch_task.lifecycle_lock);
    return status;
}

status_t dtc_alter_switchover(knl_session_t *session, knl_alterdb_def_t *def)
{
    if (dtc_switch_common_check(session) != OG_SUCCESS) {
        return OG_ERROR;
    }
    /* No primary-side side effects until all standby gates and worker allocation succeed. */
    if (dtc_switch_check_standby_cluster(session) != OG_SUCCESS || dtc_switch_gate_check(session) != OG_SUCCESS ||
        dtc_switch_start_task(session) != OG_SUCCESS) {
        dtc_switch_reset();
        return OG_ERROR;
    }
    for (;;) {
        cm_spin_lock(&g_dtc_switch.lock, NULL);
        if (session->killed) {
            g_dtc_switch_task.cancel_requested = OG_TRUE;
            g_dtc_switch_task.attached = OG_FALSE;
            cm_spin_unlock(&g_dtc_switch.lock);
            OG_LOG_RUN_INF("[CLUSTER SWITCHOVER] SQL session detached; background task coordinates cancellation or promote");
            OG_THROW_ERROR(ERR_OPERATION_KILLED);
            return OG_ERROR;
        }
        if (g_dtc_switch_task.done) {
            status_t result = g_dtc_switch_task.result;
            if (result != OG_SUCCESS) {
                if (g_dtc_switch_task.error_code != 0) {
                    cm_set_error(__FILE__, __LINE__, (og_errno_t)g_dtc_switch_task.error_code,
                        "%s", g_dtc_switch_task.error_message);
                } else {
                    OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "background cluster switchover failed");
                }
            }
            g_dtc_switch_task.attached = OG_FALSE;
            cm_spin_unlock(&g_dtc_switch.lock);
            return result;
        }
        cm_spin_unlock(&g_dtc_switch.lock);
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
}

status_t dtc_alter_failover(knl_session_t *session, knl_alterdb_def_t *def)
{
    knl_instance_t *kernel = session->kernel;
    database_t *db = &kernel->db;
    status_t status;

    if (dtc_failover_active()) {
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster failover is already in progress");
        return OG_ERROR;
    }
    if (dtc_failover_replay_busy()) {
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "previous cluster failover replay drain is still running");
        return OG_ERROR;
    }
    if (dtc_switch_common_check(session) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (g_failover.thaw_pending != 0 && dtc_failover_receivers(session, OG_FALSE) != OG_SUCCESS) {
        dtc_switch_reset();
        return OG_ERROR;
    }

    if (dtc_switch_any_stream_connected(session) && !def->force_failover) {
        dtc_switch_reset();
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST,
            "could not issue failover when not disconnected, please try force failover");
        return OG_ERROR;
    }

    if (def->force_failover) {
        /* Record the current receive positions; the frozen safe cut is logged below. */
        dtc_switch_record_rpo(session);
    }

    /* Keep the old mailbox identity until every live node has adopted redo. */
    cluster_view_t view;
    rc_get_cluster_view(&view, OG_FALSE);
    if (!view.is_stable || !(view.bitmap & ((uint64)1 << kernel->id)) ||
        db->ctrl.core.cluster_epoch == OG_INVALID_ID32) {
        dtc_switch_reset();
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster failover requires a stable membership and valid epoch");
        return OG_ERROR;
    }
    g_failover.receiver_request = MAX(g_failover.receiver_request + 1, (uint64)g_timer()->now);
    g_failover.epoch = db->ctrl.core.cluster_epoch;
    g_failover.coordinator = kernel->id;
    g_failover.members = view.bitmap;
    g_failover.ready = 0;
    g_failover.done = 0;
    g_failover.ddl_drained = 0;
    g_failover.ddl_idle = 0;
    __atomic_store_n(&g_failover.ddl_release, OG_FALSE, __ATOMIC_RELEASE);
    __atomic_store_n(&g_failover.adopt_release, OG_FALSE, __ATOMIC_RELEASE);
    __atomic_store_n(&g_failover.write_release, OG_FALSE, __ATOMIC_RELEASE);
    __atomic_store_n(&g_failover.ddl_receiver_ready, OG_FALSE, __ATOMIC_RELEASE);
    g_failover.promote_started = OG_FALSE;
    __atomic_store_n(&g_failover.released, OG_FALSE, __ATOMIC_RELEASE);
    __atomic_store_n(&g_failover.core_committed, OG_FALSE, __ATOMIC_RELEASE);
    __atomic_store_n(&g_failover.draining, OG_FALSE, __ATOMIC_RELEASE);
    __atomic_store_n(&g_failover.drain_finished, OG_FALSE, __ATOMIC_RELEASE);
    __atomic_store_n(&g_failover.active, OG_TRUE, __ATOMIC_RELEASE);
    if (dtc_failover_receivers(session, OG_TRUE) != OG_SUCCESS) {
        status = dtc_failover_receivers(session, OG_FALSE);
        if (status != OG_SUCCESS) {
            dtc_switch_reset();
            return status;
        }
        dtc_switch_reset();
        OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "could not freeze cluster redo reception");
        return OG_ERROR;
    }
    /* LRPL completes a fresh cycle against the now immutable durable tails. */
    __atomic_store_n(&g_failover.draining, OG_TRUE, __ATOMIC_RELEASE);
    while (!dtc_failover_drain_finished()) {
        /* Cancellation must not thaw receivers while the frozen cycle is still running. */
        cm_sleep(DTC_SWITCH_POLL_INTERVAL);
    }
    rc_get_cluster_view(&view, OG_FALSE);
    uint32 reformer = g_rc_ctx->info.master_id;
    if (session->killed || !view.is_stable || view.bitmap != g_failover.members ||
        reformer >= OG_MAX_INSTANCES || (view.bitmap & ((uint64)1 << reformer)) == 0 ||
        !dtc_lrpl_can_recover(session) || !kernel->ckpt_ctx.ckpt_enabled) {
        status = dtc_failover_receivers(session, OG_FALSE);
        if (status != OG_SUCCESS) {
            dtc_switch_reset();
            return status;
        }
        dtc_switch_reset();
        if (session->killed) {
            OG_THROW_ERROR(ERR_OPERATION_KILLED);
        } else {
            OG_THROW_ERROR(ERR_INVALID_SWITCH_REQUEST, "cluster failover cannot establish the promote view or checkpoint");
        }
        return OG_ERROR;
    }
    /* Both modes accept the checkpointed cut after the frozen replay cycle completes.
     * FORCE additionally permits entry while source streams are still connected. */
    if (kernel->lrpl_ctx.pending_gated_redo) {
        OG_LOG_RUN_WAR("[CLUSTER FAILOVER] %s accepts the checkpointed safe cut with unapplied durable redo; "
            "data loss is possible", def->force_failover ? "FAILOVER FORCE" : "FAILOVER");
        for (uint32 i = 0; i < db->ctrl.core.node_count; i++) {
            dtc_node_ctrl_t *node = dtc_get_ctrl(session, i);
            OG_LOG_RUN_WAR("[CLUSTER FAILOVER] source %u durable receive lfn=%llu, applied lfn=%llu",
                i, (uint64)node->lrp_point.lfn, (uint64)node->rcy_point.lfn);
        }
    }
    OG_LOG_RUN_INF("[CLUSTER FAILOVER] failover started, epoch=%u", db->ctrl.core.cluster_epoch);

    g_failover.reformer = reformer;
    g_failover.view_version = view.version;
    g_failover.promote_started = OG_TRUE;
    g_dtc_switch.state = DTC_SWITCH_PROMOTE;
    status = dtc_switch_promote(session, OG_FALSE);
    if (status != OG_SUCCESS) {
        dtc_switch_reset();
        return status;
    }

    dtc_switch_reset();
    OG_LOG_RUN_INF("[CLUSTER FAILOVER] failover completed, running as primary, epoch=%u",
        db->ctrl.core.cluster_epoch);
    return OG_SUCCESS;
}
