/* -------------------------------------------------------------------------
 * Copyright (c) Huawei Technologies Co., Ltd. 2024. All rights reserved.
 * This file is part of the oGRAC project.
 *
 * oGRAC is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *
 *          http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 * -------------------------------------------------------------------------
 *
 * dtc_switchover.h
 *
 * Cluster-level switchover/failover orchestration for N-to-M redo stream
 * replication between two oGRAC clusters.
 *
 * Design: reuse the per-node demote engine (srv_process_demote_request) and
 * the cluster promote engine (db_promote_cluster_role).  This module only
 * orchestrates: readiness gate, cross-cluster handshake, in-cluster demote
 * broadcast/ack aggregation, drain wait and post-promote cleanup.  It is
 * isolated from the single-node switchover path and from the storage-DR
 * (dbstor/DBS) role callback path.
 *
 * IDENTIFICATION
 * src/cluster/dtc_switchover.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef __DTC_SWITCHOVER_H__
#define __DTC_SWITCHOVER_H__

#include "cm_defs.h"
#include "knl_session.h"
#include "db_defs.h"
#include "repl_msg.h"
#include "mes_type.h"
#include "mes_queue.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DTC_SWITCH_TIMEOUT_DEFAULT      180   /* seconds */
#define DTC_SWITCH_DRAIN_TIMEOUT        60    /* seconds */
#define DTC_SWITCH_PROMOTE_TIMEOUT      120   /* seconds */
#define DTC_SWITCH_POLL_INTERVAL        100

typedef enum en_dtc_switch_state {
    DTC_SWITCH_IDLE = 0,
    DTC_SWITCH_GATE_CHECK,
    DTC_SWITCH_DEMOTE_WAIT,
    DTC_SWITCH_DRAIN_WAIT,
    DTC_SWITCH_PROMOTE,
    DTC_SWITCH_DONE,
    DTC_SWITCH_ABORT,
    DTC_SWITCH_RECOVERY_REQUIRED,
} dtc_switch_state_t;

typedef struct st_dtc_switch_ctrl {
    spinlock_t lock;
    volatile dtc_switch_state_t state;
    uint32 epoch;
    uint32 self_id;                   /* local instance id during a cluster switch */
    uint64 request_id;                /* identifies the forwarded request within an epoch */
    uint64 view_version;              /* fixed primary membership for this operation */
    uint32 request_inst;              /* owns the cross-cluster LSND connection */
    rep_state_t reply_state;          /* reformer's decision for the request owner */
    bool32 reply_released;            /* request owner may send approval and demote */
    bool32 committed;                 /* a demote decision has been issued */
    uint64 expected_nodes;            /* primary cluster nodes expected to demote */
    volatile uint64 demoted_nodes;    /* primary nodes that completed demote */
    volatile uint64 prepared_nodes;   /* primary nodes with a durable switchover mailbox */
    uint32 coordinator_inst;          /* primary coordinator instance id */
    uint32 coordinator_rsn;           /* primary coordinator MES rsn (for demote ack) */
    uint32 coordinator_sid;           /* primary coordinator MES src sid */
    volatile rep_state_t resp_state;  /* REP_STATE_PROMOTE_APPROVE / REJECTED ... */
    bool32 frontier_failed;           /* publication failed before accepting approval */
    bool32 finals_pending;            /* primary approved; background task finishes sources */
    uint64 finalized_nodes;           /* sources whose current FINAL is durable */
    bool32 prepare_failed;            /* a primary node could not prepare its mailbox */
    volatile uint32 demote_decision;  /* peer decision: 0 wait, 1 commit, 2 abort */
    volatile bool32 demote_in_progress;  /* local node is doing a cluster demote */
    volatile bool32 am_coordinator;      /* local node is the primary-side coordinator */
    bool32 saved_readonly;
    uint32 saved_readonly_reason;
    bool32 saved_readonly_valid;
} dtc_switch_ctrl_t;

/*
 * Command entries: called from db_alter_switchover / db_alter_failover when
 * the database is clustered.  Only the standby cluster master may run them.
 */
status_t dtc_alter_switchover(knl_session_t *session, knl_alterdb_def_t *def);
status_t dtc_alter_failover(knl_session_t *session, knl_alterdb_def_t *def);
/* Explicit cluster failover only; storage role callbacks leave these hooks idle. */
bool32 dtc_failover_active(void);
bool32 dtc_failover_is_reformer(knl_session_t *session);
bool32 dtc_failover_same_view(void);
bool32 dtc_failover_commit_allowed(knl_session_t *session);
bool32 dtc_failover_core_committed(void);
status_t dtc_failover_publish_commit(knl_session_t *session);
bool32 dtc_failover_draining(void);
bool32 dtc_failover_drain_finished(void);
bool32 dtc_failover_drain_begin(void);
void dtc_failover_drain_complete(bool32 completed);
status_t dtc_failover_prepared(knl_session_t *session);
status_t dtc_failover_drain_ddl(knl_session_t *session);
bool32 dtc_failover_enter_ddl(knl_session_t *session, uint64 standby_epoch);
void dtc_failover_leave_ddl(void);
status_t dtc_failover_wait_ddl_receiver(knl_session_t *session);
void dtc_failover_commit_epoch(knl_session_t *session);
status_t dtc_failover_done(knl_session_t *session);

/* ---- hooks called from other modules (isolation boundaries) ---- */

/* dtc_context.c: initialize the cluster switch state at DTC startup */
void dtc_switch_init(void);
void dtc_switch_close(void);
/* srv_instance.c: is a cluster demote in progress on this node? */
bool32 dtc_switch_in_progress(void);
/* standby side: is the cluster switchover waiting for the primary demote response? */
bool32 dtc_switch_in_demote_wait(void);
bool32 dtc_switch_source_approved(uint32 node_id);
/* srv_instance.c: is this node the primary-side demote coordinator? */
bool32 dtc_switch_am_coordinator(void);
bool32 dtc_switch_is_requester(void);
bool32 dtc_switch_demote_committed(void);
uint64 dtc_switch_request_id(void);
status_t dtc_switch_reply_requester(knl_session_t *session, bool32 approve);
status_t dtc_switch_wait_request_reply(void);
/* srv_instance.c: called at the end of srv_process_demote_request */
void dtc_switch_notify_demote_done(knl_session_t *session);
/* srv_instance.c: coordinate mailbox prepare, demote commit and completion */
status_t dtc_switch_wait_peers_demoted(void);
status_t dtc_switch_report_prepared(knl_session_t *session, bool32 prepared);
status_t dtc_switch_wait_peers_prepared(void);
status_t dtc_switch_release_peers(knl_session_t *session, bool32 commit);
status_t dtc_switch_wait_demote_decision(void);
bool32 dtc_switch_demote_aborted(void);
void dtc_switch_reset_local(void);
void dtc_switch_save_readonly(knl_session_t *session);
void dtc_switch_restore_readonly(knl_session_t *session);
/* srv_instance.c: wait until every active lsnd stream is caught up (cluster demote) */
status_t dtc_switch_wait_local_sync(knl_session_t *session);

/* repl_log_send.c: primary coordinator starts the in-cluster demote broadcast */
status_t dtc_switch_start_primary_demote(knl_session_t *session, uint32 epoch, uint64 *request_id);
status_t dtc_switch_cancel_primary_demote(knl_session_t *session, uint32 epoch, uint64 request_id);
bool32 dtc_switch_forwarding_failed(uint64 request_id);
void dtc_switch_finish_forwarded_request(uint64 request_id);
/* repl_log_send.c: build the cluster switch response payload */
void dtc_switch_fill_resp(rep_cluster_switch_resp_t *resp);

/* repl_log_recv.c: lrcv thread reports the cross-cluster switch response */
status_t dtc_switch_set_resp(knl_session_t *session, rep_state_t state, uint64 demoted_nodes);
bool32 dtc_switch_response_matches(uint64 request_id, uint32 epoch);
struct st_lrcv_context;
void dtc_switch_handshake_lost(struct st_lrcv_context *lrcv);
bool32 dtc_switch_get_cancel(struct st_lrcv_context *lrcv, rep_cluster_switch_cancel_t *cancel);

/* MES handlers (registered in dtc_context.c) */
void dtc_switch_process_demote_req(void *sess, mes_message_t *msg);
void dtc_switch_process_coordinate_req(void *sess, mes_message_t *msg);
void dtc_switch_process_request_reply(void *sess, mes_message_t *msg);
void dtc_switch_process_demote_ack(void *sess, mes_message_t *msg);
void dtc_switch_process_prepare_ack(void *sess, mes_message_t *msg);
void dtc_switch_process_demote_decision(void *sess, mes_message_t *msg);
void dtc_switch_process_promote_notify(void *sess, mes_message_t *msg);
void dtc_switch_process_standby_check(void *sess, mes_message_t *msg);
void dtc_switch_process_cancel(void *sess, mes_message_t *msg);

#ifdef __cplusplus
}
#endif
#endif
