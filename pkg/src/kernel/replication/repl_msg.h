/* -------------------------------------------------------------------------
 *  This file is part of the oGRAC project.
 * Copyright (c) 2024 Huawei Technologies Co.,Ltd.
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
 * repl_msg.h
 *
 *
 * IDENTIFICATION
 * src/kernel/replication/repl_msg.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef __REPL_MSG_H__
#define __REPL_MSG_H__

#include "cm_defs.h"
#include "cm_utils.h"
#include "cm_encrypt.h"
#include "cs_pipe.h"
#include "knl_log.h"

#ifdef __cplusplus
extern "C" {
#endif

#define REPL_HEART_BEAT_CHECK   (uint32)1 /* 1s -> 1000000 us */
#define REPL_RECV_TIMEOUT       (uint32)(15 * MILLISECS_PER_SECOND) /* 15s in ms */
#define REPL_WAIT_MULTI         (uint32)2
#define REPL_CONNECT_TIMEOUT    (uint32)10000 /* mill-seconds */
#define REPL_SOCKET_TIMEOUT     (uint32)60000 /* mill-seconds */

typedef enum e_rep_msg_type {
    REP_LOGIN_REQ = 0,
    REP_LOGIN_RESP = 1,
    REP_QUERY_STATUS_REQ = 2,
    REP_QUERY_STATUS_RESP = 3,
    REP_BATCH_REQ = 4,
    REP_BATCH_RESP = 5,
    REP_HEART_BEAT_REQ = 6,
    REP_HEART_BEAT_RESP = 7,
    REP_ARCH_REQ = 8,
    REP_ARCH_HEAD = 9,
    REP_ARCH_DATA = 10,
    REP_ARCH_TAIL = 11,
    REP_SWITCH_REQ = 12,
    REP_SWITCH_RESP = 13,
    REP_ARCH_LOST = 14,
    REP_ABR_REQ = 15,
    REP_ABR_RESP = 16,
    REP_RECORD_BACKUPSET_REQ = 17,
    REP_RECORD_BACKUPSET_RESP = 18,
    REP_LFTC_LZ4_DATA = 19,
    REP_LFTC_ZSTD_DATA = 20,
    REP_LOG_SWITCH_WAIT_REQ = 21, // from standby to primary
    REP_CLUSTER_SWITCH_REQ = 22,  // cluster switchover request (standby -> primary)
    REP_CLUSTER_SWITCH_RESP = 23, // cluster switchover response (primary -> standby)
    REP_CLUSTER_SWITCH_CANCEL = 24, // cancel an uncommitted cluster switchover
    REP_ROUTE_PROBE_REQ = 25, // primary probes a configured alternate standby endpoint
    REP_ROUTE_PROBE_RESP = 26, // standby reports readiness and local redo receiver load
    REP_ROUTE_REBALANCE_PROBE_REQ = 27, // primary requests a read-only stream ownership snapshot
    REP_ROUTE_REBALANCE_PROBE_RESP = 28, // standby returns the stream ownership bitmap
    REP_PARA_CHANNEL_REQ = 29,  // parallel dual-cluster channel bind/heartbeat; never a serial batch
    REP_PARA_CHANNEL_RESP = 30,
} rep_msg_type_t;

typedef enum e_rep_state {
    REP_STATE_NORMAL = 0,
    REP_STATE_DEMOTE_REQUEST = 1,
    REP_STATE_WAITING_DEMOTE = 2,
    REP_STATE_PRIMARY_DEMOTING = 3,
    REP_STATE_PROMOTE_APPROVE = 4,
    REP_STATE_STANDBY_PROMOTING = 5,
    REP_STATE_DEMOTE_FAILED = 6,
    REP_STATE_REJECTED = 7,
    REP_STATE_CLUSTER_DEMOTE_REQUEST = 8, // lrcv-side trigger: send REP_CLUSTER_SWITCH_REQ
} rep_state_t;

typedef enum e_rep_login_type {
    REP_LOGIN_REPL = 0,
    REP_LOGIN_LFTC = 1,
    REP_LOGIN_BACKUP = 2,
} rep_login_type_t;

typedef enum en_query_status_version {
    ST_VERSION_0 = 0,
    ST_VERSION_1 = 1, // from this version, primary can notify standby of setting need repair
    ST_VERSION_2 = 2, // from this version, messages carry src_dbid/src_node_id for redo stream
    ST_VERSION_3 = 3, // cluster query-status response can identify the restored BUILD
    ST_VERSION_4 = 4, // cluster query-status response also carries standby membership
} query_status_version_t;

typedef struct st_rep_msg_header {
    uint32 size;
    uint32 type;
} rep_msg_header_t;

/* Frozen request used by V0/V1 peers. */
typedef struct st_rep_batch_req_v1 {
    uint32 log_file_id;
    log_point_t log_point;
    log_point_t curr_point;
    knl_scn_t scn;
    compress_algo_e compress_alg;
} rep_batch_req_v1_t;

typedef struct st_rep_batch_req {
    uint32 log_file_id;
    log_point_t log_point;
    log_point_t curr_point;
    knl_scn_t scn;
    compress_algo_e compress_alg;
    uint32 src_dbid;    // source database id (redo stream identity)
    uint32 src_node_id; // source node id (redo stream identity)
    uint64 reserved_perf_seq; // Reserved wire slot; zero when performance diagnostics are absent.
} rep_batch_req_t;

typedef struct st_rep_batch_resp {
    log_point_t flush_point;
    log_point_t rcy_point;
    uint64 replay_lsn;
    knl_scn_t flush_scn;
    knl_scn_t current_scn;
    log_point_t contflush_point;
    uint64 reserved_perf_seq; // Reserved wire slot; zero when performance diagnostics are absent.
    uint64 reserved_perf_us; // Reserved wire slot; zero when performance diagnostics are absent.
} rep_batch_resp_t;

#define REP_BATCH_RESP_V1_SIZE OFFSET_OF(rep_batch_resp_t, reserved_perf_seq)

/* Original V0/V1 request: do not add fields or change its reserved area. */
typedef struct st_rep_query_status_req_v1 {
    reset_log_t rst_log;
    log_point_t curr_point;
    uint32 log_num;
    bool32 is_standby;  // If true, peer will be set cascaded standby
    uint16 repl_port;   // sent to peer and be kept, used for lftc & build to connect
    uint16 version;
    uint32 dbid;
    bool32 notify_repair; // If true, peer will be set need repair
    uint32 reserved_field;
    knl_scn_t reset_log_scn;
    uint64 reserved[6];
} rep_query_status_req_v1_t;

typedef struct st_rep_query_status_req {
    reset_log_t rst_log;
    log_point_t curr_point;
    uint32 log_num;
    bool32 is_standby;  // If true, peer will be set cascaded standby
    uint16 repl_port;   // sent to peer and be kept, used for lftc & build to connect
    uint16 version;
    uint32 dbid;
    bool32 notify_repair; // If true, peer will be set need repair
    uint32 reserved_field;
    knl_scn_t reset_log_scn;
    uint32 src_dbid;      // source database id (redo stream identity)
    uint32 src_node_id;   // source node id (redo stream identity)
    uint64 reserved[5];
} rep_query_status_req_t;

/* Freeze the pre-cluster V1 layout independently of cluster extensions.
 * Upgrade short-layout receivers first: their unchanged V1 version cannot
 * tell a sender which of the two historical layouts they require. */
#define REP_QUERY_STATUS_REQ_V1_SIZE ((uint32)sizeof(rep_query_status_req_v1_t))
/* The first multi-source release accidentally removed one reserved word. */
#define REP_QUERY_STATUS_REQ_V1_SHORT_SIZE (REP_QUERY_STATUS_REQ_V1_SIZE - (uint32)sizeof(uint64))

/* Return the request prefix size only for an exact, bounded wire layout.
 * V0/V1 have two deployed sizes; cluster requests retain their current size. */
static inline uint32 rep_query_status_req_wire_size(uint16 version, uint32 log_num, uint32 message_size)
{
    if (log_num > OG_MAX_LOG_FILES || version > ST_VERSION_4) {
        return 0;
    }
    uint64 size = (uint64)message_size - sizeof(rep_msg_header_t) - (uint64)log_num * sizeof(log_file_ctrl_t);
    return ((version < ST_VERSION_2 && (size == REP_QUERY_STATUS_REQ_V1_SIZE ||
        size == REP_QUERY_STATUS_REQ_V1_SHORT_SIZE)) ||
        (version >= ST_VERSION_2 && size == sizeof(rep_query_status_req_t))) ? (uint32)size : 0;
}

typedef struct st_rep_query_status_resp {
    log_point_t flush_point;
    log_point_t rcy_point;
    uint64 replay_lsn;
    bool32 is_ready;
    bool32 is_building_cascaded;  // whether is cascaded standby & is building
    bool32 is_building; // whether is building, do not care the build type is auto or specified
    bool32 local_replay_covered; // local redo/archive covers [rcy_point, flush_point]
    uint64 redo_build_id;
    uint32 standby_node_id;
    bool32 standby_view_stable;
    uint64 standby_alive_bitmap;
    /* RC membership version; cluster_epoch is reserved for failover fencing. */
    uint64 standby_view_version;
    uint32 standby_cluster_epoch;
} rep_query_status_resp_t;

#define REP_QUERY_STATUS_RESP_V2_SIZE OFFSET_OF(rep_query_status_resp_t, redo_build_id)
#define REP_QUERY_STATUS_RESP_V3_SIZE OFFSET_OF(rep_query_status_resp_t, standby_node_id)

/* Read-only endpoint probe used before an LSND switches to an alternate.
 * It deliberately does not bind a redo stream or modify standby state. */
typedef struct st_rep_route_probe_req {
    uint32 src_dbid;
    uint32 src_node_id;
} rep_route_probe_req_t;

typedef struct st_rep_route_probe_resp {
    uint32 standby_dbid;
    uint32 standby_node_id;
    uint32 active_stream_count;
    uint32 cluster_epoch;
    uint64 alive_bitmap;
    bool32 view_stable;
    bool32 is_physical_standby;
    bool32 is_ready;
} rep_route_probe_resp_t;

/* Failure routing can resume after remaster, before redo recovery completes.
 * Keep the original prefix and report this separately from a stable view. */
typedef struct st_rep_route_recovery_probe_resp {
    rep_route_probe_resp_t route;
    uint64 view_version;
    bool32 recovery_ready;
    bool32 full_restart;
} rep_route_recovery_probe_resp_t;

/* Versioned separately so the original failure-routing probe stays compatible
 * with peers that do not support online rebalancing. */
typedef struct st_rep_route_rebalance_probe_resp {
    rep_route_probe_resp_t route;
    uint64 source_stream_bitmap; // source-node ids bound to active RFS contexts on this standby node
    log_point_t contflush_point;
    /* Appended so peers that only support the original rebalance probe keep the same prefix. */
    uint64 view_version;
} rep_route_rebalance_probe_resp_t;

typedef struct st_rep_hb_resp {
    log_point_t flush_point;
    log_point_t rcy_point;
    uint64 replay_lsn;
    knl_scn_t flush_scn;
    knl_scn_t current_scn;
    log_point_t contflush_point;
    uint32 cluster_epoch;
    uint64 alive_bitmap;
    bool32 view_stable;
    /* RC membership version; separate from the database failover epoch above. */
    uint64 view_version;
} rep_hb_resp_t;

#define REP_HB_RESP_LEGACY_SIZE OFFSET_OF(rep_hb_resp_t, cluster_epoch)

/*
 * Drain certificate carried in REP_HEART_BEAT_REQ (version >= ST_VERSION_2):
 * curr_lsn is the source node's Lamport clock at certificate construction time,
 * drained means all redo with lsn <= curr_lsn has been flushed and sent to the
 * standby. The standby uses it as a per-stream LSN frontier to gate replay
 * ordering.
 */
typedef struct st_rep_hb_req {
    uint64 curr_lsn;
    uint32 drained;
    uint32 reserved;
} rep_hb_req_t;

typedef struct st_rep_switch_resp {
    rep_state_t state;
} rep_switch_resp_t;

/*
 * Cluster switchover handshake (N-to-M redo stream replication):
 * the standby cluster master sends REP_CLUSTER_SWITCH_REQ over a connected
 * redo stream (stream 0 preferred; any ready stream may carry it, so a
 * degraded primary cluster without node0 still works); the primary node
 * whose log sender receives it validates the epoch and demotes the whole
 * primary cluster, then replies REP_CLUSTER_SWITCH_RESP with the bitmap of
 * demoted primary nodes.
 */
typedef struct st_rep_cluster_switch_req {
    uint64 request_id;     // standby operation identity, echoed in responses
    uint32 epoch;          // primary cluster epoch, must match local core_ctrl
    uint32 node_count;     // expected primary cluster node count
    uint64 expected_nodes; // bitmap of primary nodes that must demote
    uint32 reserved;
} rep_cluster_switch_req_t;

typedef struct st_rep_cluster_switch_resp {
    uint64 request_id;
    rep_state_t state;     // PROMOTE_APPROVE / REJECTED
    uint32 epoch;          // epoch of the requesting standby operation
    uint64 demoted_nodes;  // bitmap of demoted primary nodes
    uint32 reserved;
} rep_cluster_switch_resp_t;

typedef struct st_rep_cluster_switch_cancel {
    uint64 request_id;
    uint32 epoch;
    uint32 reserved;
} rep_cluster_switch_cancel_t;

typedef struct st_rep_buffer {
    aligned_buf_t read_buf;
    volatile uint32 write_pos;
    volatile uint32 read_pos;
    uint32 illusion_count;
} rep_buffer_t;

typedef struct st_rep_abr_req {
    uint16 lsnd_id;
    uint16 file;
    uint32 page;
    uint32 blk_size;
} rep_abr_req_t;

typedef struct st_rep_abr_resp {
    uint16 lsnd_id;
    uint16 file;
    uint32 page;
} rep_abr_resp_t;

typedef enum en_rep_bak_status {
    BAK_TASK_DONE = 0,
    BAK_TASK_WAIT_PROCESS = 1,
    BAK_TASK_WAIT_RESPONSE = 2,
} rep_bak_status_t;

typedef struct st_rep_bak_task_t {
    volatile rep_bak_status_t status;
    bool32 failed;
    og_errno_t error_no;
} rep_bak_task_t;

typedef struct st_rep_log_switch_wait {
    log_point_t wait_point;
    uint64 reserved[8];
} rep_log_switch_wait_t;

status_t knl_login(knl_session_t *session, cs_pipe_t *pipe, rep_login_type_t rep_type,
    const char *local_host, int32 *login_err);

/*
 * @\purpose close a established tcp/ssl connection and free SSL context
 * @\praval pipe TCP/SSL communication channel
 * @\retval none
 */
void knl_disconnect(cs_pipe_t *pipe);
status_t knl_encrypt_login_passwd(const char *plain_text, text_t *scramble_key, uint32 iter_count,
                                  salt_cipher_t *salt_cipher);
status_t knl_try_update_repl_cipher(knl_session_t *session, const char *plain);


#ifdef __cplusplus
}
#endif

#endif
