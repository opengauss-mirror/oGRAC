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
 */
#ifndef __REPL_PARA_CHANNEL_H__
#define __REPL_PARA_CHANNEL_H__

#include "repl_log_send.h"
#include "repl_log_recv.h"
#include "repl_para_stream.h"
#ifndef WIN32
#include <poll.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Connection readiness is deliberately separate from durable redo readiness. */
#define PARA_REPL_CHANNEL_VERSION 11 /* SWITCH may return WAIT_REUSE with a checkpoint target */
#define PARA_REPL_MAPPING_VERSION 2

typedef struct st_para_repl_identity {
    uint32 version;
    uint32 src_dbid;
    uint32 src_node_id;
    uint32 cluster_epoch;
    uint32 lane_count;
    uint32 channel_count;
    uint32 channel_id;
    uint32 mapping_version;
    uint64 process_nonce;
    uint64 generation;
    uint64 configuration;
    uint64 history;
    uint64 layout_signature;
    uint64 primary_view_version;
    uint64 primary_view_bitmap;
    uint64 cascading; /* 0: original primary, 1: local-source asynchronous relay */
} para_repl_identity_t;

typedef struct st_para_repl_channel_req {
    para_repl_identity_t identity;
    uint64 lane_mask;
    uint64 sequence;
    para_repl_range_t range;
    para_repl_pos_t next;
    uint32 operation;
    uint32 reserved; /* DATA: COMPRESS_* of wire payload; REPAIR: reason; otherwise zero */
    uint64 barrier_id;
    uint64 frontier_lsn;
    para_repl_pos_t source_tail; /* telemetry only; never a receive/replay permission */
    uint64 source_lsn;
    int64 flush_lag_ms, replay_lag_ms; /* primary-clock sampled progress lag; -1 means unknown */
    uint64 sample_age_ms;
} para_repl_channel_req_t;

#define PARA_REPL_BIND 0u
#define PARA_REPL_QUERY 1u
#define PARA_REPL_DATA 2u
#define PARA_REPL_SWITCH 3u
#define PARA_REPL_BARRIER 4u
#define PARA_REPL_FINAL 5u
#define PARA_REPL_REPAIR 6u
#define PARA_REPL_RETRY 1u
#define PARA_REPL_NEED_REPAIR 2u
#define PARA_REPL_WAIT_REUSE 3u

typedef struct st_para_repl_channel_resp {
    para_repl_channel_req_t request;
    uint32 bound_count; /* bindings whose channel buffers have finished initialization */
    bool32 channels_ready;
    bool32 data_ready;
    uint32 reserved; /* repair reason only when result == PARA_REPL_NEED_REPAIR */
    para_repl_pos_t durable;
    uint32 result;
    uint32 padding;
    union {
        uint64 build_id; /* verified BUILD whose physical baseline answered QUERY */
        uint64 reuse_lsn; /* WAIT_REUSE only, never a durable acknowledgement */
    };
    uint32 receiver_node_id;
    uint32 receiver_epoch;
    uint64 receiver_bitmap;
    uint64 receiver_view_version;
    bool32 receiver_view_stable;
    uint32 route_reserved;
    uint64 receiver_sources;
    uint64 receiver_finals;
    uint64 receiver_complete_frontier;
    uint64 applied_lsn; /* sampled source replay completion */
    uint64 checkpoint_lsn; /* sampled persisted source checkpoint, never an overwrite permission */
} para_repl_channel_resp_t;

/* Keep the new fixed-size wire layout independent of runtime context changes. */
typedef char para_repl_identity_size_check[(sizeof(para_repl_identity_t) == 96) ? 1 : -1];
typedef char para_repl_request_size_check[(sizeof(para_repl_channel_req_t) == 256) ? 1 : -1];
typedef char para_repl_response_size_check[(sizeof(para_repl_channel_resp_t) == 384) ? 1 : -1];

typedef struct st_para_repl_route {
    uint32 destination, node, epoch;
    uint64 bitmap, version;
} para_repl_route_t;
/* Reuse serial route discovery/planning; only the parallel group changes endpoints. */
bool32 para_repl_sender_route_to(lsnd_t *sender, const para_repl_route_t *route);
void lsnd_para_route_retry(lsnd_t *sender);
bool32 lsnd_para_destination_valid(lsnd_t *sender);
bool32 lsnd_para_wait_should_exit(knl_session_t *session);
void lsnd_para_route_apply(lsnd_t *sender, const para_repl_route_t *route);
bool32 lsnd_para_rebalance(lsnd_t *sender);
status_t lsnd_para_peer_view(lsnd_t *sender, const para_repl_channel_resp_t *response);
void lrcv_para_peer_view(knl_session_t *session, para_repl_channel_resp_t *response);
bool32 lsnd_para_primary_view(knl_session_t *session, uint64 *bitmap, uint64 *version);
status_t para_repl_frozen_build_snapshot(knl_session_t *session, const para_repl_layout_t *layout,
    uint64 *ends, uint64 *cut);
bool32 para_repl_cascade_view(knl_session_t *session, uint64 *bitmap, uint64 *version);
bool32 para_repl_cascade_terminal(knl_session_t *session);
bool32 para_repl_cascade_reuse_allowed(knl_session_t *session, uint32 source, uint32 lane,
    const para_repl_pos_t *end);
#define PARA_REPL_STAT_SEND_FLAG (UINT32_C(1) << 31)
uint64 para_repl_receiver_sources(knl_session_t *session);

status_t para_repl_sender_start(knl_session_t *session, uint32 dest_idx, lsnd_t **sender);
void para_repl_sender_stop(lsnd_t *sender);
typedef struct st_para_repl_ack_wait {
    uint32 count;
#ifndef WIN32
    struct pollfd sockets[CPU_SEG_MAX_NUM];
#endif
} para_repl_ack_wait_t;

bool32 para_repl_sender_poll(lsnd_t *sender, para_repl_ack_wait_t *wait);
void para_repl_wait_readable(para_repl_ack_wait_t *wait);
void para_repl_sender_reconnect(lsnd_t *sender);
const char *para_repl_sender_status(lsnd_t *sender);
/* Sender caller pins the lsnd registry; receiver copies under its manager lock. */
bool32 para_repl_sender_summary(lsnd_t *sender, para_repl_summary_t *summary);
bool32 para_repl_receiver_summary(knl_session_t *session, uint32 source, para_repl_summary_t *summary);
const char *para_repl_summary_status(const para_repl_summary_t *summary);
/* Copied under lifecycle locks; no live context escapes to a view reader. */
typedef struct st_para_repl_lane_stat {
    uint32 source, destination, lane, channel, channels;
    uint64 thread_id;
    bool32 sending, connected, initialized, synchronous;
    uint64 generation, sequence, acknowledged, revision, published_revision;
    para_repl_pos_t durable;
    uint32 error_stage;
    int32 error_result;
    uint64 failure_count;
    int32 publish_result;
    uint64 publish_failures;
    uint32 repair_reason;
    uint64 primary_version, primary_sources, peer_sources, peer_finals;
    uint32 active_destination, peer_node, recovery_source;
    int32 recovery_result;
    bool32 source_final;
    uint64 peer_complete_frontier;
    para_repl_pos_t local_tail, sent, received;
    int32 local_flushed_lrc; /* Same repl_tail sample as local_tail, primary only. */
    uint64 inflight_bytes, ack_latency_us, applied_lsn, checkpoint_lsn, certified_lsn;
    int64 backlog_bytes; /* -1 when cuts belong to different generations */
    para_repl_pos_t primary_tail;
    uint64 source_lsn, sample_age_ms;
    int64 total_backlog_bytes, flush_lag_ms, replay_lag_ms;
    uint64 reuse_lsn, reuse_wait_ms;
    uint32 reuse_file;
} para_repl_lane_stat_t;
const char *para_repl_error_stage_name(uint32 stage);
const char *para_repl_repair_reason_name(uint32 reason);
bool32 para_repl_lane_stat(knl_session_t *session, uint32 index, para_repl_lane_stat_t *stat);
/* Cap primary archive cleanup by every enabled peer's durable all-lane certificate. */
uint64 para_repl_archive_limit(knl_session_t *session, uint64 checkpoint);
bool32 para_repl_archive_empty_consumed(knl_session_t *session, uint32 lane, uint32 rst_id, uint32 asn);
uint32 para_repl_protection_destinations(knl_session_t *session, uint32 quorum, uint32 *affirm);
status_t para_repl_wait_commit(knl_session_t *session);
bool32 para_repl_sender_replay_covers(lsnd_t *sender, uint64 lsn);
void para_repl_sender_lag(lsnd_t *sender, int64 *flush, int64 *replay);
status_t lsnd_para_send_control(lsnd_t *sender, cs_pipe_t *pipe, bool32 backup_current, uint64 applied_lsn);
status_t lsnd_para_receive_control(lsnd_t *sender, uint32 type, const char *body, uint32 size);
status_t lrcv_para_receive_control(lrcv_context_t *receiver, const rep_abr_req_t *request);
status_t lrcv_send_record_backupset(lrcv_context_t *receiver);
void para_repl_backup_trigger(knl_session_t *session);
status_t para_repl_backup_wait(knl_session_t *session);

lrcv_context_t *para_repl_receiver_alloc(knl_session_t *session);
status_t para_repl_receiver_open(knl_session_t *session);
bool32 para_repl_receiver_active(knl_session_t *session);
bool32 para_repl_receiver_needs_repair(knl_session_t *session);
void para_repl_receiver_set_timeout(knl_session_t *session, uint32 timeout);
lrcv_context_t *para_repl_receiver_find(knl_session_t *session);
status_t para_repl_receiver_proc(lrcv_context_t *receiver);
void para_repl_receiver_release(lrcv_context_t *receiver);
void para_repl_receiver_close(knl_session_t *session);

#ifdef __cplusplus
}
#endif
#endif
