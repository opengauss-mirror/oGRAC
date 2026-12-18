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

#ifdef __cplusplus
extern "C" {
#endif

/* Connection readiness is deliberately separate from durable redo readiness. */
#define PARA_REPL_CHANNEL_VERSION 8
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
} para_repl_identity_t;

typedef struct st_para_repl_channel_req {
    para_repl_identity_t identity;
    uint64 lane_mask;
    uint64 sequence;
    para_repl_range_t range;
    para_repl_pos_t next;
    uint32 operation;
    uint32 reserved;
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

typedef struct st_para_repl_channel_resp {
    para_repl_channel_req_t request;
    uint32 bound_count; /* bindings whose channel buffers have finished initialization */
    bool32 channels_ready;
    bool32 data_ready;
    uint32 reserved; /* repair reason only when result == PARA_REPL_NEED_REPAIR */
    para_repl_pos_t durable;
    uint32 result;
    uint32 padding;
    uint64 build_id; /* verified BUILD whose physical baseline answered QUERY */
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
typedef char para_repl_identity_size_check[(sizeof(para_repl_identity_t) == 88) ? 1 : -1];
typedef char para_repl_request_size_check[(sizeof(para_repl_channel_req_t) == 248) ? 1 : -1];
typedef char para_repl_response_size_check[(sizeof(para_repl_channel_resp_t) == 376) ? 1 : -1];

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
uint64 para_repl_receiver_sources(knl_session_t *session);

status_t para_repl_sender_start(knl_session_t *session, uint32 dest_idx, lsnd_t **sender);
void para_repl_sender_stop(lsnd_t *sender);
bool32 para_repl_sender_poll(lsnd_t *sender);
void para_repl_sender_reconnect(lsnd_t *sender);
const char *para_repl_sender_status(lsnd_t *sender);
const char *para_repl_error_stage_name(uint32 stage);
const char *para_repl_repair_reason_name(uint32 reason);
/* Cap primary archive cleanup by every enabled peer's durable all-lane certificate. */
uint64 para_repl_archive_limit(knl_session_t *session, uint64 checkpoint);
bool32 para_repl_archive_empty_consumed(knl_session_t *session, uint32 lane, uint32 rst_id, uint32 asn);
status_t para_repl_wait_commit(knl_session_t *session);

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
