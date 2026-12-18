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

#ifdef __cplusplus
extern "C" {
#endif

/* Connection readiness is deliberately separate from durable redo readiness. */
#define PARA_REPL_CHANNEL_VERSION 2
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
} para_repl_identity_t;

typedef struct st_para_repl_channel_req {
    para_repl_identity_t identity;
    uint64 lane_mask;
    uint64 sequence;
} para_repl_channel_req_t;

typedef struct st_para_repl_channel_resp {
    para_repl_channel_req_t request;
    uint32 bound_count; /* bindings whose channel buffers have finished initialization */
    bool32 channels_ready;
    bool32 data_ready;
    uint32 reserved;
} para_repl_channel_resp_t;

/* Keep the new fixed-size wire layout independent of runtime context changes. */
typedef char para_repl_identity_size_check[(sizeof(para_repl_identity_t) == 72) ? 1 : -1];
typedef char para_repl_request_size_check[(sizeof(para_repl_channel_req_t) == 88) ? 1 : -1];
typedef char para_repl_response_size_check[(sizeof(para_repl_channel_resp_t) == 104) ? 1 : -1];

status_t para_repl_sender_start(knl_session_t *session, uint32 dest_idx, lsnd_t **sender);
void para_repl_sender_stop(lsnd_t *sender);
void para_repl_sender_poll(lsnd_t *sender);
void para_repl_sender_reconnect(lsnd_t *sender);
const char *para_repl_sender_status(lsnd_t *sender);

lrcv_context_t *para_repl_receiver_alloc(knl_session_t *session);
status_t para_repl_receiver_open(knl_session_t *session);
bool32 para_repl_receiver_active(knl_session_t *session);
void para_repl_receiver_set_timeout(knl_session_t *session, uint32 timeout);
lrcv_context_t *para_repl_receiver_find(knl_session_t *session);
status_t para_repl_receiver_proc(lrcv_context_t *receiver);
void para_repl_receiver_release(lrcv_context_t *receiver);
void para_repl_receiver_close(knl_session_t *session);

#ifdef __cplusplus
}
#endif
#endif
