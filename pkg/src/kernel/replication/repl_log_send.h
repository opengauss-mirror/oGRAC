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
 * repl_log_send.h
 *
 *
 * IDENTIFICATION
 * src/kernel/replication/repl_log_send.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef __REPL_LOG_SEND_H__
#define __REPL_LOG_SEND_H__

#include "cm_defs.h"
#include "cs_pipe.h"
#include "knl_log.h"
#include "repl_msg.h"
#include "knl_archive.h"
#include "knl_page.h"
#include "bak_common.h"
#include "knl_buffer_access.h"

#define REMAIN_BUFSZ(buf)       ((buf)->read_buf.buf_size - (buf)->write_pos)
#define INVALID_FILE_HANDLE     (-1)
#define INVALID_FLUSH_LAG       (-1)
#define ABR_MAX_TIMEOUT         3600
/*
 * Pipelined sync send: N independent slots so lgwr can enqueue the next batch
 * while log_sender is still draining earlier slots (avoids holding flush_lock
 * while waiting for a single send_buf to drain over the network).
 * The runtime slot count is configurable through parameter
 * _LSND_SEND_SLOT_NUM (default LSND_SEND_SLOT_DEFAULT, range 1..LSND_SEND_SLOT_MAX).
 * The array below is sized by the cap so the same ring code works for any N.
 * Dual-cluster deployments allocate these slots in addition to the async buffer.
 * Ordinary replication uses only the original lgwr-sized buffer at index 0.
 */
#define LSND_SEND_SLOT_DEFAULT  32
/* Index 0 is reserved for oversized/async I/O in dual-cluster mode. */
#define LSND_SEND_SLOT_MAX      63
/* Default capacity of one normal send ring slot (see g_lsnd_send_slot_size). */
#define LSND_SEND_SLOT_SIZE_DEFAULT  SIZE_M(1)

typedef enum en_lsnd_status {
    LSND_DISCONNECTED = 0,
    LSND_STATUS_QUERYING = 1,
    LSND_LOG_SHIFTING = 2,
} lsnd_status_e;

typedef struct st_lsnd_arch_file {
    uint32 source_file_id;
    int32 handle;
    uint32 asn;
    char file_name[OG_FILE_NAME_BUFFER_SIZE];
    uint32 block_size;
    uint64 write_pos;
} lsnd_arch_file_t;

typedef struct st_dest_info {
    uint32 attr_idx; // identify the index in all of LOG_ARCHIVE_DEST_n
    char local_host[OG_HOST_NAME_BUFFER_SIZE];
    char peer_host[OG_HOST_NAME_BUFFER_SIZE];
    uint16 peer_port;
    net_trans_mode_t sync_mode;
    arch_affirm_t affirm_mode;
    compress_algo_e compress_alg;
} dest_info_t;

typedef struct st_lsnd_bak_task {
    spinlock_t lock;
    rep_bak_task_t task;
    bak_record_t record;
} lsnd_bak_task_t;

typedef struct st_compress_ctx {
    ZSTD_CCtx *zstd_cctx;
    uint32 buf_size;
    aligned_buf_t compress_buf;
    uint32 data_size;
} compress_ctx;

typedef struct st_lsnd_abr_task_t {
    spinlock_t lock;
    uint16 lsnd_id;
    uint16 file;
    uint32 page;
    char *buf;
    uint32 buf_size;
    bool32 running;
    bool32 executing;
    bool32 succeeded;
    time_t timestamp;
    uint64 required_lsn; /* parallel ABR replay floor, retained across reconnects */
} lsnd_abr_task_t;

typedef struct st_lsnd {
    struct st_para_repl_send_group *para_group; /* NULL on the unchanged serial path */
    uint32 para_abr_sequence; /* channel-zero tag; reconnect before the legacy uint16 wire tag wraps */
    bool32 para_channels_ready; /* atomic diagnostic snapshot; never a durable ACK */
    bool32 para_needs_repair; /* atomic diagnostic; revalidated after reconnect/BUILD */
    spinlock_t lock;
    uint32 id;
    thread_t thread;
    volatile bool32 recv_error;   /* global ACK receiver hit a read error on this stream */
    uint32 pending_type;          /* non-ACK message read by ACK receiver, handled by sender */
    bool32 pending_ready;
    bool32 recv_paused;           /* ACK receiver must not read this stream until pending is handled */
    cm_thread_cond_t cond;
    cs_pipe_t pipe;
    log_point_t send_point;
    log_point_t last_put_point;
    log_point_t peer_flush_point;
    log_point_t peer_contflush_point;
    uint64 peer_redo_build_id;
    log_point_t peer_build_flush_point;
    log_point_t peer_rcy_point;
    uint64 peer_replay_lsn;
    uint32 peer_node_id;
    uint32 last_recv_msg_size;
    knl_scn_t peer_flush_scn;
    knl_scn_t peer_current_scn;
    /*
     * Ordinary replication uses only slot 0, with send_slot_num == 0.
     * Dual-cluster SYNC live copy uses slots 1..N; async/file-read/query uses
     * slot 0 after reset. send_prod/send_cons are ring indices in [0, N).
     */
    rep_buffer_t send_bufs[LSND_SEND_SLOT_MAX + 1];
    /*
     * Oversized-batch buffer: a single redo batch larger than one normal
     * ring slot is staged here (only when the ring is empty) and sent by the
     * sender before any later batch may be enqueued, preserving order.
     * send_bufs[0].read_buf hosts both this buffer and the async file-read
     * buffer (they are never used concurrently).
     */
    volatile uint32 big_len;   /* bytes staged in big_buf; 0 = none */
    volatile uint32 send_prod;
    volatile uint32 send_cons;
    uint32 send_slot_num;       /* 0: legacy single buffer; otherwise dual-cluster ring size */
    compress_ctx c_ctx;
    rep_buffer_t recv_buf;
    char *extra_head;       // only for async log send: rep_msg_header_t + rep_batch_req_t)
    uint32 header_size;     // sizeof(rep_msg_header_t) + sizeof(rep_batch_req_t)
    cs_packet_t recv_pack;  // only for login
    cs_packet_t send_pack;  // only for login
    knl_session_t *session;
    volatile lsnd_status_e status;
    rep_state_t state;
    dest_info_t dest_info;
    uint32 timeout;
    bool32 flush_completed;
    bool32 in_async;
    volatile bool32 tmp_async;
    time_t last_send_time;
    date_t last_heartbeat_us;
    time_t last_recv_time;
    int32 log_handle[OG_MAX_LOG_FILES];
    lsnd_arch_file_t arch_file;
    int32 last_read_file_id;
    uint32 last_read_asn;
    bool32 resetid_changed_reconnect;
    bool32 host_changed_reconnect;
    bool32 is_deferred;  // if true, this log sender will be closed
    uint32 active_dest_idx; // runtime endpoint; attr_idx remains the preferred destination slot
    time_t last_route_probe_time;
    uint32 route_failover_count;
    bool32 route_retry_pending;
    uint32 route_target_node_id;
    uint32 route_target_cluster_epoch;
    uint64 route_target_alive_bitmap;
    uint64 route_target_view_version;
    /* Local temporary exclusions for the current route view, never RC membership state. */
    uint64 route_failed_node_bitmap;
    uint32 route_failed_cluster_epoch;
    uint64 route_failed_alive_bitmap;
    uint64 route_failed_view_version;
    time_t route_failed_expire_time;
    /* Stable member-view copy reported by the connected standby. */
    uint64 peer_stable_bitmap;
    uint32 peer_cluster_epoch;
    uint64 peer_view_version;
    volatile uint32 peer_view_generation;
    volatile bool32 peer_view_stable;
    volatile bool32 rebalance_pending;
    uint32 rebalance_previous_dest;
    uint32 rebalance_previous_node;
    time_t last_rebalance_check_time;
    uint32 route_rebalance_count;
    lsnd_abr_task_t abr_task;
    lsnd_bak_task_t bak_task;
    bool32 peer_is_building;
    volatile bool32 is_disable;
    log_point_t wait_point;
    bool32 notify_repair; // if true, primary will notify standby to set need repair
    bool32 cluster_switch; // this lsnd carries the cluster switchover handshake
    uint64 cluster_switch_id; // identifies its request when coordination is forwarded
    uint64 cluster_switch_remote_id; // standby operation carried by this connection
    uint32 cluster_switch_epoch;
    /*
     * Gap catch-up mode: after connect the sender must read historical redo from
     * log files/archives until send_point reaches curr_point.  While active,
     * SYNC copy_batch is disabled so live tail cannot jump ahead of history.
     */
    bool32 catchup_mode;
} lsnd_t;

typedef struct st_lsnd_context {
    latch_t latch;
    uint16 standby_num;
    uint16 est_standby_num;
    uint16 est_sync_standby_num;
    uint16 affirm_standy_num; // all the standby set with sync & affirm
    uint16 est_affirm_standy_num; // established standby set with sync & affirm
    uint32 quorum_any;
    lsnd_t *lsnd[OG_MAX_PHYSICAL_STANDBY];
    cm_thread_eventfd_t eventfd;
    thread_t recv_thread;       /* global ACK receiver */
    bool32 recv_thread_started;
} lsnd_context_t;

static void inline lsnd_eventfd_init(lsnd_context_t *ogx)
{
    ogx->eventfd.efd = -1;
    ogx->eventfd.epfd = -1;
}

status_t lsnd_init(knl_session_t *session);
void lsnd_close_disabled_thread(knl_session_t *session);
void lsnd_close_all_thread(knl_session_t *session);

void lsnd_wait(knl_session_t *session, uint64 curr_lfn, uint64 *quorum_lfn);
void lsnd_flush_log(knl_session_t *session, log_context_t *redo_ctx, log_file_t *file, log_batch_t *batch);

status_t lsnd_open_specified_logfile(knl_session_t *session, uint32 slot);
void lsnd_close_specified_logfile(knl_session_t *session, uint32 slot);
void lsnd_get_min_contflush_point(lsnd_context_t *ogx, log_point_t *cont_point);
void lsnd_get_max_flush_point(knl_session_t *session, log_point_t *max_flush_point, bool32 need_lock);
void lsnd_mark_reconnect(knl_session_t *session, bool32 resetid_changed, bool32 host_changed);
void lsnd_schedule_rebalance(knl_session_t *session);
void lsnd_get_sync_info(knl_session_t *session, ha_sync_info_t *ha_sync_info);
void lsnd_reset_state(knl_session_t *session);
status_t lsnd_reject_cluster_switch(knl_session_t *session, uint64 request_id);
void lsnd_trigger_task_response(knl_session_t *session, uint32 lsnd_id, bool32 failed);

status_t lsnd_check_protection_standby_num(knl_session_t *session);

#endif
