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
 * repl_log_recv.h
 *
 *
 * IDENTIFICATION
 * src/kernel/replication/repl_log_recv.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef __REPL_LOG_RECV_H__
#define __REPL_LOG_RECV_H__

#include "cm_defs.h"
#include "cm_thread.h"
#include "cs_pipe.h"
#include "knl_log.h"
#include "knl_session.h"
#include "knl_database.h"
#include "repl_msg.h"
#include "knl_archive.h"
#include "redo_mailbox.h"
#include "zstd.h"

status_t lrcv_build_handoff(knl_session_t *session);
status_t lrcv_switchover_handoff(knl_session_t *session);

#define LRCV_LOG_POINT_ON_PRE_FILE(pt, file_head)                        \
    ((pt).rst_id < (file_head).rst_id ||                                \
    ((pt).rst_id == (file_head).rst_id && (pt).asn < (file_head).asn))

#define LRCV_LOG_POINT_ON_CURR_FILE(pt, file_head)                       \
    ((pt).rst_id == (file_head).rst_id && (pt).asn == (file_head).asn)

#define LRCV_LOG_POINT_ON_POST_FILE(pt, file_head)                       \
    ((pt).rst_id > (file_head).rst_id || ((pt).rst_id == (file_head).rst_id && (pt).asn > (file_head).asn))

#define LRCV_RECV_INTERVAL   100
/* Upper bound of pending-ACK array; the live batch threshold is a runtime
 * variable (g_lrcv_pend_ack_max) so tests can sweep 8..2048 via gdb without
 * rebuilding/restarting the standby for every value. */
#define LRCV_PEND_ACK_MAX    2048

typedef enum en_lrcv_status {
    LRCV_DISCONNECTED = 0,
    LRCV_PREPARE = 1,
    LRCV_READY = 2,
    LRCV_NEED_REPAIR = 3,
    LRCV_DETACHED = 4, // stream is removed/disabled
} lrcv_status_t;

typedef enum en_peer_role {
    PEER_UNKNOWN = 0,
    PEER_PRIMARY = 1,
    PEER_STANDBY = 2,
} peer_role_t;

typedef struct st_decompress_ctx {
    ZSTD_DCtx *zstd_dctx;
    uint32 buf_size;
    aligned_buf_t compressed_buf;
    uint32 data_size;
} decompress_ctx;

typedef struct st_log_switch_wait_info {
    log_point_t wait_point;
    log_point_t resume_point;
    uint32 file_id;
    bool32 waiting;
    bool32 resume_pending;
} log_switch_wait_info_t;

typedef struct st_lrcv_context {
    struct st_para_repl_receiver *para_channel; /* connection state, not a serial redo stream */
    spinlock_t lock;
    uint32 sid;
    thread_t thread;
    cs_pipe_t *pipe;
    cs_packet_t *recv_pack;
    cs_packet_t *send_pack;
    knl_session_t *session;
    rep_msg_header_t header;  // used to receive message header
    rep_buffer_t extend_buf;  // used to receive message body
    decompress_ctx d_ctx;
    rep_buffer_t recv_buf;    // used to receive log batch only
    rep_buffer_t send_buf;    // used to send message
    log_point_t pend_point[LRCV_PEND_ACK_MAX];
    knl_scn_t pend_scn[LRCV_PEND_ACK_MAX];
    uint32 pend_cnt;
    log_point_t flush_point;
    log_point_t continuous_point;
    log_point_t contflush_point;
    log_point_t primary_curr_point;
    uint32 timeout;
    lrcv_status_t status;
    reset_log_t primary_resetlog;
    rep_state_t state;
    uint16 peer_repl_port;
    peer_role_t peer_role;
    volatile bool32 role_spec_building;
    bool32 reconnected;
    knl_scn_t flush_scn;
    rep_bak_task_t task;
    bool32 is_building;
    log_switch_wait_info_t wait_info;
    uint32 dbid;
    uint32 reset_asn;
    bool32 host_changed;
    char primary_host[OG_HOST_NAME_BUFFER_SIZE]; // node is connected by this host
    knl_scn_t primary_reset_log_scn;
    /* ---- redo stream identity (N-to-M replication) ---- */
    uint32 src_dbid;      // bound stream database id
    uint32 src_node_id;   // bound stream node id (slot in the same space as cluster node_id)
    bool32 stream_bound;  // true after REP_QUERY_STATUS_REQ binds this context to a stream
    bool32 peer_supports_route;
    volatile bool32 taken_over; // set when a newer connection preempts this context's stream
    bool32 failover_frozen; /* receiver acknowledged a durable message boundary */
    /* ---- per-stream log file group state ---- */
    logfile_set_t *file_set; // LOGFILE_SET(session, src_node_id), set when stream is bound
    logfile_set_t *private_file_set;
    log_file_ctrl_t *private_controls;
    struct st_dtc_node_ctrl *private_node_ctrl;
    redo_mb_snapshot_t *mailbox;
    void *mailbox_writer;
    log_point_t durable_point;
    latch_t publish_latch;
    thread_t publish_thread;
    volatile bool32 publish_running;
    bool32 rotation_pending;
    bool32 file_quiesced;
    bool32 file_drained;
    uint64 publish_revision;
    uint64 published_revision;
    log_point_t traced_publish_point;  // protected by publish_latch
    uint64 unpublished_bytes;
    date_t publish_dirty_time;
    spinlock_t stream_lock;  // protects per-stream log file state
    uint16 stream_curr_file;
    uint16 stream_active_file;
    uint32 stream_logfile_hwm;
    uint64 stream_free_size;
    uint64 stream_flushed_lfn; // latest durably received batch lfn of this stream
    uint64 storage_generation; // token of the source's current log-file writer (knl_redo_source)
    uint64 stream_file_last_lfn[OG_MAX_LOG_FILES];
    log_point_t stream_curr_point; // per-stream standby current point
    bool32 terminal;           // source terminated (cluster demote confirmed): barrier treats it as drained
    int32 stream_handle[OG_MAX_LOG_FILES]; // per-stream log file handles (remote streams only)
    /* ---- async redo write pipeline: double buffer + dedicated writer thread ---- */
    spinlock_t wlock;          // protects the block handoff state below
    volatile bool32 writer_run;    // writer thread should keep running
    volatile bool32 wblock_submit; // a filled block is waiting for the writer
    thread_t writer_thread;
    uint32 wblk_size;          // aligned capacity of a single block
    aligned_buf_t wbuf[2];     // two aligned blocks (double buffer)
    uint32 wfill;              // bytes used in the filling block
    uint32 wfill_idx;          // index of the block being filled (0/1)
    uint32 wsub_idx;           // index of the block handed to the writer; 2 == none
    uint32 wsub_bytes;         // bytes of the submitted block
    uint64 wsub_end_lfn;       // last batch lfn of the submitted block
    knl_scn_t wsub_first_scn;  // scn of the first batch in the submitted block
    uint64 wsub_first_lsn;
    knl_scn_t wsub_end_scn;    // scn of the last batch in the submitted block
    uint64 wfill_end_lfn;      // last batch lfn appended into the filling block
    knl_scn_t wfill_first_scn; // scn of the first batch in the filling block
    uint64 wfill_first_lsn;
    knl_scn_t wfill_end_scn;   // scn of the last batch in the filling block
    uint64 wfill_start_pos;    // source-coordinate file offset for the first buffered batch
    /* ---- [RST-DIAG] async-writer placement probes (hole localization) ----
     *
     * The writer resolves its target file and offset when it drains the
     * submitted block, not when the block was filled.  These fields record
     * where the block belonged at submit time so the writer can detect that it
     * is about to write into a different file / position (file rotation or
     * file reset happening while a block is in flight), which would leave a
     * byte-level hole inside a redo file.  wdiag_prev_end additionally proves
     * whether successive blocks land back-to-back.
     */
    uint16 wsub_file_id;       // file id the submitted block belongs to
    uint64 wsub_write_pos;     // that file's head write_pos at submit time
    uint16 wfill_file_id;      // file id of the FIRST batch in the filling block
    uint16 wdiag_file_id;      // file of wdiag_prev_end (for per-file continuity checks)
    uint64 wdiag_prev_end;     // end offset of the last block written by the writer
    uint64 wdiag_blocks;       // blocks written since the writer started
} lrcv_context_t;

/*
 * Multi-stream log receiver manager.
 *
 * A standby node can accept multiple redo streams (one per source primary node).
 * Each stream is identified by (src_dbid, src_node_id) and is stored in the
 * per-node log file group LOGFILE_SET(session, src_node_id), reusing the
 * cluster per-node recovery/archiving machinery.
 *
 * The array index is only a connection-pool slot.  Callers must resolve the
 * stream by purpose: lrcv_get_local_stream() for the local redo stream,
 * lrcv_get_stream() for a specified source node, or an explicit all-stream
 * iteration for cluster-wide state.
 */
typedef struct st_lrcv_mgr {
    struct st_para_repl_recv_mgr *para_channels;
    bool32 para_closed; /* admission stays closed after pool teardown, until explicit listener restart */
    spinlock_t lock;
    latch_t bind_latch[OG_MAX_INSTANCES]; // serialize each source's bind transaction
    uint32 stream_count; // number of slots ever claimed (diagnostics)
    /*
     * Bitmask of nodes that currently have a bound redo stream.  Maintained
     * under mgr->lock at bind/unbind.  capture uses it as a lock-free fast
     * path hint to skip the per-batch lock in steady-state replay: while a
     * stream is bound the captured point is never consumed, so updating it
     * only wastes a global spinlock acquisition on the hot replay path.
     * A stale read is benign in both directions (extra lock, or a skipped
     * update that would not be used).
     */
    uint64 bound_mask;
    lrcv_context_t streams[OG_MAX_INSTANCES];
} lrcv_mgr_t;

status_t lrcv_proc(lrcv_context_t *lrcv);
status_t lrcv_process_route_probe(lrcv_context_t *lrcv, uint32 type, const rep_route_probe_req_t *req);
status_t lrcv_process_route_probe_with_buffer(lrcv_context_t *lrcv, uint32 type,
    const rep_route_probe_req_t *req, char *response_buffer);
status_t lrcv_get_primary_server(knl_session_t *session, int32 retry_count, char *host,
    uint32 host_buf_size, uint16 *port);
status_t lrcv_buf_alloc(knl_session_t *session, lrcv_context_t *lrcv);
void lrcv_close(knl_session_t *session);
void lrcv_async_writer_stop(lrcv_context_t *lrcv);
status_t lrcv_file_quiesce(lrcv_context_t *lrcv, bool32 seal);
bool32 lrcv_switchover_enabled(knl_session_t *session);

void lrcv_trigger_backup_task(knl_session_t *session);
status_t lrcv_wait_task_process(knl_session_t *session);
void lrcv_wait_status_prepared(knl_session_t *session);
void lrcv_reset_primary_host(knl_session_t *session);
void lrcv_clear_needrepair_for_failover(knl_session_t *session);
lrcv_context_t *lrcv_get_stream(knl_session_t *session, uint32 src_node_id);
lrcv_context_t *lrcv_get_local_stream(knl_session_t *session);
bool32 lrcv_async_write_enabled(void);
bool32 lrcv_has_active_session(knl_session_t *session);
bool32 lrcv_has_status(knl_session_t *session, lrcv_status_t status);
bool32 lrcv_has_state(knl_session_t *session, rep_state_t state);
bool32 lrcv_has_unready_stream(knl_session_t *session);
void lrcv_set_reconnected(knl_session_t *session, bool32 reconnected);
void lrcv_set_timeout(knl_session_t *session, uint32 timeout);
void lrcv_close_stream_files(lrcv_context_t *lrcv);
status_t lrcv_failover_freeze(knl_session_t *session);

#endif
