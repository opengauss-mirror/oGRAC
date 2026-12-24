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
 * knl_redo_source.h
 *
 *
 * IDENTIFICATION
 * src/kernel/persist/knl_redo_source.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef __KNL_REDO_SOURCE_H__
#define __KNL_REDO_SOURCE_H__

#include "knl_log.h"
#include "cm_spinlock.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct st_redo_frontier {
    uint64 frontier_lsn;
    bool32 frontier_valid;
    uint32 reserved;
    uint64 publication_sequence;
    uint64 owner_epoch;
    uint64 configuration;
    bool32 present;
    bool32 waiting_reuse;
    log_point_t receive_end;
    log_point_t covered_point;
} redo_frontier_t;

typedef struct st_redo_frontier_snapshot {
    uint32 cluster_epoch;
    uint64 sequence;
    uint64 runtime_id;
    redo_frontier_t sources[OG_MAX_INSTANCES];
} redo_frontier_snapshot_t;

typedef struct st_redo_replay_identity {
    uint64 runtime_id;
    uint64 owner_epoch;
    uint64 configuration;
} redo_replay_identity_t;

typedef struct st_redo_source_state {
    bool32 writer_active;
    uint32 writer_refs;
    bool32 writer_synced;
    bool32 writer_reserved;
    bool32 writer_lock_local;
    uint64 file_generation;
    uint64 writer_runtime_id;
    uint32 writer_epoch;
    uint64 final_generation;
    uint32 final_epoch;
    bool32 requires_drain;
    bool32 writer_drained;
    bool32 rotation_blocked;
} redo_source_state_t;

typedef struct st_para_publication_stat {
    uint64 certified_lsn;
    uint32 lane, reason;
} para_publication_stat_t;

typedef struct st_redo_source_context {
    spinlock_t lock;
    spinlock_t file_lock[OG_MAX_INSTANCES];
    latch_t read_latch[OG_MAX_INSTANCES];
    log_point_t read_floor[OG_MAX_INSTANCES];
    uint64 consumer_sequence[OG_MAX_INSTANCES];
    uint64 para_live_sources; /* atomic cache of validated persistent parallel mailboxes */
    uint64 para_final_version[OG_MAX_INSTANCES];
    uint64 para_cache_sequence[OG_MAX_INSTANCES];
    /* Validated mailbox data for views only. Keep separate from pending repair retries. */
    para_publication_stat_t para_view[OG_MAX_INSTANCES];
    date_t para_cache_time;
    uint64 para_complete_frontier;
    uint64 para_primary_view;
    uint64 para_repair_sources;
    uint64 para_applied_lsn[OG_MAX_INSTANCES];
    uint64 para_checkpoint_lsn[OG_MAX_INSTANCES];
    struct {
        uint64 owner, build;
        uint32 lane, reason;
    } para_damage[OG_MAX_INSTANCES]; /* ctx->lock; retry a repair publication after transient control-file I/O */
    uint64 consumer_file_generation[OG_MAX_INSTANCES][OG_MAX_LOG_FILES];
    bool32 consumer_layout_dirty[OG_MAX_INSTANCES];
    latch_t consumer_latch;
    /* Separate from consumer/read latches: merge may wait for checkpoint I/O. */
    latch_t mailbox_merge_latch;
    bool32 mailbox_merge_paused;
    latch_t publisher_latch[OG_MAX_INSTANCES];
    date_t reuse_checkpoint_time;
    drlock_t writer_lock[OG_MAX_INSTANCES];
    drlatch_t recovery_lrp_latch[OG_MAX_INSTANCES];
    drlatch_t para_publication_latch[OG_MAX_INSTANCES];
    spinlock_t replay_lock;
    redo_replay_identity_t replay_identity[OG_MAX_INSTANCES];
    log_point_t replay_valid_end[OG_MAX_INSTANCES];
    log_point_t admitted_replay[OG_MAX_INSTANCES];
    redo_source_state_t sources[OG_MAX_INSTANCES];
    date_t final_retry_time;
    volatile uint64 pending_final_mask;
    bool32 runtime_prepared;
    bool32 files_ready;
    bool32 handoff_in_progress;
} redo_source_context_t;

bool32 redo_source_uses_recovery_lrp(knl_session_t *session);

void redo_source_init(knl_session_t *session);
bool32 redo_source_writer_active(knl_session_t *session, uint32 node_id);
bool32 redo_source_writer_synced(knl_session_t *session, uint32 node_id);
uint64 redo_source_writer_generation(knl_session_t *session, uint32 node_id);
status_t redo_source_mark_writer_synced(knl_session_t *session, uint32 node_id, uint64 generation, uint64 lsn);
bool32 redo_source_rotation_blocked(knl_session_t *session, uint32 node_id);
void redo_source_set_rotation_blocked(knl_session_t *session, uint32 node_id, bool32 blocked);
status_t redo_source_begin_write(knl_session_t *session, uint32 node_id, uint64 *generation);
status_t redo_source_begin_write_handoff(knl_session_t *session, uint32 node_id, uint64 *generation);
status_t redo_source_begin_write_switchover(knl_session_t *session, uint32 node_id, uint64 *generation);
status_t redo_source_ensure_writer(knl_session_t *session, uint32 node_id, uint64 generation);
void redo_source_end_write(knl_session_t *session, uint32 node_id, uint64 generation);
void redo_source_set_drained(knl_session_t *session, uint32 node_id, uint64 generation, bool32 drained);
status_t redo_source_finish_write(knl_session_t *session, uint32 node_id, uint64 generation, bool32 final);
status_t redo_source_retry_final_frontiers(knl_session_t *session);
void redo_source_lock_files(knl_session_t *session, uint32 node_id);
void redo_source_unlock_files(knl_session_t *session, uint32 node_id);
status_t redo_source_enter_read(knl_session_t *session, uint32 node_id, const log_point_t *point);
void redo_source_leave_read(knl_session_t *session, uint32 node_id);
status_t redo_source_checkpoint_lock(knl_session_t *session, uint32 node_id, const log_point_t *point);
void redo_source_checkpoint_unlock(knl_session_t *session, uint32 node_id);
void redo_source_install_file_head(knl_session_t *session, uint32 node_id, log_file_t *file,
                                   const log_file_head_t *head);


status_t redo_source_reset_frontiers(knl_session_t *session);
status_t redo_source_prepare_replay(knl_session_t *session, bool32 takeover);
status_t redo_source_publish_frontier(knl_session_t *session, uint32 node_id, uint64 lsn, bool32 valid);
/* Approved switchover only: reuse FINAL, or finish after the receiver drains.
 * OG_EAGAIN means the current writer/publication is still in progress. */
status_t redo_source_try_finish_switchover(knl_session_t *session, uint32 node_id);
status_t redo_source_publish_writer_frontier(knl_session_t *session, uint32 node_id, uint64 generation,
                                             uint64 lsn, bool32 valid);
/* Read a validated, coherent page without touching any consumer state. */
status_t redo_source_read_frontiers(knl_session_t *session, redo_frontier_snapshot_t *snapshot);
struct st_logfile_set;
status_t redo_source_publish_layout(knl_session_t *session, uint32 node_id, uint64 generation,
    struct st_logfile_set *files, uint32 current, uint32 active, const log_point_t *receive, const uint64 *last_lfn);
status_t redo_source_publish_switchover_layout(knl_session_t *session, uint32 node_id, uint64 generation,
    struct st_logfile_set *files, uint32 current, uint32 active, const log_point_t *receive, const uint64 *last_lfn);

#ifdef __cplusplus
}
#endif
#endif
