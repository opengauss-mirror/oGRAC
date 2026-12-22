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
#ifndef __REPL_PARA_STORE_H__
#define __REPL_PARA_STORE_H__

#include "repl_para_stream.h"
#include "knl_redo_mailbox.h"

typedef struct st_para_repl_reuse_wait {
    para_repl_pos_t next;
    uint64 target_lsn;
    date_t since;
} para_repl_reuse_wait_t;

typedef struct st_para_repl_store {
    const para_repl_layout_t *layout;
    uint64 writer_generation;
    int32 handles[OG_MAX_LOG_FILES];
    log_file_head_t heads[CPU_SEG_MAX_NUM];
    uint64 head_flushed_wpos[CPU_SEG_MAX_NUM];
    /* Aligned scratch only; one writer owns a lane for the store lifetime. */
    aligned_buf_t head_blocks[CPU_SEG_MAX_NUM];
    para_repl_lane_progress_t lanes[CPU_SEG_MAX_NUM];
    bool32 initialized[CPU_SEG_MAX_NUM];
    uint32 failure_stage[CPU_SEG_MAX_NUM]; /* written only by the lane's IO worker */
    uint32 repair_reason[CPU_SEG_MAX_NUM]; /* local durable-state validation only */
    para_repl_reuse_wait_t reuse_wait[CPU_SEG_MAX_NUM]; /* protected by metadata_lock */
    date_t last_reuse_trigger;
    spinlock_t metadata_lock;
    latch_t publication_latch;
    redo_mb_snapshot_t *mailbox;
    redo_mb_snapshot_t *recovery;
    uint64 initialized_mask;
    uint64 revision;
    uint64 published_revision;
    uint64 published_frontier;
    uint64 published_final_view;
    uint64 barrier_id;
    uint64 barrier_lsn;
    uint64 barrier_mask;
    para_repl_pos_t barrier_cuts[CPU_SEG_MAX_NUM];
} para_repl_store_t;

status_t para_repl_store_open(knl_session_t *session, const para_repl_layout_t *layout,
    para_repl_store_t **store);
void para_repl_store_close(knl_session_t *session, para_repl_store_t **store);
status_t para_repl_store_query(knl_session_t *session, para_repl_store_t *store, uint32 lane,
    para_repl_pos_t *position);
status_t para_repl_store_repair(knl_session_t *session, para_repl_store_t *store, uint32 lane);
status_t para_repl_store_append(knl_session_t *session, para_repl_store_t *store,
    const para_repl_range_t *const *ranges, uint32 count, const char *payload, uint32 size, para_repl_pos_t *durable);
status_t para_repl_store_switch(knl_session_t *session, para_repl_store_t *store, uint32 lane,
    const para_repl_pos_t *sealed, const para_repl_pos_t *next, uint64 *reuse_lsn);
/* Source reads are bounded by the post-sync cut and limit. Grow the caller-owned
 * buffer until a complete aligned frame fits; a missing generation is never skipped. */
status_t para_repl_source_read(knl_session_t *session, const para_repl_layout_t *layout,
    para_repl_range_t *range, aligned_buf_t *payload, uint32 *capacity, uint64 limit,
    bool32 *sealed, para_repl_pos_t *next);
status_t para_repl_store_publish(knl_session_t *session, para_repl_store_t *store);
status_t para_repl_store_barrier(knl_session_t *session, para_repl_store_t *store,
    uint32 lane, uint64 id, uint64 lsn, const para_repl_pos_t *cut);
status_t para_repl_source_seed(knl_session_t *session, const para_repl_layout_t *layout);
status_t para_repl_cascade_snapshot(knl_session_t *session, const para_repl_layout_t *layout,
    redo_mb_snapshot_t *snapshot, para_repl_pos_t *cuts);
void para_repl_source_capture(knl_session_t *session, const para_repl_layout_t *layout, uint64 *lsn, int32 *targets);
status_t para_repl_source_certify(knl_session_t *session, uint64 lsn);
status_t para_repl_source_prefix(knl_session_t *session, const para_repl_layout_t *layout,
    const para_repl_pos_t *received, const para_repl_pos_t *ends, uint64 ceiling, uint64 *safe,
    status_t (*poll)(void *), void *argument);
status_t para_repl_source_prefix_checked(knl_session_t *session, const para_repl_layout_t *layout,
    const para_repl_pos_t *received, const para_repl_pos_t *ends, uint64 ceiling, uint64 *safe,
    status_t (*poll)(void *), void *argument, uint32 *failed_lane);
status_t para_repl_source_backlog(knl_session_t *session, const para_repl_layout_t *layout, uint32 lane,
    const para_repl_pos_t *begin, const para_repl_pos_t *end, uint64 *bytes);
status_t para_repl_flush_lane_head(knl_session_t *session, para_repl_store_t *store, uint32 lane);
status_t para_repl_restore_head(knl_session_t *session, uint32 source, uint32 file_id,
    const redo_mb_snapshot_t *snapshot, int32 handle, log_file_head_t *head);
#endif
