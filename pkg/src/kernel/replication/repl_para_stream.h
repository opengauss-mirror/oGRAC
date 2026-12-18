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
#ifndef __REPL_PARA_STREAM_H__
#define __REPL_PARA_STREAM_H__

#include "repl_para_layout.h"
#define PARA_REPL_MAX_PAYLOAD SIZE_M(64)

/* Diagnostic stages, not persistence or repair-state decisions. */
typedef enum en_para_repl_error_stage {
    PARA_REPL_ERROR_NONE = 0,
    PARA_REPL_ERROR_CONNECT,
    PARA_REPL_ERROR_TRANSFER,
    PARA_REPL_ERROR_ACK,
    PARA_REPL_ERROR_QUERY,
    PARA_REPL_ERROR_PAYLOAD,
    PARA_REPL_ERROR_CONTINUITY,
    PARA_REPL_ERROR_IO,
    PARA_REPL_ERROR_SWITCH,
    PARA_REPL_ERROR_BARRIER
} para_repl_error_stage_t;

/* Only local durable-state evidence may produce these reasons. Wire CRC,
 * transport, allocation and device I/O errors remain retryable. */
typedef enum en_para_repl_repair_reason {
    PARA_REPL_REPAIR_NONE = 0,
    PARA_REPL_REPAIR_COMMITTED_LOST,
    PARA_REPL_REPAIR_NO_BASELINE,
    PARA_REPL_REPAIR_INVALID_BASELINE,
    PARA_REPL_REPAIR_DUPLICATE_GENERATION,
    PARA_REPL_REPAIR_ARCHIVE_LOST,
    PARA_REPL_REPAIR_REPLAY_CORRUPT,
    PARA_REPL_REPAIR_SOURCE_CORRUPT,
    PARA_REPL_REPAIR_REASON_COUNT
} para_repl_repair_reason_t;
/* A required retired source generation has no online or archived copy. */
#define PARA_REPL_SOURCE_LOST 1001
#define PARA_REPL_SOURCE_CORRUPT 1002
/* Valid groups were read, but no complete aligned frame fits this window. */
#define PARA_REPL_SOURCE_NEED_MORE 1003
#define PARA_REPL_REPAIR_LANE_OFFSET 16u
#define PARA_REPL_REPAIR_REASON_OFFSET 20u
/* Parallel digest: signature[0:8], lanes[8:12], repair[16:24], reuse demand[24:32]. */
#define PARA_REPL_REUSE_LSN_OFFSET 24u

#ifdef __cplusplus
extern "C" {
#endif

/* All endpoints are exclusive byte offsets. Scope/history belongs to the channel group. */
typedef struct st_para_repl_range {
    para_repl_pos_t start;
    uint32 lane;
    uint32 bytes;
    uint32 checksum;
    uint32 reserved;
} para_repl_range_t;

/* Validate physical group format, without inventing an LSN or LRC ordering. */
status_t para_repl_validate_payload(const para_repl_layout_t *layout, const para_repl_range_t *range,
    const char *payload, uint32 size, uint64 *max_lsn);
/* Select a complete aligned prefix from a bounded disk read; never skip corrupt groups. */
/* NEED_MORE requires a larger window, not a repair decision. */
status_t para_repl_frame_prefix(const para_repl_layout_t *layout, para_repl_range_t *range,
    const char *payload, uint32 available, uint32 *bytes);
status_t para_repl_grow_buffer(aligned_buf_t *buffer, uint32 *capacity);
status_t para_repl_payload_bounds(const para_repl_layout_t *layout, const para_repl_range_t *range,
    const char *payload, uint32 size, uint64 *lowest, uint64 *highest);
/* Recovery stops at the first invalid suffix; the caller enforces its published durable floor. */
status_t para_repl_recovery_prefix(const para_repl_layout_t *layout, para_repl_range_t *range,
    const char *payload, uint32 available, uint32 *bytes);

/* The caller installs a trusted BUILD/recovery baseline before accepting ranges. */
typedef struct st_para_repl_lane_progress {
    para_repl_pos_t received;
    para_repl_pos_t durable;
} para_repl_lane_progress_t;

status_t para_repl_accept_range(const para_repl_layout_t *layout, uint32 lane,
    para_repl_lane_progress_t *progress, const para_repl_range_t *range);
status_t para_repl_commit_range(const para_repl_layout_t *layout, uint32 lane,
    para_repl_lane_progress_t *progress, const para_repl_pos_t *end);
status_t para_repl_switch_lane(const para_repl_layout_t *layout, uint32 lane,
    para_repl_lane_progress_t *progress, const para_repl_pos_t *sealed_end, const para_repl_pos_t *next);

/* Transport reconnection never carries uncommitted receive progress forward. */
void para_repl_rewind_uncommitted(para_repl_lane_progress_t *progress);

/* Later ASNs cover earlier cuts only on a lane whose transitions were validated. */
bool32 para_repl_cut_covered(const para_repl_layout_t *layout, uint32 lane,
    const para_repl_pos_t *durable, const para_repl_pos_t *cut);
bool32 para_repl_barrier_covered(const para_repl_layout_t *layout,
    const para_repl_lane_progress_t *lanes, const para_repl_pos_t *cuts, uint64 lane_mask);

#ifdef __cplusplus
}
#endif
#endif
