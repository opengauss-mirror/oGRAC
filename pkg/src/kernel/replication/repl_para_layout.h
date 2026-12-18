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
#ifndef __REPL_PARA_LAYOUT_H__
#define __REPL_PARA_LAYOUT_H__

#include "knl_parallel_log.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef char para_repl_lane_mask_capacity_check[(CPU_SEG_MAX_NUM <= 64) ? 1 : -1];

/* Configuration only: mutable file heads, current slots and durable positions are not cached here. */
typedef struct st_para_repl_lane_layout {
    para_log_context_t *writer; /* source only; never a standby's local writer */
    uint32 home_numa; /* source placement only; invalid on receiving layouts */
    uint32 file_count;
    uint32 file_ids[CPU_SEG_MAX_NUM]; /* preserve dropped slots, as log_file_init does */
} para_repl_lane_layout_t;

typedef struct st_para_repl_file_map {
    const log_file_ctrl_t *ctrl;
    uint32 lane;
    uint32 slot;
    int32 source_status; /* private frozen-source diagnostic; zero for ordinary layouts, never persisted */
} para_repl_file_map_t;

typedef struct st_para_repl_layout {
    uint32 source;
    uint32 lane_count;
    uint32 file_hwm;
    uint64 signature; /* transient handshake digest; rebuilt from existing source logfile controls */
    para_repl_lane_layout_t lanes[CPU_SEG_MAX_NUM];
    para_repl_file_map_t files[OG_MAX_LOG_FILES];
} para_repl_layout_t;

typedef struct st_para_repl_plan {
    uint64 masks[CPU_SEG_MAX_NUM];
    uint32 homes[CPU_SEG_MAX_NUM];
    uint32 owner[CPU_SEG_MAX_NUM];
} para_repl_plan_t;

/* A position is meaningful only within its owning source/lane and history. */
typedef struct st_para_repl_pos {
    uint32 rst_id;
    uint32 asn;
    uint32 file_id;
    uint32 reserved;
    uint64 end_offset;
} para_repl_pos_t;

bool32 para_repl_read_durable_cut(knl_session_t *session, uint32 lane, para_repl_pos_t *position, int32 *lrc);
bool32 para_repl_read_durable_progress(knl_session_t *session, uint32 lane, para_repl_pos_t *position,
    int32 *lrc, uint64 *lsn, date_t *flush_time);
bool32 para_repl_same_file(const para_repl_pos_t *left, const para_repl_pos_t *right);
bool32 para_repl_position_valid(const para_repl_layout_t *layout, uint32 lane, const para_repl_pos_t *position);
bool32 para_repl_range_follows(const para_repl_layout_t *layout, uint32 lane,
    const para_repl_pos_t *expected, const para_repl_pos_t *start, uint32 bytes);

status_t para_repl_load_layout(knl_session_t *session, uint32 source, bool32 sender, para_repl_layout_t *layout);
status_t para_repl_try_load_layout(knl_session_t *session, uint32 source, para_repl_layout_t *layout);
status_t para_repl_make_plan(const para_repl_layout_t *layout, uint32 channels, para_repl_plan_t *plan);
uint64 para_repl_all_lanes(uint32 lanes);
const para_repl_file_map_t *para_repl_map_file(const para_repl_layout_t *layout, uint32 lane, uint32 slot);
uint64 para_repl_allowed_nodes(void);
void para_repl_bind_numa(int32 node);
void *para_repl_alloc_local(uint32 size, int32 node, bool32 *numa_allocated);
void para_repl_free_local(void *buffer, uint32 size, bool32 numa_allocated);

#ifdef __cplusplus
}
#endif
#endif
