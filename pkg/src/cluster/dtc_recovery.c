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
#include "knl_cluster_module.h"
#include "knl_database.h"
#include "knl_recovery.h"
#include "knl_rbp.h"
#include "dtc_database.h"
#include "dtc_dc.h"
#include "dtc_rbp_rt_aly.h"
#include "dtc_dcs.h"
#include "dtc_drc.h"
#include "dtc_reform.h"
#include "repl_log_replay.h"
#include "cm_dbs_intf.h"
#include "cm_dbs_ulog.h"
#include "dirent.h"
#include "knl_space_log.h"
#include "knl_map.h"
#include "rcr_btree.h"
#include "knl_create_space.h"
#include "knl_buffer.h"
#include "knl_buffer_access.h"
#include "knl_ckpt.h"
#include "knl_page.h"
#include "knl_undo.h"
#include "knl_punch_space.h"
#include "cm_io_record.h"
#include "dtc_backup.h"
#include "knl_parallel_log.h"
#include "repl_para_publish.h"
#include "knl_redo_mailbox.h"
#include "knl_redo_source.h"
#include "dtc_switchover.h"
#include "dtc_gbp_recovery.h"

page_stack_t g_dtc_rcy_page_id_stack;

#define DTC_RCY_ANALYZE_DIAG_INTERVAL          100000ULL
#define DTC_RCY_ANALYZE_PROGRESS_INTERVAL      10000ULL
#define DTC_RCY_ANALYZE_WORKER_IDLE_INTERVAL   10000ULL
#define DTC_RCY_READ_WAIT_DIAG_INTERVAL        100000ULL
#define DTC_RCY_ANALYZE_SLOW_US                1000000ULL
#define DTC_RCY_ANALYZE_GROUP_SLOW_US          20000ULL
#define DTC_RCY_ANALYZE_RECORD_SLOW_US         10000ULL
#define DTC_RCY_ANALYZE_PARTIAL_SLOW_US        10000ULL
#define DTC_RCY_ANALYZE_ENTRY_SLOW_US          5000ULL
#define DTC_RCY_ANALYZE_GROUP_DIAG_INTERVAL_US MICROSECS_PER_SECOND
#define DTC_RCY_ADMIT_MAILBOX_RETRIES         3
#define DTC_RCY_ADMIT_MAILBOX_WAIT_MS         10

/*
 * Hot-path analysis diagnostics: 1 enables per-entry/per-record cm_now() timing (debug only).
 * Production partial recovery should keep 0 and use counts-only mode in analyze workers.
 * Must be 0/1 (not OG_TRUE/OG_FALSE) because #if requires integer preprocessor constants.
 */
#define DTC_RCY_ANALYZE_HOT_DIAG               0

/*
 * Inflight analyze stage tracking and progress/read-buffer diag logs. Production keep 0.
 */
#define DTC_RCY_ANALYZE_INFLIGHT_DIAG          0

#define DTC_RCY_ANALYZE_STAGE_IDLE             0U
#define DTC_RCY_ANALYZE_STAGE_MAIN_COPY        1U
#define DTC_RCY_ANALYZE_STAGE_MAIN_PUSH_USED   2U
#define DTC_RCY_ANALYZE_STAGE_MAIN_FETCH_NEXT  3U
#define DTC_RCY_ANALYZE_STAGE_WORKER_BATCH     4U
#define DTC_RCY_ANALYZE_STAGE_WORKER_GROUP     5U

static volatile uint32 g_dtc_rcy_analyze_main_stage = DTC_RCY_ANALYZE_STAGE_IDLE;
static volatile uint32 g_dtc_rcy_analyze_main_idx = OG_INVALID_ID32;
static volatile uint32 g_dtc_rcy_analyze_main_node = OG_INVALID_ID32;
static volatile uint32 g_dtc_rcy_analyze_main_space = 0;
static volatile uint64 g_dtc_rcy_analyze_main_lfn = 0;
static volatile uint64 g_dtc_rcy_analyze_main_lsn = 0;
static volatile date_t g_dtc_rcy_analyze_main_start = 0;

static volatile uint32 g_dtc_rcy_analyze_worker_stage[DTC_RCY_ANALYZE_THREAD_CAP];
static volatile uint32 g_dtc_rcy_analyze_worker_idx[DTC_RCY_ANALYZE_THREAD_CAP];
static volatile uint32 g_dtc_rcy_analyze_worker_node[DTC_RCY_ANALYZE_THREAD_CAP];
static volatile uint32 g_dtc_rcy_analyze_worker_space[DTC_RCY_ANALYZE_THREAD_CAP];
static volatile uint32 g_dtc_rcy_analyze_worker_rmid[DTC_RCY_ANALYZE_THREAD_CAP];
static volatile uint64 g_dtc_rcy_analyze_worker_lfn[DTC_RCY_ANALYZE_THREAD_CAP];
static volatile uint64 g_dtc_rcy_analyze_worker_lsn[DTC_RCY_ANALYZE_THREAD_CAP];
static volatile uint64 g_dtc_rcy_analyze_worker_group_lsn[DTC_RCY_ANALYZE_THREAD_CAP];
static volatile date_t g_dtc_rcy_analyze_worker_start[DTC_RCY_ANALYZE_THREAD_CAP];

static void dtc_rcy_local_reset_active_chains(dtc_rcy_local_set_t *local);
static void dtc_rcy_local_append_active_shard_chain(dtc_rcy_local_set_t *local, rcy_set_item_t *item);

#define DTC_RCY_DIAG_INC(diag, counts, field) \
    do {                                      \
        if ((diag) != NULL) {                 \
            (diag)->field++;                  \
        } else if ((counts) != NULL) {        \
            (counts)->field++;                \
        }                                     \
    } while (0)

typedef struct st_dtc_rcy_analysis_worker_stat {
    uint64 groups;
    uint64 entries;
    uint64 record_calls;
    uint64 record_new;
    uint64 record_hit;
    uint64 partial_calls;
    uint64 slow_groups;
    uint64 max_group_us;
    uint64 group_us;
    uint64 record_us;
    uint64 partial_us;
    uint64 lock_us;
    uint64 alloc_us;
    uint64 drc_us;
} dtc_rcy_analysis_worker_stat_t;

typedef struct st_dtc_rcy_fetch_diag_stat {
    uint64 fetch_calls;
    uint64 fetch_ok;
    uint64 node_scan_iters;
    uint64 validate_calls;
    uint64 checksum_calls;
    uint64 release_slot_count;
    uint64 ring_wait_us;
    uint64 update_batch_us;
    uint64 validate_us;
    uint64 checksum_us;
    uint64 lfn_map_us;
    uint64 commit_us;
    uint64 rbp_jump_us;
    uint64 node_scan_us;
    /* standby only: wait until every non-idle source has a ready read buffer */
    uint64 standby_barrier_us;
    uint64 standby_barrier_waits;
    /* which rcy_nodes[] index held the barrier (first blocker each wait) */
    uint64 standby_barrier_by_node[OG_MAX_INSTANCES];
    uint64 standby_barrier_waits_by_node[OG_MAX_INSTANCES];
    /* standby only: paced sleep while a ready batch is gated by drain frontier */
    uint64 drain_frontier_us;
    uint64 drain_frontier_waits;
} dtc_rcy_fetch_diag_stat_t;

typedef struct st_dtc_rcy_analysis_main_stat {
    uint64 fetch_us;
    uint64 copy_us;
    uint64 push_used_us;
    uint64 wait_free_us;
    dtc_rcy_fetch_diag_stat_t fetch_diag;
} dtc_rcy_analysis_main_stat_t;

typedef struct st_dtc_rcy_local_finalize_stat {
    uint64 merge_us;
    uint64 merge_rcy_us;
    uint64 merge_partial_us;
    uint64 merge_rcy_us_sum;
    uint64 merge_partial_us_sum;
    uint64 merge_space_us;
    uint64 materialize_us;
    uint64 materialize_init_us;
    uint64 finalize_us;
    uint64 local_items_scanned;
    uint64 global_items_after;
    uint64 merge_insert_new;
    uint64 merge_update_hit;
    uint64 merge_touch_overflow;
    uint64 merge_scan_total;
    uint64 merge_scan_skipped;
    uint64 rcy_items_scanned;
    uint64 partial_items_created;
    uint64 partial_touch_overflow;
    uint64 partial_bucket_lock_us;
    uint64 partial_global_lock_us;
    uint8 merge_fused;
    uint8 reserved[7];
} dtc_rcy_local_finalize_stat_t;

typedef struct st_dtc_rcy_merge_shard_stat {
    uint64 merge_rcy_us;
    uint64 merge_partial_us;
    uint64 merge_scan_total;
    uint64 merge_scan_skipped;
    uint64 merge_insert_new;
    uint64 merge_update_hit;
    uint64 merge_touch_overflow;
    uint64 rcy_items_scanned;
    uint64 partial_items_created;
    uint64 partial_touch_overflow;
    uint64 partial_bucket_lock_us;
    uint64 partial_global_lock_us;
} dtc_rcy_merge_shard_stat_t;

typedef struct st_dtc_rcy_merge_shard_ctx {
    uint32 shard_id;
    rcy_set_item_pool_t *item_pools;
    rcy_set_item_pool_t *curr_item_pools;
    rbp_partial_item_pool_t *partial_item_pools;
    rbp_partial_item_pool_t *curr_partial_item_pool;
    uint64 partial_item_count;
    dtc_rcy_merge_shard_stat_t stat;
} dtc_rcy_merge_shard_ctx_t;

typedef struct st_dtc_rcy_merge_shard_worker_arg {
    knl_session_t *session;
    uint32 shard_id;
    rcy_set_t *rcy_set;
    rbp_partial_context_t *partial_ctx;
    dtc_rcy_merge_shard_ctx_t *shard_ctx;
    dtc_rcy_local_set_t *locals;
    uint32 local_count;
    dtc_rcy_local_item_filter_t filter;
    void *filter_arg;
    bool32 use_active;
    status_t ret;
} dtc_rcy_merge_shard_worker_arg_t;

typedef struct st_dtc_rcy_compact_shard_worker_arg {
    uint32 shard_id;
    uint32 bucket_count;
    dtc_rcy_local_set_t *locals;
    uint32 local_count;
    dtc_rcy_local_item_filter_t filter;
    void *filter_arg;
    dtc_rcy_local_set_t *compact_local;
    uint64 unique_count;
    uint64 duplicate_count;
    uint64 compact_us;
    dtc_rcy_local_finalize_stat_t stat;
    status_t ret;
} dtc_rcy_compact_shard_worker_arg_t;

/* Main-thread stage totals: always sampled for default RUN summary (one cm_now per batch step). */
#define DTC_RCY_ANALYZE_MAIN_STEP_BEGIN(var)       ((var) = cm_now())
#define DTC_RCY_ANALYZE_MAIN_STEP_ACCUM(var, acc)  ((acc) += (uint64)(cm_now() - (var)))

/* Fetch diagnostics are local to the calling replay thread and its current fetch scope. */
static __thread dtc_rcy_fetch_diag_stat_t *g_dtc_rcy_fetch_diag_active = NULL;

#define DTC_RCY_FETCH_DIAG_ACCUM(field, begin)                                         \
    do {                                                                               \
        if (g_dtc_rcy_fetch_diag_active != NULL) {                                     \
            g_dtc_rcy_fetch_diag_active->field += (uint64)(cm_now() - (begin));        \
        }                                                                              \
    } while (0)

static void dtc_rcy_fetch_diag_inc_slot_release(void)
{
    if (g_dtc_rcy_fetch_diag_active != NULL) {
        g_dtc_rcy_fetch_diag_active->release_slot_count++;
    }
}

static void dtc_rcy_log_fetch_diag_summary(const dtc_rcy_fetch_diag_stat_t *diag, uint64 fetch_us_total)
{
    uint64 batches_per_slot_x1000 = 0;
    uint64 accounted_us;
    uint64 other_us;

    if (diag == NULL) {
        return;
    }
    if (diag->release_slot_count > 0) {
        batches_per_slot_x1000 = diag->fetch_ok * 1000ULL / diag->release_slot_count;
    } else if (diag->fetch_ok > 0) {
        batches_per_slot_x1000 = diag->fetch_ok * 1000ULL;
    }
    /* validate/checksum/ring_wait/update_batch are sub-spans of node_scan_us; lfn_map_us is a sub-span of commit_us. */
    accounted_us = diag->rbp_jump_us + diag->node_scan_us + diag->commit_us;
    other_us = (fetch_us_total > accounted_us) ? (fetch_us_total - accounted_us) : 0;
    OG_LOG_RUN_INF("[DTC RCY][analysis fetch breakdown] fetch_us_total=%llu accounted_us=%llu other_us=%llu "
                   "fetch_calls=%llu fetch_ok=%llu ring_wait_us=%llu update_batch_us=%llu validate_us=%llu "
                   "checksum_us=%llu lfn_map_us=%llu commit_us=%llu rbp_jump_us=%llu node_scan_us=%llu "
                   "node_scan_iters=%llu validate_calls=%llu checksum_calls=%llu release_slot_count=%llu "
                   "batches_per_slot_x1000=%llu",
                   fetch_us_total, accounted_us, other_us, diag->fetch_calls, diag->fetch_ok, diag->ring_wait_us,
                   diag->update_batch_us, diag->validate_us, diag->checksum_us, diag->lfn_map_us, diag->commit_us,
                   diag->rbp_jump_us, diag->node_scan_us, diag->node_scan_iters, diag->validate_calls,
                   diag->checksum_calls, diag->release_slot_count, batches_per_slot_x1000);
}

static bool32 dtc_rcy_rbp_window_usable(knl_session_t *session, rbp_read_ckpt_resp_t *resp);
static status_t dtc_rcy_try_delayed_rbp_jump(knl_session_t *session);
static bool32 dtc_rcy_rbp_point_reach_window_end(log_point_t *point, log_point_t *rcy_point);
static void dtc_rcy_rbp_disable_planned_nodes(dtc_rcy_context_t *dtc_rcy);
static status_t dtc_rcy_rbp_prepare_partial(knl_session_t *session);
static bool32 dtc_rcy_rbp_tail_replay_active(knl_session_t *session, dtc_rcy_context_t *dtc_rcy);
static void dtc_rcy_rbp_clear_lfn_point_maps(dtc_rcy_context_t *dtc_rcy);
static void dtc_rcy_rbp_reset_lfn_point_maps(dtc_rcy_context_t *dtc_rcy);
static status_t dtc_rcy_rbp_record_lfn_point(knl_session_t *session, uint32 node_id, log_batch_t *batch,
    log_point_t *point);
static rbp_partial_item_t *dtc_rcy_rbp_partial_find_locked(rbp_partial_bucket_t *bucket, page_id_t page_id);
static rbp_partial_item_t *dtc_rcy_rbp_partial_alloc_item(rbp_partial_context_t *ctx,
    dtc_rcy_analysis_group_diag_t *diag);
static rbp_partial_item_pool_t *dtc_rcy_rbp_partial_alloc_pool(void);
static bool32 dtc_rcy_rbp_partial_disable_jump_locked(uint32 node_id);
static void dtc_rcy_rbp_partial_disable_jump(uint32 node_id, rbp_partial_item_t *item);
static void dtc_record_space_id(uint32 space_id);
static status_t dtc_rcy_try_alloc_itempool(rcy_set_t *rcy_set, rcy_set_item_pool_t *old_pool);
static void dtc_rcy_local_sets_clear_all(void);
static status_t dtc_rcy_rbp_partial_alloc_side_table(rbp_partial_context_t *ctx);
static void dtc_rcy_rbp_partial_reset_analyze_state(knl_session_t *session);
static status_t dtc_rcy_runtime_reset_result(knl_session_t *session);
static status_t dtc_rcy_analyze_finalize_local(knl_session_t *session,
    const dtc_rcy_analysis_main_stat_t *main_stat);
static status_t dtc_rcy_analyze_batches_paral(knl_session_t *session);
static uint64 dtc_rcy_queued_frontier(dtc_rcy_context_t *dtc_rcy, uint32 index);
#if DTC_RCY_USE_LEGACY_FINALIZE
static uint64 dtc_rcy_count_global_rcy_pool_items(const rcy_set_t *rcy_set);
#endif
static status_t dtc_rcy_merge_local_rcy_sets_sharded(knl_session_t *session, dtc_rcy_local_set_t *locals,
    uint32 local_count, dtc_rcy_local_item_filter_t filter, void *filter_arg, bool32 use_active,
    dtc_rcy_local_finalize_stat_t *stat);
static void dtc_rcy_rbp_partial_materialize_apply_overflow(rbp_partial_context_t *ctx, rbp_partial_item_t *item,
    uint64 overflow_bitmap, bool32 overflow_before, dtc_rcy_local_finalize_stat_t *stat);
static void dtc_rcy_rbp_partial_materialize_merge_existing(rbp_partial_item_t *item, rcy_set_item_t *rcy_item,
    rbp_partial_context_t *ctx, dtc_rcy_local_finalize_stat_t *stat);

typedef struct {
    bool32 found;
    uint32 blk_size;
    uint64 write_pos;
    uint64 ctrl_size;
    uint64 max_blk_by_write_pos;
    uint64 read_offset;
    bool32 offset_gt_write_pos;
    bool32 use_logical_file_size;
    char file_name[OG_FILE_NAME_BUFFER_SIZE];
} dtc_rcy_point_bounds_t;

static bool32 g_rbp_root_first_cursor_fly[OG_MAX_INSTANCES];

static bool32 dtc_rcy_get_point_bounds(knl_session_t *session, uint32 inst_node_id, const log_point_t *pt,
    dtc_rcy_point_bounds_t *bounds);
static void dtc_rcy_rbp_log_root_cause(knl_session_t *session, uint32 inst_node_id, const char *tag,
    const char *reason, const log_point_t *cursor, const log_batch_t *batch, const dtc_rcy_point_bounds_t *bounds,
    uint32 blk_before, uint32 blk_after);
static void dtc_rcy_rbp_check_point_root(knl_session_t *session, uint32 inst_node_id, const char *tag,
    const char *reason, const log_point_t *cursor, const log_batch_t *batch, uint32 blk_before, uint32 blk_after);
static void dtc_rcy_rbp_check_cursor_fly_first(knl_session_t *session, uint32 inst_node_id, const char *tag,
    const char *reason, const log_point_t *cursor, const log_batch_t *batch, uint32 blk_before, uint32 blk_after);
static void dtc_rcy_rbp_reset_root_diag(uint32 inst_node_id);

static inline log_point_t dtc_rcy_make_batch_end_point(log_batch_t *batch, uint32 block_size)
{
    log_point_t point = batch->head.point;

    point.lsn = batch->lsn;
    if (block_size != 0) {
        point.block_id += batch->space_size / block_size;
    }
    return point;
}

static inline bool32 dtc_rcy_batch_end_valid(const log_batch_t *batch, uint32 block_size)
{
    return (bool32)(block_size != 0 && batch->space_size != 0 && batch->space_size % block_size == 0 &&
                    batch->head.point.block_id < OG_INVALID_ID32 - batch->space_size / block_size);
}

log_batch_t *dtc_rcy_get_curr_batch(dtc_rcy_context_t *dtc_rcy, uint32 idx, uint8 index)
{
    return ((log_batch_t *)((dtc_rcy)->rcy_nodes[(idx)].read_buf[(index)].aligned_buf +
                            (dtc_rcy)->rcy_nodes[(idx)].read_pos[(index)]));
}

void dtc_rcy_inc_need_analysis_leave_page_cnt(bool32 recover_flag)
{
    if (recover_flag) {
        dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
        dtc_rcy->need_analysis_leave_page_cnt++;
    }
}

void dtc_rcy_dec_need_analysis_leave_page_cnt(bool32 recover_flag)
{
    if (recover_flag) {
        dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
        dtc_rcy->need_analysis_leave_page_cnt--;
    }
}

void dtc_rcy_reset_need_analysis_leave_page_cnt(bool32 recover_flag)
{
    if (recover_flag) {
        dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
        dtc_rcy->need_analysis_leave_page_cnt = 0;
    }
}

bool8 dtc_rcy_is_need_analysis_leave_page(bool32 recover_flag)
{
    if (recover_flag) {
        dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
        return (dtc_rcy->need_analysis_leave_page_cnt > 0);
    }
    return OG_FALSE;
}

bool8 dtc_rcy_set_pitr_end_analysis(bool32 recover_flag)
{
    if (recover_flag) {
        dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
        dtc_rcy->is_end_restore_recover = OG_TRUE;
        return OG_TRUE;
    }
    return OG_FALSE;
}

static bool8 dtc_rcy_check_is_end_restore_recovery(void)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    return dtc_rcy->is_end_restore_recover;
}

bool8 dtc_rcy_set_pitr_end_replay(bool32 recover_flag, uint64 lsn)
{
    if (recover_flag) {
        dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
        if (lsn >= dtc_rcy->end_lsn_restore_recovery) {
            dtc_rcy->is_end_restore_recover = OG_TRUE;
            return OG_TRUE;
        }
        return OG_FALSE;
    }
    return OG_FALSE;
}

static inline uint32 dtc_rcy_bucket_hash(page_id_t page_id, uint32 range)
{
    /* after mod range, the result is less than 0xffffffff */
    return (HASH_SEED * page_id.page + page_id.file) * HASH_SEED % range;
}

rcy_set_item_t *dtc_rcy_get_item(rcy_set_bucket_t *bucket, page_id_t page_id)
{
    rcy_set_item_t *item = bucket->first;

    while (item != NULL) {
        if (IS_SAME_PAGID(item->page_id, page_id)) {
            return item;
        }

        item = item->next_item;
    }

    return NULL;
}

static inline void dtc_rcy_add_to_bucket(rcy_set_bucket_t *bucket, rcy_set_item_t *item)
{
    item->next_item = bucket->first;
    bucket->first = item;
    bucket->count++;
}

static inline void dtc_rcy_clear_read_buf_source(dtc_rcy_node_t *rcy_node, uint32 slot)
{
    if (rcy_node->read_buf_source == NULL) {
        return;
    }
    dtc_rcy_source_lineage_t *source = &rcy_node->read_buf_source[slot];
    source->rst_id = 0;
    source->asn = 0;
    source->valid = OG_FALSE;
}

static inline void dtc_rcy_set_read_buf_source(dtc_rcy_node_t *rcy_node, uint32 slot, const log_file_head_t *head)
{
    if (rcy_node->read_buf_source == NULL) {
        return;
    }
    dtc_rcy_clear_read_buf_source(rcy_node, slot);
    if (head == NULL || head->asn == OG_INVALID_ASN) {
        return;
    }
    dtc_rcy_source_lineage_t *source = &rcy_node->read_buf_source[slot];
    source->rst_id = head->rst_id;
    source->asn = head->asn;
    source->valid = OG_TRUE;
}

static inline bool32 dtc_rcy_batch_matches_read_source(const dtc_rcy_node_t *rcy_node, uint32 slot,
    const log_batch_t *batch)
{
    if (rcy_node->read_buf_source == NULL || batch == NULL) {
        return OG_TRUE;
    }
    const dtc_rcy_source_lineage_t *source = &rcy_node->read_buf_source[slot];
    if (!source->valid) {
        return OG_TRUE;
    }
    return (bool32)((uint32)batch->head.point.rst_id == source->rst_id &&
                    batch->head.point.asn == source->asn);
}

static inline void reset_read_buffer()
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;
    for (int i = 0; i < dtc_rcy->node_count; ++i) {
        dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[i];
        for (int j = 0; j < read_buf_size; ++j) {
            rcy_node->checksum_cached_valid = OG_FALSE;
            rcy_node->read_buf_ready[j] = OG_FALSE;
            rcy_node->write_pos[j] = 0;
            rcy_node->read_pos[j] = 0;
            rcy_node->read_size[j] = OG_INVALID_ID32;
            rcy_node->not_finished[j] = OG_TRUE;
            dtc_rcy_clear_read_buf_source(rcy_node, (uint32)j);
        }
        rcy_node->read_buf_read_index = 0;
        rcy_node->read_buf_write_index = 0;
    }
}

static status_t dtc_rcy_close_node_readers(void);
static void dtc_rcy_read_legacy_logs_proc(thread_t *thread);

/* Ordinary recovery keeps its single round-robin reader in slot zero.
 * The shared close path joins this slot before releasing its session. */
static status_t dtc_rcy_start_legacy_reader(void)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    if (dtc_rcy->node_count == 0) {
        return OG_SUCCESS;
    }
    dtc_rcy_node_t *node = &dtc_rcy->rcy_nodes[0];
    if (g_knl_callback.alloc_knl_session(OG_TRUE, (knl_handle_t *)&node->read_session) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to alloc session for legacy read log proc");
        return OG_ERROR;
    }
    if (cm_create_thread(dtc_rcy_read_legacy_logs_proc, 0, node->read_session, &node->read_thread) != OG_SUCCESS) {
        g_knl_callback.release_knl_session(node->read_session);
        node->read_session = NULL;
        OG_LOG_RUN_ERR("[DTC RCY] failed to create legacy read log thread");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

/*
 * Dual-cluster recovery starts one reader per source. Each reader owns its node's read
 * ring, so the streams are read independently and each one can pre-fill its
 * whole ring ahead of the consumer (per-source prefetch); a stream that is
 * idle or blocked no longer holds the other streams' reads hostage the way
 * the previous single round-robin reader did.
 */
static status_t dtc_rcy_start_node_readers(void)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 i = 0;

    for (; i < dtc_rcy->node_count; i++) {
        dtc_rcy_node_t *node = &dtc_rcy->rcy_nodes[i];

        if (g_knl_callback.alloc_knl_session(OG_TRUE, (knl_handle_t *)&node->read_session) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to alloc session for read node log proc node=%u", node->node_id);
            break;
        }
        if (OG_SUCCESS != cm_create_thread(dtc_rcy_read_node_log_proc, 0, node, &node->read_thread)) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to create thread read node log proc node=%u", node->node_id);
            g_knl_callback.release_knl_session(node->read_session);
            node->read_session = NULL;
            break;
        }
    }
    if (i < dtc_rcy->node_count) {
        /* Roll back the readers that were already started. */
        (void)dtc_rcy_close_node_readers();
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

/*
 * Wait for every reader before freeing shared resources. Preserve the bounded
 * close on a physical standby cluster; ordinary cluster recovery only warns
 * and continues waiting, as it did before dual-cluster replication.
 */
static status_t dtc_rcy_close_node_readers(void)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    /* Snapshot the role before waiting: promotion must not change this policy. */
    bool32 bounded_close = dtc_rcy->ss != NULL && db_dual_cluster_standby(dtc_rcy->ss);
    uint32 started = 0;
    uint32 i;

    for (i = 0; i < dtc_rcy->node_count; i++) {
        if (dtc_rcy->rcy_nodes[i].read_session != NULL) {
            dtc_rcy->rcy_nodes[i].read_thread.closed = OG_TRUE;
            started++;
        }
    }
    if (started == 0) {
        return OG_SUCCESS;
    }

    OG_LOG_RUN_INF("[DTC RCY] start close rcy read log threads, count = %u", started);
    uint64 waited = 0;
    for (;;) {
        uint32 done = 0;
        for (i = 0; i < dtc_rcy->node_count; i++) {
            if (dtc_rcy->rcy_nodes[i].read_session != NULL &&
                dtc_rcy->rcy_nodes[i].read_thread.result == OG_TRUE) {
                done++;
            }
        }
        if (done == started) {
            break;
        }
        cm_sleep(OG_DTC_RCY_NODE_READ_BUF_SLEEP_TIME);
        waited += OG_DTC_RCY_NODE_READ_BUF_SLEEP_TIME;
        if (waited % OG_DTC_RCY_NODE_READ_BUF_TIMEOUT == 0) {
            OG_LOG_RUN_WAR("[DTC RCY] still waiting for the rcy read log threads to exit, "
                           "done=%u/%u waited=%llu ms",
                           done, started, waited);
        }
        if (bounded_close && waited >= OG_DTC_RCY_CLOSE_READ_THREAD_MAX_WAIT) {
            CM_ABORT(0, "[DTC RCY] ABORT INFO: rcy read log threads did not exit within %llu ms, "
                        "their read buffers cannot be released safely",
                     (uint64)OG_DTC_RCY_CLOSE_READ_THREAD_MAX_WAIT);
        }
    }
    /*
     * read_size is the producers' publication field.  Pair this acquire fence
     * with the producer fences before read_size/ready publication so the
     * buffer contents and write_pos are visible before the consumer parses a
     * batch.
     */
    CM_MFENCE;
    reset_read_buffer();
    for (i = 0; i < dtc_rcy->node_count; i++) {
        dtc_rcy_node_t *node = &dtc_rcy->rcy_nodes[i];
        if (node->read_session == NULL) {
            continue;
        }
        g_knl_callback.release_knl_session(node->read_session);
        node->read_session = NULL;
        cm_close_thread(&node->read_thread);
    }
    OG_LOG_RUN_INF("[DTC RCY] finish close read log proc");
    return OG_SUCCESS;
}

static status_t wait_for_read_buf_finish_read(uint32 index)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[index];
    timeval_t begin_time;
    uint64 sleep_time = 0;
    ELAPSED_BEGIN(begin_time);
    // wait for read buf ready
    OG_LOG_DEBUG_INF("[DTC RCY] dtc fetch log start wait for read buf node_id = %u", rcy_node->node_id);
    uint32 time_out = OG_DTC_RCY_NODE_READ_BUF_TIMEOUT;
    for (;;) {
        if (SECUREC_UNLIKELY(rcy_node->read_size[rcy_node->read_buf_read_index] == OG_INVALID_ID32)) {
            cm_sleep(OG_DTC_RCY_NODE_READ_BUF_SLEEP_TIME);
            time_out -= OG_DTC_RCY_NODE_READ_BUF_SLEEP_TIME;
            if (time_out <= 0) {
                OG_LOG_RUN_WAR("[DTC RCY] dtc rcy fetch log batch wait for read buf time out node_id =%u", index);
                time_out = OG_DTC_RCY_NODE_READ_BUF_TIMEOUT;
            }
        } else {
            break;
        }
    }
    ELAPSED_END(begin_time, sleep_time);
    if (g_dtc_rcy_fetch_diag_active != NULL) {
        g_dtc_rcy_fetch_diag_active->ring_wait_us += sleep_time;
    }
    OG_LOG_DEBUG_INF("[DTC RCY] dtc fetch log finish wait for "
                     "read buf sleep time = %llu node_id = %u",
                     sleep_time, rcy_node->node_id);
    return OG_SUCCESS;
}

static void dtc_rcy_rbp_record_ack_skip(rcy_set_item_t *item)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rbp_partial_context_t *ctx = &dtc_rcy->rbp_partial_ctx;
    if (!ctx->enabled || !dtc_rcy->in_progress || dtc_rcy->full_recovery || dtc_rcy->phase != PHASE_HANDLE_RCYSET) {
        return;
    }
    /* Analysis has finished and the global item's merge link is no longer used. */
    cm_spin_lock(&ctx->ack_lock, NULL);
    item->merge_next = ctx->ack_skipped_head;
    ctx->ack_skipped_head = item;
    cm_spin_unlock(&ctx->ack_lock);
}

status_t dtc_rcy_set_item_update_need_replay(rcy_set_bucket_t *bucket, page_id_t page_id, bool8 need_replay)
{
    rcy_set_item_t *item = bucket->first;
    uint64 curr_page_lsn = OG_INVALID_ID64;
    knl_session_t *session = g_instance->kernel.sessions[SESSION_ID_KERNEL];
    if (!DB_IS_PRIMARY(&session->kernel->db)) {
        buf_bucket_t *buf_bucket = buf_find_bucket(session, page_id);
        cm_spin_lock(&buf_bucket->lock, NULL);
        buf_ctrl_t *ctrl = buf_find_from_bucket(buf_bucket, page_id);
        if (!ctrl || ctrl->lock_mode == DRC_LOCK_NULL) {
            /* If the page is not in memory or lock mode is null, the partial recovery for that page can't be skipped,
            as the page on disk may be not the latest one. */
            curr_page_lsn = 0;
            cm_spin_unlock(&buf_bucket->lock);
        } else {
            curr_page_lsn = (ctrl->page)->lsn;
            cm_spin_unlock(&buf_bucket->lock);
        }
    }
    while (item != NULL) {
        if (IS_SAME_PAGID(item->page_id, page_id)) {
            if (!need_replay && (item->gbp_force_replay || dtc_gbp_recovery_force(page_id))) {
                return OG_SUCCESS;
            }
            if (item->last_dirty_lsn <= curr_page_lsn) {
                if (item->need_replay && !need_replay && KNL_RBP_ENABLE(session->kernel)) {
                    dtc_rcy_rbp_record_ack_skip(item);
                }
                item->need_replay = need_replay;
            }
            return OG_SUCCESS;
        }
        item = item->next_item;
    }
    return OG_ERROR;
}

rcy_set_item_t *dtc_rcy_get_item_internal(page_id_t page_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    rcy_set_bucket_t *bucket = NULL;
    uint32 hash_id;
    hash_id = dtc_rcy_bucket_hash(page_id, rcy_set->bucket_num);
    bucket = &rcy_set->buckets[hash_id];
    return (dtc_rcy_get_item(bucket, page_id));
}

bool32 dtc_rcy_is_partial_replay(void)
{
    if (g_dtc == NULL) {
        return OG_FALSE;
    }

    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    return (bool32)(dtc_rcy->in_progress && !dtc_rcy->full_recovery && dtc_rcy->phase == PHASE_RECOVERY);
}

static void dtc_rcy_init_last_recovery_stat(instance_list_t *recover_list)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_stat_t *stat = &dtc_rcy->rcy_stat;

    stat->last_rcy_log_size = 0;
    stat->last_rcy_set_num = 0;
    stat->last_rcy_analyze_elapsed = 0;
    stat->last_rcy_set_revise_elapsed = 0;
    stat->last_rcy_replay_elapsed = 0;
    stat->last_rcy_elapsed = 0;
    stat->last_rcy_is_full_recovery = OG_FALSE;
    stat->last_rcy_logic_log_group_count = 0;
    stat->last_rcy_logic_log_elapsed = 0;
    stat->latc_rcy_logic_log_wait_time = 0;
    MEMS_RETVOID_IFERR(memset_sp(&stat->rcy_log_points, sizeof(rcy_node_stat_t) * OG_MAX_INSTANCES, 0,
                                 sizeof(rcy_node_stat_t) * OG_MAX_INSTANCES));

    MEMS_RETVOID_IFERR(
        memcpy_s(&stat->last_rcy_inst_list, sizeof(instance_list_t), recover_list, sizeof(instance_list_t)));
}

static rcy_set_item_pool_t *dtc_rcy_alloc_itempool(rcy_set_t *rcy_set)
{
    rcy_set_item_pool_t *item_pool = NULL;
    uint64 item_pool_size = sizeof(rcy_set_item_t) * rcy_set->capacity + sizeof(rcy_set_item_pool_t);

    // free in dtc_recovery_close
    item_pool = (rcy_set_item_pool_t *)malloc(item_pool_size);
    if (item_pool == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to alloc rcy set itempool");
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, item_pool_size, "dtc recovery set itempool");
        return NULL;
    }
    errno_t ret = memset_sp(item_pool, item_pool_size, 0, item_pool_size);
    knl_securec_check(ret);
    item_pool->items = (rcy_set_item_t *)((char *)item_pool + sizeof(rcy_set_item_pool_t));
    item_pool->hwm = 0;
    item_pool->capacity = (int64)rcy_set->capacity;
    item_pool->next = NULL;

    OG_LOG_RUN_INF("[DTC RCY] alloc rcy_set itempool successfully, recovery set capacity=%llu, itempool size=%llu",
                   rcy_set->capacity, item_pool_size);
    return item_pool;
}

static rcy_set_item_pool_t *dtc_rcy_shard_alloc_itempool(int64 capacity)
{
    rcy_set_item_pool_t *item_pool = NULL;
    uint64 item_pool_size = (uint64)sizeof(rcy_set_item_t) * (uint64)capacity + sizeof(rcy_set_item_pool_t);

    item_pool = (rcy_set_item_pool_t *)malloc(item_pool_size);
    if (item_pool == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to alloc shard rcy set itempool, capacity=%lld", capacity);
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, item_pool_size, "dtc recovery shard set itempool");
        return NULL;
    }
    errno_t ret = memset_sp(item_pool, item_pool_size, 0, item_pool_size);
    knl_securec_check(ret);
    item_pool->items = (rcy_set_item_t *)((char *)item_pool + sizeof(rcy_set_item_pool_t));
    item_pool->hwm = 0;
    item_pool->capacity = capacity;
    item_pool->next = NULL;
    return item_pool;
}

static inline bool32 dtc_rcy_rbp_partial_collecting(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    return (bool32)(dtc_rcy->in_progress && !dtc_rcy->full_recovery && dtc_rcy->phase == PHASE_ANALYSIS &&
                    KNL_RBP_ENABLE(session->kernel) && KNL_RBP_FOR_RECOVERY(session->kernel) &&
                    !session->kernel->db.recover_for_restore);
}

static inline bool32 dtc_rcy_use_analyze_local_path(knl_session_t *session, uint32 worker_slot)
{
    return (bool32)(dtc_rcy_rbp_partial_collecting(session) &&
                    worker_slot < DTC_RCY_CONTEXT->analyze_ctx.worker_num &&
                    DTC_RCY_CONTEXT->analyze_ctx.local_rcy_inited);
}

static void dtc_rcy_analyze_rbp_reset(rcy_set_analyze_rbp_t *meta)
{
    errno_t ret;

    if (meta == NULL) {
        return;
    }
    ret = memset_sp(meta, sizeof(rcy_set_analyze_rbp_t), 0, sizeof(rcy_set_analyze_rbp_t));
    knl_securec_check(ret);
}

static rcy_set_item_pool_t *dtc_rcy_local_alloc_itempool(dtc_rcy_local_set_t *local)
{
    rcy_set_item_pool_t *item_pool = NULL;
    uint64 item_pool_size = (uint64)sizeof(rcy_set_item_t) * (uint64)local->pool_capacity + sizeof(rcy_set_item_pool_t);
    errno_t ret;

    item_pool = (rcy_set_item_pool_t *)malloc(item_pool_size);
    if (item_pool == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY][local rcy] failed to alloc local itempool, size=%llu", item_pool_size);
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, item_pool_size, "dtc local recovery set itempool");
        return NULL;
    }
    ret = memset_sp(item_pool, item_pool_size, 0, item_pool_size);
    knl_securec_check(ret);
    item_pool->items = (rcy_set_item_t *)((char *)item_pool + sizeof(rcy_set_item_pool_t));
    item_pool->hwm = 0;
    item_pool->capacity = (int64)local->pool_capacity;
    item_pool->next = NULL;
    return item_pool;
}

status_t dtc_rcy_local_set_init(dtc_rcy_local_set_t *local)
{
    uint64 bucket_size;
    errno_t ret;

    if (local->inited) {
        return OG_SUCCESS;
    }
    local->bucket_num = DTC_RCY_LOCAL_SET_BUCKET_NUM;
    local->pool_capacity = DTC_RCY_LOCAL_SET_POOL_CAPACITY;
    bucket_size = (uint64)local->bucket_num * sizeof(rcy_local_bucket_t);
    local->buckets = (rcy_local_bucket_t *)malloc(bucket_size);
    if (local->buckets == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY][local rcy] failed to alloc local buckets size=%llu", bucket_size);
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, bucket_size, "dtc local recovery set bucket");
        return OG_ERROR;
    }
    ret = memset_sp(local->buckets, bucket_size, 0, bucket_size);
    knl_securec_check(ret);
    local->item_pools = dtc_rcy_local_alloc_itempool(local);
    if (local->item_pools == NULL) {
        CM_FREE_PTR(local->buckets);
        return OG_ERROR;
    }
    local->curr_item_pools = local->item_pools;
    ret = memset_sp(local->merge_shard_heads, sizeof(local->merge_shard_heads), 0, sizeof(local->merge_shard_heads));
    knl_securec_check(ret);
    ret = memset_sp(local->merge_shard_tails, sizeof(local->merge_shard_tails), 0, sizeof(local->merge_shard_tails));
    knl_securec_check(ret);
    dtc_rcy_local_reset_active_chains(local);
    local->active_rebuild_pool = NULL;
    local->active_epoch = 0;
    local->active_prune_lfn = 0;
    local->active_rebuild_idx = 0;
    local->active_tracking = OG_FALSE;
    local->active_rebuild_done = OG_FALSE;
    ret = memset_sp(local->space_id_set, sizeof(local->space_id_set), OG_INVALID_ID32, sizeof(local->space_id_set));
    knl_securec_check(ret);
    local->space_set_size = 0;
    local->inited = OG_TRUE;
    return OG_SUCCESS;
}

void dtc_rcy_local_set_clear(dtc_rcy_local_set_t *local)
{
    rcy_set_item_pool_t *pool = NULL;
    rcy_set_item_pool_t *next;
    errno_t ret;

    if (!local->inited) {
        return;
    }
    CM_FREE_PTR(local->buckets);
    pool = local->item_pools;
    while (pool != NULL) {
        next = pool->next;
        free(pool);
        pool = next;
    }
    local->item_pools = NULL;
    local->curr_item_pools = NULL;
    ret = memset_sp(local->merge_shard_heads, sizeof(local->merge_shard_heads), 0, sizeof(local->merge_shard_heads));
    knl_securec_check(ret);
    ret = memset_sp(local->merge_shard_tails, sizeof(local->merge_shard_tails), 0, sizeof(local->merge_shard_tails));
    knl_securec_check(ret);
    dtc_rcy_local_reset_active_chains(local);
    local->active_rebuild_pool = NULL;
    local->active_epoch = 0;
    local->active_prune_lfn = 0;
    local->active_rebuild_idx = 0;
    local->active_tracking = OG_FALSE;
    local->active_rebuild_done = OG_FALSE;
    local->space_set_size = 0;
    local->inited = OG_FALSE;
}

static status_t dtc_rcy_local_set_init_slot(uint32 slot)
{
    return dtc_rcy_local_set_init(&DTC_RCY_CONTEXT->analyze_ctx.local_rcy[slot]);
}

static void dtc_rcy_local_set_clear_slot(uint32 slot)
{
    dtc_rcy_local_set_clear(&DTC_RCY_CONTEXT->analyze_ctx.local_rcy[slot]);
}

static uint32 dtc_rcy_analyze_worker_limit(knl_session_t *session)
{
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        return (uint32)PARA_LOG_ANALYZE_THREAD_NUM;
    }
    return (uint32)PARAL_ANALYZE_THREAD_NUM;
}

static status_t dtc_rcy_local_sets_init_all(uint32 worker_num)
{
    if (DTC_RCY_CONTEXT->analyze_ctx.local_rcy_inited) {
        dtc_rcy_local_sets_clear_all();
    }
    for (uint32 i = 0; i < worker_num; i++) {
        if (dtc_rcy_local_set_init_slot(i) != OG_SUCCESS) {
            for (uint32 j = 0; j < i; j++) {
                dtc_rcy_local_set_clear_slot(j);
            }
            return OG_ERROR;
        }
    }
    DTC_RCY_CONTEXT->analyze_ctx.local_rcy_inited = OG_TRUE;
    return OG_SUCCESS;
}

static void dtc_rcy_local_sets_clear_all(void)
{
    for (uint32 i = 0; i < DTC_RCY_ANALYZE_THREAD_CAP; i++) {
        dtc_rcy_local_set_clear_slot(i);
    }
    DTC_RCY_CONTEXT->analyze_ctx.local_rcy_inited = OG_FALSE;
}

static void dtc_rcy_analyze_abort_local_sets(void)
{
    if (DTC_RCY_CONTEXT->analyze_ctx.local_rcy_inited) {
        dtc_rcy_local_sets_clear_all();
    }
}

/* Drop items parsed during a partial index visit so the fetch path can record them once. */
static void dtc_rcy_local_sets_discard_items(void)
{
    uint32 i;

    for (i = 0; i < DTC_RCY_ANALYZE_THREAD_CAP; i++) {
        dtc_rcy_local_set_t *local = &DTC_RCY_CONTEXT->analyze_ctx.local_rcy[i];
        rcy_set_item_pool_t *pool = NULL;
        errno_t ret;

        if (!local->inited || local->buckets == NULL || local->bucket_num == 0) {
            continue;
        }
        ret = memset_sp(local->buckets, (size_t)local->bucket_num * sizeof(rcy_local_bucket_t), 0,
                        (size_t)local->bucket_num * sizeof(rcy_local_bucket_t));
        knl_securec_check(ret);
        for (pool = local->item_pools; pool != NULL; pool = pool->next) {
            pool->hwm = 0;
        }
        if (local->item_pools != NULL) {
            local->curr_item_pools = local->item_pools;
        }
        ret = memset_sp(local->merge_shard_heads, sizeof(local->merge_shard_heads), 0,
                        sizeof(local->merge_shard_heads));
        knl_securec_check(ret);
        ret = memset_sp(local->merge_shard_tails, sizeof(local->merge_shard_tails), 0,
                        sizeof(local->merge_shard_tails));
        knl_securec_check(ret);
        dtc_rcy_local_reset_active_chains(local);
        local->space_set_size = 0;
    }
}

static rcy_set_item_t *dtc_rcy_local_get_item(rcy_local_bucket_t *bucket, page_id_t page_id)
{
    rcy_set_item_t *item = bucket->first;

    while (item != NULL) {
        if (IS_SAME_PAGID(item->page_id, page_id)) {
            return item;
        }
        item = item->next_item;
    }
    return NULL;
}

static void dtc_rcy_local_add_to_bucket(rcy_local_bucket_t *bucket, rcy_set_item_t *item)
{
    item->next_item = bucket->first;
    bucket->first = item;
    bucket->count++;
}

static status_t dtc_rcy_local_try_alloc_itempool(dtc_rcy_local_set_t *local)
{
    rcy_set_item_pool_t *item_pool;

    if (local->curr_item_pools->hwm < local->pool_capacity) {
        return OG_SUCCESS;
    }
    item_pool = dtc_rcy_local_alloc_itempool(local);
    if (item_pool == NULL) {
        return OG_ERROR;
    }
    local->curr_item_pools->next = item_pool;
    local->curr_item_pools = item_pool;
    return OG_SUCCESS;
}

static bool32 dtc_rcy_rbp_touch_range_connected(const rbp_partial_touch_t *touch, uint64 min_lfn, uint64 max_lfn)
{
    uint64 left_max;
    uint64 right_max;

    if (touch == NULL || !touch->used) {
        return OG_FALSE;
    }
    left_max = (max_lfn == OG_INVALID_ID64) ? max_lfn : (max_lfn + 1);
    right_max = (touch->touch_max_lfn == OG_INVALID_ID64) ? touch->touch_max_lfn : (touch->touch_max_lfn + 1);
    return (bool32)(min_lfn <= right_max && touch->touch_min_lfn <= left_max);
}

static bool32 dtc_rcy_rbp_touch_coalesce_nearest(rcy_set_analyze_rbp_t *meta, uint32 node_id, uint64 min_lfn,
    uint64 max_lfn)
{
    uint32 best_slot = RBP_PARTIAL_TOUCH_SLOT_COUNT;
    uint64 best_span = OG_INVALID_ID64;
    uint64 best_min = 0;
    uint64 best_max = 0;

    for (uint32 i = 0; i < RBP_PARTIAL_TOUCH_SLOT_COUNT; i++) {
        rbp_partial_touch_t *touch = &meta->touches[i];
        uint64 merged_min;
        uint64 merged_max;
        uint64 span;

        if (!touch->used || touch->node_id != node_id) {
            continue;
        }
        merged_min = MIN(touch->touch_min_lfn, min_lfn);
        merged_max = MAX(touch->touch_max_lfn, max_lfn);
        span = merged_max - merged_min;
        if (best_slot == RBP_PARTIAL_TOUCH_SLOT_COUNT || span < best_span) {
            best_slot = i;
            best_span = span;
            best_min = merged_min;
            best_max = merged_max;
        }
    }

    if (best_slot == RBP_PARTIAL_TOUCH_SLOT_COUNT) {
        return OG_FALSE;
    }

    meta->touches[best_slot].touch_min_lfn = best_min;
    meta->touches[best_slot].touch_max_lfn = best_max;
    OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                           "[DTC RCY][RBP][partial] touch slots coalesced overflow_node=%u input=%llu-%llu "
                           "slot=%u merged=%llu-%llu slots=%u",
                           node_id, (uint64)min_lfn, (uint64)max_lfn, best_slot, (uint64)best_min,
                           (uint64)best_max, (uint32)RBP_PARTIAL_TOUCH_SLOT_COUNT);
    return OG_TRUE;
}

void dtc_rcy_rbp_analyze_touch_apply_range(rcy_set_analyze_rbp_t *meta, uint32 node_id, uint64 min_lfn,
    uint64 max_lfn)
{
    uint32 free_slot = RBP_PARTIAL_TOUCH_SLOT_COUNT;
    uint64 merged_min;
    uint64 merged_max;
    bool32 merged;
    uint64 tmp_lfn;

    if (meta == NULL || node_id >= OG_MAX_INSTANCES || min_lfn == 0 || max_lfn == 0) {
        return;
    }
    if (min_lfn > max_lfn) {
        tmp_lfn = min_lfn;
        min_lfn = max_lfn;
        max_lfn = tmp_lfn;
    }

    meta->touched = OG_TRUE;
    merged_min = min_lfn;
    merged_max = max_lfn;
    do {
        merged = OG_FALSE;
        free_slot = RBP_PARTIAL_TOUCH_SLOT_COUNT;
        for (uint32 i = 0; i < RBP_PARTIAL_TOUCH_SLOT_COUNT; i++) {
            rbp_partial_touch_t *touch = &meta->touches[i];

            if (!touch->used) {
                if (free_slot == RBP_PARTIAL_TOUCH_SLOT_COUNT) {
                    free_slot = i;
                }
                continue;
            }
            if (touch->node_id != node_id || !dtc_rcy_rbp_touch_range_connected(touch, merged_min, merged_max)) {
                continue;
            }
            merged_min = MIN(merged_min, touch->touch_min_lfn);
            merged_max = MAX(merged_max, touch->touch_max_lfn);
            touch->used = OG_FALSE;
            merged = OG_TRUE;
        }
    } while (merged);

    if (free_slot < RBP_PARTIAL_TOUCH_SLOT_COUNT) {
        rbp_partial_touch_t *touch = &meta->touches[free_slot];
        touch->used = OG_TRUE;
        touch->node_id = (uint8)node_id;
        touch->touch_min_lfn = merged_min;
        touch->touch_max_lfn = merged_max;
        return;
    }

    if (dtc_rcy_rbp_touch_coalesce_nearest(meta, node_id, merged_min, merged_max)) {
        return;
    }

    meta->overflow_disable_bitmap |= ((uint64)1 << node_id);
    if (!meta->touch_overflow) {
        meta->touch_overflow = OG_TRUE;
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] touch overflow no same-node slot overflow_node=%u range=%llu-%llu",
                       node_id, (uint64)min_lfn, (uint64)max_lfn);
    }
}

static void dtc_rcy_rbp_analyze_touch_apply(rcy_set_analyze_rbp_t *meta, uint32 node_id, uint64 batch_lfn)
{
    dtc_rcy_rbp_analyze_touch_apply_range(meta, node_id, batch_lfn, batch_lfn);
}

static void dtc_rcy_rbp_analyze_merge_meta(rcy_set_analyze_rbp_t *dst, const rcy_set_analyze_rbp_t *src)
{
    if (dst == NULL || src == NULL || !src->touched) {
        return;
    }
    dst->touched = OG_TRUE;
    if (src->expect_lsn > dst->expect_lsn) {
        dst->expect_lsn = src->expect_lsn;
        dst->expect_lfn = src->expect_lfn;
    }
    dst->touch_overflow = (bool8)(dst->touch_overflow || src->touch_overflow);
    dst->overflow_disable_bitmap |= src->overflow_disable_bitmap;
    for (uint32 i = 0; i < RBP_PARTIAL_TOUCH_SLOT_COUNT; i++) {
        const rbp_partial_touch_t *st = &src->touches[i];

        if (!st->used) {
            continue;
        }
        dtc_rcy_rbp_analyze_touch_apply_range(dst, (uint32)st->node_id, st->touch_min_lfn, st->touch_max_lfn);
    }
}

static void dtc_rcy_merge_rcy_item_fields(rcy_set_item_t *dst, const rcy_set_item_t *src,
    dtc_rcy_local_finalize_stat_t *stat)
{
    if (dst == NULL || src == NULL) {
        return;
    }
    if (src->first_dirty_lsn < dst->first_dirty_lsn || dst->first_dirty_lsn == 0) {
        dst->first_dirty_lsn = src->first_dirty_lsn;
        dst->pcn = src->pcn;
    }
    if (src->last_dirty_lsn > dst->last_dirty_lsn) {
        dst->last_dirty_lsn = src->last_dirty_lsn;
    }
    if (src->dirty_min_lfn != 0 && (dst->dirty_min_lfn == 0 || src->dirty_min_lfn < dst->dirty_min_lfn)) {
        dst->dirty_min_lfn = src->dirty_min_lfn;
    }
    if (src->dirty_max_lfn > dst->dirty_max_lfn) {
        dst->dirty_max_lfn = src->dirty_max_lfn;
    }
    dst->need_replay = (bool8)(dst->need_replay || src->need_replay);
    dst->gbp_force_replay = (bool8)(dst->gbp_force_replay || src->gbp_force_replay);
    dst->need_check_leave_changed = (bool8)(dst->need_check_leave_changed || src->need_check_leave_changed);
    {
        bool32 overflow_before = dst->analyze_rbp.touch_overflow;

        dtc_rcy_rbp_analyze_merge_meta(&dst->analyze_rbp, &src->analyze_rbp);
        if (dst->analyze_rbp.touch_overflow && !overflow_before) {
            stat->merge_touch_overflow++;
        }
    }
}

#if DTC_RCY_USE_LEGACY_FINALIZE
static status_t dtc_rcy_global_alloc_item_single(rcy_set_t *rcy_set, rcy_set_item_t **out_item)
{
    rcy_set_item_pool_t *item_pool;
    int64 idx;

    item_pool = rcy_set->curr_item_pools;
    if (item_pool->hwm >= item_pool->capacity) {
        if (dtc_rcy_try_alloc_itempool(rcy_set, item_pool) != OG_SUCCESS) {
            return OG_ERROR;
        }
        item_pool = rcy_set->curr_item_pools;
    }
    idx = item_pool->hwm;
    item_pool->hwm++;
    *out_item = &item_pool->items[idx];
    dtc_rcy_analyze_rbp_reset(&(*out_item)->analyze_rbp);
    return OG_SUCCESS;
}

static status_t dtc_rcy_merge_local_item_into_global(rcy_set_t *rcy_set, const rcy_set_item_t *local_item,
    dtc_rcy_local_finalize_stat_t *stat)
{
    uint32 hash_id = dtc_rcy_bucket_hash(local_item->page_id, rcy_set->bucket_num);
    rcy_set_bucket_t *bucket = &rcy_set->buckets[hash_id];
    rcy_set_item_t *dst = dtc_rcy_get_item(bucket, local_item->page_id);

    if (dst != NULL) {
        dtc_rcy_merge_rcy_item_fields(dst, local_item, stat);
        stat->merge_update_hit++;
        return OG_SUCCESS;
    }
    if (dtc_rcy_global_alloc_item_single(rcy_set, &dst) != OG_SUCCESS) {
        return OG_ERROR;
    }
    *dst = *local_item;
    dst->next_item = NULL;
    dst->merge_next = NULL;
    dst->active_next = NULL;
    dst->active_epoch = 0;
    dtc_rcy_add_to_bucket(bucket, dst);
    stat->merge_insert_new++;
    return OG_SUCCESS;
}
#endif

static status_t dtc_rcy_shard_alloc_item_single(dtc_rcy_merge_shard_ctx_t *shard_ctx, rcy_set_item_t **out_item)
{
    rcy_set_item_pool_t *item_pool;
    int64 idx;

    if (shard_ctx->curr_item_pools == NULL) {
        item_pool = dtc_rcy_shard_alloc_itempool(DTC_RCY_MERGE_SHARD_POOL_CAPACITY);
        if (item_pool == NULL) {
            return OG_ERROR;
        }
        shard_ctx->item_pools = item_pool;
        shard_ctx->curr_item_pools = item_pool;
    }
    item_pool = shard_ctx->curr_item_pools;
    if (item_pool->hwm >= item_pool->capacity) {
        rcy_set_item_pool_t *new_pool = dtc_rcy_shard_alloc_itempool(DTC_RCY_MERGE_SHARD_POOL_CAPACITY);
        if (new_pool == NULL) {
            return OG_ERROR;
        }
        shard_ctx->curr_item_pools->next = new_pool;
        shard_ctx->curr_item_pools = new_pool;
        item_pool = new_pool;
    }
    idx = item_pool->hwm;
    item_pool->hwm++;
    *out_item = &item_pool->items[idx];
    dtc_rcy_analyze_rbp_reset(&(*out_item)->analyze_rbp);
    (*out_item)->merge_next = NULL;
    return OG_SUCCESS;
}

static status_t dtc_rcy_shard_partial_ensure_curr_pool(dtc_rcy_merge_shard_ctx_t *shard_ctx)
{
    rbp_partial_item_pool_t *pool;
    rbp_partial_item_pool_t *new_pool;

    if (shard_ctx->curr_partial_item_pool == NULL) {
        pool = dtc_rcy_rbp_partial_alloc_pool();
        if (pool == NULL) {
            return OG_ERROR;
        }
        shard_ctx->partial_item_pools = pool;
        shard_ctx->curr_partial_item_pool = pool;
        return OG_SUCCESS;
    }
    pool = shard_ctx->curr_partial_item_pool;
    if (pool->hwm >= RBP_PARTIAL_ITEM_POOL_SIZE) {
        if (pool->next == NULL) {
            new_pool = dtc_rcy_rbp_partial_alloc_pool();
            if (new_pool == NULL) {
                return OG_ERROR;
            }
            pool->next = new_pool;
        }
        shard_ctx->curr_partial_item_pool = pool->next;
        return OG_SUCCESS;
    }
    return OG_SUCCESS;
}

static status_t dtc_rcy_shard_partial_take_item(dtc_rcy_merge_shard_ctx_t *shard_ctx, rbp_partial_item_t **out_item)
{
    rbp_partial_item_pool_t *pool = shard_ctx->curr_partial_item_pool;

    if (pool == NULL || pool->hwm >= RBP_PARTIAL_ITEM_POOL_SIZE) {
        return OG_ERROR;
    }
    *out_item = &pool->items[pool->hwm++];
    shard_ctx->partial_item_count++;
    return OG_SUCCESS;
}

static inline void dtc_rcy_local_append_merge_shard_chain(dtc_rcy_local_set_t *local, rcy_set_item_t *item,
    page_id_t page_id)
{
    /*
     * Merge workers insert into the global rcy_set without taking bucket locks.
     * Partition by the global bucket hash so one global bucket is owned by only
     * one merge shard, even when the local-set bucket count differs.
     */
    uint32 hash_id = dtc_rcy_bucket_hash(page_id, OG_RCY_SET_BUCKET);
    uint32 shard_id = hash_id % DTC_RCY_ANALYZE_MERGE_SHARD_NUM;

    item->merge_next = NULL;
    if (local->merge_shard_tails[shard_id] == NULL) {
        local->merge_shard_heads[shard_id] = item;
    } else {
        local->merge_shard_tails[shard_id]->merge_next = item;
    }
    local->merge_shard_tails[shard_id] = item;
}

static inline bool32 dtc_rcy_local_item_after_prune(const rcy_set_item_t *item, uint64 prune_lfn)
{
    if (item == NULL || !item->need_replay) {
        return OG_FALSE;
    }
    if (prune_lfn == 0) {
        return OG_TRUE;
    }
    return (bool32)(item->dirty_max_lfn == 0 || item->dirty_max_lfn >= prune_lfn);
}

static void dtc_rcy_local_reset_active_chains(dtc_rcy_local_set_t *local)
{
    errno_t ret;

    ret = memset_sp(local->active_shard_heads, sizeof(local->active_shard_heads), 0,
                    sizeof(local->active_shard_heads));
    knl_securec_check(ret);
    ret = memset_sp(local->active_shard_tails, sizeof(local->active_shard_tails), 0,
                    sizeof(local->active_shard_tails));
    knl_securec_check(ret);
    local->active_item_count = 0;
}

static void dtc_rcy_local_append_active_shard_chain(dtc_rcy_local_set_t *local, rcy_set_item_t *item)
{
    uint32 hash_id;
    uint32 shard_id;

    if (!local->active_tracking || item == NULL || item->active_epoch == local->active_epoch ||
        !dtc_rcy_local_item_after_prune(item, local->active_prune_lfn)) {
        return;
    }
    hash_id = dtc_rcy_bucket_hash(item->page_id, OG_RCY_SET_BUCKET);
    shard_id = hash_id % DTC_RCY_ANALYZE_MERGE_SHARD_NUM;
    item->active_next = NULL;
    item->active_epoch = local->active_epoch;
    if (local->active_shard_tails[shard_id] == NULL) {
        local->active_shard_heads[shard_id] = item;
    } else {
        local->active_shard_tails[shard_id]->active_next = item;
    }
    local->active_shard_tails[shard_id] = item;
    local->active_item_count++;
}

void dtc_rcy_local_set_enable_active_tracking(dtc_rcy_local_set_t *local)
{
    if (local == NULL || !local->inited) {
        return;
    }
    local->active_tracking = OG_TRUE;
    local->active_rebuild_done = OG_TRUE;
    local->active_epoch = 1;
    local->active_prune_lfn = 0;
    local->active_rebuild_pool = NULL;
    local->active_rebuild_idx = 0;
    dtc_rcy_local_reset_active_chains(local);
}

void dtc_rcy_local_set_begin_active_rebuild(dtc_rcy_local_set_t *local, uint64 prune_lfn)
{
    if (local == NULL || !local->inited || !local->active_tracking || local->active_prune_lfn >= prune_lfn) {
        return;
    }
    local->active_prune_lfn = prune_lfn;
    local->active_epoch++;
    if (local->active_epoch == 0) {
        local->active_epoch = 1;
    }
    dtc_rcy_local_reset_active_chains(local);
    local->active_rebuild_pool = local->item_pools;
    local->active_rebuild_idx = 0;
    local->active_rebuild_done = (bool8)(local->active_rebuild_pool == NULL);
}

void dtc_rcy_local_set_rebuild_active_budget(dtc_rcy_local_set_t *local, uint32 budget)
{
    uint32 scanned = 0;

    if (local == NULL || !local->inited || !local->active_tracking || local->active_rebuild_done) {
        return;
    }
    while (local->active_rebuild_pool != NULL && scanned < budget) {
        rcy_set_item_pool_t *pool = local->active_rebuild_pool;

        while (local->active_rebuild_idx < pool->hwm && scanned < budget) {
            rcy_set_item_t *item = &pool->items[local->active_rebuild_idx++];

            dtc_rcy_local_append_active_shard_chain(local, item);
            scanned++;
        }
        if (local->active_rebuild_idx >= pool->hwm) {
            local->active_rebuild_pool = pool->next;
            local->active_rebuild_idx = 0;
        }
    }
    if (local->active_rebuild_pool == NULL) {
        local->active_rebuild_done = OG_TRUE;
    }
}

bool32 dtc_rcy_local_set_active_ready(const dtc_rcy_local_set_t *local)
{
    return (bool32)(local != NULL && local->inited && local->active_tracking && local->active_rebuild_done);
}

static status_t dtc_rcy_merge_shard_item_into_global(rcy_set_t *rcy_set, dtc_rcy_merge_shard_ctx_t *shard_ctx,
    const rcy_set_item_t *local_item, dtc_rcy_merge_shard_stat_t *stat, rcy_set_item_t **merged_item)
{
    uint32 hash_id = dtc_rcy_bucket_hash(local_item->page_id, rcy_set->bucket_num);
    rcy_set_bucket_t *bucket = &rcy_set->buckets[hash_id];
    rcy_set_item_t *dst = dtc_rcy_get_item(bucket, local_item->page_id);
    dtc_rcy_local_finalize_stat_t touch_stat = { 0 };

    if (dst != NULL) {
        dtc_rcy_merge_rcy_item_fields(dst, local_item, &touch_stat);
        stat->merge_update_hit++;
        stat->merge_touch_overflow += touch_stat.merge_touch_overflow;
        if (merged_item != NULL) {
            *merged_item = dst;
        }
        return OG_SUCCESS;
    }
    if (dtc_rcy_shard_alloc_item_single(shard_ctx, &dst) != OG_SUCCESS) {
        return OG_ERROR;
    }
    *dst = *local_item;
    dst->next_item = NULL;
    dst->merge_next = NULL;
    dst->active_next = NULL;
    dst->active_epoch = 0;
    dtc_rcy_add_to_bucket(bucket, dst);
    stat->merge_insert_new++;
    if (merged_item != NULL) {
        *merged_item = dst;
    }
    return OG_SUCCESS;
}

static rbp_partial_item_t *dtc_rcy_merge_partial_apply_one(rbp_partial_context_t *ctx,
    dtc_rcy_merge_shard_ctx_t *shard_ctx, page_id_t page_id, rcy_set_item_t *rcy_item,
    dtc_rcy_merge_shard_stat_t *stat)
{
    uint32 hash_id = dtc_rcy_bucket_hash(page_id, ctx->bucket_num);
    rbp_partial_bucket_t *bucket = &ctx->buckets[hash_id];
    rbp_partial_item_t *item = NULL;
    dtc_rcy_local_finalize_stat_t partial_stat = { 0 };
    date_t bucket_lock_begin;
    errno_t ret;

    if (shard_ctx != NULL) {
        if (dtc_rcy_shard_partial_ensure_curr_pool(shard_ctx) != OG_SUCCESS) {
            return NULL;
        }
    }

    bucket_lock_begin = cm_now();
    cm_spin_lock(&bucket->lock, NULL);
    item = dtc_rcy_rbp_partial_find_locked(bucket, page_id);
    if (item != NULL) {
        dtc_rcy_rbp_partial_materialize_merge_existing(item, rcy_item, ctx, &partial_stat);
        cm_spin_unlock(&bucket->lock);
        stat->partial_bucket_lock_us += (uint64)(cm_now() - bucket_lock_begin);
        stat->partial_touch_overflow += partial_stat.partial_touch_overflow;
        return item;
    }
    if (shard_ctx != NULL) {
        if (dtc_rcy_shard_partial_take_item(shard_ctx, &item) != OG_SUCCESS) {
            cm_spin_unlock(&bucket->lock);
            stat->partial_bucket_lock_us += (uint64)(cm_now() - bucket_lock_begin);
            return NULL;
        }
    } else {
        date_t global_lock_begin = cm_now();

        item = dtc_rcy_rbp_partial_alloc_item(ctx, NULL);
        stat->partial_global_lock_us += (uint64)(cm_now() - global_lock_begin);
        if (item == NULL) {
            cm_spin_unlock(&bucket->lock);
            stat->partial_bucket_lock_us += (uint64)(cm_now() - bucket_lock_begin);
            return NULL;
        }
    }
    item->page_id = page_id;
    item->rcy_item = rcy_item;
    item->expect_lsn = rcy_item->analyze_rbp.expect_lsn;
    item->expect_lfn = rcy_item->analyze_rbp.expect_lfn;
    item->touch_overflow = rcy_item->analyze_rbp.touch_overflow;
    item->best_lsn = 0;
    item->best_source_node = OG_INVALID_ID32;
    item->next = bucket->first;
    bucket->first = item;
    bucket->count++;
    ret = memcpy_sp(item->touches, sizeof(item->touches), rcy_item->analyze_rbp.touches,
                    sizeof(rcy_item->analyze_rbp.touches));
    knl_securec_check(ret);
    cm_spin_unlock(&bucket->lock);
    stat->partial_bucket_lock_us += (uint64)(cm_now() - bucket_lock_begin);
    stat->partial_items_created++;
    partial_stat.partial_touch_overflow = 0;
    dtc_rcy_rbp_partial_materialize_apply_overflow(ctx, item, rcy_item->analyze_rbp.overflow_disable_bitmap,
        OG_FALSE, &partial_stat);
    stat->partial_touch_overflow += partial_stat.partial_touch_overflow;
    return item;
}

static void dtc_rcy_merge_shard_worker_proc(thread_t *thread)
{
    dtc_rcy_merge_shard_worker_arg_t *arg = (dtc_rcy_merge_shard_worker_arg_t *)thread->argument;
    dtc_rcy_merge_shard_ctx_t *shard_ctx = arg->shard_ctx;
    rcy_set_t *rcy_set = arg->rcy_set;
    rbp_partial_context_t *partial_ctx = arg->partial_ctx;
    uint32 shard_id = arg->shard_id;
    rcy_set_item_pool_t *pool = NULL;
    date_t phase1_begin;
    date_t phase2_begin;

    arg->ret = OG_SUCCESS;
    phase1_begin = cm_now();
    for (uint32 slot = 0; slot < arg->local_count; slot++) {
        dtc_rcy_local_set_t *local = &arg->locals[slot];
        rcy_set_item_t *local_item;

        if (!local->inited) {
            continue;
        }
        local_item = arg->use_active ? local->active_shard_heads[shard_id] : local->merge_shard_heads[shard_id];
        while (local_item != NULL) {
            rcy_set_item_t *merged_item = NULL;
            rcy_set_item_t *next_item = arg->use_active ? local_item->active_next : local_item->merge_next;

            shard_ctx->stat.merge_scan_total++;
            if (arg->filter != NULL && !arg->filter(local_item, arg->filter_arg)) {
                shard_ctx->stat.merge_scan_skipped++;
                local_item = next_item;
                continue;
            }
            if (dtc_rcy_merge_shard_item_into_global(rcy_set, shard_ctx, local_item, &shard_ctx->stat,
                &merged_item) !=
                OG_SUCCESS) {
                arg->ret = OG_ERROR;
                return;
            }
            if (partial_ctx != NULL && dtc_rcy_rbp_partial_collecting(arg->session) && merged_item != NULL &&
                merged_item->need_replay && merged_item->analyze_rbp.touched &&
                merged_item->analyze_rbp.expect_lsn != 0) {
                shard_ctx->stat.rcy_items_scanned++;
                if (dtc_rcy_merge_partial_apply_one(partial_ctx, shard_ctx, merged_item->page_id, merged_item,
                    &shard_ctx->stat) == NULL) {
                    OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] shard materialize failed page %u-%u shard=%u",
                                   merged_item->page_id.file, merged_item->page_id.page, arg->shard_id);
                    arg->ret = OG_ERROR;
                    return;
                }
            }
            local_item = next_item;
        }
    }
    shard_ctx->stat.merge_rcy_us = (uint64)(cm_now() - phase1_begin);

    if (partial_ctx == NULL || !dtc_rcy_rbp_partial_collecting(arg->session)) {
        return;
    }

    phase2_begin = cm_now();
#if DTC_RCY_USE_LEGACY_FINALIZE
    pool = shard_ctx->item_pools;
    while (pool != NULL) {
        for (int64 i = 0; i < pool->hwm; i++) {
            rcy_set_item_t *rcy_item = &pool->items[i];

            shard_ctx->stat.rcy_items_scanned++;
            if (!rcy_item->need_replay || !rcy_item->analyze_rbp.touched || rcy_item->analyze_rbp.expect_lsn == 0) {
                continue;
            }
            if (dtc_rcy_merge_partial_apply_one(partial_ctx, shard_ctx, rcy_item->page_id, rcy_item,
                &shard_ctx->stat) == NULL) {
                OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] shard materialize failed page %u-%u shard=%u",
                               rcy_item->page_id.file, rcy_item->page_id.page, arg->shard_id);
                arg->ret = OG_ERROR;
                return;
            }
        }
        pool = pool->next;
    }
#else
    (void)pool;
#endif
    shard_ctx->stat.merge_partial_us = (uint64)(cm_now() - phase2_begin);
}

static void dtc_rcy_attach_shard_pools(rcy_set_t *rcy_set, dtc_rcy_merge_shard_ctx_t *shard_ctxs, uint32 shard_num)
{
    rcy_set_item_pool_t *tail = rcy_set->item_pools;
    rcy_set_item_pool_t *last = tail;

    if (tail == NULL) {
        return;
    }
    while (tail->next != NULL) {
        tail = tail->next;
    }
    last = tail;
    for (uint32 i = 0; i < shard_num; i++) {
        if (shard_ctxs[i].item_pools == NULL) {
            continue;
        }
        tail->next = shard_ctxs[i].item_pools;
        while (tail->next != NULL) {
            tail = tail->next;
        }
        last = tail;
    }
    rcy_set->curr_item_pools = last;
}

static void dtc_rcy_transfer_shard_pools_to_rcy_set(rcy_set_t *rcy_set, dtc_rcy_merge_shard_ctx_t *shard_ctxs,
    uint32 shard_num)
{
    dtc_rcy_attach_shard_pools(rcy_set, shard_ctxs, shard_num);
    for (uint32 i = 0; i < shard_num; i++) {
        shard_ctxs[i].item_pools = NULL;
        shard_ctxs[i].curr_item_pools = NULL;
    }
}

static void dtc_rcy_attach_shard_partial_pools(rbp_partial_context_t *ctx, dtc_rcy_merge_shard_ctx_t *shard_ctxs,
    uint32 shard_num, uint64 *attached_count)
{
    rbp_partial_item_pool_t *tail;

    if (ctx == NULL || !ctx->enabled || ctx->item_pools == NULL) {
        return;
    }
    tail = ctx->item_pools;
    while (tail->next != NULL) {
        tail = tail->next;
    }
    for (uint32 i = 0; i < shard_num; i++) {
        if (shard_ctxs[i].partial_item_pools == NULL) {
            continue;
        }
        tail->next = shard_ctxs[i].partial_item_pools;
        while (tail->next != NULL) {
            tail = tail->next;
        }
        if (attached_count != NULL) {
            *attached_count += shard_ctxs[i].partial_item_count;
        }
    }
    ctx->curr_item_pool = tail;
}

static bool32 dtc_rcy_shard_partial_pools_exist(dtc_rcy_merge_shard_ctx_t *shard_ctxs, uint32 shard_num)
{
    for (uint32 i = 0; i < shard_num; i++) {
        if (shard_ctxs[i].partial_item_pools != NULL) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static void dtc_rcy_free_shard_partial_pools(dtc_rcy_merge_shard_ctx_t *shard_ctxs, uint32 shard_num)
{
    for (uint32 i = 0; i < shard_num; i++) {
        rbp_partial_item_pool_t *pool = shard_ctxs[i].partial_item_pools;

        while (pool != NULL) {
            rbp_partial_item_pool_t *next = pool->next;

            CM_FREE_PTR(pool);
            pool = next;
        }
        shard_ctxs[i].partial_item_pools = NULL;
        shard_ctxs[i].curr_partial_item_pool = NULL;
        shard_ctxs[i].partial_item_count = 0;
    }
}

static void dtc_rcy_transfer_shard_partial_pools_to_ctx(rbp_partial_context_t *ctx,
    dtc_rcy_merge_shard_ctx_t *shard_ctxs, uint32 shard_num)
{
    uint64 attached_count = 0;

    if (!dtc_rcy_shard_partial_pools_exist(shard_ctxs, shard_num)) {
        return;
    }
    if (ctx == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] shard partial pool transfer skipped: ctx is NULL");
        dtc_rcy_free_shard_partial_pools(shard_ctxs, shard_num);
        return;
    }
    if (!ctx->enabled) {
        OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] shard partial pool transfer skipped: ctx disabled");
        dtc_rcy_free_shard_partial_pools(shard_ctxs, shard_num);
        return;
    }
    if (ctx->item_pools == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] shard partial pool transfer skipped: item_pools is NULL");
        dtc_rcy_free_shard_partial_pools(shard_ctxs, shard_num);
        return;
    }
    dtc_rcy_attach_shard_partial_pools(ctx, shard_ctxs, shard_num, &attached_count);
    ctx->item_count += attached_count;
    for (uint32 i = 0; i < shard_num; i++) {
        shard_ctxs[i].partial_item_pools = NULL;
        shard_ctxs[i].curr_partial_item_pool = NULL;
        shard_ctxs[i].partial_item_count = 0;
    }
}

static void dtc_rcy_transfer_all_shard_resources(rcy_set_t *rcy_set, rbp_partial_context_t *partial_ctx,
    dtc_rcy_merge_shard_ctx_t *shard_ctxs, uint32 shard_num)
{
    dtc_rcy_transfer_shard_pools_to_rcy_set(rcy_set, shard_ctxs, shard_num);
    dtc_rcy_transfer_shard_partial_pools_to_ctx(partial_ctx, shard_ctxs, shard_num);
}

static void dtc_rcy_merge_shard_stats_aggregate(dtc_rcy_local_finalize_stat_t *stat,
    const dtc_rcy_merge_shard_ctx_t *shard_ctxs, uint32 shard_num)
{
    uint64 merge_rcy_max = 0;
    uint64 merge_partial_max = 0;

    for (uint32 i = 0; i < shard_num; i++) {
        const dtc_rcy_merge_shard_stat_t *shard_stat = &shard_ctxs[i].stat;

        merge_rcy_max = MAX(merge_rcy_max, shard_stat->merge_rcy_us);
        merge_partial_max = MAX(merge_partial_max, shard_stat->merge_partial_us);
        stat->merge_rcy_us_sum += shard_stat->merge_rcy_us;
        stat->merge_partial_us_sum += shard_stat->merge_partial_us;
        stat->merge_scan_total += shard_stat->merge_scan_total;
        stat->merge_scan_skipped += shard_stat->merge_scan_skipped;
        stat->merge_insert_new += shard_stat->merge_insert_new;
        stat->merge_update_hit += shard_stat->merge_update_hit;
        stat->merge_touch_overflow += shard_stat->merge_touch_overflow;
        stat->rcy_items_scanned += shard_stat->rcy_items_scanned;
        stat->partial_items_created += shard_stat->partial_items_created;
        stat->partial_touch_overflow += shard_stat->partial_touch_overflow;
        stat->partial_bucket_lock_us += shard_stat->partial_bucket_lock_us;
        stat->partial_global_lock_us += shard_stat->partial_global_lock_us;
    }
    stat->merge_rcy_us = merge_rcy_max;
    stat->merge_partial_us = merge_partial_max;
    stat->local_items_scanned = stat->merge_insert_new + stat->merge_update_hit;
}

static status_t dtc_rcy_merge_local_rcy_sets_sharded(knl_session_t *session, dtc_rcy_local_set_t *locals,
    uint32 local_count, dtc_rcy_local_item_filter_t filter, void *filter_arg, bool32 use_active,
    dtc_rcy_local_finalize_stat_t *stat)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    rbp_partial_context_t *partial_ctx = &dtc_rcy->rbp_partial_ctx;
    dtc_rcy_merge_shard_ctx_t shard_ctxs[DTC_RCY_ANALYZE_MERGE_SHARD_NUM];
    dtc_rcy_merge_shard_worker_arg_t shard_args[DTC_RCY_ANALYZE_MERGE_SHARD_NUM];
    thread_t shard_threads[DTC_RCY_ANALYZE_MERGE_SHARD_NUM];
    date_t merge_begin = cm_now();
    uint64 global_items_before = rcy_set->size;
    status_t ret = OG_SUCCESS;
    errno_t memset_ret;

    memset_ret = memset_sp(shard_ctxs, sizeof(shard_ctxs), 0, sizeof(shard_ctxs));
    knl_securec_check(memset_ret);
    memset_ret = memset_sp(shard_args, sizeof(shard_args), 0, sizeof(shard_args));
    knl_securec_check(memset_ret);
    memset_ret = memset_sp(shard_threads, sizeof(shard_threads), 0, sizeof(shard_threads));
    knl_securec_check(memset_ret);

    if (global_items_before != 0) {
        OG_LOG_RUN_INF("[DTC RCY][RBP][partial] sharded finalize merges into non-empty global set, count=%llu",
                       global_items_before);
    }

    for (uint32 shard_id = 0; shard_id < DTC_RCY_ANALYZE_MERGE_SHARD_NUM; shard_id++) {
        shard_ctxs[shard_id].shard_id = shard_id;
        shard_args[shard_id].session = session;
        shard_args[shard_id].shard_id = shard_id;
        shard_args[shard_id].rcy_set = rcy_set;
        shard_args[shard_id].partial_ctx = partial_ctx;
        shard_args[shard_id].shard_ctx = &shard_ctxs[shard_id];
        shard_args[shard_id].locals = locals;
        shard_args[shard_id].local_count = local_count;
        shard_args[shard_id].filter = filter;
        shard_args[shard_id].filter_arg = filter_arg;
        shard_args[shard_id].use_active = use_active;
        shard_args[shard_id].ret = OG_SUCCESS;
        ret = cm_create_thread(dtc_rcy_merge_shard_worker_proc, 0, &shard_args[shard_id], &shard_threads[shard_id]);
        if (ret != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to create merge shard worker, shard=%u", shard_id);
            for (uint32 j = 0; j < shard_id; j++) {
                cm_close_thread(&shard_threads[j]);
            }
            dtc_rcy_transfer_all_shard_resources(rcy_set, partial_ctx, shard_ctxs, DTC_RCY_ANALYZE_MERGE_SHARD_NUM);
            return ret;
        }
    }

    for (uint32 shard_id = 0; shard_id < DTC_RCY_ANALYZE_MERGE_SHARD_NUM; shard_id++) {
        cm_close_thread(&shard_threads[shard_id]);
        if (shard_args[shard_id].ret != OG_SUCCESS) {
            ret = shard_args[shard_id].ret;
        }
    }
    dtc_rcy_transfer_all_shard_resources(rcy_set, partial_ctx, shard_ctxs, DTC_RCY_ANALYZE_MERGE_SHARD_NUM);
    if (ret != OG_SUCCESS) {
        return ret;
    }

    dtc_rcy_merge_shard_stats_aggregate(stat, shard_ctxs, DTC_RCY_ANALYZE_MERGE_SHARD_NUM);
    stat->merge_us = (uint64)(cm_now() - merge_begin);
    stat->merge_fused = 1;
    stat->materialize_us = 0;
    stat->global_items_after = global_items_before + stat->merge_insert_new;
    rcy_set->size = stat->global_items_after;
    OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] fused merge done: shard_num=%u partial_items=%llu rcy_scanned=%llu",
                   (uint32)DTC_RCY_ANALYZE_MERGE_SHARD_NUM, stat->partial_items_created, stat->rcy_items_scanned);
    return OG_SUCCESS;
}

static rcy_set_item_t *dtc_rcy_compact_get_item(rcy_set_item_t *head, page_id_t page_id)
{
    rcy_set_item_t *item = head;

    while (item != NULL) {
        if (IS_SAME_PAGID(item->page_id, page_id)) {
            return item;
        }
        item = item->merge_next;
    }
    return NULL;
}

static void dtc_rcy_compact_shard_worker_proc(thread_t *thread)
{
    dtc_rcy_compact_shard_worker_arg_t *arg = (dtc_rcy_compact_shard_worker_arg_t *)thread->argument;
    rcy_set_item_t **dedup_buckets = NULL;
    uint64 bucket_size = (uint64)arg->bucket_count * sizeof(rcy_set_item_t *);
    date_t begin = cm_now();
    errno_t ret;

    arg->ret = OG_SUCCESS;
    dedup_buckets = (rcy_set_item_t **)malloc(bucket_size);
    if (dedup_buckets == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, bucket_size, "dtc rcy compact merge buckets");
        arg->ret = OG_ERROR;
        return;
    }
    ret = memset_sp(dedup_buckets, bucket_size, 0, bucket_size);
    knl_securec_check(ret);

    for (uint32 slot = 0; slot < arg->local_count; slot++) {
        dtc_rcy_local_set_t *local = &arg->locals[slot];
        rcy_set_item_t *item;

        if (!local->inited) {
            continue;
        }
        item = local->merge_shard_heads[arg->shard_id];
        while (item != NULL) {
            rcy_set_item_t *next = item->merge_next;
            uint32 hash_id = dtc_rcy_bucket_hash(item->page_id, OG_RCY_SET_BUCKET);
            uint32 bucket_id = hash_id / DTC_RCY_ANALYZE_MERGE_SHARD_NUM;
            rcy_set_item_t *dst;
            dtc_rcy_local_finalize_stat_t touch_stat = { 0 };

            arg->stat.merge_scan_total++;
            if ((hash_id % DTC_RCY_ANALYZE_MERGE_SHARD_NUM) != arg->shard_id || bucket_id >= arg->bucket_count) {
                OG_LOG_RUN_ERR("[DTC RCY][local merge] compact shard mismatch: page=%u-%u hash=%u shard=%u "
                               "expected=%u bucket=%u/%u",
                               item->page_id.file, item->page_id.page, hash_id,
                               hash_id % DTC_RCY_ANALYZE_MERGE_SHARD_NUM, arg->shard_id, bucket_id,
                               arg->bucket_count);
                arg->ret = OG_ERROR;
                CM_FREE_PTR(dedup_buckets);
                return;
            }
            if (arg->filter != NULL && !arg->filter(item, arg->filter_arg)) {
                arg->stat.merge_scan_skipped++;
                item = next;
                continue;
            }
            dst = dtc_rcy_compact_get_item(dedup_buckets[bucket_id], item->page_id);
            if (dst != NULL) {
                dtc_rcy_merge_rcy_item_fields(dst, item, &touch_stat);
                arg->stat.merge_touch_overflow += touch_stat.merge_touch_overflow;
                arg->duplicate_count++;
                item = next;
                continue;
            }
            item->merge_next = dedup_buckets[bucket_id];
            dedup_buckets[bucket_id] = item;
            arg->unique_count++;
            item = next;
        }
    }

    for (uint32 bucket_id = 0; bucket_id < arg->bucket_count; bucket_id++) {
        rcy_set_item_t *item = dedup_buckets[bucket_id];

        while (item != NULL) {
            rcy_set_item_t *next = item->merge_next;

            dtc_rcy_local_append_merge_shard_chain(arg->compact_local, item, item->page_id);
            item = next;
        }
    }
    arg->compact_us = (uint64)(cm_now() - begin);
    CM_FREE_PTR(dedup_buckets);
}

static void dtc_rcy_compact_shard_stats_aggregate(dtc_rcy_local_finalize_stat_t *stat,
    dtc_rcy_compact_shard_worker_arg_t *args, uint32 shard_num, uint64 *unique_count, uint64 *duplicate_count,
    uint64 *compact_worker_us)
{
    *unique_count = 0;
    *duplicate_count = 0;
    *compact_worker_us = 0;
    for (uint32 i = 0; i < shard_num; i++) {
        stat->merge_scan_total += args[i].stat.merge_scan_total;
        stat->merge_scan_skipped += args[i].stat.merge_scan_skipped;
        stat->merge_touch_overflow += args[i].stat.merge_touch_overflow;
        *unique_count += args[i].unique_count;
        *duplicate_count += args[i].duplicate_count;
        *compact_worker_us = MAX(*compact_worker_us, args[i].compact_us);
    }
}

static status_t dtc_rcy_compact_local_sets_for_merge(dtc_rcy_local_set_t *locals, uint32 local_count,
    dtc_rcy_local_item_filter_t filter, void *filter_arg, dtc_rcy_local_set_t *compact_local,
    dtc_rcy_local_finalize_stat_t *stat, uint64 *unique_count, uint64 *duplicate_count, uint64 *compact_us,
    uint64 *compact_worker_us)
{
    dtc_rcy_compact_shard_worker_arg_t args[DTC_RCY_ANALYZE_MERGE_SHARD_NUM];
    thread_t threads[DTC_RCY_ANALYZE_MERGE_SHARD_NUM];
    uint32 bucket_count = (OG_RCY_SET_BUCKET + DTC_RCY_ANALYZE_MERGE_SHARD_NUM - 1) /
        DTC_RCY_ANALYZE_MERGE_SHARD_NUM;
    date_t begin = cm_now();
    status_t ret = OG_SUCCESS;
    errno_t memset_ret;

    *unique_count = 0;
    *duplicate_count = 0;
    *compact_us = 0;
    *compact_worker_us = 0;
    memset_ret = memset_sp(compact_local, sizeof(*compact_local), 0, sizeof(*compact_local));
    knl_securec_check(memset_ret);
    memset_ret = memset_sp(args, sizeof(args), 0, sizeof(args));
    knl_securec_check(memset_ret);
    memset_ret = memset_sp(threads, sizeof(threads), 0, sizeof(threads));
    knl_securec_check(memset_ret);
    compact_local->bucket_num = OG_RCY_SET_BUCKET;
    compact_local->inited = OG_TRUE;

    for (uint32 shard_id = 0; shard_id < DTC_RCY_ANALYZE_MERGE_SHARD_NUM; shard_id++) {
        args[shard_id].shard_id = shard_id;
        args[shard_id].bucket_count = bucket_count;
        args[shard_id].locals = locals;
        args[shard_id].local_count = local_count;
        args[shard_id].filter = filter;
        args[shard_id].filter_arg = filter_arg;
        args[shard_id].compact_local = compact_local;
        args[shard_id].ret = OG_SUCCESS;
        ret = cm_create_thread(dtc_rcy_compact_shard_worker_proc, 0, &args[shard_id], &threads[shard_id]);
        if (ret != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY][local merge] failed to create compact shard worker, shard=%u", shard_id);
            for (uint32 j = 0; j < shard_id; j++) {
                cm_close_thread(&threads[j]);
            }
            return ret;
        }
    }

    for (uint32 shard_id = 0; shard_id < DTC_RCY_ANALYZE_MERGE_SHARD_NUM; shard_id++) {
        cm_close_thread(&threads[shard_id]);
        if (args[shard_id].ret != OG_SUCCESS) {
            ret = args[shard_id].ret;
        }
    }
    dtc_rcy_compact_shard_stats_aggregate(stat, args, DTC_RCY_ANALYZE_MERGE_SHARD_NUM, unique_count,
        duplicate_count, compact_worker_us);
    *compact_us = (uint64)(cm_now() - begin);
    return ret;
}

/* Partial parallel analyze only: no dtc_rcy_handle_pcn_discon(); restore/PITR uses global dtc_rcy_record_page(). */
status_t dtc_rcy_record_page_into_local(knl_session_t *session, dtc_rcy_local_set_t *local, page_id_t page_id,
    uint64 lsn, uint64 batch_lfn, uint32 pcn, dtc_rcy_analysis_group_diag_t *diag,
    dtc_rcy_analysis_group_count_t *counts)
{
    uint32 hash_id;
    rcy_local_bucket_t *bucket;
    rcy_set_item_t *item;
    rcy_set_item_pool_t *item_pool;
    int64 idx;
    date_t record_begin = (diag == NULL) ? 0 : cm_now();

    if (local == NULL || !local->inited) {
        return OG_ERROR;
    }
    hash_id = dtc_rcy_bucket_hash(page_id, local->bucket_num);
    bucket = &local->buckets[hash_id];

    DTC_RCY_DIAG_INC(diag, counts, record_calls);
    item = dtc_rcy_local_get_item(bucket, page_id);
    if (item != NULL) {
        DTC_RCY_DIAG_INC(diag, counts, record_hit);
        item->need_replay = OG_TRUE;
        /* Batches are analyzed concurrently, so an older record may arrive after a newer one.
         * The base pcn must always pair with the earliest analyzed record of the page. */
        if (lsn < item->first_dirty_lsn) {
            item->first_dirty_lsn = lsn;
            item->pcn = pcn;
        }
        if (lsn > item->last_dirty_lsn) {
            item->last_dirty_lsn = lsn;
        }
        if (batch_lfn != 0) {
            item->dirty_min_lfn = (item->dirty_min_lfn == 0) ? batch_lfn : MIN(item->dirty_min_lfn, batch_lfn);
            item->dirty_max_lfn = MAX(item->dirty_max_lfn, batch_lfn);
        }
        dtc_rcy_local_append_active_shard_chain(local, item);
        if (diag != NULL) {
            diag->record_us += (uint64)(cm_now() - record_begin);
        }
        return OG_SUCCESS;
    }
    {
        date_t alloc_begin = (diag == NULL) ? 0 : cm_now();

        if (dtc_rcy_local_try_alloc_itempool(local) != OG_SUCCESS) {
            return OG_ERROR;
        }
        if (diag != NULL) {
            diag->alloc_itempool_us += (uint64)(cm_now() - alloc_begin);
        }
    }
    item_pool = local->curr_item_pools;
    idx = item_pool->hwm;
    item_pool->hwm++;
    item = &item_pool->items[idx];
    item->page_id = page_id;
    item->merge_next = NULL;
    item->active_next = NULL;
    item->active_epoch = 0;
    item->first_dirty_lsn = lsn;
    item->last_dirty_lsn = lsn;
    item->dirty_min_lfn = batch_lfn;
    item->dirty_max_lfn = batch_lfn;
    item->pcn = pcn;
    item->need_replay = OG_TRUE;
    item->rbp_required = OG_FALSE;
    item->rbp_verified = OG_FALSE;
    item->need_check_leave_changed = OG_FALSE;
    item->rbp_checkpoint_required = OG_FALSE;
    item->rbp_checkpoint_covered = OG_FALSE;
    dtc_rcy_analyze_rbp_reset(&item->analyze_rbp);
    DTC_RCY_DIAG_INC(diag, counts, record_new);
    {
        date_t drc_begin = (diag == NULL) ? 0 : cm_now();

        if (drc_get_page_master_id(page_id, &item->master_id) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY][local rcy] failed to get master id of page [%u-%u]", page_id.file, page_id.page);
            return OG_ERROR;
        }
        if (diag != NULL) {
            diag->drc_master_us += (uint64)(cm_now() - drc_begin);
        }
    }
    dtc_rcy_local_add_to_bucket(bucket, item);
    dtc_rcy_local_append_merge_shard_chain(local, item, page_id);
    dtc_rcy_local_append_active_shard_chain(local, item);
    if (diag != NULL) {
        diag->record_us += (uint64)(cm_now() - record_begin);
    }
    (void)session;
    return OG_SUCCESS;
}

static status_t dtc_rcy_record_page_local(uint32 worker_slot, page_id_t page_id, uint64 lsn, uint64 batch_lfn,
    uint32 pcn, dtc_rcy_analysis_group_diag_t *diag, dtc_rcy_analysis_group_count_t *counts)
{
    dtc_rcy_local_set_t *local = &DTC_RCY_CONTEXT->analyze_ctx.local_rcy[worker_slot];

    return dtc_rcy_record_page_into_local(NULL, local, page_id, lsn, batch_lfn, pcn, diag, counts);
}

void dtc_rcy_rbp_analyze_leave_into_local(dtc_rcy_local_set_t *local, page_id_t page_id, uint32 node_id,
    uint64 batch_lfn, uint64 changed_lsn, dtc_rcy_analysis_group_diag_t *diag,
    dtc_rcy_analysis_group_count_t *counts)
{
    uint32 hash_id;
    rcy_local_bucket_t *bucket;
    rcy_set_item_t *item;
    date_t partial_begin = (diag == NULL) ? 0 : cm_now();

    DTC_RCY_DIAG_INC(diag, counts, partial_calls);
    if (local == NULL || !local->inited || node_id >= OG_MAX_INSTANCES || batch_lfn == 0 || changed_lsn == 0) {
        goto end;
    }
    hash_id = dtc_rcy_bucket_hash(page_id, local->bucket_num);
    bucket = &local->buckets[hash_id];
    item = dtc_rcy_local_get_item(bucket, page_id);
    if (item == NULL || !item->need_replay) {
        goto end;
    }
    item->analyze_rbp.touched = OG_TRUE;
    if (changed_lsn > item->analyze_rbp.expect_lsn) {
        item->analyze_rbp.expect_lsn = changed_lsn;
        item->analyze_rbp.expect_lfn = batch_lfn;
    }
    dtc_rcy_rbp_analyze_touch_apply(&item->analyze_rbp, node_id, batch_lfn);
end:
    if (diag != NULL) {
        diag->partial_us += (uint64)(cm_now() - partial_begin);
    }
}

static void dtc_rcy_rbp_analyze_leave_local(uint32 worker_slot, page_id_t page_id, uint32 node_id, uint64 batch_lfn,
    uint64 changed_lsn, dtc_rcy_analysis_group_diag_t *diag, dtc_rcy_analysis_group_count_t *counts)
{
    dtc_rcy_local_set_t *local = &DTC_RCY_CONTEXT->analyze_ctx.local_rcy[worker_slot];

    dtc_rcy_rbp_analyze_leave_into_local(local, page_id, node_id, batch_lfn, changed_lsn, diag, counts);
}

void dtc_rcy_record_space_id_into_local(dtc_rcy_local_set_t *local, uint32 space_id)
{
    uint32 *space_id_set;

    if (local == NULL || !local->inited) {
        return;
    }
    space_id_set = local->space_id_set;
    for (uint32 i = 0; i < local->space_set_size; i++) {
        if (space_id == space_id_set[i]) {
            return;
        }
    }
    if (local->space_set_size >= OG_MAX_SPACES) {
        return;
    }
    space_id_set[local->space_set_size++] = space_id;
}

static void dtc_rcy_record_space_id_local(uint32 worker_slot, uint32 space_id)
{
    dtc_rcy_record_space_id_into_local(&DTC_RCY_CONTEXT->analyze_ctx.local_rcy[worker_slot], space_id);
}

#if DTC_RCY_USE_LEGACY_FINALIZE
static uint64 dtc_rcy_count_global_rcy_pool_items(const rcy_set_t *rcy_set)
{
    rcy_set_item_pool_t *pool = rcy_set->item_pools;
    uint64 count = 0;

    while (pool != NULL) {
        count += (uint64)pool->hwm;
        pool = pool->next;
    }
    return count;
}

static status_t dtc_rcy_merge_local_rcy_sets(knl_session_t *session, dtc_rcy_local_finalize_stat_t *stat)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    rcy_set_item_pool_t *pool;
    date_t begin = cm_now();

    for (uint32 slot = 0; slot < DTC_RCY_CONTEXT->analyze_ctx.worker_num; slot++) {
        dtc_rcy_local_set_t *local = &DTC_RCY_CONTEXT->analyze_ctx.local_rcy[slot];
        if (!local->inited) {
            continue;
        }
        pool = local->item_pools;
        while (pool != NULL) {
            for (int64 i = 0; i < pool->hwm; i++) {
                stat->local_items_scanned++;
                if (dtc_rcy_merge_local_item_into_global(rcy_set, &pool->items[i], stat) != OG_SUCCESS) {
                    return OG_ERROR;
                }
            }
            pool = pool->next;
        }
    }
    stat->merge_us = (uint64)(cm_now() - begin);
    stat->global_items_after = dtc_rcy_count_global_rcy_pool_items(rcy_set);
    rcy_set->size = stat->global_items_after;
    (void)session;
    return OG_SUCCESS;
}
#endif

static void dtc_rcy_merge_local_space_ids(dtc_rcy_local_finalize_stat_t *stat)
{
    date_t begin = cm_now();

    for (uint32 slot = 0; slot < DTC_RCY_CONTEXT->analyze_ctx.worker_num; slot++) {
        dtc_rcy_local_set_t *local = &DTC_RCY_CONTEXT->analyze_ctx.local_rcy[slot];
        if (!local->inited) {
            continue;
        }
        for (uint32 i = 0; i < local->space_set_size; i++) {
            dtc_record_space_id(local->space_id_set[i]);
        }
    }
    stat->merge_space_us = (uint64)(cm_now() - begin);
}

static void dtc_rcy_merge_space_ids_from_locals(dtc_rcy_local_set_t *locals, uint32 local_count,
    dtc_rcy_local_finalize_stat_t *stat)
{
    date_t begin = cm_now();

    for (uint32 slot = 0; slot < local_count; slot++) {
        dtc_rcy_local_set_t *local = &locals[slot];
        if (!local->inited) {
            continue;
        }
        for (uint32 i = 0; i < local->space_set_size; i++) {
            dtc_record_space_id(local->space_id_set[i]);
        }
    }
    stat->merge_space_us += (uint64)(cm_now() - begin);
}

static void dtc_rcy_rbp_partial_materialize_apply_overflow(rbp_partial_context_t *ctx, rbp_partial_item_t *item,
    uint64 overflow_bitmap, bool32 overflow_before, dtc_rcy_local_finalize_stat_t *stat)
{
    bool32 disable_logged = OG_FALSE;

    if (!item->touch_overflow) {
        return;
    }
    cm_spin_lock(&ctx->lock, NULL);
    if (!overflow_before) {
        if (stat != NULL) {
            stat->partial_touch_overflow++;
        }
        ctx->overflow_items++;
    }
    for (uint32 overflow_node = 0; overflow_node < OG_MAX_INSTANCES; overflow_node++) {
        if ((overflow_bitmap & ((uint64)1 << overflow_node)) != 0) {
            if (dtc_rcy_rbp_partial_disable_jump_locked(overflow_node)) {
                disable_logged = OG_TRUE;
            }
        }
    }
    cm_spin_unlock(&ctx->lock);
    if (disable_logged) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] disable staged jump on overflow apply page %u-%u",
                       item->page_id.file, item->page_id.page);
    }
}

static void dtc_rcy_rbp_partial_materialize_merge_existing(rbp_partial_item_t *item, rcy_set_item_t *rcy_item,
    rbp_partial_context_t *ctx, dtc_rcy_local_finalize_stat_t *stat)
{
    rcy_set_analyze_rbp_t merged;
    bool32 overflow_before = item->touch_overflow;
    errno_t ret;

    item->rcy_item = rcy_item;
    if (!rcy_item->analyze_rbp.touched) {
        return;
    }
    ret = memset_sp(&merged, sizeof(merged), 0, sizeof(merged));
    knl_securec_check(ret);
    merged.expect_lsn = item->expect_lsn;
    merged.expect_lfn = item->expect_lfn;
    merged.touch_overflow = item->touch_overflow;
    merged.touched = OG_TRUE;
    ret = memcpy_sp(merged.touches, sizeof(merged.touches), item->touches, sizeof(item->touches));
    knl_securec_check(ret);
    dtc_rcy_rbp_analyze_merge_meta(&merged, &rcy_item->analyze_rbp);
    item->expect_lsn = merged.expect_lsn;
    item->expect_lfn = merged.expect_lfn;
    item->touch_overflow = merged.touch_overflow;
    ret = memcpy_sp(item->touches, sizeof(item->touches), merged.touches, sizeof(merged.touches));
    knl_securec_check(ret);
    dtc_rcy_rbp_partial_materialize_apply_overflow(ctx, item, merged.overflow_disable_bitmap, overflow_before, stat);
}

#if DTC_RCY_USE_LEGACY_FINALIZE
static rbp_partial_item_t *dtc_rcy_rbp_partial_materialize_one(rbp_partial_context_t *ctx, page_id_t page_id,
    rcy_set_item_t *rcy_item, dtc_rcy_local_finalize_stat_t *stat)
{
    uint32 hash_id = dtc_rcy_bucket_hash(page_id, ctx->bucket_num);
    rbp_partial_bucket_t *bucket = &ctx->buckets[hash_id];
    rbp_partial_item_t *item = NULL;
    errno_t ret;

    cm_spin_lock(&bucket->lock, NULL);
    item = dtc_rcy_rbp_partial_find_locked(bucket, page_id);
    if (item != NULL) {
        dtc_rcy_rbp_partial_materialize_merge_existing(item, rcy_item, ctx, stat);
        cm_spin_unlock(&bucket->lock);
        return item;
    }
    item = dtc_rcy_rbp_partial_alloc_item(ctx, NULL);
    if (item == NULL) {
        cm_spin_unlock(&bucket->lock);
        return NULL;
    }
    item->page_id = page_id;
    item->rcy_item = rcy_item;
    item->expect_lsn = rcy_item->analyze_rbp.expect_lsn;
    item->expect_lfn = rcy_item->analyze_rbp.expect_lfn;
    item->touch_overflow = rcy_item->analyze_rbp.touch_overflow;
    item->best_lsn = 0;
    item->best_source_node = OG_INVALID_ID32;
    item->next = bucket->first;
    bucket->first = item;
    bucket->count++;
    ret = memcpy_sp(item->touches, sizeof(item->touches), rcy_item->analyze_rbp.touches,
                    sizeof(rcy_item->analyze_rbp.touches));
    knl_securec_check(ret);
    cm_spin_unlock(&bucket->lock);
    stat->partial_items_created++;
    dtc_rcy_rbp_partial_materialize_apply_overflow(ctx, item, rcy_item->analyze_rbp.overflow_disable_bitmap,
        OG_FALSE, stat);
    return item;
}

static status_t dtc_rcy_rbp_partial_materialize_from_rcy_set(knl_session_t *session,
    dtc_rcy_local_finalize_stat_t *stat)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rbp_partial_context_t *ctx = &dtc_rcy->rbp_partial_ctx;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    rcy_set_item_pool_t *pool;
    date_t begin = cm_now();
    date_t init_begin = cm_now();

    if (!dtc_rcy_rbp_partial_collecting(session)) {
        stat->materialize_us = 0;
        return OG_SUCCESS;
    }
    if (dtc_rcy_rbp_partial_alloc_side_table(ctx) != OG_SUCCESS) {
        return OG_ERROR;
    }
    ctx->overflow_items = 0;
    stat->materialize_init_us = (uint64)(cm_now() - init_begin);
    pool = rcy_set->item_pools;
    while (pool != NULL) {
        for (int64 i = 0; i < pool->hwm; i++) {
            rcy_set_item_t *rcy_item = &pool->items[i];
            stat->rcy_items_scanned++;
            if (!rcy_item->need_replay || !rcy_item->analyze_rbp.touched || rcy_item->analyze_rbp.expect_lsn == 0) {
                continue;
            }
            if (dtc_rcy_rbp_partial_materialize_one(ctx, rcy_item->page_id, rcy_item, stat) == NULL) {
                OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] materialize failed page %u-%u", rcy_item->page_id.file,
                               rcy_item->page_id.page);
                return OG_ERROR;
            }
        }
        pool = pool->next;
    }
    stat->materialize_us = (uint64)(cm_now() - begin);
    OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] materialize done: partial_items=%llu rcy_scanned=%llu",
                     stat->partial_items_created, stat->rcy_items_scanned);
    return OG_SUCCESS;
}
#endif

status_t dtc_rcy_rbp_partial_materialize_global(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rbp_partial_context_t *ctx = &dtc_rcy->rbp_partial_ctx;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    rcy_set_item_pool_t *pool;
    dtc_rcy_merge_shard_stat_t stat = { 0 };
    date_t begin = cm_now();
    date_t init_begin = cm_now();

    if (!dtc_rcy_rbp_partial_collecting(session)) {
        return OG_SUCCESS;
    }
    if (dtc_rcy_rbp_partial_alloc_side_table(ctx) != OG_SUCCESS) {
        return OG_ERROR;
    }
    ctx->overflow_items = 0;
    stat.partial_global_lock_us += (uint64)(cm_now() - init_begin);

    pool = rcy_set->item_pools;
    while (pool != NULL) {
        for (int64 i = 0; i < pool->hwm; i++) {
            rcy_set_item_t *rcy_item = &pool->items[i];

            stat.rcy_items_scanned++;
            if (!rcy_item->need_replay || !rcy_item->analyze_rbp.touched || rcy_item->analyze_rbp.expect_lsn == 0) {
                continue;
            }
            if (dtc_rcy_merge_partial_apply_one(ctx, NULL, rcy_item->page_id, rcy_item, &stat) == NULL) {
                OG_LOG_RUN_ERR("[DTC RBP RT] materialize partial side table failed page %u-%u",
                               rcy_item->page_id.file, rcy_item->page_id.page);
                return OG_ERROR;
            }
        }
        pool = pool->next;
    }

    OG_LOG_RUN_INF("[DTC RBP RT] materialize global partial done: rcy_scanned=%llu partial_items=%llu "
                   "partial_touch_overflow=%llu elapsed_us=%llu",
                   stat.rcy_items_scanned, stat.partial_items_created, stat.partial_touch_overflow,
                   (uint64)(cm_now() - begin));
    return OG_SUCCESS;
}

static void dtc_rcy_log_analyze_finalize_stats(const dtc_rcy_analysis_main_stat_t *main_stat,
    const dtc_rcy_local_finalize_stat_t *stat)
{
    OG_LOG_RUN_INF("[DTC RCY][analysis finalize summary] finalize_us=%llu merge_us=%llu merge_rcy_us=%llu "
                   "merge_partial_us=%llu materialize_us=%llu wait_free_us=%llu merge_fused=%u "
                   "partial_items=%llu rcy_scanned=%llu merge_scan_skipped=%llu rbp_partial_item_count=%llu",
                   stat->finalize_us, stat->merge_us, stat->merge_rcy_us, stat->merge_partial_us,
                   stat->materialize_us, main_stat != NULL ? main_stat->wait_free_us : 0ULL,
                   (uint32)stat->merge_fused, stat->partial_items_created, stat->rcy_items_scanned,
                   stat->merge_scan_skipped, (uint64)DTC_RCY_CONTEXT->rbp_partial_ctx.item_count);
    if (stat->finalize_us >= DTC_RCY_ANALYZE_FINALIZE_SLOW_US) {
        OG_LOG_RUN_WAR("[DTC RCY][analysis finalize slow] finalize_us=%llu merge_us=%llu merge_rcy_us=%llu "
                       "merge_partial_us=%llu materialize_us=%llu partial_items_created=%llu merge_scan_skipped=%llu",
                       stat->finalize_us, stat->merge_us, stat->merge_rcy_us, stat->merge_partial_us,
                       stat->materialize_us, stat->partial_items_created, stat->merge_scan_skipped);
    }
}

static status_t dtc_rcy_analyze_finalize_local(knl_session_t *session, const dtc_rcy_analysis_main_stat_t *main_stat)
{
    dtc_rcy_local_finalize_stat_t stat = { 0 };
    date_t begin = cm_now();
    status_t ret = OG_SUCCESS;

    if (!DTC_RCY_CONTEXT->analyze_ctx.local_rcy_inited) {
        return OG_SUCCESS;
    }
#if DTC_RCY_USE_LEGACY_FINALIZE
    ret = dtc_rcy_merge_local_rcy_sets(session, &stat);
    if (ret != OG_SUCCESS) {
        goto cleanup;
    }
    dtc_rcy_merge_local_space_ids(&stat);
    ret = dtc_rcy_rbp_partial_materialize_from_rcy_set(session, &stat);
    if (ret != OG_SUCCESS) {
        goto cleanup;
    }
#else
    if (dtc_rcy_rbp_partial_collecting(session)) {
        dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
        rbp_partial_context_t *ctx = &dtc_rcy->rbp_partial_ctx;
        date_t init_begin = cm_now();

        ret = dtc_rcy_rbp_partial_alloc_side_table(ctx);
        if (ret != OG_SUCCESS) {
            goto cleanup;
        }
        ctx->overflow_items = 0;
        stat.materialize_init_us = (uint64)(cm_now() - init_begin);
    }
    ret = dtc_rcy_merge_local_rcy_sets_sharded(session, DTC_RCY_CONTEXT->analyze_ctx.local_rcy,
        DTC_RCY_CONTEXT->analyze_ctx.worker_num,
        NULL, NULL, OG_FALSE, &stat);
    if (ret != OG_SUCCESS) {
        goto cleanup;
    }
    dtc_rcy_merge_local_space_ids(&stat);
#endif
    stat.finalize_us = (uint64)(cm_now() - begin);
    dtc_rcy_log_analyze_finalize_stats(main_stat, &stat);
cleanup:
    dtc_rcy_local_sets_clear_all();
    return ret;
}

status_t dtc_rcy_merge_local_sets_to_recovery(knl_session_t *session, dtc_rcy_local_set_t *locals,
    uint32 local_count, dtc_rcy_local_item_filter_t filter, void *filter_arg, bool32 clear_after, const char *tag)
{
    dtc_rcy_local_finalize_stat_t stat = { 0 };
    date_t begin = cm_now();
    status_t ret = OG_SUCCESS;

    if (locals == NULL || local_count == 0) {
        return OG_SUCCESS;
    }
    if (dtc_rcy_rbp_partial_collecting(session)) {
        dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
        rbp_partial_context_t *ctx = &dtc_rcy->rbp_partial_ctx;
        date_t init_begin = cm_now();

        ret = dtc_rcy_rbp_partial_alloc_side_table(ctx);
        if (ret != OG_SUCCESS) {
            goto cleanup;
        }
        stat.materialize_init_us = (uint64)(cm_now() - init_begin);
    }
    ret = dtc_rcy_merge_local_rcy_sets_sharded(session, locals, local_count, filter, filter_arg, OG_FALSE, &stat);
    if (ret != OG_SUCCESS) {
        goto cleanup;
    }
    dtc_rcy_merge_space_ids_from_locals(locals, local_count, &stat);
    stat.finalize_us = (uint64)(cm_now() - begin);
    OG_LOG_RUN_INF("[DTC RCY][local merge] %s finalize_us=%llu merge_us=%llu merge_rcy_us=%llu "
                   "merge_partial_us=%llu partial_items=%llu rcy_scanned=%llu skipped=%llu global_items=%llu",
                   (tag == NULL) ? "merge" : tag, stat.finalize_us, stat.merge_us, stat.merge_rcy_us,
                   stat.merge_partial_us, stat.partial_items_created, stat.rcy_items_scanned,
                   stat.merge_scan_skipped, stat.global_items_after);

cleanup:
    if (clear_after) {
        for (uint32 i = 0; i < local_count; i++) {
            dtc_rcy_local_set_clear(&locals[i]);
        }
    }
    return ret;
}

status_t dtc_rcy_merge_active_local_sets_to_recovery(knl_session_t *session, dtc_rcy_local_set_t *locals,
    uint32 local_count, dtc_rcy_local_item_filter_t filter, void *filter_arg, bool32 clear_after, const char *tag)
{
    dtc_rcy_local_finalize_stat_t stat = { 0 };
    date_t begin = cm_now();
    status_t ret = OG_SUCCESS;
    uint64 active_items = 0;

    if (locals == NULL || local_count == 0) {
        return OG_SUCCESS;
    }
    for (uint32 i = 0; i < local_count; i++) {
        if (!dtc_rcy_local_set_active_ready(&locals[i])) {
            OG_LOG_RUN_WAR("[DTC RCY][local merge] %s active merge fallback required: owner=%u ready=%u",
                           (tag == NULL) ? "merge" : tag, i, (uint32)dtc_rcy_local_set_active_ready(&locals[i]));
            return OG_ERROR;
        }
        active_items += locals[i].active_item_count;
    }
    if (dtc_rcy_rbp_partial_collecting(session)) {
        dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
        rbp_partial_context_t *ctx = &dtc_rcy->rbp_partial_ctx;
        date_t init_begin = cm_now();

        ret = dtc_rcy_rbp_partial_alloc_side_table(ctx);
        if (ret != OG_SUCCESS) {
            goto cleanup;
        }
        stat.materialize_init_us = (uint64)(cm_now() - init_begin);
    }
    ret = dtc_rcy_merge_local_rcy_sets_sharded(session, locals, local_count, filter, filter_arg, OG_TRUE, &stat);
    if (ret != OG_SUCCESS) {
        goto cleanup;
    }
    dtc_rcy_merge_space_ids_from_locals(locals, local_count, &stat);
    stat.finalize_us = (uint64)(cm_now() - begin);
    OG_LOG_RUN_INF("[DTC RCY][local merge] %s active finalize_us=%llu merge_us=%llu merge_rcy_us=%llu "
                   "merge_partial_us=%llu active_items=%llu partial_items=%llu rcy_scanned=%llu skipped=%llu "
                   "global_items=%llu",
                   (tag == NULL) ? "merge" : tag, stat.finalize_us, stat.merge_us, stat.merge_rcy_us,
                   stat.merge_partial_us, active_items, stat.partial_items_created, stat.rcy_items_scanned,
                   stat.merge_scan_skipped, stat.global_items_after);

cleanup:
    if (clear_after) {
        for (uint32 i = 0; i < local_count; i++) {
            dtc_rcy_local_set_clear(&locals[i]);
        }
    }
    return ret;
}

status_t dtc_rcy_merge_compact_local_sets_to_recovery(knl_session_t *session, dtc_rcy_local_set_t *locals,
    uint32 local_count, dtc_rcy_local_item_filter_t filter, void *filter_arg, bool32 clear_after, const char *tag)
{
    dtc_rcy_local_finalize_stat_t stat = { 0 };
    dtc_rcy_local_set_t compact_local;
    date_t begin = cm_now();
    uint64 compact_unique = 0;
    uint64 compact_duplicate = 0;
    uint64 compact_us = 0;
    uint64 compact_worker_us = 0;
    status_t ret = OG_SUCCESS;

    if (locals == NULL || local_count == 0) {
        return OG_SUCCESS;
    }
    if (dtc_rcy_rbp_partial_collecting(session)) {
        dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
        rbp_partial_context_t *ctx = &dtc_rcy->rbp_partial_ctx;
        date_t init_begin = cm_now();

        ret = dtc_rcy_rbp_partial_alloc_side_table(ctx);
        if (ret != OG_SUCCESS) {
            goto cleanup;
        }
        stat.materialize_init_us = (uint64)(cm_now() - init_begin);
    }
    ret = dtc_rcy_compact_local_sets_for_merge(locals, local_count, filter, filter_arg, &compact_local, &stat,
        &compact_unique, &compact_duplicate, &compact_us, &compact_worker_us);
    if (ret != OG_SUCCESS) {
        goto cleanup;
    }
    ret = dtc_rcy_merge_local_rcy_sets_sharded(session, &compact_local, 1, NULL, NULL, OG_FALSE, &stat);
    if (ret != OG_SUCCESS) {
        goto cleanup;
    }
    dtc_rcy_merge_space_ids_from_locals(locals, local_count, &stat);
    stat.finalize_us = (uint64)(cm_now() - begin);
    OG_LOG_RUN_INF("[DTC RCY][local merge] %s finalize_us=%llu compact_us=%llu compact_worker_us=%llu "
                   "merge_us=%llu merge_rcy_us=%llu merge_partial_us=%llu compact_unique=%llu compact_dup=%llu "
                   "partial_items=%llu rcy_scanned=%llu scanned=%llu skipped=%llu global_items=%llu",
                   (tag == NULL) ? "merge" : tag, stat.finalize_us, compact_us, compact_worker_us, stat.merge_us,
                   stat.merge_rcy_us, stat.merge_partial_us, compact_unique, compact_duplicate,
                   stat.partial_items_created, stat.rcy_items_scanned, stat.merge_scan_total, stat.merge_scan_skipped,
                   stat.global_items_after);

cleanup:
    if (clear_after) {
        for (uint32 i = 0; i < local_count; i++) {
            dtc_rcy_local_set_clear(&locals[i]);
        }
    }
    return ret;
}

bool32 dtc_rcy_rbp_partial_enabled(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    return (bool32)(dtc_rcy->in_progress && !dtc_rcy->full_recovery && OGRAC_PARTIAL_RECOVER_SESSION(session) &&
                    KNL_RBP_ENABLE(session->kernel) && KNL_RBP_FOR_RECOVERY(session->kernel) &&
                    dtc_rcy->rbp_partial_ctx.enabled);
}

static rbp_partial_item_pool_t *dtc_rcy_rbp_partial_alloc_pool(void)
{
    uint64 pool_size = sizeof(rbp_partial_item_pool_t) +
        (uint64)RBP_PARTIAL_ITEM_POOL_SIZE * sizeof(rbp_partial_item_t);
    rbp_partial_item_pool_t *pool = (rbp_partial_item_pool_t *)malloc(pool_size);
    errno_t ret;

    if (pool == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] failed to alloc partial item pool, size=%llu", pool_size);
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, pool_size, "rbp partial recovery item pool");
        return NULL;
    }

    ret = memset_sp(pool, pool_size, 0, pool_size);
    knl_securec_check(ret);
    pool->items = (rbp_partial_item_t *)((char *)pool + sizeof(rbp_partial_item_pool_t));
    return pool;
}

static status_t dtc_rcy_rbp_partial_alloc_side_table(rbp_partial_context_t *ctx)
{
    uint64 bucket_size;
    errno_t ret;

    if (ctx->enabled) {
        return OG_SUCCESS;
    }

    ctx->bucket_num = RBP_PARTIAL_BUCKET_NUM;
    bucket_size = (uint64)ctx->bucket_num * sizeof(rbp_partial_bucket_t);
    ctx->buckets = (rbp_partial_bucket_t *)malloc(bucket_size);
    if (ctx->buckets == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] failed to alloc partial buckets, size=%llu", bucket_size);
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, bucket_size, "rbp partial recovery buckets");
        return OG_ERROR;
    }
    ret = memset_sp(ctx->buckets, bucket_size, 0, bucket_size);
    knl_securec_check(ret);

    ctx->item_pools = dtc_rcy_rbp_partial_alloc_pool();
    if (ctx->item_pools == NULL) {
        CM_FREE_PTR(ctx->buckets);
        return OG_ERROR;
    }
    ctx->curr_item_pool = ctx->item_pools;
    ctx->enabled = OG_TRUE;
    ctx->required_built = OG_FALSE;
    ctx->required_count = 0;
    ctx->required_capacity = 0;
    ctx->item_count = 0;
    ctx->overflow_items = 0;
    ctx->miss_count = 0;
    OG_LOG_RUN_INF("[DTC RCY][RBP][partial] side table allocated: buckets=%u item_pool_size=%u",
                   ctx->bucket_num, (uint32)RBP_PARTIAL_ITEM_POOL_SIZE);
    return OG_SUCCESS;
}

static void dtc_rcy_rbp_partial_reset_analyze_state(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    dtc_rcy_rbp_reset_lfn_point_maps(dtc_rcy);
    session->kernel->redo_ctx.rbp_aly_lsn = 0;
    session->kernel->redo_ctx.redo_end_point.lfn = 0;
    rbp_reset_unsafe(session);
}

static void dtc_rcy_runtime_reset_rcy_set(rcy_set_t *rcy_set)
{
    rcy_set_item_pool_t *base_pool = rcy_set->item_pools;
    rcy_set_item_pool_t *pool;
    rcy_set_item_pool_t *next;
    errno_t ret;

    if (rcy_set->buckets != NULL && rcy_set->bucket_num != 0) {
        ret = memset_sp(rcy_set->buckets, (uint64)rcy_set->bucket_num * sizeof(rcy_set_bucket_t), 0,
                        (uint64)rcy_set->bucket_num * sizeof(rcy_set_bucket_t));
        knl_securec_check(ret);
    }

    if (base_pool != NULL) {
        pool = base_pool->next;
        while (pool != NULL) {
            next = pool->next;
            CM_FREE_PTR(pool);
            pool = next;
        }
        base_pool->hwm = 0;
        base_pool->next = NULL;
    }
    rcy_set->curr_item_pools = base_pool;
    rcy_set->size = 0;

    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        CM_FREE_PTR(rcy_set->pages[i]);
        rcy_set->page_count[i] = 0;
    }
    ret = memset_sp(rcy_set->space_id_set, sizeof(rcy_set->space_id_set), OG_INVALID_ID32,
                    sizeof(rcy_set->space_id_set));
    knl_securec_check(ret);
    rcy_set->space_set_size = 0;
}

static status_t dtc_rcy_runtime_reset_result(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;

    dtc_rcy_runtime_reset_rcy_set(rcy_set);
    if (rcy_set->item_pools == NULL) {
        rcy_set->item_pools = dtc_rcy_alloc_itempool(rcy_set);
        if (rcy_set->item_pools == NULL) {
            return OG_ERROR;
        }
        rcy_set->curr_item_pools = rcy_set->item_pools;
    }
    dtc_rcy_rbp_partial_clear(dtc_rcy);
    dtc_rcy_rbp_clear_lfn_point_maps(dtc_rcy);
    dtc_rcy_rbp_partial_reset_analyze_state(session);
    return OG_SUCCESS;
}

static status_t dtc_rcy_rbp_partial_init(knl_session_t *session)
{
    rbp_partial_context_t *ctx = &DTC_RCY_CONTEXT->rbp_partial_ctx;
    bool32 first_alloc = (bool32)!ctx->enabled;

    if (dtc_rcy_rbp_partial_alloc_side_table(ctx) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (first_alloc) {
        dtc_rcy_rbp_partial_reset_analyze_state(session);
    }
    return OG_SUCCESS;
}

static void dtc_rcy_rbp_partial_reset_candidate_items(rbp_partial_context_t *ctx)
{
    errno_t ret;

    if (ctx->candidate_items == NULL || ctx->candidate_capacity == 0) {
        return;
    }

    for (uint32 i = 0; i < ctx->candidate_capacity; i++) {
        rbp_partial_candidate_t *candidate = &ctx->candidate_items[i];
        if (candidate->used && candidate->item != NULL && candidate->item->candidate == candidate) {
            candidate->item->candidate = NULL;
        }
    }
    ret = memset_sp(ctx->candidate_items, (size_t)ctx->candidate_capacity * sizeof(rbp_partial_candidate_t), 0,
                    (size_t)ctx->candidate_capacity * sizeof(rbp_partial_candidate_t));
    knl_securec_check(ret);
    ctx->candidate_count = 0;
    ctx->candidate_clock = 0;
}

static void dtc_rcy_rbp_partial_free_candidate_cache(rbp_partial_context_t *ctx)
{
    dtc_rcy_rbp_partial_reset_candidate_items(ctx);
    CM_FREE_PTR(ctx->candidate_items);
    CM_FREE_PTR(ctx->candidate_pages);
    ctx->candidate_capacity = 0;
    ctx->candidate_page_size = 0;
}

bool32 dtc_rcy_rbp_partial_copy_candidate(knl_session_t *session, rbp_partial_item_t *item, char *page_buf,
    uint32 buf_size, uint64 *page_lsn, uint32 *source_node)
{
    rbp_partial_context_t *ctx = &DTC_RCY_CONTEXT->rbp_partial_ctx;
    rbp_partial_candidate_t *candidate;
    errno_t ret;

    if (item == NULL || page_buf == NULL || !ctx->enabled) {
        return OG_FALSE;
    }

    cm_spin_lock(&ctx->lock, NULL);
    candidate = item->candidate;
    if (candidate == NULL || !candidate->used || candidate->page == NULL || candidate->item != item ||
        !IS_SAME_PAGID(candidate->page_id, item->page_id)) {
        ctx->candidate_miss_count++;
        cm_spin_unlock(&ctx->lock);
        return OG_FALSE;
    }

    ret = memcpy_sp(page_buf, buf_size, candidate->page, DEFAULT_PAGE_SIZE(session));
    knl_securec_check(ret);
    if (page_lsn != NULL) {
        *page_lsn = candidate->page_lsn;
    }
    if (source_node != NULL) {
        *source_node = candidate->source_node;
    }
    ctx->candidate_hit_count++;
    cm_spin_unlock(&ctx->lock);
    return OG_TRUE;
}

void dtc_rcy_rbp_partial_clear(dtc_rcy_context_t *dtc_rcy)
{
    rbp_partial_context_t *ctx = &dtc_rcy->rbp_partial_ctx;
    rbp_partial_item_pool_t *pool = ctx->item_pools;
    rbp_partial_item_pool_t *next = NULL;
    errno_t ret;

    while (pool != NULL) {
        next = pool->next;
        CM_FREE_PTR(pool);
        pool = next;
    }
    dtc_rcy_rbp_partial_free_candidate_cache(ctx);
    CM_FREE_PTR(ctx->buckets);
    CM_FREE_PTR(ctx->required_items);
    ret = memset_sp(ctx, sizeof(rbp_partial_context_t), 0, sizeof(rbp_partial_context_t));
    knl_securec_check(ret);
    ret = memset_sp(dtc_rcy->rbp_partial_jump_disabled, sizeof(dtc_rcy->rbp_partial_jump_disabled), 0,
                    sizeof(dtc_rcy->rbp_partial_jump_disabled));
    knl_securec_check(ret);
    dtc_rcy->rbp_partial_disabled_count = 0;
}

static rbp_partial_item_t *dtc_rcy_rbp_partial_find_locked(rbp_partial_bucket_t *bucket, page_id_t page_id)
{
    rbp_partial_item_t *item = bucket->first;

    while (item != NULL) {
        if (IS_SAME_PAGID(item->page_id, page_id)) {
            return item;
        }
        item = item->next;
    }
    return NULL;
}

rbp_partial_item_t *dtc_rcy_rbp_partial_get_item(page_id_t page_id)
{
    rbp_partial_context_t *ctx = &DTC_RCY_CONTEXT->rbp_partial_ctx;
    uint32 hash_id;

    if (!ctx->enabled || ctx->buckets == NULL || ctx->bucket_num == 0) {
        return NULL;
    }
    hash_id = dtc_rcy_bucket_hash(page_id, ctx->bucket_num);
    return dtc_rcy_rbp_partial_find_locked(&ctx->buckets[hash_id], page_id);
}

static rbp_partial_item_t *dtc_rcy_rbp_partial_alloc_item(rbp_partial_context_t *ctx,
    dtc_rcy_analysis_group_diag_t *diag)
{
    rbp_partial_item_pool_t *pool;
    rbp_partial_item_t *item;
    date_t lock_begin = (diag == NULL) ? 0 : cm_now();

    cm_spin_lock(&ctx->lock, NULL);
    pool = ctx->curr_item_pool;
    if (pool->hwm >= RBP_PARTIAL_ITEM_POOL_SIZE) {
        date_t alloc_begin = (diag == NULL) ? 0 : cm_now();
        rbp_partial_item_pool_t *new_pool = dtc_rcy_rbp_partial_alloc_pool();
        if (diag != NULL) {
            diag->partial_alloc_pool_us += (uint64)(cm_now() - alloc_begin);
        }
        if (new_pool == NULL) {
            cm_spin_unlock(&ctx->lock);
            if (diag != NULL) {
                diag->partial_global_lock_us += (uint64)(cm_now() - lock_begin);
            }
            return NULL;
        }
        pool->next = new_pool;
        ctx->curr_item_pool = new_pool;
        pool = new_pool;
    }
    item = &pool->items[pool->hwm++];
    ctx->item_count++;
    cm_spin_unlock(&ctx->lock);
    if (diag != NULL) {
        diag->partial_global_lock_us += (uint64)(cm_now() - lock_begin);
    }
    return item;
}

static rbp_partial_item_t *dtc_rcy_rbp_partial_get_or_create(page_id_t page_id, rcy_set_item_t *rcy_item,
    bool32 *created, dtc_rcy_analysis_group_diag_t *diag)
{
    rbp_partial_context_t *ctx = &DTC_RCY_CONTEXT->rbp_partial_ctx;
    uint32 hash_id = dtc_rcy_bucket_hash(page_id, ctx->bucket_num);
    rbp_partial_bucket_t *bucket = &ctx->buckets[hash_id];
    rbp_partial_item_t *item;
    date_t lock_begin = (diag == NULL) ? 0 : cm_now();

    if (created != NULL) {
        *created = OG_FALSE;
    }
    cm_spin_lock(&bucket->lock, NULL);
    item = dtc_rcy_rbp_partial_find_locked(bucket, page_id);
    if (item != NULL) {
        item->rcy_item = rcy_item;
        if (diag != NULL) {
            diag->partial_hit++;
        }
        cm_spin_unlock(&bucket->lock);
        if (diag != NULL) {
            diag->partial_bucket_lock_us += (uint64)(cm_now() - lock_begin);
        }
        return item;
    }

    item = dtc_rcy_rbp_partial_alloc_item(ctx, diag);
    if (item == NULL) {
        cm_spin_unlock(&bucket->lock);
        if (diag != NULL) {
            diag->partial_bucket_lock_us += (uint64)(cm_now() - lock_begin);
        }
        return NULL;
    }
    item->page_id = page_id;
    item->rcy_item = rcy_item;
    item->best_lsn = 0;
    item->best_source_node = OG_INVALID_ID32;
    item->next = bucket->first;
    bucket->first = item;
    bucket->count++;
    if (created != NULL) {
        *created = OG_TRUE;
    }
    if (diag != NULL) {
        diag->partial_created++;
    }
    cm_spin_unlock(&bucket->lock);
    if (diag != NULL) {
        diag->partial_bucket_lock_us += (uint64)(cm_now() - lock_begin);
    }
    return item;
}

static bool32 dtc_rcy_rbp_partial_disable_jump_locked(uint32 node_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    if (node_id >= OG_MAX_INSTANCES) {
        return OG_FALSE;
    }
    if (!dtc_rcy->rbp_partial_jump_disabled[node_id]) {
        dtc_rcy->rbp_partial_jump_disabled[node_id] = OG_TRUE;
        dtc_rcy->rbp_partial_disabled_count++;
        return OG_TRUE;
    }
    return OG_FALSE;
}

static void dtc_rcy_rbp_partial_disable_jump(uint32 node_id, rbp_partial_item_t *item)
{
    if (dtc_rcy_rbp_partial_disable_jump_locked(node_id)) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] disable node %u staged jump because page %u-%u exceeded %u touch slots",
                       node_id, item->page_id.file, item->page_id.page, (uint32)RBP_PARTIAL_TOUCH_SLOT_COUNT);
    }
}

static void dtc_rcy_rbp_partial_record_changed(knl_session_t *session, page_id_t page_id, uint32 node_id,
    uint64 batch_lfn, uint64 changed_lsn, dtc_rcy_analysis_group_diag_t *diag,
    dtc_rcy_analysis_group_count_t *counts)
{
    rcy_set_item_t *rcy_item;
    rbp_partial_item_t *item;
    bool32 created = OG_FALSE;
    date_t partial_begin = (diag == NULL) ? 0 : cm_now();

    DTC_RCY_DIAG_INC(diag, counts, partial_calls);
    if (!dtc_rcy_rbp_partial_collecting(session)) {
        OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] record_changed skip not_collecting: page %u-%u node=%u "
                         "batch_lfn=%llu changed_lsn=%llu",
                         page_id.file, page_id.page, node_id, (uint64)batch_lfn, (uint64)changed_lsn);
        goto end;
    }
    if (node_id >= OG_MAX_INSTANCES) {
        OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] record_changed skip invalid_node: page %u-%u node=%u "
                         "batch_lfn=%llu changed_lsn=%llu",
                         page_id.file, page_id.page, node_id, (uint64)batch_lfn, (uint64)changed_lsn);
        goto end;
    }
    if (batch_lfn == 0) {
        OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] record_changed skip batch_lfn_zero: page %u-%u node=%u "
                         "changed_lsn=%llu",
                         page_id.file, page_id.page, node_id, (uint64)changed_lsn);
        goto end;
    }
    if (changed_lsn == 0) {
        OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] record_changed skip changed_lsn_zero: page %u-%u node=%u "
                         "batch_lfn=%llu",
                         page_id.file, page_id.page, node_id, (uint64)batch_lfn);
        goto end;
    }
    date_t lookup_begin = (diag == NULL) ? 0 : cm_now();
    rcy_item = dtc_rcy_get_item_internal(page_id);
    if (diag != NULL) {
        diag->rcy_lookup_us += (uint64)(cm_now() - lookup_begin);
    }
    if (rcy_item == NULL) {
        OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] record_changed skip no_rcy_item: page %u-%u node=%u "
                         "batch_lfn=%llu changed_lsn=%llu",
                         page_id.file, page_id.page, node_id, (uint64)batch_lfn, (uint64)changed_lsn);
        goto end;
    }
    if (!rcy_item->need_replay) {
        OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] record_changed skip no_need_replay: page %u-%u node=%u "
                         "batch_lfn=%llu changed_lsn=%llu last_dirty_lsn=%llu",
                         page_id.file, page_id.page, node_id, (uint64)batch_lfn, (uint64)changed_lsn,
                         (uint64)rcy_item->last_dirty_lsn);
        goto end;
    }
    date_t init_begin = (diag == NULL) ? 0 : cm_now();
    if (dtc_rcy_rbp_partial_init(session) != OG_SUCCESS) {
        if (diag != NULL) {
            diag->partial_init_us += (uint64)(cm_now() - init_begin);
        }
        OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] record_changed skip partial_init_fail: page %u-%u node=%u "
                         "batch_lfn=%llu changed_lsn=%llu",
                         page_id.file, page_id.page, node_id, (uint64)batch_lfn, (uint64)changed_lsn);
        goto end;
    }
    if (diag != NULL) {
        diag->partial_init_us += (uint64)(cm_now() - init_begin);
    }

    item = dtc_rcy_rbp_partial_get_or_create(page_id, rcy_item, &created, diag);
    if (item == NULL) {
        OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] record_changed skip get_or_create_fail: page %u-%u node=%u "
                         "batch_lfn=%llu changed_lsn=%llu",
                         page_id.file, page_id.page, node_id, (uint64)batch_lfn, (uint64)changed_lsn);
        goto end;
    }
    {
        uint64 old_expect = item->expect_lsn;
        if (changed_lsn > item->expect_lsn) {
            item->expect_lsn = changed_lsn;
            item->expect_lfn = batch_lfn;
        }
        OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] record_changed ok: page %u-%u node=%u batch_lfn=%llu "
                         "changed_lsn=%llu old_expect=%llu new_expect=%llu expect_lfn=%llu last_dirty_lsn=%llu "
                         "created=%u",
                         page_id.file, page_id.page, node_id, (uint64)batch_lfn, (uint64)changed_lsn,
                         (uint64)old_expect, (uint64)item->expect_lsn, (uint64)item->expect_lfn,
                         (uint64)rcy_item->last_dirty_lsn, (uint32)created);
    }

    if (!item->touch_overflow) {
        rcy_set_analyze_rbp_t merged;
        bool32 overflow_before = item->touch_overflow;
        errno_t ret;

        ret = memset_sp(&merged, sizeof(merged), 0, sizeof(merged));
        knl_securec_check(ret);
        merged.touched = OG_TRUE;
        merged.touch_overflow = item->touch_overflow;
        ret = memcpy_sp(merged.touches, sizeof(merged.touches), item->touches, sizeof(item->touches));
        knl_securec_check(ret);
        dtc_rcy_rbp_analyze_touch_apply_range(&merged, node_id, batch_lfn, batch_lfn);
        item->touch_overflow = merged.touch_overflow;
        ret = memcpy_sp(item->touches, sizeof(item->touches), merged.touches, sizeof(merged.touches));
        knl_securec_check(ret);
        if (item->touch_overflow && !overflow_before) {
            DTC_RCY_CONTEXT->rbp_partial_ctx.overflow_items++;
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                                 "[DTC RCY][RBP][partial] touch overflow page %u-%u overflow_node=%u slots=%u",
                                 page_id.file, page_id.page, node_id, (uint32)RBP_PARTIAL_TOUCH_SLOT_COUNT);
        }
    }
    if (item->touch_overflow) {
        dtc_rcy_rbp_partial_disable_jump(node_id, item);
    }
end:
    (void)created;
    if (diag != NULL) {
        diag->partial_us += (uint64)(cm_now() - partial_begin);
    }
}

static status_t dtc_rcy_try_alloc_itempool(rcy_set_t *rcy_set, rcy_set_item_pool_t *old_pool)
{
    static atomic32_t count = 0;
    int32 times = cm_atomic32_inc(&count);
    if (times == 1 && rcy_set->curr_item_pools == old_pool) {
        rcy_set_item_pool_t *item_pool = dtc_rcy_alloc_itempool(rcy_set);
        if (item_pool == NULL) {
            cm_atomic32_dec(&count);
            OG_LOG_RUN_ERR("[DTC RCY] failed to alloc itempool");
            return OG_ERROR;
        }
        rcy_set->curr_item_pools->next = item_pool;
        rcy_set->curr_item_pools = item_pool;
        cm_atomic32_dec(&count);
    } else {
        cm_atomic32_dec(&count);
        while (rcy_set->curr_item_pools == old_pool) {
            cm_sleep(1);
        }
    }
    return OG_SUCCESS;
}

static void dtc_rcy_handle_pcn_discon(knl_session_t *session, rcy_set_item_t *item, page_id_t page_id, uint32 pcn,
                                      uint64 lsn)
{
    if (pcn == 0 || pcn == (uint32)(item->pcn + 1)) {
        item->pcn = pcn;
        return;
    }
    if (pcn == (uint32)(item->pcn)) {
        dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
        dtc_rcy->pcn_is_equal_num++;
        return;
    }
    if (pcn < item->pcn) {
        OG_LOG_RUN_INF("[DTC RCY] analyze update page [%u-%u], first_dirty_lsn: %llu,"
                       "last_dirty_lsn: %llu, curr_dirty_lsn: %llu, pcn[%u-%u]",
                       page_id.file, page_id.page, item->first_dirty_lsn, item->last_dirty_lsn, lsn, pcn, item->pcn);
        item->need_check_leave_changed = OG_TRUE;
        dtc_rcy_inc_need_analysis_leave_page_cnt(session->kernel->db.recover_for_restore);
        return;
    }

    datafile_t *datafile = DATAFILE_GET(session, page_id.file);
    if (!datafile->ctrl->used || !DATAFILE_IS_ONLINE(datafile)) {
        OG_LOG_RUN_ERR("[DTC RCY] analyze update page [%u-%u], first_dirty_lsn: %llu,"
                       "last_dirty_lsn: %llu, curr_dirty_lsn: %llu, pcn[%u-%u]",
                       page_id.file, page_id.page, item->first_dirty_lsn, item->last_dirty_lsn, lsn, pcn, item->pcn);
        dtc_rcy_set_pitr_end_analysis(session->kernel->db.recover_for_restore);
        return;
    }
    buf_enter_page(session, page_id, LATCH_MODE_S, ENTER_PAGE_NORMAL);
    if (item->pcn < ((page_head_t *)session->curr_page)->pcn) {
        item->pcn = pcn;
    } else {
        OG_LOG_RUN_ERR("[DTC RCY] analyze update page [%u-%u], first_dirty_lsn: %llu,"
                       "last_dirty_lsn: %llu, curr_dirty_lsn: %llu, pcn[%u-%u]",
                       page_id.file, page_id.page, item->first_dirty_lsn, item->last_dirty_lsn, lsn, pcn, item->pcn);
        dtc_rcy_set_pitr_end_analysis(session->kernel->db.recover_for_restore);
    }
    buf_leave_page(session, OG_FALSE);
}

void dtc_rcy_init_page_id_stack(bool32 recover_flag)
{
    if (recover_flag) {
        g_dtc_rcy_page_id_stack.depth = 0;
    }
}

void dtc_rcy_push_page_id(bool32 recover_flag, page_id_t page_id)
{
    if (recover_flag) {
        knl_panic(g_dtc_rcy_page_id_stack.depth < KNL_MAX_PAGE_STACK_DEPTH);
        g_dtc_rcy_page_id_stack.rbp_aly_page_id[g_dtc_rcy_page_id_stack.depth] = page_id;
        g_dtc_rcy_page_id_stack.depth++;
    }
}

void dtc_rcy_pop_page_id(bool32 recover_flag, page_id_t *page_id)
{
    if (recover_flag) {
        knl_panic(g_dtc_rcy_page_id_stack.depth > 0);
        g_dtc_rcy_page_id_stack.depth--;
        *page_id = g_dtc_rcy_page_id_stack.rbp_aly_page_id[g_dtc_rcy_page_id_stack.depth];
    }
}

static void dtc_rcy_get_page_id(bool32 recover_flag, page_id_t *page_id)
{
    if (recover_flag) {
        knl_panic(g_dtc_rcy_page_id_stack.depth > 0);
        *page_id = g_dtc_rcy_page_id_stack.rbp_aly_page_id[g_dtc_rcy_page_id_stack.depth - 1];
    }
}

/*
 * Continuous standby apply (database already OPEN): the standby keeps
 * applying redo from all source nodes with the drain-certificate LSN barrier
 * so that cross-node redo ordering is preserved.  During startup recovery
 * (status != OPEN) the barrier is not applied.
 */
static inline bool32 dtc_rcy_continuous_apply(knl_session_t *session)
{
    return (session != NULL && db_dual_cluster_standby(session) && DB_STATUS(session) == DB_STATUS_OPEN &&
            DB_IS_CLUSTER(session));
}

/*
 * Any standby-side replay, including startup recovery before the database is
 * OPEN.  The standby interleaves redo from multiple source nodes by LSN, so
 * the per-node read-buffer barrier in dtc_rcy_fetch_log_batch must apply
 * during the startup catch-up as well: the drain-certificate frontier gate
 * (dtc_rcy_continuous_apply) only covers the OPEN phase.
 */
static inline bool32 dtc_rcy_standby_replay(knl_session_t *session)
{
    return (session != NULL && db_dual_cluster_standby(session) && DB_IS_CLUSTER(session));
}

/* Parallel redo groups are wrapped in memory for dispatch. Their batch size
 * and point are not a disk batch's block-aligned size and physical cursor. */
static inline bool32 dtc_rcy_batch_has_source_blocks(knl_session_t *session)
{
    return !cm_dbs_is_enable_dbs() && !para_log_dual_cluster_enabled(session);
}

static inline bool32 dtc_rcy_standby_file_source(knl_session_t *session)
{
    return (dtc_rcy_standby_replay(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db) &&
        !cm_dbs_is_enable_dbs());
}

static inline bool32 dtc_rcy_standby_reform_baseline(knl_session_t *session, dtc_rcy_context_t *dtc_rcy)
{
    return dtc_rcy_standby_file_source(session) && DB_IS_OPEN(session) && !dtc_rcy->full_recovery &&
        !session->kernel->db.recover_for_restore && !ENABLE_PARA_LOG_FLUSH(session) &&
        g_rc_ctx->info.master_changed;
}

/* Startup replay remains active through INIT_PHASE2/WAIT_CLEAN.  DB_NOT_READY
 * stops at DB_STATUS_RECOVERY and therefore leaves those two states on the
 * wrong side of the LRPL completion logic. */
static inline bool32 dtc_rcy_standby_startup_apply(knl_session_t *session)
{
    return (dtc_rcy_standby_replay(session) && DB_STATUS(session) < DB_STATUS_OPEN);
}

static inline bool32 dtc_rcy_startup_apply(knl_session_t *session)
{
    return db_dual_cluster_enabled(session) ? dtc_rcy_standby_startup_apply(session) : DB_NOT_READY(session);
}

/*
 * Recovery initialization snapshots every source's LRP in rcy_stat.  That is
 * the immutable target of this cycle.  ctrl->lrp_point is receiver-owned live
 * state and may advance while replay is running; using it as the completion
 * target makes a bounded cycle chase a moving receiver indefinitely.
 */
static inline const log_point_t *dtc_rcy_cycle_target(dtc_rcy_context_t *dtc_rcy, uint32 idx)
{
    return &dtc_rcy->rcy_stat.rcy_log_points[idx].lrp_point;
}

bool32 dtc_rcy_uses_standby_recovery_lrp(knl_session_t *session)
{
    database_t *db = &session->kernel->db;
    return DB_IS_CLUSTER(session) && redo_source_uses_recovery_lrp(session) && db->ctrl.core.build_completed &&
        db->ctrl.core.redo_build_phase >= REDO_BUILD_HANDOFF &&
        db->open_status == DB_OPEN_STATUS_NORMAL && db->terminate_lfn == OG_INVALID_LFN &&
        !DB_IS_MAXFIX(session) && !DB_IS_RAFT_ENABLED(session->kernel);
}

/* Refresh cadence is a replay policy, not a lease on the producer's data.
 * Finite certificates remain true across ordinary reconnects in this runtime.
 * Runtime resets are performed only after stopping the old replay lifecycle. */
#define DTC_RCY_FRONTIER_REFRESH_US 100000

static bool32 dtc_rcy_frontier_loaded(knl_session_t *session, dtc_rcy_frontier_ctx_t *ctx)
{
    return ctx->loaded && ctx->snapshot.cluster_epoch == session->kernel->db.ctrl.core.cluster_epoch;
}

/*
 * Publish the source mailbox identity observed by the reader/frontier.  A
 * pending per-source RCY is dropped when this identity changes because of a
 * rewind, rebuild or receiver owner change.
 */
static void dtc_rcy_note_source_identity(knl_session_t *session, uint32 node_id,
    uint64 owner_epoch, uint64 configuration)
{
    if (node_id >= OG_MAX_INSTANCES || owner_epoch == 0 || !session->kernel->ckpt_ctx.per_source_rcy_enabled) {
        return;
    }
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    cm_latch_x(&ckpt->source_rcy_latch, session->id, NULL);
    cm_spin_lock(&ckpt->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    if (owner_epoch > rcy->node_current_owner_epoch[node_id] ||
        (owner_epoch == rcy->node_current_owner_epoch[node_id] &&
        configuration != rcy->node_current_configuration[node_id])) {
        rcy->node_ckpt_progress[node_id] = (rcy_ckpt_progress_t){ 0 };
        rcy->node_current_owner_epoch[node_id] = owner_epoch;
        rcy->node_current_configuration[node_id] = configuration;
    }
    cm_spin_unlock(&ckpt->queue.lock);
    cm_unlatch(&ckpt->source_rcy_latch, NULL);
}

/* Consumer-private view of the frontier blackboard (never touched by writers). */
static status_t dtc_rcy_refresh_frontiers(knl_session_t *session, bool32 force)
{
    if (!dtc_rcy_standby_replay(session) || cm_dbs_is_enable_dbs()) {
        return OG_SUCCESS;
    }
    dtc_rcy_frontier_ctx_t *ctx = &DTC_RCY_CONTEXT->frontier_ctx;
    cm_latch_x(&ctx->refresh_latch, session->id, NULL);
    date_t now = cm_monotonic_now();
    cm_spin_lock(&ctx->lock, NULL);
    bool32 have_snapshot = !force && dtc_rcy_frontier_loaded(session, ctx);
    bool32 cached = have_snapshot && now >= ctx->refresh_time &&
        now - ctx->refresh_time < DTC_RCY_FRONTIER_REFRESH_US;
    cm_spin_unlock(&ctx->lock);
    if (cached) {
        cm_unlatch(&ctx->refresh_latch, NULL);
        return OG_SUCCESS;
    }
    redo_frontier_snapshot_t snapshot = {0};
    status_t status = redo_mailbox_poll_frontiers(session, &snapshot);
    for (uint32 retry = 0; status == OG_TIMEDOUT && !have_snapshot && retry < 1000 &&
         !session->killed && !session->canceled; retry++) {
        cm_sleep(1);
        status = redo_mailbox_poll_frontiers(session, &snapshot);
    }
    cm_spin_lock(&ctx->lock, NULL);
    if (status == OG_TIMEDOUT) {
        /* A publication in flight does not revoke durable evidence. Retry soon. */
        bool32 usable = !force && dtc_rcy_frontier_loaded(session, ctx);
        cm_spin_unlock(&ctx->lock);
        cm_unlatch(&ctx->refresh_latch, NULL);
        return usable ? OG_SUCCESS : OG_TIMEDOUT;
    }
    if (status != OG_SUCCESS) {
        /*
         * Keep the last good frontier snapshot. Overwriting it with a partial
         * / zeroed poll result would clear loaded evidence and make the next
         * min_frontier call treat a transient mailbox error as a hard recovery
         * failure (observed ABORT under TPCC: extract log batch in paral replay).
         */
        bool32 usable = !force && dtc_rcy_frontier_loaded(session, ctx);
        cm_spin_unlock(&ctx->lock);
        cm_unlatch(&ctx->refresh_latch, NULL);
        OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC RCY] frontier poll failed (status=%d), keep prior snapshot usable=%u",
            (int)status, (uint32)usable);
        return usable ? OG_SUCCESS : status;
    }
    bool32 reset = force || !dtc_rcy_frontier_loaded(session, ctx) ||
        ctx->snapshot.runtime_id != snapshot.runtime_id;
    bool32 uses_recovery_lrp = redo_source_uses_recovery_lrp(session);
    redo_source_context_t *redo = &session->kernel->redo_source_ctx;
    for (uint32 node_id = 0; node_id < OG_MAX_INSTANCES; node_id++) {
        redo_frontier_t *old = &ctx->snapshot.sources[node_id];
        redo_frontier_t *next = &snapshot.sources[node_id];
        if (reset || memcmp(old, next, sizeof(*next)) != 0) {
            ctx->source_revision[node_id]++;
        }
        bool32 identity_changed = reset || old->owner_epoch != next->owner_epoch ||
            old->configuration != next->configuration;
        if (identity_changed) {
            ctx->active[node_id] = 0;
            ctx->active_generation[node_id] = 0;
            ctx->active_configuration[node_id] = 0;
        }
        if (uses_recovery_lrp && node_id < session->kernel->db.ctrl.core.node_count &&
            (identity_changed || !next->present || next->waiting_reuse)) {
            /* Invalidate read-buffer validation on the consumer. Already
             * admitted redo still needs its checkpoint LRP. */
            cm_spin_lock(&redo->replay_lock, NULL);
            redo->replay_identity[node_id].owner_epoch = 0;
            cm_spin_unlock(&redo->replay_lock);
        }
    }
    ctx->revision++;
    ctx->loaded = OG_TRUE;
    ctx->snapshot = snapshot;
    ctx->refresh_time = cm_monotonic_now();
    cm_spin_unlock(&ctx->lock);
    for (uint32 node_id = 0; node_id < session->kernel->db.ctrl.core.node_count; node_id++) {
        if (snapshot.sources[node_id].present) {
            dtc_rcy_note_source_identity(session, node_id,
                snapshot.sources[node_id].owner_epoch, snapshot.sources[node_id].configuration);
        }
    }
    cm_unlatch(&ctx->refresh_latch, NULL);
    return OG_SUCCESS;
}

/* Scan revision: an EOF proof may activate only the snapshot it started under. */
static uint64 dtc_rcy_frontier_scan_begin(knl_session_t *session, uint32 node_id)
{
    (void)session;
    dtc_rcy_frontier_ctx_t *ctx = &DTC_RCY_CONTEXT->frontier_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    uint64 revision = ctx->source_revision[node_id];
    cm_spin_unlock(&ctx->lock);
    return revision;
}

static void dtc_rcy_publish_recv_point(dtc_rcy_node_t *node, uint64 generation, const log_point_t *point)
{
    volatile uint64 *seq = &node->recv_point_seq;
    uint64 old = __atomic_load_n(seq, __ATOMIC_ACQUIRE);

    while ((old & 1) != 0 ||
        !__atomic_compare_exchange_n(seq, &old, old + 1, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
    }
    node->recv_runtime_id = node->read_runtime_id;
    node->recv_generation = generation;
    node->recv_configuration = node->read_configuration;
    node->recv_point = *point;
    node->recv_lsn = point->lsn;
    node->recv_lfn = point->lfn;
    __atomic_store_n(seq, old + 2, __ATOMIC_RELEASE);
}

static bool32 dtc_rcy_read_recv_point(dtc_rcy_node_t *node, uint64 generation, uint64 configuration,
    log_point_t *point)
{
    for (;;) {
        uint64 before = __atomic_load_n(&node->recv_point_seq, __ATOMIC_ACQUIRE);
        if ((before & 1) != 0) {
            continue;
        }
        *point = node->recv_point;
        uint64 owner = node->recv_generation;
        uint64 layout = node->recv_configuration;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (before == __atomic_load_n(&node->recv_point_seq, __ATOMIC_ACQUIRE)) {
            return owner == generation && layout == configuration;
        }
    }
}

static void dtc_rcy_frontier_scan_tail(knl_session_t *session, uint32 node_id, uint64 revision)
{
    dtc_rcy_frontier_ctx_t *ctx = &DTC_RCY_CONTEXT->frontier_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    if (dtc_rcy_frontier_loaded(session, ctx) && revision == ctx->source_revision[node_id] &&
        ctx->snapshot.sources[node_id].frontier_valid) {
        redo_frontier_t *proof = &ctx->snapshot.sources[node_id];
        bool32 enumerated = OG_FALSE;
        uint64 generation = 0;
        for (uint32 index = 0; index < DTC_RCY_CONTEXT->node_count; index++) {
            dtc_rcy_node_t *node = &DTC_RCY_CONTEXT->rcy_nodes[index];
            if (node->node_id != node_id) {
                continue;
            }
            generation = proof->owner_epoch;
            log_point_t scanned;
            log_point_t checkpoint = dtc_get_ctrl(session, node_id)->rcy_point;
            bool32 scanned_current = dtc_rcy_read_recv_point(node, generation, proof->configuration, &scanned);
            enumerated = scanned_current && log_cmp_point(&scanned, &proof->covered_point) >= 0 &&
                scanned.lfn >= proof->covered_point.lfn;
            if (!enumerated &&
                log_cmp_point(&checkpoint, &proof->covered_point) >= 0 &&
                checkpoint.lfn >= proof->covered_point.lfn) {
                enumerated = OG_TRUE;
            }
            break;
        }
        if (enumerated) {
            ctx->active[node_id] = proof->frontier_lsn;
            ctx->active_generation[node_id] = generation;
            ctx->active_configuration[node_id] = proof->configuration;
        }
    }
    cm_spin_unlock(&ctx->lock);
}

static uint64 dtc_rcy_active_frontier(knl_session_t *session, uint32 node_id)
{
    dtc_rcy_frontier_ctx_t *ctx = &DTC_RCY_CONTEXT->frontier_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    redo_frontier_t *source = &ctx->snapshot.sources[node_id];
    uint64 frontier = dtc_rcy_frontier_loaded(session, ctx) &&
        ctx->active_generation[node_id] == source->owner_epoch &&
        ctx->active_configuration[node_id] == source->configuration ? ctx->active[node_id] : 0;
    cm_spin_unlock(&ctx->lock);
    return frontier;
}

static bool32 dtc_rcy_async_sources_match(knl_session_t *session, const redo_frontier_snapshot_t *frontiers)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    if (frontiers->runtime_id == 0 || frontiers->runtime_id != dtc_rcy->standby_async_sources.runtime_id) {
        return OG_FALSE;
    }
    for (uint32 i = 0; i < session->kernel->db.ctrl.core.node_count; i++) {
        const redo_frontier_t *old = &dtc_rcy->standby_async_sources.sources[i];
        const redo_frontier_t *cur = &frontiers->sources[i];
        const log_point_t *resume = &dtc_rcy->standby_resume_points[i];
        if (!cur->present || cur->owner_epoch == 0 || cur->owner_epoch != old->owner_epoch ||
            cur->configuration != old->configuration || cur->receive_end.lfn < resume->lfn ||
            redo_mb_point_compare(&cur->receive_end, resume) < 0) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

static bool32 dtc_rcy_mailbox_source_backlog_bytes(knl_session_t *session, uint32 node_id,
    const log_point_t *start, const redo_frontier_t *source, uint64 *bytes)
{
    const log_point_t *end = &source->receive_end;
    if (start->rst_id != end->rst_id || end->asn < start->asn ||
        end->asn - start->asn >= REDO_MB_FILE_COUNT) {
        return OG_FALSE;
    }
    redo_mb_snapshot_t mailbox;
    bool32 exists = OG_FALSE;
    if (redo_mailbox_load(session, node_id, &mailbox, &exists) != OG_SUCCESS || !exists ||
        mailbox.owner_epoch != source->owner_epoch || mailbox.identity.configuration != source->configuration ||
        mailbox.sequence < source->publication_sequence ||
        (mailbox.flags & (REDO_MB_WAIT_REUSE | REDO_MB_REBUILD)) != 0) {
        return OG_FALSE;
    }
    const log_point_t *published = (mailbox.flags & REDO_MB_CONTINUOUS) ?
        &mailbox.continuous_end : &mailbox.receive_end;
    if (redo_mb_point_compare(published, end) < 0 || published->lfn < end->lfn) {
        return OG_FALSE;
    }

    bool8 seen[REDO_MB_FILE_COUNT] = {0};
    uint32 covered = 0;
    database_t *db = &session->kernel->db;
    cm_spin_lock(&db->ctrl_lock, NULL);
    for (uint32 i = 0; i < mailbox.file_hwm; i++) {
        const redo_mb_file_t *range = &mailbox.files[i];
        if (!(range->flags & REDO_MB_FILE_READY) || range->rst_id != start->rst_id ||
            range->asn < start->asn || range->asn > end->asn) {
            continue;
        }
        uint32 first = range->asn == start->asn ? start->block_id : range->valid_begin;
        uint32 last = range->asn == end->asn ? end->block_id : range->committed_end;
        uint32 offset = range->asn - start->asn;
        const log_file_ctrl_t *file = (const log_file_ctrl_t *)db_get_log_ctrl_item(
            db->ctrl.pages, i, sizeof(log_file_ctrl_t), db->ctrl.log_segment, node_id);
        if (seen[offset] || first < range->valid_begin || last > range->committed_end ||
            first > last || LOG_IS_DROPPED(file->flg) || file->block_size == 0) {
            cm_spin_unlock(&db->ctrl_lock);
            return OG_FALSE;
        }
        seen[offset] = OG_TRUE;
        covered++;
        *bytes += (uint64)(last - first) * file->block_size;
    }
    cm_spin_unlock(&db->ctrl_lock);
    return covered == end->asn - start->asn + 1;
}

status_t dtc_rcy_mailbox_pending(knl_session_t *session, bool32 *pending, uint64 *pending_bytes,
    bool32 *force_immediate)
{
    *pending = OG_FALSE;
    *pending_bytes = 0;
    *force_immediate = OG_FALSE;
    if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
        return para_repl_mailbox_pending(session, pending, pending_bytes, force_immediate);
    }
    if (!dtc_rcy_standby_replay(session) || cm_dbs_is_enable_dbs()) {
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(dtc_rcy_refresh_frontiers(session, OG_FALSE));
    dtc_rcy_frontier_ctx_t *ctx = &DTC_RCY_CONTEXT->frontier_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    if (!dtc_rcy_frontier_loaded(session, ctx)) {
        cm_spin_unlock(&ctx->lock);
        *pending = OG_TRUE;
        *force_immediate = OG_TRUE;
        return OG_SUCCESS;
    }
    redo_frontier_snapshot_t frontiers = ctx->snapshot;
    cm_spin_unlock(&ctx->lock);
    database_t *db = &session->kernel->db;
    bool32 batchable = dtc_rcy_standby_file_source(session);
    bool32 resume = dtc_lrpl_async_checkpoint_active() &&
        dtc_rcy_async_sources_match(session, &frontiers);
    for (uint32 i = 0; i < db->ctrl.core.node_count; i++) {
        redo_frontier_t *source = &frontiers.sources[i];
        if (!source->present) {
            continue;
        }
        cm_spin_lock(&db->ctrl_lock, NULL);
        const dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, i);
        log_point_t start = ctrl->rcy_point;
        log_point_t lrp = ctrl->lrp_point;
        cm_spin_unlock(&db->ctrl_lock);
        if (resume && (DTC_RCY_CONTEXT->standby_resume_points[i].lfn > start.lfn ||
            (DTC_RCY_CONTEXT->standby_resume_points[i].lfn == start.lfn &&
             redo_mb_point_compare(&DTC_RCY_CONTEXT->standby_resume_points[i], &start) > 0))) {
            start = DTC_RCY_CONTEXT->standby_resume_points[i];
        }

        bool32 received = log_cmp_point(&start, &source->receive_end) < 0;
        if (!received && !source->waiting_reuse && log_cmp_point(&start, &lrp) >= 0) {
            continue;
        }
        *pending = OG_TRUE;
        /* Missing file ranges (e.g. archived redo) must not delay an eligible round. */
        if (!batchable || source->waiting_reuse || !received ||
            !dtc_rcy_mailbox_source_backlog_bytes(session, i, &start, source, pending_bytes)) {
            *force_immediate = OG_TRUE;
            break;
        }
    }
    return OG_SUCCESS;
}

/* Published source facts have no connection lease or receiver identity. */
static bool32 dtc_rcy_source_pending(knl_session_t *session, uint32 node_id)
{
    if (cm_dbs_is_enable_dbs()) {
        return OG_FALSE; /* Native ULOG recovery does not consume byte-addressed mailboxes. */
    }
    dtc_rcy_frontier_ctx_t *ctx = &DTC_RCY_CONTEXT->frontier_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    redo_frontier_t *source = &ctx->snapshot.sources[node_id];
    bool32 pending = !dtc_rcy_frontier_loaded(session, ctx) || !source->present ||
        source->frontier_lsn != OG_INVALID_ID64 || !source->frontier_valid;
    cm_spin_unlock(&ctx->lock);
    return pending;
}

/* A final certificate ends the source's current runtime lifetime. */
static bool32 dtc_rcy_source_is_final(knl_session_t *session, uint32 node_id)
{
    dtc_rcy_frontier_ctx_t *ctx = &DTC_RCY_CONTEXT->frontier_ctx;
    cm_spin_lock(&ctx->lock, NULL);
    redo_frontier_t frontier = ctx->snapshot.sources[node_id];
    bool32 final = dtc_rcy_frontier_loaded(session, ctx) && frontier.frontier_valid &&
        frontier.frontier_lsn == OG_INVALID_ID64 && ctx->active[node_id] == OG_INVALID_ID64;
    cm_spin_unlock(&ctx->lock);
    return final;
}

static bool32 dtc_rcy_waiting_reuse(knl_session_t *session)
{
    dtc_rcy_frontier_ctx_t *ctx = &DTC_RCY_CONTEXT->frontier_ctx;
    bool32 waiting = OG_FALSE;
    cm_spin_lock(&ctx->lock, NULL);
    if (dtc_rcy_frontier_loaded(session, ctx)) {
        for (uint32 node_id = 0; node_id < session->kernel->db.ctrl.core.node_count; node_id++) {
            waiting |= ctx->snapshot.sources[node_id].waiting_reuse;
        }
    }
    cm_spin_unlock(&ctx->lock);
    return waiting;
}

/*
 * Startup recovery of a cluster physical standby: a replay cycle that ends
 * with no batch available does not necessarily mean recovery is complete --
 * on a freshly built standby (or during catch-up) the current redo files are
 * still empty and the receiver is about to append the primary's live redo.
 * As long as any source node still owes redo below its LRP, the cycle must
 * stay alive (sleep and retry) instead of letting dtc_recover_check abort the
 * whole recovery with OG-00711.
 */
static bool32 dtc_rcy_para_cut_exhausted(dtc_rcy_context_t *rcy)
{
    if (rcy->para_replay_limit == 0 || rcy->para_replay_limit == OG_INVALID_ID64 || rcy->node_count == 0) {
        return OG_FALSE;
    }
    for (uint32 i = 0; i < rcy->node_count; i++) {
        para_log_rcy_stream_t *stream = rcy->rcy_nodes[i].para_stream;
        if (stream == NULL || !stream->idx_ready || !stream->done ||
            !rcy->rcy_nodes[i].recover_done || stream->recovered_end > rcy->para_replay_limit) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

static bool32 dtc_rcy_standby_startup_waiting(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    if (!dtc_rcy_standby_startup_apply(session)) {
        return OG_FALSE;
    }
    if (dtc_rcy->startup_safe_cut_reached) {
        return OG_FALSE;
    }
    /* A sparse parallel source need not contain a group at the common cut.
     * End this bounded cycle so workers can drain, then complete_cut publishes
     * the proven interval. Waiting for a physical group here prevents that
     * completion forever; do not advance any applied point before the drain. */
    if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db) &&
        dtc_rcy_para_cut_exhausted(dtc_rcy)) {
        return OG_FALSE;
    }
    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[i];
        reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[i];
        const log_point_t *target = dtc_rcy_cycle_target(dtc_rcy, i);
        if (rcy_log_point->rcy_point.lfn >= target->lfn) {
            continue;
        }

        if (!rcy_node->recover_done) {
            return OG_TRUE;
        }

        /* A published tail is a temporary read boundary. Keep startup alive
         * below its fixed target unless the source has durably ended; socket
         * presence and heartbeat age are not recovery completion evidence. */
        if (dtc_rcy_source_pending(session, rcy_log_point->node_id)) {
            OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                                 "[DTC RCY] startup recovery waits for source %u (pending publication %u) to "
                                 "reach cycle target [%u-%u/%u/%llu] from rcy [%u-%u/%u/%llu]",
                                 rcy_log_point->node_id,
                                 (uint32)dtc_rcy_source_pending(session, rcy_log_point->node_id),
                                 target->rst_id, target->asn, target->block_id, (uint64)target->lfn,
                                 rcy_log_point->rcy_point.rst_id, rcy_log_point->rcy_point.asn,
                                 rcy_log_point->rcy_point.block_id, (uint64)rcy_log_point->rcy_point.lfn);
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

/*
 * With no source certificate, startup can still finish independently at the
 * globally ordered cut represented by the persisted contiguous endpoints.
 * The fetch loop calls this only after every currently eligible batch has
 * been considered and the remaining batches are held behind a source
 * frontier.
 *
 * The cut is the minimum ordered frontier over all sources: the next
 * un-applied batch LSN when the source still has queued redo, otherwise the
 * applied watermark.  A completed source contributes its applied end, never
 * "no constraint": a later retransmit can still carry a lower LSN, so the cut
 * must not pass it.  Startup may end at this cut only when every source's
 * published continuous end covers its fixed target and the cut has reached
 * the build consistency point (the minimum per-source target LSN).  Redo
 * above the cut stays durable in the local files and is replayed by later
 * cycles once the lagging source's stream/certificate advances, which keeps
 * the cross-cycle replay order intact.
 */
static bool32 dtc_rcy_startup_safe_cut_allowed(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_frontier_ctx_t *ctx = &dtc_rcy->frontier_ctx;
    redo_frontier_t sources[OG_MAX_INSTANCES];
    bool32 loaded;
    bool32 has_untrusted_source = OG_FALSE;
    uint64 cut = OG_INVALID_ID64;
    uint64 min_target = OG_INVALID_ID64;

    if (dtc_rcy->standby_recovery_lrp_targets ||
        !dtc_rcy_standby_startup_apply(session) || dtc_rcy->phase != PHASE_RECOVERY ||
        cm_dbs_is_enable_dbs()) {
        return OG_FALSE;
    }
    if (dtc_rcy_refresh_frontiers(session, OG_FALSE) != OG_SUCCESS) {
        return OG_FALSE;
    }
    cm_spin_lock(&ctx->lock, NULL);
    loaded = dtc_rcy_frontier_loaded(session, ctx);
    if (loaded) {
        for (uint32 node_id = 0; node_id < OG_MAX_INSTANCES; node_id++) {
            sources[node_id] = ctx->snapshot.sources[node_id];
            if (node_id < dtc_rcy->node_count && sources[node_id].present &&
                (!sources[node_id].frontier_valid ||
                (sources[node_id].frontier_lsn != OG_INVALID_ID64 &&
                (redo_mb_point_compare(&sources[node_id].covered_point, &sources[node_id].receive_end) < 0 ||
                sources[node_id].covered_point.lfn < sources[node_id].receive_end.lfn)))) {
                has_untrusted_source = OG_TRUE;
            }
        }
    }
    cm_spin_unlock(&ctx->lock);
    if (!loaded || !has_untrusted_source) {
        return OG_FALSE;
    }

    for (uint32 index = 0; index < dtc_rcy->node_count; index++) {
        uint32 node_id = dtc_rcy->rcy_nodes[index].node_id;
        const log_point_t *target = dtc_rcy_cycle_target(dtc_rcy, index);
        uint64 contribution;

        if (node_id >= OG_MAX_INSTANCES || !sources[node_id].present ||
            redo_mb_point_compare(&sources[node_id].receive_end, target) < 0 ||
            sources[node_id].receive_end.lfn < target->lfn || target->lsn == 0) {
            return OG_FALSE;
        }
        min_target = MIN(min_target, target->lsn);

        contribution = dtc_rcy_queued_frontier(dtc_rcy, index);
        if (contribution == OG_INVALID_ID64) {
            /* Drained: the applied watermark is the last LSN this source can
             * vouch for.  Never pretend there is no future redo -- a late
             * retransmit may still carry a lower LSN, so the cut must stop
             * at what has actually been replayed. */
            contribution = dtc_rcy->rcy_log_points[index].rcy_point.lsn;
        }
        cut = MIN(cut, contribution);
    }
    if (cut == OG_INVALID_ID64 || min_target == OG_INVALID_ID64) {
        return OG_FALSE;
    }
    if (cut < min_target) {
        /* The replayed prefix has not reached the build consistency point. */
        return OG_FALSE;
    }
    return OG_TRUE;
}

/*
 * Minimum per-source-node drain frontier, optionally excluding one node.
 *
 * exclude_node_id is the node whose batch the caller is about to replay.
 * That node's own frontier must NOT gate its own next batch: its received
 * watermark (recv_lsn) by definition sits below the batch it is about to
 * consume, so including itself would freeze a lagging node forever (the read
 * thread stops once the ring fills, the watermark never advances, and every
 * node's batches end up gated by the stale minimum -- permanent standby
 * replay stall observed under two-node TPCC load).  Pass
 * OG_INVALID_ID32 to include every node (callers that need the global
 * minimum).
 */
static bool32 dtc_rcy_node_read_bufs_drained(dtc_rcy_node_t *rcy_node);

/*
 * Cross-source admission frontier.
 *
 * An activated frontier certificate is usable only after the reader has
 * enumerated its covered durable prefix.  Until then, recv_lsn is the LSN of
 * the last complete batch read from the local durable redo stream and is the
 * only safe lower bound.  A FINAL source has no future redo and stops gating
 * peers after its readable queue is empty.
 *
 * This intentionally does not inspect PP completion.  Once this source's
 * lower-LSN batch has been admitted, its execution may continue in parallel
 * with a peer's higher-LSN batch; the PP admission sequence preserves order.
 */
static uint64 dtc_rcy_queued_frontier(dtc_rcy_context_t *dtc_rcy, uint32 index)
{
    dtc_rcy_node_t *node = &dtc_rcy->rcy_nodes[index];
    uint32 count = g_instance->kernel.attr.rcy_node_read_buf_size;
    for (uint32 offset = 0; offset < count; offset++) {
        uint32 slot = (node->read_buf_read_index + offset) % count;
        if (__atomic_load_n(&node->read_buf_ready[slot], __ATOMIC_ACQUIRE) &&
            node->read_pos[slot] < node->write_pos[slot]) {
            log_batch_t *batch = dtc_rcy_get_curr_batch(dtc_rcy, index, (uint8)slot);
            if (batch != NULL && batch->space_size != 0) {
                return batch->lsn;
            }
        }
    }
    return OG_INVALID_ID64;
}

static uint64 dtc_rcy_source_frontier(knl_session_t *session, dtc_rcy_context_t *dtc_rcy, uint32 index)
{
    dtc_rcy_node_t *node = &dtc_rcy->rcy_nodes[index];
    uint64 queued = dtc_rcy_queued_frontier(dtc_rcy, index);
    if (queued != OG_INVALID_ID64) {
        return queued;
    }
    log_point_t scanned;
    dtc_rcy_frontier_ctx_t *view = &dtc_rcy->frontier_ctx;
    cm_spin_lock(&view->lock, NULL);
    redo_frontier_t source = view->snapshot.sources[node->node_id];
    cm_spin_unlock(&view->lock);
    bool32 scanned_current = dtc_rcy_read_recv_point(node, source.owner_epoch, source.configuration, &scanned);
    uint64 frontier = dtc_rcy_active_frontier(session, node->node_id);
    if (dtc_rcy_source_is_final(session, node->node_id)) {
        frontier = OG_INVALID_ID64;
    } else if (frontier == 0 || frontier == OG_INVALID_ID64) {
        frontier = scanned_current ? scanned.lsn : dtc_rcy->rcy_log_points[index].rcy_point.lsn;
    }
    /* Reader publishes ready before its scanned point. Recheck after observing
     * that point: newly visible lower-LSN work always wins over a certificate. */
    queued = dtc_rcy_queued_frontier(dtc_rcy, index);
    return queued != OG_INVALID_ID64 ? queued : frontier;
}

static uint64 dtc_rcy_min_frontier(knl_session_t *session, uint32 exclude_node_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint64 frontier = OG_INVALID_ID64;
    status_t status = dtc_rcy_refresh_frontiers(session, OG_FALSE);
    if (status != OG_SUCCESS) {
        /*
         * Only hard-fail when no usable frontier remains. Transient poll
         * timeouts / races are already softened in dtc_rcy_refresh_frontiers;
         * marking failed here used to abort LRPL after "extract log batch"
         * with no prior specific error.
         */
        OG_LOG_RUN_ERR("[DTC RCY] min_frontier refresh failed status=%d, aborting recovery cycle",
                       (int)status);
        dtc_rcy->failed = OG_TRUE;
        return 0;
    }
    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        if (dtc_rcy->rcy_nodes[i].node_id != exclude_node_id) {
            frontier = MIN(frontier, dtc_rcy_source_frontier(session, dtc_rcy, i));
        }
    }
    return frontier;
}

static void dtc_rcy_log_standby_frontier_wait(knl_session_t *session, uint32 blocked_node,
    uint64 blocked_lsn, uint64 frontier)
{
    OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
        "[DTC RCY] file frontier wait node=%u lsn=%llu frontier=%llu", blocked_node, blocked_lsn, frontier);
}

/*
 * Whether every ready read-buffer slot of this node has been fully consumed
 * by the fetch/apply side (read_pos reached write_pos).  The read thread may
 * legitimately write several slots ahead of the consumer, so a 0-byte read
 * at the file tail does not mean the node's already-buffered redo has been
 * replayed.  Declaring the node "recover done" while un-consumed redo is
 * still sitting in the ring makes dtc_rcy_fetch_log_batch skip the node,
 * freezes its received watermark (recv_lsn), and gates every other source
 * node's higher-LSN redo forever (LRPL replay stall, observed under two-node
 * TPCC load on the standby).
 */
static bool32 dtc_rcy_node_read_bufs_drained(dtc_rcy_node_t *rcy_node)
{
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;
    for (uint32 j = 0; j < read_buf_size; j++) {
        if (rcy_node->read_buf_ready[j] &&
            rcy_node->read_pos[j] < rcy_node->write_pos[j]) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

static void check_node_read_end(uint32 node_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[node_id];
    // if no more log, set recover done
    if (!rcy_node->not_finished[rcy_node->read_buf_read_index] ||
        rcy_node->read_size[rcy_node->read_buf_read_index] == 0) {
        /*
         * A 0-byte read (or an exhausted cursor) only means the read thread
         * is momentarily at the file tail; it does NOT mean the batches it
         * already wrote into the ring have been consumed.  If any ready
         * buffer still holds un-consumed redo, keep the node pending: the
         * consumer drains the ring, advances recv_lsn, and only then is the
         * node finalized.  Otherwise the node is skipped while its buffered
         * redo is still un-applied, its watermark freezes, and the cross-node
         * drain-certificate frontier gates the other streams indefinitely.
         */
        if (dtc_rcy->ss != NULL && dtc_rcy_standby_replay(dtc_rcy->ss) &&
            !dtc_rcy_node_read_bufs_drained(rcy_node)) {
            OG_LOG_DEBUG_INF(
                "[DTC RCY] node %u read end while read buffers still hold un-consumed redo, "
                "keep node pending",
                node_id);
            return;
        }
        /*
         * A non-final standby source can publish more redo after a temporary
         * EOF, even after its own fixed target is reached. Keep its consumer
         * active so queued redo can advance the cross-source frontier. The
         * global seal in dtc_update_batch retires all sources together.
         */
        if (dtc_rcy->ss != NULL && dtc_rcy_standby_replay(dtc_rcy->ss) &&
            dtc_rcy_source_pending(dtc_rcy->ss, rcy_node->node_id)) {
            OG_LOG_DEBUG_INF("[DTC RCY] source %u reached temporary read tail, keep consumer active",
                             rcy_node->node_id);
            return;
        }
        rcy_node->recover_done = OG_TRUE;
        if (dtc_rcy->phase == PHASE_ANALYSIS) {
            OG_LOG_RUN_INF("[DTC RCY] analysis read end point[asn(%u)-block_id(%u)-rst_id(%llu)-lfn(%llu)-lsn(%llu)]",
                           rcy_node->analysis_read_end_point.asn, rcy_node->analysis_read_end_point.block_id,
                           (uint64)rcy_node->analysis_read_end_point.rst_id,
                           (uint64)rcy_node->analysis_read_end_point.lfn, rcy_node->analysis_read_end_point.lsn);
        }
        if (dtc_rcy->phase == PHASE_RECOVERY &&
            (rcy_node->latest_rcy_end_lsn != rcy_node->recovery_read_end_point.lsn)) {
            OG_LOG_RUN_INF("[DTC RCY] recovery read end point[asn(%u)-block_id(%u)-rst_id(%llu)-lfn(%llu)-lsn(%llu)]",
                           rcy_node->recovery_read_end_point.asn, rcy_node->recovery_read_end_point.block_id,
                           (uint64)rcy_node->recovery_read_end_point.rst_id,
                           (uint64)rcy_node->recovery_read_end_point.lfn, rcy_node->recovery_read_end_point.lsn);
            rcy_node->latest_rcy_end_lsn = rcy_node->recovery_read_end_point.lsn;
        }
    }
}

static status_t dtc_rcy_record_page(knl_session_t *session, page_id_t page_id, uint64 lsn, uint32 pcn,
    uint32 node_id, uint64 batch_lfn, dtc_rcy_analysis_group_diag_t *diag,
    dtc_rcy_analysis_group_count_t *counts)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    rcy_set_item_pool_t *item_pool;
    uint32 hash_id = dtc_rcy_bucket_hash(page_id, rcy_set->bucket_num);
    rcy_set_bucket_t *bucket = &rcy_set->buckets[hash_id];
    int64 idx;
    date_t record_begin = (diag == NULL) ? 0 : cm_now();
    date_t lock_begin;

    DTC_RCY_DIAG_INC(diag, counts, record_calls);
    dtc_rcy_push_page_id(session->kernel->db.recover_for_restore, page_id);

    lock_begin = (diag == NULL) ? 0 : cm_now();
    cm_spin_lock(&bucket->lock, NULL);
    rcy_set_item_t *item = dtc_rcy_get_item(bucket, page_id);
    if (item != NULL) {
        DTC_RCY_DIAG_INC(diag, counts, record_hit);
        OG_LOG_DEBUG_INF("[DTC RCY] analyze update page [%u-%u], hash id=%u, first_dirty_lsn=%llu, last_dirty_lsn=%llu"
                         ", curr_dirty_lsn=%llu, pcn=%u, node_id=%u, batch_lfn=%llu, item_pcn=%u",
                         page_id.file, page_id.page, hash_id, (uint64)item->first_dirty_lsn,
                         (uint64)item->last_dirty_lsn, (uint64)lsn, pcn, node_id, (uint64)batch_lfn, item->pcn);
        /*
         * Batches are analyzed concurrently, so an older record may arrive after a
         * newer one. The base pcn must always pair with the earliest analyzed record
         * of the page. Restore/PITR keeps sequential pcn tracking in
         * dtc_rcy_handle_pcn_discon instead.
         */
        if (!session->kernel->db.recover_for_restore && lsn < item->first_dirty_lsn) {
            item->first_dirty_lsn = lsn;
            item->pcn = pcn;
        }
        if (lsn > item->last_dirty_lsn) {
            item->last_dirty_lsn = lsn;
        }
        if (session->kernel->db.recover_for_restore) {
            dtc_rcy_handle_pcn_discon(session, item, page_id, pcn, lsn);
        }
        cm_spin_unlock(&bucket->lock);
        if (diag != NULL) {
            diag->rcy_bucket_lock_us += (uint64)(cm_now() - lock_begin);
            diag->record_us += (uint64)(cm_now() - record_begin);
        }
        return OG_SUCCESS;
    }

    status_t ret = OG_SUCCESS;
    do {
        item_pool = rcy_set->curr_item_pools;
        idx = item_pool->hwm;
        if (idx >= item_pool->capacity) {
            date_t alloc_begin = (diag == NULL) ? 0 : cm_now();
            SYNC_POINT_GLOBAL_START(OGRAC_RECOVERY_RCY_SET_ALLOC_ITEMPOOL_FAIL, &ret, OG_ERROR);
            ret = dtc_rcy_try_alloc_itempool(rcy_set, item_pool);
            SYNC_POINT_GLOBAL_END;
            if (diag != NULL) {
                diag->alloc_itempool_us += (uint64)(cm_now() - alloc_begin);
            }
            if (ret != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC RCY] failed to alloc itmepool for recovery set");
                if (diag != NULL) {
                    diag->rcy_bucket_lock_us += (uint64)(cm_now() - lock_begin);
                    diag->record_us += (uint64)(cm_now() - record_begin);
                }
                return OG_ERROR;
            }
            item_pool = rcy_set->curr_item_pools;
            idx = item_pool->hwm;
            continue;
        }
    } while (!cm_atomic_cas(&item_pool->hwm, idx, idx + 1));

    item = &item_pool->items[idx];
    item->page_id = page_id;
    item->first_dirty_lsn = lsn;
    item->last_dirty_lsn = lsn;
    item->pcn = pcn;
    item->need_replay = OG_TRUE;
    item->rbp_required = OG_FALSE;
    item->rbp_verified = OG_FALSE;
    item->need_check_leave_changed = OG_FALSE;
    item->rbp_checkpoint_required = OG_FALSE;
    item->rbp_checkpoint_covered = OG_FALSE;
    dtc_rcy_analyze_rbp_reset(&item->analyze_rbp);
    DTC_RCY_DIAG_INC(diag, counts, record_new);

    OG_LOG_DEBUG_INF("[DTC RCY] analyze record page [%u-%u], hash id=%u, first_dirty_lsn=%llu, last_dirty_lsn=%llu"
                     ", curr_dirty_lsn=%llui, pcn=%u, node_id=%u, batch_lfn=%llu, need replay=%u",
                     page_id.file, page_id.page, hash_id, (uint64)item->first_dirty_lsn, (uint64)item->last_dirty_lsn,
                     (uint64)lsn, item->pcn, node_id, (uint64)batch_lfn, item->need_replay);
    date_t drc_begin = (diag == NULL) ? 0 : cm_now();
    if (drc_get_page_master_id(page_id, &item->master_id) != OG_SUCCESS) {
        if (diag != NULL) {
            diag->drc_master_us += (uint64)(cm_now() - drc_begin);
        }
        OG_LOG_RUN_ERR("[DTC RCY] failed to get master id of page [%u-%u]", page_id.file, page_id.page);
        cm_spin_unlock(&bucket->lock);
        if (diag != NULL) {
            diag->rcy_bucket_lock_us += (uint64)(cm_now() - lock_begin);
            diag->record_us += (uint64)(cm_now() - record_begin);
        }
        return OG_ERROR;
    }
    if (diag != NULL) {
        diag->drc_master_us += (uint64)(cm_now() - drc_begin);
    }

    dtc_rcy_add_to_bucket(bucket, item);
    cm_spin_unlock(&bucket->lock);
    if (diag != NULL) {
        diag->rcy_bucket_lock_us += (uint64)(cm_now() - lock_begin);
        diag->record_us += (uint64)(cm_now() - record_begin);
    }
    return OG_SUCCESS;
}

#define DTC_GET_PAGE_ID_REDO(ptr, type, member, page_id) \
    ({                                                   \
        type *__redo = (type *)(ptr);                    \
        page_id = __redo->member;                        \
    })

bool8 dtc_get_page_id_by_redo(log_entry_t *log, page_id_t *page_id_value)
{
    switch (log->type) {
        case RD_HEAP_FORMAT_PAGE:
        case RD_HEAP_FORMAT_MAP:
        case RD_HEAP_FORMAT_ENTRY:
            DTC_GET_PAGE_ID_REDO(log->data, rd_heap_format_page_t, page_id, *page_id_value);
            break;
        case RD_BTREE_FORMAT_PAGE:
            DTC_GET_PAGE_ID_REDO(log->data, rd_btree_page_init_t, page_id, *page_id_value);
            break;
        case RD_BTREE_INIT_ENTRY:
            DTC_GET_PAGE_ID_REDO(log->data, rd_btree_init_entry_t, page_id, *page_id_value);
            break;
        case RD_SPC_UPDATE_HEAD:
            DTC_GET_PAGE_ID_REDO(log->data, rd_update_head_t, entry, *page_id_value);
            break;
        case RD_SPC_INIT_MAP_HEAD:
        case RD_SPC_INIT_MAP_PAGE:
            *page_id_value = AS_PAGID(log->data);
            break;
        case RD_UNDO_CREATE_SEGMENT:
        case RD_UNDO_FORMAT_TXN:
        case RD_LOB_PAGE_INIT:
        case RD_LOB_PAGE_EXT_INIT: {
            page_head_t *redo = (page_head_t *)log->data;
            *page_id_value = AS_PAGID(redo->id);
            break;
        }
        case RD_UNDO_FORMAT_PAGE: {
            rd_undo_fmt_page_t *undo_fmt = (rd_undo_fmt_page_t *)log->data;
            *page_id_value = MAKE_PAGID(undo_fmt->page_id.file, undo_fmt->page_id.page);
            break;
        }
        case RD_PUNCH_FORMAT_PAGE:
            DTC_GET_PAGE_ID_REDO(log->data, rd_punch_page_t, page_id, *page_id_value);
            break;
        case RD_LEAVE_PAGE:
        case RD_LEAVE_TXN_PAGE: {
            dtc_rcy_pop_page_id(OG_TRUE, page_id_value);
            return dtc_rcy_is_need_analysis_leave_page(OG_TRUE);
        }
        case RD_SPC_FREE_PAGE: {
            dtc_rcy_get_page_id(OG_TRUE, page_id_value);
            break;
        }
        default:
            return OG_FALSE;
    }
    return OG_TRUE;
}

void dtc_rcy_try_set_pitr_end_analysis(bool32 recover_flag, page_id_t *page_id, rcy_set_item_t *item, bool32 changed)
{
    if (recover_flag) {
        if (item->need_check_leave_changed) {
            dtc_rcy_dec_need_analysis_leave_page_cnt(recover_flag);
            if (changed) {
                OG_LOG_RUN_ERR("[DTC RCY] analyze update page [%u-%u], first_dirty_lsn: %llu, "
                               "last_dirty_lsn: %llu, pcn %u",
                               page_id->file, page_id->page, item->first_dirty_lsn, item->last_dirty_lsn, item->pcn);
                (void)dtc_rcy_set_pitr_end_analysis(recover_flag);
            }
        }
        item->need_check_leave_changed = OG_FALSE;
    }
    return;
}

static status_t dtc_rcy_reset_page_pcn(knl_session_t *session, log_entry_t *log)
{
    page_id_t page_id;
    if (!dtc_get_page_id_by_redo(log, &page_id)) {
        return OG_SUCCESS;
    }
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    uint32 hash_id = dtc_rcy_bucket_hash(page_id, rcy_set->bucket_num);
    rcy_set_bucket_t *bucket = &rcy_set->buckets[hash_id];

    cm_spin_lock(&bucket->lock, NULL);
    rcy_set_item_t *item = dtc_rcy_get_item(bucket, page_id);
    if (item != NULL) {
        OG_LOG_DEBUG_INF("[DTC RCY] analyze update page [%u-%u], hash: %u, first_dirty_lsn: %llu,"
                         "last_dirty_lsn: %llu",
                         page_id.file, page_id.page, hash_id, item->first_dirty_lsn, item->last_dirty_lsn);

        if (RD_TYPE_IS_LEAVE_PAGE(log->type)) {
            dtc_rcy_try_set_pitr_end_analysis(session->kernel->db.recover_for_restore, &page_id, item,
                                              *(bool32 *)log->data);
        } else {
            item->pcn = 0;
        }
        cm_spin_unlock(&bucket->lock);
        return OG_SUCCESS;
    }
    cm_spin_unlock(&bucket->lock);
    OG_LOG_DEBUG_INF("[DTC RCY] analyze record page [%u-%u], now is format, but no page enter", page_id.file,
                     page_id.page);
    return OG_SUCCESS;
}

static void dtc_record_space_id(uint32 space_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    uint32 *space_id_set = rcy_set->space_id_set;
    for (uint32 i = 0; i < rcy_set->space_set_size; i++) {
        if (space_id == space_id_set[i]) {
            return;
        }
    }
    space_id_set[rcy_set->space_set_size] = space_id;
    rcy_set->space_set_size++;
    OG_LOG_RUN_INF("[DTC RCY] add new space_id %u, space_set_size %u", space_id, rcy_set->space_set_size);
    return;
}

static status_t dtc_rcy_analyze_entry(knl_session_t *session, log_entry_t *log, uint64 lsn, bool32 is_create_df,
    uint32 node_id, uint64 batch_lfn, uint32 worker_slot, dtc_rcy_analysis_group_diag_t *diag,
    dtc_rcy_analysis_group_count_t *counts, bool32 runtime_sink)
{
    knl_panic(log->type >= RD_ENTER_PAGE);
    if (!(log->type == RD_ENTER_PAGE || log->type == RD_ENTER_TXN_PAGE)) {
        if (runtime_sink) {
            return OG_SUCCESS;
        }
        if (!session->kernel->db.recover_for_restore) {
            return OG_SUCCESS;
        }
        return dtc_rcy_reset_page_pcn(session, log);
    }

    rd_enter_page_t *redo = (rd_enter_page_t *)log->data;
    page_id_t page_id = MAKE_PAGID(redo->file, redo->page);
    if (runtime_sink) {
        return OG_SUCCESS;
    }

    if (session->kernel->db.recover_for_restore) {
        return dtc_rcy_record_page(session, page_id, lsn, redo->pcn, node_id, batch_lfn, diag, counts);
    }

    datafile_t *df = DATAFILE_GET(session, redo->file);
    if (!is_create_df && (!DATAFILE_IS_ONLINE(df) || !df->ctrl->used || df->file_no == OG_INVALID_ID32)) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to verify df");
        knl_panic(0);
        return OG_ERROR;
    }

    space_t *space = SPACE_GET(session, df->space_id);
    if (!is_create_df && (!SPACE_IS_ONLINE(space) || !space->ctrl->used)) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to verify space cfg");
        knl_panic(0);
        return OG_ERROR;
    }
    if (dtc_rcy_use_analyze_local_path(session, worker_slot)) {
        dtc_rcy_record_space_id_local(worker_slot, df->space_id);
    } else {
        dtc_record_space_id(df->space_id);
    }

    if (dtc_rcy_use_analyze_local_path(session, worker_slot)) {
        if (dtc_rcy_record_page_local(worker_slot, page_id, lsn, batch_lfn, redo->pcn, diag, counts) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to record page [%u-%u] in local recovery_set", page_id.file, page_id.page);
            return OG_ERROR;
        }
    } else if (dtc_rcy_record_page(session, page_id, lsn, redo->pcn, node_id, batch_lfn, diag, counts) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to record page [%u-%u] in recovery_set", page_id.file, page_id.page);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t dtc_rcy_analyze_group_ex_diag(knl_session_t *session, log_group_t *group, uint32 node_id,
    uint64 batch_lfn, uint32 worker_slot, dtc_rcy_analysis_group_diag_t *diag,
    dtc_rcy_analysis_group_count_t *counts, bool32 runtime_sink)
{
    uint32 offset = sizeof(log_group_t);
    log_entry_t *log = NULL;
    knl_session_t *analyze_session = runtime_sink ? session : session->kernel->sessions[SESSION_ID_KERNEL];

    if (!runtime_sink) {
        analyze_session->dtc_session_type = session->dtc_session_type;
    }
    bool32 is_create_df = OG_FALSE;
    bool32 partial_rbp_collect = (bool32)(!runtime_sink && dtc_rcy_rbp_partial_collecting(session) &&
        node_id < OG_MAX_INSTANCES && batch_lfn != 0);
    bool32 runtime_collect = (bool32)(runtime_sink && node_id < OG_MAX_INSTANCES && batch_lfn != 0);
    page_id_t partial_page_stack[KNL_MAX_PAGE_STACK_DEPTH];
    uint32 partial_page_depth = 0;
    dtc_rcy_init_page_id_stack(session->kernel->db.recover_for_restore);
    dtc_rcy_reset_need_analysis_leave_page_cnt(session->kernel->db.recover_for_restore);
    while (offset < LOG_GROUP_ACTUAL_SIZE(group)) {
        log = (log_entry_t *)((char *)group + offset);
        page_id_t entry_page = { 0 };
        bool32 is_enter = RD_TYPE_IS_ENTER_PAGE(log->type);
        bool32 is_leave = RD_TYPE_IS_LEAVE_PAGE(log->type);

        knl_panic(log->size > 0);
        if (is_enter && (partial_rbp_collect || runtime_collect)) {
            rd_enter_page_t *redo = (rd_enter_page_t *)log->data;
            entry_page = MAKE_PAGID(redo->file, redo->page);
        }
        DTC_RCY_DIAG_INC(diag, counts, entries);
        if (is_enter) {
            DTC_RCY_DIAG_INC(diag, counts, enter_entries);
        }
        if (is_leave) {
            DTC_RCY_DIAG_INC(diag, counts, leave_entries);
        }
        if (!is_create_df && log->type == RD_SPC_CREATE_DATAFILE) {
            is_create_df = OG_TRUE;
        }
        if (partial_rbp_collect && is_enter) {
            knl_panic_log(partial_page_depth < KNL_MAX_PAGE_STACK_DEPTH,
                          "[DTC RCY][RBP][partial] page stack overflow in analyze, lfn=%llu lsn=%llu",
                          (uint64)batch_lfn, (uint64)group->lsn);
            partial_page_stack[partial_page_depth++] = entry_page;
        } else if (runtime_collect && is_enter) {
            knl_panic_log(partial_page_depth < KNL_MAX_PAGE_STACK_DEPTH,
                          "[DTC RBP RT] page stack overflow in runtime analyze, lfn=%llu lsn=%llu",
                          (uint64)batch_lfn, (uint64)group->lsn);
            partial_page_stack[partial_page_depth++] = entry_page;
        }
        if (dtc_rcy_analyze_entry(analyze_session, log, group->lsn, is_create_df, node_id, batch_lfn, worker_slot,
            diag, counts, runtime_sink) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to analyze redo entry");
            return OG_ERROR;
        }
        if (is_leave) {
            bool32 changed = *((bool32 *)log->data);

            if (changed && !partial_rbp_collect && !runtime_collect) {
                dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
                OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] analyze leave changed=1 collect_off: group_lsn=%llu "
                                 "batch_lfn=%llu node_id=%u collecting=%u node_valid=%u batch_lfn_nonzero=%u "
                                 "in_progress=%u full_recovery=%u phase=%u rbp_enable=%u rbp_for_rcy=%u "
                                 "recover_for_restore=%u",
                                 (uint64)group->lsn, (uint64)batch_lfn, node_id,
                                 (uint32)dtc_rcy_rbp_partial_collecting(session),
                                 (uint32)(node_id < OG_MAX_INSTANCES), (uint32)(batch_lfn != 0),
                                 (uint32)dtc_rcy->in_progress, (uint32)dtc_rcy->full_recovery,
                                 (uint32)dtc_rcy->phase, (uint32)KNL_RBP_ENABLE(session->kernel),
                                 (uint32)KNL_RBP_FOR_RECOVERY(session->kernel),
                                 (uint32)session->kernel->db.recover_for_restore);
            }
            if (partial_rbp_collect) {
                page_id_t page_id;

                knl_panic_log(partial_page_depth > 0,
                              "[DTC RCY][RBP][partial] page stack underflow in analyze, lfn=%llu lsn=%llu",
                              (uint64)batch_lfn, (uint64)group->lsn);
                page_id = partial_page_stack[--partial_page_depth];
                if (changed) {
                    DTC_RCY_DIAG_INC(diag, counts, changed_leave_entries);
                    OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] analyze leave changed=1: page %u-%u group_lsn=%llu "
                                     "batch_lfn=%llu node_id=%u stack_depth=%u",
                                     page_id.file, page_id.page, (uint64)group->lsn, (uint64)batch_lfn, node_id,
                                     partial_page_depth);
                    if (dtc_rcy_use_analyze_local_path(session, worker_slot)) {
                        dtc_rcy_rbp_analyze_leave_local(worker_slot, page_id, node_id, batch_lfn, group->lsn, diag,
                            counts);
                    } else {
                        dtc_rcy_rbp_partial_record_changed(session, page_id, node_id, batch_lfn, group->lsn, diag,
                            counts);
                    }
                }
            } else if (runtime_collect) {
                page_id_t page_id;

                knl_panic_log(partial_page_depth > 0,
                              "[DTC RBP RT] page stack underflow in runtime analyze, lfn=%llu lsn=%llu",
                              (uint64)batch_lfn, (uint64)group->lsn);
                partial_page_depth--;
                page_id = partial_page_stack[partial_page_depth];
                (void)page_id;
                if (changed) {
                    DTC_RCY_DIAG_INC(diag, counts, changed_leave_entries);
                }
            }
        }
        if (dtc_rcy_check_is_end_restore_recovery()) {
            break;
        }
        offset += log->size;
    }
    return OG_SUCCESS;
}

status_t dtc_rcy_analyze_group_ex(knl_session_t *session, log_group_t *group, uint32 node_id, uint64 batch_lfn)
{
    return dtc_rcy_analyze_group_ex_diag(session, group, node_id, batch_lfn, OG_INVALID_ID32, NULL, NULL, OG_FALSE);
}

status_t dtc_rcy_analyze_group_into_local(knl_session_t *session, log_group_t *group, uint32 node_id,
    uint64 batch_lfn, dtc_rcy_local_set_t *local, uint64 *enter_count)
{
    uint32 offset = sizeof(log_group_t);
    log_entry_t *log = NULL;
    bool32 is_create_df = OG_FALSE;
    page_id_t page_stack[KNL_MAX_PAGE_STACK_DEPTH];
    uint32 page_depth = 0;
    uint64 enters = 0;

    if (group == NULL || local == NULL || !local->inited || node_id >= OG_MAX_INSTANCES || batch_lfn == 0) {
        return OG_ERROR;
    }
    while (offset < LOG_GROUP_ACTUAL_SIZE(group)) {
        log = (log_entry_t *)((char *)group + offset);
        bool32 is_enter = RD_TYPE_IS_ENTER_PAGE(log->type);
        bool32 is_leave = RD_TYPE_IS_LEAVE_PAGE(log->type);

        knl_panic(log->size > 0);
        if (!is_create_df && log->type == RD_SPC_CREATE_DATAFILE) {
            is_create_df = OG_TRUE;
        }
        if (is_enter) {
            rd_enter_page_t *redo = (rd_enter_page_t *)log->data;
            page_id_t page_id = MAKE_PAGID(redo->file, redo->page);
            datafile_t *df = DATAFILE_GET(session, redo->file);

            knl_panic_log(page_depth < KNL_MAX_PAGE_STACK_DEPTH,
                          "[DTC RBP RT] page stack overflow in local analyze, lfn=%llu lsn=%llu",
                          (uint64)batch_lfn, (uint64)group->lsn);
            page_stack[page_depth++] = page_id;
            if (!is_create_df && (!DATAFILE_IS_ONLINE(df) || !df->ctrl->used || df->file_no == OG_INVALID_ID32)) {
                OG_LOG_RUN_ERR("[DTC RBP RT] failed to verify df for local analyze, page=%u-%u",
                               page_id.file, page_id.page);
                return OG_ERROR;
            }
            space_t *space = SPACE_GET(session, df->space_id);
            if (!is_create_df && (!SPACE_IS_ONLINE(space) || !space->ctrl->used)) {
                OG_LOG_RUN_ERR("[DTC RBP RT] failed to verify space for local analyze, page=%u-%u",
                               page_id.file, page_id.page);
                return OG_ERROR;
            }
            dtc_rcy_record_space_id_into_local(local, df->space_id);
            if (dtc_rcy_record_page_into_local(session, local, page_id, group->lsn, batch_lfn, redo->pcn, NULL, NULL) !=
                OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC RBP RT] failed to record page [%u-%u] in local analyze", page_id.file,
                               page_id.page);
                return OG_ERROR;
            }
            enters++;
        } else if (is_leave) {
            bool32 changed = *((bool32 *)log->data);
            page_id_t page_id;

            knl_panic_log(page_depth > 0,
                          "[DTC RBP RT] page stack underflow in local analyze, lfn=%llu lsn=%llu",
                          (uint64)batch_lfn, (uint64)group->lsn);
            page_id = page_stack[--page_depth];
            if (changed) {
                dtc_rcy_rbp_analyze_leave_into_local(local, page_id, node_id, batch_lfn, group->lsn, NULL, NULL);
            }
        }
        offset += log->size;
    }
    if (enter_count != NULL) {
        *enter_count += enters;
    }
    return OG_SUCCESS;
}

status_t dtc_rcy_analyze_group(knl_session_t *session, log_group_t *group)
{
    return dtc_rcy_analyze_group_ex(session, group, OG_INVALID_ID32, 0);
}

static inline void dtc_rcy_inc_rcy_set_ref_num(void)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    cm_spin_lock(&dtc_rcy->lock, NULL);
    dtc_rcy->rcy_set_ref_num++;
    cm_spin_unlock(&dtc_rcy->lock);
}

static inline void dtc_rcy_dec_rcy_set_ref_num(void)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    cm_spin_lock(&dtc_rcy->lock, NULL);
    dtc_rcy->rcy_set_ref_num--;
    cm_spin_unlock(&dtc_rcy->lock);
}

static inline void dtc_rcy_inc_msg_sent(void)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    cm_spin_lock(&dtc_rcy->lock, NULL);
    dtc_rcy->msg_sent++;
    cm_spin_unlock(&dtc_rcy->lock);
}

static inline void dtc_rcy_inc_msg_recv(void)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    cm_spin_lock(&dtc_rcy->lock, NULL);
    dtc_rcy->msg_recv++;
    cm_spin_unlock(&dtc_rcy->lock);
}

static status_t dtc_rcy_check_rcyset_msg(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    cm_spin_lock(&dtc_rcy->lock, NULL);
    // check if reformer rev ack msg from alive nodes timeout
    date_t time_now = KNL_NOW(session);
    if (time_now - dtc_rcy->rcy_set_send_time >= dtc_rcy->msg_sent * DTC_RCY_RECV_RCY_SET_ACK_TIMEOUT) {
        OG_LOG_RUN_WAR("[DTC RCY] wait nodes collects page info in rcy_set timeout, %u msg_sent, %u msg_recv, "
                       "time spend=%lld",
                       dtc_rcy->msg_sent, dtc_rcy->msg_recv, time_now - dtc_rcy->rcy_set_send_time);
        dtc_rcy->failed = OG_TRUE;
        return OG_ERROR;
    }
    if (dtc_rcy->msg_recv == dtc_rcy->msg_sent) {
        dtc_rcy->phase = PHASE_HANDLE_RCYSET_DONE;
    }
    cm_spin_unlock(&dtc_rcy->lock);
    return OG_SUCCESS;
}

status_t dtc_send_page_to_node(knl_session_t *session, page_id_t *pages, uint32 count, bool32 finished, uint8 node_id,
                               uint8 cmd)
{
    dtc_rcy_set_msg_t req;
    status_t status;
    drc_remaster_mngr_t *remaster_mngr = &g_drc_res_ctx.part_mngr.remaster_mngr;

    mes_init_send_head(&req.head, cmd, sizeof(dtc_rcy_set_msg_t), OG_INVALID_ID32, session->kernel->id, node_id,
                       session->id, OG_INVALID_ID16);

    req.count = count;
    req.finished = finished;
    req.buffer_len = req.count * sizeof(page_id_t);
    req.head.size = (uint16)(sizeof(dtc_rcy_set_msg_t) + req.count * sizeof(page_id_t));
    req.reform_trigger_version = remaster_mngr->reform_info.trigger_version;

    if (count > 0) {
        status = mes_send_data3(&req.head, sizeof(dtc_rcy_set_msg_t), pages);
    } else {
        status = mes_send_data(&req.head);
    }

    if (cmd == MES_CMD_SEND_RCY_SET) {
        dtc_rcy_inc_msg_sent();
    }
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    OG_LOG_RUN_INF("[DTC RCY] send num=%u pages size=%u to instance=%u with status=%d, rcy_set ref num=%u", count,
                   req.head.size, node_id, status, dtc_rcy->rcy_set_ref_num);

    return status;
}

static page_id_t *dtc_rcy_alloc_page_space(uint32 size)
{
    if (size == 0) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to alloc page space, size=%u", size);
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, size, "dtc recovery page space");
        return NULL;
    }
    page_id_t *pages = (page_id_t *)malloc(size);
    if (pages == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to alloc page space, size=%u", size);
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, size, "dtc recovery page space");
        return NULL;
    }

    errno_t ret = memset_sp(pages, size, 0, size);
    knl_securec_check(ret);
    return pages;
}

static status_t dtc_send_rcy_set_by_pool(knl_session_t *session, rcy_set_item_pool_t *pool, rcy_set_t *rcy_set)
{
    uint32 size = DTC_RCY_SET_SEND_MSG_MAX_PAGE_NUM * sizeof(page_id_t);
    rcy_set_item_t *item = NULL;
    page_id_t *pages = NULL;
    uint32 *page_count = NULL;
    uint8 node_id;

    for (uint32 i = 0; i < pool->hwm; i++) {
        item = &pool->items[i];
        if (!item->need_replay) {
            continue;
        }
        node_id = item->master_id;
        if (node_id >= OG_MAX_INSTANCES) {
            OG_LOG_RUN_ERR("[DTC RCY] invalid rcy set page master, page=%u-%u master=%u", item->page_id.file,
                           item->page_id.page, node_id);
            return OG_ERROR;
        }

        pages = rcy_set->pages[node_id];
        page_count = &rcy_set->page_count[node_id];
        // malloc memory for the first time
        if (pages == NULL) {
            pages = dtc_rcy_alloc_page_space(size);
            if (pages == NULL) {
                OG_LOG_RUN_ERR("[DTC RCY] failed to malloc %u bytes for sending rcyset to instance=%u", size, node_id);
                return OG_ERROR;
            }
            *page_count = 0;
            rcy_set->pages[node_id] = pages;
        }

        pages[*page_count] = item->page_id;
        (*page_count)++;

        // send to master if message buffer is full
        if (*page_count >= DTC_RCY_SET_SEND_MSG_MAX_PAGE_NUM) {
            if (dtc_send_page_to_node(session, pages, *page_count, OG_FALSE, node_id, MES_CMD_SEND_RCY_SET) !=
                OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC RCY] failed to send num=%u pages from rcy set to node=%u, max_page_count=%lu",
                               *page_count, node_id, DTC_RCY_SET_SEND_MSG_MAX_PAGE_NUM);
                return OG_ERROR;
            }

            *page_count = 0;
        }
    }
    return OG_SUCCESS;
}

static status_t dtc_send_rcy_set(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rcy_set_item_pool_t *pool = dtc_rcy->rcy_set.item_pools;
    status_t ret = OG_SUCCESS;

    // set recovery phase to PHASE_HANDLE_RCYSET
    dtc_rcy->phase = PHASE_HANDLE_RCYSET;
    OG_LOG_RUN_INF("[DTC RCY] start send rcy set to each master, dtc_rcy->phase=%u", dtc_rcy->phase);
    while (pool != NULL) {
        dtc_rcy_inc_rcy_set_ref_num();
        SYNC_POINT_GLOBAL_START(OGRAC_RECOVERY_SEND_RCY_SET_FAIL, &ret, OG_ERROR);
        ret = dtc_send_rcy_set_by_pool(session, pool, &dtc_rcy->rcy_set);
        SYNC_POINT_GLOBAL_END;
        if (ret != OG_SUCCESS) {
            dtc_rcy_dec_rcy_set_ref_num();
            OG_LOG_RUN_ERR("[DTC RCY] failed to send rcy set by pool, pool capacity=%llu, dtc_rcy->phase=%u, "
                           "rcy_set ref num=%u",
                           pool->hwm, dtc_rcy->phase, dtc_rcy->rcy_set_ref_num);
            return OG_ERROR;
        }
        dtc_rcy_dec_rcy_set_ref_num();
        OG_LOG_RUN_INF("[DTC RCY] send rcy set by pool, dtc_rcy->phase=%u, rcy_set ref num=%u", dtc_rcy->phase,
                       dtc_rcy->rcy_set_ref_num);
        pool = pool->next;
    }

    page_id_t *pages = NULL;
    uint32 *page_count = NULL;
    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        dtc_rcy_inc_rcy_set_ref_num();
        pages = dtc_rcy->rcy_set.pages[i];
        page_count = &dtc_rcy->rcy_set.page_count[i];
        if (pages == NULL || *page_count == 0) {
            dtc_rcy_dec_rcy_set_ref_num();
            continue;
        }

        // send the rest page to each master if successful
        if (dtc_send_page_to_node(session, pages, *page_count, OG_TRUE, i, MES_CMD_SEND_RCY_SET) != OG_SUCCESS) {
            dtc_rcy_dec_rcy_set_ref_num();
            OG_LOG_RUN_ERR("[DTC RCY] failed to send rcy set to node=%u, page_count=%u, rcy_set ref num=%u", i,
                           *page_count, dtc_rcy->rcy_set_ref_num);
            return OG_ERROR;
        }
        *page_count = 0;
        dtc_rcy_dec_rcy_set_ref_num();
        OG_LOG_RUN_INF("[DTC RCY] send rcy set to node=%u, page_count=%u, rcy_set ref num=%u", i, *page_count,
                       dtc_rcy->rcy_set_ref_num);
    }

    if (dtc_rcy->msg_sent == 0) {
        dtc_rcy->phase = PHASE_HANDLE_RCYSET_DONE;
    }

    dtc_rcy->rcy_set_send_time = KNL_NOW(session);  // record time when all pages in rcy_set have sent successfully
    OG_LOG_RUN_INF("[DTC RCY] send %u rcy set messages, dtc_rcy->phase=%u, send time=%lld", dtc_rcy->msg_sent,
                   dtc_rcy->phase, dtc_rcy->rcy_set_send_time);
    return OG_SUCCESS;
}

static status_t dtc_check_rcy_set_err_ack_msg(mes_message_t *msg)
{
    if (sizeof(dtc_rcy_set_msg_t) > msg->head->size) {
        return OG_ERROR;
    }
    dtc_rcy_set_msg_t *request = (dtc_rcy_set_msg_t *)msg->buffer;
    if (sizeof(dtc_rcy_set_msg_t) + request->buffer_len != msg->head->size) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

void dtc_process_rcy_set_err_ack(void *sess, mes_message_t *msg)
{
    if (dtc_check_rcy_set_err_ack_msg(msg) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("msg is invalid, msg size %u.", msg->head->size);
        mes_release_message_buf(msg->buffer);
        return;
    }
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_set_msg_t *ack = (dtc_rcy_set_msg_t *)msg->buffer;
    bool32 finished = ack->finished;
    drc_remaster_mngr_t *remaster_mngr = &g_drc_res_ctx.part_mngr.remaster_mngr;

    if (g_rc_ctx->status > REFORM_RECOVER_DONE || g_rc_ctx->status < REFORM_FROZEN ||
        ack->reform_trigger_version < remaster_mngr->reform_info.trigger_version) {
        OG_LOG_RUN_ERR("[DTC RCY] process rcy set err ack from master=%u, finished=%u, reform status(%u), msg reform "
                       "trigger version(%llu), local reform trigger version(%llu)",
                       ack->head.src_inst, finished, g_rc_ctx->status, ack->reform_trigger_version,
                       remaster_mngr->reform_info.trigger_version);
        mes_release_message_buf(msg->buffer);
        return;
    }

    OG_LOG_RUN_INF("[DTC RCY] process rcy set err ack from master=%u, finished=%u", ack->head.src_inst, finished);
    if (!finished) {
        dtc_rcy->failed = OG_TRUE;
    }
    dtc_rcy_inc_msg_recv();
    mes_release_message_buf(msg->buffer);
    return;
}

status_t dtc_rcy_set_update_no_need_replay_batch(rcy_set_t *rcy_set, page_id_t *no_rcy_pages, uint32 count)
{
    rcy_set_bucket_t *bucket = NULL;
    uint32 hash_id;
    page_id_t *page_id = NULL;
    status_t ret = OG_SUCCESS;
    bool8 need_replay = OG_TRUE;
    for (uint32 i = 0; i < count; i++) {
        page_id = no_rcy_pages + i;
        hash_id = dtc_rcy_bucket_hash(*page_id, rcy_set->bucket_num);
        bucket = &rcy_set->buckets[hash_id];
        cm_spin_lock(&bucket->lock, NULL);
        need_replay = OG_FALSE;
        ret = dtc_rcy_set_item_update_need_replay(bucket, *page_id, need_replay);
        OG_LOG_RUN_RET_INFO(ret, "[DTC RCY][%u-%u] update need replay(%u) in rcy set", page_id->file, page_id->page,
                            need_replay);
        if (ret != OG_SUCCESS) {
            cm_spin_unlock(&bucket->lock);
            return ret;
        }
        cm_spin_unlock(&bucket->lock);
    }
    return ret;
}

static status_t dtc_check_rcy_set_ack_msg(mes_message_t *msg)
{
    if (sizeof(dtc_rcy_set_msg_t) > msg->head->size) {
        return OG_ERROR;
    }
    dtc_rcy_set_msg_t *request = (dtc_rcy_set_msg_t *)msg->buffer;
    if ((sizeof(dtc_rcy_set_msg_t) + request->buffer_len) != msg->head->size) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

void dtc_process_rcy_set_ack(void *sess, mes_message_t *msg)
{
    if (dtc_check_rcy_set_ack_msg(msg) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("msg is invalid, msg size %u.", msg->head->size);
        mes_release_message_buf(msg->buffer);
        return;
    }
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    drc_remaster_mngr_t *remaster_mngr = &g_drc_res_ctx.part_mngr.remaster_mngr;
    dtc_rcy_set_msg_t *ack = (dtc_rcy_set_msg_t *)msg->buffer;

    uint32 count = ack->count;
    uint32 buffer_len = ack->buffer_len;
    if (buffer_len != count * sizeof(page_id_t) || g_rc_ctx->status >= REFORM_RECOVER_DONE ||
        g_rc_ctx->status < REFORM_FROZEN || ack->reform_trigger_version != remaster_mngr->reform_info.trigger_version ||
        count > DTC_RCY_SET_SEND_MSG_MAX_PAGE_NUM || ack->head.size != sizeof(dtc_rcy_set_msg_t) + buffer_len) {
        OG_LOG_RUN_ERR("[DTC RCY] receive page count=%u, max_page_count=%lu, no_rcy_pages buffer len=%u, reform "
                       "status(%u), msg reform trigger version(%llu), local reform trigger version(%llu), msg size(%u)",
                       count, DTC_RCY_SET_SEND_MSG_MAX_PAGE_NUM, buffer_len, g_rc_ctx->status,
                       ack->reform_trigger_version, remaster_mngr->reform_info.trigger_version, ack->head.size);
        mes_release_message_buf(msg->buffer);
        return;
    }

    page_id_t *no_rcy_pages = (page_id_t *)(msg->buffer + sizeof(dtc_rcy_set_msg_t));
    bool32 finished = ack->finished;
    OG_LOG_RUN_INF("[DTC RCY] process rcy set with edp from master=%u, no_rcy page count=%u, finished=%u",
                   ack->head.src_inst, count, finished);
    if (!finished) {
        dtc_rcy->failed = OG_TRUE;
        dtc_rcy_inc_msg_recv();
        mes_release_message_buf(msg->buffer);
        OG_LOG_RUN_ERR("[DTC RCY] collect page info from inst=%u, finished=%u", ack->head.src_inst, finished);
        return;
    }
    if (dtc_rcy->failed) {
        mes_release_message_buf(msg->buffer);
        return;
    }

    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    dtc_rcy_inc_rcy_set_ref_num();

    if (dtc_rcy_set_update_no_need_replay_batch(rcy_set, no_rcy_pages, count) != OG_SUCCESS) {
        dtc_rcy->failed = OG_TRUE;
    }
    OG_LOG_RUN_INF("[DTC RCY] finish delete no_rcy page count=%u, rcy_set ref num=%u", count, dtc_rcy->rcy_set_ref_num);

    dtc_rcy_inc_msg_recv();
    dtc_rcy_dec_rcy_set_ref_num();
    OG_LOG_RUN_INF("[DTC RCY] finish process rcy set with edp ack, rcy_set ref num=%u", dtc_rcy->rcy_set_ref_num);
    mes_release_message_buf(msg->buffer);
}

static bool32 dtc_rcy_page_need_recover(knl_session_t *session, page_id_t *page_id)
{
    return drc_page_need_recover(session, page_id);
}

status_t dtc_send_page_back_to_node(knl_session_t *session, page_id_t *pages, uint32 count, bool32 finished,
                                    uint8 node_id, uint8 cmd)
{
    dtc_rcy_set_msg_t req;
    status_t status;
    drc_remaster_mngr_t *remaster_mngr = &g_drc_res_ctx.part_mngr.remaster_mngr;

    mes_init_send_head(&req.head, cmd, sizeof(dtc_rcy_set_msg_t), OG_INVALID_ID32, session->kernel->id, node_id,
                       session->id, OG_INVALID_ID16);

    req.count = count;
    req.finished = finished;
    req.buffer_len = req.count * sizeof(page_id_t);
    req.head.size = (uint16)(sizeof(dtc_rcy_set_msg_t) + req.buffer_len);
    req.reform_trigger_version = remaster_mngr->reform_info.trigger_version;

    if (count > 0) {
        status = mes_send_data3(&req.head, sizeof(dtc_rcy_set_msg_t), pages);
    } else {
        status = mes_send_data(&req.head);
    }
    OG_LOG_RUN_INF("[DTC RCY] send %u pages no need to rcy to instance=%u with cmd=%d, status=%d", count, node_id, cmd,
                   status);

    return status;
}

static status_t dtc_process_rcy_set_parameter_check(dtc_rcy_set_msg_t *req, uint32 size)
{
    drc_remaster_mngr_t *remaster_mngr = &g_drc_res_ctx.part_mngr.remaster_mngr;
    uint32 buffer_len = req->buffer_len;
    if (g_rc_ctx->status >= REFORM_RECOVER_DONE || g_rc_ctx->status < REFORM_FROZEN || req->count == 0 ||
        req->count > DTC_RCY_SET_SEND_MSG_MAX_PAGE_NUM || buffer_len != size ||
        buffer_len > DTC_RCY_SET_SEND_MSG_MAX_PAGE_NUM * sizeof(page_id_t) ||
        req->reform_trigger_version != remaster_mngr->reform_info.trigger_version ||
        sizeof(dtc_rcy_set_msg_t) + size != req->head.size) {
        OG_LOG_RUN_ERR("[DTC RCY] receive page count=%u, max_page_count=%lu, buffer len=%u, max buffer len=%lu, reform"
                       " status(%u), msg reform trigger version(%llu), local reform trigger version(%llu), msgsize(%u)",
                       req->count, DTC_RCY_SET_SEND_MSG_MAX_PAGE_NUM, buffer_len,
                       DTC_RCY_SET_SEND_MSG_MAX_PAGE_NUM * sizeof(page_id_t), g_rc_ctx->status,
                       req->reform_trigger_version, remaster_mngr->reform_info.trigger_version, req->head.size);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t dtc_check_process_rcy_set_msg(mes_message_t *msg)
{
    if (sizeof(dtc_rcy_set_msg_t) > msg->head->size) {
        return OG_ERROR;
    }
    dtc_rcy_set_msg_t *request = (dtc_rcy_set_msg_t *)msg->buffer;
    if ((sizeof(dtc_rcy_set_msg_t) + request->count * sizeof(page_id_t)) != msg->head->size) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

void dtc_process_rcy_set(void *sess, mes_message_t *receive_msg)
{
    if (dtc_check_process_rcy_set_msg(receive_msg) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("msg is invalid, msg size %u.", receive_msg->head->size);
        mes_release_message_buf(receive_msg->buffer);
        return;
    }
    knl_session_t *session = (knl_session_t *)sess;
    dtc_rcy_set_msg_t *req = (dtc_rcy_set_msg_t *)receive_msg->buffer;
    page_id_t *pages_recv = (page_id_t *)(receive_msg->buffer + sizeof(dtc_rcy_set_msg_t));
    uint8 src_inst = receive_msg->head->src_inst;
    uint32 size = req->count * sizeof(page_id_t);
    uint32 count = 0;
    bool32 need_recover = OG_FALSE;

    if (dtc_process_rcy_set_parameter_check(req, size) != OG_SUCCESS) {
        mes_release_message_buf(receive_msg->buffer);
        return;
    }

    page_id_t *page_id = NULL;
    page_id_t *pages = NULL;
    pages = dtc_rcy_alloc_page_space(size);
    if (pages == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to malloc %u bytes to collect do not need rcy page info from instance=%u",
                       size, receive_msg->head->src_inst);
        mes_release_message_buf(receive_msg->buffer);
        if (dtc_send_page_back_to_node(session, pages, count, OG_FALSE, src_inst, MES_CMD_SEND_RCY_SET_ERR_ACK) !=
            OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to send error msg to instance=%u", src_inst);
        }
        return;
    }
    OG_LOG_RUN_INF("[DTC RCY] process recovery set of %u pages size=%u from instance=%u", req->count, size, src_inst);

    for (uint32 i = 0; i < req->count; i++) {
        page_id = pages_recv + i;
        need_recover = dtc_rcy_page_need_recover(session, page_id);
        if (!need_recover) {
            pages[count++] = *page_id;
            OG_LOG_DEBUG_INF("[DTC RCY] process recovery set, page [%u-%u] no need to rcy in instance=%u",
                             page_id->file, page_id->page, session->inst_id);
        }
    }
    OG_LOG_RUN_INF("[DTC RCY] master process rcy set, total check page count=%u, collect no_rcy page count=%u",
                   req->count, count);

    mes_release_message_buf(receive_msg->buffer);
    // send the no_rcy pages to reformer
    if (dtc_send_page_back_to_node(session, pages, count, OG_TRUE, src_inst, MES_CMD_SEND_RCY_SET_ACK) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to send rcy set result to instance=%u", src_inst);
        CM_FREE_PTR(pages);
        return;
    }
    CM_FREE_PTR(pages);
}

bool8 dtc_rcy_page_in_rcyset(page_id_t page_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    if (dtc_rcy->full_recovery) {
        return OG_TRUE;
    }

    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    uint32 hash_id = dtc_rcy_bucket_hash(page_id, rcy_set->bucket_num);
    rcy_set_bucket_t *bucket = &rcy_set->buckets[hash_id];
    rcy_set_item_t *item = dtc_rcy_get_item(bucket, page_id);
    uint32 curr_idx = dtc_rcy->curr_node_idx;
    uint64 curr_lfn = 0;
    uint64 recovery_lfn = 0;
    uint8 jump_taken = OG_FALSE;

    if (curr_idx < dtc_rcy->node_count) {
        uint32 node_id = (uint32)dtc_rcy->rcy_log_points[curr_idx].node_id;

        curr_lfn = dtc_rcy->rcy_log_points[curr_idx].rcy_point.lfn;
        recovery_lfn = dtc_rcy->rcy_nodes[curr_idx].recovery_read_end_point.lfn;
        if (node_id < OG_MAX_INSTANCES) {
            jump_taken = dtc_rcy->rbp_jump_taken[node_id];
        }
    }
    knl_panic_log(item != NULL,
                  "rcy set item is NULL, panic info: page[%u-%u] is not in rcy set, but appears in "
                  "replay, phase=%u curr_idx=%u curr_lfn=%llu recovery_lfn=%llu rbp_jump=%u",
                  page_id.file, page_id.page, (uint32)dtc_rcy->phase, curr_idx, curr_lfn, recovery_lfn,
                  (uint32)jump_taken);
    return item->need_replay;
}

bool32 dtc_page_in_rcyset(knl_session_t *session, page_id_t page_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    /* Copy first. Close publishes bucket_num == 0 before freeing buckets. A reload of
     * bucket_num between the check and the modulo would divide by zero. */
    rcy_set_bucket_t *buckets = rcy_set->buckets;
    uint32 bucket_num = rcy_set->bucket_num;
    uint32 hash_id;
    rcy_set_bucket_t *bucket = NULL;
    rcy_set_item_t *item = NULL;

    if (buckets == NULL || bucket_num == 0) {
        return OG_FALSE;
    }
    hash_id = dtc_rcy_bucket_hash(page_id, bucket_num);
    bucket = &buckets[hash_id];
    item = dtc_rcy_get_item(bucket, page_id);
    uint64 curr_page_lsn = OG_INVALID_ID64;
    if (item != NULL && item->need_replay) {
        if (item->rbp_checkpoint_required || item->gbp_force_replay || dtc_gbp_recovery_force(page_id)) {
            return OG_TRUE;
        }
        buf_bucket_t *buf_bucket = buf_find_bucket(session, page_id);
        cm_spin_lock(&buf_bucket->lock, NULL);
        buf_ctrl_t *ctrl = buf_find_from_bucket(buf_bucket, page_id);
        if (!ctrl || ctrl->lock_mode == DRC_LOCK_NULL) {
            /* If the page is not in memory or lock mode is null, the partial recovery for that page can't be skipped,
            as the page on disk may be not the latest one. */
            curr_page_lsn = 0;
            cm_spin_unlock(&buf_bucket->lock);
        } else {
            curr_page_lsn = (ctrl->page)->lsn;
            cm_spin_unlock(&buf_bucket->lock);
        }

        if (item->last_dirty_lsn <= curr_page_lsn) {
            item->need_replay = OG_FALSE;
            return OG_FALSE;
        } else {
            return item->need_replay;
        }
    }
    return OG_FALSE;
}

void dtc_rcy_page_update_need_replay(page_id_t page_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    uint32 hash_id = dtc_rcy_bucket_hash(page_id, rcy_set->bucket_num);
    rcy_set_bucket_t *bucket = &rcy_set->buckets[hash_id];
    rcy_set_item_t *item = dtc_rcy_get_item(bucket, page_id);
    knl_panic_log(item != NULL,
                  "rcy set item is NULL, panic info: page[%u-%u] is not in rcy set, but appears in "
                  "replay",
                  page_id.file, page_id.page);
    item->need_replay = OG_TRUE;
}

static void dtc_print_batch(log_batch_t *batch, uint8 node_id)
{
    OG_LOG_DEBUG_INF("[DTC RCY] Log Batch lfn=%llu, lsn=%llu, scn=%llu, head magic=%llx. point [%u-%u/%u], "
                     "size=%u, space size=%u for instance=%u",
                     (uint64)batch->head.point.lfn, batch->lsn, batch->scn, batch->head.magic_num,
                     batch->head.point.rst_id, batch->head.point.asn, batch->head.point.block_id, batch->size,
                     batch->space_size, node_id);
}

static void dtc_rcy_close_logfile(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    if (dtc_rcy->rcy_nodes == NULL) {
        return;
    }

    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[i];

        if (rcy_node == NULL) {
            continue;
        }

        if (rcy_node->arch_file.handle != OG_INVALID_HANDLE) {
            cm_close_device(cm_device_type(rcy_node->arch_file.name), &rcy_node->arch_file.handle);
            rcy_node->arch_file.handle = OG_INVALID_HANDLE;
            rcy_node->arch_file.name[0] = '\0';
            rcy_node->arch_file.head.rst_id = 0;
            rcy_node->arch_file.head.asn = 0;
        }

        logfile_set_t *log_set = LOGFILE_SET(session, rcy_node->node_id);
        for (uint32 j = 0; j < log_set->logfile_hwm; j++) {
            if (rcy_node->handle[j] != OG_INVALID_HANDLE) {
                cm_close_device(log_set->items[j].ctrl->type, &rcy_node->handle[j]);
                rcy_node->handle[j] = OG_INVALID_HANDLE;
            }
        }
    }
}

/*
 * Per-round working contexts of the two parallel pipelines, each owning its own
 * lifecycle.
 *
 * analyze_ctx (parallel redo analysis: workers + their slot pool) and replay_ctx
 * (parallel bucket-FIFO replay: batch-slot pool + per-slot bookkeeping) are created
 * once in dtc_recovery_init() -- replay first, since no round can start without its
 * slots -- and destroyed in dtc_recovery_close() after the round's threads have
 * been reaped, including the failure paths, so a canceled or failed round never
 * leaves them behind for the next one.  Keeping them in the recovery context
 * (dtc_rcy_context_t) instead of file-scope globals is what makes owner, lifetime
 * and reset point unambiguous.
 *
 * Note: the slot *buffers* behind buf_list/group_list are not allocated here.  They
 * are taken lazily by the legacy (non-PP) replay path that actually fills them,
 * because a page-parallel round never touches them; see
 * dtc_rcy_replay_batches_paral().
 *
 * The per-source applied watermark is not part of these contexts either: it belongs
 * to the checkpoint/replay state (rcy_context_t::node_applied_point).
 */
static void dtc_rcy_analyze_ctx_destroy(knl_session_t *session)
{
    dtc_rcy_analyze_ctx_t *ctx = &DTC_RCY_CONTEXT->analyze_ctx;

    CM_FREE_PTR(ctx->free_list.array);
    CM_FREE_PTR(ctx->buf_list);
    CM_FREE_PTR(ctx->node_ids);
    CM_FREE_PTR(ctx->batch_points);
    CM_FREE_PTR(ctx->used_list.array);
}

static void dtc_rcy_replay_ctx_destroy(knl_session_t *session)
{
    dtc_rcy_replay_ctx_t *ctx = &DTC_RCY_CONTEXT->replay_ctx;

    CM_FREE_PTR(ctx->buf_list);
    CM_FREE_PTR(ctx->group_list);
    CM_FREE_PTR(ctx->batch_scn);
    CM_FREE_PTR(ctx->node_id);
    CM_FREE_PTR(ctx->batch_rpl_start_time);
    CM_FREE_PTR(ctx->batch_trace);
    CM_FREE_PTR(ctx->completion_next);
    CM_FREE_PTR(ctx->completion_state);
    CM_FREE_PTR(ctx->free_list.array);
    free((void *)ctx->group_num);
    ctx->group_num = NULL;
}

void dtc_recovery_close(knl_session_t *session)
{
    OG_LOG_RUN_INF("[DTC RCY] start dtc recovery close");
    if (!dtc_lrpl_can_recover(session)) {
        return;
    }

    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    /* Workers and their completion hooks still use the recovery context below. */
    if (dtc_rcy->paral_rcy) {
        rcy_close_proc(session);
    }

    // [reformer] close logfile handle
    dtc_rcy_close_logfile(session);
    dtc_rcy_rbp_clear_lfn_point_maps(dtc_rcy);

    // [reformer] release memory malloced in dtc_rcy_init_rcyset
    while (dtc_rcy->rcy_set_ref_num != 0) {
        OG_LOG_RUN_INF("[DTC RCY] wait rcy_set ref num=%u", dtc_rcy->rcy_set_ref_num);
        cm_sleep(DTC_RCY_WAIT_REF_NUM_CLEAN_SLEEP_TIME);
    }
    /* Drop FINISH before freeing the set. The next partial restart sets in_progress
     * before the set is rebuilt; readers must not keep using this generation. */
    dtc_rcy->recovery_status = RECOVERY_INIT;
    dtc_rcy->rcy_set.bucket_num = 0;
    dtc_rcy->rcy_set.space_set_size = 0;
    CM_MFENCE;
    dtc_rcy_rbp_partial_clear(dtc_rcy);
    if (!dtc_rcy->full_recovery) {
        rbp_finish_partial_recovery_page_write(session);
    }

    // [reformer] release memory malloced in paral analyze
    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        if (dtc_rcy->rcy_set.pages[i] != NULL) {
            CM_FREE_PTR(dtc_rcy->rcy_set.pages[i]);
        }
    }

    rcy_set_item_pool_t *pool = dtc_rcy->rcy_set.item_pools;
    rcy_set_item_pool_t *next = NULL;
    while (pool != NULL) {
        next = pool->next;
        CM_FREE_PTR(pool);
        pool = next;
    }

    // [reformer] release memory malloced in dtc_rcy_init_rcynode
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;
    if (dtc_rcy->rcy_nodes != NULL) {
        for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
            for (int j = 0; j < read_buf_size; ++j) {
                cm_aligned_free(&dtc_rcy->rcy_nodes[i].read_buf[j]);
            }
            CM_FREE_PTR(dtc_rcy->rcy_nodes[i].read_buf_ready);
            CM_FREE_PTR(dtc_rcy->rcy_nodes[i].read_buf_identity);
            CM_FREE_PTR(dtc_rcy->rcy_nodes[i].read_buf_source);
            CM_FREE_PTR(dtc_rcy->rcy_nodes[i].read_pos);
            CM_FREE_PTR(dtc_rcy->rcy_nodes[i].write_pos);
            CM_FREE_PTR(dtc_rcy->rcy_nodes[i].read_size);
            CM_FREE_PTR(dtc_rcy->rcy_nodes[i].not_finished);
            if (dtc_rcy->rcy_nodes[i].para_stream != NULL) {
                para_log_rcy_stream_close((para_log_rcy_stream_t *)dtc_rcy->rcy_nodes[i].para_stream);
                dtc_rcy->rcy_nodes[i].para_stream = NULL;
            }
        }
    }
    // [reformer] release memroy malloced in dtc_rcy_init_context
    CM_FREE_PTR(dtc_rcy->rcy_nodes);
    dtc_rcy_replay_ctx_destroy(session);
    dtc_rcy_analyze_ctx_destroy(session);

    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    if (rcy_set->buckets != NULL) {
        CM_FREE_PTR(rcy_set->buckets);
    }

    // [reformer][paral_rcy] release memory and session malloced in dtc_rcy_init_replay_proc
    if (dtc_rcy->paral_rcy) {
        rcy_free_buffer(&session->kernel->rcy_ctx);
    }

    // [reformer][partial_recovery]
    if (!dtc_rcy->full_recovery) {
        g_knl_callback.release_knl_session(session);
    }

    dtc_rcy->standby_async_round = OG_FALSE;
    dtc_rcy->in_progress = OG_FALSE;
    dtc_rcy->ss->dtc_session_type = DTC_TYPE_NONE;
    OG_LOG_RUN_INF("[DTC RCY] finish dtc recovery close");
}

static inline bool32 dtc_log_file_not_used(dtc_node_ctrl_t *ctrl, uint32 file)
{
    bool32 not_used = OG_FALSE;

    if (ctrl->log_first <= ctrl->log_last) {
        not_used = file < ctrl->log_first || file > ctrl->log_last;
    } else {
        not_used = file < ctrl->log_first && file > ctrl->log_last;
    }
    return not_used;
}

static inline void dtc_init_not_used_log_file(log_file_t *file, database_t *db)
{
    file->head.rst_id = db->ctrl.core.resetlogs.rst_id;
    file->head.write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size);
    file->head.block_size = file->ctrl->block_size;
    file->head.asn = OG_INVALID_ASN;
    file->head.rcy_off = 0;
}

static inline void dtc_init_dbs_log_file(log_file_t *file, database_t *db)
{
    file->head.rst_id = db->ctrl.core.resetlogs.rst_id;
    file->head.write_pos = 0;
    file->head.rcy_off = 0;
}

status_t dtc_rcy_init_standby_logfiles(knl_session_t *session)
{
    if (!db_dual_cluster_enabled(session) || DB_STATUS(session) >= DB_STATUS_RECOVERY ||
        !DB_IS_CLUSTER(session) ||
        !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        cm_dbs_is_enable_dbs()) {
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(redo_mailbox_poll(session));
    aligned_buf_t buf;
    OG_RETURN_IFERR(cm_aligned_malloc(OG_MAX_BATCH_SIZE, "standby redo tail", &buf));
    status_t status = OG_SUCCESS;
    for (uint32 node_id = 0; node_id < session->kernel->db.ctrl.core.node_count && status == OG_SUCCESS; node_id++) {
        dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, node_id);
        redo_mb_snapshot_t snapshot;
        bool32 exists = OG_FALSE;
        status = redo_mailbox_load(session, node_id, &snapshot, &exists);
        if (status == OG_TIMEDOUT) {
            status = OG_SUCCESS;
            continue;
        }
        if (status != OG_SUCCESS) {
            break;
        }
        if (!exists && session->kernel->db.ctrl.core.redo_build_phase >= REDO_BUILD_HANDOFF) {
            OG_LOG_RUN_ERR("[REDO] source %u lost its BUILD mailbox baseline", node_id);
            status = OG_ERROR;
            break;
        }
        logfile_set_t *set = LOGFILE_SET(session, node_id);
        set->logfile_hwm = ctrl->log_hwm;
        set->log_count = ctrl->log_count;
        for (uint32 i = 0; i < set->logfile_hwm; i++) {
            log_file_t *file = &set->items[i];
            file->ctrl = (log_file_ctrl_t *)db_get_log_ctrl_item(session->kernel->db.ctrl.pages, i,
                sizeof(log_file_ctrl_t), session->kernel->db.ctrl.log_segment, node_id);
            if (LOG_IS_DROPPED(file->ctrl->flg) || file->ctrl->type == DEV_TYPE_ULOG ||
                (exists ? ((snapshot.flags & REDO_MB_PARALLEL) ?
                    !(snapshot.files[i].last_lfn & REDO_MB_PARA_CURRENT) : i != snapshot.current_file) :
                    file->ctrl->status != LOG_FILE_CURRENT)) {
                continue;
            }
            if (exists && !(snapshot.flags & REDO_MB_PARALLEL)) {
                file->head = *(log_file_head_t *)snapshot.current_head;
                status = log_verify_head_checksum(session, &file->head, file->ctrl->name);
                continue;
            }
            int32 handle = OG_INVALID_HANDLE;
            status = cm_open_device(file->ctrl->name, file->ctrl->type, knl_io_flag(session), &handle);
            if (status == OG_SUCCESS) {
                status = cm_read_device(file->ctrl->type, handle, 0, buf.aligned_buf,
                    CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size));
            }
            if (status == OG_SUCCESS) {
                status = log_verify_head_checksum(session, (log_file_head_t *)buf.aligned_buf, file->ctrl->name);
            }
            if (status == OG_SUCCESS) {
                file->head = *(log_file_head_t *)buf.aligned_buf;
                /* The head describes restored bytes. LRP describes a recovery
                 * cut and may belong to the preceding sealed online file. */
            }
            cm_close_device(file->ctrl->type, &handle);
            if (status != OG_SUCCESS) {
                break;
            }
        }
    }
    cm_aligned_free(&buf);
    return status;
}

static status_t dtc_init_node_logset(knl_session_t *session, uint8 idx)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    logfile_set_t *file_set = LOGFILE_SET(session, rcy_node->node_id);
    dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, rcy_node->node_id);
    database_t *db = &session->kernel->db;
    log_file_t *file = NULL;
    char *buf = rcy_node->read_buf[rcy_node->read_buf_read_index].aligned_buf;

    if (session->kernel->id == rcy_node->node_id && !dtc_rcy_standby_replay(session)) {
        return OG_SUCCESS;
    }

    file_set->logfile_hwm = ctrl->log_hwm;
    file_set->log_count = ctrl->log_count;

    bool32 init_all_files = dtc_rcy_standby_replay(session) && DB_IS_PHYSICAL_STANDBY(db);
    redo_mb_snapshot_t snapshot;
    bool32 published = OG_FALSE;
    bool32 pending_publication = OG_FALSE;
    rcy_node->para_frontier_lsn = 0;
    if (db_dual_cluster_enabled(session) && init_all_files && !cm_dbs_is_enable_dbs()) {
        status_t loaded = redo_mailbox_load(session, rcy_node->node_id, &snapshot, &published);
        if (loaded != OG_SUCCESS && loaded != OG_TIMEDOUT) {
            return loaded;
        }
        pending_publication = loaded == OG_TIMEDOUT;
    }
    if (para_log_dual_cluster_enabled(session) && init_all_files) {
        if (pending_publication || !published || !(snapshot.flags & REDO_MB_PARALLEL) ||
            !(snapshot.flags & REDO_MB_CERTIFICATE)) {
            return OG_EAGAIN;
        }
        /* The parallel caller holds read_latch S. Checkpoint saves hold
         * ctrl_lock before acquiring read_latch X: never wait for ctrl_lock
         * here. The caller releases read_latch on EAGAIN before retrying. */
        OG_RETURN_IFERR(para_repl_mailbox_try_check(session, &snapshot));
        rcy_node->para_frontier_lsn = snapshot.frontier_lsn;
        uint64 view = MAX(dtc_rcy->para_replay_view,
            __atomic_load_n(&session->kernel->redo_source_ctx.para_primary_view, __ATOMIC_ACQUIRE));
        if (!para_repl_publication_covers(&snapshot, dtc_rcy->para_replay_limit, view)) {
            return OG_EAGAIN;
        }
        rcy_node->para_publication = snapshot;
    }
    for (uint32 i = 0; i < file_set->logfile_hwm; i++) {
        file = &file_set->items[i];
        file->ctrl = (log_file_ctrl_t *)db_get_log_ctrl_item(db->ctrl.pages, i, sizeof(log_file_ctrl_t),
                                                             db->ctrl.log_segment, rcy_node->node_id);
        if (LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }
        if (pending_publication || (published && !(snapshot.files[i].flags & REDO_MB_FILE_READY)) ||
            (!init_all_files && !ENABLE_PARA_LOG_FLUSH(session) && dtc_log_file_not_used(ctrl, i))) {
            dtc_init_not_used_log_file(file, db);
            continue;
        }

        // logfile can be opened for a long time, closed in db_close_log_files
        if (cm_open_device(file->ctrl->name, file->ctrl->type, knl_io_flag(session), &rcy_node->handle[i]) !=
            OG_SUCCESS) {
            if (init_all_files && dtc_log_file_not_used(ctrl, i)) {
                /*
                 * A file outside the ctrl window may not have been allocated
                 * yet on a standby (e.g. the receiver rotates onto it later);
                 * tolerate the failure and keep the empty placeholder head.
                 */
                OG_LOG_RUN_WAR("[DB] failed to open standby stream log file=%s, keep placeholder head",
                               file->ctrl->name);
                dtc_init_not_used_log_file(file, db);
                continue;
            }
            OG_LOG_RUN_ERR("[DB] failed to open redo log file=%s ", file->ctrl->name);
            return OG_ERROR;
        }
        // The log header does not need to be written.
        if (cm_dbs_is_enable_dbs() == OG_TRUE) {
            dtc_init_dbs_log_file(file, db);
            OG_LOG_RUN_INF("[DTC RCY] Init logfile=%s, handle=%d, point=[%u-%u] write_pos=%llu for instance=%u",
                           file->ctrl->name, rcy_node->handle[i], file->head.rst_id, file->head.asn,
                           file->head.write_pos, rcy_node->node_id);
            break;
        }
        status_t read_status;
        if (published && !(snapshot.flags & REDO_MB_PARALLEL) && i == snapshot.current_file) {
            errno_t copied = memcpy_sp(buf, sizeof(log_file_head_t), snapshot.current_head, sizeof(log_file_head_t));
            knl_securec_check(copied);
            read_status = OG_SUCCESS;
        } else {
            read_status = cm_read_device(file->ctrl->type, rcy_node->handle[i], 0, buf,
                CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size));
        }
        if (read_status != OG_SUCCESS) {
            if (init_all_files && dtc_log_file_not_used(ctrl, i)) {
                OG_LOG_RUN_WAR("[DB] failed to read standby stream log file=%s, keep placeholder head",
                               file->ctrl->name);
                dtc_init_not_used_log_file(file, db);
                continue;
            }
            OG_LOG_RUN_ERR("[DB] failed to open redo log file=%s ", file->ctrl->name);
            // close file in dtc_rcy_close
            return OG_ERROR;
        }

        if (log_verify_head_checksum(session, (log_file_head_t *)buf, file->ctrl->name) != OG_SUCCESS) {
            if (init_all_files && dtc_log_file_not_used(ctrl, i)) {
                OG_LOG_RUN_WAR("[DB] failed to verify head checksum of standby stream log file=%s, "
                               "keep placeholder head", file->ctrl->name);
                dtc_init_not_used_log_file(file, db);
                continue;
            }
            OG_LOG_RUN_ERR("[DTC RCY] failed to verify head checksum of log file=%s", file->ctrl->name);
            // close file in dtc_rcy_close
            return OG_ERROR;
        }

        errno_t ret = memcpy_sp(&file->head, sizeof(log_file_head_t), buf, sizeof(log_file_head_t));
        knl_securec_check(ret);
        if (published) {
            const redo_mb_file_t *range = &snapshot.files[i];
            if (file->head.rst_id != range->rst_id || file->head.asn != range->asn) {
                return (snapshot.flags & REDO_MB_PARALLEL) ? OG_EAGAIN : OG_ERROR;
            }
            /* Parallel cursors apply the published bound to their own copy.
             * Keep the disk length paired with last_lsn until then. */
            if ((snapshot.flags & REDO_MB_PARALLEL) == 0) {
                file->head.write_pos = (uint64)range->committed_end * file->ctrl->block_size;
            }
        }
        OG_LOG_RUN_INF("[DTC RCY] Init logfile=%s, handle=%d, point=[%u-%u] write_pos=%llu for instance=%u",
                       file->ctrl->name, rcy_node->handle[i], file->head.rst_id, file->head.asn, file->head.write_pos,
                       rcy_node->node_id);
    }

    return OG_SUCCESS;
}

static inline bool32 dtc_stats_lsn_is_changed(uint64 *lsn_record, uint64 curr_lsn)
{
    bool32 changed = (curr_lsn != *lsn_record);
    if (changed) {
        *lsn_record = curr_lsn;
    }
    return changed;
}

void dtc_rcy_next_file(knl_session_t *session, uint32 idx, bool32 *need_more_log)
{
    OG_LOG_DEBUG_INF("[DTC RCY] dtc rcy next file");
    reset_log_t *reset_log = &session->kernel->db.ctrl.core.resetlogs;
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[idx];
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    log_point_t *point = &rcy_log_point->rcy_write_point;
    log_point_t *reply_point = &rcy_log_point->rcy_point;
    dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, rcy_log_point->node_id);

    bool32 is_dual_cluster = db_dual_cluster_enabled(session);

    if (cm_dbs_is_enable_dbs() == OG_FALSE) {
        logfile_set_t *log_set = LOGFILE_SET(session, rcy_log_point->node_id);
        uint32 curr_file = ctrl->log_last;
        if (!is_dual_cluster) {
            if (LOG_POINT_FILE_EQUAL(*point, log_set->items[curr_file].head)) {
                *need_more_log = OG_FALSE;
                return;
            }
        } else {
            uint32 curr_rst_id = 0;
            uint32 curr_asn = 0;
            if (curr_file < log_set->logfile_hwm) {
                curr_rst_id = log_set->items[curr_file].head.rst_id;
                curr_asn = log_set->items[curr_file].head.asn;
            }
            if (curr_file < log_set->logfile_hwm && point->rst_id == curr_rst_id && point->asn == curr_asn) {
                log_file_t *curr = &log_set->items[curr_file];
                /*
                 * Park only when log_last still names the live CURRENT file.
                 * After a receiver rotate, per-file statuses are persisted
                 * (old -> ACTIVE, new -> CURRENT) but node_ctrl->log_last may
                 * lag on disk; the next LRPL cycle reloads it via
                 * dtc_read_node_ctrl and can revive the pre-rotate log_last.
                 * Matching asn against that stale window then parks the read
                 * thread at the old file tail forever while the receiver
                 * appends to the real current file (recv watermark frozen,
                 * cross-node drain frontier gates every other stream:
                 * permanent APPLY_SPEED=0 stall after logfile switch under
                 * two-node TPCC load).  Fall through so the ACTIVE/CURRENT
                 * walk below advances into the new file.
                 */
                if (curr->ctrl != NULL && curr->ctrl->status == LOG_FILE_CURRENT &&
                    !LOG_IS_DROPPED(curr->ctrl->flg)) {
                    *need_more_log = OG_FALSE;
                    return;
                }
                OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                    "[DTC RCY] stale log_last %u asn %u is no longer CURRENT (status %u), "
                    "advance read point instead of waiting (node %u)",
                    curr_file, point->asn, curr->ctrl != NULL ? curr->ctrl->status : OG_INVALID_ID32,
                    rcy_log_point->node_id);
            }
            if (dtc_rcy_standby_replay(session)) {
                /*
                 * Standby replay: the receiver keeps appending to the current log
                 * file (or, during startup recovery of a re-opened standby, is
                 * re-sending after re-creating the per-node files).  A 0-byte read
                 * at the current file only means no new redo has arrived yet;
                 * advancing here would run the read point to an ever-increasing
                 * asn and spin forever in the archive lookup.  Wait instead.  Once
                 * the apply genuinely crosses into the next file (log switch), the
                 * point asn changes and this guard no longer matches.  During
                 * startup recovery of a freshly built standby the redo up to the
                 * LRP lives in the restored archives, so keep advancing when the
                 * next archive actually exists.
                 */
                for (uint32 i = 0; i < log_set->logfile_hwm; i++) {
                    log_file_t *f = &log_set->items[i];
                    if (LOG_IS_DROPPED(f->ctrl->flg)) {
                        continue;
                    }
                    if (f->ctrl->status == LOG_FILE_CURRENT && f->head.rst_id == point->rst_id &&
                        f->head.asn == point->asn) {
                        /*
                         * Prefer parking on a CURRENT file that matches the read
                         * point.  A rotated-out file may come back as CURRENT
                         * with the old asn after a partial ctrl reload; skip it
                         * ONLY when log_last names a different live CURRENT that
                         * also matches this point (true duplicate).  When
                         * log_last itself is stale (still names the pre-rotate
                         * ACTIVE file), i != log_last for the real CURRENT and
                         * the old "always skip" rule advanced the cursor past
                         * the live file into a non-existent asn, marked the node
                         * done, and froze the cross-node drain frontier
                         * (observed right after the stale-log_last advance fix
                         * under two-node standby restart).
                         */
                        if (i != curr_file) {
                            log_file_t *last = NULL;
                            bool32 last_is_live_match = OG_FALSE;
                            if (ctrl->log_last < log_set->logfile_hwm) {
                                last = &log_set->items[ctrl->log_last];
                                last_is_live_match = (last->ctrl != NULL && !LOG_IS_DROPPED(last->ctrl->flg) &&
                                                      last->ctrl->status == LOG_FILE_CURRENT &&
                                                      last->head.rst_id == point->rst_id &&
                                                      last->head.asn == point->asn);
                            }
                            if (last_is_live_match) {
                                OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                                    "[DTC RCY] stale current log file %s asn %u no longer receiver current "
                                    "(log_last %u), advance read point instead of waiting",
                                    f->ctrl->name, f->head.asn, curr_file);
                                continue;
                            }
                            /*
                             * log_last is a receiver-owned layout field.  Recovery
                             * must not "repair" it in memory: that update is not
                             * persisted atomically with the file heads and races a
                             * receiver rotate/reset.  The receiver persists both
                             * sides of a layout transition; if we still observe a
                             * stale window, this matching CURRENT is the safe file
                             * to wait on for this read cycle.
                             */
                            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                                "[DTC RCY] observe stale log_last %u while live CURRENT is %u (asn %u, node %u); "
                                "leave layout ownership to the source writer",
                                ctrl->log_last, i, point->asn, rcy_log_point->node_id);
                        }
                        if (dtc_rcy_standby_replay(session) && !dtc_rcy_continuous_apply(session)) {
                            /*
                             * Startup catch-up may still need to walk restored
                             * archives when the online CURRENT is only a shell.
                             * But once a live receiver owns this stream, the next
                             * asn's archive (if any leftover name exists on disk)
                             * is NOT the apply source -- new redo arrives by
                             * append to this CURRENT file.  Advancing here walked
                             * the cursor to a non-existent asn 14, set
                             * recover_done, froze the drain frontier, and blocked
                             * OPEN while the receiver deferred file reset on a
                             * stale ctrl rcy (observed after logfile-switch fix
                             * under two-node standby restart).
                             */

                            if (!dtc_rcy_source_pending(session, rcy_log_point->node_id)) {
                                char arch_name[OG_FILE_NAME_BUFFER_SIZE] = { 0 };
                                uint32 next_asn = point->asn + 1;
                                if (!arch_get_archived_log_name(session, point->rst_id, next_asn, ARCH_DEFAULT_DEST,
                                                                arch_name, OG_FILE_NAME_BUFFER_SIZE,
                                                                rcy_log_point->node_id)) {
                                    arch_set_archive_log_name(session, point->rst_id, next_asn, ARCH_DEFAULT_DEST,
                                                              arch_name, OG_FILE_NAME_BUFFER_SIZE,
                                                              rcy_log_point->node_id);
                                }
                                if (cm_exist_device(arch_get_device_type(arch_name), arch_name)) {
                                    break;  /* restored archive: advance into it */
                                }
                            }
                        }
                        *need_more_log = OG_FALSE;
                        return;
                    }
                }
            }
        }
    }
    if (point->rst_id < reset_log->rst_id && point->asn == ctrl->last_asn && (uint64)point->lfn == ctrl->last_lfn) {
        point->rst_id++;
        point->asn++;
        point->block_id = 0;
        /*
         * Only the primary advances the persisted applied point here: it
         * names its own log files, so the next asn is the file the read
         * cursor is genuinely moving into.  On a cluster standby the read
         * cursor walks the local per-node file ring, whose next asn is not
         * necessarily a file the standby has (and this is a read-cursor
         * walk-off, not an applied position at all); the applied point's
         * basis is derived from the file the applied batch really came from
         * (dtc_rcy_fetch_log_batch).  Letting the speculative bump through
         * persisted primary-numbered coordinates that the next restart
         * turned into a byte offset past the local content.
         */
        if (!is_dual_cluster || DB_IS_PRIMARY(&session->kernel->db)) {
            reply_point->rst_id++;
            reply_point->asn++;
            reply_point->block_id = 0;
        }
        *need_more_log = OG_TRUE;
        if (rcy_node->latest_rcy_end_lsn != rcy_node->recovery_read_end_point.lsn) {
            OG_LOG_RUN_INF("[DTC RCY] Move log point to [%u-%u/%u/%llu]", (uint32)point->rst_id, point->asn,
                           point->block_id, (uint64)point->lfn);
        }
    } else {
        point->asn++;
        point->block_id = 0;
        if (!is_dual_cluster || DB_IS_PRIMARY(&session->kernel->db)) {
            reply_point->asn++;
            reply_point->block_id = 0;
        }
        *need_more_log = OG_TRUE;
        if (rcy_node->latest_rcy_end_lsn != rcy_node->recovery_read_end_point.lsn &&
            dtc_stats_lsn_is_changed(&(rcy_node->lsn_records.move_point_lsn_record),
                                     rcy_log_point->rcy_write_point.lsn)) {
            OG_LOG_RUN_INF("[DTC RCY] Move log point to [%u-%u/%u/%llu]", (uint32)point->rst_id, point->asn,
                           point->block_id, (uint64)point->lfn);
        }
    }
    rcy_node->curr_file_length = 0;
}

// only call in dbstor opened
static bool32 dtc_rcy_check_ulog(knl_session_t *session, uint32 idx)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[idx];
    log_point_t *point = &rcy_log_point->rcy_point;
    uint64 start_lsn = point->lsn + 1;
    int32 *handle = &rcy_node->handle[0];
    logfile_set_t *log_set = LOGFILE_SET(session, rcy_log_point->node_id);
    log_file_t *file = &log_set->items[0];
    device_type_t type = cm_device_type(file->ctrl->name);
    // logfile can be opened for a long time, closed in db_close_log_files
    if (cm_open_device(file->ctrl->name, type, knl_io_flag(session), handle) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DB] failed to open redo log file %s ", file->ctrl->name);
        return OG_ERROR;
    }

    bool32 ulog_is_valid = cm_check_device_offset_valid(type, *handle, start_lsn);
    OG_LOG_RUN_INF("[DTC RCY] check ulog lsn %lld from %s, handle %d, inst_id %u result  %d", start_lsn,
                   file->ctrl->name, *handle, rcy_log_point->node_id, ulog_is_valid);
    return ulog_is_valid;
}

// only call in dbstor opened
static bool32 dtc_rcy_check_log_is_exist(knl_session_t *session, uint32 idx)
{
    return dtc_rcy_check_ulog(session, idx);
}

uint32 dtc_rcy_get_logfile_by_node(knl_session_t *session, uint32 idx)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[idx];
    logfile_set_t *log_set = LOGFILE_SET(session, rcy_log_point->node_id);
    log_point_t *point = &rcy_log_point->rcy_write_point;
    log_file_t *file = NULL;
    if (dtc_rcy_standby_replay(session) && !cm_dbs_is_enable_dbs()) {
        redo_mb_snapshot_t *published = malloc(sizeof(*published));
        if (published == NULL) {
            rcy_node->read_status = OG_ERROR;
            return OG_INVALID_ID32;
        }
        bool32 exists = OG_FALSE;
        status_t loaded = redo_mailbox_load(session, rcy_log_point->node_id, published, &exists);
        if (loaded != OG_SUCCESS) {
            rcy_node->wait_for_stream = loaded == OG_TIMEDOUT;
            rcy_node->read_status = loaded == OG_TIMEDOUT ? OG_SUCCESS : OG_ERROR;
            free(published);
            return OG_INVALID_ID32;
        }
        if (!exists && session->kernel->db.ctrl.core.redo_build_phase >= REDO_BUILD_HANDOFF) {
            rcy_node->read_status = OG_ERROR;
            free(published);
            return OG_INVALID_ID32;
        }
        if (!exists || !redo_mailbox_is_visible(session, published)) {
            rcy_node->wait_for_stream = OG_TRUE;
            free(published);
            return OG_INVALID_ID32;
        }
        if (exists) {
            uint32 found = OG_INVALID_ID32;
            aligned_buf_t header;
            if (cm_aligned_malloc(REDO_MB_HEAD_SIZE, "replay source header", &header) != OG_SUCCESS) {
                rcy_node->read_status = OG_ERROR;
                free(published);
                return OG_INVALID_ID32;
            }
            for (uint32 file_id = 0; file_id < published->file_hwm; file_id++) {
                const redo_mb_file_t *range = &published->files[file_id];
                if (!(range->flags & REDO_MB_FILE_READY) || range->rst_id != point->rst_id || range->asn != point->asn) {
                    continue;
                }
                file = &log_set->items[file_id];
                cm_latch_s(&file->latch, session->id, OG_FALSE, NULL);
                if (file_id == published->current_file) {
                    errno_t copied = memcpy_sp(header.aligned_buf, header.buf_size,
                        published->current_head, REDO_MB_HEAD_SIZE);
                    knl_securec_check(copied);
                    loaded = OG_SUCCESS;
                } else {
                    loaded = cm_open_device(file->ctrl->name, file->ctrl->type, knl_io_flag(session),
                        &rcy_node->handle[file_id]);
                    if (loaded == OG_SUCCESS) {
                        loaded = cm_read_device(file->ctrl->type, rcy_node->handle[file_id], 0,
                            header.aligned_buf, REDO_MB_HEAD_SIZE);
                    }
                }
                log_file_head_t *head = (log_file_head_t *)header.aligned_buf;
                if (loaded == OG_SUCCESS && head->rst_id == range->rst_id && head->asn == range->asn &&
                    log_verify_head_checksum(session, head, file->ctrl->name) == OG_SUCCESS) {
                    file->head = *head;
                    file->head.write_pos = (uint64)range->committed_end * file->ctrl->block_size;
                    found = file_id;
                } else {
                    rcy_node->read_status = OG_ERROR;
                    cm_unlatch(&file->latch, NULL);
                }
                break;
            }
            cm_aligned_free(&header);
            free(published);
            return found;
        }
        free(published);
    }
    OG_LOG_DEBUG_INF("[DTC RCY] dtc_rcy_get_logfile_by_node point->rst_id = %u,"
                     " point->asn = %u siz log_set->logfile_hwm = %u",
                     point->rst_id, point->asn, log_set->logfile_hwm);
    for (uint32 i = 0; i < log_set->logfile_hwm; i++) {
        file = &log_set->items[i];

        if (LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }
        // Only one log file is required for DBStor.
        if (cm_dbs_is_enable_dbs() == OG_TRUE) {
            if (rcy_node->ulog_exist_data) {
                return i;
            }
            return OG_INVALID_ID32;
        }

        if (file->head.rst_id != point->rst_id || file->head.asn != point->asn) {
            continue;
        }

        cm_latch_s(&file->latch, session->id, OG_FALSE, NULL);
        if (file->head.rst_id != point->rst_id || file->head.asn != point->asn) {
            cm_unlatch(&file->latch, NULL);
            continue;
        }

        return i;
    }

    return OG_INVALID_ID32;
}

status_t dtc_rcy_set_batch_invalidate(knl_session_t *session, log_batch_t *batch)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[dtc_rcy->curr_node_idx];
    if (rcy_node->curr_file_length < batch->space_size) {
        return OG_SUCCESS;
    }
    rcy_node->curr_file_length -= batch->space_size;
    arch_file_t *file = &rcy_node->arch_file;
    device_type_t type = cm_device_type(file->name);
    batch->head.magic_num = LOG_INVALIDATE_MAGIC_NUMBER;
    int64 offset = (int64)(rcy_node->curr_file_length + rcy_node->blk_size);
    if (cm_write_device(type, file->handle, offset, (void *)batch, (int32)batch->space_size) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] ABORT INFO: flush batch:%s, offset:%lld, size:%d failed.", file->name, offset,
                       (int32)batch->space_size);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t dtc_rcy_read_log(knl_session_t *session, int32 *handle, const char *name, int64 offset, void *buf,
                          int64 buf_size, int64 size_need_read, uint32 *size_read)
{
    int64 size = size_need_read;
    *size_read = 0;
    if (size_need_read == 0) {
        OG_LOG_DEBUG_WAR("[DTC RCY] read redo log size_need_read=%lld, offset=%lld, logfile handle=%d "
                         "from file=%s",
                         size_need_read, offset, *handle, name);
        return OG_SUCCESS;
    }
    if (size_need_read > buf_size) {
        size = buf_size;
    }
    device_type_t type = cm_device_type(name);
    if (type != DEV_TYPE_ULOG) {
        type = arch_get_device_type(name);
    }
    if (cm_open_device(name, type, knl_io_flag(session), handle) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to open redo log, filename=%s", name);
        return OG_ERROR;
    }
    /* size <= buf_size, (uint32)size cannot overflow */
    if (cm_dbs_is_enable_dbs() == OG_TRUE) {
        int32 return_size = 0;
        if (cm_read_device_nocheck(type, *handle, offset, buf, (int32)size, &return_size) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to read redo log size_need_read=%lld, offset=%lld, logfile handle=%d "
                           "from file=%s",
                           size_need_read, offset, *handle, name);
            if (DB_IS_MAXFIX(session)) {
                errno_t ret = memset_sp(buf, size, 0, size);
                knl_securec_check(ret);
                *size_read = size;
                return OG_SUCCESS;
            }
            return OG_ERROR;
        }
        *size_read = return_size;
    } else {
        if (cm_read_device(type, *handle, offset, buf, (int32)size) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to read redo log size_need_read=%lld, offset=%lld, logfile handle=%d "
                           "from file=%s",
                           size_need_read, offset, *handle, name);
            return OG_ERROR;
        }
        *size_read = (int32)size;
    }
    OG_LOG_DEBUG_INF("[DTC RCY] read redo log size=%lld, offset=%lld from=%s, size_need_read=%lld", size, offset, name,
                     size_need_read);
    return OG_SUCCESS;
}

static status_t dtc_rcy_read_online_log_private(knl_session_t *session, uint32 file_id, uint32 idx, uint32 *size_read,
    bool32 dual_cluster)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[idx];
    logfile_set_t *log_set = LOGFILE_SET(session, rcy_log_point->node_id);
    log_file_t *file = &log_set->items[file_id];
    int32 *handle = &rcy_node->handle[file_id];
    char *buf = rcy_node->read_buf[rcy_node->read_buf_write_index].aligned_buf;
    int64 buf_size = rcy_node->read_buf[rcy_node->read_buf_write_index].buf_size;
    log_point_t *point = &rcy_log_point->rcy_write_point;

    if (point->block_id == 0) {
        point->block_id = 1;
    }
    if (rcy_node->blk_size == 0) {
        rcy_node->blk_size = file->ctrl->block_size;
    }

    /* Startup rebuilds the standby tail before reception; both receive paths
     * advance write_pos only after completing the device write. */
    int64 file_size = (int64)file->head.write_pos;
    if (dtc_rcy_standby_replay(session) && !cm_dbs_is_enable_dbs()) {
        redo_mb_snapshot_t *published = malloc(sizeof(*published));
        if (published == NULL) {
            return OG_ERROR;
        }
        bool32 exists = OG_FALSE;
        status_t loaded = redo_mailbox_load(session, rcy_log_point->node_id, published, &exists);
        /*
         * Visibility (consumer_latch) is gated in dtc_rcy_read_online_log
         * BEFORE redo_source_enter_read. Do not call redo_mailbox_is_visible
         * here: that would take consumer S while holding read_latch S and
         * deadlock with redo_mailbox_poll (consumer X then read_latch X).
         */
        if (loaded == OG_TIMEDOUT || (loaded == OG_SUCCESS && !exists)) {
            rcy_node->wait_for_stream = OG_TRUE;
            *size_read = 0;
            free(published);
            return OG_SUCCESS;
        }
        if (loaded != OG_SUCCESS) {
            free(published);
            return OG_ERROR;
        }
        if (exists) {
            const redo_mb_file_t *range = &published->files[file_id];
            if (!(range->flags & REDO_MB_FILE_READY) || range->rst_id != point->rst_id || range->asn != point->asn ||
                point->block_id < range->valid_begin) {
                free(published);
                return OG_ERROR;
            }
            rcy_node->read_runtime_id = published->identity.history;
            rcy_node->read_owner_epoch = published->owner_epoch;
            rcy_node->read_configuration = published->identity.configuration;
            file_size = (int64)range->committed_end * file->ctrl->block_size;
        }
        free(published);
    }
    if (file->ctrl->status == LOG_FILE_CURRENT && !dtc_rcy_standby_replay(session)) {
        file_size = file->ctrl->size;
    }

    int64 offset = (int64)point->block_id * file->ctrl->block_size;
    int64 size_need_read = file_size - offset;

    if (cm_dbs_is_enable_dbs() == OG_TRUE) {
        offset = (int64)point->lsn + 1;
        size_need_read = buf_size;
        if (!dual_cluster) {
            OG_LOG_DEBUG_INF("[DTC RCY] dtc_rcy_read_online_log cm_dbs_is_enable_dbs() == OG_TRUE offset=%llu", offset);
        }
    } else if (dual_cluster) {
        size_need_read = 0;
        if (offset < file_size) {
            size_need_read = MIN((int64)buf_size, file_size - offset);
            int64 dev_size = 0;
            if (*handle != OG_INVALID_HANDLE &&
                cm_get_size_device(file->ctrl->type, *handle, &dev_size) == OG_SUCCESS && dev_size > 0) {
                if (offset >= dev_size) {
                    *size_read = 0;
                    return OG_SUCCESS;
                }
                size_need_read = MIN(size_need_read, dev_size - offset);
            }
        }
    }

    if (rcy_node->latest_lsn != offset) {
        OG_LOG_RUN_INF("[DTC RCY] start read online redo log point %u/%u/%lld from %s",
                       point->asn, point->block_id, offset, file->ctrl->name);
        rcy_node->latest_lsn = offset;
    }

    return dtc_rcy_read_log(session, handle, file->ctrl->name, offset, buf, buf_size, size_need_read, size_read);
}

static status_t dtc_rcy_read_online_log(knl_session_t *session, uint32 file_id, uint32 idx, uint32 *size_read)
{
    if (!db_dual_cluster_enabled(session)) {
        return dtc_rcy_read_online_log_private(session, file_id, idx, size_read, OG_FALSE);
    }
    if (!dtc_rcy_standby_replay(session)) {
        return dtc_rcy_read_online_log_private(session, file_id, idx, size_read, OG_TRUE);
    }
    reform_rcy_node_t *node = &DTC_RCY_CONTEXT->rcy_log_points[idx];
    dtc_rcy_node_t *rcy_node = &DTC_RCY_CONTEXT->rcy_nodes[idx];
    /*
     * Lock order: consumer_latch then read_latch. Probe mailbox visibility
     * before enter_read so we never hold read_latch S while waiting for
     * consumer S (deadlocks redo_mailbox_poll: consumer X -> read X).
     */
    {
        redo_mb_snapshot_t *published = malloc(sizeof(*published));
        if (published == NULL) {
            return OG_ERROR;
        }
        bool32 exists = OG_FALSE;
        status_t loaded = redo_mailbox_load(session, node->node_id, published, &exists);
        if (loaded == OG_TIMEDOUT || (loaded == OG_SUCCESS &&
            (!exists || !redo_mailbox_is_visible(session, published)))) {
            rcy_node->wait_for_stream = OG_TRUE;
            *size_read = 0;
            free(published);
            return OG_SUCCESS;
        }
        free(published);
        if (loaded != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    OG_RETURN_IFERR(redo_source_enter_read(session, node->node_id, &node->rcy_write_point));
    status_t status = dtc_rcy_read_online_log_private(session, file_id, idx, size_read, OG_TRUE);
    redo_source_leave_read(session, node->node_id);
    return status;
}

static status_t dtc_rcy_load_archfile_no_dbs(knl_session_t *session, uint32 idx, arch_file_t *file, log_point_t *point)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    if (!arch_get_archived_log_name(session, (uint32)point->rst_id, point->asn, ARCH_DEFAULT_DEST, file->name,
                                    OG_FILE_NAME_BUFFER_SIZE, rcy_node->node_id)) {
        // Need to use the archive dest of corresponding node
        arch_set_archive_log_name(session, (uint32)point->rst_id, point->asn, ARCH_DEFAULT_DEST, file->name,
                                  OG_FILE_NAME_BUFFER_SIZE, rcy_node->node_id);
        if (!cm_exist_device(arch_get_device_type(file->name), file->name)) {
            /*
             * A node whose rcy_point already reached its lrp_point has nothing
             * left to replay, so the primary legitimately never archived this
             * asn.  Missing archive is expected there, not an error.
             */
            const log_point_t *target = dtc_rcy_cycle_target(dtc_rcy, idx);
            if (dtc_rcy->rcy_log_points[idx].rcy_point.lfn >= target->lfn) {
                OG_LOG_RUN_INF("[DTC RCY] no archived redo log file[%u-%u] for instance %u name:%s, "
                               "node already replayed to its cycle target",
                               (uint32)point->rst_id, point->asn, rcy_node->node_id, file->name);
            } else {
                OG_LOG_RUN_ERR("[DTC RCY] failed to get archived redo log file[%u-%u] for instance %u name:%s",
                               (uint32)point->rst_id, point->asn, rcy_node->node_id, file->name);
            }
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

static status_t dtc_rcy_load_archfile(knl_session_t *session, uint32 idx, arch_file_t *file, log_point_t *point,
                                      bool8 *finish)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    bool32 is_dbstor = cm_dbs_is_enable_dbs();
    if (!DB_CLUSTER_NO_CMS && !is_dbstor && file->head.rst_id == point->rst_id && file->head.asn == point->asn) {
        // already load the need archived logfile.
        OG_LOG_RUN_INF("[DTC RCY] dtc rcy load archfile already load the need archived logfile %u/%u/ ", point->asn,
                       point->block_id);
        return OG_SUCCESS;
    }
    device_type_t type = arch_get_device_type(file->name);
    if (file->handle != OG_INVALID_HANDLE) {
        cm_close_device(type, &file->handle);
        file->handle = OG_INVALID_HANDLE;
    }

    if (is_dbstor || DB_CLUSTER_NO_CMS) {
        arch_ctrl_t *arch_ctrl = arch_get_archived_log_info_for_recovery(session, (uint32)point->rst_id, point->asn,
                                                                         ARCH_DEFAULT_DEST, point->lsn,
                                                                         rcy_node->node_id);
        if (arch_ctrl == NULL) {
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                                 "[RECOVERY] failed to get archived log for [%u-%u-%u-%llu]", rcy_node->node_id,
                                 point->rst_id, point->asn, point->lsn);
            if (!DB_CLUSTER_NO_CMS) {
                return OG_ERROR;
            }
            if (dtc_rcy_load_archfile_no_dbs(session, idx, file, point) != OG_SUCCESS) {
                OG_LOG_RUN_WAR("[DTC RCY] dtc rcy load archfile no dbs is null %u/%u/%s ", point->asn, point->block_id,
                               file->name);
                *finish = OG_TRUE;
                return OG_SUCCESS;
            }
        }
        if (arch_ctrl != NULL) {
            point->asn = arch_ctrl->asn;
            OG_LOG_RUN_INF("[DTC RCY] dtc rcy load archfile arch ctrl is null %u/%u/%s ", point->asn, point->block_id,
                           file->name);
            arch_file_name_info_t file_name_info = {
                arch_ctrl->rst_id,    arch_ctrl->asn,     rcy_node->node_id, OG_FILE_NAME_BUFFER_SIZE,
                arch_ctrl->start_lsn, arch_ctrl->end_lsn, file->name
            };
            char str_buf[OG_FILE_NAME_BUFFER_SIZE] = { 0 };
            status_t ret = snprintf_s(str_buf, OG_FILE_NAME_BUFFER_SIZE, OG_MAX_FILE_NAME_LEN, "%s", file->name);
            knl_securec_check_ss(ret);
            arch_set_archive_log_name_with_lsn(session, ARCH_DEFAULT_DEST, &file_name_info);
            if (!cm_exist_device(type, file->name)) {
                OG_LOG_RUN_WAR("[DTC RCY] get archived redo log file[%u-%u] for instance %u", (uint32)point->rst_id,
                               point->asn, rcy_node->node_id);
                if (!DB_CLUSTER_NO_CMS) {
                    return OG_ERROR;
                }
                ret = snprintf_s(file->name, OG_FILE_NAME_BUFFER_SIZE, OG_MAX_FILE_NAME_LEN, "%s", str_buf);
                knl_securec_check_ss(ret);
                if (dtc_rcy_load_archfile_no_dbs(session, idx, file, point) != OG_SUCCESS) {
                    OG_LOG_RUN_INF("[DTC RCY] dtc rcy load archfile no dbs is null %u/%u/%s ", point->asn,
                                   point->block_id, file->name);
                    *finish = OG_TRUE;
                    return OG_SUCCESS;
                }
            }
        }
    } else {
        if (dtc_rcy_load_archfile_no_dbs(session, idx, file, point) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] dtc rcy load archfile %u/%u/%s ", point->asn, point->block_id, file->name);
            return OG_ERROR;
        }
    }

    type = arch_get_device_type(file->name);
    if (cm_open_device(file->name, type, knl_io_flag(session), &file->handle) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to open archived redo log file %s", file->name);
        return OG_ERROR;
    }

    /* size <= buf_size, (uint32)size cannot overflow */
    if (cm_read_device(type, file->handle, 0, rcy_node->read_buf[rcy_node->read_buf_write_index].aligned_buf,
                       CM_CALC_ALIGN((uint32)sizeof(log_file_head_t), 512)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to read %s, offset 0 handle %d", file->name, file->handle);
        return OG_ERROR;
    }

    errno_t errcode;
    errcode = memcpy_s(&file->head, (int32)sizeof(log_file_head_t),
                       rcy_node->read_buf[rcy_node->read_buf_write_index].aligned_buf, (int32)sizeof(log_file_head_t));
    knl_securec_check(errcode);

    return log_verify_head_checksum(session, &file->head, file->name);
}

bool32 dtc_rcy_validate_batch(const log_batch_t *batch, uint32 available_size)
{
    if (batch == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY] dtc rcy validate batch is NULL");
        return OG_FALSE;
    }
    if (available_size < sizeof(log_batch_t)) {
        OG_LOG_RUN_ERR("[DTC RCY] validate batch failed: available size %u is smaller than batch head %zu",
                       available_size, sizeof(log_batch_t));
        return OG_FALSE;
    }

    /*
     * The size fields come from redo and therefore cannot establish the
     * readable extent of batch.  Validate them against the caller-supplied
     * buffer boundary before computing or dereferencing the tail address.
     */
    uint32 batch_size = batch->size;
    uint32 space_size = batch->space_size;
    uint64 magic_num = batch->head.magic_num;
    uint64 head_lfn = (uint64)batch->head.point.lfn;
    if (batch_size < sizeof(log_batch_t) + sizeof(log_batch_tail_t) || space_size < batch_size ||
        batch_size > OG_MAX_BATCH_SIZE || space_size > OG_MAX_BATCH_SIZE) {
        OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC RCY] validate batch failed: invalid size, magic=%llx size=%u space_size=%u available_size=%u",
            magic_num, batch_size, space_size, available_size);
        return OG_FALSE;
    }

    /*
     * Size fields that are self-consistent and within the hard limit but
     * larger than what is left of the caller's buffer do not indicate
     * corruption: the batch simply does not fit in the extent read this round,
     * and the caller stops here and re-reads with the batch at the buffer
     * start.  Only treat it as benign when the header magic is a real batch
     * magic, so a garbage header claiming a huge size is still reported as
     * corruption rather than hidden behind a debug log.
     */
    if (batch_size > available_size || space_size > available_size) {
        if (magic_num != LOG_MAGIC_NUMBER && magic_num != LOG_INVALIDATE_MAGIC_NUMBER) {
            OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[DTC RCY] validate batch failed: invalid size, magic=%llx size=%u space_size=%u available_size=%u",
                magic_num, batch_size, space_size, available_size);
            return OG_FALSE;
        }
        OG_LOG_DEBUG_INF("[DTC RCY] batch at lfn %llu does not fit the remaining read buffer: size=%u "
                         "space_size=%u available_size=%u; stopping the read so it is re-read from its start",
                         head_lfn, batch_size, space_size, available_size);
        return OG_FALSE;
    }

    log_batch_tail_t tail;
    errno_t ret = memcpy_s(&tail, sizeof(tail), (const char *)batch + batch_size - sizeof(tail), sizeof(tail));
    knl_securec_check(ret);
    if (magic_num == LOG_MAGIC_NUMBER && tail.magic_num == LOG_MAGIC_NUMBER &&
        head_lfn == (uint64)tail.point.lfn) {
        return OG_TRUE;
    }

    if (magic_num == LOG_INVALIDATE_MAGIC_NUMBER && tail.magic_num == LOG_MAGIC_NUMBER &&
        head_lfn == (uint64)tail.point.lfn) {
        return OG_FALSE;
    }
    OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
        "[DTC RCY] head magic_num:%llx, lsn:%llu, lfn:%llu, tail magic_num:%llx, lsn:%llu, "
        "lfn:%llu, size:%u",
        magic_num, batch->head.point.lsn, head_lfn, tail.magic_num,
        tail.point.lsn, (uint64)tail.point.lfn, batch_size);
    if (cm_dbs_is_enable_dbs() == OG_TRUE) {
        if (g_instance->kernel.db.open_status == DB_OPEN_STATUS_MAX_FIX) {
            return OG_FALSE;
        }
        knl_panic(0);
    }
    return OG_FALSE;
}

status_t dtc_rcy_find_batch_by_lsn(char *buf, dtc_rcy_node_t *rcy_node, log_point_t *point, int32 size_read,
                                   bool8 *is_find_start)
{
    int32 buffer_size = size_read;
    uint32 invalide_size = 0;
    log_batch_t *batch = NULL;
    if (buf == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY] batch is null, read_size[%d], invalide_size[%u], point[%u/%u/%u%llu/%llu]", size_read,
                       invalide_size, point->rst_id, point->asn, point->block_id, point->lsn, (uint64)point->lfn);
        return OG_ERROR;
    }
    while (buffer_size >= sizeof(log_batch_t)) {
        batch = (log_batch_t *)(buf + invalide_size);
        if (buffer_size < batch->size || buffer_size < batch->space_size) {
            break;
        }
        if (!dtc_rcy_validate_batch(batch, (uint32)buffer_size)) {
            OG_LOG_RUN_ERR("[DTC RCY] batch is invalidate, read_size[%d], invalide_size[%u], point[%u/%u/%u%llu/%llu]",
                           size_read, invalide_size, point->rst_id, point->asn, point->block_id, point->lsn,
                           (uint64)point->lfn);
            rcy_node->recover_done = OG_TRUE;
            *is_find_start = OG_TRUE;
            rcy_node->read_pos[rcy_node->read_buf_write_index] += invalide_size;
            return OG_ERROR;
        }
        if (batch->head.point.lsn > point->lsn) {
            break;
        }
        invalide_size += batch->space_size;
        buffer_size -= batch->space_size;
    }
    point->block_id += invalide_size / rcy_node->blk_size;
    rcy_node->curr_file_length += invalide_size;
    if (batch->head.point.lsn > point->lsn) {
        *is_find_start = OG_TRUE;
        rcy_node->read_pos[rcy_node->read_buf_write_index] += invalide_size;
        return OG_SUCCESS;
    }
    return OG_SUCCESS;
}

status_t dtc_rcy_read_archived_log_private(knl_session_t *session, uint32 idx, uint32 *size_read)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[idx];
    arch_file_t *file = &rcy_node->arch_file;
    char *buf = rcy_node->read_buf[rcy_node->read_buf_write_index].aligned_buf;
    int64 buf_size = rcy_node->read_buf[rcy_node->read_buf_write_index].buf_size;
    log_point_t *point = &rcy_log_point->rcy_write_point;
    bool8 is_find_start = OG_TRUE;
    bool8 repair_finish = OG_FALSE;

    if (dtc_rcy_load_archfile(session, idx, file, point, &repair_finish) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (repair_finish) {
        OG_LOG_RUN_INF("repair page read archiver log finish");
        return OG_SUCCESS;
    }

    if (point->block_id == 0) {
        point->block_id = 1;
    }

    if (point->block_id == OG_INFINITE32) {
        is_find_start = OG_FALSE;
        point->block_id = 1;
    }

    if (rcy_node->blk_size == 0) {
        rcy_node->blk_size = file->head.block_size;
    }

    do {
        int64 offset = (int64)point->block_id * file->head.block_size;
        int64 size_need_read = file->head.write_pos - offset;
        status_t status = dtc_rcy_read_log(session, &file->handle, file->name, offset, buf, buf_size, size_need_read,
                                           size_read);
        if (status != OG_SUCCESS) {
            return status;
        }
        if (*size_read == 0) {
            return status;
        }
        if (is_find_start) {
            break;
        }
        // seek batch pos by lsn, only recovery for restore and opened dbstor
        // other by blockid
        if (dtc_rcy_find_batch_by_lsn(buf, rcy_node, point, (int32)(*size_read), &is_find_start) != OG_SUCCESS) {
            return OG_ERROR;
        }
    } while (*size_read != 0 && !is_find_start);
    return OG_SUCCESS;
}

status_t dtc_rcy_read_archived_log(knl_session_t *session, uint32 idx, uint32 *size_read)
{
    if (!dtc_rcy_standby_replay(session)) {
        return dtc_rcy_read_archived_log_private(session, idx, size_read);
    }
    reform_rcy_node_t *node = &DTC_RCY_CONTEXT->rcy_log_points[idx];
    OG_RETURN_IFERR(redo_source_enter_read(session, node->node_id, &node->rcy_write_point));
    status_t status = dtc_rcy_read_archived_log_private(session, idx, size_read);
    redo_source_leave_read(session, node->node_id);
    return status;
}

static status_t dtc_recover_check_assign_nodeid(knl_session_t *session, uint32_t node_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    reform_rcy_node_t *rcy_log_point = NULL;

    knl_panic(node_id < dtc_rcy->node_count);

    rcy_log_point = &dtc_rcy->rcy_log_points[node_id];
    const log_point_t *target = dtc_rcy_cycle_target(dtc_rcy, node_id);

    OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                         "[DTC RCY] node:%u, recovery real end with file: %u, point: %u, lfn: %llu",
                         rcy_log_point->node_id, rcy_log_point->rcy_point.asn, rcy_log_point->rcy_point.block_id,
                         (uint64)rcy_log_point->rcy_point.lfn);
    OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                         "[DTC RCY] node:%u, current lfn: %llu, rcy point lfn: %llu, lrp point lfn: %llu",
                         rcy_log_point->node_id, (uint64)rcy_log_point->rcy_point.lfn,
                         (uint64)dtc_get_ctrl(session, rcy_log_point->node_id)->rcy_point.lfn,
                         (uint64)target->lfn);
    OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                         "[DTC RCY] node:%u, recovery real end with file: %u, read node log proc point: %u, lfn: %llu",
                         rcy_log_point->node_id, rcy_log_point->rcy_write_point.asn,
                         rcy_log_point->rcy_write_point.block_id, (uint64)rcy_log_point->rcy_write_point.lfn);

    if (rcy_log_point->rcy_write_point.lfn >= target->lfn) {
        return OG_SUCCESS;
    }

    cm_reset_error();
    OG_THROW_ERROR(ERR_INVALID_RCV_END_POINT, rcy_log_point->rcy_point.asn, rcy_log_point->rcy_point.block_id,
                   rcy_log_point->rcy_point.asn, rcy_log_point->rcy_point.block_id);
    return OG_ERROR;
}

bool8 dtc_rcy_check_recovery_is_done(knl_session_t *session, uint32 idx)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    if ((cm_dbs_is_enable_dbs() == OG_TRUE) && (session->kernel->db.recover_for_restore == OG_FALSE) &&
        (rcy_node->ulog_exist_data == OG_FALSE)) {
        rcy_node->recover_done = OG_TRUE;
        return OG_TRUE;
    }
    return OG_FALSE;
}

static void dtc_standby_update_lrp(knl_session_t *session, uint32 idx, uint32 size_read)
{
    OG_LOG_DEBUG_INF("[DTC RCY] dtc start standby update lrp idx=%u size_read=%u", idx, size_read);
    if (DB_IS_PRIMARY(&session->kernel->db)) {
        OG_LOG_DEBUG_INF("[DTC RCY] dtc standby update lrp idx=%u size_read=%u DB_IS_PRIMARY", idx, size_read);
        return;
    }

    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    // find last lsn in log
    log_batch_t *batch = NULL;
    log_batch_t *tmp_batch = dtc_rcy_get_curr_batch(dtc_rcy, idx, rcy_node->read_buf_write_index);
    uint32 left_size;
    for (;;) {
        uint32 read_pos = rcy_node->read_pos[rcy_node->read_buf_write_index];
        if (read_pos > size_read) {
            OG_LOG_RUN_ERR("[DTC RCY] invalid write buffer cursor: node=%u read_pos=%u size_read=%u",
                           rcy_node->node_id, read_pos, size_read);
            break;
        }
        left_size = size_read - read_pos;
        OG_LOG_DEBUG_INF("[DTC RCY] dtc standby update lrp idx=%u size_read=%u process batch left_size=%u", idx,
                         size_read, left_size);
        if (left_size < sizeof(log_batch_t) || !dtc_rcy_validate_batch(tmp_batch, left_size)) {
            break;
        }
        batch = dtc_rcy_get_curr_batch(dtc_rcy, idx, rcy_node->read_buf_write_index);
        /* Preserve the ordinary standby receive watermarks. */
        uint64 old_recv_lsn = (uint64)cm_atomic_get((atomic_t *)&rcy_node->recv_lsn);
        if (batch->lsn > old_recv_lsn) {
            cm_atomic_set((atomic_t *)&rcy_node->recv_lsn, (int64)batch->lsn);
        }
        cm_atomic_set((atomic_t *)&rcy_node->recv_lfn, (int64)batch->head.point.lfn);
        rcy_node->read_pos[rcy_node->read_buf_write_index] += batch->space_size;
        tmp_batch = dtc_rcy_get_curr_batch(dtc_rcy, idx, rcy_node->read_buf_write_index);
    }
    rcy_node->read_pos[rcy_node->read_buf_write_index] = 0;

    /* Persist the ctrl LRP point only from the LRPL apply path (is_replaying);
     * during full recovery the recovery main loop advances and persists the
     * rcy/ctrl points itself when the phase completes. */
    lrpl_context_t *lrpl_ctx = &session->kernel->lrpl_ctx;
    if (batch == NULL || lrpl_ctx->is_replaying == OG_FALSE) {
        OG_LOG_DEBUG_INF("[DTC RCY] dtc standby update lrp idx=%u size_read=%u batch==null or not replaying", idx,
                         size_read);
        return;
    }
    dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, idx);
    OG_LOG_DEBUG_INF("[DTC RCY] ctrl lsn %llu lfn %llu ,log end lsn %llu, lfn %llu", ctrl->lsn, ctrl->lfn,
                     batch->head.point.lsn, (uint64)batch->head.point.lfn);
    if (ctrl->lrp_point.lsn < batch->head.point.lsn) {
        ctrl->lrp_point = batch->head.point;
        ctrl->scn = DB_CURR_SCN(session);
        ctrl->lsn = batch->head.point.lsn;
        ctrl->lfn = (uint64)batch->head.point.lfn;
        if (dtc_save_ctrl(session, idx) != OG_SUCCESS) {
            CM_ABORT(0, "ABORT INFO: save core control file failed when update standby cluster ctrl");
        }
    }
    return;
}

static void dtc_standby_update_received_watermark(knl_session_t *session, uint32 idx, uint32 size_read)
{
    OG_LOG_DEBUG_INF("[DTC RCY] update standby receive watermark idx=%u size_read=%u", idx, size_read);
    if (DB_IS_PRIMARY(&session->kernel->db)) {
        OG_LOG_DEBUG_INF("[DTC RCY] skip standby receive watermark on primary idx=%u size_read=%u", idx, size_read);
        return;
    }

    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    // find last lsn in log
    log_batch_t *batch = NULL;
    log_batch_t *tmp_batch = dtc_rcy_get_curr_batch(dtc_rcy, idx, rcy_node->read_buf_write_index);
    uint32 left_size;
    for (;;) {
        uint32 read_pos = rcy_node->read_pos[rcy_node->read_buf_write_index];
        if (read_pos > size_read) {
            OG_LOG_RUN_ERR("[DTC RCY] invalid write buffer cursor: node=%u read_pos=%u size_read=%u",
                           rcy_node->node_id, read_pos, size_read);
            break;
        }
        left_size = size_read - read_pos;
        OG_LOG_DEBUG_INF("[DTC RCY] dtc standby update lrp idx=%u size_read=%u process batch left_size=%u", idx,
                         size_read, left_size);
        if (left_size < sizeof(log_batch_t) || !dtc_rcy_validate_batch(tmp_batch, left_size)) {
            break;
        }
        batch = dtc_rcy_get_curr_batch(dtc_rcy, idx, rcy_node->read_buf_write_index);
        /*
         * Publish one coherent, generation-bound read cursor.  LFN alone is
         * not an enumeration proof after reconnect/rewind: the old receiver
         * incarnation may already have reached a higher LFN from a different
         * file history.  The full batch-end point lets frontier activation
         * compare rst_id/asn/block/lfn against its own covered_point.
         */
        log_point_t scanned = dtc_rcy_make_batch_end_point(batch, rcy_node->blk_size);
        rcy_node->pending_recv_point = scanned;
        rcy_node->pending_recv_valid = OG_TRUE;
        rcy_node->read_pos[rcy_node->read_buf_write_index] += batch->space_size;
        tmp_batch = dtc_rcy_get_curr_batch(dtc_rcy, idx, rcy_node->read_buf_write_index);
    }
    rcy_node->read_pos[rcy_node->read_buf_write_index] = 0;
}

status_t dtc_rcy_read_node_log(knl_session_t *session, uint32 idx, uint32 *size_read,
    bool32 *read_archive)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[idx];
    status_t status = OG_SUCCESS;
    uint64_t tv_begin;
    if (read_archive != NULL) {
        *read_archive = OG_FALSE;
    }
    rcy_node->wait_for_stream = OG_FALSE;
    rcy_node->read_status = OG_SUCCESS;
    rcy_node->pending_recv_valid = OG_FALSE;
    if (dtc_rcy_standby_replay(session) && !cm_dbs_is_enable_dbs()) {
        OG_RETURN_IFERR(dtc_rcy_refresh_frontiers(session, OG_FALSE));
        dtc_rcy_frontier_ctx_t *view = &dtc_rcy->frontier_ctx;
        cm_spin_lock(&view->lock, NULL);
        rcy_node->read_runtime_id = view->snapshot.runtime_id;
        rcy_node->read_owner_epoch = view->snapshot.sources[rcy_node->node_id].owner_epoch;
        rcy_node->read_configuration = view->snapshot.sources[rcy_node->node_id].configuration;
        cm_spin_unlock(&view->lock);
    }

    rcy_node->read_pos[rcy_node->read_buf_write_index] = 0;
    rcy_node->write_pos[rcy_node->read_buf_write_index] = 0;
    dtc_rcy_clear_read_buf_source(rcy_node, rcy_node->read_buf_write_index);

    if (DB_IS_PRIMARY(&session->kernel->db) && rcy_node->recover_done) {
        return OG_SUCCESS;
    }
    if (DB_IS_PRIMARY(&session->kernel->db) && dtc_rcy_check_recovery_is_done(session, idx)) {
        return OG_SUCCESS;
    }

    /* Locate only the file named by the persisted source rst_id/asn. */
    uint32 logfile_id = dtc_rcy_get_logfile_by_node(session, idx);
    OG_RETURN_IFERR(rcy_node->read_status);
    if (logfile_id == OG_INVALID_ID32 && rcy_node->wait_for_stream) {
        *size_read = 0;
        cm_sleep(1);
        return OG_SUCCESS;
    }
    if (dtc_rcy_standby_replay(session) && logfile_id == OG_INVALID_ID32) {
        char arch_name[OG_FILE_NAME_BUFFER_SIZE] = { 0 };

        if (!arch_get_archived_log_name(session, (uint32)rcy_log_point->rcy_write_point.rst_id,
                                        rcy_log_point->rcy_write_point.asn, ARCH_DEFAULT_DEST, arch_name,
                                        OG_FILE_NAME_BUFFER_SIZE, rcy_log_point->node_id)) {
            arch_set_archive_log_name(session, (uint32)rcy_log_point->rcy_write_point.rst_id,
                                      rcy_log_point->rcy_write_point.asn, ARCH_DEFAULT_DEST, arch_name,
                                      OG_FILE_NAME_BUFFER_SIZE, rcy_log_point->node_id);
        }
        if (!cm_exist_device(arch_get_device_type(arch_name), arch_name) &&
            dtc_rcy_source_pending(session, rcy_log_point->node_id)) {
            /* The source file/archive has not arrived yet. Retry the same
             * source point when the source writer binds or writes it; do not advance. */
            rcy_node->wait_for_stream = OG_TRUE;
            *size_read = 0;
            cm_sleep(1);
            return OG_SUCCESS;
        }
        /* An archived source file may be at EOF. Read it so that
         * dtc_read_node_log can advance to the next ASN. */
    }

    if (logfile_id != OG_INVALID_ID32) {
        oGRAC_record_io_stat_begin(IO_RECORD_EVENT_RECOVERY_READ_ONLINE_LOG, &tv_begin);
        status = dtc_rcy_read_online_log(session, logfile_id, idx, size_read);
        /* get_logfile_by_node returns with the per-node logfile latched. */
        logfile_set_t *log_set = LOGFILE_SET(session, rcy_log_point->node_id);
        if (status == OG_SUCCESS && *size_read > 0 && !cm_dbs_is_enable_dbs()) {
            dtc_rcy_set_read_buf_source(rcy_node, rcy_node->read_buf_write_index,
                                        &log_set->items[logfile_id].head);
        }
        /* File-mailbox readers classify EOF as DATA/WAIT/NEXT/END above the
         * storage read. Only other standby readers use CURRENT to infer wait. */
        if (dtc_rcy_standby_replay(session) && !dtc_rcy_standby_file_source(session) && *size_read == 0 &&
            log_set->items[logfile_id].ctrl->status == LOG_FILE_CURRENT) {
            if (dtc_rcy_source_pending(session, rcy_log_point->node_id)) {
                /* The source CURRENT file can grow before or after the source writer binds.
                 * An empty read is not permission to move the source cursor
                 * to the next ASN. */
                rcy_node->wait_for_stream = OG_TRUE;
            }
        }
        cm_unlatch(&log_set->items[logfile_id].latch, NULL);
        oGRAC_record_io_stat_end(IO_RECORD_EVENT_RECOVERY_READ_ONLINE_LOG, &tv_begin);
        if (!DB_IS_PRIMARY(&session->kernel->db) && *size_read == 0) {
            OG_LOG_DEBUG_INF("[DTC RCY] finish read online redo log of crashed node=%u, logfile_id=%u, size_read=%u",
                             rcy_node->node_id, logfile_id, *size_read);
        } else {
            if (db_dual_cluster_enabled(session)) {
                dtc_standby_update_received_watermark(session, idx, *size_read);
            } else {
                dtc_standby_update_lrp(session, idx, *size_read);
            }
            if (dtc_stats_lsn_is_changed(&(rcy_node->lsn_records.read_log_lsn_record),
                                         rcy_log_point->rcy_write_point.lsn)) {
                OG_LOG_RUN_INF("[DTC RCY] finish read online redo log of crashed node=%u, logfile_id=%u, size_read=%u",
                               rcy_node->node_id, logfile_id, *size_read);
            }
        }
    } else {
        if (read_archive != NULL) {
            *read_archive = OG_TRUE;
        }
        status = dtc_rcy_read_archived_log(session, idx, size_read);
        if (status == OG_SUCCESS && *size_read > 0 && !cm_dbs_is_enable_dbs()) {
            dtc_rcy_set_read_buf_source(rcy_node, rcy_node->read_buf_write_index, &rcy_node->arch_file.head);
        }
        OG_LOG_DEBUG_INF("[DTC RCY] dtc rcy read archived redo log of crashed node=%u, logfile_id=%u, size_read=%u",
                         rcy_node->node_id, logfile_id, *size_read);
        if (status != OG_SUCCESS && dtc_recover_check_assign_nodeid(session, idx) == OG_SUCCESS) {
            return OG_SUCCESS;
        }
    }

    if (status == OG_ERROR) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to load redo log of crashed node=%u", rcy_node->node_id);
        return OG_ERROR;
    }

    rcy_node->write_pos[rcy_node->read_buf_write_index] += *size_read;
    if (dtc_rcy->rcy_stat.last_rcy_set_num <= 0) {
        (void)cm_atomic_add((atomic_t *)&dtc_rcy->rcy_stat.last_rcy_log_size, (int64)*size_read);
    }
    return OG_SUCCESS;
}

/* Like serial source WAIT, missing publications suspend admission, not the
 * instance. The threshold is an alarm, never evidence of redo corruption. */
#define DTC_RCY_PARA_CERT_WARN_US ((date_t)300 * MICROSECS_PER_SECOND)
static bool32 dtc_rcy_para_wait_failed(knl_session_t *session, date_t begin)
{
    dtc_rcy_context_t *rcy = DTC_RCY_CONTEXT;
    if (session->killed || session->canceled || (rcy->in_progress && (rcy->canceled || rcy->failed))) {
        return OG_TRUE;
    }
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
    if (lrpl->is_replaying &&
        (__atomic_load_n(&lrpl->is_closing, __ATOMIC_ACQUIRE) || lrpl->thread.closed)) {
        return OG_TRUE;
    }
    /* db_open can block the server loop that refreshes receiver_sources. A returning
     * source must clear its cached FINAL before the primary can certify the new view.
     * Refresh all shared mailboxes outside the read latches, using the normal throttle. */
    if (dtc_rcy_standby_startup_apply(session) && para_repl_refresh_peer_state(session) != OG_SUCCESS) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20, "[PARA REPL] startup peer publication refresh pending");
        cm_reset_error();
    }
    if (cm_monotonic_now() - begin >= DTC_RCY_PARA_CERT_WARN_US) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[PARA REPL] recovery admission still waiting after 300 seconds for source publications; "
            "persisted checkpoint unchanged; receiver may continue publishing");
    }
    OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
        "[PARA REPL] waiting for complete source publications, elapsed_us=%lld warning_us=%lld",
        (int64)(cm_monotonic_now() - begin), (int64)DTC_RCY_PARA_CERT_WARN_US);
    return OG_FALSE;
}

static status_t dtc_rcy_prepare_frontiers(knl_session_t *session)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
        return dtc_rcy_refresh_frontiers(session, OG_TRUE);
    }
    date_t begin = cm_monotonic_now();
    for (;;) {
        status_t status = dtc_rcy_refresh_frontiers(session, OG_TRUE);
        if (status != OG_TIMEDOUT) {
            return status;
        }
        if (dtc_rcy_para_wait_failed(session, begin)) {
            return OG_ERROR;
        }
        cm_sleep(10);
    }
}

static status_t dtc_read_all_logs(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    if (dtc_rcy_standby_replay(session)) {
        OG_RETURN_IFERR(redo_source_prepare_replay(session, OG_FALSE));
        /* Every replay round owns a fresh snapshot and fresh EOF proofs. */
        OG_RETURN_IFERR(dtc_rcy_prepare_frontiers(session));
    }

    bool32 live_parallel = para_log_dual_cluster_enabled(session) &&
        DB_IS_PHYSICAL_STANDBY(&session->kernel->db);
    if (!live_parallel) {
        dtc_rcy->para_replay_limit = OG_INVALID_ID64;
        dtc_rcy->para_replay_view = 0;
    } else {
        if (dtc_rcy->node_count != session->kernel->db.ctrl.core.node_count) {
            OG_LOG_RUN_ERR("[PARA REPL] replay requires every source node, have=%u expected=%u",
                dtc_rcy->node_count, session->kernel->db.ctrl.core.node_count);
            return OG_ERROR;
        }
        /* Analysis and replay must enumerate the same globally complete cut.
         * Receiver publications can advance between these two phases. */
        date_t wait_begin = cm_monotonic_now();
        while (dtc_rcy->phase == PHASE_ANALYSIS || dtc_rcy->para_replay_limit == 0 ||
            dtc_rcy->para_replay_limit == OG_INVALID_ID64) {
            status_t status = para_repl_mailbox_cut(session, &dtc_rcy->para_replay_limit,
                &dtc_rcy->para_replay_view);
            if (status == OG_SUCCESS) {
                break;
            }
            if (status != OG_EAGAIN || dtc_rcy_para_wait_failed(session, wait_begin)) {
                return OG_ERROR;
            }
            cm_sleep(10);
        }
    }

    // load redo log into buffer
    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
            continue; /* Load and index each parallel publication under its source read latch below. */
        }
        if (dtc_init_node_logset(session, i) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to init logset for crashed node=%u", dtc_rcy->rcy_nodes[i].node_id);
            return OG_ERROR;
        }

        if (cm_dbs_is_enable_dbs() == OG_TRUE) {
            dtc_rcy->rcy_nodes[i].ulog_exist_data = dtc_rcy_check_log_is_exist(session, i);
        }
    }

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        if (para_log_reject_time_pitr(session) != OG_SUCCESS) {
            return OG_ERROR;
        }

        for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
            dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[i];
            para_log_rcy_stream_t *existing = (para_log_rcy_stream_t *)rcy_node->para_stream;
            para_log_rcy_stream_t *stream = NULL;
            uint64 rcy_lsn = dtc_rcy->rcy_log_points[i].rcy_point.lsn;

            if (!live_parallel && para_log_rcy_stream_reusable(existing, rcy_lsn)) {
                if (para_log_rcy_stream_reset(existing) != OG_SUCCESS) {
                    return OG_ERROR;
                }
                rcy_node->para_peek_ready = OG_FALSE;
                rcy_node->recover_done = OG_FALSE;
                OG_LOG_RUN_INF("[DTC RCY] para stream reuse node=%u rcy_lsn=%llu", rcy_node->node_id, rcy_lsn);
                continue;
            }

            if (existing != NULL) {
                para_log_rcy_stream_close(existing);
                rcy_node->para_stream = NULL;
            }

            status_t opened;
            if (live_parallel) {
                latch_t *reader = &session->kernel->redo_source_ctx.read_latch[rcy_node->node_id];
                date_t wait_begin = cm_monotonic_now();
                for (;;) {
                    cm_latch_s(reader, session->id, OG_FALSE, NULL);
                    opened = dtc_init_node_logset(session, i);
                    if (opened == OG_SUCCESS) {
                        opened = para_log_rcy_stream_create_bounded(session, rcy_node->node_id, rcy_lsn,
                            rcy_node->handle, dtc_rcy->para_replay_limit, &rcy_node->para_publication, &stream);
                    }
                    cm_unlatch(reader, NULL);
                    if (opened != OG_EAGAIN || dtc_rcy_para_wait_failed(session, wait_begin)) {
                        break;
                    }
                    cm_sleep(10); /* Receiver/publication can proceed while no reader latch is held. */
                }
            } else {
                opened = para_log_rcy_stream_create(session, rcy_node->node_id, rcy_lsn, rcy_node->handle, &stream);
            }
            if (opened != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC RCY] failed to open para rcy stream for node=%u", rcy_node->node_id);
                return OG_ERROR;
            }

            if (live_parallel && session->kernel->ckpt_ctx.per_source_rcy_enabled &&
                rcy_node->read_buf_identity != NULL) {
                /* Parallel replay bypasses the source reader. Every wrapped group uses
                 * slot zero and belongs to the publication that bounded this index.
                 * Register it after releasing read_latch, never under the file latch. */
                const redo_mb_snapshot_t *publication = &rcy_node->para_publication;
                dtc_rcy_note_source_identity(session, rcy_node->node_id, publication->owner_epoch,
                    publication->identity.configuration);
                rcy_node->read_buf_identity[0] = (redo_replay_identity_t){
                    .owner_epoch = publication->owner_epoch,
                    .configuration = publication->identity.configuration,
                };
            }
            rcy_node->para_stream = stream;
            rcy_node->para_peek_ready = OG_FALSE;
            rcy_node->recover_done = OG_FALSE;
            OG_LOG_RUN_INF("[DTC RCY] para stream node=%u rcy_lsn=%llu", rcy_node->node_id, rcy_lsn);
        }
    }

    return OG_SUCCESS;
}

status_t dtc_rcy_verify_analysis_and_recovery_log_point(log_point_t analysis_read_end_point,
                                                        log_point_t recovery_read_end_point)
{
    if (analysis_read_end_point.asn != recovery_read_end_point.asn) {
        return OG_ERROR;
    }
    if (analysis_read_end_point.block_id != recovery_read_end_point.block_id) {
        return OG_ERROR;
    }
    if (analysis_read_end_point.lfn != recovery_read_end_point.lfn) {
        return OG_ERROR;
    }
    if (analysis_read_end_point.lsn != recovery_read_end_point.lsn) {
        return OG_ERROR;
    }
    if (analysis_read_end_point.rst_id != recovery_read_end_point.rst_id) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static uint64 dtc_rcy_get_ddl_pitr_lsn(knl_session_t *session, uint64 curr_batch_lsn)
{
    if (session->kernel->db.recover_for_restore && session->kernel->db.ctrl.core.ddl_pitr_lsn != 0) {
        return session->kernel->db.ctrl.core.ddl_pitr_lsn;
    } else {
        return curr_batch_lsn;
    }
}

status_t dtc_find_next_batch(knl_session_t *session, log_batch_t **batch, uint32 cur_block_id, uint64 cur_lsn,
                             uint32 node_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[node_id];
    reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[node_id];
    rcy_node->read_pos[rcy_node->read_buf_read_index] = rcy_node->write_pos[rcy_node->read_buf_read_index];
    rcy_log_point->rcy_point.block_id = cur_block_id + 1;
    /*
     * Track the replayed LSN on every device type: the per-node rcy point is
     * persisted to the ctrl and reported by DV_STANDBYS.  On raw/DSS devices
     * the field used to stay at the BUILD-snapshot sentinel (2^41), making
     * REPLAY_LSN look abnormally large.  log_cmp_point ignores lsn on
     * non-DBStor devices, so this does not change point ordering.
     */
    rcy_log_point->rcy_point.lsn = cur_lsn + 1;

    OG_RETURN_IFERR(dtc_update_batch(session, node_id));
    if (rcy_node->recover_done == OG_TRUE) {
        OG_LOG_RUN_INF("recovery done");
        return OG_SUCCESS;
    }
    *batch = dtc_rcy_get_curr_batch(dtc_rcy, node_id, rcy_node->read_buf_read_index);
    return OG_SUCCESS;
}

status_t dtc_skip_batch(knl_session_t *session, log_batch_t **batch, uint32 node_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[node_id];
    reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[node_id];
    rcy_node->read_pos[rcy_node->read_buf_read_index] += (*batch)->space_size;
    rcy_log_point->rcy_point.rst_id = (*batch)->head.point.rst_id;
    rcy_log_point->rcy_point.asn = (*batch)->head.point.asn;
    rcy_log_point->rcy_point.block_id =
        (*batch)->head.point.block_id + (*batch)->space_size / rcy_node->blk_size;
    rcy_log_point->rcy_point.lsn = (*batch)->lsn;
    OG_RETURN_IFERR(dtc_update_batch(session, node_id));
    if (rcy_node->recover_done == OG_TRUE) {
        OG_LOG_RUN_INF("recovery done");
        return OG_SUCCESS;
    }
    *batch = dtc_rcy_get_curr_batch(dtc_rcy, node_id, rcy_node->read_buf_read_index);
    return OG_SUCCESS;
}

static uint32 dtc_rcy_read_buffer_available(const dtc_rcy_node_t *rcy_node)
{
    uint8 read_idx = rcy_node->read_buf_read_index;
    uint32 read_pos = rcy_node->read_pos[read_idx];
    uint32 write_pos = rcy_node->write_pos[read_idx];
    if (read_pos > write_pos) {
        OG_LOG_RUN_ERR("[DTC RCY] invalid read buffer cursor: node=%u index=%u read_pos=%u write_pos=%u",
                       rcy_node->node_id, read_idx, read_pos, write_pos);
        return 0;
    }
    return write_pos - read_pos;
}

status_t dtc_skip_damage_batch(knl_session_t *session, log_batch_t **batch, uint32 node_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[node_id];
    reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[node_id];
    uint32 cur_block_id = rcy_log_point->rcy_point.block_id;
    uint64 cur_lsn = rcy_log_point->rcy_point.lsn;
    do {
        if (dtc_rcy_validate_batch(*batch, dtc_rcy_read_buffer_available(rcy_node))) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to verify log batch checksum of instance %u with rcy point"
                           " [%u-%u/%u%llu], betch_lsn=%llu",
                           rcy_log_point->node_id, rcy_log_point->rcy_point.rst_id, rcy_log_point->rcy_point.asn,
                           rcy_log_point->rcy_point.block_id, (uint64)rcy_log_point->rcy_point.lfn, (*batch)->lsn);
            OG_RETURN_IFERR(dtc_skip_batch(session, batch, node_id));
        } else {
            OG_LOG_RUN_ERR("[DTC RCY] batch is invalid, find next batch by block_id[%u] lsn[%llu]", cur_block_id,
                           cur_lsn);
            OG_RETURN_IFERR(dtc_find_next_batch(session, batch, cur_block_id, cur_lsn, node_id));
            cur_block_id++;
            cur_lsn++;
        }
        if (rcy_node->recover_done == OG_TRUE) {
            OG_LOG_RUN_INF("recovery done");
            return OG_SUCCESS;
        }
    } while (!dtc_rcy_validate_batch(*batch, dtc_rcy_read_buffer_available(rcy_node)) ||
             (rcy_verify_checksum(session, *batch) != OG_SUCCESS));

    OG_LOG_RUN_INF("find new batch and continue");
    return OG_SUCCESS;
}

static bool32 dtc_standby_rcy_end(knl_session_t *session)
{
    (void)session;
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    for (uint32 idx = 0; idx < dtc_rcy->node_count; idx++) {
        reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[idx];
        const log_point_t *target = dtc_rcy_cycle_target(dtc_rcy, idx);
        if (rcy_log_point->rcy_point.lfn < target->lfn) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

status_t dtc_update_batch(knl_session_t *session, uint32 node_id)
{
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[node_id];
    log_batch_t *batch = NULL;
    uint32 left_size;
    date_t update_begin = 0;

    if (g_dtc_rcy_fetch_diag_active != NULL) {
        update_begin = cm_now();
    }
    if (dtc_rcy_standby_replay(session) && !dtc_rcy->cycle_target_reached &&
        dtc_standby_rcy_end(session)) {
        /* Seal one global cut only after every source reached its immutable
         * target.  Readers may run while individual sources catch up, but
         * must not extend the cycle after the last target is reached: under
         * continuous load that would make the cycle chase a moving tail. */
        dtc_rcy->cycle_target_reached = OG_TRUE;
        CM_MFENCE;
        OG_LOG_RUN_INF("[DTC RCY] all sources reached the immutable cycle target, seal current cycle");
    }
    if (dtc_rcy->cycle_target_reached) {
        /* Prefetched post-target redo remains durable in the stream files and
         * is intentionally replayed by the next cycle.  Do not consume or
         * mutate a read slot that its producer may still be publishing.
         *
         * Retire every node in one step: sealing already parked all readers,
         * so a node whose current slot was handed back to its reader
         * (read_size INVALID) would otherwise never become ready, and the
         * fetch-side buffer barrier would wait on it forever (any waiter that
         * is not finalizable keeps the sealed cycle from returning). */
        for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
            dtc_rcy_node_t *sealed_node = &dtc_rcy->rcy_nodes[i];
            sealed_node->recover_done = OG_TRUE;
            sealed_node->read_size[sealed_node->read_buf_read_index] = OG_INVALID_ID32;
            CM_MFENCE;
            sealed_node->checksum_cached_valid = OG_FALSE;
            sealed_node->read_buf_ready[sealed_node->read_buf_read_index] = OG_FALSE;
        }
        if (dtc_rcy->phase == PHASE_ANALYSIS) {
            OG_LOG_RUN_INF("[DTC RCY] analysis read end point[asn(%u)-block_id(%u)-rst_id(%llu)-lfn(%llu)-lsn(%llu)]",
                           rcy_node->analysis_read_end_point.asn, rcy_node->analysis_read_end_point.block_id,
                           (uint64)rcy_node->analysis_read_end_point.rst_id,
                           (uint64)rcy_node->analysis_read_end_point.lfn, rcy_node->analysis_read_end_point.lsn);
        }
        if (dtc_rcy->phase == PHASE_RECOVERY) {
            OG_LOG_RUN_INF("[DTC RCY] recovery read end point[asn(%u)-block_id(%u)-rst_id(%llu)-lfn(%llu)-lsn(%llu)]",
                           rcy_node->recovery_read_end_point.asn, rcy_node->recovery_read_end_point.block_id,
                           (uint64)rcy_node->recovery_read_end_point.rst_id,
                           (uint64)rcy_node->recovery_read_end_point.lfn, rcy_node->recovery_read_end_point.lsn);
        }
        DTC_RCY_FETCH_DIAG_ACCUM(update_batch_us, update_begin);
        return OG_SUCCESS;
    }

    wait_for_read_buf_finish_read(node_id);
    if (rcy_node->read_size[rcy_node->read_buf_read_index] == 0) {
        check_node_read_end(node_id);
        rcy_node->read_size[rcy_node->read_buf_read_index] = OG_INVALID_ID32;
        CM_MFENCE;
        rcy_node->checksum_cached_valid = OG_FALSE;
        rcy_node->read_buf_ready[rcy_node->read_buf_read_index] = OG_FALSE;
        OG_LOG_DEBUG_INF("dtc update batch rcy_node->read_size[rcy_node->read_buf_read_index] == 0 node_id=%u",
                         node_id);
        DTC_RCY_FETCH_DIAG_ACCUM(update_batch_us, update_begin);
        return OG_SUCCESS;
    }
    batch = dtc_rcy_get_curr_batch(dtc_rcy, node_id, rcy_node->read_buf_read_index);
    left_size = dtc_rcy_read_buffer_available(rcy_node);
    if (left_size < sizeof(log_batch_t) || left_size < batch->space_size) {
        rcy_node->read_size[rcy_node->read_buf_read_index] = OG_INVALID_ID32;
        CM_MFENCE;
        rcy_node->checksum_cached_valid = OG_FALSE;
        rcy_node->read_buf_ready[rcy_node->read_buf_read_index] = OG_FALSE;
        rcy_node->read_buf_read_index = (rcy_node->read_buf_read_index + 1) % read_buf_size;
        dtc_rcy_fetch_diag_inc_slot_release();
        OG_LOG_DEBUG_INF("[DTC RCY] dtc update batch left size < sizeof(log_batch_t)"
                         " node_id = %u read_buf_read_index = %u",
                         rcy_node->node_id, rcy_node->read_buf_read_index);
        wait_for_read_buf_finish_read(node_id);
        check_node_read_end(node_id);
    }
    DTC_RCY_FETCH_DIAG_ACCUM(update_batch_us, update_begin);
    return OG_SUCCESS;
}

static void dtc_rcy_release_read_buf(uint32 node_id, const char *reason)
{
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[node_id];
    uint8 read_idx = rcy_node->read_buf_read_index;

    if (!rcy_node->read_buf_ready[read_idx]) {
        return;
    }

    rcy_node->read_size[read_idx] = OG_INVALID_ID32;
    CM_MFENCE;
    rcy_node->checksum_cached_valid = OG_FALSE;
    rcy_node->read_buf_ready[read_idx] = OG_FALSE;
    rcy_node->read_buf_read_index = (read_idx + 1) % read_buf_size;
    dtc_rcy_fetch_diag_inc_slot_release();
    OG_LOG_DEBUG_INF("[DTC RCY] release read buf idx=%u node_id=%u read_idx=%u next_read_idx=%u reason=%s",
                     node_id, rcy_node->node_id, read_idx, rcy_node->read_buf_read_index, reason);
}

static void dtc_rcy_release_read_buf_if_exhausted(uint32 node_id, const char *reason)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[node_id];
    uint8 read_idx = rcy_node->read_buf_read_index;

    if (!rcy_node->read_buf_ready[read_idx]) {
        return;
    }

    uint32 left_size = dtc_rcy_read_buffer_available(rcy_node);
    if (left_size >= sizeof(log_batch_t)) {
        log_batch_t *batch = dtc_rcy_get_curr_batch(dtc_rcy, node_id, read_idx);
        if (batch != NULL && batch->space_size != 0 && left_size >= batch->space_size) {
            return;
        }
    }

    dtc_rcy_release_read_buf(node_id, reason);
}

static status_t find_max_lsn_and_move_point(uint32 idx, uint32 *size_read)
{
    OG_LOG_DEBUG_INF("[DTC RCY] start find max lsn and move point idx=%u size_read=%u", idx, *size_read);
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    log_batch_t *batch = NULL;
    log_batch_t *tmp_batch = dtc_rcy_get_curr_batch(dtc_rcy, idx, rcy_node->read_buf_write_index);
    uint32 write_read_pos = rcy_node->read_pos[rcy_node->read_buf_write_index];
    if (write_read_pos > *size_read) {
        OG_LOG_RUN_ERR("[DTC RCY] invalid write buffer cursor: node=%u read_pos=%u size_read=%u",
                       rcy_node->node_id, write_read_pos, *size_read);
        return OG_ERROR;
    }
    uint32 left_size = *size_read - write_read_pos;
    if (left_size < sizeof(log_batch_t) || tmp_batch == NULL || left_size < tmp_batch->space_size) {
        OG_LOG_DEBUG_INF("[DTC RCY] find max lsn and move point left_size"
                         " < sizeof(log_batch_t) || left_size < tmp_batch->space_size");
        return OG_SUCCESS;
    }
    if (dtc_rcy_validate_batch(tmp_batch, left_size) == OG_FALSE) {
        bool32 invalidated_tail = (bool32)(tmp_batch->head.magic_num == LOG_INVALIDATE_MAGIC_NUMBER);
        if (invalidated_tail) {
            OG_LOG_DEBUG_INF("[DTC RCY] reached invalidated current-file tail, node=%u read_size=%u",
                             rcy_node->node_id, *size_read);
        } else {
            OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[DTC RCY] find max lsn and move point batch is invalid, node=%u read_size=%u "
                "read_point=[%u-%u/%u/%llu]",
                rcy_node->node_id, *size_read,
                dtc_rcy->rcy_log_points[idx].rcy_write_point.rst_id,
                dtc_rcy->rcy_log_points[idx].rcy_write_point.asn,
                dtc_rcy->rcy_log_points[idx].rcy_write_point.block_id,
                (uint64)dtc_rcy->rcy_log_points[idx].rcy_write_point.lfn);
        }
        reform_rcy_node_t *rcy_log_point_bad = &dtc_rcy->rcy_log_points[idx];
        if (dtc_rcy->phase == PHASE_RECOVERY && !dtc_rcy->full_recovery &&
            rcy_log_point_bad->node_id < OG_MAX_INSTANCES &&
            dtc_rcy->rbp_jump_taken[rcy_log_point_bad->node_id]) {
            uint64 invalid_lfn = (uint64)tmp_batch->head.point.lfn;

            if (dtc_rcy->rbp_tail_find_max_invalid_count == 0) {
                dtc_rcy->rbp_tail_find_max_invalid_first_lfn = invalid_lfn;
            }
            dtc_rcy->rbp_tail_find_max_invalid_count++;
            dtc_rcy->rbp_tail_find_max_invalid_bytes += *size_read;
            dtc_rcy->rbp_tail_find_max_invalid_last_lfn = invalid_lfn;
        }
        if (dtc_rcy->ss != NULL) {
            dtc_rcy_rbp_log_root_cause(dtc_rcy->ss, rcy_log_point_bad->node_id, "find_max", "INVALID_BATCH_FIND_MAX",
                &rcy_log_point_bad->rcy_write_point, tmp_batch, NULL, 0,
                rcy_log_point_bad->rcy_write_point.block_id);
        }
        /* the source writer writes only checksum-validated complete batches at source
         * block offsets. A malformed complete batch at this persisted point
         * is therefore corruption, not a cue to scan for a replacement. */
        if (!invalidated_tail && dtc_rcy->ss != NULL && dtc_rcy_standby_replay(dtc_rcy->ss)) {
            return OG_ERROR;
        }
        *size_read = 0;
        return OG_SUCCESS;
    }
    if (!dtc_rcy_batch_matches_read_source(rcy_node, rcy_node->read_buf_write_index, tmp_batch)) {
        const dtc_rcy_source_lineage_t *source = &rcy_node->read_buf_source[rcy_node->read_buf_write_index];
        reform_rcy_node_t *bad_point = &dtc_rcy->rcy_log_points[idx];
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC RCY] reject stale-lineage redo at read cursor: node=%u source=[%u-%u] "
            "batch=[%u-%u/%u/%llu/%llu] write_point=[%u-%u/%u/%llu/%llu] read_size=%u",
            rcy_node->node_id, source->rst_id, source->asn,
            (uint32)tmp_batch->head.point.rst_id, tmp_batch->head.point.asn, tmp_batch->head.point.block_id,
            (uint64)tmp_batch->head.point.lfn, tmp_batch->head.point.lsn, bad_point->rcy_write_point.rst_id,
            bad_point->rcy_write_point.asn, bad_point->rcy_write_point.block_id,
            (uint64)bad_point->rcy_write_point.lfn, bad_point->rcy_write_point.lsn, *size_read);
        if (dtc_rcy->ss != NULL && dtc_rcy_standby_replay(dtc_rcy->ss)) {
            return OG_ERROR;
        }
        *size_read = 0;
        return OG_SUCCESS;
    }
    reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[idx];
    uint32 old_read_pos = rcy_node->read_pos[rcy_node->read_buf_write_index];
    for (;;) {
        write_read_pos = rcy_node->read_pos[rcy_node->read_buf_write_index];
        if (write_read_pos > *size_read) {
            OG_LOG_RUN_ERR("[DTC RCY] invalid write buffer cursor: node=%u read_pos=%u size_read=%u",
                           rcy_node->node_id, write_read_pos, *size_read);
            return OG_ERROR;
        }
        left_size = *size_read - write_read_pos;
        if (left_size < sizeof(log_batch_t) || tmp_batch == NULL || left_size < tmp_batch->space_size) {
            OG_LOG_DEBUG_INF("[DTC RCY] find max lsn and move point left_size "
                             "< sizeof(log_batch_t) || left_size < tmp_batch->space_size");
            break;
        }
        batch = dtc_rcy_get_curr_batch(dtc_rcy, idx, rcy_node->read_buf_write_index);
        {
            uint32 blk_before = rcy_log_point->rcy_write_point.block_id;
            rcy_log_point->rcy_write_point.block_id += batch->space_size / rcy_node->blk_size;
            if (dtc_rcy->ss != NULL) {
                dtc_rcy_rbp_check_cursor_fly_first(dtc_rcy->ss, rcy_log_point->node_id, "find_max",
                    "FIRST_CURSOR_FLY_FIND_MAX", &rcy_log_point->rcy_write_point, batch, blk_before,
                    rcy_log_point->rcy_write_point.block_id);
            }
        }
        rcy_node->read_pos[rcy_node->read_buf_write_index] += batch->space_size;
        write_read_pos = rcy_node->read_pos[rcy_node->read_buf_write_index];
        if (write_read_pos > *size_read) {
            OG_LOG_RUN_ERR("[DTC RCY] invalid write buffer cursor after batch: node=%u read_pos=%u size_read=%u",
                           rcy_node->node_id, write_read_pos, *size_read);
            return OG_ERROR;
        }
        left_size = *size_read - write_read_pos;
        tmp_batch = dtc_rcy_get_curr_batch(dtc_rcy, idx, rcy_node->read_buf_write_index);
        if (left_size < sizeof(log_batch_t) || tmp_batch == NULL || left_size < tmp_batch->space_size) {
            OG_LOG_DEBUG_INF("[DTC RCY] get next batch, find max lsn and move point left_size "
                             "< sizeof(log_batch_t) || left_size < tmp_batch->space_size");
            break;
        }
        if (dtc_rcy_validate_batch(tmp_batch, left_size) == OG_FALSE) {
            OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[DTC RCY] find max lsn and move point batch is invalid, node=%u read_size=%u",
                rcy_node->node_id, *size_read);
            if (dtc_rcy->phase == PHASE_RECOVERY && rcy_log_point->node_id < OG_MAX_INSTANCES &&
                dtc_rcy->rbp_jump_taken[rcy_log_point->node_id]) {
                uint64 invalid_lfn = (uint64)tmp_batch->head.point.lfn;

                if (dtc_rcy->rbp_tail_find_max_invalid_count == 0) {
                    dtc_rcy->rbp_tail_find_max_invalid_first_lfn = invalid_lfn;
                }
                dtc_rcy->rbp_tail_find_max_invalid_count++;
                dtc_rcy->rbp_tail_find_max_invalid_bytes += *size_read;
                dtc_rcy->rbp_tail_find_max_invalid_last_lfn = invalid_lfn;
            }
            break;
        }
        if (!dtc_rcy_batch_matches_read_source(rcy_node, rcy_node->read_buf_write_index, tmp_batch)) {
            const dtc_rcy_source_lineage_t *source = &rcy_node->read_buf_source[rcy_node->read_buf_write_index];
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[DTC RCY] stop find_max at stale-lineage redo: node=%u source=[%u-%u] "
                "batch=[%u-%u/%u/%llu/%llu] last_valid_lfn=%llu write_block=%u read_size=%u",
                rcy_node->node_id, source->rst_id, source->asn,
                (uint32)tmp_batch->head.point.rst_id, tmp_batch->head.point.asn, tmp_batch->head.point.block_id,
                (uint64)tmp_batch->head.point.lfn, tmp_batch->head.point.lsn,
                (uint64)batch->head.point.lfn, rcy_log_point->rcy_write_point.block_id, *size_read);
            break;
        }
    }
    if (batch == NULL) {
        return OG_SUCCESS;
    }
    rcy_node->read_pos[rcy_node->read_buf_write_index] = old_read_pos;
    rcy_log_point->rcy_write_point.lsn = batch->lsn;
    rcy_log_point->rcy_write_point.lfn = batch->head.point.lfn;
    if (cm_dbs_is_enable_dbs() == OG_TRUE) {
        rcy_log_point->rcy_write_point.lsn = batch->lsn;
    }
    OG_LOG_DEBUG_INF("[DTC RCY] finish find max lsn and move point idx=%u size_read=%u lsn=%llu block_id=%u", idx,
                     *size_read, rcy_log_point->lsn, rcy_log_point->rcy_point.block_id);
    return OG_SUCCESS;
}

typedef enum en_dtc_rcy_source_read_kind {
    DTC_RCY_SOURCE_DATA,
    DTC_RCY_SOURCE_WAIT,
    DTC_RCY_SOURCE_NEXT,
    DTC_RCY_SOURCE_END
} dtc_rcy_source_read_kind_t;

typedef struct st_dtc_rcy_source_read_result {
    dtc_rcy_source_read_kind_t kind;
    uint32 size_read;
    log_point_t next_point;
    uint64 owner_epoch;
    uint64 configuration;
} dtc_rcy_source_read_result_t;

/* Interpret an EOF using one source publication. CURRENT/ACTIVE and log_last
 * are projections and cannot authorize a transition during rewind. */
static void dtc_rcy_standby_tail_result(const redo_mb_snapshot_t *view, const log_point_t *point,
    const log_point_t *next, bool32 archive_eof, bool32 archive_next, dtc_rcy_source_read_result_t *result)
{
    const redo_mb_file_t *current = NULL;
    const redo_mb_file_t *successor = NULL;
    for (uint32 i = 0; i < view->file_hwm; i++) {
        const redo_mb_file_t *range = &view->files[i];
        if (!(range->flags & REDO_MB_FILE_READY)) {
            continue;
        }
        if (range->rst_id == point->rst_id && range->asn == point->asn) {
            current = range;
        }
        if (range->rst_id == next->rst_id && range->asn == next->asn) {
            successor = range;
        }
    }
    result->kind = DTC_RCY_SOURCE_WAIT;
    if (view->reuse.prepared || (current == NULL && !archive_eof) ||
        (current != NULL && (point->block_id != current->committed_end ||
        (current->last_lfn != 0 && point->lfn != current->last_lfn)))) {
        return;
    }
    if ((view->flags & REDO_MB_FINAL) && redo_mb_point_compare(point, &view->final_point) >= 0 &&
        point->lfn >= view->final_point.lfn) {
        result->kind = DTC_RCY_SOURCE_END;
        return;
    }
    if (current != NULL && !(current->flags & REDO_MB_FILE_SEALED)) {
        return;
    }
    const log_point_t *end = (view->flags & REDO_MB_CONTINUOUS) ? &view->continuous_end : &view->receive_end;
    if ((successor != NULL && !(successor->flags & REDO_MB_FILE_EMPTY) && successor->valid_begin == 1 &&
        successor->committed_end > successor->valid_begin &&
        redo_mb_point_compare(next, end) <= 0 && end->lfn > point->lfn) || (archive_eof && archive_next)) {
        result->kind = DTC_RCY_SOURCE_NEXT;
        result->next_point = *next;
    }
}

/* Restored archives are outside the online ring. Validate the exact successor
 * header; a leftover archive must not bypass a live online file's EOF. */
static status_t dtc_rcy_standby_archive_next(knl_session_t *session, uint32 idx,
    const log_point_t *point, const log_point_t *next, bool32 *exists)
{
    dtc_rcy_node_t *node = &DTC_RCY_CONTEXT->rcy_nodes[idx];
    char name[OG_FILE_NAME_BUFFER_SIZE] = {0};
    *exists = OG_FALSE;
    if (!arch_get_archived_log_name(session, next->rst_id, next->asn, ARCH_DEFAULT_DEST,
        name, sizeof(name), node->node_id)) {
        arch_set_archive_log_name(session, next->rst_id, next->asn, ARCH_DEFAULT_DEST,
            name, sizeof(name), node->node_id);
    }
    if (!cm_exist_device(arch_get_device_type(name), name)) {
        return OG_SUCCESS;
    }
    log_point_t probe = *next;
    bool8 finish = OG_FALSE;
    OG_RETURN_IFERR(redo_source_enter_read(session, node->node_id, point));
    status_t status = dtc_rcy_load_archfile(session, idx, &node->arch_file, &probe, &finish);
    redo_source_leave_read(session, node->node_id);
    if (status != OG_SUCCESS) {
        return status;
    }
    log_file_head_t *head = &node->arch_file.head;
    *exists = !finish && head->rst_id == next->rst_id && head->asn == next->asn &&
        head->block_size != 0 && head->write_pos > head->block_size;
    return OG_SUCCESS;
}

static void dtc_rcy_restore_resume_proof(dtc_rcy_node_t *node, const log_point_t *cursor,
    const redo_mb_snapshot_t *view)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 id = node->node_id;
    if (!dtc_rcy->standby_async_round || !dtc_rcy->standby_resume_proven[id] ||
        node->recv_generation != 0 || view->reuse.prepared ||
        (view->flags & (REDO_MB_WAIT_REUSE | REDO_MB_REBUILD)) != 0) {
        return;
    }

    const redo_frontier_snapshot_t *round = &dtc_rcy->standby_async_sources;
    const redo_frontier_t *source = &round->sources[id];
    const log_point_t *resume = &dtc_rcy->standby_resume_points[id];
    const log_point_t *end = (view->flags & REDO_MB_CONTINUOUS) ? &view->continuous_end : &view->receive_end;
    if (view->identity.history == round->runtime_id && node->read_runtime_id == round->runtime_id &&
        view->owner_epoch == source->owner_epoch && view->identity.configuration == source->configuration &&
        redo_mb_point_compare(cursor, resume) == 0 && cursor->lfn == resume->lfn && cursor->lsn == resume->lsn &&
        redo_mb_point_compare(end, resume) >= 0 && end->lfn >= resume->lfn &&
        (end->lfn != resume->lfn || end->lsn == resume->lsn)) {
        /* Only restore the applied prefix. Read-ahead belonged to the old ring. */
        dtc_rcy_publish_recv_point(node, view->owner_epoch, resume);
        OG_LOG_DEBUG_INF("[DTC RCY] reused source prefix node=%u lfn=%llu", id, (uint64)resume->lfn);
    }
}

static status_t dtc_rcy_standby_read_source(knl_session_t *session, uint32 idx,
    dtc_rcy_source_read_result_t *result)
{
    dtc_rcy_node_t *node = &DTC_RCY_CONTEXT->rcy_nodes[idx];
    const log_point_t *point = &DTC_RCY_CONTEXT->rcy_log_points[idx].rcy_write_point;
    bool32 read_archive = OG_FALSE;
    result->kind = DTC_RCY_SOURCE_WAIT;
    result->size_read = 0;
    OG_RETURN_IFERR(dtc_rcy_read_node_log(session, idx, &result->size_read, &read_archive));
    redo_mb_snapshot_t *view = malloc(sizeof(*view));
    if (view == NULL) {
        return OG_ERROR;
    }
    bool32 exists = OG_FALSE;
    status_t status = redo_mailbox_load(session, node->node_id, view, &exists);
    if (status == OG_TIMEDOUT || (status == OG_SUCCESS &&
        (!exists || !redo_mailbox_is_visible(session, view)))) {
        result->size_read = 0;
        free(view);
        return OG_SUCCESS;
    }
    if (status != OG_SUCCESS) {
        free(view);
        return status;
    }
    result->owner_epoch = view->owner_epoch;
    result->configuration = view->identity.configuration;
    if (node->read_owner_epoch == view->owner_epoch && node->read_configuration == view->identity.configuration) {
        dtc_rcy_restore_resume_proof(node, point, view);
    }
    if (node->read_owner_epoch != view->owner_epoch ||
        node->read_configuration != view->identity.configuration) {
        result->size_read = 0; /* discard bytes/proofs from a replaced owner */
    } else if (result->size_read != 0) {
        result->kind = DTC_RCY_SOURCE_DATA;
    } else {
        log_point_t next = *point;
        reset_log_t *reset = &session->kernel->db.ctrl.core.resetlogs;
        dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, node->node_id);
        if (point->rst_id < reset->rst_id && point->asn == ctrl->last_asn && point->lfn == ctrl->last_lfn) {
            next.rst_id++;
        }
        next.asn++;
        next.block_id = 1;
        const log_file_head_t *head = &node->arch_file.head;
        bool32 archive_eof = read_archive && node->arch_file.handle != OG_INVALID_HANDLE &&
            head->rst_id == point->rst_id && head->asn == point->asn && head->block_size != 0 &&
            (uint64)point->block_id * head->block_size >= head->write_pos;
        dtc_rcy_standby_tail_result(view, point, &next, archive_eof, OG_FALSE, result);
        if (result->kind == DTC_RCY_SOURCE_WAIT && archive_eof) {
            bool32 archive_next = OG_FALSE;
            status = dtc_rcy_standby_archive_next(session, idx, point, &next, &archive_next);
            if (status == OG_SUCCESS) {
                dtc_rcy_standby_tail_result(view, point, &next, archive_eof, archive_next, result);
            }
        }
    }
    free(view);
    return status;
}

/* Scan complete batches without admitting them a second time. Establish a
 * proof under the current source identity, independently of any older proof. */
static status_t dtc_rcy_standby_validate_prefix(knl_session_t *session, dtc_rcy_node_t *node,
    const log_point_t *end, uint32 size)
{
    char *buf = node->read_buf[node->read_buf_write_index].aligned_buf;
    log_point_t *point = &node->revalidate_point;
    uint32 offset = 0;
    while (point->lfn < end->lfn && size - offset >= sizeof(log_batch_t)) {
        log_batch_t *batch = (log_batch_t *)(buf + offset);
        /* A read buffer may end in the middle of the next complete batch. */
        if (batch->head.magic_num == LOG_MAGIC_NUMBER && batch->space_size > size - offset &&
            batch->space_size <= OG_MAX_BATCH_SIZE && batch->size <= batch->space_size &&
            batch->size >= sizeof(log_batch_t) + sizeof(log_batch_tail_t)) {
            if (offset == 0 && (batch->space_size > node->read_buf[node->read_buf_write_index].buf_size ||
                size < node->read_buf[node->read_buf_write_index].buf_size)) {
                OG_LOG_RUN_ERR("[DTC RCY] unreadable complete source prefix batch, node=%u", node->node_id);
                return OG_ERROR;
            }
            break;
        }
        if (!dtc_rcy_validate_batch(batch, size - offset) || !dtc_rcy_batch_end_valid(batch, node->blk_size) ||
            batch->head.point.rst_id != point->rst_id || batch->head.point.asn != point->asn ||
            batch->head.point.block_id != point->block_id || batch->head.point.lfn != point->lfn + 1 ||
            batch->head.point.lfn > end->lfn) {
            OG_LOG_RUN_ERR("[DTC RCY] discontinuous source prefix during owner revalidation, node=%u "
                           "point=%u-%u/%u/%llu", node->node_id, point->rst_id, point->asn, point->block_id,
                           (uint64)point->lfn);
            return OG_ERROR;
        }
        OG_RETURN_IFERR(rcy_verify_checksum(session, batch));
        log_point_t next = dtc_rcy_make_batch_end_point(batch, node->blk_size);
        if (redo_mb_point_compare(&next, end) > 0 ||
            (next.lfn == end->lfn && next.lsn != end->lsn)) {
            OG_LOG_RUN_ERR("[DTC RCY] source prefix end changed during owner revalidation, node=%u",
                           node->node_id);
            return OG_ERROR;
        }
        *point = next;
        offset += batch->space_size;
    }
    if (offset == 0 && point->lfn < end->lfn && size < sizeof(log_batch_t)) {
        OG_LOG_RUN_ERR("[DTC RCY] incomplete source prefix batch header, node=%u", node->node_id);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

/* Files covering an uncheckpointed prefix cannot be reused. Read their
 * published contiguous ranges through a private cursor, without changing
 * rcy_write_point or publishing a ring slot. */
static status_t dtc_rcy_standby_read_prefix(knl_session_t *session, uint32 idx,
    const dtc_rcy_source_read_result_t *source, uint32 *size)
{
    dtc_rcy_node_t *node = &DTC_RCY_CONTEXT->rcy_nodes[idx];
    log_point_t *point = &node->revalidate_point;
    redo_mb_snapshot_t *view = malloc(sizeof(*view));
    if (view == NULL) {
        return OG_ERROR;
    }
    *size = 0;
    bool32 exists = OG_FALSE;
    status_t status = redo_mailbox_load(session, node->node_id, view, &exists);
    if (status == OG_TIMEDOUT) {
        status = OG_SUCCESS;
        goto done;
    }
    if (status != OG_SUCCESS || !exists || !redo_mailbox_is_visible(session, view) || view->reuse.prepared) {
        goto done;
    }
    if (view->owner_epoch != source->owner_epoch || view->identity.configuration != source->configuration) {
        node->revalidate_generation = 0;
        goto done;
    }
    if (point->block_id == 0) {
        point->block_id = 1;
    }
    const log_point_t *continuous = (view->flags & REDO_MB_CONTINUOUS) ?
        &view->continuous_end : &view->receive_end;
    if (redo_mb_point_compare(point, continuous) > 0 || point->lfn > continuous->lfn) {
        goto done;
    }
    uint32 file_id = OG_INVALID_ID32;
    uint32 limit = 0;
    for (uint32 i = 0; i < view->file_hwm; i++) {
        const redo_mb_file_t *range = &view->files[i];
        if ((range->flags & REDO_MB_FILE_READY) && range->rst_id == point->rst_id && range->asn == point->asn &&
            point->block_id >= range->valid_begin && point->block_id <= range->committed_end) {
            file_id = i;
            limit = range->committed_end;
            break;
        }
    }
    aligned_buf_t *buf = &node->read_buf[node->read_buf_write_index];
    bool32 archive = file_id == OG_INVALID_ID32;
    log_file_t *file = archive ? NULL : &LOGFILE_SET(session, node->node_id)->items[file_id];
    if (archive) {
        /* A checkpoint-to-cursor prefix can span retained archives as well
         * as the online ring. Missing files remain WAIT, never a proof. */
        char name[OG_FILE_NAME_BUFFER_SIZE] = {0};
        if (!arch_get_archived_log_name(session, point->rst_id, point->asn, ARCH_DEFAULT_DEST,
            name, sizeof(name), node->node_id)) {
            arch_set_archive_log_name(session, point->rst_id, point->asn, ARCH_DEFAULT_DEST,
                name, sizeof(name), node->node_id);
        }
        if (!cm_exist_device(arch_get_device_type(name), name)) {
            goto done;
        }
    } else {
        cm_latch_s(&file->latch, session->id, OG_FALSE, NULL);
    }
    status = redo_source_enter_read(session, node->node_id, point);
    if (status == OG_SUCCESS) {
        if (archive) {
            bool8 finish = OG_FALSE;
            log_point_t probe = *point;
            status = dtc_rcy_load_archfile(session, idx, &node->arch_file, &probe, &finish);
            const log_file_head_t *head = &node->arch_file.head;
            if (status == OG_SUCCESS && (finish || head->rst_id != point->rst_id ||
                head->asn != point->asn || head->block_size == 0 ||
                head->write_pos % head->block_size != 0 ||
                head->write_pos / head->block_size > OG_INVALID_ID32)) {
                status = OG_ERROR;
            }
            if (status == OG_SUCCESS) {
                node->blk_size = head->block_size;
                limit = (uint32)(head->write_pos / head->block_size);
            }
        } else {
            if (file_id == view->current_file) {
                errno_t copied = memcpy_sp(buf->aligned_buf, buf->buf_size, view->current_head, REDO_MB_HEAD_SIZE);
                knl_securec_check(copied);
            } else {
                status = dtc_rcy_read_log(session, &node->handle[file_id], file->ctrl->name,
                    0, buf->aligned_buf, buf->buf_size, REDO_MB_HEAD_SIZE, size);
            }
            log_file_head_t *head = (log_file_head_t *)buf->aligned_buf;
            if (status == OG_SUCCESS && (head->rst_id != point->rst_id || head->asn != point->asn ||
                head->block_size == 0 || head->block_size != file->ctrl->block_size)) {
                status = OG_ERROR;
            }
            if (status == OG_SUCCESS) {
                status = log_verify_head_checksum(session, head, file->ctrl->name);
                node->blk_size = head->block_size;
            }
        }
        if (status == OG_SUCCESS) {
            if (point->rst_id == continuous->rst_id && point->asn == continuous->asn) {
                limit = MIN(limit, continuous->block_id);
            }
            if (point->block_id > limit) {
                status = OG_ERROR;
            } else if (point->block_id < limit) {
                int32 *handle = archive ? &node->arch_file.handle : &node->handle[file_id];
                const char *name = archive ? node->arch_file.name : file->ctrl->name;
                status = dtc_rcy_read_log(session, handle, name, (uint64)point->block_id * node->blk_size,
                    buf->aligned_buf, buf->buf_size, (uint64)(limit - point->block_id) * node->blk_size, size);
            } else {
                *size = 0;
            }
        }
        redo_source_leave_read(session, node->node_id);
    }
    if (!archive) {
        cm_unlatch(&file->latch, NULL);
    }
    /* A racing destructive rewind invalidates all progress in this scan. */
    status_t read_status = status;
    status = redo_mailbox_load(session, node->node_id, view, &exists);
    if (status == OG_TIMEDOUT) {
        status = OG_SUCCESS;
        *size = 0;
        goto done;
    }
    if (status != OG_SUCCESS || !exists || view->owner_epoch != source->owner_epoch ||
        view->identity.configuration != source->configuration || view->reuse.prepared) {
        node->revalidate_generation = 0;
        *size = 0;
        if (status == OG_SUCCESS) {
            cm_reset_error();
        }
        goto done;
    }
    status = read_status;
    if (status != OG_SUCCESS) {
        goto done;
    }
    if (point->rst_id == continuous->rst_id && point->asn == continuous->asn) {
        limit = MIN(limit, continuous->block_id);
    }
    if (*size == 0 && point->block_id == limit) {
        log_point_t next = *point;
        reset_log_t *reset = &session->kernel->db.ctrl.core.resetlogs;
        dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, node->node_id);
        if (point->rst_id < reset->rst_id && point->asn == ctrl->last_asn && point->lfn == ctrl->last_lfn) {
            next.rst_id++;
        }
        next.asn++;
        next.block_id = 1;
        dtc_rcy_source_read_result_t tail = {0};
        bool32 archive_next = OG_FALSE;
        dtc_rcy_standby_tail_result(view, point, &next, archive, OG_FALSE, &tail);
        if (archive && tail.kind == DTC_RCY_SOURCE_WAIT) {
            status = dtc_rcy_standby_archive_next(session, idx, point, &next, &archive_next);
            if (status == OG_SUCCESS) {
                dtc_rcy_standby_tail_result(view, point, &next, archive, archive_next, &tail);
            }
        }
        if (tail.kind == DTC_RCY_SOURCE_NEXT) {
            *point = tail.next_point;
        }
    }
done:
    free(view);
    return status;
}

/* A missing, stale or incomplete proof must be rebuilt independently of new
 * DATA: re-read from the checkpoint, using the free ring slot as scratch. Old
 * queued work must drain first, and neither replay nor the live cursor moves.
 * Each call verifies at most one read buffer; a new owner restarts the scan. */
static status_t dtc_rcy_standby_revalidate_prefix(knl_session_t *session, uint32 idx,
    const dtc_rcy_source_read_result_t *source)
{
    dtc_rcy_node_t *node = &DTC_RCY_CONTEXT->rcy_nodes[idx];
    log_point_t *cursor = &DTC_RCY_CONTEXT->rcy_log_points[idx].rcy_write_point;
    log_point_t end = *cursor;
    if (session->killed || session->canceled) {
        return OG_SUCCESS;
    }
    for (uint32 slot = 0; slot < g_instance->kernel.attr.rcy_node_read_buf_size; slot++) {
        if (__atomic_load_n(&node->read_buf_ready[slot], __ATOMIC_ACQUIRE) &&
            node->read_pos[slot] < node->write_pos[slot]) {
            return OG_SUCCESS;
        }
    }
    log_point_t checkpoint = dtc_get_ctrl(session, node->node_id)->rcy_point;
    if (redo_mb_point_compare(&checkpoint, &end) >= 0 && checkpoint.lfn >= end.lfn) {
        /* The durable checkpoint already proves this entire prefix. */
        node->read_owner_epoch = source->owner_epoch;
        node->read_configuration = source->configuration;
        dtc_rcy_publish_recv_point(node, source->owner_epoch, &end);
        node->revalidate_generation = 0;
        return OG_SUCCESS;
    }
    if (node->revalidate_generation != source->owner_epoch ||
        node->revalidate_configuration != source->configuration ||
        redo_mb_point_compare(&node->revalidate_point, &checkpoint) < 0) {
        node->revalidate_generation = source->owner_epoch;
        node->revalidate_configuration = source->configuration;
        node->revalidate_point = checkpoint;
        OG_LOG_RUN_INF("[DTC RCY] revalidate source prefix node=%u owner=%llu from=%llu to=%llu",
                       node->node_id, source->owner_epoch, (uint64)checkpoint.lfn, (uint64)end.lfn);
    }

    uint32 size = 0;
    status_t status = OG_SUCCESS;
    if (redo_mb_point_compare(&node->revalidate_point, &end) != 0 || node->revalidate_point.lsn != end.lsn) {
        status = dtc_rcy_standby_read_prefix(session, idx, source, &size);
    }
    if (status != OG_SUCCESS) {
        checkpoint = dtc_get_ctrl(session, node->node_id)->rcy_point;
        if (redo_mb_point_compare(&node->revalidate_point, &checkpoint) < 0) {
            /* A concurrent checkpoint may raise read_floor/remove old files. */
            node->revalidate_generation = 0;
            cm_reset_error();
            return OG_SUCCESS;
        }
        return status;
    }
    if (size != 0) {
        OG_RETURN_IFERR(dtc_rcy_standby_validate_prefix(session, node, &end, size));
    }
    if (node->revalidate_generation == source->owner_epoch &&
        redo_mb_point_compare(&node->revalidate_point, &end) == 0 && node->revalidate_point.lsn == end.lsn) {
        node->read_owner_epoch = source->owner_epoch;
        node->read_configuration = source->configuration;
        dtc_rcy_publish_recv_point(node, source->owner_epoch, &end);
        node->revalidate_generation = 0;
        OG_LOG_RUN_INF("[DTC RCY] source prefix revalidated node=%u owner=%llu lfn=%llu",
                       node->node_id, source->owner_epoch, (uint64)end.lfn);
    }
    return OG_SUCCESS;
}

/* Proof sufficiency, rather than a particular rewind transition, controls
 * repair. This also covers fresh readers, layout changes and a lagging proof
 * in the same owner epoch. A checkpoint already covering the cursor needs no
 * disk scan; frontier activation accepts that durable evidence directly. */
static bool32 dtc_rcy_standby_prefix_required(knl_session_t *session, uint32 idx,
    const dtc_rcy_source_read_result_t *source, const log_point_t *cursor)
{
    if (source->owner_epoch == 0) {
        return OG_FALSE;
    }
    dtc_rcy_node_t *node = &DTC_RCY_CONTEXT->rcy_nodes[idx];
    log_point_t scanned;
    if (dtc_rcy_read_recv_point(node, source->owner_epoch, source->configuration, &scanned) &&
        redo_mb_point_compare(&scanned, cursor) >= 0 && scanned.lfn >= cursor->lfn &&
        (redo_mb_point_compare(&scanned, cursor) != 0 || scanned.lsn == cursor->lsn)) {
        return OG_FALSE;
    }
    log_point_t checkpoint = dtc_get_ctrl(session, node->node_id)->rcy_point;
    return redo_mb_point_compare(&checkpoint, cursor) < 0 || checkpoint.lfn < cursor->lfn;
}

static status_t dtc_read_standby_node_log(knl_session_t *session, uint32 idx, uint32 *read_size)
{
    dtc_rcy_node_t *node = &DTC_RCY_CONTEXT->rcy_nodes[idx];
    log_point_t *point = &DTC_RCY_CONTEXT->rcy_log_points[idx].rcy_write_point;
    log_point_t original = *point;
    dtc_rcy_source_read_result_t result = {0};
    OG_RETURN_IFERR(dtc_rcy_standby_read_source(session, idx, &result));
    if (result.kind == DTC_RCY_SOURCE_NEXT) {
        uint64 owner = result.owner_epoch;
        uint64 configuration = result.configuration;
        *point = result.next_point;
        /* A NEXT decision is provisional until its data is read in the same
         * owner/configuration. A racing rewind must not strand the cursor. */
        status_t status = dtc_rcy_standby_read_source(session, idx, &result);
        if (status != OG_SUCCESS) {
            *point = original;
            return status;
        }
        if (result.kind != DTC_RCY_SOURCE_DATA || result.owner_epoch != owner ||
            result.configuration != configuration) {
            result.kind = DTC_RCY_SOURCE_WAIT;
            result.size_read = 0;
        }
    }
    bool32 revalidate = dtc_rcy_standby_prefix_required(session, idx, &result, &original);
    if (result.kind != DTC_RCY_SOURCE_DATA || revalidate) {
        *point = original;
        status_t status = OG_SUCCESS;
        if (DTC_RCY_CONTEXT->standby_async_round && (revalidate || result.owner_epoch != 0)) {
            /* A transiently unreadable mailbox must not discard an ongoing scan. */
            __atomic_store_n(&node->prefix_recheck_pending, revalidate, __ATOMIC_RELEASE);
        }
        if (revalidate) {
            status = dtc_rcy_standby_revalidate_prefix(session, idx, &result);
        }
        *read_size = 0;
        node->not_finished[node->read_buf_write_index] = OG_FALSE;
        node->wait_for_stream = result.kind != DTC_RCY_SOURCE_END || revalidate;
        node->read_pos[node->read_buf_write_index] = 0;
        node->write_pos[node->read_buf_write_index] = 0;
        node->pending_recv_valid = OG_FALSE;
        return status;
    }
    *read_size = result.size_read;
    node->not_finished[node->read_buf_write_index] = OG_TRUE;
    node->wait_for_stream = OG_FALSE;
    node->revalidate_generation = 0;
    OG_RETURN_IFERR(find_max_lsn_and_move_point(idx, read_size));
    if (DTC_RCY_CONTEXT->standby_async_round && *read_size == 0) {
        __atomic_store_n(&node->prefix_recheck_pending, OG_FALSE, __ATOMIC_RELEASE);
    }
    /* Archive and online DATA use the same publication rule. The reader
     * publishes this proof only after the corresponding ring slot is ready. */
    node->pending_recv_valid = OG_FALSE;
    if (redo_mb_point_compare(point, &original) > 0 && point->lfn > original.lfn) {
        node->pending_recv_point = *point;
        node->pending_recv_valid = OG_TRUE;
    }
    return OG_SUCCESS;
}

static status_t dtc_read_node_log(dtc_rcy_context_t *dtc_rcy, knl_session_t *session, uint32 node_id, uint32 *read_size)
{
    if (dtc_rcy_standby_file_source(session)) {
        return dtc_read_standby_node_log(session, node_id, read_size);
    }
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[node_id];
    /* Stop reading once the tail of this source has been reached/ended. */
    if (DB_IS_PRIMARY(&session->kernel->db) &&
        !rcy_node->not_finished[rcy_node->read_buf_write_index]) {
        *read_size = 0;
        return OG_SUCCESS;
    }
    // need to read log
    if (dtc_rcy_read_node_log(session, node_id, read_size, NULL) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to load redo log of crashed node=%u", rcy_node->node_id);
        /*
         * Do not panic from the read thread here: the caller (read node log
         * proc) propagates the failure through dtc_rcy->failed /
         * session->canceled and the recovery main loop aborts cleanly with
         * an error instead of dumping a core mid-teardown (observed: the
         * standby crashed a second time with a segfault in
         * dtc_rcy_read_node_log_proc right after the missing-redo abort).
         */
        return OG_ERROR;
    }
    if (*read_size == 0) {
        if (rcy_node->wait_for_stream) {
            rcy_node->not_finished[rcy_node->read_buf_write_index] = OG_FALSE;
            return OG_SUCCESS;
        }
        // try to advance log point to next file
        bool32 not_finished = OG_TRUE;
        dtc_rcy_next_file(session, node_id, &not_finished);

        if (not_finished) {
            // read log again after advancing the log point
            if (dtc_rcy_read_node_log(session, node_id, read_size, NULL) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC RCY] failed to load redo log of instance=%u", rcy_node->node_id);
                return OG_ERROR;
            }
            if (*read_size == 0 && rcy_node->wait_for_stream) {
                rcy_node->not_finished[rcy_node->read_buf_write_index] = OG_FALSE;
                return OG_SUCCESS;
            }
        }
        rcy_node->not_finished[rcy_node->read_buf_write_index] = not_finished;
    }
    if (*read_size != 0) {
        if (find_max_lsn_and_move_point(node_id, read_size) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] invalid complete redo batch at source cursor for node=%u", rcy_node->node_id);
            return OG_ERROR;
        }
        /* Invalid tail data ends this source's redo; do not re-read it. */
        if (DB_IS_PRIMARY(&session->kernel->db) && *read_size == 0) {
            rcy_node->not_finished[rcy_node->read_buf_write_index] = OG_FALSE;
        }
    }
    return OG_SUCCESS;
}

bool32 dtc_log_need_reload(knl_session_t *session, uint32 node_id, bool32 batch_loaded)
{
    lrpl_context_t *lrpl_ctx = &session->kernel->lrpl_ctx;
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    if (DB_IS_PRIMARY(&session->kernel->db) ||
        (dtc_rcy_startup_apply(session) || !dtc_rcy->full_recovery)) {
        lrpl_ctx->redo_is_reload = OG_FALSE;
        return OG_FALSE;
    }
    if (node_id == 0) {
        /*
         * Do NOT reset redo_is_reload here.  dtc_rcy_fetch_log_batch scans
         * node 0 before node 1 on every pass, and the drain-certificate
         * frontier barrier makes it retry the scan with a paced sleep when
         * node 0's batch is gated.  If this branch cleared the flag, node 1
         * would re-arm the one-shot reload break on every pass and its
         * (selectable) batches would never be evaluated: the fetch loop then
         * sleeps in the gated retry forever while both per-node read rings
         * stay full and the standby replay freezes (observed under two-node
         * TPCC load: MRP parked, RFS still STREAMING, read thread spinning
         * on the full ring).  The flag is consumed (cleared) by node 1's own
         * reload branch on the next pass, so keeping it sticky here preserves
         * the one-shot reload semantics.
         */
        return OG_FALSE;
    }
    if (batch_loaded == OG_TRUE) {
        lrpl_ctx->redo_is_reload = OG_FALSE;
        return OG_FALSE;
    }
    // if node 1 is not a new buffer, no need to reload
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[1];
    if (rcy_node->read_pos[rcy_node->read_buf_read_index] != 0) {
        lrpl_ctx->redo_is_reload = OG_FALSE;
        return OG_FALSE;
    }

    OG_LOG_DEBUG_INF("[DTC LRPL] lrpl_ctx->redo_is_reload = %u, node_id = %u", lrpl_ctx->redo_is_reload, node_id);
    if (lrpl_ctx->redo_is_reload) {
        lrpl_ctx->redo_is_reload = OG_FALSE;
        OG_LOG_DEBUG_INF("[DTC LRPL] redo no need reload");
        return OG_FALSE;
    }
    lrpl_ctx->redo_is_reload = OG_TRUE;
    OG_LOG_DEBUG_INF("[DTC LRPL] redo need reload");
    return OG_TRUE;
}

static status_t dtc_rcy_para_wrap_group(dtc_rcy_node_t *rcy_node, log_group_t *group, knl_session_t *session,
                                        log_batch_t **batch_out)
{
    char *buf = rcy_node->read_buf[0].aligned_buf;
    int64 buf_size = rcy_node->read_buf[0].buf_size;
    uint32 gsize = LOG_GROUP_ACTUAL_SIZE(group);
    uint32 space = (uint32)(sizeof(log_batch_t) + sizeof(log_part_t) + gsize);
    log_batch_t *batch;
    log_part_t *part;
    errno_t ret;

    if (buf == NULL || (int64)space > buf_size) {
        OG_LOG_RUN_ERR("[DTC RCY] para wrap group failed size=%u buf=%lld", gsize, buf_size);
        return OG_ERROR;
    }

    ret = memset_sp(buf, (size_t)space, 0, (size_t)space);
    knl_securec_check(ret);
    batch = (log_batch_t *)buf;
    part = (log_part_t *)(buf + sizeof(log_batch_t));
    ret = memcpy_sp(buf + sizeof(log_batch_t) + sizeof(log_part_t), (size_t)gsize, group, (size_t)gsize);
    knl_securec_check(ret);
    part->size = gsize;
    batch->head.magic_num = LOG_MAGIC_NUMBER;
    batch->head.point.rst_id = session->kernel->db.ctrl.core.resetlogs.rst_id;
    batch->head.point.asn = 0;
    batch->head.point.block_id = 0;
    batch->head.point.lfn = group->lsn;
    batch->head.point.lsn = group->lsn;
    batch->lsn = group->lsn;
    batch->scn = 0;
    batch->size = space;
    batch->space_size = space;
    batch->part_count = 1;
    *batch_out = batch;
    return OG_SUCCESS;
}

static status_t dtc_rcy_para_reopen_stream(knl_session_t *session, uint32 node_idx, uint64 lsn)
{
    dtc_rcy_context_t *rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *node = &rcy->rcy_nodes[node_idx];
    para_log_rcy_stream_t *existing = (para_log_rcy_stream_t *)node->para_stream;
    para_log_rcy_stream_t *stream = NULL;

    if (para_log_rcy_stream_reusable(existing, lsn)) {
        if (para_log_rcy_stream_reset(existing) != OG_SUCCESS) {
            return OG_ERROR;
        }
        node->para_peek_ready = OG_FALSE;
        node->recover_done = OG_FALSE;
        OG_LOG_RUN_INF("[DTC RCY][RBP][para] reuse stream node=%u lsn=%llu", node->node_id, lsn);
        return OG_SUCCESS;
    }

    if (existing != NULL) {
        para_log_rcy_stream_close(existing);
        node->para_stream = NULL;
    }
    status_t opened;
    if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
        latch_t *reader = &session->kernel->redo_source_ctx.read_latch[node->node_id];
        cm_latch_s(reader, session->id, OG_FALSE, NULL);
        opened = para_log_rcy_stream_create_bounded(session, node->node_id, lsn, node->handle,
            rcy->para_replay_limit, &node->para_publication, &stream);
        cm_unlatch(reader, NULL);
    } else {
        opened = para_log_rcy_stream_create(session, node->node_id, lsn, node->handle, &stream);
    }
    if (opened != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY][RBP][para] failed to reopen stream node=%u lsn=%llu", node->node_id, lsn);
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[DTC RCY][RBP][para] reopen stream node=%u lsn=%llu", node->node_id, lsn);
    node->para_stream = stream;
    node->para_peek_ready = OG_FALSE;
    node->recover_done = OG_FALSE;
    return OG_SUCCESS;
}

static status_t dtc_rcy_para_rewind_streams(knl_session_t *session)
{
    dtc_rcy_context_t *rcy = DTC_RCY_CONTEXT;
    uint32 i;

    rbp_knl_abort_dtc_read(session);
    dtc_rcy_rbp_disable_planned_nodes(rcy);
    for (i = 0; i < rcy->node_count; i++) {
        reform_rcy_node_t *point = &rcy->rcy_log_points[i];

        point->rcy_point = point->rcy_point_saved;
        point->rcy_write_point = point->rcy_point_saved;
        OG_LOG_RUN_WAR("[DTC RCY][RBP][para] rewind node=%u to rcy_lsn=%llu lfn=%llu", (uint32)point->node_id,
                       point->rcy_point.lsn, (uint64)point->rcy_point.lfn);
        if (point->node_id < OG_MAX_INSTANCES) {
            rcy->rbp_jump_taken[point->node_id] = OG_FALSE;
        }
        if (!ENABLE_PARA_LOG_FLUSH(session) || rcy->phase != PHASE_RECOVERY) {
            continue;
        }
        if (dtc_rcy_para_reopen_stream(session, i, point->rcy_point.lsn) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    rcy->para_rbp_force_redo = OG_FALSE;
    return OG_SUCCESS;
}

static status_t dtc_rcy_para_apply_window(knl_session_t *session)
{
    dtc_rcy_context_t *rcy = DTC_RCY_CONTEXT;

    if (!ENABLE_PARA_LOG_FLUSH(session) || rcy->phase != PHASE_RECOVERY) {
        return OG_SUCCESS;
    }
    /*
     * A failed RBP read must not rewind the stream. Groups already replayed stay applied, and
     * try_delayed aborts the read so the rest of the log continues. Rewind is only for an explicit
     * force-redo, which reopens at the saved checkpoint before any further group is consumed.
     */
    if (rcy->para_rbp_force_redo) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][para] drop window force_redo=%u", (uint32)rcy->para_rbp_force_redo);
        return dtc_rcy_para_rewind_streams(session);
    }
    if (dtc_rcy_try_delayed_rbp_jump(session) != OG_SUCCESS || rcy->para_rbp_force_redo) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][para] delayed jump failed force_redo=%u", (uint32)rcy->para_rbp_force_redo);
        return dtc_rcy_para_rewind_streams(session);
    }
    return OG_SUCCESS;
}

static uint64 g_dtc_rcy_rbp_covered_skip_groups = 0;
static uint64 g_dtc_rcy_rbp_covered_skip_noload = 0;

static bool32 dtc_rcy_para_entry_blocks_rbp_skip(uint8 type)
{
    switch (type) {
        case RD_TX_BEGIN:
        case RD_TX_END:
        case RD_XA_PHASE1:
        case RD_XA_ROLLBACK_PHASE2:
        case RD_LOGIC_OPERATION:
        case RD_LOGIC_REP_ALL_DDL:
        case RD_SPC_CREATE_SPACE:
        case RD_SPC_REMOVE_SPACE:
        case RD_SPC_CREATE_DATAFILE:
        case RD_SPC_REMOVE_DATAFILE:
        case RD_SPC_EXTEND_DATAFILE:
        case RD_SPC_TRUNCATE_DATAFILE:
        case RD_SPC_EXTEND_UNDO_SEGMENTS:
            return OG_TRUE;
        default:
            return OG_FALSE;
    }
}

/* True when the installed RBP image already contains this page's redo at group_lsn. */
static bool32 dtc_rcy_para_page_image_covers(page_id_t page_id, uint64 group_lsn)
{
    rbp_partial_item_t *item = dtc_rcy_rbp_partial_get_item(page_id);
    uint64 image_lsn;

    if (item == NULL || !item->selected_pulled) {
        return OG_FALSE;
    }
    CM_MFENCE;
    image_lsn = item->pulled_lsn;
    return (bool32)(image_lsn != 0 && image_lsn >= group_lsn);
}

/*
 * A parallel group can skip replay when every redo it contains sits inside an entered page,
 * no enter uses ENTER_PAGE_NO_READ, and every entered page already has an RBP image at or past
 * this group's LSN. Transaction and logic records block the skip. The replay cursor advances to
 * this group's LSN one group at a time. It does not move to the RBP window end.
 */
static bool32 dtc_rcy_para_group_covered_by_rbp(knl_session_t *session, log_group_t *group)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 offset = sizeof(log_group_t);
    uint32 actual;
    uint32 depth = 0;
    bool32 saw_page = OG_FALSE;

    if (dtc_rcy->full_recovery || dtc_rcy->phase != PHASE_RECOVERY || !KNL_RECOVERY_WITH_RBP(session->kernel)) {
        return OG_FALSE;
    }
    if (group == NULL || group->lsn == 0) {
        return OG_FALSE;
    }
    actual = LOG_GROUP_ACTUAL_SIZE(group);
    if (actual < sizeof(log_group_t) || actual > OG_MAX_LOG_GROUP_SIZE) {
        return OG_FALSE;
    }
    while (offset < actual) {
        log_entry_t *log = NULL;
        uint32 remain = actual - offset;
        uint32 entry_head = (uint32)(sizeof(uint16) + sizeof(uint8) + sizeof(uint8));

        if (remain < sizeof(log_entry_t)) {
            return OG_FALSE;
        }
        log = (log_entry_t *)((char *)group + offset);
        if (log->size < sizeof(log_entry_t) || (uint32)log->size > remain) {
            return OG_FALSE;
        }
        if (dtc_rcy_para_entry_blocks_rbp_skip(log->type)) {
            return OG_FALSE;
        }
        if (RD_TYPE_IS_ENTER_PAGE(log->type)) {
            rd_enter_page_t *redo = NULL;
            page_id_t page_id;

            if ((uint32)log->size < entry_head + (uint32)sizeof(rd_enter_page_t)) {
                return OG_FALSE;
            }
            redo = (rd_enter_page_t *)log->data;
            /*
             * rd_enter_page does not set is_skip for ENTER_PAGE_NO_READ, so the format body
             * still runs. Keep the whole group on that path.
             */
            if ((redo->options & ENTER_PAGE_NO_READ) != 0) {
                return OG_FALSE;
            }
            page_id = MAKE_PAGID((uint16)redo->file, (uint32)redo->page);
            if (!dtc_rcy_para_page_image_covers(page_id, group->lsn)) {
                return OG_FALSE;
            }
            saw_page = OG_TRUE;
            depth++;
        } else if (RD_TYPE_IS_LEAVE_PAGE(log->type)) {
            if (depth == 0) {
                return OG_FALSE;
            }
            depth--;
        } else if (depth == 0) {
            /* rcy_is_skip replays redo that is outside an entered page. */
            return OG_FALSE;
        }
        offset += log->size;
    }
    return (bool32)(saw_page && depth == 0);
}

/*
 * Structural half of dtc_rcy_para_group_covered_by_rbp. PAGE_ONE means one page, balanced
 * enter/leave, and no blocking record. Image coverage is decided later, when the image exists.
 * Any other shape stays REPLAY_LOAD and replay reads the body.
 */
static void dtc_rcy_para_classify_group(const log_group_t *group, para_log_rcy_idx_ent_t *ent)
{
    uint32 offset = sizeof(log_group_t);
    uint32 actual;
    uint32 depth = 0;
    bool32 saw_page = OG_FALSE;
    uint16 file = 0;
    uint32 page = 0;

    ent->replay_class = PARA_LOG_RCY_REPLAY_LOAD;
    ent->file = 0;
    ent->page = 0;
    ent->reserved = 0;
    if (group == NULL || group->lsn == 0) {
        return;
    }
    actual = LOG_GROUP_ACTUAL_SIZE(group);
    if (actual < sizeof(log_group_t) || actual > OG_MAX_LOG_GROUP_SIZE) {
        return;
    }
    while (offset < actual) {
        log_entry_t *log = NULL;
        uint32 remain = actual - offset;
        uint32 entry_head = (uint32)(sizeof(uint16) + sizeof(uint8) + sizeof(uint8));

        if (remain < sizeof(log_entry_t)) {
            return;
        }
        log = (log_entry_t *)((char *)group + offset);
        if (log->size < sizeof(log_entry_t) || (uint32)log->size > remain) {
            return;
        }
        if (dtc_rcy_para_entry_blocks_rbp_skip(log->type)) {
            return;
        }
        if (RD_TYPE_IS_ENTER_PAGE(log->type)) {
            rd_enter_page_t *redo = NULL;

            if ((uint32)log->size < entry_head + (uint32)sizeof(rd_enter_page_t)) {
                return;
            }
            redo = (rd_enter_page_t *)log->data;
            if ((redo->options & ENTER_PAGE_NO_READ) != 0) {
                return;
            }
            if (saw_page && (file != redo->file || page != redo->page)) {
                return;
            }
            file = redo->file;
            page = redo->page;
            saw_page = OG_TRUE;
            depth++;
        } else if (RD_TYPE_IS_LEAVE_PAGE(log->type)) {
            if (depth == 0) {
                return;
            }
            depth--;
        } else if (depth == 0) {
            return;
        }
        offset += log->size;
    }
    if (saw_page && depth == 0) {
        ent->replay_class = PARA_LOG_RCY_REPLAY_PAGE_ONE;
        ent->file = file;
        ent->page = page;
    }
}

/* Stop a covered-group streak. Returning success with no batch would look like a finished scan. */
static status_t dtc_rcy_para_replay_interrupted(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    if (session->canceled) {
        OG_LOG_RUN_ERR("[DTC RCY] session is canceled, session->id=%u", session->id);
        OG_THROW_ERROR(ERR_OPERATION_CANCELED);
        return OG_ERROR;
    }
    if (session->killed) {
        OG_LOG_RUN_ERR("[DTC RCY] session is killed, session->id=%u", session->id);
        OG_THROW_ERROR(ERR_OPERATION_KILLED);
        return OG_ERROR;
    }
    if (KNL_RECOVERY_WITH_RBP(session->kernel) && rbp_knl_dtc_fallback_required(session)) {
        return OG_ERROR;
    }
    if (DB_IS_PRIMARY(&session->kernel->db) && dtc_rcy->canceled) {
        OG_LOG_RUN_ERR("[DTC RCY] required to cancel this dtc recovery task");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

/* True while a later rcy_point can still enter the window and record rbp_skip_points. */
static bool32 dtc_rcy_para_jump_pending(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 i;

    if (dtc_rcy->full_recovery || !KNL_RECOVERY_WITH_RBP(session->kernel) ||
        !KNL_RBP_ENABLE(session->kernel) || !KNL_RBP_FOR_RECOVERY(session->kernel) ||
        session->kernel->db.recover_for_restore || !KNL_RBP_SAFE(session->kernel)) {
        return OG_FALSE;
    }
    for (i = 0; i < dtc_rcy->node_count; i++) {
        uint32 node_id = (uint32)dtc_rcy->rcy_log_points[i].node_id;
        log_point_t *point = &dtc_rcy->rcy_log_points[i].rcy_point;

        if (node_id >= OG_MAX_INSTANCES || !dtc_rcy->rbp_read_planned[node_id] ||
            dtc_rcy->rbp_jump_taken[node_id] || dtc_rcy->rbp_partial_jump_disabled[node_id]) {
            continue;
        }
        if (dtc_rcy_rbp_point_reach_window_end(point, &dtc_rcy->rbp_rcy_points[node_id])) {
            continue;
        }
        return OG_TRUE;
    }
    return OG_FALSE;
}

static void dtc_rcy_para_note_covered_skip(knl_session_t *session, uint32 winner, uint64 skip_lsn)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    log_point_t skip_point;
    knl_session_t *redo_session = session->kernel->sessions[SESSION_ID_KERNEL];

    skip_point.rst_id = session->kernel->db.ctrl.core.resetlogs.rst_id;
    skip_point.asn = 0;
    skip_point.block_id = 0;
    skip_point.lfn = skip_lsn;
    skip_point.lsn = skip_lsn;
    dtc_rcy->curr_node_idx = (uint8)winner;
    dtc_rcy->curr_node = dtc_rcy->rcy_nodes[winner].node_id;
    dtc_rcy->curr_batch_lsn = skip_lsn;
    dtc_rcy->rcy_log_points[winner].lsn = skip_lsn;
    dtc_rcy->rcy_log_points[winner].rcy_point.lfn = skip_lsn;
    dtc_rcy->rcy_log_points[winner].rcy_point.lsn = skip_lsn;
    dtc_rcy->rcy_nodes[winner].recovery_read_end_point = skip_point;
    if (redo_session != NULL) {
        redo_session->curr_lsn = skip_lsn;
    }
    dtc_update_lsn(session, (atomic_t)skip_lsn);
    g_dtc_rcy_rbp_covered_skip_groups++;
}

/* PAGE_ONE still loads the body unless this page's image already contains the group. */
static bool32 dtc_rcy_para_idx_can_skip(knl_session_t *session, const para_log_rcy_idx_ent_t *ent)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    page_id_t page_id;

    if (dtc_rcy->full_recovery || dtc_rcy->phase != PHASE_RECOVERY || !KNL_RECOVERY_WITH_RBP(session->kernel)) {
        return OG_FALSE;
    }
    if (ent == NULL || ent->replay_class != PARA_LOG_RCY_REPLAY_PAGE_ONE || ent->lsn == 0) {
        return OG_FALSE;
    }
    page_id = MAKE_PAGID(ent->file, ent->page);
    return dtc_rcy_para_page_image_covers(page_id, ent->lsn);
}

static status_t dtc_rcy_fetch_para_group(knl_session_t *session, log_batch_t **batch_out, uint32 *curr_node_idx)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint64 curr_batch_lsn = OG_INVALID_ID64;
    int32 winner = -1;
    log_group_t *winner_group = NULL;
    para_log_rcy_idx_ent_t idx_ent[OG_MAX_INSTANCES];
    int32 idx_writer[OG_MAX_INSTANCES];
    bool32 idx_has[OG_MAX_INSTANCES];
    uint32 i;
    bool32 skipped_any = OG_FALSE;
    bool32 read_fail_handled = OG_FALSE;

    *batch_out = NULL;
    for (;;) {
        /*
         * Record rbp_skip_points from the rcy_point left by the previous group, before this
         * group is consumed. After the jump is published, or the point is already past the
         * window, covered groups no longer call try_delayed. A read failure aborts once.
         */
        if (dtc_rcy->phase == PHASE_RECOVERY) {
            bool32 need_window = OG_FALSE;

            if (skipped_any && dtc_rcy_para_replay_interrupted(session) != OG_SUCCESS) {
                return OG_ERROR;
            }
            if (!skipped_any) {
                need_window = OG_TRUE;
            } else if (rbp_knl_dtc_read_failed(session)) {
                need_window = (bool32)!read_fail_handled;
            } else {
                need_window = dtc_rcy_para_jump_pending(session);
            }
            if (need_window && dtc_rcy_para_apply_window(session) != OG_SUCCESS) {
                return OG_ERROR;
            }
            if (rbp_knl_dtc_read_failed(session)) {
                read_fail_handled = OG_TRUE;
            }
        }
        winner = -1;
        winner_group = NULL;
        curr_batch_lsn = OG_INVALID_ID64;
        for (i = 0; i < dtc_rcy->node_count; i++) {
            dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[i];
            para_log_rcy_stream_t *stream = (para_log_rcy_stream_t *)rcy_node->para_stream;
            para_log_rcy_idx_ent_t ent;
            log_group_t *group = NULL;
            int32 writer = -1;

            idx_has[i] = OG_FALSE;
            if (rcy_node->recover_done) {
                continue;
            }

            if (stream == NULL) {
                rcy_node->recover_done = OG_TRUE;
                continue;
            }

            if (para_log_rcy_stream_peek_idx(stream, &ent, &writer) != OG_SUCCESS) {
                return OG_ERROR;
            }
            if (writer < 0) {
                if (para_log_rcy_stream_peek(stream, &group) != OG_SUCCESS) {
                    return OG_ERROR;
                }
            } else {
                idx_has[i] = OG_TRUE;
                idx_ent[i] = ent;
                idx_writer[i] = writer;
                if (winner < 0 || ent.lsn < curr_batch_lsn) {
                    winner = (int32)i;
                    curr_batch_lsn = ent.lsn;
                }
                continue;
            }

            if (group == NULL) {
                uint32 node_id = (uint32)dtc_rcy->rcy_log_points[i].node_id;
                bool32 jumped = (bool32)(node_id < OG_MAX_INSTANCES && dtc_rcy->rbp_jump_taken[node_id]);
                uint64 analysis_end = rcy_node->analysis_read_end_point.lsn;
                uint64 window_end = (node_id < OG_MAX_INSTANCES) ? dtc_rcy->rbp_rcy_points[node_id].lfn : 0;
                uint64 replayed_end = dtc_rcy->rcy_log_points[i].rcy_point.lsn;
                uint64 end_lsn = para_rbp_clamp_end_lsn(analysis_end, window_end, replayed_end, jumped);

                rcy_node->recover_done = OG_TRUE;
                if (dtc_rcy->phase == PHASE_ANALYSIS) {
                    rcy_node->analysis_read_end_point = dtc_rcy->rcy_log_points[i].rcy_point;
                } else if (jumped && end_lsn == analysis_end && analysis_end < window_end) {
                    OG_LOG_RUN_WAR("[DTC RCY][RBP][para] clamp recovery end node=%u analysis=%llu window=%llu replayed=%llu",
                                   node_id, analysis_end, window_end, replayed_end);
                    rcy_node->recovery_read_end_point = rcy_node->analysis_read_end_point;
                    dtc_rcy->rcy_log_points[i].rcy_point = rcy_node->analysis_read_end_point;
                } else {
                    if (jumped) {
                        OG_LOG_RUN_INF("[DTC RCY][RBP][para] recovery eof node=%u end=%llu window=%llu analysis=%llu",
                                       node_id, replayed_end, window_end, analysis_end);
                    }
                    rcy_node->recovery_read_end_point = dtc_rcy->rcy_log_points[i].rcy_point;
                }

                continue;
            }

            if (winner < 0 || group->lsn < curr_batch_lsn) {
                winner = (int32)i;
                curr_batch_lsn = group->lsn;
                winner_group = group;
            }
        }

        if (winner < 0) {
            return OG_SUCCESS;
        }
        if (idx_has[winner] && dtc_rcy_para_idx_can_skip(session, &idx_ent[winner])) {
            para_log_rcy_stream_skip_idx((para_log_rcy_stream_t *)dtc_rcy->rcy_nodes[winner].para_stream,
                                         idx_writer[winner], idx_ent[winner].lsn);
            dtc_rcy_para_note_covered_skip(session, (uint32)winner, idx_ent[winner].lsn);
            g_dtc_rcy_rbp_covered_skip_noload++;
            skipped_any = OG_TRUE;
            continue;
        }
        if (winner_group == NULL) {
            para_log_rcy_stream_t *stream = (para_log_rcy_stream_t *)dtc_rcy->rcy_nodes[winner].para_stream;

            if (para_log_rcy_stream_peek(stream, &winner_group) != OG_SUCCESS) {
                return OG_ERROR;
            }
            if (winner_group == NULL || !idx_has[winner] || winner_group->lsn != idx_ent[winner].lsn) {
                OG_LOG_RUN_ERR("[DTC RCY][RBP][para] indexed group mismatch node=%u idx_lsn=%llu",
                               dtc_rcy->rcy_nodes[winner].node_id,
                               idx_has[winner] ? idx_ent[winner].lsn : 0);
                return OG_ERROR;
            }
        }
        if (dtc_rcy_para_group_covered_by_rbp(session, winner_group)) {
            para_log_rcy_stream_consume((para_log_rcy_stream_t *)dtc_rcy->rcy_nodes[winner].para_stream);
            dtc_rcy_para_note_covered_skip(session, (uint32)winner, winner_group->lsn);
            skipped_any = OG_TRUE;
            continue;
        }
        break;
    }

    uint64 win_curr_lsn = winner_group->lsn;
    if (dtc_rcy_para_wrap_group(&dtc_rcy->rcy_nodes[winner], winner_group, session, batch_out) != OG_SUCCESS) {
        return OG_ERROR;
    }

    para_log_rcy_stream_consume((para_log_rcy_stream_t *)dtc_rcy->rcy_nodes[winner].para_stream);

    *curr_node_idx = (uint32)winner;
    dtc_rcy->curr_node_idx = (uint8)winner;
    dtc_rcy->curr_node = dtc_rcy->rcy_nodes[winner].node_id;
    dtc_rcy->curr_batch_lsn = win_curr_lsn;
    dtc_rcy->rcy_log_points[winner].lsn = win_curr_lsn;
    dtc_rcy->rcy_log_points[winner].rcy_point.lfn = win_curr_lsn;
    dtc_rcy->rcy_log_points[winner].rcy_point.lsn = win_curr_lsn;
    if (dtc_rcy->phase == PHASE_ANALYSIS) {
        dtc_rcy->rcy_nodes[winner].analysis_read_end_point = (*batch_out)->head.point;
    } else {
        dtc_rcy->rcy_nodes[winner].recovery_read_end_point = (*batch_out)->head.point;
    }

    dtc_print_batch(*batch_out, dtc_rcy->curr_node);
    OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                         "[PARA RCY] dtc fetch winner_node=%u curr_lsn=%llu phase=%u",
                         dtc_rcy->curr_node, win_curr_lsn, (uint32)dtc_rcy->phase);
    return OG_SUCCESS;
}

static bool32 dtc_rcy_can_wait_in_async_round(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    if (!dtc_rcy_continuous_apply(session) || dtc_rcy->cycle_target_reached ||
        dtc_rcy->canceled || g_rc_ctx->status != REFORM_DONE || !dtc_lrpl_can_recover(session) ||
        dtc_failover_active() || dtc_failover_draining() ||
        __atomic_load_n(&lrpl->is_closing, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&lrpl->retry_recovery_lrp, __ATOMIC_ACQUIRE) ||
        (rcy->pp.on && __atomic_load_n(&rcy->pp.pipeline_error, __ATOMIC_ACQUIRE) != OG_SUCCESS) ||
        dtc_rcy_waiting_reuse(session) || dtc_standby_rcy_end(session)) {
        return OG_FALSE;
    }

    dtc_rcy_frontier_ctx_t *frontier = &dtc_rcy->frontier_ctx;
    cm_spin_lock(&frontier->lock, NULL);
    bool32 same_sources = dtc_rcy_frontier_loaded(session, frontier) &&
        dtc_rcy_async_sources_match(session, &frontier->snapshot);
    cm_spin_unlock(&frontier->lock);
    return same_sources;
}

/*
 * Partial RBP prepare advances rcy_log_points[].rcy_point to rbp_rcy_point
 * without advancing this node's ring read_pos. The next buffered batch may
 * still start in the skipped LFN range, so LFN_IS_CONTINUOUS would fail and
 * recover_done would drop the tail redo. Skip valid batches until head.lfn
 * reaches rcy_point.lfn + 1 (same invariant as single-node log_reset_point +
 * rcy_load). Only the ring cursor moves: skipped batches are older than the
 * replayed point and must not replace its physical coordinates.
 */
static void dtc_rcy_rbp_ring_align_skip(knl_session_t *session, uint32 idx, log_batch_t **batch_io,
    uint32 *left_size_io)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[idx];
    reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[idx];
    log_batch_t *batch = *batch_io;
    uint32 left_size = *left_size_io;
    uint8 read_idx = rcy_node->read_buf_read_index;

    for (;;) {
        if (left_size < sizeof(log_batch_t) || batch == NULL || left_size < batch->space_size) {
            break;
        }
        if (dtc_rcy->phase == PHASE_RECOVERY && !dtc_rcy->full_recovery &&
            KNL_RECOVERY_WITH_RBP(session->kernel) &&
            rcy_log_point->node_id < OG_MAX_INSTANCES && dtc_rcy->rbp_jump_taken[rcy_log_point->node_id] &&
            dtc_rcy_validate_batch(batch, left_size) &&
            batch->head.point.lfn < rcy_log_point->rcy_point.lfn + 1) {
            if (!dtc_rcy_batch_matches_read_source(rcy_node, read_idx, batch)) {
                const dtc_rcy_source_lineage_t *source = &rcy_node->read_buf_source[read_idx];
                OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                    "[DTC RCY][RBP][partial] stop ring align at stale-lineage batch node=%u "
                    "head=[%u-%u/%u/%llu/%llu] source=[%u-%u] expect_next_lfn=%llu",
                    rcy_log_point->node_id, (uint32)batch->head.point.rst_id, batch->head.point.asn,
                    batch->head.point.block_id, (uint64)batch->head.point.lfn, batch->head.point.lsn,
                    source->rst_id, source->asn, (uint64)(rcy_log_point->rcy_point.lfn + 1));
                break;
            }
            OG_LOG_RUN_INF(
                "[DTC RCY][RBP][partial] skip buffered batch node=%u head_lfn=%llu expect_next_lfn=%llu "
                "(ring align after RBP JUMP)",
                rcy_log_point->node_id, (uint64)batch->head.point.lfn,
                (uint64)(rcy_log_point->rcy_point.lfn + 1));
            rcy_node->read_pos[read_idx] += batch->space_size;
            rcy_node->curr_file_length += batch->space_size;
            left_size = rcy_node->write_pos[read_idx] - rcy_node->read_pos[read_idx];
            if (left_size < sizeof(log_batch_t)) {
                break;
            }
            batch = dtc_rcy_get_curr_batch(dtc_rcy, idx, read_idx);
            if (batch == NULL || left_size < batch->space_size) {
                break;
            }
            continue;
        }
        break;
    }
    *batch_io = batch;
    *left_size_io = left_size;
}

/* The replay dispatcher is the only producer of reservations. Completion
 * and checkpoint can only free capacity before it submits the next batch. */
static status_t dtc_rcy_fetch_log_batch_impl(knl_session_t *session, log_batch_t **batch_out, uint32 *curr_node_idx)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    bool32 standby_recovery = dtc_rcy_standby_file_source(session) && dtc_rcy->standby_recovery_lrp_targets;
    log_batch_t *batch = NULL;
    bool32 batch_loaded = OG_FALSE;
    dtc_rcy_node_t *rcy_node = NULL;
    reform_rcy_node_t *rcy_log_point = NULL;
    uint64 curr_batch_lsn = OG_INVALID_ID64;
    uint8 curr_node = OG_INVALID_ID8;
    date_t rbp_jump_begin = 0;
    date_t node_scan_begin = 0;
    date_t validate_begin = 0;
    date_t checksum_begin = 0;
    date_t commit_begin = 0;
    date_t lfn_map_begin = 0;
    bool32 retry_rbp_tail = OG_FALSE;
    bool32 retry_fetch = OG_TRUE;
    uint32 admit_mailbox_retries = 0;
    date_t wait_begin = standby_recovery ? cm_monotonic_now() : 0;
    *batch_out = NULL;

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        return dtc_rcy_fetch_para_group(session, batch_out, curr_node_idx);
    }

    if ((standby_recovery || dtc_rcy_standby_reform_baseline(session, dtc_rcy)) &&
        dtc_standby_rcy_end(session)) {
        return (dtc_rcy->failed || dtc_rcy->canceled || session->canceled || session->killed) ?
            OG_ERROR : OG_SUCCESS;
    }

    if (g_dtc_rcy_fetch_diag_active != NULL) {
        g_dtc_rcy_fetch_diag_active->fetch_calls++;
    }

    while (retry_fetch) {
        if (dtc_rcy->full_recovery && dtc_lrpl_uses_reform_owner(session) && DB_IS_OPEN(session) &&
            __atomic_load_n(&session->kernel->lrpl_ctx.is_closing, __ATOMIC_ACQUIRE)) {
            /* Drain only the batches already admitted, then checkpoint through the normal epilogue. */
            dtc_rcy->cycle_target_reached = OG_TRUE;
            CM_MFENCE;
        }
        retry_fetch = OG_FALSE;
        batch = NULL;
        batch_loaded = OG_FALSE;
        curr_batch_lsn = OG_INVALID_ID64;
        retry_rbp_tail = OG_FALSE;
        bool32 gated_batch_pending = OG_FALSE;
        bool32 prefix_recheck_pending = OG_FALSE;
        *batch_out = NULL;

        if (g_dtc_rcy_fetch_diag_active != NULL) {
            rbp_jump_begin = cm_now();
        }
        OG_RETURN_IFERR(dtc_rcy_try_delayed_rbp_jump(session));
        DTC_RCY_FETCH_DIAG_ACCUM(rbp_jump_us, rbp_jump_begin);

        /*
         * Cross-node ordering during a standby catch-up (startup recovery or
         * continuous apply): the min-LSN selection below can only order the
         * batches that are already in the per-node read buffers.  When the
         * source nodes' backlogs are very different in size, one node's read
         * thread can still be filling its buffer while another node's buffer
         * is already ready; selecting the ready node's higher-LSN batch now
         * would replay it before the lagging node's lower-LSN redo is even
         * read, breaking same-page ordering (PCN mismatch / ITL reuse panic).
         * Wait briefly until every non-done source node has a ready buffer
         * before picking a batch.  The drain-certificate frontier gate above
         * only runs once the database is OPEN, so this buffer barrier is what
         * keeps the startup catch-up ordered as well.
         *
         * A sealed cycle must never wait here: sealing parks every reader, so
         * a slot that was released back to its reader (read_size INVALID) can
         * never become ready again.  The per-node dtc_update_batch below then
         * finalizes each node through the sealed branch, which is the only
         * place that can still retire a non-done node after the seal.
         */
        if (dtc_rcy_standby_replay(session) && !dtc_rcy->cycle_target_reached) {
            /* A failed source reader never makes its pending buffer ready.
             * Check before waiting; its session differs from the apply session. */
            if (dtc_rcy->failed || session->canceled || session->killed) {
                return OG_ERROR;
            }
            bool32 all_buffers_ready = OG_TRUE;
            for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
                rcy_node = &dtc_rcy->rcy_nodes[i];
                if (rcy_node->recover_done ||
                    rcy_node->read_buf_ready[rcy_node->read_buf_read_index]) {
                    continue;
                }
                /*
                 * The buffer is not ready yet.  Only wait while the read
                 * thread is actually loading data (read_size INVALID = a read
                 * is in flight).  A stream whose read returned 0 is idle:
                 * nothing is pending, so it must not hold the other nodes
                 * back (otherwise an idle standby spins here forever at full
                 * CPU until the next redo arrives).
                 */
                if (rcy_node->read_size[rcy_node->read_buf_read_index] == 0) {
                    continue;
                }
                all_buffers_ready = OG_FALSE;
                break;
            }
            if (!all_buffers_ready) {
                if (standby_recovery &&
                    cm_monotonic_now() - wait_begin >= OG_DTC_RCY_NODE_READ_BUF_TIMEOUT * MICROSECS_PER_MILLISEC) {
                    OG_LOG_RUN_ERR("[DTC RCY] timed out reading redo below the recovery minimum");
                    return OG_ERROR;
                }
                OG_LOG_DEBUG_INF("[DTC RCY] standby apply waits for all source node read buffers");
                retry_fetch = OG_TRUE;
                cm_sleep(1);
                continue;
            }
        }

        for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
            if (g_dtc_rcy_fetch_diag_active != NULL) {
                g_dtc_rcy_fetch_diag_active->node_scan_iters++;
            }
            if (g_dtc_rcy_fetch_diag_active != NULL) {
                node_scan_begin = cm_now();
            }
            dtc_standby_reset_recovery_stat(session);
            rcy_node = &dtc_rcy->rcy_nodes[i];
            rcy_log_point = &dtc_rcy->rcy_log_points[i];
            if (rcy_node->recover_done) {
                if (standby_recovery &&
                    rcy_log_point->rcy_point.lfn < dtc_rcy_cycle_target(dtc_rcy, i)->lfn) {
                    OG_LOG_RUN_ERR("[DTC RCY] source %u ended below its recovery minimum", rcy_node->node_id);
                    return OG_ERROR;
                }
                OG_LOG_DEBUG_INF("[DTC RCY] dtc fetch log recover done node_id = %u", rcy_node->node_id);
                if (!dtc_rcy->full_recovery && dtc_rcy->phase == PHASE_RECOVERY &&
                    dtc_rcy_verify_analysis_and_recovery_log_point(rcy_node->analysis_read_end_point,
                                                                   rcy_node->recovery_read_end_point) != OG_SUCCESS) {
                    uint32 node_id = (uint32)rcy_log_point->node_id;
                    if (dtc_rcy_rbp_tail_replay_active(session, dtc_rcy) && node_id < OG_MAX_INSTANCES &&
                        dtc_rcy->rbp_jump_taken[node_id]) {
                        DTC_RCY_FETCH_DIAG_ACCUM(node_scan_us, node_scan_begin);
                        continue;
                    }
                    knl_panic_log(
                        0,
                        "[DTC RCY] analysis read end point[asn(%u)-block_id(%u)-rst_id(%llu)-"
                        "lfn(%llu)-lsn(%llu)] is not "
                        "equal recovery read end point[asn(%u)-block_id(%u)-rst_id(%llu)-lfn(%llu)-lsn(%llu)]",
                        rcy_node->analysis_read_end_point.asn, rcy_node->analysis_read_end_point.block_id,
                        (uint64)rcy_node->analysis_read_end_point.rst_id,
                        (uint64)rcy_node->analysis_read_end_point.lfn,
                        rcy_node->analysis_read_end_point.lsn, rcy_node->recovery_read_end_point.asn,
                        rcy_node->recovery_read_end_point.block_id, (uint64)rcy_node->recovery_read_end_point.rst_id,
                        (uint64)rcy_node->recovery_read_end_point.lfn, rcy_node->recovery_read_end_point.lsn);
                }
                DTC_RCY_FETCH_DIAG_ACCUM(node_scan_us, node_scan_begin);
                continue;
            }

            /* Sample before checking the ring. A reader clears this after
             * publishing its first ready slot, so this scan can see either. */
            if (dtc_rcy->standby_async_round && !prefix_recheck_pending) {
                prefix_recheck_pending = __atomic_load_n(&rcy_node->prefix_recheck_pending, __ATOMIC_ACQUIRE);
            }
            // get batch from log buffer
            OG_RETURN_IFERR(dtc_update_batch(session, i));
            if (rcy_node->recover_done == OG_TRUE) {
                OG_LOG_DEBUG_INF("[DTC RCY] read node log proc node is done node_id = %u", i);
                DTC_RCY_FETCH_DIAG_ACCUM(node_scan_us, node_scan_begin);
                continue;
            }
            if (!__atomic_load_n(&rcy_node->read_buf_ready[rcy_node->read_buf_read_index], __ATOMIC_ACQUIRE)) {
                OG_LOG_DEBUG_INF("[DTC RCY] read node log proc node buf not ready node_id = %u", i);
                DTC_RCY_FETCH_DIAG_ACCUM(node_scan_us, node_scan_begin);
                continue;
            }

            batch = dtc_rcy_get_curr_batch(dtc_rcy, i, rcy_node->read_buf_read_index);
            OG_LOG_DEBUG_INF(
                "[DTC RCY] fetch batch from instance %u point [%u-%u/%u/%llu],"
                " head lfn:%llu, batch writepos:%u, readpos:%u, space_size:%u, current lsn:%llu, start lsn:%llu",
                rcy_log_point->node_id, rcy_log_point->rcy_point.rst_id, rcy_log_point->rcy_point.asn,
                rcy_log_point->rcy_point.block_id, (uint64)rcy_log_point->rcy_point.lfn, (uint64)batch->head.point.lfn,
                rcy_node->write_pos[rcy_node->read_buf_read_index], rcy_node->read_pos[rcy_node->read_buf_read_index],
                batch->space_size, rcy_log_point->rcy_point.lsn, rcy_log_point->rcy_point_saved.lsn);
            uint32 left_size = dtc_rcy_read_buffer_available(rcy_node);
            dtc_rcy_rbp_ring_align_skip(session, i, &batch, &left_size);
            if (left_size < sizeof(log_batch_t) || batch == NULL || left_size < batch->space_size) {
                retry_rbp_tail = (bool32)(retry_rbp_tail || (dtc_rcy_rbp_tail_replay_active(session, dtc_rcy) &&
                    rcy_log_point->node_id < OG_MAX_INSTANCES && dtc_rcy->rbp_jump_taken[rcy_log_point->node_id] &&
                    !rcy_node->recover_done &&
                    LOG_LFN_LT(rcy_node->recovery_read_end_point, rcy_node->analysis_read_end_point)));
                OG_LOG_DEBUG_INF("[DTC RCY] recover fetch batch, find max lsn and move point left_size "
                                 "< sizeof(log_batch_t) || left_size < tmp_batch->space_size");
                dtc_rcy_release_read_buf_if_exhausted(i, "rbp skip drained read buffer");
                DTC_RCY_FETCH_DIAG_ACCUM(node_scan_us, node_scan_begin);
                continue;
            }
            if (g_dtc_rcy_fetch_diag_active != NULL) {
                validate_begin = cm_now();
            }
            if (!dtc_rcy_validate_batch(batch, left_size)) {
                DTC_RCY_FETCH_DIAG_ACCUM(validate_us, validate_begin);
                if (g_dtc_rcy_fetch_diag_active != NULL) {
                    g_dtc_rcy_fetch_diag_active->validate_calls++;
                }
                if (!(DB_IS_MAXFIX(session) && cm_dbs_is_enable_dbs())) {
                    dtc_rcy_rbp_log_root_cause(session, rcy_log_point->node_id, "fetch", "INVALID_BATCH_AT_CURSOR",
                        &rcy_log_point->rcy_point, batch, NULL, 0, rcy_log_point->rcy_point.block_id);
                    // Batch is invalid
                    if (dtc_rcy->phase == PHASE_RECOVERY && !dtc_rcy->full_recovery &&
                        rcy_log_point->node_id < OG_MAX_INSTANCES &&
                        dtc_rcy->rbp_jump_taken[rcy_log_point->node_id]) {
                        dtc_rcy->rbp_tail_invalid_cursor_count++;
                    }
                    rcy_node->recover_done = OG_TRUE;
                    OG_LOG_RUN_INF(
                        "[DTC RCY] Invalid batch from instance %u, recovery done with point [%u-%u/%u/%llu],"
                        " head lfn:%llu, batch writepos:%u, readpos:%u, space_size:%u, current lsn:%llu, "
                        "start lsn:%llu",
                        rcy_log_point->node_id, rcy_log_point->rcy_point.rst_id, rcy_log_point->rcy_point.asn,
                        rcy_log_point->rcy_point.block_id, (uint64)rcy_log_point->rcy_point.lfn,
                        (uint64)batch->head.point.lfn, rcy_node->write_pos[rcy_node->read_buf_read_index],
                        rcy_node->read_pos[rcy_node->read_buf_read_index], batch->space_size,
                        rcy_log_point->rcy_point.lsn,
                        rcy_log_point->rcy_point_saved.lsn);
                    dtc_rcy_release_read_buf(i, "invalid batch recovery done");
                    DTC_RCY_FETCH_DIAG_ACCUM(node_scan_us, node_scan_begin);
                    continue;
                }
            } else {
                DTC_RCY_FETCH_DIAG_ACCUM(validate_us, validate_begin);
                if (g_dtc_rcy_fetch_diag_active != NULL) {
                    g_dtc_rcy_fetch_diag_active->validate_calls++;
                }
            }

            if (!LFN_IS_CONTINUOUS(batch->head.point.lfn, rcy_log_point->rcy_point.lfn)) {
                // batch is not continuous
                if (dtc_rcy_standby_replay(session)) {
                    /*
                     * the source writer has already validated this batch's checksum and
                     * source coordinates before writing it.  A valid batch
                     * that is not the next LFN is therefore a real logical
                     * gap; MAXFIX must not turn it into a skippable batch on
                     * the standby replay path.
                     */
                    OG_LOG_RUN_ERR(
                        "[DTC RCY] standby apply found non-continuous redo node=%u point lfn=%llu batch lfn=%llu "
                        "at [%u-%u/%u]; source coordinates or redo are inconsistent. Standby must be re-synced "
                        "(rebuild).",
                        rcy_log_point->node_id, (uint64)rcy_log_point->rcy_point.lfn,
                        (uint64)batch->head.point.lfn, batch->head.point.rst_id, batch->head.point.asn,
                        batch->head.point.block_id);
                    cm_reset_error();
                    OG_THROW_ERROR(ERR_INVALID_BATCH, "non-continuous source LFN");
                    return OG_ERROR;
                } else if (DB_IS_MAXFIX(session)) {
                    OG_LOG_RUN_WAR("[DTC RCY] damage log batch skipped,not continuous batch from instance %u, "
                                   "recovery with point [%u-%u/%u/%llu/%llu],current point [%u-%u/%u/%llu/%llu]",
                                   rcy_log_point->node_id, batch->head.point.rst_id, batch->head.point.asn,
                                   batch->head.point.block_id, (uint64)batch->head.point.lfn, batch->head.point.lsn,
                                   rcy_log_point->rcy_point.rst_id, rcy_log_point->rcy_point.asn,
                                   rcy_log_point->rcy_point.block_id, (uint64)rcy_log_point->rcy_point.lfn,
                                   rcy_log_point->rcy_point.lsn);
                } else {
                    OG_LOG_RUN_INF("[DTC RCY] not continuous batch from instance %u, "
                                   "recovery done with point [%u-%u/%u/%llu/%llu],current point [%u-%u/%u/%llu/%llu]",
                                   rcy_log_point->node_id, batch->head.point.rst_id, batch->head.point.asn,
                                   batch->head.point.block_id, (uint64)batch->head.point.lfn, batch->head.point.lsn,
                                   rcy_log_point->rcy_point.rst_id, rcy_log_point->rcy_point.asn,
                                   rcy_log_point->rcy_point.block_id, (uint64)rcy_log_point->rcy_point.lfn,
                                   rcy_log_point->rcy_point.lsn);
                    CM_ABORT_REASONABLE(!cm_dbs_is_enable_dbs() || session->kernel->db.recover_for_restore,
                                        "[DTC RCY] ABORT INFO: dbstor batch not continuous");
                    rcy_node->recover_done = OG_TRUE;
                    dtc_rcy_release_read_buf(i, "not continuous recovery done");
                    DTC_RCY_FETCH_DIAG_ACCUM(node_scan_us, node_scan_begin);
                    continue;
                }
            }

            if (standby_recovery &&
                batch->head.point.lfn == dtc_rcy_cycle_target(dtc_rcy, i)->lfn) {
                log_point_t end = dtc_rcy_make_batch_end_point(batch, rcy_node->blk_size);
                const log_point_t *target = dtc_rcy_cycle_target(dtc_rcy, i);
                if (redo_mb_point_compare(&end, target) != 0 || end.lsn != target->lsn) {
                    OG_LOG_RUN_ERR("[DTC RCY] source %u redo endpoint differs from the persisted recovery minimum",
                                   rcy_node->node_id);
                    return OG_ERROR;
                }
            }

            /* Only reuse checks for the exact resident candidate in asynchronous standby replay.
             * A publication anywhere in this source conservatively invalidates the cache. */
            uint64 generation = __atomic_load_n(&rcy_node->checksum_generation, __ATOMIC_ACQUIRE);
            uint32 candidate_pos = rcy_node->read_pos[rcy_node->read_buf_read_index];
            bool32 checksum_hit = dtc_rcy->standby_async_round && rcy_node->checksum_cached_valid &&
                rcy_node->checksum_cached_generation == generation &&
                rcy_node->checksum_cached_batch == batch && rcy_node->checksum_cached_pos == candidate_pos;
            if (g_dtc_rcy_fetch_diag_active != NULL) {
                checksum_begin = cm_now();
            }
            status_t checksum_status = checksum_hit ? OG_SUCCESS : rcy_verify_checksum(session, batch);
            if (!checksum_hit) {
                rcy_node->checksum_cached_valid = OG_FALSE;
                if (checksum_status == OG_SUCCESS && dtc_rcy->standby_async_round) {
                    rcy_node->checksum_cached_batch = batch;
                    rcy_node->checksum_cached_pos = candidate_pos;
                    rcy_node->checksum_cached_generation = generation;
                    rcy_node->checksum_cached_valid = OG_TRUE;
                }
            }
            if (checksum_status != OG_SUCCESS) {
                DTC_RCY_FETCH_DIAG_ACCUM(checksum_us, checksum_begin);
                if (g_dtc_rcy_fetch_diag_active != NULL) {
                    if (!checksum_hit) {
                        g_dtc_rcy_fetch_diag_active->checksum_calls++;
                    }
                }
                OG_LOG_RUN_ERR("[DTC RCY] failed to verify log batch checksum of instance %u with rcy point"
                               " [%u-%u/%u%llu], betch_lsn=%llu",
                               rcy_log_point->node_id, rcy_log_point->rcy_point.rst_id, rcy_log_point->rcy_point.asn,
                               rcy_log_point->rcy_point.block_id, (uint64)rcy_log_point->rcy_point.lfn, batch->lsn);
                if (DB_IS_MAXFIX(session)) {
                    OG_RETURN_IFERR(dtc_skip_damage_batch(session, &batch, i));
                    if (rcy_node->recover_done == OG_TRUE) {
                        DTC_RCY_FETCH_DIAG_ACCUM(node_scan_us, node_scan_begin);
                        continue;
                    }
                } else {
                    DTC_RCY_FETCH_DIAG_ACCUM(node_scan_us, node_scan_begin);
                    return OG_ERROR;
                }
            } else {
                DTC_RCY_FETCH_DIAG_ACCUM(checksum_us, checksum_begin);
                if (g_dtc_rcy_fetch_diag_active != NULL) {
                    if (!checksum_hit) {
                        g_dtc_rcy_fetch_diag_active->checksum_calls++;
                    }
                }
            }
            if (dtc_log_need_reload(session, i, batch_loaded)) {
                DTC_RCY_FETCH_DIAG_ACCUM(node_scan_us, node_scan_begin);
                break;
            }

            /* Recovery uses the same source frontier gate as steady replay.
             * Reaching one source's minimum never removes it from ordering. */
            if (dtc_rcy_standby_replay(session) && !cm_dbs_is_enable_dbs()) {
                /*
                 * Drain-certificate LSN barrier.  A batch from node i may be
                 * replayed only after every OTHER source node has received
                 * redo up to at least batch->lsn: otherwise that node's
                 * lower-LSN redo (possibly touching the same page) could
                 * still be un-received / un-read and would be replayed after
                 * this batch, out of LSN order (PCN mismatch panic).  Node
                 * i's OWN frontier is deliberately excluded: its own
                 * received watermark (recv_lsn) by definition sits below the
                 * next batch it is about to replay, so including it would
                 * gate every batch of a lagging node on its own stale
                 * watermark -- the read thread then stops once the ring
                 * fills, the watermark never advances, and the whole standby
                 * replay freezes permanently (observed under two-node TPCC
                 * load: MRP parked while RFS keeps switching files).  Node
                 * i's own ordering is guaranteed by the sequential buffer
                 * scan, so only the other nodes' frontiers matter here.
                 * When every other node is absent/terminal, no frontier
                 * applies and the batch is replayed immediately.
                 *
                 * The gate runs for the whole standby replay, including
                 * startup recovery before the database is OPEN: during
                 * catch-up a source node's read can be temporarily behind
                 * its received watermark; without the gate the other nodes'
                 * redo runs past the un-read tail and replays the same page
                 * out of LSN order (PCN mismatch panic, observed on standby
                 * restart right after a DDL whose redo spans both source
                 * nodes).
                 */
                uint64 other_frontier = dtc_rcy_min_frontier(session, rcy_log_point->node_id);
                if (dtc_rcy->failed) {
                    return OG_ERROR;
                }
                if (batch->lsn > other_frontier) {
                    /*
                     * This batch is held back by the drain-certificate
                     * barrier.  Do not select it (it would block the whole
                     * scan); remember that a barrier wait is required so the
                     * caller does not end the cycle while gated redo is
                     * pending.
                     */
                    gated_batch_pending = OG_TRUE;
                    dtc_rcy_log_standby_frontier_wait(session, rcy_log_point->node_id, batch->lsn,
                                                      other_frontier);
                    OG_LOG_DEBUG_INF(
                        "[DTC RCY] standby apply gated by drain frontier: batch lsn %llu > min other-node "
                        "frontier %llu, node %u",
                        batch->lsn, other_frontier, rcy_log_point->node_id);
                    DTC_RCY_FETCH_DIAG_ACCUM(node_scan_us, node_scan_begin);
                    continue;
                }
            }

            if (batch->lsn < curr_batch_lsn) {
                *curr_node_idx = (uint8)i;
                curr_node = rcy_node->node_id;
                curr_batch_lsn = batch->lsn;
                batch_loaded = OG_TRUE;
                OG_LOG_DEBUG_INF(
                    "[DTC RCY] finish fetch batch from instance %u, recovery point [%u-%u/%u/%llu],"
                    " head lfn:%llu, batch writepos:%u, readpos:%u, space_size:%u, current lsn:%llu, start lsn:%llu",
                    rcy_log_point->node_id, rcy_log_point->rcy_point.rst_id, rcy_log_point->rcy_point.asn,
                    rcy_log_point->rcy_point.block_id, (uint64)rcy_log_point->rcy_point.lfn,
                    (uint64)batch->head.point.lfn,
                    rcy_node->write_pos[rcy_node->read_buf_read_index],
                    rcy_node->read_pos[rcy_node->read_buf_read_index],
                    batch->space_size, rcy_log_point->rcy_point.lsn, rcy_log_point->rcy_point_saved.lsn);
            }
            DTC_RCY_FETCH_DIAG_ACCUM(node_scan_us, node_scan_begin);
        }

        if (retry_fetch) {
            continue;
        }
        if (!batch_loaded && retry_rbp_tail) {
            retry_fetch = OG_TRUE;
        }
        if (!batch_loaded && !gated_batch_pending && prefix_recheck_pending &&
            dtc_rcy_can_wait_in_async_round(session)) {
            /* Keep the readers and their scan cursors while the prefix is
             * being rechecked. An empty ring here is not the end of the round. */
            cm_sleep(10);
            retry_fetch = OG_TRUE;
        }
        if (!batch_loaded && gated_batch_pending) {
            if (dtc_failover_draining() && dtc_rcy_continuous_apply(session)) {
                /* All producers are frozen. Do not invent FINAL or bypass the
                 * ordering gate: seal only the prefix already admitted. The
                 * normal recovery epilogue drains workers and checkpoints it.
                 * A subsequent fresh cycle observes the final frozen targets. */
                dtc_rcy->cycle_target_reached = OG_TRUE;
                CM_MFENCE;
                break;
            }
            if (dtc_rcy_continuous_apply(session) && dtc_rcy_waiting_reuse(session)) {
                break;
            }
            if (dtc_rcy_startup_safe_cut_allowed(session)) {
                dtc_rcy->startup_safe_cut_reached = OG_TRUE;
                dtc_rcy->cycle_target_reached = OG_TRUE;
                CM_MFENCE;
                OG_LOG_RUN_WAR("[DTC RCY] startup reached the globally ordered cut at or beyond the build "
                               "consistency point; source certificates are unavailable, replay the remaining "
                               "tail after OPEN");
                break;
            }
            /*
             * Drain-certificate LSN barrier: some batch is ready but must
             * wait for a lagging source node.  Keep waiting with a paced
             * sleep instead of ending the cycle: ending it would close the
             * read threads before they have scanned all local files (their
             * per-node received watermark is what raises the frontier), and
             * the next cycle would start from the same stalled point.  The
             * frontier advances as soon as the lagging node's redo arrives,
             * so a paced retry is both safe and live.
             */
            cm_sleep(10);
            retry_fetch = OG_TRUE;
        }
        if (!batch_loaded && standby_recovery && !dtc_standby_rcy_end(session)) {
            if (cm_monotonic_now() - wait_begin >=
                (int64)OG_DTC_RCY_NODE_READ_BUF_TIMEOUT * MICROSECS_PER_MILLISEC) {
                OG_LOG_RUN_ERR("[DTC RCY] timed out waiting for ordered redo to cover recovery minima");
                return OG_ERROR;
            }
            retry_fetch = OG_TRUE;
            cm_sleep(10);
        }
        if (!batch_loaded) {
            continue;
        }

        if (g_dtc_rcy_fetch_diag_active != NULL) {
            commit_begin = cm_now();
        }
        rcy_node = &dtc_rcy->rcy_nodes[*curr_node_idx];
        *batch_out = dtc_rcy_get_curr_batch(dtc_rcy, *curr_node_idx, rcy_node->read_buf_read_index);
        dtc_print_batch(*batch_out, curr_node);
        rcy_log_point = &dtc_rcy->rcy_log_points[*curr_node_idx];

        /* A new mailbox lifetime may restart its epoch at 1. Retry if the
         * reader and consumer have observed different mailbox identities. */
        if (dtc_rcy->full_recovery && dtc_rcy_continuous_apply(session) && dtc_rcy_uses_standby_recovery_lrp(session)) {
            const redo_replay_identity_t *identity = &rcy_node->read_buf_identity[rcy_node->read_buf_read_index];
            dtc_rcy_frontier_ctx_t *frontier = &dtc_rcy->frontier_ctx;
            cm_spin_lock(&frontier->lock, NULL);
            const redo_frontier_t *source = &frontier->snapshot.sources[rcy_node->node_id];
            bool32 stale = identity->owner_epoch != 0 && dtc_rcy_frontier_loaded(session, frontier) &&
                (identity->runtime_id != frontier->snapshot.runtime_id || (source->present &&
                (identity->configuration != source->configuration || identity->owner_epoch != source->owner_epoch)));
            cm_spin_unlock(&frontier->lock);
            bool32 async_identity_changed = OG_FALSE;
            if (dtc_rcy->standby_async_round) {
                const redo_frontier_snapshot_t *epoch = &dtc_rcy->standby_async_sources;
                const redo_frontier_t *expected = &epoch->sources[rcy_node->node_id];
                async_identity_changed = identity->runtime_id != epoch->runtime_id ||
                    identity->owner_epoch != expected->owner_epoch ||
                    identity->configuration != expected->configuration;
            }

            log_point_t end = dtc_rcy_make_batch_end_point(*batch_out, rcy_node->blk_size);
            const dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, rcy_node->node_id);
            stale = stale || async_identity_changed;
            status_t status = stale ? OG_EAGAIN : OG_SUCCESS;
            if (!stale && end.lfn > ctrl->lrp_point.lfn) {
                if (identity->owner_epoch == 0) {
                    OG_LOG_RUN_ERR("[DTC RCY] missing redo owner epoch for source %u", rcy_node->node_id);
                    return OG_ERROR;
                }
                /* Record the ordered batch before workers can dirty pages for checkpoint. */
                status = dtc_admit_standby_replay(session, rcy_node->node_id, &end, identity);
            }
            if ((status == OG_EAGAIN || status == OG_TIMEDOUT) && !dtc_rcy->failed && !dtc_rcy->canceled &&
                !session->canceled && !session->killed) {
                if (status == OG_TIMEDOUT && dtc_rcy->standby_async_round &&
                    admit_mailbox_retries < DTC_RCY_ADMIT_MAILBOX_RETRIES &&
                    dtc_rcy_can_wait_in_async_round(session)) {
                    /* Admission released its locks. Select again without consuming this batch. */
                    DTC_RCY_FETCH_DIAG_ACCUM(commit_us, commit_begin);
                    *batch_out = NULL;
                    admit_mailbox_retries++;
                    cm_sleep(DTC_RCY_ADMIT_MAILBOX_WAIT_MS);
                    retry_fetch = OG_TRUE;
                    continue;
                }
                /* The batch was never dispatched. Drain and checkpoint the admitted prefix. */
                __atomic_store_n(&session->kernel->lrpl_ctx.retry_recovery_lrp, OG_TRUE, __ATOMIC_RELEASE);
                dtc_rcy->cycle_target_reached = OG_TRUE;
                CM_MFENCE;
                *batch_out = NULL;
                return OG_SUCCESS;
            }
            OG_RETURN_IFERR(status == OG_TIMEDOUT ? OG_EAGAIN : status);
        }

        dtc_rcy->curr_node_idx = *curr_node_idx;
        dtc_rcy->curr_node = curr_node;
        dtc_rcy->curr_batch_lsn = curr_batch_lsn;
        // move rcy point to log point of read batch
        rcy_log_point->lsn = curr_batch_lsn;
        rcy_log_point->rcy_point.rst_id = (*batch_out)->head.point.rst_id;
        rcy_log_point->rcy_point.asn = (*batch_out)->head.point.asn;
        rcy_log_point->rcy_point.lfn = (*batch_out)->head.point.lfn;
        rcy_log_point->rcy_point.block_id = (*batch_out)->head.point.block_id +
                                            (*batch_out)->space_size / rcy_node->blk_size;

        rcy_node->checksum_cached_valid = OG_FALSE;
        rcy_node->read_pos[rcy_node->read_buf_read_index] += (*batch_out)->space_size;
        rcy_node->curr_file_length += (*batch_out)->space_size;
        rcy_log_point->rcy_point.lsn = curr_batch_lsn;
        OG_LOG_DEBUG_INF("[DTC RCY] fetch batch lfn=%llu lsn=%llu", (uint64)rcy_log_point->rcy_point.lfn,
                         rcy_log_point->rcy_point.lsn);
        if ((*batch_out)->head.point.lfn >= rcy_node->pitr_lfn && rcy_node->ddl_lsn_pitr == OG_INVALID_ID64) {
            rcy_node->ddl_lsn_pitr = dtc_rcy_get_ddl_pitr_lsn(session, curr_batch_lsn);
            OG_LOG_RUN_INF("[DTC RCY] batch lfn %llu, pitr_lfn %llu, rcy ddl lsn pitr[core %llu/curr %llu], node id %u",
                           (uint64)(*batch_out)->head.point.lfn, rcy_node->pitr_lfn,
                           session->kernel->db.ctrl.core.ddl_pitr_lsn, rcy_node->ddl_lsn_pitr, *curr_node_idx);
        }
        if (dtc_rcy->phase == PHASE_ANALYSIS) {
            rcy_node->analysis_read_end_point = (*batch_out)->head.point;
            if (g_dtc_rcy_fetch_diag_active != NULL) {
                lfn_map_begin = cm_now();
            }
            if (dtc_rcy_rbp_record_lfn_point(session, rcy_node->node_id, *batch_out,
                                             &rcy_log_point->rcy_point) != OG_SUCCESS) {
                DTC_RCY_FETCH_DIAG_ACCUM(lfn_map_us, lfn_map_begin);
                DTC_RCY_FETCH_DIAG_ACCUM(commit_us, commit_begin);
                return OG_ERROR;
            }
            DTC_RCY_FETCH_DIAG_ACCUM(lfn_map_us, lfn_map_begin);
        } else if (dtc_rcy->phase == PHASE_RECOVERY) {
            rcy_node->recovery_read_end_point = (*batch_out)->head.point;
        }
        OG_LOG_DEBUG_INF("[DTC RCY] Move log point to [%u-%u/%u/%llu] with read pos %u write pos %u for instance %u,"
                         " curr_batch_lsn=%llu",
                         rcy_log_point->rcy_point.rst_id, rcy_log_point->rcy_point.asn,
                         rcy_log_point->rcy_point.block_id, (uint64)rcy_log_point->rcy_point.lfn,
                         rcy_node->read_pos[rcy_node->read_buf_read_index],
                         rcy_node->write_pos[rcy_node->read_buf_read_index], rcy_node->node_id, curr_batch_lsn);
        DTC_RCY_FETCH_DIAG_ACCUM(commit_us, commit_begin);
        if (g_dtc_rcy_fetch_diag_active != NULL) {
            g_dtc_rcy_fetch_diag_active->fetch_ok++;
        }
    }

    return OG_SUCCESS;
}

static status_t dtc_rcy_fetch_log_batch(knl_session_t *session, log_batch_t **batch_out, uint32 *curr_node_idx)
{
    return dtc_rcy_fetch_log_batch_impl(session, batch_out, curr_node_idx);
}

static bool32 dtc_rcy_rbp_tail_replay_active(knl_session_t *session, dtc_rcy_context_t *dtc_rcy)
{
    return (bool32)(dtc_rcy != NULL && !dtc_rcy->full_recovery && dtc_rcy->phase == PHASE_RECOVERY &&
                    KNL_RECOVERY_WITH_RBP(session->kernel) && KNL_RBP_ENABLE(session->kernel) &&
                    KNL_RBP_FOR_RECOVERY(session->kernel) && !session->kernel->db.recover_for_restore);
}

static status_t dtc_rcy_rbp_check_tail_replay_complete(knl_session_t *session, const char *stage)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    if (!dtc_rcy_rbp_tail_replay_active(session, dtc_rcy)) {
        return OG_SUCCESS;
    }

    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        uint32 node_id = (uint32)dtc_rcy->rcy_log_points[i].node_id;
        dtc_rcy_node_t *node = &dtc_rcy->rcy_nodes[i];

        if (node_id >= OG_MAX_INSTANCES || !dtc_rcy->rbp_jump_taken[node_id]) {
            continue;
        }
        if (dtc_rcy_verify_analysis_and_recovery_log_point(node->analysis_read_end_point,
                                                           node->recovery_read_end_point) == OG_SUCCESS) {
            continue;
        }

        OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] tail replay incomplete before %s: node=%u "
                       "analysis=[%u-%u/%u/%llu/%llu] recovery=[%u-%u/%u/%llu/%llu] "
                       "skip_lfn=%llu rbp_rcy_lfn=%llu recover_done=%u",
                       (stage == NULL) ? "finish" : stage, node_id,
                       node->analysis_read_end_point.rst_id, node->analysis_read_end_point.asn,
                       node->analysis_read_end_point.block_id, (uint64)node->analysis_read_end_point.lfn,
                       node->analysis_read_end_point.lsn, node->recovery_read_end_point.rst_id,
                       node->recovery_read_end_point.asn, node->recovery_read_end_point.block_id,
                       (uint64)node->recovery_read_end_point.lfn, node->recovery_read_end_point.lsn,
                       (uint64)dtc_rcy->rbp_skip_points[node_id].lfn,
                       (uint64)dtc_rcy->rbp_rcy_points[node_id].lfn, (uint32)node->recover_done);
        rbp_knl_mark_dtc_fallback(session, node_id, RBP_READ_RESULT_ERROR,
                                  RBP_DTC_FALLBACK_TAIL_INCOMPLETE);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static uint64 dtc_rcy_get_ddl_lsn_pitr(void)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = NULL;
    rcy_node = &dtc_rcy->rcy_nodes[dtc_rcy->curr_node_idx];
    return rcy_node->ddl_lsn_pitr;
}

static void dtc_convert_scn_to_time(knl_session_t *session, uint64 batch_scn, char *time_str)
{
    timeval_t time_val = { 0 };
    KNL_SCN_TO_TIME(batch_scn, &time_val, DB_INIT_TIME(session));
    time_t scn_time = cm_date2time(cm_timeval2date(time_val));
    text_t fmt_text = { 0 };
    cm_str2text("YYYY-MM-DD HH24:MI:SS", &fmt_text);
    text_t time_text = { 0 };
    time_text.str = time_str;
    time_text.len = 0;
    cm_time2text(scn_time, &fmt_text, &time_text, OG_MAX_TIME_STRLEN);
    return;
}

static void dtc_rcy_pcn_diag_finish_rbp_prepare(knl_session_t *session, uint32 path)
{
    dtc_rcy_context_t *c = DTC_RCY_CONTEXT;
    c->pcn_diag_rbp_prepare = path;
    c->pcn_diag_redo_end_lfn_snapshot = session->kernel->redo_ctx.redo_end_point.lfn;
    c->pcn_diag_rbp_rcy_lfn_snapshot = session->kernel->redo_ctx.rbp_rcy_point.lfn;
    c->pcn_diag_rcy_with_rbp_after_prepare = (uint8)(KNL_RECOVERY_WITH_RBP(session->kernel) ? 1 : 0);
}

void dtc_rcy_log_pcn_mismatch_diag(knl_session_t *session, const char *stage, uint32 log_pcn, uint32 page_pcn,
    log_type_t log_type)
{
    log_context_t *ogx = &session->kernel->redo_ctx;
    const char *ap_str = "unset";
    const char *gp_str = "unset";

    if (!DB_IS_CLUSTER(session)) {
        OG_LOG_RUN_ERR("[PCN-DIAG] stage=%s log_pcn=%u page_pcn=%u log_type=%u curr_lsn=%llu kernel_lfn=%llu "
                       "redo_end_lfn=%llu (single-instance / non-DTC; no dtc_rcy path snapshot)",
                       stage, log_pcn, page_pcn, (uint32)log_type, (uint64)session->curr_lsn,
                       (uint64)ogx->lfn, (uint64)ogx->redo_end_point.lfn);
        return;
    }

    dtc_rcy_context_t *c = DTC_RCY_CONTEXT;
    if (c->pcn_diag_analyze_path == DTC_PCND_ANALYZE_SERIAL_BATCHES) {
        ap_str = "serial_batches";
    } else if (c->pcn_diag_analyze_path == DTC_PCND_ANALYZE_PARAL) {
        ap_str = "paral_analyze";
    }
    if (c->pcn_diag_rbp_prepare == DTC_PCND_RBP_PREP_SKIP_NO_RBP) {
        gp_str = "skip_no_rbp";
    } else if (c->pcn_diag_rbp_prepare == DTC_PCND_RBP_PREP_PARTIAL_UNAVAILABLE) {
        gp_str = "partial_unavailable";
    } else if (c->pcn_diag_rbp_prepare == DTC_PCND_RBP_PREP_PARTIAL_CHECKED) {
        gp_str = "partial_checked";
    }
    OG_LOG_RUN_ERR(
        "[PCN-DIAG] stage=%s log_pcn=%u page_pcn=%u log_type=%u curr_lsn=%llu | "
        "in_progress=%u full_recovery=%u paral_rcy=%u recovery_status=%u phase=%u node_count=%u curr_node=%u "
        "curr_batch_lsn=%llu | analyze_path=%u(%s) rbp_prepare=%u(%s) "
        "rcy_with_rbp_now=%u rcy_with_rbp@prepare=%u rbp_unsafe=%u | snap redo_end_lfn=%llu rbp_rcy_lfn=%llu "
        "kernel_lfn=%llu analysis_lfn=%llu",
        stage, log_pcn, page_pcn, (uint32)log_type, (uint64)session->curr_lsn, (uint32)c->in_progress,
        (uint32)c->full_recovery, (uint32)c->paral_rcy, (uint32)c->recovery_status, (uint32)c->phase, c->node_count,
        (uint32)c->curr_node, (uint64)c->curr_batch_lsn, c->pcn_diag_analyze_path, ap_str,
        c->pcn_diag_rbp_prepare, gp_str,
        (uint32)KNL_RECOVERY_WITH_RBP(session->kernel), (uint32)c->pcn_diag_rcy_with_rbp_after_prepare,
        (uint32)ogx->rbp_aly_result.rbp_unsafe, (uint64)c->pcn_diag_redo_end_lfn_snapshot,
        (uint64)c->pcn_diag_rbp_rcy_lfn_snapshot, (uint64)ogx->lfn, (uint64)ogx->analysis_lfn);
}

status_t dtc_rcy_process_batch(knl_session_t *session, log_batch_t *batch)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    log_cursor_t cursor;
    log_group_t *group = NULL;
    log_context_t *ogx = &session->kernel->redo_ctx;

    rcy_init_log_cursor(&cursor, batch);
    group = log_fetch_group(ogx, &cursor);
    if (group == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY] the group is NULL.");
        return OG_ERROR;
    }
    uint64 batch_start_lsn = group->lsn;
    while (group != NULL) {
        if (dtc_rcy->phase == PHASE_RECOVERY) {
            if (dtc_rcy_set_pitr_end_replay(session->kernel->db.recover_for_restore, group->lsn)) {
                OG_LOG_RUN_INF("[DTC RCY] pcn is invalide, lsn=%llu, rmid=%u, batch_start_lsn=%llu", group->lsn,
                               group->rmid, batch_start_lsn);
                break;
            }
            session->ddl_lsn_pitr = dtc_rcy_get_ddl_lsn_pitr();
            if (rcy_replay_group(session, ogx, group) != OG_SUCCESS) {
                return OG_ERROR;
            }
            OG_LOG_DEBUG_INF("[DTC RCY] before redo replay log group, lsn=%llu, rmid=%u, session->kernel->lsn=%llu",
                             group->lsn, group->rmid, session->kernel->lsn);
            // set kernel lsn after replaying one log group
            // DB_SET_LSN(session->kernel->lsn, group->lsn);
            dtc_update_lsn(session, group->lsn);
            OG_LOG_DEBUG_INF("[DTC RCY] after redo replay log group, lsn=%llu, rmid=%u, session->kernel->lsn=%llu",
                             group->lsn, group->rmid, session->kernel->lsn);
        } else {
            if (dtc_rcy_analyze_group(session, group) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC RCY] failed to analyze redo log group, lsn %llu, rmid=%u", group->lsn,
                               group->rmid);
                return OG_ERROR;
            }

            if (dtc_rcy_check_is_end_restore_recovery()) {
                OG_LOG_RUN_INF("[DTC RCY] pcn is invalide, lsn=%llu, rmid=%u, batch_start_lsn=%llu, batch scn=%llu",
                               group->lsn, group->rmid, batch_start_lsn, batch->scn);
                dtc_rcy->end_lsn_restore_recovery = batch_start_lsn;
                uint64 pitr_scn = session->kernel->rcy_ctx.max_scn;
                if (!ENABLE_PARA_LOG_FLUSH(session) && pitr_scn != OG_INVALID_ID64 && batch->scn < pitr_scn) {
                    char time_str[OG_MAX_TIME_STRLEN] = { 0 };
                    dtc_convert_scn_to_time(session, batch->scn, time_str);
                    OG_LOG_RUN_WAR("[DTC RCY] the end replay batch scn %llu is smaller than pitr scn %llu, "
                                   "replay batch end time: %s",
                                   batch->scn, pitr_scn, time_str);
                }

                break;
            }
        }

        group = log_fetch_group(ogx, &cursor);
    }

    OG_LOG_DEBUG_INF("[DTC RCY] Log batch lfn=%llu, lsn=%llu, point [%u-%u/%u] has been processed for instance=%u",
                     (uint64)batch->head.point.lfn, batch->lsn, batch->head.point.rst_id, batch->head.point.asn,
                     batch->head.point.block_id, dtc_rcy->curr_node);
    return OG_SUCCESS;
}

static status_t dtc_rcy_para_complete_cut(knl_session_t *session)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
        return OG_SUCCESS;
    }
    dtc_rcy_context_t *rcy = DTC_RCY_CONTEXT;
    if (rcy->para_replay_limit == 0 || rcy->para_replay_limit == OG_INVALID_ID64 ||
        rcy->failed || rcy->canceled || session->canceled || session->killed) {
        return OG_ERROR;
    }
    /* A sparse source can have no record at C. Only exhausted bounded indexes,
     * after replay workers drain, prove the entire common interval applied. */
    if (!dtc_rcy_para_cut_exhausted(rcy)) {
        OG_LOG_RUN_ERR("[PARA REPL] incomplete bounded replay cut=%llu", rcy->para_replay_limit);
        return OG_ERROR;
    }
    for (uint32 i = 0; i < rcy->node_count; i++) {
        reform_rcy_node_t *node = &rcy->rcy_log_points[i];
        node->rcy_point.rst_id = session->kernel->db.ctrl.core.resetlogs.rst_id;
        node->rcy_point.asn = node->rcy_point.block_id = 0;
        node->rcy_point.lfn = node->rcy_point.lsn = rcy->para_replay_limit;
        node->lsn = MAX(node->lsn, rcy->para_replay_limit);
        lrpl_publish_dtc_curr_point(session, node->node_id, &node->rcy_point);
    }
    return OG_SUCCESS;
}

static status_t dtc_rcy_para_sync_and_reset(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 i;

    if (!ENABLE_PARA_LOG_FLUSH(session)) {
        return OG_SUCCESS;
    }
    if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
        OG_RETURN_IFERR(dtc_rcy_para_complete_cut(session));
    }

    for (i = 0; i < dtc_rcy->node_count; i++) {
        para_log_rcy_stream_t *stream = (para_log_rcy_stream_t *)dtc_rcy->rcy_nodes[i].para_stream;
        uint64 end = para_log_rcy_stream_recovered_end(stream);
        if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) {
            end = MAX(end, dtc_rcy->para_replay_limit);
        }
        uint64 last_curr_lsn = dtc_rcy->rcy_log_points[i].lsn;
        dtc_rcy->rcy_log_points[i].rcy_point.asn = 0;
        dtc_rcy->rcy_log_points[i].rcy_point.block_id = 0;
        dtc_rcy->rcy_log_points[i].rcy_point.lfn = end;
        dtc_rcy->rcy_log_points[i].rcy_point.lsn = end;
        OG_LOG_RUN_INF("[DTC RCY] para recovered_end node=%u curr_lsn=%llu last_curr=%llu",
                       dtc_rcy->rcy_nodes[i].node_id, end, last_curr_lsn);
        if (para_log_rcy_apply_reset(session, dtc_rcy->rcy_nodes[i].node_id, end, last_curr_lsn,
                                    dtc_rcy->rcy_nodes[i].handle, stream) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

static status_t dtc_recover_check(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    reform_rcy_node_t *rcy_log_point = NULL;
    dtc_node_ctrl_t *ctrl = NULL;
    status_t status = OG_SUCCESS;

    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        rcy_log_point = &dtc_rcy->rcy_log_points[i];
        ctrl = dtc_get_ctrl(session, rcy_log_point->node_id);
        const log_point_t *target = dtc_rcy_cycle_target(dtc_rcy, i);

        OG_LOG_RUN_INF("[DTC RCY] node:%u, recovery real end with file:%u,point:%u,lfn:%llu", rcy_log_point->node_id,
                       rcy_log_point->rcy_point.asn, rcy_log_point->rcy_point.block_id,
                       (uint64)rcy_log_point->rcy_point.lfn);
        OG_LOG_RUN_INF("[DTC RCY] node:%u, current lfn %llu, rcy point lfn %llu, lrp point lfn %llu",
                       rcy_log_point->node_id, (uint64)rcy_log_point->rcy_point.lfn, (uint64)ctrl->rcy_point.lfn,
                       (uint64)target->lfn);

        if (rcy_log_point->rcy_point.lfn >= target->lfn) {
            continue;
        }

        if (ENABLE_PARA_LOG_FLUSH(session)) {
            OG_LOG_RUN_WAR("[DTC RCY] para log skip lrp check node:%u end_lfn=%llu rcy_lfn=%llu lrp_lfn=%llu "
                           "(write-zone eof, not dense commit prefix)",
                           rcy_log_point->node_id, (uint64)rcy_log_point->rcy_point.lfn,
                           (uint64)ctrl->rcy_point.lfn, (uint64)ctrl->lrp_point.lfn);
            continue;
        }
        /*
         * OPEN standby LRPL is a sequence of bounded cycles.  Missing the
         * immutable target in one cycle is retryable even if the owner report
         * changed concurrently; verified holes/checksum failures are rejected
         * earlier by the fetch path.  Never turn ordinary receiver progress or
         * a temporary owner re-registration window into a process abort.
         */
        if (dtc_rcy_continuous_apply(session)) {
            session->kernel->lrpl_ctx.pending_gated_redo = OG_TRUE;
            OG_LOG_RUN_INF("[DTC RCY] recovery cycle source %u ended below fixed target "
                           "[%u-%u/%u/%llu] (rcy [%u-%u/%u/%llu], pending publication %u): retry next cycle",
                           rcy_log_point->node_id,
                           target->rst_id, target->asn, target->block_id, (uint64)target->lfn,
                           rcy_log_point->rcy_point.rst_id, rcy_log_point->rcy_point.asn,
                           rcy_log_point->rcy_point.block_id, (uint64)rcy_log_point->rcy_point.lfn,
                           (uint32)dtc_rcy_source_pending(session, rcy_log_point->node_id));
            continue;
        }

        if (dtc_rcy_standby_startup_apply(session) && dtc_rcy->startup_safe_cut_reached) {
            OG_LOG_RUN_INF("[DTC RCY] startup source %u ended below its mailbox tail at the globally ordered "
                           "safe cut; continue independent startup",
                           rcy_log_point->node_id);
            continue;
        }

        OG_LOG_RUN_ERR("[DTC RCY] failed to check dtc recovery rcy point");
        cm_reset_error();
        OG_THROW_ERROR(ERR_INVALID_RCV_END_POINT, rcy_log_point->rcy_point.asn, rcy_log_point->rcy_point.block_id,
                       target->asn, target->block_id);
        status = OG_ERROR;
    }
    return status;
}

static bool32 dtc_rcy_batch_point_after(log_point_t *next, log_point_t *previous);

static status_t dtc_rcy_update_node_info(knl_session_t *session, reform_rcy_node_t *rcy_log_point)
{
    dtc_node_ctrl_t *ctrl = NULL;

    ctrl = dtc_get_ctrl(session, rcy_log_point->node_id);
    /*
     * Monotonicity must be judged by lfn, not by (rst_id, asn, block_id):
     * after a failover / resetlog the source node renumbers its redo files
     * (asn restarts) while lfn keeps advancing, so an asn-based comparison
     * between the persisted ctrl point and the replayed end point would
     * falsely panic even though replay moved forward (e.g. ctrl [0-7/0/84]
     * vs replayed end [0-1/169/168]).
     */
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;
    database_t *db = &session->kernel->db;
    bool32 per_source = ckpt->per_source_rcy_enabled;
    knl_scn_t curr_scn = DB_CURR_SCN(session);
    bool32 set_lrp = !dtc_rcy_standby_replay(session);
    if (per_source) {
        cm_latch_x(&ckpt->source_rcy_latch, session->id, NULL);
        cm_spin_lock(&db->ctrl_lock, NULL);
        if (!DB_IS_MAXFIX(session) && dtc_rcy_batch_point_after(&ctrl->rcy_point, &rcy_log_point->rcy_point)) {
            cm_spin_unlock(&db->ctrl_lock);
            cm_unlatch(&ckpt->source_rcy_latch, NULL);
            return OG_SUCCESS;
        }
    } else {
        bool32 dual_cluster = db_dual_cluster_enabled(session);
        bool32 physical_regressed = !dual_cluster && !DB_IS_MAXFIX(session) &&
            log_cmp_point(&ctrl->rcy_point, &rcy_log_point->rcy_point) > 0;
        bool32 lfn_regressed = !DB_IS_MAXFIX(session) &&
            ctrl->rcy_point.lfn > rcy_log_point->rcy_point.lfn;
        knl_panic_log(!physical_regressed && !lfn_regressed,
            "[DTC RCY] recovery end point regressed for instance=%u dual=%u "
            "ctrl=[%u-%u/%u/%llu/%llu] end=[%u-%u/%u/%llu/%llu]",
            rcy_log_point->node_id, (uint32)dual_cluster, (uint32)ctrl->rcy_point.rst_id,
            ctrl->rcy_point.asn, ctrl->rcy_point.block_id, (uint64)ctrl->rcy_point.lfn,
            ctrl->rcy_point.lsn, (uint32)rcy_log_point->rcy_point.rst_id, rcy_log_point->rcy_point.asn,
            rcy_log_point->rcy_point.block_id, (uint64)rcy_log_point->rcy_point.lfn,
            rcy_log_point->rcy_point.lsn);
    }
    if (ENABLE_PARA_LOG_FLUSH(session) && rcy_log_point->node_id == session->kernel->id &&
        !ckpt_para_replay_durable(session)) {
        OG_LOG_RUN_WAR("[DTC RCY][PARA] keep rcy=%llu recovered_end=%llu, dirty pages are not durable",
                       ctrl->rcy_point.lsn, rcy_log_point->rcy_point.lsn);
        if (per_source) {
            cm_spin_unlock(&db->ctrl_lock);
            cm_unlatch(&ckpt->source_rcy_latch, NULL);
        }
        return OG_SUCCESS;
    }
    ctrl->rcy_point = rcy_log_point->rcy_point;
    if (set_lrp) {
        ctrl->lrp_point = rcy_log_point->rcy_point;
    }
    ctrl->consistent_lfn = rcy_log_point->rcy_point.lfn;
    /*
     * Persist the replayed SCN: the standby's kernel SCN is advanced while
     * batches are replayed (see dtc_update_standby_cluster_scn), but without
     * saving it here the ctrl keeps the build-time SCN.  After a restart the
     * kernel SCN is reloaded from the ctrl, so catalog rows committed by
     * replayed DDL (created after the build) would appear uncommitted and the
     * dictionary load would silently skip the new tables.  The primary-side
     * checkpoint does the equivalent via ogx->lrp_scn; on the standby the
     * replayed SCN is the correct watermark.
     */
    if (dtc_rcy_standby_replay(session)) {
        ctrl->scn = per_source ? MAX(ctrl->scn, curr_scn) : curr_scn;
    }
    ctrl->lsn = rcy_log_point->lsn;
    ctrl->lfn = rcy_log_point->rcy_point.lfn;
    if (rcy_log_point->node_id == session->kernel->id) {
        session->kernel->ckpt_ctx.lrp_point = ctrl->lrp_point;
    }
    if (per_source) {
        cm_spin_unlock(&db->ctrl_lock);
    }

    OG_LOG_RUN_INF("[DTC RCY] Update ctrl rcy point to [%u-%u/%u/%llu/%llu] for instance %u", ctrl->rcy_point.rst_id,
                   ctrl->rcy_point.asn, ctrl->rcy_point.block_id, (uint64)ctrl->rcy_point.lfn, ctrl->rcy_point.lsn,
                   rcy_log_point->node_id);

    status_t status = dtc_save_ctrl(session, rcy_log_point->node_id);
    if (per_source) {
        cm_unlatch(&ckpt->source_rcy_latch, NULL);
    }
    return status;
}

static status_t dtc_rcy_update_ckpt_log_point(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    reform_rcy_node_t *rcy_log_point = NULL;

    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        rcy_log_point = &dtc_rcy->rcy_log_points[i];
        if (dtc_rcy_update_node_info(session, rcy_log_point) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to update node info");
            return OG_ERROR;
        }
    }
    /* Arm only after every node control point has been saved. */

    return OG_SUCCESS;
}

static void dtc_rcy_update_ckpt_prcy_info(knl_session_t *session)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;

    OG_LOG_RUN_INF("[DTC RCY] save ckpt end point, prcy_trunc_point.asn=%u, prcy_trunc_point.block_id=%u"
                   "prcy_trunc_point.rst_id=%d, prcy_trunc_point.lfn=%llu",
                   g_rc_ctx->prcy_trunc_point.asn, g_rc_ctx->prcy_trunc_point.block_id,
                   g_rc_ctx->prcy_trunc_point.rst_id, (uint64)g_rc_ctx->prcy_trunc_point.lfn);

    cm_spin_lock(&ogx->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    g_rc_ctx->prcy_trunc_point = ogx->queue.trunc_point;
    cm_spin_unlock(&ogx->queue.lock);
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        uint64 lsn = (uint64)cm_atomic_get(&session->kernel->lsn);

        /*
         * Parallel lgwr does not advance queue.trunc_point, and a page pin is
         * its dirty_redo_lsn. kernel lsn here is the redo already generated,
         * including replay. Later dirty pages may stay in the queue.
         */
        para_log_fill_curr_lsn_point((uint32)session->kernel->db.ctrl.core.resetlogs.rst_id, lsn,
                                     &g_rc_ctx->prcy_trunc_point);
        OG_LOG_RUN_INF("[DTC RCY] para prcy snapshot lsn=%llu", lsn);
    }
}

static bool32 ckpt_prcy_flush_check(knl_session_t *session)
{
    if (!DB_IS_CLUSTER(session)) {
        return OG_TRUE;
    }

    if (rc_is_master() == OG_FALSE) {
        return OG_TRUE;
    }
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        if (!ckpt_para_prcy_flushed(session, g_rc_ctx->prcy_trunc_point.lsn)) {
            return OG_FALSE;
        }
    } else if (ogx->queue.first != NULL &&
               log_cmp_point(&ogx->queue.first->trunc_point, &g_rc_ctx->prcy_trunc_point) <= 0) {
        return OG_FALSE;
    }

    OG_LOG_DEBUG_INF("[CKPT] finish checkpoint");
    return OG_TRUE;
}

#define CHECK_INTERVAL 100
status_t dtc_update_ckpt_log_point(void)
{
    OG_RETURN_IFERR(dtc_gbp_recovery_wait_handoff((knl_session_t *)g_rc_ctx->session));
    // wait prcy ckpt finish
    OG_LOG_RUN_INF("[RC][partial start] start waiting prcy ckpt done, session->kernel->lsn=%llu, "
                   "g_rc_ctx->status=%u",
                   ((knl_session_t *)g_rc_ctx->session)->kernel->lsn, g_rc_ctx->status);
    SYNC_POINT_GLOBAL_START(OGRAC_PART_RECOVERY_BEFORE_CKPT_ABORT, NULL, 0);
    SYNC_POINT_GLOBAL_END;
    uint32 loop = 0;
    for (;;) {
        OG_RETVALUE_IFTRUE(rc_reform_cancled(), OG_ERROR);
        if (loop % CHECK_INTERVAL == 0) {
            ckpt_trigger(g_rc_ctx->session, OG_FALSE, CKPT_TRIGGER_INC);
            if (ckpt_prcy_flush_check(g_rc_ctx->session)) {
                break;
            }
        }
        cm_sleep(DTC_REFORM_WAIT_TIME);
        loop++;
    }
    OG_LOG_RUN_INF("[RC][partial start] finish waiting prcy ckpt done, session->kernel->lsn=%llu, "
                   "g_rc_ctx->status=%u",
                   ((knl_session_t *)g_rc_ctx->session)->kernel->lsn, g_rc_ctx->status);

    return dtc_rcy_update_ckpt_log_point(g_rc_ctx->session);
}

static void dtc_rcy_set_num_stat(void)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rcy_set_item_pool_t *pool = dtc_rcy->rcy_set.item_pools;

    while (pool != NULL) {
        for (int64 i = 0; i < pool->hwm; i++) {
            if (pool->items[i].need_replay) {
                dtc_rcy->rcy_stat.last_rcy_set_num++;
            }
        }
        pool = pool->next;
    }
}

static void dtc_rcy_wait_paral_replay_end(knl_session_t *session, bool32 close_workers)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    rcy_wait_replay_complete(session);
    if (close_workers) {
        rcy->rcy_end = OG_TRUE;
    }
}

static bool32 dtc_rcy_pitr_replay_end(knl_session_t *session, rcy_context_t *rcy, log_batch_t *batch)
{
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        return OG_FALSE;
    }

    if (batch->scn <= rcy->max_scn) {
        return OG_FALSE;
    }

    OG_LOG_RUN_INF("[DTC RCY] until time recover done");
    return OG_TRUE;
}

static bool32 dtc_rcy_full_recovery_replay_end(knl_session_t *session, rcy_context_t *rcy, log_batch_t *batch)
{
    /* parallel wrap: batch->lsn and head.point.lsn both use curr_lsn */
    uint64 batch_lsn = ENABLE_PARA_LOG_FLUSH(session) ? batch->head.point.lsn : batch->lsn;

    /*
     * ctrl->lrp_point is the checkpoint marker. Parallel redo is not an LSN
     * prefix: a group with a higher LSN can already be durable on disk.
     * Stopping at that marker drops the tail analysis has already scanned.
     * Crash and failover replay ends at the redo stream. Restore still
     * honors an explicit LRP limit.
     */
    if (ENABLE_PARA_LOG_FLUSH(session) && !session->kernel->db.recover_for_restore) {
        return OG_FALSE;
    }

    if (batch_lsn <= rcy->max_lrp_lsn) {
        return OG_FALSE;
    }

    OG_LOG_RUN_INF("[DTC RCY] until lrp[%llu] full_recover done", batch_lsn);
    return OG_TRUE;
}

/* File/DSS full standby replay advances physical batches by source LFN.
 * Restore/PITR and DBStor keep their existing target/progress semantics. */
static bool32 dtc_rcy_lfn_progress(knl_session_t *session)
{
    return dtc_rcy_standby_replay(session) && DTC_RCY_CONTEXT->full_recovery &&
        !cm_dbs_is_enable_dbs() && !session->kernel->db.recover_for_restore;
}

static uint64 dtc_rcy_next_admission_seq(void)
{
    /* Submission order is independent of physical batch maximum LSNs. */
    return DTC_RCY_CONTEXT->next_admission_seq++;
}

/* Same source/history only. An equal LFN can refine a legacy head cursor to
 * its physical end, but the batch's LSN never determines newer/older. */
static bool32 dtc_rcy_batch_point_after(log_point_t *next, log_point_t *previous)
{
    return next->lfn > previous->lfn ||
        (next->lfn == previous->lfn && log_cmp_point(next, previous) > 0);
}

enum {
    DTC_RCY_BATCH_PENDING = 0,
    DTC_RCY_BATCH_COMPLETE,
    DTC_RCY_BATCH_FAILED
};

static void dtc_rcy_track_completion(uint32 idx)
{
    dtc_rcy_replay_ctx_t *ctx = &DTC_RCY_CONTEXT->replay_ctx;
    cm_spin_lock(&ctx->completion_lock, NULL);
    ctx->completion_next[idx] = OG_INVALID_ID32;
    ctx->completion_state[idx] = DTC_RCY_BATCH_PENDING;
    if (ctx->completion_tail == OG_INVALID_ID32) {
        ctx->completion_head = idx;
    } else {
        ctx->completion_next[ctx->completion_tail] = idx;
    }
    ctx->completion_tail = idx;
    cm_spin_unlock(&ctx->completion_lock);
}

static void dtc_rcy_set_completed_trunc_point(knl_session_t *session, log_point_t *point, uint32 node_id,
    rcy_batch_trace_t *trace, knl_scn_t batch_scn)
{
    if (dtc_rcy_lfn_progress(session) && !KNL_RECOVERY_WITH_RBP(session->kernel)) {
        ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;
        rcy_context_t *rcy = &session->kernel->rcy_ctx;
        cm_spin_lock(&ckpt->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
        log_point_t *applied = &rcy->node_applied_point[node_id];
        if (dtc_rcy_batch_point_after(point, applied)) {
            *applied = *point;
        }
        if (ckpt->per_source_rcy_enabled && trace != NULL && trace->owner_epoch != 0 &&
            trace->owner_epoch == rcy->node_current_owner_epoch[node_id] &&
            trace->configuration == rcy->node_current_configuration[node_id]) {
            rcy_ckpt_progress_t *progress = &rcy->node_ckpt_progress[node_id];
            rcy_ckpt_mark_t *latest = &progress->latest;
            rcy_ckpt_mark_t *previous = latest->valid ? latest : &progress->target;
            if (!previous->valid || dtc_rcy_batch_point_after(point, &previous->point)) {
                latest->point = *point;
                latest->seq = ckpt->queue.enqueue_seq;
                latest->scn = MAX(latest->scn, batch_scn);
                latest->valid = OG_TRUE;
            }
        }
        cm_spin_unlock(&ckpt->queue.lock);
    }
    ckpt_set_trunc_point_slave_role(session, point, node_id);
}

static status_t dtc_rcy_process_batches(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    if (dtc_rcy->phase == PHASE_ANALYSIS) {
        dtc_rcy->pcn_diag_analyze_path = DTC_PCND_ANALYZE_SERIAL_BATCHES;
    }
    log_batch_t *batch = NULL;
    status_t status = OG_SUCCESS;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    timeval_t elapsed_begin;
    uint64 used_time;
    uint64 fetch_log_time = 0;
    uint64 replay_log_time = 0;
    uint32 curr_node_idx = 0;

    OG_LOG_DEBUG_INF("[DTC RCY] process_batches enter: phase=%u full_recovery=%u node_count=%u "
                   "paral_rcy=%u partial_rbp_collecting=%u",
                   (uint32)dtc_rcy->phase, (uint32)dtc_rcy->full_recovery, dtc_rcy->node_count,
                   (uint32)dtc_rcy->paral_rcy, (uint32)dtc_rcy_rbp_partial_collecting(session));

    ELAPSED_BEGIN(elapsed_begin);
    if (dtc_read_all_logs(session) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to load log files");
        return OG_ERROR;
    }
    ELAPSED_END(elapsed_begin, used_time);
    OG_LOG_RUN_INF("[DTC RCY] dtc_read_all_logs used %llu", used_time);

    if (!ENABLE_PARA_LOG_FLUSH(session) &&
        (db_dual_cluster_enabled(session) ? dtc_rcy_start_node_readers() : dtc_rcy_start_legacy_reader()) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to create per-node read log threads");
        return OG_ERROR;
    }

    ELAPSED_BEGIN(elapsed_begin);
    if (dtc_rcy_fetch_log_batch(session, &batch, &curr_node_idx) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to extract log batch");
        (void)dtc_rcy_close_node_readers();
        return OG_ERROR;
    }
    ELAPSED_END(elapsed_begin, fetch_log_time);
    if (batch == NULL) {
        OG_LOG_RUN_WAR("[DTC RCY] process_batches first fetch returned NULL: phase=%u node_count=%u",
                       (uint32)dtc_rcy->phase, dtc_rcy->node_count);
    } else {
        OG_LOG_DEBUG_INF("[DTC RCY] process_batches first batch: phase=%u node_idx=%u node_id=%u "
                       "lfn=%llu lsn=%llu partial_rbp_collecting=%u",
                       (uint32)dtc_rcy->phase, curr_node_idx, dtc_rcy->rcy_nodes[curr_node_idx].node_id,
                       (uint64)batch->head.point.lfn, batch->lsn,
                       (uint32)dtc_rcy_rbp_partial_collecting(session));
    }

    while (batch != NULL) {
        if (session->canceled) {
            OG_THROW_ERROR(ERR_OPERATION_CANCELED);
            status = OG_ERROR;
            break;
        }

        if (session->killed) {
            OG_THROW_ERROR(ERR_OPERATION_KILLED);
            status = OG_ERROR;
            break;
        }

        // check whether need to cancel this task
        if (dtc_rcy->canceled) {
            OG_LOG_RUN_ERR("[DTC RCY] required to cancel this dtc recovery task");
            break;
        }

        if (dtc_rcy_pitr_replay_end(session, rcy, batch)) {
            break;
        }

        if (!dtc_rcy_lfn_progress(session) && dtc_rcy_full_recovery_replay_end(session, rcy, batch)) {
            break;
        }

        if (dtc_rcy->phase == PHASE_RECOVERY) {
            (void)dtc_rcy_next_admission_seq();
        }
        // call batch process function
        ELAPSED_BEGIN(elapsed_begin);
        if (dtc_rcy_process_batch(session, batch) != OG_SUCCESS) {
            status = OG_ERROR;
            ELAPSED_END(elapsed_begin, used_time);
            break;
        }
        ELAPSED_END(elapsed_begin, used_time);
        replay_log_time += used_time;
        // fetch next batch
        ELAPSED_BEGIN(elapsed_begin);
        if (dtc_rcy_check_is_end_restore_recovery()) {
            break;
        }
        if (dtc_rcy_fetch_log_batch(session, &batch, &curr_node_idx) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to extract log batch");
            status = OG_ERROR;
            break;
        }
        ELAPSED_END(elapsed_begin, used_time);
        fetch_log_time += used_time;
    }
    OG_LOG_DEBUG_INF("[DTC RCY] process_batches leave: phase=%u status=%u partial_rbp_collecting=%u "
                   "redo_end_lfn=%llu rbp_aly_lsn=%llu rcy_with_rbp=%u",
                   (uint32)dtc_rcy->phase, (uint32)status, (uint32)dtc_rcy_rbp_partial_collecting(session),
                   (uint64)session->kernel->redo_ctx.redo_end_point.lfn,
                   session->kernel->redo_ctx.rbp_aly_lsn,
                   (uint32)KNL_RECOVERY_WITH_RBP(session->kernel));
    if (dtc_rcy_close_node_readers() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] close read log proc time out");
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[DTC RCY] dtc_rcy_fetch_log_batch used=%llu", fetch_log_time);
    OG_LOG_RUN_INF("[DTC RCY] dtc_rcy_process_batch used=%llu", replay_log_time);
    return status;
}

static void dtc_rcy_atomic_list_init(dtc_rcy_atomic_list *list)
{
    list->begin = 0;
    list->end = 0;
    list->writed_end = 0;
    list->lock = 0;
}

static inline int64 dtc_rcy_atomic_list_count(dtc_rcy_atomic_list *list)
{
    return (int64)(list->writed_end - list->begin);
}

#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
static const char *dtc_rcy_analyze_stage_name(uint32 stage)
{
    switch (stage) {
        case DTC_RCY_ANALYZE_STAGE_MAIN_COPY:
            return "main_copy";
        case DTC_RCY_ANALYZE_STAGE_MAIN_PUSH_USED:
            return "main_push_used";
        case DTC_RCY_ANALYZE_STAGE_MAIN_FETCH_NEXT:
            return "main_fetch_next";
        case DTC_RCY_ANALYZE_STAGE_WORKER_BATCH:
            return "worker_batch";
        case DTC_RCY_ANALYZE_STAGE_WORKER_GROUP:
            return "worker_group";
        default:
            return "idle";
    }
}
#endif

static void dtc_rcy_analyze_diag_reset(void)
{
    g_dtc_rcy_analyze_main_stage = DTC_RCY_ANALYZE_STAGE_IDLE;
    g_dtc_rcy_analyze_main_idx = OG_INVALID_ID32;
    g_dtc_rcy_analyze_main_node = OG_INVALID_ID32;
    g_dtc_rcy_analyze_main_space = 0;
    g_dtc_rcy_analyze_main_lfn = 0;
    g_dtc_rcy_analyze_main_lsn = 0;
    g_dtc_rcy_analyze_main_start = 0;

    for (uint32 i = 0; i < DTC_RCY_ANALYZE_THREAD_CAP; i++) {
        g_dtc_rcy_analyze_worker_stage[i] = DTC_RCY_ANALYZE_STAGE_IDLE;
        g_dtc_rcy_analyze_worker_idx[i] = OG_INVALID_ID32;
        g_dtc_rcy_analyze_worker_node[i] = OG_INVALID_ID32;
        g_dtc_rcy_analyze_worker_space[i] = 0;
        g_dtc_rcy_analyze_worker_rmid[i] = 0;
        g_dtc_rcy_analyze_worker_lfn[i] = 0;
        g_dtc_rcy_analyze_worker_lsn[i] = 0;
        g_dtc_rcy_analyze_worker_group_lsn[i] = 0;
        g_dtc_rcy_analyze_worker_start[i] = 0;
    }
}

static void dtc_rcy_analyze_diag_set_main(uint32 stage, uint32 idx, uint32 node_id, log_batch_t *batch)
{
#if !DTC_RCY_ANALYZE_INFLIGHT_DIAG
    (void)stage;
    (void)idx;
    (void)node_id;
    (void)batch;
    return;
#else
    g_dtc_rcy_analyze_main_stage = stage;
    g_dtc_rcy_analyze_main_idx = idx;
    g_dtc_rcy_analyze_main_node = node_id;
    if (batch != NULL) {
        g_dtc_rcy_analyze_main_lfn = (uint64)batch->head.point.lfn;
        g_dtc_rcy_analyze_main_lsn = batch->lsn;
        g_dtc_rcy_analyze_main_space = batch->space_size;
    } else {
        g_dtc_rcy_analyze_main_lfn = 0;
        g_dtc_rcy_analyze_main_lsn = 0;
        g_dtc_rcy_analyze_main_space = 0;
    }
    g_dtc_rcy_analyze_main_start = cm_now();
#endif
}

static uint32 dtc_rcy_analyze_worker_slot(thread_t *thread)
{
    for (uint32 i = 0; i < DTC_RCY_ANALYZE_THREAD_CAP; i++) {
        if (&DTC_RCY_CONTEXT->analyze_ctx.thread[i] == thread) {
            return i;
        }
    }
    return OG_INVALID_ID32;
}

static void dtc_rcy_analyze_diag_set_worker(uint32 slot, uint32 stage, uint32 idx, uint32 node_id, log_batch_t *batch,
    log_group_t *group)
{
#if !DTC_RCY_ANALYZE_INFLIGHT_DIAG
    (void)slot;
    (void)stage;
    (void)idx;
    (void)node_id;
    (void)batch;
    (void)group;
    return;
#else
    if (slot >= DTC_RCY_ANALYZE_THREAD_CAP) {
        return;
    }

    g_dtc_rcy_analyze_worker_stage[slot] = stage;
    g_dtc_rcy_analyze_worker_idx[slot] = idx;
    g_dtc_rcy_analyze_worker_node[slot] = node_id;
    if (batch != NULL) {
        g_dtc_rcy_analyze_worker_lfn[slot] = (uint64)batch->head.point.lfn;
        g_dtc_rcy_analyze_worker_lsn[slot] = batch->lsn;
        g_dtc_rcy_analyze_worker_space[slot] = batch->space_size;
    } else {
        g_dtc_rcy_analyze_worker_lfn[slot] = 0;
        g_dtc_rcy_analyze_worker_lsn[slot] = 0;
        g_dtc_rcy_analyze_worker_space[slot] = 0;
    }
    if (group != NULL) {
        g_dtc_rcy_analyze_worker_group_lsn[slot] = group->lsn;
        g_dtc_rcy_analyze_worker_rmid[slot] = group->rmid;
    } else {
        g_dtc_rcy_analyze_worker_group_lsn[slot] = 0;
        g_dtc_rcy_analyze_worker_rmid[slot] = 0;
    }
    g_dtc_rcy_analyze_worker_start[slot] = cm_now();
#endif
}

#if DTC_RCY_ANALYZE_HOT_DIAG
static void dtc_rcy_analyze_diag_set_worker_group(uint32 slot, log_group_t *group)
{
    if (slot >= DTC_RCY_ANALYZE_THREAD_CAP || group == NULL) {
        return;
    }
    g_dtc_rcy_analyze_worker_stage[slot] = DTC_RCY_ANALYZE_STAGE_WORKER_GROUP;
    g_dtc_rcy_analyze_worker_group_lsn[slot] = group->lsn;
    g_dtc_rcy_analyze_worker_rmid[slot] = group->rmid;
}
#endif

static void dtc_rcy_analyze_diag_clear_worker(uint32 slot)
{
#if !DTC_RCY_ANALYZE_INFLIGHT_DIAG
    (void)slot;
    return;
#else
    if (slot >= DTC_RCY_ANALYZE_THREAD_CAP) {
        return;
    }
    g_dtc_rcy_analyze_worker_stage[slot] = DTC_RCY_ANALYZE_STAGE_IDLE;
    g_dtc_rcy_analyze_worker_idx[slot] = OG_INVALID_ID32;
    g_dtc_rcy_analyze_worker_node[slot] = OG_INVALID_ID32;
    g_dtc_rcy_analyze_worker_space[slot] = 0;
    g_dtc_rcy_analyze_worker_rmid[slot] = 0;
    g_dtc_rcy_analyze_worker_lfn[slot] = 0;
    g_dtc_rcy_analyze_worker_lsn[slot] = 0;
    g_dtc_rcy_analyze_worker_group_lsn[slot] = 0;
    g_dtc_rcy_analyze_worker_start[slot] = 0;
#endif
}

#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
static void dtc_rcy_log_analyze_inflight(void)
{
    date_t now = cm_now();
    uint32 stage = g_dtc_rcy_analyze_main_stage;
    bool32 found = OG_FALSE;
    if (stage != DTC_RCY_ANALYZE_STAGE_IDLE) {
        uint64 elapsed = (g_dtc_rcy_analyze_main_start == 0) ? 0 :
            (uint64)(now - g_dtc_rcy_analyze_main_start);
        found = OG_TRUE;
        OG_LOG_RUN_WAR("[DTC RCY][analysis diag] inflight main: stage=%s idx=%u node_id=%u lfn=%llu "
                       "lsn=%llu space=%u elapsed_us=%llu",
                       dtc_rcy_analyze_stage_name(stage), g_dtc_rcy_analyze_main_idx,
                       g_dtc_rcy_analyze_main_node, g_dtc_rcy_analyze_main_lfn,
                       g_dtc_rcy_analyze_main_lsn, g_dtc_rcy_analyze_main_space, elapsed);
    }

    for (uint32 i = 0; i < DTC_RCY_ANALYZE_THREAD_CAP; i++) {
        stage = g_dtc_rcy_analyze_worker_stage[i];
        if (stage == DTC_RCY_ANALYZE_STAGE_IDLE) {
            continue;
        }
        uint64 elapsed = (g_dtc_rcy_analyze_worker_start[i] == 0) ? 0 :
            (uint64)(now - g_dtc_rcy_analyze_worker_start[i]);
        found = OG_TRUE;
        OG_LOG_RUN_WAR("[DTC RCY][analysis diag] inflight worker: slot=%u stage=%s idx=%u node_id=%u "
                       "lfn=%llu lsn=%llu space=%u group_lsn=%llu rmid=%u elapsed_us=%llu",
                       i, dtc_rcy_analyze_stage_name(stage), g_dtc_rcy_analyze_worker_idx[i],
                       g_dtc_rcy_analyze_worker_node[i], g_dtc_rcy_analyze_worker_lfn[i],
                       g_dtc_rcy_analyze_worker_lsn[i], g_dtc_rcy_analyze_worker_space[i],
                       g_dtc_rcy_analyze_worker_group_lsn[i], g_dtc_rcy_analyze_worker_rmid[i], elapsed);
    }
    if (!found) {
        OG_LOG_RUN_WAR("[DTC RCY][analysis diag] inflight none: main_stage=%u worker_stages_empty=1",
                       g_dtc_rcy_analyze_main_stage);
    }
}
#endif

static void dtc_rcy_log_read_buffer_diag(dtc_rcy_context_t *dtc_rcy, const char *reason)
{
#if !DTC_RCY_ANALYZE_INFLIGHT_DIAG
    (void)dtc_rcy;
    (void)reason;
    return;
#else
    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        dtc_rcy_node_t *node = &dtc_rcy->rcy_nodes[i];
        uint32 read_idx = node->read_buf_read_index;
        uint32 write_idx = node->read_buf_write_index;

        OG_LOG_RUN_WAR("[DTC RCY][analysis diag] %s node_idx=%u node_id=%u recover_done=%u "
                       "read_idx=%u write_idx=%u ready_r=%u ready_w=%u read_size_r=%u read_size_w=%u "
                       "read_pos_r=%u write_pos_r=%u",
                       reason, i, node->node_id, (uint32)node->recover_done, read_idx, write_idx,
                       (uint32)node->read_buf_ready[read_idx], (uint32)node->read_buf_ready[write_idx],
                       node->read_size[read_idx], node->read_size[write_idx], node->read_pos[read_idx],
                       node->write_pos[read_idx]);
    }
#endif
}

static uint32 dtc_rcy_atomic_list_pop(dtc_rcy_atomic_list *list)
{
    int64 begin;
    int64 end;
    uint32 val;
    uint32 prarl_buf_list_size = g_instance->kernel.attr.dtc_rcy_paral_buf_list_size;
    cm_spin_lock(&list->lock, NULL);
    do {
        begin = list->begin;
        end = list->writed_end;
        if (begin == end) {  // list is empty
            cm_spin_unlock(&list->lock);
            return OG_INVALID_INT32;
        }
        val = list->array[begin % prarl_buf_list_size];
    } while (!cm_atomic_cas(&list->begin, begin, begin + 1));
    cm_spin_unlock(&list->lock);
    return val;
}

static bool8 dtc_rcy_atomic_list_push(dtc_rcy_atomic_list *list, uint32 val)
{
    int64 begin;
    int64 end;
    cm_spin_lock(&list->lock, NULL);
    uint32 prarl_buf_list_size = g_instance->kernel.attr.dtc_rcy_paral_buf_list_size;
    do {
        begin = list->begin;
        end = list->end;
        if (begin + prarl_buf_list_size == end) {  // list is full
            cm_spin_unlock(&list->lock);
            return OG_FALSE;
        }
    } while (!cm_atomic_cas(&list->end, end, end + 1));        // placeholder
    list->array[end % prarl_buf_list_size] = val;
    while (!cm_atomic_cas(&list->writed_end, end, end + 1)) {  // update end
        // yield
        continue;
    }
    cm_spin_unlock(&list->lock);
    return OG_TRUE;
}

static void dtc_rcy_free_list_in_analyze_paral(aligned_buf_t *list, uint32 num)
{
    for (uint32 i = 0; i < num; i++) {
        cm_aligned_free(&list[i]);
    }
}

typedef struct st_dtc_rcy_analyze_pack_head {
    uint32 magic;
    uint32 count;
    uint32 bytes;
    uint32 reserved;
} dtc_rcy_analyze_pack_head_t;

typedef struct st_dtc_rcy_analyze_pack_item {
    uint32 node_id;
    uint32 space_size;
} dtc_rcy_analyze_pack_item_t;

static bool32 dtc_rcy_analyze_pack_span(uint32 space_size, uint32 *span)
{
    uint64 raw = (uint64)sizeof(dtc_rcy_analyze_pack_item_t) + (uint64)space_size;
    uint64 aligned = (raw + 7ULL) & ~7ULL;

    if (aligned > 0xFFFFFFFFULL) {
        return OG_FALSE;
    }
    *span = (uint32)aligned;
    return OG_TRUE;
}

static status_t dtc_rcy_analyze_paral_batch(knl_session_t *session, log_batch_t *batch, uint32 batch_node_id,
    uint32 idx, uint32 worker_slot, dtc_rcy_analysis_worker_stat_t *worker_stat, date_t *last_group_diag_time)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    log_context_t *ogx = &session->kernel->redo_ctx;
    log_cursor_t cursor;
    log_group_t *group = NULL;
    uint64 batch_lfn = (uint64)batch->head.point.lfn;
    date_t stage_begin;
    uint64 stage_elapsed;
    status_t status = OG_SUCCESS;

#if !DTC_RCY_ANALYZE_HOT_DIAG
    (void)worker_stat;
    (void)last_group_diag_time;
#endif
    dtc_rcy_analyze_diag_set_worker(worker_slot, DTC_RCY_ANALYZE_STAGE_WORKER_BATCH, idx, batch_node_id, batch, NULL);
    stage_begin = cm_now();
    OG_LOG_DEBUG_INF("[DTC RCY] log batch with lsn=%llu, lfn=%llu, rst_id=%u, asn=%u, block_id=%u, idx=%u, start "
                     "process for instance=%u",
                     batch->lsn, (uint64)batch->head.point.lfn, batch->head.point.rst_id, batch->head.point.asn,
                     batch->head.point.block_id, idx, batch_node_id);
    rcy_init_log_cursor(&cursor, batch);
    group = log_fetch_group(ogx, &cursor);
    while (group != NULL) {
#if DTC_RCY_ANALYZE_HOT_DIAG
        dtc_rcy_analysis_group_diag_t group_diag = { 0 };
        date_t group_begin = cm_now();
        uint64 group_elapsed;
        date_t diag_now;
        bool32 group_slow;

        dtc_rcy_analyze_diag_set_worker_group(worker_slot, group);
        if (dtc_rcy_analyze_group_ex_diag(session, group, batch_node_id, batch_lfn, worker_slot, &group_diag,
            NULL, OG_FALSE) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to analyze redo log group, lsn=%llu, rmid=%u", group->lsn, group->rmid);
            dtc_rcy->failed = OG_TRUE;
            status = OG_ERROR;
            break;
        }
        group_elapsed = (uint64)(cm_now() - group_begin);
        worker_stat->groups++;
        worker_stat->entries += group_diag.entries;
        worker_stat->record_calls += group_diag.record_calls;
        worker_stat->record_new += group_diag.record_new;
        worker_stat->record_hit += group_diag.record_hit;
        worker_stat->partial_calls += group_diag.partial_calls;
        worker_stat->record_us += group_diag.record_us;
        worker_stat->partial_us += group_diag.partial_us;
        worker_stat->lock_us += group_diag.rcy_bucket_lock_us + group_diag.partial_bucket_lock_us +
            group_diag.partial_global_lock_us;
        worker_stat->alloc_us += group_diag.alloc_itempool_us + group_diag.partial_alloc_pool_us;
        worker_stat->drc_us += group_diag.drc_master_us;
        worker_stat->group_us += group_elapsed;
        worker_stat->max_group_us = MAX(worker_stat->max_group_us, group_elapsed);
        group_slow = (bool32)(group_elapsed >= DTC_RCY_ANALYZE_GROUP_SLOW_US ||
            group_diag.record_us >= DTC_RCY_ANALYZE_RECORD_SLOW_US ||
            group_diag.partial_us >= DTC_RCY_ANALYZE_PARTIAL_SLOW_US);
        if (group_slow) {
            worker_stat->slow_groups++;
            diag_now = cm_now();
            if (*last_group_diag_time == 0 ||
                (uint64)(diag_now - *last_group_diag_time) >= DTC_RCY_ANALYZE_GROUP_DIAG_INTERVAL_US) {
                OG_LOG_RUN_WAR("[DTC RCY][analysis group diag] slot=%u idx=%u node_id=%u lfn=%llu "
                               "group_lsn=%llu rmid=%u elapsed_us=%llu entries=%llu enter=%llu leave=%llu "
                               "changed_leave=%llu record_calls=%llu record_new=%llu record_hit=%llu "
                               "record_us=%llu partial_calls=%llu partial_us=%llu lock_us=%llu alloc_us=%llu "
                               "drc_us=%llu",
                               worker_slot, idx, batch_node_id, (uint64)batch->head.point.lfn,
                               group->lsn, group->rmid, group_elapsed, group_diag.entries,
                               group_diag.enter_entries, group_diag.leave_entries,
                               group_diag.changed_leave_entries, group_diag.record_calls,
                               group_diag.record_new, group_diag.record_hit, group_diag.record_us,
                               group_diag.partial_calls, group_diag.partial_us,
                               group_diag.rcy_bucket_lock_us + group_diag.partial_bucket_lock_us +
                                   group_diag.partial_global_lock_us,
                               group_diag.alloc_itempool_us + group_diag.partial_alloc_pool_us,
                               group_diag.drc_master_us);
                *last_group_diag_time = diag_now;
            }
        }
#else
        if (dtc_rcy_analyze_group_ex_diag(session, group, batch_node_id, batch_lfn, worker_slot, NULL,
            NULL, OG_FALSE) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to analyze redo log group, lsn=%llu, rmid=%u", group->lsn, group->rmid);
            dtc_rcy->failed = OG_TRUE;
            status = OG_ERROR;
            break;
        }
#endif
        group = log_fetch_group(ogx, &cursor);
    }
    stage_elapsed = (uint64)(cm_now() - stage_begin);
    if (stage_elapsed > DTC_RCY_ANALYZE_SLOW_US) {
        OG_LOG_RUN_WAR("[DTC RCY][analysis diag] worker batch slow: slot=%u elapsed_us=%llu idx=%u "
                       "node_id=%u lfn=%llu lsn=%llu space=%u",
                       worker_slot, stage_elapsed, idx, batch_node_id, (uint64)batch->head.point.lfn, batch->lsn,
                       batch->space_size);
    }
    return status;
}

static status_t dtc_rcy_analyze_paral_pack(knl_session_t *session, uint32 idx, uint32 worker_slot,
    dtc_rcy_analysis_worker_stat_t *worker_stat, date_t *last_group_diag_time, log_batch_t **last_batch,
    uint32 *batch_count)
{
    char *buf = DTC_RCY_CONTEXT->analyze_ctx.buf_list[idx].aligned_buf;
    int64 buf_size = DTC_RCY_CONTEXT->analyze_ctx.buf_list[idx].buf_size;
    dtc_rcy_analyze_pack_head_t *head = (dtc_rcy_analyze_pack_head_t *)buf;
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    char *cursor = NULL;
    char *end = NULL;
    status_t status = OG_SUCCESS;

    *last_batch = NULL;
    *batch_count = 0;
    if (head->magic != DTC_RCY_ANALYZE_PACK_MAGIC || head->count == 0 ||
        (uint64)head->bytes < sizeof(dtc_rcy_analyze_pack_head_t) || (int64)head->bytes > buf_size) {
        OG_LOG_RUN_ERR("[DTC RCY] invalid analyze pack idx=%u magic=%u count=%u bytes=%u buf=%lld",
                       idx, head->magic, head->count, head->bytes, buf_size);
        dtc_rcy->failed = OG_TRUE;
        return OG_ERROR;
    }
    cursor = buf + sizeof(dtc_rcy_analyze_pack_head_t);
    end = buf + head->bytes;
    for (uint32 n = 0; n < head->count; n++) {
        dtc_rcy_analyze_pack_item_t *item = NULL;
        log_batch_t *batch = NULL;
        uint32 span = 0;
        size_t left;

        if (DTC_RCY_CONTEXT->analyze_ctx.killed_flag) {
            break;
        }
        if (cursor > end) {
            status = OG_ERROR;
            break;
        }
        left = (size_t)(end - cursor);
        if (left < sizeof(dtc_rcy_analyze_pack_item_t)) {
            status = OG_ERROR;
            break;
        }
        item = (dtc_rcy_analyze_pack_item_t *)cursor;
        if (item->space_size < sizeof(log_batch_t) || !dtc_rcy_analyze_pack_span(item->space_size, &span) ||
            (size_t)span > left || span < sizeof(dtc_rcy_analyze_pack_item_t) + item->space_size) {
            status = OG_ERROR;
            break;
        }
        batch = (log_batch_t *)(cursor + sizeof(dtc_rcy_analyze_pack_item_t));
        if (batch->space_size != item->space_size) {
            status = OG_ERROR;
            break;
        }
        *last_batch = batch;
        (*batch_count)++;
        if (dtc_rcy_analyze_paral_batch(session, batch, item->node_id, idx, worker_slot, worker_stat,
            last_group_diag_time) != OG_SUCCESS) {
            return OG_ERROR;
        }
        cursor += span;
    }
    if (status != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] analyze pack walk failed idx=%u count=%u bytes=%u", idx, head->count, head->bytes);
        dtc_rcy->failed = OG_TRUE;
    }
    return status;
}

static void dtc_rcy_analyze_paral_proc(thread_t *thread)
{
    knl_session_t *session = (knl_session_t *)thread->argument;
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    log_batch_t *batch = NULL;
    status_t ret;
    uint32 idx;
    uint64 processed_batches = 0;
    uint64 idle_loops = 0;
    uint32 worker_slot = dtc_rcy_analyze_worker_slot(thread);
#if DTC_RCY_ANALYZE_HOT_DIAG
    dtc_rcy_analysis_worker_stat_t worker_stat = { 0 };
    date_t last_group_diag_time = 0;
#endif
    dtc_rcy_inc_rcy_set_ref_num();

    while (!DTC_RCY_CONTEXT->analyze_ctx.killed_flag) {
        idx = dtc_rcy_atomic_list_pop(&DTC_RCY_CONTEXT->analyze_ctx.used_list);
        if (idx == OG_INVALID_INT32) {
            if (DTC_RCY_CONTEXT->analyze_ctx.read_log_end_flag) {
                break;
            }
            idle_loops++;
#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
            if ((idle_loops % DTC_RCY_ANALYZE_WORKER_IDLE_INTERVAL) == 1) {
                OG_LOG_RUN_WAR("[DTC RCY][analysis diag] analyze worker idle: session_id=%u idle_loops=%llu "
                               "used_count=%lld free_count=%lld running=%d read_end=%u killed=%u",
                               session->id, idle_loops,
                               dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.used_list),
                               dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.free_list),
                               cm_atomic32_get(&DTC_RCY_CONTEXT->analyze_ctx.running_thread_num),
                               (uint32)DTC_RCY_CONTEXT->analyze_ctx.read_log_end_flag,
                               (uint32)DTC_RCY_CONTEXT->analyze_ctx.killed_flag);
            }
#endif
            if (ENABLE_PARA_LOG_FLUSH(session)) {
                cm_spin_sleep();
            } else {
                cm_sleep(1);
            }
            continue;
        }
        idle_loops = 0;
        batch = NULL;
        if (ENABLE_PARA_LOG_FLUSH(session)) {
            uint32 pack_batches = 0;
#if DTC_RCY_ANALYZE_HOT_DIAG
            (void)dtc_rcy_analyze_paral_pack(session, idx, worker_slot, &worker_stat, &last_group_diag_time, &batch,
                &pack_batches);
#else
            (void)dtc_rcy_analyze_paral_pack(session, idx, worker_slot, NULL, NULL, &batch, &pack_batches);
#endif
            processed_batches += pack_batches;
        } else {
            batch = (log_batch_t *)DTC_RCY_CONTEXT->analyze_ctx.buf_list[idx].aligned_buf;
#if DTC_RCY_ANALYZE_HOT_DIAG
            (void)dtc_rcy_analyze_paral_batch(session, batch, DTC_RCY_CONTEXT->analyze_ctx.node_ids[idx], idx, worker_slot,
                &worker_stat, &last_group_diag_time);
#else
            (void)dtc_rcy_analyze_paral_batch(session, batch, DTC_RCY_CONTEXT->analyze_ctx.node_ids[idx], idx, worker_slot,
                NULL, NULL);
#endif
            processed_batches++;
        }

        ret = dtc_rcy_atomic_list_push(&DTC_RCY_CONTEXT->analyze_ctx.free_list, idx);
        dtc_rcy_analyze_diag_clear_worker(worker_slot);
        if (batch != NULL) {
            OG_LOG_DEBUG_INF("[DTC RCY] log batch with lsn=%llu, lfn=%llu, rst_id=%u, asn=%u, block_id=%u, idx=%u "
                             "has been processed for instance=%u",
                             batch->lsn, (uint64)batch->head.point.lfn, batch->head.point.rst_id,
                             batch->head.point.asn, batch->head.point.block_id, idx,
                             DTC_RCY_CONTEXT->analyze_ctx.node_ids[idx]);
        }
        knl_panic_log(ret == OG_TRUE, "[DTC RCY] paral redo log analyze, push used buffer=%u into free list error",
                      idx);
#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
        if (batch != NULL &&
            (processed_batches == 1 || (processed_batches % DTC_RCY_ANALYZE_PROGRESS_INTERVAL) == 0)) {
            OG_LOG_RUN_INF("[DTC RCY][analysis diag] analyze worker progress: session_id=%u processed=%llu "
                           "last_lfn=%llu last_lsn=%llu used_count=%lld free_count=%lld running=%d",
                           session->id, processed_batches, (uint64)batch->head.point.lfn, batch->lsn,
                           dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.used_list),
                           dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.free_list),
                           cm_atomic32_get(&DTC_RCY_CONTEXT->analyze_ctx.running_thread_num));
        }
#endif
    }
    dtc_rcy_analyze_diag_clear_worker(worker_slot);
    cm_atomic32_dec(&DTC_RCY_CONTEXT->analyze_ctx.running_thread_num);
    dtc_rcy_dec_rcy_set_ref_num();
#if DTC_RCY_ANALYZE_HOT_DIAG
    OG_LOG_DEBUG_INF("[DTC RCY][analysis worker summary] hot_diag=1 slot=%u processed_batches=%llu groups=%llu "
                     "entries=%llu record_calls=%llu record_new=%llu record_hit=%llu partial_calls=%llu "
                     "slow_groups=%llu max_group_us=%llu group_us=%llu record_us=%llu partial_us=%llu "
                     "alloc_us=%llu drc_us=%llu lock_us=%llu idle_loops=%llu",
                     worker_slot, processed_batches, worker_stat.groups, worker_stat.entries,
                     worker_stat.record_calls, worker_stat.record_new, worker_stat.record_hit,
                     worker_stat.partial_calls, worker_stat.slow_groups, worker_stat.max_group_us,
                     worker_stat.group_us, worker_stat.record_us, worker_stat.partial_us,
                     worker_stat.alloc_us, worker_stat.drc_us, worker_stat.lock_us, idle_loops);
#endif
    OG_LOG_DEBUG_INF("[DTC RCY] dtc_rcy_analyze_paral_proc finish, rcy_set ref num=%u processed=%llu idle_loops=%llu "
                     "read_end=%u killed=%u",
                     dtc_rcy->rcy_set_ref_num, processed_batches, idle_loops,
                     (uint32)DTC_RCY_CONTEXT->analyze_ctx.read_log_end_flag, (uint32)DTC_RCY_CONTEXT->analyze_ctx.killed_flag);
}

/* Legacy group-parallel only: PP batches keep their view in rcy_pp_batch_slot_t. */
static bool32 dtc_rcy_slot_batch_view(uint32 idx, uint64 *lsn, uint32 *space_size, log_point_t *point)
{
    rcy_batch_trace_t *tr = DTC_RCY_CONTEXT->replay_ctx.batch_trace == NULL ? NULL :
        &DTC_RCY_CONTEXT->replay_ctx.batch_trace[idx];
    log_batch_t *batch = NULL;

    if (DTC_RCY_CONTEXT->replay_ctx.buf_list != NULL && DTC_RCY_CONTEXT->replay_ctx.buf_list[idx].aligned_buf != NULL) {
        batch = (log_batch_t *)DTC_RCY_CONTEXT->replay_ctx.buf_list[idx].aligned_buf;
        *lsn = batch->lsn;
        *space_size = batch->space_size;
        *point = batch->head.point;
        if (tr != NULL && dtc_rcy_batch_has_source_blocks(DTC_RCY_CONTEXT->ss)) {
            uint32 node_idx = tr->node_idx;
            if (node_idx >= DTC_RCY_CONTEXT->node_count ||
                !dtc_rcy_batch_end_valid(batch, DTC_RCY_CONTEXT->rcy_nodes[node_idx].blk_size)) {
                return OG_FALSE;
            }
            *point = dtc_rcy_make_batch_end_point(batch, DTC_RCY_CONTEXT->rcy_nodes[node_idx].blk_size);
        }
        return OG_TRUE;
    }

    if (tr == NULL || (tr->lsn == 0 && tr->space_size == 0)) {
        return OG_FALSE;
    }
    *lsn = tr->lsn;
    *space_size = tr->space_size;
    *point = tr->point;
    return OG_TRUE;
}

/* Legacy group-parallel only: examine the parallel replay pool slots. */
static bool32 is_min_batch_lsn(uint64 batch_lsn, knl_scn_t *batch_scn, bool32 *has_batch)
{
    uint64 slot_lsn;
    uint32 slot_space;
    log_point_t slot_point;
    uint32 prarl_buf_list_size = g_instance->kernel.attr.dtc_rcy_paral_buf_list_size;

    for (uint32 idx = 0; idx < prarl_buf_list_size; idx++) {
        *batch_scn = MAX(*batch_scn, DTC_RCY_CONTEXT->replay_ctx.batch_scn[idx]);
        if (DTC_RCY_CONTEXT->replay_ctx.group_num[idx] == 0) {
            continue;
        }
        *has_batch = OG_TRUE;
        if (!dtc_rcy_slot_batch_view(idx, &slot_lsn, &slot_space, &slot_point)) {
            continue;
        }
        if (batch_lsn > slot_lsn) {
            OG_LOG_DEBUG_INF("batch_lsn %llu is not min, batch->lsn %llu", batch_lsn, slot_lsn);
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

/* Legacy group-parallel only; PP uses dtc_update_standby_cluster_scn_pp(). */
void dtc_update_standby_cluster_scn(knl_session_t *session, uint32 idx)
{
    if (DB_IS_PRIMARY(&session->kernel->db) || OGRAC_PART_RECOVERY(session)) {
        return;
    }
    knl_scn_t batch_scn = 0;
    bool32 has_batch = OG_FALSE;
    lrpl_context_t *lrpl_ctx = &session->kernel->lrpl_ctx;
    uint64 batch_lsn = 0;
    uint32 batch_space = 0;
    log_point_t batch_point;
    uint32 node_idx = DTC_RCY_CONTEXT->replay_ctx.node_id[idx];
    bool32 lfn_progress = dtc_rcy_lfn_progress(session);
    uint32 node_id = DTC_RCY_CONTEXT->rcy_nodes[node_idx].node_id;

    if (!dtc_rcy_slot_batch_view(idx, &batch_lsn, &batch_space, &batch_point)) {
        OG_LOG_RUN_ERR("[DTC RCY] missing batch view for slot=%u while updating standby scn", idx);
        if (lfn_progress) {
            DTC_RCY_CONTEXT->failed = OG_TRUE;
        }
        return;
    }

    log_point_t completed;
    lrpl_read_dtc_curr_point(session, node_id, &completed);
    if (cm_dbs_is_enable_dbs() ? batch_lsn > completed.lsn : dtc_rcy_batch_point_after(&batch_point, &completed)) {
        lrpl_publish_dtc_curr_point(session, node_id, &batch_point);
    }

    date_t rcy_time = cm_now() - DTC_RCY_CONTEXT->replay_ctx.batch_rpl_start_time[idx];
    if (rcy_time != 0) {
        lrpl_ctx->lrpl_speed = (double)(batch_space) * MICROSECS_PER_SECOND / SIZE_M(1) / ((double)rcy_time);
    }
    if (!lfn_progress && !is_min_batch_lsn(batch_lsn, &batch_scn, &has_batch)) {
        return;
    }
    batch_scn = (lfn_progress || has_batch) ? DTC_RCY_CONTEXT->replay_ctx.batch_scn[idx] : batch_scn;
    OG_LOG_DEBUG_INF("update scn, old scn %llu, new scn %llu", DB_CURR_SCN(session), batch_scn);
    DB_SET_CURR_SCN(session, batch_scn);

    rcy_batch_trace_t *trace = DTC_RCY_CONTEXT->replay_ctx.batch_trace == NULL ? NULL :
        &DTC_RCY_CONTEXT->replay_ctx.batch_trace[idx];
    if (session->kernel->ckpt_ctx.per_source_rcy_enabled && session->dirty_count > 0) {
        ckpt_enque_page(session);
    }
    dtc_rcy_set_completed_trunc_point(session, &batch_point, node_id,
        trace, batch_scn);

    return;
}

static void dtc_update_standby_cluster_scn_pp(knl_session_t *session, rcy_pp_batch_slot_t *slot)
{
    knl_scn_t batch_scn;
    lrpl_context_t *lrpl_ctx;
    uint32 batch_space;
    log_point_t batch_point;
    uint32 node_idx;
    date_t rcy_time;

    if (DB_IS_PRIMARY(&session->kernel->db) || OGRAC_PART_RECOVERY(session)) {
        return;
    }
    batch_space = slot->trace.space_size;
    batch_point = slot->trace.point;
    node_idx = slot->node_idx;
    lrpl_ctx = &session->kernel->lrpl_ctx;

    rcy_time = cm_now() - slot->rpl_start_time;
    if (rcy_time != 0) {
        lrpl_ctx->lrpl_speed = (double)batch_space * MICROSECS_PER_SECOND / SIZE_M(1) / ((double)rcy_time);
    }
    /* The last batch fence publishes in commit_seq order. */
    batch_scn = slot->batch_scn;
    OG_LOG_DEBUG_INF("update PP scn, old scn %llu, new scn %llu", session->kernel->scn, batch_scn);
    if (batch_scn > session->kernel->scn) {
        KNL_SET_SCN(&session->kernel->scn, batch_scn);
        if (session->kernel->attr.enable_boc) {
            tx_scn_broadcast(session);
        }
    }

    uint32 node_id = DTC_RCY_CONTEXT->rcy_nodes[node_idx].node_id;
    if (session->kernel->ckpt_ctx.per_source_rcy_enabled && session->dirty_count > 0) {
        ckpt_enque_page(session);
    }
    dtc_rcy_set_completed_trunc_point(session, &batch_point, node_id,
        &slot->trace, batch_scn);
}

/* Only one publisher drains this FIFO. Release the spinlock while publishing
 * SCN (which can broadcast and wait), while keeping slot metadata pinned. */
static void dtc_rcy_retire_completed_prefix(knl_session_t *session, uint32 idx)
{
    dtc_rcy_replay_ctx_t *ctx = &DTC_RCY_CONTEXT->replay_ctx;
    cm_spin_lock(&ctx->completion_lock, NULL);
    if (ctx->completion_state[idx] != DTC_RCY_BATCH_FAILED) {
        ctx->completion_state[idx] = DTC_RCY_BATCH_COMPLETE;
    }
    if (ctx->completion_publishing) {
        cm_spin_unlock(&ctx->completion_lock);
        return;
    }
    ctx->completion_publishing = OG_TRUE;
    while (ctx->completion_head != OG_INVALID_ID32 &&
        ctx->completion_state[ctx->completion_head] == DTC_RCY_BATCH_COMPLETE) {
        uint32 head = ctx->completion_head;
        cm_spin_unlock(&ctx->completion_lock);
        if (!DTC_RCY_CONTEXT->failed) {
            dtc_update_standby_cluster_scn(session, head);
        }
        cm_spin_lock(&ctx->completion_lock, NULL);
        ctx->completion_head = ctx->completion_next[head];
        if (ctx->completion_head == OG_INVALID_ID32) {
            ctx->completion_tail = OG_INVALID_ID32;
        }
        cm_spin_unlock(&ctx->completion_lock);
        status_t ret = dtc_rcy_atomic_list_push(&ctx->free_list, head);
        knl_panic_log(ret == OG_TRUE, "[DTC RCY] push completed prefix into free list error");
        cm_spin_lock(&ctx->completion_lock, NULL);
    }
    ctx->completion_publishing = OG_FALSE;
    cm_spin_unlock(&ctx->completion_lock);
}

/* Legacy group-parallel only. File standby slots retire in submission order. */
void dtc_rcy_atomic_dec_group_num(knl_session_t *session, uint32 idx, int32 val)
{
    status_t ret;
    if (cm_atomic32_add(&DTC_RCY_CONTEXT->replay_ctx.group_num[idx], -val) == 0) {
        if (dtc_rcy_lfn_progress(session)) {
            dtc_rcy_retire_completed_prefix(session, idx);
            return;
        }
        dtc_update_standby_cluster_scn(session, idx);
        ret = dtc_rcy_atomic_list_push(&DTC_RCY_CONTEXT->replay_ctx.free_list, idx);
        knl_panic_log(ret == OG_TRUE, "[DTC RCY] push into free list error");
    }
}

/*
 * Publish the replayed-LSN watermark of this instance.
 *
 * dtc_update_lsn() is one atomic read-modify-write on kernel->lsn, a word every other
 * thread of the instance samples, so calling it once per log group cost a cache line
 * transfer per group (measured 0.14us/group, ~11% of the dispatcher).  The watermark only
 * has to be at least as far as the groups a worker can already observe, and groups become
 * observable at the bucket flush points, so it is published there instead: once at the end
 * of the batch, plus once before a barrier group is handed to its (exclusive) replay.
 */
static void dtc_rcy_publish_replay_lsn(knl_session_t *session, uint64 *max_lsn)
{
    if (*max_lsn != 0) {
        dtc_update_lsn(session, *max_lsn);
    }
}

/*
 * Page-parallel publish hooks.  The executor owns the PP task/fence state machine
 * (see knl_recovery.c); the cluster side only says what "publish" means here:
 * advance the instance LSN watermark, persist the per-node SCN/trunc point, and
 * release the source stream's replayed tail.  Hooks fire at batch boundaries only.
 */
static void dtc_rcy_pp_publish_lsn(knl_session_t *session, uint64 lsn)
{
    uint64 max_lsn = lsn;

    dtc_rcy_publish_replay_lsn(session, &max_lsn);
}

static void dtc_rcy_pp_publish_batch_scn(knl_session_t *session, rcy_pp_batch_slot_t *slot)
{
    /* read-only by contract */
    dtc_update_standby_cluster_scn_pp(session, slot);
}

/* A replayed group left the bucket FIFO: credit its slot in the batch pool. */
static void dtc_rcy_on_group_complete(knl_session_t *session, uint32 slot_idx, int32 weight)
{
    dtc_rcy_atomic_dec_group_num(session, slot_idx, weight);
}

static void dtc_rcy_on_logic_group_wait(knl_session_t *session, uint64 wait_us)
{
    DTC_RCY_CONTEXT->rcy_stat.latc_rcy_logic_log_wait_time += wait_us;
}

static void dtc_rcy_on_logic_group_done(knl_session_t *session, uint64 elapsed_us)
{
    dtc_rcy_stat_t *stat = &DTC_RCY_CONTEXT->rcy_stat;

    stat->last_rcy_logic_log_elapsed += elapsed_us;
    stat->last_rcy_logic_log_group_count += 1;
}

/* Mirror a replayed logic (DDL) redo entry into the cluster dictionary. */
static status_t dtc_rcy_on_logic_redo(knl_session_t *session, const char *redo, uint32 redo_size)
{
    return dtc_sync_ddl_redo(session, (char *)redo, redo_size);
}

static void dtc_rcy_report_pcn_mismatch(knl_session_t *session, const char *stage, uint32 log_pcn, uint32 page_pcn,
                                        log_type_t log_type)
{
    dtc_rcy_log_pcn_mismatch_diag(session, stage, log_pcn, page_pcn, log_type);
}

/*
 * Moved from the executor: the trace needs this node's RBP replay window
 * (curr_node / rbp_skip_points / rbp_rcy_points), which lives with the
 * orchestrator.  Callers already checked that a page control block is held.
 */
static void dtc_rcy_report_rbp_expect_page(knl_session_t *session, uint32 log_pcn)
{
    buf_ctrl_t *cp = session->curr_page_ctrl;
    dtc_rcy_context_t *dtc_rcy = DB_IS_CLUSTER(session) ? DTC_RCY_CONTEXT : NULL;
    uint32 curr_node = (dtc_rcy == NULL) ? OG_INVALID_ID32 : dtc_rcy->curr_node;
    uint64 rbp_skip_lfn = (curr_node < OG_MAX_INSTANCES) ? dtc_rcy->rbp_skip_points[curr_node].lfn : 0;
    uint64 rbp_rcy_lfn = (curr_node < OG_MAX_INSTANCES) ? dtc_rcy->rbp_rcy_points[curr_node].lfn : 0;

    if (cp == NULL || cp->page == NULL || cp->rbp_ctrl == NULL) {
        return;
    }

    OG_LOG_RUN_WAR("[RBP_RCY_TRACE] EXPECT_PAGE page=%u-%u replay_lsn=%llu log_pcn=%u page_pcn=%u "
                   "page_lsn=%llu is_from_rbp=%u page_status=%u rbp_read_version=%u curr_node=%u "
                   "rbp_skip_lfn=%llu rbp_rcy_lfn=%llu",
                   cp->page_id.file, cp->page_id.page, (uint64)session->curr_lsn, log_pcn,
                   (uint32)cp->page->pcn, (uint64)cp->page->lsn, (uint32)cp->rbp_ctrl->is_from_rbp,
                   (uint32)cp->rbp_ctrl->page_status, (uint32)cp->rbp_ctrl->rbp_read_version, curr_node,
                   (uint64)rbp_skip_lfn, (uint64)rbp_rcy_lfn);
}

/*
 * Called through rcy_sched_ops_t before a page-independent redo (space/logic/
 * DDL) is replayed.  Those handlers can persist pages without DBWR, so the
 * standby recovery LRP must already name the ordered prefix; otherwise a crash
 * could reopen at a point that does not cover the pages the handler just wrote.
 */
static status_t dtc_rcy_before_page_independent_replay(knl_session_t *session)
{
    if (!OGRAC_FULL_RECOVER_SESSION(session) || !DB_IS_OPEN(session) ||
        !dtc_rcy_uses_standby_recovery_lrp(session)) {
        return OG_SUCCESS;
    }
    return dtc_ckpt_save_standby_recovery_lrp(session);
}

static void dtc_rcy_pp_publish_stream_progress(knl_session_t *session, uint32 node_id, const log_point_t *point,
                                               uint64 lsn)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    log_point_t previous;
    log_point_t completed;

    if (dtc_rcy->rcy_nodes == NULL || point == NULL || lsn == 0) {
        return;
    }
    completed = *point;
    completed.lsn = lsn;
    lrpl_read_dtc_curr_point(session, node_id, &previous);
    if (cm_dbs_is_enable_dbs() ? lsn > previous.lsn : dtc_rcy_batch_point_after(&completed, &previous)) {
        lrpl_publish_dtc_curr_point(session, node_id, &completed);
    }
}

static const rcy_sched_ops_t g_dtc_rcy_sched_ops = {
    .on_group_complete = dtc_rcy_on_group_complete,
    .on_logic_group_wait = dtc_rcy_on_logic_group_wait,
    .on_logic_group_done = dtc_rcy_on_logic_group_done,
    .on_logic_redo = dtc_rcy_on_logic_redo,
    .publish_lsn = dtc_rcy_pp_publish_lsn,
    .publish_batch_scn = dtc_rcy_pp_publish_batch_scn,
    .publish_stream_progress = dtc_rcy_pp_publish_stream_progress,
    .report_pcn_mismatch = dtc_rcy_report_pcn_mismatch,
    .report_rbp_expect_page = dtc_rcy_report_rbp_expect_page,
    .before_page_independent_replay = dtc_rcy_before_page_independent_replay,
};

static status_t dtc_rcy_submit_batch_pp(knl_session_t *session, log_cursor_t *cursor, rcy_pp_batch_slot_t *slot)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    rcy_pp_ctx_t *pp = &rcy->pp;
    log_context_t *ogx = &session->kernel->redo_ctx;
    rcy_pp_batch_result_t *result = &slot->result;
    log_cursor_t scan = *cursor;
    log_group_t *group;
    uint32 count = 0;

    if (__atomic_load_n(&pp->pipeline_error, __ATOMIC_ACQUIRE) != OG_SUCCESS) {
        rcy_pp_buf_ring_abort(pp, &result->span);
        result->buf_base = NULL;
        return OG_ERROR;
    }
    while ((group = log_fetch_group(ogx, &scan)) != NULL) {
        if (dtc_rcy_set_pitr_end_replay(session->kernel->db.recover_for_restore, group->lsn)) {
            break;
        }
        count++;
    }
    if (count != 0) {
        if (result->group_capacity < count) {
            rcy_pp_group_result_t *groups = (rcy_pp_group_result_t *)realloc(
                result->groups, (size_t)count * sizeof(rcy_pp_group_result_t));
            if (groups == NULL) {
                rcy_pp_buf_ring_abort(pp, &result->span);
                result->buf_base = NULL;
                return OG_ERROR;
            }
            result->groups = groups;
            result->group_capacity = count;
        }
        (void)memset_s(result->groups, (size_t)result->group_capacity * sizeof(rcy_pp_group_result_t), 0,
                       (size_t)count * sizeof(rcy_pp_group_result_t));
    }
    result->group_count = count;
    result->task_count = 0;
    result->max_lsn = 0;
    result->parse_done = 0;
    for (uint32 i = 0; i < count; i++) {
        group = log_fetch_group(ogx, cursor);
        knl_panic_log(group != NULL, "indexed page-parallel group is missing");
        result->groups[i].group = group;
        result->groups[i].status = OG_SUCCESS;
        result->max_lsn = MAX(result->max_lsn, group->lsn);
    }

    slot->batch_scn = 0;
    slot->rpl_start_time = cm_now();

    if (!rcy_pp_dispatch_batch(session, slot)) {
        result->group_count = 0;
        rcy_pp_buf_ring_abort(pp, &result->span);
        result->buf_base = NULL;
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t dtc_rcy_paral_replay_batch(knl_session_t *session, log_cursor_t *cursor, uint32 idx)
{
    knl_instance_t *kernel = session->kernel;
    rcy_context_t *rcy = &kernel->rcy_ctx;
    log_group_t *group = NULL;
    bool32 logic = OG_FALSE;
    rcy_paral_group_t *next_paral_group = NULL;
    log_context_t *ogx = &session->kernel->redo_ctx;
    uint32 group_slot = rcy->curr_group_id;
    knl_session_t *redo_ssesion = session->kernel->sessions[SESSION_ID_KERNEL];

    bool32 dual_replay = db_dual_cluster_enabled(session);
    uint64 batch_normal_groups = 0;
    uint64 batch_max_lsn = 0;

    status_t status = OG_SUCCESS;
    redo_ssesion->dtc_session_type = session->dtc_session_type;

    rcy->curr_group = (rcy_paral_group_t *)DTC_RCY_CONTEXT->replay_ctx.group_list[idx].aligned_buf;
    rcy->group_buf_base = DTC_RCY_CONTEXT->replay_ctx.group_list[idx].aligned_buf;
    rcy->group_buf_size = (uint64)DTC_RCY_CONTEXT->replay_ctx.group_list[idx].buf_size;
    DTC_RCY_CONTEXT->replay_ctx.group_num[idx] = DTC_RCY_GROUP_NUM_BASE;
    DTC_RCY_CONTEXT->replay_ctx.batch_scn[idx] = 0;
    DTC_RCY_CONTEXT->replay_ctx.batch_rpl_start_time[idx] = cm_now();
    if (dtc_rcy_lfn_progress(session)) {
        dtc_rcy_track_completion(idx);
    }
    for (;;) {
        if (KNL_RECOVERY_WITH_RBP(session->kernel) && rbp_knl_dtc_fallback_required(session)) {
            status = OG_ERROR;
            break;
        }

        group = log_fetch_group(ogx, cursor);

        if (group == NULL) {
            OG_LOG_DEBUG_INF("paral redo replay, fetch current log group is NULL");
            break;
        }

        if (dtc_rcy_set_pitr_end_replay(session->kernel->db.recover_for_restore, group->lsn)) {
            OG_LOG_RUN_INF("[DTC RCY] pcn is invalide, lsn=%llu, rmid=%u", group->lsn, group->rmid);
            break;
        }

        // record curr replay lsn in redo_ssesion when paral recovery, it will be used in rbp_page_verify
        // because redo_curr_lsn must >= page lsn during lrpl, if rbp_page_lsn > redo_curr_lsn, means rbp page can used
        redo_ssesion->curr_lsn = group->lsn;

        if (rcy_add_pages(session, rcy->curr_group, group, group_slot, rcy, &logic, &next_paral_group) != OG_SUCCESS) {
            status = OG_ERROR;
            break;
        }

        DTC_RCY_CONTEXT->replay_ctx.batch_scn[idx] = MAX(DTC_RCY_CONTEXT->replay_ctx.batch_scn[idx], rcy->curr_group->group_scn);
        group_slot++;
        rcy->curr_group_id = group_slot;
        cm_atomic_set(&rcy->preload_hwm, (int64)rcy->page_list_count);

        if (logic) {
            // redo log has logic log, must replay by order

            rcy->wait_stats_view[LOGIC_GROUP_COUNT]++;
            rcy->curr_group->ddl_lsn_pitr = dtc_rcy_get_ddl_lsn_pitr();

            dtc_rcy_publish_replay_lsn(session, &batch_max_lsn);
            if (rcy_replay_logic_group(session, rcy->curr_group) != OG_SUCCESS) {
                status = OG_ERROR;
            }

            if (status != OG_SUCCESS) {
                break;
            }
        } else {
            /*
             * The slot's reference count is credited once for the whole batch (see the end of
             * this function) instead of once per group.  Workers decrement it as groups
             * complete, and the 1 MB base keeps the counter far from zero while the batch is
             * still being dispatched, so the credit can be applied late without ever letting
             * the slot be released early - and it replaces one contended atomic per group
             * (measured 0.32us/group) with one per batch.
             */
            if (dual_replay) {
                batch_normal_groups++;
            } else {
                cm_atomic32_inc(&DTC_RCY_CONTEXT->replay_ctx.group_num[idx]);
            }
            rcy->curr_group->group_list_idx = idx;

            rcy_add_replay_bucket(rcy->curr_group, rcy);
        }

        /* published once per flush point, see dtc_rcy_publish_replay_lsn */
        if (dual_replay) {
            batch_max_lsn = MAX(batch_max_lsn, group->lsn);
        } else {
            dtc_update_lsn(session, group->lsn);
        }
        rcy->curr_group = next_paral_group;
    }

    dtc_rcy_publish_replay_lsn(session, &batch_max_lsn);

    /* one credit for all the normal groups of this batch, before the base is removed */
    if (batch_normal_groups > 0) {
        (void)cm_atomic32_add(&DTC_RCY_CONTEXT->replay_ctx.group_num[idx], (int32)batch_normal_groups);
    }

    if (status != OG_SUCCESS && dtc_rcy_lfn_progress(session)) {
        dtc_rcy_replay_ctx_t *ctx = &DTC_RCY_CONTEXT->replay_ctx;
        cm_spin_lock(&ctx->completion_lock, NULL);
        ctx->completion_state[idx] = DTC_RCY_BATCH_FAILED;
        cm_spin_unlock(&ctx->completion_lock);
    }

    dtc_rcy_atomic_dec_group_num(session, idx, DTC_RCY_GROUP_NUM_BASE);

    OG_LOG_DEBUG_INF("[DTC RCY] finish paral redo replay of log batch=%u", idx);
    return status;
}

static void dtc_close_analyze_proc()
{
    for (uint32 i = 0; i < DTC_RCY_CONTEXT->analyze_ctx.worker_num; i++) {
        cm_close_thread(&DTC_RCY_CONTEXT->analyze_ctx.thread[i]);
    }
}

static void dtc_rcy_reset_node_read_ring(dtc_rcy_node_t *rcy_node)
{
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;

    rcy_node->read_buf_read_index = 0;
    rcy_node->read_buf_write_index = 0;
    for (uint32 j = 0; j < read_buf_size; j++) {
        rcy_node->checksum_cached_valid = OG_FALSE;
        rcy_node->read_buf_ready[j] = OG_FALSE;
        rcy_node->read_pos[j] = 0;
        rcy_node->write_pos[j] = 0;
        rcy_node->read_size[j] = OG_INVALID_ID32;
        rcy_node->not_finished[j] = OG_TRUE;
        dtc_rcy_clear_read_buf_source(rcy_node, j);
    }
}

static void dtc_rcy_runtime_tail_set_start(knl_session_t *session, log_point_t *safe_point,
    log_point_t *safe_head_point, log_point_t *next_point)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[0];
    reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[0];

    /*
     * Fetch uses rcy_point both as the last analyzed LFN for continuity and as
     * the physical end of that batch. Runtime safe_point keeps the safe LFN,
     * while next_point keeps the physical end after the safe batch.
     */
    rcy_log_point->rcy_point = *next_point;
    rcy_log_point->rcy_point.lfn = safe_point->lfn;
    rcy_log_point->rcy_write_point = *next_point;
    rcy_node->analysis_read_end_point = *safe_head_point;
    rcy_node->recover_done = OG_FALSE;
    rcy_node->ulog_exist_data = OG_TRUE;
    /*
     * Seed the barrier watermarks from the applied point, not from zero.
     * dtc_rcy_min_frontier trusts a node's drain certificate only once the
     * read thread has consumed everything the receiver flushed
     * (recv_lfn >= stream_flushed_lfn).  A node that is already fully drained
     * (its file ends at the applied point) never reads another batch this
     * cycle, so a zero seed would keep recv_lfn below stream_flushed_lfn
     * forever, the certificate would never be trusted, and the node's
     * frontier would freeze at its stale read watermark and gate every other
     * source stream indefinitely.
     */
    log_point_t unread = {0};
    dtc_rcy_publish_recv_point(rcy_node, 0, &unread);
    rcy_node->pending_recv_valid = OG_FALSE;
    rcy_node->recv_lsn = rcy_log_point->lsn;
    rcy_node->recv_lfn = (uint64)rcy_log_point->rcy_point.lfn;
    rcy_node->latest_lsn = 0;
    rcy_node->latest_rcy_end_lsn = 0;
    dtc_rcy_reset_node_read_ring(rcy_node);
    if (cm_dbs_is_enable_dbs() && session->kernel->db.recover_for_restore) {
        rcy_log_point->rcy_point.asn = 0;
        rcy_log_point->rcy_point.block_id = OG_INFINITE32;
        rcy_log_point->rcy_write_point.asn = 0;
        rcy_log_point->rcy_write_point.block_id = OG_INFINITE32;
    }
}

static status_t dtc_rcy_analyze_batches_runtime(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    log_point_t runtime_safe;
    log_point_t runtime_safe_head;
    log_point_t runtime_next;
    log_point_t original_rcy_point;
    log_point_t original_write_point;
    log_point_t recover_lrp_point;
    log_point_t tail_end_point = { 0 };
    status_t status = OG_SUCCESS;
    status_t finish_status = OG_SUCCESS;
    bool32 runtime_prepared = OG_FALSE;

    if (!dtc_rbp_rt_aly_prepare_partial(session, &runtime_safe, &runtime_safe_head, &runtime_next)) {
        return OG_ERROR;
    }
    runtime_prepared = OG_TRUE;
    recover_lrp_point = dtc_rcy->rcy_stat.rcy_log_points[0].lrp_point;
    original_rcy_point = dtc_rcy->rcy_log_points[0].rcy_point;
    original_write_point = dtc_rcy->rcy_log_points[0].rcy_write_point;
    if (dtc_rcy_runtime_reset_result(session) != OG_SUCCESS) {
        status = OG_ERROR;
        goto cleanup;
    }
    dtc_rcy_runtime_tail_set_start(session, &runtime_safe, &runtime_safe_head, &runtime_next);
    OG_LOG_RUN_INF("[DTC RBP RT] runtime tail analyze start, peer=%u safe_lfn=%llu next_lfn=%llu "
                   "recover_lrp_lfn=%llu safe_lsn=%llu recover_lrp_lsn=%llu "
                   "merge_order=tail_global_then_rt_snapshot",
                   dtc_rcy->rcy_nodes[0].node_id, (uint64)runtime_safe.lfn, (uint64)runtime_next.lfn,
                   (uint64)recover_lrp_point.lfn, runtime_safe.lsn, (uint64)recover_lrp_point.lsn);
    status = dtc_rcy_analyze_batches_paral(session);
    if (status == OG_SUCCESS && log_cmp_point(&session->kernel->redo_ctx.redo_end_point, &runtime_safe) < 0) {
        session->kernel->redo_ctx.redo_end_point = runtime_safe;
        session->kernel->redo_ctx.rbp_aly_lsn = MAX(session->kernel->redo_ctx.rbp_aly_lsn, runtime_safe.lsn);
    }
    tail_end_point = session->kernel->redo_ctx.redo_end_point;

cleanup:
    dtc_rcy->rcy_log_points[0].rcy_point = original_rcy_point;
    dtc_rcy->rcy_log_points[0].rcy_write_point = original_write_point;
    dtc_rcy->rcy_nodes[0].recover_done = OG_FALSE;
    dtc_rcy_reset_node_read_ring(&dtc_rcy->rcy_nodes[0]);

    if (status == OG_SUCCESS) {
        finish_status = dtc_rbp_rt_aly_finish_partial(session);
    }
    if (status != OG_SUCCESS || finish_status != OG_SUCCESS) {
        OG_LOG_RUN_WAR("[DTC RBP RT] runtime tail analyze failed, fallback to recovery analyzer, "
                       "tail_status=%d finish_status=%d safe_lfn=%llu tail_end_lfn=%llu",
                       (int32)status, (int32)finish_status, (uint64)runtime_safe.lfn,
                       (uint64)tail_end_point.lfn);
        if (runtime_prepared) {
            dtc_rbp_rt_aly_abort_partial(session);
        }
        (void)dtc_rcy_runtime_reset_result(session);
        return OG_ERROR;
    }

    OG_LOG_RUN_INF("[DTC RBP RT] runtime partial analyze finish, peer=%u safe_lfn=%llu next_lfn=%llu "
                   "tail_end_lfn=%llu final_redo_end_lfn=%llu merge_order=tail_global_then_rt_snapshot",
                   dtc_rcy->rcy_nodes[0].node_id, (uint64)runtime_safe.lfn, (uint64)runtime_next.lfn,
                   (uint64)tail_end_point.lfn,
                   (uint64)session->kernel->redo_ctx.redo_end_point.lfn);
    return OG_SUCCESS;
}

/*
 * Parallel redo fetch returns one wrapped group. Several groups share one analyze slot so the
 * used-list lock is not taken once per group. The copy stays in the slot until the worker returns
 * it; the scan buffer is reused by the next fetch and is not parsed in place. A serial batch can
 * already fill the lgwr buffer, so that path still queues one batch per slot.
 */
static status_t dtc_rcy_analyze_queue_para_pack(knl_session_t *session, uint32 idx, int64 lgwr_buf_size,
    log_batch_t **batch, uint32 *curr_node_idx, uint64 *fetch_count, uint64 *fetch_null_count, uint64 *packed_groups,
    dtc_rcy_analysis_main_stat_t *main_stat, bool32 *pushed, bool32 *aborted)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    char *slot = DTC_RCY_CONTEXT->analyze_ctx.buf_list[idx].aligned_buf;
    dtc_rcy_analyze_pack_head_t *head = (dtc_rcy_analyze_pack_head_t *)slot;
    uint32 used = (uint32)sizeof(dtc_rcy_analyze_pack_head_t);
    uint32 count = 0;
    uint32 first_node = 0;
    log_point_t first_point = { 0 };
    bool32 have_first = OG_FALSE;
    status_t status = OG_SUCCESS;
    date_t step_begin;

    *pushed = OG_FALSE;
    *aborted = OG_FALSE;
    *packed_groups = 0;
    while (*batch != NULL) {
        uint32 space = (*batch)->space_size;
        uint32 span = 0;
        uint32 node_id = dtc_rcy->rcy_nodes[*curr_node_idx].node_id;
        dtc_rcy_analyze_pack_item_t *item = NULL;
        errno_t copy_ret;

        if (space < sizeof(log_batch_t) || !dtc_rcy_analyze_pack_span(space, &span)) {
            OG_LOG_RUN_ERR("[DTC RCY] analyze pack group invalid, space=%u", space);
            status = OG_ERROR;
            break;
        }
        if (count > 0 && (count >= DTC_RCY_ANALYZE_PACK_MAX_GROUPS ||
            used >= (uint32)DTC_RCY_ANALYZE_PACK_TARGET_BYTES ||
            lgwr_buf_size <= 0 || (uint64)used + (uint64)span > (uint64)lgwr_buf_size)) {
            break;
        }
        if (lgwr_buf_size <= 0 || (uint64)used + (uint64)span > (uint64)lgwr_buf_size) {
            OG_LOG_RUN_ERR("[DTC RCY] analyze pack group does not fit, space=%u used=%u buf=%lld", space, used,
                           lgwr_buf_size);
            status = OG_ERROR;
            break;
        }
        if (!have_first) {
            first_node = node_id;
            first_point = (*batch)->head.point;
            have_first = OG_TRUE;
        }
        item = (dtc_rcy_analyze_pack_item_t *)(slot + used);
        item->node_id = node_id;
        item->space_size = space;
        dtc_rcy_analyze_diag_set_main(DTC_RCY_ANALYZE_STAGE_MAIN_COPY, idx, node_id, *batch);
        DTC_RCY_ANALYZE_MAIN_STEP_BEGIN(step_begin);
        copy_ret = memcpy_sp(slot + used + sizeof(dtc_rcy_analyze_pack_item_t),
            (size_t)((uint64)lgwr_buf_size - used - sizeof(dtc_rcy_analyze_pack_item_t)), (char *)(*batch), space);
        knl_securec_check(copy_ret);
        DTC_RCY_ANALYZE_MAIN_STEP_ACCUM(step_begin, main_stat->copy_us);
        used += span;
        count++;
        if (dtc_rcy_rbp_partial_collecting(session)) {
            session->kernel->redo_ctx.rbp_aly_lsn = MAX(session->kernel->redo_ctx.rbp_aly_lsn, (*batch)->lsn);
            session->kernel->redo_ctx.redo_end_point =
                dtc_rcy_make_batch_end_point(*batch, dtc_rcy->rcy_nodes[*curr_node_idx].blk_size);
        }
        dtc_rcy_analyze_diag_set_main(DTC_RCY_ANALYZE_STAGE_MAIN_FETCH_NEXT, idx, node_id, *batch);
        DTC_RCY_ANALYZE_MAIN_STEP_BEGIN(step_begin);
        if (dtc_rcy_fetch_log_batch(session, batch, curr_node_idx) != OG_SUCCESS) {
            DTC_RCY_ANALYZE_MAIN_STEP_ACCUM(step_begin, main_stat->fetch_us);
            OG_LOG_RUN_ERR("[DTC RCY] failed to extract log batch in paral analyze");
            status = OG_ERROR;
            break;
        }
        DTC_RCY_ANALYZE_MAIN_STEP_ACCUM(step_begin, main_stat->fetch_us);
        if (*batch == NULL) {
            (*fetch_null_count)++;
            OG_LOG_RUN_WAR("[DTC RCY][analysis diag] fetch returned NULL after pack: fetched=%llu packed=%u",
                           *fetch_count, count);
            break;
        }
        (*fetch_count)++;
        if (session->canceled || session->killed || dtc_rcy->canceled) {
            *aborted = OG_TRUE;
            break;
        }
    }
    if (count == 0) {
        return status;
    }
    head->magic = DTC_RCY_ANALYZE_PACK_MAGIC;
    head->count = count;
    head->bytes = used;
    head->reserved = 0;
    DTC_RCY_CONTEXT->analyze_ctx.node_ids[idx] = first_node;
    DTC_RCY_CONTEXT->analyze_ctx.batch_points[idx] = first_point;
    dtc_rcy_analyze_diag_set_main(DTC_RCY_ANALYZE_STAGE_MAIN_PUSH_USED, idx, first_node, NULL);
    DTC_RCY_ANALYZE_MAIN_STEP_BEGIN(step_begin);
    knl_panic_log(dtc_rcy_atomic_list_push(&DTC_RCY_CONTEXT->analyze_ctx.used_list, idx),
                  "[DTC RCY] push buffer of idx %u from free list into used list error", idx);
    DTC_RCY_ANALYZE_MAIN_STEP_ACCUM(step_begin, main_stat->push_used_us);
    *packed_groups = count;
    *pushed = OG_TRUE;
    return status;
}

typedef struct st_dtc_rcy_idx_slot_stat {
    uint64 groups;
    uint64 page_one;
} dtc_rcy_idx_slot_stat_t;

static dtc_rcy_idx_slot_stat_t g_dtc_rcy_idx_slot_stat[DTC_RCY_ANALYZE_THREAD_CAP];
static atomic32_t g_dtc_rcy_idx_slot_next = 0;
static __thread uint32 g_dtc_rcy_idx_slot = 0;
static __thread bool32 g_dtc_rcy_idx_slot_ready = OG_FALSE;

static void dtc_rcy_idx_analyze_reset(void)
{
    errno_t ret;

    ret = memset_sp(g_dtc_rcy_idx_slot_stat, sizeof(g_dtc_rcy_idx_slot_stat), 0, sizeof(g_dtc_rcy_idx_slot_stat));
    knl_securec_check(ret);
    (void)cm_atomic32_set(&g_dtc_rcy_idx_slot_next, 0);
}

static status_t dtc_rcy_idx_claim_slot(uint32 *slot_out)
{
    uint32 slot;

    if (!g_dtc_rcy_idx_slot_ready) {
        int32 claimed = cm_atomic32_fetch_inc(&g_dtc_rcy_idx_slot_next);

        if (claimed < 0 || (uint32)claimed >= DTC_RCY_ANALYZE_THREAD_CAP ||
            (uint32)claimed >= DTC_RCY_CONTEXT->analyze_ctx.worker_num) {
            OG_LOG_RUN_ERR("[DTC RCY] para idx analyze slot overflow claimed=%d worker_num=%u", claimed,
                           DTC_RCY_CONTEXT->analyze_ctx.worker_num);
            return OG_ERROR;
        }
        g_dtc_rcy_idx_slot = (uint32)claimed;
        g_dtc_rcy_idx_slot_ready = OG_TRUE;
    }
    slot = g_dtc_rcy_idx_slot;
    if (slot >= DTC_RCY_CONTEXT->analyze_ctx.worker_num || slot >= DTC_RCY_ANALYZE_THREAD_CAP) {
        OG_LOG_RUN_ERR("[DTC RCY] para idx analyze slot %u is outside worker_num=%u", slot,
                       DTC_RCY_CONTEXT->analyze_ctx.worker_num);
        return OG_ERROR;
    }
    *slot_out = slot;
    return OG_SUCCESS;
}

static status_t dtc_rcy_para_idx_visit(knl_session_t *session, uint8 node_id, uint32 lane, log_group_t *group,
                                      para_log_rcy_idx_ent_t *ent)
{
    uint32 slot;

    (void)lane;
    if (session == NULL || group == NULL || ent == NULL) {
        return OG_ERROR;
    }
    if (session->canceled) {
        OG_THROW_ERROR(ERR_OPERATION_CANCELED);
        return OG_ERROR;
    }
    if (session->killed) {
        OG_THROW_ERROR(ERR_OPERATION_KILLED);
        return OG_ERROR;
    }
    if (DTC_RCY_CONTEXT->canceled) {
        OG_LOG_RUN_ERR("[DTC RCY] required to cancel this dtc recovery task");
        return OG_ERROR;
    }
    if (!dtc_rcy_rbp_partial_collecting(session) || !DTC_RCY_CONTEXT->analyze_ctx.local_rcy_inited) {
        OG_LOG_RUN_ERR("[DTC RCY] para idx visit without a local recovery set");
        return OG_ERROR;
    }
    if (dtc_rcy_idx_claim_slot(&slot) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (dtc_rcy_analyze_group_ex_diag(session, group, node_id, group->lsn, slot, NULL, NULL, OG_FALSE) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] para idx analyze failed node=%u lsn=%llu", (uint32)node_id, group->lsn);
        return OG_ERROR;
    }
    dtc_rcy_para_classify_group(group, ent);
    g_dtc_rcy_idx_slot_stat[slot].groups++;
    if (ent->replay_class == PARA_LOG_RCY_REPLAY_PAGE_ONE) {
        g_dtc_rcy_idx_slot_stat[slot].page_one++;
    }
    return OG_SUCCESS;
}

static bool32 dtc_rcy_para_idx_analyzed(uint32 gen)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 i;
    bool32 any = OG_FALSE;

    for (i = 0; i < dtc_rcy->node_count; i++) {
        para_log_rcy_stream_t *stream = (para_log_rcy_stream_t *)dtc_rcy->rcy_nodes[i].para_stream;

        if (stream == NULL) {
            continue;
        }
        any = OG_TRUE;
        if (!para_log_rcy_stream_visit_matches(stream, gen)) {
            return OG_FALSE;
        }
    }
    return any;
}

static const para_log_rcy_idx_ent_t *dtc_rcy_para_stream_tail(const para_log_rcy_stream_t *stream)
{
    uint32 lane;
    const para_log_rcy_idx_ent_t *best = NULL;

    if (stream == NULL) {
        return NULL;
    }
    for (lane = 0; lane < stream->writer_count; lane++) {
        const para_log_rcy_cursor_t *cur = &stream->cursors[lane];
        const para_log_rcy_idx_ent_t *ent = NULL;

        if (cur->idx == NULL || cur->idx_count == 0) {
            continue;
        }
        ent = &cur->idx[cur->idx_count - 1];
        if (best == NULL || ent->lsn >= best->lsn) {
            best = ent;
        }
    }
    return best;
}

/* Same point dtc_rcy_make_batch_end_point stores for the last merged group. */
static log_point_t dtc_rcy_para_redo_end_point(knl_session_t *session, uint64 lsn, uint32 disk_size, uint16 blk_size)
{
    log_point_t point;
    uint32 actual = 0;
    uint32 space;
    errno_t ret;

    ret = memset_sp(&point, sizeof(point), 0, sizeof(point));
    knl_securec_check(ret);
    point.rst_id = session->kernel->db.ctrl.core.resetlogs.rst_id;
    point.asn = 0;
    point.block_id = 0;
    point.lfn = lsn;
    point.lsn = lsn;
    if (disk_size > PARA_LOG_GROUP_CKS_SIZE) {
        actual = disk_size - PARA_LOG_GROUP_CKS_SIZE;
    }
    space = (uint32)sizeof(log_batch_t) + (uint32)sizeof(log_part_t) + actual;
    if (blk_size != 0) {
        point.block_id += space / blk_size;
    }
    return point;
}

static void dtc_rcy_para_idx_publish_ends(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 i;
    bool32 have_global = OG_FALSE;
    uint64 global_lsn = 0;
    log_point_t global_redo;
    uint32 global_node = 0;
    uint64 groups = 0;
    uint64 page_one = 0;
    errno_t ret;

    ret = memset_sp(&global_redo, sizeof(global_redo), 0, sizeof(global_redo));
    knl_securec_check(ret);
    for (i = 0; i < DTC_RCY_ANALYZE_THREAD_CAP; i++) {
        groups += g_dtc_rcy_idx_slot_stat[i].groups;
        page_one += g_dtc_rcy_idx_slot_stat[i].page_one;
    }
    for (i = 0; i < dtc_rcy->node_count; i++) {
        dtc_rcy_node_t *node = &dtc_rcy->rcy_nodes[i];
        para_log_rcy_stream_t *stream = (para_log_rcy_stream_t *)node->para_stream;
        const para_log_rcy_idx_ent_t *tail = dtc_rcy_para_stream_tail(stream);

        node->recover_done = OG_TRUE;
        node->para_peek_ready = OG_FALSE;
        if (tail == NULL) {
            continue;
        }
        /*
         * The scan's last step is the empty peek. It replaces the batch head point with rcy_point
         * after that point's lfn and lsn have moved to the last group.
         */
        dtc_rcy->rcy_log_points[i].lsn = tail->lsn;
        dtc_rcy->rcy_log_points[i].rcy_point.lfn = tail->lsn;
        dtc_rcy->rcy_log_points[i].rcy_point.lsn = tail->lsn;
        node->analysis_read_end_point = dtc_rcy->rcy_log_points[i].rcy_point;
        if (!have_global || tail->lsn >= global_lsn) {
            have_global = OG_TRUE;
            global_lsn = tail->lsn;
            global_redo = dtc_rcy_para_redo_end_point(session, tail->lsn, tail->disk_size, node->blk_size);
            global_node = node->node_id;
            dtc_rcy->curr_node_idx = (uint8)i;
        }
    }
    if (have_global) {
        session->kernel->redo_ctx.rbp_aly_lsn = MAX(session->kernel->redo_ctx.rbp_aly_lsn, global_lsn);
        session->kernel->redo_ctx.redo_end_point = global_redo;
        dtc_rcy->curr_node = (uint8)global_node;
        dtc_rcy->curr_batch_lsn = global_lsn;
    }
    OG_LOG_RUN_INF("[DTC RCY] para idx analyze fused groups=%llu page_one=%llu max_lsn=%llu", groups, page_one,
                   have_global ? global_lsn : 0);
}

static status_t dtc_rcy_analyze_batches_paral(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_stat_t *stat = &dtc_rcy->rcy_stat;
    int64 lgwr_buf_size = (int64)LOG_LGWR_BUF_SIZE(session);
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    log_batch_t *batch = NULL;
    status_t status = OG_SUCCESS;
    errno_t ret;
    uint32 idx;
    uint32 curr_node_idx = 0;
    uint64 fetch_count = 0;
    uint64 queued_count = 0;
    uint64 slot_push_count = 0;
    uint64 free_empty_count = 0;
    uint64 fetch_null_count = 0;
    date_t stage_begin;
    uint64 stage_elapsed;
    dtc_rcy_analysis_main_stat_t main_stat = { 0 };
    bool32 waiting_free = OG_FALSE;
    date_t wait_free_begin = 0;
    DTC_RCY_CONTEXT->analyze_ctx.killed_flag = OG_FALSE;
    DTC_RCY_CONTEXT->analyze_ctx.read_log_end_flag = OG_FALSE;
    DTC_RCY_CONTEXT->analyze_ctx.running_thread_num = 0;
    DTC_RCY_CONTEXT->analyze_ctx.worker_num = dtc_rcy_analyze_worker_limit(session);
    dtc_rcy_analyze_diag_reset();
    uint32 prarl_buf_list_size = g_instance->kernel.attr.dtc_rcy_paral_buf_list_size;

    OG_LOG_RUN_INF("[DTC RCY] paral redo log analyze start, dtc_rcy->phase=%u, session->id=%u node_count=%u "
                   "buf_slots=%u worker_num=%u partial_rbp_collecting=%u full_recovery=%u hot_diag=%u",
                   dtc_rcy->phase, session->id, dtc_rcy->node_count, prarl_buf_list_size,
                   DTC_RCY_CONTEXT->analyze_ctx.worker_num, (uint32)dtc_rcy_rbp_partial_collecting(session),
                   (uint32)dtc_rcy->full_recovery, (uint32)DTC_RCY_ANALYZE_HOT_DIAG);
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        OG_LOG_RUN_INF("[DTC RCY] paral analyze pack enabled, max_groups=%u target_bytes=%u",
                       (uint32)DTC_RCY_ANALYZE_PACK_MAX_GROUPS, (uint32)DTC_RCY_ANALYZE_PACK_TARGET_BYTES);
    }
    dtc_rcy_log_read_buffer_diag(dtc_rcy, "analyze-start");
    dtc_rcy->pcn_diag_analyze_path = DTC_PCND_ANALYZE_PARAL;
    if (dtc_rcy_rbp_partial_collecting(session)) {
        dtc_rcy_rbp_partial_reset_analyze_state(session);
        if (dtc_rcy_local_sets_init_all(DTC_RCY_CONTEXT->analyze_ctx.worker_num) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] failed to initialize local recovery sets before analyze");
            return OG_ERROR;
        }
    }

    dtc_rcy_atomic_list_init(&DTC_RCY_CONTEXT->analyze_ctx.free_list);
    dtc_rcy_atomic_list_init(&DTC_RCY_CONTEXT->analyze_ctx.used_list);
    for (uint32 i = 0; i < prarl_buf_list_size; i++) {
        DTC_RCY_CONTEXT->analyze_ctx.free_list.array[i] = i;

        if (cm_aligned_malloc(lgwr_buf_size, "dtc rcy read buffer", &DTC_RCY_CONTEXT->analyze_ctx.buf_list[i]) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to alloc log read buffer in paral analyze, buffer list id=%u, "
                           "lgwr_buf_size=%llu",
                           i, lgwr_buf_size);
            dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->analyze_ctx.buf_list, i);
            dtc_rcy_analyze_abort_local_sets();
            return OG_ERROR;
        }
    }
    DTC_RCY_CONTEXT->analyze_ctx.free_list.end = prarl_buf_list_size;
    DTC_RCY_CONTEXT->analyze_ctx.free_list.writed_end = prarl_buf_list_size;

    uint32 visit_gen = 0;
    bool32 visit_armed = OG_FALSE;
    bool32 idx_analyzed = OG_FALSE;

    if (ENABLE_PARA_LOG_FLUSH(session) && dtc_rcy_rbp_partial_collecting(session) &&
        DTC_RCY_CONTEXT->analyze_ctx.local_rcy_inited) {
        dtc_rcy_idx_analyze_reset();
        para_log_rcy_set_group_visit(dtc_rcy_para_idx_visit);
        visit_gen = para_log_rcy_group_visit_gen();
        visit_armed = OG_TRUE;
    }
    SYNC_POINT_GLOBAL_START(OGRAC_RECOVERY_ANAL_READ_LOG_FAIL, &status, OG_ERROR);
    status = dtc_read_all_logs(session);
    SYNC_POINT_GLOBAL_END;
    if (visit_armed) {
        para_log_rcy_set_group_visit(NULL);
    }
    if (status != OG_SUCCESS) {
        dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->analyze_ctx.buf_list, prarl_buf_list_size);
        dtc_rcy_analyze_abort_local_sets();
        session->canceled = OG_TRUE;
        OG_LOG_RUN_ERR("[DTC RCY] failed to load first log file in paral analyze, dtc_rcy->failed=%u. "
                       "session->canceled=%u",
                       dtc_rcy->failed, session->canceled);
        return OG_ERROR;
    }
    if (visit_armed && dtc_rcy_para_idx_analyzed(visit_gen)) {
        dtc_rcy_para_idx_publish_ends(session);
        idx_analyzed = OG_TRUE;
    } else if (visit_armed) {
        dtc_rcy_local_sets_discard_items();
        OG_LOG_RUN_INF("[DTC RCY] para idx analyze incomplete, keep redo fetch");
    }

    if (!idx_analyzed && !ENABLE_PARA_LOG_FLUSH(session) &&
        (db_dual_cluster_enabled(session) ? dtc_rcy_start_node_readers() : dtc_rcy_start_legacy_reader()) != OG_SUCCESS) {
        dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->analyze_ctx.buf_list, prarl_buf_list_size);
        dtc_rcy_analyze_abort_local_sets();
        OG_LOG_RUN_ERR("[DTC RCY] failed to create per-node read log threads");
        return OG_ERROR;
    }

    date_t fetch_begin = 0;
    if (!idx_analyzed) {
        g_dtc_rcy_fetch_diag_active = &main_stat.fetch_diag;
    DTC_RCY_ANALYZE_MAIN_STEP_BEGIN(fetch_begin);
    if (dtc_rcy_fetch_log_batch(session, &batch, &curr_node_idx) != OG_SUCCESS) {
        DTC_RCY_ANALYZE_MAIN_STEP_ACCUM(fetch_begin, main_stat.fetch_us);
        (void)dtc_rcy_close_node_readers();
        dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->analyze_ctx.buf_list, prarl_buf_list_size);
        dtc_rcy_analyze_abort_local_sets();
        OG_LOG_RUN_ERR("[DTC RCY] failed to extract first log batch in paral analyze, dtc_rcy->failed=%u. "
                       "session->canceled=%u",
                       dtc_rcy->failed, session->canceled);
        return OG_ERROR;
    }
    DTC_RCY_ANALYZE_MAIN_STEP_ACCUM(fetch_begin, main_stat.fetch_us);
    if (batch == NULL) {
        fetch_null_count++;
        OG_LOG_RUN_WAR("[DTC RCY][analysis diag] first fetch returned NULL: phase=%u node_count=%u "
                       "free_count=%lld used_count=%lld",
                       (uint32)dtc_rcy->phase, dtc_rcy->node_count,
                       dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.free_list),
                       dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.used_list));
        dtc_rcy_log_read_buffer_diag(dtc_rcy, "first-fetch-null");
    } else {
        fetch_count++;
#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
        OG_LOG_DEBUG_INF("[DTC RCY][analysis diag] first fetch batch: node_idx=%u node_id=%u lfn=%llu lsn=%llu "
                         "space_size=%u free_count=%lld used_count=%lld",
                         curr_node_idx, dtc_rcy->rcy_nodes[curr_node_idx].node_id, (uint64)batch->head.point.lfn,
                         batch->lsn, batch->space_size, dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.free_list),
                         dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.used_list));
#endif
    }
    for (uint32 i = 0; i < DTC_RCY_CONTEXT->analyze_ctx.worker_num; i++) {
        // cpu_set_t cpuset;
        // CPU_ZERO(&cpuset);
        // CPU_SET(i + 20, &cpuset); // start from 20

        status = cm_create_thread(dtc_rcy_analyze_paral_proc, 0, (void *)session, &DTC_RCY_CONTEXT->analyze_ctx.thread[i]);
        if (status == OG_SUCCESS) {
            // pthread_setaffinity_np(DTC_RCY_CONTEXT->analyze_ctx.thread[i].id, sizeof(cpu_set_t), &cpuset);
            DTC_RCY_CONTEXT->analyze_ctx.running_thread_num++;
        } else {
            OG_LOG_RUN_ERR("[DTC RCY] failed to create paral analyze thread=%u", i);
            batch = NULL;
            DTC_RCY_CONTEXT->analyze_ctx.killed_flag = OG_TRUE;
            break;
        }
    }
#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
    OG_LOG_DEBUG_INF("[DTC RCY][analysis diag] analyze workers created: running=%d free_count=%lld used_count=%lld "
                     "killed=%u",
                     cm_atomic32_get(&DTC_RCY_CONTEXT->analyze_ctx.running_thread_num),
                     dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.free_list),
                     dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.used_list),
                     (uint32)DTC_RCY_CONTEXT->analyze_ctx.killed_flag);
#endif
    }
    while (!idx_analyzed && batch != NULL) {
        if (session->canceled) {
            OG_LOG_RUN_ERR("[DTC RCY] rcy session is canceled, session->id=%u", session->id);
            OG_THROW_ERROR(ERR_OPERATION_CANCELED);
            status = OG_ERROR;
            DTC_RCY_CONTEXT->analyze_ctx.killed_flag = OG_TRUE;
            break;
        }
        if (session->killed) {
            OG_LOG_RUN_ERR("[DTC RCY] rcy session is canceled, session->id=%u", session->id);
            OG_THROW_ERROR(ERR_OPERATION_KILLED);
            status = OG_ERROR;
            DTC_RCY_CONTEXT->analyze_ctx.killed_flag = OG_TRUE;
            break;
        }
        // check whether need to cancel this task
        if (dtc_rcy->canceled) {
            OG_LOG_RUN_ERR("[DTC RCY] required to cancel this dtc recovery task");
            DTC_RCY_CONTEXT->analyze_ctx.killed_flag = OG_TRUE;
            break;
        }

        if (!ENABLE_PARA_LOG_FLUSH(session) && batch->scn > rcy->max_scn) {
            OG_LOG_RUN_INF("[DTC RCY] log batch->scn=%llu is larger than rcy->max_scn=%llu, recovery done", batch->scn,
                           rcy->max_scn);
            break;
        }
        idx = dtc_rcy_atomic_list_pop(&DTC_RCY_CONTEXT->analyze_ctx.free_list);
        if (idx == OG_INVALID_INT32) {  // free list is empty
            free_empty_count++;
            if (!waiting_free) {
                waiting_free = OG_TRUE;
                DTC_RCY_ANALYZE_MAIN_STEP_BEGIN(wait_free_begin);
            }
#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
            if ((free_empty_count % DTC_RCY_ANALYZE_DIAG_INTERVAL) == 1) {
                OG_LOG_RUN_WAR("[DTC RCY][analysis diag] free list empty: free_empty=%llu fetched=%llu queued=%llu "
                               "running=%d read_end=%u killed=%u curr_node_idx=%u curr_node_id=%u "
                               "batch_lfn=%llu batch_lsn=%llu free_count=%lld used_count=%lld",
                               free_empty_count, fetch_count, queued_count,
                               cm_atomic32_get(&DTC_RCY_CONTEXT->analyze_ctx.running_thread_num),
                               (uint32)DTC_RCY_CONTEXT->analyze_ctx.read_log_end_flag,
                               (uint32)DTC_RCY_CONTEXT->analyze_ctx.killed_flag, curr_node_idx,
                               dtc_rcy->rcy_nodes[curr_node_idx].node_id, (uint64)batch->head.point.lfn, batch->lsn,
                               dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.free_list),
                               dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.used_list));
                dtc_rcy_log_read_buffer_diag(dtc_rcy, "free-list-empty");
            }
#endif
            cm_spin_sleep();
            continue;
        }
        if (waiting_free) {
            DTC_RCY_ANALYZE_MAIN_STEP_ACCUM(wait_free_begin, main_stat.wait_free_us);
            waiting_free = OG_FALSE;
        }

        if (ENABLE_PARA_LOG_FLUSH(session)) {
            uint64 packed = 0;
            bool32 pushed = OG_FALSE;
            bool32 aborted = OG_FALSE;

            status = dtc_rcy_analyze_queue_para_pack(session, idx, lgwr_buf_size, &batch, &curr_node_idx, &fetch_count,
                &fetch_null_count, &packed, &main_stat, &pushed, &aborted);
            queued_count += packed;
            if (pushed) {
                slot_push_count++;
            } else {
                knl_panic_log(dtc_rcy_atomic_list_push(&DTC_RCY_CONTEXT->analyze_ctx.free_list, idx),
                              "[DTC RCY] push buffer of idx %u back to free list error", idx);
            }
            if (status != OG_SUCCESS || aborted) {
                if (aborted && status == OG_SUCCESS) {
                    if (session->canceled) {
                        OG_LOG_RUN_ERR("[DTC RCY] rcy session is canceled, session->id=%u", session->id);
                        OG_THROW_ERROR(ERR_OPERATION_CANCELED);
                    } else if (session->killed) {
                        OG_LOG_RUN_ERR("[DTC RCY] rcy session is canceled, session->id=%u", session->id);
                        OG_THROW_ERROR(ERR_OPERATION_KILLED);
                    } else {
                        OG_LOG_RUN_ERR("[DTC RCY] required to cancel this dtc recovery task");
                    }
                }
                status = OG_ERROR;
                DTC_RCY_CONTEXT->analyze_ctx.killed_flag = OG_TRUE;
                break;
            }
            continue;
        }

        dtc_rcy_analyze_diag_set_main(DTC_RCY_ANALYZE_STAGE_MAIN_COPY, idx, dtc_rcy->rcy_nodes[curr_node_idx].node_id,
                                      batch);
        stage_begin = cm_now();
        date_t copy_begin;
        DTC_RCY_ANALYZE_MAIN_STEP_BEGIN(copy_begin);
        ret = memcpy_sp(DTC_RCY_CONTEXT->analyze_ctx.buf_list[idx].aligned_buf, lgwr_buf_size, (char *)batch, batch->space_size);
        knl_securec_check(ret);
        DTC_RCY_CONTEXT->analyze_ctx.node_ids[idx] = dtc_rcy->rcy_nodes[curr_node_idx].node_id;
        DTC_RCY_CONTEXT->analyze_ctx.batch_points[idx] = batch->head.point;
        if (dtc_rcy_rbp_partial_collecting(session)) {
            session->kernel->redo_ctx.rbp_aly_lsn = MAX(session->kernel->redo_ctx.rbp_aly_lsn, batch->lsn);
            session->kernel->redo_ctx.redo_end_point =
                dtc_rcy_make_batch_end_point(batch, dtc_rcy->rcy_nodes[curr_node_idx].blk_size);
        }
        DTC_RCY_ANALYZE_MAIN_STEP_ACCUM(copy_begin, main_stat.copy_us);
        stage_elapsed = (uint64)(cm_now() - stage_begin);
        if (stage_elapsed > DTC_RCY_ANALYZE_SLOW_US) {
            OG_LOG_RUN_WAR("[DTC RCY][analysis diag] main prequeue slow: elapsed_us=%llu idx=%u node_id=%u "
                           "lfn=%llu lsn=%llu space=%u partial_rbp_collecting=%u",
                           stage_elapsed, idx, dtc_rcy->rcy_nodes[curr_node_idx].node_id,
                           (uint64)((log_batch_t *)DTC_RCY_CONTEXT->analyze_ctx.buf_list[idx].aligned_buf)->head.point.lfn,
                           ((log_batch_t *)DTC_RCY_CONTEXT->analyze_ctx.buf_list[idx].aligned_buf)->lsn,
                           ((log_batch_t *)DTC_RCY_CONTEXT->analyze_ctx.buf_list[idx].aligned_buf)->space_size,
                           (uint32)dtc_rcy_rbp_partial_collecting(session));
        }
        dtc_rcy_analyze_diag_set_main(DTC_RCY_ANALYZE_STAGE_MAIN_PUSH_USED, idx,
                                      dtc_rcy->rcy_nodes[curr_node_idx].node_id,
                                      (log_batch_t *)DTC_RCY_CONTEXT->analyze_ctx.buf_list[idx].aligned_buf);
        date_t push_begin;
        DTC_RCY_ANALYZE_MAIN_STEP_BEGIN(push_begin);
        knl_panic_log(dtc_rcy_atomic_list_push(&DTC_RCY_CONTEXT->analyze_ctx.used_list, idx),
                      "[DTC RCY] push buffer of idx %u from free list into used list error", idx);
        DTC_RCY_ANALYZE_MAIN_STEP_ACCUM(push_begin, main_stat.push_used_us);
        queued_count++;
        slot_push_count++;
#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
        if (queued_count == 1 || (queued_count % DTC_RCY_ANALYZE_PROGRESS_INTERVAL) == 0) {
            OG_LOG_DEBUG_INF("[DTC RCY][analysis diag] main queued batch: queued=%llu fetched=%llu node_idx=%u "
                             "node_id=%u lfn=%llu lsn=%llu free_count=%lld used_count=%lld",
                             queued_count, fetch_count, curr_node_idx, dtc_rcy->rcy_nodes[curr_node_idx].node_id,
                             (uint64)batch->head.point.lfn, batch->lsn,
                             dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.free_list),
                             dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.used_list));
        }
#endif
        OG_LOG_DEBUG_INF("log batch [%llu/%llu/%u] push to idx=%u", batch->lsn, (uint64)batch->head.point.lfn,
                         batch->head.point.block_id, idx);
        dtc_rcy_analyze_diag_set_main(DTC_RCY_ANALYZE_STAGE_MAIN_FETCH_NEXT, idx,
                                      dtc_rcy->rcy_nodes[curr_node_idx].node_id, batch);
        DTC_RCY_ANALYZE_MAIN_STEP_BEGIN(fetch_begin);
        if (dtc_rcy_fetch_log_batch(session, &batch, &curr_node_idx) != OG_SUCCESS) {
            DTC_RCY_ANALYZE_MAIN_STEP_ACCUM(fetch_begin, main_stat.fetch_us);
            OG_LOG_RUN_ERR("[DTC RCY] failed to extract log batch in paral analyze");
            status = OG_ERROR;
            DTC_RCY_CONTEXT->analyze_ctx.killed_flag = OG_TRUE;
            break;
        }
        DTC_RCY_ANALYZE_MAIN_STEP_ACCUM(fetch_begin, main_stat.fetch_us);
        g_dtc_rcy_analyze_main_stage = DTC_RCY_ANALYZE_STAGE_IDLE;
        if (batch == NULL) {
            fetch_null_count++;
            OG_LOG_RUN_WAR("[DTC RCY][analysis diag] fetch returned NULL after queue: fetched=%llu queued=%llu "
                           "free_empty=%llu free_count=%lld used_count=%lld",
                           fetch_count, queued_count, free_empty_count,
                           dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.free_list),
                           dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.used_list));
            dtc_rcy_log_read_buffer_diag(dtc_rcy, "fetch-null-after-queue");
        } else {
            fetch_count++;
        }
    }
    if (waiting_free) {
        DTC_RCY_ANALYZE_MAIN_STEP_ACCUM(wait_free_begin, main_stat.wait_free_us);
        waiting_free = OG_FALSE;
    }
#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
    OG_LOG_DEBUG_INF("[DTC RCY][analysis diag] analyze main leave loop: status=%u fetched=%llu queued=%llu "
                     "fetch_null=%llu free_empty=%llu running=%d read_end=%u killed=%u free_count=%lld used_count=%lld",
                     (uint32)status, fetch_count, queued_count, fetch_null_count, free_empty_count,
                     cm_atomic32_get(&DTC_RCY_CONTEXT->analyze_ctx.running_thread_num),
                     (uint32)DTC_RCY_CONTEXT->analyze_ctx.read_log_end_flag, (uint32)DTC_RCY_CONTEXT->analyze_ctx.killed_flag,
                     dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.free_list),
                     dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.used_list));
#endif
    OG_LOG_RUN_INF("[DTC RCY][analysis main summary] fetch_us=%llu copy_us=%llu push_used_us=%llu "
                   "wait_free_us=%llu free_empty=%llu queued=%llu slot_push=%llu fetched=%llu fetch_null=%llu",
                   main_stat.fetch_us, main_stat.copy_us, main_stat.push_used_us, main_stat.wait_free_us,
                   free_empty_count, queued_count, slot_push_count, fetch_count, fetch_null_count);
    dtc_rcy_log_fetch_diag_summary(&main_stat.fetch_diag, main_stat.fetch_us);
    g_dtc_rcy_fetch_diag_active = NULL;
    dtc_rcy_log_read_buffer_diag(dtc_rcy, "analyze-main-leave");
    if (dtc_rcy_close_node_readers() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] close read log proc time out");
        status = OG_ERROR;
        DTC_RCY_CONTEXT->analyze_ctx.killed_flag = OG_TRUE;
    } else if (DTC_RCY_CONTEXT->analyze_ctx.killed_flag == OG_FALSE) {
        DTC_RCY_CONTEXT->analyze_ctx.read_log_end_flag = OG_TRUE;
    }
#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
    OG_LOG_DEBUG_INF("[DTC RCY][analysis diag] read log closed, wait workers: running=%d read_end=%u killed=%u "
                     "free_count=%lld used_count=%lld",
                     cm_atomic32_get(&DTC_RCY_CONTEXT->analyze_ctx.running_thread_num),
                     (uint32)DTC_RCY_CONTEXT->analyze_ctx.read_log_end_flag, (uint32)DTC_RCY_CONTEXT->analyze_ctx.killed_flag,
                     dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.free_list),
                     dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.used_list));
#endif
    while (cm_atomic32_get(&DTC_RCY_CONTEXT->analyze_ctx.running_thread_num) > 0) {
        cm_sleep(1);
    }
    if (status == OG_SUCCESS && DTC_RCY_CONTEXT->analyze_ctx.local_rcy_inited) {
        if (dtc_rcy_analyze_finalize_local(session, &main_stat) != OG_SUCCESS) {
            status = OG_ERROR;
        }
    }
    if (status != OG_SUCCESS) {
        dtc_rcy_analyze_abort_local_sets();
    }
    dtc_close_analyze_proc();
    dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->analyze_ctx.buf_list, prarl_buf_list_size);
    session->canceled = dtc_rcy->canceled ? OG_TRUE : OG_FALSE;

    OG_LOG_RUN_INF("[DTC RCY] paral redo log analyze finish, dtc_rcy->phase=%u, session->id=%u, "
                   "need replay redo size total(M)=%llu fetched=%llu queued=%llu slot_push=%llu free_empty=%llu "
                   "partial_rbp_collecting=%u partial_items=%llu",
                   dtc_rcy->phase, session->id, stat->last_rcy_log_size / SIZE_M(1), fetch_count, queued_count,
                   slot_push_count, free_empty_count, (uint32)dtc_rcy_rbp_partial_collecting(session),
                   dtc_rcy->rbp_partial_ctx.item_count);
    OG_LOG_RUN_INF("[DTC RCY] dtc_rcy canceled=%u, session canceled=%u", dtc_rcy->canceled, session->canceled);
    return status;
}

status_t dtc_lrpl_load_log_batch(knl_session_t *session, log_batch_t **batch, uint32 *curr_node_idx)
{
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;

    while (*batch == NULL) {
        status_t status = dtc_rcy_fetch_log_batch(session, batch, curr_node_idx);
        if (status != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC LRPL] failed to extract log batch in paral replay");
            return status;
        }

        if (lrpl->is_closing && (*batch == NULL)) {
            OG_LOG_RUN_INF("[DTC LRPL] lrpl will be closed and cur log batch is null, retry fetch log batch");
            status = dtc_rcy_fetch_log_batch(session, batch, curr_node_idx);
            if (status != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC LRPL] failed to extract log batch in paral replay");
                return status;
            }
            if (*batch == NULL) {
                OG_LOG_RUN_INF("[DTC LRPL] lrpl replay end");
                return OG_SUCCESS;
            }
        }
        /*
         * No batch is available right now: every source stream is either
         * exhausted (recover_done) or its available redo is held back by the
         * cross-node drain-frontier barrier.  Return NULL instead of spinning
         * here so the full-recovery cycle ends, runs its synchronous full
         * checkpoint (which persists the replayed dirty pages), and lets the
         * LRPL loop start the next cycle.  The gated batches stay ahead of
         * the saved rcy point and are replayed by a later cycle once the
         * frontier catches up; a stream that is still reading simply
         * contributes its received watermark to the next fetch.
         */
        if (*batch == NULL) {
            break;
        }
    }
    return OG_SUCCESS;
}

void dtc_standby_reset_recovery_stat(knl_session_t *session)
{
    if (DB_IS_PRIMARY(&session->kernel->db) || DTC_RCY_CONTEXT->standby_recovery_lrp_targets) {
        return;
    }
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = NULL;
    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        rcy_node = &dtc_rcy->rcy_nodes[i];
        if (rcy_node->recover_done == OG_TRUE) {
            continue;
        }

        if (rcy_node->read_pos[rcy_node->read_buf_read_index] != 0) {
            OG_LOG_DEBUG_INF("[DTC LRPL] no need reset node recovery_done, node %u read pos %u", i,
                             rcy_node->read_pos[rcy_node->read_buf_read_index]);
            return;
        }
    }

    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        rcy_node = &dtc_rcy->rcy_nodes[i];
        rcy_node->recover_done = OG_FALSE;
        if (cm_dbs_is_enable_dbs() == OG_TRUE) {
            rcy_node->ulog_exist_data = OG_TRUE;
        }
    }
    OG_LOG_DEBUG_INF("[DTC LRPL] reset node recovery_done info to false");
    return;
}

static bool32 dtc_rcy_need_continue(knl_session_t *session, log_batch_t **batch, uint32 *curr_node_idx,
                                    status_t *replay_status)
{
    if (*batch != NULL) {
        return OG_TRUE;
    }
    if (dtc_rcy_continuous_apply(session) &&
        __atomic_load_n(&session->kernel->lrpl_ctx.retry_recovery_lrp, __ATOMIC_ACQUIRE)) {
        return OG_FALSE;
    }
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    if (!DB_IS_PRIMARY(&session->kernel->db)) {
        if ((dtc_rcy_startup_apply(session) || !dtc_rcy->full_recovery)) {
            /*
             * Startup recovery of a cluster physical standby: an empty cycle
             * only means the receiver has not appended the redo yet (freshly
             * built standby / catch-up).  Keep the cycle alive while a source
             * node still owes redo below its LRP; the caller re-fetches after
             * a short sleep.  Without this the cycle ends right after the
             * first empty read and dtc_recover_check aborts the whole
             * recovery with OG-00711 even though the redo is in transit.
             */
            if (dtc_rcy_standby_startup_waiting(session)) {
                cm_sleep(10);
                return OG_TRUE;
            }
            return OG_FALSE;
        }
        status_t status = dtc_lrpl_load_log_batch(session, batch, curr_node_idx);
        if (status == OG_TIMEDOUT) {
            *replay_status = OG_ERROR;
            return OG_FALSE;
        }
        if (status != OG_SUCCESS) {
            CM_ABORT_REASONABLE(0, "[DTC RCY] ABORT INFO:lrpl failed to load log batch in paral replay");
            return OG_FALSE;
        }
        /*
         * Continuous standby apply: when no batch is available every source
         * stream has been caught up, so end this full-recovery replay cycle
         * here.  dtc_rcy_full_recovery then runs the synchronous full
         * checkpoint that persists the replayed dirty pages, and the LRPL
         * loop starts the next cycle.  Without this the replay loop would
         * re-poll forever and the checkpoint at the end of full recovery
         * would never run, leaving replayed data in the buffer pool where it
         * is lost on restart.
         */
        if (*batch == NULL && dtc_rcy_continuous_apply(session)) {
            /*
             * Persist whether any source stream still has received-but-
             * unsubmitted redo when this cycle ends. File source LFNs track
             * physical progress even when batch maximum LSNs decrease.
             * DBStor retains its LSN-based source cursor comparison.
             * Compare the receive cursor with the consumed source cursor;
             * latest_rcy_end_lsn can stay zero in an empty cycle and would
             * incorrectly make every idle cycle look like gated redo. A
             * received batch held by the cross-node barrier must be retried
             * by the next cycle (see dtc_lrpl_proc_loop).
             * This flag lives in the LRPL context so it survives across cycles
             * even though the rcy_nodes array itself is freed when the cycle
             * closes.
             */
            lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
            lrpl->pending_gated_redo = OG_FALSE;
            for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
                dtc_rcy_node_t *rcy_node = &dtc_rcy->rcy_nodes[i];
                uint64 applied_lsn = dtc_rcy->rcy_log_points[i].rcy_point.lsn;
                bool32 pending = cm_dbs_is_enable_dbs()
                    ? rcy_node->recv_lsn > applied_lsn
                    : rcy_node->recv_lfn > dtc_rcy->rcy_log_points[i].rcy_point.lfn;
                if (pending) {
                    lrpl->pending_gated_redo = OG_TRUE;
                    break;
                }
            }
            return OG_FALSE;
        }
    }
    return (*batch != NULL);
}

static uint64 dtc_release_rcy_page_list(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    rcy_context_t *rcy = &kernel->rcy_ctx;
    date_t begin_time;
    uint64 wait_us;
    uint32 page_list_count = rcy->page_list_count;

    if (rcy->page_list_count < RCY_PAGE_LIST_RELEASE_THRESHOLD) {
        return 0;
    }
    OG_LOG_RUN_INF("[DTC RCY] page_list count is %u, release threshold is %u, need to release", rcy->page_list_count,
                   RCY_PAGE_LIST_RELEASE_THRESHOLD);
    begin_time = cm_now();
    rcy_wait_replay_complete(session);
    wait_us = (uint64)(cm_now() - begin_time);
    OG_LOG_RUN_INF("[DTC RCY] page_list release wait done: page_list_count=%u threshold=%u wait_us=%llu",
                   page_list_count, RCY_PAGE_LIST_RELEASE_THRESHOLD, wait_us);
    return wait_us;
}

static status_t dtc_rcy_replay_batches_paral(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    int64 lgwr_buf_size = (int64)LOG_LGWR_BUF_SIZE(session);
    log_batch_t *batch = NULL;
    log_cursor_t cursor;
    status_t status = OG_SUCCESS;
    errno_t ret;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;

    uint32 idx;
    rcy_pp_batch_slot_t *pp_slot = NULL;

    uint32 curr_node_idx = 0;
    uint32 prarl_buf_list_size = g_instance->kernel.attr.dtc_rcy_paral_buf_list_size;

    g_dtc_rcy_rbp_covered_skip_groups = 0;
    g_dtc_rcy_rbp_covered_skip_noload = 0;
    OG_LOG_RUN_INF("[DTC RCY] start paral redo replay, dtc_rcy->phase=%u, session->kernel->lsn=%llu", dtc_rcy->phase,
                   session->kernel->lsn);

    /*
     * Prepare page-parallel before per-slot buf/group arenas so PP can skip the
     * 55MB×N allocations and use the 1MB buf ring instead.
     */
    if (rcy_pp_enabled(session)) {
        if (rcy_pp_prepare(session) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] page-parallel prepare failed before paral replay");
            return OG_ERROR;
        }
    } else if (rcy->pp.on) {
        rcy_pp_quiesce(session);
    }

    if (rcy->pp.on) {
        /* PP owns its batch entries; legacy free_list/buf_list/group_list stay untouched. */
        OG_LOG_RUN_INF("[DTC RCY] PP self-contained ring mode: skip legacy slot pools "
                       "(ring_mb=%llu batch_ring_depth=%u parsers=%u)",
                       (unsigned long long)(rcy->pp.buf_ring.capacity / (uint64)RCY_PP_BUF_MB_BYTES),
                       rcy->pp.batch_ring_depth,
                       rcy->pp.parser_num);
    } else {
        dtc_rcy_atomic_list_init(&DTC_RCY_CONTEXT->replay_ctx.free_list);
        DTC_RCY_CONTEXT->replay_ctx.completion_head = OG_INVALID_ID32;
        DTC_RCY_CONTEXT->replay_ctx.completion_tail = OG_INVALID_ID32;
        DTC_RCY_CONTEXT->replay_ctx.completion_publishing = OG_FALSE;
        for (uint32 i = 0; i < prarl_buf_list_size; i++) {
            DTC_RCY_CONTEXT->replay_ctx.free_list.array[i] = i;
        }
        for (uint32 i = 0; i < prarl_buf_list_size; i++) {
            if (cm_aligned_malloc(lgwr_buf_size, "dtc rcy read buffer", &DTC_RCY_CONTEXT->replay_ctx.buf_list[i]) !=
                OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC RCY] failed to alloc log read buffer in paral replay for buf_list id=%u", i);
                dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->replay_ctx.buf_list, i);
                return OG_ERROR;
            }
        }
        for (uint32 i = 0; i < prarl_buf_list_size; i++) {
            if (cm_aligned_malloc(lgwr_buf_size, "dtc rcy paral group buffer",
                                  &DTC_RCY_CONTEXT->replay_ctx.group_list[i]) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC RCY] failed to alloc paral group buffer in paral replay for group=%u", i);
                dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->replay_ctx.group_list, i);
                dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->replay_ctx.buf_list, prarl_buf_list_size);
                return OG_ERROR;
            }
        }
        DTC_RCY_CONTEXT->replay_ctx.free_list.end = prarl_buf_list_size;
        DTC_RCY_CONTEXT->replay_ctx.free_list.writed_end = prarl_buf_list_size;
    }

    SYNC_POINT_GLOBAL_START(OGRAC_PARAL_REPLAY_READ_LOG_FAIL, &status, OG_ERROR);
    status = dtc_read_all_logs(session);
    SYNC_POINT_GLOBAL_END;
    if (status != OG_SUCCESS) {
        if (!rcy->pp.on) {
            dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->replay_ctx.buf_list, prarl_buf_list_size);
            dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->replay_ctx.group_list, prarl_buf_list_size);
        }
        OG_LOG_RUN_ERR("[DTC RCY] failed to read redo log files in paral replay");
        return OG_ERROR;
    }

    if (!ENABLE_PARA_LOG_FLUSH(session) &&
        (db_dual_cluster_enabled(session) ? dtc_rcy_start_node_readers() : dtc_rcy_start_legacy_reader()) != OG_SUCCESS) {
        if (!rcy->pp.on) {
            dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->replay_ctx.buf_list, prarl_buf_list_size);
            dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->replay_ctx.group_list, prarl_buf_list_size);
        }
        OG_LOG_RUN_ERR("[DTC RCY] failed to create per-node read log threads");
        return OG_ERROR;
    }

    if (dtc_rcy_fetch_log_batch(session, &batch, &curr_node_idx) != OG_SUCCESS) {
        (void)dtc_rcy_close_node_readers();
        if (!rcy->pp.on) {
            dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->replay_ctx.buf_list, prarl_buf_list_size);
            dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->replay_ctx.group_list, prarl_buf_list_size);
        }
        OG_LOG_RUN_ERR("[DTC RCY] failed to extract log batch in paral replay");
        return OG_ERROR;
    }

    ELAPSED_BEGIN(rcy->paral_rcy_thread_start_work_time);

    while (dtc_rcy_need_continue(session, &batch, &curr_node_idx, &status)) {
        if (batch == NULL) {
            /*
             * Startup standby recovery keeps the cycle alive while a source
             * node is below its LRP (dtc_rcy_need_continue returns TRUE with
             * no batch): re-fetch after a short sleep instead of dereferencing
             * a NULL batch in the replay paths below.
            */
            cm_sleep(10);

            if (dtc_rcy_fetch_log_batch(session, &batch, &curr_node_idx) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC RCY] failed to extract log batch in paral replay");
                status = OG_ERROR;
                break;
            }

            continue;
        }
        if (session->canceled) {
            OG_LOG_RUN_ERR("[DTC RCY] session is canceled, session->id=%u", session->id);
            OG_THROW_ERROR(ERR_OPERATION_CANCELED);
            status = OG_ERROR;
            break;
        }

        if (session->killed) {
            OG_LOG_RUN_ERR("[DTC RCY] session is killed, session->id=%u", session->id);
            OG_THROW_ERROR(ERR_OPERATION_KILLED);
            status = OG_ERROR;
            break;
        }

        if (KNL_RECOVERY_WITH_RBP(session->kernel) && rbp_knl_dtc_fallback_required(session)) {
            status = OG_ERROR;
            break;
        }

        // check whether need to cancel this task
        if (DB_IS_PRIMARY(&session->kernel->db) && dtc_rcy->canceled) {
            OG_LOG_RUN_ERR("[DTC RCY] required to cancel this dtc recovery task");
            break;
        }

        if (dtc_rcy_pitr_replay_end(session, rcy, batch)) {
            break;
        }

        if (DB_IS_PRIMARY(&session->kernel->db) && dtc_rcy_full_recovery_replay_end(session, rcy, batch)) {
            break;
        }

        /* PP waits for its own retired ring entry; group parallel pops a legacy slot. */
        pp_slot = NULL;
        if (rcy->pp.on) {
            if (!rcy_pp_wait_batch_credit(session, &pp_slot)) {
                OG_LOG_RUN_ERR("[RCY PP] page-parallel pipeline failed while waiting for a ring entry");
                status = OG_ERROR;
                break;
            }
            idx = (uint32)(pp_slot - rcy->pp.batch_ring);
        } else {
            idx = dtc_rcy_atomic_list_pop(&DTC_RCY_CONTEXT->replay_ctx.free_list);
            if (idx == OG_INVALID_INT32) {  // free list is empty

                cm_spin_sleep();            // 100ns
                continue;
            }
        }

        (void)dtc_release_rcy_page_list(session);

        rcy_batch_trace_t *batch_trace = rcy->pp.on ? &pp_slot->trace :
            (DTC_RCY_CONTEXT->replay_ctx.batch_trace == NULL ? NULL :
             &DTC_RCY_CONTEXT->replay_ctx.batch_trace[idx]);
        bool32 source_block_cursor = (bool32)(dtc_rcy_standby_replay(session) &&
            dtc_rcy_batch_has_source_blocks(session));
        if (source_block_cursor && !dtc_rcy_batch_end_valid(batch, dtc_rcy->rcy_nodes[curr_node_idx].blk_size)) {
            OG_THROW_ERROR(ERR_INVALID_BATCH, "invalid source batch end position");
            status = OG_ERROR;
            break;
        }
        if (batch_trace != NULL) {
            *batch_trace = (rcy_batch_trace_t){ 0 };

            batch_trace->sequence = dtc_rcy_next_admission_seq();

            batch_trace->node_idx = curr_node_idx;
            batch_trace->node_id = dtc_rcy->rcy_nodes[curr_node_idx].node_id;
            dtc_rcy_node_t *source = &dtc_rcy->rcy_nodes[curr_node_idx];

            if (source->read_buf_identity != NULL) {
                uint8 read_slot = source->read_buf_read_index;
                batch_trace->owner_epoch = source->read_buf_identity[read_slot].owner_epoch;
                batch_trace->configuration = source->read_buf_identity[read_slot].configuration;
            }
            batch_trace->lfn = (uint64)batch->head.point.lfn;
            batch_trace->lsn = batch->lsn;
            /* Keep the completed LFN, but resume reading after this batch. */
            batch_trace->point = source_block_cursor
                ? dtc_rcy_make_batch_end_point(batch, dtc_rcy->rcy_nodes[curr_node_idx].blk_size) : batch->head.point;
            batch_trace->space_size = batch->space_size;
        }

        if (rcy->pp.on) {
            char *dst = NULL;
            rcy_pp_batch_span_t span;
            uint64 pub_hint = __atomic_load_n(&rcy->pp.pub_seq, __ATOMIC_RELAXED);

            (void)memset_s(&span, sizeof(span), 0, sizeof(span));
            if ((uint64)batch->space_size > rcy->pp.buf_ring.capacity) {
                OG_LOG_RUN_ERR("[DTC RCY] PP batch space_size=%u exceeds buf ring capacity %llu",
                               batch->space_size,
                               (unsigned long long)rcy->pp.buf_ring.capacity);
                status = OG_ERROR;
                break;
            }
            while (!rcy_pp_buf_ring_alloc(&rcy->pp, batch->space_size, pub_hint, &span, &dst)) {
                if (__atomic_load_n(&rcy->pp.pipeline_error, __ATOMIC_ACQUIRE) != OG_SUCCESS) {
                    status = OG_ERROR;
                    break;
                }
                cm_spin_sleep();
            }
            if (status != OG_SUCCESS) {
                break;
            }
            ret = memcpy_sp(dst, (size_t)batch->space_size, (char *)batch, batch->space_size);
            knl_securec_check(ret);
            pp_slot->result.span = span;
            pp_slot->result.buf_base = dst;
            pp_slot->node_idx = curr_node_idx;
            rcy_init_log_cursor(&cursor, (log_batch_t *)dst);
        } else {
            ret = memcpy_sp(DTC_RCY_CONTEXT->replay_ctx.buf_list[idx].aligned_buf, lgwr_buf_size, (char *)batch,
                            batch->space_size);
            knl_securec_check(ret);
            rcy_init_log_cursor(&cursor, (log_batch_t *)DTC_RCY_CONTEXT->replay_ctx.buf_list[idx].aligned_buf);
        }
        if (!rcy->pp.on) {
            DTC_RCY_CONTEXT->replay_ctx.node_id[idx] = curr_node_idx;
        }

        // call batch process function
        if ((rcy->pp.on && dtc_rcy_submit_batch_pp(session, &cursor, pp_slot) != OG_SUCCESS) ||
            (!rcy->pp.on && dtc_rcy_paral_replay_batch(session, &cursor, idx) != OG_SUCCESS)) {
            status = OG_ERROR;
        }
        OG_LOG_DEBUG_INF("[DTC RCY] paral replay redo log batch lfn=%llu, lsn=%llu, point [%u-%u/%u] has been"
                         " processed for instance=%u, session lsn=%llu",
                         (uint64)batch->head.point.lfn, batch->lsn, batch->head.point.rst_id, batch->head.point.asn,
                         batch->head.point.block_id, dtc_rcy->curr_node, session->kernel->lsn);
        if (status != OG_SUCCESS) {
            break;
        }
        if (dtc_rcy_check_is_end_restore_recovery()) {
            break;
        }

        if (dtc_rcy_fetch_log_batch(session, &batch, &curr_node_idx) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to extract log batch in paral replay");
            status = OG_ERROR;
            break;
        }
    }

    if (dtc_rcy_close_node_readers() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] close read log proc time out");
        return OG_ERROR;
    }

    bool32 keep_workers_for_rbp_fallback = (bool32)(!dtc_rcy->full_recovery &&
        KNL_RECOVERY_WITH_RBP(session->kernel) && !dtc_rcy->rbp_redo_fallback_used &&
        (status == OG_SUCCESS || rbp_knl_dtc_fallback_required(session)));
    dtc_rcy_wait_paral_replay_end(session, (bool32)!keep_workers_for_rbp_fallback);

    if (!rcy->pp.on) {
        dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->replay_ctx.buf_list, prarl_buf_list_size);
        dtc_rcy_free_list_in_analyze_paral(DTC_RCY_CONTEXT->replay_ctx.group_list, prarl_buf_list_size);
    }

    session->canceled = dtc_rcy->canceled ? OG_TRUE : OG_FALSE;
    OG_LOG_RUN_INF("[DTC RCY] dtc_rcy canceled=%u, session canceled=%u, covered_skip_groups=%llu, "
                   "covered_skip_noload=%llu",
                   dtc_rcy->canceled, session->canceled, g_dtc_rcy_rbp_covered_skip_groups,
                   g_dtc_rcy_rbp_covered_skip_noload);

    return status;
}

/* Ordinary recovery retains one round-robin reader for all nodes. */
static void try_to_read_no_log_node(thread_t *thread, uint32 *last_nod_log_buffer_index)
{
    OG_LOG_DEBUG_INF("[DTC RCY] dtc rcy try to read failed node");
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    knl_session_t *session = (knl_session_t *)thread->argument;
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;
    for (int j = 0; j < dtc_rcy->node_count; ++j) {
        dtc_rcy_node_t *node = &dtc_rcy->rcy_nodes[j];
        if (node->read_size[node->read_buf_write_index] != 0) {
            continue;
        }
        if (node->read_buf_ready[node->read_buf_write_index]) {
            cm_spin_sleep();
            OG_LOG_DEBUG_INF("[DTC RCY] read node read buffer is ready "
                             "node_id = %u read_buf_write_index=%u",
                             j, node->read_buf_write_index);
            continue;
        }
        if (last_nod_log_buffer_index[j] == OG_INVALID_ID32) {
            continue;
        }
        OG_LOG_DEBUG_INF("[DTC RCY] read node log proc read last failed node log last_failed_id=%u", j);
        uint32 read_size = 0;
        // try to read last failed node log
        node->read_size[node->read_buf_write_index] = OG_INVALID_ID32;
        if (dtc_read_node_log(dtc_rcy, session, j, &read_size) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] read node lod proc failed to load redo log of last failed node=%u", j);
            dtc_rcy->failed = OG_TRUE;
            session->canceled = OG_TRUE;
            return;
        }
        node->read_size[node->read_buf_write_index] = read_size;
        if (read_size != 0) {
            last_nod_log_buffer_index[j] = OG_INVALID_ID32;
            CM_MFENCE;
            node->read_buf_ready[node->read_buf_write_index] = OG_TRUE;
            node->read_buf_write_index = (node->read_buf_write_index + 1) % read_buf_size;
            OG_LOG_RUN_INF("[DTC RCY] read node lod proc last node log "
                           "success read_size = %u node=%u write_index=%u",
                           read_size, j, node->read_buf_write_index);
        }
    }
    OG_LOG_DEBUG_INF("[DTC RCY] dtc rcy finish try to read failed node");
}

static void dtc_rcy_read_legacy_logs_proc(thread_t *thread)
{
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;
    knl_session_t *session = (knl_session_t *)thread->argument;
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 last_nod_log_buffer_index[OG_MAX_INSTANCES];
#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
    uint64 wait_ready_count[OG_MAX_INSTANCES] = { 0 };
#endif
    for (uint32 i = 0; i < OG_MAX_INSTANCES; ++i) {
        last_nod_log_buffer_index[i] = OG_INVALID_ID32;
    }
    OG_LOG_RUN_INF("[DTC RCY] rcy read node log thread start "
                   "closed = %d result = %d ",
                   thread->closed, thread->result);
    while (!thread->closed) {
        bool32 ring_full = OG_TRUE;
        for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
            if (thread->closed) {
                break;
            }
            dtc_rcy_node_t *node = &dtc_rcy->rcy_nodes[i];
            if (node->read_buf_ready[node->read_buf_write_index]) {
                /*
                 * This node's write slot is still full (the apply side has
                 * not consumed it yet).  Remember that nothing was read this
                 * round; if every node is in this state, yield briefly below
                 * instead of spinning on the ready check at full CPU while
                 * the fetch side is held by the drain-certificate barrier.
                 */
#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
                if (i < OG_MAX_INSTANCES && dtc_rcy->phase == PHASE_ANALYSIS) {
                    wait_ready_count[i]++;
                    if ((wait_ready_count[i] % DTC_RCY_READ_WAIT_DIAG_INTERVAL) == 1) {
                        OG_LOG_RUN_WAR("[DTC RCY][analysis diag] read thread blocked by full ring: idx=%u node_id=%u "
                                       "wait_count=%llu read_idx=%u write_idx=%u ready_r=%u ready_w=%u "
                                       "read_size_r=%u read_size_w=%u read_pos_r=%u write_pos_r=%u "
                                       "recover_done=%u free_count=%lld used_count=%lld running=%d read_end=%u",
                                       i, node->node_id, wait_ready_count[i], node->read_buf_read_index,
                                       node->read_buf_write_index,
                                       (uint32)node->read_buf_ready[node->read_buf_read_index],
                                       (uint32)node->read_buf_ready[node->read_buf_write_index],
                                       node->read_size[node->read_buf_read_index],
                                       node->read_size[node->read_buf_write_index],
                                       node->read_pos[node->read_buf_read_index],
                                       node->write_pos[node->read_buf_read_index],
                                       (uint32)node->recover_done,
                                       dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.free_list),
                                       dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.used_list),
                                       cm_atomic32_get(&DTC_RCY_CONTEXT->analyze_ctx.running_thread_num),
                                       (uint32)DTC_RCY_CONTEXT->analyze_ctx.read_log_end_flag);
                        dtc_rcy_log_analyze_inflight();
                    }
                }
#endif
                continue;
            }
            ring_full = OG_FALSE;
#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
            if (i < OG_MAX_INSTANCES && dtc_rcy->phase == PHASE_ANALYSIS) {
                wait_ready_count[i] = 0;
            }
#endif
            uint32 read_size = 0;
            if (dtc_read_node_log(dtc_rcy, session, i, &read_size) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC RCY] read node log proc failed to "
                               "load redo log of crashed node=%u",
                               node->node_id);
                /*
                 * Propagate the read failure so the recovery main loop aborts
                 * cleanly (it checks dtc_rcy->failed / session->canceled),
                 * then leave the thread without touching the rcy context any
                 * further -- the LRPL side may be tearing it down.
                 */
                dtc_rcy->failed = OG_TRUE;
                session->canceled = OG_TRUE;
                thread->closed = OG_TRUE;
                break;
            }
            if (read_size == 0) {
                node->read_size[node->read_buf_write_index] = read_size;
                last_nod_log_buffer_index[i] = node->read_buf_write_index;
                /*
                 * Empty read (e.g. the per-node current file has no redo yet
                 * while the receiver is about to append): avoid spinning on
                 * re-aligning the same empty file; retry shortly.
                 */
                cm_sleep(1);
                continue;
            }
            last_nod_log_buffer_index[i] = OG_INVALID_ID32;
            try_to_read_no_log_node(thread, last_nod_log_buffer_index);
            OG_LOG_DEBUG_INF("[DTC RCY] read node log proc finish read node "
                             "log node_id=%u read_buf_write_index=%u",
                             node->node_id, node->read_buf_write_index);
            node->read_size[node->read_buf_write_index] = read_size;
            CM_MFENCE;
            node->read_buf_ready[node->read_buf_write_index] = OG_TRUE;
            node->read_buf_write_index = (node->read_buf_write_index + 1) % read_buf_size;
        }
        if (dtc_rcy->failed || session->canceled || thread->closed) {
            break;
        }
        if (ring_full && !thread->closed) {
            cm_sleep(1);
        }
    }
    thread->result = OG_TRUE;
    OG_LOG_RUN_INF("[DTC RCY] rcy read node log thread is closed, closed = %d result = %d ", thread->closed,
                   thread->result);
}

/*
 * Per-source reader thread.  Each rcy node has its own reader, so the read
 * progress of one source stream is fully decoupled from the others: every
 * stream can pre-fill its read ring up to RCY_NODE_READ_BUF_SIZE slots ahead
 * of the consumer without waiting for the other streams to be serviced by a
 * shared round-robin loop.
 */
void dtc_rcy_read_node_log_proc(thread_t *thread)
{
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *node = (dtc_rcy_node_t *)thread->argument;
    knl_session_t *session = node->read_session;
    uint32 node_idx = (uint32)(node - dtc_rcy->rcy_nodes);
    uint64 wait_ready_count = 0;

    OG_LOG_RUN_INF("[DTC RCY] rcy read node log thread start node_id=%u "
                   "closed = %d result = %d ",
                   node->node_id, thread->closed, thread->result);
    while (!thread->closed) {
        if (dtc_rcy->failed || session->canceled) {
            break;
        }
        if (dtc_rcy->cycle_target_reached) {
            /* The recovery thread sealed this cycle's immutable cut.  Redo
             * received afterwards stays in the stream file for the next
             * cycle; do not publish another in-memory read slot here. */
            cm_sleep(1);
            continue;
        }
        if (node->read_buf_ready[node->read_buf_write_index]) {
            /*
             * This node's write slot is still full (the apply side has not
             * consumed it yet).  Yield briefly instead of spinning on the
             * ready check at full CPU while the fetch side is held by the
             * drain-certificate barrier.  When a slot is consumed, this
             * reader refills it immediately, which is what lets the node's
             * whole ring act as read-ahead.
             */
            if (dtc_rcy->phase == PHASE_ANALYSIS) {
                wait_ready_count++;
#if DTC_RCY_ANALYZE_INFLIGHT_DIAG
                if ((wait_ready_count % DTC_RCY_READ_WAIT_DIAG_INTERVAL) == 1) {
                    OG_LOG_RUN_WAR("[DTC RCY][analysis diag] read thread blocked by full ring: idx=%u node_id=%u "
                                   "wait_count=%llu read_idx=%u write_idx=%u ready_r=%u ready_w=%u "
                                   "read_size_r=%u read_size_w=%u read_pos_r=%u write_pos_r=%u "
                                   "recover_done=%u free_count=%lld used_count=%lld running=%d read_end=%u",
                                   node_idx, node->node_id, wait_ready_count, node->read_buf_read_index,
                                   node->read_buf_write_index,
                                   (uint32)node->read_buf_ready[node->read_buf_read_index],
                                   (uint32)node->read_buf_ready[node->read_buf_write_index],
                                   node->read_size[node->read_buf_read_index],
                                   node->read_size[node->read_buf_write_index],
                                   node->read_pos[node->read_buf_read_index],
                                   node->write_pos[node->read_buf_read_index],
                                   (uint32)node->recover_done,
                                   dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.free_list),
                                   dtc_rcy_atomic_list_count(&DTC_RCY_CONTEXT->analyze_ctx.used_list),
                                   cm_atomic32_get(&DTC_RCY_CONTEXT->analyze_ctx.running_thread_num),
                                   (uint32)DTC_RCY_CONTEXT->analyze_ctx.read_log_end_flag);
                    dtc_rcy_log_analyze_inflight();
                }
#endif
            }
            cm_sleep(1);
            continue;
        }
        if (dtc_rcy->phase == PHASE_ANALYSIS) {
            wait_ready_count = 0;
        }
        uint64 frontier_revision = dtc_rcy_frontier_scan_begin(session, node->node_id);
        uint32 read_size = 0;

        if (dtc_read_node_log(dtc_rcy, session, node_idx, &read_size) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] read node log proc failed to "
                           "load redo log of crashed node=%u",
                           node->node_id);
            /*
             * Propagate the read failure so the recovery main loop aborts
             * cleanly (it checks dtc_rcy->failed / session->canceled), then
             * leave the thread without touching the rcy context any further
             * -- the LRPL side may be tearing it down.
             */
            dtc_rcy->failed = OG_TRUE;
            session->canceled = OG_TRUE;
            thread->closed = OG_TRUE;
            break;
        }
        if (read_size == 0) {
            /*
             * at_log_tail was reserved for redo_source EOF proofs but never
             * wired from the read paths, so drain certificates never activated
             * into active[] and BUILD/OPEN catch-up froze on the lagging
             * node's rcy_point LSN (cross-node frontier wait).  An empty read
             * on standby -- especially while wait_for_stream -- is exactly the
             * EOF moment where a published certificate may unblock peers.
             */
            if (node->at_log_tail || node->wait_for_stream || dtc_rcy_standby_replay(session)) {
                node->at_log_tail = OG_TRUE;
                dtc_rcy_frontier_scan_tail(session, node->node_id, frontier_revision);
            }
            node->read_size[node->read_buf_write_index] = read_size;
            /*
             * Empty read (e.g. the per-node current file has no redo yet
             * while the receiver is about to append): keep the source cursor
             * fixed and retry shortly.
             */
            cm_sleep(1);
            continue;
        }
        node->at_log_tail = OG_FALSE;
        OG_LOG_DEBUG_INF("[DTC RCY] read node log proc finish read node "
                         "log node_id=%u read_buf_write_index=%u",
                         node->node_id, node->read_buf_write_index);
        node->read_size[node->read_buf_write_index] = read_size;
        CM_MFENCE;
        if (node->read_buf_identity != NULL) {
            node->read_buf_identity[node->read_buf_write_index] = (redo_replay_identity_t){
                .runtime_id = node->read_runtime_id,
                .owner_epoch = node->read_owner_epoch,
                .configuration = node->read_configuration,
            };
        }

        __atomic_add_fetch(&node->checksum_generation, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&node->read_buf_ready[node->read_buf_write_index], OG_TRUE, __ATOMIC_RELEASE);
        if (node->pending_recv_valid) {
            dtc_rcy_publish_recv_point(node, node->read_owner_epoch, &node->pending_recv_point);
        }
        if (dtc_rcy->standby_async_round &&
            __atomic_load_n(&node->prefix_recheck_pending, __ATOMIC_RELAXED)) {
            __atomic_store_n(&node->prefix_recheck_pending, OG_FALSE, __ATOMIC_RELEASE);
        }
        node->read_buf_write_index = (node->read_buf_write_index + 1) % read_buf_size;
    }
    thread->result = OG_TRUE;
    OG_LOG_RUN_INF("[DTC RCY] rcy read node log thread is closed, node_id=%u closed = %d result = %d ",
                   node->node_id, thread->closed, thread->result);
}

static inline void dtc_rcy_next_phase(knl_session_t *session)
{
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy->phase = PHASE_RECOVERY;
    dtc_rcy->curr_node_idx = OG_INVALID_ID8;
    dtc_rcy->curr_node = OG_INVALID_ID8;
    dtc_rcy->curr_blk_size = OG_INVALID_ID16;
    dtc_rcy->curr_batch_lsn = OG_INVALID_ID64;
    dtc_rcy->next_admission_seq = 0;
    dtc_rcy->is_end_restore_recover = OG_FALSE;
    dtc_rcy->recovery_status = RECOVERY_REPLAY;
    dtc_rcy->cycle_target_reached = OG_FALSE;
    dtc_rcy->startup_safe_cut_reached = OG_FALSE;

    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        if (dtc_rcy_standby_file_source(session) && dtc_rcy->standby_recovery_lrp_targets) {
            /* Analysis selected a single globally ordered endpoint vector.
             * Replay must cover this same vector, including dependencies read
             * beyond an individual source's persisted minimum. */
            dtc_rcy->rcy_stat.rcy_log_points[i].lrp_point = dtc_rcy->rcy_log_points[i].rcy_point;
        }
        dtc_rcy->rcy_log_points[i].rcy_point = dtc_rcy->rcy_log_points[i].rcy_point_saved;
        dtc_rcy->rcy_log_points[i].rcy_write_point = dtc_rcy->rcy_log_points[i].rcy_point_saved;
        dtc_rcy->rcy_nodes[i].recover_done = OG_FALSE;
        dtc_rcy->rcy_nodes[i].ulog_exist_data = OG_TRUE;
        /*
         * ANALYSIS and RECOVERY use separate read-log threads. The replay phase must start with an empty ring;
         * otherwise a stale ready bit from analysis can make the new reader wait forever while the consumer waits
         * for a freshly filled read_size.
         */
        dtc_rcy->rcy_nodes[i].read_buf_read_index = 0;
        dtc_rcy->rcy_nodes[i].read_buf_write_index = 0;
        for (int j = 0; j < read_buf_size; ++j) {
            dtc_rcy->rcy_nodes[i].checksum_cached_valid = OG_FALSE;
            dtc_rcy->rcy_nodes[i].read_buf_ready[j] = OG_FALSE;
            dtc_rcy->rcy_nodes[i].read_pos[j] = 0;
            dtc_rcy->rcy_nodes[i].write_pos[j] = 0;
            dtc_rcy->rcy_nodes[i].read_size[j] = OG_INVALID_ID32;
            dtc_rcy->rcy_nodes[i].not_finished[j] = OG_TRUE;
        }
        dtc_rcy->rcy_nodes[i].latest_lsn = 0;
        dtc_rcy->rcy_nodes[i].latest_rcy_end_lsn = 0;
        dtc_rcy->rcy_nodes[i].para_peek_ready = OG_FALSE;
        /*
         * Same seeding as dtc_init_node / dtc_rcy_runtime_tail_set_start:
         * the barrier floor starts at the applied point so a drained stream
         * is immediately "read caught up" and its certificate can lift the
         * frontier; a stream with an unread backlog keeps recv_lfn below
         * stream_flushed_lfn until the read thread consumes it, which is the
         * conservative gate that prevents out-of-LSN-order page replay.
         */
        log_point_t unread = {0};
        dtc_rcy_publish_recv_point(&dtc_rcy->rcy_nodes[i], 0, &unread);
        dtc_rcy->rcy_nodes[i].pending_recv_valid = OG_FALSE;
        dtc_rcy->rcy_nodes[i].recv_lsn = dtc_rcy->rcy_log_points[i].lsn;
        dtc_rcy->rcy_nodes[i].recv_lfn = (uint64)dtc_rcy->rcy_log_points[i].rcy_point.lfn;
        if (cm_dbs_is_enable_dbs() && session->kernel->db.recover_for_restore) {
            dtc_rcy->rcy_log_points[i].rcy_point.asn = 0;
            dtc_rcy->rcy_log_points[i].rcy_point.block_id = OG_INFINITE32;
            dtc_rcy->rcy_log_points[i].rcy_write_point.asn = 0;
            dtc_rcy->rcy_log_points[i].rcy_write_point.block_id = OG_INFINITE32;
            OG_LOG_RUN_INF("[DTC RCY] dtc_rcy_next_phase dtc_rcy->rcy_write_log_points[i].rcy_point.asn = %u",
                           dtc_rcy->rcy_log_points[i].rcy_point.asn);
        }
    }
}

static status_t dtc_rcy_full_recovery_replay(knl_session_t *session, dtc_rcy_stat_t *stat)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    timeval_t begin_time;
    ELAPSED_BEGIN(begin_time);
    if (dtc_rcy->paral_rcy) {
        if (dtc_rcy_replay_batches_paral(session) != OG_SUCCESS) {
            return OG_ERROR;
        }
    } else {
        if (dtc_rcy_process_batches(session) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    ELAPSED_END(begin_time, stat->last_rcy_replay_elapsed);
    return OG_SUCCESS;
}

static void dtc_rcy_rbp_clear_lfn_point_maps(dtc_rcy_context_t *dtc_rcy)
{
    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        CM_FREE_PTR(dtc_rcy->rbp_lfn_point_maps[i].entries);
        dtc_rcy->rbp_lfn_point_maps[i].count = 0;
        dtc_rcy->rbp_lfn_point_maps[i].capacity = 0;
    }
}

static void dtc_rcy_rbp_reset_lfn_point_maps(dtc_rcy_context_t *dtc_rcy)
{
    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        dtc_rcy->rbp_lfn_point_maps[i].count = 0;
    }
}

static status_t dtc_rcy_rbp_ensure_lfn_point_capacity(dtc_rbp_lfn_point_map_t *map, uint32 required)
{
    uint32 new_capacity;
    uint64 old_size;
    uint64 new_size;
    dtc_rbp_lfn_point_entry_t *new_entries = NULL;

    if (required <= map->capacity) {
        return OG_SUCCESS;
    }

    new_capacity = (map->capacity == 0) ? 1024 : map->capacity;
    while (new_capacity < required) {
        if (new_capacity > (uint32)(OG_INVALID_ID32 / 2)) {
            OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)required * sizeof(dtc_rbp_lfn_point_entry_t),
                           "dtc rbp lfn point map");
            return OG_ERROR;
        }
        new_capacity *= 2;
    }

    old_size = (uint64)map->count * sizeof(dtc_rbp_lfn_point_entry_t);
    new_size = (uint64)new_capacity * sizeof(dtc_rbp_lfn_point_entry_t);
    new_entries = (dtc_rbp_lfn_point_entry_t *)malloc(new_size);
    if (new_entries == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, new_size, "dtc rbp lfn point map");
        return OG_ERROR;
    }

    if (map->count > 0) {
        errno_t err = memcpy_sp(new_entries, new_size, map->entries, old_size);
        knl_securec_check(err);
    }
    CM_FREE_PTR(map->entries);
    map->entries = new_entries;
    map->capacity = new_capacity;
    return OG_SUCCESS;
}

static bool32 dtc_rcy_get_point_bounds(knl_session_t *session, uint32 inst_node_id, const log_point_t *pt,
    dtc_rcy_point_bounds_t *bounds)
{
    logfile_set_t *log_set = NULL;
    log_file_t *file = NULL;
    errno_t err;

    if (bounds == NULL || pt == NULL || inst_node_id >= OG_MAX_INSTANCES) {
        return OG_FALSE;
    }

    err = memset_sp(bounds, sizeof(dtc_rcy_point_bounds_t), 0, sizeof(dtc_rcy_point_bounds_t));
    knl_securec_check(err);

    log_set = LOGFILE_SET(session, inst_node_id);
    for (uint32 i = 0; i < log_set->logfile_hwm; i++) {
        file = &log_set->items[i];
        if (LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }
        if (file->head.rst_id != pt->rst_id || file->head.asn != pt->asn) {
            continue;
        }
        bounds->found = OG_TRUE;
        bounds->blk_size = file->ctrl->block_size;
        if (bounds->blk_size == 0) {
            bounds->blk_size = 512;
        }
        bounds->write_pos = file->head.write_pos;
        bounds->ctrl_size = (uint64)file->ctrl->size;
        bounds->max_blk_by_write_pos = bounds->write_pos / (uint64)bounds->blk_size;
        bounds->read_offset = (uint64)pt->block_id * (uint64)bounds->blk_size;
        bounds->use_logical_file_size = (file->ctrl->status == LOG_FILE_CURRENT) ? OG_TRUE : OG_FALSE;
        err = strncpy_s(bounds->file_name, OG_FILE_NAME_BUFFER_SIZE, file->ctrl->name, strlen(file->ctrl->name));
        knl_securec_check(err);
        bounds->offset_gt_write_pos = (bounds->read_offset >= bounds->write_pos) ? OG_TRUE : OG_FALSE;
        return OG_TRUE;
    }
    return OG_FALSE;
}

static void dtc_rcy_rbp_log_root_cause(knl_session_t *session, uint32 inst_node_id, const char *tag, const char *reason,
    const log_point_t *cursor, const log_batch_t *batch, const dtc_rcy_point_bounds_t *bounds, uint32 blk_before,
    uint32 blk_after)
{
#ifdef DTC_RCY_RBP_ROOT_TRACE
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint64 head_lfn = (batch != NULL) ? (uint64)batch->head.point.lfn : 0;
    uint32 head_blk = (batch != NULL) ? batch->head.point.block_id : 0;
    uint32 head_asn = (batch != NULL) ? batch->head.point.asn : 0;
    uint32 space_size = (batch != NULL) ? batch->space_size : 0;
    uint32 batch_size = (batch != NULL) ? batch->size : 0;

    if (dtc_rcy->full_recovery) {
        return;
    }

    OG_LOG_RUN_ERR("[DTC RCY][RBP][partial][ROOT] %s inst=%u phase=%u reason=%s "
                   "file=%s write_pos=%llu ctrl_size=%llu max_blk_by_write_pos=%llu use_logical_file_size=%u "
                   "cursor[rst%u asn%u blk%u lfn%llu lsn%llu] off=%llu off_gt_write_pos=%u "
                   "head[asn%u blk%u lfn%llu] batch_size=%u space_size=%u blk_before=%u blk_after=%u",
                   tag, inst_node_id, (uint32)dtc_rcy->phase, reason,
                   bounds != NULL && bounds->found ? bounds->file_name : "unknown",
                   bounds != NULL && bounds->found ? bounds->write_pos : 0,
                   bounds != NULL && bounds->found ? bounds->ctrl_size : 0,
                   bounds != NULL && bounds->found ? bounds->max_blk_by_write_pos : 0,
                   bounds != NULL && bounds->found ? (uint32)bounds->use_logical_file_size : 0,
                   cursor != NULL ? (uint32)cursor->rst_id : 0, cursor != NULL ? cursor->asn : 0,
                   cursor != NULL ? cursor->block_id : 0, cursor != NULL ? (uint64)cursor->lfn : 0,
                   cursor != NULL ? cursor->lsn : 0,
                   bounds != NULL && bounds->found ? bounds->read_offset : 0,
                   bounds != NULL && bounds->found ? (uint32)bounds->offset_gt_write_pos : 0,
                   head_asn, head_blk, head_lfn, batch_size, space_size, blk_before, blk_after);
#else
    (void)session;
    (void)inst_node_id;
    (void)tag;
    (void)reason;
    (void)cursor;
    (void)batch;
    (void)bounds;
    (void)blk_before;
    (void)blk_after;
#endif
}

static void dtc_rcy_rbp_check_point_root(knl_session_t *session, uint32 inst_node_id, const char *tag,
    const char *reason, const log_point_t *cursor, const log_batch_t *batch, uint32 blk_before, uint32 blk_after)
{
    dtc_rcy_point_bounds_t bounds;

    if (cursor == NULL || inst_node_id >= OG_MAX_INSTANCES || !dtc_rcy_get_point_bounds(session, inst_node_id, cursor,
        &bounds)) {
        return;
    }
    if (cursor->block_id <= bounds.max_blk_by_write_pos && bounds.max_blk_by_write_pos != 0) {
        return;
    }
    dtc_rcy_rbp_log_root_cause(session, inst_node_id, tag, reason, cursor, batch, &bounds, blk_before, blk_after);
}

static void dtc_rcy_rbp_check_cursor_fly_first(knl_session_t *session, uint32 inst_node_id, const char *tag,
    const char *reason, const log_point_t *cursor, const log_batch_t *batch, uint32 blk_before, uint32 blk_after)
{
    if (inst_node_id >= OG_MAX_INSTANCES || g_rbp_root_first_cursor_fly[inst_node_id]) {
        return;
    }
    dtc_rcy_point_bounds_t bounds;
    if (cursor == NULL || !dtc_rcy_get_point_bounds(session, inst_node_id, cursor, &bounds)) {
        return;
    }
    if (cursor->block_id <= bounds.max_blk_by_write_pos || bounds.max_blk_by_write_pos == 0) {
        return;
    }
    g_rbp_root_first_cursor_fly[inst_node_id] = OG_TRUE;
    dtc_rcy_rbp_log_root_cause(session, inst_node_id, tag, reason, cursor, batch, &bounds, blk_before, blk_after);
}

static void dtc_rcy_rbp_reset_root_diag(uint32 inst_node_id)
{
    if (inst_node_id < OG_MAX_INSTANCES) {
        g_rbp_root_first_cursor_fly[inst_node_id] = OG_FALSE;
    }
}

static status_t dtc_rcy_rbp_save_lfn_point(dtc_rbp_lfn_point_map_t *map, uint64 lfn,
    log_point_t point, log_point_t headPoint)
{
    if (map->count > 0 && map->entries[map->count - 1].lfn == lfn) {
        map->entries[map->count - 1].point = point;
        map->entries[map->count - 1].head_point = headPoint;
        return OG_SUCCESS;
    }

    if (dtc_rcy_rbp_ensure_lfn_point_capacity(map, map->count + 1) != OG_SUCCESS) {
        return OG_ERROR;
    }
    map->entries[map->count].lfn = lfn;
    map->entries[map->count].point = point;
    map->entries[map->count].head_point = headPoint;
    map->count++;
    return OG_SUCCESS;
}

static status_t dtc_rcy_rbp_record_lfn_point(knl_session_t *session, uint32 node_id, log_batch_t *batch,
    log_point_t *point)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *rcy_node = NULL;
    log_point_t mapped_point;
    dtc_rcy_point_bounds_t bounds;
    uint32 blk_size = 512;
    uint32 blk_before;
    uint32 blk_after;

    if (dtc_rcy->phase != PHASE_ANALYSIS || !dtc_rcy_rbp_partial_collecting(session) ||
        node_id >= OG_MAX_INSTANCES || batch == NULL || point == NULL || batch->head.point.lfn == 0) {
        return OG_SUCCESS;
    }

    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        if ((uint32)dtc_rcy->rcy_log_points[i].node_id == node_id) {
            rcy_node = &dtc_rcy->rcy_nodes[i];
            break;
        }
    }
    if (rcy_node != NULL && rcy_node->blk_size != 0) {
        blk_size = rcy_node->blk_size;
    }
    if (batch->space_size < blk_size) {
        return OG_SUCCESS;
    }

    /* End-of-batch position from batch header; do not copy post-fetch rcy_point asn/block. */
    mapped_point = batch->head.point;
    mapped_point.lsn = batch->lsn;
    blk_before = mapped_point.block_id;
    mapped_point.block_id += batch->space_size / blk_size;
    blk_after = mapped_point.block_id;

    if (batch->head.point.asn != point->asn || batch->head.point.rst_id != point->rst_id) {
        if (dtc_rcy_get_point_bounds(session, node_id, &mapped_point, &bounds)) {
            dtc_rcy_rbp_log_root_cause(session, node_id, "map_record", "ASN_MISMATCH_USE_BATCH_HEAD", &mapped_point,
                batch, &bounds, blk_before, blk_after);
        }
    }

    if (dtc_rcy_get_point_bounds(session, node_id, &mapped_point, &bounds) &&
        mapped_point.block_id > bounds.max_blk_by_write_pos) {
        dtc_rcy_rbp_log_root_cause(session, node_id, "map_record",
            bounds.use_logical_file_size ? "BEYOND_WRITE_POS_CURRENT_DIAG" : "BEYOND_WRITE_POS_SKIP_MAP",
            &mapped_point, batch, &bounds, blk_before, blk_after);
        if (!bounds.use_logical_file_size) {
            return OG_SUCCESS;
        }
    }

    return dtc_rcy_rbp_save_lfn_point(&dtc_rcy->rbp_lfn_point_maps[node_id], mapped_point.lfn, mapped_point,
        batch->head.point);
}

static bool32 dtc_rcy_rbp_resolve_lfn_point(dtc_rcy_context_t *dtc_rcy, uint32 node_id, uint64 lfn,
    log_point_t *point, log_point_t *headPoint)
{
    dtc_rbp_lfn_point_map_t *map = NULL;

    if (node_id >= OG_MAX_INSTANCES || lfn == 0 || point == NULL) {
        return OG_FALSE;
    }

    map = &dtc_rcy->rbp_lfn_point_maps[node_id];
    for (uint32 i = map->count; i > 0; i--) {
        if (map->entries[i - 1].lfn == lfn) {
            *point = map->entries[i - 1].point;
            if (headPoint != NULL) {
                *headPoint = map->entries[i - 1].head_point;
            }
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static status_t dtc_rcy_rbp_resolve_ckpt_resp(knl_session_t *session, uint32 node_id, rbp_read_ckpt_resp_t *resp)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    log_point_t point;
    log_point_t head_point = { 0 };

    if (node_id >= OG_MAX_INSTANCES) {
        return OG_ERROR;
    }

    /*
     * Parallel redo is addressed by curr_lsn, and that value is already in lfn and lsn.
     * The analysis map is an exact serial file-LFN index, so a prefix that is not some
     * batch's lfn would be rejected and the RBP window would never be used.
     */
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        return OG_SUCCESS;
    }

    if (resp->begin_point.lfn != 0 &&
        dtc_rcy_rbp_resolve_lfn_point(dtc_rcy, node_id, resp->begin_point.lfn, &point, NULL)) {
        resp->begin_point = point;
    }

    if (resp->rcy_point.lfn != 0 &&
        !dtc_rcy_rbp_resolve_lfn_point(dtc_rcy, node_id, resp->rcy_point.lfn, &point, &head_point)) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] node %u cannot resolve rcy_lfn %llu from analysis map",
                       node_id, (uint64)resp->rcy_point.lfn);
        return OG_ERROR;
    }
    if (resp->rcy_point.lfn != 0) {
        resp->rcy_point = point;
        dtc_rcy->rbp_rcy_head_points[node_id] = head_point;
        dtc_rcy_rbp_check_point_root(session, node_id, "resolve", "RESOLVE_RCY_POINT_BEYOND_WRITE_POS", &point, NULL,
            0, point.block_id);
    }

    if (resp->lrp_point.lfn != 0 &&
        !dtc_rcy_rbp_resolve_lfn_point(dtc_rcy, node_id, resp->lrp_point.lfn, &point, NULL)) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] node %u cannot resolve lrp_lfn %llu from analysis map",
                       node_id, (uint64)resp->lrp_point.lfn);
        return OG_ERROR;
    }
    if (resp->lrp_point.lfn != 0) {
        resp->lrp_point = point;
    }

    return OG_SUCCESS;
}

static void dtc_rcy_rbp_update_global_lrp(knl_session_t *session, uint32 node_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    log_context_t *redo_ctx = &session->kernel->redo_ctx;
    uint64 lrp_lsn = MAX(dtc_rcy->rbp_lrp_points[node_id].lsn, dtc_rcy->rbp_max_lsns[node_id]);

    if (lrp_lsn > dtc_rcy->rbp_global_lrp_lsn) {
        dtc_rcy->rbp_global_lrp_lsn = lrp_lsn;
        redo_ctx->rbp_lrp_point = dtc_rcy->rbp_lrp_points[node_id];
        redo_ctx->rbp_lrp_point.lsn = lrp_lsn;
    }
}

/* Reset per-node RBP snapshot before each prepare so one recovery round does not leak state into the next one. */
static void dtc_rcy_rbp_reset_state(dtc_rcy_context_t *dtc_rcy)
{
    errno_t err;

    err = memset_sp(dtc_rcy->rbp_window_valid, sizeof(dtc_rcy->rbp_window_valid), 0, sizeof(dtc_rcy->rbp_window_valid));
    knl_securec_check(err);
    err = memset_sp(dtc_rcy->rbp_read_planned, sizeof(dtc_rcy->rbp_read_planned), 0,
                    sizeof(dtc_rcy->rbp_read_planned));
    knl_securec_check(err);
    err = memset_sp(dtc_rcy->rbp_jump_taken, sizeof(dtc_rcy->rbp_jump_taken), 0, sizeof(dtc_rcy->rbp_jump_taken));
    knl_securec_check(err);
    err = memset_sp(dtc_rcy->rbp_begin_points, sizeof(dtc_rcy->rbp_begin_points), 0, sizeof(dtc_rcy->rbp_begin_points));
    knl_securec_check(err);
    err = memset_sp(dtc_rcy->rbp_rcy_points, sizeof(dtc_rcy->rbp_rcy_points), 0, sizeof(dtc_rcy->rbp_rcy_points));
    knl_securec_check(err);
    err = memset_sp(dtc_rcy->rbp_rcy_head_points, sizeof(dtc_rcy->rbp_rcy_head_points), 0,
                    sizeof(dtc_rcy->rbp_rcy_head_points));
    knl_securec_check(err);
    err = memset_sp(dtc_rcy->rbp_lrp_points, sizeof(dtc_rcy->rbp_lrp_points), 0, sizeof(dtc_rcy->rbp_lrp_points));
    knl_securec_check(err);
    err = memset_sp(dtc_rcy->rbp_skip_points, sizeof(dtc_rcy->rbp_skip_points), 0, sizeof(dtc_rcy->rbp_skip_points));
    knl_securec_check(err);
    err = memset_sp(dtc_rcy->rbp_max_lsns, sizeof(dtc_rcy->rbp_max_lsns), 0, sizeof(dtc_rcy->rbp_max_lsns));
    knl_securec_check(err);
    dtc_rcy->rbp_global_lrp_lsn = 0;
    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        dtc_rcy_rbp_reset_root_diag(i);
    }
}

/*
 * Multi-node v6 uses each node's RBP window as the upper bound of what that node can skip.
 * The window is usable only when:
 * - server-side window itself is valid;
 * - local merged analysis has already covered the newest page LSN returned by that server.
 *
 * DTC lfn is node-local, so redo_ctx->redo_end_point.lfn cannot be compared with a specific node server's lrp_lfn.
 * Use rbp_aly_lsn/max_lsn for cross-node WAL coverage; keep lfn comparisons only for per-node window membership.
 */
static bool32 dtc_rcy_rbp_window_usable(knl_session_t *session, rbp_read_ckpt_resp_t *resp)
{
    log_context_t *redo_ctx = &session->kernel->redo_ctx;

    if (!KNL_RBP_SAFE(session->kernel) || redo_ctx->rbp_aly_result.rbp_unsafe ||
        resp->rbp_unsafe || resp->begin_point.lfn == 0 || resp->rcy_point.lfn == 0) {
        return OG_FALSE;
    }

    if (!LOG_LFN_LT(resp->begin_point, resp->rcy_point)) {
        return OG_FALSE;
    }

    if (redo_ctx->rbp_aly_lsn < resp->max_lsn) {
        return OG_FALSE;
    }

    return OG_TRUE;
}

static bool32 dtc_rcy_rbp_point_before_window(log_point_t *point, log_point_t *begin_point)
{
    return LOG_LFN_LT(*point, *begin_point);
}

static bool32 dtc_rcy_rbp_point_reach_window_end(log_point_t *point, log_point_t *rcy_point)
{
    return (bool32)!LOG_LFN_LT(*point, *rcy_point);
}

static uint32 dtc_rcy_rbp_candidate_count(dtc_rcy_context_t *dtc_rcy, bool8 *candidate_nodes)
{
    uint32 count = 0;

    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        uint32 node_id = (uint32)dtc_rcy->rcy_log_points[i].node_id;
        if (node_id < OG_MAX_INSTANCES && candidate_nodes[node_id]) {
            count++;
        }
    }
    return count;
}

static void dtc_rcy_rbp_set_candidate_planned(dtc_rcy_context_t *dtc_rcy, bool8 *candidate_nodes,
    bool8 planned)
{
    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        uint32 node_id = (uint32)dtc_rcy->rcy_log_points[i].node_id;
        if (node_id < OG_MAX_INSTANCES && candidate_nodes[node_id]) {
            dtc_rcy->rbp_read_planned[node_id] = planned;
        }
    }
}

static uint32 dtc_rcy_rbp_planned_count(dtc_rcy_context_t *dtc_rcy)
{
    uint32 count = 0;

    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        uint32 node_id = (uint32)dtc_rcy->rcy_log_points[i].node_id;
        if (node_id < OG_MAX_INSTANCES && dtc_rcy->rbp_read_planned[node_id]) {
            count++;
        }
    }

    return count;
}

static void dtc_rcy_rbp_disable_planned_nodes(dtc_rcy_context_t *dtc_rcy)
{
    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        uint32 node_id = (uint32)dtc_rcy->rcy_log_points[i].node_id;
        if (node_id < OG_MAX_INSTANCES) {
            dtc_rcy->rbp_read_planned[node_id] = OG_FALSE;
        }
    }
}

static status_t dtc_rcy_rbp_query_and_cache_node_window(knl_session_t *session, uint32 node_id,
    rbp_read_ckpt_resp_t *resp, const char *stage)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    log_context_t *redo_ctx = &session->kernel->redo_ctx;

    if (node_id >= OG_MAX_INSTANCES) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] %s: invalid node id %u", stage, node_id);
        return OG_ERROR;
    }

    dtc_rcy->rbp_window_valid[node_id] = OG_FALSE;
    for (uint32 retry = 0; retry < 3; retry++) {
        if (rbp_knl_query_rbp_point_by_node(session, node_id, resp, OG_TRUE) == OG_SUCCESS) {
            break;
        }
        if (retry == 2) {
            OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] %s: node %u READ_CKPT failed after 3 retries", stage, node_id);
            return OG_ERROR;
        }
        cm_sleep(10);
    }
    if (dtc_rcy_rbp_resolve_ckpt_resp(session, node_id, resp) != OG_SUCCESS) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] %s: node %u READ_CKPT point resolve failed", stage, node_id);
        return OG_ERROR;
    }

    dtc_rcy->rbp_begin_points[node_id] = resp->begin_point;
    dtc_rcy->rbp_rcy_points[node_id] = resp->rcy_point;
    dtc_rcy->rbp_lrp_points[node_id] = resp->lrp_point;
    dtc_rcy->rbp_max_lsns[node_id] = resp->max_lsn;
    dtc_rcy->rbp_window_valid[node_id] = dtc_rcy_rbp_window_usable(session, resp);
    if (!dtc_rcy->rbp_window_valid[node_id]) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] %s: node %u window unusable begin_lfn=%llu rcy_lfn=%llu "
                       "lrp_lfn=%llu max_lsn=%llu rbp_aly_lsn=%llu",
                       stage, node_id, (uint64)resp->begin_point.lfn, (uint64)resp->rcy_point.lfn,
                       (uint64)resp->lrp_point.lfn, resp->max_lsn, redo_ctx->rbp_aly_lsn);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t dtc_rcy_rbp_begin_planned_read(knl_session_t *session, bool8 *candidate_nodes, const char *stage,
    bool32 *planned)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 candidate_count = dtc_rcy_rbp_candidate_count(dtc_rcy, candidate_nodes);

    if (planned != NULL) {
        *planned = OG_FALSE;
    }
    if (candidate_count == 0) {
        return OG_SUCCESS;
    }

    dtc_rcy_rbp_set_candidate_planned(dtc_rcy, candidate_nodes, OG_TRUE);
    if (rbp_knl_begin_dtc_read(session) != OG_SUCCESS) {
        dtc_rcy_rbp_set_candidate_planned(dtc_rcy, candidate_nodes, OG_FALSE);
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] %s READ_BEGIN failed for all candidate nodes, keep redo recovery",
                       stage);
        return OG_SUCCESS;
    }

    if (planned != NULL) {
        *planned = (bool32)(dtc_rcy_rbp_planned_count(dtc_rcy) > 0);
    }
    return OG_SUCCESS;
}

static void dtc_rcy_rbp_save_verify_node(knl_session_t *session, uint32 node_id)
{
    rbp_context_t *rbp_context = &session->kernel->rbp_context;
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 idx = rbp_context->dtc_verify_node_count;

    for (uint32 i = 0; i < rbp_context->dtc_verify_node_count; i++) {
        if (rbp_context->dtc_verify_nodes[i] == node_id) {
            idx = i;
            break;
        }
    }

    if (idx >= OG_MAX_INSTANCES) {
        return;
    }
    if (idx == rbp_context->dtc_verify_node_count) {
        rbp_context->dtc_verify_node_count++;
    }
    rbp_context->dtc_verify_nodes[idx] = node_id;
    rbp_context->dtc_verify_skip_points[idx] = dtc_rcy->rbp_skip_points[node_id];
    rbp_context->dtc_verify_rcy_points[idx] = dtc_rcy->rbp_rcy_points[node_id];
}

static void dtc_rcy_rbp_stage_jump_node(knl_session_t *session, uint32 node_idx)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    reform_rcy_node_t *node = &dtc_rcy->rcy_log_points[node_idx];
    uint32 node_id = (uint32)node->node_id;
    log_point_t skip_point = node->rcy_point;

    dtc_rcy->rbp_skip_points[node_id] = skip_point;
    dtc_rcy->rbp_jump_taken[node_id] = OG_TRUE;
    dtc_rcy_rbp_save_verify_node(session, node_id);
    /*
     * Parallel groups are not an LFN prefix. Moving the replay cursor to the window end drops
     * redo that is still the only copy of some pages. Leave the cursor. jump_taken still admits
     * RBP images. A group is skipped only when every entered page is covered, the group has no
     * redo outside those pages, and no enter is ENTER_PAGE_NO_READ.
     */
    dtc_rcy_rbp_update_global_lrp(session, node_id);
    if (!ENABLE_PARA_LOG_FLUSH(session)) {
        node->rcy_point = dtc_rcy->rbp_rcy_points[node_id];
        node->rcy_write_point = dtc_rcy->rbp_rcy_points[node_id];
        dtc_rcy->rcy_nodes[node_idx].recovery_read_end_point = dtc_rcy->rbp_rcy_head_points[node_id];
    }

    dtc_rcy_rbp_check_point_root(session, node_id, "staged_jump", "JUMP_TARGET_BEYOND_WRITE_POS",
        &dtc_rcy->rbp_rcy_points[node_id], NULL, 0, dtc_rcy->rbp_rcy_points[node_id].block_id);
}

static status_t dtc_rcy_try_delayed_rbp_jump(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 jump_count = 0;

    if (dtc_rcy->full_recovery || dtc_rcy->phase != PHASE_RECOVERY || !KNL_RECOVERY_WITH_RBP(session->kernel) ||
        !KNL_RBP_ENABLE(session->kernel) || !KNL_RBP_FOR_RECOVERY(session->kernel) ||
        session->kernel->db.recover_for_restore || !KNL_RBP_SAFE(session->kernel)) {
        return OG_SUCCESS;
    }
    if (rbp_knl_dtc_read_failed(session)) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] skip delayed jump because RBP read failed, "
                       "abort read phase and keep redo recovery");
        rbp_knl_abort_dtc_read(session);
        dtc_rcy_rbp_disable_planned_nodes(dtc_rcy);
        return OG_SUCCESS;
    }

    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        uint32 node_id = (uint32)dtc_rcy->rcy_log_points[i].node_id;
        log_point_t *point = &dtc_rcy->rcy_log_points[i].rcy_point;
        if (node_id >= OG_MAX_INSTANCES || !dtc_rcy->rbp_read_planned[node_id] ||
            dtc_rcy->rbp_jump_taken[node_id]) {
            continue;
        }
        if (!dtc_rcy->full_recovery && dtc_rcy->rbp_partial_jump_disabled[node_id]) {
            continue;
        }
        if (dtc_rcy_rbp_point_before_window(point, &dtc_rcy->rbp_begin_points[node_id])) {
            continue;
        }
        if (dtc_rcy_rbp_point_reach_window_end(point, &dtc_rcy->rbp_rcy_points[node_id])) {
            if (ENABLE_PARA_LOG_FLUSH(session)) {
                OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                     "[DTC RCY][RBP][para] node %u rcy lfn %llu already at window end %llu, keep redo",
                                     node_id, (uint64)point->lfn,
                                     (uint64)dtc_rcy->rbp_rcy_points[node_id].lfn);
                continue;
            }
            OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] staged jump invariant broken: node %u point lfn %llu reached rcy lfn %llu "
                           "before jump",
                           node_id, (uint64)point->lfn, (uint64)dtc_rcy->rbp_rcy_points[node_id].lfn);
            return OG_ERROR;
        }
        if (rbp_knl_dtc_read_failed(session)) {
            OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] skip delayed jump node %u because RBP read failed, "
                           "abort read phase and keep redo recovery", node_id);
            rbp_knl_abort_dtc_read(session);
            dtc_rcy_rbp_disable_planned_nodes(dtc_rcy);
            return OG_SUCCESS;
        }

        dtc_rcy_rbp_stage_jump_node(session, i);
        jump_count++;
    }

    if (jump_count == 0) {
        return OG_SUCCESS;
    }

    return OG_SUCCESS;
}

bool32 dtc_rcy_rbp_partial_item_need_verify(knl_session_t *session, page_id_t page_id, uint32 node_id, uint64 lfn,
    uint64 expect_lsn)
{
    if (!OGRAC_PART_RECOVERY(session)) {
        return OG_TRUE;
    }

    rcy_set_item_t *rcy_item = dtc_rcy_get_item_internal(page_id);
    if (rcy_item == NULL) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] verify keeps page %u-%u required: node=%u lfn=%llu "
                       "expect_lsn=%llu is not in rcy_set",
                       page_id.file, page_id.page, node_id, (uint64)lfn, expect_lsn);
        return OG_TRUE;
    }
    if (!rcy_item->need_replay) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

uint64 dtc_rcy_rbp_partial_expect_lsn(knl_session_t *session, page_id_t page_id, uint64 item_lsn)
{
    rbp_partial_item_t *partial_item;

    if (!OGRAC_PART_RECOVERY(session)) {
        return item_lsn;
    }

    partial_item = dtc_rcy_rbp_partial_get_item(page_id);
    return dtc_rcy_rbp_partial_get_expect_lsn(partial_item);
}

void dtc_rcy_rbp_partial_mark_verified(knl_session_t *session, page_id_t page_id, uint32 node_id, uint64 lsn)
{
    rbp_partial_item_t *partial_item;

    (void)node_id;
    (void)lsn;

    if (!OGRAC_PART_RECOVERY(session)) {
        return;
    }

    partial_item = dtc_rcy_rbp_partial_get_item(page_id);
    if (partial_item != NULL) {
        dtc_rcy_rbp_partial_mark_item_verified(partial_item);
        return;
    }

    rcy_set_item_t *rcy_item = dtc_rcy_get_item_internal(page_id);
    if (rcy_item == NULL || !rcy_item->need_replay) {
        return;
    }

    rcy_item->rbp_verified = OG_TRUE;
}

uint64 dtc_rcy_rbp_partial_get_expect_lsn(rbp_partial_item_t *item)
{
    if (item == NULL || item->rcy_item == NULL || !item->rcy_item->need_replay) {
        return 0;
    }
    return item->expect_lsn;
}

uint64 dtc_rcy_rbp_partial_get_local_guard_lsn(rbp_partial_item_t *item)
{
    return item == NULL ? 0 : (uint64)cm_atomic_get(&item->local_guard_lsn);
}

void dtc_rcy_rbp_partial_update_local_guard(rbp_partial_item_t *item, uint64 guard_lsn)
{
    int64 current;

    if (item == NULL || !item->required || guard_lsn == 0) {
        return;
    }

    current = cm_atomic_get(&item->local_guard_lsn);
    while ((uint64)current < guard_lsn) {
        if (cm_atomic_cas(&item->local_guard_lsn, current, (int64)guard_lsn)) {
            return;
        }
        current = cm_atomic_get(&item->local_guard_lsn);
    }
}

void dtc_rcy_rbp_partial_update_candidate(rbp_partial_item_t *item, uint32 source_node, uint64 lsn)
{
    if (item == NULL) {
        return;
    }
    item->seen_node_bitmap |= ((uint64)1 << (source_node % 64));
    if (lsn > item->best_lsn) {
        item->best_lsn = lsn;
        item->best_source_node = source_node;
    }
}

void dtc_rcy_rbp_partial_update_selected(rbp_partial_item_t *item, uint32 source_node, uint64 lsn)
{
    if (item == NULL) {
        return;
    }
    item->seen_node_bitmap |= ((uint64)1 << (source_node % 64));
    if (!item->selected_valid || lsn > item->selected_lsn) {
        item->selected_valid = OG_TRUE;
        item->selected_pulled = OG_FALSE;
        item->selected_lsn = lsn;
        item->selected_node = source_node;
    }
    if (lsn > item->best_lsn) {
        item->best_lsn = lsn;
        item->best_source_node = source_node;
    }
}

bool32 dtc_rcy_rbp_partial_direct_selected_ready(uint32 node_id, uint32 *selected_count)
{
    rbp_partial_context_t *ctx = &DTC_RCY_CONTEXT->rbp_partial_ctx;

    if (selected_count != NULL) {
        *selected_count = ctx->direct_selected_count;
    }
    return (bool32)(ctx->direct_selected_ready && ctx->direct_selected_node == node_id);
}

void dtc_rcy_rbp_partial_mark_selected_pulled(rbp_partial_item_t *item, uint64 lsn)
{
    if (item == NULL) {
        return;
    }
    /*
     * Publish the installed page LSN before selected_pulled. Replay reads the flag first,
     * then the LSN, and skips a group only when this image already contains that group.
     */
    if (!item->selected_pulled || lsn > item->pulled_lsn) {
        item->pulled_lsn = lsn;
    }
    CM_MFENCE;
    item->selected_pulled = OG_TRUE;
    if (lsn > item->best_lsn) {
        item->best_lsn = lsn;
        item->best_source_node = item->selected_node;
    }
}

void dtc_rcy_rbp_partial_mark_item_verified(rbp_partial_item_t *item)
{
    if (item == NULL || item->rcy_item == NULL || !item->rcy_item->need_replay) {
        return;
    }
    item->verified = OG_TRUE;
    item->rcy_item->rbp_verified = OG_TRUE;
}

bool32 dtc_rcy_rbp_partial_node_jump_disabled(uint32 node_id)
{
    if (node_id >= OG_MAX_INSTANCES) {
        return OG_TRUE;
    }
    return (bool32)DTC_RCY_CONTEXT->rbp_partial_jump_disabled[node_id];
}

static bool32 dtc_rcy_rbp_partial_touch_intersects(rbp_partial_touch_t *touch, log_point_t *skip_point,
    log_point_t *rcy_point)
{
    if (touch == NULL || !touch->used) {
        return OG_FALSE;
    }
    /*
     * A staged jump advances the redo cursor to rbp_rcy_point and the next replayed batch is rcy_lfn + 1.
     * Therefore the rcy_lfn boundary batch is part of the skipped window.
     */
    return (bool32)(touch->touch_max_lfn > skip_point->lfn && touch->touch_min_lfn <= rcy_point->lfn);
}

static status_t dtc_rcy_rbp_partial_append_required(rbp_partial_context_t *ctx, rbp_partial_item_t *item)
{
    uint32 new_capacity;
    rbp_partial_item_t **new_items = NULL;

    if (ctx->required_count < ctx->required_capacity) {
        ctx->required_items[ctx->required_count++] = item;
        return OG_SUCCESS;
    }

    new_capacity = (ctx->required_capacity == 0) ? 4096 : ctx->required_capacity * 2;
    if (new_capacity < ctx->required_capacity) {
        OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] required cache capacity overflow");
        return OG_ERROR;
    }

    size_t new_size = (size_t)new_capacity * sizeof(rbp_partial_item_t *);
    new_items = (rbp_partial_item_t **)malloc(new_size);
    if (new_items == NULL) {
        OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] failed to grow required cache: old=%u new=%u",
                       ctx->required_capacity, new_capacity);
        return OG_ERROR;
    }
    if (ctx->required_items != NULL && ctx->required_count > 0) {
        size_t old_size = (size_t)ctx->required_count * sizeof(rbp_partial_item_t *);
        errno_t err = memcpy_sp(new_items, new_size, ctx->required_items, old_size);
        if (err != EOK) {
            free(new_items);
            return OG_ERROR;
        }
    }
    CM_FREE_PTR(ctx->required_items);
    ctx->required_items = new_items;
    ctx->required_capacity = new_capacity;
    ctx->required_items[ctx->required_count++] = item;
    return OG_SUCCESS;
}

static void dtc_rcy_rbp_partial_reset_required_cache(rbp_partial_context_t *ctx)
{
    if (ctx == NULL) {
        return;
    }
    for (uint32 i = 0; i < ctx->required_count; i++) {
        rbp_partial_item_t *item = ctx->required_items[i];

        if (item == NULL) {
            continue;
        }
        item->required = OG_FALSE;
        item->verified = OG_FALSE;
        item->best_lsn = 0;
        item->best_source_node = OG_INVALID_ID32;
        item->selected_lsn = 0;
        item->pulled_lsn = 0;
        item->selected_node = OG_INVALID_ID32;
        item->selected_valid = OG_FALSE;
        item->selected_pulled = OG_FALSE;
        item->seen_node_bitmap = 0;
        (void)cm_atomic_set(&item->local_guard_lsn, 0);
    }
    ctx->required_count = 0;
    ctx->required_built = OG_TRUE;
    ctx->direct_selected_ready = OG_FALSE;
    ctx->direct_selected_node = OG_INVALID_ID32;
    ctx->direct_selected_count = 0;
}

typedef enum en_rbp_ack_page_state {
    RBP_ACK_PAGE_COVERED,
    RBP_ACK_PAGE_NEEDS_REPLAY,
    RBP_ACK_PAGE_UNCERTAIN,
} rbp_ack_page_state_t;

/* Caller holds the buffer bucket lock, as in the ordinary recovery skip path. */
static void dtc_rcy_checkpoint_local_copy(knl_session_t *session, buf_ctrl_t *ctrl)
{
    if (!ctrl->is_dirty) {
        ctrl->is_dirty = OG_TRUE;
        ckpt_enque_one_page(session, ctrl);
    }
}

static rbp_ack_page_state_t dtc_rcy_rbp_ack_state(knl_session_t *session, const rcy_set_item_t *item,
    buf_ctrl_t *ctrl, uint32 transfer)
{
    page_id_t id = item->page_id;
    /* A grant can precede the actual load. Do not dirty a frame awaiting buf_load_page().
     * A departing owner may still have a non-null lock until the send completes. */
    if (ctrl->load_status == BUF_NEED_LOAD || transfer == BUF_TRANS_REL_OWNER) {
        return RBP_ACK_PAGE_UNCERTAIN;
    }
    bool32 gbp = session->kernel->attr.enable_gbp || session->kernel->attr.enable_gbp_rc;
    if (gbp && (ctrl->force_request || transfer != BUF_TRANS_NONE ||
        ctrl->gbp_reload_in_progress || ctrl->gbp_store_pending)) {
        return RBP_ACK_PAGE_UNCERTAIN;
    }
    if (gbp && ctrl->is_in_gbp && (ctrl->shmem_page_meta == NULL || ctrl->shmem_page_addr == NULL)) {
        return RBP_ACK_PAGE_NEEDS_REPLAY;
    }
    if (ctrl->load_status != BUF_IS_LOADED || ctrl->page == NULL ||
        !IS_SAME_PAGID(AS_PAGID(ctrl->page->id), id) ||
        PAGE_IS_HARD_DAMAGE(ctrl->page) || PAGE_IS_SOFT_DAMAGE(ctrl->page)) {
        return RBP_ACK_PAGE_NEEDS_REPLAY;
    }

    /* A frame with no version cannot certify a skipped range. Only the original
     * primary ACK carries DRC's skip decision. After replay verify the version. */
    uint64 page_lsn = DB_GET_LSN((atomic_t *)&ctrl->page->lsn);
    if (page_lsn == OG_INVALID_LSN) {
        return RBP_ACK_PAGE_NEEDS_REPLAY;
    }
    bool32 local_ack = !item->rbp_checkpoint_required && !item->need_replay &&
        DB_IS_PRIMARY(&session->kernel->db) && !gbp;
    if (ctrl->is_edp) {
        /* An ACKed S copy awaiting SHARE_ACTION already has a checkpoint entry. */
        if (local_ack && ctrl->lock_mode == DRC_LOCK_SHARE && ctrl->is_dirty && ctrl->in_ckpt) {
            return RBP_ACK_PAGE_COVERED;
        }
        return RBP_ACK_PAGE_NEEDS_REPLAY;
    }
    if (!local_ack) {
        uint64 target = gbp ? MAX(item->last_dirty_lsn, ctrl->disk_expect_lsn) : item->last_dirty_lsn;
        if (item->last_dirty_lsn == 0 || page_lsn < target) {
            return RBP_ACK_PAGE_NEEDS_REPLAY;
        }
    }
    return RBP_ACK_PAGE_COVERED;
}

/* A NULL item is the ordinary ENTER_PAGE path. An ACKed page still owned locally
 * has the same checkpoint obligation when RBP skips that ENTER_PAGE. */
static rbp_ack_page_state_t dtc_rcy_checkpoint_ack_page(knl_session_t *session, page_id_t id,
    const rcy_set_item_t *item)
{
    buf_bucket_t *bucket = buf_find_bucket(session, id);
    rbp_ack_page_state_t state = RBP_ACK_PAGE_NEEDS_REPLAY;
    bool32 x_need_load = OG_FALSE;
    uint32 transfer = BUF_TRANS_NONE;
    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    buf_ctrl_t *ctrl = buf_find_from_bucket(bucket, id);
    if (ctrl == NULL || ctrl->lock_mode == DRC_LOCK_NULL) {
        goto done;
    }

    x_need_load = ctrl->lock_mode == DRC_LOCK_EXCLUSIVE && ctrl->load_status == BUF_NEED_LOAD;
    transfer = ctrl->transfer_status;
    state = item == NULL ? RBP_ACK_PAGE_COVERED : dtc_rcy_rbp_ack_state(session, item, ctrl, transfer);
    if (state == RBP_ACK_PAGE_COVERED) {
        dtc_rcy_checkpoint_local_copy(session, ctrl);
    }
done:
    cm_spin_unlock(&bucket->lock);
    if (x_need_load) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC RCY] ACK X+NEED_LOAD page=%u-%u path=%s transfer=%u",
            id.file, id.page, item == NULL ? "enter_page" : (item->rbp_checkpoint_required ? "finish" : "prepare"),
            transfer);
    }
    return state;
}

static bool32 dtc_rcy_rbp_ack_page_on_disk(knl_session_t *session, const rcy_set_item_t *item, uint64 *disk_lsn);

static bool32 dtc_rcy_rbp_ack_intersects_plan(dtc_rcy_context_t *dtc_rcy, const rcy_set_item_t *item)
{
    const rcy_set_analyze_rbp_t *meta = &item->analyze_rbp;
    bool32 has_touch = OG_FALSE;
    if (!meta->touched || meta->touch_overflow || meta->expect_lsn != item->last_dirty_lsn) {
        return OG_TRUE;
    }
    for (uint32 i = 0; i < RBP_PARTIAL_TOUCH_SLOT_COUNT; i++) {
        const rbp_partial_touch_t *touch = &meta->touches[i];
        uint32 id = touch->node_id;
        if (!touch->used) {
            continue;
        }
        if (id >= OG_MAX_INSTANCES) {
            return OG_TRUE;
        }
        has_touch = OG_TRUE;
        if (dtc_rcy->rbp_read_planned[id] && !dtc_rcy->rbp_partial_jump_disabled[id] &&
            touch->touch_max_lfn > dtc_rcy->rbp_begin_points[id].lfn &&
            touch->touch_min_lfn <= dtc_rcy->rbp_rcy_points[id].lfn) {
            return OG_TRUE;
        }
    }
    return !has_touch;
}

static bool32 dtc_rcy_rbp_ack_touches_covered(const rcy_set_item_t *item, const rbp_partial_item_t *partial)
{
    const rcy_set_analyze_rbp_t *meta = &item->analyze_rbp;
    bool32 has_touch = OG_FALSE;
    if (!meta->touched || meta->touch_overflow) {
        return OG_FALSE;
    }
    /* Merge order can change slot order. Compare the recorded node and range, not the slot bytes. */
    for (uint32 i = 0; i < RBP_PARTIAL_TOUCH_SLOT_COUNT; i++) {
        const rbp_partial_touch_t *touch = &meta->touches[i];
        if (!touch->used) {
            continue;
        }
        if (touch->node_id >= OG_MAX_INSTANCES) {
            return OG_FALSE;
        }
        has_touch = OG_TRUE;
        bool32 covered = OG_FALSE;
        for (uint32 j = 0; j < RBP_PARTIAL_TOUCH_SLOT_COUNT; j++) {
            const rbp_partial_touch_t *candidate = &partial->touches[j];
            if (candidate->used && candidate->node_id == touch->node_id &&
                candidate->touch_min_lfn <= touch->touch_min_lfn && candidate->touch_max_lfn >= touch->touch_max_lfn) {
                covered = OG_TRUE;
                break;
            }
        }
        if (!covered) {
            return OG_FALSE;
        }
    }
    return has_touch;
}

static status_t dtc_rcy_rbp_prepare_ack_pages(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rbp_partial_context_t *ctx = &dtc_rcy->rbp_partial_ctx;
    if (ctx->ack_skipped_head == NULL) {
        return OG_SUCCESS;
    }
    uint64 local_count = 0;
    uint64 required_count = 0;
    uint64 missing_count = 0;
    uint64 uncertain_count = 0;

    /* Only ACK-revised pages can bypass the ordinary recovery enqueue for this reason. */
    while (ctx->ack_skipped_head != NULL) {
        rcy_set_item_t *item = ctx->ack_skipped_head;
        ctx->ack_skipped_head = item->merge_next;
        if (item->need_replay || !dtc_rcy_rbp_ack_intersects_plan(dtc_rcy, item)) {
            continue;
        }
        if (item->gbp_force_replay || (session->kernel->attr.enable_gbp_rc && dtc_gbp_recovery_force(item->page_id))) {
            item->need_replay = OG_TRUE;
            continue;
        }
        rbp_ack_page_state_t state = dtc_rcy_checkpoint_ack_page(session, item->page_id, item);
        if (state == RBP_ACK_PAGE_UNCERTAIN) {
            uint64 disk_lsn = OG_INVALID_LSN;
            if (dtc_rcy_rbp_ack_page_on_disk(session, item, &disk_lsn)) {
                continue;
            }
            state = dtc_rcy_checkpoint_ack_page(session, item->page_id, item);
        }
        if (state == RBP_ACK_PAGE_COVERED) {
            local_count++;
            continue;
        }
        if (state == RBP_ACK_PAGE_UNCERTAIN) {
            uncertain_count++;
            continue;
        }
        item->rbp_checkpoint_required = OG_TRUE;
        item->merge_next = ctx->checkpoint_head;
        ctx->checkpoint_head = item;
        required_count++;

        rbp_partial_item_t *partial = dtc_rcy_rbp_partial_get_item(item->page_id);
        if (partial == NULL || partial->rcy_item != item || partial->touch_overflow ||
            partial->expect_lsn == 0 || partial->expect_lsn != item->last_dirty_lsn ||
            !dtc_rcy_rbp_ack_touches_covered(item, partial)) {
            missing_count++;
        }
    }
    OG_LOG_RUN_INF("[DTC RCY][RBP][partial] ACK pages: local=%llu required=%llu missing_metadata=%llu uncertain=%llu",
        local_count, required_count, missing_count, uncertain_count);
    return missing_count == 0 && uncertain_count == 0 ? OG_SUCCESS : OG_ERROR;
}

static uint64 dtc_rcy_rbp_enable_ack_page_redo(rbp_partial_context_t *ctx)
{
    /* A selected baseline can be intermediate. Enable its redo before starting replay. */
    uint64 count = 0;
    for (rcy_set_item_t *item = ctx->checkpoint_head; item != NULL; item = item->merge_next) {
        item->need_replay = OG_TRUE;
        count++;
    }
    return count;
}

static bool32 dtc_rcy_rbp_ack_page_on_disk(knl_session_t *session, const rcy_set_item_t *item, uint64 *disk_lsn)
{
    /* Keep the probe separate from the live buffer and its checkpoint state. */
    char *scratch = (char *)cm_push(session->stack, DEFAULT_PAGE_SIZE(session) + OG_MAX_ALIGN_SIZE_4K);
    if (scratch == NULL) {
        return OG_FALSE;
    }
    buf_ctrl_t ctrl = { 0 };
    ctrl.page_id = item->page_id;
    ctrl.page = (page_head_t *)cm_aligned_buf(scratch);
    ctrl.page->lsn = OG_INVALID_LSN;
    status_t status = buf_load_page_from_disk(session, &ctrl, item->page_id);
    bool32 covered = OG_FALSE;
    if (status == OG_SUCCESS) {
        *disk_lsn = PAGE_GET_LSN(ctrl.page);
        covered = (bool32)(item->last_dirty_lsn != 0 && *disk_lsn != OG_INVALID_LSN && *disk_lsn >= item->last_dirty_lsn &&
            IS_SAME_PAGID(AS_PAGID(ctrl.page->id), item->page_id) &&
            !PAGE_IS_HARD_DAMAGE(ctrl.page) && !PAGE_IS_SOFT_DAMAGE(ctrl.page));
    } else {
        cm_reset_error();
    }
    cm_pop(session->stack);
    return covered;
}

static status_t dtc_rcy_rbp_finish_ack_pages(knl_session_t *session)
{
    rbp_partial_context_t *ctx = &DTC_RCY_CONTEXT->rbp_partial_ctx;
    if (ctx->checkpoint_head == NULL) {
        return OG_SUCCESS;
    }
    date_t begin = cm_now();
    uint64 count = 0;
    uint64 disk_checks = 0;
    for (rcy_set_item_t *item = ctx->checkpoint_head; item != NULL; item = item->merge_next) {
        count++;
        if (!item->rbp_checkpoint_covered &&
            dtc_rcy_checkpoint_ack_page(session, item->page_id, item) != RBP_ACK_PAGE_COVERED) {
            uint64 disk_lsn = OG_INVALID_LSN;
            disk_checks++;
            if (!dtc_rcy_rbp_ack_page_on_disk(session, item, &disk_lsn) &&
                dtc_rcy_checkpoint_ack_page(session, item->page_id, item) != RBP_ACK_PAGE_COVERED) {
                OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] ACK page %u-%u not covered: expect_lsn=%llu disk_lsn=%llu",
                    item->page_id.file, item->page_id.page, item->last_dirty_lsn, disk_lsn);
                return OG_ERROR;
            }
        }
        item->rbp_checkpoint_covered = OG_TRUE;
    }
    OG_LOG_RUN_INF("[DTC RCY][RBP][partial] ACK checkpoint coverage: pages=%llu disk_checks=%llu elapsed_us=%llu",
        count, disk_checks, (uint64)(cm_now() - begin));
    return OG_SUCCESS;
}

status_t dtc_rcy_rbp_partial_build_required(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    rbp_partial_context_t *ctx = &dtc_rcy->rbp_partial_ctx;
#if DTC_RCY_ANALYZE_HOT_DIAG
    date_t begin_time = cm_now();
    uint64 append_us = 0;
    uint64 candidate_prepare_us = 0;
#endif
    uint32 planned_nodes = 0;
    uint32 disabled_nodes = 0;
    uint64 visited_items = 0;
    uint64 skip_no_rcy = 0;
    uint64 skip_no_need_replay = 0;
    uint64 skip_zero_expect = 0;
    uint64 touch_checked = 0;
    uint64 touch_intersect = 0;
    uint64 expect_behind_last_dirty = 0;
    uint32 expect_behind_sample = 0;

    if (!dtc_rcy_rbp_partial_enabled(session)) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] required cache build skipped: side table disabled");
        return OG_ERROR;
    }

    dtc_rcy_rbp_partial_reset_required_cache(ctx);
    status_t ack_status = dtc_rcy_rbp_prepare_ack_pages(session);
    uint64 ack_count = dtc_rcy_rbp_enable_ack_page_redo(ctx);
    if (ack_status != OG_SUCCESS) {
        return ack_status;
    }
    uint64 ack_required = 0;

    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        uint32 node_id = (uint32)dtc_rcy->rcy_log_points[i].node_id;
        if (node_id >= OG_MAX_INSTANCES || !dtc_rcy->rbp_read_planned[node_id]) {
            continue;
        }
        planned_nodes++;
        if (dtc_rcy->rbp_partial_jump_disabled[node_id]) {
            disabled_nodes++;
        }
    }

    for (rbp_partial_item_pool_t *pool = ctx->item_pools; pool != NULL; pool = pool->next) {
        for (int64 pool_idx = 0; pool_idx < pool->hwm; pool_idx++) {
            rbp_partial_item_t *item = &pool->items[pool_idx];
            bool32 required = OG_FALSE;

            visited_items++;
            if (item->rcy_item != NULL && item->rcy_item->last_dirty_lsn > item->expect_lsn) {
                expect_behind_last_dirty++;
                if (expect_behind_sample < 32) {
                    OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] build_required expect behind last_dirty sample[%u]: "
                                     "page %u-%u expect_lsn=%llu expect_lfn=%llu last_dirty_lsn=%llu need_replay=%u",
                                     expect_behind_sample, item->page_id.file, item->page_id.page,
                                     (uint64)item->expect_lsn, (uint64)item->expect_lfn,
                                     (uint64)item->rcy_item->last_dirty_lsn, (uint32)item->rcy_item->need_replay);
                    expect_behind_sample++;
                }
            }
            if (item->rcy_item == NULL) {
                skip_no_rcy++;
            } else if (!item->rcy_item->need_replay) {
                skip_no_need_replay++;
            } else if (item->expect_lsn == 0) {
                skip_zero_expect++;
            } else {
                for (uint32 i = 0; i < RBP_PARTIAL_TOUCH_SLOT_COUNT; i++) {
                    rbp_partial_touch_t *touch = &item->touches[i];
                    uint32 node_id = (uint32)touch->node_id;
                    if (!touch->used || node_id >= OG_MAX_INSTANCES || !dtc_rcy->rbp_read_planned[node_id] ||
                        dtc_rcy->rbp_partial_jump_disabled[node_id]) {
                        continue;
                    }
                    touch_checked++;
                    if (dtc_rcy_rbp_partial_touch_intersects(touch, &dtc_rcy->rbp_begin_points[node_id],
                                                             &dtc_rcy->rbp_rcy_points[node_id])) {
                        touch_intersect++;
                        required = OG_TRUE;
                        break;
                    }
                }
            }
            if (required) {
#if DTC_RCY_ANALYZE_HOT_DIAG
                date_t append_begin = cm_now();
#endif
                item->required = OG_TRUE;
                ack_required += item->rcy_item->rbp_checkpoint_required;
                item->verified = OG_FALSE;
                item->best_lsn = 0;
                item->best_source_node = OG_INVALID_ID32;
                item->selected_lsn = 0;
                item->pulled_lsn = 0;
                item->selected_node = OG_INVALID_ID32;
                item->selected_valid = OG_FALSE;
                item->selected_pulled = OG_FALSE;
                item->seen_node_bitmap = 0;
                if (dtc_rcy_rbp_partial_append_required(ctx, item) != OG_SUCCESS) {
                    return OG_ERROR;
                }
#if DTC_RCY_ANALYZE_HOT_DIAG
                append_us += (uint64)(cm_now() - append_begin);
#endif
            }
        }
    }
    if (ack_required != ack_count) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] required covers %llu of %llu ACK pages", ack_required, ack_count);
        return OG_ERROR;
    }
    ctx->direct_selected_ready = OG_FALSE;
    ctx->direct_selected_node = OG_INVALID_ID32;
    ctx->direct_selected_count = 0;

#if DTC_RCY_ANALYZE_HOT_DIAG
    {
        date_t candidate_begin = cm_now();
        dtc_rcy_rbp_partial_free_candidate_cache(ctx);
        candidate_prepare_us = (uint64)(cm_now() - candidate_begin);
        OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial][required diag] required cache built: planned_nodes=%u "
                         "disabled_nodes=%u items=%llu visited_items=%llu required=%u overflow_items=%llu "
                         "skip_no_rcy=%llu skip_no_need_replay=%llu skip_zero_expect=%llu "
                         "expect_behind_last_dirty=%llu touch_checked=%llu touch_intersect=%llu "
                         "append_us=%llu candidate_prepare_us=%llu elapsed_us=%llu",
                         planned_nodes, disabled_nodes, ctx->item_count, visited_items, ctx->required_count,
                         ctx->overflow_items, skip_no_rcy, skip_no_need_replay, skip_zero_expect,
                         expect_behind_last_dirty, touch_checked, touch_intersect, append_us, candidate_prepare_us,
                         (uint64)(cm_now() - begin_time));
    }
#else
    dtc_rcy_rbp_partial_free_candidate_cache(ctx);
    OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial][required] built: planned_nodes=%u disabled_nodes=%u items=%llu "
                     "visited_items=%llu required=%u overflow_items=%llu skip_no_rcy=%llu "
                     "skip_no_need_replay=%llu skip_zero_expect=%llu touch_intersect=%llu",
                     planned_nodes, disabled_nodes, ctx->item_count, visited_items, ctx->required_count,
                     ctx->overflow_items, skip_no_rcy, skip_no_need_replay, skip_zero_expect, touch_intersect);
#endif
    return OG_SUCCESS;
}

uint32 dtc_rcy_rbp_partial_required_count(void)
{
    return DTC_RCY_CONTEXT->rbp_partial_ctx.required_count;
}

rbp_partial_item_t *dtc_rcy_rbp_partial_required_item(uint32 index)
{
    rbp_partial_context_t *ctx = &DTC_RCY_CONTEXT->rbp_partial_ctx;

    if (index >= ctx->required_count || ctx->required_items == NULL) {
        return NULL;
    }
    return ctx->required_items[index];
}

bool32 dtc_rcy_rbp_partial_item_in_jumped_window(knl_session_t *session, rbp_partial_item_t *item,
    uint32 *verify_node_id)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    (void)session;
    if (item == NULL || !item->required) {
        return OG_FALSE;
    }

    for (uint32 i = 0; i < RBP_PARTIAL_TOUCH_SLOT_COUNT; i++) {
        rbp_partial_touch_t *touch = &item->touches[i];
        uint32 node_id = (uint32)touch->node_id;
        if (!touch->used || node_id >= OG_MAX_INSTANCES || !dtc_rcy->rbp_jump_taken[node_id]) {
            continue;
        }
        if (dtc_rcy_rbp_partial_touch_intersects(touch, &dtc_rcy->rbp_skip_points[node_id],
                                                 &dtc_rcy->rbp_rcy_points[node_id])) {
            if (verify_node_id != NULL) {
                *verify_node_id = node_id;
            }
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static status_t dtc_rcy_rbp_prepare_partial(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    log_context_t *redo_ctx = &session->kernel->redo_ctx;
    bool8 candidate_nodes[OG_MAX_INSTANCES] = { 0 };
    uint32 candidate_count = 0;
    uint32 jump_allowed_count = 0;

    OG_LOG_DEBUG_INF("[DTC RCY][RBP][partial] prepare enter: phase=%u node_count=%u side_table=%u "
                     "redo_end_lfn=%llu rbp_aly_lsn=%llu rcy_with_rbp=%u safe=%u unsafe=%u",
                   (uint32)dtc_rcy->phase, dtc_rcy->node_count,
                   (uint32)dtc_rcy->rbp_partial_ctx.enabled,
                   (uint64)redo_ctx->redo_end_point.lfn, redo_ctx->rbp_aly_lsn,
                   (uint32)KNL_RECOVERY_WITH_RBP(session->kernel), (uint32)KNL_RBP_SAFE(session->kernel),
                   (uint32)redo_ctx->rbp_aly_result.rbp_unsafe);

    if (!dtc_rcy_rbp_partial_enabled(session)) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] prepare exit: partial RBP side table is not available");
        dtc_rcy_pcn_diag_finish_rbp_prepare(session, DTC_PCND_RBP_PREP_PARTIAL_UNAVAILABLE);
        return OG_SUCCESS;
    }

    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        rbp_read_ckpt_resp_t resp;
        uint32 node_id = (uint32)dtc_rcy->rcy_log_points[i].node_id;
        log_point_t *point = &dtc_rcy->rcy_log_points[i].rcy_point_saved;
        if (node_id >= OG_MAX_INSTANCES) {
            continue;
        }
        if (dtc_rcy_rbp_query_and_cache_node_window(session, node_id, &resp, "partial prepare") != OG_SUCCESS) {
            OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] node %u disabled, keep redo recovery", node_id);
            continue;
        }
        if (dtc_rcy_rbp_point_reach_window_end(point, &resp.rcy_point)) {
            OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] node %u point lfn %llu reached/passed rcy %llu, keep redo",
                           node_id, (uint64)point->lfn, (uint64)resp.rcy_point.lfn);
            continue;
        }

        candidate_nodes[node_id] = OG_TRUE;
        candidate_count++;
        if (!dtc_rcy->rbp_partial_jump_disabled[node_id]) {
            jump_allowed_count++;
        }
    }

    if (candidate_count == 0) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] prepare exit: no node satisfied RBP window");
        dtc_rcy_pcn_diag_finish_rbp_prepare(session, DTC_PCND_RBP_PREP_PARTIAL_CHECKED);
        return OG_SUCCESS;
    }
    if (jump_allowed_count == 0) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] prepare exit: all %u candidate nodes are jump-disabled, "
                       "keep redo recovery",
                       candidate_count);
        dtc_rcy_pcn_diag_finish_rbp_prepare(session, DTC_PCND_RBP_PREP_PARTIAL_CHECKED);
        return OG_SUCCESS;
    }

    bool32 planned = OG_FALSE;
    if (dtc_rcy_rbp_begin_planned_read(session, candidate_nodes, "partial prepare", &planned) != OG_SUCCESS ||
        !planned) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] no planned node after READ_BEGIN, keep redo recovery");
        dtc_rcy_pcn_diag_finish_rbp_prepare(session, DTC_PCND_RBP_PREP_PARTIAL_CHECKED);
        return OG_SUCCESS;
    }

    if (rbp_knl_dtc_read_failed(session)) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] RBP read failed before jump, abort read phase and keep redo recovery");
        rbp_knl_abort_dtc_read(session);
        dtc_rcy_rbp_set_candidate_planned(dtc_rcy, candidate_nodes, OG_FALSE);
        dtc_rcy_pcn_diag_finish_rbp_prepare(session, DTC_PCND_RBP_PREP_PARTIAL_CHECKED);
        return OG_SUCCESS;
    }
    if (dtc_rcy_try_delayed_rbp_jump(session) != OG_SUCCESS) {
        dtc_rcy_pcn_diag_finish_rbp_prepare(session, DTC_PCND_RBP_PREP_PARTIAL_CHECKED);
        return OG_ERROR;
    }
    dtc_rcy_pcn_diag_finish_rbp_prepare(session, DTC_PCND_RBP_PREP_PARTIAL_CHECKED);
    return OG_SUCCESS;
}

/*
 * RBP recovery acceleration is partial-recovery only. The partial analyzer records changed-page metadata in a side
 * table while building the recovery set; prepare only queries RBP windows and starts planned reads for those pages.
 */
static status_t dtc_rcy_rbp_prepare(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    /*
     * RBP jump and GBP recovery are independent image sources.  The
     * single-node stress configuration does not keep the failed node's pages
     * in GBP (no cross-node shared access), so an RBP image cannot conflict
     * with a GBP base.  Do not abort the RBP read phase merely because GBP
     * recovery is active; workloads that do keep pages in GBP still need the
     * unified GBP+RBP base-selection work before this is safe for them.
     */
    if (dtc_rcy->full_recovery || dtc_rcy->standby_recovery_lrp_targets) {
        dtc_rcy_pcn_diag_finish_rbp_prepare(session, DTC_PCND_RBP_PREP_SKIP_NO_RBP);
        return OG_SUCCESS;
    }

    if (!KNL_RBP_ENABLE(session->kernel) || !KNL_RBP_FOR_RECOVERY(session->kernel) ||
        session->kernel->db.recover_for_restore) {
        OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] prepare exit: skipped (need USE_RBP+RBP_FOR_RECOVERY and not recover_for_restore)");
        dtc_rcy_pcn_diag_finish_rbp_prepare(session, DTC_PCND_RBP_PREP_SKIP_NO_RBP);
        return OG_SUCCESS;
    }

    rbp_knl_clear_dtc_fallback(session);
    dtc_rcy_rbp_reset_state(dtc_rcy);
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        OG_LOG_RUN_INF("[DTC RCY][RBP][para] partial prepare with parallel log flush, node_count=%u",
                       dtc_rcy->node_count);
    }
    return dtc_rcy_rbp_prepare_partial(session);
}

static status_t dtc_rcy_finish_async_round(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    dtc_rcy_frontier_ctx_t *frontier = &dtc_rcy->frontier_ctx;

    bool32 closing = __atomic_load_n(&session->kernel->lrpl_ctx.is_closing, __ATOMIC_ACQUIRE);
    if (dtc_rcy->failed ||
        (rcy->pp.on && __atomic_load_n(&rcy->pp.pipeline_error, __ATOMIC_ACQUIRE) != OG_SUCCESS)) {
        return OG_ERROR;
    }
    if (dtc_rcy->canceled || session->canceled || session->killed) {
        dtc_lrpl_finish_async_checkpoint(session);
        return closing ? OG_SUCCESS : OG_ERROR;
    }

    /* The replay epilogue has drained workers and enqueued their pages. Record
     * the completed prefix for each source, including deferred PP visibility. */
    cm_latch_x(&ckpt->source_rcy_latch, session->id, NULL);
    cm_spin_lock(&frontier->lock, NULL);
    bool32 valid = dtc_rcy_frontier_loaded(session, frontier) &&
        dtc_rcy_async_sources_match(session, &frontier->snapshot);
    for (uint32 i = 0; i < dtc_rcy->node_count && valid; i++) {
        reform_rcy_node_t *node = &dtc_rcy->rcy_log_points[i];
        const redo_frontier_t *source = &frontier->snapshot.sources[node->node_id];
        log_point_t completed;
        lrpl_read_dtc_curr_point(session, node->node_id, &completed);
        bool32 covered = source->receive_end.lfn >= node->rcy_point.lfn &&
            redo_mb_point_compare(&source->receive_end, &node->rcy_point) >= 0;
        if (para_log_dual_cluster_enabled(session)) {
            const redo_mb_snapshot_t *publication = &dtc_rcy->rcy_nodes[i].para_publication;
            covered = publication->owner_epoch == source->owner_epoch &&
                publication->identity.configuration == source->configuration &&
                (publication->flags & REDO_MB_CERTIFICATE) && publication->frontier_lsn >= node->rcy_point.lsn;
        }
        valid = rcy->node_current_owner_epoch[node->node_id] == source->owner_epoch &&
            rcy->node_current_configuration[node->node_id] == source->configuration &&
            !dtc_rcy_batch_point_after(&node->rcy_point, &completed) && covered;
    }
    uint64 runtime = frontier->snapshot.runtime_id;
    cm_spin_unlock(&frontier->lock);
    if (valid) {
        cm_spin_lock(&ckpt->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
        for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
            reform_rcy_node_t *node = &dtc_rcy->rcy_log_points[i];
            uint32 id = node->node_id;
            if (dtc_rcy_batch_point_after(&node->rcy_point, &dtc_rcy->standby_resume_points[id])) {
                rcy->node_ckpt_progress[id].latest = (rcy_ckpt_mark_t){
                    .point = node->rcy_point, .seq = ckpt->queue.enqueue_seq,
                    .scn = DB_CURR_SCN(session), .valid = OG_TRUE,
                };
                dtc_rcy->standby_resume_points[id] = node->rcy_point;
                rcy->node_applied_point[id] = node->rcy_point;
            }
            /* Readers have stopped and workers have drained. Carry proof only
             * as far as the applied point saved for the next round. */
            dtc_rcy_node_t *reader = &dtc_rcy->rcy_nodes[i];
            const redo_frontier_t *source = &dtc_rcy->standby_async_sources.sources[id];
            const log_point_t *resume = &dtc_rcy->standby_resume_points[id];
            log_point_t scanned;
            dtc_rcy->standby_resume_proven[id] = reader->recv_runtime_id == runtime &&
                dtc_rcy_read_recv_point(reader, source->owner_epoch, source->configuration, &scanned) &&
                redo_mb_point_compare(&scanned, resume) >= 0 && scanned.lfn >= resume->lfn &&
                (redo_mb_point_compare(&scanned, resume) != 0 || scanned.lsn == resume->lsn);
            if (para_log_dual_cluster_enabled(session)) {
                const redo_mb_snapshot_t *publication = &reader->para_publication;
                const para_log_rcy_stream_t *stream = reader->para_stream;
                dtc_rcy->standby_resume_proven[id] = stream != NULL && stream->done && reader->recover_done &&
                    publication->owner_epoch == source->owner_epoch &&
                    publication->identity.configuration == source->configuration &&
                    publication->frontier_lsn >= resume->lsn;
            }
        }
        cm_spin_unlock(&ckpt->queue.lock);
    }
    cm_unlatch(&ckpt->source_rcy_latch, NULL);

    __atomic_store_n(&dtc_rcy->standby_async_active, OG_TRUE, __ATOMIC_RELEASE);
    if (!valid) {
        OG_LOG_RUN_INF("[DTC LRPL] async checkpoint boundary changed, retry with synchronous recovery");
        __atomic_store_n(&session->kernel->lrpl_ctx.retry_recovery_lrp, OG_TRUE, __ATOMIC_RELEASE);
    }
    if (!valid || __atomic_load_n(&session->kernel->lrpl_ctx.is_closing, __ATOMIC_ACQUIRE)) {
        dtc_lrpl_finish_async_checkpoint(session);
        return OG_SUCCESS;
    }
    ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
    return OG_SUCCESS;
}

static status_t dtc_rcy_full_recovery(knl_session_t *session)
{
    timeval_t begin_time;
    timeval_t total_begin_time;
    knl_session_t *se = session->kernel->sessions[SESSION_ID_KERNEL];
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_stat_t *stat = &dtc_rcy->rcy_stat;
    stat->last_rcy_is_full_recovery = OG_TRUE;
    reform_detail_t *rf_detail = &g_rc_ctx->reform_detail;
    uint64 rcy_disk_read_time = se->stat->disk_read_time;
    uint64 rcy_disk_read = se->stat->disk_reads;
    uint64 total_elapsed = 0;

    stat->last_rcy_analyze_elapsed = 0;
    ELAPSED_BEGIN(total_begin_time);

    OG_LOG_RUN_WAR("[DTC RCY] full_recovery begin phase=%u node_count=%u paral_rcy=%u",
                   (uint32)dtc_rcy->phase, dtc_rcy->node_count, (uint32)dtc_rcy->paral_rcy);

    if (dtc_rcy->phase == PHASE_ANALYSIS) {
        ELAPSED_BEGIN(begin_time);
        if (dtc_rcy_process_batches(session) != OG_SUCCESS) {
            return OG_ERROR;
        }
        ELAPSED_END(begin_time, stat->last_rcy_analyze_elapsed);
        dtc_rcy_next_phase(session);
        OG_LOG_RUN_INF("[DTC RCY][full recovery] finish redo analyze, pcn is equal num=%u, "
                       "analyze_time(us)=%llu",
                       dtc_rcy->pcn_is_equal_num, stat->last_rcy_analyze_elapsed);
    } else {
        OG_LOG_RUN_INF("[DTC RCY][full recovery] enter recovery phase without analysis phase");
    }

    RC_STEP_BEGIN(rf_detail->recovery_replay_elapsed);
    dtc_rcy->recovery_status = RECOVERY_REPLAY;
    if ((para_log_dual_cluster_enabled(session) ||
        !(dtc_rcy->standby_recovery_lrp_targets && dtc_standby_rcy_end(session))) &&
        dtc_rcy_full_recovery_replay(session, stat) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] redo replay failed");
        RC_STEP_END(rf_detail->recovery_replay_elapsed, RC_STEP_FAILED);
        return OG_ERROR;
    }

    if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db) &&
        dtc_rcy_para_complete_cut(session) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (dtc_recover_check(session) != OG_SUCCESS) {
        if (!DB_IS_MAXFIX(session)) {
            RC_STEP_END(rf_detail->recovery_replay_elapsed, RC_STEP_FAILED);
            return OG_ERROR;
        }
    }
    RC_STEP_END(rf_detail->recovery_replay_elapsed, RC_STEP_FINISH);

    OG_LOG_RUN_INF("[DTC RCY] finish redo replay, session lsn=%llu", ((knl_session_t *)g_rc_ctx->session)->kernel->lsn);
    if (rc_set_redo_replay_done(g_rc_ctx->session, &(g_rc_ctx->info), OG_TRUE) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to broadcast reform status g_rc_ctx->status=%u", g_rc_ctx->status);
    }

    if (log_ddl_write_buffer(session) != OG_SUCCESS) {
        return OG_ERROR;
    }
    rcy_disk_read_time = se->stat->disk_read_time - rcy_disk_read_time;
    rcy_disk_read = se->stat->disk_reads - rcy_disk_read;

    OG_LOG_RUN_INF("[DTC RCY] kernel session read_page_num=%llu, total_time(us)=%llu, ave_time(us)=%llu", rcy_disk_read,
                   rcy_disk_read_time, (rcy_disk_read == 0 ? 0 : rcy_disk_read_time / rcy_disk_read));
    OG_LOG_RUN_INF("[DTC RCY] last_rcy_replay_elapsed_time=%llu", stat->last_rcy_replay_elapsed);
    OG_LOG_RUN_INF("[DTC RCY] last_rcy_replay_log_size=%llu", stat->last_rcy_log_size);
    ELAPSED_END(total_begin_time, total_elapsed);
    OG_LOG_RUN_INF("[DTC RCY][full recovery] recovery redo log size(M)=%llu, raw_bytes=%llu",
                   stat->last_rcy_log_size / SIZE_M(1), stat->last_rcy_log_size);
    OG_LOG_RUN_INF("[DTC RCY][full recovery] timing summary: analyze_time(us)=%llu, "
                   "replay_time(us)=%llu, total_time(us)=%llu",
                   stat->last_rcy_analyze_elapsed, stat->last_rcy_replay_elapsed, total_elapsed);

    if (dtc_rcy->standby_async_round) {
        return dtc_rcy_finish_async_round(session);
    }

    // wait for all dirty pages to be flushed to disk
    if (dtc_rcy_para_sync_and_reset(session) != OG_SUCCESS) {
        return OG_ERROR;
    }

    ckpt_trigger(session, OG_TRUE, CKPT_TRIGGER_FULL);

    return dtc_rcy_update_ckpt_log_point(session);
}

static status_t dtc_rcy_partial_replay_once(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;

    dtc_rcy->recovery_status = RECOVERY_REPLAY;
    if (dtc_rcy->paral_rcy) {
        if (dtc_rcy_replay_batches_paral(session) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to do redo log batch replay in parallel");
            return OG_ERROR;
        }
    } else {
        if (dtc_rcy_process_batches(session) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to do redo log batch replay");
            return OG_ERROR;
        }
    }

    return dtc_rcy_rbp_check_tail_replay_complete(session, "RBP finish");
}

static void dtc_rcy_rbp_prepare_redo_fallback(knl_session_t *session, const char *reason)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    log_context_t *redo = &session->kernel->redo_ctx;

    OG_LOG_RUN_WAR("[DTC RCY][RBP][partial] fallback to ordinary redo: reason=%s used=%u",
                   (reason == NULL) ? "unknown" : reason, (uint32)dtc_rcy->rbp_redo_fallback_used);
    dtc_rcy->rbp_redo_fallback_used = OG_TRUE;

    rbp_knl_abort_dtc_read(session);
    redo->rcy_with_rbp = OG_FALSE;
    redo->last_rcy_with_rbp = OG_FALSE;
    dtc_rcy_rbp_reset_state(dtc_rcy);
    dtc_rcy_rbp_partial_reset_required_cache(&dtc_rcy->rbp_partial_ctx);
    dtc_rcy_next_phase(session);
    rbp_knl_clear_dtc_fallback(session);
    cm_reset_error();
}

static status_t dtc_rcy_partial_recovery(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_stat_t *stat = &dtc_rcy->rcy_stat;
    reform_detail_t *rf_detail = &g_dtc->rf_ctx.reform_detail;
    stat->last_rcy_is_full_recovery = OG_FALSE;
    knl_session_t *se = session->kernel->sessions[SESSION_ID_KERNEL];
    status_t replay_status;

    dtc_rcy->recovery_status = RECOVERY_ANALYSIS;
    RC_STEP_BEGIN(rf_detail->recovery_set_create_elapsed);
    /*
     * Try the RBP runtime tail analysis even while GBP recovery is active.
     * The single-node stress configuration does not keep the failed node's
     * pages in GBP, so the runtime snapshot (which covers the redo prefix)
     * can bound the analysis to the tail.  Workloads that do keep pages in
     * GBP still need the unified GBP+RBP base-selection work before this is
     * safe for them.
     */
    if ((dtc_rcy->standby_recovery_lrp_targets ||
         dtc_rcy_analyze_batches_runtime(session) != OG_SUCCESS) &&
        dtc_rcy_analyze_batches_paral(session) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY][partial recovery] failed to paral analyze redo logs, dtc_rcy->failed=%u, "
                       "dtc_rcy->ss->canceled=%u",
                       dtc_rcy->failed, dtc_rcy->ss->canceled);
        RC_STEP_END(rf_detail->recovery_set_create_elapsed, RC_STEP_FAILED);
        return OG_ERROR;
    }
    RC_STEP_END(rf_detail->recovery_set_create_elapsed, RC_STEP_FINISH);

    OG_RETURN_IFERR(dtc_gbp_recovery_analysis_done(session));
    dtc_rcy_set_num_stat();

    // send recovery set to each alive node and wait for response
    RC_STEP_BEGIN(rf_detail->recovery_set_revise_elapsed);
    if (dtc_send_rcy_set(session) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY][partial recovery] failed to send rcy set to each master");
        RC_STEP_END(rf_detail->recovery_set_revise_elapsed, RC_STEP_FAILED);
        return OG_ERROR;
    }

    // wait for response from alive nodes
    while (dtc_rcy->phase != PHASE_HANDLE_RCYSET_DONE) {
        if (dtc_rcy_check_rcyset_msg(session) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("DTC RCY] failed to check rcyset msg");
            RC_STEP_END(rf_detail->recovery_set_revise_elapsed, RC_STEP_FAILED);
            return OG_ERROR;
        }
        cm_sleep(10);
        if (session->canceled) {
            OG_LOG_RUN_ERR("[DTC RCY] rcy session is cancled, session->id=%u", session->id);
            RC_STEP_END(rf_detail->recovery_set_revise_elapsed, RC_STEP_FAILED);
            OG_THROW_ERROR(ERR_OPERATION_CANCELED);
            return OG_ERROR;
        }

        if (session->killed) {
            OG_LOG_RUN_ERR("[DTC RCY] rcy session is cancled, session->id=%u", session->id);
            RC_STEP_END(rf_detail->recovery_set_revise_elapsed, RC_STEP_FAILED);
            OG_THROW_ERROR(ERR_OPERATION_KILLED);
            return OG_ERROR;
        }

        // check whether need to cancel this task
        if (dtc_rcy->canceled) {
            session->canceled = OG_TRUE;
            OG_LOG_RUN_ERR("[DTC RCY] required to cancel this dtc recovery task, session canceled=%u",
                           session->canceled);
            RC_STEP_END(rf_detail->recovery_set_revise_elapsed, RC_STEP_FAILED);
            return OG_ERROR;
        }

        if (dtc_rcy->failed == OG_TRUE) {
            OG_LOG_RUN_ERR("[DTC RCY] check dtc_rcy->failed=%u", dtc_rcy->failed);
            RC_STEP_END(rf_detail->recovery_set_revise_elapsed, RC_STEP_FAILED);
            return OG_ERROR;
        }
    }
    RC_STEP_END(rf_detail->recovery_set_revise_elapsed, RC_STEP_FINISH);
    OG_LOG_RUN_INF("[DTC RCY][partial recovery] wait masters send rcy set results successfully, msg_sent=%u, "
                   "msg_recv=%u, dtc_rcy->phase=%u",
                   dtc_rcy->msg_sent, dtc_rcy->msg_recv, dtc_rcy->phase);

    // move partial recovery to next phase
    dtc_rcy_next_phase(session);

    if (dtc_rcy_rbp_prepare(session) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY][RBP][partial] rbp prepare failed before partial replay");
        rbp_knl_abort_dtc_read(session);
        return OG_ERROR;
    }

    uint64 rcy_disk_read_time = se->stat->disk_read_time;
    uint64 rcy_disk_read = se->stat->disk_reads;
    uint64 rcy_record_page = 0;
    rcy_set_t *rcy_set = &dtc_rcy->rcy_set;
    for (uint32 i = 0; i < rcy_set->bucket_num; i++) {
        rcy_record_page += rcy_set->buckets[i].count;
    }

    // start real recovery task using recovery set
    RC_STEP_BEGIN(rf_detail->recovery_replay_elapsed);
    for (;;) {
        replay_status = dtc_rcy_partial_replay_once(session);

        if (replay_status == OG_SUCCESS && KNL_RECOVERY_WITH_RBP(session->kernel)) {
            rbp_knl_finish_dtc_read(session);
            if (rbp_knl_dtc_fallback_required(session)) {
                replay_status = OG_ERROR;
            }
        }

        if (replay_status == OG_SUCCESS && dtc_rcy_rbp_finish_ack_pages(session) != OG_SUCCESS) {
            replay_status = OG_ERROR;
            if (session->kernel->redo_ctx.last_rcy_with_rbp && !dtc_rcy->rbp_redo_fallback_used) {
                rbp_knl_mark_dtc_fallback(session, OG_INVALID_ID32, RBP_READ_RESULT_ERROR, RBP_DTC_FALLBACK_VERIFY_MISS);
            }
        }

        if (replay_status == OG_SUCCESS) {
            if (dtc_recover_check(session) == OG_SUCCESS) {
                break;
            }
            OG_LOG_RUN_ERR("[DTC RCY][partial recovery] failed to check dtc recovery rcy point");
            if (session->kernel->redo_ctx.last_rcy_with_rbp && !dtc_rcy->rbp_redo_fallback_used) {
                rbp_knl_mark_dtc_fallback(session, OG_INVALID_ID32, RBP_READ_RESULT_ERROR,
                                          RBP_DTC_FALLBACK_RECOVER_CHECK);
                replay_status = OG_ERROR;
            } else {
                RC_STEP_END(rf_detail->recovery_replay_elapsed, RC_STEP_FAILED);
                return OG_ERROR;
            }
        }

        if (replay_status != OG_SUCCESS && rbp_knl_dtc_fallback_required(session) &&
            !dtc_rcy->rbp_redo_fallback_used) {
            dtc_rcy_rbp_prepare_redo_fallback(session, "RBP application failed");
            continue;
        }

        if (KNL_RECOVERY_WITH_RBP(session->kernel)) {
            rbp_knl_abort_dtc_read(session);
        }
        RC_STEP_END(rf_detail->recovery_replay_elapsed, RC_STEP_FAILED);
        return OG_ERROR;
    }
    RC_STEP_END(rf_detail->recovery_replay_elapsed, RC_STEP_FINISH);
    if (dtc_rcy->paral_rcy) {
        session->kernel->rcy_ctx.rcy_end = OG_TRUE;
    }

    OG_RETURN_IFERR(dtc_gbp_recovery_before_publish(session));
    OG_LOG_RUN_INF("[DTC RCY] finish redo replay, session lsn=%llu", ((knl_session_t *)g_rc_ctx->session)->kernel->lsn);

    if (rc_set_redo_replay_done(g_rc_ctx->session, &(g_rc_ctx->info), OG_FALSE) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to broadcast reform status g_rc_ctx->status=%u", g_rc_ctx->status);
    }

    rcy_disk_read_time = se->stat->disk_read_time - rcy_disk_read_time;
    rcy_disk_read = se->stat->disk_reads - rcy_disk_read;

    OG_LOG_RUN_INF("[DTC RCY] kernel session read page num=%llu, total time(s)=%llu, ave_time(us)=%llu", rcy_disk_read,
                   rcy_disk_read_time / MICROSECS_PER_SECOND,
                   (rcy_disk_read == 0 ? 0 : rcy_disk_read_time / rcy_disk_read));
    OG_LOG_RUN_INF("[DTC RCY] recovery set create time(us)=%llu, recovery set revise time(us)=%llu. recovery replay "
                   "time(us)=%llu",
                   (uint64)rf_detail->recovery_set_create_elapsed.cost_time,
                   (uint64)rf_detail->recovery_set_revise_elapsed.cost_time,
                   (uint64)rf_detail->recovery_replay_elapsed.cost_time);
    OG_LOG_RUN_INF("[DTC RCY] recovery set record page=%llu, recovery redo log size(M)=%llu", rcy_record_page,
                   stat->last_rcy_log_size / SIZE_M(1));

    if (dtc_rcy_para_sync_and_reset(session) != OG_SUCCESS) {
        return OG_ERROR;
    }

    ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
    OG_LOG_RUN_INF("[DTC RCY][partial recovery] trigger inc ckpt");

    dtc_rcy_update_ckpt_prcy_info(session);

    return OG_SUCCESS;
}

static status_t dtc_rcy_proc(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    status_t status;

    OG_LOG_RUN_WAR("[DTC RCY] dtc_rcy_proc ENTER full_recovery=%u phase=%u node_count=%u clustered=%u",
                   (uint32)dtc_rcy->full_recovery, (uint32)dtc_rcy->phase, dtc_rcy->node_count,
                   (uint32)DB_IS_CLUSTER(session));

    if (dtc_rcy->full_recovery) {
        status = dtc_rcy_full_recovery(session);
    } else {
        status = dtc_rcy_partial_recovery(session);
    }

    OG_LOG_RUN_INF("[DTC RCY] dtc_rcy_proc, dtc_rcy->failed=%u, dtc_rcy->ss->canceled=%u, dtc_rcy->recovery_status=%u,"
                   "memory usage in bytes=%lu",
                   dtc_rcy->failed, dtc_rcy->ss->canceled, dtc_rcy->recovery_status, cm_print_memory_usage());
    dtc_rcy->failed = (bool32)(status == OG_ERROR);
    dtc_rcy->recovery_status = status == OG_ERROR ? dtc_rcy->recovery_status : RECOVERY_FINISH;
    dtc_rcy->ss->canceled = dtc_rcy->failed ? OG_TRUE : OG_FALSE;

    if (!DB_IS_PRIMARY(&session->kernel->db) && dtc_rcy->full_recovery && status == OG_SUCCESS) {
        lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
        lrpl->is_done = OG_TRUE;
    }

    dtc_recovery_close(session);
    OG_LOG_RUN_INF("[DTC RCY] dtc_rcy_proc, dtc_rcy->failed=%u, dtc_rcy->ss->canceled=%u, dtc_rcy->recovery_status=%u,"
                   "memory usage in bytes=%lu",
                   dtc_rcy->failed, dtc_rcy->ss->canceled, dtc_rcy->recovery_status, cm_print_memory_usage());
    return status;
}

static void dtc_rcy_thread_proc(thread_t *thread)
{
    knl_session_t *session = (knl_session_t *)thread->argument;
    if (dtc_rcy_proc(session) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] dtc_rcy_proc failed");
    }
}

dtc_rcy_phase_e dtc_rcy_get_recover_phase(knl_session_t *session, bool32 full_recovery)
{
    if (full_recovery) {
        if (session->kernel->db.recover_for_restore) {
            return PHASE_ANALYSIS;
        } else {
            return PHASE_RECOVERY;
        }
    } else {
        return PHASE_ANALYSIS;
    }
}

static status_t dtc_rcy_init_context(knl_session_t *session, dtc_rcy_context_t *dtc_rcy, uint32 count,
                                     bool32 full_recovery)
{
    errno_t ret;

    knl_panic(count <= OG_MAX_INSTANCES);
    dtc_rcy->gbp_merge_buf = NULL;
    dtc_rcy->curr_node_idx = OG_INVALID_ID8;
    dtc_rcy->curr_node = OG_INVALID_ID8;
    dtc_rcy->curr_blk_size = OG_INVALID_ID16;
    dtc_rcy->curr_batch_lsn = OG_INVALID_ID64;
    dtc_rcy->next_admission_seq = 0;
    dtc_rcy->end_lsn_restore_recovery = OG_INVALID_ID64;
    dtc_rcy->full_recovery = full_recovery;
    dtc_rcy->phase = dtc_rcy_get_recover_phase(session, full_recovery);
    dtc_rcy->para_replay_limit = OG_INVALID_ID64;
    dtc_rcy->para_replay_view = 0;
    dtc_rcy->replay_thread_num = session->kernel->attr.log_replay_processes;
    dtc_rcy->canceled = OG_FALSE;
    dtc_rcy->failed = OG_FALSE;
    dtc_rcy->cycle_target_reached = OG_FALSE;
    dtc_rcy->startup_safe_cut_reached = OG_FALSE;
    dtc_rcy->standby_recovery_lrp_targets = OG_FALSE;
    dtc_rcy->is_end_restore_recover = OG_FALSE;
    dtc_rcy->need_analysis_leave_page_cnt = 0;
    dtc_rcy->node_count = count;
    dtc_rcy->msg_sent = 0;
    dtc_rcy->msg_recv = 0;
    dtc_rcy->paral_rcy_size = 0;
    dtc_rcy->paral_rcy = (dtc_rcy->replay_thread_num > 1);
    dtc_rcy->rcy_set_ref_num = 0;
    dtc_rcy->pcn_is_equal_num = 0;
    dtc_rcy->pcn_diag_analyze_path = DTC_PCND_ANALYZE_NONE;
    dtc_rcy->pcn_diag_rbp_prepare = DTC_PCND_RBP_PREP_NONE;
    dtc_rcy->pcn_diag_redo_end_lfn_snapshot = 0;
    dtc_rcy->pcn_diag_rbp_rcy_lfn_snapshot = 0;
    dtc_rcy->pcn_diag_rcy_with_rbp_after_prepare = 0;
    dtc_rcy->rbp_redo_fallback_used = OG_FALSE;
    session->kernel->redo_ctx.rcy_with_rbp = OG_FALSE;
    session->kernel->redo_ctx.last_rcy_with_rbp = OG_FALSE;
    rbp_knl_clear_dtc_fallback(session);
    ret = memset_sp(&dtc_rcy->rbp_partial_ctx, sizeof(dtc_rcy->rbp_partial_ctx), 0,
                    sizeof(dtc_rcy->rbp_partial_ctx));
    knl_securec_check(ret);
    ret = memset_sp(dtc_rcy->rbp_partial_jump_disabled, sizeof(dtc_rcy->rbp_partial_jump_disabled), 0,
                    sizeof(dtc_rcy->rbp_partial_jump_disabled));
    knl_securec_check(ret);
    dtc_rcy->rbp_partial_disabled_count = 0;
    dtc_rcy->rcy_nodes = (dtc_rcy_node_t *)malloc(count * sizeof(dtc_rcy_node_t));
    if (dtc_rcy->rcy_nodes == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, count * sizeof(dtc_rcy_node_t), "dtc recovery nodes");
        OG_LOG_RUN_ERR("[DTC RCY] failed to alloc memory for crashed nodes");
        // free memory in dtc_recovery_close
        return OG_ERROR;
    }
    ret = memset_sp(dtc_rcy->rcy_nodes, count * sizeof(dtc_rcy_node_t), 0, count * sizeof(dtc_rcy_node_t));
    knl_securec_check(ret);
    ret = memset_s(dtc_rcy->rcy_create_users, sizeof(dtc_rcy->rcy_create_users), 0, sizeof(dtc_rcy->rcy_create_users));
    knl_securec_check(ret);
    if (full_recovery) {
        session->dtc_session_type = dtc_rcy->paral_rcy ? DTC_FULL_RCY_PARAL : DTC_FULL_RCY;
    } else {
        session->dtc_session_type = dtc_rcy->paral_rcy ? DTC_PART_RCY_PARAL : DTC_PART_RCY;
    }

    return OG_SUCCESS;
}

static void dtc_rcy_update_rcy_stat(knl_session_t *session, instance_list_t *recover_list, uint32 idx, uint8 node_id,
                                    dtc_node_ctrl_t *node_ctrl)
{
    (void)recover_list;
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy_stat_t *rcy_stat = &dtc_rcy->rcy_stat;

    rcy_stat->rcy_log_points[idx].node_id = node_id;
    log_point_t start = dtc_rcy->standby_async_round ?
        dtc_rcy->standby_resume_points[node_id] : node_ctrl->rcy_point;
    rcy_stat->rcy_log_points[idx].rcy_point = start;
    rcy_stat->rcy_log_points[idx].lrp_point = node_ctrl->lrp_point;
    rcy_stat->rcy_log_points[idx].curr_read_rcy_point = start;

    if (dtc_rcy_standby_reform_baseline(session, dtc_rcy)) {
        /* The new master starts at the RCY read from the shared control page.
         * Leave the received tail for LRPL after reform publishes a stable view. */
        rcy_stat->rcy_log_points[idx].lrp_point = node_ctrl->rcy_point;
        OG_LOG_RUN_INF("[DTC RCY] standby reform source %u uses persisted RCY [%u-%u/%u/%llu] as its target",
            node_id, node_ctrl->rcy_point.rst_id, node_ctrl->rcy_point.asn, node_ctrl->rcy_point.block_id,
            (uint64)node_ctrl->rcy_point.lfn);
        return;
    }

    if (dtc_rcy_standby_replay(session) && !cm_dbs_is_enable_dbs()) {
        dtc_rcy_frontier_ctx_t *ctx = &dtc_rcy->frontier_ctx;
        cm_spin_lock(&ctx->lock, NULL);
        if (dtc_rcy_frontier_loaded(session, ctx) && ctx->snapshot.sources[node_id].present &&
            (log_cmp_point(&ctx->snapshot.sources[node_id].receive_end,
                           &rcy_stat->rcy_log_points[idx].lrp_point) != 0 ||
            ctx->snapshot.sources[node_id].receive_end.lfn != rcy_stat->rcy_log_points[idx].lrp_point.lfn ||
            ctx->snapshot.sources[node_id].receive_end.lsn != rcy_stat->rcy_log_points[idx].lrp_point.lsn)) {
            /* The projected mailbox receive_end is the current contiguous
             * endpoint. During REBUILD it may be below the historical ctrl
             * LRP; keeping that old value as the cycle target would make
             * startup read beyond the bytes that are currently complete. */
            rcy_stat->rcy_log_points[idx].lrp_point = ctx->snapshot.sources[node_id].receive_end;
        }
        cm_spin_unlock(&ctx->lock);
    }
    return;
}

static void dtc_init_node(knl_session_t *session, dtc_rcy_node_t *rcy_node, reform_rcy_node_t *rcy_log_point,
                          dtc_node_ctrl_t *ctrl, uint8 node_id)
{
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;
    rcy_node->node_id = node_id;
    rcy_node->pitr_lfn = ctrl->lrp_point.lfn;
    rcy_node->ddl_lsn_pitr = OG_INVALID_ID64;
    rcy_node->arch_file.handle = OG_INVALID_HANDLE;
    rcy_node->ulog_exist_data = OG_TRUE;
    rcy_node->curr_file_length = 0;
    /*
     * Seed the receive barrier from the persisted receive watermark.  The
     * drain-certificate gate in dtc_rcy_min_frontier only trusts a stream's
     * certificate when recv_lfn >= stream_flushed_lfn; starting at zero made
     * a fully-drained stream look permanently behind, froze its frontier at
     * a stale read watermark, and stalled the whole standby.
     */
    rcy_node->recv_lsn = ctrl->rcy_point.lsn;
    rcy_node->recv_lfn = (uint64)ctrl->rcy_point.lfn;
    rcy_node->latest_lsn = 0;
    rcy_node->latest_rcy_end_lsn = 0;
    rcy_node->para_stream = NULL;
    rcy_node->para_peek_ready = OG_FALSE;
    rcy_node->analysis_read_end_point = ctrl->rcy_point;
    rcy_node->recovery_read_end_point = ctrl->rcy_point;

    rcy_log_point->node_id = node_id;
    /*
     * ctrl->lsn follows the receive/LRP watermark and can be ahead of the
     * durable replay point. Recovery must start from the source replay point
     * carried by rcy_point; using ctrl->lsn here skips received-but-not-
     * applied redo and can break cross-node PCN ordering after a restart.
     */
    log_point_t start = DTC_RCY_CONTEXT->standby_async_round ?
        DTC_RCY_CONTEXT->standby_resume_points[node_id] : ctrl->rcy_point;
    rcy_log_point->lsn = dtc_rcy_standby_replay(session) ? start.lsn : ctrl->lsn;
    rcy_log_point->rcy_point = start;
    rcy_log_point->rcy_point_saved = start;
    rcy_log_point->rcy_write_point = start;

    rcy_node->read_buf_read_index = 0;
    rcy_node->read_buf_write_index = 0;
    rcy_node->read_buf = (aligned_buf_t *)malloc(read_buf_size * sizeof(aligned_buf_t));
    rcy_node->read_pos = (uint32 *)malloc(read_buf_size * sizeof(uint32));
    rcy_node->write_pos = (uint32 *)malloc(read_buf_size * sizeof(uint32));
    __atomic_store_n(&rcy_node->checksum_generation, 0, __ATOMIC_RELAXED);
    rcy_node->checksum_cached_valid = OG_FALSE;
    rcy_node->read_buf_ready = (bool32 *)malloc(read_buf_size * sizeof(bool32));
    rcy_node->read_buf_source = (dtc_rcy_source_lineage_t *)calloc(read_buf_size,
                                                                    sizeof(*rcy_node->read_buf_source));
    rcy_node->read_buf_identity = NULL;
    if (g_instance->kernel.ckpt_ctx.per_source_rcy_enabled ||
        (DTC_RCY_CONTEXT->full_recovery && dtc_rcy_continuous_apply(session) &&
         dtc_rcy_uses_standby_recovery_lrp(session))) {
        rcy_node->read_buf_identity = calloc(read_buf_size, sizeof(*rcy_node->read_buf_identity));
        if (rcy_node->read_buf_identity == NULL) {
            CM_ABORT(0, "[DTC RCY] alloc read buffer identity failed");
        }
    }
    rcy_node->read_size = (uint32 *)malloc(read_buf_size * sizeof(uint32));
    rcy_node->not_finished = (bool32 *)malloc(read_buf_size * sizeof(bool32));
    if (rcy_node->read_buf == NULL || rcy_node->read_pos == NULL || rcy_node->write_pos == NULL ||
        rcy_node->read_buf_ready == NULL || rcy_node->read_buf_source == NULL ||
        rcy_node->read_size == NULL || rcy_node->not_finished == NULL) {
        CM_ABORT(0, "[DTC RCY] alloc memory failed");
    }
    for (int i = 0; i < read_buf_size; ++i) {
        rcy_node->write_pos[i] = 0;
        rcy_node->read_pos[i] = 0;
        rcy_node->checksum_cached_valid = OG_FALSE;
        rcy_node->read_buf_ready[i] = OG_FALSE;
        rcy_node->read_size[i] = OG_INVALID_ID32;
        rcy_node->not_finished[i] = OG_TRUE;
    }
}

static status_t dtc_rcy_init_rcynode(knl_session_t *session, instance_list_t *recover_list, uint32 idx)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_node_ctrl_t *ctrl = NULL;
    dtc_rcy_node_t *rcy_node = NULL;
    reform_rcy_node_t *rcy_log_point = NULL;
    uint8 node_id = recover_list->inst_id_list[idx];
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;
    if (!dtc_rcy->standby_async_round && dtc_read_node_ctrl(session, node_id) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to read ctrl page for crashed node=%u", node_id);
        return OG_ERROR;
    }
    bool32 is_dbstor = cm_dbs_is_enable_dbs();
    ctrl = dtc_get_ctrl(session, node_id);
    rcy_log_point = &dtc_rcy->rcy_log_points[idx];
    rcy_node = &dtc_rcy->rcy_nodes[idx];
    dtc_init_node(session, rcy_node, rcy_log_point, ctrl, node_id);

    DB_SET_CURR_SCN(session, ctrl->scn);
    dtc_update_lsn(session, ctrl->lsn);

    if (is_dbstor && session->kernel->db.recover_for_restore) {
        rcy_log_point->rcy_point.asn = 0;
        rcy_log_point->rcy_point.block_id = OG_INFINITE32;
        rcy_log_point->rcy_write_point.asn = 0;
        rcy_log_point->rcy_write_point.block_id = OG_INFINITE32;
    }

    int64 lgwr_buf_size = (int64)LOG_LGWR_BUF_SIZE(session);
    // 调整DBStor部署方式时备站点单次读写redo日志大小
    int64 size = (is_dbstor && !DB_IS_PRIMARY(&session->kernel->db)) ? MAX(DBSTOR_LOG_SEGMENT_SIZE, lgwr_buf_size)
                                                                     : lgwr_buf_size;
    for (int i = 0; i < read_buf_size; ++i) {
        if (cm_aligned_malloc(size, "dtc rcy read buffer", &rcy_node->read_buf[i]) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to alloc log read buffer for crashed node=%u", node_id);
            // free memory in dtc_recovery_close
            return OG_ERROR;
        }
    }

    errno_t ret = memset_sp(rcy_node->handle, sizeof(rcy_node->handle), OG_INVALID_HANDLE, sizeof(rcy_node->handle));
    knl_securec_check(ret);

    dtc_rcy_update_rcy_stat(session, recover_list, idx, node_id, ctrl);
    OG_LOG_RUN_INF("[DTC RCY] Recover instance=%u from point [%u-%u/%u/%llu/%llu/%llu][%u/%u/%llu/%llu]", node_id,
                   ctrl->rcy_point.rst_id, ctrl->rcy_point.asn, ctrl->rcy_point.block_id, (uint64)ctrl->rcy_point.lfn,
                   ctrl->rcy_point.lsn, ctrl->lsn, ctrl->lrp_point.asn, ctrl->lrp_point.block_id,
                   (uint64)ctrl->lrp_point.lfn, ctrl->lrp_point.lsn);
    return OG_SUCCESS;
}

static status_t dtc_rcy_init_rcyset(rcy_set_t *rcy_set)
{
    rcy_set->bucket_num = OG_RCY_SET_BUCKET;
    rcy_set->capacity = OG_RCY_SET_BUCKET * RCY_SET_BUCKET_TIMES;

    uint64 bucket_size = sizeof(rcy_set_bucket_t) * rcy_set->bucket_num;
    // free in dtc_rcy_close
    rcy_set->buckets = (rcy_set_bucket_t *)malloc(bucket_size);
    if (rcy_set->buckets == NULL) {
        rcy_set->bucket_num = 0;
        OG_LOG_RUN_ERR("[DTC RCY] failed to alloc dtc recovery rcyset bucket");
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, bucket_size, "dtc recovery set bucket");
        return OG_ERROR;
    }
    errno_t ret = memset_sp(rcy_set->buckets, bucket_size, 0, bucket_size);
    knl_securec_check(ret);

    // free in dtc_rcy_close
    rcy_set->item_pools = dtc_rcy_alloc_itempool(rcy_set);
    if (rcy_set->item_pools == NULL) {
        CM_FREE_PTR(rcy_set->buckets);
        rcy_set->bucket_num = 0;
        OG_LOG_RUN_ERR("[DTC RCY] failed to alloc dtc recovery rcyset itmepool");
        return OG_ERROR;
    }
    rcy_set->curr_item_pools = rcy_set->item_pools;
    ret = memset_sp(rcy_set->space_id_set, sizeof(rcy_set->space_id_set), OG_INVALID_ID32,
                    sizeof(rcy_set->space_id_set));
    knl_securec_check(ret);
    rcy_set->space_set_size = 0;
    return OG_SUCCESS;
}

static status_t dtc_rcy_init_replay_proc(knl_session_t *session, dtc_rcy_context_t *dtc_rcy)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;

    if (!dtc_rcy->paral_rcy) {
        OG_LOG_RUN_INF("[DTC RCY] use single thread to replay.");
        return OG_SUCCESS;
    }

    if (rcy_init_context(session) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to init rcy context");
        return OG_ERROR;
    }

    rcy_init_proc(session);
    /* Tell the executor what "publish" means for this installer (PP hooks). */
    rcy_sched_register_ops(session, &g_dtc_rcy_sched_ops);

    rcy->curr_group = rcy->group_list;
    if (rcy->paral_rcy == OG_FALSE) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to create paral replay thread");
        return OG_ERROR;
    } else {
        OG_LOG_RUN_INF("[DTC RCY] expected number of created threads=%u, actual number of created threads=%u",
                       dtc_rcy->replay_thread_num, rcy->capacity);
        dtc_rcy->replay_thread_num = rcy->capacity;
        return OG_SUCCESS;
    }
}

static inline void dtc_free_read_buf(uint32 index)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;
    for (int k = 0; k < read_buf_size; k++) {
        cm_aligned_free(&dtc_rcy->rcy_nodes[index].read_buf[k]);
    }
}

/* Batch-slot pool + per-slot bookkeeping of the parallel (bucket-FIFO) replay. */
static status_t dtc_rcy_replay_ctx_create(knl_session_t *session)
{
    uint32 slots = session->kernel->attr.dtc_rcy_paral_buf_list_size;
    dtc_rcy_replay_ctx_t *ctx = &DTC_RCY_CONTEXT->replay_ctx;

    ctx->buf_list = (aligned_buf_t *)malloc(slots * sizeof(aligned_buf_t));
    ctx->group_list = (aligned_buf_t *)malloc(slots * sizeof(aligned_buf_t));
    ctx->group_num = (atomic32_t *)malloc(slots * sizeof(atomic32_t));
    ctx->batch_scn = (knl_scn_t *)malloc(slots * sizeof(knl_scn_t));
    ctx->node_id = (uint32 *)malloc(slots * sizeof(uint32));
    ctx->batch_rpl_start_time = (date_t *)malloc(slots * sizeof(date_t));
    ctx->batch_trace = NULL;
    ctx->completion_next = NULL;
    ctx->completion_state = NULL;
    if (db_dual_cluster_enabled(session)) {
        ctx->batch_trace = (rcy_batch_trace_t *)malloc(slots * sizeof(rcy_batch_trace_t));
        ctx->completion_next = (uint32 *)malloc(slots * sizeof(uint32));
        ctx->completion_state = (uint8 *)malloc(slots * sizeof(uint8));
        if (ctx->batch_trace == NULL || ctx->completion_next == NULL || ctx->completion_state == NULL) {
            CM_ABORT(0, "[DTC RCY] alloc standby replay metadata failed");
        }
    }
    ctx->completion_lock = 0;
    ctx->completion_head = OG_INVALID_ID32;
    ctx->completion_tail = OG_INVALID_ID32;
    ctx->completion_publishing = OG_FALSE;
    ctx->free_list.array = (uint32 *)malloc(slots * sizeof(uint32));
    if (ctx->buf_list == NULL || ctx->group_list == NULL || ctx->group_num == NULL || ctx->batch_scn == NULL ||
        ctx->node_id == NULL || ctx->batch_rpl_start_time == NULL ||
        ctx->free_list.array == NULL) {
        CM_ABORT(0, "[DTC RCY] alloc replay ctx memory failed");
    }
    MEMS_RETURN_IFERR(memset_sp(ctx->buf_list, slots * sizeof(aligned_buf_t), 0, slots * sizeof(aligned_buf_t)));
    MEMS_RETURN_IFERR(memset_sp(ctx->group_list, slots * sizeof(aligned_buf_t), 0, slots * sizeof(aligned_buf_t)));
    MEMS_RETURN_IFERR(memset_sp((void *)ctx->group_num, slots * sizeof(atomic32_t), 0, slots * sizeof(atomic32_t)));
    MEMS_RETURN_IFERR(memset_sp(ctx->batch_scn, slots * sizeof(knl_scn_t), 0, slots * sizeof(knl_scn_t)));
    MEMS_RETURN_IFERR(memset_sp(ctx->node_id, slots * sizeof(uint32), 0, slots * sizeof(uint32)));
    MEMS_RETURN_IFERR(memset_sp(ctx->batch_rpl_start_time, slots * sizeof(date_t), 0, slots * sizeof(date_t)));
    if (ctx->batch_trace != NULL) {
        MEMS_RETURN_IFERR(memset_sp(ctx->batch_trace, slots * sizeof(rcy_batch_trace_t), 0,
                                    slots * sizeof(rcy_batch_trace_t)));
        MEMS_RETURN_IFERR(memset_sp(ctx->completion_state, slots * sizeof(uint8), 0, slots * sizeof(uint8)));
    }
    MEMS_RETURN_IFERR(memset_sp(ctx->free_list.array, slots * sizeof(uint32), 0, slots * sizeof(uint32)));

    return OG_SUCCESS;
}

/* Slot pool + worker-private state of the parallel redo analysis. */
static status_t dtc_rcy_analyze_ctx_create(knl_session_t *session)
{
    uint32 slots = session->kernel->attr.dtc_rcy_paral_buf_list_size;
    dtc_rcy_analyze_ctx_t *ctx = &DTC_RCY_CONTEXT->analyze_ctx;

    ctx->free_list.array = (uint32 *)malloc(slots * sizeof(uint32));
    ctx->used_list.array = (uint32 *)malloc(slots * sizeof(uint32));
    ctx->buf_list = (aligned_buf_t *)malloc(slots * sizeof(aligned_buf_t));
    ctx->node_ids = (uint32 *)malloc(slots * sizeof(uint32));
    ctx->batch_points = (log_point_t *)malloc(slots * sizeof(log_point_t));
    if (ctx->free_list.array == NULL || ctx->used_list.array == NULL || ctx->buf_list == NULL ||
        ctx->node_ids == NULL || ctx->batch_points == NULL) {
        CM_ABORT(0, "[DTC RCY] alloc analyze ctx memory failed");
    }
    MEMS_RETURN_IFERR(memset_sp(ctx->free_list.array, slots * sizeof(uint32), 0, slots * sizeof(uint32)));
    MEMS_RETURN_IFERR(memset_sp(ctx->used_list.array, slots * sizeof(uint32), 0, slots * sizeof(uint32)));
    MEMS_RETURN_IFERR(memset_sp(ctx->buf_list, slots * sizeof(aligned_buf_t), 0, slots * sizeof(aligned_buf_t)));
    MEMS_RETURN_IFERR(memset_sp(ctx->node_ids, slots * sizeof(uint32), 0, slots * sizeof(uint32)));
    MEMS_RETURN_IFERR(memset_sp(ctx->batch_points, slots * sizeof(log_point_t), 0, slots * sizeof(log_point_t)));

    return OG_SUCCESS;
}

/* Persisted LRPs are minimum recovery requirements. Sources must keep feeding
 * the ordinary globally ordered fetch loop after reaching their own minimum:
 * an earlier batch in another source can lie beyond that source's saved LRP.
 * The fetch loop seals all sources together after every minimum is reached.
 * Certificates remain an admission condition, not an initialization dependency. */
static status_t dtc_rcy_select_standby_recovery_targets(knl_session_t *session, dtc_rcy_context_t *dtc_rcy)
{
    if (!dtc_rcy_uses_standby_recovery_lrp(session) ||
        dtc_rcy->node_count != session->kernel->db.ctrl.core.node_count) {
        return OG_SUCCESS;
    }
    bool32 cold_start = session->kernel->db.opening_for_recovery && dtc_rcy->full_recovery && rc_is_full_restart();
    if (!cold_start && !dtc_rcy_standby_reform_baseline(session, dtc_rcy)) {
        return OG_SUCCESS;
    }
    for (uint32 i = 0; i < dtc_rcy->node_count; i++) {
        const dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, dtc_rcy->rcy_nodes[i].node_id);
        if (ctrl->lrp_point.asn == OG_INVALID_ASN || ctrl->rcy_point.asn == OG_INVALID_ASN) {
            OG_LOG_RUN_ERR("[DTC RCY] invalid persisted recovery minimum for source %u",
                           dtc_rcy->rcy_nodes[i].node_id);
            return OG_ERROR;
        }
        dtc_rcy->rcy_stat.rcy_log_points[i].lrp_point =
            ctrl->lrp_point.lfn > ctrl->rcy_point.lfn ? ctrl->lrp_point : ctrl->rcy_point;
        OG_LOG_RUN_INF("[DTC RCY] source %u recovery minimum RCY=%llu LRP=%llu",
                       dtc_rcy->rcy_nodes[i].node_id, (uint64)ctrl->rcy_point.lfn,
                       (uint64)dtc_rcy_cycle_target(dtc_rcy, i)->lfn);
    }
    dtc_rcy->standby_recovery_lrp_targets = OG_TRUE;
    return OG_SUCCESS;
}
static status_t dtc_recovery_init(knl_session_t *session, instance_list_t *recover_list, bool32 full_recovery)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    uint32 count = recover_list->inst_id_count;
    uint32 read_buf_size = g_instance->kernel.attr.rcy_node_read_buf_size;
    if (dtc_rcy_replay_ctx_create(session) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to init replay ctx");
        dtc_rcy_replay_ctx_destroy(session);
        return OG_ERROR;
    }
    if (dtc_rcy_analyze_ctx_create(session) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to init analyze ctx");
        dtc_rcy_analyze_ctx_destroy(session);
        dtc_rcy_replay_ctx_destroy(session);
        return OG_ERROR;
    }

    dtc_rcy_init_last_recovery_stat(recover_list);
    cm_reset_error();
    if (dtc_rcy_init_context(session, dtc_rcy, count, full_recovery) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DTC RCY] failed to init dtc recovery context");
        return OG_ERROR;
    }

    if (dtc_rcy_init_replay_proc(session, dtc_rcy) != OG_SUCCESS) {
        CM_FREE_PTR(dtc_rcy->rcy_nodes);  // free memory malloced in dtc_rcy_init_context
        OG_LOG_RUN_ERR("[DTC RCY] failed to init dtc recovery replay proc");
        return OG_ERROR;
    }

    /*
     * A new recovery round starts: drop the per-source applied watermarks before
     * they are re-seeded from the control file below.  ckpt_set_trunc_point_slave_role()
     * merges with a max, so without this reset a watermark inherited from a
     * previous incarnation (rebuild / resetlog) would survive and could later
     * push a stale point into ctrl->rcy_point. The same async LRPL lifetime
     * keeps its generation and queue marks across rounds.
     */
    /* Arm per-source persisted-RCY publication only for a multi-source
     * physical standby in a full recovery cycle.  Partial recovery, DBS,
     * restore and RBP keep the original checkpoint path. */
    bool32 per_source = db_dual_cluster_standby(session) && full_recovery && DB_IS_OPEN(session) &&
        DB_IS_CLUSTER(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db) &&
        !cm_dbs_is_enable_dbs() && !session->kernel->db.recover_for_restore &&
        !KNL_RECOVERY_WITH_RBP(session->kernel) &&
        session->kernel->db.ctrl.core.node_count > 1 &&
        session->kernel->attr.log_replay_processes > 1;
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;
    bool32 keep_async_progress = dtc_rcy->standby_async_round &&
        __atomic_load_n(&dtc_rcy->standby_async_active, __ATOMIC_ACQUIRE);
    bool32 reset_per_source = !keep_async_progress && (ckpt->per_source_rcy_enabled || per_source);
    if (reset_per_source) {
        cm_latch_x(&ckpt->source_rcy_latch, session->id, NULL);
        cm_spin_lock(&ckpt->queue.lock, &session->stat->spin_stat.stat_ckpt_queue);
    }
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    errno_t clear_ret = keep_async_progress ? 0 : memset_s(rcy->node_applied_point,
        sizeof(rcy->node_applied_point), 0, sizeof(rcy->node_applied_point));
    if (reset_per_source && clear_ret == 0) {
        ckpt->per_source_rcy_enabled = per_source;
        ckpt->standby_async_rcy = dtc_rcy->standby_async_round;
        ckpt->source_rcy_generation++;
        for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
            rcy->node_ckpt_progress[i] = (rcy_ckpt_progress_t){ 0 };
            if (dtc_rcy->standby_async_round) {
                const redo_frontier_t *source = &dtc_rcy->standby_async_sources.sources[i];
                rcy->node_current_owner_epoch[i] = source->owner_epoch;
                rcy->node_current_configuration[i] = source->configuration;
            }
        }
    }
    if (reset_per_source) {
        cm_spin_unlock(&ckpt->queue.lock);
        cm_unlatch(&ckpt->source_rcy_latch, NULL);
    }
    knl_securec_check(clear_ret);

    for (uint32 i = 0; i < count; i++) {
        if (dtc_rcy_init_rcynode(session, recover_list, i) != OG_SUCCESS) {
            if (dtc_rcy->paral_rcy) {
                rcy_close_proc(session);
            }
            // release memory malloced in dtc_rcy_init_rcynode
            for (uint32 j = 0; j < i; j++) {
                dtc_free_read_buf(j);
            }
            CM_FREE_PTR(dtc_rcy->rcy_nodes);  // free memory malloced in dtc_rcy_init_context
            // free memory and session malloced in dtc_rcy_init_replay_proc
            if (dtc_rcy->paral_rcy) {
                rcy_free_buffer(&session->kernel->rcy_ctx);
            }

            OG_LOG_RUN_ERR("[DTC RCY] failed to init rcynode");
            return OG_ERROR;
        }
        if (!DB_IS_PRIMARY(&session->kernel->db) && !keep_async_progress) {
            log_point_t *point = dtc_rcy->standby_async_round ?
                &dtc_rcy->standby_resume_points[i] : &dtc_get_ctrl(session, i)->rcy_point;
            ckpt_set_trunc_point_slave_role(session, point, i);
        }
    }

    // Freeze the recovery target before allocating the recovery set.
    if (dtc_rcy_select_standby_recovery_targets(session, dtc_rcy) != OG_SUCCESS ||
        dtc_rcy_init_rcyset(&dtc_rcy->rcy_set) != OG_SUCCESS) {
        if (dtc_rcy->paral_rcy) {
            rcy_close_proc(session);
        }
        // release memory malloced in dtc_rcy_init_rcynode
        for (uint32 i = 0; i < count; i++) {
            for (int k = 0; k < read_buf_size; k++) {
                cm_aligned_free(&dtc_rcy->rcy_nodes[i].read_buf[k]);
            }
        }
        CM_FREE_PTR(dtc_rcy->rcy_nodes);  // free memory malloced in dtc_rcy_init_context
        // free memory and session malloced in dtc_rcy_init_replay_proc
        if (dtc_rcy->paral_rcy) {
            rcy_free_buffer(&session->kernel->rcy_ctx);
        }

        OG_LOG_RUN_ERR("[DTC RCY] failed to initialize recovery targets or recovery set");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static void dtc_recovery_from_double_write_area(knl_session_t *session, reform_info_t *reform_info)
{
    ckpt_context_t *ogx = &session->kernel->ckpt_ctx;
    if (ogx->double_write != OG_TRUE) {
        OG_LOG_RUN_INF("Double write is disabled(%u), do NOT recovery from double write area.", ogx->double_write);
        return;
    }
    ckpt_disable(session);
    for (uint32 i = 0; i < reform_info->reform_list[REFORM_LIST_ABORT].inst_id_count; i++) {
        ckpt_recover_partial_write_node(session, reform_info->reform_list[REFORM_LIST_ABORT].inst_id_list[i]);
    }
    ogx->dw_ckpt_start = dtc_my_ctrl(session)->dw_start;
    ogx->dw_ckpt_end = dtc_my_ctrl(session)->dw_end;
    ckpt_enable(session);
}

status_t dtc_recover_crashed_nodes(knl_session_t *session, instance_list_t *recover_list, bool32 full_recovery)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    dtc_rcy->ss = session;
    dtc_rcy->recovery_status = RECOVERY_INIT;
    if (!full_recovery) {
        if (g_knl_callback.alloc_knl_session(OG_TRUE, (knl_handle_t *)&dtc_rcy->ss) != OG_SUCCESS) {
            dtc_rcy->in_progress = OG_FALSE;
            dtc_rcy->failed = OG_TRUE;
            OG_LOG_RUN_ERR("[DTC RCY] failed to alloc knernel session for partial recovery, "
                           "dtc_rcy->recovery_status=%u, dtc_rcy->failed=%u, dtc_rcy->in_progress=%u",
                           dtc_rcy->recovery_status, dtc_rcy->failed, dtc_rcy->in_progress);
            return OG_ERROR;
        }
    }

    status_t status = OG_SUCCESS;
    SYNC_POINT_GLOBAL_START(OGRAC_RECOVERY_INIT_FAIL, &status, OG_ERROR);
    status = dtc_recovery_init(dtc_rcy->ss, recover_list, full_recovery);
    SYNC_POINT_GLOBAL_END;
    if (status != OG_SUCCESS) {
        dtc_rcy->in_progress = OG_FALSE;
        dtc_rcy->failed = OG_TRUE;
        dtc_rcy->ss->dtc_session_type = DTC_TYPE_NONE;
        OG_LOG_RUN_ERR("[DTC RCY] failed to init dtc recovery. dtc_rcy->recovery_status=%u, dtc_rcy->failed=%u, "
                       "dtc_rcy->in_progress=%u",
                       dtc_rcy->recovery_status, dtc_rcy->failed, dtc_rcy->in_progress);
        return OG_ERROR;
    }
    if (!full_recovery) {
        rbp_suspend_page_write_for_partial_recovery(dtc_rcy->ss);
    }
    if (!DB_IS_PRIMARY(&session->kernel->db) && dtc_lrpl_can_recover(session)) {
        if (dtc_lrpl_uses_reform_owner(session)) {
            rc_release_standby_follower_ckpt(session);
        } else {
            ckpt_enable(session);
        }
        OG_LOG_RUN_INF("ckpt enabled");
    }

    if (dtc_rcy->canceled) {
        dtc_recovery_close(session);
        dtc_rcy->failed = OG_TRUE;
        OG_LOG_RUN_INF("[DTC RCY] dtc_rcy canceled=%u, dtc_rcy->recovery_status=%u, dtc_rcy->failed=%u, "
                       "dtc_rcy->in_progress=%u",
                       dtc_rcy->canceled, dtc_rcy->recovery_status, dtc_rcy->failed, dtc_rcy->in_progress);
    }

    // recovery from doublewrite
    if (!dtc_rcy->standby_async_round) {
        dtc_recovery_from_double_write_area(g_rc_ctx->session, &g_rc_ctx->info);
    }

    if (dtc_rcy->canceled) {
        dtc_recovery_close(session);
        dtc_rcy->failed = OG_TRUE;
        OG_LOG_RUN_INF("[DTC RCY] dtc_rcy canceled=%u, dtc_rcy->recovery_status=%u, dtc_rcy->failed=%u, "
                       "dtc_rcy->in_progress=%u",
                       dtc_rcy->canceled, dtc_rcy->recovery_status, dtc_rcy->failed, dtc_rcy->in_progress);
    }

    if (full_recovery) {
        /* reform/crash 全量恢复同步执行 dtc_rcy_proc。 */
        OG_LOG_DEBUG_INF("[DTC RCY] dtc_recover_crashed_nodes calling dtc_rcy_proc (full_recovery=1)");
        // No need to start thread to execute the recovery task.
        status = dtc_rcy_proc(dtc_rcy->ss);
        if (status != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY] failed to do full recovery");
        }
    } else {
        OG_LOG_DEBUG_INF("[DTC RCY] dtc_recover_crashed_nodes starting thread dtc_rcy_proc (full_recovery=0) "
                       "node_count=%u",
                       DTC_RCY_CONTEXT->node_count);
        OG_LOG_RUN_INF("[DTC RCY][partial recovery] start paral redo replay, session->kernel->lsn=%llu",
                       session->kernel->lsn);
        status = cm_create_thread(dtc_rcy_thread_proc, 0, dtc_rcy->ss, &DTC_RCY_CONTEXT->thread);
        if (status != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC RCY][partial recovery], failed to create rcy_thread_proc");
            dtc_rcy->failed = OG_TRUE;
            dtc_recovery_close(session);
        }
    }

    return status;
}

static status_t dtc_start_recovery_internal(knl_session_t *session, instance_list_t *recover_list, bool32 full_recovery,
    bool32 standby_async_round)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    cm_spin_lock(&dtc_rcy->lock, NULL);
    if (dtc_rcy->in_progress) {
        cm_spin_unlock(&dtc_rcy->lock);
        OG_LOG_RUN_ERR("[DTC RCY] failed to start recovery task because another one is already in progress");
        OG_THROW_ERROR(ERR_INVALID_OPERATION, ", another DTC recovery is already in progress");
        return OG_ERROR;
    }
    dtc_rcy->standby_async_round = standby_async_round;
    /* Publish INIT before in_progress. Otherwise OGRAC_PART_RECOVERY becomes true while
     * recovery_status is still FINISH and the previous rcy set has already been freed. */
    dtc_rcy->recovery_status = RECOVERY_INIT;
    CM_MFENCE;
    dtc_rcy->in_progress = OG_TRUE;
    cm_spin_unlock(&dtc_rcy->lock);

    return dtc_recover_crashed_nodes(session, recover_list, full_recovery);
}

status_t dtc_start_recovery(knl_session_t *session, instance_list_t *recover_list, bool32 full_recovery)
{
    return dtc_start_recovery_internal(session, recover_list, full_recovery, OG_FALSE);
}

bool32 dtc_recovery_in_progress(void)
{
    if (DTC_RCY_CONTEXT->failed) {
        return OG_FALSE;
    }
    return DTC_RCY_CONTEXT->in_progress;
}

bool32 dtc_recovery_need_stop(void)
{
    if (DTC_RCY_CONTEXT->failed || DTC_RCY_CONTEXT->in_progress) {
        return OG_TRUE;
    }
    return OG_FALSE;
}

bool32 dtc_recovery_failed(void)
{
    return DTC_RCY_CONTEXT->failed;
}

void dtc_stop_recovery(void)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    OG_LOG_RUN_INF("[DTC RCY] last recovery status=%u, dtc_rcy->failed=%u, dtc_rcy->in_progress=%u, "
                   "dtc_rcy->canceled=%u, dtc_rcy->ss->canceled=%u, dtc_rcy->ss->killed=%u",
                   dtc_rcy->recovery_status, dtc_rcy->failed, dtc_rcy->in_progress, dtc_rcy->canceled,
                   dtc_rcy->ss->canceled, dtc_rcy->ss->killed);

    if (dtc_rcy->failed) {
        CM_ABORT_REASONABLE(0, "[DTC RCY] DTC RCY failed");
    }

    dtc_rcy->canceled = OG_TRUE;
    OG_LOG_RUN_INF("[DTC RCY] stop current running thread, dtc_rcy->in_progress %u", dtc_rcy->in_progress);
    while (dtc_recovery_in_progress()) {
        cm_sleep(DTC_RCY_WAIT_STOP_SLEEP_TIME);
        if (dtc_rcy->ss->canceled || dtc_rcy->ss->killed) {
            if (rc_is_master() && !dtc_rcy->full_recovery) {
                g_knl_callback.release_knl_session(dtc_rcy->ss);  // release partial recovery alloc session
            }
            return;
        }
    }
}

status_t dtc_recover(knl_session_t *session)
{
    dtc_node_ctrl_t *curr_ctrl = dtc_my_ctrl(session);
    log_point_t curr_point = curr_ctrl->rcy_point;
    log_point_t lrp_point = curr_ctrl->lrp_point;
    log_context_t *log = &session->kernel->redo_ctx;
    reform_detail_t *rf_detail = &g_rc_ctx->reform_detail;
    status_t status = OG_SUCCESS;
    bool32 can_recover = dtc_lrpl_can_recover(session);

    if (dtc_rcy_standby_replay(session) && !cm_dbs_is_enable_dbs() &&
        (DB_CLUSTER_NO_CMS || can_recover)) {
        OG_RETURN_IFERR(dtc_rcy_prepare_frontiers(session));
    }
    log_reset_point(session, &lrp_point);
    ckpt_set_trunc_point(session, &curr_point);
    session->kernel->redo_ctx.lfn = curr_point.lfn;
    session->kernel->ckpt_ctx.trunc_lsn = (uint64)session->kernel->lsn;

    if (can_recover) {
        // only master node is allowed to execute dtc recovery
        if (DB_IS_PRIMARY(&session->kernel->db) || DB_NOT_READY(session)) {
            /* OPEN recovery can start after join reform has already reached DONE. */
            if (DB_CLUSTER_NO_CMS || g_rc_ctx->status < REFORM_RECOVER_DONE) {
                g_rc_ctx->status = REFORM_RECOVERING;
            }
        }
        instance_list_t *rcy_list = (instance_list_t *)cm_push(session->stack, sizeof(instance_list_t));
        rcy_list->inst_id_count = session->kernel->db.ctrl.core.node_count;
        for (uint8 i = 0; i < rcy_list->inst_id_count; i++) {
            rcy_list->inst_id_list[i] = i;
        }
        RC_STEP_BEGIN(rf_detail->recovery_elapsed);
        status = dtc_start_recovery(session, rcy_list, OG_TRUE);
        RC_STEP_END(rf_detail->recovery_elapsed, RC_STEP_FINISH);
    }

    if (DB_CLUSTER_NO_CMS) {
        g_rc_ctx->status = REFORM_DONE;
    }
    if (!cm_dbs_is_enable_dbs() && session->kernel->db.recover_for_restore) {
        dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
        for (uint32_t i = 0; i < session->kernel->db.ctrl.core.node_count; i++) {
            reform_rcy_node_t *rcy_log_point = &dtc_rcy->rcy_log_points[i];
            log_point_t *point = &rcy_log_point->rcy_point;
            OG_LOG_RUN_ERR("[DTC RCY] set first redo asn %u for node %u.", point->asn + 1, i);
            if (dtc_bak_reset_logfile(session, point->asn + 1, OG_INVALID_ID32, i) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC RCY] set first redo asn %u for node %u failed.", point->asn + 1, i);
                return OG_ERROR;
            }
        }
    }
    /* update current trunc point and current point */
    log_reset_point(session, &curr_ctrl->rcy_point);
    ckpt_set_trunc_point(session, &curr_ctrl->rcy_point);
    log_reset_file(session, &curr_ctrl->rcy_point);

    //    DB_SET_LSN(session->kernel->db.ctrl.core.lsn, curr_ctrl->lsn);
    DB_SET_LFN(&log->lfn, curr_ctrl->rcy_point.lfn);

    // set next generate lfn equal to the previous lfn plus 1
    log->buf_lfn[0] = log->lfn + 1;
    log->buf_lfn[1] = log->lfn + 2;

    if (can_recover) {
        cm_pop(session->stack);
    }

    return status;
}

bool32 dtc_lrpl_async_checkpoint_active(void)
{
    return __atomic_load_n(&DTC_RCY_CONTEXT->standby_async_active, __ATOMIC_ACQUIRE);
}

void dtc_lrpl_finish_async_checkpoint(knl_session_t *session)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    if (!dtc_lrpl_async_checkpoint_active()) {
        return;
    }
    if (dtc_lrpl_uses_reform_owner(session) && dtc_lrpl_can_recover(session)) {
        /* Flush and publish only checkpoint-verified RCY marks. In particular,
         * do not copy an old mailbox identity's resume cursor into the control file. */
        ckpt_trigger(session, OG_TRUE, CKPT_TRIGGER_FULL);
    }
    __atomic_store_n(&dtc_rcy->standby_async_active, OG_FALSE, __ATOMIC_RELEASE);
}

status_t dtc_lrpl_recover(knl_session_t *session, bool32 sync_recovery)
{
    dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
    database_t *db = &session->kernel->db;
    if (sync_recovery || !dtc_lrpl_uses_reform_owner(session) || !dtc_lrpl_can_recover(session) ||
        !DB_IS_OPEN(session) || g_rc_ctx->status != REFORM_DONE ||
        !dtc_rcy_uses_standby_recovery_lrp(session) || dtc_failover_active() ||
        __atomic_load_n(&session->kernel->lrpl_ctx.is_closing, __ATOMIC_ACQUIRE) ||
        db->ctrl.core.node_count <= 1 || db->ctrl.core.node_count > OG_MAX_INSTANCES ||
        session->kernel->attr.log_replay_processes <= 1 ||
        KNL_RECOVERY_WITH_RBP(session->kernel) || !rcy_pp_enabled(session)) {
        dtc_lrpl_finish_async_checkpoint(session);
        return dtc_recover(session);
    }

    OG_RETURN_IFERR(dtc_rcy_prepare_frontiers(session));
    dtc_rcy_frontier_ctx_t *frontier = &dtc_rcy->frontier_ctx;
    cm_spin_lock(&frontier->lock, NULL);
    redo_frontier_snapshot_t frontiers = frontier->snapshot;
    bool32 loaded = dtc_rcy_frontier_loaded(session, frontier);
    cm_spin_unlock(&frontier->lock);
    bool32 active = dtc_lrpl_async_checkpoint_active();
    if (!loaded || (active && !dtc_rcy_async_sources_match(session, &frontiers))) {
        dtc_lrpl_finish_async_checkpoint(session);
        return dtc_recover(session);
    }

    instance_list_t *list = (instance_list_t *)cm_push(session->stack, sizeof(instance_list_t));
    list->inst_id_count = db->ctrl.core.node_count;
    for (uint32 i = 0; i < list->inst_id_count; i++) {
        const redo_frontier_t *source = &frontiers.sources[i];
        if (!source->present || source->owner_epoch == 0 || source->waiting_reuse ||
            (source->frontier_valid && source->frontier_lsn == OG_INVALID_ID64)) {
            cm_pop(session->stack);
            dtc_lrpl_finish_async_checkpoint(session);
            return dtc_recover(session);
        }
        list->inst_id_list[i] = i;
        if (!active) {
            cm_spin_lock(&db->ctrl_lock, NULL);
            dtc_rcy->standby_resume_points[i] = dtc_get_ctrl(session, i)->rcy_point;
            cm_spin_unlock(&db->ctrl_lock);
            dtc_rcy->standby_resume_proven[i] = OG_FALSE;
        }
    }
    dtc_rcy->standby_async_sources = frontiers;
    if (!dtc_rcy_async_sources_match(session, &frontiers)) {
        cm_pop(session->stack);
        dtc_lrpl_finish_async_checkpoint(session);
        return dtc_recover(session);
    }
    for (uint32 i = 0; i < list->inst_id_count; i++) {
        lrpl_publish_dtc_curr_point(session, i, &dtc_rcy->standby_resume_points[i]);
    }
    if (!active) {
        OG_LOG_RUN_INF("[DTC LRPL] steady standby replay using asynchronous checkpoint");
    }
    status_t status = dtc_start_recovery_internal(session, list, OG_TRUE, OG_TRUE);
    cm_pop(session->stack);
    return status;
}

status_t dtc_add_dirtypage_for_recovery(knl_session_t *session, page_id_t page_id)
{
    /* if a shared copy is chosen as owner during recovery, it has to be marked dirty and be flushed to disk,
       otherwise the shared copy page can't be recovered in below scenario:
        1) the shared copy page is removed from recovery set
        2) after recovery the redo log of crashed node is truncated
        3) later the partial recovery node crash afterwards.
    */
    if (dtc_rcy_checkpoint_ack_page(session, page_id, NULL) != RBP_ACK_PAGE_COVERED) {
        OG_LOG_RUN_WAR("[DTC RCY] can't skip enter page [%u-%u] due to it's not in memory or not usable", page_id.file,
                       page_id.page);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t dtc_init_node_logset_for_backup(knl_session_t *session, uint32 node_id, dtc_rcy_node_t *rcy_node,
                                         logfile_set_t *file_set)
{
    dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, node_id);
    database_t *db = &session->kernel->db;
    log_file_t *file = NULL;
    char *buf = rcy_node->read_buf[rcy_node->read_buf_read_index].aligned_buf;

    file_set->logfile_hwm = ctrl->log_hwm;
    file_set->log_count = ctrl->log_count;

    for (uint32 i = 0; i < file_set->logfile_hwm; i++) {
        file = &file_set->items[i];
        file->ctrl = (log_file_ctrl_t *)db_get_log_ctrl_item(db->ctrl.pages, i, sizeof(log_file_ctrl_t),
                                                             db->ctrl.log_segment, rcy_node->node_id);
        rcy_node->handle[i] = -1;

        if (LOG_IS_DROPPED(file->ctrl->flg)) {
            continue;
        }

        if (dtc_log_file_not_used(ctrl, i)) {
            dtc_init_not_used_log_file(file, db);
            continue;
        }

        if (cm_open_device(file->ctrl->name, file->ctrl->type, knl_io_flag(session), &rcy_node->handle[i]) !=
            OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DB] failed to open redo log file=%s ", file->ctrl->name);
            return OG_ERROR;
        }
        if (cm_read_device(file->ctrl->type, rcy_node->handle[i], 0, buf,
                           CM_CALC_ALIGN(sizeof(log_file_head_t), file->ctrl->block_size)) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DB] failed to open redo log file=%s ", file->ctrl->name);
            return OG_ERROR;
        }

        if (log_verify_head_checksum(session, (log_file_head_t *)buf, file->ctrl->name) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[BACKUP] failed to verify head checksum of log file=%s", file->ctrl->name);
            return OG_ERROR;
        }

        errno_t ret = memcpy_sp(&file->head, sizeof(log_file_head_t), buf, sizeof(log_file_head_t));
        knl_securec_check(ret);
        OG_LOG_RUN_INF("[BACKUP] Init logfile=%s, handle=%d, point=[%u-%u] write_pos=%llu for instance=%u",
                       file->ctrl->name, rcy_node->handle[i], file->head.rst_id, file->head.asn, file->head.write_pos,
                       rcy_node->node_id);
    }

    return OG_SUCCESS;
}
