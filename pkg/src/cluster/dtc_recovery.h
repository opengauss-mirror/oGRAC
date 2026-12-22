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
 * dtc_recovery.h
 *
 *
 * IDENTIFICATION
 * src/cluster/dtc_recovery.h
 *
 * -------------------------------------------------------------------------
 */

#ifndef __DTC_RECOVERY_H__
#define __DTC_RECOVERY_H__

#include "cm_defs.h"
#include "cm_utils.h"
#include "knl_archive.h"
#include "knl_log.h"
#include "knl_session.h"
#include "knl_page.h"
#include "mes_func.h"
#include "dtc_reform.h"
#include "knl_recovery.h"
#include "knl_redo_source.h"
#include "redo_mailbox.h"
#include "cm_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define OG_RCY_SET_SIZE                 SIZE_M(64)
#define OG_RCY_SET_BUCKET               1048573
#define RCY_SET_BUCKET_TIMES            3 // the times of buckets against buffer ctrl
/* Serial analyze workers, and the cap for RBP runtime parse/owner workers. */
#define PARAL_ANALYZE_THREAD_NUM        8
/* Analyze workers used only while ENABLE_PARA_LOG_FLUSH is on. */
#define PARA_LOG_ANALYZE_THREAD_NUM     32
#define DTC_RCY_ANALYZE_THREAD_CAP                                                         \
    (((PARA_LOG_ANALYZE_THREAD_NUM) > (PARAL_ANALYZE_THREAD_NUM)) ? (PARA_LOG_ANALYZE_THREAD_NUM) : \
     (PARAL_ANALYZE_THREAD_NUM))
#define DTC_RCY_ANALYZE_PACK_MAGIC      0x4F475041U
#define DTC_RCY_ANALYZE_PACK_MAX_GROUPS 256
#define DTC_RCY_ANALYZE_PACK_TARGET_BYTES SIZE_K(64)
#define DTC_RCY_GROUP_NUM_BASE          SIZE_M(1)
// wait alive nodes send collected page info of rcy_set back to reformer timeout (seconds)
#ifdef DB_DEBUG_VERSION
    #define DTC_RCY_RECV_RCY_SET_ACK_TIMEOUT         (1000 * 1000)
#else
    #define DTC_RCY_RECV_RCY_SET_ACK_TIMEOUT         (500 * 1000)
#endif
#define DTC_RCY_WAIT_STOP_SLEEP_TIME    100
#define DTC_RCY_WAIT_REF_NUM_CLEAN_SLEEP_TIME 10
#define DTC_RCY_STANDBY_WAIT_SLEEP_TIME 1000
#define DTC_RCY_SET_SEND_MSG_MAX_PAGE_NUM ((MES_MESSAGE_BUFFER_SIZE - sizeof(dtc_rcy_set_msg_t)) / sizeof(page_id_t))
#define RBP_PARTIAL_TOUCH_SLOT_COUNT 16
#define RBP_PARTIAL_BUCKET_NUM       262147
#define RBP_PARTIAL_ITEM_POOL_SIZE   4096
#define RBP_PARTIAL_CANDIDATE_CACHE_MIN 4096
#define RBP_PARTIAL_CANDIDATE_CACHE_FACTOR 4
#define RBP_PARTIAL_CANDIDATE_CACHE_CAP 32768
#define DTC_RCY_LOCAL_SET_BUCKET_NUM     262147
#define DTC_RCY_LOCAL_SET_POOL_CAPACITY  4096
#define DTC_RCY_ANALYZE_MERGE_SHARD_NUM  8
#define DTC_RCY_MERGE_SHARD_POOL_CAPACITY 65536
#ifndef DTC_RCY_USE_LEGACY_FINALIZE
#define DTC_RCY_USE_LEGACY_FINALIZE 0
#endif
#define DTC_RCY_ANALYZE_FINALIZE_SLOW_US 3000000ULL

typedef struct st_dtc_rcy_atomic_list_node {
    uint32 *array;
    atomic_t begin;
    atomic_t end;
    atomic_t writed_end;
    spinlock_t lock;
} dtc_rcy_atomic_list;

typedef struct st_rbp_partial_touch {
    uint8 node_id;
    uint8 used;
    uint8 reserved[6];
    uint64 touch_min_lfn;
    uint64 touch_max_lfn;
} rbp_partial_touch_t;

typedef struct st_rcy_set_analyze_rbp {
    uint64 expect_lsn;
    uint64 expect_lfn;
    rbp_partial_touch_t touches[RBP_PARTIAL_TOUCH_SLOT_COUNT];
    uint64 overflow_disable_bitmap;
    bool8 touch_overflow;
    bool8 touched;
    uint8 reserved[6];
} rcy_set_analyze_rbp_t;

typedef struct st_rcy_set_item {
    page_id_t page_id;
    uint64 first_dirty_lsn;
    uint64 last_dirty_lsn;
    uint64 dirty_min_lfn;
    uint64 dirty_max_lfn;
    uint32 pcn;
    uint8 master_id;
    volatile bool8 need_replay;
    bool8 gbp_force_replay; /* owner/local-LSN shortcuts cannot discard an unverified GBP page */
    bool8 rbp_required;
    bool8 rbp_verified;
    bool8 need_check_leave_changed;
    bool8 rbp_checkpoint_required;
    bool8 rbp_checkpoint_covered;
    rcy_set_analyze_rbp_t analyze_rbp;
    struct st_rcy_set_item *next_item;
    struct st_rcy_set_item *merge_next;
    struct st_rcy_set_item *active_next;
    uint64 active_epoch;
} rcy_set_item_t;

typedef struct st_rcy_local_bucket {
    uint32 count;
    rcy_set_item_t *first;
} rcy_local_bucket_t;

typedef struct st_rcy_set_item_pool rcy_set_item_pool_t;

struct st_rcy_set_item_pool {
    int64  hwm;
    int64  capacity;
    rcy_set_item_t *items;
    struct st_rcy_set_item_pool *next;
};

typedef struct st_dtc_rcy_local_set {
    uint32 bucket_num;
    rcy_local_bucket_t *buckets;
    rcy_set_item_pool_t *item_pools;
    rcy_set_item_pool_t *curr_item_pools;
    rcy_set_item_t *merge_shard_heads[DTC_RCY_ANALYZE_MERGE_SHARD_NUM];
    rcy_set_item_t *merge_shard_tails[DTC_RCY_ANALYZE_MERGE_SHARD_NUM];
    rcy_set_item_t *active_shard_heads[DTC_RCY_ANALYZE_MERGE_SHARD_NUM];
    rcy_set_item_t *active_shard_tails[DTC_RCY_ANALYZE_MERGE_SHARD_NUM];
    rcy_set_item_pool_t *active_rebuild_pool;
    uint64 active_epoch;
    uint64 active_prune_lfn;
    uint64 active_item_count;
    int64 pool_capacity;
    uint32 space_id_set[OG_MAX_SPACES];
    uint32 space_set_size;
    bool8 inited;
    bool8 active_tracking;
    bool8 active_rebuild_done;
    uint8 reserved[1];
    int64 active_rebuild_idx;
} dtc_rcy_local_set_t;

typedef bool32 (*dtc_rcy_local_item_filter_t)(const rcy_set_item_t *item, void *arg);

/*
 * Working context of the parallel redo analysis: the analysis workers and their
 * private state (threads, per-worker local recovery sets, run/stop flags) plus the
 * slot pool they consume (batch buffers, per-slot metadata, free/used queues).
 * It belongs to one recovery round -- created by dtc_rcy_analyze_ctx_create(),
 * destroyed by dtc_rcy_analyze_ctx_destroy() -- and lives in the cluster recovery
 * context instead of a file-scope global.
 */
typedef struct st_dtc_rcy_analyze_ctx {
    aligned_buf_t *buf_list;
    uint32 *node_ids;
    log_point_t *batch_points;
    uint32 worker_num;
    thread_t thread[DTC_RCY_ANALYZE_THREAD_CAP];
    dtc_rcy_atomic_list free_list;
    dtc_rcy_atomic_list used_list;
    atomic32_t running_thread_num;
    bool8 read_log_end_flag;
    bool8 killed_flag;
    dtc_rcy_local_set_t local_rcy[DTC_RCY_ANALYZE_THREAD_CAP];
    bool8 local_rcy_inited;
} dtc_rcy_analyze_ctx_t;

typedef struct st_dtc_rcy_analysis_group_diag {
    uint64 entries;
    uint64 enter_entries;
    uint64 leave_entries;
    uint64 changed_leave_entries;
    uint64 record_calls;
    uint64 record_new;
    uint64 record_hit;
    uint64 partial_calls;
    uint64 record_us;
    uint64 partial_us;
    uint64 partial_created;
    uint64 partial_hit;
    uint64 partial_init_us;
    uint64 rcy_lookup_us;
    uint64 rcy_bucket_lock_us;
    uint64 partial_bucket_lock_us;
    uint64 partial_global_lock_us;
    uint64 alloc_itempool_us;
    uint64 partial_alloc_pool_us;
    uint64 drc_master_us;
} dtc_rcy_analysis_group_diag_t;

typedef struct st_dtc_rcy_analysis_group_count {
    uint64 entries;
    uint64 enter_entries;
    uint64 leave_entries;
    uint64 changed_leave_entries;
    uint64 record_calls;
    uint64 record_new;
    uint64 record_hit;
    uint64 partial_calls;
} dtc_rcy_analysis_group_count_t;

/*
 * Working context of the parallel (bucket-FIFO) replay: the batch-slot pool it
 * consumes -- one slot per in-flight batch, shared by the reader/dispatcher and
 * the bucket workers, plus the per-slot bookkeeping (group credit, scn, source
 * node, timestamps, trace).  It belongs to one recovery round -- created by
 * dtc_rcy_replay_ctx_create(), destroyed by dtc_rcy_replay_ctx_destroy() at the end
 * of the same round -- and lives in the cluster recovery context
 * (dtc_rcy_context_t::replay_ctx) instead of a file-scope global, so its owner and
 * its lifecycle are explicit.  The per-source applied watermark used by the
 * standby checkpoint is NOT part of it: that lives with the checkpoint/replay
 * state (rcy_context_t::node_applied_point).
 */
typedef struct st_dtc_rcy_replay_ctx {
    aligned_buf_t *buf_list;
    aligned_buf_t *group_list;
    atomic32_t *group_num;
    knl_scn_t *batch_scn;
    uint32 *node_id;
    date_t *batch_rpl_start_time;
    rcy_batch_trace_t *batch_trace;
    /* Legacy file standby: keep completed slots until the submitted prefix
     * retires. Their trace/SCN/point must survive an out-of-order completion. */
    spinlock_t completion_lock;
    uint32 *completion_next;
    uint8 *completion_state;
    uint32 completion_head;
    uint32 completion_tail;
    bool32 completion_publishing;
    dtc_rcy_atomic_list free_list;
} dtc_rcy_replay_ctx_t;

typedef struct st_dtc_rcy_set_req {
    mes_message_head_t head;
    uint32 count;
    bool32 finished;
    uint32 buffer_len;
    uint64 reform_trigger_version;
} dtc_rcy_set_msg_t;

typedef struct st_rcy_set_bucket {
    spinlock_t lock;
    uint32 count;
    rcy_set_item_t *first;
} rcy_set_bucket_t;

typedef struct st_rcy_set {
    spinlock_t lock;
    uint64 size;
    int64  capacity;
    uint32 bucket_num;
    rcy_set_bucket_t *buckets;
    rcy_set_item_pool_t *item_pools;
    rcy_set_item_pool_t *curr_item_pools;
    page_id_t *pages[OG_MAX_INSTANCES];
    uint32 page_count[OG_MAX_INSTANCES];
    uint32 space_id_set[OG_MAX_SPACES];
    uint32 space_set_size;
} rcy_set_t;

typedef struct st_rbp_partial_item rbp_partial_item_t;

typedef struct st_rbp_partial_candidate {
    rbp_partial_item_t *item;
    page_id_t page_id;
    uint64 page_lsn;
    uint32 source_node;
    bool8 used;
    uint8 reserved[3];
    char *page;
} rbp_partial_candidate_t;

struct st_rbp_partial_item {
    page_id_t page_id;
    rcy_set_item_t *rcy_item;
    rbp_partial_touch_t touches[RBP_PARTIAL_TOUCH_SLOT_COUNT];
    rbp_partial_candidate_t *candidate;
    uint64 expect_lsn;
    uint64 expect_lfn;
    atomic_t local_guard_lsn;
    uint64 best_lsn;
    uint64 selected_lsn;
    uint64 pulled_lsn;
    uint32 best_source_node;
    uint32 selected_node;
    uint64 seen_node_bitmap;
    bool8 required;
    bool8 verified;
    bool8 selected_valid;
    bool8 selected_pulled;
    bool8 touch_overflow;
    uint8 reserved[3];
    struct st_rbp_partial_item *next;
};

typedef struct st_rbp_partial_bucket {
    spinlock_t lock;
    uint32 count;
    rbp_partial_item_t *first;
} rbp_partial_bucket_t;

typedef struct st_rbp_partial_item_pool {
    int64 hwm;
    rbp_partial_item_t *items;
    struct st_rbp_partial_item_pool *next;
} rbp_partial_item_pool_t;

typedef struct st_rbp_partial_context {
    spinlock_t lock;
    spinlock_t ack_lock;
    rcy_set_item_t *ack_skipped_head;
    rcy_set_item_t *checkpoint_head;
    bool8 enabled;
    bool8 required_built;
    uint16 reserved;
    uint32 bucket_num;
    uint32 required_count;
    uint32 required_capacity;
    uint32 direct_selected_node;
    uint32 direct_selected_count;
    uint64 item_count;
    uint64 overflow_items;
    uint64 miss_count;
    uint32 candidate_capacity;
    uint32 candidate_count;
    uint32 candidate_clock;
    uint32 candidate_page_size;
    uint64 candidate_store_count;
    uint64 candidate_hit_count;
    uint64 candidate_miss_count;
    uint64 candidate_evict_count;
    bool8 direct_selected_ready;
    uint8 reserved2[7];
    rbp_partial_bucket_t *buckets;
    rbp_partial_item_pool_t *item_pools;
    rbp_partial_item_pool_t *curr_item_pool;
    rbp_partial_item_t **required_items;
    rbp_partial_candidate_t *candidate_items;
    char *candidate_pages;
} rbp_partial_context_t;

typedef enum en_dtc_rcy_phase {
    PHASE_ANALYSIS = 0,
    PHASE_HANDLE_RCYSET = 1,
    PHASE_HANDLE_RCYSET_DONE = 2,
    PHASE_RECOVERY = 3,
} dtc_rcy_phase_e;

typedef struct st_dtc_rcy_lsn_records {
    uint64 move_point_lsn_record;
    uint64 read_log_lsn_record;
} dtc_rcy_lsn_records_t;

/* Physical redo-file lineage that produced bytes in a read-ring slot. A valid
 * batch in the slot must belong to the same reset generation and redo file;
 * otherwise it is residue from an earlier reuse of the physical file. */
typedef struct st_dtc_rcy_source_lineage {
    uint32 rst_id;
    uint32 asn;
    bool32 valid;
} dtc_rcy_source_lineage_t;

typedef struct st_dtc_rcy_node {
    uint8 node_id;
    uint8 unused;
    uint16 blk_size;
    aligned_buf_t *read_buf;
    uint8 read_buf_read_index;
    uint8 read_buf_write_index;
    bool32 *read_buf_ready;
    /* Reader increments before publishing new bytes; fetch alone owns the cache. */
    volatile uint64 checksum_generation;
    uint64 checksum_cached_generation;
    log_batch_t *checksum_cached_batch;
    uint32 checksum_cached_pos;
    bool32 checksum_cached_valid;
    redo_replay_identity_t *read_buf_identity;
    dtc_rcy_source_lineage_t *read_buf_source;
    bool32 recover_done;
    bool32 wait_for_stream;
    uint32 *read_size;
    bool32 *not_finished;
    bool32 ulog_exist_data;
    uint64 pitr_lfn;  // pitr use
    uint64 ddl_lsn_pitr;  // pitr use
    uint32 *read_pos;
    uint32 *write_pos;
    uint64 curr_file_length;
    arch_file_t arch_file; // archive logfile
    int32 handle[OG_MAX_LOG_FILES];  // online logfile handle
    log_point_t analysis_read_end_point;
    log_point_t recovery_read_end_point;
    /* Last complete batch made visible in this source's read ring. */
    uint64 recv_lsn;
    /* A scan proof covers the certificate's exact point, not only this LFN. */
    uint64 recv_lfn;
    status_t read_status;
    /* Durable mailbox identity attached to bytes read by this private reader. */
    uint64 read_runtime_id;
    uint64 read_owner_epoch;
    uint64 read_configuration;
    log_point_t pending_recv_point;
    bool32 pending_recv_valid;
    /*
     * Coherent read-completion proof for the durable mailbox owner.
     * recv_lfn/recv_lsn alone cannot distinguish the same LFN in an older
     * writer incarnation after reconnect/rewind.  frontier activation must
     * compare this generation-bound batch end point with the certificate's
     * covered point before trusting the frontier.
     */
    volatile uint64 recv_point_seq;
    uint64 recv_runtime_id;
    uint64 recv_generation;
    uint64 recv_configuration;
    log_point_t recv_point;
    /* Published by the reader until it can deliver data or report a real read boundary. */
    bool32 prefix_recheck_pending;
    /* Reader-private progress while establishing the current source's prefix.
     * This is not visible as a receive proof until the whole prefix is verified. */
    uint64 revalidate_generation;
    uint64 revalidate_configuration;
    log_point_t revalidate_point;
    bool32 at_log_tail; // reader reached its current published range boundary
    uint64 latest_lsn;
    uint64 latest_rcy_end_lsn;
    dtc_rcy_lsn_records_t lsn_records; // lsn records for reduce redundant log
    void *para_stream;
    uint64 para_frontier_lsn; /* source certificate from the very same bounded file snapshot */
    redo_mb_snapshot_t para_publication;
    bool32 para_peek_ready;
    /*
     * Per-source reader: each rcy node owns one reader thread that fills only
     * this node's read ring, plus the dedicated session it runs with.  This
     * decouples the source streams: a slow/stalled stream no longer delays
     * the reads of the other streams as it did with the single round-robin
     * reader, and every stream can pre-fill its whole ring ahead of the
     * consumer.  Both fields are owned by the recovery cycle and are reset on
     * reader stop (read_session = NULL).
     */
    thread_t read_thread;
    knl_session_t *read_session;
    /* Pin the source ring slot until all groups in this batch have been merged. */
    log_cursor_t gbp_merge_cursor;
    log_batch_t *gbp_merge_source;
    log_group_t *gbp_merge_group;
} dtc_rcy_node_t;

typedef struct st_rcy_node_stat {
    uint8 node_id;                    // rcy node id
    log_point_t rcy_point;            // rcy node rcy point
    log_point_t lrp_point;            // rcy node lrp point
    log_point_t curr_read_rcy_point;  // rcy node current read redo log point
} rcy_node_stat_t;

typedef struct st_dtc_rcy_stat {
    // last recovery stat
    uint64 last_rcy_log_size;           // redo log size
    uint64 last_rcy_set_num;            // recovery-set before revise
    uint64 last_rcy_analyze_elapsed;    // create recovery-set time consuming
    uint64 last_rcy_set_revise_elapsed; // revise recovery-set by other masters time consuming
    uint64 last_rcy_replay_elapsed;     // replay redo log time consuming
    uint64 last_rcy_elapsed;            // total recovery time consuming
    bool32 last_rcy_is_full_recovery;   // full recovery or partial recovery
    uint64 last_rcy_logic_log_group_count;  // replay logic group count
    uint64 last_rcy_logic_log_elapsed;      // replay logic log time consuming
    uint64 latc_rcy_logic_log_wait_time;    // wait time before replay logic log group
    instance_list_t last_rcy_inst_list;     // recovery instance list
    rcy_node_stat_t rcy_log_points[OG_MAX_INSTANCES];  // rcy&lrp point of each recovery inst

    // accumulate recovery stat
    uint64 accum_rcy_log_size;              // accumulate redo log size
    uint64 accum_rcy_set_num;               // accumulate recovery-set
    uint64 accum_rcy_set_create_elapsed;    // accumulate recovery-set create time consuming
    uint64 accum_rcy_set_revise_elapsed;    // accumulate recovery-set revise time consuming
    uint64 accum_rcy_replay_elapsed;        // accumulate redo log replay time consuming
    uint64 accum_rcy_elapsed;               // accumulate total recovery time consuming
    uint64 accum_rcy_times;                 // accumulate recovery times
} dtc_rcy_stat_t;

typedef enum st_dtc_recovery_status {
    RECOVERY_INIT,
    RECOVERY_ANALYSIS,
    RECOVERY_REPLAY,
    RECOVERY_FINISH,
} dtc_recovery_status_e;

typedef struct st_dtc_rbp_lfn_point_entry {
    uint64 lfn;
    log_point_t point;
    log_point_t head_point;
} dtc_rbp_lfn_point_entry_t;

typedef struct st_dtc_rbp_lfn_point_map {
    dtc_rbp_lfn_point_entry_t *entries;
    uint32 count;
    uint32 capacity;
} dtc_rbp_lfn_point_map_t;

/* Consumer-owned interpretation of the frontier blackboard. Writers never
 * touch this cache, its refresh cadence or the EOF proofs. */
typedef struct st_dtc_rcy_frontier_ctx {
    spinlock_t lock;
    latch_t refresh_latch;
    bool32 loaded;
    date_t refresh_time;
    uint64 revision;
    uint64 source_revision[OG_MAX_INSTANCES];
    redo_frontier_snapshot_t snapshot;
    uint64 active[OG_MAX_INSTANCES];
    uint64 active_generation[OG_MAX_INSTANCES];
    uint64 active_configuration[OG_MAX_INSTANCES];
} dtc_rcy_frontier_ctx_t;

typedef struct st_dtc_rcy_context {
    spinlock_t lock;
    dtc_rcy_frontier_ctx_t frontier_ctx;
    /* Owned by the steady-state LRPL thread, across recovery rounds. */
    bool32 standby_async_round;
    bool32 standby_async_active;
    redo_frontier_snapshot_t standby_async_sources;
    log_point_t standby_resume_points[OG_MAX_INSTANCES];
    bool32 standby_resume_proven[OG_MAX_INSTANCES];
    uint64 next_admission_seq;
    thread_t thread;
    bool32 full_recovery;
    bool32 paral_rcy;
    bool32 lrpl_rcy;
    volatile bool32 in_progress;
    volatile bool32 canceled;
    volatile bool32 failed;
    /* Immutable per-cycle receive targets have all been replayed. */
    volatile bool32 cycle_target_reached;
    /* Startup stopped at the globally ordered cut covered by every local
     * contiguous mailbox prefix while at least one source lacks a certificate. */
    volatile bool32 startup_safe_cut_reached;
    /* Persisted per-source minima, completed through globally ordered replay. */
    bool32 standby_recovery_lrp_targets;
    bool8 is_end_restore_recover;
    uint32 node_count;
    uint64 para_replay_limit;
    uint64 para_replay_view; /* member view used to admit terminal parallel sources */
    uint32 finished_count;
    dtc_rcy_phase_e phase;
    rcy_set_t rcy_set;
    dtc_rcy_node_t *rcy_nodes;
    reform_rcy_node_t rcy_log_points[OG_MAX_INSTANCES];
    uint8 curr_node_idx;
    uint8 curr_node;
    uint16 replay_thread_num; /* must hold LOG_REPLAY_PROCESSES up to OG_MAX_PARAL_RCY (512) */
    uint16 curr_blk_size;
    uint64 curr_batch_lsn;
    char *gbp_merge_buf;
    uint64 end_lsn_restore_recovery;
    knl_session_t *ss;
    uint32 msg_sent;
    uint32 msg_recv;
    date_t rcy_set_send_time;
    dtc_rcy_stat_t rcy_stat;
    dtc_rcy_replay_ctx_t replay_ctx; /* see dtc_rcy_replay_ctx_t */
    dtc_rcy_analyze_ctx_t analyze_ctx; /* see dtc_rcy_analyze_ctx_t */
    uint32 paral_rcy_size;
    uint16 rcy_set_ref_num;
    uint8 recovery_status;
    uint32 pcn_is_equal_num;
    int32 need_analysis_leave_page_cnt;
    bool8 rcy_create_users[OG_MAX_USERS];
    /* PCN 诊断：见 DTC_PCND_ANALYZE_* / DTC_PCND_RBP_PREP_* 与 dtc_rcy_log_pcn_mismatch_diag */
    uint32 pcn_diag_analyze_path;
    uint32 pcn_diag_rbp_prepare;
    uint64 pcn_diag_redo_end_lfn_snapshot;
    uint64 pcn_diag_rbp_rcy_lfn_snapshot;
    uint8 pcn_diag_rcy_with_rbp_after_prepare;
    /*
     * v6 multi-node RBP state:
     * - each recovery node keeps its own RBP window snapshot;
     * - READ_BEGIN success marks a planned node; replay jumps when that node enters its window;
     * - global_rbp_lrp_lsn is the merged tail that replay must still reach after page backfill.
     */
    bool8 rbp_window_valid[OG_MAX_INSTANCES];
    bool8 rbp_read_planned[OG_MAX_INSTANCES];
    bool8 rbp_jump_taken[OG_MAX_INSTANCES];
    log_point_t rbp_begin_points[OG_MAX_INSTANCES];
    log_point_t rbp_rcy_points[OG_MAX_INSTANCES];
    log_point_t rbp_rcy_head_points[OG_MAX_INSTANCES];
    log_point_t rbp_lrp_points[OG_MAX_INSTANCES];
    log_point_t rbp_skip_points[OG_MAX_INSTANCES];
    uint64 rbp_max_lsns[OG_MAX_INSTANCES];
    uint64 rbp_global_lrp_lsn;
    bool8 rbp_redo_fallback_used;
    dtc_rbp_lfn_point_map_t rbp_lfn_point_maps[OG_MAX_INSTANCES];
    rbp_partial_context_t rbp_partial_ctx;
    bool8 rbp_partial_jump_disabled[OG_MAX_INSTANCES];
    uint32 rbp_partial_disabled_count;
    uint64 rbp_tail_find_max_invalid_count;
    uint64 rbp_tail_find_max_invalid_bytes;
    uint64 rbp_tail_find_max_invalid_first_lfn;
    uint64 rbp_tail_find_max_invalid_last_lfn;
    uint64 rbp_tail_invalid_cursor_count;
    bool8 para_rbp_force_redo;
} dtc_rcy_context_t;

void dtc_rcy_log_pcn_mismatch_diag(knl_session_t *session, const char *stage, uint32 log_pcn, uint32 page_pcn,
    log_type_t log_type);
bool32 dtc_rcy_is_partial_replay(void);
bool32 dtc_rcy_rbp_partial_item_need_verify(knl_session_t *session, page_id_t page_id, uint32 node_id, uint64 lfn,
    uint64 expect_lsn);
uint64 dtc_rcy_rbp_partial_expect_lsn(knl_session_t *session, page_id_t page_id, uint64 item_lsn);
void dtc_rcy_rbp_partial_mark_verified(knl_session_t *session, page_id_t page_id, uint32 node_id, uint64 lsn);
bool32 dtc_rcy_rbp_partial_enabled(knl_session_t *session);
rbp_partial_item_t *dtc_rcy_rbp_partial_get_item(page_id_t page_id);
uint64 dtc_rcy_rbp_partial_get_expect_lsn(rbp_partial_item_t *item);
uint64 dtc_rcy_rbp_partial_get_local_guard_lsn(rbp_partial_item_t *item);
void dtc_rcy_rbp_partial_update_local_guard(rbp_partial_item_t *item, uint64 guard_lsn);
status_t dtc_rcy_rbp_partial_build_required(knl_session_t *session);
uint32 dtc_rcy_rbp_partial_required_count(void);
rbp_partial_item_t *dtc_rcy_rbp_partial_required_item(uint32 index);
bool32 dtc_rcy_rbp_partial_item_in_jumped_window(knl_session_t *session, rbp_partial_item_t *item,
    uint32 *verify_node_id);
void dtc_rcy_rbp_partial_update_candidate(rbp_partial_item_t *item, uint32 source_node, uint64 lsn);
void dtc_rcy_rbp_partial_update_selected(rbp_partial_item_t *item, uint32 source_node, uint64 lsn);
bool32 dtc_rcy_rbp_partial_direct_selected_ready(uint32 node_id, uint32 *selected_count);
void dtc_rcy_rbp_partial_mark_selected_pulled(rbp_partial_item_t *item, uint64 lsn);
bool32 dtc_rcy_rbp_partial_copy_candidate(knl_session_t *session, rbp_partial_item_t *item, char *page_buf,
    uint32 buf_size, uint64 *page_lsn, uint32 *source_node);
void dtc_rcy_rbp_partial_mark_item_verified(rbp_partial_item_t *item);
bool32 dtc_rcy_rbp_partial_node_jump_disabled(uint32 node_id);
void dtc_rcy_rbp_partial_clear(dtc_rcy_context_t *dtc_rcy);
void dtc_rcy_rbp_analyze_touch_apply_range(rcy_set_analyze_rbp_t *meta, uint32 node_id, uint64 min_lfn,
    uint64 max_lfn);
status_t dtc_rcy_rbp_partial_materialize_global(knl_session_t *session);
status_t dtc_rcy_local_set_init(dtc_rcy_local_set_t *local);
void dtc_rcy_local_set_clear(dtc_rcy_local_set_t *local);
void dtc_rcy_local_set_enable_active_tracking(dtc_rcy_local_set_t *local);
void dtc_rcy_local_set_begin_active_rebuild(dtc_rcy_local_set_t *local, uint64 prune_lfn);
void dtc_rcy_local_set_rebuild_active_budget(dtc_rcy_local_set_t *local, uint32 budget);
bool32 dtc_rcy_local_set_active_ready(const dtc_rcy_local_set_t *local);
status_t dtc_rcy_record_page_into_local(knl_session_t *session, dtc_rcy_local_set_t *local, page_id_t page_id,
    uint64 lsn, uint64 batch_lfn, uint32 pcn, dtc_rcy_analysis_group_diag_t *diag,
    dtc_rcy_analysis_group_count_t *counts);
void dtc_rcy_record_space_id_into_local(dtc_rcy_local_set_t *local, uint32 space_id);
void dtc_rcy_rbp_analyze_leave_into_local(dtc_rcy_local_set_t *local, page_id_t page_id, uint32 node_id,
    uint64 batch_lfn, uint64 changed_lsn, dtc_rcy_analysis_group_diag_t *diag,
    dtc_rcy_analysis_group_count_t *counts);
status_t dtc_rcy_merge_local_sets_to_recovery(knl_session_t *session, dtc_rcy_local_set_t *locals,
    uint32 local_count, dtc_rcy_local_item_filter_t filter, void *filter_arg, bool32 clear_after,
    const char *tag);
status_t dtc_rcy_merge_active_local_sets_to_recovery(knl_session_t *session, dtc_rcy_local_set_t *locals,
    uint32 local_count, dtc_rcy_local_item_filter_t filter, void *filter_arg, bool32 clear_after,
    const char *tag);
status_t dtc_rcy_merge_compact_local_sets_to_recovery(knl_session_t *session, dtc_rcy_local_set_t *locals,
    uint32 local_count, dtc_rcy_local_item_filter_t filter, void *filter_arg, bool32 clear_after,
    const char *tag);
status_t dtc_rcy_analyze_group_into_local(knl_session_t *session, log_group_t *group, uint32 node_id,
    uint64 batch_lfn, dtc_rcy_local_set_t *local, uint64 *enter_count);

status_t dtc_recover(knl_session_t *session);
status_t dtc_lrpl_recover(knl_session_t *session, bool32 sync_recovery);
bool32 dtc_lrpl_async_checkpoint_active(void);
void dtc_lrpl_finish_async_checkpoint(knl_session_t *session);
status_t dtc_recover_crashed_nodes(knl_session_t *session, instance_list_t *recover_list, bool32 full_recovery);

status_t dtc_start_recovery(knl_session_t *session, instance_list_t *recover_list, bool32 full_recovery);
void dtc_recovery_close(knl_session_t *session);
void dtc_stop_recovery(void);
bool32 dtc_recovery_need_stop(void);
bool32 dtc_recovery_in_progress(void);
bool32 dtc_recovery_failed(void);
void dtc_rcy_atomic_dec_group_num(knl_session_t *session, uint32 idx, int32 val);
bool8 dtc_rcy_page_in_rcyset(page_id_t page_id);
bool32 dtc_page_in_rcyset(knl_session_t *session, page_id_t page_id);
void dtc_rcy_page_update_need_replay(page_id_t page_id);
rcy_set_item_t *dtc_rcy_get_item_internal(page_id_t page_id);
EXTER_ATTACK void dtc_process_rcy_set_ack(void *sess, mes_message_t *msg);
EXTER_ATTACK void dtc_process_rcy_set_err_ack(void *sess, mes_message_t *msg);
EXTER_ATTACK void dtc_process_rcy_set(void *sess, mes_message_t *receive_msg);
EXTER_ATTACK status_t dtc_send_page_back_to_node(knl_session_t *session, page_id_t *pages,
    uint32 count, bool32 finished, uint8 node_id, uint8 cmd);
status_t dtc_send_page_to_node(knl_session_t *session, page_id_t *pages, uint32 count, bool32 finished,
    uint8 node_id, uint8 cmd);
bool32 dtc_prcy_ckpt_in_progress(knl_session_t *session);
dtc_rcy_phase_e dtc_rcy_get_recover_phase(knl_session_t *session, bool32 full_recovery);
bool8 dtc_rcy_set_pitr_end_analysis(bool32 recover_flag);
bool8 dtc_rcy_set_pitr_end_replay(bool32 recover_flag, uint64 lsn);
status_t dtc_rcy_find_batch_by_lsn(char *buf, dtc_rcy_node_t *rcy_node, log_point_t *point,
                                   int32 size_read, bool8 *is_find_start);
status_t dtc_rcy_read_archived_log(knl_session_t *session, uint32 idx, uint32 *size_read);
status_t dtc_rcy_read_log(knl_session_t *session, int32 *handle, const char *name, int64 offset,
                          void *buf, int64 buf_size, int64 size_need_read, uint32 *size_read);
bool8 dtc_get_page_id_by_redo(log_entry_t *log, page_id_t *page_id_value);
bool8 dtc_rcy_check_recovery_is_done(knl_session_t *session, uint32 idx);
status_t dtc_rcy_set_batch_invalidate(knl_session_t *session, log_batch_t *batch);
status_t dtc_rcy_analyze_group(knl_session_t *session, log_group_t *group);
status_t dtc_rcy_analyze_group_ex(knl_session_t *session, log_group_t *group, uint32 node_id, uint64 batch_lfn);
rcy_set_item_t *dtc_rcy_get_item(rcy_set_bucket_t *bucket, page_id_t page_id);
status_t dtc_rcy_process_batch(knl_session_t *session, log_batch_t *batch);
bool32 dtc_rcy_validate_batch(const log_batch_t *batch, uint32 available_size);
status_t dtc_rcy_init_standby_logfiles(knl_session_t *session);
typedef status_t (*dtc_rcy_merge_loader_t)(knl_session_t *session, uint32 node_idx, log_batch_t **batch);
status_t dtc_rcy_merge_batches(knl_session_t *session, log_batch_t **batch, uint32 *node_idx,
    dtc_rcy_merge_loader_t load);
void dtc_rcy_advance_dss_point(log_point_t *point, const log_batch_t *batch, uint16 block_size);
status_t dtc_add_dirtypage_for_recovery(knl_session_t *session, page_id_t page_id);
status_t dtc_update_ckpt_log_point(void);
EXTER_ATTACK status_t dtc_rcy_set_update_no_need_replay_batch(rcy_set_t *rcy_set,
    page_id_t *no_rcy_pages, uint32 count);
status_t dtc_rcy_set_item_update_need_replay(rcy_set_bucket_t *bucket, page_id_t page_id, bool8 need_replay);
status_t dtc_rcy_verify_analysis_and_recovery_log_point(log_point_t analysis_read_end_point,
    log_point_t recovery_read_end_point);
void dtc_rcy_try_set_pitr_end_analysis(bool32 recover_flag, page_id_t *page_id, rcy_set_item_t *item, bool32 changed);
void dtc_rcy_init_page_id_stack(bool32 recover_flag);
void dtc_rcy_push_page_id(bool32 recover_flag, page_id_t page_id);
void dtc_rcy_pop_page_id(bool32 recover_flag, page_id_t *page_id);
void dtc_rcy_inc_need_analysis_leave_page_cnt(bool32 recover_flag);
void dtc_rcy_dec_need_analysis_leave_page_cnt(bool32 recover_flag);
void dtc_rcy_reset_need_analysis_leave_page_cnt(bool32 recover_flag);
bool8 dtc_rcy_is_need_analysis_leave_page(bool32 recover_flag);
status_t dtc_update_batch(knl_session_t *session, uint32 node_id);
status_t dtc_skip_damage_batch(knl_session_t *session, log_batch_t **batch, uint32 node_id);
status_t dtc_skip_batch(knl_session_t *session, log_batch_t **batch, uint32 node_id);
status_t dtc_find_next_batch(knl_session_t *session, log_batch_t **batch, uint32 cur_block_id, uint64 cur_lsn, uint32
    node_id);
void dtc_rcy_next_file(knl_session_t *session, uint32 idx, bool32 *need_more_log);
status_t dtc_rcy_read_node_log(knl_session_t *session, uint32 idx, uint32 *size_read, bool32 *read_archive);
status_t dtc_init_node_logset_for_backup(knl_session_t *session, uint32 node_id, dtc_rcy_node_t *rcy_node,
    logfile_set_t *file_set);
void dtc_standby_reset_recovery_stat(knl_session_t *session);
status_t dtc_lrpl_load_log_batch(knl_session_t *session, log_batch_t **batch, uint32 *curr_node_idx);
bool32 dtc_log_need_reload(knl_session_t *session, uint32 node_id, bool32 batch_loaded);
void dtc_update_standby_cluster_scn(knl_session_t *session, uint32 idx);
uint32 dtc_rcy_get_logfile_by_node(knl_session_t *session, uint32 idx);
status_t dtc_rcy_mailbox_pending(knl_session_t *session, bool32 *pending, uint64 *pending_bytes,
    bool32 *force_immediate);
void dtc_rcy_read_node_log_proc(thread_t *thread);
log_batch_t* dtc_rcy_get_curr_batch(dtc_rcy_context_t *dtc_rcy, uint32 idx, uint8 index);

bool32 dtc_rcy_uses_standby_recovery_lrp(knl_session_t *session);

#define DTC_RCY_CONTEXT                         (&g_dtc->dtc_rcy_ctx)

#define DTC_PCND_ANALYZE_NONE            0U
#define DTC_PCND_ANALYZE_SERIAL_BATCHES  1U
#define DTC_PCND_ANALYZE_PARAL           2U

#define DTC_PCND_RBP_PREP_NONE                    0U
#define DTC_PCND_RBP_PREP_SKIP_NO_RBP            1U
#define DTC_PCND_RBP_PREP_PARTIAL_UNAVAILABLE    2U
#define DTC_PCND_RBP_PREP_PARTIAL_CHECKED        3U

#define OGRAC_FULL_RECOVERY(session)             ((DTC_RCY_CONTEXT)->in_progress && (DTC_RCY_CONTEXT->full_recovery))
#define OGRAC_PART_RECOVERY(session)             ((DTC_RCY_CONTEXT)->in_progress && !(DTC_RCY_CONTEXT->full_recovery))
/* OGRAC_{FULL,PARTIAL}_RECOVER_SESSION() / OGRAC_SESSION_IN_RECOVERY() moved to
 * knl_session.h: they only read session->dtc_session_type. */

#ifdef __cplusplus
}
#endif
#endif
