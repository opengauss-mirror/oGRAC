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
 * knl_recovery.h
 *
 *
 * IDENTIFICATION
 * src/kernel/persist/knl_recovery.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef __KNL_RECOVERY_H__
#define __KNL_RECOVERY_H__

#include "cm_defs.h"
#include "cm_utils.h"
#include "knl_session.h"
#include "knl_log.h"
#include "knl_archive.h"
#include "knl_buffer_access.h"
#include "knl_compress.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Keep PP cache layout local; ordinary redo structures retain the upstream layout. */
#if defined(__x86_64__) || defined(__x86_64) || defined(__i386__) || defined(__i386)
#define RCY_PP_CACHE_LINESIZE (uint32)64
#else
#define RCY_PP_CACHE_LINESIZE (uint32)128
#endif

/* auto block repair, we just replay one page */
#define IS_BLOCK_RECOVER(session)  ((session)->kernel->rcy_ctx.abr_rcy_flag)
#define RCY_SLEEP_TIME_THRESHOLD   (10 * 1000 * 1000) // 10s
#define IS_FILE_RECOVER(session)   ((session)->kernel->rcy_ctx.is_file_repair)
#define IS_PITR_RECOVER(rcy)       ((rcy)->action == RECOVER_UNTIL_SCN || (rcy)->action == RECOVER_UNTIL_TIME)
#define RCY_IGNORE_CORRUPTED_LOG(rcy)       ((rcy)->action == RECOVER_UNTIL_CANCEL)
#define RCY_NO_LAG_TRESHOLD(size)  ((uint64)(0.9 * (size)))
#define IS_ENCTYPT_OR_COMPRESS_BACKUPSET(bak) \
        ((bak)->encrypt_info.encrypt_alg != ENCRYPT_NONE || (bak)->record.attr.compress != COMPRESS_NONE)
#define RCY_PAGE_LIST_BITMAP_LEN 64     // must power of 2
#define RCY_PAGE_LIST_NUM_MAX 4194304   // 4M
#define PCY_PAGE_LIST_MOD_MASK 4194303  // RCY_PAGE_LIST_NUM_MAX - 1
#define RCY_PAGE_LIST_MOD_BITLEN 22     // log2(RCY_PAGE_LIST_NUM_MAX)
#define RCY_PAGE_MAX_COUNT (RCY_PAGE_LIST_BITMAP_LEN * RCY_PAGE_LIST_NUM_MAX)
#define DAMAGE_PAGE_CACHE_COUNT 100
#define RCY_PAGE_LIST_RELEASE_THRESHOLD ((uint32)(0.8 * RCY_PAGE_MAX_COUNT))

typedef enum en_rcy_wait_stats {
    TXN_END_WAIT_COUNT = PAGE_TYPE_COUNT,
    PRELOAD_DISK_PAGES,
    PRELOAD_BUFFER_PAGES,
    LOGIC_GROUP_COUNT,
    WAIT_RELAPY_COUNT,
    PRELOAD_NO_READ,
    PRELOAD_REAMIN,
    READ_LOG_TIME,
    PARAL_PROC_WAIT_TIME,
    GROUP_ANALYZE_TIME,
    READ_LOG_SIZE,
    REPALY_SPEED,
    ADD_PAGE_TIME,
    ADD_BUCKET_TIME,
    BUCKET_OVERFLOW_COUNT,
    PRELOAD_WAIT_TIME,
    /* add new item here */
    RCY_WAIT_STATS_COUNT,
} rcy_wait_stats_e;

typedef struct st_pcn_verify {
    uint32 pcn;
    bool8 failed;
    bool8 skip;
    uint16 unused;
} pcn_verify_t;

typedef struct st_pcn_verify_list {
    pcn_verify_t *list;
    uint32 count;
} pcn_verify_list_t;

struct st_rcy_paral_group;

typedef struct st_rcy_paral_item {
    uint32 page_index;
    uint32 slot;
    /* bucket waiting on this page ticket; woken when the ticket is released */
    uint16 next_bucket_id;
    uint8 unused[6];
} rcy_paral_item_t;

typedef struct st_rcy_paral_group {
    log_group_t *group;
    uint16 enter_count;
    uint16 curr_enter_id;
    uint32 tx_id;
    uint32 id;
    uint8 tx_next_bid;   // the bucket id which will replay next tx entry
    uint8 unused[3];
    uint32 group_list_idx;
    uint64 ddl_lsn_pitr;
    knl_scn_t group_scn;
    rcy_paral_item_t items[];
} rcy_paral_group_t;

typedef struct st_rcy_paral_stat_t {
    uint32 session_id;
    uint32 session_util_rate;
    uint64 rcy_read_disk_page_num;
    uint64 rcy_read_disk_total_time;
    uint64 rcy_read_disk_avg_time;
    uint64 session_work_time;
    uint64 session_used_time;
    uint64 sleep_time_in_log_add_bucket;
    uint64 session_replay_log_group_count;
    uint64 wait_cond_time;
} rcy_paral_stat_t;

typedef struct st_rcy_bucket {
    spinlock_t lock;
    uint32 count;
    uint32 id;
    /* page level parallel replay: this worker's ring and counters (see rcy_pp_ctx_t) */
    struct st_rcy_pp_worker *pp;
    volatile uint32 head;
    volatile uint32 tail;
    rcy_paral_group_t **first;
    knl_session_t *session;
    date_t last_replay_time;
    cm_thread_eventfd_t eventfd;
    volatile uint32 waiting_index;
    thread_t thread;
    rcy_paral_stat_t rcy_stat;
} rcy_bucket_t;

typedef struct st_rcy_page {
    spinlock_t lock; /* serializes dependency-chain publication and release */
    uint32 page;
    uint32 file;
    volatile uint32 current_group;
    volatile uint32 group_count;
    uint32 hash_next;
    uint32 gid;
    uint8 option;
    uint8 unused[3];
    rcy_paral_item_t *prev_enter; // prev enter page item for this page id
} rcy_page_t;

typedef struct st_rcy_page_bucket {
    uint32 count;
    uint32 first;
} rcy_page_bucket_t;

/*
 * -------------------------------------------------------------------------------
 * Page level parallel replay (for cluster standby, one parser + N replay workers)
 * -------------------------------------------------------------------------------
 *
 * The parser walks a log group once and cuts it into "page fragments": a fragment is
 * the byte range of the group that is applied with one page latched.  Fragments are
 * handed to the worker that owns the page (hash(page_id) % worker_num print), so every
 * page has exactly one consumer and FIFO inside that consumer *is* "this page is
 * replayed in LSN order" - the only ordering rule this mode keeps.
 *
 * Consequences:
 *   - transactions, commit edges and group atomicity are not preserved; the standby
 *     must not serve read queries(with physical table) while this mode is on,
 *   - logic/DDL/space records are *not* split: the parser drains every worker and runs
 *     them inline so they stay in log order,
 *   - a group whose entries are not fully covered by enter/leave page intervals is
 *     also sent to the inline path, so fragment splitting never has to guess.
 *
 */
/* Parser pool capacity (arrays); runtime count is attr.rcy_pp_parsers (_RCY_PP_PARSERS). */
#define RCY_PP_MAX_PARSERS   16
/*
 * Global batch-ring depth ceiling. Runtime depth is attr.rcy_pp_batch_ring_depth
 * (_RCY_PP_BATCH_RING_DEPTH).
 * With buf-ring on, publish depth is primarily gated by free redo bytes.
 */
#define RCY_PP_BATCH_RING_DEPTH_MAX 16384
#define RCY_PP_SPIN_LIMIT    4096                        /* spins before parking */

typedef enum en_rcy_pp_task_task {
    RCY_PP_TASK_PARALLEL = 1, /* page groups: each worker applies its own shard */
    RCY_PP_TASK_SERIAL = 2,   /* logic/stray: coordinator only, after arrive_all */
    RCY_PP_TASK_BATCH_END = 3, /* last depart: retire + publish kernel LSN/SCN (every N) */
    RCY_PP_TASK_BATCH_PASS = 4 /* last depart: retire + defer LSN/SCN; no worker sync */
} rcy_pp_task_type_t;

static inline bool32 rcy_pp_task_is_batch_fence(uint32 type)
{
    return (bool32)(type == RCY_PP_TASK_BATCH_END || type == RCY_PP_TASK_BATCH_PASS);
}

#define RCY_PP_TASK_OPEN 0
#define RCY_PP_TASK_DONE 1

typedef struct st_rcy_pp_batch_result rcy_pp_batch_result_t;

/* Reader-stamped diagnostics. PP keeps one trace with each in-flight ring entry. */
#define RCY_BATCH_TRACE_SAMPLE_RATE 1024U

static inline bool32 rcy_batch_trace_sample(uint64 lfn)
{
    return (bool32)(lfn % RCY_BATCH_TRACE_SAMPLE_RATE == 0);
}

typedef struct st_rcy_batch_trace {
    date_t begin_time;
    date_t parse_begin_time;
    date_t dispatch_done_time;
    date_t read_begin_mono;
    date_t read_ready_mono;
    date_t admit_mono;
    date_t parse_done_mono;
    date_t workers_done_mono;
    date_t applied_mono;
    uint64 sequence;
    uint64 fetch_us;
    uint64 slot_wait_us;
    uint64 copy_us;
    uint64 parse_dispatch_us;
    uint64 group_count;
    uint64 enter_page_count;
    uint64 logic_group_count;
    uint64 lfn;
    uint64 lsn;
    log_point_t point;
    uint32 node_idx;
    uint32 node_id;
    uint32 space_size;
    /* Source mailbox identity this batch was read under. */
    uint64 owner_epoch;
    uint64 configuration;
    bool32 sampled;
    bool32 enabled;
    bool32 page_parallel;
} rcy_batch_trace_t;

/* Batch-local task: workers use a local cursor; only parser writes before parse_done release. */
typedef struct st_rcy_pp_task {
    uint32 seq; /* task index within its batch */
    uint32 type;
    volatile uint32 state;
    volatile uint32 arrive_cnt;
    volatile uint32 depart_cnt;
    uint32 worker_num;
    uint32 batch_slot;
    uint64 batch_seq;
    uint32 group_begin; /* [begin, end) in batch->groups[] */
    uint32 group_end;
    struct {
        uint32 begin[OG_MAX_PARAL_RCY];
        uint32 end[OG_MAX_PARAL_RCY];
    } shard;
    uint64 max_lsn;
    knl_scn_t max_scn;
    rcy_pp_batch_result_t *batch;
} rcy_pp_task_t;

/* page event trace ring: records every page entered/left inside a pp fragment */
#define RCY_PP_EVENT_SLOTS   8192

typedef struct st_rcy_pp_event {
    uint64 lsn;
    uint32 file;
    uint32 page;
    uint32 log_type;   /* 0 = enter, 1 = leave, 2 = fragment start */
    uint32 worker;
    uint32 pcn;
    uint32 unused;
} rcy_pp_event_t;

/* One (log group, page) fragment. */
typedef struct st_rcy_pp_seg {
    uint64 lsn;             /* group lsn, published to the page lsn at fragment end */
    log_group_t *group;     /* points into the batch buffer owned by the batch slot */
    uint32 entry_off;       /* first byte of the fragment, offset in the batch buffer */
    uint32 entry_len;       /* fragment length in bytes */
    uint32 file;
    uint32 page;
    uint8 nolog_type;       /* group level nologging_insert */
    uint8 no_page;          /* group has no enter-page entry at all: shard by rmid */
    uint8 last_of_group;    /* last fragment of its log group: stamps the page lsn */
    uint8 barrier;          /* no entry at all: "your share of this group is done" marker */
    uint32 shard;           /* parser-selected worker; required for barrier descriptors */
} rcy_pp_seg_t;

/* Immutable output of parsing one group. Only the owning parser writes it. */
typedef struct st_rcy_pp_group_result {
    log_group_t *group;
    knl_scn_t scn;
    status_t status;
    bool32 logic;
    volatile uint32 ready;
} rcy_pp_group_result_t;

/*
 * Page-parallel redo byte arena: one contiguous ring sized in MB.  Reader allocates
 * contiguous bytes per batch (space_size, FIFO); commit retires via free_tail.
 * Wrap pads the tail fragment so each grant is a single linear memcpy target.
 * Empty-ring allocs normalize the cursor to offset 0 so pad is not charged.
 */
#define RCY_PP_BUF_MB_BYTES        SIZE_M(1) /* MB <-> byte conversion for ring capacity */
/* Ring MB limits live in knl_context.h (RCY_PP_BUF_RING_MB_*). */

typedef struct st_rcy_pp_batch_span {
    uint64 byte_begin; /* monotonic alloc cursor at grant time */
    uint64 byte_count; /* bytes held (may include wrap pad); 0 = unused */
    uint32 bytes;      /* batch->space_size copied */
    uint64 seq;
} rcy_pp_batch_span_t;

typedef struct st_rcy_pp_buf_ring {
    aligned_buf_t mem;
    char *base;
    uint64 capacity;            /* total ring bytes */
    volatile uint64 alloc_head; /* monotonic byte cursor */
    volatile uint64 free_tail;  /* monotonic; bytes [free_tail, alloc_head) in use */
} rcy_pp_buf_ring_t;

/* A batch slot stays pinned until all workers depart; its parser-owned buffers are recycled
 * when the slot is next claimed. */
struct st_rcy_pp_batch_result {
    rcy_pp_group_result_t *groups;
    uint32 group_capacity;
    uint32 group_count;
    /*
     * Parser shard buckets: length == shard_slots (== pp->worker_num after ensure).
     * Heap-allocated so the table tracks the live worker count up to OG_MAX_PARAL_RCY.
     */
    rcy_pp_seg_t **shard_segs;
    uint32 *shard_seg_count;
    uint32 *shard_seg_capacity;
    uint32 shard_slots;
    rcy_pp_task_t *tasks;
    uint32 task_count;
    uint32 task_capacity;
    /* Physical batch-ring index propagated into task->batch_slot by the parser. */
    uint32 slot;
    uint64 seq; /* batch-local generation copied into every task for cross-checking */
    uint64 max_lsn;
    volatile uint32 parse_done;
    /*
     * Set by the parser: BATCH_END fences publish kernel LSN/SCN on retire;
     * BATCH_PASS only recycles the slot/buf and defers visibility to the next END.
     */
    bool32 publish_visible;
    /* PP buf-ring span for this batch (byte_count==0 when using legacy buf_list). */
    rcy_pp_batch_span_t span;
    char *buf_base; /* redo bytes for this batch (ring or legacy buf_list) */
};

/* sentinel for knl_session_t::rcy_pp_worker_id when the session is not a replay worker */
#define RCY_PP_NO_WORKER  0xFFFFFFFF
/* pages one fragment may leave with a lsn that is not written yet (see rcy_pp_worker_t) */
#define RCY_PP_STAMP_MAX  KNL_MAX_ATOMIC_PAGES

typedef enum en_rcy_pp_batch_state {
    RCY_PP_BATCH_RETIRED = 0,
    RCY_PP_BATCH_PUBLISHED = 1,
} rcy_pp_batch_state_t;

/* One self-contained batch descriptor in the PP ring, shared by reader, parsers, and workers. */
typedef struct st_rcy_pp_batch_slot {
    uint64 seq; /* ring incarnation, checked before parser/worker dereferences result */
    volatile uint32 state;
    uint32 node_idx;
    knl_scn_t batch_scn;
    date_t rpl_start_time;
    rcy_batch_trace_t trace;
    rcy_pp_batch_result_t result;
} rcy_pp_batch_slot_t;

/* thread argument of one parser (see rcy_pp_parser_proc) */
typedef struct st_rcy_pp_parser_arg {
    struct st_rcy_context *rcy;
    knl_session_t *session;
    uint32 id;
} rcy_pp_parser_arg_t;

typedef struct st_rcy_pp_worker {
    uint32 shard;
    /* worker private counters, polled by the dispatcher for completion */
    volatile uint64 applied;   /* fragments completed since the worker started */
    uint64 idle_spins;
    uint64 seg_count;
    uint64 nested_fragments;   /* fragments that leave a page latched for a later one */
    /*
     * `waiting` is read by the dispatcher on *every* push while this worker writes `applied`
     * (and the counters above) on every fragment.  Sharing one cache line made the two sides
     * invalidate it against each other per fragment; the profile showed that load as the
     * hottest dispatcher instruction, so give it a line of its own.
     */
    char pad2b[RCY_PP_CACHE_LINESIZE];
    volatile uint32 waiting;
    volatile uint32 notified;  /* dispatcher already woke this worker for the current park */
    char pad2c[RCY_PP_CACHE_LINESIZE - 8];
    knl_session_t *session;
    uint32 worker_id;
    /*
     * Pages this worker changed but whose lsn is not written yet: stamps[i] is the lsn of the
     * group that changed session->changed_pages[i].  log_set_page_lsn() stamps every page of
     * the session's changed_pages list with one lsn, which is wrong once a group is split
     * over several fragments - a worker can hold pages of several groups at once, and a page
     * whose lsn is raised too early (or with a later group's lsn) is then treated as
     * "already applied" by rd_enter_page_internal() and its pcn stops advancing.
     * The list is consumed in two places (see rcy_pp_stamp_pending): when a fragment of a
     * later group starts, and at the end of the group's last fragment.
     */
    uint64 stamps[RCY_PP_STAMP_MAX];
    /*
     * Per page pcn verification state.  A page can stay latched across two fragments of
     * the same group (nested latches are cut by the page on top of the stack), so this
     * state must outlive a fragment; the worker owns these pages exclusively, so keeping
     * it here is race free.
     */
    pcn_verify_t pcn_stack[KNL_MAX_PAGE_STACK_DEPTH];
    /* task-sched cursor on its own line: keep it off the lines the worker writes on the hot path */
    char pad_task_next[RCY_PP_CACHE_LINESIZE];
    volatile uint32 task_next; /* task index within task_batch_seq */
    volatile uint64 task_batch_seq;
    char pad_task_next_end[RCY_PP_CACHE_LINESIZE - 16];
    thread_t thread;
    cm_thread_eventfd_t eventfd;
} rcy_pp_worker_t;

/*
 * Recovery-orchestrator hooks.
 *
 * The executor owns all replay state (bucket FIFOs, page tickets, the PP
 * task/fence state machine with its task ring, arrive/depart counters, slot
 * retirement and deferred LSN/SCN).  Two things depend on who drives the replay
 * and are therefore delegated instead of hard-wired: what "publish" means (which
 * external watermark advances when a batch retires -- only the orchestrator knows
 * the control file, the streams and the clock policy), and the accounting whose
 * fields live with the orchestrator.
 * The orchestrator registers this table once per replay round:
 *   - cluster recovery / standby apply registers the dtc_recovery hooks;
 *   - single-instance registers nothing (no cycle to publish to, no separate
 *     statistics), so every hook is optional and checked at the call site.
 */
typedef struct st_rcy_sched_ops {
    /* ---- legacy bucket-FIFO (group-parallel) scheduler ---- */
    /* A replayed/abandoned group is done: release its slot in the batch pool. */
    void (*on_group_complete)(knl_session_t *session, uint32 slot_idx, int32 weight);
    /* Inline logic group accounting: time spent draining the buckets, then the
     * replay time itself. */
    void (*on_logic_group_wait)(knl_session_t *session, uint64 wait_us);
    void (*on_logic_group_done)(knl_session_t *session, uint64 elapsed_us);
    /* A logic redo entry was just replayed: let the orchestrator mirror it (the
     * cluster mirrors DDL redo into its own dictionary).  OG_ERROR fails the
     * replay, like any other handler failure. */
    status_t (*on_logic_redo)(knl_session_t *session, const char *redo, uint32 redo_size);
    /* ---- page-parallel publish (batch boundaries only) ---- */
    /* Advance the instance LSN watermark (kernel->lsn) to lsn. */
    void (*publish_lsn)(knl_session_t *session, uint64 lsn);
    /* A PP batch slot was retired by its last fence: publish this node's SCN and
     * trunc/resume points.  Read-only by contract. */
    void (*publish_batch_scn)(knl_session_t *session, rcy_pp_batch_slot_t *slot);
    /* A PP batch slot was retired: the source stream's replayed tail advanced. */
    void (*publish_stream_progress)(knl_session_t *session, uint32 node_id, const log_point_t *point, uint64 lsn);
    /* ---- diagnostics that need orchestrator state ---- */
    void (*report_pcn_mismatch)(knl_session_t *session, const char *stage, uint32 log_pcn, uint32 page_pcn,
                                log_type_t log_type);
    void (*report_rbp_expect_page)(knl_session_t *session, uint32 log_pcn);
    /* A page-independent redo (space/logic/DDL) is about to be replayed: these
     * handlers can persist changes outside DBWR, so the orchestrator must make
     * the standby recovery LRP durable first.  Optional; NULL for single-instance. */
    status_t (*before_page_independent_replay)(knl_session_t *session);
} rcy_sched_ops_t;

/* Register the orchestrator hooks for the next replay cycle (NULL to unregister). */
void rcy_sched_register_ops(knl_session_t *session, const rcy_sched_ops_t *ops);

typedef struct st_rcy_pp_ctx {
    /* ---- recovery-cycle configuration and lifetime ---- */
    bool32 on; /* true while the current recovery cycle uses PP */
    /* Captured from rcy->capacity by rcy_pp_prepare(). */
    uint32 worker_num;
    /* Captured from attr.rcy_pp_parsers; parser_num <= worker_num. */
    uint32 parser_num;
    /* Captured from attr.rcy_pp_batch_end_n: publish LSN/SCN every N batch fences. */
    uint32 batch_end_n;

    /* ---- reader -> parser -> worker bounded batch pipeline ----
     * The reader publishes onto batch_ring. Parsers claim pub_seq with CAS and build one
     * immutable task list per batch; workers consume those task lists in sequence.
     */
    rcy_pp_batch_slot_t *batch_ring; /* allocated at prepare for batch_ring_depth entries */
    /* Allocated batch-ring depth (power of two, <= RCY_PP_BATCH_RING_DEPTH_MAX). */
    uint32 batch_ring_depth;
    volatile uint64 pub_seq;         /* reader: batches published so far */
    volatile uint64 claim_seq;       /* parsers: next seq to claim (SPMC) */
    volatile uint64 commit_seq;      /* batches retired by the last worker at a batch fence */
    volatile int32 pipeline_error;   /* terminal error observed by reader, parsers, and workers */
    /* Max LSN/SCN from BATCH_PASS fences not yet published; flushed on BATCH_END or wait. */
    volatile uint64 deferred_lsn;
    volatile uint64 deferred_scn;
    volatile uint64 replay_batch_time; /* sum of PP batch lifetimes, added at retire */

    /* ---- parser pool ---- */
    thread_t parser_thread[RCY_PP_MAX_PARSERS];
    cm_thread_eventfd_t parser_eventfd[RCY_PP_MAX_PARSERS];
    volatile uint32 parser_ready[RCY_PP_MAX_PARSERS]; /* parser parks → reader wakes */
    volatile uint32 parser_stop;
    rcy_pp_parser_arg_t parser_arg[RCY_PP_MAX_PARSERS];

    /* ---- page-sharded replay workers ---- */
    rcy_pp_worker_t worker[OG_MAX_PARAL_RCY];

    /* ---- PP-owned redo byte ring ---- */
    rcy_pp_buf_ring_t buf_ring; /* unused while page-parallel recovery is off */

    /* ---- diagnostics and correctness falsifiers ---- */
    /* groups containing this redo type while the physical page stack is empty */
    uint64 stray_type_groups[256];
    /* A fragment entered a foreign page, two workers used one page, or the PCN guard fired. */
    uint64 foreign_page_touches;   /* a fragment entered a page it does not own */
    uint64 owner_conflicts;        /* one page applied by two different workers */
    uint64 pcn_precheck_hits;      /* pcn mismatch observed before the verifier panics */
    uint64 leave_no_increment;     /* leaves that did not increment the page pcn (skip/changed=0) */
    rcy_pp_event_t *events;        /* ring of the last page events, for the panic dump */
    volatile uint32 event_head;
    uint32 event_slots;
    uint64 event_count;
    /* page -> first worker that applied a fragment for it (falsifier for cross worker use) */
    uint64 *owner_key;
    uint32 *owner_worker;
    uint32 owner_slots;
} rcy_pp_ctx_t;

/*
 * Diagnostic guard for parallel bucket-FIFO replay (_RCY_CHECK_GROUP_PAGES).
 *
 * Page-ticket dependencies are built from the enter-page set declared by
 * RD_ENTER_PAGE entries (see rcy_add_pages).  Any page a replay handler enters
 * without being declared is invisible to that tracking.  While a group is
 * being replayed, the guard is armed on the session and every page that goes
 * through buf_read_page is checked against the declared set.
 */
typedef struct st_rcy_group_guard {
    bool32 active;
    bool32 probe;
    bool32 ctrl; /* self-test: ignore the declared set, a real access must then be reported */
    uint32 group_id;
    uint32 rmid;
    uint32 curr_log_type;
    uint32 enter_count;
    uint64 group_lsn;
    rcy_paral_item_t *items;
    rcy_page_t **page_list;
} rcy_group_guard_t;

typedef struct st_rcy_preload_info {
    knl_session_t *session;
    uint32 curr;
    uint32 proc_id;
    volatile uint32 group_id; // last group which pages have been preloaded
} rcy_preload_info_t;

typedef struct st_rcy_ckpt_mark {
    log_point_t point;
    uint64 seq;
    knl_scn_t scn;
    bool32 valid;
} rcy_ckpt_mark_t;

/* Protected by the checkpoint queue lock. Replay may advance latest while
 * checkpoint finishes the finite prefix represented by target. */
typedef struct st_rcy_ckpt_progress {
    rcy_ckpt_mark_t latest;
    rcy_ckpt_mark_t target;
} rcy_ckpt_progress_t;

typedef struct st_rcy_context {
    spinlock_t lock;
    bool32 paral_rcy;
    bool32 paral_ctx_ready;
    atomic_t paral_ctx_ref_count;
    bool32 rcy_end;
    bool32 is_working;
    /*
     * Orchestrator hooks for the current replay cycle (NULL: nothing to publish
     * and no external accounting).  They belong to the cycle, not to one
     * scheduler: the legacy bucket FIFO and the PP pipeline both use them.
     */
    const rcy_sched_ops_t *ops;
    /*
     * Per source node: the highest redo point that has been replayed (applied)
     * locally.  Published by the replay side through
     * ckpt_set_trunc_point_slave_role() and consumed by the standby checkpoint
     * (ckpt_update_log_point_slave_role()) to advance ctrl->rcy_point.  Seeded
     * from the control file at the start of every recovery round, and reset there
     * so a watermark inherited from a previous incarnation (rebuild / resetlog)
     * cannot survive and later push a stale point into the control file.
     */
    log_point_t node_applied_point[OG_MAX_INSTANCES];
    rcy_ckpt_progress_t node_ckpt_progress[OG_MAX_INSTANCES];
    uint64 node_current_owner_epoch[OG_MAX_INSTANCES];
    uint64 node_current_configuration[OG_MAX_INSTANCES];

    recover_action_t action;
    knl_scn_t max_scn;
    aligned_buf_t read_buf;  // for recovery , need free()
    aligned_buf_t read_buf2;  // for lrpl
    bool32 swich_buf;
    uint32 capacity;
    char *buf;
    rcy_bucket_t bucket[OG_MAX_PARAL_RCY];
    int32 handle[OG_MAX_LOG_FILES];  // online logfile handle
    arch_file_t arch_file;
    bool8 is_closing;
    bool8 is_demoting; // if true, recovery will not stop at lrp point
    uint16 reserved;
    bool32 loading_curr_file;  // if true, batches are loaded from current file
    rcy_paral_group_t *group_list;
    rcy_paral_group_t *curr_group;
    rcy_page_t *page_list[RCY_PAGE_LIST_BITMAP_LEN];
    uint64 page_list_bitmap;
    rcy_page_bucket_t *page_bucket;
    uint16 *page_bitmap;
    log_point_t last_point;
    uint32 page_list_count;
    volatile uint32 tx_end_count;
    volatile uint32 current_tid;
    rcy_paral_group_t *prev_tx_group;
    /* group buffer accounting: the buffer that rcy_paral_group_t records are carved from */
    char *group_buf_base;
    uint64 group_buf_size;
    uint64 group_buf_hwm;
    uint64 group_buf_exceed_num;
    /*
     * Diagnostic only: per-log-type count of the records that forced a group onto the
     * barrier path (see rcy_add_pages).  Indexed by log->type.
     */
    uint64 barrier_log_type_cnt[256];
    /* page level parallel replay state, see rcy_pp_ctx_t */
    rcy_pp_ctx_t pp;
    /* repair corrupted page using old page in backup, need replay it to latest status */
    bool32 abr_rcy_flag;
    db_status_t abr_db_status;
    page_id_t abr_pagid;
    buf_ctrl_t *abr_ctrl;

    uint32 preload_proc_num;
    atomic_t preload_hwm;
    volatile uint32 curr_group_id;
    volatile bool32 replay_no_lag;

    uint64 wait_stats_view[RCY_WAIT_STATS_COUNT];
    thread_t preload_thread[OG_MAX_PARAL_RCY];
    rcy_preload_info_t preload_info[OG_MAX_PARAL_RCY];

    date_t last_lrpl_time;
    date_t add_page_time;
    date_t add_bucket_time;
    uint16 repair_file_id;
    bool32 is_file_repair;
    bool32 log_decrypt_failed;

    // use for load from compressed archive log
    knl_compress_t cmp_ctx;
    aligned_buf_t cmp_read_buf;
    uint32 cur_pos;             // record position of read_buf
    uint32 write_len;           // record data's len in read_buf
    int64 cmp_file_offset;
    int64 cur_arc_read_pos;
    bool32 is_first_arch_file;

    timeval_t paral_rcy_thread_start_work_time;
    uint64 max_lrp_lsn;
} rcy_context_t;

static void inline rcy_eventfd_init(rcy_context_t *ogx)
{
    for (uint32 i = 0; i < OG_MAX_PARAL_RCY; i++) {
        ogx->bucket[i].eventfd.efd = -1;
        ogx->bucket[i].eventfd.epfd = -1;
    }
}

status_t rcy_recover(knl_session_t *session);
/* Reset the per-cycle replay state before either recovery path starts. */
void rcy_prepare_recover_cycle(knl_session_t *session);
status_t rcy_init(knl_session_t *session);
void rcy_close(knl_session_t *session);
bool32 rcy_validate_batch(log_batch_t *batch, log_batch_tail_t *tail);
void rcy_init_log_cursor(log_cursor_t *cursor, log_batch_t *batch);
void rcy_replay_batch(knl_session_t *session, log_batch_t *batch);

/*
 * The standby durable receive point advances after persistence, including logs fetched by LFTC.
 * log receiver and LFTC can running same time, but log receiver may send log from batch 120,
 * LFTC send log from batch 100.
 * If standby failover when LFTC just send log end with batch 110, the log in [110, 120] is not exsit.
 * In this case, LRPL end point is 110, and log receiver flush point may be 130 and RBP lrp_point may be 129, RBP
 * status is unsafe, will not use rbp. So we do not need to update log receiver flush point here when LFTC running.
 */
void rcy_analysis_batch(knl_session_t *session, log_batch_t *batch);
void rcy_analysis_group(knl_session_t *session, log_context_t *ogx, log_group_t *group);
void rcy_replay_logic(knl_session_t *session, log_entry_t *log);
void rbp_aly_rbp_logic(knl_session_t *session, log_entry_t *log, uint64 lsn);
void print_replay_logic(log_entry_t *log);
void backup_logic_entry(knl_session_t *session, log_entry_t *log, bool32 *need_unblock_backup);
const char* rcy_redo_name(log_entry_t *log);
uint64 rcy_fetch_batch_lsn(knl_session_t *session, log_batch_t *batch);
status_t rcy_load(knl_session_t *session, log_point_t *point, uint32 *data_size, uint32 *block_size);
void rcy_close_file(knl_session_t *session);
status_t rcy_load_arch(knl_session_t *session, uint32 rst_id, uint32 asn, arch_file_t *file, bool32 *is_compress);
status_t rcy_load_from_arch(knl_session_t *session, log_point_t *point, uint32 *data_size, arch_file_t *file,
                            aligned_buf_t *align_buf);
status_t rcy_load_from_online(knl_session_t *session, uint32 file_id, log_point_t *point, uint32 *data_size,
                              int32 *handle, aligned_buf_t *align_buf);
status_t rcy_replay(knl_session_t *session, log_point_t *point, uint32 data_size_input, log_batch_t *batch,
                    uint32 block_size, bool32 *need_more_log, bool32 *replay_fail, bool32 is_analysis);
status_t rcy_analysis(knl_session_t *session, log_point_t *point, uint32 data_size, log_batch_t *batch,
                      uint32 block_size, bool32 *need_more_log);
status_t rcy_verify_checksum(knl_session_t *session, log_batch_t *batch);
void rcy_init_proc(knl_session_t *session);
void rcy_close_proc(knl_session_t *session);
void rcy_wait_preload_complete(knl_session_t *session);
bool32 rcy_wait_replay_complete(knl_session_t *session);
status_t rcy_alloc_cmp(rcy_context_t *rcy);
bool32 db_terminate_lfn_reached(knl_session_t *session, uint64 curr_lfn);

void rcy_add_pages(rcy_paral_group_t *paral_group, log_group_t *group, uint32 group_slot, rcy_context_t *rcy,
                   bool32 *logic, rcy_paral_group_t **next_group);
status_t rcy_replay_logic_group(knl_session_t *session, rcy_paral_group_t *paral_group);
void rcy_add_replay_bucket(rcy_paral_group_t *paral_group, rcy_context_t *rcy);
/* group enter-page guard, see rcy_group_guard_t; diagnostic only */
void rcy_group_guard_begin(knl_session_t *session, rcy_paral_group_t *paral_group, rcy_group_guard_t *guard);
void rcy_group_guard_end(knl_session_t *session, rcy_group_guard_t *guard);
void rcy_group_guard_set_log_type(knl_session_t *session, uint32 log_type);
void rcy_group_guard_check_page(knl_session_t *session, page_id_t page_id);
/* fragment level page guard for the page parallel scheduler; see knl_session.h */
void rcy_pp_guard_begin(knl_session_t *session, uint32 file, uint32 page, uint32 worker, uint64 lsn);
void rcy_pp_guard_end(knl_session_t *session);
void rcy_pp_guard_set_log_type(knl_session_t *session, uint32 log_type);
void rcy_pp_guard_check_page(knl_session_t *session, page_id_t page_id);
void rcy_pp_note_leave(knl_session_t *session, uint32 file, uint32 page, uint32 pcn);
void rcy_pp_guard_begin_trace(knl_session_t *session, uint32 worker, uint64 lsn);
void rcy_pp_note_lsn_stamp(knl_session_t *session, uint32 file, uint32 page, uint64 new_lsn, uint32 pcn);
void rcy_pp_note_changed_page(knl_session_t *session, buf_ctrl_t *ctrl);
/* multi parser dispatch (see rcy_pp_ctx_t) */
bool32 rcy_pp_wait_batch_credit(knl_session_t *session, rcy_pp_batch_slot_t **slot);
status_t rcy_pp_batch_ensure_shard_slots(rcy_pp_batch_result_t *batch, uint32 worker_num);
void rcy_pp_batch_free_shard_slots(rcy_pp_batch_result_t *batch);
bool32 rcy_pp_dispatch_batch(knl_session_t *session, rcy_pp_batch_slot_t *slot);
/* PP buf-ring (byte FIFO): reader alloc, retire path free. */
status_t rcy_pp_buf_ring_init(rcy_pp_ctx_t *pp, uint32 ring_mb);
void rcy_pp_buf_ring_fini(rcy_pp_ctx_t *pp);
bool32 rcy_pp_buf_ring_alloc(rcy_pp_ctx_t *pp, uint32 bytes, uint64 seq, rcy_pp_batch_span_t *span,
                             char **out);
void rcy_pp_buf_ring_free(rcy_pp_ctx_t *pp, const rcy_pp_batch_span_t *span);
/* Roll back a just-granted span that never entered the pipeline (tip of alloc_head only). */
void rcy_pp_buf_ring_abort(rcy_pp_ctx_t *pp, rcy_pp_batch_span_t *span);
/* Log ring occupancy samples (inuse avg/max/cur). */
/* PP logic: apply from log_group_t without group_list / persistent rcy_paral_group_t. */
status_t rcy_pp_replay_logic_group(knl_session_t *session, log_group_t *group);
void rcy_pp_wait_pipeline(knl_session_t *session);
/* TASK sched: workers own SERIAL / BATCH_END barriers (no coordinator thread). */
void rcy_pp_task_barrier_step(knl_session_t *session, rcy_pp_task_t *task);
void rcy_pp_task_depart(knl_session_t *session, rcy_pp_task_t *task);
/* Reader-stamped batch trace: formatted once at the batch retire fence.  Shared by
 * both schedulers (legacy bucket pool and PP ring). */
void rcy_log_batch_trace(rcy_batch_trace_t *trace);
/* ---- task broadcast scheduler ---- */
/* returns previous arrive_cnt (0 => first arriver / SERIAL owner) */
uint32 rcy_pp_task_arrive(rcy_pp_ctx_t *pp, rcy_pp_task_t *task);
void rcy_pp_task_wait_done(rcy_pp_ctx_t *pp, rcy_pp_task_t *task, knl_session_t *session);
void rcy_pp_task_complete(rcy_pp_ctx_t *pp, rcy_pp_task_t *task);
void rcy_pp_task_wake_workers(rcy_pp_ctx_t *pp);
void rcy_pp_task_worker_step(rcy_bucket_t *bucket);
status_t rcy_replay_group(knl_session_t *session, log_context_t *ogx, log_group_t *group);
void rcy_free_buffer(rcy_context_t *rcy);
status_t rcy_init_context(knl_session_t *session);
/* ---- page level parallel replay: dispatcher side (see rcy_pp_ctx_t) ---- */
bool32 rcy_pp_enabled(knl_session_t *session);
status_t rcy_pp_prepare(knl_session_t *session);
void rcy_pp_quiesce(knl_session_t *session);
void rcy_pp_release(knl_session_t *session);
status_t rcy_pp_add_group(knl_session_t *session, log_group_t *group, bool32 *logic, knl_scn_t *group_scn);
void rcy_pp_end_batch(knl_session_t *session, rcy_pp_batch_slot_t *slot);
void rcy_pp_drain(knl_session_t *session);
bool32 rcy_pp_idle(knl_session_t *session);

/*
 * Standby redo throughput (space_size bytes): recv = durable LRCV write, apply = PP
 * batch retire.  Speeds are computed on each DV_RCY_THROUGHPUT select (no ckpt).
 */
typedef struct st_rcy_throughput {
    atomic_t recv_bytes;  /* cumulative durable write (space_size / blk bytes) */
    atomic_t apply_bytes; /* cumulative applied (batch space_size) */
    spinlock_t lock;
    uint64 last_recv_bytes;
    uint64 last_apply_bytes;
    date_t last_sample_time;
    double recv_speed_mbs;
    double apply_speed_mbs;
    uint64 sample_interval_us;
    uint64 last_delta_recv;
    uint64 last_delta_apply;
} rcy_throughput_t;

extern rcy_throughput_t g_rcy_throughput;

void rcy_throughput_note_recv(uint64 bytes);
void rcy_throughput_note_apply(uint64 bytes);
void rcy_throughput_sample(void);
void print_rcy_skip_page_limit(knl_session_t *session);
void rcy_page_set_damage(knl_session_t *session, pcn_verify_t *log_pcns, log_type_t at_log_type);
bool32 rcy_pcn_verify_skip_page(knl_session_t *session, pcn_verify_t *log_pcn);
void rcy_replay_pcn_verify(knl_session_t *session, log_entry_t *log, pcn_verify_t *log_pcns, uint32 log_pcns_size);
void rcy_record_batch_scn(log_entry_t *log, rcy_paral_group_t *paral_group);
/*
 * Version       : v 1.0
 * Created       : 2017-04-25
 * Last Modified :
 * Description   : log diagnosis
 * Arguments     :
 * knl_handle_t session   handle of session
 * Return        : N/A
 */
#ifdef LOG_DIAG
void log_diag_page(knl_session_t *session);
#endif

void log_get_manager(log_manager_t **lmgr, uint32 *count);
void log_get_logic_manager(logic_log_manager_t **lmgr, uint32 *count);

#ifdef __cplusplus
}
#endif

#endif
