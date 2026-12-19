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
 * knl_log.h
 *
 *
 * IDENTIFICATION
 * src/kernel/persist/knl_log.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef __KNL_LOG_H__
#define __KNL_LOG_H__
#include "knl_log_type.h"
#include "cm_utils.h"
#include "cm_defs.h"
#include "cm_text.h"
#include "cm_thread.h"
#include "cm_device.h"
#include "knl_session.h"
#include "knl_page.h"
#include "knl_common.h"
#include "cm_dbs_intf.h"
#include "knl_log_persistent.h"
#include "mes_queue.h"

#define BROADCAST_SCN_WAIT_INTERVEL 5000  // in milliseconds
#define BROADCAST_SCN_SEND_MSG_RETRY_TIMES 3

#ifdef __cplusplus
extern "C" {
#endif

#define LOG_FLUSH_INTERVAL 1
#define LOG_KEEP_SIZE(session, kernel) \
    (OG_PLOG_PAGES * (uint64)(kernel)->assigned_sessions * DEFAULT_PAGE_SIZE(session) + (kernel)->attr.log_buf_size)

// OG_PLOG_PAGES is 17, OG_MAX_AGENTS is 1024, and DEFAULT_PAGE_SIZE is 8k, so their product is less than 2^26
// log_buf_size is less than 2^16, lgwr_async_buf_size equals 2^14, so sum total value is smaller than max uint32 value
#define LOG_MIN_SIZE(session, kernel)                                                           \
    (OG_PLOG_PAGES * OG_MAX_AGENTS * DEFAULT_PAGE_SIZE(session) + (kernel)->attr.log_buf_size + \
     (kernel)->attr.lgwr_async_buf_size)

#define LOG_SKIP_CHECK_ASN(kernel, force_ignorlog) \
    (DB_IS_RAFT_ENABLED(kernel) || !DB_IS_PRIMARY(&(kernel)->db) || (force_ignorlog))

#define LOG_MAGIC_NUMBER (uint64)0xfedcba98654321fe
#define LOG_ENTRY_SIZE (OFFSET_OF(log_entry_t, data))
#define LOG_FLUSH_THRESHOLD (uint32)1048576
#define LOG_BUF_SHIFT_FACTOR (uint32)3
#define LOG_HAS_LOGIC_DATA(s) ((s)->rm->logic_log_size != 0 || (s)->rm->large_page_id != OG_INVALID_ID32)
#define LOG_BUF_SLOT_FULL 0x0101010101010101
#define LOG_FLAG_DROPPED 0x01
#define LOG_FLAG_ALARMED 0x02
#define OG_LOG_AREA_COUNT 2
#define LOG_BUF_SLOT_COUNT 8

#define LOG_IS_DROPPED(flag) ((flag)&LOG_FLAG_DROPPED)
#define LOG_SET_DROPPED(flag) CM_SET_FLAG(flag, LOG_FLAG_DROPPED)
#define LOG_UNSET_DROPPED(flag) CM_CLEAN_FLAG(flag, LOG_FLAG_DROPPED)

#define LOG_IS_ALARMED(flag) ((flag)&LOG_FLAG_ALARMED)
#define LOG_SET_ALARMED(flag) CM_SET_FLAG((flag), LOG_FLAG_ALARMED)
#define LOG_UNSET_ALARMED(flag) CM_CLEAN_FLAG((flag), LOG_FLAG_ALARMED)
#define LOG_DDL_NAMESPACE_LENGTH (14)
#define LOG_INVALIDATE_MAGIC_NUMBER (uint64)0xfedcba12345689fe
#define ENABLE_PARA_LOG_FLUSH(session) (((knl_session_t *)(session))->kernel->attr.enable_para_log_flush)
#define ENABLE_PARA_LOG_DFX(session) (((knl_session_t *)(session))->kernel->attr.enable_para_log_dfx)

/* core_ctrl_t.para_log_mode: which redo layout the database was created with. */
#define PARA_LOG_DB_MODE_UNKNOWN ((uint8)0)
#define PARA_LOG_DB_MODE_SERIAL ((uint8)1)
#define PARA_LOG_DB_MODE_PARA ((uint8)2)

typedef struct st_lsn_offset {
    uint64 lsn;
    uint32 offset;
} lsn_offset;

#define MAX_LSN_OFFSET_MAP 16
#define OG_LOG_HEAD_RESERVED_BYTES 416
#define OG_LOG_FILE_HEAD_SIZE 512
// log_file_ctrl_bk_t is behind it.
typedef struct st_log_file_head {
    knl_scn_t first;
    knl_scn_t last;
    volatile uint64 write_pos;
    uint32 asn;
    int32 block_size : 16;
    int32 cmp_algorithm : 4;
    int32 reserve : 12;
    uint32 rst_id;
    uint32 checksum;
    uint64 first_lsn;
    uint64 last_lsn;
    uint32 dbid;
    uint32 recid;
    int64 arch_ctrl_stamp;
    int64 real_size;
    uint32 dest_id;
    uint8 pad[4];
    /*
     * ckpt-flushed prefix watermark (write_pos at ckpt time). Used as START for
     * CURRENT replay, not as LIMIT. 0 means unknown, scan from file head.
     */
    uint64 rcy_off;
    /*
     * unused[0..7] is the dual-cluster source file id: RFS magic, version, then uint32.
     * unused[8..15] is the parallel write_pos bound: magic then uint32 scan slack.
     * The bound stays 0 until a parallel flush publishes write_pos. Old files and the
     * header-only head of a just-switched file keep a full-file CURRENT scan.
     * The rest of unused pads log_file_head_t to 512 bytes.
     */
    uint8 unused[OG_LOG_HEAD_RESERVED_BYTES];
} log_file_head_t;

/* Reserved-byte layout: RFS magic, format version, then a little-endian uint32 file id. */
#define LOG_HEAD_FILE_ID_MAGIC "RFS"
#define LOG_HEAD_FILE_ID_MAGIC_SIZE (sizeof(LOG_HEAD_FILE_ID_MAGIC) - 1)
#define LOG_HEAD_FILE_ID_VERSION 1U
#define LOG_HEAD_FILE_ID_VERSION_OFFSET LOG_HEAD_FILE_ID_MAGIC_SIZE
#define LOG_HEAD_FILE_ID_OFFSET (LOG_HEAD_FILE_ID_VERSION_OFFSET + sizeof(uint8))

static inline void log_head_set_file_id(log_file_head_t *head, uint32 file_id)
{
    for (uint32 byte = 0; byte < LOG_HEAD_FILE_ID_MAGIC_SIZE; byte++) {
        head->unused[byte] = (uint8)LOG_HEAD_FILE_ID_MAGIC[byte];
    }
    head->unused[LOG_HEAD_FILE_ID_VERSION_OFFSET] = LOG_HEAD_FILE_ID_VERSION;
    for (uint32 byte = 0; byte < sizeof(uint32); byte++) {
        head->unused[LOG_HEAD_FILE_ID_OFFSET + byte] = (uint8)(file_id >> (UINT8_BITS * byte));
    }
}

static inline uint32 log_head_file_id(const log_file_head_t *head)
{
    if (memcmp(head->unused, LOG_HEAD_FILE_ID_MAGIC, LOG_HEAD_FILE_ID_MAGIC_SIZE) != 0 ||
        head->unused[LOG_HEAD_FILE_ID_VERSION_OFFSET] != LOG_HEAD_FILE_ID_VERSION) {
        return OG_INVALID_ID32;
    }
    uint32 file_id = 0;
    for (uint32 byte = 0; byte < sizeof(uint32); byte++) {
        file_id |= (uint32)head->unused[LOG_HEAD_FILE_ID_OFFSET + byte] << (UINT8_BITS * byte);
    }
    return file_id;
}

static inline bool32 log_head_file_id_is_legacy(const log_file_head_t *head)
{
    for (uint32 i = 0; i < LOG_HEAD_FILE_ID_OFFSET + sizeof(uint32); i++) {
        if (head->unused[i] != 0) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

/* Parallel write_pos bound follows the 8-byte file id. */
#define OG_LOG_WPOS_BOUND_MAGIC 0x4F475042u
#define OG_LOG_WPOS_MAGIC_OFF 8u
#define OG_LOG_WPOS_SLACK_OFF 12u
#define OG_LOG_WPOS_BOUND_SIZE 8u

static inline void log_head_clear_unused_preserve_file_id(log_file_head_t *head)
{
    /* File identity stays raw, including unsupported versions and damaged markers.
     * The parallel write_pos bound also survives. Other reserved bytes are cleared. */
    uint8 wpos_bound[OG_LOG_WPOS_BOUND_SIZE];
    uint32 identity_size = LOG_HEAD_FILE_ID_OFFSET + sizeof(uint32);
    errno_t err = memcpy_s(wpos_bound, sizeof(wpos_bound), head->unused + OG_LOG_WPOS_MAGIC_OFF,
        OG_LOG_WPOS_BOUND_SIZE);
    knl_securec_check(err);
    err = memset_sp(head->unused + identity_size, OG_LOG_HEAD_RESERVED_BYTES - identity_size,
        0, OG_LOG_HEAD_RESERVED_BYTES - identity_size);
    knl_securec_check(err);
    err = memcpy_s(head->unused + OG_LOG_WPOS_MAGIC_OFF,
        (size_t)OG_LOG_HEAD_RESERVED_BYTES - OG_LOG_WPOS_MAGIC_OFF, wpos_bound, OG_LOG_WPOS_BOUND_SIZE);
    knl_securec_check(err);
}

typedef struct st_logfile {
    int32 handle;
    latch_t latch;
    uint64 arch_pos;
    log_file_ctrl_t *ctrl;
    log_file_head_t head;
    int32 wd;  // watch descriptor
} log_file_t;

typedef struct st_log_queue {
    spinlock_t lock;
    knl_session_t *first;
    knl_session_t *last;
} log_queue_t;

typedef struct st_log_group {
    uint64 lsn;         // curr_lsn, page visibility / cross-node Lamport
    uint16 rmid;
    uint16 size;        // ! not acture size when extend != 0, the acturre size is LOG_GROUP_ACTUAL_SIZE
    uint16 opr_uid;     // operator user id
    uint16 nologging_insert : 1;
    uint16 extend : 4;  // used for group_size > 64k
    uint16 reserved : 11;
    uint32 asn;         // file->head.asn at flush; leftover CURRENT scan stop key
    uint32 rst_id;      // file->head.rst_id at flush; diagnostic cross-check
} log_group_t;

#define OG_MAX_LOG_GROUP_SIZE (uint32)((uint32)OG_MAX_UINT16 * (uint32)0xF + (uint32)OG_MAX_UINT16)
#define LOG_GROUP_ACTUAL_SIZE(group) \
    ((group)->extend == 0 ? (uint32)(group)->size : (uint32)((group)->size + (group)->extend * (uint32)OG_MAX_UINT16))

static inline void log_reduce_group_size(log_group_t *group, uint32 size)
{
    if (SECUREC_LIKELY((uint32)group->size >= size)) {
        group->size -= size;
    } else {
        knl_panic_log(group->extend, "log buf reduce error, group size: %u, size: %u", LOG_GROUP_ACTUAL_SIZE(group),
                      size);
        knl_panic_log(LOG_GROUP_ACTUAL_SIZE(group) >= size, "log buf reduce error, group size: %u, size: %u",
                      LOG_GROUP_ACTUAL_SIZE(group), size);
        uint32 temp_size = (uint32)LOG_GROUP_ACTUAL_SIZE(group) - size;
        group->extend = 0;
        while (temp_size >= (uint32)OG_MAX_UINT16) {
            group->extend++;
            temp_size -= (uint32)OG_MAX_UINT16;
        }
        group->size = temp_size;
    }
}

static inline void log_add_group_size(log_group_t *group, uint32 size)
{
    if (size + LOG_GROUP_ACTUAL_SIZE(group) > OG_MAX_LOG_GROUP_SIZE) {
        OG_LOG_RUN_ERR("log buf append error, group size: %u, extend %u, size: %u", LOG_GROUP_ACTUAL_SIZE(group),
                       group->extend, size);
#ifdef LOG_DIAG
        knl_panic(0);
#endif
    }
    if (SECUREC_LIKELY(size < (uint32)OG_MAX_UINT16 && (uint32)OG_MAX_UINT16 - size > group->size)) {
        group->size += size;
    } else {
        uint32 temp_size = (uint32)group->size + size;
        while (temp_size >= (uint32)OG_MAX_UINT16) {
            group->extend++;
            temp_size -= (uint32)OG_MAX_UINT16;
        }
        group->size = temp_size;
        OG_LOG_RUN_INF("group size has been extend, group size: %u, extend %u, size: %u", LOG_GROUP_ACTUAL_SIZE(group),
                       group->extend, size);
    }
}

typedef struct st_log_part {
    uint32 size;
} log_part_t;

typedef log_batch_id_t log_batch_tail_t;

/* every option use one bit of flags in log_entry_t */
#define LOG_ENTRY_FLAG_NONE 0x0000
#define LOG_ENTRY_FLAG_WITH_LOGIC 0x0001      // only for compability
#define LOG_ENTRY_FLAG_WITH_LOGIC_OID 0x0010  // new version, oid included in logic data

#pragma pack(4)
typedef struct st_log_entry {
    uint16 size;
    uint8 type;
    uint8 flag;
    char data[4];
} log_entry_t;
#pragma pack()

typedef void (*log_replay_proc)(knl_session_t *session, log_entry_t *log);
typedef void (*log_desc_proc)(log_entry_t *log);
typedef void (*log_analysis_proc)(knl_session_t *session, log_entry_t *log, uint64 lsn);
typedef status_t (*callback_keep_hb_entry)(knl_session_t *session);
typedef void (*log_verify_page_format_proc)(knl_session_t *session, log_entry_t *log, bool32 *need_replay);
typedef void (*log_verify_nolog_insert_proc)(knl_session_t *session, log_entry_t *log, bool32 *need_replay);
typedef void (*log_stop_backup_proc)(knl_session_t *session, log_entry_t *log, bool32 *need_unblock_backup);

typedef struct log_manager {
    log_type_t type;
    const char *name;
    log_replay_proc replay_proc;
    log_desc_proc desc_proc;
    log_analysis_proc analysis_proc;
    log_verify_page_format_proc verify_page_format_proc;
    log_verify_nolog_insert_proc verify_nolog_insert_proc;
    log_stop_backup_proc stop_backup_proc;
} log_manager_t;

typedef struct logic_log_manager {
    logic_op_t type;
    const char *name;
    log_replay_proc replay_proc;
    log_desc_proc desc_proc;
    log_stop_backup_proc stop_backup_proc;
} logic_log_manager_t;

#ifdef WIN32
typedef struct st_log_buffer {
#else
typedef struct __attribute__((aligned(128))) st_log_buffer {
#endif
    spinlock_t lock;  // buf lock for switch and write
    bool32 log_encrypt;
    uint32 lock_align[OG_RESERVED_BYTES_14];

    union {
        volatile uint8 slots[LOG_BUF_SLOT_COUNT];
        volatile uint64 value;
    };

    uint32 size;
    volatile uint32 write_pos;
    volatile uint64 lsn;
    char *addr;
} log_buffer_t;

typedef struct st_log_dual_buffer {
    log_buffer_t members[OG_LOG_AREA_COUNT];
} log_dual_buffer_t;

typedef struct st_log_stat {
    struct timeval flush_begin;
    uint64 flush_times;
    uint64 flush_bytes;
    uint64 flush_elapsed;
    uint64 times_4k;
    uint64 times_8k;
    uint64 times_16k;
    uint64 times_32k;
    uint64 times_64k;
    uint64 times_128k;
    uint64 times_256k;
    uint64 times_512k;
    uint64 times_1m;
    uint64 times_inf;
    uint64 space_requests;
    uint64 switch_count;
} log_stat_t;

typedef struct st_replay_stat {
    struct timeval analyze_begin;
    struct timeval analyze_end;
    struct timeval replay_begin;
    struct timeval replay_end;
    uint64 analyze_elapsed; /* us */
    uint64 analyze_pages;
    uint64 analyze_resident_pages;
    uint64 analyze_new_pages;
    uint64 replay_elapsed; /* us */
} replay_stat_t;

/*
 * Keep a compact per-page touch summary for RBP verify.
 * Each slot packs node_id in the high 8 bits and lfn in the low 48 bits. A page is rarely written by many nodes
 * inside one recovery window; if these slots overflow, RBP analysis marks unsafe and recovery falls back to redo.
 */
#define RBP_ALY_TOUCH_SLOT_COUNT 2
#define RBP_ALY_TOUCH_NODE_SHIFT 56
#define RBP_ALY_TOUCH_LFN_MASK   0x0000FFFFFFFFFFFFULL
#define RBP_ALY_PACK_TOUCH(node_id, lfn) ((((uint64)(node_id)) << RBP_ALY_TOUCH_NODE_SHIFT) | \
    ((uint64)(lfn) & RBP_ALY_TOUCH_LFN_MASK))
#define RBP_ALY_TOUCH_NODE(touch) ((uint32)((uint64)(touch) >> RBP_ALY_TOUCH_NODE_SHIFT))
#define RBP_ALY_TOUCH_LFN(touch)  ((uint64)(touch) & RBP_ALY_TOUCH_LFN_MASK)

/* log analyze item(page/lsn/lfn) */
typedef struct st_rbp_analyse_item {
    page_id_t page_id;
    volatile uint64 lsn;             // expect lsn after failover done
    volatile uint64 unused : 8;      // reseved
    volatile uint64 is_verified : 8; // whether rbp page is verifyed
    volatile uint64 lfn : 48;        // the lfn of batch contain this page
    /*
     * lsn/lfn/node_id are overwritten by the latest touch of a page. Partial RBP also needs the first touch so
     * verification still covers pages that were modified in the skipped prefix and then modified again by tail redo.
     */
    volatile uint64 first_node_id : 8;
    volatile uint64 first_lfn : 48;
    volatile uint64 first_reserved : 8;
    volatile uint64 touch_min[RBP_ALY_TOUCH_SLOT_COUNT];
    volatile uint64 touch_max[RBP_ALY_TOUCH_SLOT_COUNT];
    /*
     * v6 multi-node RBP keeps recovery-side candidate state here:
     * - best_lsn / best_source_node record the best page that does not exceed expect_lsn;
     * - seen_node_bitmap records which per-node RBP servers have responded for this page;
     * - node_id records which redo stream produced the expect_lsn so verify can map the page back
     *   to that node's skipped prefix.
     */
    volatile uint64 best_lsn;        // best RBP candidate lsn which is <= expect lsn
    volatile uint64 seen_node_bitmap;
    volatile uint32 best_source_node;
    volatile uint32 node_id;
    struct st_rbp_analyse_item *next;
} rbp_analyse_item_t;

typedef struct st_rbp_analyse_bucket {
    uint32 count;
    rbp_analyse_item_t *first;
} rbp_analyse_bucket_t;

typedef struct st_rbp_analyse_result {
    volatile bool32 rbp_unsafe;
    log_type_t unsafe_type;
    uint64 unsafe_max_lsn;
} rbp_analyse_result_t;

typedef struct st_log_context {
    spinlock_t commit_lock;       // lock for commit
    uint32 lock_align1[15];
    spinlock_t flush_lock;        // buf lock for flush
    uint32 lock_align2[15];
    spinlock_t alert_lock;        // for checkpoint not completed
    uint32 lock_align3[15];
    volatile uint64 flushed_lfn;  // latest global flushed batch lfn
    uint8 cache_align1[64];
    volatile uint64 flushed_lsn;  // latest global flushed batch lsn
    uint8 cache_align2[64];
    volatile uint64 quorum_lfn;   // latest lfn which meets quorum agreement
    uint8 cache_align3[64];

    /*
     * Drain certificate support: lsnd snapshots the pair
     * (C=DB_CURR_LSN, write_lsn) atomically to build the drain certificate
     * that gates cross-node replay ordering on the standby:
     * - write_lsn: the maximum LSN already handed out to a redo group on this
     *   node.  The group may still be in flight (allocated but not yet
     *   flushed), so "write_lsn <= flushed_lsn" is the strict condition that
     *   the redo buffer has been flushed up to the latest write.
     * - drain_lock: a plain spinlock. Once tracking is armed, redo writers hold it across the
     *   two-instruction critical section that advances DB_INC_LSN together
     *   with write_lsn, so lsnd's snapshot never observes a half-born redo
     *   group (clock already advanced but the LSN not yet recorded in
     *   write_lsn); lsnd holds the same lock to read a consistent
     *   (DB_CURR_LSN, write_lsn) snapshot.
     * The pair occupies its own cacheline to avoid false sharing with
     * flushed_lfn/flushed_lsn, which lgwr updates frequently.
     */
    uint32 drain_align0[10];
    volatile uint64 write_lsn;
    spinlock_t drain_lock;
    atomic32_t drain_tracking; /* one-way opt-in, published under all redo buffer locks */
    uint32 drain_align1[12];
    uint32 buf_size;
    uint32 buf_count;
    volatile uint16 wid;
    volatile uint16 fid;
    volatile bool32 alerted;       // for checkpoint not completed
    uint64 lfn;
    volatile uint64 analysis_lfn;  // latest lfn which is doing analysis

    uint64 buf_lfn[OG_LOG_AREA_COUNT];
    log_dual_buffer_t bufs[OG_MAX_LOG_BUFFERS];
    log_queue_t tx_queue;

    char *logwr_head_buf;
    char *logwr_buf;  // for log flush
    char *logwr_cipher_buf;
    uint32 logwr_buf_pos;
    uint32 logwr_buf_size;
    uint32 logwr_cipher_buf_size;
    bool32 log_encrypt;
    log_point_t curr_point;
    log_point_t curr_analysis_point;
    log_point_t curr_replay_point;
    knl_scn_t curr_scn;
    log_stat_t stat;
    uint32 batch_session_cnt;
    uint32 batch_sids[OG_MAX_SESSIONS];
    log_replay_proc replay_procs[RD_TYPE_END];
    uint8 cache_align[CACHE_LINESIZE];

    uint16 curr_file;    // current used file
    uint16 active_file;  // first active file
    uint32 logfile_hwm;  // max logfile placeholder, may be some holes included(logfile has been dropped)
    log_file_t *files;   // point to db logfiles
    uint64 free_size;

    thread_t thread;
    thread_t async_thread;

    /* for redo log analyze */
    replay_stat_t replay_stat;
    log_analysis_proc analysis_procs[RD_TYPE_END];
    log_verify_page_format_proc verify_page_format_proc[RD_TYPE_END];
    log_verify_nolog_insert_proc verify_nolog_insert_proc[RD_TYPE_END];
    log_stop_backup_proc stop_backup_proc[RD_TYPE_END];
    log_point_t redo_end_point;
    aligned_buf_t rbp_aly_mem;
    rbp_analyse_item_t *rbp_aly_items;
    rbp_analyse_bucket_t *rbp_aly_buckets;
    rbp_analyse_bucket_t rbp_aly_free_list;
    rbp_analyse_result_t rbp_aly_result;
    volatile uint64 rbp_aly_lsn;
    volatile bool32 rcy_with_rbp;
    bool32 last_rcy_with_rbp;
    log_point_t rbp_skip_point;
    log_point_t rbp_begin_point;
    log_point_t rbp_rcy_point;
    log_point_t rbp_lrp_point;
    uint64 rbp_rcy_lfn;

    date_t promote_begin_time;
    date_t promote_temp_time;
    date_t promote_end_time;
    /* Last durable curr_lsn prefix published to RBP. Commit wait does not read this. */
    volatile uint64 para_rbp_prefix_lsn;
} log_context_t;

typedef struct st_callback {
    callback_keep_hb_entry keep_hb_entry;  // used to send heart beat message to primary for log receiver thread
    knl_session_t *keep_hb_param;
} callback_t;

typedef struct st_raft_point {
    knl_scn_t scn;
    uint64 lfn;
    uint64 raft_index;
} raft_point_t;

typedef struct st_drop_table_def {
    char name[OG_NAME_BUFFER_SIZE];
    bool32 purge;
    uint32 options;
    bool32 is_referenced;
} drop_table_def_t;

typedef struct st_log_cursor {
    uint32 part_count;
    log_part_t *parts[OG_MAX_LOG_BUFFERS];
    uint32 offsets[OG_MAX_LOG_BUFFERS];
} log_cursor_t;

static inline int32 log_cmp_point(log_point_t *l, log_point_t *r)
{
    int32 result;

    if (cm_dbs_is_enable_dbs() == OG_TRUE) {
        result = l->lsn > r->lsn ? 1 : (l->lsn < r->lsn ? (-1) : 0);
        return result;
    }

    result = l->rst_id > r->rst_id ? 1 : (l->rst_id < r->rst_id ? (-1) : 0);
    if (result != 0) {
        return result;
    }

    result = l->asn > r->asn ? 1 : (l->asn < r->asn ? (-1) : 0);
    if (result != 0) {
        return result;
    }

    result = l->block_id > r->block_id ? 1 : (l->block_id < r->block_id ? (-1) : 0);
    return result;
}

static inline int32 log_cmp_point_lsn(log_point_t *l, log_point_t *r)
{
    int32 result;
    result = l->rst_id > r->rst_id ? 1 : (l->rst_id < r->rst_id ? (-1) : 0);
    if (result != 0) {
        return result;
    }
    result = l->lsn > r->lsn ? 1 : (l->lsn < r->lsn ? (-1) : 0);
    if (result != 0) {
        return result;
    }
    result = l->lfn > r->lfn ? 1 : (l->lfn < r->lfn ? (-1) : 0);
    return result;
}

#define CURR_GROUP(cursor, id)                           \
    ((cursor)->offsets[id] >= (cursor)->parts[id]->size) \
        ? NULL                                           \
        : (log_group_t *)((char *)(cursor)->parts[id] + (cursor)->offsets[id])

// fetch a valid group which has the smallest scn in all log cursor
// the algorithm is simple but efficient and can keep scn consistency
log_group_t *log_fetch_group(log_context_t *ogx, log_cursor_t *cursor);

#define LOG_POINT_FILE_LT(l_pt, r_pt) \
    ((l_pt).rst_id < (r_pt).rst_id || ((l_pt).rst_id == (r_pt).rst_id && (l_pt).asn < (r_pt).asn))
#define LOG_POINT_FILE_LT_CHECK(l_pt, r_pt) \
    ((l_pt).rst_id < (r_pt).rst_id || ((l_pt).rst_id == (r_pt).rst_id && (l_pt).lsn < (r_pt).lsn))
#define LOG_POINT_FILE_EQUAL(l_pt, r_pt) ((l_pt).rst_id == (r_pt).rst_id && (l_pt).asn == (r_pt).asn)
#define LOG_LFN_EQUAL(l, r) ((l).lfn == (r).lfn)
#define LOG_LFN_GT(l_pt, r_pt) ((l_pt).lfn > (r_pt).lfn)
#define LOG_LFN_GE(l_pt, r_pt) ((l_pt).lfn >= (r_pt).lfn)
#define LOG_LFN_LT(l_pt, r_pt) ((l_pt).lfn < (r_pt).lfn)
#define LOG_LFN_LE(l_pt, r_pt) ((l_pt).lfn <= (r_pt).lfn)
#define LOG_POINT_LFN_EQUAL(l_pt, r_pt) ((l_pt)->lfn == (r_pt)->lfn)
#define LOG_LGWR_BUF_SIZE(session) ((session)->kernel->attr.lgwr_buf_size)
#define LFN_IS_CONTINUOUS(l_lfn, r_lfn) ((l_lfn) == (r_lfn) + 1)

status_t log_init(knl_session_t *session);
status_t log_load(knl_session_t *session);
void log_close(knl_session_t *session);
void log_proc(thread_t *thread);
status_t log_check_active_log_asn(knl_session_t *session, uint32 *pre_asn);
bool32 log_current_asn_is_correct(knl_session_t *session, log_file_t *logfile, uint64 *first_batch_lfn);

// atomic operation
void log_atomic_op_begin(knl_session_t *session);
void log_atomic_op_end(knl_session_t *session);
void log_put(knl_session_t *session, log_type_t type, const void *data, uint32 size, uint8 flag);
void log_append_data(knl_session_t *session, const void *data, uint32 size);
void log_copy_logic_data(knl_session_t *session, log_buffer_t *buf, uint32 start_pos);
void log_commit(knl_session_t *session);

bool32 log_need_flush(knl_session_t *session);
status_t log_flush(knl_session_t *session, log_point_t *point, knl_scn_t *scn, uint64 *lsn, uint64* queue_max_lfn);
/* Parallel: this page's lane LRC. Serial: flushed_lfn against lastest_lfn, then log_flush. */
status_t log_flush_for_page(knl_session_t *session, struct st_buf_ctrl *ctrl);
void log_recycle_file(knl_session_t *session, log_point_t *point);

void log_set_page_lsn(knl_session_t *session, uint64 lsn, uint64 lfn);
/* write one page's lsn (the body of log_set_page_lsn, usable per page) */
void log_set_page_lsn_one(knl_session_t *session, struct st_buf_ctrl *ctrl, uint64 lsn, uint64 lfn);
void log_reset_point(knl_session_t *session, log_point_t *point);
void log_reset_analysis_point(knl_session_t *session, log_point_t *point);
void log_reset_file(knl_session_t *session, log_point_t *point);
status_t log_switch_file(knl_session_t *session);
bool32 log_switch_need_wait(knl_session_t *session, uint16 spec_file_id, uint32 spec_asn);
status_t log_switch_logfile(knl_session_t *session, uint16 spec_file_id, uint32 spec_asn, callback_t *callback);
void log_get_next_file(knl_session_t *session, uint32 *next, bool32 use_curr);
uint32 log_get_free_count(knl_session_t *session);
void log_add_freesize(knl_session_t *session, uint32 inx);
void log_decrease_freesize(knl_session_t *session, log_file_t *logfile);
bool32 log_file_can_drop(log_context_t *ogx, uint32 file);
void log_set_flush_head_return_error(bool32 enable);
status_t log_flush_head(knl_session_t *session, log_file_t *file);
/* skip_invalid_asn: recycled head is asn 0 in memory only. Leave the on-disk head. */
status_t log_flush_head_ex(knl_session_t *session, log_file_t *file, bool32 skip_invalid_asn);
bool32 log_seal_head_for_flush(knl_session_t *session, log_file_t *file, log_file_head_t *snap,
    bool32 skip_invalid_asn, bool32 *release_latch);
uint32 log_get_id_by_asn(knl_session_t *session, uint32 rst_id, uint32 asn, bool32 *is_curr_file);
status_t log_check_blocksize(knl_session_t *session);
status_t log_check_minsize(knl_session_t *session);
status_t log_check_asn(knl_session_t *session, bool32 force_ignorlog);
uint32 log_get_count(knl_session_t *session);
bool32 log_point_equal(log_point_t *point, log_context_t *redo_ctx);
void log_flush_init(knl_session_t *session, uint32 batch_size_input);
void log_stat_prepare(log_context_t *ogx);
status_t log_flush_to_disk(knl_session_t *session, log_context_t *ogx, log_batch_t *batch);
uint64 log_file_freesize(log_file_t *file);
void log_get_curr_rstid_asn(knl_session_t *session, uint32 *rst_id, uint32 *asn);
void log_unlatch_file(knl_session_t *session, uint32 file_id);

bool32 log_try_lock_logfile(knl_session_t *session);
void log_lock_logfile(knl_session_t *session);
void log_unlock_logfile(knl_session_t *session);
status_t log_set_file_asn(knl_session_t *session, uint32 asn, uint32 log_first);
status_t log_reset_logfile(knl_session_t *session, uint32 asn, uint32 log_first);
bool32 log_need_realloc_buf(log_batch_t *batch, aligned_buf_t *buf, const char *name, int64 new_size);
status_t log_get_file_offset(knl_session_t *session, const char *file_name, aligned_buf_t *buf, uint64 *offset,
                             uint64 *latest_lfn, uint64 *last_scn);
status_t log_repair_file_offset(knl_session_t *session, log_file_t *file);
status_t log_verify_head_checksum(knl_session_t *session, log_file_head_t *head, char *name);
void log_calc_head_checksum(knl_session_t *session, log_file_head_t *head);
status_t log_init_file_head(knl_session_t *session, log_file_t *file);
status_t log_prepare_for_pitr(knl_session_t *se);
status_t log_decrypt(knl_session_t *session, log_batch_t *batch, char *plain_buf, uint32 plain_length);
void log_calc_batch_checksum(knl_session_t *session, log_batch_t *batch);
status_t log_load_batch(knl_session_t *session, log_point_t *point, uint32 *data_size, aligned_buf_t *buf);
status_t log_get_file_head(const char *file_name, log_file_head_t *head);
void log_set_logfile_writepos(knl_session_t *session, log_file_t *file, uint64 offset);
void log_append_lrep_ddl_info(knl_session_t *session, knl_handle_t stmt, logic_rep_ddl_head_t *data_head);
void log_add_lrep_ddl_info(knl_session_t *session, knl_handle_t stmt, uint16 op_class, uint16 op_type,
                           knl_handle_t handle);
void log_add_lrep_ddl_info_4database(knl_session_t *session, knl_handle_t stmt, uint16 op_class, uint16 op_type,
                                     knl_handle_t handle, bool32 need_lrep);
void log_add_lrep_ddl_begin(knl_session_t *session);
void log_add_lrep_ddl_begin_4database(knl_session_t *session, bool32 need_lrep);
void log_add_lrep_ddl_end(knl_session_t *session);
void log_add_lrep_ddl_end_4database(knl_session_t *session, bool32 need_lrep);
void log_lrep_shrink_table(knl_session_t *session, knl_handle_t stmt, knl_handle_t handle, status_t status);
void log_print_lrep_ddl(log_entry_t *log);

status_t log_ddl_write_file(knl_session_t *session, logic_rep_ddl_head_t *sql_head, char *sql_text, uint32 sql_len);
status_t log_ddl_init_file_mgr(knl_session_t *session);
status_t log_ddl_write_buffer(knl_session_t *session);
void log_ddl_file_end(knl_session_t *session);
void log_reset_inactive_head(knl_session_t *session);
void log_put_logic_data(knl_session_t *session, const void *data, uint32 size, uint8 flag);
EXTER_ATTACK void tx_process_scn_broadcast(void *sess, mes_message_t *msg);
#ifdef _DEBUG
void new_tx_process_scn_broadcast(void *sess, mes_message_t *msg);
#endif
status_t tx_scn_broadcast(knl_session_t *session);

static inline bool32 log_is_empty(log_file_head_t *head)
{
    return (bool32)(head->write_pos <= (uint32)CM_CALC_ALIGN(sizeof(log_file_head_t), (uint32)head->block_size));
}

static inline bool32 log_point_is_invalid(log_point_t *point)
{
    return (bool32)(point->asn == OG_INVALID_ASN || point->lfn == 0);
}

static inline void log_encrypt_prepare(knl_session_t *session, uint8 page_type, bool32 need_encrypt)
{
    if (SECUREC_UNLIKELY(need_encrypt)) {
        session->log_encrypt = OG_TRUE;
#ifdef LOG_DIAG
        if (page_type != OG_INVALID_ID8) {
            knl_panic(page_type_suport_encrypt(page_type));
        }
#endif
    }
}

static inline void log_set_group_nolog_insert(knl_session_t *session, bool32 logging)
{
    if (logging) {
        return;
    }

    log_group_t *group = (log_group_t *)session->log_buf;
    group->nologging_insert = OG_TRUE;
}

#ifdef __cplusplus
}
#endif

#endif
