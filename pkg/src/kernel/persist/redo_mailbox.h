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
 * redo_mailbox.h
 *
 *
 * IDENTIFICATION
 * src/kernel/persist/redo_mailbox.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef REDO_MAILBOX_H
#define REDO_MAILBOX_H

#include <stddef.h>
#include <stdint.h>
#include "knl_log_point.h"

#ifdef __cplusplus
extern "C" {
#endif

#define REDO_MB_PAGE_BEGIN 2190U
#define REDO_MB_SOURCE_COUNT 64U
#define REDO_MB_FILE_COUNT 256U
#define REDO_MB_PAGE_SIZE 16384U
#define REDO_MB_BANK_SIZE 8192U
#define REDO_MB_HEAD_SIZE 512U
#define REDO_MB_LFN_MAX ((UINT64_C(1) << 46) - 1)
#define REDO_MB_RST_MAX ((1U << 18) - 1)
#define REDO_MB_INVALID_FILE UINT32_MAX

#define REDO_MB_INITIALIZED 1U
#define REDO_MB_CERTIFICATE 2U
#define REDO_MB_FINAL 4U
#define REDO_MB_WAIT_REUSE 8U
#define REDO_MB_CONTINUOUS 16U
#define REDO_MB_REBUILD 32U
#define REDO_MB_PARALLEL 64U

/* Format 3 only: file.last_lfn contains a covered block and lane-current tags.
 * Serial formats retain the original LFN field and on-disk representation. */
#define REDO_MB_PARA_CURRENT (UINT64_C(1) << 32)
#define REDO_MB_PARA_COVERED (UINT64_C(1) << 33)
#define REDO_MB_PARA_BLOCK_MASK UINT64_C(0xffffffff)

#define REDO_MB_FILE_READY 1U
#define REDO_MB_FILE_SEALED 2U
#define REDO_MB_FILE_DROPPED 4U
#define REDO_MB_FILE_RETIRED 8U
#define REDO_MB_FILE_EMPTY 16U

typedef enum redo_mb_result {
    REDO_MB_OK = 0,
    REDO_MB_EMPTY = 1,
    REDO_MB_AGAIN = 2,
    REDO_MB_INVALID = -1,
    REDO_MB_IO_ERROR = -2,
    REDO_MB_CORRUPT = -3,
    REDO_MB_IDENTITY = -4,
    REDO_MB_CONFLICT = -5
} redo_mb_result_t;

typedef struct redo_mb_file {
    uint32_t rst_id;
    uint32_t asn;
    uint32_t flags;
    uint32_t valid_begin;
    uint32_t committed_end;
    uint64_t last_lfn;
} redo_mb_file_t;

typedef struct redo_mb_identity {
    uint32_t dbid;
    uint32_t node_id;
    uint64_t history;
    uint64_t configuration;
} redo_mb_identity_t;

typedef struct redo_mb_reuse {
    uint32_t prepared;
    uint32_t target;
    uint64_t operation_id;
    redo_mb_file_t previous;
    redo_mb_file_t replacement;
    log_point_t basis_rcy;
    unsigned char head[REDO_MB_HEAD_SIZE];
} redo_mb_reuse_t;

typedef struct redo_mb_snapshot {
    redo_mb_identity_t identity;
    uint64_t owner_epoch;
    uint64_t sequence;
    uint32_t flags;
    uint32_t file_hwm;
    uint32_t current_file;
    uint32_t active_file;
    log_point_t receive_end;
    /* Current-generation contiguous durable endpoint; receive_end is the
     * historical high watermark and may remain ahead during rewind rebuild. */
    log_point_t continuous_end;
    unsigned char last_batch_digest[32];
    uint64_t frontier_lsn;
    log_point_t covered_point;
    log_point_t final_point;
    redo_mb_file_t files[REDO_MB_FILE_COUNT];
    unsigned char current_head[REDO_MB_HEAD_SIZE];
    redo_mb_reuse_t reuse;
} redo_mb_snapshot_t;

typedef struct redo_mb_io {
    void *context;
    uint32_t mirror_count;
    int (*read)(void *, uint32_t, uint64_t, void *, size_t);
    int (*write)(void *, uint32_t, uint64_t, const void *, size_t);
    int (*sync)(void *, uint32_t);
} redo_mb_io_t;

uint32_t redo_mb_page_id(uint32_t node_id);
int redo_mb_point_compare(const log_point_t *left, const log_point_t *right);
int redo_mb_validate(const redo_mb_snapshot_t *snapshot);
int redo_mb_encode(const redo_mb_snapshot_t *snapshot, unsigned char bank[REDO_MB_BANK_SIZE]);
int redo_mb_decode(const unsigned char bank[REDO_MB_BANK_SIZE], redo_mb_snapshot_t *snapshot);
int redo_mb_read(const redo_mb_io_t *io, const redo_mb_identity_t *identity, redo_mb_snapshot_t *snapshot);
/* Read the newest valid bank of the first usable mirror, in configured order. */
int redo_mb_read_first_valid(const redo_mb_io_t *io, const redo_mb_identity_t *identity,
    redo_mb_snapshot_t *snapshot);
int redo_mb_recover(const redo_mb_io_t *io, const redo_mb_identity_t *identity, redo_mb_snapshot_t *snapshot);
int redo_mb_publish(const redo_mb_io_t *io, redo_mb_snapshot_t *snapshot);
/* Exclusive primary demotion only: clear all banks and publish a freshly scanned baseline. */
int redo_mb_initialize(const redo_mb_io_t *io, redo_mb_snapshot_t *snapshot);
/* Exclusive parallel BUILD; the serial entry point rejects parallel snapshots. */
int redo_mb_initialize_parallel(const redo_mb_io_t *io, redo_mb_snapshot_t *snapshot);
int redo_mb_prepare_reuse(redo_mb_snapshot_t *snapshot, uint32_t target, const redo_mb_file_t *replacement,
    const unsigned char head[REDO_MB_HEAD_SIZE], const log_point_t *persistent_rcy, uint64_t operation_id);

/*
 * Explicit replay-rewind reuse: the receiver is rebuilding a file range that
 * sits behind the durable receive watermark.  Future files are intentionally
 * discardable because the sender re-sends the entire [replay, current] range.
 * This entry point still validates the replacement and ring geometry; only
 * the "old file already consumed" predicate is bypassed.
 */
int redo_mb_prepare_rewind(redo_mb_snapshot_t *snapshot, uint32_t target, const redo_mb_file_t *replacement,
    const unsigned char head[REDO_MB_HEAD_SIZE], const log_point_t *persistent_rcy, uint64_t operation_id);
int redo_mb_commit_reuse(redo_mb_snapshot_t *snapshot);

#ifdef __cplusplus
}
#endif
#endif
