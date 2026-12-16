/* -------------------------------------------------------------------------
 *  This file is part of the oGRAC project.
 * Copyright (c) 2026 Huawei Technologies Co., Ltd. All rights reserved.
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
 */

#ifndef DTC_TXN_HOT_H
#define DTC_TXN_HOT_H

#include "cm_atomic.h"
#include "knl_tran.h"
typedef struct st_remote_sga remote_sga_t;

/*
 * Layout (LAYOUT_VER 5):
 *   [ dtc_txn_hot_hdr_t 64B ]
 *   [ atomic64 ow_scn[undo_segments], 64B-aligned ]
 *   [ dtc_txn_hot_t slots[] ]
 * ow_scn[seg] mirrors undo_set.undos[seg].ow_scn (segment overwrite watermark).
 */
#define DTC_TXN_HOT_MAGIC 0x544E4832U
#define DTC_TXN_HOT_LAYOUT_VER 5U
#define DTC_TXN_HOT_MAX_RETRY 32U

/* Fixed-interval gbp wait: sleep POLL_US each round; one call budgets at most SLICE_US. */
#define DTC_TXN_HOT_POLL_US 20U
#define DTC_TXN_HOT_POLL_SLICE_US 1000U

typedef struct st_dtc_txn_hot {
    atomic_t seq;
    atomic_t scn;
    atomic_t pack;
    atomic_t end_lsn;
    atomic_t reserved_mask;   /* formerly wait_mask; unused after poll wait */
    atomic32_t reserved_seq;  /* formerly wake_seq; unused after poll wait */
    uint8 padding[20];
} dtc_txn_hot_t;

typedef struct st_dtc_txn_hot_hdr {
    uint32 magic;
    uint32 layout_ver;
    uint32 header_size;
    uint32 hot_slot_size;
    uint32 undo_segments;
    uint32 capacity_per_seg;
    uint32 txn_cap_per_inst;
    uint32 page_size;
    uint64 txn_hot_offset;
    uint64 region_size;
    uint64 layout_fingerprint;
    atomic_t ready;
} dtc_txn_hot_hdr_t;

typedef enum en_dtc_txn_hot_stat_type {
    DTC_TXN_HOT_STAT_INFO_HOT = 0,
    DTC_TXN_HOT_STAT_INFO_REMOTE,
    DTC_TXN_HOT_STAT_SNAPSHOT_HOT,
    DTC_TXN_HOT_STAT_SNAPSHOT_REMOTE,
    DTC_TXN_HOT_STAT_INFO_RESOLVE_FAIL,
    DTC_TXN_HOT_STAT_WAIT_END,          /* first hot read already END */
    DTC_TXN_HOT_STAT_WAIT_GBP_POLL,     /* ended after fixed-us poll + hot re-read */
    DTC_TXN_HOT_STAT_WAIT_MES_FALLBACK, /* hot unusable / reform -> MES WAIT_TXN */
    DTC_TXN_HOT_STAT_CEIL
} dtc_txn_hot_stat_type_t;

typedef struct st_dtc_txn_hot_stat {
    uint64 info_hot;
    uint64 info_remote;
    uint64 snapshot_hot;
    uint64 snapshot_remote;
    uint64 info_resolve_fail;
    uint64 wait_end;
    uint64 wait_gbp_poll;
    uint64 wait_mes_fallback;
} dtc_txn_hot_stat_t;

/* Result of one gbp hot wait attempt (no MES WAIT_TXN inside). */
typedef enum en_dtc_txn_hot_gbp_wait_result {
    DTC_GBP_HOT_TXN_ENDED = 0,    /* txn END observed, skip MES */
    DTC_GBP_HOT_TXN_PENDING = 1,  /* still ACTIVE; caller should retry gbp path */
    DTC_GBP_HOT_TXN_FALLBACK = 2  /* must use MES WAIT_TXN */
} dtc_txn_hot_gbp_wait_result_t;

status_t dtc_txn_hot_region_init(remote_sga_t *remote_sga);
uint64 dtc_txn_hot_pool_layout_end(const remote_sga_t *sga, uint32 undo_segments, uint64 tran_buf_size);
void dtc_txn_hot_rebuild(knl_session_t *session, undo_set_t *undo_set, uint32 lseg_no, uint32 rseg_no);
/* Hold item->lock; the next publication closes the unreadable commit epoch. */
void dtc_txn_hot_invalidate_item_locked(knl_session_t *session, tx_item_t *item);
void dtc_txn_hot_publish_item_locked(knl_session_t *session, tx_item_t *item, txn_t *txn, uint64 end_lsn);
void dtc_txn_hot_publish_item(knl_session_t *session, tx_item_t *item, txn_t *txn, uint64 end_lsn);
void dtc_txn_hot_raise_ow_scn(knl_session_t *session, uint32 seg_id, knl_scn_t scn);
status_t dtc_get_txn_info_from_hot(knl_session_t *session, bool32 is_scan, xid_t xid,
    uint8 owner_inst, txn_info_t *txn_info);
status_t dtc_get_txn_snapshot_from_hot(knl_session_t *session, xmap_t xmap, uint8 owner_inst,
    txn_snapshot_t *snapshot);
bool32 dtc_txn_hot_enabled(knl_session_t *session);
void dtc_txn_hot_stat_inc(dtc_txn_hot_stat_type_t type);
void dtc_txn_hot_stat_get(dtc_txn_hot_stat_t *stat);

/*
 * Gbp wait: fixed-us sleep then re-read owner hot slot. No wait_mask, no local cond,
 * no MES AWAKE. Does not send MES WAIT_TXN.
 */
dtc_txn_hot_gbp_wait_result_t dtc_gbp_hot_txn_wait(knl_session_t *session, xid_t xid, uint8 owner);

#endif
