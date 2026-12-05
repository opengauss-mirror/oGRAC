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
 *
 * dtc_shmem_scn.h
 *
 * SCN slot: in GBP remote SGA when _ENABLE_UBSMEM; dedicated UB shm
 * (ubsmem_shmem_allocate_with_provider, no create_region) when
 * !_ENABLE_UBSMEM + _ENABLE_SCN_UBSMEM. Each slot is 64-byte aligned.
 *
 * IDENTIFICATION
 * src/cluster/dtc_shmem_scn.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef DTC_SHMEM_SCN_H
#define DTC_SHMEM_SCN_H

#include "cm_defs.h"
#include "knl_session.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef SHMEM_SCN_SIZE
#define SHMEM_SCN_SIZE (64)
#endif
#define SHMEM_SCN_NAME_LEN 48

/* 64B slot: value + owner + pad. */
typedef struct st_shmem_scn_slot {
    volatile uint64 value;
    volatile uint32 owner_node;
    uint8 pad[52];
} shmem_scn_slot_t;

typedef struct st_shmem_scn_mgr {
    shmem_scn_slot_t *global_scn_slot; /* local node SCN slot; GET reads this only */
    uint32 owner_id;                   /* self node id after local bind */
    char *map_addr[OG_MAX_INSTANCES];  /* per-node SCN slot / dedicated shm maps */
    bool32 map_success[OG_MAX_INSTANCES];
    uint64 shm_size;                   /* dedicated UB shm size (128M-aligned) */
    bool32 local_created;              /* dedicated local shm allocated */
    char local_region_name[SHMEM_SCN_NAME_LEN]; /* naming only; provider pool skips create_region */
    char local_shm_name[SHMEM_SCN_NAME_LEN];
} shmem_scn_mgr_t;

uint32 shmem_scn_get_owner_id(void);
bool32 shmem_scn_is_owner(void);
bool32 shmem_scn_use_dedicated_ub(void);
status_t shmem_scn_init(void);
status_t shmem_scn_prepare_persist(void);
status_t shmem_scn_start_persist(void);
void shmem_scn_cleanup(void);
void shmem_scn_bind(void);
void shmem_scn_invalidate_cache(void);
status_t shmem_scn_rebind_if_needed(void);
status_t shmem_scn_ensure_ub_mapped(uint32 owner_id);
status_t shmem_scn_sync_to_ub(void);
status_t shmem_scn_ensure_ready(void);
bool32 shmem_scn_ready(void);
bool32 shmem_scn_need_broadcast(void);
bool32 shmem_scn_is_degraded(void);
void shmem_scn_fanout_raise(uint64 scn);
/*
 * UB slot accessors with SIGBUS protection (aarch64+ESB). On fault: degrade +
 * unpublish + seed raise + async peer notify (maps kept until cleanup); falls
 * through to local SCN.
 */
knl_scn_t shmem_scn_ub_atomic_read(volatile uint64 *p);
void shmem_scn_ub_atomic_raise(volatile uint64 *p, uint64 scn);
knl_scn_t shmem_scn_ub_atomic_inc(volatile uint64 *p);
void shmem_scn_handle_ub_fault(const char *site);
void shmem_scn_handle_peer_fallback_notify(uint32 src_inst, uint64 seed_scn);
/* CMS/sysSentry xalarm 1003/1007/1009: degrade UB SCN like SIGBUS if it was active. */
void shmem_scn_handle_cms_stop_ub(uint32 alarm_id, uint32 alarm_node_id);
/* Raise the local SCN slot to the max of mapped peer slots. Does not fan back out. */
void shmem_scn_absorb_peers(void);
/* Read peer node's SCN slot from remote SGA (maps if needed). 0 if unavailable. */
knl_scn_t shmem_scn_read_node(uint32 node_id);
/*
 * Raise local SCN from peer's shared-memory slot; fallback_scn used if peer unread
 * or smaller (e.g. ack->scn). No peer fan-out.
 */
void shmem_scn_raise_local_from_node(knl_session_t *session, uint32 node_id, knl_scn_t fallback_scn);
knl_scn_t shmem_scn_read_atomic(atomic_t *local_scn);
knl_scn_t shmem_scn_add_atomic(atomic_t *local_scn);
void shmem_scn_update_max_atomic(atomic_t *local_scn, knl_scn_t scn);
void shmem_scn_cleanup(void);
void shmem_scn_forget_node(uint32 node);

#ifdef __cplusplus
}
#endif
#endif
