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
#include "ub_pool_lifecycle.h"
#include <stdio.h>
#include <stdint.h>
#include <pwd.h>
#include <sys/syscall.h>
#include <numa.h>
#include "knl_cluster_module.h"
#include "cm_defs.h"
#include "dtc_drc.h"
#include "dtc_dcs.h"
#include "dtc_context.h"
#include "dtc_drc_stat.h"
#include "dtc_remote_lock.h"
#include "knl_ckpt.h"
#include "dtc_gbp_recovery.h"
#include "dtc_gbp_server_fault.h"
#include "dtc_ub_fault_harness.h"
#include "dtc_ub_reclaim.h"
#include "dtc_database.h"
#include "dtc_shmem_scn.h"
#include "dtc_txn_hot.h"
#include "rc_reform.h"
#include "cm_malloc.h"
#include "cm_date.h"
#include "cm_thread.h"
#include "cm_system.h"
#include "cm_ub_fault.h"
#include "cs_ub.h"
#include "srv_sga.h"
#include "cm_ubs_mem.h"
#include "knl_common.h"
#include "knl_buffer.h"
#include "knl_buflatch.h"
#include "pcr_heap.h"

#include "dtc_remote_lock.h"

/* Mirror of /usr/local/ubs_mem/include/ubs_mem.h. */
CM_STATIC_ASSERT(sizeof(ubs_mem_provider_t) == 76);

static ub_rw_lock_t *g_ub_lock = NULL;
static ub_lock_config_t g_ub_lock_config = { 0 };
static ub_location_t g_ub_lock_creator = { 0 };

static inline ub_location_t ub_make_location(uint8 node_id)
{
    ub_location_t loc;
    loc.node_id = node_id;
    loc.tid = (int32_t)cm_get_current_thread_id();
    return loc;
}

// meta×N + [page|tail|pad]×N + ctrl + buckets (pad between meta/page absorbed in gbp_calc_part_capacity)
#define REMOTE_BUF_PAGE_COST                                                       \
    (GBP_META_SIZE + GBP_PAGE_SLOT_SIZE(g_dtc->kernel->attr.page_size) +           \
     BUCKET_TIMES * sizeof(buf_bucket_t) + sizeof(buf_ctrl_t))

static inline uint64 drc_calc_buf_size(uint64 size)
{
    uint64 align_size = CM_CALC_ALIGN(size + SGA_BARRIER_SIZE, OG_MAX_ALIGN_SIZE_4K);
    return align_size;
}

static inline uint64 drc_calc_remote_data_region_size(remote_buf_context_t *buf_ctx)
{
    /* include max 4K head padding, same as srv_create_sga malloc slack */
    return OG_MAX_ALIGN_SIZE_4K +
        (uint64)buf_ctx->buf_set_count * g_dtc->profile.remote_data_buf_part_align_size;
}

static uint64 drc_calc_remote_data_buf_size(remote_sga_t *remote_sga, remote_buf_context_t *buf_ctx)
{
    /* adjust buf_ctx_count to match the data_buf_size */
    if ((g_dtc->profile.remote_buf_pool_num > 1) &&
        (g_dtc->profile.remote_data_buf_size < BUF_POOL_SIZE_THRESHOLD * g_dtc->profile.remote_buf_pool_num)) {
        buf_ctx->buf_set_count = MAX(1, (uint32)(g_dtc->profile.remote_data_buf_size / BUF_POOL_SIZE_THRESHOLD));
        OG_LOG_RUN_WAR("[DRC] The parameter buffer pool num (%d) is too large, reset to (%d), each buffer"
                       "pool must not be smaller than (%lld).",
                       g_dtc->profile.remote_buf_pool_num, buf_ctx->buf_set_count, BUF_POOL_SIZE_THRESHOLD);
    } else {
        buf_ctx->buf_set_count = g_dtc->profile.remote_buf_pool_num;
    }
    g_dtc->profile.remote_data_buf_part_size = g_dtc->profile.remote_data_buf_size / buf_ctx->buf_set_count;
    g_dtc->profile.remote_data_buf_part_align_size = drc_calc_buf_size(g_dtc->profile.remote_data_buf_part_size);
    remote_sga->remote_buf_alloc_size = drc_calc_remote_data_region_size(buf_ctx);
    remote_sga->remote_pool_reserve_offset = remote_sga->remote_buf_alloc_size;
    return remote_sga->remote_buf_alloc_size;
}

static status_t drc_check_remote_lock_capacity(remote_sga_t *remote_sga, remote_buf_context_t *buf_ctx)
{
    uint64 page_cost;
    uint64 capacity_per_set;
    uint64 total_page_count;
    uint64 lock_mem_needed;
    uint64 max_lock_count;

    if (!g_dtc->kernel->attr.enable_gbp) {
        remote_sga->remote_lock_alloc_size = 0;
        return OG_SUCCESS;
    }

    page_cost = REMOTE_BUF_PAGE_COST;
    if (page_cost == 0) {
        OG_LOG_RUN_ERR("[DRC-GBP-LOCK] invalid remote buf page cost 0");
        return OG_ERROR;
    }

    if (UB_RW_LOCK_SIZE == 0) {
        OG_LOG_RUN_ERR("[DRC-GBP-LOCK] invalid lock size 0");
        return OG_ERROR;
    }

    capacity_per_set = gbp_calc_part_capacity(g_dtc->profile.remote_data_buf_part_size,
        g_dtc->kernel->attr.page_size);
    if (capacity_per_set == 0) {
        OG_LOG_RUN_ERR("[DRC-GBP-LOCK] remote data buf part size %llu is smaller than page cost %llu",
                       g_dtc->profile.remote_data_buf_part_size, page_cost);
        OG_THROW_ERROR(ERR_PARAMETER_TOO_SMALL, "DTC_REMOTE_DATA_BUF_SIZE", (int64)page_cost);
        return OG_ERROR;
    }

    total_page_count = (uint64)buf_ctx->buf_set_count * capacity_per_set;
    lock_mem_needed = total_page_count * (uint64)UB_RW_LOCK_SIZE;
    max_lock_count = (uint64)DRC_DISK_LCK_SIZE / (uint64)UB_RW_LOCK_SIZE;

    if (lock_mem_needed > DRC_DISK_LCK_SIZE) {
        OG_LOG_RUN_ERR("[DRC-GBP-LOCK] remote lock memory %llu exceeds limit %llu, "
                       "remote_buf_page_cost %llu, total_page_count %llu, lock_size %u, max_lock_count %llu",
                       lock_mem_needed, (uint64)DRC_DISK_LCK_SIZE, page_cost, total_page_count,
                       (uint32)UB_RW_LOCK_SIZE, max_lock_count);
        OG_THROW_ERROR(ERR_PARAMETER_TOO_LARGE, "DTC_REMOTE_DATA_BUF_SIZE", (int64)DRC_DISK_LCK_SIZE);
        return OG_ERROR;
    }

    remote_sga->remote_lock_alloc_size = lock_mem_needed;
    OG_LOG_RUN_INF("[DRC-GBP-LOCK] remote_buf_alloc_size %llu, remote_buf_page_cost %llu, total_page_count %llu, "
                   "remote_lock_alloc_size %llu, lock_size %u, max_lock_count %llu",
                   remote_sga->remote_buf_alloc_size, page_cost, total_page_count, remote_sga->remote_lock_alloc_size,
                   (uint32)UB_RW_LOCK_SIZE, max_lock_count);

    return OG_SUCCESS;
}

static status_t drc_check_remote_pool_layout(remote_sga_t *remote_sga)
{
    uint64 scn_offset = drc_get_shmem_scn_offset(remote_sga);
    uint64 scn_size = drc_get_gbp_shmem_scn_size();
    uint64 layout_end = scn_offset + scn_size;

    if (g_instance->kernel.attr.enable_gbp) {
        layout_end = dtc_txn_hot_pool_layout_end(remote_sga, g_instance->kernel.attr.undo_segments,
            g_instance->kernel.attr.tran_buf_size);
    }

    if (scn_size != 0 && (scn_offset % SHMEM_SCN_SLOT_ALIGN) != 0) {
        OG_LOG_RUN_ERR("[DRC-GBP] shmem_scn offset %llu is not %u-byte aligned", scn_offset,
            (uint32)SHMEM_SCN_SLOT_ALIGN);
        return OG_ERROR;
    }

    if (layout_end > remote_sga->remote_total_pool_size) {
        OG_LOG_RUN_ERR("[DRC-GBP] remote pool layout %llu exceeds total pool size %llu, "
                       "data_region %llu, que_size %llu, lock_alloc_size %llu, node_flush_lsn_size %llu, "
                       "shmem_scn_offset %llu, shmem_scn_size %llu, enable_gbp %u, txn_hot_layout_end %llu",
                       layout_end, remote_sga->remote_total_pool_size, remote_sga->remote_buf_alloc_size,
                       (uint64)DRC_DIST_QUE_SIZE, remote_sga->remote_lock_alloc_size,
                       (uint64)DRC_NODE_FLUSH_LSN_SIZE, scn_offset, (uint64)DRC_SHMEM_SCN_SIZE,
                       (uint32)g_instance->kernel.attr.enable_gbp, layout_end);
        OG_THROW_ERROR(ERR_PARAMETER_TOO_LARGE, "DTC_REMOTE_DATA_BUF_SIZE", (int64)remote_sga->remote_total_pool_size);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t dtc_mmap_remote_data_buf_inner(remote_sga_t *remote_sga, uint32 node_id)
{
    bool32 sf_remap = dtc_gbp_sf_remap_needed(node_id);

    if (!sf_remap && node_id != g_instance->kernel.id) {
        /* A rejoined peer owns a new pool; drop the leave-reform tombstone first. */
        dtc_ub_reclaim_reset_slot(node_id);
    }
    if (!dtc_ub_map_allowed(node_id) && !sf_remap) {
        return DTC_GBP_RETRY;
    }
    if (sf_remap && dtc_gbp_sf_prepare_remap(node_id) != OG_SUCCESS) {
        return DTC_GBP_RETRY;
    }
    int ret = OG_ERROR;
    void *start = (void *)(node_id == 0 ? DRC_BASE_ADDR_0 : DRC_BASE_ADDR_1);
    remote_sga->remote_total_pool_size = align_to_128m(g_dtc->profile.remote_sga_size);
    char data_buf_name[MAX_REGION_NAME_DESC_LENGTH] = { 0 };
    struct passwd *pwd = getpwuid(getuid());
    if ((g_instance->kernel.attr.enable_gbp_rc && node_id >= DTC_UB_POOL_NODES) || pwd == NULL ||
        sprintf_s(data_buf_name, sizeof(data_buf_name), "%s_data_buf_part_%d", pwd->pw_name, node_id) < EOK) {
        OG_LOG_RUN_ERR("[DRC-GBP] sprintf remote data buf name fail, node_id=%u", node_id);
        if (sf_remap) {
            dtc_ub_local_unmapped(node_id);
        }
        return OG_ERROR;
    }
    if (!g_instance->kernel.attr.enable_gbp_rc && remote_sga->map_success[node_id] == OG_TRUE) {
        /* Switch-off path: an already-mapped pool is reused as is. */
        OG_LOG_RUN_WAR("[DRC-GBP] remote data buf part %d has been mapped, skip.", node_id);
        return OG_SUCCESS;
    }

    // OG_LOG_RUN_INF("[DRC-GBP] start mmap remote data buffer, node_id=%u, start=%p, total_pool_size=%llu, name=%s",
    //     node_id, start, remote_sga->remote_total_pool_size, data_buf_name);
    ret = ubsmem_shmem_map(start, remote_sga->remote_total_pool_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED,
                           data_buf_name, 0, (void **)&(remote_sga->remote_buf_addr[node_id]));
    OG_LOG_RUN_WAR("[DRC-GBP] sprintf remote data buf addr start: %p", remote_sga->remote_buf_addr[node_id]);
    if (ret != EOK) {
        OG_LOG_RUN_ERR("[DRC-GBP] Failed to map data buffer %s on node_id %u, return error:%d", data_buf_name, node_id,
                       ret);
        if (sf_remap) {
            /* Leave the slot retryable: UNUSED with the down bit still set is
             * not admitted, but the next mmap must be able to reset it again. */
            dtc_ub_local_unmapped(node_id);
        }
        return ret;
    }

    /* object_names is only consumed by the server-fault attach path; keep the
     * switch-off mmap path byte-for-byte identical to upstream. */
    if (g_instance->kernel.attr.enable_gbp_rc &&
        strcpy_s(remote_sga->object_names[node_id], sizeof(remote_sga->object_names[node_id]), data_buf_name) != EOK) {
        (void)ubsmem_shmem_unmap(remote_sga->remote_buf_addr[node_id], remote_sga->remote_total_pool_size);
        remote_sga->remote_buf_addr[node_id] = NULL;
        return OG_ERROR;
    }
    if (g_instance->kernel.attr.enable_gbp_rc && node_id != g_instance->kernel.id) {
        bool32 attach_ok;
        if (sf_remap) {
            /* Mapping the retained object of a dead server succeeds while its
             * header still faults.  Probe the new pool under a guard before the
             * attach reads it; a fault keeps the node down and retries rejoin. */
            cm_ub_guard_frame_t *guard = cm_ub_guard_enter((uintptr_t)remote_sga->remote_buf_addr[node_id],
                (uintptr_t)remote_sga->remote_buf_addr[node_id] + 0x1000);
            if (guard == NULL) {
                (void)ubsmem_shmem_unmap(remote_sga->remote_buf_addr[node_id], remote_sga->remote_total_pool_size);
                remote_sga->remote_buf_addr[node_id] = NULL;
                dtc_ub_local_unmapped(node_id);
                return DTC_GBP_RETRY;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                (void)ubsmem_shmem_unmap(remote_sga->remote_buf_addr[node_id], remote_sga->remote_total_pool_size);
                remote_sga->remote_buf_addr[node_id] = NULL;
                dtc_ub_local_unmapped(node_id);
                OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                    "[GBP-SF] rejoined pool node=%u still unreadable; retry", node_id);
                return DTC_GBP_RETRY;
            }
            attach_ok = (dtc_ub_pool_attach_locked(remote_sga, node_id, data_buf_name) == OG_SUCCESS);
            cm_ub_guard_leave();
        } else {
            attach_ok = (dtc_ub_pool_attach_locked(remote_sga, node_id, data_buf_name) == OG_SUCCESS);
        }
        if (!attach_ok) {
            (void)ubsmem_shmem_unmap(remote_sga->remote_buf_addr[node_id], remote_sga->remote_total_pool_size);
            remote_sga->remote_buf_addr[node_id] = NULL;
            if (sf_remap) {
                dtc_ub_local_unmapped(node_id);
            }
            return OG_ERROR;
        }
    }
    remote_sga->map_success[node_id] = OG_TRUE;
    if (sf_remap) {
        dtc_gbp_sf_on_pool_mapped(node_id);
    }
    OG_LOG_RUN_INF("[DRC-GBP-BUFFER] Successfully mapped data buffer %s on node_id %u, addr: %p", data_buf_name,
                   node_id, remote_sga->remote_buf_addr[node_id]);
    return OG_SUCCESS;
}

status_t dtc_mmap_remote_data_buf(remote_sga_t *remote_sga, uint32 node_id)
{
    dtc_ub_mapping_begin();
    status_t status = dtc_mmap_remote_data_buf_inner(remote_sga, node_id);
    dtc_ub_mapping_end();
    return status;
}

/*
 * _ENABLE_GBP_RC: the failed node's previous-incarnation provider pool is
 * released by the restarted node itself before it creates a new generation.
 * Until the survivor has dropped its remote mapping of the old pool, UBSM
 * reports the object as in use.  Wait for that local detach instead of reusing
 * the stale object or failing DRC init immediately.
 */
#define DRC_STALE_POOL_WAIT_SECONDS 120

static status_t drc_alloc_mmap_remote_buffer_pool(remote_sga_t *remote_sga)
{
    uint32 node_id = g_instance->kernel.id;
    remote_sga->remote_total_pool_size = align_to_128m(g_dtc->profile.remote_sga_size);
    /* NOTICE: for demo test, we set inst_count = 2. then the single node test or multi nodes test can use UB shm. */
    g_mes.profile.inst_count = 2;

    /*
     * Provider pool does not live in a UBSM region; skip ub_create_shm_region.
     * Kept for reference / possible lifecycle rollback:
     *
     * int ret = ub_create_shm_region(node_id, g_mes.profile.inst_count,
     *     g_instance->kernel.attr.ubs_cluster_hosts);
     * if (ret != OG_SUCCESS) {
     *     OG_LOG_RUN_ERR("[DRC] drc create sgm region fail, return error:%d", ret);
     *     return ret;
     * }
     */
    int ret;
    char data_buf_name[MAX_SHM_NAME_LENGTH] = { 0 };
    struct passwd *pwd = getpwuid(getuid());
    if (pwd == NULL ||
        sprintf_s(data_buf_name, sizeof(data_buf_name), "%s_data_buf_part_%d", pwd->pw_name, node_id) < EOK) {
        OG_LOG_RUN_ERR("[DRC] sprintf remote data buf name fail, node_id=%u", node_id);
        return OG_ERROR;
    }

    /*
     * The migration pool must be created through the UBSM provider API; a
     * region-only pool is rejected by ubs_mem_shm_migrate with 1013.
     * Resolved via cm_ub_sdk.c dlopen wrapper (same path as ubsmem_shmem_allocate).
     */
    ubs_mem_provider_t provider;
    const char *host = cm_sys_host_name();
    if (host == NULL || host[0] == '\0') {
        OG_LOG_RUN_ERR("[DRC][UBSM-PROVIDER] get local host name failed, cannot create provider pool");
        return OG_ERROR;
    }
    (void)memset(&provider, 0, sizeof(provider));
    size_t host_len = strlen(host);
    if (host_len >= sizeof(provider.host_name)) {
        host_len = sizeof(provider.host_name) - 1;
    }
    (void)memcpy(provider.host_name, host, host_len);
    provider.socket_id = 1;
    provider.numa_id = UINT32_MAX;
    provider.port_id = UINT32_MAX;

    remote_sga->data_buf_fresh = OG_FALSE;
    if (g_instance->kernel.attr.enable_gbp_rc) {
        for (uint32 waited = 0; ; waited++) {
            int del_ret = ubsmem_shmem_deallocate(data_buf_name);
            if (del_ret == UBSM_OK) {
                OG_LOG_RUN_INF("[DRC][UBSM-PROVIDER] released old pool %s before allocating a new generation",
                    data_buf_name);
            } else if (del_ret == UBSM_ERR_NOT_FOUND) {
                /* No stale object from a previous incarnation. */
            } else if (del_ret == UBSM_ERR_IN_USING) {
                if (waited >= DRC_STALE_POOL_WAIT_SECONDS) {
                    OG_LOG_RUN_ERR("[DRC][UBSM-PROVIDER] old pool %s still in use after %us; "
                        "the surviving node has not released its mapping",
                        data_buf_name, (uint32)DRC_STALE_POOL_WAIT_SECONDS);
                    return OG_ERROR;
                }
                OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                    "[DRC][UBSM-PROVIDER] waiting for the survivor to release old pool %s (%us/%us)",
                    data_buf_name, waited, (uint32)DRC_STALE_POOL_WAIT_SECONDS);
                cm_sleep(1000);
                continue;
            } else {
                OG_LOG_RUN_ERR("[DRC][UBSM-PROVIDER] release old pool %s failed, ret=%d", data_buf_name, del_ret);
                return OG_ERROR;
            }
            ret = ubsmem_shmem_allocate_with_provider(&provider, data_buf_name,
                remote_sga->remote_total_pool_size, 0600,
                UBSM_FLAG_WR_DELAY_COMP | UBSM_FLAG_ONLY_IMPORT_NONCACHE);
            if (ret != UBSM_ERR_ALREADY_EXIST) {
                break;
            }
            if (waited >= DRC_STALE_POOL_WAIT_SECONDS) {
                OG_LOG_RUN_ERR("[DRC][UBSM-PROVIDER] data buffer %s still exists after cleanup (%us), "
                    "refuse reuse; INSTANCE_ID=%u host=%s size=%llu. "
                    "INSTANCE_ID already exists in the cluster, duplicate INSTANCE_ID; "
                    "or leftover GBP shm from a previous crash. "
                    "Check INSTANCE_ID configuration, destroy leftover GBP shm if needed, then restart.",
                    data_buf_name, (uint32)DRC_STALE_POOL_WAIT_SECONDS, node_id, provider.host_name,
                    remote_sga->remote_total_pool_size);
                return OG_ERROR;
            }
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[DRC][UBSM-PROVIDER] pool %s still held after cleanup (ret=%d); retrying (%us/%us)",
                data_buf_name, ret, waited, (uint32)DRC_STALE_POOL_WAIT_SECONDS);
            cm_sleep(1000);
        }
    } else {
        ret = ubsmem_shmem_allocate_with_provider(&provider, data_buf_name,
            remote_sga->remote_total_pool_size, 0600,
            UBSM_FLAG_WR_DELAY_COMP | UBSM_FLAG_ONLY_IMPORT_NONCACHE);
    }
    if (ret == UBSM_ERR_ALREADY_EXIST) {
        remote_sga->data_buf_fresh = OG_FALSE;
        OG_LOG_RUN_ERR("[DRC][UBSM-PROVIDER] data buffer %s already exist (ret=%d), refuse reuse; "
            "INSTANCE_ID=%u host=%s size=%llu. "
            "INSTANCE_ID already exists in the cluster, duplicate INSTANCE_ID; "
            "or leftover GBP shm from a previous crash. "
            "Check INSTANCE_ID configuration, destroy leftover GBP shm if needed, then restart.",
            data_buf_name, ret, node_id, provider.host_name, remote_sga->remote_total_pool_size);
        return OG_ERROR;
    } else if (ret != UBSM_OK) {
        OG_LOG_RUN_ERR("[DRC][UBSM-PROVIDER] data buffer %s allocate fail, ret: %d, node_id=%u, host=%s, size=%llu",
            data_buf_name, ret, node_id, provider.host_name, remote_sga->remote_total_pool_size);
        return ret;
    } else {
        remote_sga->data_buf_fresh = OG_TRUE;
        OG_LOG_RUN_INF("[DRC][UBSM-PROVIDER] data buffer %s allocated with provider, node_id=%u, host=%s, size=%llu",
            data_buf_name, node_id, provider.host_name, remote_sga->remote_total_pool_size);
    }

    /*
     * The rest of the mapping path resolves the pool again via
     * ubsmem_shmem_list_lookup. Verify visibility here so a provider pool that
     * is not listed fails with an explicit message instead of a later, vague
     * map/attach error.
     */
    {
        ubsmem_shmem_desc_t objects[2] = { 0 };
        uint32 count = 2;
        char verify_name[MAX_REGION_NAME_DESC_LENGTH] = { 0 };
        int lookup_ret = ubsmem_shmem_list_lookup(data_buf_name, objects, &count);
        if (lookup_ret == UBSM_OK && count > 0) {
            (void)strcpy_s(verify_name, sizeof(verify_name), objects[0].name);
        }
        if (lookup_ret != UBSM_OK || count == 0 || strcmp(verify_name, data_buf_name) != 0) {
            OG_LOG_RUN_ERR("[DRC][UBSM-PROVIDER] pool %s allocated but not resolvable by "
                           "ubsmem_shmem_list_lookup (resolved=%s); local mapping and peer discovery will fail",
                           data_buf_name, verify_name);
        }
    }

    ret = dtc_mmap_remote_data_buf(remote_sga, node_id);
    if (ret != UBSM_OK) {
        OG_LOG_RUN_ERR("[DRC]mmap remote data buf %s on node %u failed, ret: %d", data_buf_name, node_id, ret);
        return ret;
    }

    /* A newly created pool is zeroed. An existing pool kept for gbp_rc must not be wiped. */
    if (remote_sga->data_buf_fresh) {
        char *pool = remote_sga->remote_buf_addr[node_id];
        knl_panic_log(pool != NULL, "[DRC] fresh data buffer mapped addr is NULL, node_id=%u", node_id);
        knl_reset_large_memory(pool, remote_sga->remote_total_pool_size);
        OG_LOG_RUN_INF("[DRC] zeroed whole remote SGA pool addr=%p size=%llu", pool,
            remote_sga->remote_total_pool_size);
    }
    return OG_SUCCESS;
}

static status_t drc_set_remote_buffer(char **buf, char *remote_buf_addr, uint64 pool_size, uint64 size,
    uint64 *offset)
{
    char *barrier = NULL;
    uint64 next_offset = *offset + srv_calc_buf_size(size);

    if (next_offset > pool_size) {
        OG_LOG_RUN_ERR("[DRC-GBP] remote buffer allocation exceeds pool size %llu, need %llu, offset %llu, size %llu",
                       pool_size, next_offset, *offset, size);
        return OG_ERROR;
    }

    *buf = remote_buf_addr + *offset;
    barrier = remote_buf_addr + *offset + size;
    *offset = next_offset;

    MEMS_RETURN_IFERR(memset_s(barrier, SGA_BARRIER_SIZE, 0xFF, SGA_BARRIER_SIZE));
    return OG_SUCCESS;
}

static status_t drc_set_data_buf(remote_sga_t *remote_sga, remote_buf_context_t *buf_ctx)
{
    uint32 node_id = g_instance->kernel.id;
    uint32 data_buf_part_size = g_dtc->profile.remote_data_buf_part_size;
    char *temp_buf = NULL;
    uint64 offset = (OG_MAX_ALIGN_SIZE_4K - ((uint64)remote_sga->remote_buf_addr[node_id]) % OG_MAX_ALIGN_SIZE_4K);
    status_t ret;

    /* * allocate each data buffer part */
    ret = drc_set_remote_buffer(&remote_sga->data_buf, remote_sga->remote_buf_addr[node_id],
                                remote_sga->remote_total_pool_size, data_buf_part_size, &offset);
    if (ret != OG_SUCCESS) {
        return ret;
    }

    for (uint32 i = 1; i < buf_ctx->buf_set_count; i++) {
        ret = drc_set_remote_buffer(&temp_buf, remote_sga->remote_buf_addr[node_id],
                                    remote_sga->remote_total_pool_size, data_buf_part_size, &offset);
        if (ret != OG_SUCCESS) {
            return ret;
        }
    }
    if (offset > remote_sga->remote_buf_alloc_size) {
        OG_LOG_RUN_ERR("[DRC-GBP] remote data buf actual size %llu exceeds reserved data region %llu",
                       offset, remote_sga->remote_buf_alloc_size);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static void buf_init_list(buf_set_t *set)
{
    for (uint32 i = 0; i < LRU_LIST_TYPE_COUNT; i++) {
        set->list[i] = g_init_list_t;
        set->list[i].type = i;
    }
}

static void drc_init_remote_buf_struct(remote_sga_t *remote_sga, remote_buf_context_t *buf_ctx)
{
    uint32 page_size = g_dtc->kernel->attr.page_size;
    uint64 page_slot = gbp_page_slot_size(page_size);
    buf_set_t *set = NULL;
    uint64 offset;
    if (g_dtc->kernel->attr.enable_gbp) {
        drc_init_remote_lock(&g_ub_lock, &g_ub_lock_config, &g_ub_lock_creator);
    }

    for (uint32 i = 0; i < buf_ctx->buf_set_count; i++) {
        set = &buf_ctx->buf_set[i];
        set->lock = 0;
        set->size = g_dtc->profile.remote_data_buf_part_size;
        set->addr = remote_sga->data_buf + i * g_dtc->profile.remote_data_buf_part_align_size;
        cm_init_cond(&set->set_cond);
        set->capacity = gbp_calc_part_capacity(set->size, page_size);
        set->hwm = 0;
        knl_panic_log(set->capacity > 0, "[DRC-GBP] invalid capacity for buf_set %u size %llu", i, set->size);

        /* [ meta×N ] + pad + [ page|tail|pad ]×N + ctrls + buckets */
        set->meta_buf = set->addr;
        offset = CM_CALC_ALIGN((uint64)set->capacity * GBP_META_SIZE, GBP_SLOT_ALIGN);
        set->page_buf = set->addr + offset;
        knl_panic_log(((uint64)(uintptr_t)set->page_buf % GBP_SLOT_ALIGN) == 0,
            "[DRC-GBP] page_buf %p not %llu-aligned", set->page_buf, GBP_SLOT_ALIGN);

        offset += (uint64)set->capacity * page_slot;
        set->ctrls = (buf_ctrl_t *)(set->addr + offset);
        offset += (uint64)set->capacity * sizeof(buf_ctrl_t);
        set->buckets = (buf_bucket_t *)(set->addr + offset);
        set->bucket_num = BUCKET_TIMES * set->capacity;
        knl_panic_log(offset + (uint64)set->bucket_num * sizeof(buf_bucket_t) <= set->size,
            "[DRC-GBP] layout overflow set %u offset %llu size %llu capacity %u", i, offset, set->size, set->capacity);

        OG_LOG_RUN_INF("[DRC-GBP] buf_set %u capacity %u meta_buf %p page_buf %p page_slot %llu", i, set->capacity,
            set->meta_buf, set->page_buf, page_slot);

        /* The named pool can survive a normal process exit. Reset the old bindings as
         * well as the buckets before this incarnation starts allocating from hwm=0. */
        if (g_instance->kernel.attr.enable_gbp_rc) {
            knl_reset_large_memory((char *)set->ctrls, (uint64)set->capacity * sizeof(buf_ctrl_t));
            knl_reset_large_memory(set->meta_buf, (uint64)set->capacity * GBP_META_SIZE);
        }

        for (uint32 j = 0; j < set->capacity; j++) {
            remote_page_info_t *page_info = gbp_meta_at(set, j);
            page_head_t *page = gbp_page_at(set, j, page_size);
            gbp_ckpt_set_state(page_info, 0);
            /* UINT32_MAX + invalid page is unpublished garbage (e.g. uncleared 0xFF); reset before reuse. */
            if (page_info->generation == UINT32_MAX && gbp_slot_page_is_invalid(page_info)) {
                page_info->generation = 0;
            }
            if (g_dtc->kernel->attr.enable_gbp) {
                uint64 lock_match_start = (uint64)((char *)g_ub_lock + i * set->capacity * UB_RW_LOCK_SIZE);
                page_info->lock_ptr = (uint64)((char *)lock_match_start + j * UB_RW_LOCK_SIZE);
                ub_rw_lock_create((ub_rw_lock_t *)(page_info->lock_ptr), &g_ub_lock_config, &g_ub_lock_creator);
                //OG_LOG_RUN_INF("[DRC-GBP-LOCK] page %u, meta %p, page %p, lock addr: %p", j, (void *)page_info,
                //    (void *)page, (void *)page_info->lock_ptr);
            }
            knl_panic_log(((uint64)(uintptr_t)page % GBP_SLOT_ALIGN) == 0,
                "[DRC-GBP] page[%u] %p not %llu-aligned", j, page, GBP_SLOT_ALIGN);
        }

        knl_reset_large_memory((char *)set->buckets, (uint64)sizeof(buf_bucket_t) * set->bucket_num);
        buf_init_list(set);
    }

    cm_init_thread_lock(&buf_ctx->buf_mutex);

    return;
}

/* Shared resolver body: the base layout walk over the mapped pool. */
static status_t gbp_resolve_from_meta_off_impl(char *pool_base, uint64 meta_off, remote_page_info_t **meta_out,
    page_head_t **page_out)
{
    uint32 page_size;
    uint64 page_slot;
    uint64 part_size;
    uint64 part_align;
    uint32 set_count;
    uint32 capacity;
    uint64 head_pad;
    char *data_buf;
    uint32 i;

    if (pool_base == NULL || meta_out == NULL || page_out == NULL) {
        return OG_ERROR;
    }

    page_size = g_dtc->kernel->attr.page_size;
    page_slot = gbp_page_slot_size(page_size);
    part_size = g_dtc->profile.remote_data_buf_part_size;
    part_align = g_dtc->profile.remote_data_buf_part_align_size;
    set_count = DRC_RES_CTX->buf_ctx.buf_set_count;
    if (set_count == 0) {
        set_count = g_dtc->profile.remote_buf_pool_num;
    }
    capacity = DRC_RES_CTX->buf_ctx.buf_set[0].capacity;
    if (capacity == 0) {
        capacity = gbp_calc_part_capacity(part_size, page_size);
    }
    if (capacity == 0 || set_count == 0 || part_align == 0) {
        OG_LOG_RUN_ERR("[DRC-GBP] resolve meta_off failed, capacity=%u set_count=%u part_align=%llu", capacity,
            set_count, part_align);
        return OG_ERROR;
    }

    head_pad = OG_MAX_ALIGN_SIZE_4K - ((uint64)(uintptr_t)pool_base % OG_MAX_ALIGN_SIZE_4K);
    data_buf = pool_base + head_pad;

    for (i = 0; i < set_count; i++) {
        char *meta_base = data_buf + (uint64)i * part_align;
        uint64 meta_begin = (uint64)(meta_base - pool_base);
        uint64 meta_bytes = (uint64)capacity * GBP_META_SIZE;
        uint64 meta_end = meta_begin + meta_bytes;
        char *page_base;
        uint32 slot;

        if (meta_off < meta_begin || meta_off >= meta_end) {
            continue;
        }
        if ((meta_off - meta_begin) % GBP_META_SIZE != 0) {
            OG_LOG_RUN_ERR("[DRC-GBP] meta_off %llu not aligned to meta size in part %u", meta_off, i);
            return OG_ERROR;
        }
        slot = (uint32)((meta_off - meta_begin) / GBP_META_SIZE);
        page_base = (char *)(uintptr_t)CM_CALC_ALIGN((uint64)(uintptr_t)(meta_base + meta_bytes), GBP_SLOT_ALIGN);
        *meta_out = (remote_page_info_t *)(meta_base + (uint64)slot * GBP_META_SIZE);
        *page_out = (page_head_t *)(page_base + (uint64)slot * page_slot);
        return OG_SUCCESS;
    }

    OG_LOG_RUN_ERR("[DRC-GBP] meta_off %llu not in any meta region, pool_base %p; "
                   "possible cause: remote_pool_num mismatch or stale GBP residue",
                   meta_off, pool_base);
    return OG_ERROR;
}

status_t gbp_resolve_from_meta_off(char *pool_base, uint64 meta_off, remote_page_info_t **meta_out,
    page_head_t **page_out)
{
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        /* Switch-off path: the base resolver, without the recovery guards. */
        return gbp_resolve_from_meta_off_impl(pool_base, meta_off, meta_out, page_out);
    }
    uint32 home = dtc_ub_address_node(pool_base);
    if (home < DTC_UB_POOL_NODES && !dtc_ub_map_allowed(home)) {
        return DTC_GBP_RETRY;
    }
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    return gbp_resolve_from_meta_off_impl(pool_base, meta_off, meta_out, page_out);
}

status_t gbp_meta_from_page_any(page_head_t *page, uint8 *home, remote_page_info_t **meta_out)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    if (page == NULL || home == NULL || meta_out == NULL) {
        return OG_ERROR;
    }
    remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
    char *local_base = sga->remote_buf_addr[g_dtc->kernel->id];
    uint64 stride = gbp_page_slot_size(g_dtc->kernel->attr.page_size);
    for (uint32 node = 0; node < g_dtc->profile.node_count; node++) {
        char *base = sga->remote_buf_addr[node];
        if (base == NULL || !sga->map_success[node]) {
            continue;
        }
        for (uint32 part = 0; part < DRC_GBP_BUF_CTX->buf_set_count; part++) {
            buf_set_t *set = &DRC_GBP_BUF_CTX->buf_set[part];
            uintptr_t begin = (uintptr_t)(base + (set->page_buf - local_base));
            uintptr_t addr = (uintptr_t)page;
            if (addr >= begin && addr - begin < (uint64)set->capacity * stride && (addr - begin) % stride == 0) {
                *home = (uint8)node;
                *meta_out = (remote_page_info_t *)(base + (set->meta_buf - local_base) +
                    ((addr - begin) / stride) * GBP_META_SIZE);
                return OG_SUCCESS;
            }
        }
    }
    return OG_ERROR;
}

status_t gbp_meta_from_page_local(page_head_t *page, remote_page_info_t **meta_out)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    uint32 page_size = g_dtc->kernel->attr.page_size;
    uint64 page_slot = gbp_page_slot_size(page_size);
    remote_buf_context_t *ctx = &DRC_RES_CTX->buf_ctx;
    uint32 i;

    if (page == NULL || meta_out == NULL) {
        return OG_ERROR;
    }

    for (i = 0; i < ctx->buf_set_count; i++) {
        buf_set_t *set = &ctx->buf_set[i];
        char *begin;
        char *end;
        uint64 delta;
        uint32 slot;

        if (set->page_buf == NULL || set->meta_buf == NULL || set->capacity == 0) {
            continue;
        }
        begin = set->page_buf;
        end = begin + (uint64)set->capacity * page_slot;
        if ((char *)page < begin || (char *)page >= end) {
            continue;
        }
        delta = (uint64)((char *)page - begin);
        if (delta % page_slot != 0) {
            OG_LOG_RUN_ERR("[DRC-GBP] page %p not aligned to page_slot in set %u", page, i);
            return OG_ERROR;
        }
        slot = (uint32)(delta / page_slot);
        *meta_out = gbp_meta_at(set, slot);
        return OG_SUCCESS;
    }

    OG_LOG_RUN_ERR("[DRC-GBP] page %p not in local GBP page region", page);
    return OG_ERROR;
}

status_t gbp_page_from_meta_local(remote_page_info_t *meta, page_head_t **page_out)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    uint32 page_size = g_dtc->kernel->attr.page_size;
    remote_buf_context_t *ctx = &DRC_RES_CTX->buf_ctx;
    uint32 i;

    if (meta == NULL || page_out == NULL) {
        return OG_ERROR;
    }

    for (i = 0; i < ctx->buf_set_count; i++) {
        buf_set_t *set = &ctx->buf_set[i];
        char *begin;
        char *end;
        uint64 delta;
        uint32 slot;

        if (set->meta_buf == NULL || set->page_buf == NULL || set->capacity == 0) {
            continue;
        }
        begin = set->meta_buf;
        end = begin + (uint64)set->capacity * GBP_META_SIZE;
        if ((char *)meta < begin || (char *)meta >= end) {
            continue;
        }
        delta = (uint64)((char *)meta - begin);
        if (delta % GBP_META_SIZE != 0) {
            OG_LOG_RUN_ERR("[DRC-GBP] meta %p not aligned in set %u", meta, i);
            return OG_ERROR;
        }
        slot = (uint32)(delta / GBP_META_SIZE);
        *page_out = gbp_page_at(set, slot, page_size);
        return OG_SUCCESS;
    }

    OG_LOG_RUN_ERR("[DRC-GBP] meta %p not in local GBP meta region", meta);
    return OG_ERROR;
}

status_t drc_init_remote_buffer()
{
    drc_res_ctx_t *ogx = DRC_RES_CTX;
    status_t ret = drc_alloc_mmap_remote_buffer_pool(&ogx->remote_sga);
    if (ret != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DRC]alloc mmap remote buffer pool fail,return error:%u", ret);
        return ret;
    }
    dtc_ub_set_gbp_rc(g_instance->kernel.attr.enable_gbp_rc);
    ub_rw_lock_set_gbp_rc(g_instance->kernel.attr.enable_gbp_rc);
    if (g_instance->kernel.attr.enable_gbp_rc) {
        OG_RETURN_IFERR(dtc_gbp_pool_init_guard(ogx->remote_sga.remote_buf_addr[g_instance->kernel.id]));
    }

    (void)drc_calc_remote_data_buf_size(&ogx->remote_sga, &ogx->buf_ctx);
    ret = drc_check_remote_lock_capacity(&ogx->remote_sga, &ogx->buf_ctx);
    if (ret != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DRC]remote lock capacity check fail, return error:%u", ret);
        return ret;
    }
    ret = drc_check_remote_pool_layout(&ogx->remote_sga);
    if (ret != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DRC]remote pool layout check fail, return error:%u", ret);
        return ret;
    }
    ret = drc_set_data_buf(&ogx->remote_sga, &ogx->buf_ctx);
    if (ret != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DRC]set remote data buf fail, return error:%u", ret);
        return ret;
    }
    drc_init_remote_buf_struct(&ogx->remote_sga, &ogx->buf_ctx);
    if (g_instance->kernel.attr.enable_gbp_rc) {
        dtc_gbp_pool_publish_layout(ogx->remote_sga.remote_buf_addr[g_instance->kernel.id]);
    }

    uint32 node_id = g_instance->kernel.id;
    uint64 node_flush_lsn_offset = drc_get_node_flush_lsn_offset(&ogx->remote_sga);
    uint64 shmem_scn_offset = drc_get_shmem_scn_offset(&ogx->remote_sga);
    uint64 gbp_scn_size = drc_get_gbp_shmem_scn_size();

    ogx->remote_sga.node_flush_lsn = ogx->remote_sga.remote_buf_addr[node_id] + node_flush_lsn_offset;
    if (gbp_scn_size != 0) {
        ogx->remote_sga.shmem_scn = ogx->remote_sga.remote_buf_addr[node_id] + shmem_scn_offset;
        ogx->remote_sga.remote_pool_reserve_offset = shmem_scn_offset + gbp_scn_size;
        if (((uint64)ogx->remote_sga.shmem_scn % SHMEM_SCN_SLOT_ALIGN) != 0) {
            OG_LOG_RUN_ERR("[DRC] shmem_scn addr %p is not %u-byte aligned", ogx->remote_sga.shmem_scn,
                (uint32)SHMEM_SCN_SLOT_ALIGN);
            return OG_ERROR;
        }
        /* SCN slot lives in remote SGA; zero local slot before shmem_scn_init binds it. */
        knl_reset_large_memory(ogx->remote_sga.shmem_scn, gbp_scn_size);
    } else {
        ogx->remote_sga.shmem_scn = NULL;
        ogx->remote_sga.remote_pool_reserve_offset = shmem_scn_offset;
        OG_LOG_RUN_INF("[DRC] GBP shmem_scn size is 0, skip GBP scn slot");
    }

    if (ogx->remote_sga.node_flush_lsn != NULL) {
        knl_reset_large_memory(ogx->remote_sga.node_flush_lsn, sizeof(atomic_t) * 2);
        uint32 self_id = g_instance->kernel.id;
        uint64 my_timeline_id = g_instance->kernel.db.ctrl.core.instance_timeline_id[self_id];
        drc_set_node_timeline_id(&ogx->remote_sga, my_timeline_id);
    }

    /* SCN slot lives in remote SGA; zero local slot before shmem_scn_init binds it. */
    if (ogx->remote_sga.shmem_scn != NULL) {
        knl_reset_large_memory(ogx->remote_sga.shmem_scn, DRC_SHMEM_SCN_SIZE);
    }

    if (g_instance->kernel.attr.enable_gbp) {
        ret = dtc_txn_hot_region_init(&ogx->remote_sga);
        if (ret != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DRC] txn hot region init fail, return error:%u", ret);
            return ret;
        }
    }

    /* Publish ready only after every region visible to a peer is initialized. */
    if (g_instance->kernel.attr.enable_gbp_rc) {
        OG_RETURN_IFERR(dtc_ub_pool_initialize(&ogx->remote_sga,
            ogx->remote_sga.object_names[g_instance->kernel.id]));
    }

    /* ---- UB SGA layout summary ---- */
    {
        remote_sga_t *sga = &ogx->remote_sga;
        uint32 page_size = g_dtc->kernel->attr.page_size;
        uint64 page_slot = gbp_page_slot_size(page_size);
        uint32 total_pages = 0;
        for (uint32 i = 0; i < ogx->buf_ctx.buf_set_count; i++) {
            total_pages += ogx->buf_ctx.buf_set[i].capacity;
        }
        OG_LOG_RUN_INF("[UB-SGA-LAYOUT] total_pool_size=%llu", sga->remote_total_pool_size);
        OG_LOG_RUN_INF("[UB-SGA-LAYOUT] data_buf: count=%u, slot_size=%llu(meta=%llu + page_slot=%llu + "
            "ctrl=%llu + bucket=%llu×%u), total_size=%llu",
            total_pages, (uint64)(GBP_META_SIZE + page_slot + sizeof(buf_ctrl_t) +
            (uint64)BUCKET_TIMES * sizeof(buf_bucket_t)),
            (uint64)GBP_META_SIZE, page_slot, (uint64)sizeof(buf_ctrl_t),
            (uint64)sizeof(buf_bucket_t), (uint32)BUCKET_TIMES, sga->remote_buf_alloc_size);
        OG_LOG_RUN_INF("[UB-SGA-LAYOUT] dist_que: count=1, total_size=%llu", (uint64)DRC_DIST_QUE_SIZE);
        OG_LOG_RUN_INF("[UB-SGA-LAYOUT] dist_lock: count=%u, slot_size=%u, total_size=%llu",
            total_pages, (uint32)UB_RW_LOCK_SIZE, sga->remote_lock_alloc_size);
        OG_LOG_RUN_INF("[UB-SGA-LAYOUT] flush_lsn: total_size=%llu, offset=%llu",
            (uint64)DRC_NODE_FLUSH_LSN_SIZE, node_flush_lsn_offset);
        OG_LOG_RUN_INF("[UB-SGA-LAYOUT] shmem_scn: slot_size=%llu, region_size=%llu, offset=%llu, addr=%p",
            (uint64)SHMEM_SCN_SIZE, (uint64)DRC_SHMEM_SCN_SIZE, shmem_scn_offset, sga->shmem_scn);
        if (g_instance->kernel.attr.enable_gbp && sga->txn_hot_region_size > 0) {
            uint32 segs = g_instance->kernel.attr.undo_segments;
            uint32 prefix = (uint32)(sizeof(dtc_txn_hot_hdr_t) +
                CM_CALC_ALIGN((uint64)segs * sizeof(atomic_t), 64));
            uint32 hot_cap = (uint32)(sga->txn_hot_region_size > prefix ?
                (sga->txn_hot_region_size - prefix) / sizeof(dtc_txn_hot_t) : 0);
            OG_LOG_RUN_INF("[UB-SGA-LAYOUT] txn_hot: layout_ver=%u, count=%u, slot_size=%llu, "
                "header_size=%llu, prefix_size=%u, ow_scn_segs=%u, total_size=%llu, offset=%llu",
                DTC_TXN_HOT_LAYOUT_VER, hot_cap, (uint64)sizeof(dtc_txn_hot_t),
                (uint64)sizeof(dtc_txn_hot_hdr_t), prefix, segs,
                sga->txn_hot_region_size, sga->txn_hot_offset);
        }
        OG_LOG_RUN_INF("[UB-SGA-LAYOUT] used=%llu, remain=%llu",
            sga->remote_pool_reserve_offset,
            sga->remote_total_pool_size > sga->remote_pool_reserve_offset ?
            sga->remote_total_pool_size - sga->remote_pool_reserve_offset : 0);
    }

    /* Test-only: no-op unless OGRAC_UB_FAULT_CMD is set; only meaningful while
     * the process-crash recovery switch is on. */
    if (g_instance->kernel.attr.enable_gbp_rc) {
        dtc_ub_fault_harness_start();
    }

    return OG_SUCCESS;
}

void broadcast_remote_buf_allocated()
{
    mes_remote_buf_mmap_bcast_t bcast;
    uint64 success_inst;
    mes_init_send_head(&bcast.head, MES_CMD_BROADCAST_REMOTE_BUF_MMAP, sizeof(mes_remote_buf_mmap_bcast_t),
                       OG_INVALID_ID32, g_dtc->profile.inst_id, OG_INVALID_ID8, 0, OG_INVALID_ID16);
    bcast.node_id = g_dtc->profile.inst_id;

    mes_broadcast(0, MES_BROADCAST_ALL_INST, &bcast, &success_inst);
}

void drc_process_remote_buf_mmap(void *sess, mes_message_t *msg)
{
    drc_res_ctx_t *ogx = DRC_RES_CTX;

    if (sizeof(mes_remote_buf_mmap_bcast_t) != msg->head->size) {
        OG_LOG_RUN_ERR("[DRC]recv remote buf mmap bcast msg length not match, recv %u", msg->head->size);
        mes_release_message_buf(msg->buffer);
        return;
    }

    mes_remote_buf_mmap_bcast_t *bcast = (mes_remote_buf_mmap_bcast_t *)msg->buffer;
    uint32 node_id = bcast->node_id;
    if (msg->head->src_inst >= OG_MAX_INSTANCES) {
        mes_release_message_buf(msg->buffer);
        OG_LOG_RUN_ERR("[DRC]Do not process remote buf mmap broadcast, because src_inst is invalid: %u",
                       msg->head->src_inst);
        return;
    }
    mes_release_message_buf(msg->buffer);
    OG_LOG_RUN_WAR("[DRC-GBP]drc_process_remote_buf_mmap, node id %u", node_id);
    (void)dtc_mmap_remote_data_buf(&ogx->remote_sga, node_id);
}

#define GBP_READONLY_WAIT_MAX_TIMES 1000
/*
 * The reload leader may be blocked in dtc_gbp_wait_peer_flush_lsn() for up to
 * peer_flush_lsn_timeout_ms when the page's xlog owner dies.  A follower must
 * stay retryable for at least that long plus the CMS failure-detection margin;
 * otherwise it can time out before the leader clears the reload flag and turn a
 * recoverable peer failure into a fatal page-read error.
 */
#define GBP_RELOAD_WAIT_EXTRA_MS    3000
#define GBP_RELOAD_WAIT_MAX_MS      60000
/* Default spin bound, used while _ENABLE_GBP_RC is FALSE. */
#define GBP_RELOAD_WAIT_MAX_TIMES   10000

static buf_bucket_t *dtc_buf_get_bucket(knl_session_t *session, buf_ctrl_t *ctrl)
{
    buf_set_t *set = &session->kernel->buf_ctx.buf_set[ctrl->buf_pool_id];

    return BUF_GET_BUCKET(set, ctrl->bucket_id);
}

static bool32 dtc_buf_gbp_reload_try_begin(knl_session_t *session, buf_ctrl_t *ctrl)
{
    buf_bucket_t *bucket = dtc_buf_get_bucket(session, ctrl);

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    if (ctrl->gbp_reload_in_progress) {
        cm_spin_unlock(&bucket->lock);
        return OG_FALSE;
    }
    ctrl->gbp_reload_in_progress = 1;
    ctrl->gbp_reload_sid = session->id;
    cm_spin_unlock(&bucket->lock);
    return OG_TRUE;
}

typedef enum {
    GBP_RELOAD_DECIDE_LEADER = 0,
    GBP_RELOAD_DECIDE_NONE,
    GBP_RELOAD_DECIDE_NEED_WAIT,
    GBP_RELOAD_DECIDE_FOREIGN_PENDING,
} gbp_reload_decide_t;

static void dtc_buf_gbp_log_lsn_mismatch_diag(knl_session_t *session, buf_ctrl_t *ctrl,
    remote_page_info_t *shmem_page_meta, uint64 head_lsn, uint64 tail_lsn, const char *phase,
    latch_mode_t mode, bool32 skip_shmem_s_lock, bool32 readonly)
{
    uint64 lock_ptr;
    int32 atomic_state = 0;
    int32 x_owner_node = -1;
    int32 write_waiters = 0;
    int32 owner_tid = -1;
    int32 lock_readonly = 0;
    int32 readonly_owner_node = -1;
    int32 readonly_owner_tid = -1;
    uint64 ckpt_state;
    page_head_t *remote_page = ctrl->shmem_page_addr;
    uint32 diag_home = dtc_gbp_sf_addr_home(shmem_page_meta);

    if (shmem_page_meta == NULL) {
        return;
    }
    if (diag_home < DTC_UB_POOL_NODES && dtc_gbp_sf_is_down(diag_home)) {
        OG_LOG_RUN_ERR("[GBP-SF][%u-%u][%s]: head(%llu) tail(%llu) home=%u is down; diagnostic dump skipped",
            ctrl->page_id.file, ctrl->page_id.page, phase, head_lsn, tail_lsn, diag_home);
        return;
    }
    lock_ptr = shmem_page_meta->lock_ptr;
    ckpt_state = gbp_ckpt_get_state(shmem_page_meta);

    drc_gbp_lock_info_debug_snapshot(lock_ptr, &atomic_state, &x_owner_node, &write_waiters, &owner_tid,
        &lock_readonly, &readonly_owner_node, &readonly_owner_tid);
    OG_LOG_RUN_ERR("[DTC-GBP-LSN-MISMATCH][%u-%u][%s]: head(%llu) tail(%llu) local_lsn(%llu) "
        "local_pcn(%u) remote_pcn(%u) remote_tail_pcn(%u) mode:%u skip_shmem_s_lock:%d readonly:%d "
        "gbp_lock_mode:%u s_ref:%d ww_ref:%d store_pending:%u reload:%u reload_sid:%u reload_gen:%u "
        "remote[%u-%u] claimed_owner:%u ref_num:%u touch:%u ckpt_marked:%u ckpt_state_lsn:%llu ckpt_state:%llu "
        "lock_ptr:%llu lock_state:%d x_owner:%d ww:%d owner_tid:%d lock_readonly:%d ro_owner:%d ro_tid:%d "
        "sid:%u tid:%d",
        ctrl->page_id.file, ctrl->page_id.page, phase, head_lsn, tail_lsn, (uint64)ctrl->page->lsn,
        (uint32)ctrl->page->pcn, (uint32)remote_page->pcn, (uint32)PAGE_TAIL(remote_page)->pcn,
        (uint32)mode, (int32)skip_shmem_s_lock, (int32)readonly, (uint32)ctrl->gbp_lock_mode,
        (int32)cm_atomic32_get(&ctrl->gbp_lock_local.s_ref),
        (int32)cm_atomic32_get(&ctrl->gbp_lock_local.ww_ref), (uint32)ctrl->gbp_store_pending,
        (uint32)ctrl->gbp_reload_in_progress, (uint32)ctrl->gbp_reload_sid, ctrl->gbp_reload_generation,
        (uint32)shmem_page_meta->file_id, shmem_page_meta->page_id, (uint32)shmem_page_meta->claimed_owner,
        (uint32)shmem_page_meta->ref_num, (uint32)shmem_page_meta->touch_number,
        (uint32)gbp_ckpt_state_is_marked(ckpt_state), (uint64)gbp_ckpt_state_lsn(ckpt_state), ckpt_state,
        lock_ptr, atomic_state, x_owner_node, write_waiters, owner_tid, lock_readonly, readonly_owner_node,
        readonly_owner_tid, session->id, (int32)cm_get_current_thread_id());
}

status_t dtc_buf_gbp_wait_reload_done(knl_session_t *session, buf_ctrl_t *ctrl);

/*
 * Under bucket lock: compare remote/local LSN and set reload flag atomically,
 * so no other session can pass reload wait between LSN check and try_begin.
 */
static gbp_reload_decide_t dtc_buf_gbp_reload_decide(knl_session_t *session, buf_ctrl_t *ctrl,
    uint64 remote_head_lsn, bool32 *is_load)
{
    buf_bucket_t *bucket = dtc_buf_get_bucket(session, ctrl);

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    /* A local atomic operation has not published this image yet. Its page LSN
     * can be reset by formatting, so the older GBP image must not replace it. */
    if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) && ctrl->gbp_store_pending) {
        if (ctrl->gbp_store_owner_sid != (uint16)session->id) {
            /* Another session owns the unpublished image in this shared ctrl.
             * Reloading would discard its changes; proceeding would use a body
             * whose lineage is not ours.  Let the caller yield and retry after
             * the owner publishes. */
            *is_load = OG_FALSE;
            cm_spin_unlock(&bucket->lock);
            return GBP_RELOAD_DECIDE_FOREIGN_PENDING;
        }
        *is_load = OG_FALSE;
        cm_spin_unlock(&bucket->lock);
        return GBP_RELOAD_DECIDE_NONE;
    }
    if (ctrl->gbp_reload_in_progress) {
        if (ctrl->gbp_reload_sid == session->id) {
            *is_load = OG_TRUE;
            cm_spin_unlock(&bucket->lock);
            return GBP_RELOAD_DECIDE_LEADER;
        }
        cm_spin_unlock(&bucket->lock);
        return GBP_RELOAD_DECIDE_NEED_WAIT;
    }

    /*
     * A LOAD_FAILED ctrl has no usable local body even when its page header
     * happens to carry the same LSN as the shared image.  It must copy the
     * shared body once; otherwise check_local_page reports no load, finish
     * never enters the GBP copy path, and the read retries forever.
     */
    if (remote_head_lsn > ctrl->page->lsn ||
        (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) && ctrl->load_status == (uint8)BUF_LOAD_FAILED)) {
        *is_load = OG_TRUE;
        ctrl->gbp_reload_in_progress = 1;
        ctrl->gbp_reload_sid = session->id;
        cm_spin_unlock(&bucket->lock);
        return GBP_RELOAD_DECIDE_LEADER;
    }

    *is_load = OG_FALSE;
    cm_spin_unlock(&bucket->lock);
    return GBP_RELOAD_DECIDE_NONE;
}

/*
 * Switch-off body of the reload decision: the master reads without the
 * server-fault guards.  Kept as a separate function so the hot GBP-hit path
 * does not pay for the guard scopes when _ENABLE_GBP_RC is off.
 */
static status_t dtc_buf_gbp_reload_decide_or_wait_base(knl_session_t *session, buf_ctrl_t *ctrl,
    remote_page_info_t *shmem_page_meta, bool32 *is_load)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    status_t ret;

    for (;;) {
        uint64 remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
        uint64 remote_tail_lsn = *gbp_tail_ptr_from_page(ctrl->shmem_page_addr, DEFAULT_PAGE_SIZE(session));
        gbp_reload_decide_t decide;

        if (remote_head_lsn != remote_tail_lsn) {
            OG_LOG_RUN_ERR("[DTC-GBP-CHECK][%u-%u]: head/tail lsn mismatch, head lsn(%llu), tail lsn(%llu)",
                ctrl->page_id.file, ctrl->page_id.page, remote_head_lsn, remote_tail_lsn);
            dtc_buf_gbp_log_lsn_mismatch_diag(session, ctrl, shmem_page_meta, remote_head_lsn, remote_tail_lsn,
                "reload_decide", ctrl->gbp_lock_mode, OG_FALSE,
                ub_rw_lock_get_readonly((ub_rw_lock_t *)(uintptr_t)shmem_page_meta->lock_ptr));
            return (SECUREC_LIKELY(!dtc_gbp_rc_enabled()) ||
                dtc_buf_session_owns_gbp_store_fence(session, ctrl)) ? OG_ERROR : DTC_GBP_RETRY;
        }

        decide = dtc_buf_gbp_reload_decide(session, ctrl, remote_head_lsn, is_load);
        if (decide != GBP_RELOAD_DECIDE_NEED_WAIT) {
            return OG_SUCCESS;
        }

        ret = dtc_buf_gbp_wait_reload_done(session, ctrl);
        if (ret != OG_SUCCESS) {
            return ret;
        }
    }
}

static status_t dtc_buf_gbp_reload_decide_or_wait_rc(knl_session_t *session, buf_ctrl_t *ctrl,
    remote_page_info_t *shmem_page_meta, bool32 *is_load)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    status_t ret;
    page_head_t *shmem_page_addr = ctrl->shmem_page_addr;
    if (shmem_page_meta == NULL || shmem_page_addr == NULL ||
        ctrl->shmem_page_meta != shmem_page_meta || ctrl->shmem_page_addr != shmem_page_addr) {
        return DTC_GBP_RETRY;
    }

    for (;;) {
        uint64 remote_head_lsn = 0;
        uint64 remote_tail_lsn = 0;
        uint32 decide_home = dtc_gbp_sf_addr_home(shmem_page_meta);
        bool32 decide_guarded = (bool32)(dtc_gbp_sf_enabled() && decide_home < DTC_UB_POOL_NODES &&
            decide_home != (uint32)DCS_SELF_INSTID(session));
        gbp_reload_decide_t decide;

        if (decide_home < DTC_UB_POOL_NODES && dtc_gbp_sf_is_down(decide_home)) {
            return DTC_GBP_RETRY;
        }
        {
            bool32 decide_fault = OG_FALSE;
            cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
            if (decide_guarded) {
                guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                    CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
                if (guard == NULL) {
                    decide_fault = OG_TRUE;
                } else if (sigsetjmp(guard->jb, 1) != 0) {
                    cm_ub_guard_leave();
                    guard = NULL;
                    decide_fault = OG_TRUE;
                }
            }
            if (decide_fault) {
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(decide_home, "GBP reload decide SIGBUS");
                return DTC_GBP_RETRY;
            }
            remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
        }
        {
            bool32 tail_fault = OG_FALSE;
            cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
            if (decide_guarded) {
                guard = cm_ub_guard_enter(CM_UB_PAGE_LO(shmem_page_addr),
                    CM_UB_PAGE_HI((uintptr_t)shmem_page_addr + DEFAULT_PAGE_SIZE(session) - 1));
                if (guard == NULL) {
                    tail_fault = OG_TRUE;
                } else if (sigsetjmp(guard->jb, 1) != 0) {
                    cm_ub_guard_leave();
                    guard = NULL;
                    tail_fault = OG_TRUE;
                }
            }
            if (tail_fault) {
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(decide_home, "GBP reload tail SIGBUS");
                return DTC_GBP_RETRY;
            }
            remote_tail_lsn = *gbp_tail_ptr_from_page(shmem_page_addr, DEFAULT_PAGE_SIZE(session));
        }

        if (remote_head_lsn != remote_tail_lsn) {
            OG_LOG_RUN_ERR("[DTC-GBP-CHECK][%u-%u]: head/tail lsn mismatch, head lsn(%llu), tail lsn(%llu)",
                ctrl->page_id.file, ctrl->page_id.page, remote_head_lsn, remote_tail_lsn);
            dtc_buf_gbp_log_lsn_mismatch_diag(session, ctrl, shmem_page_meta, remote_head_lsn, remote_tail_lsn,
                "reload_decide", ctrl->gbp_lock_mode, OG_FALSE,
                ub_rw_lock_get_readonly((ub_rw_lock_t *)(uintptr_t)shmem_page_meta->lock_ptr));
            return (SECUREC_LIKELY(!dtc_gbp_rc_enabled()) ||
                dtc_buf_session_owns_gbp_store_fence(session, ctrl)) ? OG_ERROR : DTC_GBP_RETRY;
        }

        decide = dtc_buf_gbp_reload_decide(session, ctrl, remote_head_lsn, is_load);
        if (decide == GBP_RELOAD_DECIDE_FOREIGN_PENDING) {
            OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[GBP-RELOAD-FOREIGN-PENDING][%u-%u] owner=%u self=%u remote=%llu local=%llu",
                ctrl->page_id.file, ctrl->page_id.page, (uint32)ctrl->gbp_store_owner_sid,
                (uint32)session->id, remote_head_lsn, (uint64)ctrl->page->lsn);
            return DTC_GBP_RETRY;
        }
        if (decide != GBP_RELOAD_DECIDE_NEED_WAIT) {
            return OG_SUCCESS;
        }

        ret = dtc_buf_gbp_wait_reload_done(session, ctrl);
        if (ret != OG_SUCCESS) {
            return ret;
        }
    }
}

static status_t dtc_buf_gbp_reload_decide_or_wait(knl_session_t *session, buf_ctrl_t *ctrl,
    remote_page_info_t *shmem_page_meta, bool32 *is_load)
{
    if (SECUREC_LIKELY(!session->kernel->attr.enable_gbp_rc)) {
        return dtc_buf_gbp_reload_decide_or_wait_base(session, ctrl, shmem_page_meta, is_load);
    }
    return dtc_buf_gbp_reload_decide_or_wait_rc(session, ctrl, shmem_page_meta, is_load);
}

static void dtc_buf_gbp_reload_end(knl_session_t *session, buf_ctrl_t *ctrl, bool32 success)
{
    buf_bucket_t *bucket = dtc_buf_get_bucket(session, ctrl);

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    if (success) {
        ctrl->gbp_reload_generation++;
    }
    ctrl->gbp_reload_in_progress = 0;
    ctrl->gbp_reload_sid = OG_INVALID_ID16;
    cm_spin_unlock(&bucket->lock);
}

status_t dtc_buf_gbp_wait_reload_done(knl_session_t *session, buf_ctrl_t *ctrl)
{
    if (!ctrl->gbp_reload_in_progress || dtc_buf_gbp_reload_owned_by_session(session, ctrl)) {
        return OG_SUCCESS;
    }

    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        /* Switch-off path: bounded spin/sleep and a fatal timeout. */
        uint32 times = 0;

        while (ctrl->gbp_reload_in_progress) {
            times++;
            if (times % 500 == 0) {
                OG_LOG_DEBUG_INF("[DTC-GBP-CHECK-WAIT-RELOAD][%u-%u]: waiting reload, times %u, gen %u, tid:%d",
                    ctrl->page_id.file, ctrl->page_id.page, times, ctrl->gbp_reload_generation,
                    (int32)cm_get_current_thread_id());
            }
            if (SECUREC_UNLIKELY(times > GBP_RELOAD_WAIT_MAX_TIMES)) {
                OG_LOG_RUN_ERR("[DTC-GBP-CHECK-WAIT-RELOAD][%u-%u]: wait reload timeout, gen %u, tid:%d",
                    ctrl->page_id.file, ctrl->page_id.page, ctrl->gbp_reload_generation,
                    (int32)cm_get_current_thread_id());
                return OG_ERROR;
            }
            if (times % 50 == 0) {
                cm_sleep(1);
            } else {
                cm_spin_sleep();
            }
        }
        return OG_SUCCESS;
    }

    /*
     * gbp_reload_end() clears the flag and the leader sid together.  A flag
     * with no leader cannot be completed by anyone (e.g., the leader faulted
     * out mid-reload); leaving it set makes every reader wait forever.  Drop
     * the orphaned reload and retry through the normal load path.
     */
    if (ctrl->gbp_reload_sid == OG_INVALID_ID16) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[DTC-GBP][%u-%u]: clear orphaned gbp reload (in_progress=%u sid=%u)",
            ctrl->page_id.file, ctrl->page_id.page, (uint32)ctrl->gbp_reload_in_progress,
            (uint32)ctrl->gbp_reload_sid);
        dtc_buf_gbp_reload_end(session, ctrl, OG_FALSE);
        return DTC_GBP_RETRY;
    }

    remote_page_info_t *wait_meta = ctrl->shmem_page_meta;
    uint32 wait_home = dtc_gbp_sf_addr_home(wait_meta);
    uint16 wait_owner = OG_INVALID_ID16;
    if (wait_meta != NULL) {
        bool32 guarded = (bool32)(dtc_gbp_sf_enabled() && wait_home < DTC_UB_POOL_NODES &&
            wait_home != (uint32)DCS_SELF_INSTID(session));
        bool32 fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (wait_home < DTC_UB_POOL_NODES && dtc_ub_pool_is_down(wait_home)) {
            return DTC_GBP_RETRY;
        }
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(wait_meta),
                CM_UB_OBJ_HI(wait_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                return DTC_GBP_RETRY;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                fault = OG_TRUE;
            }
        }
        if (fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(wait_home, "GBP reload wait SIGBUS");
            return DTC_GBP_RETRY;
        }
        wait_owner = wait_meta->xlog_owner_node;
    }

    /*
     * The leader can legitimately spend up to peer_flush_lsn_timeout_ms in
     * dtc_gbp_wait_peer_flush_lsn() when the page's log owner dies.  If this
     * follower gave up earlier, buf_enter_page() would ABORT the whole process
     * during the window before CMS publishes the failure.  Wait long enough for
     * the leader to finish/timed out, and always return DTC_GBP_RETRY on expiry
     * so the page access is retried behind reform instead of becoming fatal.
     */
    uint64 timeout_ms = (uint64)g_instance->kernel.attr.peer_flush_lsn_timeout_ms + GBP_RELOAD_WAIT_EXTRA_MS;
    if (timeout_ms < 1000) {
        timeout_ms = 1000;
    }
    if (timeout_ms > GBP_RELOAD_WAIT_MAX_MS) {
        timeout_ms = GBP_RELOAD_WAIT_MAX_MS;
    }

    date_t wait_start = cm_monotonic_now();
    uint64 last_log_ms = 0;

    while (ctrl->gbp_reload_in_progress) {
        uint64 elapsed_ms = (uint64)((cm_monotonic_now() - wait_start) / 1000);
        uint16 peer = wait_owner;

        if (SECUREC_UNLIKELY(elapsed_ms >= timeout_ms)) {
            return DTC_GBP_RETRY;
        }

        /*
         * Once recovery/reform is visible, the reload owner is no longer the
         * authority for this page.  Return to dtc_read_page() so the recovery
         * path can provide a validated page instead of waiting for the leader.
         */
        if (RC_REFORM_IN_PROGRESS || dtc_gbp_recovery_active()) {
            return DTC_GBP_RETRY;
        }

        /*
         * The leader may be blocked on a peer that CMS has already removed from
         * the cluster view.  Do not keep waiting for a reload that cannot make
         * progress; retry through the normal reform/recovery path.
         */
        if (peer < OG_MAX_INSTANCES && peer != DCS_SELF_INSTID(session)) {
            cluster_view_t view;
            rc_get_cluster_view(&view, OG_FALSE);
            if (!rc_bitmap64_exist(&view.bitmap, peer)) {
                return DTC_GBP_RETRY;
            }
        }

        if (elapsed_ms >= last_log_ms + 1000) {
            last_log_ms = elapsed_ms;
        }
        cm_sleep(1);
    }

    return OG_SUCCESS;
}

static status_t dtc_buf_wait_readonly_clear(knl_session_t *session, ub_rw_lock_t *lock, page_id_t page_id)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    uint32 times = 0;
    bool32 gbp_stats = GBP_STATS_ENABLED(session);
    date_t wait_start = gbp_stats ? cm_monotonic_now() : 0;
    bool32 rc_on = SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc);
    uint32 ro_home = rc_on ? dtc_gbp_sf_addr_home(lock) : DTC_UB_POOL_NODES;
    bool32 ro_guarded = (bool32)(rc_on && dtc_gbp_sf_enabled() && ro_home < DTC_UB_POOL_NODES &&
        ro_home != (uint32)DCS_SELF_INSTID(session));

    if (rc_on && ro_home < DTC_UB_POOL_NODES && dtc_ub_pool_is_down(ro_home)) {
        return DTC_GBP_RETRY;
    }
    for (;;) {
        bool32 readonly = OG_FALSE;
        bool32 ro_fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (ro_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(lock), CM_UB_OBJ_HI(lock, UB_RW_LOCK_SIZE));
            if (guard == NULL) {
                ro_fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                ro_fault = OG_TRUE;
            }
        }
        if (ro_fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(ro_home, "GBP readonly wait SIGBUS");
            return DTC_GBP_RETRY;
        }
        readonly = ub_rw_lock_get_readonly(lock);
        if (!readonly) {
            break;
        }
        times++;
        if (SECUREC_UNLIKELY(times > GBP_READONLY_WAIT_MAX_TIMES)) {
            OG_LOG_RUN_ERR("[DTC-GBP-COPY][%u-%u] wait readonly clear timeout", page_id.file, page_id.page);
            if (gbp_stats) {
                uint64 wait_us = (uint64)(cm_monotonic_now() - wait_start);
                session->ub_req_readonly_wait_us += wait_us;
                session->stat->ub_reload_from_gbp_readonly_wait_count++;
                session->stat->ub_reload_from_gbp_readonly_wait_time += wait_us;
            }
            return OG_ERROR;
        }
        if (times % 50 == 0) {
            cm_sleep(1);
        }
    }

    if (gbp_stats && times > 0) {
        uint64 wait_us = (uint64)(cm_monotonic_now() - wait_start);
        session->ub_req_readonly_wait_us += wait_us;
        session->stat->ub_reload_from_gbp_readonly_wait_count++;
        session->stat->ub_reload_from_gbp_readonly_wait_time += wait_us;
    }

    return OG_SUCCESS;
}

static inline void dtc_buf_stat_gbp_raw_copy(knl_session_t *session, uint64 copy_us)
{
    if (!GBP_STATS_ENABLED(session)) {
        return;
    }
    session->stat->ub_reload_from_gbp_copy_buf_count++;
    session->stat->ub_reload_from_gbp_copy_buf_time += copy_us;
}

/*
 * Switch-on guarded page copy.  Kept in its own non-inlined function so the
 * inline hot path carries no sigsetjmp and stays inlinable when
 * _ENABLE_GBP_RC is off.
 */
static __attribute__((noinline)) status_t dcs_copy_page_to_temp_guarded(knl_session_t *session, char *temp_page,
    char *page, uint32 page_size, errno_t *copy_err)
{
    uint32 copy_home = dtc_gbp_sf_addr_home(page);
    bool32 guarded = (bool32)(copy_home < DTC_UB_POOL_NODES &&
        copy_home != (uint32)DCS_SELF_INSTID(session));
    cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;

    if (copy_home < DTC_UB_POOL_NODES && dtc_gbp_sf_is_down(copy_home)) {
        return DTC_GBP_HOME_DOWN;
    }
    if (guarded) {
        guard = cm_ub_guard_enter(CM_UB_PAGE_LO(page), CM_UB_PAGE_HI((uintptr_t)page + page_size - 1));
        if (guard == NULL) {
            return DTC_GBP_GUARD_UNAVAILABLE;
        }
        if (sigsetjmp(guard->jb, 1) != 0) {
            cm_ub_guard_leave();
            guard = NULL;
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(copy_home, "GBP page copy SIGBUS");
            return DTC_GBP_RETRY;
        }
    }
    *copy_err = memcpy_s(temp_page, page_size, page, page_size);
    return OG_SUCCESS;
}

static inline status_t dcs_copy_page_to_temp(knl_session_t *session, buf_ctrl_t *ctrl, char *temp_page,
    uint64 lock_offset)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    char *page = (char *)ctrl->shmem_page_addr;
    uint32 page_size = DEFAULT_PAGE_SIZE(session);
    errno_t err;
    bool32 gbp_stats = GBP_STATS_ENABLED(session);
    date_t copy_start = 0;

    if (temp_page == NULL || page == NULL || page_size == 0) {
        OG_LOG_RUN_ERR("[DTC-GBP-COPY][%u-%u] invalid copy args, temp_page=%p, shmem_page_addr=%p, page_size=%u",
            ctrl->page_id.file, ctrl->page_id.page, temp_page, page, page_size);
        return OG_ERROR;
    }

    /* Raw GBP memcpy only (exclude PCN check / readonly wait / commit). */
    if (gbp_stats) {
        copy_start = cm_monotonic_now();
    }
    if (SECUREC_LIKELY(!session->kernel->attr.enable_gbp_rc)) {
        /* Switch-off path: the master raw copy, no guards. */
        err = memcpy_s(temp_page, page_size, page, page_size);
    } else {
        status_t copy_status = dcs_copy_page_to_temp_guarded(session, temp_page, page, page_size, &err);
        if (copy_status != OG_SUCCESS) {
            return copy_status;
        }
    }
    if (gbp_stats) {
        dtc_buf_stat_gbp_raw_copy(session, (uint64)(cm_monotonic_now() - copy_start));
    }
    if (err != EOK) {
        OG_LOG_RUN_ERR("[DTC-GBP-COPY][%u-%u] memcpy_s from shmem failed, err=%d, temp_page=%p, shmem_page_addr=%p",
            ctrl->page_id.file, ctrl->page_id.page, (int32)err, temp_page, page);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t dtc_gbp_commit_temp_page(knl_session_t *session, buf_ctrl_t *ctrl, char *temp_page)
{
    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled())) {
        /* Switch-off path: a plain body replacement under the bucket lock. */
        uint32 page_size = DEFAULT_PAGE_SIZE(session);
        buf_bucket_t *bucket = dtc_buf_get_bucket(session, ctrl);
        errno_t err;

        cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
        err = memcpy_s(ctrl->page, page_size, temp_page, page_size);
        knl_securec_check(err);
        cm_spin_unlock(&bucket->lock);
        return OG_SUCCESS;
    }
    remote_page_info_t *entry_meta = ctrl->shmem_page_meta;
    uint16 version_owner;
    uint64 version_timeline;
    uint32 version_home;
    bool32 version_guarded;
    status_t ret;

    if (entry_meta != NULL && dtc_gbp_sf_addr_down(entry_meta)) {
        uint32 entry_home = dtc_gbp_sf_addr_home(entry_meta);
        (void)dtc_gbp_sf_detach_ctrl(session, ctrl, entry_home, "temp page entry");
        return DTC_GBP_RETRY;
    }
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    uint32 page_size = DEFAULT_PAGE_SIZE(session);
    buf_bucket_t *bucket = dtc_buf_get_bucket(session, ctrl);
    errno_t err;

    /* Do not replace a survivor's recoverable dirty image with an unflushed peer
     * version, even on an S read. Wait outside the bucket spinlock and before any
     * page/provenance bytes change. Failed admission leaves the previous image intact. */
    if (dtc_gbp_recovery_try_local_image(session, ctrl)) {
        /* The covered LBP image is already the best available base; installing the
         * shared version would reintroduce the suffix beyond the aborted node's WAL. */
        return OG_SUCCESS;
    }
    ret = dtc_gbp_wait_peer_flush_lsn(session, ctrl, ((page_head_t *)temp_page)->lsn);
    if (ret != OG_SUCCESS) {
        return ret;
    }

    /*
     * Read the shared provenance BEFORE taking the bucket spinlock: the peer
     * pool can fault at any time and a longjmp must never cross a held
     * spinlock.  The version fields describe the same shared image that the
     * following copy publishes, and the seqlock makes a torn observation
     * detectable by checkpoint readers.
     */
    entry_meta = ctrl->shmem_page_meta;
    if (entry_meta == NULL) {
        return DTC_GBP_RETRY;
    }
    version_home = dtc_gbp_sf_addr_home(entry_meta);
    version_guarded = (bool32)(version_home < DTC_UB_POOL_NODES &&
        version_home != (uint32)DCS_SELF_INSTID(session));
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (version_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(entry_meta),
                CM_UB_OBJ_HI(entry_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                return DTC_GBP_GUARD_UNAVAILABLE;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(version_home, "temp page provenance SIGBUS");
                (void)dtc_gbp_sf_detach_ctrl(session, ctrl, version_home, "temp page provenance");
                return DTC_GBP_RETRY;
            }
        }
        version_owner = entry_meta->xlog_owner_node;
        version_timeline = remote_page_info_get_timeline_id(entry_meta);
    }

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    /* Recheck at the actual replacement point as well as at admission. */
    if (SECUREC_UNLIKELY(ctrl->gbp_store_pending)) {
        cm_spin_unlock(&bucket->lock);
        return DTC_GBP_RETRY;
    }
    /* Seqlock: the sequence is odd while the page body is being replaced, so a
     * checkpoint copy that overlaps this install detects the tear (or a body
     * that no longer matches the version fields) instead of publishing it. */
    (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
    err = memcpy_s(ctrl->page, page_size, temp_page, page_size);
    knl_securec_check(err);
    ctrl->gbp_version_owner = version_owner;
    ctrl->gbp_version_timeline = version_timeline;
    ctrl->gbp_version_lsn = ctrl->page->lsn;
    ctrl->gbp_version_valid = OG_TRUE;
    (void)cm_atomic32_add(&ctrl->gbp_version_seq, 1);
    cm_spin_unlock(&bucket->lock);

    return OG_SUCCESS;
}

void dtc_buf_free_gbp_copy_temp(knl_session_t *session)
{
    if (session == NULL || session->gbp_copy_temp == NULL) {
        return;
    }

    numa_free(session->gbp_copy_temp, session->gbp_copy_temp_size);
    session->gbp_copy_temp = NULL;
    session->gbp_copy_temp_size = 0;
    session->gbp_copy_temp_phys_numa = -1;
}

/* Allocate once on session, reuse for subsequent GBP -> local copies. */
static status_t dtc_buf_ensure_gbp_copy_temp(knl_session_t *session, uint32 page_size, int phys_numa)
{
    if (session->gbp_copy_temp != NULL && session->gbp_copy_temp_size >= page_size &&
        session->gbp_copy_temp_phys_numa == phys_numa) {
        return OG_SUCCESS;
    }

    dtc_buf_free_gbp_copy_temp(session);

    session->gbp_copy_temp = (char *)numa_alloc_onnode(page_size, phys_numa);
    if (session->gbp_copy_temp == NULL) {
        OG_LOG_RUN_ERR("[DTC-GBP-COPY] numa_alloc_onnode(%d) failed, size:%u, sid:%u",
            phys_numa, page_size, session->id);
        return OG_ERROR;
    }

    session->gbp_copy_temp_size = page_size;
    session->gbp_copy_temp_phys_numa = phys_numa;
    return OG_SUCCESS;
}

/*
 * Validate the publication LSNs before replacing ctrl->page.  The 8KB page
 * body and the meta/tail LSNs are separate stores; a mismatch means the
 * shared image is not a complete publication.  Normal readers retry without
 * touching the local buffer; the store-session re-entry keeps the old fatal
 * behaviour.  The caller still holds S/X, so the values should stay stable.
 */
static status_t dtc_buf_gbp_check_lsn_before_commit(knl_session_t *session, buf_ctrl_t *ctrl,
    bool32 owns_store_fence, const char *phase)
{
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    uint32 lsn_home = dtc_gbp_sf_addr_home(shmem_page_meta);
    bool32 lsn_guarded = (bool32)(lsn_home < DTC_UB_POOL_NODES &&
        lsn_home != (uint32)DCS_SELF_INSTID(session));
    uint64 remote_head_lsn = 0;
    uint64 remote_tail_lsn = 0;

    (void)phase;
    if (lsn_home < DTC_UB_POOL_NODES && dtc_gbp_sf_is_down(lsn_home)) {
        return DTC_GBP_RETRY;
    }
    {
        bool32 lsn_fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (lsn_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                lsn_fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                lsn_fault = OG_TRUE;
            }
        }
        if (!lsn_fault) {
            remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
        } else {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(lsn_home, "GBP lsn check SIGBUS");
            return DTC_GBP_RETRY;
        }
    }
    {
        bool32 tail_fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (lsn_guarded) {
            guard = cm_ub_guard_enter(CM_UB_PAGE_LO(ctrl->shmem_page_addr),
                CM_UB_PAGE_HI((uintptr_t)ctrl->shmem_page_addr + DEFAULT_PAGE_SIZE(session) - 1));
            if (guard == NULL) {
                tail_fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                tail_fault = OG_TRUE;
            }
        }
        if (!tail_fault) {
            remote_tail_lsn = *gbp_tail_ptr_from_page(ctrl->shmem_page_addr, DEFAULT_PAGE_SIZE(session));
        } else {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(lsn_home, "GBP lsn tail SIGBUS");
            return DTC_GBP_RETRY;
        }
    }

    if (remote_head_lsn == remote_tail_lsn) {
        return OG_SUCCESS;
    }

    return owns_store_fence ? OG_ERROR : DTC_GBP_RETRY;
}

/*
 * Copy page from GBP shmem into a temp buffer first; validate PCN on temp page,
 * then commit to ctrl->page atomically under bucket lock.
 * Temp buffer is session-owned and allocated on phys_numa.
 */
static status_t dtc_buf_copy_from_gbp_shmem(knl_session_t *session, buf_ctrl_t *ctrl, uint64 lock_offset, int phys_numa)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    ub_rw_lock_t *lock = (ub_rw_lock_t *)(uintptr_t)lock_offset;
    status_t ret;
    uint32 page_size = DEFAULT_PAGE_SIZE(session);
    page_head_t *temp_page;
    bool32 owns_store_fence;

    if (dtc_buf_ensure_gbp_copy_temp(session, page_size, phys_numa) != OG_SUCCESS) {
        return OG_ERROR;
    }
    temp_page = (page_head_t *)session->gbp_copy_temp;
    owns_store_fence = dtc_buf_session_owns_gbp_store_fence(session, ctrl);

    ret = dcs_copy_page_to_temp(session, ctrl, (char *)temp_page, lock_offset);
    if (ret != OG_SUCCESS) {
        return ret;
    }
    if (CHECK_PAGE_PCN(temp_page)) {
        if (SECUREC_UNLIKELY(dtc_gbp_rc_enabled())) {
            ret = dtc_buf_gbp_check_lsn_before_commit(session, ctrl, owns_store_fence, "copy_before_commit");
            if (ret != OG_SUCCESS) {
                return ret;
            }
        }
        return dtc_gbp_commit_temp_page(session, ctrl, (char *)temp_page);
    }

    /*
     * A normal reader must never wait for the fence while holding S: the
     * store path needs S to drain before it can acquire X and finish the
     * publication.  Drop the S reference (the caller unholds on error) and
     * retry the whole page access; the retry path re-checks the fence and
     * the page PCN before accepting the image.
     */
    if (SECUREC_UNLIKELY(dtc_gbp_rc_enabled()) && !owns_store_fence) {
        return DTC_GBP_RETRY;
    }

    /*
     * Store-session re-entry (skip_shmem_s_lock): the session owns the fence
     * and the page may still contain its pending local modification.  Keep the
     * existing wait/recopy behaviour here; the dedicated "do not reload over
     * pending local changes" fix is tracked separately.
     */
    {
        bool32 rc_on = SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc);
        uint32 ro_home = rc_on ? dtc_gbp_sf_addr_home(lock) : DTC_UB_POOL_NODES;
        bool32 guarded = (bool32)(rc_on && dtc_gbp_sf_enabled() && ro_home < DTC_UB_POOL_NODES &&
            ro_home != (uint32)DCS_SELF_INSTID(session));
        bool32 fault = OG_FALSE;
        bool32 readonly = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;

        if (rc_on && ro_home < DTC_UB_POOL_NODES && dtc_ub_pool_is_down(ro_home)) {
            return DTC_GBP_RETRY;
        }
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(lock), CM_UB_OBJ_HI(lock, UB_RW_LOCK_SIZE));
            if (guard == NULL) {
                fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                fault = OG_TRUE;
            }
        }
        if (fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(ro_home, "GBP copy readonly SIGBUS");
            return DTC_GBP_RETRY;
        }
        readonly = ub_rw_lock_get_readonly(lock);
        if (!readonly) {
            return OG_ERROR;
        }
    }

    ret = dtc_buf_wait_readonly_clear(session, lock, ctrl->page_id);
    if (ret != OG_SUCCESS) {
        return ret;
    }

    ret = dcs_copy_page_to_temp(session, ctrl, (char *)temp_page, lock_offset);
    if (ret != OG_SUCCESS) {
        return ret;
    }
    if (!CHECK_PAGE_PCN(temp_page)) {
        OG_LOG_RUN_ERR("[DTC-GBP-COPY][%u-%u] page pcn still mismatch after readonly clear, head pcn:%u, tail pcn:%u",
            ctrl->page_id.file, ctrl->page_id.page, (uint32)temp_page->pcn, (uint32)PAGE_TAIL(temp_page)->pcn);
        return OG_ERROR;
    }

    if (SECUREC_UNLIKELY(dtc_gbp_rc_enabled())) {
        ret = dtc_buf_gbp_check_lsn_before_commit(session, ctrl, owns_store_fence, "copy_after_wait");
        if (ret != OG_SUCCESS) {
            return ret;
        }
    }

    return dtc_gbp_commit_temp_page(session, ctrl, (char *)temp_page);
}

void dtc_buf_gbp_hold(buf_ctrl_t *ctrl, latch_mode_t mode)
{
    ctrl->gbp_lock_mode = (uint8)mode;
}

static void dtc_buf_gbp_local_unhold(buf_ctrl_t *ctrl, latch_mode_t mode)
{
    if (mode == LATCH_MODE_S && cm_atomic32_get(&ctrl->gbp_lock_local.s_ref) > 0) {
        (void)cm_atomic32_add(&ctrl->gbp_lock_local.s_ref, -1);
    } else if (mode != LATCH_MODE_S && cm_atomic32_get(&ctrl->gbp_lock_local.ww_ref) > 0) {
        (void)cm_atomic32_add(&ctrl->gbp_lock_local.ww_ref, -1);
    }
    ctrl->gbp_lock_mode = DRC_LOCK_NULL;
}

static status_t dtc_buf_gbp_unhold_rc(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode)
{
    remote_page_info_t *entry_meta = ctrl->shmem_page_meta;
    bool32 rc_on = session->kernel->attr.enable_gbp_rc;
    uint32 home = SECUREC_UNLIKELY(rc_on) ? dtc_gbp_sf_addr_home(entry_meta) : DTC_UB_POOL_NODES;
    bool32 guarded = (bool32)(SECUREC_UNLIKELY(rc_on) && dtc_gbp_sf_enabled() && home < DTC_UB_POOL_NODES &&
        home != (uint32)DCS_SELF_INSTID(session));
    uint64 lock_ptr = 0;
    ub_rw_lock_t *lock;
    ub_location_t lock_location;
    int ret;
    const char *lock_type;

    if (SECUREC_UNLIKELY(rc_on) && entry_meta != NULL && home < DTC_UB_POOL_NODES &&
        dtc_ub_pool_is_down(home)) {
        /* The remote lock word is unreachable; release only this node's local
         * bookkeeping and let cleanup detach the binding. */
        dtc_buf_gbp_local_unhold(ctrl, mode);
        OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[GBP-SF] local-only unhold page=%u-%u home=%u mode=%u s_ref=%d ww_ref=%d",
            ctrl->page_id.file, ctrl->page_id.page, home, (uint32)mode,
            (int32)cm_atomic32_get(&ctrl->gbp_lock_local.s_ref),
            (int32)cm_atomic32_get(&ctrl->gbp_lock_local.ww_ref));
        return OG_SUCCESS;
    }
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    if (entry_meta == NULL) {
        return OG_SUCCESS;
    }
    if (guarded && !cm_ub_guard_available()) {
        dtc_buf_gbp_local_unhold(ctrl, mode);
        OG_LOG_RUN_WAR("[GBP-SF] unhold page=%u-%u: no guard frame, local-only", ctrl->page_id.file,
            ctrl->page_id.page);
        return OG_SUCCESS;
    }
    {
        bool32 meta_fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(entry_meta),
                CM_UB_OBJ_HI(entry_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                meta_fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                meta_fault = OG_TRUE;
            }
        }
        if (meta_fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(home, "GBP unhold meta SIGBUS");
            dtc_buf_gbp_local_unhold(ctrl, mode);
            return OG_SUCCESS;
        }
        lock_ptr = entry_meta->lock_ptr;
    }
    if (lock_ptr == 0) {
        return OG_SUCCESS;
    }

    lock = (ub_rw_lock_t *)(uintptr_t)lock_ptr;
    lock_location = ub_make_location((uint8)DCS_SELF_INSTID(session));
    {
        bool32 lock_fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO((const void *)(uintptr_t)lock_ptr),
                CM_UB_OBJ_HI((const void *)(uintptr_t)lock_ptr, UB_RW_LOCK_SIZE));
            if (guard == NULL) {
                lock_fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                lock_fault = OG_TRUE;
            }
        }
        if (lock_fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(home, "GBP unhold SIGBUS");
            dtc_buf_gbp_local_unhold(ctrl, mode);
            return OG_SUCCESS;
        }
        if (mode == LATCH_MODE_S) {
            ret = ub_rw_lock_s_unlock_local(lock, NULL, &lock_location, &ctrl->gbp_lock_local);
            lock_type = "shared";
        } else {
            ret = ub_rw_lock_x_unlock(lock, NULL, &lock_location);
            lock_type = "exlcusive";
        }
    }

    if (ret != UB_LOCK_SUCCESS) {
        OG_LOG_RUN_ERR("[DRC-GBP-LOCK] Failed to release %s lock for page (%u-%u):%d", lock_type, ctrl->page_id.file,
                       ctrl->page_id.page, ret);
        return OG_ERROR;
    }

    ctrl->gbp_lock_mode = DRC_LOCK_NULL;
    return OG_SUCCESS;
}

/*
 * Switch-off body: the master GBP unlock, with no guard windows.
 */
status_t dtc_buf_gbp_unhold_base(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    ub_rw_lock_t *lock;
    ub_location_t lock_location;
    int ret;
    const char *lock_type;

    if (shmem_page_meta == NULL) {
        return OG_SUCCESS;
    }

    lock = (ub_rw_lock_t *)(uintptr_t)shmem_page_meta->lock_ptr;
    if (lock == NULL) {
        return OG_SUCCESS;
    }

    lock_location = ub_make_location((uint8)DCS_SELF_INSTID(session));

    if (mode == LATCH_MODE_S) {
        ret = ub_rw_lock_s_unlock_local(lock, NULL, &lock_location, &ctrl->gbp_lock_local);
        lock_type = "shared";
    } else {
        ret = ub_rw_lock_x_unlock(lock, NULL, &lock_location);
        lock_type = "exlcusive";
    }

    if (ret != UB_LOCK_SUCCESS) {
        OG_LOG_RUN_ERR("[DRC-GBP-LOCK] Failed to release %s lock for page (%u-%u):%d", lock_type, ctrl->page_id.file,
                       ctrl->page_id.page, ret);
        return OG_ERROR;
    }

    ctrl->gbp_lock_mode = DRC_LOCK_NULL;
    return OG_SUCCESS;
}

status_t dtc_buf_gbp_unhold(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode)
{
    if (SECUREC_LIKELY(!session->kernel->attr.enable_gbp_rc)) {
        return dtc_buf_gbp_unhold_base(session, ctrl, mode);
    }
    return dtc_buf_gbp_unhold_rc(session, ctrl, mode);
}

static uint32 dtc_buf_gbp_release_session_s_locks(knl_session_t *session, buf_ctrl_t *ctrl, uint32 *saved_indices,
    uint32 max_saved)
{
    uint32 saved_count = 0;

    for (uint32 i = 0; i < session->page_stack.depth; i++) {
        if (session->page_stack.pages[i] != ctrl) {
            continue;
        }
        if (session->page_stack.gbp_lock_modes[i] != LATCH_MODE_S) {
            continue;
        }
        if (saved_count < max_saved) {
            saved_indices[saved_count] = i;
        }
        saved_count++;
        (void)dtc_buf_gbp_unhold(session, ctrl, LATCH_MODE_S);
        session->page_stack.gbp_lock_modes[i] = DRC_LOCK_NULL;
    }
    return saved_count;
}

static void dtc_buf_gbp_restore_session_s_locks(knl_session_t *session, buf_ctrl_t *ctrl, uint64 lock_offset,
    const uint32 *saved_indices, uint32 saved_count)
{
    DTC_UB_SCOPE_OR_RETURN();
    ub_rw_lock_t *lock = (ub_rw_lock_t *)(uintptr_t)lock_offset;
    ub_location_t lock_location = ub_make_location((uint8)DCS_SELF_INSTID(session));

    if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) &&
        dtc_gbp_sf_addr_down((const void *)(uintptr_t)lock_offset)) {
        return;
    }

    for (uint32 j = 0; j < saved_count; j++) {
        uint32 i = saved_indices[j];

        if (session->page_stack.gbp_lock_modes[i] != DRC_LOCK_NULL) {
            continue;
        }
        if (ub_rw_lock_s_lock_local(lock, NULL, &lock_location, &ctrl->gbp_lock_local) != UB_LOCK_SUCCESS) {
            OG_LOG_RUN_ERR("[DTC-GBP-CHECK][%u-%u] failed to restore S lock after X upgrade rollback",
                ctrl->page_id.file, ctrl->page_id.page);
            continue;
        }
        session->page_stack.gbp_lock_modes[i] = LATCH_MODE_S;
        dtc_buf_gbp_hold(ctrl, LATCH_MODE_S);
    }
}

bool32 dtc_buf_session_owns_gbp_store_fence(knl_session_t *session, buf_ctrl_t *ctrl)
{
    if (!ctrl->gbp_store_pending) {
        return OG_FALSE;
    }
    if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) &&
        ctrl->gbp_store_owner_sid != (uint16)session->id) {
        return OG_FALSE;
    }

    for (uint32 i = 0; i < session->changed_count; i++) {
        if (session->changed_pages[i] == ctrl) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static void dtc_buf_gbp_abort_x_after_upgrade(knl_session_t *session, buf_ctrl_t *ctrl, uint64 lock_offset,
    bool32 x_already_held, bool32 did_s_upgrade, const uint32 *saved_indices, uint32 saved_count)
{
    if (!x_already_held &&
        !(SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc) &&
          dtc_gbp_sf_addr_down((const void *)(uintptr_t)lock_offset))) {
        (void)drc_gbp_distribute_unlock(session, lock_offset, ctrl->page_id, LATCH_MODE_X);
    }
    if (did_s_upgrade) {
        dtc_buf_gbp_restore_session_s_locks(session, ctrl, lock_offset, saved_indices, saved_count);
    }
}

/*
 * Release this check's shared/exclusive reference before asking the caller to
 * retry.  A retryable page inconsistency must not leave an S reference behind,
 * otherwise the publisher cannot acquire X to complete the store.
 */
static status_t dtc_buf_gbp_retry_after_check(knl_session_t *session, buf_ctrl_t *ctrl, uint64 lock_offset,
    latch_mode_t mode, bool32 x_already_held, bool32 did_s_upgrade, const uint32 *s_upgraded,
    uint32 s_upgraded_count, bool32 skip_shmem_s_lock)
{
    if (mode == LATCH_MODE_X) {
        dtc_buf_gbp_abort_x_after_upgrade(session, ctrl, lock_offset, x_already_held, did_s_upgrade, s_upgraded,
            s_upgraded_count);
    } else if (!skip_shmem_s_lock) {
        status_t ret = dtc_buf_gbp_unhold(session, ctrl, mode);
        if (ret != OG_SUCCESS) {
            return ret;
        }
    }
    return DTC_GBP_RETRY;
}

bool32 dtc_buf_gbp_should_unlock_on_leave(knl_session_t *session, buf_ctrl_t *ctrl, uint32 stack_idx,
    latch_mode_t mode)
{
    if (mode != LATCH_MODE_X) {
        return OG_TRUE;
    }

    /*
     * UB X lock is reentrant per thread. Only the outermost X stack frame should x_unlock;
     * inner reenter frames skip unlock to match a single gbp_lock_local.s_ref increment.
     */
    for (uint32 i = 0; i < stack_idx; i++) {
        if (session->page_stack.pages[i] == ctrl && session->page_stack.gbp_lock_modes[i] == LATCH_MODE_X) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

static bool32 dtc_buf_gbp_slot_still_this_hot_page(buf_ctrl_t *ctrl)
{
    remote_page_info_t *meta = ctrl->shmem_page_meta;

    /*
     * Eviction bumps generation and invalidates page id under the slot X lock.
     * Do not require is_hot / claimed_owner here: owner-copy and same-page reserve
     * briefly clear those while gen+page still match; a pre-lock false negative would
     * clear local mapping and break hot migration/access (hard rule 1).
     */
    if (meta == NULL || ctrl->shmem_page_addr == NULL) {
        return OG_FALSE;
    }
    /* Legacy slots keep generation 0. Equal generations, including 0, are still this page. */
    if (meta->generation != ctrl->gbp_slot_generation) {
        return OG_FALSE;
    }
    if (meta->file_id != ctrl->page_id.file || meta->page_id != ctrl->page_id.page) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

static status_t dtc_buf_clear_stale_gbp_mapping(knl_session_t *session, buf_ctrl_t *ctrl)
{
    ckpt_context_t *ckpt = &session->kernel->ckpt_ctx;

    if (ctrl->transfer_status != BUF_TRANS_NONE || ctrl->gbp_store_pending || ctrl->gbp_reload_in_progress ||
        cm_atomic32_get(&ctrl->gbp_lock_local.s_ref) != 0 ||
        cm_atomic32_get(&ctrl->gbp_lock_local.ww_ref) != 0) {
        return OG_ERROR;
    }
    if (ctrl->in_ckpt) {
        bool32 dirty = (bool32)(ctrl->is_dirty || ctrl->is_remote_dirty);
        if (dirty) {
            if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc)) {
                OG_LOG_DEBUG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                    "[GBP-DROP-STALE-MAP][%u-%u] pop dirty local_lsn=%llu gen=%u in_ckpt=%u",
                    ctrl->page_id.file, ctrl->page_id.page,
                    ctrl->page == NULL ? 0 : (uint64)ctrl->page->lsn, ctrl->gbp_slot_generation,
                    (uint32)ctrl->in_ckpt);
            }
        }
        if (ckpt->batch_end == ctrl) {
            ckpt->batch_end = ctrl->ckpt_prev;
        }
        ckpt_pop_page(session, ckpt, ctrl);
    }
    ctrl->is_dirty = 0;
    ctrl->is_remote_dirty = 0;
    if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc)) {
        /* The dropped image belonged to the stale peer incarnation; the EDP
         * marker must go with it, otherwise the follow-up disk load trips
         * buf_load_page's "!(is_edp || is_dirty)" assertion.  With the switch
         * off keep the master state exactly as it was. */
        ctrl->is_edp = 0;
        ctrl->edp_map = 0;
    }
    ctrl->shmem_page_meta = NULL;
    ctrl->shmem_page_addr = NULL;
    ctrl->gbp_slot_generation = 0;
    ctrl->is_in_gbp = OG_FALSE;
    ctrl->is_hot = OG_FALSE;
    ctrl->lock_mode = DRC_LOCK_NULL;
    ctrl->force_request = 1;
    if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc)) {
        /* BUF_LOAD_FAILED serializes the follow-up DCS re-bind: only one
         * reader can turn FAILED into NEED_LOAD and enter the remote request
         * path; the other readers wait in buf_latch_ctrl(). */
        ctrl->load_status = (uint8)BUF_LOAD_FAILED;
    } else if (ctrl->load_status == (uint8)BUF_NEED_LOAD_FROM_GBP) {
        ctrl->load_status = (uint8)BUF_LOAD_FAILED;
    }
    return OG_SUCCESS;
}

/*
 * A ctrl can outlive the UB mapping its GBP binding pointed into.  After a
 * peer crash and rejoin the stale address resolves to no locally mapped pool;
 * the UB guard cannot be armed for it, so any metadata dereference faults as an
 * unrecoverable SIGSEGV instead of a recoverable SIGBUS.  Verify the binding is
 * backed by a currently mapped pool range before reading through it.
 */
static bool32 dtc_buf_gbp_meta_reachable(remote_page_info_t *meta)
{
    remote_sga_t *rsga = &DRC_RES_CTX->remote_sga;
    uint32 home;

    if (meta == NULL) {
        return OG_FALSE;
    }
    /* The lifecycle range check is the authoritative "inside a mapped pool"
     * test: it resolves the address against the registered pool mappings. */
    home = dtc_ub_address_node(meta);
    if (home >= DTC_UB_POOL_NODES) {
        return OG_FALSE;
    }
    return (bool32)(rsga->map_success[home] == OG_TRUE && rsga->remote_buf_addr[home] != NULL);
}

static status_t dtc_buf_retire_stale_gbp_mapping(knl_session_t *session, buf_ctrl_t *ctrl, const char *where)
{
    (void)where;
    if (SECUREC_UNLIKELY(dtc_gbp_rc_enabled())) {
        /* Do not rewrite the binding while this session only holds the shared
         * page latch.  The EAGAIN retry path releases the latch and performs
         * the cleanup under an exclusive (try-X) page latch, which excludes
         * concurrent readers and DCS re-bind writers. */
        cm_reset_error();
        OG_THROW_ERROR(ERR_GBP_MSG_EAGAIN, "gbp slot generation changed");
        return OG_ERROR;
    }
    (void)dtc_buf_clear_stale_gbp_mapping(session, ctrl);
    cm_reset_error();
    OG_THROW_ERROR(ERR_GBP_MSG_EAGAIN, "gbp slot generation changed");
    return OG_ERROR;
}

static status_t dtc_buf_classify_stale_gbp_mapping(knl_session_t *session, buf_ctrl_t *ctrl, bool32 *stale)
{
    remote_page_info_t *meta = ctrl->shmem_page_meta;
    page_head_t *page = ctrl->shmem_page_addr;
    uint32 meta_home;
    uint16 meta_owner = 0;
    uint16 meta_file = 0;
    uint32 meta_page = 0;
    uint32 meta_gen = 0;
    uint64 page_timeline = 0;
    bool32 meta_guarded;
    bool32 fault = OG_FALSE;

    *stale = OG_FALSE;
    if (meta == NULL) {
        return OG_SUCCESS;
    }
    if (page == NULL) {
        /* A half-bound ctrl is itself invalid and can be cleared safely while
         * the exclusive page latch excludes every reader and writer. */
        *stale = OG_TRUE;
        return OG_SUCCESS;
    }
    if (!dtc_buf_gbp_meta_reachable(meta)) {
        return OG_SUCCESS;
    }
    meta_home = dtc_gbp_sf_addr_home(meta);
    if (meta_home >= DTC_UB_POOL_NODES || dtc_gbp_sf_is_down(meta_home) ||
        dtc_gbp_sf_addr_down(meta)) {
        /* A down/unreachable home is handled by the detach paths, which keep
         * the local survivor image; stale-lineage cleanup must not drop it. */
        return OG_SUCCESS;
    }
    meta_guarded = (bool32)(dtc_gbp_sf_enabled() &&
        meta_home != (uint32)DCS_SELF_INSTID(session));
    if (meta_guarded && !cm_ub_guard_available()) {
        return DTC_GBP_RETRY;
    }
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (meta_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(meta), CM_UB_OBJ_HI(meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                fault = OG_TRUE;
            }
        }
        if (!fault) {
            meta_owner = meta->xlog_owner_node;
            meta_file = meta->file_id;
            meta_page = meta->page_id;
            meta_gen = (uint32)meta->generation;
            page_timeline = remote_page_info_get_timeline_id(meta);
        }
    }
    if (fault) {
        dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
        dtc_gbp_sf_mark_down(meta_home, "GBP stale retire recheck SIGBUS");
        return DTC_GBP_RETRY;
    }
    /* Eviction reuse: the slot now belongs to a newer generation or has been
     * tombstoned.  This is the post_lock EAGAIN path. */
    if (meta_gen != ctrl->gbp_slot_generation || meta_file == OG_INVALID_ID16 ||
        meta_page == OG_INVALID_ID32) {
        *stale = OG_TRUE;
        return OG_SUCCESS;
    }
    if (meta_owner < DTC_UB_POOL_NODES && meta_owner != DCS_SELF_INSTID(session)) {
        bool32 remote_home = (bool32)(meta_home < DTC_UB_POOL_NODES &&
            meta_home != DCS_SELF_INSTID(session));
        remote_sga_t *rsga = &DRC_RES_CTX->remote_sga;
        bool32 mapped = (bool32)(rsga->map_success[meta_owner] == OG_TRUE &&
                                 rsga->remote_buf_addr[meta_owner] != NULL);
        bool32 peer_tl_fault = OG_FALSE;
        uint64 peer_timeline = mapped ? dtc_gbp_sf_peer_timeline(meta_owner, &peer_tl_fault) : 0;

        if (peer_tl_fault && !dtc_gbp_sf_is_down(meta_owner)) {
            return DTC_GBP_RETRY;
        }
        bool32 old_incarnation = (bool32)(!peer_tl_fault && page_timeline != 0 &&
            peer_timeline != 0 && page_timeline != peer_timeline);
        if (old_incarnation || (remote_home && !mapped)) {
            *stale = OG_TRUE;
        }
    }
    return OG_SUCCESS;
}

/*
 * Exclusive stale-binding cleanup, called by the EAGAIN retry path only after
 * the shared page latch has been released.  buf_try_latch_gbp_recovery() takes
 * X only when the latch is idle and none of the transfer/reload/checkpoint
 * lanes own the ctrl; it never blocks on an active reader (no IX wait, no
 * S->X self-upgrade), so the normal read path carries no new lock ordering.
 */
status_t dtc_buf_retire_stale_gbp_mapping_exclusive(knl_session_t *session, page_id_t page_id)
{
    buf_ctrl_t *ctrl;
    status_t ret = OG_SUCCESS;
    bool32 stale = OG_FALSE;

    if (!dtc_gbp_rc_enabled() || IS_INVALID_PAGID(page_id)) {
        return OG_SUCCESS;
    }
    ctrl = buf_try_latch_gbp_recovery(session, page_id, OG_FALSE);
    if (ctrl == NULL) {
        return DTC_GBP_RETRY;
    }
    if (ctrl->shmem_page_meta != NULL) {
        /* Mirror buf_try_latch_gbp_recovery(): a replay session may hold a
         * self-owned readonly pin on a page it left changed in the current
         * replay group.  Allow that pin through so the session can clear its
         * stale mapping instead of retrying until the replay wait timeout. */
        bool32 self_readonly = (bool32)(ctrl->is_readonly && ctrl->latch.xsid == session->id);
        if ((ctrl->is_readonly && !self_readonly) || ctrl->is_marked ||
            ctrl->transfer_status != BUF_TRANS_NONE ||
            ctrl->gbp_store_pending || ctrl->gbp_reload_in_progress ||
            cm_atomic32_get(&ctrl->gbp_lock_local.s_ref) != 0 ||
            cm_atomic32_get(&ctrl->gbp_lock_local.ww_ref) != 0) {
            ret = DTC_GBP_RETRY;
        } else {
            ret = dtc_buf_classify_stale_gbp_mapping(session, ctrl, &stale);
            if (ret == OG_SUCCESS && stale) {
                if (dtc_buf_clear_stale_gbp_mapping(session, ctrl) != OG_SUCCESS) {
                    ret = DTC_GBP_RETRY;
                }
            }
        }
    }
    buf_unlatch(session, ctrl, OG_TRUE);
    return ret;
}

/*
 * A guarded read faulted after the GBP reference was taken.  Keep the local
 * dirty image, drop the unreachable binding and let dtc_read_page retry
 * through the local/disk path.  The remote lock is intentionally not released:
 * its word is unreachable once the pool's server is gone.
 */
static status_t dtc_buf_gbp_fault_after_lock(knl_session_t *session, buf_ctrl_t *ctrl, uint32 home,
    latch_mode_t mode, bool32 skip_shmem_s_lock, const char *reason)
{
    dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
    dtc_gbp_sf_mark_down(home, reason);
    if (!skip_shmem_s_lock) {
        (void)dtc_buf_gbp_unhold(session, ctrl, mode);
    }
    ctrl->gbp_lock_mode = DRC_LOCK_NULL;
    (void)dtc_gbp_sf_detach_ctrl(session, ctrl, home, reason);
    return DTC_GBP_RETRY;
}

/*
 * Switch-off body of the GBP local-page check: the master implementation,
 * duplicated so the hot path carries no server-fault guards or sigsetjmp.
 * Nested OFF-path calls below target the _base entries directly; the public
 * dispatchers would resolve to the same functions while the switch is off.
 */
status_t dtc_buf_check_local_page_base(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode, bool32 *is_load)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    uint16 meta_owner = shmem_page_meta->xlog_owner_node;

    /*
     * A cached ctrl may still point at the aborted node's pool after the reclaim
     * cleared its mapping, or at an older incarnation of a peer that has since
     * restarted.  Such a binding cannot enter the GBP lock/flush path: retire it
     * here, before any GBP lock is taken, so the retry re-reads the page through
     * DRC/disk.  Otherwise the flush wait re-maps a pool name that no longer
     * exists, returns OG_ERROR, and CM_ABORT in buf_enter_page kills the process.
     */
    if (SECUREC_UNLIKELY(dtc_gbp_rc_enabled()) && meta_owner < DTC_UB_POOL_NODES &&
        meta_owner != DCS_SELF_INSTID(session)) {
        remote_sga_t *rsga = &DRC_RES_CTX->remote_sga;
        bool32 mapped = (bool32)(rsga->map_success[meta_owner] == OG_TRUE &&
                                 rsga->remote_buf_addr[meta_owner] != NULL);
        uint64 page_timeline = remote_page_info_get_timeline_id(shmem_page_meta);
        uint64 peer_timeline = mapped ? drc_get_node_timeline_id(rsga, meta_owner) : 0;

        if (!mapped ||
            (page_timeline != 0 && peer_timeline != 0 && page_timeline != peer_timeline)) {
            return dtc_buf_retire_stale_gbp_mapping(session, ctrl, "peer pool/incarnation changed");
        }
    }

    uint64 lock_offset = shmem_page_meta->lock_ptr;
    status_t ret;
    bool32 x_already_held = OG_FALSE;
    bool32 did_s_upgrade = OG_FALSE;
    bool32 owns_store_fence = OG_FALSE;
    bool32 skip_shmem_s_lock = OG_FALSE;
    uint32 s_upgraded[KNL_MAX_PAGE_STACK_DEPTH];
    uint32 s_upgraded_count = 0;
    bool32 gbp_stats = GBP_STATS_ENABLED(session);
    date_t gbp_lock_start = gbp_stats ? cm_monotonic_now() : 0;

    /*
     * Baseline hot hit: take GBP lock first, then validate. Generation check is only an
     * extra compare under that lock — do not pre-lock retire (that flooded EAGAIN/MES).
     */
    if (mode == LATCH_MODE_X) {
        ub_rw_lock_t *lock = (ub_rw_lock_t *)(uintptr_t)lock_offset;
        x_already_held = ub_rw_lock_is_x_held_by_current_thread(lock, (uint8)DCS_SELF_INSTID(session),
            (int32)cm_get_current_thread_id());
        s_upgraded_count = dtc_buf_gbp_release_session_s_locks(session, ctrl, s_upgraded,
            KNL_MAX_PAGE_STACK_DEPTH);
        did_s_upgrade = (s_upgraded_count > 0);
    }

    // The same session reenter witch s lock. if like that Conditionallockbufferforcleanup in pg.
    owns_store_fence = dtc_buf_session_owns_gbp_store_fence(session, ctrl);
    skip_shmem_s_lock = (bool32)(mode == LATCH_MODE_S && owns_store_fence);
    if (skip_shmem_s_lock) {
        OG_LOG_DEBUG_INF("[DTC-GBP-CHECK][%u-%u]: skip S lock while store fence owned by session",
            ctrl->page_id.file, ctrl->page_id.page);
        ret = OG_SUCCESS;
    } else if (mode == LATCH_MODE_X && owns_store_fence) {
        OG_LOG_DEBUG_INF("[DTC-GBP-CHECK][%u-%u]: reenter X after leave(changed), bypass store fence",
            ctrl->page_id.file, ctrl->page_id.page);
        ret = drc_gbp_distribute_lock_reenter(session, lock_offset, ctrl->page_id);
    } else if (mode == LATCH_MODE_S) {
        ub_rw_lock_t *s_lock = (ub_rw_lock_t *)(uintptr_t)lock_offset;
        ub_location_t s_loc = ub_make_location((uint8)DCS_SELF_INSTID(session));
        int s_ret = ub_rw_lock_s_lock_local(s_lock, NULL, &s_loc, &ctrl->gbp_lock_local);
        ret = (s_ret == UB_LOCK_SUCCESS) ? OG_SUCCESS : OG_ERROR;
    } else {
        ret = drc_gbp_distribute_lock(session, lock_offset, ctrl->page_id, mode);
    }

    if (gbp_stats && !skip_shmem_s_lock) {
        session->ub_req_gbp_lock_mode = (uint8)mode;
        session->ub_req_gbp_lock_us = (uint64)(cm_monotonic_now() - gbp_lock_start);
    }

    if (ret != OG_SUCCESS) {
        if (mode == LATCH_MODE_X && did_s_upgrade) {
            dtc_buf_gbp_restore_session_s_locks(session, ctrl, lock_offset, s_upgraded, s_upgraded_count);
        }
        return ret;
    }
    if (!skip_shmem_s_lock) {
        ctrl->gbp_lock_mode = mode;
    }

    /*
     * After lock: only true eviction reuse (gen bump / tombstone) retires + EAGAIN remaster.
     * Same-gen page mismatch (and other non-evict failures) stay baseline OG_ERROR —
     * no clear mapping, no remaster retry.
     */
    if (!dtc_buf_gbp_slot_still_this_hot_page(ctrl) ||
        shmem_page_meta->file_id != ctrl->page_id.file || shmem_page_meta->page_id != ctrl->page_id.page) {
        bool32 evict_reuse = (bool32)(shmem_page_meta != NULL &&
            (shmem_page_meta->generation != ctrl->gbp_slot_generation || gbp_slot_page_is_invalid(shmem_page_meta)));

        if (mode == LATCH_MODE_X) {
            dtc_buf_gbp_abort_x_after_upgrade(session, ctrl, lock_offset, x_already_held, did_s_upgrade, s_upgraded,
                s_upgraded_count);
        } else if (!skip_shmem_s_lock) {
            /* Must unlock with the mode actually acquired above (S via s_lock_local, X for
             * FORCE_S/others via drc_gbp_distribute_lock). dtc_buf_gbp_unhold dispatches on
             * mode itself, so pass the real mode instead of hardcoding LATCH_MODE_S - otherwise
             * a FORCE_S caller's real X lock would never be released (lock leak). */
            (void)dtc_buf_gbp_unhold_base(session, ctrl, mode);
        }
        ctrl->gbp_lock_mode = DRC_LOCK_NULL;

        if (evict_reuse) {
            return dtc_buf_retire_stale_gbp_mapping(session, ctrl, "post_lock");
        }

        if (shmem_page_meta != NULL &&
            (shmem_page_meta->file_id != ctrl->page_id.file || shmem_page_meta->page_id != ctrl->page_id.page)) {
            datafile_t *df = DATAFILE_GET(session, ctrl->page_id.file);
            OG_LOG_RUN_ERR(
                "[BUFFER-GBP] page in gbp %u-%u is incorret: local buffer file id %u, page id %u, file name %s",
                shmem_page_meta->file_id, shmem_page_meta->page_id, ctrl->page_id.file, ctrl->page_id.page,
                df->ctrl->name);
        } else {
            OG_LOG_RUN_ERR("[BUFFER-GBP][%u-%u] gbp slot not usable after lock (non-evict)",
                ctrl->page_id.file, ctrl->page_id.page);
        }
        return OG_ERROR;
    }

    // LSN Check: Ensure the requester doesn't have a "newer" LSN than the gbp owner
    bool32 readonly = ub_rw_lock_get_readonly((ub_rw_lock_t *)(uintptr_t)lock_offset);
    if (ctrl->gbp_reload_in_progress && !dtc_buf_gbp_reload_owned_by_session(session, ctrl)) {
        ret = dtc_buf_gbp_wait_reload_done(session, ctrl);
    } else {
        ret = OG_SUCCESS;
    }
    if (ret != OG_SUCCESS) {
        if (mode == LATCH_MODE_X) {
            dtc_buf_gbp_abort_x_after_upgrade(session, ctrl, lock_offset, x_already_held, did_s_upgrade, s_upgraded,
                s_upgraded_count);
        } else if (!skip_shmem_s_lock) {
            (void)dtc_buf_gbp_unhold_base(session, ctrl, mode);
        }
        return ret;
    }

    /*
     * The two LSN fields checked below are published separately from the 8KB
     * page body and from page_tail.pcn.  Validate the actual page version
     * before accepting it; a PCN mismatch is retried.  The fence itself is
     * not used as a data-completion barrier: the writer may clear it before
     * the bulk stores are remotely visible, so the read retry (and, longer
     * term, a full-page generation/completion barrier) is the protection.
     */
    if (dtc_gbp_rc_enabled() && !owns_store_fence) {
        page_head_t *remote_page = (page_head_t *)ctrl->shmem_page_addr;

        if (remote_page != NULL && PAGE_SIZE(*remote_page) == DEFAULT_PAGE_SIZE(session) &&
            !CHECK_PAGE_PCN(remote_page)) {
            return dtc_buf_gbp_retry_after_check(session, ctrl, lock_offset, mode, x_already_held, did_s_upgrade,
                s_upgraded, s_upgraded_count, skip_shmem_s_lock);
        }
    }

    uint64 remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
    uint64 remote_tail_lsn = *gbp_tail_ptr_from_page(ctrl->shmem_page_addr, DEFAULT_PAGE_SIZE(session));

    if (remote_head_lsn != remote_tail_lsn) {
        OG_LOG_RUN_ERR("[DTC-GBP-CHECK][%u-%u]: head/tail lsn mismatch, head lsn(%llu), tail lsn(%llu)",
            ctrl->page_id.file, ctrl->page_id.page, remote_head_lsn, remote_tail_lsn);
        dtc_buf_gbp_log_lsn_mismatch_diag(session, ctrl, shmem_page_meta, remote_head_lsn, remote_tail_lsn,
            "check_local", mode, skip_shmem_s_lock, readonly);
        if (SECUREC_LIKELY(!dtc_gbp_rc_enabled()) || owns_store_fence) {
            /* Switch-off / store-session re-entry: release and report an error. */
            if (mode == LATCH_MODE_X) {
                dtc_buf_gbp_abort_x_after_upgrade(session, ctrl, lock_offset, x_already_held, did_s_upgrade,
                    s_upgraded, s_upgraded_count);
            } else if (!skip_shmem_s_lock) {
                ret = dtc_buf_gbp_unhold_base(session, ctrl, mode);
                if (ret != OG_SUCCESS) {
                    return ret;
                }
            }
            return OG_ERROR;
        }
        return dtc_buf_gbp_retry_after_check(session, ctrl, lock_offset, mode, x_already_held, did_s_upgrade,
            s_upgraded, s_upgraded_count, skip_shmem_s_lock);
    }

    if (remote_head_lsn < ctrl->page->lsn && readonly == false) {
        OG_LOG_RUN_ERR("[DTC-GBP-CHECK][%u-%u]: lsn check failed, remote page lsn(%llu), ctrl->page->lsn(%llu), "
            "readonly:%d tid:%d",
            ctrl->page_id.file, ctrl->page_id.page, remote_head_lsn, ctrl->page->lsn, (int32)readonly,
            (int32)cm_get_current_thread_id());
        if (mode == LATCH_MODE_X) {
            dtc_buf_gbp_abort_x_after_upgrade(session, ctrl, lock_offset, x_already_held, did_s_upgrade, s_upgraded,
                s_upgraded_count);
        } else if (!skip_shmem_s_lock) {
            ret = dtc_buf_gbp_unhold_base(session, ctrl, mode);
            if (ret != OG_SUCCESS) {
                return ret;
            }
        }
        return OG_ERROR;
    }

    /*
     * Atomically compare remote/local LSN and mark gbp_reload_in_progress under bucket lock.
     * Followers wait and retry until leader finishes, eliminating TOCTOU between reload wait and try_begin.
     */
    date_t reload_decide_start = 0;
    if (gbp_stats) {
        reload_decide_start = cm_monotonic_now();
    }
    ret = dtc_buf_gbp_reload_decide_or_wait_base(session, ctrl, shmem_page_meta, is_load);
    if (gbp_stats) {
        session->ub_req_reload_wait_us += (uint64)(cm_monotonic_now() - reload_decide_start);
    }
    if (ret != OG_SUCCESS) {
        if (mode == LATCH_MODE_X) {
            dtc_buf_gbp_abort_x_after_upgrade(session, ctrl, lock_offset, x_already_held, did_s_upgrade, s_upgraded,
                s_upgraded_count);
        } else if (!skip_shmem_s_lock) {
            /* drc_gbp_distribute_unlock() now rejects S-mode unlocks (it has no access to
             * ctrl->gbp_lock_local), so it must not be used here. dtc_buf_gbp_unhold() dispatches
             * on mode itself (S -> s_unlock_local, others -> x_unlock), matching whatever was
             * actually acquired above. */
            (void)dtc_buf_gbp_unhold_base(session, ctrl, mode);
        }
        return ret;
    }
    remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
    OG_LOG_DEBUG_INF(
        "[DTC-GBP-CHECK][%u-%u]: check local page success, remote page lsn(%llu), local page lsn(%llu), mode: %u, "
        "skip_shmem_s_lock %d, is_load %d, readonly %d, reload %d, gen %u, tid:%d",
        ctrl->page_id.file, ctrl->page_id.page, remote_head_lsn, ctrl->page->lsn, mode,
        skip_shmem_s_lock, *is_load, readonly, (int32)ctrl->gbp_reload_in_progress,
        ctrl->gbp_reload_generation, (int32)cm_get_current_thread_id());

    if (!(mode == LATCH_MODE_X && x_already_held) && !skip_shmem_s_lock) {
        dtc_buf_gbp_hold(ctrl, mode);
    }
    return OG_SUCCESS;
}

static status_t dtc_buf_check_local_page_rc(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode, bool32 *is_load)
{
    bool32 rc_on = session->kernel->attr.enable_gbp_rc;
    remote_page_info_t *entry_meta = ctrl->shmem_page_meta;
    if (SECUREC_UNLIKELY(rc_on) && entry_meta == NULL) {
        return DTC_GBP_RETRY;
    }
    if (SECUREC_UNLIKELY(rc_on) && entry_meta != NULL &&
        (dtc_gbp_sf_addr_down(entry_meta) || !dtc_buf_gbp_meta_reachable(entry_meta))) {
        uint32 entry_home = dtc_gbp_sf_addr_home(entry_meta);
        (void)dtc_gbp_sf_detach_ctrl(session, ctrl, entry_home, "read entry");
        return DTC_GBP_RETRY;
    }
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    page_head_t *shmem_page_addr = ctrl->shmem_page_addr;
    /*
     * A concurrent stale-mapping retire (or server-fault detach) may clear
     * ctrl->shmem_page_meta under the shared page latch while this reader is
     * entering.  Snapshot both pointers and validate them before any
     * dereference; never reload the ctrl fields across the guard path.
     */
    if (shmem_page_meta == NULL || shmem_page_addr == NULL ||
        ctrl->shmem_page_meta != shmem_page_meta || ctrl->shmem_page_addr != shmem_page_addr) {
        return DTC_GBP_RETRY;
    }
    uint32 meta_home = SECUREC_UNLIKELY(rc_on) ? dtc_gbp_sf_addr_home(shmem_page_meta) : DTC_UB_POOL_NODES;
    bool32 meta_guarded = (bool32)(SECUREC_UNLIKELY(rc_on) && dtc_gbp_sf_enabled() &&
        meta_home < DTC_UB_POOL_NODES && meta_home != (uint32)DCS_SELF_INSTID(session));
    uint16 meta_owner;
    uint64 lock_offset;
    uint64 page_timeline;

    if (SECUREC_UNLIKELY(rc_on) && meta_home < DTC_UB_POOL_NODES && dtc_gbp_sf_is_down(meta_home)) {
        (void)dtc_gbp_sf_detach_ctrl(session, ctrl, meta_home, "read precheck");
        return DTC_GBP_RETRY;
    }
    if (meta_guarded && !cm_ub_guard_available()) {
        (void)dtc_gbp_sf_detach_ctrl(session, ctrl, meta_home, "read guard depth");
        return DTC_GBP_RETRY;
    }
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (meta_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                return DTC_GBP_RETRY;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(meta_home, "GBP read meta SIGBUS");
                (void)dtc_gbp_sf_detach_ctrl(session, ctrl, meta_home, "read meta fault");
                return DTC_GBP_RETRY;
            }
        }
        meta_owner = shmem_page_meta->xlog_owner_node;
        lock_offset = shmem_page_meta->lock_ptr;
        page_timeline = remote_page_info_get_timeline_id(shmem_page_meta);
    }

    /*
     * A cached ctrl may still point at the aborted node's pool after the reclaim
     * cleared its mapping, or at an older incarnation of a peer that has since
     * restarted.  Such a binding cannot enter the GBP lock/flush path: retire it
     * here, before any GBP lock is taken, so the retry re-reads the page through
     * DRC/disk.  Otherwise the flush wait re-maps a pool name that no longer
     * exists, returns OG_ERROR, and CM_ABORT in buf_enter_page kills the process.
     * A slot homed in the local pool can also carry the old incarnation's image;
     * retire it on a positive timeline mismatch too, otherwise the peer-flush
     * wait compares the stale page timeline with the live incarnation and aborts
     * the reader.  A missing owner mapping alone is not proof of staleness for a
     * local slot, so that slot stays usable.
     */
    if (SECUREC_UNLIKELY(dtc_gbp_rc_enabled()) && meta_owner < DTC_UB_POOL_NODES &&
        meta_owner != DCS_SELF_INSTID(session)) {
        bool32 remote_home = (bool32)(meta_home < DTC_UB_POOL_NODES &&
            meta_home != DCS_SELF_INSTID(session));
        remote_sga_t *rsga = &DRC_RES_CTX->remote_sga;
        bool32 mapped = (bool32)(rsga->map_success[meta_owner] == OG_TRUE &&
                                 rsga->remote_buf_addr[meta_owner] != NULL);
        bool32 peer_tl_fault = OG_FALSE;
        uint64 peer_timeline = mapped ? dtc_gbp_sf_peer_timeline(meta_owner, &peer_tl_fault) : 0;
        /*
         * A down peer reports a fault instead of a timeline.  That is a durable
         * state, not a transient read fault: retrying here would spin every read
         * whose last writer was the dead node (and block recovery cleanup).
         * Keep the local slot and skip the incarnation comparison.
         */
        if (peer_tl_fault && !dtc_gbp_sf_is_down(meta_owner)) {
            return DTC_GBP_RETRY;
        }

        bool32 old_incarnation = (bool32)(!peer_tl_fault && page_timeline != 0 &&
            peer_timeline != 0 && page_timeline != peer_timeline);
        if (old_incarnation || (remote_home && !mapped)) {
            return dtc_buf_retire_stale_gbp_mapping(session, ctrl, "peer pool/incarnation changed");
        }
    }
    status_t ret;
    bool32 x_already_held = OG_FALSE;
    bool32 did_s_upgrade = OG_FALSE;
    bool32 owns_store_fence = OG_FALSE;
    bool32 skip_shmem_s_lock = OG_FALSE;
    uint32 s_upgraded[KNL_MAX_PAGE_STACK_DEPTH];
    uint32 s_upgraded_count = 0;
    bool32 gbp_stats = GBP_STATS_ENABLED(session);
    date_t gbp_lock_start = gbp_stats ? cm_monotonic_now() : 0;

    /* The binding must still be the one this reader snapshotted above. */
    if (ctrl->shmem_page_meta != shmem_page_meta || ctrl->shmem_page_addr != shmem_page_addr) {
        return DTC_GBP_RETRY;
    }

    /*
     * Baseline hot hit: take GBP lock first, then validate. Generation check is only an
     * extra compare under that lock — do not pre-lock retire (that flooded EAGAIN/MES).
     */
    bool32 lock_fault = OG_FALSE;
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (meta_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO((const void *)(uintptr_t)lock_offset),
                CM_UB_OBJ_HI((const void *)(uintptr_t)lock_offset, UB_RW_LOCK_SIZE));
            if (guard == NULL) {
                (void)dtc_gbp_sf_detach_ctrl(session, ctrl, meta_home, "lock guard depth");
                return DTC_GBP_RETRY;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                lock_fault = OG_TRUE;
            }
        }
        if (!lock_fault) {
            if (mode == LATCH_MODE_X) {
                ub_rw_lock_t *lock = (ub_rw_lock_t *)(uintptr_t)lock_offset;
                x_already_held = ub_rw_lock_is_x_held_by_current_thread(lock, (uint8)DCS_SELF_INSTID(session),
                    (int32)cm_get_current_thread_id());
                s_upgraded_count = dtc_buf_gbp_release_session_s_locks(session, ctrl, s_upgraded,
                    KNL_MAX_PAGE_STACK_DEPTH);
                did_s_upgrade = (s_upgraded_count > 0);
            }

            // The same session reenter witch s lock. if like that Conditionallockbufferforcleanup in pg.
            owns_store_fence = dtc_buf_session_owns_gbp_store_fence(session, ctrl);
            skip_shmem_s_lock = (bool32)(mode == LATCH_MODE_S && owns_store_fence);
            if (skip_shmem_s_lock) {
                ret = OG_SUCCESS;
            } else if (mode == LATCH_MODE_X && owns_store_fence) {
                ret = drc_gbp_distribute_lock_reenter(session, lock_offset, ctrl->page_id);
            } else if (mode == LATCH_MODE_S) {
                ub_rw_lock_t *s_lock = (ub_rw_lock_t *)(uintptr_t)lock_offset;
                ub_location_t s_loc = ub_make_location((uint8)DCS_SELF_INSTID(session));
                int s_ret = ub_rw_lock_s_lock_local(s_lock, NULL, &s_loc, &ctrl->gbp_lock_local);
                ret = (s_ret == UB_LOCK_SUCCESS) ? OG_SUCCESS : OG_ERROR;
            } else {
                ret = drc_gbp_distribute_lock(session, lock_offset, ctrl->page_id, mode);
            }
        }
    }
    if (lock_fault) {
        dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
        dtc_gbp_sf_mark_down(meta_home, "GBP lock SIGBUS");
        ctrl->gbp_lock_mode = DRC_LOCK_NULL;
        (void)dtc_gbp_sf_detach_ctrl(session, ctrl, meta_home, "lock fault");
        return DTC_GBP_RETRY;
    }

    if (gbp_stats && !skip_shmem_s_lock) {
        session->ub_req_gbp_lock_mode = (uint8)mode;
        session->ub_req_gbp_lock_us = (uint64)(cm_monotonic_now() - gbp_lock_start);
    }

    if (ret != OG_SUCCESS) {
        if (mode == LATCH_MODE_X && did_s_upgrade) {
            dtc_buf_gbp_restore_session_s_locks(session, ctrl, lock_offset, s_upgraded, s_upgraded_count);
        }
        return ret;
    }
    if (!skip_shmem_s_lock) {
        ctrl->gbp_lock_mode = mode;
    }

    /*
     * After lock: only true eviction reuse (gen bump / tombstone) retires + EAGAIN remaster.
     * Same-gen page mismatch (and other non-evict failures) stay baseline OG_ERROR —
     * no clear mapping, no remaster retry.
     */
    bool32 slot_matches;
    bool32 evict_reuse;
    bool32 post_fault = OG_FALSE;
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (meta_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                post_fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                post_fault = OG_TRUE;
            }
        }
        if (!post_fault) {
            slot_matches = (bool32)(dtc_buf_gbp_slot_still_this_hot_page(ctrl) &&
                shmem_page_meta->file_id == ctrl->page_id.file &&
                shmem_page_meta->page_id == ctrl->page_id.page);
            evict_reuse = (bool32)(shmem_page_meta->generation != ctrl->gbp_slot_generation ||
                gbp_slot_page_is_invalid(shmem_page_meta));
        }
    }
    if (post_fault) {
        dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
        dtc_gbp_sf_mark_down(meta_home, "GBP post-lock validation SIGBUS");
        if (!skip_shmem_s_lock) {
            (void)dtc_buf_gbp_unhold(session, ctrl, mode);
        }
        ctrl->gbp_lock_mode = DRC_LOCK_NULL;
        (void)dtc_gbp_sf_detach_ctrl(session, ctrl, meta_home, "post-lock fault");
        return DTC_GBP_RETRY;
    }
    if (!slot_matches) {

        if (mode == LATCH_MODE_X) {
            dtc_buf_gbp_abort_x_after_upgrade(session, ctrl, lock_offset, x_already_held, did_s_upgrade, s_upgraded,
                s_upgraded_count);
        } else if (!skip_shmem_s_lock) {
            /* Must unlock with the mode actually acquired above (S via s_lock_local, X for
             * FORCE_S/others via drc_gbp_distribute_lock). dtc_buf_gbp_unhold dispatches on
             * mode itself, so pass the real mode instead of hardcoding LATCH_MODE_S - otherwise
             * a FORCE_S caller's real X lock would never be released (lock leak). */
            (void)dtc_buf_gbp_unhold(session, ctrl, mode);
        }
        ctrl->gbp_lock_mode = DRC_LOCK_NULL;

        if (evict_reuse) {
            return dtc_buf_retire_stale_gbp_mapping(session, ctrl, "post_lock");
        }

        if (shmem_page_meta != NULL &&
            (shmem_page_meta->file_id != ctrl->page_id.file || shmem_page_meta->page_id != ctrl->page_id.page)) {
            datafile_t *df = DATAFILE_GET(session, ctrl->page_id.file);
            OG_LOG_RUN_ERR(
                "[BUFFER-GBP] page in gbp %u-%u is incorret: local buffer file id %u, page id %u, file name %s",
                shmem_page_meta->file_id, shmem_page_meta->page_id, ctrl->page_id.file, ctrl->page_id.page,
                df->ctrl->name);
        } else {
            OG_LOG_RUN_ERR("[BUFFER-GBP][%u-%u] gbp slot not usable after lock (non-evict)",
                ctrl->page_id.file, ctrl->page_id.page);
        }
        return OG_ERROR;
    }

    // LSN Check: Ensure the requester doesn't have a "newer" LSN than the gbp owner
    bool32 readonly = OG_FALSE;
    {
        bool32 ro_fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (meta_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO((const void *)(uintptr_t)lock_offset),
                CM_UB_OBJ_HI((const void *)(uintptr_t)lock_offset, UB_RW_LOCK_SIZE));
            if (guard == NULL) {
                ro_fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                ro_fault = OG_TRUE;
            }
        }
        if (!ro_fault) {
            readonly = ub_rw_lock_get_readonly((ub_rw_lock_t *)(uintptr_t)lock_offset);
        } else {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(meta_home, "GBP readonly read SIGBUS");
            if (!skip_shmem_s_lock) {
                (void)dtc_buf_gbp_unhold(session, ctrl, mode);
            }
            ctrl->gbp_lock_mode = DRC_LOCK_NULL;
            (void)dtc_gbp_sf_detach_ctrl(session, ctrl, meta_home, "readonly fault");
            return DTC_GBP_RETRY;
        }
    }
    if (ctrl->gbp_reload_in_progress && !dtc_buf_gbp_reload_owned_by_session(session, ctrl)) {
        ret = dtc_buf_gbp_wait_reload_done(session, ctrl);
    } else {
        ret = OG_SUCCESS;
    }
    if (ret != OG_SUCCESS) {
        if (mode == LATCH_MODE_X) {
            dtc_buf_gbp_abort_x_after_upgrade(session, ctrl, lock_offset, x_already_held, did_s_upgrade, s_upgraded,
                s_upgraded_count);
        } else if (!skip_shmem_s_lock) {
            (void)dtc_buf_gbp_unhold(session, ctrl, mode);
        }
        return ret;
    }

    /*
     * The two LSN fields checked below are published separately from the 8KB
     * page body and from page_tail.pcn.  Validate the actual page version
     * before accepting it; a PCN mismatch is retried.  The fence itself is
     * not used as a data-completion barrier: the writer may clear it before
     * the bulk stores are remotely visible, so the read retry (and, longer
     * term, a full-page generation/completion barrier) is the protection.
     */
    bool32 page_pcn_ok = OG_TRUE;
    uint64 remote_head_lsn = 0;
    uint64 remote_tail_lsn = 0;
    if (meta_guarded) {
        bool32 pc_fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        guard = cm_ub_guard_enter(CM_UB_PAGE_LO(shmem_page_addr),
            CM_UB_PAGE_HI((uintptr_t)shmem_page_addr + DEFAULT_PAGE_SIZE(session) - 1));
        if (guard == NULL) {
            pc_fault = OG_TRUE;
        } else if (sigsetjmp(guard->jb, 1) != 0) {
            cm_ub_guard_leave();
            guard = NULL;
            pc_fault = OG_TRUE;
        }
        if (pc_fault) {
            return dtc_buf_gbp_fault_after_lock(session, ctrl, meta_home, mode, skip_shmem_s_lock,
                "GBP page validation SIGBUS");
        }
        if (!owns_store_fence) {
            page_head_t *remote_page = (page_head_t *)shmem_page_addr;
            if (remote_page != NULL && PAGE_SIZE(*remote_page) == DEFAULT_PAGE_SIZE(session) &&
                !CHECK_PAGE_PCN(remote_page)) {
                page_pcn_ok = OG_FALSE;
            }
        }
        if (page_pcn_ok) {
            remote_tail_lsn = *gbp_tail_ptr_from_page(shmem_page_addr, DEFAULT_PAGE_SIZE(session));
        }
    } else {
        if (SECUREC_UNLIKELY(rc_on) && !owns_store_fence) {
            page_head_t *remote_page = (page_head_t *)shmem_page_addr;
            if (remote_page != NULL && PAGE_SIZE(*remote_page) == DEFAULT_PAGE_SIZE(session) &&
                !CHECK_PAGE_PCN(remote_page)) {
                page_pcn_ok = OG_FALSE;
            }
        }
        remote_tail_lsn = *gbp_tail_ptr_from_page(shmem_page_addr, DEFAULT_PAGE_SIZE(session));
    }
    if (!page_pcn_ok) {
        return dtc_buf_gbp_retry_after_check(session, ctrl, lock_offset, mode, x_already_held, did_s_upgrade,
            s_upgraded, s_upgraded_count, skip_shmem_s_lock);
    }
    {
        bool32 head_fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (meta_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                head_fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                head_fault = OG_TRUE;
            }
        }
        if (head_fault) {
            return dtc_buf_gbp_fault_after_lock(session, ctrl, meta_home, mode, skip_shmem_s_lock,
                "GBP head lsn SIGBUS");
        }
        remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
    }

    if (remote_head_lsn != remote_tail_lsn) {
        OG_LOG_RUN_ERR("[DTC-GBP-CHECK][%u-%u]: head/tail lsn mismatch, head lsn(%llu), tail lsn(%llu)",
            ctrl->page_id.file, ctrl->page_id.page, remote_head_lsn, remote_tail_lsn);
        dtc_buf_gbp_log_lsn_mismatch_diag(session, ctrl, shmem_page_meta, remote_head_lsn, remote_tail_lsn,
            "check_local", mode, skip_shmem_s_lock, readonly);
        if (SECUREC_LIKELY(!dtc_gbp_rc_enabled()) || owns_store_fence) {
            /* Switch-off / store-session re-entry: release and report an error. */
            if (mode == LATCH_MODE_X) {
                dtc_buf_gbp_abort_x_after_upgrade(session, ctrl, lock_offset, x_already_held, did_s_upgrade,
                    s_upgraded, s_upgraded_count);
            } else if (!skip_shmem_s_lock) {
                ret = dtc_buf_gbp_unhold(session, ctrl, mode);
                if (ret != OG_SUCCESS) {
                    return ret;
                }
            }
            return OG_ERROR;
        }
        return dtc_buf_gbp_retry_after_check(session, ctrl, lock_offset, mode, x_already_held, did_s_upgrade,
            s_upgraded, s_upgraded_count, skip_shmem_s_lock);
    }

    if (remote_head_lsn < ctrl->page->lsn && readonly == false) {
        OG_LOG_RUN_ERR("[DTC-GBP-CHECK][%u-%u]: lsn check failed, remote page lsn(%llu), ctrl->page->lsn(%llu), "
            "readonly:%d tid:%d",
            ctrl->page_id.file, ctrl->page_id.page, remote_head_lsn, ctrl->page->lsn, (int32)readonly,
            (int32)cm_get_current_thread_id());
        if (mode == LATCH_MODE_X) {
            dtc_buf_gbp_abort_x_after_upgrade(session, ctrl, lock_offset, x_already_held, did_s_upgrade, s_upgraded,
                s_upgraded_count);
        } else if (!skip_shmem_s_lock) {
            ret = dtc_buf_gbp_unhold(session, ctrl, mode);
            if (ret != OG_SUCCESS) {
                return ret;
            }
        }
        return OG_ERROR;
    }

    /*
     * Atomically compare remote/local LSN and mark gbp_reload_in_progress under bucket lock.
     * Followers wait and retry until leader finishes, eliminating TOCTOU between reload wait and try_begin.
     */
    date_t reload_decide_start = 0;
    if (gbp_stats) {
        reload_decide_start = cm_monotonic_now();
    }
    ret = dtc_buf_gbp_reload_decide_or_wait(session, ctrl, shmem_page_meta, is_load);
    if (gbp_stats) {
        session->ub_req_reload_wait_us += (uint64)(cm_monotonic_now() - reload_decide_start);
    }
    if (ret != OG_SUCCESS) {
        if (mode == LATCH_MODE_X) {
            dtc_buf_gbp_abort_x_after_upgrade(session, ctrl, lock_offset, x_already_held, did_s_upgrade, s_upgraded,
                s_upgraded_count);
        } else if (!skip_shmem_s_lock) {
            /* drc_gbp_distribute_unlock() now rejects S-mode unlocks (it has no access to
             * ctrl->gbp_lock_local), so it must not be used here. dtc_buf_gbp_unhold() dispatches
             * on mode itself (S -> s_unlock_local, others -> x_unlock), matching whatever was
             * actually acquired above. */
            (void)dtc_buf_gbp_unhold(session, ctrl, mode);
        }
        return ret;
    }
    {
        bool32 final_fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (meta_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                final_fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                final_fault = OG_TRUE;
            }
        }
        if (final_fault) {
            dtc_buf_gbp_reload_end(session, ctrl, OG_FALSE);
            return dtc_buf_gbp_fault_after_lock(session, ctrl, meta_home, mode, skip_shmem_s_lock,
                "GBP final lsn SIGBUS");
        }
        remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
    }
    OG_LOG_DEBUG_INF(
        "[DTC-GBP-CHECK][%u-%u]: check local page success, remote page lsn(%llu), local page lsn(%llu), mode: %u, "
        "skip_shmem_s_lock %d, is_load %d, readonly %d, reload %d, gen %u, tid:%d",
        ctrl->page_id.file, ctrl->page_id.page, remote_head_lsn, ctrl->page->lsn, mode,
        skip_shmem_s_lock, *is_load, readonly, (int32)ctrl->gbp_reload_in_progress,
        ctrl->gbp_reload_generation, (int32)cm_get_current_thread_id());

    if (!(mode == LATCH_MODE_X && x_already_held) && !skip_shmem_s_lock) {
        dtc_buf_gbp_hold(ctrl, mode);
    }
    return OG_SUCCESS;
}

status_t dtc_buf_check_local_page(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode, bool32 *is_load)
{
    if (SECUREC_LIKELY(!session->kernel->attr.enable_gbp_rc)) {
        return dtc_buf_check_local_page_base(session, ctrl, mode, is_load);
    }
    return dtc_buf_check_local_page_rc(session, ctrl, mode, is_load);
}

/*
 * Switch-off body: the master implementation, duplicated so the hot
 * path carries no server-fault guards or sigsetjmp.
 * Nested OFF-path unhold calls use the _base entry directly; the public
 * dispatcher would resolve to it while the switch is off.
 */
status_t dtc_buf_try_load_from_gbp_base(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode)
{
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    remote_sga_t *remote_sga = &DRC_RES_CTX->remote_sga;
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    uint64 lock_offset = shmem_page_meta->lock_ptr;
    status_t ret;
    uint64 remote_head_lsn = 0;

    uint8 gbp_owner_id = shmem_page_meta->claimed_owner;

    if (gbp_owner_id != DCS_SELF_INSTID(session)) {
        if (remote_sga->map_success[gbp_owner_id] != OG_TRUE) {
            int ret = dtc_mmap_remote_data_buf(remote_sga, gbp_owner_id);
            if (ret != UBSM_OK) {
                OG_LOG_RUN_ERR("[DRC]mmap remote data buf on node %u failed, ret: %d", gbp_owner_id, ret);
            }
        }
    }

    if (dtc_buf_gbp_reload_owned_by_session(session, ctrl)) {
        /* leader: check 里 is_load=1 时已 try_begin */
    } else if (ctrl->gbp_reload_in_progress) {
        /* follower: 等 leader 完成 reload */
        bool32 gbp_stats = GBP_STATS_ENABLED(session);
        date_t wait_start = gbp_stats ? cm_monotonic_now() : 0;
        ret = dtc_buf_gbp_wait_reload_done(session, ctrl);
        if (gbp_stats) {
            session->stat->ub_reload_from_gbp_wait_reload_count++;
            session->stat->ub_reload_from_gbp_wait_reload_time += (uint64)(cm_monotonic_now() - wait_start);
        }
        if (ret != OG_SUCCESS) {
            if (!dtc_gbp_rc_enabled()) {
                /* The switch-off path released the GBP reference here. */
                (void)dtc_buf_gbp_unhold_base(session, ctrl, mode);
            }
            /* The caller owns the ctrl latch and the GBP reference on failure. */
            return ret;
        }

        remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
        if (remote_head_lsn <= ctrl->page->lsn && CHECK_PAGE_PCN(ctrl->page)) {
            OG_LOG_DEBUG_INF("[DTC-GBP-RELOAD-END][%u-%u]: follower skip reload, gen %u, tid:%d",
                ctrl->page_id.file, ctrl->page_id.page, ctrl->gbp_reload_generation,
                (int32)cm_get_current_thread_id());
            return OG_SUCCESS;
        }
        /* leader 失败或页仍过期，尝试接任 leader */
        if (!dtc_buf_gbp_reload_try_begin(session, ctrl)) {
            OG_LOG_RUN_ERR("[DTC-GBP-RELOAD][%u-%u]: failed to take over reload, tid:%d",
                ctrl->page_id.file, ctrl->page_id.page, (int32)cm_get_current_thread_id());
            if (!dtc_gbp_rc_enabled()) {
                (void)dtc_buf_gbp_unhold_base(session, ctrl, mode);
            }
            return OG_ERROR;
        }
    } else if (!dtc_buf_gbp_reload_try_begin(session, ctrl)) {
        /* BUF_NEED_LOAD_FROM_GBP 等未经 check try_begin 的路径 */
        OG_LOG_RUN_ERR("[DTC-GBP-RELOAD][%u-%u]: failed to begin reload, tid:%d",
            ctrl->page_id.file, ctrl->page_id.page, (int32)cm_get_current_thread_id());
        if (!dtc_gbp_rc_enabled()) {
            (void)dtc_buf_gbp_unhold_base(session, ctrl, mode);
        }
        return OG_ERROR;
    }

    ret = dtc_buf_copy_from_gbp_shmem(session, ctrl, lock_offset, 2);
    if (ret != OG_SUCCESS) {
        dtc_buf_gbp_reload_end(session, ctrl, OG_FALSE);
        if (!dtc_gbp_rc_enabled()) {
            /* Switch-off path: release the reference and report a fatal load error. */
            (void)dtc_buf_gbp_unhold_base(session, ctrl, mode);
            return OG_ERROR;
        }
        if (ret != DTC_GBP_RETRY) {
            OG_LOG_RUN_WAR("[BUFFER-GBP] copy_from_gbp_shmem fail: local buffer file id %u, page id %u. "
                "remote file %u, remote page %u",
                shmem_page_meta->file_id, shmem_page_meta->page_id, ctrl->page_id.file, ctrl->page_id.page);
        }
        return ret;
    }

    heap_page_t *heap_page = (heap_page_t *)ctrl->page;

    // check page identifier of remote buf meta with remote page
    if (shmem_page_meta->file_id != AS_PAGID(heap_page->head.id).file ||
        shmem_page_meta->page_id != AS_PAGID(heap_page->head.id).page) {
        datafile_t *df = NULL;
        df = DATAFILE_GET(session, ctrl->page_id.file);
        dtc_buf_gbp_reload_end(session, ctrl, OG_FALSE);
        if (!dtc_gbp_rc_enabled()) {
            /* Switch-off path: unlock before reporting the invalid page. */
            ret = dtc_buf_gbp_unhold_base(session, ctrl, mode);
            if (ret != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[BUFFER-GBP][%u-%u] failed to unlock shmem page.", ctrl->page_id.file,
                    ctrl->page_id.page);
                return ret;
            }
        }
        OG_LOG_RUN_ERR("[BUFFER-GBP] page in gbp %u-%u is incorret: local buffer file id %u, page id %u, file name %s",
                       shmem_page_meta->file_id, shmem_page_meta->page_id, ctrl->page_id.file, ctrl->page_id.page,
                       df->ctrl->name);
        return OG_ERROR;
    }
    remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
    uint64 remote_tail_lsn = *gbp_tail_ptr_from_page(ctrl->shmem_page_addr, DEFAULT_PAGE_SIZE(session));

    if (remote_head_lsn != remote_tail_lsn) {
        /* Defensive check: the pre-commit check in dtc_buf_copy_from_gbp_shmem() should have caught this. */
        OG_LOG_RUN_ERR("[DTC-GBP-COPY][%u-%u]: head/tail lsn mismatch, head lsn(%llu), tail lsn(%llu), pcn: %u, "
            "tail pcn: %u", ctrl->page_id.file, ctrl->page_id.page, remote_head_lsn, remote_tail_lsn,
            (ctrl->page)->pcn, PAGE_TAIL(ctrl->page)->pcn);
        dtc_buf_gbp_log_lsn_mismatch_diag(session, ctrl, shmem_page_meta, remote_head_lsn, remote_tail_lsn,
            "copy_from_gbp", mode, OG_FALSE,
            ub_rw_lock_get_readonly((ub_rw_lock_t *)(uintptr_t)shmem_page_meta->lock_ptr));
        dtc_buf_gbp_reload_end(session, ctrl, OG_FALSE);
        if (!dtc_gbp_rc_enabled()) {
            /* Switch-off path: unlock before returning the mismatch. */
            ret = dtc_buf_gbp_unhold_base(session, ctrl, mode);
            if (ret != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC-GBP][%u-%u] failed to unlock shmem page.", ctrl->page_id.file,
                    ctrl->page_id.page);
                return ret;
            }
        }
        return OG_ERROR;
    }

    // to do: dtc_update_lsn(session, remote_head_lsn), need to think how to set.
    // to do：dtc_update_scn(session, ctrl->scn); need to think how to set.
    dtc_update_lsn(session, remote_head_lsn);

    /*
     * lock_mode and transfer_status no need for page in gbp. When gbp page is transfer back to local buffer,
     * we must consider how to handel ctrl->lock_mode.
     */
    ctrl->lock_mode = DRC_LOCK_NULL;
    ctrl->transfer_status = BUF_TRANS_NONE;

    // ctrl->load_status need to set BUF_IS_LOADED, because commit need to check this status
    ctrl->load_status = (uint8)BUF_IS_LOADED;

    dtc_buf_gbp_reload_end(session, ctrl, OG_TRUE);
    OG_LOG_DEBUG_INF("[DTC-GBP-RELOAD-END][%u-%u]: reload success, gen %u, pcn_ok 1, tid:%d",
        ctrl->page_id.file, ctrl->page_id.page, ctrl->gbp_reload_generation,
        (int32)cm_get_current_thread_id());

    return OG_SUCCESS;
}

static status_t dtc_buf_try_load_from_gbp_rc(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode)
{
    bool32 rc_on = session->kernel->attr.enable_gbp_rc;
    remote_page_info_t *entry_meta = ctrl->shmem_page_meta;
    if (SECUREC_UNLIKELY(rc_on) && entry_meta != NULL &&
        (dtc_gbp_sf_addr_down(entry_meta) || !dtc_buf_gbp_meta_reachable(entry_meta))) {
        uint32 entry_home = dtc_gbp_sf_addr_home(entry_meta);
        (void)dtc_gbp_sf_detach_ctrl(session, ctrl, entry_home, "reload entry");
        return DTC_GBP_RETRY;
    }
    DTC_UB_SCOPE_OR_RETURN(DTC_GBP_RETRY);
    remote_sga_t *remote_sga = &DRC_RES_CTX->remote_sga;
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    page_head_t *shmem_page_addr = ctrl->shmem_page_addr;
    if (SECUREC_UNLIKELY(rc_on) && !dtc_buf_gbp_meta_reachable(shmem_page_meta)) {
        /* Re-check after entering the scope: the address must still be backed
         * by a mapped pool before the metadata is read below. */
        (void)dtc_gbp_sf_detach_ctrl(session, ctrl, DTC_UB_POOL_NODES, "reload unreachable meta");
        return DTC_GBP_RETRY;
    }
    if (SECUREC_UNLIKELY(rc_on) && (shmem_page_addr == NULL ||
        ctrl->shmem_page_meta != shmem_page_meta || ctrl->shmem_page_addr != shmem_page_addr)) {
        return DTC_GBP_RETRY;
    }
    uint32 reload_meta_home = SECUREC_UNLIKELY(rc_on) ? dtc_gbp_sf_addr_home(shmem_page_meta) :
        DTC_UB_POOL_NODES;
    bool32 reload_guarded = (bool32)(SECUREC_UNLIKELY(rc_on) && dtc_gbp_sf_enabled() &&
        reload_meta_home < DTC_UB_POOL_NODES && reload_meta_home != (uint32)DCS_SELF_INSTID(session));
    uint64 lock_offset;
    uint8 gbp_owner_id;
    status_t ret;
    uint64 remote_head_lsn = 0;

    if (SECUREC_UNLIKELY(rc_on) && reload_meta_home < DTC_UB_POOL_NODES &&
        dtc_gbp_sf_is_down(reload_meta_home)) {
        (void)dtc_gbp_sf_detach_ctrl(session, ctrl, reload_meta_home, "reload precheck");
        return DTC_GBP_RETRY;
    }
    {
        bool32 meta_fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (reload_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                meta_fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                meta_fault = OG_TRUE;
            }
        }
        if (meta_fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(reload_meta_home, "GBP reload meta SIGBUS");
            (void)dtc_gbp_sf_detach_ctrl(session, ctrl, reload_meta_home, "reload meta fault");
            return DTC_GBP_RETRY;
        }
        lock_offset = shmem_page_meta->lock_ptr;
        gbp_owner_id = shmem_page_meta->claimed_owner;
    }

    if (gbp_owner_id != DCS_SELF_INSTID(session)) {
        if (remote_sga->map_success[gbp_owner_id] != OG_TRUE) {
            int ret = dtc_mmap_remote_data_buf(remote_sga, gbp_owner_id);
            if (ret != UBSM_OK) {
                OG_LOG_RUN_ERR("[DRC]mmap remote data buf on node %u failed, ret: %d", gbp_owner_id, ret);
            }
        }
    }

    if (dtc_buf_gbp_reload_owned_by_session(session, ctrl)) {
        /* leader: check 里 is_load=1 时已 try_begin */
    } else if (ctrl->gbp_reload_in_progress) {
        /* follower: 等 leader 完成 reload */
        bool32 gbp_stats = GBP_STATS_ENABLED(session);
        date_t wait_start = gbp_stats ? cm_monotonic_now() : 0;
        ret = dtc_buf_gbp_wait_reload_done(session, ctrl);
        if (gbp_stats) {
            session->stat->ub_reload_from_gbp_wait_reload_count++;
            session->stat->ub_reload_from_gbp_wait_reload_time += (uint64)(cm_monotonic_now() - wait_start);
        }
        if (ret != OG_SUCCESS) {
            if (!dtc_gbp_rc_enabled()) {
                /* The switch-off path released the GBP reference here. */
                (void)dtc_buf_gbp_unhold(session, ctrl, mode);
            }
            /* The caller owns the ctrl latch and the GBP reference on failure. */
            return ret;
        }

        {
            bool32 head_fault = OG_FALSE;
            cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
            if (reload_guarded) {
                guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                    CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
                if (guard == NULL) {
                    head_fault = OG_TRUE;
                } else if (sigsetjmp(guard->jb, 1) != 0) {
                    cm_ub_guard_leave();
                    guard = NULL;
                    head_fault = OG_TRUE;
                }
            }
            if (head_fault) {
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(reload_meta_home, "GBP follower reload SIGBUS");
                (void)dtc_gbp_sf_detach_ctrl(session, ctrl, reload_meta_home, "follower reload fault");
                return DTC_GBP_RETRY;
            }
            remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
        }
        if (remote_head_lsn <= ctrl->page->lsn && CHECK_PAGE_PCN(ctrl->page)) {
            OG_LOG_DEBUG_INF("[DTC-GBP-RELOAD-END][%u-%u]: follower skip reload, gen %u, tid:%d",
                ctrl->page_id.file, ctrl->page_id.page, ctrl->gbp_reload_generation,
                (int32)cm_get_current_thread_id());
            return OG_SUCCESS;
        }
        /* leader 失败或页仍过期，尝试接任 leader */
        if (!dtc_buf_gbp_reload_try_begin(session, ctrl)) {
            OG_LOG_RUN_ERR("[DTC-GBP-RELOAD][%u-%u]: failed to take over reload, tid:%d",
                ctrl->page_id.file, ctrl->page_id.page, (int32)cm_get_current_thread_id());
            if (!dtc_gbp_rc_enabled()) {
                (void)dtc_buf_gbp_unhold(session, ctrl, mode);
            }
            return OG_ERROR;
        }
    } else if (!dtc_buf_gbp_reload_try_begin(session, ctrl)) {
        /* BUF_NEED_LOAD_FROM_GBP 等未经 check try_begin 的路径 */
        OG_LOG_RUN_ERR("[DTC-GBP-RELOAD][%u-%u]: failed to begin reload, tid:%d",
            ctrl->page_id.file, ctrl->page_id.page, (int32)cm_get_current_thread_id());
        if (!dtc_gbp_rc_enabled()) {
            (void)dtc_buf_gbp_unhold(session, ctrl, mode);
        }
        return OG_ERROR;
    }

    // OG_LOG_DEBUG_INF("[DTC-GBP-RELOAD-BEGIN][%u-%u]: remote lsn(%llu), local lsn(%llu), gen %u, tid:%d",
    //     ctrl->page_id.file, ctrl->page_id.page,
    //     *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN), ctrl->page->lsn,
    //     ctrl->gbp_reload_generation, (int32)cm_get_current_thread_id());

    ret = dtc_buf_copy_from_gbp_shmem(session, ctrl, lock_offset, 2);
    if (ret != OG_SUCCESS) {
        dtc_buf_gbp_reload_end(session, ctrl, OG_FALSE);
        if (!dtc_gbp_rc_enabled()) {
            /* Switch-off path: release the reference and report a fatal load error. */
            (void)dtc_buf_gbp_unhold(session, ctrl, mode);
            return OG_ERROR;
        }
        if (ret != DTC_GBP_RETRY) {
            OG_LOG_RUN_WAR("[BUFFER-GBP] copy_from_gbp_shmem fail: local buffer file id %u, page id %u. "
                "remote file %u, remote page %u",
                shmem_page_meta->file_id, shmem_page_meta->page_id, ctrl->page_id.file, ctrl->page_id.page);
        }
        return ret;
    }

    heap_page_t *heap_page = (heap_page_t *)ctrl->page;
    // OG_LOG_DEBUG_INF("[DTC_HEAP_COPY_GBP] page[%u-%u], oid: %d, page addr: %p, page_lsn %llu, page addr by meta: %p, "
    //                "meta addr: %p.", AS_PAGID(heap_page->head.id).file, AS_PAGID(heap_page->head.id).page,
    //                heap_page->oid, ctrl->shmem_page_addr, heap_page->head.lsn,

    // check page identifier of remote buf meta with remote page
    uint16 meta_file = 0;
    uint32 meta_page = 0;
    uint64 remote_tail_lsn = 0;
    {
        bool32 post_fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (reload_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                post_fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                post_fault = OG_TRUE;
            }
        }
        if (!post_fault) {
            meta_file = shmem_page_meta->file_id;
            meta_page = shmem_page_meta->page_id;
            remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
        }
        if (post_fault) {
            dtc_buf_gbp_reload_end(session, ctrl, OG_FALSE);
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(reload_meta_home, "GBP reload post-copy SIGBUS");
            (void)dtc_gbp_sf_detach_ctrl(session, ctrl, reload_meta_home, "reload post-copy fault");
            return DTC_GBP_RETRY;
        }
    }
    {
        bool32 tail_fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (reload_guarded) {
            guard = cm_ub_guard_enter(CM_UB_PAGE_LO(shmem_page_addr),
                CM_UB_PAGE_HI((uintptr_t)shmem_page_addr + DEFAULT_PAGE_SIZE(session) - 1));
            if (guard == NULL) {
                tail_fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                tail_fault = OG_TRUE;
            }
        }
        if (tail_fault) {
            dtc_buf_gbp_reload_end(session, ctrl, OG_FALSE);
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(reload_meta_home, "GBP reload tail SIGBUS");
            (void)dtc_gbp_sf_detach_ctrl(session, ctrl, reload_meta_home, "reload tail fault");
            return DTC_GBP_RETRY;
        }
        remote_tail_lsn = *gbp_tail_ptr_from_page(shmem_page_addr, DEFAULT_PAGE_SIZE(session));
    }

    if (meta_file != AS_PAGID(heap_page->head.id).file ||
        meta_page != AS_PAGID(heap_page->head.id).page) {
        datafile_t *df = NULL;
        df = DATAFILE_GET(session, ctrl->page_id.file);
        dtc_buf_gbp_reload_end(session, ctrl, OG_FALSE);
        if (!dtc_gbp_rc_enabled()) {
            /* Switch-off path: unlock before reporting the invalid page. */
            ret = dtc_buf_gbp_unhold(session, ctrl, mode);
            if (ret != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[BUFFER-GBP][%u-%u] failed to unlock shmem page.", ctrl->page_id.file,
                    ctrl->page_id.page);
                return ret;
            }
        }
        OG_LOG_RUN_ERR("[BUFFER-GBP] page in gbp %u-%u is incorret: local buffer file id %u, page id %u, file name %s",
                       meta_file, meta_page, ctrl->page_id.file, ctrl->page_id.page,
                       df->ctrl->name);
        return OG_ERROR;
    }

    if (remote_head_lsn != remote_tail_lsn) {
        /* Defensive check: the pre-commit check in dtc_buf_copy_from_gbp_shmem() should have caught this. */
        OG_LOG_RUN_ERR("[DTC-GBP-COPY][%u-%u]: head/tail lsn mismatch, head lsn(%llu), tail lsn(%llu), pcn: %u, "
            "tail pcn: %u", ctrl->page_id.file, ctrl->page_id.page, remote_head_lsn, remote_tail_lsn,
            (ctrl->page)->pcn, PAGE_TAIL(ctrl->page)->pcn);
        dtc_buf_gbp_log_lsn_mismatch_diag(session, ctrl, shmem_page_meta, remote_head_lsn, remote_tail_lsn,
            "copy_from_gbp", mode, OG_FALSE,
            ub_rw_lock_get_readonly((ub_rw_lock_t *)(uintptr_t)shmem_page_meta->lock_ptr));
        dtc_buf_gbp_reload_end(session, ctrl, OG_FALSE);
        if (!dtc_gbp_rc_enabled()) {
            /* Switch-off path: unlock before returning the mismatch. */
            ret = dtc_buf_gbp_unhold(session, ctrl, mode);
            if (ret != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[DTC-GBP][%u-%u] failed to unlock shmem page.", ctrl->page_id.file,
                    ctrl->page_id.page);
                return ret;
            }
        }
        return OG_ERROR;
    }

    // to do: dtc_update_lsn(session, remote_head_lsn), need to think how to set.
    // to do：dtc_update_scn(session, ctrl->scn); need to think how to set.
    dtc_update_lsn(session, remote_head_lsn);

    /*
     * lock_mode and transfer_status no need for page in gbp. When gbp page is transfer back to local buffer,
     * we must consider how to handel ctrl->lock_mode.
     */
    ctrl->lock_mode = DRC_LOCK_NULL;
    ctrl->transfer_status = BUF_TRANS_NONE;

    // ctrl->load_status need to set BUF_IS_LOADED, because commit need to check this status
    ctrl->load_status = (uint8)BUF_IS_LOADED;

    dtc_buf_gbp_reload_end(session, ctrl, OG_TRUE);
    OG_LOG_DEBUG_INF("[DTC-GBP-RELOAD-END][%u-%u]: reload success, gen %u, pcn_ok 1, tid:%d",
        ctrl->page_id.file, ctrl->page_id.page, ctrl->gbp_reload_generation,
        (int32)cm_get_current_thread_id());
    // if (((heap_page_t *)ctrl->page)->head.type == PAGE_TYPE_PCRH_DATA) {
    // }

    return OG_SUCCESS;
}

status_t dtc_buf_try_load_from_gbp(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode)
{
    if (SECUREC_LIKELY(!session->kernel->attr.enable_gbp_rc)) {
        return dtc_buf_try_load_from_gbp_base(session, ctrl, mode);
    }
    return dtc_buf_try_load_from_gbp_rc(session, ctrl, mode);
}

/*
 * Switch-off body: the master implementation, duplicated so the hot
 * path carries no server-fault guards or sigsetjmp.
 */
status_t dtc_buf_try_store_to_gbp_base(knl_session_t *session, buf_ctrl_t *ctrl, uint64 curr_lsn)
{
    DTC_UB_ADDRESS_SCOPE_OR_RETURN(ctrl->shmem_page_meta, DTC_GBP_RETRY);
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    page_head_t *shmem_page_addr = ctrl->shmem_page_addr;
    uint8 curr_node_id = DCS_SELF_INSTID(session);
    errno_t err;

    if (shmem_page_meta == NULL || shmem_page_addr == NULL ||
        shmem_page_meta->generation != ctrl->gbp_slot_generation ||
        shmem_page_meta->generation == UINT32_MAX ||
        shmem_page_meta->file_id != ctrl->page_id.file || shmem_page_meta->page_id != ctrl->page_id.page) {
        OG_LOG_DEBUG_INF("[DTC-GBP-STORE][%u-%u] skip store, slot=%u-%u gen=%u ctrl_gen=%u",
            ctrl->page_id.file, ctrl->page_id.page,
            shmem_page_meta != NULL ? shmem_page_meta->file_id : OG_INVALID_ID16,
            shmem_page_meta != NULL ? shmem_page_meta->page_id : OG_INVALID_ID32,
            shmem_page_meta != NULL ? shmem_page_meta->generation : 0, ctrl->gbp_slot_generation);
        return OG_ERROR;
    }

    // to do: check local ctrl page lsn and remote page lsn
    uint64 remote_page_lsn = curr_lsn;

    // Has acquired global lock when copy from gbp -> local
    remote_page_info_t new_shmem_page_meta = {0};
    new_shmem_page_meta.generation = shmem_page_meta->generation;
    new_shmem_page_meta.is_hot = shmem_page_meta->is_hot;
    new_shmem_page_meta.lock_ptr = shmem_page_meta->lock_ptr;
    new_shmem_page_meta.head_lsn = remote_page_lsn;
    new_shmem_page_meta.file_id = ctrl->page_id.file;
    new_shmem_page_meta.page_id = ctrl->page_id.page;
    new_shmem_page_meta.claimed_owner = shmem_page_meta->claimed_owner;
    new_shmem_page_meta.touch_number = shmem_page_meta->touch_number + 1;
    new_shmem_page_meta.ref_num = 0;
    new_shmem_page_meta.xlog_owner_node = curr_node_id;
    remote_page_info_set_timeline_id(&new_shmem_page_meta,
                                     session->kernel->db.ctrl.core.instance_timeline_id[curr_node_id]);

    char *page_tail_lsn_addr = (char *)gbp_tail_ptr_from_page(shmem_page_addr, DEFAULT_PAGE_SIZE(session));
    uint64 page_tail_lsn = remote_page_lsn;

    err = memcpy_s(shmem_page_meta, offsetof(remote_page_info_t, ckpt_flush_state), &new_shmem_page_meta,
                   offsetof(remote_page_info_t, ckpt_flush_state));
    knl_securec_check(err);

    err = memcpy_s(shmem_page_addr, DEFAULT_PAGE_SIZE(session), ctrl->page, DEFAULT_PAGE_SIZE(session));
    knl_securec_check(err);

    err = memcpy_s(page_tail_lsn_addr, sizeof(uint64), &page_tail_lsn, sizeof(uint64));
    knl_securec_check(err);

#ifdef DB_DEBUG_VERSION
    uint64 ctrl_page_lsn = ctrl->page->lsn;
    uint64 remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
    uint64 remote_tail_lsn = *gbp_tail_ptr_from_page(shmem_page_addr, DEFAULT_PAGE_SIZE(session));
    // Release global Lock: drc_gbp_distribute_unlock(session, lock_ptr, page_req->page_id, LATCH_MODE_X);
    OG_LOG_DEBUG_INF("[OG_LOG_DEBUG_INF][%u-%u]: Success to copy page to gbp, current page lsn: %llu, "
        "remote page lsn head: %llu, remote page lsn tail: %llu", ctrl->page_id.file, ctrl->page_id.page,
        ctrl_page_lsn, remote_head_lsn, remote_tail_lsn);
#endif
    return OG_SUCCESS;
}

static status_t dtc_buf_try_store_to_gbp_rc(knl_session_t *session, buf_ctrl_t *ctrl, uint64 curr_lsn)
{
    DTC_UB_ADDRESS_SCOPE_OR_RETURN(ctrl->shmem_page_meta, DTC_GBP_RETRY);
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    page_head_t *shmem_page_addr = ctrl->shmem_page_addr;
    uint8 curr_node_id = DCS_SELF_INSTID(session);
    bool32 rc_on = session->kernel->attr.enable_gbp_rc;
    uint32 home = SECUREC_UNLIKELY(rc_on) ? dtc_gbp_sf_addr_home(shmem_page_meta) : DTC_UB_POOL_NODES;
    bool32 guarded = (bool32)(SECUREC_UNLIKELY(rc_on) && dtc_gbp_sf_enabled() && home < DTC_UB_POOL_NODES &&
        home != (uint32)curr_node_id);
    remote_page_info_t new_shmem_page_meta = {0};
    char *page_tail_lsn_addr = NULL;
    uint64 page_tail_lsn = curr_lsn;
    errno_t err;

    if (shmem_page_meta == NULL || shmem_page_addr == NULL) {
        return OG_ERROR;
    }
    if (SECUREC_UNLIKELY(rc_on) && home < DTC_UB_POOL_NODES && dtc_gbp_sf_is_down(home)) {
        return DTC_GBP_HOME_DOWN;
    }
    if (guarded && !cm_ub_guard_available()) {
        return DTC_GBP_GUARD_UNAVAILABLE;
    }

    /* Phase 1: validate the shared identity and build the new metadata.  A
     * peer-home slot is behind a guard; a self-home slot has no dying server
     * behind it and keeps the direct fast path. */
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                return DTC_GBP_GUARD_UNAVAILABLE;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(home, "GBP store SIGBUS");
                return DTC_GBP_STORE_ABANDONED;
            }
        }
        if (shmem_page_meta->generation != ctrl->gbp_slot_generation ||
            shmem_page_meta->generation == UINT32_MAX ||
            shmem_page_meta->file_id != ctrl->page_id.file ||
            shmem_page_meta->page_id != ctrl->page_id.page) {
            OG_LOG_DEBUG_INF("[DTC-GBP-STORE][%u-%u] skip store, slot=%u-%u gen=%u ctrl_gen=%u",
                ctrl->page_id.file, ctrl->page_id.page, shmem_page_meta->file_id, shmem_page_meta->page_id,
                shmem_page_meta->generation, ctrl->gbp_slot_generation);
            return OG_ERROR;
        }
        /* Diagnostic: a store whose base image is older than the version
         * already published in the slot overwrites another node's updates
         * (including row locks).  The slot X lock held by the caller makes
         * this head_lsn stable.  RC only: keep the OFF store path unchanged. */
        if (SECUREC_UNLIKELY(rc_on)) {
            uint64 prev_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
            uint64 dml_base_lsn = ctrl->gbp_dml_base_lsn;
            if (SECUREC_UNLIKELY(prev_head_lsn != 0 && dml_base_lsn != 0 && prev_head_lsn > dml_base_lsn)) {
                OG_LOG_RUN_WAR("[DTC-GBP-STORE-STALE-BASE][%u-%u] dml_base_lsn=%llu slot_head=%llu "
                    "prev_owner=%u page_lsn=%llu curr_lsn=%llu pcn=%u slot_gen=%u tid=%d",
                    ctrl->page_id.file, ctrl->page_id.page, dml_base_lsn, prev_head_lsn,
                    (uint32)shmem_page_meta->xlog_owner_node, (uint64)ctrl->page->lsn, curr_lsn,
                    (uint32)ctrl->page->pcn, shmem_page_meta->generation,
                    (int32)cm_get_current_thread_id());
            }
        }
        new_shmem_page_meta.generation = shmem_page_meta->generation;
        new_shmem_page_meta.is_hot = shmem_page_meta->is_hot;
        new_shmem_page_meta.lock_ptr = shmem_page_meta->lock_ptr;
        new_shmem_page_meta.head_lsn = curr_lsn;
        new_shmem_page_meta.file_id = ctrl->page_id.file;
        new_shmem_page_meta.page_id = ctrl->page_id.page;
        new_shmem_page_meta.claimed_owner = shmem_page_meta->claimed_owner;
        new_shmem_page_meta.touch_number = shmem_page_meta->touch_number + 1;
        new_shmem_page_meta.ref_num = 0;
        new_shmem_page_meta.xlog_owner_node = curr_node_id;
        remote_page_info_set_timeline_id(&new_shmem_page_meta,
            session->kernel->db.ctrl.core.instance_timeline_id[curr_node_id]);
    }

    /* Phase 2: publish the metadata. */
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                return DTC_GBP_GUARD_UNAVAILABLE;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(home, "GBP store meta SIGBUS");
                return DTC_GBP_STORE_ABANDONED;
            }
        }
        err = memcpy_s(shmem_page_meta, offsetof(remote_page_info_t, ckpt_flush_state), &new_shmem_page_meta,
                       offsetof(remote_page_info_t, ckpt_flush_state));
        knl_securec_check(err);
    }

    /* Phase 3: copy the page body and its tail LSN. */
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (guarded) {
            guard = cm_ub_guard_enter(CM_UB_PAGE_LO(shmem_page_addr),
                CM_UB_PAGE_HI((uintptr_t)shmem_page_addr + DEFAULT_PAGE_SIZE(session) - 1));
            if (guard == NULL) {
                return DTC_GBP_GUARD_UNAVAILABLE;
            }
            if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
                dtc_gbp_sf_mark_down(home, "GBP store page SIGBUS");
                return DTC_GBP_STORE_ABANDONED;
            }
        }
        /* Diagnostic: a store must not drop an active ITL owned by the peer.
         * Compare the slot body that is about to be overwritten with the new
         * body; an active peer ITL that disappears means the peer's row lock
         * was silently discarded by this page version.  RC only: walks the
         * whole dir array on every store, keep it off the OFF hot path. */
        if (SECUREC_UNLIKELY(rc_on)) {
            page_head_t *old_head = (page_head_t *)shmem_page_addr;
            heap_page_t *new_page = (heap_page_t *)ctrl->page;
            if (old_head->type == PAGE_TYPE_PCRH_DATA && new_page->head.type == PAGE_TYPE_PCRH_DATA &&
                old_head->size_units != 0 && PAGE_SIZE(*old_head) == PAGE_SIZE(new_page->head)) {
                heap_page_t *old_page = (heap_page_t *)old_head;
                uint32 old_itls = (uint32)old_page->itls;
                uint32 new_itls = (uint32)new_page->itls;
                if (old_itls > 0 && old_itls <= 64 && new_itls > 0 && new_itls <= 64) {
                    uint32 itl_count = (old_itls < new_itls) ? old_itls : new_itls;
                    for (uint32 i = 0; i < itl_count; i++) {
                        pcr_itl_t *oi = pcrh_get_itl(old_page, (uint8)i);
                        pcr_itl_t *ni = pcrh_get_itl(new_page, (uint8)i);
                        uint32 old_owner = (uint32)(oi->xid.xmap.seg_id / OG_MAX_UNDO_SEGMENT);
                        if (oi->is_active && oi->xid.value != 0 && oi->xid.value != ni->xid.value &&
                            old_owner != (uint32)curr_node_id) {
                            OG_LOG_RUN_WAR("[DTC-GBP-STORE-ITL-DROP][%u-%u] itl=%u old_xid=%u-%u-%u "
                                "old_owner=%u new_xid=%u-%u-%u new_active=%u old_lsn=%llu old_pcn=%u "
                                "new_lsn=%llu new_pcn=%u store_lsn=%llu owner=%u tid=%d",
                                ctrl->page_id.file, ctrl->page_id.page, i,
                                (uint32)oi->xid.xmap.seg_id, (uint32)oi->xid.xmap.slot, oi->xid.xnum,
                                old_owner, (uint32)ni->xid.xmap.seg_id, (uint32)ni->xid.xmap.slot,
                                ni->xid.xnum, (uint32)ni->is_active, (uint64)old_page->head.lsn,
                                (uint32)old_page->head.pcn, (uint64)new_page->head.lsn,
                                (uint32)new_page->head.pcn, curr_lsn, (uint32)curr_node_id,
                                (int32)cm_get_current_thread_id());
                        }
                    }
                }
            }
        }
        page_tail_lsn_addr = (char *)gbp_tail_ptr_from_page(shmem_page_addr, DEFAULT_PAGE_SIZE(session));
        err = memcpy_s(shmem_page_addr, DEFAULT_PAGE_SIZE(session), ctrl->page, DEFAULT_PAGE_SIZE(session));
        knl_securec_check(err);
        err = memcpy_s(page_tail_lsn_addr, sizeof(uint64), &page_tail_lsn, sizeof(uint64));
        knl_securec_check(err);
    }
#ifdef DB_DEBUG_VERSION
    uint64 ctrl_page_lsn = ctrl->page->lsn;
    uint64 remote_head_lsn = *(uint64 *)((uint8 *)shmem_page_meta + OFFSET_HEAD_LSN);
    uint64 remote_tail_lsn = *gbp_tail_ptr_from_page(shmem_page_addr, DEFAULT_PAGE_SIZE(session));
    // Release global Lock: drc_gbp_distribute_unlock(session, lock_ptr, page_req->page_id, LATCH_MODE_X);
    OG_LOG_DEBUG_INF("[OG_LOG_DEBUG_INF][%u-%u]: Success to copy page to gbp, current page lsn: %llu, "
        "remote page lsn head: %llu, remote page lsn tail: %llu", ctrl->page_id.file, ctrl->page_id.page,
        ctrl_page_lsn, remote_head_lsn, remote_tail_lsn);
#endif
    return OG_SUCCESS;
}

status_t dtc_buf_try_store_to_gbp(knl_session_t *session, buf_ctrl_t *ctrl, uint64 curr_lsn)
{
    if (SECUREC_LIKELY(!session->kernel->attr.enable_gbp_rc)) {
        return dtc_buf_try_store_to_gbp_base(session, ctrl, curr_lsn);
    }
    return dtc_buf_try_store_to_gbp_rc(session, ctrl, curr_lsn);
}
