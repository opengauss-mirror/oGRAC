/* -------------------------------------------------------------------------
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
 */
#include "knl_cluster_module.h"
#include "dtc_ub_reclaim.h"
#include "dtc_remote_buffer.h"
#include "dtc_drc.h"
#include "dtc_gbp_recovery.h"
#include "dtc_gbp_server_fault.h"
#include "dtc_shmem_scn.h"
#include "knl_ckpt.h"
#include "cm_ubs_mem.h"
#include "cm_ub_fault.h"
#include <pthread.h>
#include <sys/random.h>

typedef struct st_ub_reclaim_task {
    char *base;
    uint64 bytes;
    uint64 generation;
    uint64 epoch;
    uint32 collector;
    char name[DTC_UB_POOL_NAME_BYTES];
    bool32 attached;
    bool32 requested;
    bool32 sdk_unmapped;
    bool32 sdk_deleted;
    bool32 retain_object;
    bool32 sdk_blocked;
    const char *retention_reason;
} ub_reclaim_task_t;

static ub_reclaim_task_t g_ub_tasks[DTC_UB_POOL_NODES];
static pthread_mutex_t g_ub_reclaim_lock = PTHREAD_MUTEX_INITIALIZER;
static thread_t g_ub_reclaim_thread;
static knl_session_t *g_ub_reclaim_session;
static bool32 g_ub_reclaim_started;
static uint64 g_ub_incarnation;

static status_t ub_random_generation(uint64 *generation)
{
    ssize_t n;
    do {
        n = getrandom(generation, sizeof(*generation), 0);
    } while (n < 0 && errno == EINTR);
    return n == sizeof(*generation) && *generation != 0 ? OG_SUCCESS : OG_ERROR;
}

status_t dtc_ub_pool_initialize(remote_sga_t *sga, const char *name)
{
    if (!dtc_gbp_rc_enabled()) {
        return OG_SUCCESS;
    }
    uint32 self = g_instance->kernel.id;
    ub_pool_header_t *header = (ub_pool_header_t *)sga->remote_buf_addr[self];
    uint64 generation = 0;
    /* Pool generation and process incarnation need not share a lifetime. */
    if (self >= DTC_UB_POOL_NODES || header == NULL ||
        (g_ub_incarnation == 0 && ub_random_generation(&g_ub_incarnation) != OG_SUCCESS) ||
        ub_random_generation(&generation) != OG_SUCCESS) {
        return OG_ERROR;
    }
    dtc_ub_control_publish(&header->ready, 0);
    header->generation = generation;
    header->format = DTC_UB_POOL_FORMAT;
    header->header_bytes = DTC_UB_POOL_HEADER_BYTES;
    header->owner = self;
    header->mapping_bytes = sga->remote_total_pool_size;
    header->collector = OG_INVALID_ID32;
    if (strcpy_s(header->object_name, sizeof(header->object_name), name) != EOK) {
        return OG_ERROR;
    }
    for (uint32 node = 0; node < DTC_UB_POOL_NODES; node++) {
        (void)memset_s(&header->slots[node], sizeof(header->slots[node]), 0, sizeof(header->slots[node]));
    }
    header->slots[self].incarnation = g_ub_incarnation;
    dtc_ub_control_publish(&header->data_safe_epoch, 0);
    dtc_ub_control_publish(&header->close_epoch, 0);
    dtc_ub_control_publish(&header->ready, DTC_UB_POOL_READY);
    OG_LOG_RUN_INF("[UB-POOL] initialize node=%u generation=%llu incarnation=%llu name=%s", self, generation,
        g_ub_incarnation, name);
    return dtc_ub_pool_attach(sga, self, name);
}

status_t dtc_ub_pool_attach_locked(remote_sga_t *sga, uint32 node, const char *name)
{
    if (!dtc_gbp_rc_enabled()) {
        return OG_SUCCESS;
    }
    uint32 self = g_instance->kernel.id;
    dtc_ub_local_set_self(self);
    ub_pool_header_t *header = (ub_pool_header_t *)sga->remote_buf_addr[node];
    if (node >= DTC_UB_POOL_NODES || self >= DTC_UB_POOL_NODES || header == NULL) {
        OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20, "[UB-ATTACH] bad args node=%u self=%u header=%p name=%s",
            node, self, (void *)header, name);
        return OG_ERROR;
    }
    if (dtc_ub_control_load(&header->ready) != DTC_UB_POOL_READY || header->format != DTC_UB_POOL_FORMAT ||
        header->header_bytes != DTC_UB_POOL_HEADER_BYTES || header->owner != node ||
        header->mapping_bytes != sga->remote_total_pool_size || header->generation == 0 ||
        strcmp(header->object_name, name) != 0 || dtc_ub_control_load(&header->close_epoch) != 0) {
        OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[UB-ATTACH] header invalid node=%u self=%u ready=%llu format=%llu/%u hbytes=%llu/%u "
            "owner=%llu/%u map=%llu/%llu generation=%llu object=%s/%s close_epoch=%llu", node, self,
            (uint64)dtc_ub_control_load(&header->ready), header->format, (uint32)DTC_UB_POOL_FORMAT,
            header->header_bytes, (uint32)DTC_UB_POOL_HEADER_BYTES, header->owner, node, header->mapping_bytes,
            sga->remote_total_pool_size, header->generation, header->object_name, name,
            (uint64)dtc_ub_control_load(&header->close_epoch));
        return OG_ERROR;
    }
    if (g_ub_incarnation == 0 && ub_random_generation(&g_ub_incarnation) != OG_SUCCESS) {
        OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20, "[UB-ATTACH] incarnation generation failed node=%u", node);
        return OG_ERROR;
    }
    ub_release_slot_t *slot = &header->slots[self];
    uint64 old = __sync_val_compare_and_swap(&slot->incarnation, 0, g_ub_incarnation);
    if (old != 0 && old != g_ub_incarnation) {
        /* A SIGKILLed predecessor leaves its incarnation in every peer pool
         * header.  CMS allows a single instance per node, so this process owns
         * the slot; take it over and clear the stale close/fence epochs of the
         * previous lifetime. */
        (void)__sync_lock_test_and_set(&slot->incarnation, g_ub_incarnation);
        dtc_ub_control_publish(&slot->request_epoch, 0);
        dtc_ub_control_publish(&slot->quiesced_epoch, 0);
        dtc_ub_control_publish(&slot->no_access_epoch, 0);
        dtc_ub_control_publish(&slot->fenced_epoch, 0);
        dtc_ub_control_publish(&slot->departed_epoch, 0);
        OG_LOG_RUN_WAR("[UB-ATTACH] node=%u takes over stale incarnation old=%llu new=%llu pool=%s",
            node, old, g_ub_incarnation, name);
    }
    if (dtc_ub_control_load(&header->close_epoch) != 0 ||
        dtc_ub_control_load(&header->ready) != DTC_UB_POOL_READY) {
        OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[UB-ATTACH] pool closed after CAS node=%u self=%u generation=%llu close_epoch=%llu ready=%llu", node,
            self, header->generation, (uint64)dtc_ub_control_load(&header->close_epoch),
            (uint64)dtc_ub_control_load(&header->ready));
        return OG_ERROR;
    }
    ub_reclaim_task_t *task = &g_ub_tasks[node];
    if (!task->attached) {
        task->base = (char *)header;
        task->bytes = header->mapping_bytes;
        task->generation = header->generation;
        if (strcpy_s(task->name, sizeof(task->name), name) != EOK ||
            !dtc_ub_local_attach(node, header, task->bytes, task->generation)) {
            OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[UB-ATTACH] local attach failed node=%u self=%u generation=%llu name=%s", node, self,
                header->generation, name);
            return OG_ERROR;
        }
        task->attached = OG_TRUE;
    }
    if (task->generation != header->generation) {
        OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[UB-ATTACH] generation mismatch node=%u self=%u task=%llu header=%llu", node, self, task->generation,
            header->generation);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}
void dtc_ub_mapping_begin(void)
{
    if (!dtc_gbp_rc_enabled()) {
        return;
    }
    pthread_mutex_lock(&g_ub_reclaim_lock);
}
void dtc_ub_mapping_end(void)
{
    if (!dtc_gbp_rc_enabled()) {
        return;
    }
    pthread_mutex_unlock(&g_ub_reclaim_lock);
}
status_t dtc_ub_pool_attach(remote_sga_t *sga, uint32 node, const char *name)
{
    if (!dtc_gbp_rc_enabled()) {
        return OG_SUCCESS;
    }
    dtc_ub_mapping_begin();
    status_t status = dtc_ub_pool_attach_locked(sga, node, name);
    dtc_ub_mapping_end();
    return status;
}

/*
 * Leave reform unmaps and deallocates the departed node's pool, which leaves a
 * DEALLOCATED/UNMAPPED tombstone in g_ub_local[].  A rejoined node allocates a
 * brand-new object; without releasing the tombstone dtc_ub_map_allowed() stays
 * false forever, the first GBP page owned by that node never maps, and every
 * reader of that node's pages retries without progress.  Caller holds
 * g_ub_reclaim_lock.
 */
void dtc_ub_reclaim_reset_slot(uint32 node)
{
    if (!dtc_gbp_rc_enabled() || node >= DTC_UB_POOL_NODES || node == g_instance->kernel.id) {
        return;
    }
    ub_local_state_t state = dtc_ub_local_state(node);
    if (state != UB_LOCAL_DEALLOCATED && state != UB_LOCAL_UNMAPPED) {
        return;
    }
    cluster_view_t view;
    rc_get_cluster_view(&view, OG_FALSE);
    if (!rc_bitmap64_exist(&view.bitmap, node)) {
        /* The peer has not rejoined; keep the tombstone of the old generation. */
        return;
    }
    ub_reclaim_task_t *task = &g_ub_tasks[node];
    if (task->attached && !task->sdk_deleted) {
        OG_LOG_RUN_INF("[UB-RECLAIM] node=%u rejoined; releasing local slot for old pool %s generation=%llu",
                       node, task->name, task->generation);
    }
    (void)memset_s(task, sizeof(*task), 0, sizeof(*task));
    task->collector = OG_INVALID_ID32;
    dtc_ub_local_reset(node);
    OG_LOG_RUN_INF("[UB-RECLAIM] node=%u rejoined, released local slot of old state=%u for remap", node,
                   (uint32)state);
}

static bool32 ub_task_validate(ub_reclaim_task_t *task, uint32 node, ub_pool_header_t *header)
{
    return dtc_ub_control_load(&header->ready) == DTC_UB_POOL_READY &&
        header->generation == task->generation && header->owner == node &&
        header->slots[g_instance->kernel.id].incarnation == g_ub_incarnation &&
        header->mapping_bytes == task->bytes && strcmp(task->name, header->object_name) == 0;
}

static bool32 ub_forget_local_bindings(knl_session_t *session, uint32 home)
{
    /* Admission is closed and all earlier users/completions have drained. */
    for (uint32 part = 0; part < session->kernel->buf_ctx.buf_set_count; part++) {
        buf_set_t *set = &session->kernel->buf_ctx.buf_set[part];
        for (uint32 slot = 0; slot < set->hwm; slot++) {
            buf_ctrl_t *ctrl = &set->ctrls[slot];
            if (dtc_ub_address_node(ctrl->shmem_page_meta) != home) {
                continue;
            }
            uint32 bucket_id = ctrl->bucket_id;
            if (bucket_id == OG_INVALID_ID32) {
                continue; /* An unpublished ctrl is reset before it can be reused. */
            }
            buf_bucket_t *bucket = BUF_GET_BUCKET(set, bucket_id);
            cm_spin_lock(&bucket->lock, NULL);
            if (ctrl->bucket_id != bucket_id || dtc_ub_address_node(ctrl->shmem_page_meta) != home) {
                cm_spin_unlock(&bucket->lock);
                continue;
            }
            /* Never detach an active page or silently lose a dirty owner. */
            if (ctrl->ref_num != 0 || ctrl->gbp_reload_in_progress || ctrl->gbp_lock_mode != 0 ||
                ctrl->is_readonly || ctrl->gbp_store_pending ||
                (ctrl->is_dirty && ctrl->lock_mode != DRC_LOCK_EXCLUSIVE)) {
                cm_spin_unlock(&bucket->lock);
                return OG_FALSE;
            }
            ctrl->shmem_page_meta = NULL;
            ctrl->shmem_page_addr = NULL;
            ctrl->is_in_gbp = OG_FALSE;
            if (ctrl->load_status == BUF_NEED_LOAD_FROM_GBP) {
                ctrl->load_status = BUF_NEED_LOAD;
                ctrl->force_request = OG_TRUE;
            }
            cm_spin_unlock(&bucket->lock);
        }
    }
    return dtc_gbp_recovery_forget_pool(home) == OG_SUCCESS;
}

static bool32 ub_reclaim_sdk_retryable(int ret)
{
    /* IN_USING waits for the peer to drop the old object; NET is a transient
     * UBSM service/IPC failure.  Neither is evidence that the operation is
     * permanently invalid, so both must stay retryable instead of parking the
     * task in sdk_blocked/retain_object forever. */
    return (bool32)(ret == UBSM_ERR_IN_USING || ret == UBSM_ERR_NET);
}

static void ub_reclaim_sdk(ub_reclaim_task_t *task, uint32 node)
{
    remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
    if (!task->sdk_unmapped) {
        int ret = ubsmem_shmem_unmap(task->base, task->bytes);
        if (ret != UBSM_OK) {
            if (!ub_reclaim_sdk_retryable(ret)) {
                task->sdk_blocked = OG_TRUE;
                task->retain_object = OG_TRUE;
                task->retention_reason = "SDK unmap result requires inspection";
            }
            OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[UB-RECLAIM] unmap pending node=%u generation=%llu ret=%d", node, task->generation, ret);
            return;
        }
        task->sdk_unmapped = OG_TRUE;
        if (node == g_instance->kernel.id) {
            sga->data_buf = NULL;
            sga->lock_buf = NULL;
            sga->node_flush_lsn = NULL;
            shmem_scn_invalidate_cache();
        }
        sga->map_success[node] = OG_FALSE;
        sga->remote_buf_addr[node] = NULL;
        dtc_ub_local_unmapped(node);
        if (node != g_instance->kernel.id) {
            OG_LOG_RUN_INF("[UB-RECLAIM] unmapped local peer pool node=%u name=%s generation=%llu; "
                           "object cleanup is peer-owned", node, task->name, task->generation);
        }
    }
    if (dtc_ub_pool_is_down(node)) {
        /* The backing server is gone; only the local mapping can be safely torn
         * down here.  The dead object is retained for the peer's next
         * incarnation / server-fault cleanup, and the process-crash recovery
         * quarantine must still be released once local teardown is complete.
         * dtc_gbp_recovery_reset() re-checks handoff/retire/forget/local state,
         * so it is a no-op for server-fault recovery or an unfinished epoch. */
        dtc_gbp_recovery_reset();
        return;
    }
    if (task->collector != g_instance->kernel.id || task->sdk_deleted || task->retain_object) {
        return;
    }
    int ret = ubsmem_shmem_deallocate(task->name);
    /*
     * The local mapping is already gone.  If the object no longer exists, the
     * old pool is already released: retrying cannot produce UBSM_OK, and
     * treating this as a failure would leave the retired epoch quarantined
     * forever.  Treat NOT_FOUND as an idempotent delete success.
     */
    bool32 already_absent = (ret == UBSM_ERR_NOT_FOUND && task->sdk_unmapped);
    if (ret != UBSM_OK && !already_absent) {
        if (!ub_reclaim_sdk_retryable(ret)) {
            task->sdk_blocked = OG_TRUE;
            task->retain_object = OG_TRUE;
            task->retention_reason = "SDK delete result requires inspection";
        }
        /* IN_USING and unexpected errors are not deletion certificates. */
        OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[UB-RECLAIM] delete pending name=%s generation=%llu ret=%d", task->name, task->generation, ret);
        return;
    }
    task->sdk_deleted = OG_TRUE;
    dtc_ub_local_deleted(node);
    if (already_absent) {
        OG_LOG_RUN_INF("[UB-RECLAIM] object already absent node=%u name=%s generation=%llu; treating as deleted",
            node, task->name, task->generation);
    } else {
        OG_LOG_RUN_INF("[UB-RECLAIM] deallocated node=%u name=%s generation=%llu", node, task->name, task->generation);
    }
    /* The old epoch's pool object is gone.  Release the recovery quarantine so
     * a later reform (node rejoin / view update) can initialize a fresh epoch;
     * dtc_gbp_recovery_reset() re-checks handoff, retire and teardown itself. */
    dtc_gbp_recovery_reset();
}

/*
 * A process-crash recovery that completed its handoff checkpoint may still
 * lose the peer mapping before the rejoin/release handshake: an OS panic keeps
 * the peer pool readable while the kernel is stuck, and only the reboot kills
 * it.  The header is gone at that point, so finish the survivor-owned teardown
 * locally instead of waiting for a header handshake that can only fault:
 * once handoff is complete and every binding is retired, drain local users,
 * drop the bindings, seal and unmap the dead pool.  ub_reclaim_sdk() then
 * releases the recovery quarantine; the object itself stays peer-owned for
 * the peer's next incarnation.
 */
static void ub_reclaim_down_handoff(knl_session_t *session, ub_reclaim_task_t *task, uint32 node)
{
    uint32 home = DTC_UB_POOL_NODES;
    bool32 leave = OG_FALSE;
    if (!dtc_gbp_recovery_release_ready(&home, &leave) || home != node) {
        return;
    }
    if (!dtc_ub_local_close(node) || !dtc_ub_local_idle(node) || !dtc_gbp_ckpt_idle()) {
        return;
    }
    shmem_scn_forget_node(node);
    if (!ub_forget_local_bindings(session, node)) {
        return;
    }
    if (dtc_ub_local_state(node) == UB_LOCAL_DRAINING) {
        dtc_ub_local_seal(node);
    }
    ub_reclaim_sdk(task, node);
}

status_t dtc_ub_server_fault_unmap(uint32 node)
{
    remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
    ub_reclaim_task_t *task;
    ub_local_state_t state;
    int ret;

    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled()) || node >= DTC_UB_POOL_NODES) {
        return OG_ERROR;
    }
    pthread_mutex_lock(&g_ub_reclaim_lock);
    task = &g_ub_tasks[node];
    if (!task->attached || task->sdk_unmapped) {
        pthread_mutex_unlock(&g_ub_reclaim_lock);
        return OG_SUCCESS;
    }
    state = dtc_ub_local_state(node);
    if (state != UB_LOCAL_OPEN && state != UB_LOCAL_DRAINING && state != UB_LOCAL_SEALED) {
        pthread_mutex_unlock(&g_ub_reclaim_lock);
        OG_LOG_RUN_ERR("[GBP-SF] unmap node=%u: invalid local state %u", node, (uint32)state);
        return OG_ERROR;
    }
    /* Never read task->base here: it is the dead mapping.  ubsmem_shmem_unmap
     * only removes the local mapping (and retains the object). */
    ret = ubsmem_shmem_unmap(task->base, task->bytes);
    if (ret == UBSM_ERR_IN_USING) {
        pthread_mutex_unlock(&g_ub_reclaim_lock);
        return DTC_GBP_RETRY;
    }
    if (ret != UBSM_OK) {
        pthread_mutex_unlock(&g_ub_reclaim_lock);
        OG_LOG_RUN_ERR("[GBP-SF] unmap node=%u generation=%llu failed ret=%d", node, task->generation, ret);
        return OG_ERROR;
    }
    task->sdk_unmapped = OG_TRUE;
    sga->map_success[node] = OG_FALSE;
    sga->remote_buf_addr[node] = NULL;
    dtc_ub_local_unmapped(node);
    pthread_mutex_unlock(&g_ub_reclaim_lock);
    return OG_SUCCESS;
}

/*
 * Caller holds g_ub_reclaim_lock (dtc_ub_mapping_begin): the reset must be
 * atomic with the map+attach of the new pool generation in
 * dtc_mmap_remote_data_buf.  g_ub_reclaim_lock is a non-recursive pthread
 * mutex, so this helper must never re-acquire it: a self-deadlock here blocks
 * the calling MES channel thread (the mmap broadcast is processed inline) and
 * every other UB mapper/reclaimer, which stalls the rejoined node's page
 * requests.
 */
status_t dtc_ub_server_fault_reset_node_locked(uint32 node)
{
    ub_reclaim_task_t *task;

    if (SECUREC_LIKELY(!dtc_gbp_rc_enabled()) || node >= DTC_UB_POOL_NODES) {
        return OG_ERROR;
    }
    task = &g_ub_tasks[node];
    if ((task->attached && !task->sdk_unmapped) || !dtc_ub_local_reset_quiesced(node)) {
        return DTC_GBP_RETRY;
    }
    /* The old generation's name/base/timeline must not leak into the attach
     * of the new pool; the new mapping publishes its own values. */
    (void)memset_s(task, sizeof(*task), 0, sizeof(*task));
    OG_LOG_RUN_INF("[GBP-SF] node=%u slot reset for a new pool generation", node);
    return OG_SUCCESS;
}

void dtc_ub_reclaim_poll(knl_session_t *session)
{
    if (!dtc_gbp_rc_enabled()) {
        return;
    }
    pthread_mutex_lock(&g_ub_reclaim_lock);
    for (uint32 node = 0; node < DTC_UB_POOL_NODES; node++) {
        ub_reclaim_task_t *task = &g_ub_tasks[node];
        if (!task->attached || task->sdk_deleted) {
            continue;
        }
        /* A sealed local range is no longer dereferenced: ub_reclaim_sdk()
         * only tears down the local mapping / object.  A down pool must still
         * be allowed to finish this local teardown so process-crash recovery
         * can release its quarantine; only the header-reading paths below need
         * to skip a down pool. */
        if (dtc_ub_local_state(node) >= UB_LOCAL_SEALED) {
            if (!task->sdk_blocked) {
                ub_reclaim_sdk(task, node); /* Never dereference task->base in this branch. */
            }
            continue;
        }
        if (task->sdk_blocked) {
            continue;
        }
        /* A down pool is no longer backed by a live server.  Its task->base
         * header (and every shared word) may fault; server-fault cleanup owns
         * a down pool, except for a process-crash recovery whose handoff was
         * already completed before the peer rebooted.  Finish that teardown
         * locally without touching the dead header. */
        if (dtc_ub_pool_is_down(node)) {
            ub_reclaim_down_handoff(session, task, node);
            continue;
        }
        ub_pool_header_t *header = (ub_pool_header_t *)task->base;
        uint32 self = session->kernel->id;
        bool32 hdr_fault = OG_FALSE;
        cm_ub_guard_frame_t *hdr_guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;

        /*
         * The down bit is published by the first guarded fault, so a poll that
         * races the peer's failure (or a fault-injection overlay being applied
         * region by region) can still dereference the dead header.  Guard the
         * whole header; a fault marks the pool down and skips it this round.
         */
        hdr_guard = cm_ub_guard_enter(CM_UB_OBJ_LO(header),
            CM_UB_OBJ_HI(header, sizeof(ub_pool_header_t)));
        if (hdr_guard == NULL) {
            continue;
        }
        if (sigsetjmp(hdr_guard->jb, 1) != 0) {
            cm_ub_guard_leave();
            hdr_guard = NULL;
            hdr_fault = OG_TRUE;
        }
        if (hdr_fault) {
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(node, "UB reclaim header SIGBUS");
            continue;
        }
        uint64 epoch = dtc_ub_control_load(&header->close_epoch);
        if (epoch == 0 || !ub_task_validate(task, node, header) ||
            header->collector >= DTC_UB_POOL_NODES ||
            dtc_ub_control_load(&header->data_safe_epoch) != epoch ||
            dtc_ub_control_load(&header->slots[self].request_epoch) != epoch) {
            continue;
        }
        if (task->epoch != 0 && task->epoch != epoch) {
            continue;
        }
        task->epoch = epoch;
        task->collector = (uint32)header->collector;
        if (dtc_ub_local_state(node) == UB_LOCAL_OPEN) {
            remote_sga_t *sga = &DRC_RES_CTX->remote_sga;
            sga->retired_flush_lsn[node] = drc_get_node_flush_lsn(sga, node);
            sga->retired_timeline[node] = drc_get_node_timeline_id(sga, node);
        }
        if (!dtc_ub_local_close(node) || !dtc_ub_local_idle(node) || !dtc_gbp_ckpt_idle()) {
            continue;
        }
        shmem_scn_forget_node(node);
        if (!ub_forget_local_bindings(session, node)) {
            continue;
        }
        dtc_ub_control_publish(&header->slots[self].quiesced_epoch, epoch);
        bool32 others_done = OG_TRUE;
        if (task->collector == self) {
            for (uint32 peer = 0; peer < DTC_UB_POOL_NODES; peer++) {
                if (peer == self) {
                    continue;
                }
                others_done = others_done &&
                    (dtc_ub_control_load(&header->slots[peer].no_access_epoch) == epoch ||
                     dtc_ub_control_load(&header->slots[peer].fenced_epoch) == epoch ||
                     dtc_ub_control_load(&header->slots[peer].departed_epoch) != 0);
            }
        }
        if (!others_done && !task->retain_object) {
            continue;
        }
        dtc_ub_control_publish(&header->slots[self].no_access_epoch, epoch);
        dtc_ub_local_seal(node); /* Last SGA access is strictly before this transition. */
        ub_reclaim_sdk(task, node);
    }
    pthread_mutex_unlock(&g_ub_reclaim_lock);
}

static void ub_reclaim_proc(thread_t *thread)
{
    knl_session_t *session = thread->argument;
    cm_set_thread_name("ub reclaim");
    KNL_SESSION_SET_CURR_THREADID(session, cm_get_current_thread_id());
    while (!thread->closed) {
        dtc_ub_reclaim_poll(session);
        cm_sleep(10);
    }
}

status_t dtc_ub_reclaim_start(void)
{
    if (!dtc_gbp_rc_enabled() || g_ub_reclaim_started) {
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(g_knl_callback.alloc_knl_session(OG_TRUE, (knl_handle_t *)&g_ub_reclaim_session));
    if (cm_create_thread(ub_reclaim_proc, 0, g_ub_reclaim_session, &g_ub_reclaim_thread) != OG_SUCCESS) {
        g_knl_callback.release_knl_session(g_ub_reclaim_session);
        g_ub_reclaim_session = NULL;
        return OG_ERROR;
    }
    g_ub_reclaim_started = OG_TRUE;
    return OG_SUCCESS;
}

void dtc_ub_reclaim_stop(void)
{
    if (g_ub_reclaim_started) {
        cm_close_thread(&g_ub_reclaim_thread);
        g_knl_callback.release_knl_session(g_ub_reclaim_session);
        g_ub_reclaim_session = NULL;
        g_ub_reclaim_started = OG_FALSE;
    }
}

void dtc_ub_reclaim_prepare_shutdown(void)
{
    if (!dtc_gbp_rc_enabled()) {
        return;
    }
    dtc_ub_local_shutdown();
}

/* The last instance has completed db_close's full checkpoint; no remaster or
 * owner handoff remains. A peer must have an irrevocable departure/fence proof. */
status_t dtc_ub_reclaim_last_leave(knl_session_t *session, reform_info_t *info)
{
    if (!dtc_gbp_rc_enabled()) {
        return OG_ERROR;
    }
    uint32 self = session->kernel->id;
    pthread_mutex_lock(&g_ub_reclaim_lock);
    ub_reclaim_task_t *task = &g_ub_tasks[self];
    if (!task->attached || info->trigger_version == 0 || dtc_ub_pool_allocation_allowed()) {
        pthread_mutex_unlock(&g_ub_reclaim_lock);
        return OG_ERROR;
    }
    ub_pool_header_t *header = (ub_pool_header_t *)task->base;
    uint32 peer = 1 - self;
    if (!ub_task_validate(task, self, header)) {
        pthread_mutex_unlock(&g_ub_reclaim_lock);
        return OG_ERROR;
    }
    /* Absence from membership alone cannot authorize physical deletion. */
    task->retain_object = header->slots[peer].incarnation == 0 ||
        (dtc_ub_control_load(&header->slots[peer].departed_epoch) == 0 &&
         dtc_ub_control_load(&header->slots[peer].fenced_epoch) == 0);
    if (task->retain_object) {
        task->retention_reason = "peer departure/fencing is not proved";
    }
    uint64 epoch = info->trigger_version;
    header->collector = self;
    if (dtc_ub_control_load(&header->slots[peer].fenced_epoch) != 0) {
        /* Re-express the already established fence for this pool's close epoch. */
        dtc_ub_control_publish(&header->slots[peer].fenced_epoch, epoch);
    }
    dtc_ub_control_publish(&header->data_safe_epoch, epoch);
    dtc_ub_control_publish(&header->close_epoch, epoch);
    dtc_ub_control_publish(&header->slots[self].request_epoch, epoch);
    task->requested = OG_TRUE;
    pthread_mutex_unlock(&g_ub_reclaim_lock);
    return OG_SUCCESS;
}

void dtc_ub_reclaim_reform_done(knl_session_t *session, reform_info_t *info)
{
    if (!dtc_gbp_rc_enabled() || info->trigger_version == 0 ||
        info->master_id != session->kernel->id) {
        return;
    }
    uint32 home;
    bool32 leave;
    if (!dtc_gbp_recovery_release_ready(&home, &leave)) {
        return;
    }
    pthread_mutex_lock(&g_ub_reclaim_lock);
    if (dtc_ub_pool_is_down(home)) {
        pthread_mutex_unlock(&g_ub_reclaim_lock);
        return;
    }
    ub_reclaim_task_t *task = &g_ub_tasks[home];
    if (task->attached && !task->requested && dtc_ub_local_state(home) == UB_LOCAL_OPEN) {
        ub_pool_header_t *header = (ub_pool_header_t *)task->base;
        uint64 epoch = dtc_gbp_recovery_epoch();
        bool32 header_fault = OG_FALSE;
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        guard = cm_ub_guard_enter(CM_UB_OBJ_LO(header),
            CM_UB_OBJ_HI(header, sizeof(ub_pool_header_t)));
        if (guard == NULL) {
            pthread_mutex_unlock(&g_ub_reclaim_lock);
            return;
        }
        if (sigsetjmp(guard->jb, 1) != 0) {
            cm_ub_guard_leave();
            guard = NULL;
            header_fault = OG_TRUE;
        }
        if (!header_fault && epoch == info->trigger_version && ub_task_validate(task, home, header) &&
            header->slots[0].incarnation != 0 && header->slots[1].incarnation != 0) {
            /* Stop the SCN commit fanout from touching the peer SCN slot before the
             * release is published: the slot is embedded in the pool being released. */
            shmem_scn_forget_node(home);
            /* The node whose pool this is owns its object cleanup: a restarted
             * incarnation releases the previous generation before allocating a
             * new one.  The survivor only drops its local mapping. */
            header->collector = home;
            if (!leave) {
                dtc_ub_control_publish(&header->slots[home].fenced_epoch, epoch);
                ub_reclaim_task_t *local = &g_ub_tasks[session->kernel->id];
                if (local->attached && dtc_ub_local_state(session->kernel->id) == UB_LOCAL_OPEN) {
                    ub_pool_header_t *local_header = (ub_pool_header_t *)local->base;
                    if (local_header->slots[home].incarnation == header->slots[home].incarnation) {
                        dtc_ub_control_publish(&local_header->slots[home].fenced_epoch, epoch);
                    }
                }
            }
            dtc_ub_control_publish(&header->data_safe_epoch, epoch);
            dtc_ub_control_publish(&header->close_epoch, epoch);
            for (uint32 node = 0; node < DTC_UB_POOL_NODES; node++) {
                dtc_ub_control_publish(&header->slots[node].request_epoch, epoch);
            }
            task->requested = OG_TRUE;
        }
        if (header_fault) {
            pthread_mutex_unlock(&g_ub_reclaim_lock);
            dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
            dtc_gbp_sf_mark_down(home, "UB reclaim release header SIGBUS");
            return;
        }
    }
    pthread_mutex_unlock(&g_ub_reclaim_lock);
}

status_t dtc_ub_reclaim_shutdown(knl_session_t *session, bool32 graceful)
{
    if (!dtc_gbp_rc_enabled()) {
        return OG_SUCCESS;
    }
    dtc_ub_reclaim_stop();
    if (!graceful) {
        /* Abnormal termination must retain allocations for the survivor. */
        return OG_SUCCESS;
    }
    uint32 self = session->kernel->id;
    while (g_ub_tasks[self].attached && !g_ub_tasks[self].sdk_deleted && !g_ub_tasks[self].sdk_blocked &&
           !(g_ub_tasks[self].retain_object && g_ub_tasks[self].sdk_unmapped)) {
        dtc_ub_reclaim_poll(session);
        cm_sleep(10);
    }
    if (g_ub_tasks[self].retain_object) {
        OG_LOG_RUN_WAR("[UB-RECLAIM] shutdown retained allocation %s: %s",
            g_ub_tasks[self].name, g_ub_tasks[self].retention_reason);
    }
    uint32 peer = 1 - self;
    ub_reclaim_task_t *other = &g_ub_tasks[peer];
    if (other->attached && dtc_ub_local_state(peer) == UB_LOCAL_OPEN) {
        (void)dtc_ub_local_close(peer);
        while (!dtc_ub_local_idle(peer) || !dtc_gbp_ckpt_idle()) {
            cm_sleep(10);
        }
        shmem_scn_forget_node(peer);
        if (!ub_forget_local_bindings(session, peer)) {
            OG_LOG_RUN_WAR("[UB-RECLAIM] shutdown retained peer mapping %s: local bindings are not quiescent",
                other->name);
            return OG_ERROR;
        }
        ub_pool_header_t *header = (ub_pool_header_t *)other->base;
        if (!ub_task_validate(other, peer, header)) {
            return OG_ERROR;
        }
        other->epoch = g_ub_tasks[self].epoch;
        other->collector = peer;
        dtc_ub_control_publish(&header->slots[self].departed_epoch, other->epoch);
        dtc_ub_local_seal(peer);
        ub_reclaim_sdk(other, peer);
    }
    return OG_SUCCESS;
}
