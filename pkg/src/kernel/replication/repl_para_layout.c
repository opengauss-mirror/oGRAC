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
#include "knl_replication_module.h"
#include "knl_context.h"
#include "repl_para_layout.h"
#include "dtc_database.h"
#include "knl_db_ctrl.h"
#include "cm_system.h"
#include <numa.h>

uint64 para_repl_all_lanes(uint32 lanes)
{
    if (lanes > CPU_SEG_MAX_NUM) {
        return 0;
    }
    return lanes == 64 ? OG_INVALID_ID64 : ((UINT64_C(1) << lanes) - 1);
}

bool32 para_repl_read_durable_progress(knl_session_t *session, uint32 lane, para_repl_pos_t *position,
    int32 *lrc, uint64 *lsn, date_t *flush_time)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PRIMARY(&session->kernel->db) ||
        !session->kernel->para_log_init || position == NULL ||
        lrc == NULL || lane >= session->kernel->db.ctrl.core.para_log_groups || lane >= CPU_SEG_MAX_NUM) {
        return OG_FALSE;
    }
    para_log_context_t *writer = session->kernel->para_log_ctx[lane];
    if (writer == NULL) {
        return OG_FALSE;
    }
    cm_spin_lock(&writer->repl_tail_lock, NULL);
    bool32 valid = writer->repl_tail.end_offset != 0;
    if (valid) {
        position->rst_id = writer->repl_tail.rst_id;
        position->asn = writer->repl_tail.asn;
        position->file_id = writer->repl_tail.file_id;
        position->reserved = 0;
        position->end_offset = writer->repl_tail.end_offset;
        *lrc = writer->repl_tail.lrc;
        if (lsn != NULL) *lsn = writer->repl_tail.lsn;
        if (flush_time != NULL) *flush_time = writer->repl_tail.flush_time;
    }
    cm_spin_unlock(&writer->repl_tail_lock);
    return valid;
}

bool32 para_repl_read_durable_cut(knl_session_t *session, uint32 lane, para_repl_pos_t *position, int32 *lrc)
{
    return para_repl_read_durable_progress(session, lane, position, lrc, NULL, NULL);
}

bool32 para_repl_same_file(const para_repl_pos_t *left, const para_repl_pos_t *right)
{
    return left->rst_id == right->rst_id && left->asn == right->asn && left->file_id == right->file_id;
}

bool32 para_repl_position_valid(const para_repl_layout_t *layout, uint32 lane, const para_repl_pos_t *position)
{
    if (layout == NULL || position == NULL || lane >= layout->lane_count || position->reserved != 0 ||
        position->asn == 0 || position->asn == OG_INVALID_ID32 || position->file_id >= layout->file_hwm) {
        return OG_FALSE;
    }
    const para_repl_file_map_t *map = &layout->files[position->file_id];
    const log_file_ctrl_t *ctrl = map->ctrl;
    if (map->lane != lane || para_repl_map_file(layout, lane, map->slot) != map ||
        ctrl == NULL || LOG_IS_DROPPED(ctrl->flg) || ctrl->group_id != lane ||
        ctrl->block_size < sizeof(log_file_head_t) || ctrl->size <= 0) {
        return OG_FALSE;
    }
    uint64 begin = CM_CALC_ALIGN(sizeof(log_file_head_t), ctrl->block_size);
    return position->end_offset >= begin && position->end_offset <= (uint64)ctrl->size &&
        position->end_offset % ctrl->block_size == 0 &&
        position->end_offset / ctrl->block_size <= OG_INVALID_ID32;
}

bool32 para_repl_range_follows(const para_repl_layout_t *layout, uint32 lane,
    const para_repl_pos_t *expected, const para_repl_pos_t *start, uint32 bytes)
{
    if (!para_repl_position_valid(layout, lane, expected) || !para_repl_position_valid(layout, lane, start) ||
        !para_repl_same_file(expected, start) || expected->end_offset != start->end_offset || bytes == 0) {
        return OG_FALSE;
    }
    const log_file_ctrl_t *ctrl = layout->files[start->file_id].ctrl;
    /* Subtract before adding: malformed wire lengths must not wrap the endpoint. */
    return bytes % ctrl->block_size == 0 && (uint64)bytes <= (uint64)ctrl->size - start->end_offset;
}

static uint64 para_repl_hash(uint64 hash, uint64 value)
{
    for (uint32 byte = 0; byte < sizeof(value); byte++) {
        hash = (hash ^ ((value >> (byte * 8)) & 255)) * UINT64_C(1099511628211);
    }
    return hash;
}

static status_t para_repl_load_layout_impl(knl_session_t *session, uint32 source, bool32 sender,
    para_repl_layout_t *layout, bool32 nowait)
{
    knl_instance_t *kernel = session->kernel;
    database_t *db = &kernel->db;
    if (!para_log_dual_cluster_enabled(session) || source >= OG_MAX_INSTANCES || source >= db->ctrl.core.node_count ||
        db->ctrl.core.para_log_mode != PARA_LOG_DB_MODE_PARA || db->ctrl.core.para_log_groups == 0 ||
        db->ctrl.core.para_log_groups > CPU_SEG_MAX_NUM ||
        (sender && (source != kernel->id || !kernel->para_log_init))) {
        OG_LOG_RUN_ERR("[PARA REPL] source %u writer/file layout is not initialized", source);
        return OG_ERROR;
    }
    knl_securec_check(memset_sp(layout, sizeof(*layout), 0, sizeof(*layout)));
    layout->source = source;
    layout->lane_count = db->ctrl.core.para_log_groups;
    uint64 signature = para_repl_hash(UINT64_C(14695981039346656037), source);
    signature = para_repl_hash(signature, layout->lane_count);
    status_t result = OG_SUCCESS;
    if (nowait) {
        if (!cm_spin_try_lock(&db->ctrl_lock)) {
            return OG_EAGAIN;
        }
    } else {
        cm_spin_lock(&db->ctrl_lock, NULL);
    }
    layout->file_hwm = dtc_get_ctrl(session, source)->log_hwm;
    if (layout->file_hwm == 0 || layout->file_hwm > OG_MAX_LOG_FILES) {
        cm_spin_unlock(&db->ctrl_lock);
        return OG_ERROR;
    }
    signature = para_repl_hash(signature, layout->file_hwm);
    for (uint32 id = 0; id < layout->file_hwm; id++) {
        const log_file_ctrl_t *ctrl = (const log_file_ctrl_t *)db_get_log_ctrl_item(db->ctrl.pages, id,
            sizeof(log_file_ctrl_t), db->ctrl.log_segment, source);
        if (ctrl == NULL || ctrl->group_id >= layout->lane_count ||
            (!LOG_IS_DROPPED(ctrl->flg) && (ctrl->file_id != (int32)id || ctrl->size <= 0 ||
                ctrl->block_size < sizeof(log_file_head_t)))) {
            result = OG_ERROR;
            break;
        }
        para_repl_lane_layout_t *lane = &layout->lanes[ctrl->group_id];
        if (lane->file_count >= CPU_SEG_MAX_NUM) {
            result = OG_ERROR;
            break;
        }
        layout->files[id].ctrl = ctrl;
        layout->files[id].lane = ctrl->group_id;
        layout->files[id].slot = lane->file_count;
        lane->file_ids[lane->file_count++] = id;
        /* Include lane ownership without changing the existing mailbox configuration identity.
         * Paths, NUMA placement and mutable file heads/status are local or runtime state. */
        uint64 fields[] = {id, ctrl->group_id, (uint64)ctrl->size, ctrl->block_size, ctrl->type,
            LOG_IS_DROPPED(ctrl->flg) ? 1 : 0};
        for (uint32 i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
            signature = para_repl_hash(signature, fields[i]);
        }
    }
    cm_spin_unlock(&db->ctrl_lock);
    if (result != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[PARA REPL] source %u invalid file layout", source);
        return result;
    }
    for (uint32 g = 0; g < layout->lane_count; g++) {
        para_repl_lane_layout_t *lane = &layout->lanes[g];
        uint32 live = 0;
        for (uint32 slot = 0; slot < lane->file_count; slot++) {
            live += !LOG_IS_DROPPED(layout->files[lane->file_ids[slot]].ctrl->flg);
        }
        if (lane->file_count < OG_MIN_LOG_FILES || live == 0) {
            OG_LOG_RUN_ERR("[PARA REPL] source %u lane %u has insufficient log files (slots=%u live=%u)",
                source, g, lane->file_count, live);
            return OG_ERROR;
        }
        if (!sender) {
            lane->home_numa = OG_INVALID_ID32;
            continue;
        }
        lane->writer = kernel->para_log_ctx[g];
        if (lane->writer == NULL || lane->writer->thread_idx != g ||
            lane->writer->log_file_idx != lane->file_count || lane->writer->memory_numa_id >= CPU_SEG_MAX_NUM) {
            return OG_ERROR;
        }
        lane->home_numa = lane->writer->memory_numa_id;
        for (uint32 slot = 0; slot < lane->file_count; slot++) {
            log_file_t *file = lane->writer->files[slot];
            if (file == NULL || file->ctrl != layout->files[lane->file_ids[slot]].ctrl) {
                OG_LOG_RUN_ERR("[PARA REPL] source %u lane %u slot %u does not match writer files", source, g, slot);
                return OG_ERROR;
            }
        }
    }
    layout->signature = signature;
    return OG_SUCCESS;
}

status_t para_repl_load_layout(knl_session_t *session, uint32 source, bool32 sender, para_repl_layout_t *layout)
{
    return para_repl_load_layout_impl(session, source, sender, layout, OG_FALSE);
}

status_t para_repl_try_load_layout(knl_session_t *session, uint32 source, para_repl_layout_t *layout)
{
    return para_repl_load_layout_impl(session, source, OG_FALSE, layout, OG_TRUE);
}

const para_repl_file_map_t *para_repl_map_file(const para_repl_layout_t *layout, uint32 lane, uint32 slot)
{
    if (layout == NULL || lane >= layout->lane_count || slot >= layout->lanes[lane].file_count) {
        return NULL;
    }
    uint32 id = layout->lanes[lane].file_ids[slot];
    if (id >= layout->file_hwm || layout->files[id].ctrl == NULL ||
        layout->files[id].lane != lane || layout->files[id].slot != slot ||
        layout->files[id].ctrl->group_id != lane) {
        return NULL;
    }
    return &layout->files[id];
}

status_t para_repl_make_plan(const para_repl_layout_t *layout, uint32 channels, para_repl_plan_t *plan)
{
    uint32 counts[CPU_SEG_MAX_NUM] = {0};
    uint32 allocation[CPU_SEG_MAX_NUM] = {0};
    uint32 nodes = 0;
    if (layout->lane_count == 0 || layout->lane_count > CPU_SEG_MAX_NUM ||
        channels == 0 || channels > layout->lane_count) {
        return OG_ERROR;
    }
    knl_securec_check(memset_sp(plan, sizeof(*plan), 0, sizeof(*plan)));
    for (uint32 g = 0; g < layout->lane_count; g++) {
        uint32 node = layout->lanes[g].home_numa;
        if (node >= CPU_SEG_MAX_NUM) {
            return OG_ERROR;
        }
        if (counts[node]++ == 0) {
            nodes++;
        }
    }
    if (channels == layout->lane_count) {
        for (uint32 g = 0; g < layout->lane_count; g++) {
            plan->masks[g] = UINT64_C(1) << g;
            plan->homes[g] = layout->lanes[g].home_numa;
            plan->owner[g] = g;
        }
        return OG_SUCCESS;
    }
    if (channels >= nodes) {
        for (uint32 n = 0; n < CPU_SEG_MAX_NUM; n++) {
            allocation[n] = counts[n] != 0;
        }
        for (uint32 remaining = channels - nodes; remaining > 0; remaining--) {
            uint32 best = CPU_SEG_MAX_NUM;
            for (uint32 n = 0; n < CPU_SEG_MAX_NUM; n++) {
                if (allocation[n] < counts[n] && (best == CPU_SEG_MAX_NUM ||
                    counts[n] * allocation[best] > counts[best] * allocation[n])) {
                    best = n;
                }
            }
            allocation[best]++;
        }
        uint32 base = 0;
        for (uint32 n = 0; n < CPU_SEG_MAX_NUM; n++) {
            uint32 ordinal = 0;
            for (uint32 g = 0; g < layout->lane_count; g++) {
                if (layout->lanes[g].home_numa != n) {
                    continue;
                }
                /* Spread adjacent hot writers within their NUMA node. The
                 * receiver binds the explicit lane mask sent by this owner. */
                uint32 c = base + ordinal++ % allocation[n];
                plan->masks[c] |= UINT64_C(1) << g;
                plan->homes[c] = n;
            }
            base += allocation[n];
        }
    } else {
        /* Keep each NUMA bucket whole. Place larger buckets first into the least loaded channel. */
        uint32 loads[CPU_SEG_MAX_NUM] = {0};
        uint32 home_weight[CPU_SEG_MAX_NUM] = {0};
        for (uint32 remaining = nodes; remaining > 0; remaining--) {
            uint32 node = CPU_SEG_MAX_NUM;
            for (uint32 n = 0; n < CPU_SEG_MAX_NUM; n++) {
                if (!allocation[n] && counts[n] != 0 && (node == CPU_SEG_MAX_NUM || counts[n] > counts[node])) {
                    node = n;
                }
            }
            allocation[node] = 1;
            uint32 c = 0;
            for (uint32 i = 1; i < channels; i++) {
                if (loads[i] < loads[c]) {
                    c = i;
                }
            }
            for (uint32 g = 0; g < layout->lane_count; g++) {
                if (layout->lanes[g].home_numa == node) {
                    plan->masks[c] |= UINT64_C(1) << g;
                }
            }
            loads[c] += counts[node];
            if (counts[node] > home_weight[c]) {
                home_weight[c] = counts[node];
                plan->homes[c] = node;
            }
        }
    }
    uint64 all = 0;
    for (uint32 c = 0; c < channels; c++) {
        if (plan->masks[c] == 0 || (all & plan->masks[c]) != 0) {
            return OG_ERROR;
        }
        all |= plan->masks[c];
        for (uint32 g = 0; g < layout->lane_count; g++) {
            if (plan->masks[c] & (UINT64_C(1) << g)) {
                plan->owner[g] = c;
            }
        }
    }
    return all == para_repl_all_lanes(layout->lane_count) ? OG_SUCCESS : OG_ERROR;
}

uint64 para_repl_allowed_nodes(void)
{
    cpu_set_t allowed;
    uint64 nodes = 0;
    /* The process mask is the resource-plan ceiling; a new worker can inherit a narrower mask. */
    if (numa_available() < 0 || sched_getaffinity((int32)cm_sys_pid(), sizeof(allowed), &allowed) != 0) {
        return 0;
    }
    struct bitmask *mask = numa_allocate_cpumask();
    if (mask == NULL) {
        return 0;
    }
    for (int32 n = 0; n <= numa_max_node() && n < CPU_SEG_MAX_NUM; n++) {
        if (!numa_bitmask_isbitset(numa_all_nodes_ptr, n) || numa_node_to_cpus(n, mask) != 0) {
            continue;
        }
        for (uint32 cpu = 0; cpu < CPU_SETSIZE && cpu < mask->size; cpu++) {
            if (CPU_ISSET(cpu, &allowed) && numa_bitmask_isbitset(mask, cpu)) {
                nodes |= UINT64_C(1) << n;
                break;
            }
        }
    }
    numa_free_cpumask(mask);
    return nodes;
}

void para_repl_bind_numa(int32 node)
{
    if (node < 0 || numa_available() < 0) {
        return;
    }
    cpu_set_t allowed;
    cpu_set_t target;
    CPU_ZERO(&target);
    struct bitmask *mask = numa_allocate_cpumask();
    if (mask == NULL) {
        return;
    }
    if (sched_getaffinity((int32)cm_sys_pid(), sizeof(allowed), &allowed) == 0 && numa_node_to_cpus(node, mask) == 0) {
        for (uint32 cpu = 0; cpu < CPU_SETSIZE && cpu < mask->size; cpu++) {
            if (CPU_ISSET(cpu, &allowed) && numa_bitmask_isbitset(mask, cpu)) {
                CPU_SET(cpu, &target);
            }
        }
    }
    if (CPU_COUNT(&target) == 0 || sched_setaffinity(0, sizeof(target), &target) != 0) {
        OG_LOG_RUN_WAR("[PARA REPL] unable to bind channel to NUMA %d, keep inherited CPU affinity", node);
    }
    numa_free_cpumask(mask);
}

void *para_repl_alloc_local(uint32 size, int32 node, bool32 *numa_allocated)
{
    *numa_allocated = OG_FALSE;
    void *buffer = NULL;
    if (node >= 0 && numa_available() >= 0) {
        buffer = numa_alloc_onnode(size, node);
        *numa_allocated = buffer != NULL;
    }
    if (buffer == NULL) {
        buffer = malloc(size);
    }
    if (buffer != NULL) {
        knl_securec_check(memset_sp(buffer, size, 0, size));
    }
    return buffer;
}

void para_repl_free_local(void *buffer, uint32 size, bool32 numa_allocated)
{
    if (buffer == NULL) {
        return;
    }
    if (numa_allocated) {
        numa_free(buffer, size);
    } else {
        free(buffer);
    }
}
