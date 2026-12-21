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
#include "repl_para_stream.h"

status_t para_repl_grow_buffer(aligned_buf_t *buffer, uint32 *capacity)
{
    if (buffer == NULL || capacity == NULL || *capacity == 0 || *capacity >= PARA_REPL_MAX_PAYLOAD) {
        return OG_ERROR;
    }
    uint32 grown = (uint32)MIN((uint64)*capacity * 2, (uint64)PARA_REPL_MAX_PAYLOAD);
    aligned_buf_t replacement = {0};
    OG_RETURN_IFERR(cm_aligned_malloc(grown, "parallel source frame", &replacement));
    cm_aligned_free(buffer);
    *buffer = replacement;
    *capacity = grown;
    return OG_SUCCESS;
}

static bool32 para_repl_zeroes(const char *data, uint32 size)
{
    for (uint32 i = 0; i < size; i++) {
        if (data[i] != 0) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

typedef enum en_para_repl_payload_mode {
    PARA_REPL_PAYLOAD_VALIDATE,
    PARA_REPL_PAYLOAD_FRAME,
    PARA_REPL_PAYLOAD_RECOVER
} para_repl_payload_mode_t;

static status_t para_repl_walk_payload(const para_repl_layout_t *layout, const para_repl_range_t *range,
    const char *payload, uint32 size, para_repl_payload_mode_t mode, uint32 *complete, uint64 *max_lsn, uint64 *min_lsn)
{
    if (range == NULL || payload == NULL || max_lsn == NULL || range->reserved != 0 ||
        !para_repl_range_follows(layout, range->lane, &range->start, &range->start, size)) {
        return OG_ERROR;
    }
    uint32 block = layout->files[range->start.file_id].ctrl->block_size;
    uint32 offset = 0;
    uint64 highest = 0;
    bool32 have_group = OG_FALSE;
    uint64 lowest = OG_INVALID_ID64;
    *complete = 0;
    while (offset < size) {
        uint32 remain = size - offset;
        uint32 in_block = offset % block; /* range starts at an aligned file offset */
        log_group_t header;
        if (remain < sizeof(header)) {
            /* Only a partial block's zero tail can lack a group header. */
            if (in_block == 0 || remain != block - in_block || !para_repl_zeroes(payload + offset, remain)) {
                if (mode != PARA_REPL_PAYLOAD_VALIDATE && (*complete != 0 || mode == PARA_REPL_PAYLOAD_RECOVER)) {
                    break;
                }
                return mode == PARA_REPL_PAYLOAD_FRAME ? PARA_REPL_SOURCE_NEED_MORE : OG_ERROR;
            }
            offset = size;
            *complete = offset;
            break;
        }
        knl_securec_check(memcpy_sp(&header, sizeof(header), payload + offset, sizeof(header)));
        /* A short flush pad can put the sampled size field in the next block.
         * Prefer a plausible spanning group, otherwise consume only the zero pad. */
        uint32 candidate = LOG_GROUP_ACTUAL_SIZE(&header);
        if (in_block != 0 && block - in_block < sizeof(header) &&
            (candidate < sizeof(header) || candidate > OG_MAX_LOG_GROUP_SIZE ||
                header.asn != range->start.asn || header.rst_id != range->start.rst_id) &&
            para_repl_zeroes(payload + offset, block - in_block)) {
            offset += block - in_block;
            *complete = offset;
            continue;
        }
        if (header.size == 0) {
            uint32 padding = block - in_block;
            if (in_block == 0 || padding > remain || !para_repl_zeroes(payload + offset, padding)) {
                if (mode == PARA_REPL_PAYLOAD_RECOVER) {
                    break;
                }
                return OG_ERROR;
            }
            offset += padding;
            *complete = offset;
            continue;
        }
        uint32 actual = LOG_GROUP_ACTUAL_SIZE(&header);
        if (actual < sizeof(header) || actual > OG_MAX_LOG_GROUP_SIZE ||
            header.asn != range->start.asn || header.rst_id != range->start.rst_id ||
            header.lsn == 0 || header.lsn == OG_INVALID_ID64) {
            if (mode == PARA_REPL_PAYLOAD_RECOVER) {
                break;
            }
            return OG_ERROR;
        }
        if (actual > remain || remain - actual < PARA_LOG_GROUP_CKS_SIZE) {
            if (mode != PARA_REPL_PAYLOAD_VALIDATE && (*complete != 0 || mode == PARA_REPL_PAYLOAD_RECOVER)) {
                break;
            }
            return mode == PARA_REPL_PAYLOAD_FRAME ? PARA_REPL_SOURCE_NEED_MORE : OG_ERROR;
        }
        uint32 checksum;
        knl_securec_check(memcpy_sp(&checksum, sizeof(checksum), payload + offset + actual, sizeof(checksum)));
        if (cm_get_checksum((void *)(payload + offset), actual) != checksum) {
            if (mode == PARA_REPL_PAYLOAD_RECOVER) {
                break;
            }
            return OG_ERROR;
        }
        highest = MAX(highest, header.lsn);
        lowest = MIN(lowest, header.lsn);
        have_group = OG_TRUE;
        offset += actual + PARA_LOG_GROUP_CKS_SIZE;
        if (offset % block == 0) {
            *complete = offset;
        }
    }
    if (!have_group && mode != PARA_REPL_PAYLOAD_RECOVER) {
        return OG_ERROR;
    }
    *max_lsn = highest;
    if (min_lsn != NULL) {
        *min_lsn = lowest;
    }
    return OG_SUCCESS;
}

status_t para_repl_recovery_prefix(const para_repl_layout_t *layout, para_repl_range_t *range,
    const char *payload, uint32 available, uint32 *bytes)
{
    uint64 highest;
    if (range == NULL || bytes == NULL) {
        return OG_ERROR;
    }
    OG_RETURN_IFERR(para_repl_walk_payload(layout, range, payload, available,
        PARA_REPL_PAYLOAD_RECOVER, bytes, &highest, NULL));
    range->bytes = *bytes;
    range->checksum = cm_get_checksum((void *)payload, *bytes);
    return OG_SUCCESS;
}

status_t para_repl_validate_payload(const para_repl_layout_t *layout, const para_repl_range_t *range,
    const char *payload, uint32 size, uint64 *max_lsn)
{
    uint64 lowest;
    return para_repl_payload_bounds(layout, range, payload, size, &lowest, max_lsn);
}

status_t para_repl_frame_prefix(const para_repl_layout_t *layout, para_repl_range_t *range,
    const char *payload, uint32 available, uint32 *bytes)
{
    uint64 highest;
    if (range == NULL || bytes == NULL) {
        return OG_ERROR;
    }
    OG_RETURN_IFERR(para_repl_walk_payload(layout, range, payload, available,
        PARA_REPL_PAYLOAD_FRAME, bytes, &highest, NULL));
    if (*bytes == 0) {
        return PARA_REPL_SOURCE_NEED_MORE;
    }
    range->bytes = *bytes;
    range->checksum = cm_get_checksum((void *)payload, *bytes);
    return OG_SUCCESS;
}

status_t para_repl_payload_bounds(const para_repl_layout_t *layout, const para_repl_range_t *range,
    const char *payload, uint32 size, uint64 *lowest, uint64 *highest)
{
    if (range == NULL || payload == NULL || lowest == NULL || highest == NULL || size != range->bytes ||
        cm_get_checksum((void *)payload, size) != range->checksum) {
        return OG_ERROR;
    }
    uint32 complete;
    OG_RETURN_IFERR(para_repl_walk_payload(layout, range, payload, size,
        PARA_REPL_PAYLOAD_VALIDATE, &complete, highest, lowest));
    return complete == size ? OG_SUCCESS : OG_ERROR;
}

status_t para_repl_accept_range(const para_repl_layout_t *layout, uint32 lane,
    para_repl_lane_progress_t *progress, const para_repl_range_t *range)
{
    if (progress == NULL || range == NULL || range->lane != lane || range->reserved != 0 ||
        !para_repl_range_follows(layout, lane, &progress->received, &range->start, range->bytes)) {
        return OG_ERROR;
    }
    progress->received.end_offset += range->bytes;
    return OG_SUCCESS;
}

status_t para_repl_commit_range(const para_repl_layout_t *layout, uint32 lane,
    para_repl_lane_progress_t *progress, const para_repl_pos_t *end)
{
    if (progress == NULL || !para_repl_position_valid(layout, lane, end) ||
        !para_repl_same_file(&progress->durable, end) || !para_repl_same_file(&progress->received, end) ||
        end->end_offset < progress->durable.end_offset || end->end_offset > progress->received.end_offset) {
        return OG_ERROR;
    }
    /* Only the successful sync completion path may call this function. */
    progress->durable = *end;
    return OG_SUCCESS;
}

status_t para_repl_switch_lane(const para_repl_layout_t *layout, uint32 lane,
    para_repl_lane_progress_t *progress, const para_repl_pos_t *sealed_end, const para_repl_pos_t *next)
{
    if (progress == NULL || !para_repl_position_valid(layout, lane, sealed_end) ||
        !para_repl_position_valid(layout, lane, next) ||
        !para_repl_same_file(&progress->durable, sealed_end) ||
        !para_repl_same_file(&progress->received, sealed_end) ||
        progress->durable.end_offset != sealed_end->end_offset ||
        progress->received.end_offset != sealed_end->end_offset ||
        sealed_end->rst_id != next->rst_id || sealed_end->asn >= OG_INVALID_ID32 - 1 ||
        next->asn != sealed_end->asn + 1 || next->file_id == sealed_end->file_id) {
        return OG_ERROR;
    }
    const log_file_ctrl_t *ctrl = layout->files[next->file_id].ctrl;
    if (next->end_offset != CM_CALC_ALIGN(sizeof(log_file_head_t), ctrl->block_size)) {
        return OG_ERROR;
    }
    /* Caller persists the replacement head and layout before publishing this transition. */
    progress->received = *next;
    progress->durable = *next;
    return OG_SUCCESS;
}

void para_repl_rewind_uncommitted(para_repl_lane_progress_t *progress)
{
    progress->received = progress->durable;
}

bool32 para_repl_cut_covered(const para_repl_layout_t *layout, uint32 lane,
    const para_repl_pos_t *durable, const para_repl_pos_t *cut)
{
    if (!para_repl_position_valid(layout, lane, durable) || !para_repl_position_valid(layout, lane, cut) ||
        durable->rst_id != cut->rst_id) {
        return OG_FALSE;
    }
    if (durable->asn != cut->asn) {
        return durable->asn > cut->asn;
    }
    return durable->file_id == cut->file_id && durable->end_offset >= cut->end_offset;
}

bool32 para_repl_barrier_covered(const para_repl_layout_t *layout,
    const para_repl_lane_progress_t *lanes, const para_repl_pos_t *cuts, uint64 lane_mask)
{
    if (layout == NULL || lanes == NULL || cuts == NULL || lane_mask == 0 ||
        (lane_mask & ~para_repl_all_lanes(layout->lane_count)) != 0) {
        return OG_FALSE;
    }
    for (uint32 lane = 0; lane < layout->lane_count; lane++) {
        if ((lane_mask & (UINT64_C(1) << lane)) != 0 &&
            !para_repl_cut_covered(layout, lane, &lanes[lane].durable, &cuts[lane])) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}
