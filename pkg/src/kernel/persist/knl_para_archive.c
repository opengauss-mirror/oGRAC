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
 * knl_para_archive.c
 *
 * Parallel WAL archive: one g_arch_func mode, per-node catalog, end_lsn cleanup.
 * -------------------------------------------------------------------------
 */
#include "knl_para_archive.h"
#include "repl_para_channel.h"
#include "repl_para_publish.h"
#include "knl_context.h"
#include "knl_db_ctrl.h"
#include "dtc_database.h"
#include "dtc_context.h"
#include "bak_common.h"
#include "cm_log.h"
#include "cm_device.h"
#include "cm_malloc.h"
#include "srv_instance.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
extern raw_device_op_t g_raw_device_op;

uint32 arch_get_arch_start(knl_session_t *session, uint32 node_id);
uint32 arch_get_arch_end(knl_session_t *session, uint32 node_id);
status_t clean_arch_file(arch_ctrl_t *arch_ctrl, uint32 archived_start, uint32 archived_end, log_point_t *rcy_point,
                         log_point_t *backup_rcy);
status_t arch_check_bak_proc_status(knl_session_t *session);
status_t arch_archive_file(knl_session_t *session, aligned_buf_t buf, log_file_t *logfile, const char *arch_file_name,
                           knl_compress_t *compress_ctx);

typedef struct st_para_arch_rcy_item {
    uint32 node_id;
    uint32 group_id;
    uint32 rst_id;
    uint32 asn;
    uint64 end_lsn;
    bool32 asn_online;
    uint32 src_index;
} para_arch_rcy_item_t;

arch_data_type_t para_arch_select_data_type(bool32 dbs, bool32 para_flush)
{
    if (dbs) {
        return ARCH_DATA_TYPE_DBSTOR;
    }
    if (para_flush) {
        return ARCH_DATA_TYPE_PARA;
    }
    return ARCH_DATA_TYPE_FILE;
}

static bool32 para_arch_dest_enabled(const arch_attr_t *attr)
{
    if (attr == NULL || !attr->enable) {
        return OG_FALSE;
    }
    if (attr->dest_mode == LOG_ARCH_DEST_SERVICE) {
        return OG_TRUE;
    }
    return attr->local_path[0] != '\0';
}

status_t para_log_check_archive_allowed(knl_session_t *session, bool32 archive_on)
{
    knl_instance_t *kernel = session->kernel;
    bool32 any_enabled = OG_FALSE;
    bool32 all_file = OG_TRUE;
    bool32 all_dss = OG_TRUE;
    uint32 i;

    if (!ENABLE_PARA_LOG_FLUSH(session) || !archive_on) {
        return OG_SUCCESS;
    }

    for (i = 0; i < OG_MAX_ARCH_DEST; i++) {
        arch_attr_t *attr = &kernel->attr.arch_attr[i];
        device_type_t type;

        if (attr->dest_mode == LOG_ARCH_DEST_SERVICE && attr->enable) {
            if (para_log_dual_cluster_enabled(session)) {
                continue; /* network channels do not change local archive destination validation */
            }
            OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "physical standby (lsnd) with parallel log flush");
            OG_LOG_RUN_ERR("[PARA LOG] parallel log flush does not support lsnd archive dest");
            return OG_ERROR;
        }
        if (!para_arch_dest_enabled(attr)) {
            continue;
        }
        any_enabled = OG_TRUE;
        type = arch_get_device_type(attr->local_path);
        if (type != DEV_TYPE_FILE) {
            all_file = OG_FALSE;
        }
        if (attr->local_path[0] != '+' || type != DEV_TYPE_RAW) {
            all_dss = OG_FALSE;
        }
    }

    if (!any_enabled) {
        return OG_SUCCESS;
    }
    if (!DB_ATTR_CLUSTER(session) && all_file) {
        return OG_SUCCESS;
    }
    if (DB_ATTR_CLUSTER(session) && kernel->attr.enable_dss && all_dss) {
        return OG_SUCCESS;
    }

    OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "archivelog with parallel log flush");
    OG_LOG_RUN_ERR("[PARA LOG] parallel log flush archive dest is not a supported local or DSS path");
    return OG_ERROR;
}

static uint32 para_arch_ctrl_identity(arch_ctrl_t *ctrl, bool32 update, uint32 group_id, uint64 end_lsn)
{
    uint32 stored = 0;

    if (ctrl == NULL) {
        return 0;
    }
    if (update) {
        (void)memcpy_sp(ctrl->reserve, sizeof(ctrl->reserve), &group_id, sizeof(uint32));
        ctrl->end_lsn = end_lsn;
        return group_id;
    }
    (void)memcpy_sp(&stored, sizeof(stored), ctrl->reserve, sizeof(uint32));
    return stored;
}

uint32 para_arch_entry_lane(const arch_ctrl_t *entry)
{
    uint32 lane = OG_INVALID_ID32;
    if (entry != NULL) {
        knl_securec_check(memcpy_sp(&lane, sizeof(lane), entry->reserve, sizeof(lane)));
    }
    return lane;
}

static status_t para_arch_build_name(char *buf, uint32 buf_size, const char *dest, const char *format, uint32 node_id,
                                     uint32 group_id, uint32 rst_id, uint32 asn)
{
    char *cur_pos = (char *)format;
    char *last_pos = cur_pos;
    size_t dest_len;
    size_t remain_buf_size = buf_size;
    size_t offset = 0;
    bool32 saw_node = OG_FALSE;
    bool32 saw_group = OG_FALSE;
    errno_t ret;
    int32 print_num;

    if (buf == NULL || buf_size == 0 || dest == NULL || format == NULL) {
        return OG_ERROR;
    }
    dest_len = strlen(dest);
    ret = strncpy_s(buf, remain_buf_size, dest, dest_len);
    knl_securec_check(ret);
    offset += dest_len;
    buf[offset++] = '/';

    while (*cur_pos != '\0') {
        print_num = 0;
        while (*cur_pos != '%' && *cur_pos != '\0') {
            cur_pos++;
        }
        if (*cur_pos == '\0' && cur_pos == last_pos) {
            break;
        }

        remain_buf_size = buf_size - offset;
        dest_len = (size_t)(cur_pos - last_pos);
        ret = strncpy_s(buf + offset, remain_buf_size, last_pos, dest_len);
        knl_securec_check(ret);
        offset += dest_len;
        last_pos = cur_pos;
        if (*cur_pos == '\0') {
            break;
        }
        cur_pos++;

        switch (*cur_pos) {
            case 's':
            case 'S':
                print_num = snprintf_s(buf + offset, buf_size - offset, OG_MAX_UINT32_PREC, "%u", asn);
                knl_securec_check_ss(print_num);
                break;
            case 't':
            case 'T':
                print_num = snprintf_s(buf + offset, buf_size - offset, OG_MAX_UINT64_PREC, "%u", node_id);
                knl_securec_check_ss(print_num);
                saw_node = OG_TRUE;
                break;
            case 'r':
            case 'R':
                print_num = snprintf_s(buf + offset, buf_size - offset, OG_MAX_UINT32_PREC, "%u", rst_id);
                knl_securec_check_ss(print_num);
                break;
            case 'g':
            case 'G':
                print_num = snprintf_s(buf + offset, buf_size - offset, OG_MAX_UINT32_PREC, "%u", group_id);
                knl_securec_check_ss(print_num);
                saw_group = OG_TRUE;
                break;
            default:
                OG_LOG_RUN_ERR("[PARA ARCH] archive fail reason=copy format=%s token=%c", format, *cur_pos);
                return OG_ERROR;
        }
        offset += (size_t)print_num;
        cur_pos++;
        last_pos = cur_pos;
    }
    if (!saw_node) {
        print_num = snprintf_s(buf + offset, buf_size - offset, OG_MAX_UINT32_PREC + 2, "_n%u", node_id);
        knl_securec_check_ss(print_num);
        offset += (size_t)print_num;
    }
    if (!saw_group) {
        print_num = snprintf_s(buf + offset, buf_size - offset, OG_MAX_UINT32_PREC + 2, "_g%u", group_id);
        knl_securec_check_ss(print_num);
    }
    return OG_SUCCESS;
}

static bool32 para_arch_accept_switched(logfile_status_t status, bool32 archived, uint32 asn, uint32 file_node,
                                        uint32 self_node)
{
    if (file_node != self_node || status != LOG_FILE_ACTIVE || archived || asn == OG_INVALID_ASN) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

static bool32 para_arch_header_only(uint64 write_pos, uint32 block_size)
{
    uint32 blk = (block_size == 0) ? (uint32)512 : block_size;
    uint64 hdr = (uint64)CM_CALC_ALIGN(sizeof(log_file_head_t), blk);

    return write_pos <= hdr;
}

bool32 para_arch_recycle_needs_archive(bool32 archive_on, uint32 asn, bool32 archived)
{
    if (!archive_on || asn == OG_INVALID_ASN) {
        return OG_FALSE;
    }
    return archived ? OG_FALSE : OG_TRUE;
}

static bool32 para_arch_end_lsn_deletable(uint64 end_lsn, uint64 rcy_lsn)
{
    if (end_lsn == 0 || end_lsn == OG_INVALID_ID64) {
        return OG_TRUE;
    }
    return end_lsn <= rcy_lsn;
}

static bool32 para_arch_should_byte_clean(uint64 max_size, uint64 curr_size, uint32 upper_pct)
{
    if (max_size == 0 || upper_pct == 0) {
        return OG_FALSE;
    }
    return curr_size >= max_size * upper_pct / 100;
}

static uint64 para_arch_clean_target(uint64 max_size, uint32 lower_pct)
{
    if (max_size == 0) {
        return 0;
    }
    return max_size * lower_pct / 100;
}

static bool32 para_arch_need_clean_before_copy(uint64 max_size, uint64 curr_size, uint64 write_pos, bool32 slot_full)
{
    if (slot_full) {
        return OG_TRUE;
    }
    if (max_size != 0 && curr_size + write_pos > max_size) {
        return OG_TRUE;
    }
    return OG_FALSE;
}

static bool32 para_arch_copy_allowed(uint64 max_size, uint64 curr_size, uint64 write_pos, bool32 slot_free)
{
    if (!slot_free) {
        return OG_FALSE;
    }
    if (max_size != 0 && curr_size + write_pos > max_size) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

static bool32 para_arch_local_backup_running(knl_session_t *session)
{
    bak_context_t *backup_ctx;

    if (session == NULL || session->kernel == NULL) {
        return OG_FALSE;
    }
    backup_ctx = &session->kernel->backup_ctx;
    return (bool32)(!BAK_NOT_WORK(backup_ctx) || BAK_IS_BUILDING(backup_ctx));
}

bool32 arch_log_point_para(log_point_t curr_rcy_point, log_point_t *rcy_point, log_point_t *backup_rcy,
                           bool32 force_delete)
{
    (void)backup_rcy;
    (void)force_delete;
    if (rcy_point == NULL) {
        return OG_FALSE;
    }
    return para_arch_end_lsn_deletable(curr_rcy_point.lsn, rcy_point->lsn);
}

static int para_arch_item_cmp(const void *left, const void *right)
{
    const para_arch_rcy_item_t *a = (const para_arch_rcy_item_t *)left;
    const para_arch_rcy_item_t *b = (const para_arch_rcy_item_t *)right;

    if (a->asn < b->asn) {
        return -1;
    }
    if (a->asn > b->asn) {
        return 1;
    }
    return 0;
}

static bool32 para_arch_rcy_keep(uint64 end_lsn, uint64 rcy_lsn, bool32 asn_online, const char **reason)
{
    if (end_lsn == 0 || end_lsn == OG_INVALID_ID64 || end_lsn <= rcy_lsn) {
        *reason = "end_lsn";
        return OG_FALSE;
    }
    if (asn_online) {
        *reason = "online";
        return OG_FALSE;
    }
    *reason = NULL;
    return OG_TRUE;
}

static status_t para_arch_pick_sequence(const para_arch_rcy_item_t *items, uint32 count, uint32 node_id, uint32 group_id,
                                 uint32 rst_id, uint64 rcy_lsn, uint32 *picked, uint32 cap, uint32 *out_count)
{
    para_arch_rcy_item_t *kept = NULL;
    uint32 i;
    uint32 n = 0;

    if (out_count == NULL) {
        return OG_ERROR;
    }
    *out_count = 0;
    if (count == 0) {
        return OG_SUCCESS;
    }
    kept = (para_arch_rcy_item_t *)malloc(sizeof(para_arch_rcy_item_t) * count);
    if (kept == NULL) {
        return OG_ERROR;
    }
    for (i = 0; i < count; i++) {
        const char *reason = NULL;

        if (items[i].node_id != node_id || items[i].group_id != group_id || items[i].rst_id != rst_id) {
            continue;
        }
        if (!para_arch_rcy_keep(items[i].end_lsn, rcy_lsn, items[i].asn_online, &reason)) {
            OG_LOG_RUN_INF("[PARA RCY] archive skip reason=%s node=%u group=%u rst=%u asn=%u end_lsn=%llu "
                           "rcy_lsn=%llu",
                           reason, node_id, group_id, rst_id, items[i].asn, items[i].end_lsn, rcy_lsn);
            continue;
        }
        kept[n++] = items[i];
    }
    if (n > 1) {
        uint32 w = 1;

        qsort(kept, n, sizeof(para_arch_rcy_item_t), para_arch_item_cmp);
        for (i = 1; i < n; i++) {
            if (kept[i].asn != kept[w - 1].asn) {
                kept[w++] = kept[i];
                continue;
            }
            OG_LOG_RUN_INF("[PARA RCY] archive skip reason=duplicate node=%u group=%u rst=%u asn=%u end_lsn=%llu",
                           node_id, group_id, rst_id, kept[i].asn, kept[i].end_lsn);
            if (kept[i].end_lsn > kept[w - 1].end_lsn) {
                kept[w - 1] = kept[i];
            }
        }
        n = w;
    }
    if (n > cap) {
        *out_count = n;
        free(kept);
        OG_LOG_RUN_ERR("[PARA RCY] archive selection exceeds cursor capacity count=%u cap=%u", n, cap);
        return OG_ERROR;
    }
    for (i = 0; i < n; i++) {
        picked[i] = kept[i].src_index;
    }
    *out_count = n;
    free(kept);
    return OG_SUCCESS;
}

static uint32 para_arch_group_limit(void)
{
    uint32 groups = SYS_NUMA_GROUP_COUNT;

    if (groups > CPU_SEG_MAX_NUM) {
        return CPU_SEG_MAX_NUM;
    }
    return groups;
}

static bool32 para_arch_group_has_pending(knl_session_t *session, para_log_context_t *ogx)
{
    uint32 i;
    uint32 self = session->kernel->id;

    for (i = 0; i < CPU_SEG_MAX_NUM; i++) {
        log_file_t *file = ogx->files[i];

        if (file == NULL || file->ctrl == NULL) {
            continue;
        }
        if (para_arch_accept_switched(file->ctrl->status, file->ctrl->archived, file->head.asn, file->ctrl->node_id,
                                      self)) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static bool32 para_arch_pick_pending(knl_session_t *session, arch_proc_context_t *proc_ctx)
{
    uint32 g;
    uint32 groups = para_arch_group_limit();
    uint32 self = session->kernel->id;

    for (g = 0; g < groups; g++) {
        para_log_context_t *ogx = session->kernel->para_log_ctx[g];
        uint32 i;

        if (ogx == NULL) {
            continue;
        }
        for (i = 0; i < CPU_SEG_MAX_NUM; i++) {
            log_file_t *file = ogx->files[i];

            if (file == NULL || file->ctrl == NULL) {
                continue;
            }
            if (!para_arch_accept_switched(file->ctrl->status, file->ctrl->archived, file->head.asn,
                                           file->ctrl->node_id, self)) {
                continue;
            }
            proc_ctx->logfile = *file;
            proc_ctx->next_file_id = (uint32)file->ctrl->file_id;
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

bool32 arch_need_archive_para(arch_proc_context_t *proc_ctx, log_context_t *redo_ctx)
{
    knl_session_t *session = proc_ctx->session;
    knl_instance_t *kernel = session->kernel;
    bool32 force = kernel->arch_ctx.force_archive_param.force_archive;
    bool32 switch_failed = OG_FALSE;
    uint32 g;
    uint32 groups;
    static uint32 force_epoch = 0;
    static bool32 force_latched = OG_FALSE;

    (void)redo_ctx;
    proc_ctx->next_file_id = OG_INVALID_ID32;
    if (!force) {
        force_latched = OG_FALSE;
    } else {
        proc_ctx->is_force_archive = OG_TRUE;
        if (!force_latched) {
            force_latched = OG_TRUE;
            force_epoch++;
            if (force_epoch == 0) {
                force_epoch = 1;
            }
        }
        groups = para_arch_group_limit();
        for (g = 0; g < groups; g++) {
            para_log_context_t *ogx = kernel->para_log_ctx[g];

            if (ogx == NULL || para_arch_group_has_pending(session, ogx)) {
                continue;
            }
            if (ogx->archive_force_epoch == force_epoch) {
                continue;
            }
            if (para_log_request_archive_switch(session, ogx) != OG_SUCCESS) {
                switch_failed = OG_TRUE;
                continue;
            }
            ogx->archive_force_epoch = force_epoch;
        }
    }
    if (para_arch_pick_pending(session, proc_ctx)) {
        return OG_TRUE;
    }
    if (switch_failed) {
        kernel->arch_ctx.force_archive_param.failed = OG_TRUE;
        proc_ctx->force_archive_failed = OG_TRUE;
    }
    return OG_FALSE;
}

static log_file_t *para_arch_live_file(knl_session_t *session, log_file_ctrl_t *ctrl)
{
    logfile_set_t *set = MY_LOGFILE_SET(session);
    uint32 i;

    if (ctrl == NULL || set == NULL) {
        return NULL;
    }
    for (i = 0; i < set->logfile_hwm; i++) {
        if (set->items[i].ctrl == ctrl) {
            return &set->items[i];
        }
    }
    return NULL;
}

static bool32 para_arch_ring_full(knl_session_t *session, uint32 node_id)
{
    uint32 start = arch_get_arch_start(session, node_id);
    uint32 end = arch_get_arch_end(session, node_id);

    return ((end + 1) % OG_MAX_ARCH_NUM) == start;
}

static void para_arch_log_stop(const char *reason, uint32 node_id, uint64 curr, uint64 max_size, bool32 alarm)
{
    bool32 emit = OG_FALSE;

    OG_LOG_LIMIT_PERIOD(LOG_PRINT_INTERVAL_SECOND_10, emit);
    if (!emit) {
        return;
    }
    OG_LOG_RUN_INF("[PARA ARCH] clean stop reason=%s node=%u curr=%llu max=%llu", reason, node_id, curr, max_size);
    if (alarm) {
        OG_LOG_ALARM(WARN_ARCHIVE, "'file-name':'%s'}", "para-archive-clean");
    }
}

static void para_arch_force_fail(knl_session_t *session, arch_proc_context_t *proc_ctx)
{
    arch_context_t *arch_ctx = &session->kernel->arch_ctx;

    if (proc_ctx == NULL || !proc_ctx->is_force_archive) {
        return;
    }
    cm_spin_lock(&arch_ctx->dest_lock, NULL);
    arch_ctx->force_archive_param.failed = OG_TRUE;
    arch_ctx->force_archive_param.force_archive = OG_FALSE;
    cm_spin_unlock(&arch_ctx->dest_lock);
    proc_ctx->force_archive_failed = OG_TRUE;
    proc_ctx->is_force_archive = OG_FALSE;
}

static bool32 para_arch_catalog_has(knl_session_t *session, uint32 node_id, uint32 group_id, uint32 rst_id, uint32 asn)
{
    uint32 start = arch_get_arch_start(session, node_id);
    uint32 end = arch_get_arch_end(session, node_id);
    uint32 num = (end - start + OG_MAX_ARCH_NUM) % OG_MAX_ARCH_NUM;
    uint32 i;

    for (i = 0; i < num; i++) {
        arch_ctrl_t *arch_ctrl = db_get_arch_ctrl(session, (start + i) % OG_MAX_ARCH_NUM, node_id);

        if (arch_ctrl == NULL || arch_ctrl->recid == 0) {
            continue;
        }
        if (arch_ctrl->rst_id == rst_id && arch_ctrl->asn == asn &&
            para_arch_ctrl_identity(arch_ctrl, OG_FALSE, 0, 0) == group_id) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static status_t para_arch_record(knl_session_t *session, arch_proc_context_t *proc_ctx, log_file_t *file,
                                 const char *arch_name, uint64 end_lsn, uint64 real_size)
{
    arch_context_t *arch_ctx = &session->kernel->arch_ctx;
    uint32 node_id = session->kernel->id;
    uint32 start = arch_get_arch_start(session, node_id);
    uint32 end = arch_get_arch_end(session, node_id);
    uint32 next = (end + 1) % OG_MAX_ARCH_NUM;
    arch_ctrl_t *arch_ctrl;
    uint32 block;

    if (next == start) {
        return OG_ERROR;
    }
    arch_ctrl = db_get_arch_ctrl(session, end, node_id);
    if (arch_ctrl == NULL) {
        return OG_ERROR;
    }
    (void)memset_sp(arch_ctrl, sizeof(arch_ctrl_t), 0, sizeof(arch_ctrl_t));
    cm_spin_lock(&arch_ctx->record_lock, NULL);
    arch_ctx->archived_recid++;
    arch_ctrl->recid = arch_ctx->archived_recid;
    cm_spin_unlock(&arch_ctx->record_lock);
    arch_ctrl->dest_id = proc_ctx->arch_id;
    if (session->kernel->attr.timer != NULL) {
        arch_ctrl->stamp = session->kernel->attr.timer->now;
    }
    if (arch_name != NULL && arch_name[0] != '\0') {
        (void)memcpy_sp(arch_ctrl->name, OG_FILE_NAME_BUFFER_SIZE, arch_name, strlen(arch_name) + 1);
    }
    block = file->ctrl->block_size == 0 ? (uint32)512 : file->ctrl->block_size;
    arch_ctrl->block_size = (int32)block;
    arch_ctrl->blocks = (int32)(file->head.write_pos / block);
    arch_ctrl->first = file->head.first;
    arch_ctrl->last = file->head.last;
    arch_ctrl->rst_id = file->head.rst_id;
    arch_ctrl->asn = file->head.asn;
    arch_ctrl->start_lsn = file->head.first_lsn;
    (void)para_arch_ctrl_identity(arch_ctrl, OG_TRUE, file->ctrl->group_id, end_lsn);
    arch_ctrl->real_size = (int64)real_size;
    if (db_save_arch_ctrl(session, end, node_id, start, next) != OG_SUCCESS) {
        arch_ctrl->recid = 0;
        return OG_ERROR;
    }
    cm_spin_lock(&proc_ctx->record_lock, NULL);
    proc_ctx->curr_arch_size += (int64)real_size;
    cm_spin_unlock(&proc_ctx->record_lock);
    return OG_SUCCESS;
}

static status_t para_arch_mark_archived(knl_session_t *session, log_file_t *file)
{
    file->ctrl->archived = OG_TRUE;
    if (db_save_log_ctrl(session, (uint32)file->ctrl->file_id, session->kernel->id) != OG_SUCCESS) {
        file->ctrl->archived = OG_FALSE;
        OG_LOG_RUN_ERR("[PARA ARCH] archive fail reason=record node=%u group=%u asn=%u", session->kernel->id,
                       file->ctrl->group_id, file->head.asn);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

void arch_para_archive(knl_session_t *session, arch_proc_context_t *proc_ctx)
{
    log_file_t *file;
    uint32 node_id = session->kernel->id;
    uint64 max_size = session->kernel->attr.max_arch_files_size;
    uint64 curr;
    uint64 incoming;
    bool32 header_only;
    bool32 slot_full;
    char arch_name[OG_FILE_NAME_BUFFER_SIZE];
    const char *format;

    file = para_arch_live_file(session, proc_ctx->logfile.ctrl);
    if (file == NULL ||
        !para_arch_accept_switched(file->ctrl->status, file->ctrl->archived, file->head.asn, file->ctrl->node_id,
                                   node_id)) {
        return;
    }
    header_only = para_arch_header_only(file->head.write_pos, file->ctrl->block_size);
    if (para_log_dual_cluster_enabled(session)) {
        header_only = OG_FALSE; /* keep the file-ID/ASN bridge for reconnect */
    }
    incoming = header_only ? 0 : file->head.write_pos;
    curr = (proc_ctx->curr_arch_size < 0) ? 0 : (uint64)proc_ctx->curr_arch_size;
    slot_full = para_arch_ring_full(session, node_id);
    if (para_arch_need_clean_before_copy(max_size, curr, incoming, slot_full)) {
        proc_ctx->redo_log_filesize = (int64)incoming;
        arch_auto_clean_para(proc_ctx);
        proc_ctx->redo_log_filesize = 0;
        curr = (proc_ctx->curr_arch_size < 0) ? 0 : (uint64)proc_ctx->curr_arch_size;
        slot_full = para_arch_ring_full(session, node_id);
    }
    if (!para_arch_copy_allowed(max_size, curr, incoming, !slot_full)) {
        para_arch_log_stop("insufficient", node_id, curr, max_size, OG_TRUE);
        para_arch_force_fail(session, proc_ctx);
        return;
    }

    arch_name[0] = '\0';
    if (!header_only) {
        format = session->kernel->arch_ctx.arch_format;
        if (para_arch_build_name(arch_name, OG_FILE_NAME_BUFFER_SIZE, proc_ctx->arch_dest, format, node_id,
                                 file->ctrl->group_id, file->head.rst_id, file->head.asn) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[PARA ARCH] archive fail reason=copy node=%u group=%u asn=%u", node_id,
                           file->ctrl->group_id, file->head.asn);
            para_arch_force_fail(session, proc_ctx);
            return;
        }
        if (arch_archive_file(session, proc_ctx->arch_rw_buf.aligned_buf, file, arch_name, &proc_ctx->cmp_ctx) !=
            OG_SUCCESS) {
            OG_LOG_RUN_ERR("[PARA ARCH] archive fail reason=copy node=%u group=%u rst=%u asn=%u file=%s", node_id,
                           file->ctrl->group_id, file->head.rst_id, file->head.asn, arch_name);
            para_arch_force_fail(session, proc_ctx);
            return;
        }
        if (!para_arch_catalog_has(session, node_id, file->ctrl->group_id, file->head.rst_id, file->head.asn) &&
            para_arch_record(session, proc_ctx, file, arch_name, file->head.last_lsn, file->head.write_pos) !=
                OG_SUCCESS) {
            (void)cm_remove_device(arch_get_device_type(arch_name), arch_name);
            OG_LOG_RUN_ERR("[PARA ARCH] archive fail reason=record node=%u group=%u rst=%u asn=%u file=%s", node_id,
                           file->ctrl->group_id, file->head.rst_id, file->head.asn, arch_name);
            para_arch_force_fail(session, proc_ctx);
            return;
        }
        if (para_arch_mark_archived(session, file) != OG_SUCCESS) {
            para_arch_force_fail(session, proc_ctx);
            return;
        }
        OG_LOG_RUN_INF("[PARA ARCH] archive node=%u group=%u rst=%u asn=%u write_pos=%llu end_lsn=%llu file=%s",
                       node_id, file->ctrl->group_id, file->head.rst_id, file->head.asn, file->head.write_pos,
                       file->head.last_lsn, arch_name);
        return;
    }

    if (!para_arch_catalog_has(session, node_id, file->ctrl->group_id, file->head.rst_id, file->head.asn) &&
        para_arch_record(session, proc_ctx, file, "", 0, 0) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[PARA ARCH] archive fail reason=record node=%u group=%u asn=%u header_only=1", node_id,
                       file->ctrl->group_id, file->head.asn);
        para_arch_force_fail(session, proc_ctx);
        return;
    }
    if (para_arch_mark_archived(session, file) != OG_SUCCESS) {
        para_arch_force_fail(session, proc_ctx);
        return;
    }
    OG_LOG_RUN_INF("[PARA ARCH] archive node=%u group=%u rst=%u asn=%u write_pos=%llu end_lsn=0 header_only=1 file=%s",
                   node_id, file->ctrl->group_id, file->head.rst_id, file->head.asn, file->head.write_pos,
                   file->ctrl->name);
}

static bool32 para_arch_backup_blocks(knl_session_t *session)
{
    if (arch_build_pending_parallel(session)) {
        return OG_TRUE;
    }
    if (para_arch_local_backup_running(session)) {
        return OG_TRUE;
    }
    if (session->kernel->attr.clustered && g_dtc != NULL) {
        if (arch_check_bak_proc_status(session) != OG_SUCCESS) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static bool32 para_arch_clean_goal(uint64 max_size, uint64 curr, uint64 incoming, uint32 lower, bool32 threshold,
                                   bool32 slot_full)
{
    if (slot_full) {
        return OG_FALSE;
    }
    if (max_size != 0 && incoming != 0 && curr + incoming > max_size) {
        return OG_FALSE;
    }
    if (threshold && curr >= para_arch_clean_target(max_size, lower)) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

bool32 para_arch_entry_deletable(knl_session_t *session, const arch_ctrl_t *entry, uint64 rcy_lsn)
{
    if (entry->end_lsn == 0 && entry->blocks == 1 && entry->block_size >= sizeof(log_file_head_t) &&
        (entry->real_size == 0 || entry->real_size == entry->block_size)) {
        uint32 lane;
        knl_securec_check(memcpy_sp(&lane, sizeof(lane), entry->reserve, sizeof(lane)));
        return para_repl_archive_empty_consumed(session, lane, entry->rst_id, entry->asn);
    }
    return para_arch_end_lsn_deletable(entry->end_lsn, rcy_lsn);
}

void arch_auto_clean_para(arch_proc_context_t *proc_ctx)
{
    knl_session_t *session = proc_ctx->session;
    uint32 node_id = session->kernel->id;
    uint64 max_size = session->kernel->attr.max_arch_files_size;
    uint32 upper = session->kernel->attr.arch_upper_limit;
    uint32 lower = session->kernel->attr.arch_lower_limit;
    uint64 incoming = (proc_ctx->redo_log_filesize > 0) ? (uint64)proc_ctx->redo_log_filesize : 0;
    uint64 curr = (proc_ctx->curr_arch_size < 0) ? 0 : (uint64)proc_ctx->curr_arch_size;
    uint64 rcy_lsn = dtc_my_ctrl(session)->rcy_point.lsn;
    bool32 slot_full = para_arch_ring_full(session, node_id);
    bool32 threshold = para_arch_should_byte_clean(max_size, curr, upper);
    bool32 nospace = (max_size != 0 && incoming != 0 && curr + incoming > max_size);
    bool32 noslot = slot_full;
    const char *reason;
    uint32 start;
    uint32 end;
    uint32 guard;
    log_point_t dummy_rcy;
    log_point_t dummy_bak;

    if (!threshold && !nospace && !noslot) {
        return;
    }

    if (para_arch_backup_blocks(session)) {
        para_arch_log_stop("backup", node_id, curr, max_size, OG_FALSE);
        return;
    }
    rcy_lsn = para_repl_archive_limit(session, rcy_lsn);
    if (noslot) {
        reason = "noslot";
    } else if (nospace) {
        reason = "nospace";
    } else {
        reason = "threshold";
    }
    OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                         "[PARA ARCH] clean begin reason=%s node=%u curr=%llu max=%llu", reason, node_id, curr, max_size);
    start = arch_get_arch_start(session, node_id);
    end = arch_get_arch_end(session, node_id);
    (void)memset_sp(&dummy_rcy, sizeof(dummy_rcy), 0, sizeof(dummy_rcy));
    (void)memset_sp(&dummy_bak, sizeof(dummy_bak), 0, sizeof(dummy_bak));
    dummy_rcy.lsn = rcy_lsn;
    for (guard = 0; guard < OG_MAX_ARCH_NUM && start != end; guard++) {
        arch_ctrl_t *arch_ctrl;
        bool32 prefix;

        curr = (proc_ctx->curr_arch_size < 0) ? 0 : (uint64)proc_ctx->curr_arch_size;
        slot_full = para_arch_ring_full(session, node_id);
        if (para_arch_clean_goal(max_size, curr, incoming, lower, threshold, slot_full && noslot)) {
            break;
        }
        arch_ctrl = db_get_arch_ctrl(session, start, node_id);
        prefix = OG_TRUE;
        if (arch_ctrl == NULL || arch_ctrl->recid == 0) {
            start = (start + 1) % OG_MAX_ARCH_NUM;
            (void)db_save_arch_ctrl(session, start, node_id, start, end);
            continue;
        }
        if (!para_arch_entry_deletable(session, arch_ctrl, rcy_lsn)) {
            OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                 "[PARA ARCH] clean keep reason=end_lsn node=%u group=%u asn=%u end_lsn=%llu "
                                 "rcy_lsn=%llu",
                                 node_id, para_arch_ctrl_identity(arch_ctrl, OG_FALSE, 0, 0), arch_ctrl->asn,
                                 arch_ctrl->end_lsn, rcy_lsn);
            prefix = OG_FALSE;
        }
        if (!prefix) {
            uint32 loc = (start + 1) % OG_MAX_ARCH_NUM;
            uint32 steps = 0;

            while (loc != end && steps < OG_MAX_ARCH_NUM) {
                arch_ctrl_t *later = db_get_arch_ctrl(session, loc, node_id);

                curr = (proc_ctx->curr_arch_size < 0) ? 0 : (uint64)proc_ctx->curr_arch_size;
                if (para_arch_clean_goal(max_size, curr, incoming, lower, threshold, OG_FALSE)) {
                    break;
                }
                if (later != NULL && later->recid != 0 && para_arch_entry_deletable(session, later, rcy_lsn)) {
                    if (clean_arch_file(later, start, end, &dummy_rcy, &dummy_bak) != OG_SUCCESS) {
                        loc = (loc + 1) % OG_MAX_ARCH_NUM;
                        steps++;
                        continue;
                    }
                    if (proc_ctx->curr_arch_size >= later->real_size) {
                        proc_ctx->curr_arch_size -= later->real_size;
                    } else {
                        proc_ctx->curr_arch_size = 0;
                    }
                    OG_LOG_RUN_INF("[PARA ARCH] clean file=%s node=%u group=%u asn=%u end_lsn=%llu rcy_lsn=%llu",
                                   later->name, node_id, para_arch_ctrl_identity(later, OG_FALSE, 0, 0), later->asn,
                                   later->end_lsn, rcy_lsn);
                    later->recid = 0;
                    (void)db_save_arch_ctrl(session, loc, node_id, start, end);
                } else if (later != NULL && later->recid != 0) {
                    OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_10,
                                         "[PARA ARCH] clean keep reason=end_lsn node=%u group=%u asn=%u end_lsn=%llu "
                                         "rcy_lsn=%llu",
                                         node_id, para_arch_ctrl_identity(later, OG_FALSE, 0, 0), later->asn,
                                         later->end_lsn, rcy_lsn);
                }
                loc = (loc + 1) % OG_MAX_ARCH_NUM;
                steps++;
            }
            break;
        }
        if (clean_arch_file(arch_ctrl, start, end, &dummy_rcy, &dummy_bak) != OG_SUCCESS) {
            break;
        }
        if (proc_ctx->curr_arch_size >= arch_ctrl->real_size) {
            proc_ctx->curr_arch_size -= arch_ctrl->real_size;
        } else {
            proc_ctx->curr_arch_size = 0;
        }
        OG_LOG_RUN_INF("[PARA ARCH] clean file=%s node=%u group=%u asn=%u end_lsn=%llu rcy_lsn=%llu", arch_ctrl->name,
                       node_id, para_arch_ctrl_identity(arch_ctrl, OG_FALSE, 0, 0), arch_ctrl->asn, arch_ctrl->end_lsn, rcy_lsn);
        arch_ctrl->recid = 0;
        {
            uint32 deleted = start;

            start = (start + 1) % OG_MAX_ARCH_NUM;
            (void)db_save_arch_ctrl(session, deleted, node_id, start, end);
        }
    }
    curr = (proc_ctx->curr_arch_size < 0) ? 0 : (uint64)proc_ctx->curr_arch_size;
    if (!para_arch_clean_goal(max_size, curr, incoming, lower, threshold, para_arch_ring_full(session, node_id) &&
                                                                                 noslot)) {
        para_arch_log_stop("insufficient", node_id, curr, max_size, OG_TRUE);
    }
}

static bool32 para_arch_asn_online(const para_log_rcy_cursor_t *cur, uint32 rst_id, uint32 asn)
{
    uint32 i;

    for (i = 0; i < cur->compact_count && i < CPU_SEG_MAX_NUM; i++) {
        log_file_t *file = cur->files[i];

        if (file == NULL || file->ctrl == NULL) {
            continue;
        }
        if (file->head.asn == asn && file->head.rst_id == rst_id && file->head.asn != OG_INVALID_ASN) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

/* A false existence Boolean also means storage failure. Only a successful
 * directory enumeration, or ENOENT under an accessible local parent, proves
 * absence. This helper is used exclusively by the gated replication reader. */
bool32 para_arch_file_missing(device_type_t type, const char *name)
{
    const char *base = strrchr(name, '/');
    if (base == NULL || base == name || base[1] == '\0') {
        return OG_FALSE;
    }
    char parent[OG_FILE_NAME_BUFFER_SIZE];
    size_t length = (size_t)(base - name);
    if (length >= sizeof(parent)) {
        return OG_FALSE;
    }
    knl_securec_check(memcpy_sp(parent, sizeof(parent), name, length));
    parent[length] = '\0';
    if (type == DEV_TYPE_FILE) {
        struct stat info;
        if (stat(name, &info) == 0 || errno != ENOENT) {
            return OG_FALSE;
        }
        return stat(parent, &info) == 0 && S_ISDIR(info.st_mode);
    }
    if (type != DEV_TYPE_RAW || g_raw_device_op.raw_open_dir == NULL ||
        g_raw_device_op.raw_read_dir == NULL || g_raw_device_op.raw_close_dir == NULL) {
        return OG_FALSE;
    }
    raw_dir_handle dir = g_raw_device_op.raw_open_dir(parent);
    if (dir == NULL) {
        return OG_FALSE;
    }
    bool32 missing = OG_FALSE;
    for (uint32 count = 0; count < OG_MAX_ARCH_NUM + OG_MAX_LOG_FILES; count++) {
        raw_dirent_t entry;
        raw_dir_item_t result = NULL;
        if (g_raw_device_op.raw_read_dir(dir, &entry, &result) != OG_SUCCESS) {
            break;
        }
        if (result == NULL) {
            missing = OG_TRUE;
            break;
        }
        if (strcmp(result->d_name, base + 1) == 0) {
            break;
        }
    }
    return g_raw_device_op.raw_close_dir(dir) == OG_SUCCESS && missing;
}

static status_t para_arch_open_replica_internal(knl_session_t *session, uint32 node, uint32 lane,
    uint32 rst_id, uint32 asn, int32 *handle, device_type_t *type, log_file_head_t *head, bool32 diagnose)
{
    if (!para_log_dual_cluster_enabled(session) || node >= OG_MAX_INSTANCES || lane >= CPU_SEG_MAX_NUM) {
        return OG_ERROR;
    }
    *handle = OG_INVALID_HANDLE;
    uint32 start = arch_get_arch_start(session, node);
    uint32 end = arch_get_arch_end(session, node);
    for (uint32 slot = start; slot != end; slot = (slot + 1) % OG_MAX_ARCH_NUM) {
        arch_ctrl_t *entry = db_get_arch_ctrl(session, slot, node);
        if (entry == NULL) {
            continue;
        }
        arch_ctrl_t candidate = *entry;
        if (candidate.recid == 0 || candidate.rst_id != rst_id || candidate.asn != asn ||
            para_arch_ctrl_identity(&candidate, OG_FALSE, 0, 0) != lane || candidate.name[0] == '\0') {
            continue;
        }
        *type = arch_get_device_type(candidate.name);
        if (cm_open_device(candidate.name, *type, knl_redo_io_flag(session), handle) != OG_SUCCESS) {
            return diagnose && para_arch_file_missing(*type, candidate.name) ? PARA_REPL_SOURCE_LOST : OG_ERROR;
        }
        aligned_buf_t buffer;
        uint32 block = candidate.block_size;
        if (block < sizeof(*head)) {
            cm_close_device(*type, handle);
            return diagnose ? PARA_REPL_SOURCE_CORRUPT : OG_ERROR;
        }
        if (cm_aligned_malloc(block, "parallel replica archive", &buffer) != OG_SUCCESS) {
            cm_close_device(*type, handle);
            return OG_ERROR;
        }
        status_t status = cm_read_device(*type, *handle, 0, buffer.aligned_buf, block);
        bool32 read = status == OG_SUCCESS;
        if (status == OG_SUCCESS) {
            knl_securec_check(memcpy_sp(head, sizeof(*head), buffer.aligned_buf, sizeof(*head)));
            status = log_verify_head_checksum(session, head, candidate.name);
        }
        cm_aligned_free(&buffer);
        if (status == OG_SUCCESS && head->rst_id == rst_id && head->asn == asn &&
            head->block_size == block && head->cmp_algorithm == COMPRESS_NONE) {
            return OG_SUCCESS;
        }
        cm_close_device(*type, handle);
        return diagnose && read ? PARA_REPL_SOURCE_CORRUPT : OG_ERROR;
    }
    return OG_EAGAIN;
}

status_t para_arch_open_replica(knl_session_t *session, uint32 node, uint32 lane, uint32 rst_id, uint32 asn,
    int32 *handle, device_type_t *type, log_file_head_t *head)
{
    return para_arch_open_replica_internal(session, node, lane, rst_id, asn, handle, type, head, OG_FALSE);
}

status_t para_arch_open_replica_checked(knl_session_t *session, uint32 node, uint32 lane, uint32 rst_id, uint32 asn,
    int32 *handle, device_type_t *type, log_file_head_t *head)
{
    if (!para_log_dual_cluster_enabled(session)) {
        return OG_ERROR;
    }
    return para_arch_open_replica_internal(session, node, lane, rst_id, asn, handle, type, head, OG_TRUE);
}

static void para_arch_report_recovery_damage(knl_session_t *session, uint32 node, para_log_rcy_cursor_t *cur,
    const arch_ctrl_t *entry, uint32 reason)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        !cur->published_limit || cur->publication_session == NULL || entry == NULL ||
        entry->end_lsn == 0 || entry->end_lsn == OG_INVALID_ID64) return;
    dtc_node_ctrl_t control;
    /* A cursor racing a newer checkpoint may have selected a now-unneeded
     * archive. Restart that window rather than quarantining the current source. */
    if (redo_mailbox_read_node(session, node, &control) == OG_SUCCESS && entry->end_lsn > control.rcy_point.lsn) {
        (void)para_repl_report_damage(session, node, cur->group_id, reason,
            cur->publication_owner, cur->publication_build);
    }
}

static status_t para_arch_read_recovery_head(device_type_t type, int32 handle, log_file_head_t *head)
{
    /* The slot array and its embedded file heads are not DSS I/O aligned. */
    log_file_head_t *buffer = cm_malloc_align(FILE_BLOCK_SIZE, sizeof(log_file_head_t));
    if (buffer == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)sizeof(log_file_head_t), "parallel archive recovery head");
        return OG_ERROR;
    }
    status_t status = cm_read_device(type, handle, 0, buffer, (int32)sizeof(log_file_head_t));
    if (status == OG_SUCCESS) {
        *head = *buffer;
    } else if (cm_get_error_code() == 0) {
        /* Some device failures only log a message; SQL still needs an error. */
        OG_THROW_ERROR(ERR_READ_FILE, EIO);
    }
    CM_FREE_PTR(buffer);
    return status;
}

status_t para_arch_attach_recovery(knl_session_t *session, uint8 node_id, para_log_rcy_cursor_t *cur)
{
    uint32 start;
    uint32 end;
    uint32 num;
    uint32 i;
    uint32 rst_id;
    para_arch_rcy_item_t *items = NULL;
    uint32 *picked = NULL;
    uint32 picked_n = 0;
    uint32 item_n = 0;

    cur->arch_slots = NULL;
    cur->arch_count = 0;
    cur->arch_phase = OG_FALSE;
    cur->arch_pos = 0;
    if (!ENABLE_PARA_LOG_FLUSH(session)) {
        return OG_SUCCESS;
    }
    start = arch_get_arch_start(session, node_id);
    end = arch_get_arch_end(session, node_id);
    num = (end - start + OG_MAX_ARCH_NUM) % OG_MAX_ARCH_NUM;
    if (num == 0) {
        return OG_SUCCESS;
    }
    items = (para_arch_rcy_item_t *)malloc(sizeof(para_arch_rcy_item_t) * num);
    if (items == NULL) {
        return OG_ERROR;
    }
    rst_id = session->kernel->db.ctrl.core.resetlogs.rst_id;
    for (i = 0; i < num; i++) {
        uint32 loc = (start + i) % OG_MAX_ARCH_NUM;
        arch_ctrl_t *arch_ctrl = db_get_arch_ctrl(session, loc, node_id);

        if (arch_ctrl == NULL || arch_ctrl->recid == 0) {
            continue;
        }
        if (arch_ctrl->rst_id != rst_id || para_arch_ctrl_identity(arch_ctrl, OG_FALSE, 0, 0) != cur->group_id) {
            continue;
        }
        items[item_n].node_id = node_id;
        items[item_n].group_id = cur->group_id;
        items[item_n].rst_id = arch_ctrl->rst_id;
        items[item_n].asn = arch_ctrl->asn;
        items[item_n].end_lsn = arch_ctrl->end_lsn;
        items[item_n].asn_online = para_arch_asn_online(cur, arch_ctrl->rst_id, arch_ctrl->asn);
        items[item_n].src_index = loc;
        item_n++;
    }
    if (item_n == 0) {
        free(items);
        return OG_SUCCESS;
    }
    picked = (uint32 *)malloc(sizeof(uint32) * item_n);
    if (picked == NULL) {
        free(items);
        return OG_ERROR;
    }
    if (para_arch_pick_sequence(items, item_n, node_id, cur->group_id, rst_id, cur->rcy_lsn, picked, item_n,
                                &picked_n) != OG_SUCCESS) {
        free(picked);
        free(items);
        return OG_ERROR;
    }
    if (picked_n == 0) {
        free(picked);
        free(items);
        return OG_SUCCESS;
    }
    cur->arch_slots = (para_arch_rcy_slot_t *)malloc(sizeof(para_arch_rcy_slot_t) * picked_n);
    if (cur->arch_slots == NULL) {
        free(picked);
        free(items);
        return OG_ERROR;
    }
    (void)memset_sp(cur->arch_slots, sizeof(para_arch_rcy_slot_t) * picked_n, 0, sizeof(para_arch_rcy_slot_t) * picked_n);
    for (i = 0; i < picked_n; i++) {
        arch_ctrl_t *arch_ctrl = db_get_arch_ctrl(session, picked[i], node_id);
        para_arch_rcy_slot_t *slot = &cur->arch_slots[i];
        device_type_t type;
        uint32 blk;

        slot->handle = OG_INVALID_HANDLE;
        if (arch_ctrl == NULL || arch_ctrl->name[0] == '\0') {
            cur->arch_count = i;
            para_arch_detach_recovery(cur);
            free(picked);
            free(items);
            return OG_ERROR;
        }
        type = arch_get_device_type(arch_ctrl->name);
        slot->ctrl.type = type;
        if (cm_open_device(arch_ctrl->name, type, knl_redo_io_flag(session), &slot->handle) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[PARA RCY] failed to open archive %s", arch_ctrl->name);
            if (para_log_dual_cluster_enabled(session) && para_arch_file_missing(type, arch_ctrl->name)) {
                para_arch_report_recovery_damage(session, node_id, cur, arch_ctrl, PARA_REPL_REPAIR_ARCHIVE_LOST);
            }
            cur->arch_count = i;
            para_arch_detach_recovery(cur);
            free(picked);
            free(items);
            return OG_ERROR;
        }
        if (para_arch_read_recovery_head(type, slot->handle, &slot->file.head) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[PARA RCY] failed to read archive head %s", arch_ctrl->name);
            cur->arch_count = i + 1;
            para_arch_detach_recovery(cur);
            free(picked);
            free(items);
            return OG_ERROR;
        }
        if (para_log_dual_cluster_enabled(session) && DB_IS_PHYSICAL_STANDBY(&session->kernel->db) &&
            cur->published_limit && (log_verify_head_checksum(session, &slot->file.head, arch_ctrl->name) != OG_SUCCESS ||
            slot->file.head.rst_id != arch_ctrl->rst_id || slot->file.head.asn != arch_ctrl->asn ||
            slot->file.head.block_size != arch_ctrl->block_size || slot->file.head.block_size < sizeof(log_file_head_t) ||
            slot->file.head.write_pos < (uint64)slot->file.head.block_size ||
            slot->file.head.write_pos % slot->file.head.block_size != 0 || slot->file.head.cmp_algorithm != COMPRESS_NONE)) {
            para_arch_report_recovery_damage(session, node_id, cur, arch_ctrl, PARA_REPL_REPAIR_REPLAY_CORRUPT);
            cur->arch_count = i + 1;
            para_arch_detach_recovery(cur);
            free(picked);
            free(items);
            return OG_ERROR;
        }
        blk = slot->file.head.block_size == 0 ? (uint32)512 : slot->file.head.block_size;
        (void)memcpy_sp(slot->ctrl.name, OG_FILE_NAME_BUFFER_SIZE, arch_ctrl->name, strlen(arch_ctrl->name) + 1);
        slot->ctrl.type = type;
        slot->ctrl.block_size = (uint16)blk;
        slot->ctrl.size = (int64)slot->file.head.write_pos + (int64)blk;
        slot->ctrl.status = LOG_FILE_ACTIVE;
        slot->ctrl.archived = OG_TRUE;
        slot->ctrl.group_id = cur->group_id;
        slot->ctrl.node_id = node_id;
        slot->file.ctrl = &slot->ctrl;
        slot->file.handle = slot->handle;
        slot->end_lsn = arch_ctrl->end_lsn;
        slot->asn = arch_ctrl->asn;
        slot->rst_id = arch_ctrl->rst_id;
        OG_LOG_RUN_INF("[PARA RCY] archive open node=%u group=%u rst=%u asn=%u end_lsn=%llu rcy_lsn=%llu file=%s",
                       node_id, cur->group_id, slot->rst_id, slot->asn, slot->end_lsn, cur->rcy_lsn, slot->ctrl.name);
    }
    cur->arch_count = picked_n;
    free(picked);
    free(items);
    return OG_SUCCESS;
}

void para_arch_detach_recovery(para_log_rcy_cursor_t *cur)
{
    uint32 i;

    if (cur == NULL || cur->arch_slots == NULL) {
        return;
    }
    for (i = 0; i < cur->arch_count; i++) {
        if (cur->arch_slots[i].handle != OG_INVALID_HANDLE) {
            cm_close_device(cur->arch_slots[i].ctrl.type, &cur->arch_slots[i].handle);
        }
    }
    free(cur->arch_slots);
    cur->arch_slots = NULL;
    cur->arch_count = 0;
    cur->arch_phase = OG_FALSE;
}
