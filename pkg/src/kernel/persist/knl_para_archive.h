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
 * knl_para_archive.h
 *
 * Parallel WAL archive mode (ARCH_DATA_TYPE_PARA).
 * -------------------------------------------------------------------------
 */
#ifndef __KNL_PARA_ARCHIVE_H__
#define __KNL_PARA_ARCHIVE_H__

#include "knl_archive.h"
#include "knl_parallel_log.h"

#ifdef __cplusplus
extern "C" {
#endif

arch_data_type_t para_arch_select_data_type(bool32 dbs, bool32 para_flush);
status_t para_log_check_archive_allowed(knl_session_t *session, bool32 archive_on);
bool32 para_arch_recycle_needs_archive(bool32 archive_on, uint32 asn, bool32 archived);
status_t para_arch_attach_recovery(knl_session_t *session, uint8 node_id, para_log_rcy_cursor_t *cur);
void para_arch_detach_recovery(para_log_rcy_cursor_t *cur);
status_t para_arch_open_replica(knl_session_t *session, uint32 node, uint32 lane, uint32 rst_id, uint32 asn,
    int32 *handle, device_type_t *type, log_file_head_t *head);
status_t para_arch_open_replica_checked(knl_session_t *session, uint32 node, uint32 lane, uint32 rst_id, uint32 asn,
    int32 *handle, device_type_t *type, log_file_head_t *head);
bool32 para_arch_file_missing(device_type_t type, const char *name);
uint32 para_arch_entry_lane(const arch_ctrl_t *entry);

bool32 arch_need_archive_para(arch_proc_context_t *proc_ctx, log_context_t *redo_ctx);
void arch_para_archive(knl_session_t *session, arch_proc_context_t *proc_ctx);
bool32 arch_log_point_para(log_point_t curr_rcy_point, log_point_t *rcy_point, log_point_t *backup_rcy,
                           bool32 force_delete);
void arch_auto_clean_para(arch_proc_context_t *proc_ctx);
bool32 para_arch_entry_deletable(knl_session_t *session, const arch_ctrl_t *entry, uint64 rcy_lsn);

#ifdef __cplusplus
}
#endif

#endif
