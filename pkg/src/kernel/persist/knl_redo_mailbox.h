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
 * knl_redo_mailbox.h
 *
 *
 * IDENTIFICATION
 * src/kernel/persist/knl_redo_mailbox.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef KNL_REDO_MAILBOX_H
#define KNL_REDO_MAILBOX_H

#include "knl_log.h"
#include "redo_mailbox.h"

void redo_mailbox_stream_identity(knl_session_t *session, uint32 node_id, redo_mb_identity_t *identity);
void redo_mailbox_identity(knl_session_t *session, uint32 node_id, redo_mb_identity_t *identity);
status_t redo_mailbox_load(knl_session_t *session, uint32 node_id, redo_mb_snapshot_t *snapshot, bool32 *exists);
status_t redo_mailbox_recover(knl_session_t *session, uint32 node_id, redo_mb_snapshot_t *snapshot, bool32 *exists);
status_t redo_mailbox_save(knl_session_t *session, redo_mb_snapshot_t *snapshot);
status_t redo_mailbox_save_repair(knl_session_t *session, redo_mb_snapshot_t *snapshot, uint64 build_id);
status_t redo_mailbox_init_build(knl_session_t *session, redo_mb_snapshot_t *snapshot);
status_t redo_mailbox_init_switchover(knl_session_t *session, uint64 generation, redo_mb_snapshot_t *snapshot);
status_t redo_mailbox_writer_open(knl_session_t *session, void **writer);
status_t redo_mailbox_writer_save(void *writer, redo_mb_snapshot_t *snapshot);
void redo_mailbox_writer_close(void **writer);
status_t redo_mailbox_read_node(knl_session_t *session, uint32 node_id, void *node_ctrl);
status_t redo_mailbox_read_log(knl_session_t *session, uint32 node_id, uint32 file_id, log_file_ctrl_t *control);
status_t redo_mailbox_adjust_head(knl_session_t *session, uint32 node_id, uint32 file_id,
    log_file_head_t *head, bool32 *exists);
status_t redo_mailbox_apply(knl_session_t *session, const redo_mb_snapshot_t *snapshot);
/* Close merge admission and drain in-flight loads/applies before primary takeover. */
void redo_mailbox_pause_merge(knl_session_t *session);
/* Reopen only after the new standby consumer has been initialized. */
void redo_mailbox_resume_merge(knl_session_t *session);
bool32 redo_mailbox_is_visible(knl_session_t *session, const redo_mb_snapshot_t *snapshot);
status_t redo_mailbox_poll(knl_session_t *session);
struct st_redo_frontier_snapshot;
/* Install layouts and return evidence from the very same per-source snapshots. */
status_t redo_mailbox_poll_frontiers(knl_session_t *session, struct st_redo_frontier_snapshot *frontiers);
void redo_mailbox_project_frontier(const redo_mb_snapshot_t *mailbox, struct st_redo_frontier_snapshot *frontiers);
#endif
