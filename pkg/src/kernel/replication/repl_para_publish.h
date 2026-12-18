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
#ifndef __REPL_PARA_PUBLISH_H__
#define __REPL_PARA_PUBLISH_H__
#include "knl_redo_mailbox.h"
/* In parallel snapshots final_point.lfn scopes every publication to the
 * primary CMS view. FINAL terminates only that view's source lifetime. */
status_t para_repl_refresh_peer_state(knl_session_t *session);
void para_repl_reset_peer_state(knl_session_t *session);
/* The observed owner/build fence prevents an old recovery scan quarantining a new baseline. */
status_t para_repl_report_damage(knl_session_t *session, uint32 source, uint32 lane, uint32 reason,
    uint64 owner_epoch, uint64 build_id);
status_t para_repl_reuse_checkpoint(knl_session_t *session, const redo_mb_snapshot_t *snapshot);
status_t para_repl_mailbox_check(knl_session_t *session, const redo_mb_snapshot_t *snapshot);
/* Read-latch holders must release it on OG_EAGAIN before retrying. */
status_t para_repl_mailbox_try_check(knl_session_t *session, const redo_mb_snapshot_t *snapshot);
status_t para_repl_mailbox_apply(knl_session_t *session, const redo_mb_snapshot_t *snapshot);
status_t para_repl_mailbox_pending(knl_session_t *session, bool32 *pending, uint64 *bytes, bool32 *immediate);
status_t para_repl_mailbox_limit(knl_session_t *session, uint64 *limit);
status_t para_repl_mailbox_cut(knl_session_t *session, uint64 *limit, uint64 *view);
bool32 para_repl_publication_covers(const redo_mb_snapshot_t *snapshot, uint64 limit, uint64 view);
#endif
