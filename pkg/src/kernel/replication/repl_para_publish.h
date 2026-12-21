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
status_t para_repl_mailbox_check(knl_session_t *session, const redo_mb_snapshot_t *snapshot);
status_t para_repl_mailbox_apply(knl_session_t *session, const redo_mb_snapshot_t *snapshot);
status_t para_repl_mailbox_pending(knl_session_t *session, bool32 *pending, uint64 *bytes, bool32 *immediate);
status_t para_repl_mailbox_limit(knl_session_t *session, uint64 *limit);
#endif
