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
 * bak_redo_layout.h
 *
 *
 * IDENTIFICATION
 * src/kernel/backup/bak_redo_layout.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef BAK_REDO_LAYOUT_H
#define BAK_REDO_LAYOUT_H

#include "knl_session.h"

/* BUILD-only trailer in the existing HEAD stream. No additional redo files. */
status_t bak_send_redo_layout(knl_session_t *session);
status_t rst_receive_redo_layout(knl_session_t *session);
status_t rst_reset_para_build_archives(knl_session_t *session);
status_t bak_para_check_membership(knl_session_t *session, bool32 capture);

#endif
