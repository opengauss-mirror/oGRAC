/* -------------------------------------------------------------------------
 *  This file is part of the oGRAC project.
 * Copyright (c) 2026 Huawei Technologies Co., Ltd. All rights reserved.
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
 * dtc_gbp_drop.h
 * GBP DROP TABLE: retire page identity before extent reuse.
 *
 * IDENTIFICATION
 * src/cluster/dtc_gbp_drop.h
 *
 * -------------------------------------------------------------------------
 */

#ifndef DTC_GBP_DROP_H
#define DTC_GBP_DROP_H

#include "cm_defs.h"
#include "knl_session.h"
#include "knl_space_base.h"

#ifdef __cplusplus
extern "C" {
#endif

status_t dtc_gbp_drop_extent_list(knl_session_t *session, page_list_t *extents);
status_t dtc_gbp_drop_page(knl_session_t *session, page_id_t page_id);
status_t dtc_gbp_drop_local_leftover(knl_session_t *session, page_id_t page_id);
void dtc_process_gbp_drop_page(void *sess, mes_message_t *msg);

#ifdef __cplusplus
}
#endif

#endif
