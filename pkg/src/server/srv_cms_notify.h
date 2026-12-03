/* -------------------------------------------------------------------------
 * Copyright (c) 2026 Huawei Technologies Co.,Ltd.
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
 * srv_cms_notify.h
 *
 * IDENTIFICATION
 * src/server/srv_cms_notify.h
 *
 * -------------------------------------------------------------------------
 */

#ifndef __SRV_CMS_NOTIFY_H__
#define __SRV_CMS_NOTIFY_H__

#include "cm_defs.h"
#include "cms_client.h"
#include "srv_session.h"

#ifdef __cplusplus
extern "C" {
#endif

/* JDBC ORCmsEventType, keep numeric codes aligned with the driver */
#define SRV_CMS_EVT_INSTANCE  1
#define SRV_CMS_EVT_CLUSTER   2

/* JDBC ORCmsNodeStatus */
#define SRV_CMS_ST_ONLINE       0
#define SRV_CMS_ST_DOWN         1
#define SRV_CMS_ST_MAINTENANCE  2
#define SRV_CMS_ST_OFFLINE      3

#define SRV_CMS_NOTIFY_VERSION  1

void srv_cms_notify_register(void);
void srv_cms_notify_jdbc_clients(cms_res_status_list_t *res_list);
void srv_cms_notify_flush_pending(session_t *session);
void srv_cms_notify_mark_init(session_t *session);

#ifdef __cplusplus
}
#endif

#endif
