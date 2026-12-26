/* -------------------------------------------------------------------------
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
 * oGRAC CMS SCAN Listener (redirect, in-process).
 * Accept thread + worker pool; short-connection GET/REG/LIST only.
 *
 * IDENTIFICATION
 * src/cms/cms/cms_scan_listener.h
 * ------------------------------------------------------------------------- */
#ifndef CMS_SCAN_LISTENER_H
#define CMS_SCAN_LISTENER_H

#include "cm_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CMS_SCAN_MAX_VIPS           3
#define CMS_SCAN_MAX_SERVICES       64
#define CMS_SCAN_NAME_LEN           64
#define CMS_SCAN_IP_LEN             64
/* Worker pool size is fixed (not configurable). */
#define CMS_SCAN_DEFAULT_WORKERS    8
#define CMS_SCAN_MAX_WORKERS        CMS_SCAN_DEFAULT_WORKERS
#define CMS_SCAN_QUEUE_DEPTH        256
/* SCAN Listener uses same port as local DB listener (LSNR_PORT). */
#define CMS_SCAN_DEFAULT_PORT       1611

status_t cms_scan_listener_init(void);
status_t cms_scan_listener_start(void);
void cms_scan_listener_stop(void);
/* Re-evaluate bind set after scanvip start/stop on this node. */
void cms_scan_listener_refresh(void);
/* Wait until this node no longer listens on the SCAN VIP. Used by stop completion. */
status_t cms_scan_listener_wait_unbound(const char *ip, uint32 timeout_ms);

/*
 * SCAN VIP health (issue F1): IP alone is not enough.
 * True when this CMS holds an active listen on ip:SCAN_PORT and a short
 * GET probe gets a SCAN protocol reply (REDIRECT or ERROR).
 * When SCAN is disabled, returns OG_TRUE (caller only checks address presence).
 */
bool32 cms_scan_listener_ip_ready(const char *ip);

#ifdef __cplusplus
}
#endif

#endif
