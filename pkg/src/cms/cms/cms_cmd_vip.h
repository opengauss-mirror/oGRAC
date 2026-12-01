/* -------------------------------------------------------------------------
 * Copyright (c) 2026 Huawei Technologies Co., Ltd.
 * openGauss-server is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 * -------------------------------------------------------------------------
 *
 * cms_cmd_vip.h - Oracle-like VIP / SCAN management CLI
 *
 * IDENTIFICATION
 * src/cms/cms/cms_cmd_vip.h
 * -------------------------------------------------------------------------
 */
#ifndef CMS_CMD_VIP_H
#define CMS_CMD_VIP_H

#include "cm_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

/* cms vip -status|config|start|stop|check|sync|dns|listener|deps|metrics|lsnr */
EXTER_ATTACK int32 cms_vip_status_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_status_one_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_config_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_config_one_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_start_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_stop_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_check_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_sync_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_dns_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_listener_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_deps_cmd(int32 argc, char *argv[]);

/* cms scan -status|config|start|stop|check|sync|dns|listener */
EXTER_ATTACK int32 cms_scan_status_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_status_one_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_config_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_config_one_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_start_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_stop_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_check_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_sync_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_dns_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_listener_status_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_listener_start_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_listener_stop_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_metrics_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_lsnr_cmd(int32 argc, char *argv[]);

#ifdef __cplusplus
}
#endif

#endif
