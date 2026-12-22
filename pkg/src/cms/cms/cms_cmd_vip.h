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
 * cms_cmd_vip.h - VIP / SCAN management CLI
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

/* cms vip -status|-start|-stop */
EXTER_ATTACK int32 cms_vip_status_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_status_one_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_start_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_vip_stop_cmd(int32 argc, char *argv[]);

/* cms scan -status|-start|-stop */
EXTER_ATTACK int32 cms_scan_status_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_status_one_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_start_cmd(int32 argc, char *argv[]);
EXTER_ATTACK int32 cms_scan_stop_cmd(int32 argc, char *argv[]);

#ifdef __cplusplus
}
#endif

#endif
