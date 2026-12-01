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
 * Register ogracd endpoint with CMS SCAN listeners (Oracle REMOTE_LISTENER).
 *
 * IDENTIFICATION
 * src/server/srv_scan_register.h
 * ------------------------------------------------------------------------- */
#ifndef SRV_SCAN_REGISTER_H
#define SRV_SCAN_REGISTER_H

#include "cm_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

status_t srv_scan_register_start(void);
void srv_scan_register_stop(void);

#ifdef __cplusplus
}
#endif

#endif
