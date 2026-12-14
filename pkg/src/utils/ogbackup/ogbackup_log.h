/* -------------------------------------------------------------------------
 *  This file is part of the oGRAC project.
 * Copyright (c) 2024 Huawei Technologies Co.,Ltd.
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
 * ogbackup_log.h
 *
 *
 * IDENTIFICATION
 * src/utils/ogbackup/ogbackup_log.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef OGRACDB_OGBACKUP_LOG_H
#define OGRACDB_OGBACKUP_LOG_H

#include "cm_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Runtime printf from ogbackup goes through ogbak_route_printf.
 * Every line is appended to log/ograc/ogbackup.log with a timestamp.
 * The screen keeps the timestamp and only the phase, summary, and error lines.
 * Help and version text stay on the raw stdout path.
 */
void ogbak_log_init(int32 argc, char **argv);
int ogbak_route_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#if !defined(OGBAK_LOG_IMPL) && !defined(OGBAK_LOG_NO_ALIAS)
#ifdef printf
#undef printf
#endif
#define printf ogbak_route_printf
#endif

#ifdef __cplusplus
}
#endif

#endif
