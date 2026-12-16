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
#include <stdio.h>
#include <stdarg.h>
#include <time.h>
#include "cms_log.h"
#include "cms_detect_error.h"

void cms_log_io_time_check(date_t log_inner_start_time)
{
    date_t io_time = cm_now() - log_inner_start_time;
    g_local_disk_stat.total_count++;
    if (io_time >= CSM_DETECT_LOG_IO_SLOW_TIMEOUT) {
        g_local_disk_stat.slow_count++;
        g_local_disk_stat.total_slow_io_time_ms += io_time / MICROSECS_PER_MILLISEC;
        g_local_disk_stat.max_ms = MAX(g_local_disk_stat.max_ms, io_time / MICROSECS_PER_MILLISEC);
    }
}

void cms_printf(const char *format, ...)
{
    char ts[32] = {0};
    time_t now = time(NULL);
    struct tm tm_now;

    if (now != (time_t)-1) {
#ifdef _WIN32
        if (localtime_s(&tm_now, &now) == 0) {
            (void)strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);
        }
#else
        if (localtime_r(&now, &tm_now) != NULL) {
            (void)strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);
        }
#endif
    }

    if (ts[0] != '\0') {
        (void)printf("%s ", ts);
    }

    va_list args;
    va_start(args, format);
    (void)vprintf(format, args);
    va_end(args);
    (void)fflush(stdout);
}
