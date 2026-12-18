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
 * ogbackup_log.c
 *
 *
 * IDENTIFICATION
 * src/utils/ogbackup/ogbackup_log.c
 *
 * -------------------------------------------------------------------------
 */
#define OGBAK_LOG_IMPL
#include "ogbackup_log.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "cm_file.h"

#define OGBAK_LOG_PATH_MAX 512
#define OGBAK_LOG_LINE_MAX 8192
#define OGBAK_LOG_TAG "[ogbackup]"

static int g_ogbak_log_fd = -1;
static bool32 g_ogbak_log_active = OG_FALSE;

static void ogbak_log_write_all(int fd, const char *buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        off += (size_t)n;
    }
}

static void ogbak_log_write_screen(const char *line, size_t len)
{
    static const char phase_mark[] = "[ogbackup][phase] ";
    const char *mark = strstr(line, phase_mark);
    char shown[OGBAK_LOG_LINE_MAX + 64];
    size_t head;
    int32 shown_len;

    if (mark == NULL) {
        ogbak_log_write_all(STDOUT_FILENO, line, len);
        return;
    }
    head = (size_t)(mark - line);
    if (head >= sizeof(shown)) {
        ogbak_log_write_all(STDOUT_FILENO, line, len);
        return;
    }
    if (memcpy_s(shown, sizeof(shown), line, head) != EOK) {
        ogbak_log_write_all(STDOUT_FILENO, line, len);
        return;
    }
    shown_len = snprintf_s(shown + head, sizeof(shown) - head, sizeof(shown) - head - 1, "[ogbackup] %s",
                           mark + sizeof(phase_mark) - 1);
    if (shown_len < 0) {
        ogbak_log_write_all(STDOUT_FILENO, line, len);
        return;
    }
    ogbak_log_write_all(STDOUT_FILENO, shown, head + (size_t)shown_len);
}

static void ogbak_log_format_ts(char *ts, uint32 ts_size)
{
    struct timespec now;
    struct tm local;
    size_t used;

    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        now.tv_sec = time(NULL);
        now.tv_nsec = 0;
    }
    if (localtime_r(&now.tv_sec, &local) == NULL) {
        (void)snprintf_s(ts, ts_size, ts_size - 1, "1970-01-01 00:00:00.000");
        return;
    }
    used = strftime(ts, ts_size, "%Y-%m-%d %H:%M:%S", &local);
    if (used == 0 || used + 5 >= ts_size) {
        return;
    }
    (void)snprintf_s(ts + used, ts_size - (uint32)used, ts_size - (uint32)used - 1, ".%03ld", now.tv_nsec / 1000000L);
}

static void ogbak_log_emit(bool32 screen, const char *msg)
{
    char ts[40];
    char line[OGBAK_LOG_LINE_MAX + 64];
    int32 len;
    size_t msg_len;

    if (msg == NULL) {
        return;
    }
    ogbak_log_format_ts(ts, sizeof(ts));
    msg_len = strlen(msg);
    if (msg_len > 0 && msg[msg_len - 1] == '\n') {
        len = snprintf_s(line, sizeof(line), sizeof(line) - 1, "%s %s", ts, msg);
    } else {
        len = snprintf_s(line, sizeof(line), sizeof(line) - 1, "%s %s\n", ts, msg);
    }
    if (len < 0) {
        char ts_line[64];
        int32 ts_len = snprintf_s(ts_line, sizeof(ts_line), sizeof(ts_line) - 1, "%s ", ts);

        if (g_ogbak_log_fd >= 0) {
            (void)flock(g_ogbak_log_fd, LOCK_EX);
        }
        if (ts_len > 0) {
            if (g_ogbak_log_fd >= 0) {
                ogbak_log_write_all(g_ogbak_log_fd, ts_line, (size_t)ts_len);
            }
            if (screen == OG_TRUE) {
                ogbak_log_write_all(STDOUT_FILENO, ts_line, (size_t)ts_len);
            }
        }
        if (g_ogbak_log_fd >= 0) {
            ogbak_log_write_all(g_ogbak_log_fd, msg, msg_len);
        }
        if (screen == OG_TRUE) {
            ogbak_log_write_all(STDOUT_FILENO, msg, msg_len);
        }
        if (msg_len == 0 || msg[msg_len - 1] != '\n') {
            if (g_ogbak_log_fd >= 0) {
                ogbak_log_write_all(g_ogbak_log_fd, "\n", 1);
            }
            if (screen == OG_TRUE) {
                ogbak_log_write_all(STDOUT_FILENO, "\n", 1);
            }
        }
        if (g_ogbak_log_fd >= 0) {
            (void)flock(g_ogbak_log_fd, LOCK_UN);
        }
        return;
    }
    if (g_ogbak_log_fd >= 0) {
        (void)flock(g_ogbak_log_fd, LOCK_EX);
        ogbak_log_write_all(g_ogbak_log_fd, line, (size_t)len);
        if (screen == OG_TRUE) {
            ogbak_log_write_screen(line, (size_t)len);
        }
        (void)flock(g_ogbak_log_fd, LOCK_UN);
        return;
    }
    if (screen == OG_TRUE) {
        ogbak_log_write_screen(line, (size_t)len);
    }
}

static bool32 ogbak_log_ends_with(const char *text, const char *suffix)
{
    size_t text_len = strlen(text);
    size_t suffix_len = strlen(suffix);

    if (text_len < suffix_len) {
        return OG_FALSE;
    }
    return memcmp(text + text_len - suffix_len, suffix, suffix_len) == 0 ? OG_TRUE : OG_FALSE;
}

static bool32 ogbak_log_error_line(const char *body)
{
    static const char *keys[] = { "failed",    "Failed",      "error",    "Error",      "invalid",  "illegal",
                                  "warning",   "Warning",     "mismatch", "missing",    "refuses",  "insufficient",
                                  "cannot",    "unsupported", "conflict", "incomplete", "too long", "not exist",
                                  "not found", "unavailable", "rejected", "not supported", NULL };

    for (uint32 i = 0; keys[i] != NULL; i++) {
        if (strstr(body, keys[i]) != NULL) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static bool32 ogbak_log_summary_line(const char *body)
{
    static const char *prefixes[] = { "offline restore report",
                                      "  operation:",
                                      "  backup-dir:",
                                      "  restore location:",
                                      "  dry-run:",
                                      "  storage mode:",
                                      "  path mapping mode:",
                                      "  storage=dss",
                                      "  control path handling=",
                                      "  destructive",
                                      "  control commit:",
                                      "  selected backup chain:",
                                      "  DSS strategy:",
                                      "  local in-place strategy:",
                                      "  local restore strategy:",
                                      "  DSS/path mapping strategy:",
                                      "  post-restore:",
                                      "  parallel backup pieces:",
                                      "  validation warning:",
                                      "  dry-run control rewrite summary:",
                                      "  control rewrite mapping plan:",
                                      "storage=dss DSS target preparation probe begin",
                                      "storage=dss DSS target preparation probe complete",
                                      "final control image parsed",
                                      "validated control backup piece",
                                      "all compressed/encrypted payloads authenticated",
                                      "defer control backup piece",
                                      "deferred control commit complete",
                                      "local in-place target preflight complete",
                                      "in-place process preflight complete",
                                      "Scheme D preflight-only complete",
                                      "ready to ",
                                      "the backupset is ",
                                      "Incrementalmode",
                                      "start oGRACd",
                                      "check oGRACd",
                                      "stop oGRACd",
                                      "check_ogsql_online",
                                      "process ogbak_generate_backup_cmd",
                                      "scheme_d=true complete_marker=",
                                      "scheme_d=true first_write_marker=",
                                      "--force restarts",
                                      NULL };

    if (strncmp(body, "[phase]", 7) == 0) {
        return OG_TRUE;
    }
    for (uint32 i = 0; prefixes[i] != NULL; i++) {
        size_t prefix_len = strlen(prefixes[i]);
        if (strncmp(body, prefixes[i], prefix_len) == 0) {
            return OG_TRUE;
        }
    }
    if (strncmp(body, "    ", 4) == 0 && strstr(body, " id=") != NULL) {
        return OG_TRUE;
    }
    return OG_FALSE;
}

static bool32 ogbak_log_success_line(const char *body)
{
    if (strstr(body, "execute success") != NULL) {
        return OG_TRUE;
    }
    if (ogbak_log_ends_with(body, "success\n") == OG_TRUE || ogbak_log_ends_with(body, "success.\n") == OG_TRUE ||
        ogbak_log_ends_with(body, "success!\n") == OG_TRUE) {
        return OG_TRUE;
    }
    return OG_FALSE;
}

static bool32 ogbak_log_on_screen(const char *text)
{
    const char *body = text;
    size_t tag_len = sizeof(OGBAK_LOG_TAG) - 1;

    if (strncmp(text, OGBAK_LOG_TAG, tag_len) != 0) {
        return OG_TRUE;
    }
    body = text + tag_len;
    if (ogbak_log_summary_line(body) == OG_TRUE || ogbak_log_error_line(body) == OG_TRUE ||
        ogbak_log_success_line(body) == OG_TRUE) {
        return OG_TRUE;
    }
    return OG_FALSE;
}

static void ogbak_log_parent_dir(const char *path, char *parent, uint32 parent_size)
{
    char tmp[OGBAK_LOG_PATH_MAX];
    size_t len;
    size_t slash = 0;

    parent[0] = '\0';
    if (path == NULL || path[0] == '\0') {
        return;
    }
    if (snprintf_s(tmp, sizeof(tmp), sizeof(tmp) - 1, "%s", path) < 0) {
        return;
    }
    len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') {
        tmp[--len] = '\0';
    }
    for (size_t i = 0; i < len; i++) {
        if (tmp[i] == '/') {
            slash = i;
        }
    }
    if (slash == 0) {
        (void)snprintf_s(parent, parent_size, parent_size - 1, "/");
        return;
    }
    tmp[slash] = '\0';
    (void)snprintf_s(parent, parent_size, parent_size - 1, "%s", tmp);
}

static bool32 ogbak_log_existing(const char *base, char *path, uint32 path_size)
{
    char dir[OGBAK_LOG_PATH_MAX];

    if (base == NULL || base[0] == '\0') {
        return OG_FALSE;
    }
    if (snprintf_s(dir, sizeof(dir), sizeof(dir) - 1, "%s/log/ograc", base) < 0) {
        return OG_FALSE;
    }
    if (cm_dir_exist(dir) != OG_TRUE) {
        return OG_FALSE;
    }
    return snprintf_s(path, path_size, path_size - 1, "%s/ogbackup.log", dir) < 0 ? OG_FALSE : OG_TRUE;
}

static bool32 ogbak_log_search_base(const char *start, char *path, uint32 path_size)
{
    char cur[OGBAK_LOG_PATH_MAX];

    if (start == NULL || start[0] == '\0') {
        return OG_FALSE;
    }
    if (snprintf_s(cur, sizeof(cur), sizeof(cur) - 1, "%s", start) < 0) {
        return OG_FALSE;
    }
    for (uint32 i = 0; i < 4; i++) {
        char parent[OGBAK_LOG_PATH_MAX];

        if (ogbak_log_existing(cur, path, path_size) == OG_TRUE) {
            return OG_TRUE;
        }
        ogbak_log_parent_dir(cur, parent, sizeof(parent));
        if (parent[0] == '\0' || strcmp(parent, cur) == 0 || strcmp(parent, "/") == 0) {
            break;
        }
        if (snprintf_s(cur, sizeof(cur), sizeof(cur) - 1, "%s", parent) < 0) {
            break;
        }
    }
    return OG_FALSE;
}

static bool32 ogbak_log_create_at(const char *base, char *path, uint32 path_size)
{
    char dir[OGBAK_LOG_PATH_MAX];

    if (base == NULL || base[0] == '\0') {
        return OG_FALSE;
    }
    if (snprintf_s(dir, sizeof(dir), sizeof(dir) - 1, "%s/log/ograc", base) < 0) {
        return OG_FALSE;
    }
    if (cm_dir_exist(dir) != OG_TRUE && cm_create_dir_ex(dir) != OG_SUCCESS) {
        return OG_FALSE;
    }
    return snprintf_s(path, path_size, path_size - 1, "%s/ogbackup.log", dir) < 0 ? OG_FALSE : OG_TRUE;
}

static bool32 ogbak_log_exe_dir(char *dir, uint32 dir_size)
{
    char exe[OGBAK_LOG_PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);

    if (n <= 0) {
        return OG_FALSE;
    }
    exe[n] = '\0';
    ogbak_log_parent_dir(exe, dir, dir_size);
    return dir[0] == '\0' ? OG_FALSE : OG_TRUE;
}

static bool32 ogbak_log_resolve_path(char *path, uint32 path_size)
{
    const char *home = getenv(OG_ENV_HOME);
    char exe_dir[OGBAK_LOG_PATH_MAX] = { 0 };

    if (ogbak_log_search_base(home, path, path_size) == OG_TRUE) {
        return OG_TRUE;
    }
    if (ogbak_log_exe_dir(exe_dir, sizeof(exe_dir)) == OG_TRUE &&
        ogbak_log_search_base(exe_dir, path, path_size) == OG_TRUE) {
        return OG_TRUE;
    }
    if (home != NULL && ogbak_log_create_at(home, path, path_size) == OG_TRUE) {
        return OG_TRUE;
    }
    if (exe_dir[0] != '\0') {
        char parent[OGBAK_LOG_PATH_MAX];
        const char *slash = strrchr(exe_dir, '/');
        const char *leaf = slash == NULL ? exe_dir : slash + 1;

        ogbak_log_parent_dir(exe_dir, parent, sizeof(parent));
        if (strcmp(leaf, "bin") == 0 && ogbak_log_create_at(parent, path, path_size) == OG_TRUE) {
            return OG_TRUE;
        }
    }
    return ogbak_log_create_at(".", path, path_size);
}

static void ogbak_log_append_arg(char *dst, uint32 dst_size, const char *arg)
{
    const char *shown = arg;
    char redacted[OGBAK_LOG_PATH_MAX];
    size_t used = strlen(dst);

    if (strncmp(arg, "--password=", 11) == 0) {
        (void)snprintf_s(redacted, sizeof(redacted), sizeof(redacted) - 1, "--password=***");
        shown = redacted;
    }
    if (used + 1 >= dst_size) {
        return;
    }
    if (used > 0) {
        dst[used++] = ' ';
        dst[used] = '\0';
    }
    (void)snprintf_s(dst + used, dst_size - (uint32)used, dst_size - (uint32)used - 1, "%s", shown);
}

void ogbak_log_init(int32 argc, char **argv)
{
    char path[OGBAK_LOG_PATH_MAX];
    char args[OGBAK_LOG_LINE_MAX];
    char start[OGBAK_LOG_PATH_MAX + 64];
    int fd;

    if (g_ogbak_log_active == OG_TRUE) {
        return;
    }
    if (ogbak_log_resolve_path(path, sizeof(path)) != OG_TRUE) {
        (void)fprintf(stderr, "[ogbackup]failed to create log/ograc, runtime detail stays on the screen\n");
        return;
    }
    fd = open(path, O_CREAT | O_WRONLY | O_APPEND | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IRGRP);
    if (fd < 0) {
        (void)fprintf(stderr, "[ogbackup]failed to open %s, errno=%d (%s), runtime detail stays on the screen\n", path,
                      errno, strerror(errno));
        return;
    }
    g_ogbak_log_fd = fd;
    g_ogbak_log_active = OG_TRUE;
    ogbak_log_emit(OG_FALSE, "[ogbackup]======== session start ========");
    args[0] = '\0';
    (void)snprintf_s(args, sizeof(args), sizeof(args) - 1, "[ogbackup]argv:");
    for (int32 i = 0; i < argc && argv != NULL && argv[i] != NULL; i++) {
        ogbak_log_append_arg(args, sizeof(args), argv[i]);
    }
    ogbak_log_emit(OG_FALSE, args);
    if (snprintf_s(start, sizeof(start), sizeof(start) - 1, "[ogbackup][phase] start, log=%s", path) >= 0) {
        ogbak_log_emit(OG_TRUE, start);
    }
}

int ogbak_route_printf(const char *fmt, ...)
{
    char buf[OGBAK_LOG_LINE_MAX];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) {
        return n;
    }
    if ((size_t)n >= sizeof(buf)) {
        buf[sizeof(buf) - 2] = '\n';
        buf[sizeof(buf) - 1] = '\0';
    }
    if (g_ogbak_log_active != OG_TRUE) {
        (void)fputs(buf, stdout);
        (void)fflush(stdout);
        return n;
    }
    ogbak_log_emit(ogbak_log_on_screen(buf), buf);
    return n;
}
