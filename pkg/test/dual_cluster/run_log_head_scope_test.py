#!/usr/bin/env python3
# Copyright (c) 2026 Huawei Technologies Co., Ltd.
# oGRAC is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#          http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.
# -------------------------------------------------------------------------

"""Fault-inject the production log-head read/write block with mocked device I/O."""
import argparse
from pathlib import Path
import subprocess
import tempfile

HARNESS = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef int32_t int32;
typedef struct { uint64_t words[64]; } log_file_head_t;
typedef struct { int primary; } database_t;
typedef struct { database_t db; int parallel; } kernel_t;
typedef struct { kernel_t *kernel; int clustered; } session_t;
typedef struct { int type; const char *name; } control_t;
typedef struct { control_t *ctrl; int handle; log_file_head_t head; } file_t;
#define OG_SUCCESS 0
#define DB_IS_CLUSTER(s) ((s)->clustered)
#define DB_IS_PRIMARY(db) ((db)->primary)
#define ENABLE_PARA_LOG_FLUSH(s) ((s)->kernel->parallel)
#define OG_LOG_RUN_ERR(...) ((void)0)
#define OG_LOG_RUN_WAR(...) ((void)0)
#define OG_LOG_ALARM(...) ((void)0)
#define CM_ABORT(...) do { aborted = 1; return; } while (0)
static int dbs, read_failure, aborted, writes, write_size;
static unsigned char written[4096];
static int cm_dbs_is_enable_dbs(void) { return dbs; }
static int cm_read_device(int type, int fd, int off, void *buffer, int size) {
    (void)type; (void)fd; (void)off;
    memset(buffer, read_failure ? 0xDE : 0xA5, (size_t)size);
    return read_failure ? -1 : OG_SUCCESS;
}
static int cm_write_device(int type, int fd, int off, void *buffer, int size) {
    (void)type; (void)fd; (void)off;
    writes++; write_size = size; memcpy(written, buffer, (size_t)size);
    return OG_SUCCESS;
}
static void flush(session_t *session, file_t *file, void *log_head_buf, int size) {
/* PRODUCTION */
}
int main(void) {
    control_t ctrl = {0, "redo"};
    kernel_t kernel = {0};
    session_t session = {&kernel, 0};
    file_t file = {.ctrl = &ctrl};
    unsigned char buffer[4096];
    memset(&file.head, 0xBC, sizeof(file.head));
    for (int cluster = 0; cluster <= 1; cluster++)
    for (int primary = 0; primary <= 1; primary++)
    for (dbs = 0; dbs <= 1; dbs++)
    for (int parallel = 0; parallel <= 1; parallel++)
    for (read_failure = 0; read_failure <= 1; read_failure++) {
        session.clustered = cluster; kernel.db.primary = primary; kernel.parallel = parallel;
        writes = aborted = write_size = 0;
        flush(&session, &file, buffer, sizeof(buffer));
        int allowed = !read_failure || (cluster && !primary && !dbs && !parallel);
        assert(writes == allowed && aborted == !allowed);
        if (!allowed) continue;
        assert(memcmp(written, &file.head, sizeof(file.head)) == 0);
        assert(write_size == (read_failure ? (int)sizeof(file.head) : (int)sizeof(buffer)));
        if (!read_failure)
            for (unsigned int i = sizeof(file.head); i < sizeof(buffer); i++) assert(written[i] == 0xA5);
    }
    puts("PASS: all 32 role/device/read-result combinations; fresh head, preserved tail, scoped fallback");
    return 0;
}
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cc", nargs="+", required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    source = (root / "pkg/src/kernel/persist/knl_log.c").read_text(encoding="utf-8")
    start = source.index("    int32 head_size = size;")
    end = source.index("    if (ENABLE_PARA_LOG_FLUSH(session))", start)
    with tempfile.TemporaryDirectory(prefix="ograc-log-head-scope-") as directory:
        code = Path(directory) / "head.c"
        executable = Path(directory) / "head.exe"
        code.write_text(HARNESS.replace("/* PRODUCTION */", source[start:end]), encoding="utf-8")
        subprocess.run([*args.cc, "-std=c11", "-Wall", "-Wextra", "-Werror", str(code), "-o", str(executable)], check=True)
        subprocess.run([str(executable)], check=True, timeout=10)


if __name__ == "__main__":
    main()
