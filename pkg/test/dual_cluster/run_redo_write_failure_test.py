#!/usr/bin/env python3
# Copyright (c) 2026 Huawei Technologies Co., Ltd.
# oGRAC is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of the License at:
#          http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.
# -------------------------------------------------------------------------

"""Fault-inject redo write and resetlogs head-flush production paths."""
import argparse
from pathlib import Path
import subprocess
import tempfile

COMMON = r'''
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
typedef int32_t int32;
typedef int64_t int64;
typedef uint32_t uint32;
typedef int status_t;
typedef int errno_t;
#define OG_SUCCESS 0
#define OG_ERROR (-1)
'''

PWRITE_HARNESS = COMMON + r'''
#define OG_WRITE_TRY_TIMES 5
#define ERR_WRITE_FILE 5
#define ERR_WRITE_FILE_PART_FINISH 28
static int thrown_code;
static int thrown_value;
static int calls;
static int mode;
static int sleeps;
static const char *expected_buf;
static void throw_error(int code, int value) { thrown_code = code; thrown_value = value; }
#define OG_THROW_ERROR(code, value, ...) throw_error((code), (value))
#define OG_LOG_RUN_ERR(...) ((void)0)
static void cm_sleep(int milliseconds) { (void)milliseconds; sleeps++; }
static ssize_t pwrite64(int file, const void *buf, size_t size, off64_t offset)
{
    (void)file;
    calls++;
    if (mode == 1 && calls == 1) {
        errno = EINTR;
        return -1;
    }
    if (mode == 2) {
        assert(offset == (calls == 1 ? 4096 : 4096 + 128));
        assert(buf == expected_buf + (calls == 1 ? 0 : 128));
        return calls == 1 ? 128 : (ssize_t)size;
    }
    if (mode == 3) {
        return 0;
    }
    if (mode == 4) {
        errno = EIO;
        return -1;
    }
    assert(offset == 4096);
    return (ssize_t)size;
}
/* PRODUCTION */
int main(void)
{
    char payload[256] = {0};
    expected_buf = payload;
    mode = 1;
    calls = thrown_code = 0;
    assert(cm_pwrite_file(7, payload, sizeof(payload), 4096) == OG_SUCCESS);
    assert(calls == 2 && thrown_code == 0);

    mode = 2;
    calls = 0;
    assert(cm_pwrite_file(7, payload, sizeof(payload), 4096) == OG_SUCCESS);
    assert(calls == 2);

    mode = 3;
    calls = sleeps = 0;
    assert(cm_pwrite_file(7, payload, sizeof(payload), 4096) == OG_ERROR);
    assert(calls == OG_WRITE_TRY_TIMES && sleeps == OG_WRITE_TRY_TIMES - 1);
    assert(thrown_code == ERR_WRITE_FILE_PART_FINISH);

    mode = 4;
    calls = 0;
    assert(cm_pwrite_file(7, payload, sizeof(payload), 4096) == OG_ERROR);
    assert(calls == 1 && thrown_code == ERR_WRITE_FILE && thrown_value == EIO);
    puts("PASS: EINTR retry, short-write completion, bounded zero writes, persistent error");
    return 0;
}
'''

REMOTE_HEAD_HARNESS = COMMON + r'''
typedef struct { unsigned char bytes[512]; } log_file_head_t;
typedef struct {
    int type;
    uint16_t block_size;
    int file_id;
    int status;
    const char *name;
} log_file_ctrl_t;
typedef struct {
    log_file_ctrl_t *ctrl;
    int32 handle;
    log_file_head_t head;
} log_file_t;
typedef struct { int unused; } knl_session_t;
#define DEV_TYPE_ULOG 99
#define OG_INVALID_HANDLE (-1)
#define CM_CALC_ALIGN(size, align) (((size) + (align) - 1) / (align) * (align))
#define EOK 0
static int opened = -1;
static int written = -1;
static int closed = -1;
static int aborted;
static int open_flags;
#define OG_LOG_RUN_INF(...) ((void)0)
#define OG_LOG_DEBUG_INF(...) ((void)0)
#define OG_LOG_RUN_WAR(...) ((void)0)
#define CM_ABORT(...) do { aborted = 1; return; } while (0)
static void log_calc_head_checksum(knl_session_t *session, log_file_head_t *head)
{
    (void)session;
    (void)head;
}
static int knl_io_flag(knl_session_t *session) { (void)session; return 0; }
static int knl_redo_io_flag(knl_session_t *session) { (void)session; return 0x20; }
static errno_t memset_sp(void *dest, size_t size, int value, size_t count)
{
    assert(count <= size);
    memset(dest, value, count);
    return EOK;
}
#define knl_securec_check(ret) assert((ret) == EOK)
static status_t cm_open_device(const char *name, int type, int flags, int32 *handle)
{
    (void)name;
    (void)type;
    (void)flags;
    *handle = 9;
    opened = 9;
    open_flags = flags;
    return OG_SUCCESS;
}
static status_t cm_write_device(int type, int32 handle, int64 offset, const void *buf, int32 size)
{
    (void)type;
    (void)offset;
    (void)buf;
    assert(size == 512);
    written = handle;
    return OG_SUCCESS;
}
static void cm_close_device(int type, int32 *handle)
{
    (void)type;
    closed = *handle;
    *handle = OG_INVALID_HANDLE;
}
/* PRODUCTION */
int main(void)
{
    log_file_ctrl_t ctrl = {.type = 0, .block_size = 512, .name = "redo001.dat"};
    log_file_t file = {.ctrl = &ctrl, .handle = 77};
    knl_session_t session = {0};
    (void)knl_io_flag;
    (void)knl_redo_io_flag;
    dtc_log_flush_head(&session, &file);
    assert(!aborted && opened == 9 && written == 9 && closed == 9);
    assert(file.handle == 77 && open_flags == 0x20);
    puts("PASS: remote resetlogs head flush preserves the resident redo handle");
    return 0;
}
'''

FLUSH_ERROR_HARNESS = COMMON + r'''
typedef struct { int unused; } source_location_t;
typedef struct { const char *name; int type; } log_file_ctrl_t;
typedef struct { uint64_t write_pos; } log_file_head_t;
typedef struct {
    log_file_ctrl_t *ctrl;
    int32 handle;
    log_file_head_t head;
} log_file_t;
static int close_calls;
static char run_log[2048];
#define OG_LOG_ALARM(...) ((void)0)
#define OG_LOG_RUN_ERR(...) record_error(__VA_ARGS__)
static void record_error(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    vsnprintf(run_log, sizeof(run_log), format, args);
    va_end(args);
}
static void cm_get_error(int32 *code, const char **message, source_location_t *loc)
{
    (void)loc;
    *code = 5;
    *message = "write failed: Bad file descriptor";
}
static void cm_close_device(int type, int32 *handle)
{
    (void)type;
    close_calls++;
    *handle = -1;
}
static status_t inject_failure(log_file_t *file, uint32_t space_size)
{
    status_t ret = OG_ERROR;
    (void)space_size;
    (void)cm_get_error;
    (void)cm_close_device;
/* PRODUCTION */
    return OG_SUCCESS;
}
int main(void)
{
    log_file_ctrl_t ctrl = {.name = "redo001.dat", .type = 0};
    log_file_t file = {.ctrl = &ctrl, .handle = 23, .head = {.write_pos = 30720}};
    assert(inject_failure(&file, 512) == OG_ERROR);
    assert(close_calls == 0 && file.handle == 23);
    assert(strstr(run_log, "redo001.dat") != NULL);
    assert(strstr(run_log, "handle 23") != NULL);
    assert(strstr(run_log, "30720") != NULL);
    assert(strstr(run_log, "512") != NULL);
    assert(strstr(run_log, "error 5") != NULL);
    assert(strstr(run_log, "Bad file descriptor") != NULL);
    puts("PASS: redo write failure retains its handle and diagnostic context");
    return 0;
}
'''


def extract_function(source, signature):
    start = source.index(signature)
    brace = source.index("{", start)
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start:index + 1]
    raise ValueError(f"unterminated function: {signature}")


def flush_failure_block(source):
    function = source.index("status_t log_flush_to_disk(")
    write = source.index("ret = cm_write_device(", function)
    start = source.index("    if (ret != OG_SUCCESS) {", write)
    end = source.index("\n    }\n", start) + len("\n    }\n")
    return source[start:end]


def run_case(root, case, cc, directory):
    if case == "pwrite":
        source = (root / "pkg/src/common/cm_file.c").read_text(encoding="utf-8")
        production = extract_function(source, "status_t cm_pwrite_file(")
        harness = PWRITE_HARNESS
    elif case == "remote-head":
        source = (root / "pkg/src/cluster/dtc_log.c").read_text(encoding="utf-8")
        production = extract_function(source, "void dtc_log_flush_head(")
        harness = REMOTE_HEAD_HARNESS
    else:
        source = (root / "pkg/src/kernel/persist/knl_log.c").read_text(encoding="utf-8")
        production = flush_failure_block(source)
        harness = FLUSH_ERROR_HARNESS.replace("#include <assert.h>", "#include <assert.h>\n#include <stdarg.h>")
    code = Path(directory) / f"{case}.c"
    executable = Path(directory) / f"{case}.exe"
    code.write_text(harness.replace("/* PRODUCTION */", production), encoding="utf-8")
    subprocess.run([cc, "-D_LARGEFILE64_SOURCE", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    str(code), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True, timeout=10)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--case", choices=("pwrite", "remote-head", "flush-error"))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    cases = (args.case,) if args.case else ("pwrite", "remote-head", "flush-error")
    with tempfile.TemporaryDirectory(prefix="ograc-redo-write-") as directory:
        for case in cases:
            run_case(root, case, args.cc, directory)


if __name__ == "__main__":
    main()
