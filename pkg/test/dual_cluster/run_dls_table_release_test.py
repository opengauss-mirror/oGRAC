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

"""Fault-inject table-lock release during Reform (issue #625)."""
import argparse
from pathlib import Path
import subprocess
import tempfile

HARNESS = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t uint8;
typedef uint32_t uint32;
typedef uint64_t uint64;
typedef int status_t;
#define OG_SUCCESS 0
#define OG_ERROR (-1)
#define OG_FALSE 0
#define OG_TRUE 1
#define DRC_LOCK_NULL 0
#define DRC_LOCK_SHARE 1
#define DRC_LOCK_EXCLUSIVE 2
typedef int drc_lock_mode_e;
typedef struct { uint32 type, uid, id, idx, part; } drid_t;
typedef struct { int lock_mode; } drc_local_latch;
typedef struct { drc_local_latch latch; int is_releasing; } drc_local_lock_res_t;
typedef struct { uint32 ddl_lock_timeout; } kernel_attr_t;
typedef struct { uint8 inst_id; } dtc_attr_t;
typedef struct { kernel_attr_t attr; dtc_attr_t dtc_attr; } kernel_t;
typedef struct { kernel_t *kernel; } knl_session_t;
typedef struct { const char *name; } dc_entry_t;
typedef struct { dc_entry_t *entry; } dc_entity_t;
typedef struct { dc_entity_t *handle; } knl_dictionary_t;
typedef struct { int unused; } lock_item_t;
static uint64 reform_version;
static uint64 req_version;
static int reform_after_wait;
static int panic_calls, dc_open_calls, dc_close_calls, table_lock_calls;
static int table_unlock_calls, res_lock_calls;
static int res_locked;
static drc_local_lock_res_t lock_res;
static dc_entry_t entry = { "MC_O3_RACE_0" };
static dc_entity_t entity = { &entry };
#define DTC_DLS_DEBUG_INF(...) ((void)0)
#define OG_LOG_RUN_ERR(...) ((void)0)
#define OG_LOG_RUN_WAR(...) ((void)0)
#define DRC_STOP_DLS_REQ_FOR_REFORMING(version, session, lock_id) ((version) < reform_version)
#define knl_panic(condition) do { \
    if (!(condition)) { \
        panic_calls++; \
        return OG_ERROR; \
    } \
} while (0)
static status_t knl_open_dc_by_id(knl_session_t *session, uint32 uid, uint32 id,
    knl_dictionary_t *dc, int unused)
{
    (void)session; (void)uid; (void)id; (void)unused;
    dc_open_calls++;
    dc->handle = &entity;
    return OG_SUCCESS;
}
static void dc_close(knl_dictionary_t *dc) { (void)dc; dc_close_calls++; }
static status_t lock_table_exclusive_mode(knl_session_t *session, dc_entity_t *entity_arg,
    dc_entry_t *entry_arg, uint32 timeout, uint8 inst_id)
{
    (void)session; (void)entity_arg; (void)entry_arg; (void)timeout; (void)inst_id;
    table_lock_calls++;
    if (reform_after_wait) {
        reform_version++;
    }
    return OG_SUCCESS;
}
static status_t lock_try_lock_table_shared_local(knl_session_t *session, dc_entity_t *entity_arg,
    uint32 timeout, lock_item_t *item)
{
    (void)item;
    return lock_table_exclusive_mode(session, entity_arg, NULL, timeout, 0);
}
static drc_local_lock_res_t *drc_get_local_resx_without_create(drid_t *lock_id)
{
    (void)lock_id;
    return &lock_res;
}
static void drc_lock_local_resx(drc_local_lock_res_t *res)
{
    (void)res;
    res_lock_calls++;
    res_locked++;
}
static void drc_unlock_local_resx(drc_local_lock_res_t *res) { (void)res; res_locked--; }
static void drc_get_local_latch_statx(drc_local_lock_res_t *res, drc_local_latch **latch)
{
    *latch = &res->latch;
}
static void unlock_table_local(knl_session_t *session, dc_entry_t *entry_arg, uint8 inst_id, int unused)
{
    (void)session; (void)entry_arg; (void)inst_id; (void)unused;
    table_unlock_calls++;
}
/* PRODUCTION */
static void reset_fixture(void)
{
    memset(&lock_res, 0, sizeof(lock_res));
    lock_res.latch.lock_mode = DRC_LOCK_EXCLUSIVE;
    reform_version = 8;
    req_version = 8;
    reform_after_wait = 0;
    panic_calls = dc_open_calls = dc_close_calls = table_lock_calls = 0;
    table_unlock_calls = res_lock_calls = res_locked = 0;
}
static int check_cleanup(int expect_success, int expect_mode, int stale)
{
    if (panic_calls != 0 || lock_res.is_releasing != 0 || res_locked != 0) {
        return 1;
    }
    if (stale) {
        return dc_open_calls != 0 || table_unlock_calls != 0 || dc_close_calls != 0;
    }
    if (table_unlock_calls != 1 || dc_close_calls != 1) {
        return 1;
    }
    return !expect_success && lock_res.latch.lock_mode != expect_mode;
}
int main(int argc, char **argv)
{
    kernel_t kernel = { { 30 }, { 0 } };
    knl_session_t session = { &kernel };
    drid_t lock_id = { 1, 0, 4096, 0, 0 };
    drc_lock_mode_e mode = DRC_LOCK_EXCLUSIVE;
    int expect_success = 0, expect_mode = DRC_LOCK_EXCLUSIVE, stale = 0;
    if (argc != 2) {
        return 2;
    }
    reset_fixture();
    if (strcmp(argv[1], "stale-version") == 0) {
        req_version = 7;
        stale = 1;
    } else if (strcmp(argv[1], "reform-after-wait") == 0) {
        reform_after_wait = 1;
    } else if (strcmp(argv[1], "null-mode") == 0) {
        lock_res.latch.lock_mode = DRC_LOCK_NULL;
        expect_mode = DRC_LOCK_NULL;
    } else if (strcmp(argv[1], "share-mismatch") == 0) {
        lock_res.latch.lock_mode = DRC_LOCK_SHARE;
        mode = DRC_LOCK_SHARE;
        expect_mode = DRC_LOCK_SHARE;
    } else if (strcmp(argv[1], "valid-exclusive") == 0) {
        expect_success = 1;
        expect_mode = DRC_LOCK_NULL;
    } else if (strcmp(argv[1], "valid-downgrade") == 0) {
        mode = DRC_LOCK_SHARE;
        expect_success = 1;
        expect_mode = DRC_LOCK_SHARE;
    } else {
        return 2;
    }
    status_t status = /* CALL */;
    if ((status == OG_SUCCESS) != expect_success || check_cleanup(expect_success, expect_mode, stale) ||
        lock_res.latch.lock_mode != expect_mode) {
        fprintf(stderr, "FAIL: %s status=%d panic=%d mode=%d releasing=%d res_locked=%d "
            "dc=%d/%d table=%d/%d res_locks=%d\n", argv[1], status, panic_calls,
            lock_res.latch.lock_mode, lock_res.is_releasing, res_locked, dc_open_calls, dc_close_calls,
            table_lock_calls, table_unlock_calls, res_lock_calls);
        return 1;
    }
    printf("PASS: %s\n", argv[1]);
    return 0;
}
'''

CASES = ("stale-version", "reform-after-wait", "null-mode", "share-mismatch",
         "valid-exclusive", "valid-downgrade")


def extract_function(source: str, signature: str, next_signature: str) -> str:
    start = source.index(signature)
    end = source.index(next_signature, start)
    return source[start:end].rstrip()


def run_case(root: Path, case: str, cc: str, directory: str) -> int:
    source = (root / "pkg/src/cluster/dtc_dls.c").read_text(encoding="utf-8")
    production = extract_function(source, "static status_t dls_process_unlock_table(",
                                  "static status_t dls_broadcast_btree_split(")
    if "uint64 req_version" in production.split("{", 1)[0]:
        call = "dls_process_unlock_table(&session, &lock_id, mode, req_version)"
    else:
        call = "dls_process_unlock_table(&session, &lock_id, mode)"
    code = Path(directory) / f"{case}.c"
    executable = Path(directory) / f"{case}.exe"
    code.write_text(HARNESS.replace("/* PRODUCTION */", production).replace("/* CALL */", call),
                    encoding="utf-8")
    subprocess.run([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", str(code), "-o", str(executable)],
                   check=True)
    return subprocess.run([str(executable), case], check=False, timeout=10).returncode


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--case", choices=CASES)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    cases = (args.case,) if args.case else CASES
    with tempfile.TemporaryDirectory(prefix="ograc-dls-release-") as directory:
        failures = [case for case in cases if run_case(root, case, args.cc, directory) != 0]
    if failures:
        raise SystemExit("failed cases: " + ", ".join(failures))


if __name__ == "__main__":
    main()
