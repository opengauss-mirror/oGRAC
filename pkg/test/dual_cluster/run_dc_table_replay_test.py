#!/usr/bin/env python3
# Copyright (c) 2026 Huawei Technologies Co., Ltd.
# oGRAC is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of the Mulan PSL v2 at:
#          http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.
# -------------------------------------------------------------------------

"""Exercise table-entry creation replay without a database instance."""
import argparse
from pathlib import Path
import subprocess
import tempfile
from typing import Final


HARNESS: Final = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int status_t;
typedef int table_type_t;
typedef uint32_t uint32;
typedef uint64_t uint64;
typedef int spinlock_t;

#define OG_SUCCESS 0
#define OG_ERROR (-1)
#define OG_TRUE 1
#define OG_FALSE 0
#define OG_LOG_RUN_INF(...) ((void)0)
#define OG_LOG_RUN_ERR(...) ((void)0)

#define TABLE_TYPE_HEAP 0
#define TABLE_TYPE_TRANS_TEMP 1
#define TABLE_TYPE_SESSION_TEMP 2
#define TABLE_TYPE_NOLOGGING 4
#define TABLE_TYPE_EXTERNAL 5
#define DICT_TYPE_UNKNOWN 0
#define DICT_TYPE_TABLE 1
#define DICT_TYPE_TEMP_TABLE_TRANS 2
#define DICT_TYPE_TEMP_TABLE_SESSION 3
#define DICT_TYPE_TABLE_NOLOGGING 4
#define DICT_TYPE_TABLE_EXTERNAL 5

typedef struct {
    char *str;
    uint32 len;
} text_t;

typedef struct {
    uint32 id;
    uint32 uid;
    int type;
    uint64 org_scn;
    uint64 chg_scn;
    int ready;
    int used;
} dc_entry_t;

typedef struct {
    struct {
        uint32 id;
    } desc;
    uint32 entry_lwm;
} dc_user_t;

typedef struct {
    spinlock_t replay_logic_lock;
} database_t;

typedef struct {
    database_t db;
} kernel_t;

typedef struct {
    kernel_t *kernel;
} knl_session_t;

typedef struct {
    uint32 uid;
    uint32 oid;
    uint64 org_scn;
    uint64 chg_scn;
    table_type_t type;
    char obj_name[128];
} rd_create_table_t;

static dc_entry_t entry;
static uint32 create_calls;
static uint32 insert_calls;
static uint32 free_calls;

static void cm_str2text(const char *str, text_t *text)
{
    text->str = (char *)str;
    text->len = (uint32)strlen(str);
}

static void cm_spin_lock(spinlock_t *lock, void *stat)
{
    (void)lock;
    (void)stat;
}

static void cm_spin_unlock(spinlock_t *lock)
{
    (void)lock;
}

static status_t dc_create_entry_with_oid(knl_session_t *session, dc_user_t *user, text_t *name, uint32 oid,
                                         dc_entry_t **new_entry)
{
    (void)session;
    (void)name;
    create_calls++;
    memset(&entry, 0, sizeof(entry));
    entry.uid = user->desc.id;
    entry.id = oid;
    entry.used = OG_TRUE;
    *new_entry = &entry;
    return OG_SUCCESS;
}

static void dc_insert_into_index(dc_user_t *user, dc_entry_t *new_entry, int recursed)
{
    (void)user;
    (void)new_entry;
    (void)recursed;
    insert_calls++;
}

static void dc_free_broken_entry(knl_session_t *session, uint32 uid, uint32 eid)
{
    (void)session;
    assert(uid == entry.uid && eid == entry.id);
    free_calls++;
    entry.used = OG_FALSE;
    entry.ready = OG_FALSE;
    entry.org_scn = 0;
    entry.chg_scn = 0;
}

/* PRODUCTION */

static kernel_t kernel;
static knl_session_t session = { .kernel = &kernel };

static status_t replay_type(table_type_t type)
{
    dc_user_t user = { .desc = { .id = 0 }, .entry_lwm = 9 };
    rd_create_table_t rd = {
        .uid = 0,
        .oid = 4133,
        .org_scn = 100,
        .chg_scn = 101,
        .type = type,
        .obj_name = "MIN_EXT",
    };
    memset(&entry, 0, sizeof(entry));
    create_calls = 0;
    insert_calls = 0;
    free_calls = 0;
    return rd_create_table_reform(&session, &user, &rd);
}

int main(void)
{
    (void)dc_free_broken_entry;
    const table_type_t table_types[] = {
        TABLE_TYPE_HEAP,
        TABLE_TYPE_TRANS_TEMP,
        TABLE_TYPE_SESSION_TEMP,
        TABLE_TYPE_NOLOGGING,
        TABLE_TYPE_EXTERNAL,
    };
    const int dict_types[] = {
        DICT_TYPE_TABLE,
        DICT_TYPE_TEMP_TABLE_TRANS,
        DICT_TYPE_TEMP_TABLE_SESSION,
        DICT_TYPE_TABLE_NOLOGGING,
        DICT_TYPE_TABLE_EXTERNAL,
    };
    for (size_t i = 0; i < sizeof(table_types) / sizeof(table_types[0]); i++) {
        dc_entry_t converted = { .type = DICT_TYPE_UNKNOWN };
        assert(rd_create_table_set_type(&session, table_types[i], &converted) == OG_SUCCESS);
        assert(converted.type == dict_types[i]);
    }
    puts("PASS: every logged table type has a dictionary type, including external tables");

    assert(replay_type(TABLE_TYPE_EXTERNAL) == OG_SUCCESS);
    assert(create_calls == 1 && insert_calls == 1 && free_calls == 0);
    assert(entry.used && entry.ready && entry.type == DICT_TYPE_TABLE_EXTERNAL);
    assert(entry.org_scn == 100 && entry.chg_scn == 101);
    puts("PASS: external-table replay publishes one ready, indexed entry");

    assert(replay_type(99) == OG_ERROR);
    assert(create_calls == 1 && insert_calls == 0 && free_calls == 1);
    assert(!entry.used && !entry.ready && entry.org_scn == 0 && entry.chg_scn == 0);
    puts("PASS: rejected table types release the incomplete entry instead of poisoning its OID");
    return 0;
}
'''


def extract(source: str, start_marker: str, end_marker: str) -> str:
    start = source.index(start_marker)
    end = source.index(end_marker, start)
    return source[start:end]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cc", nargs="+", required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    source = (root / "pkg/src/kernel/catalog/dc_log.c").read_text(encoding="utf-8")
    production = "\n\n".join((
        extract(source, "static status_t rd_create_table_set_type(",
                "\nstatic status_t rd_create_view_entry("),
        extract(source, "static status_t rd_create_table_reform(",
                "\nstatic bool32 rd_create_table_check4replay("),
    ))
    with tempfile.TemporaryDirectory(prefix="ograc-dc-table-replay-") as directory:
        code = Path(directory) / "dc_table_replay.c"
        executable = Path(directory) / "dc_table_replay"
        code.write_text(HARNESS.replace("/* PRODUCTION */", production), encoding="utf-8")
        subprocess.run([*args.cc, "-std=c11", "-Wall", "-Werror", str(code), "-o", str(executable)],
                       check=True)
        subprocess.run([str(executable)], check=True, timeout=10)


if __name__ == "__main__":
    main()
