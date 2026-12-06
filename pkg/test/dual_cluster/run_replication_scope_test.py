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

"""Exercise production drain activation and wake helpers without a database.

Windows: python run_replication_scope_test.py --cc path/to/zig.exe cc
The harness substitutes Win32 locks for kernel locks, retaining production
activation/LSN-allocation bodies. It does not replace cluster integration tests.
"""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile


def function(source, name):
    start = re.search(r"^(?:static )?(?:inline )?(?:void|status_t) " + name + r"\(", source, re.M).start()
    begin = source.index("{", start)
    depth, end = 1, begin + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


HARNESS = r'''
#include <windows.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#undef WIN32
typedef uint32_t uint32;
typedef uint64_t uint64;
typedef int32_t atomic32_t;
typedef int64_t atomic_t;
typedef int status_t;
#define OG_SUCCESS 0
#define OG_ERROR (-1)
#define ERR_INVALID_PARAMETER 1
#define RCY_PAGE_PARALLEL_OFF 0
static int config_errors;
#define OG_THROW_ERROR(code, text) ((void)(code), (void)(text), config_errors++)
typedef struct { int clustered, rcy_page_parallel; uint32 log_replay_processes; int enable_dual_cluster; } knl_attr_t;
typedef SRWLOCK spinlock_t;
#define OG_TRUE 1
#define OG_LOG_AREA_COUNT 2
#define MAX(a,b) ((a) > (b) ? (a) : (b))
#define SECUREC_UNLIKELY(x) (x)
typedef struct { spinlock_t lock; uint64 lsn; } log_buffer_t;
typedef struct { log_buffer_t members[2]; } dual_buffer_t;
typedef struct {
    spinlock_t flush_lock, drain_lock;
    atomic32_t drain_tracking;
    uint32 buf_count;
    uint64 write_lsn, flushed_lsn;
    dual_buffer_t bufs[4];
} log_context_t;
typedef struct { log_context_t redo_ctx; LONG64 clock; int parallel; int clustered; int dual_enabled; } kernel_t;
typedef struct { kernel_t *kernel; uint64 curr_lsn; } knl_session_t;
#define DB_IS_CLUSTER(s) ((s)->kernel->clustered)
static int db_dual_cluster_enabled(knl_session_t *s) { return s->kernel->clustered && s->kernel->dual_enabled; }
#define ENABLE_PARA_LOG_FLUSH(s) ((s)->kernel->parallel)
#define DB_INC_LSN(s) InterlockedIncrement64(&(s)->kernel->clock)
static log_context_t *observed;
static LONG drain_locks;
static void cm_spin_lock(spinlock_t *lock, void *stat) {
    (void)stat;
    AcquireSRWLockExclusive(lock);
    if (lock == &observed->drain_lock) InterlockedIncrement(&drain_locks);
}
static void cm_spin_unlock(spinlock_t *lock) { ReleaseSRWLockExclusive(lock); }
static int cm_atomic32_get(atomic32_t *p) { return InterlockedCompareExchange((LONG *)p, 0, 0); }
static void cm_atomic32_set(atomic32_t *p, int n) { InterlockedExchange((LONG *)p, n); }
static int64_t cm_atomic_get(atomic_t *p) { return InterlockedCompareExchange64((LONG64 *)p, 0, 0); }
typedef struct { atomic_t wait_session_cnt; int efd; } cm_thread_eventfd_t;
static uint64 wake_count;
static int eventfd_write(int fd, uint64 n) { (void)fd; wake_count += n; return 0; }
/* PRODUCTION */
static kernel_t kernel;
static HANDLE reserved, publish;
static void reset(void) {
    ZeroMemory(&kernel, sizeof(kernel));
    kernel.redo_ctx.buf_count = 4;
    kernel.clustered = 1;
    kernel.dual_enabled = 1;
    observed = &kernel.redo_ctx;
    drain_locks = 0;
}
static DWORD WINAPI writer(void *arg) {
    uint32 index = (uint32)(uintptr_t)arg;
    knl_session_t session = { .kernel = &kernel };
    log_buffer_t *buf = &kernel.redo_ctx.bufs[index].members[0];
    for (int i = 0; i < 10000; i++) {
        cm_spin_lock(&buf->lock, NULL);
        log_assign_group_lsn(&session, observed);
        buf->lsn = session.curr_lsn;
        cm_spin_unlock(&buf->lock);
    }
    return 0;
}
static DWORD WINAPI paused_writer(void *unused) {
    (void)unused;
    knl_session_t session = { .kernel = &kernel };
    log_buffer_t *buf = &kernel.redo_ctx.bufs[0].members[0];
    cm_spin_lock(&buf->lock, NULL);
    log_assign_group_lsn(&session, observed);
    SetEvent(reserved);
    assert(WaitForSingleObject(publish, 5000) == WAIT_OBJECT_0);
    buf->lsn = session.curr_lsn;
    cm_spin_unlock(&buf->lock);
    return 0;
}
static DWORD WINAPI activate(void *unused) {
    (void)unused;
    knl_session_t session = { .kernel = &kernel };
    lsnd_enable_drain_tracking(&session);
    return 0;
}
int main(void) {
    reset();
    writer((void *)0);
    assert(kernel.clock == 10000 && drain_locks == 0 && observed->drain_tracking == 0);
    puts("PASS: ordinary writers never acquire the drain lock");
    reset();
    kernel.dual_enabled = 0;
    activate(NULL);
    assert(observed->drain_tracking == 0);
    observed->drain_tracking = 1;
    writer((void *)0);
    assert(drain_locks == 0);
    puts("PASS: disabled dual-cluster mode neither activates nor takes a stale drain lock");
    reset();
    kernel.clock = 10000; observed->flushed_lsn = 7;
    activate(NULL);
    assert(observed->write_lsn == 7 && observed->drain_tracking);
    activate(NULL);
    assert(observed->write_lsn == 7);
    puts("PASS: activation ignores idle clock advances and is idempotent");
    reset();
    kernel.clock = 100; observed->flushed_lsn = 10;
    observed->bufs[0].members[0].lsn = 30;
    observed->bufs[2].members[1].lsn = 75;
    activate(NULL);
    assert(observed->write_lsn == 75);
    /* A reconnect or role round trip must not re-seed from a newer idle clock. */
    kernel.clock = 1000; observed->flushed_lsn = 75;
    observed->bufs[0].members[0].lsn = 0;
    observed->bufs[2].members[1].lsn = 0;
    activate(NULL);
    assert(observed->write_lsn == 75);
    puts("PASS: both redo areas are captured and reconnect retains the watermark");
    reset();
    reserved = CreateEvent(NULL, TRUE, FALSE, NULL);
    publish = CreateEvent(NULL, TRUE, FALSE, NULL);
    HANDLE old_writer = CreateThread(NULL, 0, paused_writer, NULL, 0, NULL);
    assert(WaitForSingleObject(reserved, 5000) == WAIT_OBJECT_0);
    HANDLE starter = CreateThread(NULL, 0, activate, NULL, 0, NULL);
    Sleep(10);
    assert(!cm_atomic32_get(&observed->drain_tracking));
    SetEvent(publish);
    assert(WaitForSingleObject(old_writer, 5000) == WAIT_OBJECT_0);
    assert(WaitForSingleObject(starter, 5000) == WAIT_OBJECT_0);
    assert(observed->write_lsn == 1 && drain_locks == 0);
    CloseHandle(old_writer); CloseHandle(starter); CloseHandle(reserved); CloseHandle(publish);
    puts("PASS: activation includes a pre-existing half-published writer");
    for (int round = 0; round < 30; round++) {
        reset();
        HANDLE workers[6];
        for (int i = 0; i < 4; i++) workers[i] = CreateThread(NULL, 0, writer, (void *)(uintptr_t)i, 0, NULL);
        for (int i = 4; i < 6; i++) workers[i] = CreateThread(NULL, 0, activate, NULL, 0, NULL);
        assert(WaitForMultipleObjects(6, workers, TRUE, 10000) == WAIT_OBJECT_0);
        assert(kernel.clock == 40000 && observed->write_lsn == 40000 && observed->drain_tracking);
        for (int i = 0; i < 6; i++) CloseHandle(workers[i]);
    }
    puts("PASS: concurrent writers and duplicate activation preserve the final watermark");
    cm_thread_eventfd_t event = {0};
    wake_count = 0; cm_wakeup_eventfd(&event); assert(wake_count == 0);
    cm_notify_eventfd(&event); assert(wake_count == 1);
    event.wait_session_cnt = 3;
    cm_wakeup_eventfd(&event); assert(wake_count == 4);
    cm_notify_eventfd(&event); assert(wake_count == 7);
    puts("PASS: legacy wakes and PP early notifications retain separate semantics");
    knl_session_t session = { .kernel = &kernel };
    event.wait_session_cnt = 0; wake_count = 0; kernel.clustered = 0;
    lsnd_wakeup_waiters(&session, &event); assert(wake_count == 0);
    kernel.clustered = 1;
    kernel.dual_enabled = 0;
    lsnd_wakeup_waiters(&session, &event); assert(wake_count == 0);
    kernel.dual_enabled = 1;
    lsnd_wakeup_waiters(&session, &event); assert(wake_count == 1);
    puts("PASS: dual-cluster ACK retains early wake; legacy replication is unchanged");
    for (int cluster = 0; cluster <= 1; cluster++) {
        for (int enabled = 0; enabled <= 1; enabled++) {
            for (int pp = 0; pp <= 1; pp++) {
                uint32 counts[] = {1, 2, 8, 128, 512};
                for (uint32 i = 0; i < 5; i++) {
                    knl_attr_t attr = {cluster, pp, counts[i], enabled};
                    int invalid = cluster && enabled && pp && counts[i] <= 1;
                    config_errors = 0;
                    assert(srv_check_pp_replay_processes(&attr) == (invalid ? OG_ERROR : OG_SUCCESS));
                    assert(config_errors == invalid);
                }
            }
        }
    }
    puts("PASS: PP rejects a serial default; explicit worker settings remain valid");
    return 0;
}
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cc", nargs="+", required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    read = lambda name: (root / name).read_text(encoding="utf-8")
    log = read("pkg/src/kernel/persist/knl_log.c")
    send = read("pkg/src/kernel/replication/repl_log_send.c")
    thread = read("pkg/src/common/cm_thread.c")
    recovery = read("pkg/src/kernel/persist/knl_recovery.c")
    load = read("pkg/src/server/params/load_kernel.c")
    assert re.search(r'"LOG_REPLAY_PROCESSES", OG_TRUE, ATTR_NONE, "1"', read("pkg/src/server/params/srv_param.c"))
    assert len(re.findall(r"#define CACHE_LINESIZE ", read("pkg/src/common/cm_defs.h"))) == 1
    assert "#define CACHE_LINESIZE (uint32)128" in read("pkg/src/common/cm_defs.h")
    # Legacy group replay must never acquire PP notification semantics.
    assert "cm_wakeup_eventfd(&rcy->bucket[next_bucket_id].eventfd)" in recovery
    assert all("bucket" not in line for line in recovery.splitlines() if "cm_notify_eventfd(" in line)
    heartbeat = function(send, "lsnd_send_heart_beat")
    assert heartbeat.index("if (!(db_dual_cluster_enabled") < heartbeat.index("lsnd_enable_drain_tracking")
    assert "OG_RETURN_IFERR(srv_check_pp_replay_processes(attr))" in load
    assert "lsnd_wakeup_waiters(lsnd->session, eventfd)" in function(send, "lsnd_process_batch_resp")
    production = "\n\n".join((function(thread, "cm_wakeup_eventfd"),
                               function(thread, "cm_notify_eventfd"),
                               function(send, "lsnd_wakeup_waiters"),
                               function(load, "srv_check_pp_replay_processes"),
                               function(log, "log_assign_group_lsn"),
                               function(send, "lsnd_enable_drain_tracking"),
                               ))
    with tempfile.TemporaryDirectory(prefix="ograc-replication-scope-") as folder:
        source = Path(folder) / "scope.c"
        output = Path(folder) / "scope.exe"
        source.write_text(HARNESS.replace("/* PRODUCTION */", production), encoding="utf-8")
        subprocess.run([*args.cc, "-std=c11", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(output)], check=True)
        subprocess.run([str(output)], check=True, timeout=60)
    print("PASS: defaults, cache layout, heartbeat scope and legacy/PP call boundaries")


if __name__ == "__main__":
    main()
