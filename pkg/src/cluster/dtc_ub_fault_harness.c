/* -------------------------------------------------------------------------
 * Copyright (c) 2026 Huawei Technologies Co., Ltd.
 * Licensed under the Mulan PSL v2. See http://license.coscl.org.cn/MulanPSL2.
 *
 * dtc_ub_fault_harness.c — persistent UB shared-memory fault injection.
 *
 * Test-only.  When OGRAC_UB_FAULT_CMD names a command file, one detached
 * thread polls that file and overlays a PROT_NONE anonymous mapping on a
 * selected range of a mapped UB pool (MAP_FIXED).  Every access to the
 * overlay then raises SIGSEGV with si_addr inside the range, i.e. a
 * *persistent* fault on the real address — unlike the raise(SIGBUS) budgets,
 * which fire once at instrumented points.  This is the closest in-process
 * approximation of a UB link failure:
 *   - only this process's page table is affected; the peer keeps running;
 *   - the fault repeats on every access until the range is disarmed;
 *   - disarming re-maps the range through ubsmem_shmem_map(); if the SDK
 *     refuses, the range is marked broken and the process must be restarted
 *     before the pool can be trusted again.
 *
 * The overlay replaces the SDK mapping, so the SDK's bookkeeping for that
 * range is destroyed.  Never leave a range armed across a restart.
 * See docs/gbp_real_ub_fault_guard_audit_20261113.md.
 *
 * Command file grammar (one command per line, '#' starts a comment line;
 * numbers accept decimal or 0x hex; a command takes effect on the next poll,
 * ~100 ms):
 *
 *   info
 *   arm-raw   <node> <offset_in_pool> <len> [desc...]
 *   arm-node  <node>
 *   arm-meta  <node> <set> <slot> <count> [desc...]
 *   arm-page  <node> <set> <slot> <count> [desc...]
 *   arm-lock  <node> <set> <slot> <count> [desc...]
 *   arm-scn   <node>
 *   arm-flush <node>
 *   arm-hot   <node> <slot> <count> [desc...]
 *   arm-scope <node> <set> <slot> <count> [desc...]
 *   arm-guard-depth <0..8>   (0 disables; caps nested UB guard frames)
 *   disarm    <index>
 *   disarm-all
 *   quit
 *
 * <node> selects the UB pool (0/1, i.e. the page master's address space as
 * mapped locally).  Arm the *peer* node to simulate its UB link going away.
 * Ranges are rounded outward to 4 KB pages, so neighbouring slots sharing a
 * page are faulted too — exactly what a link-level failure looks like.
 * ------------------------------------------------------------------------- */
#include "dtc_ub_fault_harness.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "cm_log.h"
#include "cm_ubs_mem.h"
#include "cm_ub_fault.h"
#include "ub_pool_lifecycle.h"
#include "dtc_context.h"
#include "dtc_drc.h"
#include "dtc_remote_buffer.h"
#include "dtc_remote_lock.h"
#include "dtc_txn_hot.h"

#ifndef MODULE_ID
#define MODULE_ID CLUSTER
#endif

#define UB_HARNESS_MAX_RANGES 16
#define UB_HARNESS_CMD_ENV "OGRAC_UB_FAULT_CMD"
#define UB_HARNESS_POLL_NS (100 * 1000 * 1000LL)
#define UB_HARNESS_PAGE_SIZE 4096ULL
#define UB_HARNESS_LINE 256
#define UB_HARNESS_DESC 96

typedef struct st_ub_harness_range {
    bool32 used;
    bool32 armed;
    bool32 broken; /* overlay left in place: restore failed, restart required */
    uint32 node;
    uintptr_t addr;
    uint64 len;
    uint64 obj_offset; /* offset of addr inside sga->object_names[node] */
    char obj_name[DTC_UB_POOL_NAME_BYTES];
    char desc[UB_HARNESS_DESC];
} ub_harness_range_t;

static ub_harness_range_t g_ub_harness_ranges[UB_HARNESS_MAX_RANGES];
static char g_ub_harness_cmd[512];
static FILE *g_ub_harness_fp = NULL;
static dev_t g_ub_harness_dev;
static ino_t g_ub_harness_ino;
static volatile bool32 g_ub_harness_started = OG_FALSE;
static volatile bool32 g_ub_harness_stop = OG_FALSE;

static remote_sga_t *ub_h_sga(void)
{
    return &DRC_RES_CTX->remote_sga;
}

static uintptr_t ub_h_local_base(void)
{
    return (uintptr_t)ub_h_sga()->remote_buf_addr[g_instance->kernel.id];
}

static uintptr_t ub_h_page_lo(uintptr_t addr)
{
    return addr & ~(uintptr_t)(UB_HARNESS_PAGE_SIZE - 1);
}

static uintptr_t ub_h_page_hi(uintptr_t addr)
{
    return (addr + UB_HARNESS_PAGE_SIZE - 1) & ~(uintptr_t)(UB_HARNESS_PAGE_SIZE - 1);
}

static bool32 ub_h_overlap(uintptr_t a1, uintptr_t e1, uintptr_t a2, uintptr_t e2)
{
    return (a1 < e2 && a2 < e1) ? OG_TRUE : OG_FALSE;
}

static bool32 ub_h_parse_u64(const char *text, uint64 *out)
{
    char *end = NULL;
    unsigned long long value;

    if (text == NULL) {
        return OG_FALSE;
    }
    errno = 0;
    value = strtoull(text, &end, 0);
    if (errno != 0 || end == text || *end != '\0') {
        return OG_FALSE;
    }
    *out = (uint64)value;
    return OG_TRUE;
}

static char *ub_h_next_token(char **cursor)
{
    char *tok;

    while (**cursor == ' ' || **cursor == '\t') {
        (*cursor)++;
    }
    if (**cursor == '\0' || **cursor == '\n' || **cursor == '\r') {
        return NULL;
    }
    tok = *cursor;
    while (**cursor != '\0' && **cursor != ' ' && **cursor != '\t' && **cursor != '\n' && **cursor != '\r') {
        (*cursor)++;
    }
    if (**cursor != '\0') {
        **cursor = '\0';
        (*cursor)++;
    }
    return tok;
}

/* Remaining text after the last consumed token, trimmed; empty -> "". */
static const char *ub_h_rest(char *cursor)
{
    while (*cursor == ' ' || *cursor == '\t') {
        cursor++;
    }
    size_t len = strlen(cursor);
    while (len > 0 && (cursor[len - 1] == '\n' || cursor[len - 1] == '\r' || cursor[len - 1] == ' ')) {
        cursor[--len] = '\0';
    }
    return cursor;
}

static int32 ub_h_find_free(void)
{
    for (int32 i = 0; i < UB_HARNESS_MAX_RANGES; i++) {
        if (g_ub_harness_ranges[i].used == OG_FALSE) {
            return i;
        }
    }
    return -1;
}

static void ub_h_arm(uint32 node, uintptr_t addr, uint64 len, const char *desc)
{
    remote_sga_t *sga = ub_h_sga();
    ub_harness_range_t *range;
    uintptr_t base;
    uintptr_t start;
    uintptr_t end;
    void *mapped;
    int32 idx;

    if (node >= DTC_UB_POOL_NODES || sga->remote_buf_addr[node] == NULL ||
        sga->map_success[node] != OG_TRUE || sga->object_names[node][0] == '\0') {
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] arm rejected: pool node %u is not mapped", node);
        return;
    }
    base = (uintptr_t)sga->remote_buf_addr[node];
    if (len == 0 || len > sga->remote_total_pool_size || addr < base ||
        addr - base > sga->remote_total_pool_size - len) {
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] arm rejected: range addr=0x%llx len=%llu outside node %u pool "
            "(base=0x%llx size=%llu)", (unsigned long long)addr, (unsigned long long)len, node,
            (unsigned long long)base, (unsigned long long)sga->remote_total_pool_size);
        return;
    }

    start = ub_h_page_lo(addr);
    end = ub_h_page_hi(addr + len);
    if (start < base) {
        start = base;
    }
    for (int32 i = 0; i < UB_HARNESS_MAX_RANGES; i++) {
        if (g_ub_harness_ranges[i].used == OG_TRUE &&
            ub_h_overlap(start, end, g_ub_harness_ranges[i].addr,
                g_ub_harness_ranges[i].addr + g_ub_harness_ranges[i].len) == OG_TRUE) {
            OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] arm rejected: range 0x%llx..0x%llx overlaps #%d",
                (unsigned long long)start, (unsigned long long)end, i);
            return;
        }
    }
    idx = ub_h_find_free();
    if (idx < 0) {
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] arm rejected: range table full (%d)", UB_HARNESS_MAX_RANGES);
        return;
    }

    mapped = mmap((void *)start, (size_t)(end - start), PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
    if (mapped == MAP_FAILED || (uintptr_t)mapped != start) {
        if (mapped != MAP_FAILED && (uintptr_t)mapped != start) {
            (void)munmap(mapped, (size_t)(end - start));
        }
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] overlay mmap failed addr=0x%llx len=%llu errno=%d",
            (unsigned long long)start, (unsigned long long)(end - start), errno);
        return;
    }

    range = &g_ub_harness_ranges[idx];
    range->used = OG_TRUE;
    range->armed = OG_TRUE;
    range->broken = OG_FALSE;
    range->node = node;
    range->addr = start;
    range->len = (uint64)(end - start);
    range->obj_offset = (uint64)(start - base);
    if (strcpy_s(range->obj_name, sizeof(range->obj_name), sga->object_names[node]) != EOK) {
        (void)munmap((void *)start, (size_t)(end - start));
        range->used = OG_FALSE;
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] arm rejected: object name too long");
        return;
    }
    (void)snprintf(range->desc, sizeof(range->desc), "%s", desc);

    OG_LOG_RUN_WAR("[UB-FAULT-HARNESS] armed #%d node=%u addr=0x%llx len=%llu off=0x%llx '%s'",
        idx, node, (unsigned long long)start, (unsigned long long)range->len,
        (unsigned long long)range->obj_offset, range->desc);
}

/* Persistent faults cannot be removed in-process.
 *
 * The SDK maps a shared-memory object exactly once per process and rejects a
 * second map ("shared memory name is repeated", ret=6010); there is no
 * partial remap.  Releasing the object with ubsmem_shmem_unmap() would unmap
 * the whole pool while the DB is running, and any other thread touching it in
 * that window dies on the missing mapping (observed: blackbox SIGSEGV during
 * the unmap IPC).  disarms therefore only report the state: the PROT_NONE
 * overlay stays in place and the DB process must be restarted to get a fresh
 * pool mapping. */
static status_t ub_h_disarm(uint32 idx)
{
    ub_harness_range_t *range;

    if (idx >= UB_HARNESS_MAX_RANGES || g_ub_harness_ranges[idx].used != OG_TRUE) {
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] disarm rejected: no range #%u", idx);
        return OG_ERROR;
    }
    range = &g_ub_harness_ranges[idx];
    if (range->broken == OG_TRUE) {
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] disarm rejected: #%u is already marked for restart", idx);
        return OG_ERROR;
    }
    range->broken = OG_TRUE;
    OG_LOG_RUN_WAR("[UB-FAULT-HARNESS] range #%u node=%u addr=0x%llx len=%llu stays faulting: the SDK "
        "cannot remap a live object (whole-object mappings only); restart the DB process to restore the "
        "pool", idx, range->node, (unsigned long long)range->addr, (unsigned long long)range->len);
    return OG_SUCCESS;
}

static void ub_h_disarm_all(void)
{
    for (int32 i = 0; i < UB_HARNESS_MAX_RANGES; i++) {
        if (g_ub_harness_ranges[i].used == OG_TRUE && g_ub_harness_ranges[i].broken == OG_FALSE) {
            (void)ub_h_disarm((uint32)i);
        }
    }
}

static bool32 ub_h_node_ok(uint64 node64)
{
    if (node64 >= DTC_UB_POOL_NODES) {
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] invalid node %llu (max %u)", (unsigned long long)node64,
            DTC_UB_POOL_NODES - 1);
        return OG_FALSE;
    }
    return OG_TRUE;
}

static buf_set_t *ub_h_set(uint32 set_idx)
{
    remote_buf_context_t *ctx = &DRC_RES_CTX->buf_ctx;

    if (set_idx >= ctx->buf_set_count || ctx->buf_set[set_idx].capacity == 0 ||
        ctx->buf_set[set_idx].meta_buf == NULL || ctx->buf_set[set_idx].page_buf == NULL) {
        return NULL;
    }
    return &ctx->buf_set[set_idx];
}

static void ub_h_arm_meta(uint32 node, uint32 set_idx, uint32 slot, uint32 count, const char *desc)
{
    buf_set_t *set = ub_h_set(set_idx);
    uintptr_t local_base = ub_h_local_base();
    uint64 off;

    if (ub_h_node_ok(node) == OG_FALSE) {
        return;
    }
    if (set == NULL || local_base == 0 || (uint64)slot + (uint64)count > (uint64)set->capacity) {
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] arm-meta rejected: set %u slot %u count %u", set_idx, slot, count);
        return;
    }
    off = ((uint64)(uintptr_t)set->meta_buf - local_base) + (uint64)slot * GBP_META_SIZE;
    ub_h_arm(node, (uintptr_t)ub_h_sga()->remote_buf_addr[node] + off, (uint64)count * GBP_META_SIZE, desc);
}

static void ub_h_arm_page(uint32 node, uint32 set_idx, uint32 slot, uint32 count, const char *desc)
{
    buf_set_t *set = ub_h_set(set_idx);
    uintptr_t local_base = ub_h_local_base();
    uint64 page_slot = gbp_page_slot_size(g_dtc->kernel->attr.page_size);
    uint64 off;

    if (ub_h_node_ok(node) == OG_FALSE) {
        return;
    }
    if (set == NULL || local_base == 0 || (uint64)slot + (uint64)count > (uint64)set->capacity) {
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] arm-page rejected: set %u slot %u count %u", set_idx, slot, count);
        return;
    }
    off = ((uint64)(uintptr_t)set->page_buf - local_base) + (uint64)slot * page_slot;
    ub_h_arm(node, (uintptr_t)ub_h_sga()->remote_buf_addr[node] + off, (uint64)count * page_slot, desc);
}

static void ub_h_arm_lock(uint32 node, uint32 set_idx, uint32 slot, uint32 count, const char *desc)
{
    remote_sga_t *sga = ub_h_sga();
    buf_set_t *set = ub_h_set(set_idx);
    uint64 off;

    if (ub_h_node_ok(node) == OG_FALSE) {
        return;
    }
    if (g_dtc->kernel->attr.enable_gbp == OG_FALSE) {
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] arm-lock rejected: distribute lock disabled");
        return;
    }
    if (set == NULL || (uint64)slot + (uint64)count > (uint64)set->capacity) {
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] arm-lock rejected: set %u slot %u count %u", set_idx, slot, count);
        return;
    }
    off = drc_get_dist_lck_offset(sga) + drc_gbp_lock_offset(set_idx, set->capacity, slot);
    ub_h_arm(node, (uintptr_t)sga->remote_buf_addr[node] + off, (uint64)count * UB_RW_LOCK_SIZE, desc);
}

static void ub_h_arm_scn(uint32 node)
{
    remote_sga_t *sga = ub_h_sga();

    if (ub_h_node_ok(node) == OG_FALSE) {
        return;
    }
    ub_h_arm(node, (uintptr_t)sga->remote_buf_addr[node] + drc_get_shmem_scn_offset(sga), SHMEM_SCN_SIZE,
        "shmem_scn");
}

static void ub_h_arm_flush_lsn(uint32 node)
{
    remote_sga_t *sga = ub_h_sga();
    uint64 len = DRC_NODE_FLUSH_LSN_SIZE < UB_HARNESS_PAGE_SIZE ? DRC_NODE_FLUSH_LSN_SIZE : UB_HARNESS_PAGE_SIZE;

    if (ub_h_node_ok(node) == OG_FALSE) {
        return;
    }
    ub_h_arm(node, (uintptr_t)sga->remote_buf_addr[node] + drc_get_node_flush_lsn_offset(sga), len, "flush_lsn");
}

static void ub_h_arm_hot(uint32 node, uint32 slot, uint32 count, const char *desc)
{
    remote_sga_t *sga = ub_h_sga();
    uint64 cap;

    if (ub_h_node_ok(node) == OG_FALSE) {
        return;
    }
    if (sga->txn_hot_offset == 0 || sga->txn_hot_region_size <= sizeof(dtc_txn_hot_hdr_t)) {
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] arm-hot rejected: txn hot region not initialized");
        return;
    }
    cap = (sga->txn_hot_region_size - sizeof(dtc_txn_hot_hdr_t)) / sizeof(dtc_txn_hot_t);
    if ((uint64)slot + (uint64)count > cap) {
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] arm-hot rejected: slot %u count %u cap %llu", slot, count,
            (unsigned long long)cap);
        return;
    }
    ub_h_arm(node, (uintptr_t)sga->remote_buf_addr[node] + sga->txn_hot_offset + sizeof(dtc_txn_hot_hdr_t) +
        (uint64)slot * sizeof(dtc_txn_hot_t), (uint64)count * sizeof(dtc_txn_hot_t), desc);
}

static void ub_h_info(void)
{
    remote_sga_t *sga = ub_h_sga();
    remote_buf_context_t *ctx = &DRC_RES_CTX->buf_ctx;
    uintptr_t local_base = ub_h_local_base();

    OG_LOG_RUN_INF("[UB-FAULT-HARNESS] info: cmd_file=%s started=%u stop=%u",
        g_ub_harness_cmd[0] != '\0' ? g_ub_harness_cmd : "(none)", (uint32)g_ub_harness_started,
        (uint32)g_ub_harness_stop);
    for (uint32 node = 0; node < DTC_UB_POOL_NODES; node++) {
        if (sga->remote_buf_addr[node] == NULL) {
            OG_LOG_RUN_INF("[UB-FAULT-HARNESS] pool node=%u unmapped", node);
            continue;
        }
        OG_LOG_RUN_INF("[UB-FAULT-HARNESS] pool node=%u base=0x%llx size=%llu mapped=%u name=%s", node,
            (unsigned long long)(uintptr_t)sga->remote_buf_addr[node],
            (unsigned long long)sga->remote_total_pool_size, (uint32)sga->map_success[node],
            sga->object_names[node]);
    }
    if (local_base != 0) {
        for (uint32 s = 0; s < ctx->buf_set_count; s++) {
            buf_set_t *set = &ctx->buf_set[s];
            if (set->meta_buf == NULL || set->page_buf == NULL) {
                continue;
            }
            OG_LOG_RUN_INF("[UB-FAULT-HARNESS] set=%u capacity=%u part_size=%llu meta_off=0x%llx "
                "page_off=0x%llx ctrl_off=0x%llx bucket_off=0x%llx", s, set->capacity,
                (unsigned long long)set->size,
                (unsigned long long)((uintptr_t)set->meta_buf - local_base),
                (unsigned long long)((uintptr_t)set->page_buf - local_base),
                (unsigned long long)((uintptr_t)set->ctrls - local_base),
                (unsigned long long)((uintptr_t)set->buckets - local_base));
        }
    }
    OG_LOG_RUN_INF("[UB-FAULT-HARNESS] layout: dist_que_off=0x%llx dist_lck_off=0x%llx flush_lsn_off=0x%llx "
        "scn_off=0x%llx txn_hot_off=0x%llx txn_hot_size=%llu page_size=%u",
        (unsigned long long)drc_get_dist_que_offset(sga), (unsigned long long)drc_get_dist_lck_offset(sga),
        (unsigned long long)drc_get_node_flush_lsn_offset(sga), (unsigned long long)drc_get_shmem_scn_offset(sga),
        (unsigned long long)sga->txn_hot_offset, (unsigned long long)sga->txn_hot_region_size,
        g_dtc->kernel->attr.page_size);
    for (int32 i = 0; i < UB_HARNESS_MAX_RANGES; i++) {
        ub_harness_range_t *range = &g_ub_harness_ranges[i];
        if (range->used == OG_FALSE) {
            continue;
        }
        OG_LOG_RUN_INF("[UB-FAULT-HARNESS] range #%d used=%u armed=%u broken=%u node=%u addr=0x%llx len=%llu "
            "off=0x%llx '%s'", i, (uint32)range->used, (uint32)range->armed, (uint32)range->broken,
            range->node, (unsigned long long)range->addr, (unsigned long long)range->len,
            (unsigned long long)range->obj_offset, range->desc);
    }
}

static void ub_h_help(void)
{
    OG_LOG_RUN_INF("[UB-FAULT-HARNESS] commands: info | arm-raw <node> <off> <len> | arm-node <node> | "
        "arm-meta|arm-page|arm-lock <node> <set> <slot> <count> | arm-scn|arm-flush <node> | "
        "arm-hot <node> <slot> <count> | arm-scope <node> <set> <slot> <count> | arm-guard-depth <0..8> | "
        "disarm <idx> | disarm-all | quit");
}

static void ub_h_exec(char *line)
{
    char *cursor = line;
    char *cmd = ub_h_next_token(&cursor);
    uint64 v[4];
    const char *desc;

    if (cmd == NULL || cmd[0] == '#') {
        return;
    }
    if (strcmp(cmd, "info") == 0) {
        ub_h_info();
        return;
    }
    if (strcmp(cmd, "help") == 0) {
        ub_h_help();
        return;
    }
    if (strcmp(cmd, "quit") == 0) {
        OG_LOG_RUN_WAR("[UB-FAULT-HARNESS] quit requested");
        g_ub_harness_stop = OG_TRUE;
        return;
    }
    if (strcmp(cmd, "disarm-all") == 0) {
        ub_h_disarm_all();
        return;
    }
    if (strcmp(cmd, "disarm") == 0) {
        if (!ub_h_parse_u64(ub_h_next_token(&cursor), &v[0]) || v[0] >= UB_HARNESS_MAX_RANGES) {
            OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] usage: disarm <index>");
            return;
        }
        (void)ub_h_disarm((uint32)v[0]);
        return;
    }
    if (strcmp(cmd, "arm-node") == 0) {
        if (!ub_h_parse_u64(ub_h_next_token(&cursor), &v[0]) || ub_h_node_ok(v[0]) == OG_FALSE) {
            OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] usage: arm-node <node>");
            return;
        }
        ub_h_arm((uint32)v[0], (uintptr_t)ub_h_sga()->remote_buf_addr[v[0]],
            ub_h_sga()->remote_total_pool_size, "whole pool");
        return;
    }
    if (strcmp(cmd, "arm-raw") == 0) {
        if (!ub_h_parse_u64(ub_h_next_token(&cursor), &v[0]) ||
            !ub_h_parse_u64(ub_h_next_token(&cursor), &v[1]) ||
            !ub_h_parse_u64(ub_h_next_token(&cursor), &v[2]) ||
            ub_h_node_ok(v[0]) == OG_FALSE) {
            OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] usage: arm-raw <node> <offset> <len> [desc]");
            return;
        }
        desc = ub_h_rest(cursor);
        ub_h_arm((uint32)v[0], (uintptr_t)ub_h_sga()->remote_buf_addr[v[0]] + v[1], v[2],
            desc[0] != '\0' ? desc : "raw");
        return;
    }
    if (strcmp(cmd, "arm-scn") == 0 || strcmp(cmd, "arm-flush") == 0) {
        if (!ub_h_parse_u64(ub_h_next_token(&cursor), &v[0])) {
            OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] usage: %s <node>", cmd);
            return;
        }
        if (strcmp(cmd, "arm-scn") == 0) {
            ub_h_arm_scn((uint32)v[0]);
        } else {
            ub_h_arm_flush_lsn((uint32)v[0]);
        }
        return;
    }
    if (strcmp(cmd, "arm-guard-depth") == 0) {
        if (!ub_h_parse_u64(ub_h_next_token(&cursor), &v[0]) || v[0] > CM_UB_GUARD_MAX_DEPTH) {
            OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] usage: arm-guard-depth <0..%d> (0 disables)",
                CM_UB_GUARD_MAX_DEPTH);
            return;
        }
        g_cm_ub_test_guard_cap = (int32_t)v[0];
        OG_LOG_RUN_WAR("[UB-FAULT-HARNESS] guard depth cap=%u (0 disabled, max %d)",
            (uint32)v[0], CM_UB_GUARD_MAX_DEPTH);
        return;
    }
    if (strcmp(cmd, "arm-meta") == 0 || strcmp(cmd, "arm-page") == 0 || strcmp(cmd, "arm-lock") == 0 ||
        strcmp(cmd, "arm-scope") == 0) {
        if (!ub_h_parse_u64(ub_h_next_token(&cursor), &v[0]) ||
            !ub_h_parse_u64(ub_h_next_token(&cursor), &v[1]) ||
            !ub_h_parse_u64(ub_h_next_token(&cursor), &v[2]) ||
            !ub_h_parse_u64(ub_h_next_token(&cursor), &v[3])) {
            OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] usage: %s <node> <set> <slot> <count> [desc]", cmd);
            return;
        }
        desc = ub_h_rest(cursor);
        if (strcmp(cmd, "arm-meta") == 0) {
            ub_h_arm_meta((uint32)v[0], (uint32)v[1], (uint32)v[2], (uint32)v[3],
                desc[0] != '\0' ? desc : "meta");
        } else if (strcmp(cmd, "arm-page") == 0 || strcmp(cmd, "arm-scope") == 0) {
            ub_h_arm_page((uint32)v[0], (uint32)v[1], (uint32)v[2], (uint32)v[3],
                desc[0] != '\0' ? desc : (strcmp(cmd, "arm-scope") == 0 ? "scope" : "page"));
        } else {
            ub_h_arm_lock((uint32)v[0], (uint32)v[1], (uint32)v[2], (uint32)v[3],
                desc[0] != '\0' ? desc : "lock");
        }
        return;
    }
    if (strcmp(cmd, "arm-hot") == 0) {
        if (!ub_h_parse_u64(ub_h_next_token(&cursor), &v[0]) ||
            !ub_h_parse_u64(ub_h_next_token(&cursor), &v[1]) ||
            !ub_h_parse_u64(ub_h_next_token(&cursor), &v[2])) {
            OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] usage: arm-hot <node> <slot> <count> [desc]");
            return;
        }
        desc = ub_h_rest(cursor);
        ub_h_arm_hot((uint32)v[0], (uint32)v[1], (uint32)v[2], desc[0] != '\0' ? desc : "txn_hot");
        return;
    }
    OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] unknown command '%s' (try help)", cmd);
}

static void ub_h_poll(void)
{
    struct stat st;
    char line[UB_HARNESS_LINE];

    if (stat(g_ub_harness_cmd, &st) != 0) {
        if (g_ub_harness_fp != NULL) {
            (void)fclose(g_ub_harness_fp);
            g_ub_harness_fp = NULL;
        }
        return;
    }
    if (g_ub_harness_fp == NULL || st.st_ino != g_ub_harness_ino || st.st_dev != g_ub_harness_dev) {
        if (g_ub_harness_fp != NULL) {
            (void)fclose(g_ub_harness_fp);
        }
        g_ub_harness_fp = fopen(g_ub_harness_cmd, "r");
        if (g_ub_harness_fp == NULL) {
            return;
        }
        g_ub_harness_dev = st.st_dev;
        g_ub_harness_ino = st.st_ino;
        /* Commands are a runtime channel: never replay what was appended for a
         * previous incarnation.  Otherwise a crash restart would re-arm the
         * last test's fault before the DB is even up.  Append to the file to
         * issue a command. */
        if (st.st_size > 0 && fseek(g_ub_harness_fp, 0, SEEK_END) == 0) {
            OG_LOG_RUN_INF("[UB-FAULT-HARNESS] skipping %llu bytes of pre-existing commands in %s",
                (unsigned long long)st.st_size, g_ub_harness_cmd);
        }
    }

    /* stdio caches EOF; without clearerr an appended command would never be
     * seen once a poll has read to end of file. */
    clearerr(g_ub_harness_fp);
    while (fgets(line, sizeof(line), g_ub_harness_fp) != NULL) {
        size_t len = strlen(line);
        if (len > 0 && line[len - 1] != '\n' && feof(g_ub_harness_fp) == 0) {
            int ch;
            while ((ch = fgetc(g_ub_harness_fp)) != EOF && ch != '\n') {
            }
            OG_LOG_RUN_WAR("[UB-FAULT-HARNESS] command line too long, ignored");
            continue;
        }
        ub_h_exec(line);
        if (g_ub_harness_stop == OG_TRUE) {
            break;
        }
    }
    /* The operator may truncate the file; restart from the beginning. */
    if (feof(g_ub_harness_fp) != 0 && ftell(g_ub_harness_fp) > (long)st.st_size) {
        rewind(g_ub_harness_fp);
    }
}

static void *ub_h_thread(void *arg)
{
    struct timespec ts = { 0, UB_HARNESS_POLL_NS };

    (void)arg;
    while (g_ub_harness_stop == OG_FALSE) {
        ub_h_poll();
        (void)nanosleep(&ts, NULL);
    }
    if (g_ub_harness_fp != NULL) {
        (void)fclose(g_ub_harness_fp);
        g_ub_harness_fp = NULL;
    }
    return NULL;
}

void dtc_ub_fault_harness_start(void)
{
    const char *path;
    pthread_t tid;

    /* Fault injection belongs to the process-crash recovery feature. */
    if (SECUREC_LIKELY(!dtc_ub_gbp_rc_enabled())) {
        return;
    }
    path = getenv(UB_HARNESS_CMD_ENV);
    if (g_ub_harness_started == OG_TRUE || path == NULL || path[0] == '\0') {
        return;
    }
    if (strlen(path) >= sizeof(g_ub_harness_cmd)) {
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] %s too long, harness disabled", UB_HARNESS_CMD_ENV);
        return;
    }
    (void)strcpy_s(g_ub_harness_cmd, sizeof(g_ub_harness_cmd), path);
    g_ub_harness_started = OG_TRUE;
    if (pthread_create(&tid, NULL, ub_h_thread, NULL) != 0) {
        g_ub_harness_started = OG_FALSE;
        OG_LOG_RUN_ERR("[UB-FAULT-HARNESS] cannot start command thread, harness disabled");
        return;
    }
    (void)pthread_detach(tid);
    OG_LOG_RUN_WAR("[UB-FAULT-HARNESS] enabled, command file %s "
        "(test-only persistent UB fault injection)", g_ub_harness_cmd);
}
