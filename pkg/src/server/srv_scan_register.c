/* -------------------------------------------------------------------------
 * Copyright (c) 2026 Huawei Technologies Co., Ltd.
 * oGRAC is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 * -------------------------------------------------------------------------
 *
 * Periodic REG to SCAN listeners listed in REMOTE_LISTENER.
 * Format REMOTE_LISTENER: "scan_vip1:port,scan_vip2:port" (not 127.0.0.1)
 *
 * Protocol (load balancing metrics, P0):
 *   REG <svc> <inst> <ip> <port> <sessions> <resp_ms> <tps>\n
 *
 * Metric meaning (Listener selects by CLB_GOAL):
 *   LONG  -> sessions          (CLB_GOAL=LONG default)
 *   SHORT -> resp_ms           (avg SQL exec time over interval; fallback sessions)
 *   THROUGHPUT -> inverse tps  (Listener side; we still report tps)
 * ------------------------------------------------------------------------- */
#include "srv_module.h"
#include "srv_scan_register.h"
#include "srv_instance.h"
#include "srv_param.h"
#include "cs_listener.h"
#include "cm_thread.h"
#include "cm_log.h"
#include "cm_atomic.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#define SRV_SCAN_MAX_TARGETS 8
#define SRV_SCAN_MAX_SERVICES 8
#define SRV_SCAN_IP_LEN 64
#define SRV_SCAN_NAME_LEN 64
/* Fixed REG heartbeat period (not configurable). */
#define SRV_SCAN_REG_INTERVAL_MS 1000

typedef struct st_srv_scan_target {
    char ip[SRV_SCAN_IP_LEN];
    uint16 port;
} srv_scan_target_t;

typedef struct st_srv_scan_metrics {
    uint32 sessions;
    uint32 resp_ms;
    uint32 tps;
    uint32 busy;
} srv_scan_metrics_t;

typedef struct st_srv_scan_reg {
    bool32 enable;
    thread_t thread;
    srv_scan_target_t targets[SRV_SCAN_MAX_TARGETS];
    uint32 target_count;
    char services[SRV_SCAN_MAX_SERVICES][SRV_SCAN_NAME_LEN];
    uint32 service_count;
    char instance[SRV_SCAN_NAME_LEN];
    char local_ip[SRV_SCAN_IP_LEN];
    uint16 local_port;
    bool32 landing_is_node_vip; /* local_ip came from VIP_MAP; must be on-host to REG */
    bool32 suppressed;          /* Node VIP missing locally; UNREG until it returns */
    uint32 fail_streak;
    uint32 ok_total;
    uint32 fail_total;
    /* delta base for SHORT/THROUGHPUT metrics published to Listener */
    uint64 prev_exec_count;
    uint64 prev_exec_time;
    bool32 have_prev_stat;
} srv_scan_reg_t;

static srv_scan_reg_t g_scan_reg;

static void srv_scan_unreg_all(void);

static status_t srv_scan_send_line(const char *ip, uint16 port, const char *msg)
{
#ifndef WIN32
    int sock;
    struct sockaddr_in addr;
    ssize_t n;
    char buf[128];
    struct timeval tv;

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        return OG_ERROR;
    }
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    MEMS_RETURN_IFERR(memset_s(&addr, sizeof(addr), 0, sizeof(addr)));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        close(sock);
        return OG_ERROR;
    }
    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sock);
        return OG_ERROR;
    }
    n = send(sock, msg, (int)strlen(msg), 0);
    if (n <= 0) {
        close(sock);
        return OG_ERROR;
    }
    (void)recv(sock, buf, sizeof(buf) - 1, 0);
    close(sock);
    return OG_SUCCESS;
#else
    return OG_ERROR;
#endif
}

static void srv_scan_parse_targets(const char *value)
{
    char tmp[512];
    char *tok;
    char *save = NULL;

    g_scan_reg.target_count = 0;
    if (value == NULL || value[0] == '\0') {
        return;
    }
    if (strcpy_s(tmp, sizeof(tmp), value) != EOK) {
        return;
    }
    tok = strtok_s(tmp, ",;", &save);
    while (tok != NULL && g_scan_reg.target_count < SRV_SCAN_MAX_TARGETS) {
        char *colon = strrchr(tok, ':');
        uint16 port = 1611;
        if (colon != NULL) {
            *colon = '\0';
            port = (uint16)atoi(colon + 1);
        }
        while (*tok == ' ') {
            tok++;
        }
        if (tok[0] != '\0' && cm_strcmpi(tok, "127.0.0.1") != 0) {
            (void)strcpy_s(g_scan_reg.targets[g_scan_reg.target_count].ip, SRV_SCAN_IP_LEN, tok);
            g_scan_reg.targets[g_scan_reg.target_count].port = port;
            g_scan_reg.target_count++;
        }
        tok = strtok_s(NULL, ",;", &save);
    }
}

/* SCAN GET/REG service name is fixed (not configurable). */
static void srv_scan_init_services(void)
{
    g_scan_reg.service_count = 1;
    (void)strcpy_s(g_scan_reg.services[0], SRV_SCAN_NAME_LEN, "ogdb");
}

static bool32 srv_scan_host_is_loopback(const char *h)
{
    return (h == NULL || h[0] == '\0' || cm_strcmpi(h, "127.0.0.1") == 0 ||
        cm_strcmpi(h, "0.0.0.0") == 0 || cm_strcmpi(h, "::1") == 0);
}

static uint32 srv_scan_local_node_id(void)
{
    const char *nid = srv_get_param("INSTANCE_ID");
    if (nid == NULL || nid[0] == '\0') {
        nid = srv_get_param("NODE_ID");
    }
    if (nid == NULL || nid[0] == '\0') {
        return 0;
    }
    return (uint32)atoi(nid);
}

/* Prefer Node VIP from $CMS_HOME/cfg/vip.conf VIP_MAP[<INSTANCE_ID>]. */
static bool32 srv_scan_pick_from_vip_conf(char *ip, uint32 ip_len)
{
    const char *cms_home;
    char path[512];
    char line[256];
    FILE *fp;
    uint32 node_id = srv_scan_local_node_id();
    char vip_map[512] = {0};
    char *tok;
    char *save = NULL;

    cms_home = getenv("CMS_HOME");
    if (cms_home == NULL || cms_home[0] == '\0') {
        return OG_FALSE;
    }
    if (sprintf_s(path, sizeof(path), "%s/cfg/vip.conf", cms_home) < 0) {
        return OG_FALSE;
    }
    fp = fopen(path, "r");
    if (fp == NULL) {
        return OG_FALSE;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *nl = strchr(line, '\n');
        char *eq;
        if (nl != NULL) {
            *nl = '\0';
        }
        if (line[0] == '#' || line[0] == '\0') {
            continue;
        }
        eq = strchr(line, '=');
        if (eq == NULL) {
            continue;
        }
        *eq = '\0';
        if (cm_strcmpi(line, "VIP_MAP") == 0) {
            (void)strcpy_s(vip_map, sizeof(vip_map), eq + 1);
            break;
        }
    }
    (void)fclose(fp);
    if (vip_map[0] == '\0') {
        return OG_FALSE;
    }
    tok = strtok_s(vip_map, ",", &save);
    while (tok != NULL) {
        char *colon = strchr(tok, ':');
        uint32 idx;
        const char *addr;
        while (*tok == ' ') {
            tok++;
        }
        if (colon == NULL) {
            tok = strtok_s(NULL, ",", &save);
            continue;
        }
        *colon = '\0';
        idx = (uint32)atoi(tok);
        addr = colon + 1;
        while (*addr == ' ') {
            addr++;
        }
        if (idx == node_id && !srv_scan_host_is_loopback(addr)) {
            (void)strcpy_s(ip, ip_len, addr);
            return OG_TRUE;
        }
        tok = strtok_s(NULL, ",", &save);
    }
    return OG_FALSE;
}

static bool32 srv_scan_ip_on_host(const char *ip)
{
#ifndef WIN32
    char cmd[256];
    int rc;

    if (ip == NULL || ip[0] == '\0') {
        return OG_FALSE;
    }
    if (sprintf_s(cmd, sizeof(cmd),
            "ip -4 -o addr show to %s/32 2>/dev/null | grep -q \" %s/\"", ip, ip) < 0) {
        return OG_FALSE;
    }
    rc = system(cmd);
    if (rc == -1) {
        return OG_FALSE;
    }
    return (WIFEXITED(rc) && WEXITSTATUS(rc) == 0) ? OG_TRUE : OG_FALSE;
#else
    (void)ip;
    return OG_TRUE;
#endif
}

static void srv_scan_pick_local_endpoint(void)
{
    uint32 i;
    char vip_ip[SRV_SCAN_IP_LEN] = {0};

    g_scan_reg.local_port = g_instance->lsnr.tcp_service.port;
    (void)strcpy_s(g_scan_reg.local_ip, sizeof(g_scan_reg.local_ip), "127.0.0.1");
    g_scan_reg.landing_is_node_vip = OG_FALSE;

    /* 1) Node VIP from CMS vip.conf VIP_MAP (no LOCAL_LISTENER knl param). */
    if (srv_scan_pick_from_vip_conf(vip_ip, sizeof(vip_ip))) {
        (void)strcpy_s(g_scan_reg.local_ip, sizeof(g_scan_reg.local_ip), vip_ip);
        g_scan_reg.landing_is_node_vip = OG_TRUE;
        return;
    }

    /* 2) Fallback: first non-loopback LSNR_ADDR host. */
    for (i = 0; i < OG_MAX_LSNR_HOST_COUNT; i++) {
        const char *h = g_instance->lsnr.tcp_service.host[i];
        if (h == NULL || h[0] == '\0') {
            break;
        }
        if (srv_scan_host_is_loopback(h)) {
            continue;
        }
        (void)strcpy_s(g_scan_reg.local_ip, sizeof(g_scan_reg.local_ip), h);
        return;
    }
}

static void srv_scan_compute_metrics(srv_scan_metrics_t *out)
{
    int64 sessions;
    uint32 sess_u;
    uint32 busy = 0;
    uint64 exec_count;
    uint64 exec_time;
    uint32 resp_ms = 0;
    uint32 tps = 0;

    sessions = cm_atomic_get(&g_instance->session_pool.service_count);
    if (sessions < 0) {
        sessions = 0;
    }
    sess_u = (uint32)sessions;

    if (g_instance->session_pool.expanded_max_sessions > 0) {
        busy = (sess_u * 100) / g_instance->session_pool.expanded_max_sessions;
        if (busy > 99) {
            busy = 99;
        }
    }

    exec_count = g_instance->sql.stat.exec_count;
    exec_time = g_instance->sql.stat.exec_time; /* microseconds */

    if (g_scan_reg.have_prev_stat) {
        uint64 d_exec = (exec_count >= g_scan_reg.prev_exec_count) ?
            (exec_count - g_scan_reg.prev_exec_count) : 0;
        uint64 d_time = (exec_time >= g_scan_reg.prev_exec_time) ?
            (exec_time - g_scan_reg.prev_exec_time) : 0;
        if (d_exec > 0) {
            /* avg us -> ms, clamp */
            uint64 avg_us = d_time / d_exec;
            resp_ms = (uint32)((avg_us + 999) / 1000);
            if (resp_ms == 0 && avg_us > 0) {
                resp_ms = 1;
            }
        }
        /* approximate executions per second over the fixed REG interval */
        tps = (uint32)((d_exec * 1000ull) / (uint64)SRV_SCAN_REG_INTERVAL_MS);
    }
    g_scan_reg.prev_exec_count = exec_count;
    g_scan_reg.prev_exec_time = exec_time;
    g_scan_reg.have_prev_stat = OG_TRUE;

    out->sessions = sess_u;
    out->resp_ms = resp_ms;
    out->tps = tps;
    out->busy = busy;
}

static void srv_scan_reg_once(void)
{
    char msg[320];
    uint32 i;
    uint32 s;
    srv_scan_metrics_t m;
    uint32 ok = 0;
    uint32 fail = 0;

    /* Refresh landing each cycle so VIP drift/failback is noticed promptly. */
    srv_scan_pick_local_endpoint();
    if (srv_scan_host_is_loopback(g_scan_reg.local_ip)) {
        return;
    }

    /*
     * Node VIP missing locally (drifted off home): stop advertising so SCAN
     * cannot REDIRECT clients to a non-listening VIP address.
     */
    if (g_scan_reg.landing_is_node_vip && !srv_scan_ip_on_host(g_scan_reg.local_ip)) {
        if (!g_scan_reg.suppressed) {
            srv_scan_unreg_all();
            g_scan_reg.suppressed = OG_TRUE;
            OG_LOG_RUN_WAR(
                "SCAN REG suppressed: Node VIP %s not on local host (likely drifted)",
                g_scan_reg.local_ip);
        }
        return;
    }
    if (g_scan_reg.suppressed) {
        OG_LOG_RUN_INF("SCAN REG resumed: Node VIP %s present again", g_scan_reg.local_ip);
        g_scan_reg.suppressed = OG_FALSE;
    }

    srv_scan_compute_metrics(&m);

    for (s = 0; s < g_scan_reg.service_count; s++) {
        /* Publish sessions/resp_ms/tps; Listener picks by SCAN_CLB_MODE */
        if (sprintf_s(msg, sizeof(msg), "REG %s %s %s %u %u %u %u\n",
                g_scan_reg.services[s], g_scan_reg.instance, g_scan_reg.local_ip,
                (uint32)g_scan_reg.local_port, m.sessions, m.resp_ms, m.tps) <= 0) {
            continue;
        }
        for (i = 0; i < g_scan_reg.target_count; i++) {
            if (srv_scan_send_line(g_scan_reg.targets[i].ip, g_scan_reg.targets[i].port, msg) == OG_SUCCESS) {
                ok++;
            } else {
                fail++;
            }
        }
    }

    g_scan_reg.ok_total += ok;
    g_scan_reg.fail_total += fail;
    if (fail > 0 && ok == 0) {
        g_scan_reg.fail_streak++;
        if (g_scan_reg.fail_streak == 1 || (g_scan_reg.fail_streak % 10) == 0) {
            OG_LOG_RUN_WAR(
                "SCAN REG all targets failed streak=%u local=%s:%u sessions=%u resp_ms=%u tps=%u",
                g_scan_reg.fail_streak, g_scan_reg.local_ip, (uint32)g_scan_reg.local_port,
                m.sessions, m.resp_ms, m.tps);
        }
    } else {
        if (g_scan_reg.fail_streak > 0) {
            OG_LOG_RUN_INF("SCAN REG recovered after streak=%u ok=%u", g_scan_reg.fail_streak, ok);
        }
        g_scan_reg.fail_streak = 0;
    }
}

static void srv_scan_unreg_all(void)
{
    char msg[256];
    uint32 i;
    uint32 s;

    for (s = 0; s < g_scan_reg.service_count; s++) {
        if (sprintf_s(msg, sizeof(msg), "UNREG %s %s\n",
                g_scan_reg.services[s], g_scan_reg.instance) <= 0) {
            continue;
        }
        for (i = 0; i < g_scan_reg.target_count; i++) {
            (void)srv_scan_send_line(g_scan_reg.targets[i].ip, g_scan_reg.targets[i].port, msg);
        }
    }
}

static void srv_scan_reg_entry(thread_t *thread)
{
    while (!thread->closed) {
        srv_scan_reg_once();
        cm_sleep(SRV_SCAN_REG_INTERVAL_MS);
    }
    srv_scan_unreg_all();
}

status_t srv_scan_register_start(void)
{
    const char *remote;
    char inst[SRV_SCAN_NAME_LEN];
    uint32 node_id = 0;

    MEMS_RETURN_IFERR(memset_s(&g_scan_reg, sizeof(g_scan_reg), 0, sizeof(g_scan_reg)));
    remote = srv_get_param("REMOTE_LISTENER");
    if (remote == NULL || remote[0] == '\0' || cm_strcmpi(remote, "NULL") == 0) {
        return OG_SUCCESS;
    }
    srv_scan_parse_targets(remote);
    if (g_scan_reg.target_count == 0) {
        return OG_SUCCESS;
    }

    srv_scan_init_services();

    /* CLB selection is on Listener (scan.conf SCAN_CLB_MODE); REG only publishes metrics. */
    srv_scan_pick_local_endpoint();
    node_id = srv_scan_local_node_id();
    if (sprintf_s(inst, sizeof(inst), "inst_%u_%s", node_id, g_scan_reg.local_ip) < 0) {
        (void)strcpy_s(inst, sizeof(inst), "inst0");
    }
    (void)strcpy_s(g_scan_reg.instance, sizeof(g_scan_reg.instance), inst);

    g_scan_reg.enable = OG_TRUE;
    if (cm_create_thread(srv_scan_reg_entry, 0, NULL, &g_scan_reg.thread) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("create SCAN register thread failed");
        return OG_ERROR;
    }
    OG_LOG_RUN_INF(
        "SCAN register started targets=%u services=%u local=%s:%u interval_ms=%u(fixed) "
        "(publishes sessions/resp_ms/tps; Listener SCAN_CLB_MODE selects)",
        g_scan_reg.target_count, g_scan_reg.service_count, g_scan_reg.local_ip,
        (uint32)g_scan_reg.local_port, (uint32)SRV_SCAN_REG_INTERVAL_MS);
    return OG_SUCCESS;
}

void srv_scan_register_stop(void)
{
    if (!g_scan_reg.enable) {
        return;
    }
    cm_close_thread(&g_scan_reg.thread);
    g_scan_reg.enable = OG_FALSE;
}
