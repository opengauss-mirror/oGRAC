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
 * CMS SCAN Listener: bind only on held SCAN VIP(s), redirect only.
 * Protocol (line-based):
 *   GET ogdb\n               -> REDIRECT <ip> <port>\n | ERROR ...
 *     (service name fixed to ogdb; other names still accepted if registered)
 *   REG <svc> <inst> <ip> <port> <sessions> <resp_ms> <tps>\n
 *   UNREG <svc> <inst>\n     -> OK\n
 *   LIST\n                   -> multi-line registry dump (metrics)
 *
 * CLB_GOAL (via SCAN_CLB_MODE):
 *   LONG (default) -> min(sessions)
 *   SHORT          -> min(resp_ms), fallback sessions if resp_ms==0
 *   THROUGHPUT     -> min(1e6/(tps+1))  i.e. prefer higher tps
 *   RR             -> round-robin
 * ------------------------------------------------------------------------- */
#include "cms_log_module.h"
#include "cms_scan_listener.h"
#include "cms_instance.h"
#include "cms_param.h"
#include "cms_gcc.h"
#include "cms_stat.h"
#include "cms_vip.h"
#include "cms_interface.h"
#include "cms_log.h"
#include "cm_thread.h"
#include "cm_sync.h"
#include "cm_file.h"
#include "cm_date.h"
#include "securec.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef enum en_cms_scan_clb {
    CMS_SCAN_CLB_LONG = 0,       /* Default: session count */
    CMS_SCAN_CLB_SHORT = 1,      /* response-time */
    CMS_SCAN_CLB_THROUGHPUT = 2, /* prefer higher tps */
    CMS_SCAN_CLB_RR = 3
} cms_scan_clb_t;

typedef struct st_cms_scan_endpoint {
    char service[CMS_SCAN_NAME_LEN];
    char instance[CMS_SCAN_NAME_LEN];
    char ip[CMS_SCAN_IP_LEN];
    uint16 port;
    uint32 sessions;   /* LONG metric */
    uint32 resp_ms;    /* SHORT metric (avg exec ms) */
    uint32 tps;        /* throughput hint */
    uint32 load;       /* selected metric snapshot for share% */
    bool32 used;
    time_t last_reg;
    uint64 redirect_count;
} cms_scan_endpoint_t;

typedef struct st_cms_scan_bind {
    char ip[CMS_SCAN_IP_LEN];
    int sock;
    bool32 active;
} cms_scan_bind_t;

typedef struct st_cms_scan_job {
    int fd;
    char peer_ip[CMS_SCAN_IP_LEN];
} cms_scan_job_t;

/* Node VIP landing map: REDIRECT only when run_node == home (fail-fast on drift). */
typedef struct st_cms_scan_node_vip {
    char ip[CMS_SCAN_IP_LEN];
    char res_name[CMS_NAME_BUFFER_SIZE];
} cms_scan_node_vip_t;

typedef struct st_cms_scan_ctx {
    bool32 enable;
    uint16 port;
    thread_t mgr_thread;
    thread_t workers[CMS_SCAN_MAX_WORKERS];
    uint32 worker_n;
    thread_lock_t lock;
    thread_lock_t q_lock;
    cm_event_t q_event;
    cms_scan_job_t queue[CMS_SCAN_QUEUE_DEPTH];
    uint32 q_head;
    uint32 q_tail;
    uint32 q_count;
    volatile uint32 busy_workers;
    cms_scan_endpoint_t eps[CMS_SCAN_MAX_SERVICES];
    cms_scan_bind_t binds[CMS_SCAN_MAX_VIPS];
    char scan_vips[CMS_SCAN_MAX_VIPS][CMS_SCAN_IP_LEN];
    uint32 scan_vip_count;
    cms_scan_node_vip_t node_vips[CMS_MAX_NODE_COUNT];
    uint32 node_vip_count;
    volatile bool32 refresh_req;
    volatile bool32 workers_started;
    cms_scan_clb_t clb_mode;
    uint32 ep_ttl_sec;
    uint32 rr_cursor;
    uint64 redirect_total;
    uint64 stale_evict_total;
    uint64 queue_drop_total;
} cms_scan_ctx_t;

static cms_scan_ctx_t g_scan;

static status_t cms_scan_set_nonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return OG_ERROR;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

/* Prevent ogracd/scripts forked from CMS from inheriting SCAN listen fds
 * (SO_REUSEADDR + missing CLOEXEC -> ogracd steals VIP:port, F1 probe dies). */
static status_t cms_scan_set_cloexec(int fd)
{
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags < 0) {
        return OG_ERROR;
    }
    if (fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static int cms_scan_listen_on(const char *ip, uint16 port)
{
    int sock;
    struct sockaddr_in addr;
    int on = 1;

#if defined(SOCK_CLOEXEC)
    sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
    sock = socket(AF_INET, SOCK_STREAM, 0);
#endif
    if (sock < 0) {
        CMS_LOG_ERR("scan listen socket failed errno=%d", errno);
        return -1;
    }
    (void)cms_scan_set_cloexec(sock);
    (void)setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (memset_s(&addr, sizeof(addr), 0, sizeof(addr)) != EOK) {
        close(sock);
        return -1;
    }
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        CMS_LOG_ERR("scan listen bad ip %s", ip);
        close(sock);
        return -1;
    }
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        CMS_LOG_WAR("scan bind %s:%u failed errno=%d (vip may not be local yet)", ip, (uint32)port, errno);
        close(sock);
        return -1;
    }
    if (listen(sock, 512) != 0) {
        CMS_LOG_ERR("scan listen failed errno=%d", errno);
        close(sock);
        return -1;
    }
    (void)cms_scan_set_nonblock(sock);
    (void)cms_scan_set_cloexec(sock);
    CMS_LOG_INF("SCAN listener bound on %s:%u fd=%d", ip, (uint32)port, sock);
    return sock;
}

static void cms_scan_close_bind(cms_scan_bind_t *b)
{
    if (b->sock >= 0) {
        close(b->sock);
        b->sock = -1;
    }
    b->active = OG_FALSE;
}

static bool32 cms_scan_local_holds_ip(const char *ip)
{
    cms_res_t res;
    char name[CMS_NAME_BUFFER_SIZE];
    uint32 i;

    for (i = 0; i < g_scan.scan_vip_count; i++) {
        if (cm_strcmpi(g_scan.scan_vips[i], ip) != 0) {
            continue;
        }
        if (sprintf_s(name, sizeof(name), "scanvip%u", i) < 0) {
            return OG_FALSE;
        }
        if (cms_get_res_by_name(name, &res) != OG_SUCCESS) {
            return OG_FALSE;
        }
        if (!cms_res_is_scanvip_res(&res)) {
            return OG_FALSE;
        }
        return (res.run_node == g_cms_param->node_id);
    }
    return OG_FALSE;
}

/*
 * Node VIP drift policy: non-home holder does not listen on that VIP.
 * SCAN must not REDIRECT clients to a drifted Node VIP.
 * Non-Node-VIP landings (plain host IP) remain eligible.
 */
static bool32 cms_scan_landing_redirectable(const char *ip)
{
    uint32 i;
    cms_res_t res;

    if (ip == NULL || ip[0] == '\0') {
        return OG_FALSE;
    }
    for (i = 0; i < g_scan.node_vip_count; i++) {
        if (cm_strcmpi(g_scan.node_vips[i].ip, ip) != 0) {
            continue;
        }
        if (cms_get_res_by_name(g_scan.node_vips[i].res_name, &res) != OG_SUCCESS ||
            !cms_res_is_vip_res(&res)) {
            return OG_FALSE;
        }
        if (res.home_node >= CMS_MAX_NODE_COUNT ||
            res.run_node == CMS_RES_INVALID_NODE_ID ||
            res.run_node != res.home_node) {
            CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "SCAN skip drifted Node VIP landing=%s res=%s run=%u home=%u",
                ip, res.name, res.run_node, res.home_node);
            return OG_FALSE;
        }
        return OG_TRUE;
    }
    return OG_TRUE;
}

static void cms_scan_load_node_vip_map(void)
{
    char path[CMS_FILE_NAME_BUFFER_SIZE];
    char line[512];
    char vip_map[512] = {0};
    FILE *fp;
    char *tok;
    char *save = NULL;

    g_scan.node_vip_count = 0;
    if (g_cms_param == NULL) {
        return;
    }
    if (sprintf_s(path, sizeof(path), "%s/cfg/vip.conf", g_cms_param->cms_home) < 0) {
        return;
    }
    fp = fopen(path, "r");
    if (fp == NULL) {
        return;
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
        return;
    }
    tok = strtok_s(vip_map, ",", &save);
    while (tok != NULL && g_scan.node_vip_count < CMS_MAX_NODE_COUNT) {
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
        if (addr[0] == '\0') {
            tok = strtok_s(NULL, ",", &save);
            continue;
        }
        if (sprintf_s(g_scan.node_vips[g_scan.node_vip_count].res_name,
                sizeof(g_scan.node_vips[0].res_name), "vip%u", idx) < 0) {
            tok = strtok_s(NULL, ",", &save);
            continue;
        }
        if (strcpy_s(g_scan.node_vips[g_scan.node_vip_count].ip, CMS_SCAN_IP_LEN, addr) != EOK) {
            tok = strtok_s(NULL, ",", &save);
            continue;
        }
        g_scan.node_vip_count++;
        tok = strtok_s(NULL, ",", &save);
    }
}

/* Soft bounds (cms_param-style clamp/default; scan.conf does not hard-fail load). */
#define CMS_SCAN_TTL_MIN_SEC   3u
#define CMS_SCAN_TTL_MAX_SEC   3600u
#define CMS_SCAN_DEFAULT_TTL_SEC 5u
#define CMS_SCAN_PORT_MIN      1024u
#define CMS_SCAN_PORT_MAX      65535u
#define CMS_SCAN_MS_PER_SEC    1000u
#define CMS_SCAN_PROBE_TIMEOUT_US 300000

static void cms_scan_trim_token(const char *v, char *buf, size_t buf_size)
{
    size_t i = 0;

    if (buf == NULL || buf_size == 0) {
        return;
    }
    buf[0] = '\0';
    if (v == NULL) {
        return;
    }
    while (*v == ' ' || *v == '\t' || *v == '\r' || *v == '\n') {
        v++;
    }
    while (*v != '\0' && *v != ' ' && *v != '\t' && *v != '\r' && *v != '\n' && i + 1 < buf_size) {
        buf[i++] = *v++;
    }
    buf[i] = '\0';
}

/*
 * Same soft style as original: known tokens -> mode; LONG / CLB_LONG / unknown -> LONG.
 * Trim so " RR " still matches (align F4 token trim).
 */
static cms_scan_clb_t cms_scan_parse_clb(const char *v)
{
    char tok[32];

    cms_scan_trim_token(v, tok, sizeof(tok));
    if (tok[0] == '\0') {
        return CMS_SCAN_CLB_LONG;
    }
    if (cm_strcmpi(tok, "RR") == 0 || cm_strcmpi(tok, "CLB_RR") == 0) {
        return CMS_SCAN_CLB_RR;
    }
    if (cm_strcmpi(tok, "SHORT") == 0 || cm_strcmpi(tok, "CLB_SHORT") == 0 ||
        cm_strcmpi(tok, "SERVICE_TIME") == 0) {
        return CMS_SCAN_CLB_SHORT;
    }
    if (cm_strcmpi(tok, "THROUGHPUT") == 0 || cm_strcmpi(tok, "CLB_THROUGHPUT") == 0) {
        return CMS_SCAN_CLB_THROUGHPUT;
    }
    if (cm_strcmpi(tok, "LONG") == 0 || cm_strcmpi(tok, "CLB_LONG") == 0) {
        return CMS_SCAN_CLB_LONG;
    }
    CMS_LOG_WAR("scan.conf unknown SCAN_CLB_MODE=%s, fallback LONG", v);
    return CMS_SCAN_CLB_LONG;
}

static const char *cms_scan_clb_name(cms_scan_clb_t m)
{
    switch (m) {
        case CMS_SCAN_CLB_RR:
            return "RR";
        case CMS_SCAN_CLB_SHORT:
            return "SHORT";
        case CMS_SCAN_CLB_THROUGHPUT:
            return "THROUGHPUT";
        case CMS_SCAN_CLB_LONG:
        default:
            return "LONG";
    }
}

/* Lower is better for all modes used in least-metric selection. */
static uint32 cms_scan_metric_of(const cms_scan_endpoint_t *ep, cms_scan_clb_t mode)
{
    switch (mode) {
        case CMS_SCAN_CLB_SHORT:
            return (ep->resp_ms > 0) ? ep->resp_ms : ep->sessions;
        case CMS_SCAN_CLB_THROUGHPUT:
            return 1000000u / (ep->tps + 1u);
        case CMS_SCAN_CLB_LONG:
        case CMS_SCAN_CLB_RR:
        default:
            return ep->sessions;
    }
}

static void cms_scan_sync_binds(void)
{
    uint32 i;
    char want[CMS_SCAN_MAX_VIPS][CMS_SCAN_IP_LEN];
    uint32 want_n = 0;

    for (i = 0; i < g_scan.scan_vip_count; i++) {
        if (cms_scan_local_holds_ip(g_scan.scan_vips[i])) {
            (void)strcpy_s(want[want_n], CMS_SCAN_IP_LEN, g_scan.scan_vips[i]);
            want_n++;
        }
    }

    cm_thread_lock(&g_scan.lock);
    for (i = 0; i < CMS_SCAN_MAX_VIPS; i++) {
        uint32 j;
        bool32 keep = OG_FALSE;
        if (!g_scan.binds[i].active) {
            continue;
        }
        for (j = 0; j < want_n; j++) {
            if (cm_strcmpi(g_scan.binds[i].ip, want[j]) == 0) {
                keep = OG_TRUE;
                break;
            }
        }
        if (!keep) {
            CMS_LOG_INF("SCAN unbind %s", g_scan.binds[i].ip);
            cms_scan_close_bind(&g_scan.binds[i]);
        }
    }
    for (i = 0; i < want_n; i++) {
        uint32 j;
        bool32 found = OG_FALSE;
        int slot = -1;
        for (j = 0; j < CMS_SCAN_MAX_VIPS; j++) {
            if (g_scan.binds[j].active && cm_strcmpi(g_scan.binds[j].ip, want[i]) == 0) {
                found = OG_TRUE;
                break;
            }
            if (!g_scan.binds[j].active && slot < 0) {
                slot = (int)j;
            }
        }
        if (found || slot < 0) {
            continue;
        }
        {
            int sock = cms_scan_listen_on(want[i], g_scan.port);
            if (sock < 0) {
                continue;
            }
            (void)strcpy_s(g_scan.binds[slot].ip, CMS_SCAN_IP_LEN, want[i]);
            g_scan.binds[slot].sock = sock;
            g_scan.binds[slot].active = OG_TRUE;
        }
    }
    cm_thread_unlock(&g_scan.lock);
}

static status_t cms_scan_reply(int fd, const char *msg)
{
    size_t len = strlen(msg);
    ssize_t n = send(fd, msg, len, 0);
    return (n == (ssize_t)len) ? OG_SUCCESS : OG_ERROR;
}

static void cms_scan_evict_stale_locked(time_t now)
{
    uint32 i;
    for (i = 0; i < CMS_SCAN_MAX_SERVICES; i++) {
        if (!g_scan.eps[i].used) {
            continue;
        }
        if (g_scan.ep_ttl_sec > 0 && (now < g_scan.eps[i].last_reg ||
            (uint32)(now - g_scan.eps[i].last_reg) > g_scan.ep_ttl_sec)) {
            g_scan.eps[i].used = OG_FALSE;
            g_scan.stale_evict_total++;
        }
    }
}

static void cms_scan_handle_reg(char *args)
{
    char svc[CMS_SCAN_NAME_LEN] = {0};
    char inst[CMS_SCAN_NAME_LEN] = {0};
    char ip[CMS_SCAN_IP_LEN] = {0};
    uint32 port = 0;
    uint32 sessions = 0;
    uint32 resp_ms = 0;
    uint32 tps = 0;
    uint32 nfield;
    uint32 i;
    int slot = -1;

    /* REG svc inst ip port sessions resp_ms tps */
    nfield = (uint32)sscanf_s(args, "%63s %63s %63s %u %u %u %u",
        svc, (uint32)sizeof(svc), inst, (uint32)sizeof(inst),
        ip, (uint32)sizeof(ip), &port, &sessions, &resp_ms, &tps);
    if (nfield < 7) {
        return;
    }
    if (cm_strcmpi(ip, "127.0.0.1") == 0 || cm_strcmpi(ip, "0.0.0.0") == 0) {
        CMS_LOG_WAR("SCAN REG reject loopback landing svc=%s inst=%s", svc, inst);
        return;
    }
    /*
     * Drop drifted Node VIP registrations immediately so GET cannot pick them
     * while waiting for TTL eviction.
     */
    if (!cms_scan_landing_redirectable(ip)) {
        cm_thread_lock(&g_scan.lock);
        for (i = 0; i < CMS_SCAN_MAX_SERVICES; i++) {
            if (g_scan.eps[i].used &&
                cm_strcmpi(g_scan.eps[i].service, svc) == 0 &&
                cm_strcmpi(g_scan.eps[i].instance, inst) == 0) {
                g_scan.eps[i].used = OG_FALSE;
                break;
            }
        }
        cm_thread_unlock(&g_scan.lock);
        CMS_LOG_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "SCAN REG reject drifted Node VIP landing svc=%s inst=%s ip=%s", svc, inst, ip);
        return;
    }

    cm_thread_lock(&g_scan.lock);
    for (i = 0; i < CMS_SCAN_MAX_SERVICES; i++) {
        if (g_scan.eps[i].used &&
            cm_strcmpi(g_scan.eps[i].service, svc) == 0 &&
            cm_strcmpi(g_scan.eps[i].instance, inst) == 0) {
            slot = (int)i;
            break;
        }
        if (!g_scan.eps[i].used && slot < 0) {
            slot = (int)i;
        }
    }
    if (slot >= 0) {
        (void)strcpy_s(g_scan.eps[slot].service, sizeof(g_scan.eps[slot].service), svc);
        (void)strcpy_s(g_scan.eps[slot].instance, sizeof(g_scan.eps[slot].instance), inst);
        (void)strcpy_s(g_scan.eps[slot].ip, sizeof(g_scan.eps[slot].ip), ip);
        g_scan.eps[slot].port = (uint16)port;
        g_scan.eps[slot].sessions = sessions;
        g_scan.eps[slot].resp_ms = resp_ms;
        g_scan.eps[slot].tps = tps;
        g_scan.eps[slot].load = cms_scan_metric_of(&g_scan.eps[slot], g_scan.clb_mode);
        g_scan.eps[slot].used = OG_TRUE;
        g_scan.eps[slot].last_reg = time(NULL);
    }
    cm_thread_unlock(&g_scan.lock);
}

static void cms_scan_handle_unreg(char *args)
{
    char svc[CMS_SCAN_NAME_LEN] = {0};
    char inst[CMS_SCAN_NAME_LEN] = {0};
    uint32 i;

    if (sscanf_s(args, "%63s %63s", svc, (uint32)sizeof(svc), inst, (uint32)sizeof(inst)) < 2) {
        return;
    }
    cm_thread_lock(&g_scan.lock);
    for (i = 0; i < CMS_SCAN_MAX_SERVICES; i++) {
        if (g_scan.eps[i].used &&
            cm_strcmpi(g_scan.eps[i].service, svc) == 0 &&
            cm_strcmpi(g_scan.eps[i].instance, inst) == 0) {
            g_scan.eps[i].used = OG_FALSE;
            break;
        }
    }
    cm_thread_unlock(&g_scan.lock);
}

static status_t cms_scan_handle_get(char *args, char *out, uint32 out_len)
{
    char svc[CMS_SCAN_NAME_LEN] = {0};
    uint32 i;
    int candidates[CMS_SCAN_MAX_SERVICES];
    uint32 cand_n = 0;
    uint32 best_load = 0xFFFFFFFF;
    int best = -1;
    cms_scan_clb_t mode;
    time_t now = time(NULL);

    if (sscanf_s(args, "%63s", svc, (uint32)sizeof(svc)) < 1) {
        MEMS_RETURN_IFERR(strcpy_s(out, out_len, "ERROR bad_request\n"));
        return OG_ERROR;
    }
    mode = g_scan.clb_mode;

    cm_thread_lock(&g_scan.lock);
    cms_scan_evict_stale_locked(now);

    for (i = 0; i < CMS_SCAN_MAX_SERVICES; i++) {
        uint32 metric;
        if (!g_scan.eps[i].used) {
            continue;
        }
        if (cm_strcmpi(g_scan.eps[i].service, svc) != 0) {
            continue;
        }
        if (!cms_scan_landing_redirectable(g_scan.eps[i].ip)) {
            continue;
        }
        metric = cms_scan_metric_of(&g_scan.eps[i], mode);
        g_scan.eps[i].load = metric;
        candidates[cand_n++] = (int)i;
        if (metric < best_load) {
            best_load = metric;
        }
    }

    if (cand_n == 0) {
        cm_thread_unlock(&g_scan.lock);
        MEMS_RETURN_IFERR(strcpy_s(out, out_len, "ERROR no_service\n"));
        return OG_ERROR;
    }

    if (mode == CMS_SCAN_CLB_RR) {
        best = candidates[g_scan.rr_cursor % cand_n];
        g_scan.rr_cursor++;
    } else {
        /* LONG/SHORT/THROUGHPUT: least metric; ties rotate */
        int ties[CMS_SCAN_MAX_SERVICES];
        uint32 tie_n = 0;
        for (i = 0; i < cand_n; i++) {
            int idx = candidates[i];
            if (cms_scan_metric_of(&g_scan.eps[idx], mode) == best_load) {
                ties[tie_n++] = idx;
            }
        }
        if (tie_n == 0) {
            best = candidates[0];
        } else {
            best = ties[g_scan.rr_cursor % tie_n];
            g_scan.rr_cursor++;
        }
    }

    if (sprintf_s(out, out_len, "REDIRECT %s %u\n", g_scan.eps[best].ip, (uint32)g_scan.eps[best].port) < 0) {
        cm_thread_unlock(&g_scan.lock);
        return OG_ERROR;
    }
    g_scan.eps[best].redirect_count++;
    g_scan.redirect_total++;
    cm_thread_unlock(&g_scan.lock);
    return OG_SUCCESS;
}

static void cms_scan_handle_list(int cfd)
{
    /* Snapshot under lock, then send — avoid holding registry lock during I/O. */
    enum { LIST_BUF = 24576 };
    char *buf;
    uint32 off = 0;
    uint32 i;
    time_t now = time(NULL);
    uint32 inv_load_sum = 0;
    uint32 live = 0;
    int32 w;
    cms_scan_clb_t mode = g_scan.clb_mode;

    buf = (char *)malloc(LIST_BUF);
    if (buf == NULL) {
        (void)cms_scan_reply(cfd, "ERROR oom\n");
        return;
    }
    buf[0] = '\0';

    cm_thread_lock(&g_scan.lock);
    cms_scan_evict_stale_locked(now);
    w = sprintf_s(buf + off, LIST_BUF - off,
        "OK\nmeta clb=%s ttl_sec=%u redirect_total=%llu stale_evict=%llu "
        "workers=%u queue=%u drops=%llu\n",
        cms_scan_clb_name(mode), g_scan.ep_ttl_sec,
        (unsigned long long)g_scan.redirect_total,
        (unsigned long long)g_scan.stale_evict_total,
        g_scan.worker_n, g_scan.q_count,
        (unsigned long long)g_scan.queue_drop_total);
    if (w > 0) {
        off += (uint32)w;
    }

    for (i = 0; i < CMS_SCAN_MAX_SERVICES; i++) {
        uint32 metric;
        if (!g_scan.eps[i].used) {
            continue;
        }
        metric = cms_scan_metric_of(&g_scan.eps[i], mode);
        g_scan.eps[i].load = metric;
        live++;
        inv_load_sum += (metric == 0) ? 1000u : (1000u / (metric + 1));
    }
    for (i = 0; i < CMS_SCAN_MAX_SERVICES; i++) {
        uint32 age;
        uint32 share = 0;
        uint32 inv;
        uint32 metric;
        if (!g_scan.eps[i].used) {
            continue;
        }
        metric = cms_scan_metric_of(&g_scan.eps[i], mode);
        age = (now >= g_scan.eps[i].last_reg) ? (uint32)(now - g_scan.eps[i].last_reg) : 0;
        inv = (metric == 0) ? 1000u : (1000u / (metric + 1));
        if (inv_load_sum > 0) {
            share = (inv * 100u) / inv_load_sum;
        }
        if (off + 384 >= LIST_BUF) {
            break;
        }
        w = sprintf_s(buf + off, LIST_BUF - off,
            "ep svc=%s inst=%s ip=%s port=%u clb=%s sessions=%u resp_ms=%u tps=%u metric=%u "
            "age_sec=%u redirects=%llu share=%u%%\n",
            g_scan.eps[i].service, g_scan.eps[i].instance, g_scan.eps[i].ip,
            (uint32)g_scan.eps[i].port, cms_scan_clb_name(mode),
            g_scan.eps[i].sessions, g_scan.eps[i].resp_ms, g_scan.eps[i].tps, metric, age,
            (unsigned long long)g_scan.eps[i].redirect_count, share);
        if (w > 0) {
            off += (uint32)w;
        }
    }
    if (off + 64 < LIST_BUF) {
        w = sprintf_s(buf + off, LIST_BUF - off, "endpoints=%u\n", live);
        if (w > 0) {
            off += (uint32)w;
        }
    }
    cm_thread_unlock(&g_scan.lock);

    if (off > 0) {
        (void)send(cfd, buf, off, 0);
    }
    free(buf);
}

static void cms_scan_dump_registry_file(void)
{
    char path[CMS_FILE_NAME_BUFFER_SIZE];
    FILE *fp;
    uint32 i;
    time_t now = time(NULL);

    if (g_cms_param == NULL) {
        return;
    }
    if (sprintf_s(path, sizeof(path), "%s/log/scan_registry.stat", g_cms_param->cms_home) < 0) {
        return;
    }
    fp = fopen(path, "w");
    if (fp == NULL) {
        return;
    }
    cm_thread_lock(&g_scan.lock);
    cms_scan_evict_stale_locked(now);
    (void)fprintf(fp, "clb=%s ttl_sec=%u redirect_total=%llu stale_evict=%llu workers=%u\n",
        cms_scan_clb_name(g_scan.clb_mode), g_scan.ep_ttl_sec,
        (unsigned long long)g_scan.redirect_total,
        (unsigned long long)g_scan.stale_evict_total,
        g_scan.worker_n);
    for (i = 0; i < CMS_SCAN_MAX_SERVICES; i++) {
        uint32 age;
        uint32 metric;
        if (!g_scan.eps[i].used) {
            continue;
        }
        metric = cms_scan_metric_of(&g_scan.eps[i], g_scan.clb_mode);
        age = (now >= g_scan.eps[i].last_reg) ? (uint32)(now - g_scan.eps[i].last_reg) : 0;
        (void)fprintf(fp,
            "%s %s %s %u clb=%s sessions=%u resp_ms=%u tps=%u metric=%u age=%u redirects=%llu\n",
            g_scan.eps[i].service, g_scan.eps[i].instance, g_scan.eps[i].ip,
            (uint32)g_scan.eps[i].port, cms_scan_clb_name(g_scan.clb_mode),
            g_scan.eps[i].sessions, g_scan.eps[i].resp_ms, g_scan.eps[i].tps, metric, age,
            (unsigned long long)g_scan.eps[i].redirect_count);
    }
    cm_thread_unlock(&g_scan.lock);
    (void)fclose(fp);
}

static void cms_scan_serve_client(int cfd, const char *peer_ip)
{
    char buf[512] = {0};
    char out[256] = {0};
    ssize_t n;
    char *p;

    n = recv(cfd, buf, sizeof(buf) - 1, 0);
    if (n <= 0) {
        close(cfd);
        return;
    }
    buf[n] = '\0';
    p = buf;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (cm_strcmpni(p, "REG ", 4) == 0) {
        (void)peer_ip;
        cms_scan_handle_reg(p + 4);
        (void)cms_scan_reply(cfd, "OK\n");
    } else if (cm_strcmpni(p, "UNREG ", 6) == 0) {
        cms_scan_handle_unreg(p + 6);
        (void)cms_scan_reply(cfd, "OK\n");
    } else if (cm_strcmpni(p, "GET ", 4) == 0) {
        if (cms_scan_handle_get(p + 4, out, sizeof(out)) == OG_SUCCESS) {
            (void)cms_scan_reply(cfd, out);
        } else {
            (void)cms_scan_reply(cfd, out[0] ? out : "ERROR\n");
        }
    } else if (cm_strcmpni(p, "LIST", 4) == 0) {
        cms_scan_handle_list(cfd);
    } else {
        (void)cms_scan_reply(cfd, "ERROR unknown_cmd\n");
    }
    close(cfd);
}

static bool32 cms_scan_enqueue_job(int cfd, const char *peer_ip)
{
    bool32 ok = OG_FALSE;

    cm_thread_lock(&g_scan.q_lock);
    if (g_scan.q_count < CMS_SCAN_QUEUE_DEPTH) {
        cms_scan_job_t *job = &g_scan.queue[g_scan.q_tail];
        job->fd = cfd;
        (void)strcpy_s(job->peer_ip, sizeof(job->peer_ip), peer_ip != NULL ? peer_ip : "");
        g_scan.q_tail = (g_scan.q_tail + 1) % CMS_SCAN_QUEUE_DEPTH;
        g_scan.q_count++;
        ok = OG_TRUE;
    }
    cm_thread_unlock(&g_scan.q_lock);
    if (ok) {
        cm_event_notify(&g_scan.q_event);
    }
    return ok;
}

static bool32 cms_scan_dequeue_job(cms_scan_job_t *job)
{
    bool32 ok = OG_FALSE;

    cm_thread_lock(&g_scan.q_lock);
    if (g_scan.q_count > 0) {
        *job = g_scan.queue[g_scan.q_head];
        g_scan.q_head = (g_scan.q_head + 1) % CMS_SCAN_QUEUE_DEPTH;
        g_scan.q_count--;
        ok = OG_TRUE;
    }
    cm_thread_unlock(&g_scan.q_lock);
    return ok;
}

static void cms_scan_worker_entry(thread_t *thread)
{
    cms_scan_job_t job;

    cm_set_thread_name("scan_worker");
    while (!thread->closed) {
        if (!cms_scan_dequeue_job(&job)) {
            (void)cm_event_timedwait(&g_scan.q_event, 100);
            continue;
        }
        g_scan.busy_workers++;
        cms_scan_serve_client(job.fd, job.peer_ip);
        if (g_scan.busy_workers > 0) {
            g_scan.busy_workers--;
        }
    }
}

static void cms_scan_accept_once(void)
{
    uint32 i;
    fd_set rfds;
    struct timeval tv;
    int maxfd = -1;
    int socks[CMS_SCAN_MAX_VIPS];
    uint32 n = 0;

    FD_ZERO(&rfds);
    cm_thread_lock(&g_scan.lock);
    for (i = 0; i < CMS_SCAN_MAX_VIPS; i++) {
        if (!g_scan.binds[i].active || g_scan.binds[i].sock < 0) {
            continue;
        }
        socks[n++] = g_scan.binds[i].sock;
        FD_SET(g_scan.binds[i].sock, &rfds);
        if (g_scan.binds[i].sock > maxfd) {
            maxfd = g_scan.binds[i].sock;
        }
    }
    cm_thread_unlock(&g_scan.lock);

    if (maxfd < 0) {
        cm_sleep(200);
        return;
    }
    tv.tv_sec = 0;
    tv.tv_usec = 200000;
    if (select(maxfd + 1, &rfds, NULL, NULL, &tv) <= 0) {
        return;
    }
    for (i = 0; i < n; i++) {
        if (!FD_ISSET(socks[i], &rfds)) {
            continue;
        }
        /* Drain ready listen socket; workers handle protocol concurrently. */
        for (;;) {
            struct sockaddr_in peer;
            socklen_t plen = sizeof(peer);
            char peer_ip[CMS_SCAN_IP_LEN] = {0};
            int cfd = accept(socks[i], (struct sockaddr *)&peer, &plen);
            if (cfd < 0) {
                break;
            }
            (void)inet_ntop(AF_INET, &peer.sin_addr, peer_ip, sizeof(peer_ip));
            if (!cms_scan_enqueue_job(cfd, peer_ip)) {
                g_scan.queue_drop_total++;
                close(cfd);
            }
        }
    }
}

static status_t cms_scan_load_conf(bool32 verbose);

/* Close all listen sockets so sync_binds rebinds (e.g. after SCAN_PORT change). */
static void cms_scan_close_all_binds(void)
{
    uint32 i;

    cm_thread_lock(&g_scan.lock);
    for (i = 0; i < CMS_SCAN_MAX_VIPS; i++) {
        if (g_scan.binds[i].active) {
            cms_scan_close_bind(&g_scan.binds[i]);
        }
    }
    cm_thread_unlock(&g_scan.lock);
}

/*
 * Re-read scan.conf into runtime, then rebind if needed.
 * Used when SCAN VIP start/stop or check asks for a refresh.
 */
static void cms_scan_reload_conf_and_sync(void)
{
    uint16 old_port = g_scan.port;
    bool32 old_enable = g_scan.enable;
    cms_scan_clb_t old_clb = g_scan.clb_mode;
    uint32 old_ttl = g_scan.ep_ttl_sec;
    uint32 old_vip_n = g_scan.scan_vip_count;
    bool32 changed;

    (void)cms_scan_load_conf(OG_FALSE);
    changed = (g_scan.port != old_port || g_scan.enable != old_enable ||
        g_scan.clb_mode != old_clb || g_scan.ep_ttl_sec != old_ttl ||
        g_scan.scan_vip_count != old_vip_n);
    if (changed) {
        CMS_LOG_INF("SCAN conf hot-reloaded enable=%u port=%u clb=%s ttl=%u vip_count=%u",
            (uint32)g_scan.enable, (uint32)g_scan.port, cms_scan_clb_name(g_scan.clb_mode),
            g_scan.ep_ttl_sec, g_scan.scan_vip_count);
    }
    if (g_scan.port != old_port || (!old_enable && g_scan.enable)) {
        cms_scan_close_all_binds();
    }
    cms_scan_sync_binds();
}

static void cms_scan_mgr_entry(thread_t *thread)
{
    static uint32 tick = 0;

    cm_set_thread_name("scan_accept");
    while (!thread->closed) {
        if (g_scan.refresh_req) {
            g_scan.refresh_req = OG_FALSE;
            cms_scan_reload_conf_and_sync();
        } else {
            if ((tick++ % 25) == 0) {
                cms_scan_sync_binds();
            }
            if ((tick % 50) == 0) {
                cms_scan_dump_registry_file();
            }
        }
        cms_scan_accept_once();
    }
}

static void cms_scan_drain_queue(void)
{
    cms_scan_job_t job;
    while (cms_scan_dequeue_job(&job)) {
        close(job.fd);
    }
}

static status_t cms_scan_start_workers(void)
{
    uint32 i;

    if (g_scan.workers_started) {
        return OG_SUCCESS;
    }
    if (g_scan.worker_n == 0 || g_scan.worker_n > CMS_SCAN_MAX_WORKERS) {
        g_scan.worker_n = CMS_SCAN_DEFAULT_WORKERS;
    }
    if (cm_event_init(&g_scan.q_event) != 0) {
        CMS_LOG_ERR("SCAN worker event init failed");
        return OG_ERROR;
    }
    cm_init_thread_lock(&g_scan.q_lock);
    g_scan.q_head = 0;
    g_scan.q_tail = 0;
    g_scan.q_count = 0;
    for (i = 0; i < g_scan.worker_n; i++) {
        if (cm_create_thread(cms_scan_worker_entry, OG_DFLT_THREAD_STACK_SIZE, NULL, &g_scan.workers[i]) !=
            OG_SUCCESS) {
            CMS_LOG_ERR("create SCAN worker[%u] failed", i);
            g_scan.worker_n = i;
            break;
        }
    }
    if (g_scan.worker_n == 0) {
        cm_event_destory(&g_scan.q_event);
        return OG_ERROR;
    }
    g_scan.workers_started = OG_TRUE;
    CMS_LOG_INF("SCAN listener workers started n=%u queue_depth=%u", g_scan.worker_n, CMS_SCAN_QUEUE_DEPTH);
    return OG_SUCCESS;
}

static void cms_scan_stop_workers(void)
{
    uint32 i;

    if (!g_scan.workers_started) {
        return;
    }
    for (i = 0; i < g_scan.worker_n; i++) {
        g_scan.workers[i].closed = OG_TRUE;
    }
    for (i = 0; i < g_scan.worker_n; i++) {
        cm_event_notify(&g_scan.q_event);
    }
    for (i = 0; i < g_scan.worker_n; i++) {
        cm_close_thread(&g_scan.workers[i]);
    }
    cms_scan_drain_queue();
    cm_event_destory(&g_scan.q_event);
    g_scan.workers_started = OG_FALSE;
    g_scan.busy_workers = 0;
}

static void cms_scan_reset_conf_defaults(void)
{
    g_scan.enable = OG_FALSE;
    g_scan.port = CMS_SCAN_DEFAULT_PORT;
    g_scan.scan_vip_count = 0;
    g_scan.node_vip_count = 0;
    g_scan.clb_mode = CMS_SCAN_CLB_LONG;
    g_scan.ep_ttl_sec = CMS_SCAN_DEFAULT_TTL_SEC;
    g_scan.worker_n = CMS_SCAN_DEFAULT_WORKERS;
    cms_scan_load_node_vip_map();
}

static void cms_scan_apply_port(const char *v)
{
    int p = atoi(v);

    /* Soft like cms _LOG_LEVEL: atoi + out-of-range -> default. */
    if (p < (int)CMS_SCAN_PORT_MIN || p > (int)CMS_SCAN_PORT_MAX) {
        CMS_LOG_WAR("scan.conf SCAN_PORT=%s out of [%u,%u], fallback %u",
            v, CMS_SCAN_PORT_MIN, CMS_SCAN_PORT_MAX, (uint32)CMS_SCAN_DEFAULT_PORT);
        g_scan.port = CMS_SCAN_DEFAULT_PORT;
        return;
    }
    g_scan.port = (uint16)p;
}

static void cms_scan_apply_ttl(const char *k, const char *v)
{
    int ttl_i = atoi(v);
    uint32 ttl;

    /* Original: atoi + min clamp 3; also soft-clamp max. */
    if (ttl_i < 0) {
        ttl_i = 0;
    }
    ttl = (uint32)ttl_i;
    if (cm_strcmpi(k, "SCAN_EP_TTL_MS") == 0) {
        ttl = (ttl + CMS_SCAN_MS_PER_SEC - 1) / CMS_SCAN_MS_PER_SEC;
    }
    if (ttl < CMS_SCAN_TTL_MIN_SEC) {
        ttl = CMS_SCAN_TTL_MIN_SEC;
    }
    if (ttl > CMS_SCAN_TTL_MAX_SEC) {
        CMS_LOG_WAR("scan.conf %s=%s clamped to %u", k, v, CMS_SCAN_TTL_MAX_SEC);
        ttl = CMS_SCAN_TTL_MAX_SEC;
    }
    g_scan.ep_ttl_sec = ttl;
}

static status_t cms_scan_apply_vip_map(const char *v)
{
    char *tok;
    char *save = NULL;
    char tmp[512];
    char ip_tok[CMS_SCAN_IP_LEN];

    if (strcpy_s(tmp, sizeof(tmp), v) != EOK) {
        return OG_ERROR;
    }
    g_scan.scan_vip_count = 0;
    tok = strtok_s(tmp, ",;", &save);
    while (tok != NULL && g_scan.scan_vip_count < CMS_SCAN_MAX_VIPS) {
        char *colon = strchr(tok, ':');
        const char *ip = (colon != NULL) ? (colon + 1) : tok;

        cms_scan_trim_token(ip, ip_tok, sizeof(ip_tok));
        if (ip_tok[0] != '\0') {
            if (strcpy_s(g_scan.scan_vips[g_scan.scan_vip_count], CMS_SCAN_IP_LEN, ip_tok) != EOK) {
                return OG_ERROR;
            }
            g_scan.scan_vip_count++;
        }
        tok = strtok_s(NULL, ",;", &save);
    }
    return OG_SUCCESS;
}

static status_t cms_scan_apply_conf_kv(const char *k, const char *v)
{
    if (cm_strcmpi(k, "ENABLE_SCAN") == 0) {
        char etok[32];
        cms_scan_trim_token(v, etok, sizeof(etok));
        g_scan.enable = (cm_strcmpi(etok, "true") == 0 || cm_strcmpi(etok, "1") == 0 ||
            cm_strcmpi(etok, "on") == 0 || cm_strcmpi(etok, "yes") == 0);
        return OG_SUCCESS;
    }
    if (cm_strcmpi(k, "SCAN_PORT") == 0) {
        cms_scan_apply_port(v);
        return OG_SUCCESS;
    }
    if (cm_strcmpi(k, "SCAN_CLB_MODE") == 0 || cm_strcmpi(k, "CLB_MODE") == 0) {
        g_scan.clb_mode = cms_scan_parse_clb(v);
        return OG_SUCCESS;
    }
    if (cm_strcmpi(k, "SCAN_EP_TTL_SEC") == 0 || cm_strcmpi(k, "SCAN_EP_TTL_MS") == 0) {
        cms_scan_apply_ttl(k, v);
        return OG_SUCCESS;
    }
    if (cm_strcmpi(k, "SCAN_VIP_MAP") == 0 || cm_strcmpi(k, "SCAN_VIPS") == 0) {
        return cms_scan_apply_vip_map(v);
    }
    /* SCAN_REG_ALLOW / SCAN_WORKER_N / SERVICE_CLB_* ignored (removed). */
    return OG_SUCCESS;
}

static status_t cms_scan_load_conf(bool32 verbose)
{
    char path[CMS_FILE_NAME_BUFFER_SIZE];
    char line[256];
    FILE *fp;
    errno_t err;
    status_t ret = OG_SUCCESS;

    cms_scan_reset_conf_defaults();

    err = sprintf_s(path, sizeof(path), "%s/cfg/scan.conf", g_cms_param->cms_home);
    if (err == -1) {
        return OG_ERROR;
    }
    if (!cm_file_exist(path)) {
        if (verbose) {
            CMS_LOG_INF("scan.conf not found, SCAN listener disabled");
        }
        return OG_SUCCESS;
    }
    fp = fopen(path, "r");
    if (fp == NULL) {
        CMS_LOG_WAR("open scan.conf failed");
        return OG_SUCCESS;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *eq;
        char *nl = strchr(line, '\n');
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
        ret = cms_scan_apply_conf_kv(line, eq + 1);
        if (ret != OG_SUCCESS) {
            break;
        }
    }
    (void)fclose(fp);
    if (ret != OG_SUCCESS) {
        return ret;
    }
    g_scan.worker_n = CMS_SCAN_DEFAULT_WORKERS;
    if (verbose) {
        CMS_LOG_INF("SCAN conf loaded enable=%u port=%u vip_count=%u node_vip=%u clb=%s ttl=%u workers=%u(fixed)",
            (uint32)g_scan.enable, (uint32)g_scan.port, g_scan.scan_vip_count, g_scan.node_vip_count,
            cms_scan_clb_name(g_scan.clb_mode), g_scan.ep_ttl_sec, g_scan.worker_n);
    }
    return OG_SUCCESS;
}

status_t cms_scan_listener_init(void)
{
    uint32 i;
    MEMS_RETURN_IFERR(memset_s(&g_scan, sizeof(g_scan), 0, sizeof(g_scan)));
    for (i = 0; i < CMS_SCAN_MAX_VIPS; i++) {
        g_scan.binds[i].sock = -1;
    }
    cm_init_thread_lock(&g_scan.lock);
    return cms_scan_load_conf(OG_TRUE);
}

status_t cms_scan_listener_start(void)
{
    if (!g_scan.enable || g_scan.scan_vip_count == 0) {
        return OG_SUCCESS;
    }
    g_scan.refresh_req = OG_TRUE;
    if (cms_scan_start_workers() != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (cm_create_thread(cms_scan_mgr_entry, OG_DFLT_THREAD_STACK_SIZE, NULL, &g_scan.mgr_thread) != OG_SUCCESS) {
        CMS_LOG_ERR("create SCAN accept thread failed");
        cms_scan_stop_workers();
        return OG_ERROR;
    }
    CMS_LOG_INF("SCAN listener accept+workers started (workers=%u)", g_scan.worker_n);
    return OG_SUCCESS;
}

void cms_scan_listener_stop(void)
{
    uint32 i;
    if (!g_scan.enable) {
        return;
    }
    cm_close_thread(&g_scan.mgr_thread);
    cms_scan_stop_workers();
    cm_thread_lock(&g_scan.lock);
    for (i = 0; i < CMS_SCAN_MAX_VIPS; i++) {
        cms_scan_close_bind(&g_scan.binds[i]);
    }
    cm_thread_unlock(&g_scan.lock);
}

void cms_scan_listener_refresh(void)
{
    g_scan.refresh_req = OG_TRUE;
}

static bool32 cms_scan_listener_ip_bound(const char *ip)
{
    uint32 i;
    bool32 bound = OG_FALSE;

    cm_thread_lock(&g_scan.lock);
    for (i = 0; i < CMS_SCAN_MAX_VIPS; i++) {
        if (g_scan.binds[i].active && g_scan.binds[i].sock >= 0 &&
            cm_strcmpi(g_scan.binds[i].ip, ip) == 0) {
            bound = OG_TRUE;
            break;
        }
    }
    cm_thread_unlock(&g_scan.lock);
    return bound;
}

status_t cms_scan_listener_wait_unbound(const char *ip, uint32 timeout_ms)
{
    uint64 begin;
    uint32 wait_ms = (timeout_ms == 0) ? 3000 : timeout_ms;

    if (!g_scan.enable || ip == NULL || ip[0] == '\0') {
        return OG_SUCCESS;
    }

    begin = cm_now();
    for (;;) {
        if (!cms_scan_listener_ip_bound(ip)) {
            return OG_SUCCESS;
        }
        /* Manager closes the socket on its own thread; ask it to sync again. */
        g_scan.refresh_req = OG_TRUE;
        if ((cm_now() - begin) > (uint64)wait_ms * MICROSECS_PER_MILLISEC) {
            CMS_LOG_ERR("SCAN listener still bound after stop, vip=%s timeout_ms=%u", ip, wait_ms);
            return OG_ERROR;
        }
        cm_sleep(20);
    }
}

/* Short GET probe: prove the peer speaks SCAN (not a bare ogracd on same port). */
static bool32 cms_scan_probe_get(const char *ip, uint16 port)
{
    int sock = -1;
    struct sockaddr_in addr;
    struct timeval tv;
    fd_set wfds;
    fd_set rfds;
    int so_err = 0;
    socklen_t so_len = sizeof(so_err);
    char req[] = "GET ogdb\n";
    char buf[128];
    ssize_t n;
    int flags;

    if (ip == NULL || ip[0] == '\0' || port == 0) {
        return OG_FALSE;
    }
#if defined(SOCK_CLOEXEC)
    sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
    sock = socket(AF_INET, SOCK_STREAM, 0);
#endif
    if (sock < 0) {
        return OG_FALSE;
    }
    if (sock >= FD_SETSIZE) {
        close(sock);
        return OG_FALSE;
    }
    (void)cms_scan_set_cloexec(sock);
    flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(sock);
        return OG_FALSE;
    }
    if (memset_s(&addr, sizeof(addr), 0, sizeof(addr)) != EOK) {
        close(sock);
        return OG_FALSE;
    }
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        close(sock);
        return OG_FALSE;
    }
    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0 && errno != EINPROGRESS) {
        close(sock);
        return OG_FALSE;
    }
    FD_ZERO(&wfds);
    FD_SET(sock, &wfds);
    tv.tv_sec = 0;
    tv.tv_usec = CMS_SCAN_PROBE_TIMEOUT_US;
    if (select(sock + 1, NULL, &wfds, NULL, &tv) <= 0) {
        close(sock);
        return OG_FALSE;
    }
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
        close(sock);
        return OG_FALSE;
    }
    if (send(sock, req, sizeof(req) - 1, 0) != (ssize_t)(sizeof(req) - 1)) {
        close(sock);
        return OG_FALSE;
    }
    FD_ZERO(&rfds);
    FD_SET(sock, &rfds);
    tv.tv_sec = 0;
    tv.tv_usec = CMS_SCAN_PROBE_TIMEOUT_US;
    if (select(sock + 1, &rfds, NULL, NULL, &tv) <= 0) {
        close(sock);
        return OG_FALSE;
    }
    n = recv(sock, buf, sizeof(buf) - 1, 0);
    close(sock);
    if (n <= 0) {
        return OG_FALSE;
    }
    buf[n] = '\0';
    /* REDIRECT... or ERROR... both prove SCAN listener, not a DB handshake. */
    if (cm_strcmpni(buf, "REDIRECT", 8) == 0 || cm_strcmpni(buf, "ERROR", 5) == 0) {
        return OG_TRUE;
    }
    return OG_FALSE;
}

bool32 cms_scan_listener_ip_ready(const char *ip)
{
    bool32 bound = OG_FALSE;
    uint16 port = 0;
    uint32 i;

    if (ip == NULL || ip[0] == '\0') {
        return OG_FALSE;
    }
    /* SCAN not enabled: VIP check falls back to address only. */
    if (!g_scan.enable) {
        return OG_TRUE;
    }

    cm_thread_lock(&g_scan.lock);
    port = g_scan.port;
    for (i = 0; i < CMS_SCAN_MAX_VIPS; i++) {
        if (g_scan.binds[i].active && g_scan.binds[i].sock >= 0 &&
            cm_strcmpi(g_scan.binds[i].ip, ip) == 0) {
            bound = OG_TRUE;
            break;
        }
    }
    cm_thread_unlock(&g_scan.lock);

    if (!bound) {
        /* Ask mgr to retry bind; caller will mark check fail until ready. */
        g_scan.refresh_req = OG_TRUE;
        return OG_FALSE;
    }
    if (port == 0) {
        port = CMS_SCAN_DEFAULT_PORT;
    }
    if (!cms_scan_probe_get(ip, port)) {
        CMS_LOG_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "SCAN probe failed on %s:%u (bound but not answering GET)", ip, (uint32)port);
        g_scan.refresh_req = OG_TRUE;
        return OG_FALSE;
    }
    return OG_TRUE;
}
