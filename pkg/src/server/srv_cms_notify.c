/* -------------------------------------------------------------------------
 * Copyright (c) 2026 Huawei Technologies Co.,Ltd.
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
 * srv_cms_notify.c
 *
 * IDENTIFICATION
 * src/server/srv_cms_notify.c
 *
 * -------------------------------------------------------------------------
 */

#include "srv_module.h"
#include "srv_cms_notify.h"
#include "srv_instance.h"
#include "rc_reform.h"
#include "cs_protocol.h"
#include "cs_packet.h"
#include "cs_pipe.h"
#include "cm_log.h"
#include "cm_date.h"

static spinlock_t g_jdbc_cms_lock = 0;
static cms_res_status_list_t g_jdbc_cms_stat;
static bool32 g_jdbc_cms_valid = OG_FALSE;
/* last notified cluster status version, for duplicate suppression */
static uint64 g_jdbc_cms_last_version = 0;
/* content of the last status actually broadcast, for content-based duplicate suppression */
static cms_res_status_list_t g_jdbc_cms_last_stat;
static bool32 g_jdbc_cms_ever_broadcast = OG_FALSE;
/*
 * generation of the content last broadcast, bumped on every broadcast of new
 * content; starts at 1 so that a fresh session (gen 0) never looks up to date
 */
static uint64 g_jdbc_cms_broadcast_gen = 1;

/* per-instance db listener endpoint, published so every node can resolve
 * inst_id -> (host, port) for the JDBC fault-node matching */
typedef struct st_rc_inst_lsnr {
    uint8  inst_id;
    uint16 port;
    char   host[CM_MAX_IP_LEN];
} rc_inst_lsnr_t;

typedef struct st_rc_inst_lsnr_list {
    uint32 count;
    rc_inst_lsnr_t items[OG_MAX_INSTANCES];
} rc_inst_lsnr_list_t;

/* cluster-wide inst_id -> listener endpoint map, refreshed on each CMS notify */
static rc_inst_lsnr_list_t g_jdbc_cms_lsnr;

static uint32 srv_cms_map_status(const cms_res_status_t *res)
{
    /* a node is serviceable only when CMS reports ONLINE and reform has JOINED it */
    if (res->stat == CMS_RES_ONLINE && res->work_stat == RC_JOINED) {
        return SRV_CMS_ST_ONLINE;
    }
    if (res->stat == CMS_RES_OFFLINE) {
        return SRV_CMS_ST_OFFLINE;
    }
    if (res->stat == CMS_RES_ONLINE) {
        /* ONLINE but still JOINING/LEAVING during reform: not yet serviceable */
        return SRV_CMS_ST_OFFLINE;
    }
    return SRV_CMS_ST_DOWN;
}

static const char *srv_cms_status_reason(const cms_res_status_t *res)
{
    if (res->stat == CMS_RES_ONLINE && res->work_stat == RC_JOINED) {
        return "cms online";
    }
    if (res->stat == CMS_RES_ONLINE) {
        if (res->work_stat == RC_LEAVING) {
            return "cms leaving";
        }
        if (res->work_stat == RC_LEFT) {
            return "cms left";
        }
        return "cms joining";
    }
    if (res->stat == CMS_RES_OFFLINE) {
        return "cms offline";
    }
    return "cms unknown";
}

static status_t srv_cms_put_padded_str(cs_packet_t *pack, const char *str)
{
    uint32 len = (str == NULL) ? 0 : (uint32)strlen(str);
    OG_RETURN_IFERR(cs_put_int32(pack, len));
    if (len == 0) {
        return OG_SUCCESS;
    }
    return cs_put_data(pack, str, len);
}

static status_t srv_cms_put_event(cs_packet_t *pack, uint32 event_type, uint32 status, uint32 port,
    uint32 inst_id, const char *host, const char *reason, uint64 event_time_ms)
{
    OG_RETURN_IFERR(cs_put_int32(pack, event_type));
    OG_RETURN_IFERR(cs_put_int32(pack, status));
    OG_RETURN_IFERR(cs_put_int32(pack, port));
    OG_RETURN_IFERR(cs_put_int32(pack, inst_id));
    OG_RETURN_IFERR(srv_cms_put_padded_str(pack, host));
    OG_RETURN_IFERR(srv_cms_put_padded_str(pack, reason));
    return cs_put_int64(pack, event_time_ms);
}

/*
 * Compare two cluster status lists by content. inst_list is unordered, so
 * entries are matched by node_id, which is unique and preserved even for
 * OFFLINE nodes (where inst_id is reported as 0xff). Only fields serialized
 * into the notify packet (stat, work_stat, node_ip, inst_id, inst_count) take
 * part in the comparison; session_id and hb_time may change on every heartbeat
 * and must be ignored.
 */
static bool32 srv_cms_stat_same(const cms_res_status_list_t *a, const cms_res_status_list_t *b)
{
    uint32 i;
    uint32 j;
    uint32 count_a = a->inst_count;
    uint32 count_b = b->inst_count;
    const cms_res_status_t *res_a = NULL;
    const cms_res_status_t *res_b = NULL;

    if (count_a > OG_MAX_INSTANCES) {
        count_a = OG_MAX_INSTANCES;
    }
    if (count_b > OG_MAX_INSTANCES) {
        count_b = OG_MAX_INSTANCES;
    }
    if (count_a != count_b) {
        OG_LOG_RUN_INF("[CMS-JDBC] cluster status content differs: inst_count %u vs %u", count_a, count_b);
        return OG_FALSE;
    }
    for (i = 0; i < count_a; i++) {
        res_a = &a->inst_list[i];
        res_b = NULL;
        for (j = 0; j < count_b; j++) {
            if (b->inst_list[j].node_id == res_a->node_id) {
                res_b = &b->inst_list[j];
                break;
            }
        }
        if (res_b == NULL) {
            OG_LOG_RUN_INF("[CMS-JDBC] cluster status content differs: node %u absent from last broadcast",
                (uint32)res_a->node_id);
            return OG_FALSE;
        }
        if (res_a->stat != res_b->stat) {
            OG_LOG_RUN_INF("[CMS-JDBC] cluster status content differs: node %u stat %d vs %d",
                (uint32)res_a->node_id, (int32)res_a->stat, (int32)res_b->stat);
            return OG_FALSE;
        }
        if (res_a->work_stat != res_b->work_stat) {
            OG_LOG_RUN_INF("[CMS-JDBC] cluster status content differs: node %u work_stat %u vs %u",
                (uint32)res_a->node_id, (uint32)res_a->work_stat, (uint32)res_b->work_stat);
            return OG_FALSE;
        }
        if (res_a->inst_id != res_b->inst_id) {
            OG_LOG_RUN_INF("[CMS-JDBC] cluster status content differs: node %u inst_id %u vs %u",
                (uint32)res_a->node_id, (uint32)res_a->inst_id, (uint32)res_b->inst_id);
            return OG_FALSE;
        }
        if (strncmp(res_a->node_ip, res_b->node_ip, CM_MAX_IP_LEN) != 0) {
            OG_LOG_RUN_INF("[CMS-JDBC] cluster status content differs: node %u node_ip %s vs %s",
                (uint32)res_a->node_id, res_a->node_ip, res_b->node_ip);
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

static bool32 srv_cms_cluster_has_online(const cms_res_status_list_t *stat)
{
    uint8 i;
    for (i = 0; i < stat->inst_count && i < OG_MAX_INSTANCES; i++) {
        if (stat->inst_list[i].stat == CMS_RES_ONLINE && stat->inst_list[i].work_stat == RC_JOINED) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

#define SRV_CMS_LSNR_PUBLISH_MAX_RETRY 128

static const rc_inst_lsnr_t *srv_cms_find_lsnr(const rc_inst_lsnr_list_t *lsnr, uint8 inst_id)
{
    uint32 i;
    uint32 count;

    if (lsnr == NULL) {
        return NULL;
    }
    count = lsnr->count;
    if (count > OG_MAX_INSTANCES) {
        count = OG_MAX_INSTANCES;
    }
    for (i = 0; i < count; i++) {
        if (lsnr->items[i].inst_id == inst_id) {
            return &lsnr->items[i];
        }
    }
    return NULL;
}

/*
 * Publish this instance's db listener endpoint (LSNR_ADDR/LSNR_PORT) into the
 * cluster-wide CMS res_data slot so that every node can resolve inst_id ->
 * host:port for the JDBC fault-node matching. The slot is a single shared
 * value, so publishing merges this node's entry into the current map and writes
 * it back guarded by the slot version; on a version conflict the map is re-read
 * and the merge retried. LSNR is static per instance, so this runs once at
 * startup.
 */
static status_t srv_cms_publish_lsnr(void)
{
    rc_inst_lsnr_list_t lsnr_list;
    uint32 size = 0;
    uint64 version;
    uint32 retry = 0;
    uint8 i;
    bool32 found;
    errno_t err;

    if (g_instance == NULL || g_rc_ctx == NULL || !g_rc_ctx->started) {
        return OG_ERROR;
    }

    while (retry++ < SRV_CMS_LSNR_PUBLISH_MAX_RETRY) {
        err = memset_s(&lsnr_list, sizeof(lsnr_list), 0, sizeof(lsnr_list));
        if (err != EOK) {
            return OG_ERROR;
        }

        if (cms_get_res_data_new(RC_CMS_INST_LSNR, (char *)&lsnr_list, sizeof(lsnr_list), &size, &version)
            != OG_SUCCESS) {
            /* slot not initialized yet (or a transient read failure): treat it as
             * an empty map and require the slot to still be uninitialized below */
            version = 0;
            lsnr_list.count = 0;
        }
        if (lsnr_list.count > OG_MAX_INSTANCES) {
            lsnr_list.count = OG_MAX_INSTANCES;
        }

        found = OG_FALSE;
        for (i = 0; i < lsnr_list.count; i++) {
            if (lsnr_list.items[i].inst_id == g_rc_ctx->self_id) {
                found = OG_TRUE;
                break;
            }
        }
        if (!found) {
            if (lsnr_list.count >= OG_MAX_INSTANCES) {
                OG_LOG_RUN_WAR("[CMS-JDBC] lsnr slot is full, skip publishing inst %u listener",
                    (uint32)g_rc_ctx->self_id);
                return OG_ERROR;
            }
            i = lsnr_list.count;
            lsnr_list.items[i].inst_id = g_rc_ctx->self_id;
            lsnr_list.count++;
        }

        lsnr_list.items[i].port = g_instance->lsnr.tcp_service.port;
        err = strcpy_s(lsnr_list.items[i].host, CM_MAX_IP_LEN, g_instance->lsnr.tcp_service.host[0]);
        if (err != EOK) {
            return OG_ERROR;
        }

        if (cms_set_res_data_new(RC_CMS_INST_LSNR, (char *)&lsnr_list, sizeof(lsnr_list), version) == OG_SUCCESS) {
            return OG_SUCCESS;
        }
        /* another node merged concurrently: re-read the map and retry */
    }

    OG_LOG_RUN_WAR("[CMS-JDBC] publish inst %u listener failed after %u retries",
        (uint32)g_rc_ctx->self_id, (uint32)SRV_CMS_LSNR_PUBLISH_MAX_RETRY);
    return OG_ERROR;
}

/*
 * Refresh the cached listener map from the shared slot. Best-effort: on failure
 * the caller's buffer is left unchanged so the previous (or empty) map is used.
 */
static void srv_cms_refresh_lsnr(rc_inst_lsnr_list_t *lsnr)
{
    rc_inst_lsnr_list_t map;
    uint32 size = 0;
    errno_t err;

    err = memset_s(&map, sizeof(map), 0, sizeof(map));
    if (err != EOK) {
        return;
    }
    if (cms_get_res_data(RC_CMS_INST_LSNR, (char *)&map, sizeof(map), &size) != OG_SUCCESS) {
        return;
    }
    *lsnr = map;
}

static status_t srv_cms_build_packet(cs_packet_t *pack, session_t *session, const cms_res_status_list_t *stat,
    const rc_inst_lsnr_list_t *lsnr)
{
    uint32 i;
    uint32 event_count;
    uint64 event_time_ms;
    bool32 cluster_online;

    cs_init_packet(pack, session->pipe->options);
    cs_init_set(pack, session->call_version);
    pack->head->cmd = CS_CMD_CMS_NOTIFY;
    pack->head->result = 0;
    pack->head->flags = 0;
    pack->head->serial_number = 0;

    event_count = (uint32)stat->inst_count;
    if (event_count > OG_MAX_INSTANCES) {
        event_count = OG_MAX_INSTANCES;
    }
    /* one extra CLUSTER event so JDBC can recover from cluster-wide DOWN */
    event_count++;

    event_time_ms = (uint64)(cm_utc_now() / MICROSECS_PER_MILLISEC);
    cluster_online = srv_cms_cluster_has_online(stat);

    OG_RETURN_IFERR(cs_put_int32(pack, SRV_CMS_NOTIFY_VERSION));
    OG_RETURN_IFERR(cs_put_int32(pack, event_count));

    for (i = 0; i < stat->inst_count && i < OG_MAX_INSTANCES; i++) {
        const cms_res_status_t *res = &stat->inst_list[i];
        const rc_inst_lsnr_t *endpoint = srv_cms_find_lsnr(lsnr, res->inst_id);
        uint32 port = (uint32)g_instance->lsnr.tcp_service.port;
        const char *host = res->node_ip;
        if (endpoint != NULL) {
            host = endpoint->host;
            port = (uint32)endpoint->port;
        }
        OG_RETURN_IFERR(srv_cms_put_event(pack, SRV_CMS_EVT_INSTANCE, srv_cms_map_status(res),
            port, (uint32)res->inst_id, host, srv_cms_status_reason(res), event_time_ms));
    }

    if (cluster_online) {
        OG_RETURN_IFERR(srv_cms_put_event(pack, SRV_CMS_EVT_CLUSTER, SRV_CMS_ST_ONLINE, 0, 0, "",
            "cluster online", event_time_ms));
    } else {
        OG_RETURN_IFERR(srv_cms_put_event(pack, SRV_CMS_EVT_CLUSTER, SRV_CMS_ST_DOWN, 0, 0, "",
            "cluster has no online instance", event_time_ms));
    }
    return OG_SUCCESS;
}

static bool32 srv_cms_is_jdbc_session(session_t *session)
{
    if (session == NULL || session->is_free || !session->is_auth) {
        return OG_FALSE;
    }
    if (session->type != SESSION_TYPE_USER || session->client_kind != CLIENT_KIND_JDBC) {
        return OG_FALSE;
    }
    if (!session->cms_notify_supported) {
        return OG_FALSE;
    }
    if (session->pipe == NULL || session->knl_session.killed) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

static status_t srv_cms_send_to_session_nolock(session_t *session, const cms_res_status_list_t *stat, uint64 gen,
    const rc_inst_lsnr_list_t *lsnr)
{
    cs_packet_t pack;
    status_t ret;

    if (!srv_cms_is_jdbc_session(session)) {
        return OG_SUCCESS;
    }

    ret = srv_cms_build_packet(&pack, session, stat, lsnr);
    if (ret == OG_SUCCESS) {
        ret = cs_write_timeout(session->pipe, &pack, OG_NETWORK_IO_TIMEOUT);
    }
    if (ret == OG_SUCCESS) {
        /* remember which content generation this session has received */
        session->cms_notify_gen = gen;
    } else {
        /* defer a retry to the next response instead of dropping the event */
        cm_atomic32_set(&session->cms_notify_pending, OG_TRUE);
        OG_LOG_RUN_WAR("[CMS-JDBC] send CMS notify to session %u failed", session->knl_session.id);
    }
    return ret;
}

static void srv_cms_broadcast(const cms_res_status_list_t *stat, uint64 gen, const rc_inst_lsnr_list_t *lsnr)
{
    uint32 i;
    uint32 hwm;
    session_t *session = NULL;

    if (g_instance == NULL) {
        return;
    }

    hwm = g_instance->session_pool.hwm;
    for (i = 0; i < hwm; i++) {
        session = g_instance->session_pool.sessions[i];
        if (!srv_cms_is_jdbc_session(session)) {
            continue;
        }
        if (!cm_spin_try_lock(&session->send_lock)) {
            cm_atomic32_set(&session->cms_notify_pending, OG_TRUE);
            continue;
        }
        /* per-session dedup: only push content newer than what this session already has */
        if (session->cms_notify_gen >= gen) {
            cm_atomic32_set(&session->cms_notify_pending, OG_FALSE);
            cm_spin_unlock(&session->send_lock);
            continue;
        }
        cm_atomic32_set(&session->cms_notify_pending, OG_FALSE);
        (void)srv_cms_send_to_session_nolock(session, stat, gen, lsnr);
        cm_spin_unlock(&session->send_lock);
    }
}

void srv_cms_notify_jdbc_clients(cms_res_status_list_t *res_list)
{
    cms_res_status_list_t snapshot;
    rc_inst_lsnr_list_t lsnr;
    bool32 duplicated;
    bool32 content_same;
    uint64 gen;

    if (res_list == NULL) {
        return;
    }

    snapshot = *res_list;

    /* seed from the cached map, then best-effort refresh from the shared slot
     * (the UDS round-trip must not run under the spinlock) */
    cm_spin_lock(&g_jdbc_cms_lock, NULL);
    lsnr = g_jdbc_cms_lsnr;
    cm_spin_unlock(&g_jdbc_cms_lock);
    srv_cms_refresh_lsnr(&lsnr);

    cm_spin_lock(&g_jdbc_cms_lock, NULL);
    /* always refresh the snapshot first, so pending sessions flush the latest state */
    g_jdbc_cms_stat = snapshot;
    g_jdbc_cms_lsnr = lsnr;
    g_jdbc_cms_valid = OG_TRUE;
    /*
     * broadcast one version only once: the CMS event push and the heartbeat
     * fallback may report the same change twice. version increases on every
     * cluster change, so an identical version means identical content and
     * skipping it loses nothing; version 0 means unknown, never deduplicate
     * it so that no status can be missed. The tracked version only moves
     * forward, so a regressed/stale version cannot drag it backwards; content
     * dedup below still decides whether a stale snapshot needs broadcasting.
     */
    duplicated = (snapshot.version != 0 && snapshot.version == g_jdbc_cms_last_version);
    if (snapshot.version != 0 && snapshot.version > g_jdbc_cms_last_version) {
        g_jdbc_cms_last_version = snapshot.version;
    }
    /*
     * version may also increase without any visible content change (e.g. a
     * node rejoins through several intermediate membership steps), so dedup
     * by version alone still lets identical content through more than once.
     * Skip a broadcast whose content equals what clients were last told;
     * anything that differs in stat, inst_id, node_ip or inst_count is never
     * skipped, so no status change can be lost.
     */
    content_same = (g_jdbc_cms_ever_broadcast && srv_cms_stat_same(&snapshot, &g_jdbc_cms_last_stat));
    if (!content_same) {
        g_jdbc_cms_last_stat = snapshot;
        g_jdbc_cms_ever_broadcast = OG_TRUE;
        g_jdbc_cms_broadcast_gen++;
    }
    gen = g_jdbc_cms_broadcast_gen;
    cm_spin_unlock(&g_jdbc_cms_lock);

    if (duplicated || content_same) {
        OG_LOG_RUN_INF("[CMS-JDBC] skip duplicated cluster status notify, version=%llu content_same=%d",
            (unsigned long long)snapshot.version, (int)content_same);
        return;
    }

    OG_LOG_RUN_INF("[CMS-JDBC] push cluster status to JDBC clients, inst_count=%u version=%llu gen=%llu",
        (uint32)snapshot.inst_count, (unsigned long long)snapshot.version, (unsigned long long)gen);
    srv_cms_broadcast(&snapshot, gen, &lsnr);
}

void srv_cms_notify_flush_pending(session_t *session)
{
    cms_res_status_list_t snapshot;
    rc_inst_lsnr_list_t lsnr;
    uint64 gen;

    if (session == NULL || cm_atomic32_get(&session->cms_notify_pending) == 0) {
        return;
    }
    if (!g_jdbc_cms_valid) {
        cm_atomic32_set(&session->cms_notify_pending, OG_FALSE);
        return;
    }

    cm_spin_lock(&g_jdbc_cms_lock, NULL);
    snapshot = g_jdbc_cms_stat;
    lsnr = g_jdbc_cms_lsnr;
    gen = g_jdbc_cms_broadcast_gen;
    cm_spin_unlock(&g_jdbc_cms_lock);

    /*
     * per-session dedup on the retry path as well: only push content newer
     * than what this session already has, so a stale generation can never
     * overwrite a newer one
     */
    if (session->cms_notify_gen >= gen) {
        cm_atomic32_set(&session->cms_notify_pending, OG_FALSE);
        return;
    }

    cm_atomic32_set(&session->cms_notify_pending, OG_FALSE);
    (void)srv_cms_send_to_session_nolock(session, &snapshot, gen, &lsnr);
}

/*
 * Mark a freshly authenticated session for an initial cluster-status push.
 * The pending flag is flushed by srv_return_success right after the login
 * response, so a new JDBC client learns the current cluster state immediately
 * instead of waiting for the next change.
 */
void srv_cms_notify_mark_init(session_t *session)
{
    if (session == NULL || session->client_kind != CLIENT_KIND_JDBC) {
        return;
    }
    if (!session->cms_notify_supported) {
        return;
    }
    if (g_jdbc_cms_valid) {
        cm_atomic32_set(&session->cms_notify_pending, OG_TRUE);
    }
}

/*
 * Seed the cached cluster status from the reform layer's initial snapshot so
 * that JDBC sessions authenticated before the first CMS notify also receive the
 * current cluster state. Without this, mark_init has nothing to flush until the
 * first asynchronous notification arrives, leaving early clients unaware of
 * already-failed nodes. Best-effort: skipped when CMS is not active or no valid
 * snapshot is available yet.
 */
static void srv_cms_seed_initial_stat(void)
{
    cms_res_status_list_t *cur;
    rc_inst_lsnr_list_t lsnr;
    errno_t err;

    if (g_rc_ctx == NULL || !g_rc_ctx->started) {
        return;
    }
    cur = rc_get_current_stat();
    if (cur == NULL || cur->inst_count == 0 || cur->inst_count > OG_MAX_INSTANCES) {
        return;
    }

    /* load whatever listener map has been published so far; an incomplete map
     * self-corrects on the first real cluster notify */
    err = memset_s(&lsnr, sizeof(lsnr), 0, sizeof(lsnr));
    if (err != EOK) {
        return;
    }
    srv_cms_refresh_lsnr(&lsnr);

    cm_spin_lock(&g_jdbc_cms_lock, NULL);
    g_jdbc_cms_stat = *cur;
    g_jdbc_cms_lsnr = lsnr;
    g_jdbc_cms_valid = OG_TRUE;
    cm_spin_unlock(&g_jdbc_cms_lock);
}

void srv_cms_notify_register(void)
{
    rc_register_jdbc_notify(srv_cms_notify_jdbc_clients);
    (void)srv_cms_publish_lsnr();
    srv_cms_seed_initial_stat();
}
