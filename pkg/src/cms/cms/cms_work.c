/*
 * Copyright (c) 2026 Huawei Technologies Co., Ltd.
 * oGRAC is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

#include <stdio.h>
#include "cms_log_module.h"
#include "cms_work.h"
#include "cm_thread.h"
#include "cms_msgque.h"
#include "cms_instance.h"
#include "cms_msg_def.h"
#include "cms_gcc.h"
#include "cms_param.h"
#include "cms_uds_server.h"
#include "cms_stat.h"
#include "cm_malloc.h"
#include "cms_comm.h"
#include "cms_node_fault.h"
#include "cms_iofence.h"
#include "cms_mes.h"
#include "cms_vote.h"
#include "cms_log.h"
#include "cms_disk_usage.h"
#include "cms_vip.h"
#include "cms_scan_listener.h"
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/types.h>
#endif

#define PRINT_LEN 128
/* Master relocates float-IP. */
#define CMS_VIP_ARB_INTERVAL_MS        1000
#define CMS_VIP_FAILBACK_DELAY_MS      (30 * 1000)
#define CMS_VIP_UNHEALTHY_THRESHOLD    3
#define CMS_VIP_STICKY_STALL_MULT      5
/* Local IP missing on live holder: do not wait db/dss RESTART_INTERVAL (45s). */
#define CMS_VIP_LOCAL_REPAIR_INTERVAL_MS 1000
#define CMS_VIP_SCAN_REBALANCE_DIFF    1
#define CMS_VIP_SCAN_REBALANCE_DELAY_MS (30 * 1000)
void cms_date2str(date_t date, char* str, uint32 max_size);

void cms_proc_msg_req_hb(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    CMS_SYNC_POINT_GLOBAL_START(CMS_SEND_HEARTBEAT_MESSAGE_FAIL, &ret, OG_ERROR);
    CMS_SYNC_POINT_GLOBAL_END;
    if (ret != OG_SUCCESS) {
        return;
    }
    if (sizeof(cms_msg_req_hb_t) > msg->msg_size) {
        CMS_LOG_ERR("msg size %u is invalid", msg->msg_size);
        return;
    }
    CMS_LOG_DEBUG_INF("recv req hb msg from node %u, msg type %u.", msg->src_node, msg->msg_type);
    cms_msg_req_hb_t* req_hb = (cms_msg_req_hb_t*)msg;
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_hb_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_hb_t buf failed.");
        return;
    }
    cms_msg_res_hb_t* res_hb = (cms_msg_res_hb_t*)cms_que_node_data(node);
    res_hb->head.src_node = req_hb->head.dest_node;
    res_hb->head.dest_node = req_hb->head.src_node;
    res_hb->head.msg_size = sizeof(cms_msg_res_hb_t);
    res_hb->head.msg_type = CMS_MSG_RES_HB;
    res_hb->head.msg_version = CMS_MSG_VERSION;
    res_hb->head.msg_seq = cm_now();
    res_hb->head.src_msg_seq = req_hb->head.msg_seq;
    res_hb->req_send_time = req_hb->req_send_time;
    res_hb->req_receive_time = req_hb->req_receive_time;

    cms_enque(&g_cms_inst->send_que, node);
}

void cms_proc_msg_res_hb(cms_packet_head_t *msg)
{
    if (sizeof(cms_msg_res_hb_t) > msg->msg_size) {
        CMS_LOG_ERR("msg size %u is invalid", msg->msg_size);
        return;
    }
    cms_msg_res_hb_t *res_hb = (cms_msg_res_hb_t *)msg;

    uint16 src_node = g_cms_param->node_id;
    uint16 dest_node = res_hb->head.src_node;

    date_t time_diff =
        ((res_hb->req_receive_time - res_hb->req_send_time) + (res_hb->res_send_time - res_hb->res_receive_time)) / 2;

    if (time_diff > 0) {
        g_cms_inst->time_gap = MAX(g_cms_inst->time_gap, time_diff);
    }
    if (g_cms_inst->time_gap > CMS_DETECT_CLUSTER_TIME_GAP) {
        CMS_LOG_WAR("time_difference between node %d and node %d is %lld,cluster time gap:%lld", src_node, dest_node,
            time_diff, g_cms_inst->time_gap);
    } else {
        CMS_LOG_TIMER("time_difference between node %d and node %d is %lld,cluster time gap:%lld", src_node, dest_node,
            time_diff, g_cms_inst->time_gap);
    }
    g_cms_inst->time_gap = 0;
}

static bool32 cms_vip_node_is_online(uint32 node_id)
{
    bool32 online = OG_FALSE;

    if (node_id >= CMS_MAX_NODE_COUNT || cms_node_is_invalid(node_id)) {
        return OG_FALSE;
    }
    if (cms_server_stat(node_id, &online) != OG_SUCCESS) {
        return OG_FALSE;
    }
    return online;
}

static bool32 cms_vip_node_voted_out(uint32 node_id)
{
    vote_result_ctx_t *vote_result;

    if (g_cms_param->split_brain != CMS_OPEN_WITH_SPLIT_BRAIN) {
        return OG_FALSE;
    }
    vote_result = get_current_vote_result();
    if (vote_result == NULL || vote_result->vote_stat != VOTE_DONE) {
        return OG_FALSE;
    }
    return is_node_in_cluster(node_id) ? OG_FALSE : OG_TRUE;
}

static bool32 cms_vip_obs_published(const cms_res_stat_t *st)
{
    return (st != NULL && st->vip_addr_stat != CMS_VIP_ADDR_UNKNOWN) ? OG_TRUE : OG_FALSE;
}

/* NIC is healthy only while GCC still has a healthy time newer than 5s. */
static bool32 cms_vip_nic_healthy(const cms_res_stat_t *st, date_t now_time)
{
    if (st == NULL || st->vip_obs_time == 0) {
        return OG_FALSE;
    }
    return ((uint64)now_time < (uint64)st->vip_obs_time +
        (uint64)CMS_VIP_NIC_OK_STALE_MS * MICROSECS_PER_MILLISEC) ? OG_TRUE : OG_FALSE;
}

/*
 * A node can hold this float-IP only when its NIC healthy time is still fresh.
 * Before the first publish, fall back to CMS disk hb.
 */
static bool32 cms_vip_node_can_hold(const cms_res_t *res, uint32 node_id)
{
    cms_res_stat_t st;

    if (res == NULL || node_id >= CMS_MAX_NODE_COUNT || cms_node_is_invalid(node_id)) {
        return OG_FALSE;
    }
    if (cms_vip_node_voted_out(node_id)) {
        return OG_FALSE;
    }
    if (get_res_stat(node_id, res->res_id, &st) != OG_SUCCESS) {
        return OG_FALSE;
    }
    if (!cms_vip_obs_published(&st)) {
        return cms_vip_node_is_online(node_id);
    }
    return cms_vip_nic_healthy(&st, cm_now());
}

typedef enum e_cms_vip_holder_act {
    CMS_VIP_HOLDER_HEALTHY = 0,
    CMS_VIP_HOLDER_WAIT_LOCAL = 1,
    CMS_VIP_HOLDER_RELOCATE = 2
} cms_vip_holder_act_t;

static cms_vip_holder_act_t cms_vip_holder_action(const cms_res_t *res, uint32 run)
{
    cms_res_stat_t st;
    date_t now_time;

    if (res == NULL || run == CMS_RES_INVALID_NODE_ID || run >= CMS_MAX_NODE_COUNT) {
        return CMS_VIP_HOLDER_RELOCATE;
    }
    if (cms_vip_node_voted_out(run)) {
        return CMS_VIP_HOLDER_RELOCATE;
    }
    if (get_res_stat(run, res->res_id, &st) != OG_SUCCESS) {
        return CMS_VIP_HOLDER_RELOCATE;
    }
    now_time = cm_now();
    if (!cms_vip_obs_published(&st)) {
        if (cms_vip_node_is_online(run) &&
            st.target_stat == CMS_RES_ONLINE && st.cur_stat == CMS_RES_ONLINE) {
            return CMS_VIP_HOLDER_HEALTHY;
        }
        return CMS_VIP_HOLDER_RELOCATE;
    }
    if (!cms_vip_nic_healthy(&st, now_time)) {
        CMS_LOG_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "VIP arb: holder NIC healthy time stale beyond %u ms, res %s run=%u",
            (uint32)CMS_VIP_NIC_OK_STALE_MS, res->name, run);
        return CMS_VIP_HOLDER_RELOCATE;
    }
    if (st.target_stat == CMS_RES_ONLINE && st.cur_stat == CMS_RES_ONLINE &&
        st.vip_addr_stat == CMS_VIP_ADDR_OK) {
        return CMS_VIP_HOLDER_HEALTHY;
    }
    /* NIC is up: stay on this holder and repair locally. Drift looks at NIC only. */
    return CMS_VIP_HOLDER_WAIT_LOCAL;
}

/* Published NIC healthy time already older than 5s is a confirmed NIC fault. */
static bool32 cms_vip_holder_nic_confirmed_bad(const cms_res_t *res, uint32 run)
{
    cms_res_stat_t st;

    if (res == NULL || run == CMS_RES_INVALID_NODE_ID || run >= CMS_MAX_NODE_COUNT) {
        return OG_FALSE;
    }
    if (get_res_stat(run, res->res_id, &st) != OG_SUCCESS) {
        return OG_FALSE;
    }
    if (!cms_vip_obs_published(&st)) {
        return OG_FALSE;
    }
    return cms_vip_nic_healthy(&st, cm_now()) ? OG_FALSE : OG_TRUE;
}

/* Optional one-shot placement hint from SCAN rebalance / sticky stall recovery. */
static uint32 g_cms_vip_force_start_node[CMS_MAX_RESOURCE_COUNT];
static uint32 g_cms_scan_reserve_node[CMS_MAX_RESOURCE_COUNT];
static date_t g_cms_scan_reserve_time[CMS_MAX_RESOURCE_COUNT];
static thread_lock_t g_cms_scan_place_lock;
static bool32 g_cms_scan_place_lock_inited = OG_FALSE;
static date_t g_cms_vip_last_scan_rebalance = 0;
static date_t g_cms_scan_stable_since = 0;
static uint64 g_cms_scan_online_mask = 0;

static void cms_vip_force_start_init_once(void)
{
    static bool32 inited = OG_FALSE;
    uint32 i;

    if (inited) {
        return;
    }
    for (i = 0; i < CMS_MAX_RESOURCE_COUNT; i++) {
        g_cms_vip_force_start_node[i] = CMS_RES_INVALID_NODE_ID;
        g_cms_scan_reserve_node[i] = CMS_RES_INVALID_NODE_ID;
        g_cms_scan_reserve_time[i] = 0;
    }
    if (!g_cms_scan_place_lock_inited) {
        cm_init_thread_lock(&g_cms_scan_place_lock);
        g_cms_scan_place_lock_inited = OG_TRUE;
    }
    inited = OG_TRUE;
}

/* Prefer home when online; otherwise smallest online survivor. */
static bool32 cms_vip_wants_online(uint32 res_id, const cms_res_t *res);

static bool32 cms_vip_pick_start_node(const cms_res_t *res, uint32 *target_node)
{
    uint32 node_count;
    uint32 i;
    uint32 force;

    if (res == NULL || target_node == NULL) {
        return OG_FALSE;
    }

    /* One-shot hint (sticky stall recovery / SCAN-style force). */
    cms_vip_force_start_init_once();
    force = (res->res_id < CMS_MAX_RESOURCE_COUNT) ? g_cms_vip_force_start_node[res->res_id] :
        CMS_RES_INVALID_NODE_ID;
    if (force != CMS_RES_INVALID_NODE_ID && cms_vip_node_can_hold(res, force)) {
        *target_node = force;
        g_cms_vip_force_start_node[res->res_id] = CMS_RES_INVALID_NODE_ID;
        CMS_LOG_INF("VIP start placement: force node %u, res %s", force, res->name);
        return OG_TRUE;
    }
    if (force != CMS_RES_INVALID_NODE_ID) {
        g_cms_vip_force_start_node[res->res_id] = CMS_RES_INVALID_NODE_ID;
    }

    if (cms_vip_node_can_hold(res, res->home_node)) {
        *target_node = res->home_node;
        CMS_LOG_INF("VIP start placement: home_node %u online, res %s", res->home_node, res->name);
        return OG_TRUE;
    }

    /* home down: prefer previous run_node if still online (e.g. drifted copy still up). */
    if (res->run_node != CMS_RES_INVALID_NODE_ID && cms_vip_node_can_hold(res, res->run_node)) {
        *target_node = res->run_node;
        CMS_LOG_INF("VIP start placement: home %u offline, use run_node %u, res %s",
            res->home_node, res->run_node, res->name);
        return OG_TRUE;
    }

    node_count = cms_get_gcc_node_count();
    for (i = 0; i < node_count; i++) {
        if (!cms_vip_node_can_hold(res, i)) {
            continue;
        }
        *target_node = i;
        CMS_LOG_INF("VIP start placement: home %u offline, pick survivor %u, res %s",
            res->home_node, i, res->name);
        return OG_TRUE;
    }

    CMS_LOG_ERR("VIP start placement: no online node for res %s (home=%u)", res->name, res->home_node);
    return OG_FALSE;
}

/* SCAN VIP: no home; keep run_node if online else least-loaded online node. */
static bool32 cms_scanvip_pick_start_node(const cms_res_t *res, uint32 *target_node)
{
    uint32 node_count;
    uint32 i;
    uint32 counts[CMS_MAX_NODE_COUNT] = {0};
    uint32 best = CMS_RES_INVALID_NODE_ID;
    uint32 best_cnt = 0xFFFFFFFF;
    uint32 force;

    if (res == NULL || target_node == NULL) {
        return OG_FALSE;
    }
    cms_vip_force_start_init_once();
    cm_thread_lock(&g_cms_scan_place_lock);
    force = (res->res_id < CMS_MAX_RESOURCE_COUNT) ? g_cms_vip_force_start_node[res->res_id] :
        CMS_RES_INVALID_NODE_ID;
    if (force != CMS_RES_INVALID_NODE_ID && cms_vip_node_can_hold(res, force)) {
        *target_node = force;
        g_cms_vip_force_start_node[res->res_id] = CMS_RES_INVALID_NODE_ID;
        if (res->res_id < CMS_MAX_RESOURCE_COUNT) {
            g_cms_scan_reserve_node[res->res_id] = force;
            g_cms_scan_reserve_time[res->res_id] = cm_now();
        }
        cm_thread_unlock(&g_cms_scan_place_lock);
        CMS_LOG_INF("SCANVIP start placement: force node %u, res %s", force, res->name);
        return OG_TRUE;
    }
    if (force != CMS_RES_INVALID_NODE_ID) {
        g_cms_vip_force_start_node[res->res_id] = CMS_RES_INVALID_NODE_ID;
    }
    if (res->run_node != CMS_RES_INVALID_NODE_ID && cms_vip_node_can_hold(res, res->run_node)) {
        *target_node = res->run_node;
        cm_thread_unlock(&g_cms_scan_place_lock);
        CMS_LOG_INF("SCANVIP start placement: keep run_node %u, res %s", res->run_node, res->name);
        return OG_TRUE;
    }

    node_count = cms_get_gcc_node_count();
    for (i = 0; i < CMS_MAX_RESOURCE_COUNT; i++) {
        cms_res_t other;
        uint32 load_node = CMS_RES_INVALID_NODE_ID;
        if (cms_get_res_by_id(i, &other) != OG_SUCCESS) {
            continue;
        }
        if (!cms_res_is_scanvip_res(&other)) {
            continue;
        }
        /* Exclude self; skip admin-stopped (desired OFFLINE) so they do not skew load. */
        if (other.res_id == res->res_id) {
            continue;
        }
        if (!cms_vip_wants_online(other.res_id, &other)) {
            continue;
        }
        if (other.run_node < CMS_MAX_NODE_COUNT) {
            load_node = other.run_node;
        } else if (other.res_id < CMS_MAX_RESOURCE_COUNT &&
            g_cms_scan_reserve_node[other.res_id] < CMS_MAX_NODE_COUNT &&
            g_cms_scan_reserve_time[other.res_id] != 0 &&
            (uint64)cm_now() < (uint64)g_cms_scan_reserve_time[other.res_id] +
                (uint64)CMS_VIP_SCAN_REBALANCE_DELAY_MS * MICROSECS_PER_MILLISEC) {
            load_node = g_cms_scan_reserve_node[other.res_id];
        }
        if (load_node < CMS_MAX_NODE_COUNT) {
            counts[load_node]++;
        }
    }
    for (i = 0; i < node_count; i++) {
        if (!cms_vip_node_can_hold(res, i)) {
            continue;
        }
        if (counts[i] < best_cnt) {
            best_cnt = counts[i];
            best = i;
        }
    }
    if (best == CMS_RES_INVALID_NODE_ID) {
        cm_thread_unlock(&g_cms_scan_place_lock);
        CMS_LOG_ERR("SCANVIP start placement: no online node for res %s", res->name);
        return OG_FALSE;
    }
    *target_node = best;
    if (res->res_id < CMS_MAX_RESOURCE_COUNT) {
        g_cms_scan_reserve_node[res->res_id] = best;
        g_cms_scan_reserve_time[res->res_id] = cm_now();
    }
    cm_thread_unlock(&g_cms_scan_place_lock);
    CMS_LOG_INF("SCANVIP start placement: pick node %u (load=%u), res %s", best, best_cnt, res->name);
    return OG_TRUE;
}

static void cms_scan_reserve_clear(uint32 res_id)
{
    cms_vip_force_start_init_once();
    if (res_id >= CMS_MAX_RESOURCE_COUNT) {
        return;
    }
    cm_thread_lock(&g_cms_scan_place_lock);
    g_cms_scan_reserve_node[res_id] = CMS_RES_INVALID_NODE_ID;
    g_cms_scan_reserve_time[res_id] = 0;
    cm_thread_unlock(&g_cms_scan_place_lock);
}

/*
 * Exclusive clear during a move: unbind only. Do not set TARGET OFFLINE or clear run_node.
 * The current holder is marked move-out so local repair does not bind the address back.
 */
static status_t cms_vip_exclusive_unbind(uint32 res_id)
{
    cms_res_t res;

    if (cms_get_res_by_id(res_id, &res) != OG_SUCCESS || !cms_res_is_float_ip_res(&res)) {
        return OG_ERROR;
    }
    if (res.run_node == g_cms_param->node_id) {
        cms_vip_move_out_set(res_id, OG_TRUE);
    }
    (void)cms_vip_do_stop(&res);
    /* Publish addr loss before the destination decides the old holder still owns the IP. */
    (void)cms_vip_publish_obs(res_id);
    if (cms_res_is_scanvip_res(&res)) {
        cms_scan_listener_refresh();
    }
    CMS_LOG_INF("float-IP exclusive unbind, res_id=%u name=%s run_node=%u",
        res_id, res.name, res.run_node);
    return OG_SUCCESS;
}

/*
 * Best-effort: stop float-IP on all nodes except keep_node so only one holder remains.
 * Replaces shell ensure_exclusive / stop_peers.
 */
static void cms_vip_ensure_exclusive(const char *name, uint32 keep_node)
{
    uint32 node_count;
    uint32 i;
    cms_msg_req_stop_res_t req = {0};
    errno_t err;

    if (name == NULL) {
        return;
    }
    node_count = cms_get_gcc_node_count();
    req.head.msg_type = CMS_MSG_REQ_STOP_RES;
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.src_node = g_cms_param->node_id;
    req.head.msg_size = sizeof(cms_msg_req_stop_res_t);
    req.head.msg_seq = cm_now();
    /* EXCLUSIVE: unbind peers without fencing DesiredState (admin stop does that). */
    req.scope = CMS_MSG_SCOPE_NODE_EXCLUSIVE;
    err = strcpy_s(req.name, CMS_NAME_BUFFER_SIZE, name);
    if (err != EOK) {
        return;
    }

    CMS_LOG_INF("VIP ensure exclusive %s keep_node=%u", name, keep_node);
    for (i = 0; i < node_count; i++) {
        char err_info[CMS_INFO_BUFFER_SIZE] = {0};
        if (cms_node_is_invalid(i) || i == keep_node) {
            continue;
        }
        req.target_node = (uint16)i;
        req.head.dest_node = (uint16)i;
        if (i == g_cms_param->node_id) {
            uint32 res_id = CMS_MAX_RESOURCE_COUNT;
            if (cms_get_res_id_by_name(name, &res_id) == OG_SUCCESS) {
                (void)cms_vip_exclusive_unbind(res_id);
            }
            continue;
        }
        /*
         * Peer NIC healthy time has not been refreshed for 5s. Treat the NIC
         * as abnormal and skip the MES stop, so a dead or isolated peer does
         * not hold the local bind for the stop timeout.
         */
        {
            uint32 res_id = CMS_MAX_RESOURCE_COUNT;
            cms_res_stat_t peer_stat;

            if (cms_get_res_id_by_name(name, &res_id) == OG_SUCCESS &&
                get_res_stat(i, res_id, &peer_stat) == OG_SUCCESS &&
                cms_vip_obs_published(&peer_stat) &&
                !cms_vip_nic_healthy(&peer_stat, cm_now())) {
                CMS_LOG_INF("VIP peer-stop %s skip node %u, nic healthy time stale", name, i);
                continue;
            }
        }
        /* best-effort peer stop; ignore failures (peer offline / already absent) */
        if (cms_msg_stop_res_send_to_other((uint16)i, &req.head, CMS_CMD_STOP_RES_TMOUT_MS, err_info,
            sizeof(err_info)) != OG_SUCCESS) {
            CMS_LOG_WAR("VIP peer-stop %s on node %u failed (ignored)", name, i);
        }
    }
}

/*
 * Float IP cluster start/stop target:
 * - Node VIP start: home if online, else run_node if online, else smallest survivor
 * - SCANVIP start: run_node if online, else least-loaded online
 * - stop: run_node if set, else home (Node VIP) / fail if unset (SCANVIP)
 */
static bool32 cms_vip_cluster_target_node(const char *name, bool32 for_start, uint32 *target_node)
{
    cms_res_t res;

    if (name == NULL || target_node == NULL) {
        return OG_FALSE;
    }
    if (cms_get_res_by_name(name, &res) != OG_SUCCESS || !cms_res_is_float_ip_res(&res)) {
        return OG_FALSE;
    }
    if (for_start) {
        if (cms_res_is_scanvip_res(&res)) {
            return cms_scanvip_pick_start_node(&res, target_node);
        }
        return cms_vip_pick_start_node(&res, target_node);
    }

    if (res.run_node != CMS_RES_INVALID_NODE_ID) {
        *target_node = res.run_node;
    } else if (cms_res_is_scanvip_res(&res)) {
        return OG_FALSE;
    } else {
        *target_node = res.home_node;
    }
    if (*target_node >= CMS_MAX_NODE_COUNT || cms_node_is_invalid(*target_node)) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

static date_t g_cms_vip_failback_since[CMS_MAX_RESOURCE_COUNT] = {0};
static uint32 g_cms_vip_unhealthy_cnt[CMS_MAX_RESOURCE_COUNT] = {0};
static date_t g_cms_vip_last_arb_time = 0;
/* Admin `res -start -node X` sticks on X until cluster stop/start clears it. */
static bool32 g_cms_vip_sticky_run[CMS_MAX_RESOURCE_COUNT] = {0};
static uint32 g_cms_vip_sticky_node[CMS_MAX_RESOURCE_COUNT];
/* cms_start_all_res rewrites scope to NODE — must not invent admin sticky. */
static bool32 g_cms_vip_suppress_sticky = OG_FALSE;

static void cms_vip_sticky_clear(uint32 res_id)
{
    if (res_id >= CMS_MAX_RESOURCE_COUNT) {
        return;
    }
    g_cms_vip_sticky_run[res_id] = OG_FALSE;
    g_cms_vip_sticky_node[res_id] = CMS_RES_INVALID_NODE_ID;
}

static void cms_vip_sticky_set(uint32 res_id, uint32 node_id)
{
    if (res_id >= CMS_MAX_RESOURCE_COUNT) {
        return;
    }
    g_cms_vip_sticky_run[res_id] = OG_TRUE;
    g_cms_vip_sticky_node[res_id] = node_id;
}

/* Admin stop clears TARGET on every slot. Desired is only a local hint. */
static bool32 cms_vip_any_target_online(uint32 res_id)
{
    uint32 node_count = cms_get_gcc_node_count();
    uint32 i;

    for (i = 0; i < node_count; i++) {
        cms_res_stat_t st;
        if (cms_node_is_invalid(i)) {
            continue;
        }
        if (get_res_stat(i, res_id, &st) != OG_SUCCESS) {
            continue;
        }
        if (st.target_stat == CMS_RES_ONLINE) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static bool32 cms_vip_wants_online(uint32 res_id, const cms_res_t *res)
{
    if (res == NULL) {
        return OG_FALSE;
    }
    if (cms_vip_desired_is_online(res_id)) {
        return OG_TRUE;
    }
    /*
     * A start handled on another node may leave this node's Desired OFFLINE
     * after an earlier fence. TARGET ONLINE means the VIP is still wanted.
     */
    return cms_vip_any_target_online(res_id);
}

static void cms_vip_enqueue_cluster_start(const char *name)
{
    biqueue_node_t *node;
    cms_msg_req_start_res_t *msg;
    errno_t err;
    cms_res_t res;
    uint32 res_id;

    if (name == NULL || name[0] == '\0') {
        return;
    }
    if (cms_get_res_by_name(name, &res) == OG_SUCCESS) {
        res_id = res.res_id;
        if (!cms_vip_wants_online(res_id, &res)) {
            CMS_LOG_INF("VIP arb: skip start %s, desired OFFLINE", name);
            return;
        }
    }
    node = cms_que_alloc_node(sizeof(cms_msg_req_start_res_t));
    if (node == NULL) {
        CMS_LOG_ERR("VIP arb: alloc start msg failed for %s", name);
        return;
    }
    msg = (cms_msg_req_start_res_t *)cms_que_node_data(node);
    msg->head.dest_node = g_cms_param->node_id;
    msg->head.src_node = g_cms_param->node_id;
    msg->head.msg_size = sizeof(cms_msg_req_start_res_t);
    msg->head.msg_type = CMS_MSG_REQ_START_RES;
    msg->head.msg_version = CMS_MSG_VERSION;
    msg->head.msg_seq = cm_now();
    msg->head.src_msg_seq = 0;
    err = strcpy_s(msg->name, CMS_NAME_BUFFER_SIZE, name);
    if (err != EOK) {
        cms_que_free_node(node);
        return;
    }
    msg->scope = CMS_MSG_SCOPE_CLUSTER;
    msg->target_node = OG_MAX_UINT16;
    /* Must differ from CMS_RES_RESTART_INTERVAL: that value is local repair only. */
    msg->timeout = CMS_CMD_START_ALL_TMOUT_MS;
    CMS_LOG_INF("VIP arb: enqueue cluster start %s", name);
    cms_enque(&g_cms_inst->recv_que, node);
}

/*
 * Master-only float-IP arbitration:
 *  - holder offline / missing -> cluster start (placement)
 *  - Node VIP failback to home after delay
 *  - SCAN VIP least-load rebalance only after every desired-online SCAN is healthy.
 *    Admin-stopped SCAN (desired OFFLINE) is ignored and does not block rebalance.
 */
static bool32 cms_scan_cluster_settled(void)
{
    uint32 i;

    for (i = 0; i < CMS_MAX_RESOURCE_COUNT; i++) {
        cms_res_t res;
        if (cms_get_res_by_id(i, &res) != OG_SUCCESS || !cms_res_is_scanvip_res(&res)) {
            continue;
        }
        /* Stopped SCAN stays out of the online set; remaining SCAN can still rebalance. */
        if (!cms_vip_wants_online(res.res_id, &res)) {
            continue;
        }
        if (res.run_node == CMS_RES_INVALID_NODE_ID ||
            cms_vip_holder_action(&res, res.run_node) != CMS_VIP_HOLDER_HEALTHY) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

static uint64 cms_scan_online_mask(void)
{
    uint32 i;
    uint64 mask = 0;

    for (i = 0; i < CMS_MAX_RESOURCE_COUNT && i < 64; i++) {
        cms_res_t res;
        if (cms_get_res_by_id(i, &res) != OG_SUCCESS || !cms_res_is_scanvip_res(&res)) {
            continue;
        }
        if (cms_vip_wants_online(res.res_id, &res)) {
            mask |= (1ULL << i);
        }
    }
    return mask;
}

static void cms_scan_try_rebalance(date_t now_time)
{
    uint32 counts[CMS_MAX_NODE_COUNT] = {0};
    uint32 node_count = cms_get_gcc_node_count();
    uint32 i;
    uint32 best = CMS_RES_INVALID_NODE_ID;
    uint32 best_cnt = 0xFFFFFFFF;
    uint32 heavy = CMS_RES_INVALID_NODE_ID;
    uint32 heavy_cnt = 0;
    uint32 pick_res = CMS_MAX_RESOURCE_COUNT;
    uint64 online_mask;
    cms_res_t pick;

    if (!cms_scan_cluster_settled()) {
        g_cms_scan_stable_since = 0;
        return;
    }
    /*
     * Stopping or starting a SCAN changes the online set. Reset the stable
     * timer so the remaining SCANs are not migrated in the same second.
     */
    online_mask = cms_scan_online_mask();
    if (online_mask != g_cms_scan_online_mask) {
        g_cms_scan_online_mask = online_mask;
        g_cms_scan_stable_since = now_time;
        return;
    }
    if (g_cms_scan_stable_since == 0) {
        g_cms_scan_stable_since = now_time;
        return;
    }
    if ((uint64)now_time < (uint64)g_cms_scan_stable_since +
        (uint64)CMS_VIP_SCAN_REBALANCE_DELAY_MS * MICROSECS_PER_MILLISEC) {
        return;
    }
    if (g_cms_vip_last_scan_rebalance != 0 &&
        (uint64)now_time < (uint64)g_cms_vip_last_scan_rebalance +
            (uint64)CMS_VIP_SCAN_REBALANCE_DELAY_MS * MICROSECS_PER_MILLISEC) {
        return;
    }

    for (i = 0; i < CMS_MAX_RESOURCE_COUNT; i++) {
        cms_res_t res;
        if (cms_get_res_by_id(i, &res) != OG_SUCCESS || !cms_res_is_scanvip_res(&res)) {
            continue;
        }
        if (!cms_vip_wants_online(res.res_id, &res)) {
            continue;
        }
        if (res.run_node < CMS_MAX_NODE_COUNT) {
            counts[res.run_node]++;
        }
    }
    for (i = 0; i < node_count; i++) {
        if (cms_node_is_invalid(i)) {
            continue;
        }
        if (counts[i] < best_cnt) {
            best_cnt = counts[i];
            best = i;
        }
        if (counts[i] > heavy_cnt) {
            heavy_cnt = counts[i];
            heavy = i;
        }
    }
    if (best == CMS_RES_INVALID_NODE_ID || heavy == CMS_RES_INVALID_NODE_ID || best == heavy ||
        heavy_cnt <= best_cnt + CMS_VIP_SCAN_REBALANCE_DIFF) {
        return;
    }
    for (i = 0; i < CMS_MAX_RESOURCE_COUNT; i++) {
        if (cms_get_res_by_id(i, &pick) != OG_SUCCESS || !cms_res_is_scanvip_res(&pick)) {
            continue;
        }
        if (!cms_vip_wants_online(pick.res_id, &pick)) {
            continue;
        }
        if (pick.run_node == heavy && cms_vip_node_can_hold(&pick, best)) {
            pick_res = i;
            break;
        }
    }
    if (pick_res == CMS_MAX_RESOURCE_COUNT) {
        return;
    }
    CMS_LOG_INF("VIP arb: SCAN rebalance %s %u(load=%u) -> %u(load=%u)",
        pick.name, heavy, heavy_cnt, best, best_cnt);
    g_cms_vip_last_scan_rebalance = now_time;
    g_cms_scan_stable_since = now_time;
    /* Rebalance overrides an earlier node-scoped start. Stale sticky must not block later drift. */
    cms_vip_sticky_clear(pick.res_id);
    cms_vip_force_start_init_once();
    g_cms_vip_force_start_node[pick.res_id] = best;
    cms_vip_enqueue_cluster_start(pick.name);
}

static void cms_vip_arbitrate(void)
{
    bool32 is_master = OG_FALSE;
    date_t now_time;
    uint32 i;

    if (cms_is_master(&is_master) != OG_SUCCESS || !is_master) {
        return;
    }
    now_time = cm_now();
    if (g_cms_vip_last_arb_time != 0 &&
        (uint64)now_time < (uint64)g_cms_vip_last_arb_time +
            (uint64)CMS_VIP_ARB_INTERVAL_MS * MICROSECS_PER_MILLISEC) {
        return;
    }
    g_cms_vip_last_arb_time = now_time;

    for (i = 0; i < CMS_MAX_RESOURCE_COUNT; i++) {
        cms_res_t res;
        uint32 run;
        bool32 holder_ok;

        if (cms_get_res_by_id(i, &res) != OG_SUCCESS || !cms_res_is_float_ip_res(&res)) {
            continue;
        }
        if (!cms_vip_wants_online(i, &res)) {
            g_cms_vip_unhealthy_cnt[i] = 0;
            g_cms_vip_failback_since[i] = 0;
            continue;
        }

        run = res.run_node;
        /*
         * Relocate only when the holder NIC is abnormal, voted out, or has no
         * run_node. A healthy NIC keeps WAIT_LOCAL while the resource is repaired.
         */
        holder_ok = OG_FALSE;
        if (run != CMS_RES_INVALID_NODE_ID) {
            cms_vip_holder_act_t act = cms_vip_holder_action(&res, run);
            if (act == CMS_VIP_HOLDER_HEALTHY) {
                holder_ok = OG_TRUE;
            } else if (act == CMS_VIP_HOLDER_WAIT_LOCAL) {
                g_cms_vip_unhealthy_cnt[i] = 0;
                continue;
            }
        }
        if (!holder_ok) {
            uint32 sticky_node = (i < CMS_MAX_RESOURCE_COUNT) ? g_cms_vip_sticky_node[i] : CMS_RES_INVALID_NODE_ID;

            /*
             * Sticky only protects an in-flight or pinned start on that node.
             * If the VIP was later moved elsewhere, the old sticky node must
             * not block drift after the current holder fails.
             */
            if (g_cms_vip_sticky_run[i] && run != CMS_RES_INVALID_NODE_ID &&
                run < CMS_MAX_NODE_COUNT && run != sticky_node) {
                CMS_LOG_INF("VIP arb: clear stale sticky %s sticky=%u run=%u",
                    res.name, sticky_node, run);
                cms_vip_sticky_clear(i);
            } else if (g_cms_vip_sticky_run[i] && sticky_node < CMS_MAX_NODE_COUNT &&
                cms_vip_node_can_hold(&res, sticky_node)) {
                if (g_cms_vip_unhealthy_cnt[i] == 0 ||
                    (g_cms_vip_unhealthy_cnt[i] % CMS_VIP_UNHEALTHY_THRESHOLD) == 0) {
                    CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                        "VIP arb: sticky node %u online, wait admin start, res %s (run=%u)",
                        sticky_node, res.name, run);
                }
                g_cms_vip_unhealthy_cnt[i]++;
                if (g_cms_vip_unhealthy_cnt[i] >= CMS_VIP_UNHEALTHY_THRESHOLD * CMS_VIP_STICKY_STALL_MULT) {
                    CMS_LOG_WAR("VIP arb: sticky start stalled, force sticky node %u, res %s",
                        sticky_node, res.name);
                    g_cms_vip_unhealthy_cnt[i] = 0;
                    g_cms_vip_failback_since[i] = 0;
                    cms_vip_force_start_init_once();
                    g_cms_vip_force_start_node[i] = sticky_node;
                    cms_vip_enqueue_cluster_start(res.name);
                }
                continue;
            }
            /*
             * The 5s NIC healthy-time window already confirms the fault.
             * Relocate immediately instead of adding the generic 3 arb checks.
             */
            if (!cms_vip_holder_nic_confirmed_bad(&res, run)) {
                g_cms_vip_unhealthy_cnt[i]++;
                if (g_cms_vip_unhealthy_cnt[i] < CMS_VIP_UNHEALTHY_THRESHOLD) {
                    continue;
                }
                CMS_LOG_WAR("VIP arb: holder offline for %s (run=%u), relocate", res.name, run);
            } else {
                CMS_LOG_WAR("VIP arb: holder NIC healthy time stale for %s (run=%u), relocate", res.name, run);
            }
            g_cms_vip_unhealthy_cnt[i] = 0;
            g_cms_vip_failback_since[i] = 0;
            cms_vip_enqueue_cluster_start(res.name);
            continue;
        }
        g_cms_vip_unhealthy_cnt[i] = 0;

        if (cms_res_is_vip_res(&res) && cms_vip_node_can_hold(&res, res.home_node) && run != res.home_node) {
            if (g_cms_vip_sticky_run[i]) {
                g_cms_vip_failback_since[i] = 0;
                continue;
            }
            if (g_cms_vip_failback_since[i] == 0) {
                g_cms_vip_failback_since[i] = now_time;
                CMS_LOG_INF("VIP arb: failback timer start %s home=%u run=%u",
                    res.name, res.home_node, run);
                continue;
            }
            if ((uint64)now_time < (uint64)g_cms_vip_failback_since[i] +
                (uint64)CMS_VIP_FAILBACK_DELAY_MS * MICROSECS_PER_MILLISEC) {
                continue;
            }
            CMS_LOG_INF("VIP arb: failback %s -> home %u", res.name, res.home_node);
            g_cms_vip_failback_since[i] = 0;
            cms_vip_enqueue_cluster_start(res.name);
            continue;
        }
        g_cms_vip_failback_since[i] = 0;
    }

    cms_scan_try_rebalance(now_time);
}

status_t cms_start_all_res(cms_packet_head_t* src_msg, char* err_info, uint32 err_info_len)
{
    status_t ret = OG_SUCCESS;
    uint32 node_count = cms_get_gcc_node_count();
    cms_msg_req_start_res_t* req = (cms_msg_req_start_res_t*)src_msg;
    uint32 vip_target = 0;

    CMS_LOG_INF("begin start all db res");
    req->scope = CMS_MSG_SCOPE_NODE;

    /* Node VIP: prefer home, then an online survivor. */
    {
        cms_res_t vip_res;
        if (cms_get_res_by_name(req->name, &vip_res) == OG_SUCCESS && cms_res_is_float_ip_res(&vip_res)) {
            /* Cluster start is not a node pin. Drop sticky left by an earlier res -start -node. */
            cms_vip_sticky_clear(vip_res.res_id);
            if (!cms_vip_cluster_target_node(req->name, OG_TRUE, &vip_target)) {
                errno_t err = strcpy_s(err_info, err_info_len, "no online node to start VIP/SCANVIP");
                if (SECUREC_UNLIKELY(err != EOK)) {
                    OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                }
                return OG_ERROR;
            }
            CMS_LOG_INF("float-IP cluster start on node %u, res %s", vip_target, req->name);
            req->target_node = (uint16)vip_target;
            g_cms_vip_suppress_sticky = OG_TRUE;
            ret = cms_start_res_node(src_msg, err_info, err_info_len);
            if (ret == OG_SUCCESS) {
                g_cms_vip_suppress_sticky = OG_FALSE;
                if (cms_res_is_scanvip_res(&vip_res)) {
                    cms_scan_reserve_clear(vip_res.res_id);
                }
                CMS_LOG_INF("start VIP res succ on node %u", vip_target);
                return OG_SUCCESS;
            }
            CMS_LOG_ERR("start VIP res failed, node id %u, res name %s", vip_target, req->name);
            {
                uint32 prev = vip_res.run_node;
                uint32 try_node;
                uint32 n;

                if (prev != CMS_RES_INVALID_NODE_ID && prev != vip_target &&
                    cms_vip_node_can_hold(&vip_res, prev)) {
                    CMS_LOG_WAR("float-IP fallback to previous run_node %u, res %s", prev, req->name);
                    req->target_node = (uint16)prev;
                    if (cms_start_res_node(src_msg, err_info, err_info_len) == OG_SUCCESS) {
                        g_cms_vip_suppress_sticky = OG_FALSE;
                        if (cms_res_is_scanvip_res(&vip_res)) {
                            cms_scan_reserve_clear(vip_res.res_id);
                        }
                        return OG_SUCCESS;
                    }
                }
                if (cms_res_is_vip_res(&vip_res) && vip_res.home_node != vip_target &&
                    cms_vip_node_can_hold(&vip_res, vip_res.home_node)) {
                    CMS_LOG_WAR("float-IP fallback to home %u, res %s", vip_res.home_node, req->name);
                    req->target_node = (uint16)vip_res.home_node;
                    if (cms_start_res_node(src_msg, err_info, err_info_len) == OG_SUCCESS) {
                        g_cms_vip_suppress_sticky = OG_FALSE;
                        return OG_SUCCESS;
                    }
                }
                for (n = 0; n < node_count; n++) {
                    try_node = n;
                    if (try_node == vip_target || cms_node_is_invalid(try_node) ||
                        !cms_vip_node_can_hold(&vip_res, try_node)) {
                        continue;
                    }
                    if (try_node == prev ||
                        (cms_res_is_vip_res(&vip_res) && try_node == vip_res.home_node)) {
                        continue;
                    }
                    CMS_LOG_WAR("float-IP fallback to node %u, res %s", try_node, req->name);
                    req->target_node = (uint16)try_node;
                    if (cms_start_res_node(src_msg, err_info, err_info_len) == OG_SUCCESS) {
                        g_cms_vip_suppress_sticky = OG_FALSE;
                        if (cms_res_is_scanvip_res(&vip_res)) {
                            cms_scan_reserve_clear(vip_res.res_id);
                        }
                        return OG_SUCCESS;
                    }
                }
            }
            g_cms_vip_suppress_sticky = OG_FALSE;
            if (cms_res_is_scanvip_res(&vip_res)) {
                cms_scan_reserve_clear(vip_res.res_id);
            }
            return ret;
        }
    }

    for (uint32 i = 0; i < node_count; i++) {
        if (cms_node_is_invalid(i)) {
            CMS_LOG_INF("skip invalid node, node id %u", i);
            continue;
        }
        
        req->target_node = i;
        ret = cms_start_res_node(src_msg, err_info, err_info_len);
        if (ret != OG_SUCCESS) {
            CMS_LOG_ERR("start one res faield, node id %u, res name %s", i, req->name);
            return ret;
        }
    }

    CMS_LOG_INF("start all db res succ");
    return OG_SUCCESS;
}

status_t cms_msg_start_res_send_to_other(uint16 node_id, cms_packet_head_t* head, uint32 timeout_ms)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    cms_msg_req_start_res_t* msg = (cms_msg_req_start_res_t*)head;
    cms_msg_req_start_res_t req = {0};
    cms_msg_res_start_res_t res = {0};
    req.head.msg_type = msg->head.msg_type;
    req.head.msg_version = msg->head.msg_version;
    req.head.src_node = g_cms_param->node_id;
    req.head.dest_node = node_id;
    req.head.msg_size = sizeof(cms_msg_req_start_res_t);
    req.head.msg_seq = msg->head.msg_seq;
    req.head.src_msg_seq = msg->head.src_msg_seq;
    req.scope = msg->scope;
    req.target_node = msg->target_node;
    req.timeout = timeout_ms;
    err = strcpy_s(req.name, CMS_NAME_BUFFER_SIZE, msg->name);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_s failed, err %d, errno %d[%s]", err, errno, strerror(errno));
        return OG_ERROR;
    }

    err = memset_sp(&res, sizeof(cms_msg_res_start_res_t), 0, sizeof(cms_msg_res_start_res_t));
    if (err != EOK) {
        CMS_LOG_ERR("memset_s failed, err %d, errno %d[%s]", err, errno, strerror(errno));
        return OG_ERROR;
    }

    ret = cms_mes_request(&req.head, &res.head, timeout_ms);
    if (ret != OG_SUCCESS || res.result != 0) {
        CMS_LOG_ERR("send start msg form node %u to node %u failed", req.head.src_node, req.head.dest_node);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

void cms_reply_msg_res_start_res_to_server(cms_packet_head_t* req_msg, status_t ret, const char* info)
{
    if (strlen(info) > CMS_MAX_INFO_LEN) {
        CMS_LOG_ERR("start resource result info is too long.");
        return;
    }

    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_start_res_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_start_res_t buf failed.");
        return;
    }
    cms_msg_res_start_res_t *res = (cms_msg_res_start_res_t*)cms_que_node_data(node);
    res->head.dest_node = req_msg->src_node;
    res->head.src_node = req_msg->dest_node;
    res->head.msg_size = sizeof(cms_msg_res_start_res_t);
    res->head.msg_type = CMS_MSG_RES_START_RES;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req_msg->msg_seq;
    if (req_msg->need_ack == OG_TRUE) {
        res->head.is_ack = OG_TRUE;
        res->head.sid = req_msg->sid;
        res->head.rsn = req_msg->rsn;
    } else {
        res->head.is_ack = OG_FALSE;
    }
    res->result = ret;
    errno_t err = strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, info);
    if (err != EOK) {
        CMS_LOG_ERR("cms strcpy failed, CMS_INFO_BUFFER_SIZE %u, err %d, errno %d[%s]", CMS_INFO_BUFFER_SIZE,
            err, errno, strerror(errno));
        cms_que_free_node(node);
        return;
    }

    cms_enque(&g_cms_inst->send_que, node);
}

status_t cms_start_res_cluster(cms_packet_head_t* msg, char* err_info, uint32 err_info_len)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    uint16 master_node = 0;
    errno_t err = EOK;
    cms_msg_req_start_res_t* req = (cms_msg_req_start_res_t*)msg;

    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    if (is_master) {
        ret = cms_start_all_res(msg, err_info, err_info_len);
        if (ret != OG_SUCCESS) {
            return ret;
        }
    } else {
        ret = cms_get_master_node(&master_node);
        if (ret != OG_SUCCESS || master_node >= CMS_MAX_NODE_COUNT) {
            err = strcpy_s(err_info, err_info_len, "cms get master node failed");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
            cms_securec_check(err);
            return OG_ERROR;
        }
        // forwarding start cluster res message to master
        ret = cms_msg_start_res_send_to_other(master_node, msg, req->timeout);
        if (ret != OG_SUCCESS) {
            err = strcpy_s(err_info, err_info_len, "message forwarding failed");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
            cms_securec_check(err);
            return ret;
        }
    }
    return OG_SUCCESS;
}

static status_t cms_create_res_disable(uint32 res_id)
{
    cms_res_t res;
    if (cms_get_res_by_id(res_id, &res) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (cm_strcmpi(res.name, CMS_RES_TYPE_DB) != 0) {
        return OG_SUCCESS;
    }
    
    int32 handle = OG_INVALID_HANDLE;
    char res_disable_file[CMS_PATH_BUFFER_SIZE] = { 0 };
    errno_t err = sprintf_s(res_disable_file, CMS_PATH_BUFFER_SIZE, "%s/%s", g_cms_param->cms_home, "res_disable");
    PRTS_RETURN_IFERR(err);
    if (cm_file_exist(res_disable_file) == OG_TRUE) {
        return OG_SUCCESS;
    }
    if (cm_create_file(res_disable_file, O_RDWR | O_TRUNC | O_CREAT, &handle) != OG_SUCCESS) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t cms_remove_res_disable(uint32 res_id)
{
    cms_res_t res;
    if (cms_get_res_by_id(res_id, &res) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (cm_strcmpi(res.name, CMS_RES_TYPE_DB) != 0) {
        return OG_SUCCESS;
    }
    char res_disable_file[CMS_PATH_BUFFER_SIZE] = { 0 };
    errno_t err = sprintf_s(res_disable_file, CMS_PATH_BUFFER_SIZE, "%s/%s", g_cms_param->cms_home, "res_disable");
    PRTS_RETURN_IFERR(err);
    if (cm_file_exist(res_disable_file) != OG_TRUE) {
        return OG_SUCCESS;
    }
    if (cm_remove_file(res_disable_file) != OG_SUCCESS) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t cms_start_res_local(uint32 res_id, uint32 timeout, char* err_info)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    ret = cms_res_start(res_id, timeout);
    if (ret != OG_SUCCESS) {
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "start resource failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }

    ret = cms_remove_res_disable(res_id);
    if (ret != OG_SUCCESS) {
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "remove res disable file failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    return OG_SUCCESS;
}

static status_t cms_start_res_remote(cms_packet_head_t* msg, uint32 res_id, char* err_info)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    bool32 is_master = OG_FALSE;
    uint16 master_node = 0;
    cms_msg_req_start_res_t* req = (cms_msg_req_start_res_t*)msg;

    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    if (is_master) {
        ret = cms_msg_start_res_send_to_other(req->target_node, msg, req->timeout);
        if (ret != OG_SUCCESS) {
            err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "message forwarding to target node failed");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
            cms_securec_check(err);
            return ret;
        }
    } else {
        ret = cms_get_master_node(&master_node);
        if (ret != OG_SUCCESS || master_node >= CMS_MAX_NODE_COUNT) {
            err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "get master info failed");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
            cms_securec_check(err);
            return OG_ERROR;
        }
        ret = cms_msg_start_res_send_to_other(master_node, msg, req->timeout);
        if (ret != OG_SUCCESS) {
            err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "message forwarding to master node failed");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
            cms_securec_check(err);
            return ret;
        }
    }
    return OG_SUCCESS;
}

/* Tell peers this float-IP is wanted ONLINE. Peers only update Desired. */
static void cms_vip_push_desired_online(const char *name)
{
    uint32 node_count;
    uint32 i;
    cms_msg_req_start_res_t req = {0};
    errno_t err;

    if (name == NULL) {
        return;
    }
    node_count = cms_get_gcc_node_count();
    req.head.msg_type = CMS_MSG_REQ_START_RES;
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.src_node = g_cms_param->node_id;
    req.head.msg_size = sizeof(cms_msg_req_start_res_t);
    req.head.msg_seq = cm_now();
    req.scope = CMS_MSG_SCOPE_FLOATIP_UNFENCE;
    req.target_node = OG_MAX_UINT16;
    req.timeout = CMS_CMD_STOP_RES_TMOUT_MS;
    err = strcpy_s(req.name, CMS_NAME_BUFFER_SIZE, name);
    if (err != EOK) {
        return;
    }
    for (i = 0; i < node_count; i++) {
        if (cms_node_is_invalid(i) || i == g_cms_param->node_id) {
            continue;
        }
        req.head.dest_node = (uint16)i;
        req.target_node = (uint16)i;
        if (cms_msg_start_res_send_to_other((uint16)i, &req.head, CMS_CMD_STOP_RES_TMOUT_MS) != OG_SUCCESS) {
            CMS_LOG_WAR("float-IP desired ONLINE push to node %u failed (ignored), res %s", i, name);
        }
    }
}

status_t cms_start_res_node(cms_packet_head_t* msg, char* err_info, uint32 err_info_len)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    uint32 res_id = -1;
    cms_res_t res = {0};
    cms_msg_req_start_res_t* req = (cms_msg_req_start_res_t*)msg;

    ret = cms_get_res_id_by_name(req->name, &res_id);
    if (ret != OG_SUCCESS) {
        err = strcpy_s(err_info, err_info_len, "resource is not found");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    if (cms_get_res_by_id(res_id, &res) != OG_SUCCESS) {
        err = strcpy_s(err_info, err_info_len, "resource is not found");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    if (cms_rbps_res_is_disabled(res.name, res.type)) {
        err = strcpy_s(err_info, err_info_len, "rbps disabled by USE_RBP=FALSE");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    /* Peer only records Desired ONLINE. Do not bind or fan out again. */
    if (req->scope == CMS_MSG_SCOPE_FLOATIP_UNFENCE) {
        if (cms_res_is_float_ip_res(&res)) {
            cms_vip_desired_set(res_id, OG_TRUE);
            CMS_LOG_INF("float-IP desired ONLINE synced, res %s", req->name);
        }
        return OG_SUCCESS;
    }
    /* Float-IP: remote start first; exclusive/bind only on the local target. */
    if (cms_res_is_float_ip_res(&res)) {
        uint32 keep = (req->target_node != OG_MAX_UINT16) ? (uint32)req->target_node : g_cms_param->node_id;
        /* LOCAL_REPAIR must not raise Desired after admin/cluster stop. */
        if (req->timeout == CMS_RES_RESTART_INTERVAL &&
            req->target_node == g_cms_param->node_id &&
            !cms_vip_desired_is_online(res_id)) {
            CMS_LOG_INF("float-IP skip LOCAL_REPAIR start, desired OFFLINE, res %s", req->name);
            return OG_SUCCESS;
        }
        if (req->timeout == CMS_RES_RESTART_INTERVAL &&
            req->target_node == g_cms_param->node_id &&
            cms_vip_start_inflight(res_id)) {
            CMS_LOG_INF("float-IP skip LOCAL_REPAIR start, start already in flight, res %s", req->name);
            return OG_SUCCESS;
        }
        if (req->timeout == CMS_RES_RESTART_INTERVAL &&
            req->target_node == g_cms_param->node_id &&
            cms_vip_move_out(res_id)) {
            CMS_LOG_INF("float-IP skip LOCAL_REPAIR start, move-out in progress, res %s", req->name);
            return OG_SUCCESS;
        }

        cms_vip_start_mark(res_id, OG_TRUE);
        cms_vip_desired_set(res_id, OG_TRUE);
        /* Local repair keeps timeout RESTART_INTERVAL. Cluster/admin start must sync peers. */
        if (req->timeout != CMS_RES_RESTART_INTERVAL) {
            cms_vip_push_desired_online(req->name);
        }
        if (!g_cms_vip_suppress_sticky && req->scope == CMS_MSG_SCOPE_NODE &&
            req->target_node != OG_MAX_UINT16 &&
            req->timeout != CMS_RES_RESTART_INTERVAL) {
            cms_vip_sticky_set(res_id, keep);
            CMS_LOG_INF("float-IP sticky placement on node %u, res %s", keep, req->name);
        }

        if (req->target_node != OG_MAX_UINT16 && g_cms_param->node_id != req->target_node) {
            status_t chk = OG_ERROR;
            bool32 want_sticky = (!g_cms_vip_suppress_sticky && req->scope == CMS_MSG_SCOPE_NODE &&
                req->timeout != CMS_RES_RESTART_INTERVAL) ? OG_TRUE : OG_FALSE;

            ret = cms_start_res_remote(msg, res_id, err_info);
            cms_vip_start_mark(res_id, OG_FALSE);
            if (ret != OG_SUCCESS) {
                if (want_sticky) {
                    cms_vip_sticky_clear(res_id);
                }
                return ret;
            }
            /*
             * Remote success is not enough. A skipped peer start used to
             * return success, then this node deleted the only live IP.
             */
            if (!cms_vip_node_holds(res_id, (uint32)req->target_node)) {
                CMS_LOG_ERR("float-IP remote start did not take %s on node %u, keep local IP",
                    req->name, (uint32)req->target_node);
                if (want_sticky) {
                    cms_vip_sticky_clear(res_id);
                }
                return OG_ERROR;
            }
            /*
             * Peer start won: only drop residual local IP.
             * Do NOT cms_res_stopped / detect_offline here; those flip cluster
             * Target/Status to OFFLINE and race the peer ONLINE (issue #534).
             */
            if (cms_vip_do_check(&res, &chk) == OG_SUCCESS && chk == OG_SUCCESS) {
                CMS_LOG_INF("float-IP still local after remote start, del local IP %s", req->name);
                cms_vip_move_out_set(res_id, OG_TRUE);
                (void)cms_vip_do_stop(&res);
            }
            return OG_SUCCESS;
        }
        /* Local repair must not clear a move-out mark and bind the address back. */
        if (req->timeout == CMS_RES_RESTART_INTERVAL && cms_vip_move_out(res_id)) {
            CMS_LOG_INF("float-IP skip LOCAL_REPAIR bind, move-out in progress, res %s", req->name);
            cms_vip_start_mark(res_id, OG_FALSE);
            return OG_SUCCESS;
        }
        cms_vip_ensure_exclusive(req->name, keep);
        /* This node is taking the address. Drop any previous move-out mark. */
        cms_vip_move_out_set(res_id, OG_FALSE);
        ret = cms_start_res_local(res_id, req->timeout, err_info);
        cms_vip_start_mark(res_id, OG_FALSE);
        if (ret != OG_SUCCESS && !g_cms_vip_suppress_sticky && req->scope == CMS_MSG_SCOPE_NODE &&
            req->target_node != OG_MAX_UINT16 && req->timeout != CMS_RES_RESTART_INTERVAL) {
            cms_vip_sticky_clear(res_id);
        }
        return ret;
    }
    if (req->target_node != OG_MAX_UINT16 && g_cms_param->node_id != req->target_node) {
        ret = cms_start_res_remote(msg, res_id, err_info);
        if (ret != OG_SUCCESS) {
            return ret;
        }
    } else {
        ret = cms_start_res_local(res_id, req->timeout, err_info);
        if (ret != OG_SUCCESS) {
            return ret;
        }
    }
    return OG_SUCCESS;
}

void cms_proc_msg_req_start_res(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    if (sizeof(cms_msg_req_start_res_t) > msg->msg_size) {
        CMS_LOG_ERR("msg size %u is invalid", msg->msg_size);
        return;
    }
    cms_msg_req_start_res_t* req = (cms_msg_req_start_res_t*)msg;
    req->name[CMS_NAME_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc start res, msg type %u, msg req %llu, scope %d, target node %u.", msg->msg_type,
        msg->msg_seq, req->scope, req->target_node);

    if (req->scope == CMS_MSG_SCOPE_CLUSTER) {
        ret = cms_start_res_cluster(msg, err_info, CMS_INFO_BUFFER_SIZE);
    } else {
        ret = cms_start_res_node(msg, err_info, CMS_INFO_BUFFER_SIZE);
    }
    CMS_SYNC_POINT_GLOBAL_START(CMS_SET_START_RES_FAILED_ABORT, NULL, 0);
    CMS_SYNC_POINT_GLOBAL_END;
    cms_reply_msg_res_start_res_to_server(msg, ret, err_info);
    CMS_LOG_INF("end proc start res, ret %d, msg type %u, msg req %llu, scope %d, target node %u", ret,
        msg->msg_type, msg->msg_seq, req->scope, req->target_node);
}

status_t cms_stop_all_res(cms_packet_head_t* msg, char* err_info, uint32 err_info_len)
{
    status_t ret = OG_SUCCESS;
    uint32 node_count = cms_get_gcc_node_count();
    cms_msg_req_stop_res_t* req = (cms_msg_req_stop_res_t*)msg;
    errno_t err = EOK;

    CMS_LOG_INF("begin stop all db res");
    req->scope = CMS_MSG_SCOPE_NODE;

    /* Float-IP: sweep all nodes (clear residual dual-bind), best-effort on peers. */
    {
        cms_res_t vip_res;
        if (cms_get_res_by_name(req->name, &vip_res) == OG_SUCCESS && cms_res_is_float_ip_res(&vip_res)) {
            bool32 scan_stop_failed = OG_FALSE;
            uint32 scan_holder = vip_res.run_node;

            CMS_LOG_INF("VIP cluster stop: sweep all nodes, res %s", req->name);
            cms_vip_desired_set(vip_res.res_id, OG_FALSE);
            cms_vip_sticky_clear(vip_res.res_id);
            for (uint32 i = 0; i < node_count; i++) {
                if (cms_node_is_invalid(i)) {
                    continue;
                }
                req->target_node = (uint16)i;
                ret = cms_stop_res_node(msg, err_info, err_info_len);
                if (ret != OG_SUCCESS) {
                    CMS_LOG_WAR("stop VIP on node %u failed (ignored), res %s", i, req->name);
                    if (cms_res_is_scanvip_res(&vip_res) &&
                        (i == g_cms_param->node_id || i == scan_holder)) {
                        scan_stop_failed = OG_TRUE;
                    }
                }
            }
            /*
             * Peer stop may fail (MES) and leave TARGET=ONLINE on that slot.
             * Force every node slot to TARGET/CUR OFFLINE so arbiter cannot
             * treat a stale peer ONLINE as "wants online" and auto-relocate.
             */
            for (uint32 i = 0; i < node_count; i++) {
                cms_res_stat_t st;

                if (cms_node_is_invalid(i)) {
                    continue;
                }
                if (i == g_cms_param->node_id) {
                    (void)cms_res_stopped(vip_res.res_id);
                    (void)cms_res_detect_offline(vip_res.res_id, NULL);
                    continue;
                }
                if (get_res_stat(i, vip_res.res_id, &st) != OG_SUCCESS) {
                    continue;
                }
                if (st.target_stat == CMS_RES_OFFLINE && st.cur_stat == CMS_RES_OFFLINE) {
                    continue;
                }
                st.target_stat = CMS_RES_OFFLINE;
                st.cur_stat = CMS_RES_OFFLINE;
                if (cms_stat_write_to_disk(i, vip_res.res_id, &st) != OG_SUCCESS) {
                    CMS_LOG_WAR("VIP cluster stop: force OFFLINE slot failed, node %u res %s",
                        i, req->name);
                } else {
                    CMS_LOG_INF("VIP cluster stop: forced OFFLINE on node %u res %s", i, req->name);
                }
            }
            (void)cms_set_res_run_node(vip_res.res_id, CMS_RES_INVALID_NODE_ID);
            if (cms_res_is_scanvip_res(&vip_res)) {
                cms_vip_conf_t conf;

                cms_scan_listener_refresh();
                if (cms_vip_load_conf(vip_res.name, &conf) != OG_SUCCESS ||
                    cms_scan_listener_wait_unbound(conf.vip, 3000) != OG_SUCCESS) {
                    scan_stop_failed = OG_TRUE;
                }
            }
            if (scan_stop_failed) {
                err = strcpy_s(err_info, err_info_len, "stop resource failed");
                if (SECUREC_UNLIKELY(err != EOK)) {
                    OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                    return OG_ERROR;
                }
                cms_securec_check(err);
                CMS_LOG_ERR("stop SCAN res failed, listener still active or holder stop failed, res %s",
                    req->name);
                return OG_ERROR;
            }
            CMS_LOG_INF("stop VIP res sweep done, res %s", req->name);
            return OG_SUCCESS;
        }
    }

    for (uint32 i = 0; i < node_count; i++) {
        if (cms_node_is_invalid(i)) {
            CMS_LOG_INF("skip invalid node, node id %u", i);
            continue;
        }
        
        req->target_node = i;
        ret = cms_stop_res_node(msg, err_info, err_info_len);
        if (ret != OG_SUCCESS) {
            CMS_LOG_ERR("stop one res faield, node id %u, res name %s", i, req->name);
            return ret;
        }
    }

    CMS_LOG_INF("stop all db res succ");
    return OG_SUCCESS;
}

static void cms_set_stop_forward_err_info(char *err_info, uint32 err_info_len, const cms_msg_res_stop_res_t *res)
{
    if (err_info == NULL || err_info_len == 0) {
        return;
    }
    err_info[0] = '\0';
    if (res != NULL && res->info[0] != '\0') {
        (void)strcpy_s(err_info, err_info_len, res->info);
        return;
    }
    (void)strcpy_s(err_info, err_info_len, "message forwarding failed");
}

status_t cms_msg_stop_res_send_to_other(uint16 node_id, cms_packet_head_t* head, uint32 timeout_ms, char* err_info,
    uint32 err_info_len)
{
    CMS_LOG_INF("begin cms stop res send to other, node_id = %u.", node_id);
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    cms_msg_req_stop_res_t* msg = (cms_msg_req_stop_res_t*)head;
    cms_msg_req_stop_res_t req = {0};
    cms_msg_res_stop_res_t res = {0};
    req.head.msg_type = msg->head.msg_type;
    req.head.msg_version = msg->head.msg_version;
    req.head.src_node = g_cms_param->node_id;
    req.head.dest_node = node_id;
    req.head.msg_size = sizeof(cms_msg_req_stop_res_t);
    req.head.msg_seq = msg->head.msg_seq;
    req.head.src_msg_seq = msg->head.src_msg_seq;
    req.scope = msg->scope;
    req.target_node = msg->target_node;
    err = strcpy_s(req.name, CMS_NAME_BUFFER_SIZE, msg->name);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_s failed, err %d, errno %d[%s]", err, errno, strerror(errno));
        return OG_ERROR;
    }

    err = memset_sp(&res, sizeof(cms_msg_res_stop_res_t), 0, sizeof(cms_msg_res_stop_res_t));
    if (err != EOK) {
        CMS_LOG_ERR("memset_s failed, err %d, errno %d[%s]", err, errno, strerror(errno));
        return OG_ERROR;
    }

    ret = cms_mes_request(&req.head, &res.head, timeout_ms);
    if (ret != OG_SUCCESS || res.result != 0) {
        CMS_LOG_ERR("mes request failed, ret %d, result %u, src node %u, dest node %u, info %s", ret, res.result,
            req.head.src_node, req.head.dest_node, res.info);
        cms_set_stop_forward_err_info(err_info, err_info_len, &res);
        return OG_ERROR;
    }
    CMS_LOG_INF("end cms stop res send to other, node_id = %u.", node_id);
    return OG_SUCCESS;
}

void cms_reply_msg_res_stop_res_to_server(cms_packet_head_t* req_msg, status_t ret, const char* info)
{
    if (strlen(info) > CMS_MAX_INFO_LEN) {
        CMS_LOG_ERR("stop resource result info is too long.");
        return;
    }

    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_stop_res_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_stop_res_t buf failed.");
        return;
    }
    cms_msg_res_stop_res_t *res = (cms_msg_res_stop_res_t*)cms_que_node_data(node);
    res->head.dest_node = req_msg->src_node;
    res->head.src_node = req_msg->dest_node;
    res->head.msg_size = sizeof(cms_msg_res_stop_res_t);
    res->head.msg_type = CMS_MSG_RES_STOP_RES;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req_msg->msg_seq;
    if (req_msg->need_ack == OG_TRUE) {
        res->head.is_ack = OG_TRUE;
        res->head.sid = req_msg->sid;
        res->head.rsn = req_msg->rsn;
    } else {
        res->head.is_ack = OG_FALSE;
    }
    res->result = ret;
    errno_t err = strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, info);
    if (err != EOK) {
        CMS_LOG_ERR("cms strcpy failed, CMS_INFO_BUFFER_SIZE %u, err %d, errno %d[%s]", CMS_INFO_BUFFER_SIZE,
            err, errno, strerror(errno));
        cms_que_free_node(node);
        return;
    }

    cms_enque(&g_cms_inst->send_que, node);
}

status_t cms_stop_res_cluster(cms_packet_head_t* msg, char* err_info, uint32 err_info_len)
{
    CMS_LOG_INF("begin cms stop res local.");
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    uint16 master_node = 0;
    errno_t err = EOK;

    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    if (is_master) {
        ret = cms_stop_all_res(msg, err_info, err_info_len);
        if (ret != OG_SUCCESS) {
            return ret;
        }
    } else {
        ret = cms_get_master_node(&master_node);
        if (ret != OG_SUCCESS || master_node >= CMS_MAX_NODE_COUNT) {
            err = strcpy_s(err_info, err_info_len, "cms get master node failed");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
            cms_securec_check(err);
            return OG_ERROR;
        }
        uint32 node_count = cms_get_gcc_node_count();
        // forwarding stop cluster res message to master
        ret = cms_msg_stop_res_send_to_other(master_node, msg, node_count * CMS_CMD_STOP_RES_TMOUT_MS, err_info,
            err_info_len);
        if (ret != OG_SUCCESS) {
            if (err_info[0] == '\0') {
                err = strcpy_s(err_info, err_info_len, "message forwarding failed");
                if (SECUREC_UNLIKELY(err != EOK)) {
                    OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                    return OG_ERROR;
                }
                cms_securec_check(err);
            }
            return ret;
        }
    }
    return OG_SUCCESS;
}

static status_t cms_stop_res_local_force(uint32 res_id, char* err_info)
{
    CMS_LOG_INF("begin cms stop res local by force.");
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    ret = cms_res_stop_by_force(res_id, OG_TRUE);
    if (ret != OG_SUCCESS) {
        if (ret == OG_TIMEDOUT) {
            err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "stop resource timeout");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
        } else {
            err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "stop resource failed");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
        }
        cms_securec_check(err);
        return ret;
    }

    ret = cms_create_res_disable(res_id);
    if (ret != OG_SUCCESS) {
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "create res disable file failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    CMS_LOG_INF("end cms stop res local by force.");
    return OG_SUCCESS;
}

static status_t cms_check_res_status(uint32 res_id, char* err_info, bool32 *already_stopped)
{
    errno_t err = EOK;
    status_t res_status = OG_SUCCESS;
    status_t ret = cms_res_check(res_id, &res_status);

    if (already_stopped != NULL) {
        *already_stopped = OG_FALSE;
    }
    if (ret != OG_SUCCESS) {
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "check resource failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }

    if (res_status != OG_SUCCESS) {
        if (res_status == OG_ERROR) {
            /* Cluster stop must be idempotent: already-OFFLINE nodes are success. */
            CMS_LOG_INF("resource has already been stopped, treat stop as success.");
            if (already_stopped != NULL) {
                *already_stopped = OG_TRUE;
            }
            return OG_SUCCESS;
        }
        
        if (res_status == OG_EAGAIN) {
            err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "resource work stat is abnormal");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
            cms_securec_check(err);
            return OG_ERROR;
        }

        if (res_status == OG_TIMEDOUT) {
            err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "Timeout while querying resource running status.");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
            cms_securec_check(err);
            return OG_ERROR;
        }

        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "Failed to query resource status due to unknown reason.");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t cms_stop_res_local(uint32 res_id, char* err_info)
{
    errno_t err = EOK;
    status_t ret = OG_SUCCESS;
    bool32 already_stopped = OG_FALSE;
    CMS_LOG_INF("begin cms stop res local.");

    ret = cms_check_res_status(res_id, err_info, &already_stopped);
    if (ret != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (already_stopped) {
        cms_res_t res_tmp;
        CMS_LOG_INF("skip stop script because resource is already stopped.");
        /*
         * Still mark TARGET/STAT OFFLINE for float-IP cluster sweeps. Skipping
         * left stale ONLINE peer slots and confused holder pick / auto-repair.
         */
        if (cms_get_res_by_id(res_id, &res_tmp) == OG_SUCCESS && cms_res_is_float_ip_res(&res_tmp)) {
            (void)cms_res_stopped(res_id);
            (void)cms_res_detect_offline(res_id, NULL);
            if (cms_res_is_scanvip_res(&res_tmp)) {
                cms_vip_conf_t conf;

                if (res_tmp.run_node == g_cms_param->node_id) {
                    (void)cms_set_res_run_node(res_id, CMS_RES_INVALID_NODE_ID);
                }
                cms_scan_listener_refresh();
                if (cms_vip_load_conf(res_tmp.name, &conf) != OG_SUCCESS ||
                    cms_scan_listener_wait_unbound(conf.vip, 3000) != OG_SUCCESS) {
                    err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "stop resource failed");
                    if (SECUREC_UNLIKELY(err != EOK)) {
                        OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                        return OG_ERROR;
                    }
                    cms_securec_check(err);
                    return OG_ERROR;
                }
            }
        }
        return OG_SUCCESS;
    }

    ret = cms_res_stop(res_id, OG_TRUE);
    if (ret != OG_SUCCESS) {
        if (ret == OG_TIMEDOUT) {
            err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "stop resource timeout");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
        } else {
            err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "stop resource failed");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
        }
        cms_securec_check(err);
        return ret;
    }

    ret = cms_create_res_disable(res_id);
    if (ret != OG_SUCCESS) {
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "create res disable file failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    CMS_LOG_INF("end cms stop res local.");
    return OG_SUCCESS;
}

static status_t cms_stop_res_remote(cms_packet_head_t* msg, uint32 res_id, char* err_info)
{
    CMS_LOG_INF("begin cms stop res remote.");
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    uint16 master_node = 0;
    errno_t err = EOK;
    cms_msg_req_stop_res_t* req = (cms_msg_req_stop_res_t*)msg;

    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    if (is_master) {
        ret = cms_msg_stop_res_send_to_other(req->target_node, msg, CMS_CMD_RECV_TMOUT_MS, err_info,
            CMS_INFO_BUFFER_SIZE);
        if (ret != OG_SUCCESS) {
            if (err_info[0] == '\0') {
                err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "message forwarding to target node failed");
                if (SECUREC_UNLIKELY(err != EOK)) {
                    OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                    return OG_ERROR;
                }
                cms_securec_check(err);
            }
            return ret;
        }
    } else {
        ret = cms_get_master_node(&master_node);
        if (ret != OG_SUCCESS || master_node >= CMS_MAX_NODE_COUNT) {
            err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "get master info failed");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
            cms_securec_check(err);
            return OG_ERROR;
        }
        ret = cms_msg_stop_res_send_to_other(master_node, msg, CMS_CMD_RECV_TMOUT_MS, err_info, CMS_INFO_BUFFER_SIZE);
        if (ret != OG_SUCCESS) {
            if (err_info[0] == '\0') {
                err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "message forwarding to master node failed");
                if (SECUREC_UNLIKELY(err != EOK)) {
                    OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                    return OG_ERROR;
                }
                cms_securec_check(err);
            }
            return ret;
        }
    }
    CMS_LOG_INF("end cms stop res remote.");
    return OG_SUCCESS;
}

status_t cms_stop_res_node(cms_packet_head_t* msg, char* err_info, uint32 err_info_len)
{
    status_t ret = OG_SUCCESS;
    uint32 res_id = -1;
    errno_t err = EOK;
    cms_msg_req_stop_res_t* req = (cms_msg_req_stop_res_t*)msg;
    cms_res_t stop_res;
    
    ret = cms_get_res_id_by_name(req->name, &res_id);
    if (ret != OG_SUCCESS) {
        err = strcpy_s(err_info, err_info_len, "resource is not found");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    /* Admin stop fences Desired; EXCLUSIVE peer clear during move must not. */
    if (req->scope != CMS_MSG_SCOPE_NODE_EXCLUSIVE &&
        cms_get_res_by_id(res_id, &stop_res) == OG_SUCCESS && cms_res_is_float_ip_res(&stop_res)) {
        cms_vip_desired_set(res_id, OG_FALSE);
        cms_vip_sticky_clear(res_id);
        /* NODE/FORCE: push FLOATIP_FENCE so peers clear local Desired and IP. */
        if (req->scope == CMS_MSG_SCOPE_NODE || req->scope == CMS_MSG_SCOPE_NODE_FORCE) {
            uint32 node_count = cms_get_gcc_node_count();
            uint32 i;
            cms_msg_req_stop_res_t fence = *req;

            fence.scope = CMS_MSG_SCOPE_FLOATIP_FENCE;
            for (i = 0; i < node_count; i++) {
                char peer_err[CMS_INFO_BUFFER_SIZE] = {0};
                if (cms_node_is_invalid(i) || i == g_cms_param->node_id) {
                    continue;
                }
                fence.target_node = (uint16)i;
                fence.head.dest_node = (uint16)i;
                if (cms_msg_stop_res_send_to_other((uint16)i, &fence.head, CMS_CMD_STOP_RES_TMOUT_MS,
                    peer_err, sizeof(peer_err)) != OG_SUCCESS) {
                    CMS_LOG_WAR("float-IP fence push to node %u failed (ignored), res %s", i, req->name);
                }
            }
        }
    }
    if (req->scope == CMS_MSG_SCOPE_FLOATIP_FENCE) {
        return cms_stop_res_local(res_id, err_info);
    }
    /* Move/exclusive clear: drop the local address only. Keep TARGET, Desired and run_node. */
    if (req->scope == CMS_MSG_SCOPE_NODE_EXCLUSIVE) {
        return cms_vip_exclusive_unbind(res_id);
    }
    if (req->target_node != OG_MAX_UINT16 && g_cms_param->node_id != req->target_node) {
        ret = cms_stop_res_remote(msg, res_id, err_info);
        if (ret != OG_SUCCESS) {
            return ret;
        }
    } else if (req->scope == CMS_MSG_SCOPE_NODE_FORCE) {
        ret = cms_stop_res_local_force(res_id, err_info);
        if (ret != OG_SUCCESS) {
            return ret;
        }
    } else {
        ret = cms_stop_res_local(res_id, err_info);
        if (ret != OG_SUCCESS) {
            return ret;
        }
    }
    return OG_SUCCESS;
}

void cms_proc_msg_req_stop_res(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    if (sizeof(cms_msg_req_stop_res_t) > msg->msg_size) {
        CMS_LOG_ERR("msg size %u is invalid", msg->msg_size);
        return;
    }
    cms_msg_req_stop_res_t* req = (cms_msg_req_stop_res_t*)msg;
    req->name[CMS_NAME_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc stop res, msg type %u, msg req %llu, scope %d, target node %u", msg->msg_type,
        msg->msg_seq, req->scope, req->target_node);
    if (req->scope == CMS_MSG_SCOPE_CLUSTER) {
        ret = cms_stop_res_cluster(msg, err_info, CMS_INFO_BUFFER_SIZE);
    } else {
        ret = cms_stop_res_node(msg, err_info, CMS_INFO_BUFFER_SIZE);
    }
    cms_reply_msg_res_stop_res_to_server(msg, ret, err_info);
    CMS_LOG_INF("end proc stop res, ret %d, msg type %u, msg req %llu, scope %d, target node %u", ret,
        msg->msg_type, msg->msg_seq, req->scope, req->target_node);
}

void cms_get_error_info(char *info)
{
    int32 err_code = 0;
    const char *err_msg = NULL;
    cm_get_error(&err_code, &err_msg, NULL);
    errno_t err = strcpy_s(info, CMS_INFO_BUFFER_SIZE, err_msg);
    MEMS_RETVOID_IFERR(err);
    cm_reset_error();
}

status_t cms_exec_add_res(cms_packet_head_t* msg, char* info, uint32 info_len)
{
    status_t ret = OG_SUCCESS;
    cms_msg_req_add_res_t* req = (cms_msg_req_add_res_t*)msg;
    char* name = req->name;
    char* type = req->type;
    char* group = req->group;
    char* attrs = req->attrs;

    ret = cms_add_res(name, type, group, attrs);
    if (ret != OG_SUCCESS) {
        cms_get_error_info(info);
        CMS_LOG_ERR("cms add res failed, ret %d, err info %s", ret, info);
    }
    return ret;
}

status_t cms_exec_edit_res(cms_packet_head_t *msg, char *info, uint32 info_len)
{
    cms_msg_req_edit_res_t *req = (cms_msg_req_edit_res_t *)msg;
    char *name = req->name;
    char *attrs = req->attrs;

    status_t ret = cms_edit_res(name, attrs);
    if (ret != OG_SUCCESS) {
        cms_get_error_info(info);
        CMS_LOG_ERR("cms edit res failed, ret %d, err info %s.", ret, info);
    }

    return ret;
}

status_t cms_exec_del_res(cms_packet_head_t* msg, char* info, uint32 info_len)
{
    cms_msg_req_del_res_t* req = (cms_msg_req_del_res_t*)msg;
    char* name = req->name;

    status_t ret = cms_del_res(name);
    if (ret != OG_SUCCESS) {
        cms_get_error_info(info);
        CMS_LOG_ERR("cms del res failed,not find name ret %d, err info %s", ret, info);
    }

    return ret;
}

status_t cms_exec_add_grp(cms_packet_head_t* msg, char* info, uint32 info_len)
{
    cms_msg_req_add_grp_t* req = (cms_msg_req_add_grp_t*)msg;
    char *group = req->group;
    status_t ret;

    ret = cms_add_resgrp(group);
    if (ret != OG_SUCCESS) {
        cms_get_error_info(info);
        CMS_LOG_ERR("cms add resgrp failed, ret %d, err info %s", ret, info);
    }

    return ret;
}

status_t cms_exec_del_grp(cms_packet_head_t* msg, char* info, uint32 info_len)
{
    cms_msg_req_del_grp_t* req = (cms_msg_req_del_grp_t*)msg;
    char *group = req->group;
    status_t ret;
    if (req->force != OG_TRUE) {
        ret = cms_del_resgrp(group);
    } else {
        ret = cms_del_resgrp_force(group);
    }
    if (ret != OG_SUCCESS) {
        cms_get_error_info(info);
        CMS_LOG_ERR("cms del resgrp failed, ret %d, err info %s", ret, info);
    }
    return ret;
}

status_t cms_exec_add_node(cms_packet_head_t* msg, char* info, uint32 info_len)
{
    cms_msg_req_add_node_t* req = (cms_msg_req_add_node_t*)msg;
    uint32 node_id = req->node_id;
    char *name = req->name;
    char *ip = req->ip;
    uint32 port = req->port;
    status_t ret;
    if (node_id == -1) {
        ret = cms_add_node(name, ip, port);
    } else {
        ret = cms_insert_node(node_id, name, ip, port);
    }
    if (ret != OG_SUCCESS) {
        cms_get_error_info(info);
        CMS_LOG_ERR("cms add node failed, ret %d, node id  %u, err info %s", ret, req->node_id, info);
    }
    return ret;
}

status_t cms_exec_del_node(cms_packet_head_t* msg, char* info, uint32 info_len)
{
    cms_msg_req_del_node_t* req = (cms_msg_req_del_node_t*)msg;
    if (cms_check_node_dead(req->node_id) != OG_TRUE){
        CMS_LOG_ERR("node %u is still alive", req->node_id);
        return OG_ERROR;
    }

    status_t ret = cms_del_node(req->node_id);
    if (ret != OG_SUCCESS) {
        cms_get_error_info(info);
        CMS_LOG_ERR("cms del node failed, ret %d, node id  %u, err info %s", ret, req->node_id, info);
    }
    return ret;
}

void cms_broadcast_update_local_gcc(void)
{
    cms_msg_req_update_local_gcc_t req = {0};
    req.head.dest_node = -1;
    req.head.src_node = g_cms_param->node_id;
    req.head.msg_type = CMS_MSG_REQ_UPDATE_LOCAL_GCC;
    req.head.msg_size = sizeof(cms_msg_req_update_local_gcc_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cm_now();
    req.head.src_msg_seq = 0;
    cms_broadcast_srv_msg((cms_packet_head_t*)&req);
    cms_load_gcc();
    cms_update_local_gcc();
}

status_t cms_init_add_node_req_to_master(cms_tool_msg_req_add_node_t* tool_req, cms_msg_req_add_node_t* req,
    char* err_info)
{
    errno_t err = EOK;
    req->head.msg_type = CMS_MSG_REQ_ADD_NODE;
    req->head.msg_size = sizeof(cms_msg_req_add_node_t);
    req->head.msg_version = CMS_MSG_VERSION;
    req->head.msg_seq = cm_now();
    req->head.src_msg_seq = 0;
    req->node_id = tool_req->node_id;
    req->port = tool_req->port;
    err = strcpy_sp(req->name, CMS_NAME_BUFFER_SIZE, tool_req->name);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_sp failed, CMS_NAME_BUFFER_SIZE %u, errno %d[%s]", CMS_NAME_BUFFER_SIZE,
            cm_get_os_error(), strerror(errno));
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy name failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    err = strcpy_sp(req->ip, OG_MAX_INST_IP_LEN, tool_req->ip);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_sp failed, CMS_IP_BUFFER_SIZE %u, errno %d[%s]", CMS_IP_BUFFER_SIZE,
            cm_get_os_error(), strerror(errno));
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy ip failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t cms_add_node_on_master(cms_packet_head_t* msg, char* err_info)
{
    status_t ret = OG_SUCCESS;
    uint16 master_node = -1;
    errno_t err = EOK;
    cms_msg_req_add_node_t req = {0};
    cms_msg_res_add_node_t res = {0};
    cms_tool_msg_req_add_node_t* tool_req = (cms_tool_msg_req_add_node_t*)msg;
    
    CMS_LOG_INF("begin add node on master, msg type %u, msg req %llu, node id %u, name %s", msg->msg_type,
        msg->msg_seq, tool_req->node_id, tool_req->name);
    ret = cms_get_master_node(&master_node);
    if (ret != OG_SUCCESS || master_node >= CMS_MAX_NODE_COUNT) {
        CMS_LOG_ERR("get master node failed, ret %d, master node %u", ret, master_node);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "get master info failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    
    if (cms_init_add_node_req_to_master(tool_req, &req, err_info) != OG_SUCCESS) {
        CMS_LOG_ERR("cms init add node req to master failed");
        return OG_ERROR;
    }

    CMS_LOG_INF("send srv msg add node to master, srv msg type %u, srv msg req %llu", req.head.msg_type,
        req.head.msg_seq);
    ret = cms_mes_send_cmd_to_other((cms_packet_head_t*)&req, (cms_packet_head_t*)&res, master_node);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("send srv msg add node to master failed, ret %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu", ret, msg->msg_type, msg->msg_seq, req.head.msg_type, req.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "send message to master failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        CMS_LOG_ERR("add node on master node failed, result %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu, srv res msg type %u, srv res msg seq %llu", res.result, msg->msg_type, msg->msg_seq,
            req.head.msg_type, req.head.msg_seq, res.head.msg_type, res.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    CMS_LOG_INF("add node on master succ, msg type %u, msg req %llu, srv msg type %u, srv msg seq %llu, "
        "srv res msg type %u, srv res msg seq %llu, node id %u, name %s", msg->msg_type, msg->msg_seq,
        req.head.msg_type, req.head.msg_seq, res.head.msg_type, res.head.msg_seq, tool_req->node_id,
        tool_req->name);
    return OG_SUCCESS;
}

static status_t cms_sync_gcc_backup(char* err_info)
{
    status_t ret = cms_backup_gcc_auto();
    if (ret != OG_SUCCESS) {
        errno_t err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "cms automatically backup gcc failed");
        if (err != EOK) {
            CMS_LOG_ERR("cms strcpy failed, CMS_INFO_BUFFER_SIZE %u, errno %d[%s]", CMS_INFO_BUFFER_SIZE,
                cm_get_os_error(), strerror(errno));
        }
    }
    return ret;
}

void cms_proc_uds_msg_req_add_node(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    if (sizeof(cms_tool_msg_req_add_node_t) > msg->msg_size) {
        CMS_LOG_ERR("pro uds msg req add node msg_size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_req_add_node_t* req = (cms_tool_msg_req_add_node_t*)msg;
    req->name[CMS_NAME_BUFFER_SIZE - 1] = 0;
    req->ip[CMS_IP_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc uds msg add node, msg type %u, msg req %llu, node id %u.", msg->msg_type,
        msg->msg_seq, req->node_id);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_tool_msg_res_add_node_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_add_node_t buf failed.");
        return;
    }
    cms_tool_msg_res_add_node_t* res = (cms_tool_msg_res_add_node_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_tool_msg_res_add_node_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_ADD_NODE;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.src_msg_seq = msg->msg_seq;
    res->head.msg_seq = cm_now();
    res->head.uds_sid = msg->uds_sid;
    if (is_master) {
        ret = cms_exec_add_node(msg, res->info, CMS_INFO_BUFFER_SIZE);
    } else {
        ret = cms_add_node_on_master(msg, res->info);
    }
    if (ret == OG_SUCCESS) {
        ret = cms_sync_gcc_backup(res->info);
    }
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
    cms_notify_load_gcc();
    CMS_LOG_INF("end proc uds msg add node, ret %d, is master %d, msg type %u, msg req %llu, node id %u.",
        ret, is_master, msg->msg_type, msg->msg_seq, req->node_id);
}

// 抬升oGRAC版本号，消息类型 CMS_CLI_MSG_REQ_UPGRADE，并等待oGRAC的响应
static status_t cms_send_upgrade_req(uint16 main_ver, uint16 major_ver, uint16 revision, uint16 inner)
{
    CMS_LOG_INF("begin send upgrade req to oGRACd");
    status_t ret = OG_SUCCESS;

    cms_cli_msg_req_upgrade_t req = {0};
    req.head.dest_node = -1;
    req.head.src_node = g_cms_param->node_id;
    req.head.msg_size = sizeof(cms_cli_msg_req_upgrade_t);
    req.head.msg_type = CMS_CLI_MSG_REQ_UPGRADE;
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cm_now();
    req.main_ver = main_ver;
    req.major_ver = major_ver;
    req.revision = revision;
    req.inner = inner;

    cms_cli_msg_res_upgrade_t res = {0};
    CMS_SYNC_POINT_GLOBAL_START(CMS_UPGRADE_CTD_VERSION_FAIL, &ret, OG_ERROR);
    ret = cms_uds_srv_request(&req.head, &res.head, sizeof(cms_cli_msg_res_upgrade_t), CMS_CLIENT_REQUEST_TIMEOUT);
    CMS_SYNC_POINT_GLOBAL_END;
    if (ret != OG_SUCCESS || res.result != OG_SUCCESS) {
        CMS_LOG_ERR("send upgrade msg failed, ret %d, result %d", ret, res.result);
        return OG_ERROR;
    }
    CMS_LOG_INF("send upgrade req msg succeed, msg type %u, msg seq %llu, res seq %llu, retsult %u",
        req.head.msg_type, req.head.msg_seq, res.head.msg_seq, res.result);
    return OG_SUCCESS;
}

static status_t cms_upgrade_other_node(uint16 main_ver, uint16 major_ver, uint16 revision, uint16 inner, uint8 node_id)
{
    CMS_LOG_INF("begin upgrade other node version, node id = %u", node_id);
    status_t ret = OG_SUCCESS;
    cms_msg_req_version_update_t req = {0};
    cms_msg_res_version_update_t res = {0};
    req.main_ver = main_ver;
    req.major_ver = major_ver;
    req.revision = revision;
    req.inner = inner;
    // 消息头构造
    req.head.msg_type = CMS_MSG_REQ_UPGRADE_LOCAL_VERSION;
    req.head.msg_size = sizeof(cms_msg_req_version_update_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cm_now();
    req.head.src_msg_seq = 0;
    CMS_SYNC_POINT_GLOBAL_START(CMS_UPGRADE_VERSION_SEND_SYNC_FAIL, &ret, OG_ERROR);
    ret = cms_mes_send_cmd_to_other((cms_packet_head_t*)&req, (cms_packet_head_t*)&res, node_id);
    CMS_SYNC_POINT_GLOBAL_END;

    if (ret != OG_SUCCESS || res.result != OG_SUCCESS) {
        CMS_LOG_ERR("upgrade local version node %u failed, ret %d, result %d, req msg_type %u, req msg_seq %llu,"
            " res msg_type %u, res msg_seq %llu", node_id, ret, res.result, req.head.msg_type, req.head.msg_seq,
            res.head.msg_type, res.head.msg_seq);
        return OG_ERROR;
    }

    CMS_LOG_INF("end upgrade node %u success, msg type %u, msg req %llu, res result %u, main_ver %u, major_ver %u, "
        "revision %u, inner %u", node_id, req.head.msg_type, req.head.msg_seq, res.result, req.main_ver,
        req.major_ver, req.revision, req.inner);
    return OG_SUCCESS;
}

static void cms_upgrade_res_msg_fill(cms_tool_msg_res_upgrade_t* res, cms_packet_head_t* msg)
{
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_tool_msg_res_upgrade_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_UPGRADE;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.src_msg_seq = msg->msg_seq;
    res->head.msg_seq = cm_now();
    res->head.uds_sid = msg->uds_sid;
    return;
}

// cms接收到cms tool的消息，启动升级
void cms_proc_uds_msg_req_upgrade(cms_packet_head_t* msg)
{
    CMS_LOG_INF("cms start upgrade");
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    errno_t err = EOK;
    upgrade_version_t cms_version = { 0 };
    if (sizeof(cms_tool_msg_req_upgrade_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req upgrade msg size %u is invalid.", msg->msg_size);
        return;
    }

    cms_tool_msg_req_upgrade_t* req = (cms_tool_msg_req_upgrade_t*)msg;

    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_tool_msg_res_upgrade_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_upgrade_t buf failed.");
        return;
    }
    cms_tool_msg_res_upgrade_t* res = (cms_tool_msg_res_upgrade_t*)cms_que_node_data(node);
    cms_upgrade_res_msg_fill(res, msg);

    cms_version.main = req->main_ver;
    cms_version.major = req->major_ver;
    cms_version.revision = req->revision;
    cms_version.inner = req->inner;
    // 获取一下内存的版本号，不允许降级
    const cms_gcc_t* read_gcc = cms_get_read_gcc();
    if (cms_dbversion_cmp(&cms_version, read_gcc)) {
        cms_release_gcc(&read_gcc);
        CMS_LOG_ERR("cms gcc version bigger than upgrade version.");
        res->result = OG_ERROR;
        err = strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, "cms gcc version bigger than upgrade version");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return;
        }
        cms_securec_check(err);
        cms_enque(&g_cms_inst->cli_send_que, node);
        return;
    }
    cms_release_gcc(&read_gcc);

    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    if (is_master) {
        ret = cms_exec_upgrade_version(msg, res->info, CMS_INFO_BUFFER_SIZE);
    } else {
        ret = cms_exec_upgrade_version_on_master(msg, res->info);
    }
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
    CMS_LOG_INF("end proc uds msg upgrade, msg type %u, msg req %llu, main_ver %u, major_ver %u, revision %u,"
        "inner %u", msg->msg_type, msg->msg_seq, req->main_ver, req->major_ver, req->revision, req->inner);
    return;
}

// 非 master节点转发升级消息给 master节点
status_t cms_exec_upgrade_version_on_master(cms_packet_head_t* msg, char* err_info)
{
    status_t ret = OG_SUCCESS;
    uint16 master_node = -1;
    errno_t err = EOK;
    cms_msg_req_version_update_t req = {0};
    cms_msg_res_version_update_t res = {0};
    cms_tool_msg_req_upgrade_t* tool_req = (cms_tool_msg_req_upgrade_t*)msg;
    CMS_LOG_INF("begin upgrade version on master, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    // 获取master id
    ret = cms_get_master_node(&master_node);
    if (ret != OG_SUCCESS || master_node >= CMS_MAX_NODE_COUNT) {
        CMS_LOG_ERR("get master node failed, ret %d, master node %u", ret, master_node);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "get master info failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    req.head.msg_type = CMS_MSG_REQ_VERSION_UPGRADE;
    req.head.msg_size = sizeof(cms_msg_req_version_update_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cm_now();
    req.head.src_msg_seq = 0;
    req.main_ver = tool_req->main_ver;
    req.major_ver = tool_req->major_ver;
    req.revision = tool_req->revision;
    req.inner = tool_req->inner;

    ret = cms_mes_send_cmd_to_other((cms_packet_head_t*)&req, (cms_packet_head_t*)&res, master_node);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("send srv msg upgrade_version to master failed, ret %d, srv msg type %u, srv msg seq %llu", ret,
            req.head.msg_type, req.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "send message to master failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        CMS_LOG_ERR("upgrade version on master node failed, result %d, srv msg type %u, srv msg seq %llu, "
            "res msg type %u, res msg seq %llu", res.result, req.head.msg_type, req.head.msg_seq, res.head.msg_type,
            res.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    CMS_LOG_INF("upgrade version on master succ, msg type %u, msg req %llu, srv msg type %u, srv msg seq %llu, "
        "res msg type %u, res msg seq %llu", msg->msg_type, msg->msg_seq, req.head.msg_type, req.head.msg_seq,
        res.head.msg_type, res.head.msg_seq);
    return OG_SUCCESS;
}

// master节点处理升级消息，主要分为三步，1、抬升oGRAC版本号 2、抬升gcc版本号 3、抬升本地内存版本号  4、抬升其他cms节点内存版本号
status_t cms_exec_upgrade_version(cms_packet_head_t* msg, char* info, uint32 info_len)
{
    CMS_LOG_INF("begin cms master node process upgrade");
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    cms_tool_msg_req_upgrade_t* req = (cms_tool_msg_req_upgrade_t*)msg;
    // 1、抬升oGRAC版本号
    ret = cms_send_upgrade_req(req->main_ver, req->major_ver, req->revision, req->inner);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("cms process oGRACd upgrade failed");
        err = strcpy_s(info, CMS_INFO_BUFFER_SIZE, "oGRAC upgrade failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    // 2、抬升gcc版本号
    CMS_SYNC_POINT_GLOBAL_START(CMS_UPGRADE_VERSION_WRITE_GCC_FAIL, &ret, OG_ERROR);
    ret = cms_update_gcc_ver(req->main_ver, req->major_ver, req->revision, req->inner);
    CMS_SYNC_POINT_GLOBAL_END;
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("cms upgrade local gcc failed");
        err = strcpy_s(info, CMS_INFO_BUFFER_SIZE, "cms upgrade local gcc failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    // 3、抬升本地内存版本号
    CMS_SYNC_POINT_GLOBAL_START(CMS_UPGRADE_VERSION_ABORT, NULL, 0);
    CMS_SYNC_POINT_GLOBAL_END;
    (void)cms_notify_load_gcc();

    // 4、抬升其他cms节点内存版本号
    uint32 node_count = cms_get_gcc_node_count();
    for (uint32 i = 0; i < node_count; i++) {
        if (i == g_cms_param->node_id || cms_node_is_invalid(i)) {
            continue;
        }
        ret = cms_upgrade_other_node(req->main_ver, req->major_ver, req->revision, req->inner, i);
        if (ret != OG_SUCCESS) {
            CMS_LOG_ERR("cms upgrade other node failed");
            err = strcpy_s(info, CMS_INFO_BUFFER_SIZE, "cms upgrade other node failed");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
            cms_securec_check(err);
            return OG_ERROR;
        }
    }
    CMS_LOG_INF("end cms master node process upgrade");
    return OG_SUCCESS;
}

bool32 cms_dbversion_cmp(const upgrade_version_t *cms_version, const cms_gcc_t* gcc_version)
{
    if (gcc_version->head.ver_main != cms_version->main) {
        return gcc_version->head.ver_main > cms_version->main;
    } else if (gcc_version->head.ver_major != cms_version->major) {
        return gcc_version->head.ver_major > cms_version->major;
    } else if (gcc_version->head.ver_revision != cms_version->revision) {
        return gcc_version->head.ver_revision > cms_version->revision;
    } else {
        return gcc_version->head.ver_inner > cms_version->inner;
    }
}

static status_t cms_get_resident_version(cms_tool_msg_res_version_t* res)
{
    if (cms_get_gcc_ver(&res->gcc_main_ver, &res->gcc_major_ver, &res->gcc_revision, &res->gcc_inner) != OG_SUCCESS) {
        CMS_LOG_ERR("get disk gcc ver failed");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

void cms_proc_uds_msg_req_version(cms_packet_head_t* msg)
{
    CMS_LOG_INF("cms start get version");
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;

    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_tool_msg_res_version_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_version_t buf failed.");
        return;
    }
    if (sizeof(cms_tool_msg_req_version_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req version msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_res_version_t* res = (cms_tool_msg_res_version_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_tool_msg_res_version_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_VERSION;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.src_msg_seq = msg->msg_seq;
    res->head.msg_seq = cm_now();
    res->head.uds_sid = msg->uds_sid;

    // 读取内存中的版本号
    const cms_gcc_t* read_gcc = cms_get_read_gcc();
    res->mem_main_ver = read_gcc->head.ver_main;
    res->mem_major_ver = read_gcc->head.ver_major;
    res->mem_revision = read_gcc->head.ver_revision;
    res->mem_inner = read_gcc->head.ver_inner;
    cms_release_gcc(&read_gcc);

    // 读取gcc中的版本号
    ret = cms_get_resident_version(res);
    res->result = ret;
    res->info[CMS_INFO_BUFFER_SIZE - 1] = 0;
    if (ret != OG_SUCCESS) {
        err = strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, "get gcc version failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return;
        }
        cms_securec_check(err);
    }
    cms_enque(&g_cms_inst->cli_send_que, node);
    CMS_LOG_INF("end get version, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    return;
}

status_t cms_del_node_on_master(cms_packet_head_t* msg, char* err_info)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    uint16 master_node = -1;
    cms_msg_req_del_node_t req = {0};
    cms_msg_res_del_node_t res = {0};
    cms_tool_msg_req_del_node_t* tool_req = (cms_tool_msg_req_del_node_t*)msg;
    
    CMS_LOG_INF("begin del node on master, msg type %u, msg req %llu, node id %u", msg->msg_type, msg->msg_seq,
        tool_req->node_id);
    ret = cms_get_master_node(&master_node);
    if (ret != OG_SUCCESS || master_node >= CMS_MAX_NODE_COUNT) {
        CMS_LOG_ERR("get master node failed, ret %d, master node %u", ret, master_node);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "get master info failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    req.head.msg_type = CMS_MSG_REQ_DEL_NODE;
    req.head.msg_size = sizeof(cms_msg_req_del_node_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cm_now();
    req.head.src_msg_seq = 0;
    req.node_id = tool_req->node_id;

    CMS_LOG_INF("send srv msg del node to master, srv msg type %u, srv msg req %llu", req.head.msg_type,
        req.head.msg_seq);
    ret = cms_mes_send_cmd_to_other((cms_packet_head_t*)&req, (cms_packet_head_t*)&res, master_node);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("send srv msg del node to master failed, ret %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu", ret, msg->msg_type, msg->msg_seq, req.head.msg_type, req.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "send message to master failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        CMS_LOG_ERR("del node on master node failed, result %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu, srv res msg type %u, srv res msg seq %llu", res.result, msg->msg_type, msg->msg_seq,
            req.head.msg_type, req.head.msg_seq, res.head.msg_type, res.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    CMS_LOG_INF("del node on master succ, msg type %u, msg req %llu, srv msg type %u, srv msg seq %llu, "
        "srv res msg type %u, srv res msg seq %llu, node id %u", msg->msg_type, msg->msg_seq, req.head.msg_type,
        req.head.msg_seq, res.head.msg_type, res.head.msg_seq, tool_req->node_id);
    return OG_SUCCESS;
}

void cms_proc_uds_msg_req_del_node(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    if (sizeof(cms_tool_msg_req_del_node_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req del node msg_size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_req_del_node_t* req = (cms_tool_msg_req_del_node_t*)msg;
    CMS_LOG_INF("begin proc uds msg del node, msg type %u, msg req %llu, node id %u", msg->msg_type, msg->msg_seq,
        req->node_id);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_tool_msg_res_del_node_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_del_node_t buf failed.");
        return;
    }
    cms_tool_msg_res_del_node_t* res = (cms_tool_msg_res_del_node_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_tool_msg_res_del_node_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_DEL_NODE;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.src_msg_seq = msg->msg_seq;
    res->head.msg_seq = cm_now();
    res->head.uds_sid = msg->uds_sid;
    if (is_master) {
        ret = cms_exec_del_node(msg, res->info, CMS_INFO_BUFFER_SIZE);
    } else {
        ret = cms_del_node_on_master(msg, res->info);
    }
    if (ret == OG_SUCCESS) {
        ret = cms_sync_gcc_backup(res->info);
    }
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
    cms_notify_load_gcc();
    CMS_LOG_INF("end proc uds msg del node, ret %d, is master %d, msg type %u, msg req %llu, node id %u", ret,
        is_master, msg->msg_type, msg->msg_seq, req->node_id);
}

status_t cms_init_add_grp_req_to_master(cms_tool_msg_req_add_grp_t* tool_req, cms_msg_req_add_grp_t* req,
    char* err_info)
{
    errno_t err = EOK;
    req->head.msg_type = CMS_MSG_REQ_ADD_GRP;
    req->head.msg_size = sizeof(cms_msg_req_add_grp_t);
    req->head.msg_version = CMS_MSG_VERSION;
    req->head.msg_seq = cm_now();
    req->head.src_msg_seq = 0;
    err = strcpy_sp(req->group, CMS_NAME_BUFFER_SIZE, tool_req->group);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_sp failed, CMS_NAME_BUFFER_SIZE %u, errno %d[%s]", CMS_NAME_BUFFER_SIZE,
            cm_get_os_error(), strerror(errno));
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy group failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t cms_add_grp_on_master(cms_packet_head_t* msg, char* err_info)
{
    status_t ret = OG_SUCCESS;
    uint16 master_node = -1;
    errno_t err = EOK;
    cms_msg_req_add_grp_t req = {0};
    cms_msg_res_add_grp_t res = {0};
    cms_tool_msg_req_add_grp_t* tool_req = (cms_tool_msg_req_add_grp_t*)msg;
    
    CMS_LOG_INF("begin add grp on master, msg type %u, msg req %llu, group %s", msg->msg_type, msg->msg_seq,
        tool_req->group);
    ret = cms_get_master_node(&master_node);
    if (ret != OG_SUCCESS || master_node >= CMS_MAX_NODE_COUNT) {
        CMS_LOG_ERR("get master node failed, ret %d, master node %u", ret, master_node);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "get master info failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }

    if (cms_init_add_grp_req_to_master(tool_req, &req, err_info) != OG_SUCCESS) {
        CMS_LOG_ERR("cms init add grp req to master failed");
        return OG_ERROR;
    }

    CMS_LOG_INF("send srv msg add grp to master, srv msg type %u, srv msg req %llu", req.head.msg_type,
        req.head.msg_seq);
    ret = cms_mes_send_cmd_to_other((cms_packet_head_t*)&req, (cms_packet_head_t*)&res, master_node);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("send srv msg add grp to master failed, ret %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu", ret, msg->msg_type, msg->msg_seq, req.head.msg_type, req.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "send message to master failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        CMS_LOG_ERR("add grp on master node failed, result %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu, srv res msg type %u, srv res msg seq %llu", res.result, msg->msg_type, msg->msg_seq,
            req.head.msg_type, req.head.msg_seq, res.head.msg_type, res.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    CMS_LOG_INF("add grp on master succ, msg type %u, msg req %llu, srv msg type %u, srv msg seq %llu, "
        "srv res msg type %u, srv res msg seq %llu, group %s", msg->msg_type, msg->msg_seq, req.head.msg_type,
        req.head.msg_seq, res.head.msg_type, res.head.msg_seq, tool_req->group);
    return OG_SUCCESS;
}

void cms_proc_uds_msg_req_add_grp(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    if (sizeof(cms_tool_msg_req_add_grp_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req add grp msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_req_add_grp_t* req = (cms_tool_msg_req_add_grp_t*)msg;
    req->group[CMS_NAME_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc uds msg add grp, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_tool_msg_res_add_grp_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_add_grp_t buf failed.");
        return;
    }
    cms_tool_msg_res_add_grp_t* res = (cms_tool_msg_res_add_grp_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_tool_msg_res_add_grp_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_ADD_GRP;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.src_msg_seq = msg->msg_seq;
    res->head.msg_seq = cm_now();
    res->head.uds_sid = msg->uds_sid;
    if (is_master) {
        ret = cms_exec_add_grp(msg, res->info, CMS_INFO_BUFFER_SIZE);
    } else {
        ret = cms_add_grp_on_master(msg, res->info);
    }
    if (ret == OG_SUCCESS) {
        ret = cms_sync_gcc_backup(res->info);
    }
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
    cms_notify_load_gcc();
    CMS_LOG_INF("end proc uds msg add grp, ret %d, is master %d, msg type %u, msg req %llu.", ret, is_master,
        msg->msg_type, msg->msg_seq);
}

status_t cms_init_del_grp_req_to_master(cms_tool_msg_req_del_grp_t* tool_req, cms_msg_req_del_grp_t* req,
    char* err_info)
{
    errno_t err = EOK;
    req->head.src_node = g_cms_param->node_id;
    req->head.msg_type = CMS_MSG_REQ_DEL_GRP;
    req->head.msg_size = sizeof(cms_msg_req_del_grp_t);
    req->head.msg_version = CMS_MSG_VERSION;
    req->head.msg_seq = cm_now();
    req->head.src_msg_seq = 0;
    req->force = tool_req->force;
    err = strcpy_sp(req->group, CMS_NAME_BUFFER_SIZE, tool_req->group);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_sp failed, CMS_NAME_BUFFER_SIZE %u, errno %d[%s]", CMS_NAME_BUFFER_SIZE,
            cm_get_os_error(), strerror(errno));
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy group failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t cms_del_grp_on_master(cms_packet_head_t* msg, char* err_info)
{
    status_t ret = OG_SUCCESS;
    uint16 master_node = -1;
    errno_t err = EOK;
    cms_msg_req_del_grp_t req = {0};
    cms_msg_res_del_grp_t res = {0};
    cms_tool_msg_req_del_grp_t* tool_req = (cms_tool_msg_req_del_grp_t*)msg;
    
    CMS_LOG_INF("begin del grp on master, msg type %u, msg req %llu, group %s, force %d", msg->msg_type, msg->msg_seq,
        tool_req->group, tool_req->force);
    ret = cms_get_master_node(&master_node);
    if (ret != OG_SUCCESS || master_node >= CMS_MAX_NODE_COUNT) {
        CMS_LOG_ERR("get master node failed, ret %d, master node %u", ret, master_node);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "get master info failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }

    if (cms_init_del_grp_req_to_master(tool_req, &req, err_info) != OG_SUCCESS) {
        CMS_LOG_ERR("cms init del grp req to master failed");
        return OG_ERROR;
    }

    CMS_LOG_INF("send srv msg del grp to master, srv msg type %u, srv msg req %llu", req.head.msg_type,
        req.head.msg_seq);
    ret = cms_mes_send_cmd_to_other((cms_packet_head_t*)&req, (cms_packet_head_t*)&res, master_node);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("send srv msg del grp to master failed, ret %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu", ret, msg->msg_type, msg->msg_seq, req.head.msg_type, req.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "send message to master failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        CMS_LOG_ERR("del grp on master node failed, result %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu, srv res msg type %u, srv res msg seq %llu", res.result, msg->msg_type, msg->msg_seq,
            req.head.msg_type, req.head.msg_seq, res.head.msg_type, res.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    CMS_LOG_INF("del grp on master succ, msg type %u, msg req %llu, srv msg type %u, srv msg seq %llu, "
        "srv res msg type %u, srv res msg seq %llu, group %s, force %d", msg->msg_type, msg->msg_seq,
        req.head.msg_type, req.head.msg_seq, res.head.msg_type, res.head.msg_seq, tool_req->group, tool_req->force);
    return OG_SUCCESS;
}

void cms_proc_uds_msg_req_del_grp(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    if (sizeof(cms_tool_msg_req_del_grp_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req del grp msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_req_del_grp_t* req = (cms_tool_msg_req_del_grp_t*)msg;
    req->group[CMS_NAME_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc uds msg del grp, msg type %u, msg req %llu, force %d.", msg->msg_type,
        msg->msg_seq, req->force);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_tool_msg_res_add_grp_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_add_grp_t buf failed.");
        return;
    }
    cms_tool_msg_res_add_grp_t* res = (cms_tool_msg_res_add_grp_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_tool_msg_res_del_grp_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_DEL_GRP;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.src_msg_seq = msg->msg_seq;
    res->head.msg_seq = cm_now();
    res->head.uds_sid = msg->uds_sid;
    if (is_master) {
        ret = cms_exec_del_grp(msg, res->info, CMS_INFO_BUFFER_SIZE);
    } else {
        ret = cms_del_grp_on_master(msg, res->info);
    }
    if (ret == OG_SUCCESS) {
        ret = cms_sync_gcc_backup(res->info);
    }
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
    cms_notify_load_gcc();
    CMS_LOG_INF("end proc uds msg del grp, ret %d, is master %d, msg type %u, msg req %llu.", ret, is_master,
        msg->msg_type, msg->msg_seq);
}

static status_t cms_init_add_res_req_to_master(cms_tool_msg_req_add_res_t* tool_req, cms_msg_req_add_res_t* req,
    char* err_info)
{
    errno_t err = EOK;
    req->head.msg_type = CMS_MSG_REQ_ADD_RES;
    req->head.msg_size = sizeof(cms_msg_req_add_res_t);
    req->head.msg_version = CMS_MSG_VERSION;
    req->head.msg_seq = cm_now();
    req->head.src_msg_seq = 0;
    err = strcpy_sp(req->name, CMS_NAME_BUFFER_SIZE, tool_req->name);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_sp failed, CMS_NAME_BUFFER_SIZE %u, errno %d[%s]", CMS_NAME_BUFFER_SIZE,
            cm_get_os_error(), strerror(errno));
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy name failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    err = strcpy_sp(req->type, CMS_NAME_BUFFER_SIZE, tool_req->type);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_sp failed, CMS_NAME_BUFFER_SIZE %u, errno %d[%s]", CMS_NAME_BUFFER_SIZE,
            cm_get_os_error(), strerror(errno));
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy type failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    err = strcpy_sp(req->group, CMS_NAME_BUFFER_SIZE, tool_req->group);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_sp failed, CMS_NAME_BUFFER_SIZE %u, errno %d[%s]", CMS_NAME_BUFFER_SIZE,
            cm_get_os_error(), strerror(errno));
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy group failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    err = strcpy_sp(req->attrs, CMS_RES_ATTRS_BUFFER_SIZE, tool_req->attrs);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_sp failed, CMS_RES_ATTRS_BUFFER_SIZE %u, errno %d[%s]", CMS_RES_ATTRS_BUFFER_SIZE,
            cm_get_os_error(), strerror(errno));
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy attrs failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t cms_add_res_on_master(cms_packet_head_t* msg, char* err_info)
{
    status_t ret = OG_SUCCESS;
    uint16 master_node = -1;
    errno_t err = EOK;
    cms_msg_req_add_res_t req = {0};
    cms_msg_res_add_res_t res = {0};
    cms_tool_msg_req_add_res_t* tool_req = (cms_tool_msg_req_add_res_t*)msg;
    
    CMS_LOG_INF("begin add res on master, msg type %u, msg req %llu, name %s", msg->msg_type, msg->msg_seq,
        tool_req->name);
    ret = cms_get_master_node(&master_node);
    if (ret != OG_SUCCESS || master_node >= CMS_MAX_NODE_COUNT) {
        CMS_LOG_ERR("get master node failed, ret %d, master node %u", ret, master_node);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "get master info failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }

    if (cms_init_add_res_req_to_master(tool_req, &req, err_info) != OG_SUCCESS) {
        CMS_LOG_ERR("cms init add res req to master failed");
        return OG_ERROR;
    }

    CMS_LOG_INF("send srv msg add res to master, srv msg type %u, srv msg req %llu", req.head.msg_type,
        req.head.msg_seq);
    ret = cms_mes_send_cmd_to_other((cms_packet_head_t*)&req, (cms_packet_head_t*)&res, master_node);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("send srv msg add res to master failed, ret %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu", ret, msg->msg_type, msg->msg_seq, req.head.msg_type, req.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "send message to master failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        CMS_LOG_ERR("add res on master node failed, result %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu, srv res msg tpye %d, srv res msg seq %llu", res.result, msg->msg_type, msg->msg_seq,
            req.head.msg_type, req.head.msg_seq, res.head.msg_type, res.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    CMS_LOG_INF("add res on master succ, msg type %u, msg req %llu, srv msg type %u, srv msg seq %llu, "
        "srv res msg type %u, srv res msg seq %llu, name %s", msg->msg_type, msg->msg_seq, req.head.msg_type,
        req.head.msg_seq, res.head.msg_type, res.head.msg_seq, tool_req->name);
    return OG_SUCCESS;
}

void cms_proc_uds_msg_req_add_res(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    if (sizeof(cms_tool_msg_req_add_res_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req add res msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_req_add_res_t* req = (cms_tool_msg_req_add_res_t*)msg;
    req->name[CMS_NAME_BUFFER_SIZE - 1] = 0;
    req->type[CMS_NAME_BUFFER_SIZE - 1] = 0;
    req->group[CMS_NAME_BUFFER_SIZE - 1] = 0;
    req->attrs[CMS_RES_ATTRS_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc uds msg add res, msg type %u, msg req %llu.", msg->msg_type, msg->msg_seq);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_tool_msg_res_add_res_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_add_res_t buf failed.");
        return;
    }
    cms_tool_msg_res_add_res_t* res = (cms_tool_msg_res_add_res_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_tool_msg_res_add_res_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_ADD_RES;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.src_msg_seq = msg->msg_seq;
    res->head.msg_seq = cm_now();
    res->head.uds_sid = msg->uds_sid;
    if (is_master) {
        ret = cms_exec_add_res(msg, res->info, CMS_INFO_BUFFER_SIZE);
    } else {
        ret = cms_add_res_on_master(msg, res->info);
    }
    if (ret == OG_SUCCESS) {
        ret = cms_sync_gcc_backup(res->info);
    }
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
    cms_notify_load_gcc();
    CMS_LOG_INF("end proc uds msg add res, ret %d, is master %d, msg type %u, msg req %llu.", ret, is_master,
        msg->msg_type, msg->msg_seq);
}

status_t cms_init_edit_res_req_to_master(cms_tool_msg_req_edit_res_t* tool_req, cms_msg_req_edit_res_t* req,
    char* err_info)
{
    errno_t err = EOK;
    req->head.msg_type = CMS_MSG_REQ_EDIT_RES;
    req->head.msg_size = sizeof(cms_msg_req_edit_res_t);
    req->head.msg_version = CMS_MSG_VERSION;
    req->head.msg_seq = cm_now();
    req->head.src_msg_seq = 0;
    err = strcpy_sp(req->name, CMS_NAME_BUFFER_SIZE, tool_req->name);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_sp failed, CMS_NAME_BUFFER_SIZE %u, errno %d[%s]", CMS_NAME_BUFFER_SIZE,
            cm_get_os_error(), strerror(errno));
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy name failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    err = strcpy_sp(req->attrs, CMS_RES_ATTRS_BUFFER_SIZE, tool_req->attrs);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_sp failed, CMS_RES_ATTRS_BUFFER_SIZE %u, errno %d[%s]", CMS_RES_ATTRS_BUFFER_SIZE,
            cm_get_os_error(), strerror(errno));
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy attrs failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t cms_edit_res_on_master(cms_packet_head_t* msg, char* err_info)
{
    status_t ret = OG_SUCCESS;
    uint16 master_node = -1;
    errno_t err = EOK;
    cms_msg_req_edit_res_t req = {0};
    cms_msg_res_edit_res_t res = {0};
    cms_tool_msg_req_edit_res_t* tool_req = (cms_tool_msg_req_edit_res_t*)msg;
    
    CMS_LOG_INF("begin edit res on master, msg type %u, msg req %llu, name %s", msg->msg_type, msg->msg_seq,
        tool_req->name);
    ret = cms_get_master_node(&master_node);
    if (ret != OG_SUCCESS || master_node >= CMS_MAX_NODE_COUNT) {
        CMS_LOG_ERR("get master node failed, ret %d, master node %u", ret, master_node);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "get master info failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }

    if (cms_init_edit_res_req_to_master(tool_req, &req, err_info) != OG_SUCCESS) {
        CMS_LOG_ERR("cms init edit res req to master failed");
        return OG_ERROR;
    }
    
    CMS_LOG_INF("send srv msg edit res to master, srv msg type %u, srv msg req %llu", req.head.msg_type,
        req.head.msg_seq);
    ret = cms_mes_send_cmd_to_other((cms_packet_head_t*)&req, (cms_packet_head_t*)&res, master_node);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("send srv msg edit res to master failed, ret %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu", ret, msg->msg_type, msg->msg_seq, req.head.msg_type, req.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "send message to master failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        CMS_LOG_ERR("edit res on master node failed, result %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu, srv res msg type %u, srv res msg seq %llu", res.result, msg->msg_type, msg->msg_seq,
            req.head.msg_type, req.head.msg_seq, res.head.msg_type, res.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    CMS_LOG_INF("edit res on master succ, msg type %u, msg req %llu, srv msg type %u, srv msg seq %llu, "
        "srv res msg type %u, srv res msg seq %llu, name %s", msg->msg_type, msg->msg_seq, req.head.msg_type,
        req.head.msg_seq, res.head.msg_type, res.head.msg_seq, tool_req->name);
    return OG_SUCCESS;
}

void cms_proc_uds_msg_req_edit_res(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    if (sizeof(cms_tool_msg_req_edit_res_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req edit res msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_req_edit_res_t* req = (cms_tool_msg_req_edit_res_t*)msg;
    req->name[CMS_NAME_BUFFER_SIZE - 1] = 0;
    req->attrs[CMS_RES_ATTRS_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc uds msg edit res, msg type %u, msg req %llu.", msg->msg_type, msg->msg_seq);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_tool_msg_res_edit_res_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_edit_res_t buf failed.");
        return;
    }
    cms_tool_msg_res_edit_res_t* res = (cms_tool_msg_res_edit_res_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_tool_msg_res_edit_res_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_EDIT_RES;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.src_msg_seq = msg->msg_seq;
    res->head.msg_seq = cm_now();
    res->head.uds_sid = msg->uds_sid;
    if (is_master) {
        ret = cms_exec_edit_res(msg, res->info, CMS_INFO_BUFFER_SIZE);
    } else {
        ret = cms_edit_res_on_master(msg, res->info);
    }
    if (ret == OG_SUCCESS) {
        ret = cms_sync_gcc_backup(res->info);
    }
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
    cms_notify_load_gcc();
    CMS_LOG_INF("end proc uds msg edit res, ret %d, is master %d, msg type %u, msg req %llu.", ret, is_master,
        msg->msg_type, msg->msg_seq);
}

status_t cms_init_del_res_req_to_master(cms_tool_msg_req_del_res_t* tool_req, cms_msg_req_del_res_t* req,
    char* err_info)
{
    errno_t err = EOK;
    req->head.msg_type = CMS_MSG_REQ_DEL_RES;
    req->head.msg_size = sizeof(cms_msg_req_del_res_t);
    req->head.msg_version = CMS_MSG_VERSION;
    req->head.msg_seq = cm_now();
    req->head.src_msg_seq = 0;
    err = strcpy_sp(req->name, CMS_NAME_BUFFER_SIZE, tool_req->name);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_sp failed, CMS_NAME_BUFFER_SIZE %u, errno %d[%s]", CMS_NAME_BUFFER_SIZE,
            cm_get_os_error(), strerror(errno));
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy name failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t cms_del_res_on_master(cms_packet_head_t* msg, char* err_info)
{
    status_t ret = OG_SUCCESS;
    uint16 master_node = -1;
    errno_t err = EOK;
    cms_msg_req_del_res_t req = {0};
    cms_msg_res_del_res_t res = {0};
    cms_tool_msg_req_del_res_t* tool_req = (cms_tool_msg_req_del_res_t*)msg;
    
    CMS_LOG_INF("begin del res on master, msg type %u, msg req %llu, name %s", msg->msg_type, msg->msg_seq,
        tool_req->name);
    ret = cms_get_master_node(&master_node);
    if (ret != OG_SUCCESS || master_node >= CMS_MAX_NODE_COUNT) {
        CMS_LOG_ERR("get master node failed, ret %d, master node %u", ret, master_node);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "get master info failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
   
    if (cms_init_del_res_req_to_master(tool_req, &req, err_info) != OG_SUCCESS) {
        CMS_LOG_ERR("cms init del res req to master failed");
        return OG_ERROR;
    }
    
    CMS_LOG_INF("send srv msg del res to master, srv msg type %u, srv msg req %llu", req.head.msg_type,
        req.head.msg_seq);
    ret = cms_mes_send_cmd_to_other((cms_packet_head_t*)&req, (cms_packet_head_t*)&res, master_node);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("send srv msg del res to master failed, ret %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu", ret, msg->msg_type, msg->msg_seq, req.head.msg_type, req.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "send message to master failed");
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        CMS_LOG_ERR("del res on master node failed, result %d, msg type %u, msg req %llu, srv msg type %u,"
            " srv msg seq %llu, srv res msg type %u, srv res msg req %llu", res.result, msg->msg_type, msg->msg_seq,
            req.head.msg_type, req.head.msg_seq, res.head.msg_type, res.head.msg_seq);
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    CMS_LOG_INF("del res on master succ, msg type %u, msg req %llu, srv msg type %u, srv msg seq %llu, "
        "srv res msg type %u, srv res msg seq %llu, name %s", msg->msg_type, msg->msg_seq, req.head.msg_type,
        req.head.msg_seq, res.head.msg_type, res.head.msg_seq, tool_req->name);
    return OG_SUCCESS;
}

void cms_proc_uds_msg_req_del_res(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    if (sizeof(cms_tool_msg_req_del_res_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req del res msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_req_del_res_t* req = (cms_tool_msg_req_del_res_t*)msg;
    req->name[CMS_NAME_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc uds msg del res, msg type %u, msg req %llu.", msg->msg_type, msg->msg_seq);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_tool_msg_res_del_res_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_del_res_t buf failed.");
        return;
    }
    cms_tool_msg_res_del_res_t* res = (cms_tool_msg_res_del_res_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_tool_msg_res_del_res_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_DEL_RES;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.src_msg_seq = msg->msg_seq;
    res->head.msg_seq = cm_now();
    res->head.uds_sid = msg->uds_sid;
    if (is_master) {
        ret = cms_exec_del_res(msg, res->info, CMS_INFO_BUFFER_SIZE);
    } else {
        ret = cms_del_res_on_master(msg, res->info);
    }
    if (ret == OG_SUCCESS) {
        ret = cms_sync_gcc_backup(res->info);
    }
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
    cms_notify_load_gcc();
    CMS_LOG_INF("end proc uds msg del res, ret %d, is master %d, msg type %u, msg req %llu.", ret, is_master,
        msg->msg_type, msg->msg_seq);
}

void cms_proc_msg_req_update_local_gcc(cms_packet_head_t* msg)
{
    if (msg->src_node != msg->dest_node) {
        cms_load_gcc();
        cms_update_local_gcc();
        // trigger gcc_auto_bak
        g_cms_inst->gcc_auto_bak.is_backuping = OG_FALSE;
    }
}

void cms_proc_msg_req_dis_conn(cms_packet_head_t *msg)
{
    status_t ret = OG_SUCCESS;
    timeval_t tv_begin;

    CMS_LOG_INF("begin proc disconnect req, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    cms_record_io_stat_begin(CMS_IO_RECORD_UNREGISTER, &tv_begin);
    if (sizeof(cms_cli_msg_req_dis_conn_t) > msg->msg_size) {
        CMS_LOG_ERR("res disconnect msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_cli_msg_req_dis_conn_t *req = (cms_cli_msg_req_dis_conn_t *)msg;
    req->res_type[CMS_MAX_RES_TYPE_LEN - 1] = 0;
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_cli_msg_res_dis_conn_t));
    if (node == NULL) {
        cms_record_io_stat_end(CMS_IO_RECORD_UNREGISTER, &tv_begin, OG_ERROR);
        CMS_LOG_ERR("cms malloc msg cms_cli_msg_res_dis_conn_t buf failed.");
        return;
    }
    cms_cli_msg_res_dis_conn_t* res = (cms_cli_msg_res_dis_conn_t*)cms_que_node_data(node);

    ret = cms_res_dis_conn(req->res_type, req->inst_id);
    if (ret != OG_SUCCESS) {
        cms_record_io_stat_end(CMS_IO_RECORD_UNREGISTER, &tv_begin, OG_ERROR);
        CMS_LOG_ERR("res disconnect failed, inst id %u, msg type %u, msg req %llu", req->inst_id, msg->msg_type,
            msg->msg_seq);
    } else {
        cms_record_io_stat_end(CMS_IO_RECORD_UNREGISTER, &tv_begin, OG_SUCCESS);
    }

    res->result = ret;
    res->head.dest_node = -1;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(cms_cli_msg_res_dis_conn_t);
    res->head.msg_type = CMS_CLI_MSG_RES_DIS_CONN;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req->head.msg_seq;
    CMS_LOG_INF("end proc disconnect req, msg type %u, msg req %llu, result %d",
        msg->msg_type, msg->msg_seq, res->result);
    cms_enque(&g_cms_inst->cli_send_que, node);
}

void cms_proc_msg_req_set_work_stat(cms_packet_head_t *msg)
{
    CMS_LOG_INF("begin proc set work stat req, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    timeval_t tv_begin;
    cms_record_io_stat_begin(CMS_IO_RECORD_SET_WORK_STAT, &tv_begin);
    if (sizeof(cms_cli_msg_req_set_work_stat_t) > msg->msg_size) {
        CMS_LOG_ERR("proc set work stat req msg size %u is invalid.", msg->msg_size);
        return;
    }

    cms_cli_msg_req_set_work_stat_t* req = (cms_cli_msg_req_set_work_stat_t*)msg;
    req->res_type[CMS_MAX_RES_TYPE_LEN - 1] = 0;

    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_cli_msg_res_set_work_stat_t));
    if (node == NULL) {
        cms_record_io_stat_end(CMS_IO_RECORD_SET_WORK_STAT, &tv_begin, OG_ERROR);
        CMS_LOG_ERR("cms malloc msg cms_cli_msg_res_set_work_stat_t buf failed.");
        return;
    }
    cms_cli_msg_res_set_work_stat_t* res = (cms_cli_msg_res_set_work_stat_t*)cms_que_node_data(node);

    if (req->work_stat == RC_JOINED) {
        CMS_SYNC_POINT_GLOBAL_START(CMS_RES_REFORM_TO_JOINED_ABORT, NULL, 0);
        CMS_SYNC_POINT_GLOBAL_END;
    }
    res->result = cms_res_set_workstat(req->res_type, req->inst_id, req->work_stat);

    if (res->result != OG_SUCCESS) {
        cms_record_io_stat_end(CMS_IO_RECORD_SET_WORK_STAT, &tv_begin, OG_ERROR);
    } else {
        cms_record_io_stat_end(CMS_IO_RECORD_SET_WORK_STAT, &tv_begin, OG_SUCCESS);
    }
    res->head.dest_node = -1;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(cms_cli_msg_res_set_work_stat_t);
    res->head.msg_type = CMS_CLI_MSG_RES_SET_WORK_STAT;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req->head.msg_seq;

    CMS_LOG_INF("end proc set work stat req, msg type %u, msg req %llu, set work stat(%d) result %d",
        msg->msg_type, msg->msg_seq, req->work_stat, res->result);
    cms_enque(&g_cms_inst->cli_send_que, node);
}

void cms_proc_msg_req_stat_chg(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    if (sizeof(cms_msg_req_stat_chg_t) > msg->msg_size) {
        CMS_LOG_ERR("msg size %u is invalid", msg->msg_size);
        return;
    }
    cms_msg_req_stat_chg_t* req = (cms_msg_req_stat_chg_t*)msg;
    CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
        "begin proc stat chg req, msg type %u, msg req %llu, res id %u, version %llu",
        msg->msg_type, msg->msg_seq, req->res_id, req->version);
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_cli_msg_res_stat_chg_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_cli_msg_res_stat_chg_t buf failed.");
        return;
    }
    cms_cli_msg_res_stat_chg_t *res = (cms_cli_msg_res_stat_chg_t*)cms_que_node_data(node);
    res->head.dest_node = -1;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(cms_cli_msg_res_stat_chg_t);
    res->head.msg_type = CMS_CLI_MSG_RES_STAT_CHG;
    res->head.src_msg_seq = req->head.msg_seq;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->stat.inst_count = 0;

    ret = cms_get_cluster_stat(req->res_id, req->version, &res->stat);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("proc stat chg req failed, msg type %u, msg req %llu, res id %u, version %llu", msg->msg_type,
            msg->msg_seq, req->res_id, req->version);
        cms_que_free_node(node);
        return;
    }
    CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
        "end proc stat chg req, msg type %u, msg req %llu, res id %u, version %llu", msg->msg_type,
        msg->msg_seq, req->res_id, res->stat.version);
    cms_enque(&g_cms_inst->cli_send_que, node);
}

#ifdef DB_DEBUG_VERSION
void cms_proc_msg_req_stat_chg_new(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    cms_msg_req_stat_chg_new_t* new_req = (cms_msg_req_stat_chg_new_t*)msg;
    if (new_req->fake_flag) {
        CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20, "cms is receiving the latest the message.");
    }
    CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
        "begin proc stat chg req, msg type %u, msg req %llu, res id %u, version %llu",
        msg->msg_type, msg->msg_seq, new_req->res_id, new_req->version);
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_cli_msg_res_stat_chg_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_cli_msg_res_stat_chg_t buf failed.");
        return;
    }
    cms_cli_msg_res_stat_chg_t *res = (cms_cli_msg_res_stat_chg_t*)cms_que_node_data(node);
    res->head.dest_node = -1;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(cms_cli_msg_res_stat_chg_t);
    res->head.msg_type = CMS_CLI_MSG_RES_STAT_CHG;
    res->head.src_msg_seq = new_req->head.msg_seq;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->stat.inst_count = 0;

    ret = cms_get_cluster_stat(new_req->res_id, new_req->version, &res->stat);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("proc stat chg req failed, msg type %u, msg req %llu, res id %u, version %llu", msg->msg_type,
            msg->msg_seq, new_req->res_id, new_req->version);
        cms_que_free_node(node);
        return;
    }
    CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
        "end proc stat chg req, msg type %u, msg req %llu, res id %u, version %llu", msg->msg_type,
        msg->msg_seq, new_req->res_id, res->stat.version);
    cms_enque(&g_cms_inst->cli_send_que, node);
}
#endif

void cms_proc_msg_req_cli_hb(cms_packet_head_t* msg)
{
    uint32 cms_res_id;
    uint64 version;
    if (sizeof(cms_cli_msg_req_hb_t) > msg->msg_size) {
        CMS_LOG_ERR("req cli hb msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_cli_msg_req_hb_t* req = (cms_cli_msg_req_hb_t*)msg;
    req->res_type[CMS_MAX_RES_TYPE_LEN - 1] = 0;

    CMS_LOG_DEBUG_INF("begin proc hb req, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    if (cms_get_res_id_by_type(req->res_type, &cms_res_id) != OG_SUCCESS) {
        CMS_LOG_ERR("get res id by type faield, mst type %d, msg seq %llu.", msg->msg_type, msg->msg_seq);
        return;
    }

    cms_res_hb(cms_res_id);

    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_cli_msg_res_hb_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_cli_msg_res_hb_t buf failed.");
        return;
    }
    cms_cli_msg_res_hb_t *res = (cms_cli_msg_res_hb_t*)cms_que_node_data(node);
    res->head.dest_node = -1;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(cms_cli_msg_res_hb_t);
    res->head.msg_type = CMS_CLI_MSG_RES_HB;
    res->head.src_msg_seq = req->head.msg_seq;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    if (cms_get_stat_version(&version) == OG_SUCCESS) {
        res->version = version;
    } else {
        res->version = 0;
    }

    CMS_LOG_DEBUG_INF("end proc hb req, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    cms_enque(&g_cms_inst->cli_send_que, node);
}

void cms_proc_msg_req_get_cluster_res_stat(cms_packet_head_t* msg)
{
    timeval_t tv_begin;
    status_t ret = OG_SUCCESS;

    CMS_LOG_DEBUG_INF("begin proc get res stat req, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    cms_record_io_stat_begin(CMS_IO_RECORD_GET_STAT_LIST1, &tv_begin);
    if (sizeof(cms_cli_msg_req_get_res_stat_t) > msg->msg_size) {
        cms_record_io_stat_end(CMS_IO_RECORD_GET_STAT_LIST1, &tv_begin, OG_ERROR);
        CMS_LOG_ERR("proc get res stat req msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_cli_msg_req_get_res_stat_t* req = (cms_cli_msg_req_get_res_stat_t*)msg;
    req->res_type[CMS_MAX_RES_TYPE_LEN - 1] = 0;

    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_cli_msg_res_get_res_stat_t));
    if (node == NULL) {
        cms_record_io_stat_end(CMS_IO_RECORD_GET_STAT_LIST1, &tv_begin, OG_ERROR);
        CMS_LOG_ERR("cms malloc msg cms_cli_msg_res_get_res_stat_t buf failed.");
        return;
    }
    cms_cli_msg_res_get_res_stat_t *res = (cms_cli_msg_res_get_res_stat_t*)cms_que_node_data(node);
    errno_t errcode = memset_s(res, sizeof(cms_cli_msg_res_get_res_stat_t), 0, sizeof(cms_cli_msg_res_get_res_stat_t));
    if (errcode != EOK) {
        cms_record_io_stat_end(CMS_IO_RECORD_GET_STAT_LIST1, &tv_begin, OG_ERROR);
        CMS_LOG_ERR("memset_s failed");
        return;
    }

    res->head.dest_node = -1;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(cms_cli_msg_res_get_res_stat_t);
    res->head.msg_type = CMS_CLI_MSG_RES_GET_RES_STAT;
    res->head.src_msg_seq = req->head.msg_seq;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->stat.inst_count = 0;

    CMS_SYNC_POINT_GLOBAL_START(CMS_GET_CLUSTER_STAT_FAIL, &ret, OG_ERROR);
    ret = cms_get_cluster_stat_bytype(req->res_type, 0, &res->stat);
    CMS_SYNC_POINT_GLOBAL_END;
    if (ret != OG_SUCCESS) {
        cms_record_io_stat_end(CMS_IO_RECORD_GET_STAT_LIST1, &tv_begin, OG_ERROR);
        CMS_LOG_ERR("get all res stat failed, ret %d, res type %s, msg type %u, msg req %llu", ret, req->res_type,
            msg->msg_type, msg->msg_seq);
    } else {
        cms_record_io_stat_end(CMS_IO_RECORD_GET_STAT_LIST1, &tv_begin, OG_SUCCESS);
    }
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
    CMS_LOG_DEBUG_INF("end proc get res stat req, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
}

void cms_proc_msg_req_set_res_data(cms_packet_head_t* msg)
{
    CMS_LOG_INF("begin proc set res data req, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    timeval_t tv_begin;
    cms_record_io_stat_begin(CMS_IO_RECORD_SET_DATA_NEW, &tv_begin);
    if (sizeof(cms_cli_msg_req_set_data_t) - CMS_MAX_RES_DATA_SIZE > msg->msg_size) {
        cms_record_io_stat_end(CMS_IO_RECORD_SET_DATA_NEW, &tv_begin, OG_ERROR);
        CMS_LOG_ERR("proc set res data req msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_cli_msg_req_set_data_t* req = (cms_cli_msg_req_set_data_t*)msg;
    req->res_type[CMS_MAX_RES_TYPE_LEN - 1] = 0;
    if (sizeof(cms_cli_msg_req_set_data_t) - (sizeof(req->data) - req->data_size) != msg->msg_size) {
        cms_record_io_stat_end(CMS_IO_RECORD_SET_DATA_NEW, &tv_begin, OG_ERROR);
        CMS_LOG_ERR("proc set res data req msg size %u is invalid.", msg->msg_size);
        return;
    }
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_cli_msg_res_set_data_t));
    if (node == NULL) {
        cms_record_io_stat_end(CMS_IO_RECORD_SET_DATA_NEW, &tv_begin, OG_ERROR);
        CMS_LOG_ERR("cms malloc msg cms_cli_msg_res_set_data_t buf failed.");
        return;
    }
    cms_cli_msg_res_set_data_t* res = (cms_cli_msg_res_set_data_t*)cms_que_node_data(node);

    res->result = cms_stat_set_res_data(req->res_type, req->slot_id, req->data, req->data_size, req->old_version);
    res->head.dest_node = -1;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(cms_cli_msg_res_set_data_t);
    res->head.msg_type = CMS_CLI_MSG_RES_SET_RES_DATA;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req->head.msg_seq;
    CMS_LOG_INF("begin proc set res data req, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    if (res->result != OG_SUCCESS) {
        CMS_LOG_ERR("cms stat set res data failed");
        cms_record_io_stat_end(CMS_IO_RECORD_SET_DATA_NEW, &tv_begin, OG_ERROR);
    } else {
        cms_record_io_stat_end(CMS_IO_RECORD_SET_DATA_NEW, &tv_begin, OG_SUCCESS);
    }
    CMS_LOG_DEBUG_INF("end proc set res data req, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    cms_enque(&g_cms_inst->cli_send_que, node);
}

void cms_proc_msg_req_get_res_data(cms_packet_head_t* msg)
{
    CMS_LOG_DEBUG_INF("begin proc get res data req, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    timeval_t tv_begin;
    cms_record_io_stat_begin(CMS_IO_RECORD_GET_DATA_NEW, &tv_begin);
    if (sizeof(cms_cli_msg_req_get_data_t) > msg->msg_size) {
        cms_record_io_stat_end(CMS_IO_RECORD_GET_DATA_NEW, &tv_begin, OG_ERROR);
        CMS_LOG_ERR("proc get res data req msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_cli_msg_req_get_data_t* req = (cms_cli_msg_req_get_data_t*)msg;
    req->res_type[CMS_MAX_RES_TYPE_LEN - 1] = 0;
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_cli_msg_res_get_data_t));
    if (node == NULL) {
        cms_record_io_stat_end(CMS_IO_RECORD_GET_DATA_NEW, &tv_begin, OG_ERROR);
        CMS_LOG_ERR("cms malloc msg cms_cli_msg_res_get_data_t buf failed.");
        return;
    }
    cms_cli_msg_res_get_data_t* res = (cms_cli_msg_res_get_data_t*)cms_que_node_data(node);
    errno_t err = memset_s(res, sizeof(cms_cli_msg_res_get_data_t), 0, sizeof(cms_cli_msg_res_get_data_t));
    if (err != EOK) {
        CMS_LOG_ERR("memset failed, ret %d, msg type %u, msg req %llu, msg size %u", err, msg->msg_type,
            msg->msg_seq, msg->msg_size);
        cms_record_io_stat_end(CMS_IO_RECORD_GET_DATA_NEW, &tv_begin, OG_ERROR);
        cms_que_free_node(node);
        return;
    }

    res->result = cms_stat_get_res_data(req->res_type, req->slot_id, res->data, sizeof(res->data),
        &res->data_size, &res->version);
    res->head.dest_node = -1;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(cms_cli_msg_res_get_data_t) - (sizeof(res->data) - res->data_size);
    res->head.msg_type = CMS_CLI_MSG_RES_GET_RES_DATA;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req->head.msg_seq;
    CMS_LOG_DEBUG_INF("end proc get res data req, msg type %u, msg req %llu, src msg req %llu, msg size %u, result %d, "
        "res msg req %llu, res src msg req %llu",
        msg->msg_type, msg->msg_seq, msg->src_msg_seq, msg->msg_size, res->result, res->head.msg_seq,
        res->head.src_msg_seq);

    if (res->result != OG_SUCCESS) {
        cms_record_io_stat_end(CMS_IO_RECORD_GET_DATA_NEW, &tv_begin, OG_ERROR);
        CMS_LOG_ERR("proc get res data failed, ret %d, msg type %u, msg req %llu.",
            res->result, msg->msg_type, msg->msg_seq);
    } else {
        cms_record_io_stat_end(CMS_IO_RECORD_GET_DATA_NEW, &tv_begin, OG_SUCCESS);
    }
    cms_enque(&g_cms_inst->cli_send_que, node);
}

void cms_proc_uds_msg_req_stop_srv(cms_packet_head_t* msg)
{
    CMS_LOG_INF("begin proc stop server, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    g_cms_inst->server_loop = OG_FALSE;
    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_tool_msg_res_stop_srv_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_stop_srv_t buf failed.");
        return;
    }

    if (sizeof(cms_tool_msg_req_stop_srv_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req stop srv msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_res_stop_srv_t *res = (cms_tool_msg_res_stop_srv_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_tool_msg_res_stop_srv_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_STOP_SRV;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.src_msg_seq = msg->msg_seq;
    res->head.msg_seq = cm_now();
    res->head.uds_sid = msg->uds_sid;
    res->info[CMS_INFO_BUFFER_SIZE - 1] = 0;
    res->result = OG_SUCCESS;
    cms_enque(&g_cms_inst->cli_send_que, node);
    CMS_LOG_INF("end proc stop server, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
}

void cms_proc_msg_req_get_srv_stat(cms_packet_head_t* msg)
{
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_get_srv_stat_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_get_srv_stat_t buf failed.");
        return;
    }
    cms_msg_res_get_srv_stat_t* res = (cms_msg_res_get_srv_stat_t*)cms_que_node_data(node);
    res->cluster_gap = g_cms_inst->time_gap;
    res->send_que_count = g_cms_inst->send_que.count;
    res->recv_que_count = g_cms_inst->recv_que.count + g_cms_inst->cmd_recv_que.count;
    res->server_stat_ready = g_cms_inst->server_loop;
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    if (msg->need_ack == OG_TRUE) {
        res->head.is_ack = OG_TRUE;
        res->head.sid = msg->sid;
        res->head.rsn = msg->rsn;
    } else {
        res->head.is_ack = OG_FALSE;
    }
    res->head.msg_type = CMS_MSG_RES_GET_SRV_STAT;
    res->head.msg_size = sizeof(cms_msg_res_get_srv_stat_t);
    cms_enque(&g_cms_inst->send_que, node);
}

void cms_reply_msg_res_add_res(cms_packet_head_t* msg, status_t result, char* err_info, uint32 err_info_len)
{
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_add_res_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_add_res_t buf failed.");
        return;
    }
    cms_msg_res_add_res_t* res = (cms_msg_res_add_res_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_msg_res_add_res_t);
    res->head.msg_type = CMS_MSG_RES_ADD_RES;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = msg->msg_seq;
    if (msg->need_ack == OG_TRUE) {
        res->head.is_ack = OG_TRUE;
        res->head.sid = msg->sid;
        res->head.rsn = msg->rsn;
    } else {
        res->head.is_ack = OG_FALSE;
    }
    res->result = result;
    if (result != OG_SUCCESS) {
        errno_t err = strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, err_info);
        if (err != EOK) {
            CMS_LOG_ERR("cms strcpy failed, CMS_INFO_BUFFER_SIZE %u, errno %d[%s]", CMS_INFO_BUFFER_SIZE,
                cm_get_os_error(), strerror(errno));
            cms_que_free_node(node);
            return;
        }
    }
    cms_enque(&g_cms_inst->send_que, node);
}

void cms_proc_msg_req_add_res(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    if (sizeof(cms_msg_req_add_res_t) > msg->msg_size) {
        CMS_LOG_ERR("msg size %u is invalid", msg->msg_size);
        return;
    }
    cms_msg_req_add_res_t* req = (cms_msg_req_add_res_t*)msg;
    req->name[CMS_NAME_BUFFER_SIZE - 1] = 0;
    req->type[CMS_NAME_BUFFER_SIZE - 1] = 0;
    req->group[CMS_NAME_BUFFER_SIZE - 1] = 0;
    req->attrs[CMS_RES_ATTRS_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc msg add res, msg type %u, src_node %u, msg req %llu.",
        msg->msg_type, msg->src_node, msg->msg_seq);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    if (!is_master) {
        CMS_LOG_ERR("add res failed, current node is not the master node");
        char err[] = "current node is not the master node";
        cms_reply_msg_res_add_res(msg, OG_ERROR, err, sizeof(err));
        return;
    }
    ret = cms_exec_add_res(msg, err_info, CMS_INFO_BUFFER_SIZE);
    cms_reply_msg_res_add_res(msg, ret, err_info, CMS_INFO_BUFFER_SIZE);
    if (ret == OG_SUCCESS) {
        cms_notify_load_gcc();
        cms_broadcast_update_local_gcc();
    }
    CMS_LOG_INF("end proc msg add res, ret %d, msg type %u, msg req %llu.", ret, msg->msg_type,
        msg->msg_seq);
}

void cms_reply_msg_res_edit_res(cms_packet_head_t* msg, status_t result, char* err_info, uint32 err_info_len)
{
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_edit_res_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_edit_res_t buf failed.");
        return;
    }
    cms_msg_res_edit_res_t* res = (cms_msg_res_edit_res_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_msg_res_edit_res_t);
    res->head.msg_type = CMS_MSG_RES_EDIT_RES;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = msg->msg_seq;
    if (msg->need_ack == OG_TRUE) {
        res->head.is_ack = OG_TRUE;
        res->head.sid = msg->sid;
        res->head.rsn = msg->rsn;
    } else {
        res->head.is_ack = OG_FALSE;
    }
    res->result = result;
    if (result != OG_SUCCESS) {
        errno_t err = strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, err_info);
        if (err != EOK) {
            CMS_LOG_ERR("cms strcpy failed, CMS_INFO_BUFFER_SIZE %u, errno %d[%s]", CMS_INFO_BUFFER_SIZE,
                cm_get_os_error(), strerror(errno));
            cms_que_free_node(node);
            return;
        }
    }
    cms_enque(&g_cms_inst->send_que, node);
}

void cms_proc_msg_req_edit_res(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    if (sizeof(cms_msg_req_edit_res_t) > msg->msg_size) {
        CMS_LOG_ERR("msg size %u is invalid", msg->msg_size);
        return;
    }
    cms_msg_req_edit_res_t* req = (cms_msg_req_edit_res_t*)msg;
    req->name[CMS_NAME_BUFFER_SIZE - 1] = 0;
    req->attrs[CMS_RES_ATTRS_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc msg edit res, msg type %u, msg req %llu.", msg->msg_type, msg->msg_seq);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    if (!is_master) {
        CMS_LOG_ERR("edit res failed, current node is not the master node");
        char err[] = "current node is not the master node";
        cms_reply_msg_res_edit_res(msg, OG_ERROR, err, sizeof(err));
        CMS_LOG_INF("err length is %lu", sizeof(err));
        return;
    }
    ret = cms_exec_edit_res(msg, err_info, CMS_INFO_BUFFER_SIZE);
    cms_reply_msg_res_edit_res(msg, ret, err_info, CMS_INFO_BUFFER_SIZE);
    if (ret == OG_SUCCESS) {
        cms_notify_load_gcc();
        cms_broadcast_update_local_gcc();
    }
    CMS_LOG_INF("end proc msg edit res, ret %d, msg type %u, msg req %llu.", ret, msg->msg_type, msg->msg_seq);
}

void cms_reply_msg_res_del_res(cms_packet_head_t* msg, status_t result, char* err_info, uint32 err_len)
{
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_del_res_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_del_res_t buf failed.");
        return;
    }
    cms_msg_res_del_res_t* res = (cms_msg_res_del_res_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_msg_res_del_res_t);
    res->head.msg_type = CMS_MSG_RES_DEL_RES;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = msg->msg_seq;
    if (msg->need_ack == OG_TRUE) {
        res->head.is_ack = OG_TRUE;
        res->head.sid = msg->sid;
        res->head.rsn = msg->rsn;
    } else {
        res->head.is_ack = OG_FALSE;
    }
    res->result = result;
    if (result != OG_SUCCESS) {
        errno_t err = strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, err_info);
        if (err != EOK) {
            CMS_LOG_ERR("cms strcpy failed, CMS_INFO_BUFFER_SIZE %u, errno %d[%s]", CMS_INFO_BUFFER_SIZE,
                cm_get_os_error(), strerror(errno));
            cms_que_free_node(node);
            return;
        }
    }
    cms_enque(&g_cms_inst->send_que, node);
}

void cms_proc_msg_req_del_res(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    if (sizeof(cms_msg_req_del_res_t) > msg->msg_size) {
        CMS_LOG_ERR("msg size %u is invalid", msg->msg_size);
        return;
    }
    cms_msg_req_del_res_t* req = (cms_msg_req_del_res_t*)msg;
    req->name[CMS_NAME_BUFFER_SIZE - 1] = 0;
 
    CMS_LOG_INF("begin proc msg del res, msg type %u, msg req %llu.", msg->msg_type, msg->msg_seq);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    if (!is_master) {
        CMS_LOG_ERR("del res failed, current node is not the master node");
        char err[] = "current node is not the master node";
        cms_reply_msg_res_del_res(msg, OG_ERROR, err, sizeof(err));
        return;
    }
    ret = cms_exec_del_res(msg, err_info, CMS_INFO_BUFFER_SIZE);
    cms_reply_msg_res_del_res(msg, ret, err_info, CMS_INFO_BUFFER_SIZE);
    if (ret == OG_SUCCESS) {
        cms_notify_load_gcc();
        cms_broadcast_update_local_gcc();
    }
    CMS_LOG_INF("end proc msg del res, ret %d, msg type %u, msg req %llu.", ret, msg->msg_type, msg->msg_seq);
}

void cms_reply_msg_add_grp_res(cms_packet_head_t* msg, status_t result, char* err_info, uint32 err_len)
{
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_add_grp_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_add_grp_t buf failed.");
        return;
    }
    cms_msg_res_add_grp_t* res = (cms_msg_res_add_grp_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_msg_res_add_grp_t);
    res->head.msg_type = CMS_MSG_RES_ADD_GRP;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = msg->msg_seq;
    if (msg->need_ack == OG_TRUE) {
        res->head.is_ack = OG_TRUE;
        res->head.sid = msg->sid;
        res->head.rsn = msg->rsn;
    } else {
        res->head.is_ack = OG_FALSE;
    }
    res->result = result;
    if (result != OG_SUCCESS) {
        errno_t err = strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, err_info);
        if (err != EOK) {
            CMS_LOG_ERR("cms strcpy failed, CMS_INFO_BUFFER_SIZE %u, errno %d[%s]", CMS_INFO_BUFFER_SIZE,
                cm_get_os_error(), strerror(errno));
            cms_que_free_node(node);
            return;
        }
    }
    cms_enque(&g_cms_inst->send_que, node);
}

void cms_proc_msg_req_add_grp(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    if (sizeof(cms_msg_req_add_grp_t) > msg->msg_size) {
        CMS_LOG_ERR("msg size %u is invalid", msg->msg_size);
        return;
    }
    cms_msg_req_add_grp_t* req = (cms_msg_req_add_grp_t*)msg;
    req->group[CMS_NAME_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc msg add grp, msg type %u, msg req %llu", msg->msg_type, msg->msg_seq);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    if (!is_master) {
        CMS_LOG_ERR("add grp failed, current node is not the master node");
        char err[] = "current node is not the master node";
        cms_reply_msg_add_grp_res(msg, OG_ERROR, err, sizeof(err));
        return;
    }
    ret = cms_exec_add_grp(msg, err_info, CMS_INFO_BUFFER_SIZE);
    cms_reply_msg_add_grp_res(msg, ret, err_info, CMS_INFO_BUFFER_SIZE);
    if (ret == OG_SUCCESS) {
        cms_notify_load_gcc();
        cms_broadcast_update_local_gcc();
    }
    CMS_LOG_INF("end proc msg add grp, ret %d, msg type %u, msg req %llu", ret, msg->msg_type, msg->msg_seq);
}

void cms_reply_msg_del_grp_res(cms_packet_head_t* msg, status_t result, char* err_info, uint32 err_len)
{
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_del_grp_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_del_grp_t buf failed.");
        return;
    }
    cms_msg_res_del_grp_t* res = (cms_msg_res_del_grp_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_msg_res_del_grp_t);
    res->head.msg_type = CMS_MSG_RES_DEL_GRP;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = msg->msg_seq;
    if (msg->need_ack == OG_TRUE) {
        res->head.is_ack = OG_TRUE;
        res->head.sid = msg->sid;
        res->head.rsn = msg->rsn;
    } else {
        res->head.is_ack = OG_FALSE;
    }
    res->result = result;
    if (result != OG_SUCCESS) {
        errno_t err = strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, err_info);
        if (err != EOK) {
            CMS_LOG_ERR("cms strcpy failed, CMS_INFO_BUFFER_SIZE %u, errno %d[%s]", CMS_INFO_BUFFER_SIZE,
                cm_get_os_error(), strerror(errno));
            cms_que_free_node(node);
            return;
        }
    }
    cms_enque(&g_cms_inst->send_que, node);
}

void cms_proc_msg_req_del_grp(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    if (sizeof(cms_msg_req_del_grp_t) > msg->msg_size) {
        CMS_LOG_ERR("del grp msg_size %u is invalid.", msg->msg_size);
        return;
    }
    cms_msg_req_del_grp_t* req = (cms_msg_req_del_grp_t*)msg;
    req->group[CMS_NAME_BUFFER_SIZE - 1] = 0;
 
    CMS_LOG_INF("begin proc msg del grp, msg type %u, msg req %llu.", msg->msg_type, msg->msg_seq);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    if (!is_master) {
        CMS_LOG_ERR("del grp failed, current node is not the master node");
        char err[] = "current node is not the master node";
        cms_reply_msg_del_grp_res(msg, OG_ERROR, err, sizeof(err));
        return;
    }
    ret = cms_exec_del_grp(msg, err_info, CMS_INFO_BUFFER_SIZE);
    cms_reply_msg_del_grp_res(msg, ret, err_info, CMS_INFO_BUFFER_SIZE);
    if (ret == OG_SUCCESS) {
        cms_notify_load_gcc();
        cms_broadcast_update_local_gcc();
    }
    CMS_LOG_INF("end proc msg del grp, ret %d, msg type %u, msg req %llu.", ret, msg->msg_type, msg->msg_seq);
}

void cms_reply_msg_add_node_res(cms_packet_head_t* msg, status_t result, char* err_info, uint32 err_len)
{
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_add_node_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_add_node_t buf failed.");
        return;
    }
    cms_msg_res_add_node_t* res = (cms_msg_res_add_node_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_msg_res_add_node_t);
    res->head.msg_type = CMS_MSG_RES_ADD_NODE;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = msg->msg_seq;
    if (msg->need_ack == OG_TRUE) {
        res->head.is_ack = OG_TRUE;
        res->head.sid = msg->sid;
        res->head.rsn = msg->rsn;
    } else {
        res->head.is_ack = OG_FALSE;
    }
    res->result = result;
    if (result != OG_SUCCESS) {
        errno_t err = strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, err_info);
        if (err != EOK) {
            CMS_LOG_ERR("cms strcpy failed, CMS_INFO_BUFFER_SIZE %u, errno %d[%s]", CMS_INFO_BUFFER_SIZE,
                cm_get_os_error(), strerror(errno));
            cms_que_free_node(node);
            return;
        }
    }
    cms_enque(&g_cms_inst->send_que, node);
}

void cms_proc_msg_req_add_node(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    if (sizeof(cms_msg_req_add_node_t) > msg->msg_size) {
        CMS_LOG_ERR("pro msg req add node msg_size %u is invalid.", msg->msg_size);
        return;
    }
    cms_msg_req_add_node_t* req = (cms_msg_req_add_node_t*)msg;
    req->name[CMS_NAME_BUFFER_SIZE - 1] = 0;
    req->ip[CMS_IP_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc msg add node, msg type %u, msg req %llu, node id %u.", msg->msg_type, msg->msg_seq,
        req->node_id);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    if (!is_master) {
        CMS_LOG_ERR("add node failed, current node is not the master node");
        char err[] = "current node is not the master node";
        cms_reply_msg_add_node_res(msg, OG_ERROR, err, sizeof(err));
        return;
    }
    ret = cms_exec_add_node(msg, err_info, CMS_INFO_BUFFER_SIZE);
    cms_reply_msg_add_node_res(msg, ret, err_info, CMS_INFO_BUFFER_SIZE);
    if (ret == OG_SUCCESS) {
        cms_notify_load_gcc();
        cms_broadcast_update_local_gcc();
    }
    CMS_LOG_INF("end proc msg add node, ret %d, msg type %u, msg req %llu, node id %u.", ret, msg->msg_type,
        msg->msg_seq, req->node_id);
}

static void cms_reply_msg_version_upgrade_res(cms_packet_head_t* msg, status_t result, char* err_info, uint32 err_len)
{
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_version_update_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_version_update_t buf failed.");
        return;
    }
    cms_msg_res_version_update_t* res = (cms_msg_res_version_update_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_msg_res_version_update_t);
    res->head.msg_type = CMS_MSG_RES_VERSION_UPGRADE;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = msg->msg_seq;
    if (msg->need_ack == OG_TRUE) {
        res->head.is_ack = OG_TRUE;
        res->head.sid = msg->sid;
        res->head.rsn = msg->rsn;
    } else {
        res->head.is_ack = OG_FALSE;
    }
    res->result = result;
    if (result != OG_SUCCESS) {
        errno_t err = strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, err_info);
        if (err != EOK) {
            CMS_LOG_ERR("cms strcpy failed, CMS_INFO_BUFFER_SIZE %u, errno %d[%s]", CMS_INFO_BUFFER_SIZE,
                cm_get_os_error(), strerror(errno));
            cms_que_free_node(node);
            return;
        }
    }
    cms_enque(&g_cms_inst->send_que, node);
    return;
}

void cms_proc_msg_req_version_upgrade(cms_packet_head_t* msg)
{
    CMS_LOG_INF("master begin proc msg version upgrade");
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    if (sizeof(cms_msg_req_version_update_t) > msg->msg_size) {
        CMS_LOG_ERR("pro msg req version upgrade msg_size %u is invalid.", msg->msg_size);
        return;
    }
    cms_msg_req_version_update_t* req = (cms_msg_req_version_update_t*)msg;

    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    if (!is_master) {
        CMS_LOG_ERR("version upgrade failed, current node is not the master node");
        char err[] = "node is not the master node";
        cms_reply_msg_version_upgrade_res(msg, OG_ERROR, err, sizeof(err));
        return;
    }
    ret = cms_exec_upgrade_version(msg, err_info, CMS_INFO_BUFFER_SIZE);
    cms_reply_msg_version_upgrade_res(msg, ret, err_info, CMS_INFO_BUFFER_SIZE);
    CMS_LOG_INF("master end proc msg version upgrade, ret %d, msg type %u, msg req %llu, main %u, major %u, "
        "reversion %u, inner %u", ret, msg->msg_type, msg->msg_seq, req->main_ver, req->major_ver,
        req->revision, req->inner);
    return;
}

void cms_reply_msg_del_node_res(cms_packet_head_t* msg, status_t result, char* err_info, uint32 err_len)
{
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_del_node_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_del_node_t buf failed.");
        return;
    }
    cms_msg_res_del_node_t* res = (cms_msg_res_del_node_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_msg_res_del_node_t);
    res->head.msg_type = CMS_MSG_RES_DEL_NODE;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = msg->msg_seq;
    if (msg->need_ack == OG_TRUE) {
        res->head.is_ack = OG_TRUE;
        res->head.sid = msg->sid;
        res->head.rsn = msg->rsn;
    } else {
        res->head.is_ack = OG_FALSE;
    }
    res->result = result;
    if (result != OG_SUCCESS) {
        errno_t err = strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, err_info);
        if (err != EOK) {
            CMS_LOG_ERR("cms strcpy failed, CMS_INFO_BUFFER_SIZE %u, errno %d[%s]", CMS_INFO_BUFFER_SIZE,
                cm_get_os_error(), strerror(errno));
            cms_que_free_node(node);
            return;
        }
    }
    cms_enque(&g_cms_inst->send_que, node);
}


void cms_proc_msg_req_del_node(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    bool32 is_master = OG_FALSE;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    if (sizeof(cms_msg_req_del_node_t) > msg->msg_size) {
        CMS_LOG_ERR("pro msg req del node msg_size %u is invalid.", msg->msg_size);
        return;
    }
    cms_msg_req_del_node_t* req = (cms_msg_req_del_node_t*)msg;
 
    CMS_LOG_INF("begin proc msg del node, msg type %u, msg req %llu, node id %u", msg->msg_type, msg->msg_seq,
        req->node_id);
    CMS_RETRY_IF_ERR(cms_is_master(&is_master));
    if (!is_master) {
        CMS_LOG_ERR("del node failed, current node is not the master node");
        char err[] = "current node is not the master node";
        cms_reply_msg_del_node_res(msg, OG_ERROR, err, sizeof(err));
        return;
    }
    ret = cms_exec_del_node(msg, err_info, CMS_INFO_BUFFER_SIZE);
    cms_reply_msg_del_node_res(msg, ret, err_info, CMS_INFO_BUFFER_SIZE);
    if (ret == OG_SUCCESS) {
        cms_notify_load_gcc();
        cms_broadcast_update_local_gcc();
    }
    CMS_LOG_INF("end proc msg del node, ret %d, msg type %u, msg req %llu, node id %u", ret, msg->msg_type,
        msg->msg_seq, req->node_id);
}

static void cms_reply_msg_upgrade_local_version(cms_packet_head_t* msg)
{
    CMS_LOG_INF("begin reply upgrade local verion msg");
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_version_update_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_version_update_t buf failed.");
        return;
    }
    cms_msg_res_version_update_t* res = (cms_msg_res_version_update_t*)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = msg->dest_node;
    res->head.msg_size = sizeof(cms_msg_res_version_update_t);
    res->head.msg_type = CMS_MSG_RES_UPGRADE_LOCAL_VERSION;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = msg->msg_seq;
    if (msg->need_ack == OG_TRUE) {
        res->head.is_ack = OG_TRUE;
        res->head.sid = msg->sid;
        res->head.rsn = msg->rsn;
    } else {
        res->head.is_ack = OG_FALSE;
    }
    res->result = OG_SUCCESS;
    cms_enque(&g_cms_inst->send_que, node);
    CMS_LOG_INF("end reply upgrade local verion msg");
}

void cms_proc_msg_req_upgrade_local_version(cms_packet_head_t* msg)
{
    CMS_LOG_INF("begin proc msg upgrade local version");
    if (sizeof(cms_msg_req_version_update_t) > msg->msg_size) {
        CMS_LOG_ERR("msg size %u is invalid", msg->msg_size);
        return;
    }
    cms_msg_req_version_update_t* req = (cms_msg_req_version_update_t*)msg;

    // 更新内存中的gcc
    (void)cms_notify_load_gcc();

    // 给主节点回复升级响应
    cms_reply_msg_upgrade_local_version(msg);

    CMS_LOG_INF("end proc msg upgrade local version, msg type %u, msg req %llu, main %u, major %u, revision %u, "
        "inner %u", msg->msg_type, msg->msg_seq, req->main_ver, req->major_ver, req->revision, req->inner);
}

void cmd_proc_msg(cms_packet_head_t* msg)
{
    switch (msg->msg_type) {
        case CMS_MSG_REQ_ADD_RES:
            cms_proc_msg_req_add_res(msg);
            break;
        case CMS_MSG_REQ_EDIT_RES:
            cms_proc_msg_req_edit_res(msg);
            break;
        case CMS_MSG_REQ_DEL_RES:
            cms_proc_msg_req_del_res(msg);
            break;
        case CMS_MSG_REQ_ADD_GRP:
            cms_proc_msg_req_add_grp(msg);
            break;
        case CMS_MSG_REQ_DEL_GRP:
            cms_proc_msg_req_del_grp(msg);
            break;
        case CMS_MSG_REQ_ADD_NODE:
            cms_proc_msg_req_add_node(msg);
            break;
        case CMS_MSG_REQ_DEL_NODE:
            cms_proc_msg_req_del_node(msg);
            break;
        case CMS_MSG_REQ_VERSION_UPGRADE:
            cms_proc_msg_req_version_upgrade(msg);
            break;
        default:
            CMS_LOG_ERR("unknown msg_type:%d", msg->msg_type);
    }
}

void cms_reply_msg_iof_kick_res(cms_packet_head_t *req_msg, status_t ret, const char *info)
{
    if (strlen(info) > CMS_MAX_INFO_LEN) {
        CMS_LOG_ERR("result info is too long.\n");
        return;
    }

    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_res_iof_kick_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_msg_res_iof_kick_t buf failed.");
        return;
    }
    cms_msg_res_iof_kick_t* res = (cms_msg_res_iof_kick_t*)cms_que_node_data(node);
    res->head.dest_node = req_msg->src_node;
    res->head.src_node = req_msg->dest_node;
    res->head.msg_size = sizeof(cms_msg_res_iof_kick_t);
    res->head.msg_type = CMS_MSG_RES_IOF_KICK;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req_msg->msg_seq;
    if (req_msg->need_ack == OG_TRUE) {
        res->head.is_ack = OG_TRUE;
        res->head.sid = req_msg->sid;
        res->head.rsn = req_msg->rsn;
    } else {
        res->head.is_ack = OG_FALSE;
    }
    res->result = ret;
    errno_t err = strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, info);
    if (err != EOK) {
        CMS_LOG_ERR("cms strcpy failed, CMS_INFO_BUFFER_SIZE %u, errno %d[%s]", CMS_INFO_BUFFER_SIZE, cm_get_os_error(),
            strerror(errno));
        cms_que_free_node(node);
        return;
    }

    cms_enque(&g_cms_inst->send_que, node);
}

void cms_proc_msg_req_iof_kick(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    if (sizeof(cms_msg_req_iof_kick_t) > msg->msg_size) {
        CMS_LOG_ERR("msg size %u is invalid", msg->msg_size);
        return;
    }
    cms_msg_req_iof_kick_t* req = (cms_msg_req_iof_kick_t*)msg;
    req->name[CMS_NAME_BUFFER_SIZE - 1] = 0;
    ret = cms_iofence_kick(req->name, req->node_id);
    if (ret != OG_SUCCESS) {
        cms_reply_msg_iof_kick_res(msg, OG_ERROR, "iofence kick failed");
        return;
    }
    cms_reply_msg_iof_kick_res(msg, OG_SUCCESS, "iofence kick succ");
}

void cms_proc_msg_res_client_iof_kick(cms_packet_head_t* msg)
{
    timeval_t tv_begin;
    cms_record_io_stat_begin(CMS_IO_RECORD_IOF_KICK_RES, &tv_begin);
    if (sizeof(cms_cli_msg_res_iof_kick_t) > msg->msg_size) {
        CMS_LOG_ERR("iof kick msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_cli_msg_res_iof_kick_t *res = (cms_cli_msg_res_iof_kick_t *)msg;
    if (res->result != OG_SUCCESS) {
        CMS_LOG_ERR("iof kick failed");
        return;
    }
    cms_finish_iof_kick();
    cms_record_io_stat_end(CMS_IO_RECORD_IOF_KICK_RES, &tv_begin, OG_SUCCESS);
    CMS_LOG_DEBUG_INF("recv client iof kick response succ");
}

// oGRAC回复给cms server的消息，处理函数
void cms_proc_msg_res_client_upgrade(cms_packet_head_t* msg)
{
    CMS_LOG_INF("begin cms process client upgrade res");
    if (sizeof(cms_cli_msg_res_upgrade_t) > msg->msg_size) {
        CMS_LOG_ERR("proc res client upgrade msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_cli_msg_res_upgrade_t* res = malloc(sizeof(cms_cli_msg_res_upgrade_t));
    if (res == NULL) {
        OG_LOG_RUN_ERR("malloc failed, size %d", (int32)sizeof(cms_cli_msg_res_upgrade_t));
        return;
    }

    errno_t err = memcpy_s(res, sizeof(cms_cli_msg_res_upgrade_t), msg, msg->msg_size);
    if (err != EOK) {
        OG_LOG_RUN_ERR("memcpy_s failed, err %d, errno %d, msg type %u, msg size %u, msg seq %llu, "
            "msg src seq %llu", err, errno, msg->msg_type, msg->msg_size, msg->msg_seq, msg->src_msg_seq);
        CM_FREE_PTR(res);
        return;
    }
    // 唤醒正在等待响应的消息
    status_t ret = cms_uds_srv_wakeup_sender(&res->head);
    if (ret != OG_SUCCESS) {
        OG_LOG_RUN_ERR("can't find wait sender, msg type %u, msg size %u, msg seq %llu, msg src seq %llu",
            res->head.msg_type, res->head.msg_size, res->head.msg_seq, res->head.src_msg_seq);
        CM_FREE_PTR(res);
        return;
    }
    CMS_LOG_INF("end cms process client upgrade res, msg type %u, msg size %u, msg seq %llu, msg src seq %llu",
        msg->msg_type, msg->msg_size, msg->msg_seq, msg->src_msg_seq);
}

static void cms_proc_msg_res_write_protect_switch(cms_packet_head_t* msg)
{
    CMS_LOG_INF("begin cms process write protect switch res");
    if (sizeof(CmsCliMsgResWriteProtectSwitchT) > msg->msg_size) {
        CMS_LOG_ERR("proc write protect switch res msg size %u is invalid.", msg->msg_size);
        return;
    }
    CmsCliMsgResWriteProtectSwitchT *res = malloc(sizeof(CmsCliMsgResWriteProtectSwitchT));
    if (res == NULL) {
        OG_LOG_RUN_ERR("malloc failed, size %d", (int32)sizeof(CmsCliMsgResWriteProtectSwitchT));
        return;
    }

    errno_t err = memcpy_s(res, sizeof(CmsCliMsgResWriteProtectSwitchT), msg, msg->msg_size);
    if (err != EOK) {
        OG_LOG_RUN_ERR("memcpy_s failed, err %d, errno %d, msg type %u, msg size %u, msg seq %llu, "
            "msg src seq %llu", err, errno, msg->msg_type, msg->msg_size, msg->msg_seq, msg->src_msg_seq);
        CM_FREE_PTR(res);
        return;
    }

    status_t ret = cms_uds_srv_wakeup_sender(&res->head);
    if (ret != OG_SUCCESS) {
        OG_LOG_RUN_ERR("can't find wait sender, msg type %u, msg size %u, msg seq %llu, msg src seq %llu",
            res->head.msg_type, res->head.msg_size, res->head.msg_seq, res->head.src_msg_seq);
        CM_FREE_PTR(res);
        return;
    }
    CMS_LOG_INF("end cms process write protect switch res, result %d, info %s", res->result, res->info);
}

static void cms_proc_msg_res_xalarm_notify(cms_packet_head_t *msg)
{
    CMS_LOG_INF("begin cms process xalarm notify res");
    if (sizeof(cms_cli_msg_res_xalarm_notify_t) > msg->msg_size) {
        CMS_LOG_ERR("proc xalarm notify res msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_cli_msg_res_xalarm_notify_t *res = malloc(sizeof(cms_cli_msg_res_xalarm_notify_t));
    if (res == NULL) {
        OG_LOG_RUN_ERR("malloc failed, size %d", (int32)sizeof(cms_cli_msg_res_xalarm_notify_t));
        return;
    }

    errno_t err = memcpy_s(res, sizeof(cms_cli_msg_res_xalarm_notify_t), msg, msg->msg_size);
    if (err != EOK) {
        OG_LOG_RUN_ERR("memcpy_s failed, err %d, errno %d, msg type %u, msg size %u, msg seq %llu, "
            "msg src seq %llu", err, errno, msg->msg_type, msg->msg_size, msg->msg_seq, msg->src_msg_seq);
        CM_FREE_PTR(res);
        return;
    }

    status_t ret = cms_uds_srv_wakeup_sender(&res->head);
    if (ret != OG_SUCCESS) {
        OG_LOG_RUN_ERR("can't find wait sender, msg type %u, msg size %u, msg seq %llu, msg src seq %llu",
            res->head.msg_type, res->head.msg_size, res->head.msg_seq, res->head.src_msg_seq);
        CM_FREE_PTR(res);
        return;
    }
    CMS_LOG_INF("end cms process xalarm notify res, result %d", res->result);
}

#ifdef DB_DEBUG_VERSION
void cms_reply_msg_res_enable_inject(cms_packet_head_t *req_msg, status_t ret)
{
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_tool_msg_res_enable_inject_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_enable_inject_t buf failed.");
        return;
    }
    cms_tool_msg_res_enable_inject_t* res = (cms_tool_msg_res_enable_inject_t*)cms_que_node_data(node);
    res->head.dest_node = req_msg->src_node;
    res->head.src_node = req_msg->dest_node;
    res->head.msg_size = sizeof(cms_tool_msg_res_enable_inject_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_ENABLE_REJECT;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req_msg->msg_seq;
    res->head.uds_sid = req_msg->uds_sid;
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
}

void cms_proc_msg_req_enable_inject(cms_packet_head_t *msg)
{
    char *enable = "enable";
    cms_tool_msg_req_enable_inject_t *req = (cms_tool_msg_req_enable_inject_t *)msg;
    uint16 execution_num = req->raise_num;
    if (cms_sp_set_global_syncpoint(req->syncpoint_type, execution_num, enable) != OG_SUCCESS) {
        cms_reply_msg_res_enable_inject(msg, OG_ERROR);
        CMS_LOG_DEBUG_ERR("set global sync point failed.");
    } else {
        cms_reply_msg_res_enable_inject(msg, OG_SUCCESS);
        CMS_LOG_DEBUG_INF("recv enable inject succ, type is %s, execution num is %u.", enable, execution_num);
    }
}
#endif

void cms_proc_msg_req_get_iostat(cms_packet_head_t *msg)
{
    cms_tool_msg_req_iostat_t *req = (cms_tool_msg_req_iostat_t *)msg;
    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_tool_msg_res_iostat_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_iostat_t buf failed.");
        return;
    }
    if (sizeof(cms_tool_msg_req_iostat_t) > msg->msg_size) {
        CMS_LOG_ERR("cms proc msg req get iostat msg size %u invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_res_iostat_t *res = (cms_tool_msg_res_iostat_t *)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(cms_tool_msg_res_iostat_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_GET_IOSTAT;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req->head.msg_seq;
    res->head.uds_sid = msg->uds_sid;
    for (uint8 i = 0; i < CMS_IO_COUNT; i++) {
        res->detail[i].back_bad = g_cms_io_record_event_wait[i].detail.back_bad;
        res->detail[i].back_good = g_cms_io_record_event_wait[i].detail.back_good;
        res->detail[i].total_good_time = g_cms_io_record_event_wait[i].detail.total_good_time;
        res->detail[i].total_bad_time = g_cms_io_record_event_wait[i].detail.total_bad_time;
        res->detail[i].max_time = g_cms_io_record_event_wait[i].detail.max_time;
        res->detail[i].min_time = g_cms_io_record_event_wait[i].detail.min_time;
        res->detail[i].total_time = g_cms_io_record_event_wait[i].detail.total_time;
        res->detail[i].start = g_cms_io_record_event_wait[i].detail.start;
    }
    res->result = OG_SUCCESS;
    cms_enque(&g_cms_inst->cli_send_que, node);
}

void cms_proc_msg_req_reset_iostat(cms_packet_head_t *msg)
{
    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_tool_msg_res_reset_iostat_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_reset_iostat_t buf failed.");
        return;
    }
    if (sizeof(cms_tool_msg_req_reset_iostat_t) > msg->msg_size) {
        CMS_LOG_ERR("cms proc msg req reset iostat msg size %u invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_res_reset_iostat_t *res = (cms_tool_msg_res_reset_iostat_t *)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(cms_tool_msg_res_reset_iostat_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_RESET_IOSTAT;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = msg->msg_seq;
    res->head.uds_sid = msg->uds_sid;
    status_t ret = cms_record_io_stat_reset();
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
}

void cms_proc_msg_req_get_disk_iostat(cms_packet_head_t *msg)
{
    if (sizeof(cms_tool_msg_req_disk_iostat_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req get res stat msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_req_disk_iostat_t *req = (cms_tool_msg_req_disk_iostat_t *)msg;
    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_tool_msg_res_disk_iostat_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_disk_iostat_t buf failed.");
        return;
    }
    cms_tool_msg_res_disk_iostat_t *res = (cms_tool_msg_res_disk_iostat_t *)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(cms_tool_msg_res_disk_iostat_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_GET_DISK_IOSTAT;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req->head.msg_seq;
    res->head.uds_sid = msg->uds_sid;
    res->detail.avg_ms = g_local_disk_stat.avg_ms;
    res->result = OG_SUCCESS;
    cms_enque(&g_cms_inst->cli_send_que, node);
}

void cms_proc_msg_req_get_disk_usage(cms_packet_head_t *msg)
{
    if (sizeof(CmsToolMsgReqDiskUsageT) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req get disk usage msg size %u is invalid.", msg->msg_size);
        return;
    }
    CmsToolMsgReqDiskUsageT *req = (CmsToolMsgReqDiskUsageT *)msg;
    biqueue_node_t *node = cms_que_alloc_node(sizeof(CmsToolMsgResDiskUsageT));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg CmsToolMsgResDiskUsageT buf failed.");
        return;
    }
    CmsToolMsgResDiskUsageT *res = (CmsToolMsgResDiskUsageT *)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(CmsToolMsgResDiskUsageT);
    res->head.msg_type = CMS_TOOL_MSG_RES_GET_DISK_USAGE;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req->head.msg_seq;
    res->head.uds_sid = msg->uds_sid;
    CmsDiskUsageGetSnapshot(&res->snapshot);
    res->result = OG_SUCCESS;
    cms_enque(&g_cms_inst->cli_send_que, node);
}

void cms_proc_msg_req_disk_write_protect_disable(cms_packet_head_t *msg)
{
    if (sizeof(CmsToolMsgReqDiskWriteProtectDisableT) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req disk write protect disable msg size %u is invalid.", msg->msg_size);
        return;
    }
    CmsToolMsgReqDiskWriteProtectDisableT *req = (CmsToolMsgReqDiskWriteProtectDisableT *)msg;
    biqueue_node_t *node = cms_que_alloc_node(sizeof(CmsToolMsgResDiskWriteProtectDisableT));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg CmsToolMsgResDiskWriteProtectDisableT buf failed.");
        return;
    }
    CmsToolMsgResDiskWriteProtectDisableT *res =
        (CmsToolMsgResDiskWriteProtectDisableT *)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(CmsToolMsgResDiskWriteProtectDisableT);
    res->head.msg_type = CMS_TOOL_MSG_RES_DISK_WRITE_PROTECT_DISABLE;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req->head.msg_seq;
    res->head.uds_sid = msg->uds_sid;
    res->err_info[0] = '\0';
    res->result = cms_disk_usage_disable_write_protect_now(res->err_info, sizeof(res->err_info));
    cms_enque(&g_cms_inst->cli_send_que, node);
}

static void cms_proc_msg_req_get_res_stat(cms_packet_head_t *msg)
{
    if (sizeof(cms_tool_msg_req_get_res_stat_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req get res stat msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_req_get_res_stat_t *req = (cms_tool_msg_req_get_res_stat_t *)msg;
    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_tool_msg_res_get_res_stat_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_get_res_stat_t buf failed.");
        return;
    }
    cms_tool_msg_res_get_res_stat_t *res = (cms_tool_msg_res_get_res_stat_t *)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(cms_tool_msg_res_get_res_stat_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_GET_RES_STAT;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req->head.msg_seq;
    res->head.uds_sid = msg->uds_sid;
    res->result = cms_get_cluster_res_list_4tool(req->res_id, &res->stat);
    cms_enque(&g_cms_inst->cli_send_que, node);
}

static void cms_proc_msg_req_get_gcc_info(cms_packet_head_t *msg)
{
    if (sizeof(cms_tool_msg_req_get_gcc_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req get gcc msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_req_get_gcc_t *req = (cms_tool_msg_req_get_gcc_t *)msg;
    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_tool_msg_res_get_gcc_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_get_gcc_t buf failed.");
        return;
    }
    cms_tool_msg_res_get_gcc_t *res = (cms_tool_msg_res_get_gcc_t *)cms_que_node_data(node);
    res->head.dest_node = msg->src_node;
    res->head.src_node = g_cms_param->node_id;
    res->head.msg_size = sizeof(cms_tool_msg_res_get_gcc_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_GET_GCC_INFO;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req->head.msg_seq;
    res->head.uds_sid = msg->uds_sid;
    res->result = cms_get_gcc_info_4tool(res);
    cms_enque(&g_cms_inst->cli_send_que, node);
}

status_t cms_exec_start_res(char* name, cms_msg_scope_t scope, uint16 targe_node, uint32 timeout,
    char* err_info)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    cms_msg_req_start_res_t req = {0};
    req.head.msg_type = CMS_MSG_REQ_START_RES;
    req.head.msg_size = sizeof(cms_msg_req_start_res_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cm_now();
    req.head.src_msg_seq = 0;
    req.scope = scope;
    req.target_node = targe_node;
    req.timeout = timeout;
    err = strcpy_sp(req.name, CMS_NAME_BUFFER_SIZE, name);
    if (err != EOK) {
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "strcpy_sp name failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    if (scope == CMS_MSG_SCOPE_CLUSTER) {
        ret = cms_start_res_cluster(&req.head, err_info, CMS_INFO_BUFFER_SIZE);
    } else {
        ret = cms_start_res_node(&req.head, err_info, CMS_INFO_BUFFER_SIZE);
    }
    return ret;
}

status_t cms_exec_stop_res(char* name, cms_msg_scope_t scope, uint16 targe_node, char* err_info, uint32 err_info_len)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    cms_msg_req_stop_res_t req = {0};
    req.head.msg_type = CMS_MSG_REQ_STOP_RES;
    req.head.msg_size = sizeof(cms_msg_req_stop_res_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cm_now();
    req.head.src_msg_seq = 0;
    req.scope = scope;
    req.target_node = targe_node;
    err = strcpy_sp(req.name, CMS_NAME_BUFFER_SIZE, name);
    if (err != EOK) {
        err = strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "strcpy_sp name failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    if (scope == CMS_MSG_SCOPE_CLUSTER) {
        ret = cms_stop_res_cluster(&req.head, err_info, err_info_len);
    } else {
        ret = cms_stop_res_node(&req.head, err_info, err_info_len);
    }
    return ret;
}

void cms_proc_uds_msg_req_start_res(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    if (sizeof(cms_tool_msg_req_start_res_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req start res msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_req_start_res_t* req = (cms_tool_msg_req_start_res_t*)msg;
    req->name[CMS_NAME_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc start res, msg type %u, msg req %llu, scope %d, target node %u", msg->msg_type,
        msg->msg_seq, req->scope, req->target_node);
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_tool_msg_res_start_res_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_start_res_t buf failed.");
        return;
    }
    cms_tool_msg_res_start_res_t* res = (cms_tool_msg_res_start_res_t*)cms_que_node_data(node);
    ret = cms_exec_start_res(req->name, req->scope, req->target_node, req->timeout, res->info);
    res->head.msg_size = sizeof(cms_tool_msg_res_start_res_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_START_RES;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.src_msg_seq = msg->msg_seq;
    res->head.msg_seq = cm_now();
    res->head.uds_sid = msg->uds_sid;
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
    CMS_LOG_INF("end proc start res, ret %d, msg type %u, msg req %llu, scope %d, target node %u", ret,
        msg->msg_type, msg->msg_seq, req->scope, req->target_node);
}

void cms_proc_uds_msg_req_stop_res(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    if (sizeof(cms_tool_msg_req_stop_res_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req stop res msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_req_stop_res_t* req = (cms_tool_msg_req_stop_res_t*)msg;
    req->name[CMS_NAME_BUFFER_SIZE - 1] = 0;
    CMS_LOG_INF("begin proc stop res, msg type %u, msg req %llu, scope %d, target node %u", msg->msg_type,
        msg->msg_seq, req->scope, req->target_node);
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_tool_msg_res_stop_res_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_stop_res_t buf failed.");
        return;
    }
    cms_tool_msg_res_stop_res_t* res = (cms_tool_msg_res_stop_res_t*)cms_que_node_data(node);
    ret = cms_exec_stop_res(req->name, req->scope, req->target_node, res->info, CMS_INFO_BUFFER_SIZE);
    res->head.msg_size = sizeof(cms_tool_msg_res_stop_res_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_STOP_RES;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.src_msg_seq = msg->msg_seq;
    res->head.msg_seq = cm_now();
    res->head.uds_sid = msg->uds_sid;
    res->info[CMS_INFO_BUFFER_SIZE - 1] = 0;
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
    CMS_LOG_INF("end proc stop res, ret %d, msg type %u, msg req %llu, scope %d, target node %u", ret,
        msg->msg_type, msg->msg_seq, req->scope, req->target_node);
}

static status_t cms_exec_get_srv_stat(uint16 target_node, cms_tool_msg_res_get_srv_stat_t* tool_msg)
{
    status_t ret = OG_SUCCESS;
    if (g_cms_param->node_id == target_node) {
        tool_msg->cluster_gap = g_cms_inst->time_gap;
        tool_msg->send_que_count = g_cms_inst->send_que.count;
        tool_msg->recv_que_count = g_cms_inst->recv_que.count + g_cms_inst->cmd_recv_que.count;
        tool_msg->server_stat_ready = g_cms_inst->server_loop;
        return ret;
    }

    cms_msg_req_get_srv_stat_t req;
    req.head.msg_type = CMS_MSG_REQ_GET_SRV_STAT;
    req.head.msg_size = sizeof(cms_msg_req_get_srv_stat_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cm_now();
    req.head.src_msg_seq = 0;
    cms_msg_res_get_srv_stat_t res;
    ret = cms_mes_send_cmd_to_other((cms_packet_head_t*)&req, (cms_packet_head_t*)&res, target_node);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("cms send get srv stat req msg to node %u err.", target_node);
        return OG_ERROR;
    }
    tool_msg->cluster_gap = res.cluster_gap;
    tool_msg->send_que_count = res.send_que_count;
    tool_msg->recv_que_count = res.recv_que_count;
    tool_msg->server_stat_ready = res.server_stat_ready;
    return OG_SUCCESS;
}

void cms_proc_uds_msg_req_get_srv_stat(cms_packet_head_t* msg)
{
    status_t ret = OG_SUCCESS;
    if (sizeof(cms_tool_msg_req_get_srv_stat_t) > msg->msg_size) {
        CMS_LOG_ERR("uds msg req get srv stat msg size %u is invalid.", msg->msg_size);
        return;
    }
    cms_tool_msg_req_get_srv_stat_t* req = (cms_tool_msg_req_get_srv_stat_t*)msg;
    if (msg->msg_size != sizeof(cms_tool_msg_req_get_srv_stat_t)) {
        CMS_LOG_ERR("cms proc msg get srv stat msg size %u invalid.", msg->msg_size);
        return;
    }
    biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_tool_msg_res_get_srv_stat_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_tool_msg_res_get_srv_stat_t buf failed.");
        return;
    }
    cms_tool_msg_res_get_srv_stat_t* res = (cms_tool_msg_res_get_srv_stat_t*)cms_que_node_data(node);
    ret = cms_exec_get_srv_stat(req->target_node, res);
    res->head.msg_size = sizeof(cms_tool_msg_res_get_srv_stat_t);
    res->head.msg_type = CMS_TOOL_MSG_RES_GET_SRV_STAT;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.src_msg_seq = msg->msg_seq;
    res->head.msg_seq = cm_now();
    res->head.uds_sid = msg->uds_sid;
    res->head.src_node = req->head.dest_node;
    res->head.dest_node = req->head.src_node;
    res->result = ret;
    cms_enque(&g_cms_inst->cli_send_que, node);
}

static void cms_proc_uds_res_msg_init(cms_packet_head_t* req, cms_packet_head_t* res, uint32 res_size, uint32 res_type)
{
    res->msg_size = res_size;
    res->msg_type = res_type;
    res->msg_version = CMS_MSG_VERSION;
    res->src_msg_seq = req->msg_seq;
    res->msg_seq = cm_now();
    res->uds_sid = req->uds_sid;
    res->src_node = req->dest_node;
    res->dest_node = req->src_node;
    return;
}
static status_t cms_copy_node_info(const cms_node_def_t* src, cms_node_info_t* dst, char* err_info)
{
    errno_t err = strcpy_sp(dst->ip, OG_MAX_INST_IP_LEN, src->ip);
    if (err != EOK) {
        (void)strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "strcpy_sp ip failed");
        return OG_ERROR;
    }
    err = strcpy_sp(dst->name, CMS_NAME_BUFFER_SIZE, src->name);
    if (err != EOK) {
        (void)strcpy_s(err_info, CMS_INFO_BUFFER_SIZE, "strcpy_sp name failed");
        return OG_ERROR;
    }
    dst->port = src->port;
    return OG_SUCCESS;
}

static void cms_proc_uds_msg_req_node_connected(cms_packet_head_t *msg)
{
    cms_tool_msg_req_node_connected_t *req = (cms_tool_msg_req_node_connected_t *)msg;
    if (msg->msg_size != sizeof(cms_tool_msg_req_node_connected_t)) {
        CMS_LOG_ERR("cms_proc_uds_msg_req_node_connected req size(%u) check failed.", req->head.msg_size);
        return;
    }
    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_tool_msg_res_node_connected_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_proc_uds_msg_req_node_connected buf failed.");
        return;
    }
    cms_tool_msg_res_node_connected_t *res = (cms_tool_msg_res_node_connected_t *)cms_que_node_data(node);
    uint32 res_msg_size = sizeof(cms_tool_msg_res_node_connected_t);
    cms_proc_uds_res_msg_init(msg, &res->head, res_msg_size, CMS_TOOL_MSG_RES_NODE_CONNECTED);
    vote_result_ctx_t* vote_result = get_current_vote_result();
    res->cluster_bitmap = vote_result->new_cluster_bitmap;
    res->cluster_is_voting = cms_cluster_is_voting();
    const cms_gcc_t* gcc = cms_get_read_gcc();
    if (gcc->head.magic != CMS_GCC_HEAD_MAGIC) {
        OG_LOG_RUN_ERR("cms_proc_uds_msg_req_node_connected gcc is invalid.");
        cms_release_gcc(&gcc);
        cms_que_free_node(node);
        return;
    }
    status_t ret = OG_SUCCESS;
    uint32 node_count = 0;
    for (uint32 i = 0; i < gcc->head.node_count; i++) {
        const cms_node_def_t* node_def = &gcc->node_def[i];
        if (node_def->magic != CMS_GCC_NODE_MAGIC) {
            continue;
        }
        if (cms_copy_node_info(node_def, &res->node_info[node_count], res->info) != OG_SUCCESS) {
            ret = OG_ERROR;
            break;
        }
        if ((++node_count) >= CMS_NODES_COUNT) {
            break;
        }
    }
    res->node_count = node_count;
    res->info[CMS_INFO_BUFFER_SIZE - 1] = 0;
    res->result = ret;
    cms_release_gcc(&gcc);
    cms_enque(&g_cms_inst->cli_send_que, node);
    CMS_LOG_DEBUG_INF("end proc req vote result, ret %d, msg type %u, msg req %llu", ret, msg->msg_type, msg->msg_seq);
}

static void cms_proc_msg_req_gcc_export(cms_packet_head_t *msg)
{
    status_t ret = OG_SUCCESS;
    cms_tool_msg_req_gcc_export_t *req = (cms_tool_msg_req_gcc_export_t *)msg;
    if (msg->msg_size != sizeof(cms_tool_msg_req_gcc_export_t)) {
        CMS_LOG_ERR("cms srv proc tool cmd gcc export, req size check failed.");
        return;
    }
    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_tool_msg_res_gcc_export_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_proc_msg_req_gcc_export buf failed.");
        return;
    }
    cms_tool_msg_res_gcc_export_t *res = (cms_tool_msg_res_gcc_export_t *)cms_que_node_data(node);
    cms_proc_uds_res_msg_init(msg, &res->head, sizeof(cms_tool_msg_res_gcc_export_t), CMS_TOOL_MSG_RES_GCC_EXPORT);
    ret = cms_export_gcc(req->path, CMS_DEV_TYPE_FILE);
    res->result = ret;
    res->info[CMS_INFO_BUFFER_SIZE - 1] = 0;
    cms_enque(&g_cms_inst->cli_send_que, node);
    CMS_LOG_DEBUG_INF("end proc req gcc export, ret %d, msg type %u, msg req %llu", ret, msg->msg_type, msg->msg_seq);
}

static void cms_proc_msg_req_gcc_import(cms_packet_head_t *msg)
{
    status_t ret = OG_SUCCESS;
    cms_tool_msg_req_gcc_import_t *req = (cms_tool_msg_req_gcc_import_t *)msg;
    if (msg->msg_size != sizeof(cms_tool_msg_req_gcc_import_t)) {
        CMS_LOG_ERR("cms srv proc tool cmd gcc import, req size check failed.");
        return;
    }
    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_tool_msg_res_gcc_import_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_proc_msg_req_gcc_import buf failed.");
        return;
    }
    cms_tool_msg_res_gcc_import_t *res = (cms_tool_msg_res_gcc_import_t *)cms_que_node_data(node);
    cms_proc_uds_res_msg_init(msg, &res->head, sizeof(cms_tool_msg_res_gcc_import_t), CMS_TOOL_MSG_RES_GCC_IMPORT);
    ret = cms_import_gcc(req->path);
    res->result = ret;
    res->info[CMS_INFO_BUFFER_SIZE - 1] = 0;
    cms_enque(&g_cms_inst->cli_send_que, node);
    CMS_LOG_DEBUG_INF("end proc req gcc import, ret %d, msg type %u, msg req %llu", ret, msg->msg_type, msg->msg_seq);
}

static void cms_proc_msg_req_node_list(cms_packet_head_t *msg)
{
    cms_tool_msg_req_node_list_t *req = (cms_tool_msg_req_node_list_t *)msg;
    if (msg->msg_size != sizeof(cms_tool_msg_req_node_list_t)) {
        CMS_LOG_ERR("cms srv proc tool cmd node list, req size(%u) check failed.", req->head.msg_size);
        return;
    }
    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_tool_msg_res_node_list_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_proc_msg_req_node_list buf failed.");
        return;
    }
    cms_tool_msg_res_node_list_t *res = (cms_tool_msg_res_node_list_t *)cms_que_node_data(node);
    cms_proc_uds_res_msg_init(msg, &res->head, sizeof(cms_tool_msg_res_node_list_t), CMS_TOOL_MSG_RES_NODE_LIST);
    const cms_gcc_t* gcc = cms_get_read_gcc();
    if (gcc->head.magic != CMS_GCC_HEAD_MAGIC) {
        OG_LOG_RUN_ERR("cms_proc_msg_req_node_list gcc is invalid.");
        cms_release_gcc(&gcc);
        cms_que_free_node(node);
        return;
    }
    status_t ret = OG_SUCCESS;
    uint32 node_count = 0;
    for (uint32 i = 0; i < gcc->head.node_count; i++) {
        const cms_node_def_t* node_def = &gcc->node_def[i];
        if (node_def->magic != CMS_GCC_NODE_MAGIC) {
            continue;
        }
        if (cms_copy_node_info(node_def, &res->node_info[node_count], res->info) != OG_SUCCESS) {
            ret = OG_ERROR;
            break;
        }
        if ((++node_count) >= CMS_NODES_COUNT) {
            break;
        }
    }
    cms_release_gcc(&gcc);
    res->node_count = node_count;
    res->result = ret;
    res->info[CMS_INFO_BUFFER_SIZE - 1] = 0;
    cms_enque(&g_cms_inst->cli_send_que, node);
    CMS_LOG_DEBUG_INF("end proc req node list, ret %d, msg type %u, msg req %llu", ret, msg->msg_type, msg->msg_seq);
}

static void cms_proc_msg_req_resgrp_list(cms_packet_head_t *msg)
{
    cms_tool_msg_req_resgrp_list_t *req = (cms_tool_msg_req_resgrp_list_t *)msg;
    if (msg->msg_size != sizeof(cms_tool_msg_req_resgrp_list_t)) {
        CMS_LOG_ERR("cms srv proc tool cmd resgrp list, req size(%u) check failed.", req->head.msg_size);
        return;
    }
    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_tool_msg_res_resgrp_list_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg resgrp list res buf failed.");
        return;
    }
    cms_tool_msg_res_resgrp_list_t *res = (cms_tool_msg_res_resgrp_list_t *)cms_que_node_data(node);
    cms_proc_uds_res_msg_init(msg, &res->head, sizeof(cms_tool_msg_res_resgrp_list_t), CMS_TOOL_MSG_RES_RESGRP_LIST);
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    const cms_gcc_t* gcc = cms_get_read_gcc();
    if (gcc->head.magic != CMS_GCC_HEAD_MAGIC) {
        OG_LOG_RUN_ERR("cms_proc_msg_req_resgrp_list gcc is invalid.");
        cms_release_gcc(&gcc);
        cms_que_free_node(node);
        return;
    }
    uint32 resgrp_cnt = 0;
    for (uint32 i = 0; i < CMS_MAX_RESOURCE_GRP_COUNT; i++) {
        const cms_resgrp_t* resgrp = &gcc->resgrp[i];
        if (resgrp->magic != CMS_GCC_RES_GRP_MAGIC) {
            continue;
        }
        err = strcpy_sp(res->resgrp_name[resgrp_cnt], OG_MAX_INST_IP_LEN, resgrp->name);
        if (err != EOK) {
            (void)strcpy_s(res->info, CMS_INFO_BUFFER_SIZE, "strcpy_sp name failed");
            ret = OG_ERROR;
            break;
        }
        resgrp_cnt++;
    }
    cms_release_gcc(&gcc);
    res->resgrp_cnt = resgrp_cnt;
    res->result = ret;
    res->info[CMS_INFO_BUFFER_SIZE - 1] = 0;
    cms_enque(&g_cms_inst->cli_send_que, node);
    CMS_LOG_DEBUG_INF("end proc req resgrp list, ret %d msg type %u msg req %llu", ret, msg->msg_type, msg->msg_seq);
}

static status_t cms_proc_msg_res_list_res_copy(const cms_gcc_t* gcc, const cms_res_t* src, cms_res_info_t *res, char* err_inf)
{
    errno_t err = strcpy_sp(res->name, CMS_NAME_BUFFER_SIZE, src->name);
    if (err != EOK) {
        (void)strcpy_s(err_inf, CMS_INFO_BUFFER_SIZE, "strcpy_sp name failed");
        return OG_ERROR;
    }
    err = strcpy_sp(res->type, CMS_NAME_BUFFER_SIZE, src->type);
    if (err != EOK) {
        (void)strcpy_s(err_inf, CMS_INFO_BUFFER_SIZE, "strcpy_sp type failed");
        return OG_ERROR;
    }
    err = strcpy_sp(res->grp_name, CMS_NAME_BUFFER_SIZE, gcc->resgrp[src->grp_id].name);
    if (err != EOK) {
        (void)strcpy_s(err_inf, CMS_INFO_BUFFER_SIZE, "strcpy_sp grp name failed");
        return OG_ERROR;
    }
    err = strcpy_sp(res->script, CMS_FILE_NAME_BUFFER_SIZE, src->script);
    if (err != EOK) {
        (void)strcpy_s(err_inf, CMS_INFO_BUFFER_SIZE, "strcpy_sp script failed");
        return OG_ERROR;
    }
    res->start_timeout = src->start_timeout;
    res->stop_timeout = src->stop_timeout;
    res->check_timeout = src->check_timeout;
    res->check_interval = src->check_interval;
    res->hb_timeout = src->hb_timeout;
    res->restart_times = src->restart_times;
    res->restart_interval = src->restart_interval;
    res->home_node = src->home_node;
    res->run_node = src->run_node;
    return OG_SUCCESS;
}

static void cms_proc_msg_req_res_list(cms_packet_head_t *msg)
{
    cms_tool_msg_req_res_list_t *req = (cms_tool_msg_req_res_list_t *)msg;
    if (msg->msg_size != sizeof(cms_tool_msg_req_res_list_t)) {
        CMS_LOG_ERR("cms srv proc tool cmd res list, req size(%u) check failed.", req->head.msg_size);
        return;
    }
    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_tool_msg_res_res_list_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg res list res buf failed.");
        return;
    }
    cms_tool_msg_res_res_list_t *res = (cms_tool_msg_res_res_list_t *)cms_que_node_data(node);
    cms_proc_uds_res_msg_init(msg, &res->head, sizeof(cms_tool_msg_res_res_list_t), CMS_TOOL_MSG_RES_RES_LIST);
    status_t ret = OG_SUCCESS;
    const cms_gcc_t* gcc = cms_get_read_gcc();
    if (gcc->head.magic != CMS_GCC_HEAD_MAGIC) {
        OG_LOG_RUN_ERR("cms_proc_msg_req_res_list gcc is invalid.");
        cms_release_gcc(&gcc);
        cms_que_free_node(node);
        return;
    }
    uint32 res_count = 0;
    for (uint32 i = 0; i < CMS_MAX_RESOURCE_COUNT; i++) {
        const cms_res_t* res_db = &gcc->res[i];
        if (res_db->magic != CMS_GCC_RES_MAGIC) {
            continue;
        }
        if (cms_rbps_res_is_disabled(res_db->name, res_db->type)) {
            continue;
        }
        if (cms_proc_msg_res_list_res_copy(gcc, res_db, &res->res_info[res_count], res->info) != OG_SUCCESS) {
            ret = OG_ERROR;
            break;
        }
        if ((++res_count) >= CMS_RESOURCE_COUNT) {
            break;
        }
    }
    res->res_count = res_count;
    res->result = ret;
    res->info[CMS_INFO_BUFFER_SIZE - 1] = 0;
    cms_release_gcc(&gcc);
    cms_enque(&g_cms_inst->cli_send_que, node);
    CMS_LOG_DEBUG_INF("end proc req res list, ret %d msg type %u msg req %llu", ret, msg->msg_type, msg->msg_seq);
}

void cms_proc_msg(cms_packet_head_t* msg)
{
    switch (msg->msg_type) {
        case CMS_MSG_REQ_HB:
            cms_proc_msg_req_hb(msg);
            break;
        case CMS_MSG_RES_HB:
            cms_proc_msg_res_hb(msg);
            break;
        case CMS_MSG_REQ_START_RES:
            cms_proc_msg_req_start_res(msg);
            break;
        case CMS_MSG_REQ_STOP_RES:
            cms_proc_msg_req_stop_res(msg);
            break;
        case CMS_MSG_REQ_STAT_CHG:
            cms_proc_msg_req_stat_chg(msg);
            break;
#ifdef DB_DEBUG_VERSION
        case CMS_MSG_REQ_STAT_CHG_NEW:
            cms_proc_msg_req_stat_chg_new(msg);
            break;
#endif
        case CMS_MSG_RES_START_RES:
        case CMS_MSG_RES_STOP_RES:
            CMS_LOG_INF("no operation, msg_type:%d", msg->msg_type);
            break;
        case CMS_MSG_REQ_GET_SRV_STAT:
            cms_proc_msg_req_get_srv_stat(msg);
            break;
        case CMS_MSG_REQ_UPDATE_LOCAL_GCC:
            cms_proc_msg_req_update_local_gcc(msg);
            break;
        case CMS_MSG_REQ_IOF_KICK:
            cms_proc_msg_req_iof_kick(msg);
            break;
        case CMS_MSG_REQ_XALARM_REPORT:
            cms_proc_msg_req_xalarm_report(msg);
            break;
        case CMS_MSG_REQ_UPGRADE_LOCAL_VERSION:
            cms_proc_msg_req_upgrade_local_version(msg);
            break;
        default:
            CMS_LOG_ERR("unknown msg_type:%d", msg->msg_type);
    }
}

void cms_worker_entry(thread_t* thread)
{
    char info[128];
    biqueue_node_t *node;
    date_t start_time;
    date_t end_time;
    errno_t ret;
    cms_packet_head_t *msg;

    while (!thread->closed) {
        if (thread->argument == CMS_HB_WORKER_FLAG) {
            node = cms_deque_ex(&g_cms_inst->recv_que, CMS_QUE_PRIORITY_HIGH);
        } else {
            node = cms_deque(&g_cms_inst->recv_que);
        }
        if (node == NULL) {
            continue;
        }

        msg = (cms_packet_head_t*)cms_que_node_data(node);
        start_time = cm_monotonic_now();
        cms_proc_msg(msg);
        end_time = cm_monotonic_now();
        ret = sprintf_s(info, sizeof(info), "end to process msg, elapsed time %lld.",
            (end_time - start_time) / MICROSECS_PER_MILLISEC);
        PRTS_RETVOID_IFERR(ret);

        if (CMS_IS_TIMER_MSG(msg->msg_type)) {
            CMS_LOG_MSG(CMS_LOG_TIMER, info, msg);
            if ((end_time - start_time) > MILLISECS_PER_SECOND) {
                CMS_LOG_MSG(CMS_LOG_DEBUG_INF, info, msg);
            }
        } else {
            CMS_LOG_MSG(CMS_LOG_DEBUG_INF, info, msg);
        }
        
        cms_que_free_node(node);
    }
}

void cmd_handle_entry(thread_t* thread)
{
    char info[PRINT_LEN];
    biqueue_node_t *node;
    errno_t ret;
    cms_packet_head_t *msg;
    date_t start_time;
    date_t end_time;

    while (!thread->closed) {
        node = cms_deque(&g_cms_inst->cmd_recv_que);
        if (node == NULL) {
            continue;
        }

        msg = (cms_packet_head_t*)cms_que_node_data(node);
        start_time = cm_monotonic_now();
        cmd_proc_msg(msg);
        end_time = cm_monotonic_now();
        ret = sprintf_s(info, PRINT_LEN, "end to process msg, elapsed time %lld.",
            (end_time - start_time) / MICROSECS_PER_MILLISEC);
        PRTS_RETVOID_IFERR(ret);

        CMS_LOG_MSG(CMS_LOG_DEBUG_INF, info, msg);
        cms_que_free_node(node);
    }
}

void cms_hb_timer_entry(thread_t* thread)
{
    while (!thread->closed) {
        uint32 node_count = cms_get_gcc_node_count();
        for (uint32 i = 0; i < node_count; i++) {
            if (i == g_cms_param->node_id || cms_node_is_invalid(i)) {
                continue;
            }

            biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_req_hb_t));
            if (node == NULL) {
                CMS_LOG_ERR("cms malloc msg cms_msg_req_hb_t buf failed.");
                continue;
            }
            cms_msg_req_hb_t* msg = (cms_msg_req_hb_t*)cms_que_node_data(node);
            msg->head.msg_type = CMS_MSG_REQ_HB;
            msg->head.msg_size = sizeof(cms_msg_req_hb_t);
            msg->head.src_node = g_cms_param->node_id;
            msg->head.dest_node = i;
            msg->head.msg_version = CMS_MSG_VERSION;
            msg->head.msg_seq = cm_now();
            msg->head.src_msg_seq = 0;
            cms_enque_ex(&g_cms_inst->send_que, node, CMS_QUE_PRIORITY_HIGH);
            
            cms_hb_lost_handle(i);
        }

        cm_sleep(CMS_WORK_HB_SLEEP_TIME);
    }
}

static void cms_stat_chg_restart_res(cms_res_t res, cms_res_stat_t stat, date_t now_time)
{
    if (cms_rbps_res_is_disabled(res.name, res.type)) {
        return;
    }
    if (cms_stat_is_local_powering_off()) {
        return;
    }

    char restart_str[32];
    char now_str[32];
    cms_date2str(stat.restart_time, restart_str, sizeof(restart_str));
    cms_date2str(now_time, now_str, sizeof(now_str));
    CMS_LOG_DEBUG_INF("restart info:res_id=%u,cur_stat=%s,target_stat=%s, restart_count=%d, restart_time=%s, now=%s",
        res.res_id, cms_stat_str(stat.cur_stat), cms_stat_str(stat.target_stat), stat.restart_count,
        restart_str, now_str);

    {
        bool32 can_restart = (res.script[0] != '\0' || cms_res_is_float_ip_res(&res)) ? OG_TRUE : OG_FALSE;
        bool32 local_holder = OG_TRUE;
        bool32 restart_left = (stat.restart_count == -1 || stat.restart_count > 0) ? OG_TRUE : OG_FALSE;

        /* Float-IP: local holder self-heals; cross-node moves use cms_vip_arbitrate. */
        uint32 restart_gap_ms = res.restart_interval;
        if (cms_res_is_float_ip_res(&res)) {
            cms_vip_conf_t vip_conf;

            if (!cms_vip_desired_is_online(res.res_id)) {
                return;
            }
            if (cms_vip_start_inflight(res.res_id) || cms_vip_move_out(res.res_id)) {
                return;
            }
            local_holder = (res.run_node == g_cms_param->node_id) ||
                (res.run_node == CMS_RES_INVALID_NODE_ID && res.home_node == g_cms_param->node_id);
            /* ip addr del / NIC blip: re-bind in ~1s, not RESTART_INTERVAL (45s). */
            restart_gap_ms = CMS_VIP_LOCAL_REPAIR_INTERVAL_MS;
            /* NIC up: keep repairing after restart_count reaches 0. */
            if (!restart_left && cms_vip_load_conf(res.name, &vip_conf) == OG_SUCCESS &&
                cms_vip_nic_is_up(vip_conf.nic)) {
                restart_left = OG_TRUE;
            }
        }
        if (can_restart && local_holder && res.restart_times != 0 && stat.cur_stat == CMS_RES_OFFLINE &&
            stat.target_stat == CMS_RES_ONLINE && restart_left &&
            (stat.restart_time != 0 &&
            (uint64)stat.restart_time + (uint64)restart_gap_ms * MICROSECS_PER_MILLISEC <= (uint64)now_time)) {
            CMS_LOG_INF("send restart msg, restart_count: %d, gap_ms=%u, res=%s",
                stat.restart_count, restart_gap_ms, res.name);
            biqueue_node_t* node = cms_que_alloc_node(sizeof(cms_msg_req_start_res_t));
            if (node == NULL) {
                CMS_LOG_ERR("cms malloc msg cms_msg_req_start_res_t buf failed.");
                return;
            }
            cms_msg_req_start_res_t *msg = (cms_msg_req_start_res_t*)cms_que_node_data(node);
            msg->head.dest_node = g_cms_param->node_id;
            msg->head.src_node = g_cms_param->node_id;
            msg->head.msg_size = sizeof(cms_msg_req_start_res_t);
            msg->head.msg_type = CMS_MSG_REQ_START_RES;
            msg->head.msg_version = CMS_MSG_VERSION;
            msg->head.msg_seq = cm_now();
            msg->head.src_msg_seq = 0;
            errno_t ret = strcpy_s(msg->name, CMS_NAME_BUFFER_SIZE, res.name);
            if (ret != EOK) {
                CMS_LOG_ERR("cms strcpy failed, CMS_NAME_BUFFER_SIZE %u, errno %d[%s]", CMS_NAME_BUFFER_SIZE,
                    cm_get_os_error(), strerror(errno));
                cms_que_free_node(node);
                return;
            }
            msg->scope = CMS_MSG_SCOPE_NODE;
            msg->target_node = g_cms_param->node_id;
            msg->timeout = CMS_RES_RESTART_INTERVAL;
            cms_enque(&g_cms_inst->recv_que, node);
            cms_stat_update_restart_attr(res.res_id);
        }
    }
}

void cms_detect_osclock_abnormal(date_t now_time, date_t last_refresh_time)
{
    if (last_refresh_time < now_time) {
        if (now_time - last_refresh_time >= CMS_DETECT_OSCLOCK_ABNORMAL_THRESHOLD) {
            CMS_LOG_WAR("system time is changed(osclock becomes bigger), time difference from the previous round of "
                        "detection is %lld(ms)",
                (now_time - last_refresh_time) / CMS_MICROS_TRANS_MS);
        }
    } else {
        CMS_LOG_WAR("system time is changed(osclock becomes smaller), time difference from the previous round of "
                    "detection is %lld(ms)",
            (last_refresh_time - now_time) / CMS_MICROS_TRANS_MS);
    }
}

static void cms_handle_disabled_rbps_res(uint32 res_id, cms_res_stat_t *stat)
{
    if (stat->cur_stat == CMS_RES_ONLINE) {
        CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "rbps resource is disabled by USE_RBP=FALSE, stop and keep it offline.");
        if (cms_res_stop(res_id, OG_TRUE) == OG_SUCCESS) {
            (void)cms_res_detect_offline(res_id, stat);
        }
        return;
    }

    if (stat->target_stat == CMS_RES_ONLINE) {
        CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "rbps resource is disabled by USE_RBP=FALSE, mark target offline.");
        (void)cms_res_stopped(res_id);
        return;
    }

    if (stat->target_stat != CMS_RES_OFFLINE) {
        (void)cms_res_stopped(res_id);
    }
}

void cms_res_check_timer_entry(thread_t* thread)
{
    uint32 min_interval = 1000;
    uint32 max_interval = 500;
    date_t last_refresh_time = cm_now();
    cms_res_stat_t stat;

    while (!thread->closed) {
        date_t now_time;
        cms_res_t res;
        for (uint32 i = 0; i < CMS_MAX_RESOURCE_COUNT; i++) {
            if (cms_get_res_by_id(i, &res) != OG_SUCCESS) {
                continue;
            }

            get_cur_res_stat(i, &stat);
            if (cms_rbps_res_is_disabled(res.name, res.type)) {
                cms_handle_disabled_rbps_res(i, &stat);
                continue;
            }
            min_interval = MIN(res.check_interval, min_interval);
            min_interval = MAX(max_interval, min_interval);

            if (cms_res_is_float_ip_res(&res)) {
                (void)cms_vip_publish_obs(i);
            }

            /*
             * Float-IP start in flight (Desired ONLINE, TARGET not yet ONLINE):
             * neither promote nor demote — wait_res_started owns the transition.
             */
            if (cms_res_is_float_ip_res(&res) && cms_vip_desired_is_online(i) &&
                stat.target_stat != CMS_RES_ONLINE) {
                continue;
            }

            if (cms_res_is_script_detect_res(&res) && cms_check_script_res_stat(res) == OG_SUCCESS) {
                cms_res_detect_online(i, &stat);
                continue;
            }
            if (cms_res_is_float_ip_res(&res)) {
                get_cur_res_stat(i, &stat);
            }
            now_time = cm_now(); // cluster time
            cms_detect_osclock_abnormal(now_time, last_refresh_time);
            last_refresh_time = now_time;
            char hb_time[32];
            char last_check[32];
            char now_str[32];
            cms_date2str(stat.hb_time, hb_time, sizeof(hb_time));
            cms_date2str(stat.last_check, last_check, sizeof(last_check));
            cms_date2str(now_time, now_str, sizeof(now_str));

            if (now_time > stat.hb_time + res.hb_timeout * MICROSECS_PER_MILLISEC &&
                stat.cur_stat == CMS_RES_ONLINE &&
                !(cms_res_is_float_ip_res(&res) && cms_vip_move_out(i))) {
                CMS_LOG_ERR("resource state offline, res_id %u, cur_stat %s, hb_time %s, last_check %s, now %s",
                    i, cms_stat_str(stat.cur_stat), hb_time, last_check, now_str);
                cms_res_detect_offline(i, &stat);
            }
            cms_stat_chg_restart_res(res, stat, now_time);
        }
        cms_vip_arbitrate();
        cm_sleep(min_interval);
    }
}

void cms_uds_proc_cli_msg(cms_packet_head_t* msg)
{
    switch (msg->msg_type) {
        case CMS_CLI_MSG_REQ_DIS_CONN:
            cms_proc_msg_req_dis_conn(msg);
            break;
        case CMS_CLI_MSG_RES_IOF_KICK:
            cms_proc_msg_res_client_iof_kick(msg);
            break;
        case CMS_CLI_MSG_REQ_SET_RES_DATA:
            cms_proc_msg_req_set_res_data(msg);
            break;
        case CMS_CLI_MSG_REQ_GET_RES_DATA:
            cms_proc_msg_req_get_res_data(msg);
            break;
        case CMS_CLI_MSG_REQ_GET_RES_STAT:
            cms_proc_msg_req_get_cluster_res_stat(msg);
            break;
        case CMS_CLI_MSG_REQ_SET_WORK_STAT:
            cms_proc_msg_req_set_work_stat(msg);
            break;
        case CMS_CLI_MSG_RES_UPGRADE:
            cms_proc_msg_res_client_upgrade(msg);
            break;
        case CMS_CLI_MSG_RES_WRITE_PROTECT_SWITCH:
            cms_proc_msg_res_write_protect_switch(msg);
            break;
        case CMS_CLI_MSG_RES_XALARM_NOTIFY:
            cms_proc_msg_res_xalarm_notify(msg);
            break;
        default:
            CMS_LOG_ERR("unknown msg_type:%d", msg->msg_type);
    }
}

void cms_uds_proc_tool_edit_msg(cms_packet_head_t* msg)
{
    switch (msg->msg_type) {
        case CMS_TOOL_MSG_REQ_ADD_NODE:
            cms_proc_uds_msg_req_add_node(msg);
            break;
        case CMS_TOOL_MSG_REQ_DEL_NODE:
            cms_proc_uds_msg_req_del_node(msg);
            break;
        case CMS_TOOL_MSG_REQ_ADD_GRP:
            cms_proc_uds_msg_req_add_grp(msg);
            break;
        case CMS_TOOL_MSG_REQ_DEL_GRP:
            cms_proc_uds_msg_req_del_grp(msg);
            break;
        case CMS_TOOL_MSG_REQ_ADD_RES:
            cms_proc_uds_msg_req_add_res(msg);
            break;
        case CMS_TOOL_MSG_REQ_EDIT_RES:
            cms_proc_uds_msg_req_edit_res(msg);
            break;
        case CMS_TOOL_MSG_REQ_DEL_RES:
            cms_proc_uds_msg_req_del_res(msg);
            break;
        case CMS_TOOL_MSG_REQ_UPGRADE:
            cms_proc_uds_msg_req_upgrade(msg);
            break;
        case CMS_TOOL_MSG_REQ_VERSION:
            cms_proc_uds_msg_req_version(msg);
            break;
        default:
            CMS_LOG_ERR("unknown msg_type:%d", msg->msg_type);
    }
}

void cms_uds_proc_tool_oper_msg(cms_packet_head_t* msg)
{
    switch (msg->msg_type) {
        case CMS_TOOL_MSG_REQ_GET_IOSTAT:
            cms_proc_msg_req_get_iostat(msg);
            break;
        case CMS_TOOL_MSG_REQ_RESET_IOSTAT:
            cms_proc_msg_req_reset_iostat(msg);
            break;
        case CMS_TOOL_MSG_REQ_START_RES:
            cms_proc_uds_msg_req_start_res(msg);
            break;
        case CMS_TOOL_MSG_REQ_STOP_RES:
            cms_proc_uds_msg_req_stop_res(msg);
            break;
        case CMS_TOOL_MSG_REQ_STOP_SRV:
            cms_proc_uds_msg_req_stop_srv(msg);
            break;
        case CMS_TOOL_MSG_REQ_GET_SRV_STAT:
            cms_proc_uds_msg_req_get_srv_stat(msg);
            break;
        case CMS_TOOL_MSG_REQ_NODE_CONNECTED:
            cms_proc_uds_msg_req_node_connected(msg);
            break;
        case CMS_TOOL_MSG_REQ_GET_RES_STAT:
            cms_proc_msg_req_get_res_stat(msg);
            break;
        case CMS_TOOL_MSG_REQ_GET_GCC_INFO:
            cms_proc_msg_req_get_gcc_info(msg);
            break;
        case CMS_TOOL_MSG_REQ_GET_DISK_IOSTAT:
            cms_proc_msg_req_get_disk_iostat(msg);
            break;
        case CMS_TOOL_MSG_REQ_GET_DISK_USAGE:
            cms_proc_msg_req_get_disk_usage(msg);
            break;
        case CMS_TOOL_MSG_REQ_DISK_WRITE_PROTECT_DISABLE:
            cms_proc_msg_req_disk_write_protect_disable(msg);
            break;
        default:
            CMS_LOG_ERR("unknown msg_type:%d", msg->msg_type);
    }
}

static void cms_uds_proc_tool_gcc_res_msg(cms_packet_head_t* msg)
{
    switch (msg->msg_type) {
        case CMS_TOOL_MSG_REQ_GCC_EXPORT:
            cms_proc_msg_req_gcc_export(msg);
            break;
        case CMS_TOOL_MSG_REQ_GCC_IMPORT:
            cms_proc_msg_req_gcc_import(msg);
            break;
        case CMS_TOOL_MSG_REQ_NODE_LIST:
            cms_proc_msg_req_node_list(msg);
            break;
        case CMS_TOOL_MSG_REQ_RESGRP_LIST:
            cms_proc_msg_req_resgrp_list(msg);
            break;
        case CMS_TOOL_MSG_REQ_RES_LIST:
            cms_proc_msg_req_res_list(msg);
            break;
        default:
            CMS_LOG_ERR("unknown msg_type:%d", msg->msg_type);
    }
}

void cms_uds_proc_msg(cms_packet_head_t* msg)
{
    if ((msg->msg_type >= CMS_CLI_MSG_REQ_CONNECT && msg->msg_type <= CMS_CLI_MSG_RES_IOF_KICK) ||
        msg->msg_type == CMS_CLI_MSG_RES_WRITE_PROTECT_SWITCH ||
        msg->msg_type == CMS_CLI_MSG_RES_XALARM_NOTIFY) {
        cms_uds_proc_cli_msg(msg);
        return;
    } else if (msg->msg_type >= CMS_TOOL_MSG_REQ_ADD_NODE && msg->msg_type <= CMS_TOOL_MSG_RES_DEL_RES) {
        cms_uds_proc_tool_edit_msg(msg);
        return;
    } else if (msg->msg_type >= CMS_TOOL_MSG_REQ_GET_IOSTAT && msg->msg_type <= CMS_TOOL_MSG_RES_GET_DISK_IOSTAT) {
        cms_uds_proc_tool_oper_msg(msg);
        return;
    } else if (msg->msg_type >= CMS_TOOL_MSG_REQ_GCC_EXPORT && msg->msg_type <= CMS_TOOL_MSG_RES_RES_LIST) {
        cms_uds_proc_tool_gcc_res_msg(msg);
        return;
    } else if (msg->msg_type == CMS_TOOL_MSG_REQ_GET_DISK_USAGE ||
        msg->msg_type == CMS_TOOL_MSG_REQ_DISK_WRITE_PROTECT_DISABLE) {
        cms_uds_proc_tool_oper_msg(msg);
        return;
    }

#ifdef DB_DEBUG_VERSION
    if (msg->msg_type == CMS_TOOL_MSG_REQ_ENABLE_REJECT) {
        cms_proc_msg_req_enable_inject(msg);
        return;
    }
#endif
    CMS_LOG_ERR("unknown msg_type:%d", msg->msg_type);
}

void cms_uds_hb_entry(thread_t* thread)
{
    biqueue_node_t *node;
    cms_packet_head_t* msg;
    date_t start;
    date_t end;

    CMS_LOG_INF("start uds hb entry thread");
    while (!thread->closed) {
        node = cms_deque_ex(&g_cms_inst->cli_recv_que, CMS_QUE_PRIORITY_HIGH);
        if (node == NULL) {
            continue;
        }

        msg = (cms_packet_head_t*)cms_que_node_data(node);
        CMS_LOG_DEBUG_INF("uds hb entry get hb msg to proc, msg type %u, msg seg %llu", msg->msg_type, msg->msg_seq);
        timeval_t tv_begin;
        cms_record_io_stat_begin(CMS_IO_RECORD_CLI_HB, &tv_begin);
        start = cm_monotonic_now();
        cms_proc_msg_req_cli_hb(msg);
        end = cm_monotonic_now();
        cms_record_io_stat_end(CMS_IO_RECORD_CLI_HB, &tv_begin, OG_SUCCESS);
        CMS_LOG_DEBUG_INF("uds hb entry proc hb msg succ, msg type %u, msg seg %llu, msg src seq %llu, "
            "msg exec time %lld", msg->msg_type, msg->msg_seq, msg->src_msg_seq,
            (end - start) / MICROSECS_PER_MILLISEC);
        cms_que_free_node(node);
    }
    CMS_LOG_INF("end uds hb entry thread");
}

void cms_uds_worker_entry(thread_t* thread)
{
    biqueue_node_t *node;
    cms_packet_head_t* msg;
    date_t start;
    date_t end;

    CMS_LOG_DEBUG_INF("start uds worker entry thread");
    while (!thread->closed) {
        node = cms_deque_ex(&g_cms_inst->cli_recv_que, CMS_QUE_PRIORITY_NORMAL);
        if (node == NULL) {
            continue;
        }

        msg = (cms_packet_head_t*)cms_que_node_data(node);
        CMS_LOG_DEBUG_INF("uds worker get msg to proc, msg type %u, msg seg %llu", msg->msg_type, msg->msg_seq);
        start = cm_monotonic_now();
        cms_uds_proc_msg(msg);
        end = cm_monotonic_now();
        CMS_LOG_DEBUG_INF("usd worker proc msg succ, msg type %u, msg seg %llu, msg src seq %llu, msg exec time %lld",
            msg->msg_type, msg->msg_seq, msg->src_msg_seq, (end - start) / MICROSECS_PER_MILLISEC);
        cms_que_free_node(node);
    }
    CMS_LOG_INF("end uds worker entry thread");
}
