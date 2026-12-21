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
#include "knl_replication_module.h"
#include "knl_context.h"
#include "repl_para_channel.h"
#include "repl_para_layout.h"
#include "repl_para_store.h"
#include "knl_redo_mailbox.h"
#include "cm_encrypt.h"
#include "cs_tcp.h"
#include "cs_ssl.h"
#include "dtc_database.h"
#include "knl_recovery.h"
#include "knl_para_archive.h"

#define PARA_REPL_POLL_MS 10
#define PARA_REPL_HEARTBEAT_US MICROSECS_PER_SECOND
/* Bound outstanding DATA descriptors and bytes independently of lane count. */
#define PARA_REPL_SEND_WINDOW 8
#define PARA_REPL_SEND_BYTES SIZE_M(8)
/* A dying group and its replacement can coexist until the old agents exit. */
#define PARA_REPL_RECV_LIMIT (2 * OG_MAX_INSTANCES * CPU_SEG_MAX_NUM)

typedef struct st_para_repl_channel_io {
    struct {
        rep_msg_header_t header;
        para_repl_channel_req_t body;
    } request;
    struct {
        rep_msg_header_t header;
        para_repl_channel_resp_t body;
    } response;
} para_repl_channel_io_t;

typedef struct st_para_repl_send_channel {
    struct st_para_repl_send_group *group;
    thread_t thread;
    cs_pipe_t pipe;
    uint32 id;
    bool32 started;
    bool32 active;   /* includes connect/login and disconnect in progress */
    bool32 readable; /* ACK poller owns reads only after login */
    bool32 attached;
    uint32 received;
    uint64 sequence;
    uint64 acknowledged;
    date_t last_send;
    date_t last_reply;
    para_repl_channel_io_t *io;
    bool32 io_on_numa;
    aligned_buf_t payload;
    uint32 payload_capacity;
    uint32 poll_lane;
    uint64 queried_lanes;
    para_repl_channel_req_t pending[PARA_REPL_SEND_WINDOW];
    uint64 pending_bytes;
    cm_thread_eventfd_t wakeup;
    bool32 wakeup_ready;
    uint32 error_stage;
    int32 error_result;
    uint64 failure_count;
} para_repl_send_channel_t;

typedef struct st_para_repl_send_group {
    spinlock_t lock;
    lsnd_t *sender;
    para_repl_identity_t identity;
    bool32 stopping;
    bool32 reconnecting;
    bool32 channels_ready;
    bool32 peer_ready;
    date_t retry_after;
    bool32 route_checked;
    bool32 route_pending;
    para_repl_route_t route;
    uint64 peer_sources, peer_finals;
    uint64 peer_complete_frontier;
    date_t recovery_retry;
    uint32 recovery_source;
    uint32 recovery_cursor;
    bool32 recovery_active;
    int32 recovery_result;
    para_repl_layout_t *layout;
    para_repl_plan_t plan;
    para_repl_send_channel_t *channels;
    para_repl_pos_t peer_end[CPU_SEG_MAX_NUM];
    para_repl_pos_t sent_end[CPU_SEG_MAX_NUM]; /* speculative; never used for commit or archive admission */
    uint32 repair_reason[CPU_SEG_MAX_NUM]; /* retained until all QUERY baselines validate */
    uint32 source_problem[CPU_SEG_MAX_NUM];
    para_repl_pos_t source_problem_cut[CPU_SEG_MAX_NUM];
    bool32 seeded;
    bool32 proof_scanning;
    uint32 barrier_phase;
    uint64 barrier_id;
    uint64 barrier_lsn;
    uint64 barrier_acked;
    uint64 certified_lsn; /* latest complete, acknowledged persistent peer certificate */
    uint64 handoff_build_id;
    date_t handoff_retry;
    date_t last_barrier;
    int32 barrier_targets[CPU_SEG_MAX_NUM];
    para_repl_pos_t barrier_cuts[CPU_SEG_MAX_NUM];
} para_repl_send_group_t;

typedef struct st_para_repl_recv_group {
    para_repl_identity_t identity;
    uint32 bound_count;
    uint32 ready_count;
    bool32 closing;
    uint64 assigned_lanes;
    para_repl_layout_t *layout;
    struct st_para_repl_receiver *channels[CPU_SEG_MAX_NUM];
    para_repl_store_t *store;
    int32 publish_result;
    uint64 publish_failures;
    struct {
        uint32 stage, channel, repair_reason;
        int32 result;
        uint64 count;
    } errors[CPU_SEG_MAX_NUM]; /* mgr->lock; retained across ordinary reconnects */
} para_repl_recv_group_t;

typedef struct st_para_repl_receiver {
    lrcv_context_t context;
    struct st_para_repl_receiver *next;
    para_repl_recv_group_t *group;
    para_repl_identity_t identity;
    uint64 sequence;
    uint64 lane_mask;
    int32 local_numa;
    para_repl_channel_io_t *io;
    bool32 io_on_numa;
    bool32 ready;
    aligned_buf_t payload;
    uint32 payload_capacity;
    thread_t writer_thread;
    bool32 writer_started;
    cm_thread_eventfd_t work_event;
    cm_thread_eventfd_t done_event;
    uint32 job_state;
    status_t job_result;
    date_t last_publish;
} para_repl_receiver_t;

typedef struct st_para_repl_recv_mgr {
    para_repl_recv_group_t sources[OG_MAX_INSTANCES];
    para_repl_receiver_t *receivers;
    uint32 capacity;
    bool32 closing;
    uint32 numa_load[CPU_SEG_MAX_NUM]; /* all sources on this standby share the placement budget */
} para_repl_recv_mgr_t;

const char *para_repl_error_stage_name(uint32 stage)
{
    static const char *names[] = {"NONE", "CONNECT", "TRANSFER", "ACK", "QUERY", "PAYLOAD",
        "CONTINUITY", "IO", "SWITCH", "BARRIER"};
    return stage < sizeof(names) / sizeof(names[0]) ? names[stage] : "UNKNOWN";
}

const char *para_repl_repair_reason_name(uint32 reason)
{
    static const char *names[] = {"NONE", "COMMITTED_RANGE_LOST", "NO_TRUSTED_BASELINE",
        "INVALID_BASELINE", "DUPLICATE_GENERATION", "ARCHIVE_LOST", "REPLAY_CORRUPT", "SOURCE_CORRUPT"};
    return reason < PARA_REPL_REPAIR_REASON_COUNT ? names[reason] : "UNKNOWN";
}

bool32 para_repl_receiver_needs_repair(knl_session_t *session)
{
    if (!para_log_dual_cluster_enabled(session)) {
        return OG_FALSE;
    }
    if (__atomic_load_n(&session->kernel->redo_source_ctx.para_repair_sources, __ATOMIC_ACQUIRE) != 0) {
        return OG_TRUE;
    }
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    bool32 result = OG_FALSE;
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_recv_mgr_t *parallel = mgr->para_channels;
    for (uint32 source = 0; parallel != NULL && source < OG_MAX_INSTANCES && !result; source++) {
        para_repl_recv_group_t *group = &parallel->sources[source];
        for (uint32 lane = 0; lane < group->identity.lane_count; lane++) {
            if (group->errors[lane].repair_reason != PARA_REPL_REPAIR_NONE) {
                result = OG_TRUE;
                break;
            }
        }
    }
    cm_spin_unlock(&mgr->lock);
    return result;
}

uint64 para_repl_receiver_sources(knl_session_t *session)
{
    if (!para_log_dual_cluster_enabled(session)) {
        return 0;
    }
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    uint64 sources = 0;
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_recv_mgr_t *parallel = mgr->para_channels;
    for (uint32 node = 0; parallel != NULL && node < OG_MAX_INSTANCES; node++) {
        para_repl_recv_group_t *group = &parallel->sources[node];
        if (group->layout != NULL && !group->closing && group->ready_count == group->identity.channel_count) {
            sources |= UINT64_C(1) << node;
        }
    }
    cm_spin_unlock(&mgr->lock);
    return sources;
}

/* Caller holds the sender group lock. */
static void para_repl_sender_error_locked(para_repl_send_channel_t *channel, uint32 stage, status_t result)
{
    channel->error_stage = stage;
    channel->error_result = result;
    channel->failure_count++;
}

static void para_repl_sender_error(para_repl_send_channel_t *channel, uint32 stage, status_t result)
{
    cm_spin_lock(&channel->group->lock, NULL);
    para_repl_sender_error_locked(channel, stage, result);
    cm_spin_unlock(&channel->group->lock);
}

static void para_repl_receiver_error(para_repl_receiver_t *slot, uint32 lane, uint32 stage, status_t result)
{
    lrcv_mgr_t *mgr = &slot->context.session->kernel->lrcv_mgr;
    cm_spin_lock(&mgr->lock, NULL);
    if (result != OG_SUCCESS) {
        slot->group->errors[lane].stage = stage;
        slot->group->errors[lane].result = result;
        slot->group->errors[lane].channel = slot->identity.channel_id;
        slot->group->errors[lane].count++;
    } else if (slot->group->errors[lane].stage == stage ||
        slot->group->errors[lane].stage == PARA_REPL_ERROR_TRANSFER ||
        (stage == PARA_REPL_ERROR_PAYLOAD &&
        (slot->group->errors[lane].stage == PARA_REPL_ERROR_CONTINUITY ||
         slot->group->errors[lane].stage == PARA_REPL_ERROR_IO))) {
        /* A successful QUERY/BIND is not evidence that a failed DATA was fixed. */
        slot->group->errors[lane].stage = PARA_REPL_ERROR_NONE;
        slot->group->errors[lane].result = OG_SUCCESS;
    }
    cm_spin_unlock(&mgr->lock);
}





static bool32 para_repl_same_group(const para_repl_identity_t *a, const para_repl_identity_t *b)
{
    return a->version == b->version && a->src_dbid == b->src_dbid && a->src_node_id == b->src_node_id &&
        a->cluster_epoch == b->cluster_epoch && a->lane_count == b->lane_count &&
        a->channel_count == b->channel_count && a->mapping_version == b->mapping_version &&
        a->process_nonce == b->process_nonce && a->generation == b->generation &&
        a->configuration == b->configuration && a->history == b->history &&
        a->layout_signature == b->layout_signature && a->primary_view_version == b->primary_view_version &&
        a->primary_view_bitmap == b->primary_view_bitmap;
}

static bool32 para_repl_valid_identity(const para_repl_identity_t *id)
{
    return id->version == PARA_REPL_CHANNEL_VERSION && id->mapping_version == PARA_REPL_MAPPING_VERSION &&
        id->src_node_id < OG_MAX_INSTANCES && id->lane_count > 0 && id->lane_count <= CPU_SEG_MAX_NUM &&
        id->channel_count > 0 && id->channel_count <= id->lane_count &&
        id->channel_id < id->channel_count && id->process_nonce != 0 && id->generation != 0 &&
        id->primary_view_version != 0 && id->primary_view_bitmap != 0;
}

static void para_repl_refresh_identity(para_repl_send_group_t *group)
{
    knl_session_t *session = group->sender->session;
    redo_mb_identity_t identity;
    group->identity.src_dbid = session->kernel->db.ctrl.core.dbid;
    group->identity.cluster_epoch = session->kernel->db.ctrl.core.cluster_epoch;
    redo_mailbox_stream_identity(session, group->identity.src_node_id, &identity);
    group->identity.configuration = identity.configuration;
    group->identity.history = identity.history;
    group->identity.layout_signature = group->layout->signature;
    (void)lsnd_para_primary_view(session, &group->identity.primary_view_bitmap, &group->identity.primary_view_version);
}

/* Caller holds the sender group lock. Socket ownership remains with its snd. */
static void para_repl_reset_group(para_repl_send_group_t *group)
{
    if (!group->reconnecting) {
        group->retry_after = cm_monotonic_now() + MICROSECS_PER_SECOND;
        group->route_checked = OG_FALSE;
    }
    group->reconnecting = OG_TRUE;
    group->channels_ready = OG_FALSE;
    group->peer_ready = OG_FALSE;
    group->sender->tmp_async = OG_TRUE;
    group->barrier_phase = 0;
    group->barrier_acked = 0;
    knl_securec_check(memset_sp(group->source_problem, sizeof(group->source_problem), 0, sizeof(group->source_problem)));
    group->certified_lsn = 0;
    group->handoff_build_id = 0;
    group->handoff_retry = 0;
    group->peer_sources = group->peer_finals = 0;
    group->peer_complete_frontier = 0;
    __atomic_store_n(&group->sender->para_channels_ready, OG_FALSE, __ATOMIC_RELEASE);
    for (uint32 i = 0; group->channels != NULL && i < group->identity.channel_count; i++) {
        group->channels[i].attached = OG_FALSE;
        if (group->channels[i].wakeup_ready) {
            cm_notify_eventfd(&group->channels[i].wakeup);
        }
        if (group->channels[i].readable) {
            cs_shutdown(&group->channels[i].pipe);
        }
    }
}

void para_repl_sender_reconnect(lsnd_t *sender)
{
    para_repl_send_group_t *group = sender->para_group;
    cm_spin_lock(&group->lock, NULL);
    para_repl_reset_group(group);
    cm_spin_unlock(&group->lock);
}

bool32 para_repl_sender_route_to(lsnd_t *sender, const para_repl_route_t *route)
{
    para_repl_send_group_t *group = sender->para_group;
    if (group == NULL || !para_log_dual_cluster_enabled(sender->session)) {
        return OG_FALSE;
    }
    cm_spin_lock(&group->lock, NULL);
    if (group->stopping || group->reconnecting) {
        cm_spin_unlock(&group->lock);
        return OG_FALSE;
    }
    group->route = *route;
    group->route_pending = OG_TRUE;
    para_repl_reset_group(group);
    cm_spin_unlock(&group->lock);
    return OG_TRUE;
}

/* Only channel zero calls this, outside its active connection and all spinlocks. */
static void para_repl_prepare_route(para_repl_send_group_t *group)
{
    cm_spin_lock(&group->lock, NULL);
    bool32 ready = group->reconnecting && !group->stopping && !group->route_checked &&
        cm_monotonic_now() >= group->retry_after;
    for (uint32 c = 0; c < group->identity.channel_count && ready; c++) {
        ready = !group->channels[c].active;
    }
    bool32 pending = group->route_pending;
    para_repl_route_t route = group->route;
    if (ready) {
        group->route_checked = OG_TRUE;
        group->route_pending = OG_FALSE;
    }
    cm_spin_unlock(&group->lock);
    if (ready) {
        if (pending) {
            lsnd_para_route_apply(group->sender, &route);
        } else {
            lsnd_para_route_retry(group->sender);
        }
    }
}

const char *para_repl_sender_status(lsnd_t *sender)
{
    /* View readers need no reference to a group that shutdown may already be freeing. */
    if (__atomic_load_n(&sender->para_needs_repair, __ATOMIC_ACQUIRE)) {
        return "NEED_REPAIR";
    }
    bool32 ready = __atomic_load_n(&sender->para_channels_ready, __ATOMIC_ACQUIRE);
    return ready ? "CHANNELS BOUND" : "CONNECTING";
}

static bool32 para_repl_sender_connect_allowed(para_repl_send_channel_t *channel)
{
    para_repl_send_group_t *group = channel->group;
    if (group->stopping) {
        return OG_FALSE;
    }
    if (group->reconnecting && channel->id == 0) {
        if (cm_monotonic_now() < group->retry_after) {
            return OG_FALSE;
        }
        for (uint32 i = 0; i < group->identity.channel_count; i++) {
            if (group->channels[i].active) {
                return OG_FALSE;
            }
        }
        para_repl_refresh_identity(group);
        group->identity.generation++;
        group->reconnecting = OG_FALSE;
        OG_LOG_RUN_INF("[PARA REPL] reconnect source=%u dest=%u generation=%llu",
            group->identity.src_node_id, group->sender->dest_info.attr_idx,
            (unsigned long long)group->identity.generation);
    }
    return !group->reconnecting && (channel->id == 0 || group->channels[0].attached);
}

static status_t para_repl_connect(para_repl_send_channel_t *channel)
{
    lsnd_t *sender = channel->group->sender;
    dest_info_t *dest = &sender->dest_info;
    char url[OG_HOST_NAME_BUFFER_SIZE + OG_TCP_PORT_MAX_LENGTH];
    int32 login_error = 0;
    PRTS_RETURN_IFERR(snprintf_s(url, sizeof(url), sizeof(url) - 1, "%s:%u", dest->peer_host, dest->peer_port));
    channel->pipe.connect_timeout = REPL_CONNECT_TIMEOUT;
    channel->pipe.socket_timeout = REPL_SOCKET_TIMEOUT;
    OG_RETURN_IFERR(cs_connect(url, &channel->pipe, dest->local_host, NULL, NULL));
    if (channel->pipe.type != CS_TYPE_TCP) {
        knl_disconnect(&channel->pipe);
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "parallel replication channel transport (TCP/TLS required)");
        return OG_ERROR;
    }
    if (knl_login(sender->session, &channel->pipe, REP_LOGIN_REPL, dest->local_host, &login_error) != OG_SUCCESS) {
        knl_disconnect(&channel->pipe);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t para_repl_send_heartbeat(para_repl_send_channel_t *channel);

static status_t para_repl_proof_poll(void *argument)
{
    para_repl_send_group_t *group = argument;
    cm_spin_lock(&group->lock, NULL);
    bool32 canceled = group->stopping || group->reconnecting;
    cm_spin_unlock(&group->lock);
    return canceled ? OG_ERROR : para_repl_send_heartbeat(&group->channels[0]);
}

static status_t para_repl_prepare_barrier(para_repl_send_group_t *group)
{
    uint64 bitmap, version;
    if (!lsnd_para_primary_view(group->sender->session, &bitmap, &version)) {
        return OG_SUCCESS;
    }
    cm_spin_lock(&group->lock, NULL);
    if (version != group->identity.primary_view_version || bitmap != group->identity.primary_view_bitmap) {
        para_repl_reset_group(group);
        cm_spin_unlock(&group->lock);
        return OG_SUCCESS;
    }
    if ((group->peer_sources & bitmap) != bitmap) {
        cm_spin_unlock(&group->lock);
        return OG_SUCCESS;
    }
    uint64 queried = 0;
    for (uint32 c = 0; c < group->identity.channel_count; c++) {
        queried |= group->channels[c].queried_lanes;
    }
    if (queried != para_repl_all_lanes(group->identity.lane_count) || group->reconnecting || group->stopping) {
        cm_spin_unlock(&group->lock);
        return OG_SUCCESS;
    }
    if ((group->barrier_phase == 0 || group->barrier_lsn == 0) &&
        cm_monotonic_now() - group->last_barrier >= PARA_REPL_HEARTBEAT_US) {
        para_repl_source_capture(group->sender->session, group->layout, &group->barrier_lsn, group->barrier_targets);
        group->barrier_id++;
        group->barrier_phase = 1;
    }
    uint64 generation = group->identity.generation;
    uint64 id = group->barrier_id;
    uint64 lsn = group->barrier_lsn;
    bool32 prepare = group->barrier_phase == 1;
    cm_spin_unlock(&group->lock);
    if (!prepare || lsn == 0) {
        return OG_SUCCESS;
    }
    para_repl_pos_t cuts[CPU_SEG_MAX_NUM];
    for (uint32 lane = 0; lane < group->identity.lane_count; lane++) {
        int32 lrc;
        if (!para_repl_read_durable_cut(group->sender->session, lane, &cuts[lane], &lrc) ||
            !para_log_lrc_reached(lrc, group->barrier_targets[lane])) {
            return OG_SUCCESS;
        }
    }
    para_repl_pos_t received[CPU_SEG_MAX_NUM];
    cm_spin_lock(&group->lock, NULL);
    group->proof_scanning = OG_TRUE;
    knl_securec_check(memcpy_sp(received, sizeof(received), group->peer_end, sizeof(received)));
    cm_spin_unlock(&group->lock);
    uint64 safe;
    uint32 failed_lane = OG_INVALID_ID32;
    status_t proof = para_repl_source_prefix_checked(group->sender->session, group->layout, received, cuts, lsn, &safe,
        para_repl_proof_poll, group, &failed_lane);
    cm_spin_lock(&group->lock, NULL);
    group->proof_scanning = OG_FALSE;
    if ((proof == PARA_REPL_SOURCE_LOST || proof == PARA_REPL_SOURCE_CORRUPT) &&
        failed_lane < group->identity.lane_count && generation == group->identity.generation) {
        group->source_problem[failed_lane] = proof == PARA_REPL_SOURCE_LOST ?
            PARA_REPL_REPAIR_ARCHIVE_LOST : PARA_REPL_REPAIR_SOURCE_CORRUPT;
        group->source_problem_cut[failed_lane] = cuts[failed_lane];
        proof = OG_EAGAIN; /* deliver a drained, lane-specific repair request instead of silently reconnecting */
    }
    cm_spin_unlock(&group->lock);
    if (proof == OG_EAGAIN || (proof == OG_SUCCESS && safe == 0)) {
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(proof);
    OG_RETURN_IFERR(para_repl_source_certify(group->sender->session, safe));
    cm_spin_lock(&group->lock, NULL);
    if (generation == group->identity.generation && id == group->barrier_id &&
        group->barrier_phase == 1 && !group->reconnecting && !group->stopping) {
        group->barrier_lsn = safe;
        knl_securec_check(memcpy_sp(group->barrier_cuts, sizeof(group->barrier_cuts), received,
            group->identity.lane_count * sizeof(*received)));
        group->barrier_acked = 0;
        group->barrier_phase = 2;
    }
    cm_spin_unlock(&group->lock);
    return OG_SUCCESS;
}

/* Only channel zero performs the durable BUILD handoff. The global ACK poller
 * only records its token; neither mailbox/marker I/O nor retries hold its lock. */
static void para_repl_build_handoff(para_repl_send_group_t *group)
{
    cm_spin_lock(&group->lock, NULL);
    uint64 build = group->handoff_build_id;
    uint64 generation = group->identity.generation;
    bool32 run = build != 0 && !group->reconnecting && !group->stopping &&
        cm_monotonic_now() >= group->handoff_retry;
    if (run) {
        group->handoff_retry = cm_monotonic_now() + MICROSECS_PER_SECOND;
    }
    cm_spin_unlock(&group->lock);
    if (run && arch_build_handoff(group->sender->session, build)) {
        cm_spin_lock(&group->lock, NULL);
        if (generation == group->identity.generation && group->handoff_build_id == build) {
            group->handoff_build_id = 0;
        }
        cm_spin_unlock(&group->lock);
    }
}

static status_t para_repl_send_heartbeat(para_repl_send_channel_t *channel)
{
    para_repl_send_group_t *group = channel->group;
    if (channel->id == 0) {
        para_repl_build_handoff(group);
    }
    para_repl_channel_io_t *io = channel->io;
    para_repl_channel_req_t request = {0};
    cm_spin_lock(&group->lock, NULL);
    bool32 drained = channel->acknowledged == channel->sequence;
    bool32 available = channel->sequence - channel->acknowledged < PARA_REPL_SEND_WINDOW &&
        (drained || channel->pending[channel->sequence % PARA_REPL_SEND_WINDOW].operation == PARA_REPL_DATA) &&
        (drained || channel->pending_bytes < PARA_REPL_SEND_BYTES) && !group->reconnecting && !group->stopping;
    bool32 transfer = group->channels_ready && !group->proof_scanning;
    /* A busy sliding window may never become empty by itself. Start a due
     * certificate while DATA is pending, then drain before its control frames. */
    bool32 prepare = transfer && channel->id == 0 && !group->recovery_active &&
        (group->barrier_phase == 1 || ((group->barrier_phase == 0 || group->barrier_lsn == 0) &&
        cm_monotonic_now() - group->last_barrier >= PARA_REPL_HEARTBEAT_US));
    uint64 queried = 0;
    for (uint32 c = 0; c < group->identity.channel_count; c++) {
        queried |= group->channels[c].queried_lanes;
    }
    bool32 baselined = queried == para_repl_all_lanes(group->identity.lane_count);
    uint64 channel_queries = channel->queried_lanes;
    cm_spin_unlock(&group->lock);
    if (!available) {
        return OG_SUCCESS;
    }
    if (transfer && channel->id == 0 && !group->seeded) {
        status_t status = para_repl_source_seed(group->sender->session, group->layout);
        if (status == OG_ERROR) {
            return OG_ERROR;
        }
        cm_spin_lock(&group->lock, NULL);
        group->seeded = status == OG_SUCCESS;
        cm_spin_unlock(&group->lock);
    }
    cm_spin_lock(&group->lock, NULL);
    transfer = transfer && group->seeded;
    cm_spin_unlock(&group->lock);
    if (prepare && transfer) {
        OG_RETURN_IFERR(para_repl_prepare_barrier(group));
        /* A long suffix proof may have sent a keepalive on this channel. */
        cm_spin_lock(&group->lock, NULL);
        available = channel->acknowledged == channel->sequence && !group->reconnecting && !group->stopping;
        cm_spin_unlock(&group->lock);
        if (!available) {
            return OG_SUCCESS;
        }
    }
    if (transfer) {
        uint32 lanes = group->identity.lane_count;
        for (uint32 i = 0; i < lanes; i++) {
            uint32 lane = channel->poll_lane++ % lanes;
            if ((group->plan.masks[channel->id] & (UINT64_C(1) << lane)) == 0) {
                continue;
            }
            knl_securec_check(memset_sp(&request, sizeof(request), 0, sizeof(request)));
            request.range.lane = lane;
            if ((channel_queries & (UINT64_C(1) << lane)) == 0) {
                request.operation = PARA_REPL_QUERY;
                break;
            }
            cm_spin_lock(&group->lock, NULL);
            request.range.start = group->sent_end[lane];
            if (group->source_problem[lane] != PARA_REPL_REPAIR_NONE) {
                if (para_repl_cut_covered(group->layout, lane, &group->peer_end[lane], &group->source_problem_cut[lane])) {
                    group->source_problem[lane] = PARA_REPL_REPAIR_NONE;
                } else {
                    request.operation = PARA_REPL_REPAIR;
                    request.reserved = group->source_problem[lane];
                }
            }
            if (request.operation == PARA_REPL_BIND && group->barrier_phase == 2 &&
                (group->barrier_acked & (UINT64_C(1) << lane)) == 0 &&
                para_repl_cut_covered(group->layout, lane, &group->peer_end[lane], &group->barrier_cuts[lane])) {
                request.operation = PARA_REPL_BARRIER;
                request.range.start = group->barrier_cuts[lane];
                request.barrier_id = group->barrier_id;
                request.frontier_lsn = group->barrier_lsn;
            }
            cm_spin_unlock(&group->lock);
            if (request.operation == PARA_REPL_BARRIER || request.operation == PARA_REPL_REPAIR) {
                break;
            }
            if (!baselined) {
                continue;
            }
            if (channel->payload_capacity == 0) {
                uint64 capacity = MAX(group->layout->lanes[lane].writer->flush_buf_size, SIZE_M(2));
                for (uint32 g = 0; g < lanes; g++) {
                    if (group->plan.masks[channel->id] & (UINT64_C(1) << g)) {
                        capacity = MAX(capacity, group->layout->lanes[g].writer->flush_buf_size);
                    }
                }
                if (capacity > PARA_REPL_MAX_PAYLOAD ||
                    cm_aligned_malloc((int64)capacity, "parallel sender payload", &channel->payload) != OG_SUCCESS) {
                    return OG_ERROR;
                }
                channel->payload_capacity = (uint32)capacity;
            }
            bool32 sealed;
            status_t status = para_repl_source_read(group->sender->session, group->layout, &request.range,
                channel->payload.aligned_buf, channel->payload_capacity, &sealed, &request.next);
            if (status == PARA_REPL_SOURCE_LOST || status == PARA_REPL_SOURCE_CORRUPT) {
                request.operation = PARA_REPL_REPAIR;
                request.range.bytes = 0;
                request.reserved = status == PARA_REPL_SOURCE_LOST ? PARA_REPL_REPAIR_ARCHIVE_LOST :
                    PARA_REPL_REPAIR_SOURCE_CORRUPT;
                break;
            }
            if (status == OG_ERROR) {
                return OG_ERROR;
            }
            if (status == OG_SUCCESS && request.range.bytes != 0) {
                request.operation = PARA_REPL_DATA;
                break;
            }
            if (status == OG_SUCCESS && sealed) {
                request.operation = PARA_REPL_SWITCH;
                break;
            }
        }
    }
    /* Control frames are fences. DATA may overlap network transfer and peer I/O,
     * but QUERY/SWITCH/BARRIER/BIND never overtake an unacknowledged frame. */
    if (request.operation != PARA_REPL_DATA && !drained) {
        return OG_SUCCESS;
    }
    if (request.operation == PARA_REPL_BIND) {
        if (cm_monotonic_now() - channel->last_send < PARA_REPL_HEARTBEAT_US) {
            return OG_SUCCESS;
        }
        knl_securec_check(memset_sp(&request, sizeof(request), 0, sizeof(request)));
    }
    io->request.header.type = REP_PARA_CHANNEL_REQ;
    io->request.header.size = sizeof(io->request) + (request.operation == PARA_REPL_DATA ? request.range.bytes : 0);
    cm_spin_lock(&group->lock, NULL);
    if (group->reconnecting || group->stopping) {
        cm_spin_unlock(&group->lock);
        return OG_SUCCESS;
    }
    if (request.operation == PARA_REPL_DATA && channel->pending_bytes != 0 &&
        (channel->pending_bytes >= PARA_REPL_SEND_BYTES ||
         request.range.bytes > PARA_REPL_SEND_BYTES - channel->pending_bytes)) {
        cm_spin_unlock(&group->lock);
        return OG_SUCCESS;
    }
    request.identity = group->identity;
    request.identity.channel_id = channel->id;
    request.lane_mask = group->plan.masks[channel->id];
    request.sequence = ++channel->sequence;
    channel->pending[request.sequence % PARA_REPL_SEND_WINDOW] = request;
    if (request.operation == PARA_REPL_DATA) {
        channel->pending_bytes += request.range.bytes;
        group->sent_end[request.range.lane] = request.range.start;
        group->sent_end[request.range.lane].end_offset += request.range.bytes;
    }
    io->request.body = request;
    cm_spin_unlock(&group->lock);
    OG_RETURN_IFERR(cs_write_stream_timeout(&channel->pipe, (char *)&io->request, sizeof(io->request), 0, 1000));
    if (request.operation == PARA_REPL_DATA) {
        OG_RETURN_IFERR(cs_write_stream_timeout(&channel->pipe, channel->payload.aligned_buf, request.range.bytes, 0, 1000));
    }
    channel->last_send = cm_monotonic_now();
    return OG_SUCCESS;
}

static void para_repl_sender_disconnect(para_repl_send_channel_t *channel)
{
    para_repl_send_group_t *group = channel->group;
    cm_spin_lock(&group->lock, NULL);
    channel->readable = OG_FALSE;
    channel->attached = OG_FALSE;
    cm_spin_unlock(&group->lock);
    knl_disconnect(&channel->pipe);
    cm_spin_lock(&group->lock, NULL);
    channel->active = OG_FALSE;
    channel->received = 0;
    channel->queried_lanes = 0;
    channel->pending_bytes = 0;
    cm_spin_unlock(&group->lock);
}

typedef struct st_para_repl_frozen {
    uint32 repair_reason[CPU_SEG_MAX_NUM];
    para_repl_layout_t layout;
    para_log_context_t *writers;
    aligned_buf_t writer_storage;
    log_file_t *files;
    para_repl_pos_t cuts[CPU_SEG_MAX_NUM];
    uint64 lsn;
} para_repl_frozen_t;

static void para_repl_frozen_close(para_repl_frozen_t *frozen)
{
    if (frozen->files != NULL) {
        for (uint32 id = 0; id < frozen->layout.file_hwm; id++) {
            if (frozen->files[id].handle != OG_INVALID_HANDLE) {
                cm_close_device(frozen->files[id].ctrl->type, &frozen->files[id].handle);
            }
        }
    }
    cm_aligned_free(&frozen->writer_storage);
    free(frozen->files);
    free(frozen);
}

/* Only after primary reform has recovered/fenced this absent source. The
 * private writer facades reuse the ordinary exact-generation archive reader. */
static status_t para_repl_frozen_open(knl_session_t *session, uint32 source, para_repl_frozen_t *frozen)
{
    if (!para_log_dual_cluster_enabled(session)) return OG_ERROR;
    OG_RETURN_IFERR(para_repl_load_layout(session, source, OG_FALSE, &frozen->layout));
    uint64 writer_bytes = (uint64)frozen->layout.lane_count * sizeof(para_log_context_t);
    OG_RETURN_IFERR(cm_aligned_malloc(writer_bytes, "parallel frozen writers", &frozen->writer_storage));
    frozen->writers = (para_log_context_t *)frozen->writer_storage.aligned_buf;
    knl_securec_check(memset_sp(frozen->writers, writer_bytes, 0, writer_bytes));
    frozen->files = calloc(frozen->layout.file_hwm, sizeof(log_file_t));
    if (frozen->files != NULL) {
        for (uint32 id = 0; id < frozen->layout.file_hwm; id++) {
            frozen->files[id].handle = OG_INVALID_HANDLE;
        }
    }
    if (frozen->writers == NULL || frozen->files == NULL) {
        return OG_ERROR;
    }
    dtc_node_ctrl_t saved;
    OG_RETURN_IFERR(redo_mailbox_read_node(session, source, &saved));
    frozen->lsn = MAX((uint64)saved.lsn, UINT64_C(1));
    for (uint32 lane = 0; lane < frozen->layout.lane_count; lane++) {
        para_repl_lane_layout_t *map = &frozen->layout.lanes[lane];
        para_log_context_t *writer = &frozen->writers[lane];
        map->writer = writer;
        writer->curr_file = CPU_SEG_MAX_NUM; /* outside the lane: every captured generation is sealed */
        writer->log_file_idx = map->file_count;
        for (uint32 slot = 0; slot < map->file_count; slot++) {
            uint32 id = map->file_ids[slot];
            log_file_t *file = &frozen->files[id];
            file->ctrl = (log_file_ctrl_t *)frozen->layout.files[id].ctrl;
            writer->files[slot] = file;
            if (LOG_IS_DROPPED(file->ctrl->flg)) {
                continue;
            }
            para_repl_file_map_t *mapping = &frozen->layout.files[id];
            if (cm_open_device(file->ctrl->name, file->ctrl->type, knl_redo_io_flag(session), &file->handle) != OG_SUCCESS) {
                mapping->source_status = para_arch_file_missing(file->ctrl->type, file->ctrl->name) ?
                    PARA_REPL_SOURCE_LOST : OG_ERROR;
                file->head.asn = OG_INVALID_ASN;
                continue;
            }
            aligned_buf_t buffer;
            OG_RETURN_IFERR(cm_aligned_malloc(file->ctrl->block_size, "parallel absent source head", &buffer));
            status_t status = cm_read_device(file->ctrl->type, file->handle, 0, buffer.aligned_buf, file->ctrl->block_size);
            if (status == OG_SUCCESS) {
                knl_securec_check(memcpy_sp(&file->head, sizeof(file->head), buffer.aligned_buf, sizeof(file->head)));
                status = log_verify_head_checksum(session, &file->head, file->ctrl->name);
                if (status != OG_SUCCESS) status = PARA_REPL_SOURCE_CORRUPT;
            }
            cm_aligned_free(&buffer);
            if (status != OG_SUCCESS) {
                mapping->source_status = status;
                file->head.asn = OG_INVALID_ASN;
                continue;
            }
            if (file->head.asn == 0 || file->head.asn == OG_INVALID_ASN) {
                continue;
            }
            para_repl_pos_t cut = {file->head.rst_id, file->head.asn, id, 0, file->head.write_pos};
            if (!para_repl_position_valid(&frozen->layout, lane, &cut) ||
                file->head.block_size != file->ctrl->block_size || log_head_file_id(&file->head) != id) {
                mapping->source_status = PARA_REPL_SOURCE_CORRUPT;
                file->head.asn = OG_INVALID_ASN;
                continue;
            }
            if (cm_fdatasync_device(file->ctrl->type, file->handle) != OG_SUCCESS) {
                mapping->source_status = OG_ERROR;
                file->head.asn = OG_INVALID_ASN;
                continue;
            }
            frozen->lsn = MAX(frozen->lsn, file->head.last_lsn);
            para_repl_pos_t *last = &frozen->cuts[lane];
            if (last->asn == 0 || cut.rst_id > last->rst_id || (cut.rst_id == last->rst_id && cut.asn > last->asn)) {
                *last = cut;
            }
        }
        bool32 unavailable = OG_FALSE;
        for (uint32 slot = 0; slot < map->file_count; slot++) {
            unavailable |= frozen->layout.files[map->file_ids[slot]].source_status != OG_SUCCESS;
        }
        /* Archives can replace unavailable older slots, but do not establish
         * the terminal EOF. With any unavailable head require the persisted
         * post-reform current slot as an independent, readable terminal anchor. */
        if (frozen->cuts[lane].asn == 0 || unavailable) {
            uint32 current = saved.para_log_last[lane];
            if (current >= map->file_count) {
                frozen->repair_reason[lane] = PARA_REPL_REPAIR_NO_BASELINE;
                continue;
            }
            uint32 id = map->file_ids[current];
            int32 problem = frozen->layout.files[id].source_status;
            if (problem == OG_ERROR) return OG_ERROR;
            log_file_t *tail = &frozen->files[id];
            if (problem != OG_SUCCESS || tail->head.asn == 0 || tail->head.asn == OG_INVALID_ASN ||
                frozen->cuts[lane].rst_id != tail->head.rst_id || frozen->cuts[lane].asn != tail->head.asn) {
                frozen->repair_reason[lane] = problem == PARA_REPL_SOURCE_LOST ? PARA_REPL_REPAIR_ARCHIVE_LOST :
                    problem == PARA_REPL_SOURCE_CORRUPT ? PARA_REPL_REPAIR_SOURCE_CORRUPT : PARA_REPL_REPAIR_NO_BASELINE;
            }
        }
    }
    return OG_SUCCESS;
}

typedef struct st_para_repl_relay {
    para_repl_send_group_t *group;
    para_repl_identity_t identity;
    cs_pipe_t pipe;
    uint64 sequence;
    uint64 barrier_id;
    date_t deadline;
} para_repl_relay_t;

static status_t para_repl_relay_rpc(para_repl_relay_t *relay, para_repl_channel_req_t *request,
    const char *payload, para_repl_pos_t *durable);

static bool32 para_repl_relay_canceled(void *argument)
{
    para_repl_relay_t *relay = argument;
    cm_spin_lock(&relay->group->lock, NULL);
    bool32 canceled = relay->group->stopping || relay->group->reconnecting ||
        cm_monotonic_now() - relay->group->channels[0].last_reply >=
        (date_t)__atomic_load_n(&relay->group->sender->timeout, __ATOMIC_ACQUIRE) * MICROSECS_PER_SECOND;
    cm_spin_unlock(&relay->group->lock);
    uint64 bitmap, version;
    return canceled || cm_monotonic_now() >= relay->deadline ||
        !lsnd_para_primary_view(relay->group->sender->session, &bitmap, &version) ||
        bitmap != relay->identity.primary_view_bitmap || version != relay->identity.primary_view_version;
}

static status_t para_repl_relay_poll(void *argument)
{
    para_repl_relay_t *relay = argument;
    if (para_repl_relay_canceled(relay)) {
        return OG_ERROR;
    }
    if (cm_monotonic_now() + 29 * MICROSECS_PER_SECOND >= relay->deadline) {
        para_repl_channel_req_t keepalive = {0};
        return para_repl_relay_rpc(relay, &keepalive, NULL, NULL);
    }
    return para_repl_send_heartbeat(&relay->group->channels[0]);
}

static status_t para_repl_relay_rpc(para_repl_relay_t *relay, para_repl_channel_req_t *request,
    const char *payload, para_repl_pos_t *durable)
{
    for (;;) {
        if (para_repl_relay_canceled(relay)) {
            return OG_ERROR;
        }
        OG_RETURN_IFERR(para_repl_send_heartbeat(&relay->group->channels[0]));
        para_repl_channel_io_t io = {0};
        request->identity = relay->identity;
        request->lane_mask = para_repl_all_lanes(relay->identity.lane_count);
        request->sequence = ++relay->sequence;
        io.request.body = *request;
        io.request.header.type = REP_PARA_CHANNEL_REQ;
        io.request.header.size = sizeof(io.request) + request->range.bytes;
        OG_RETURN_IFERR(cs_write_stream_timeout(&relay->pipe, (char *)&io.request, sizeof(io.request), 0, 1000));
        if (request->range.bytes != 0) {
            OG_RETURN_IFERR(cs_write_stream_timeout(&relay->pipe, payload, request->range.bytes, 0, 1000));
        }
        int32 received;
        OG_RETURN_IFERR(cs_read_stream_cancelable(&relay->pipe, (char *)&io.response.header, 2000,
            sizeof(io.response.header), &received, para_repl_relay_canceled, relay));
        if (received != sizeof(io.response.header) || io.response.header.type != REP_PARA_CHANNEL_RESP ||
            io.response.header.size != sizeof(io.response)) {
            return OG_ERROR;
        }
        OG_RETURN_IFERR(cs_read_stream_cancelable(&relay->pipe, (char *)&io.response.body, 2000,
            sizeof(io.response.body), &received, para_repl_relay_canceled, relay));
        para_repl_channel_resp_t *response = &io.response.body;
        cm_spin_lock(&relay->group->sender->lock, NULL);
        uint32 peer_node = relay->group->sender->peer_node_id;
        cm_spin_unlock(&relay->group->sender->lock);
        if (received != sizeof(*response) || memcmp(&response->request, request, sizeof(*request)) != 0 ||
            response->bound_count != 1 || !response->channels_ready ||
            (response->result == PARA_REPL_NEED_REPAIR ?
                (response->reserved == PARA_REPL_REPAIR_NONE || response->reserved >= PARA_REPL_REPAIR_REASON_COUNT ||
                 (request->operation != PARA_REPL_QUERY && request->operation != PARA_REPL_REPAIR)) : response->reserved != 0) ||
            response->padding != 0 || response->route_reserved != 0 || response->result > PARA_REPL_NEED_REPAIR ||
            (request->operation == PARA_REPL_REPAIR && response->result == 0) ||
            response->receiver_epoch != request->identity.cluster_epoch ||
            response->receiver_node_id != peer_node ||
            response->data_ready != (request->operation != PARA_REPL_BIND && response->result == 0)) {
            return OG_ERROR;
        }
        if (response->result == PARA_REPL_NEED_REPAIR) {
            OG_LOG_RUN_ERR("[PARA REPL] absent source=%u lane=%u needs repair: %s", request->identity.src_node_id,
                request->range.lane, para_repl_repair_reason_name(response->reserved));
            return OG_ERROR;
        }
        if (response->result == PARA_REPL_RETRY) {
            return OG_EAGAIN; /* Other lanes and prefix certificates must be able to make progress. */
        }
        relay->deadline = cm_monotonic_now() + 30 * MICROSECS_PER_SECOND;
        if (request->operation != PARA_REPL_BIND) {
            *durable = response->durable;
        }
        return OG_SUCCESS;
    }
}

static status_t para_repl_relay_source(para_repl_relay_t *relay, para_repl_frozen_t *frozen, char *payload)
{
    para_repl_channel_req_t request = {0};
    para_repl_pos_t ends[CPU_SEG_MAX_NUM];
    OG_RETURN_IFERR(para_repl_relay_rpc(relay, &request, NULL, NULL));
    for (uint32 lane = 0; lane < frozen->layout.lane_count; lane++) {
        request = (para_repl_channel_req_t){0};
        request.operation = PARA_REPL_QUERY;
        request.range.lane = lane;
        OG_RETURN_IFERR(para_repl_relay_rpc(relay, &request, NULL, &ends[lane]));
        if (frozen->repair_reason[lane] != PARA_REPL_REPAIR_NONE) {
            request.operation = PARA_REPL_REPAIR;
            request.range.start = ends[lane];
            request.reserved = frozen->repair_reason[lane];
            (void)para_repl_relay_rpc(relay, &request, NULL, NULL);
            return OG_ERROR;
        }
        if (!para_repl_cut_covered(&frozen->layout, lane, &frozen->cuts[lane], &ends[lane])) {
            return OG_ERROR;
        }
    }
    for (;;) {
        bool32 complete = OG_TRUE;
        for (uint32 lane = 0; lane < frozen->layout.lane_count; lane++) {
            if (memcmp(&ends[lane], &frozen->cuts[lane], sizeof(para_repl_pos_t)) == 0) {
                continue;
            }
            complete = OG_FALSE;
            request = (para_repl_channel_req_t){0};
            request.range.lane = lane;
            request.range.start = ends[lane];
            bool32 sealed;
            status_t read = para_repl_source_read(relay->group->sender->session, &frozen->layout,
                &request.range, payload, SIZE_M(2), &sealed, &request.next);
            if (read == PARA_REPL_SOURCE_LOST || read == PARA_REPL_SOURCE_CORRUPT) {
                request.operation = PARA_REPL_REPAIR;
                request.range.bytes = 0;
                request.reserved = read == PARA_REPL_SOURCE_LOST ? PARA_REPL_REPAIR_ARCHIVE_LOST :
                    PARA_REPL_REPAIR_SOURCE_CORRUPT;
                (void)para_repl_relay_rpc(relay, &request, NULL, NULL);
                return OG_ERROR;
            }
            OG_RETURN_IFERR(read);
            if (request.range.bytes == 0 && !sealed) {
                return OG_ERROR;
            }
            request.operation = request.range.bytes != 0 ? PARA_REPL_DATA : PARA_REPL_SWITCH;
            para_repl_pos_t expected = request.range.bytes != 0 ? request.range.start : request.next;
            expected.end_offset += request.range.bytes;
            status_t status = para_repl_relay_rpc(relay, &request, payload, &ends[lane]);
            if (status == OG_EAGAIN) {
                continue;
            }
            OG_RETURN_IFERR(status);
            if (memcmp(&expected, &ends[lane], sizeof(expected)) != 0) {
                return OG_ERROR;
            }
        }
        for (uint32 lane = 0; lane < frozen->layout.lane_count && !complete; lane++) {
            if (memcmp(&ends[lane], &frozen->cuts[lane], sizeof(para_repl_pos_t)) != 0) {
                break;
            }
            if (lane + 1 == frozen->layout.lane_count) {
                complete = OG_TRUE;
            }
        }
        if (complete) {
            break;
        }
        /* A lagging standby can fill its ring before reaching the final EOF.
         * Certify only the proven all-lane prefix so checkpoint/reuse can run;
         * a blocked SWITCH never prevents polling the other lanes. */
        uint64 safe;
        uint32 failed_lane = OG_INVALID_ID32;
        status_t proof = para_repl_source_prefix_checked(relay->group->sender->session, &frozen->layout,
            ends, frozen->cuts, frozen->lsn, &safe, para_repl_relay_poll, relay, &failed_lane);
        if ((proof == PARA_REPL_SOURCE_LOST || proof == PARA_REPL_SOURCE_CORRUPT) &&
            failed_lane < frozen->layout.lane_count) {
            request = (para_repl_channel_req_t){0};
            request.operation = PARA_REPL_REPAIR;
            request.range.lane = failed_lane;
            request.range.start = ends[failed_lane];
            request.reserved = proof == PARA_REPL_SOURCE_LOST ? PARA_REPL_REPAIR_ARCHIVE_LOST :
                PARA_REPL_REPAIR_SOURCE_CORRUPT;
            (void)para_repl_relay_rpc(relay, &request, NULL, NULL);
        }
        OG_RETURN_IFERR(proof);
        if (safe != 0) {
            uint64 barrier = ++relay->barrier_id;
            for (uint32 lane = 0; lane < frozen->layout.lane_count; lane++) {
                request = (para_repl_channel_req_t){0};
                request.operation = PARA_REPL_BARRIER;
                request.range.lane = lane;
                request.range.start = ends[lane];
                request.barrier_id = barrier;
                request.frontier_lsn = safe;
                para_repl_pos_t durable;
                OG_RETURN_IFERR(para_repl_relay_rpc(relay, &request, NULL, &durable));
                if (memcmp(&durable, &ends[lane], sizeof(durable)) != 0) {
                    return OG_ERROR;
                }
            }
        }
        /* A quantum ends after its durable prefix is published. Re-QUERY on
         * the next attempt also makes multiple absent sources fair: one full
         * standby ring cannot starve the source holding its checkpoint back. */
        return OG_EAGAIN;
    }
    uint64 final_barrier = ++relay->barrier_id;
    for (uint32 lane = 0; lane < frozen->layout.lane_count; lane++) {
        request = (para_repl_channel_req_t){0};
        request.operation = PARA_REPL_FINAL;
        request.range.lane = lane;
        request.range.start = frozen->cuts[lane];
        request.barrier_id = final_barrier;
        request.frontier_lsn = frozen->lsn;
        OG_RETURN_IFERR(para_repl_relay_rpc(relay, &request, NULL, &ends[lane]));
        if (memcmp(&ends[lane], &frozen->cuts[lane], sizeof(para_repl_pos_t)) != 0) {
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

static void para_repl_recover_sources(para_repl_send_group_t *group)
{
    uint64 bitmap, version;
    knl_session_t *session = group->sender->session;
    if (!lsnd_para_primary_view(session, &bitmap, &version) ||
        (uint32)__builtin_ctzll(bitmap) != session->kernel->id) {
        return;
    }
    cm_spin_lock(&group->lock, NULL);
    uint64 missing = para_repl_all_lanes(session->kernel->db.ctrl.core.node_count) & ~bitmap & ~group->peer_finals;
    bool32 run = group->channels_ready && !group->reconnecting && !group->stopping && missing != 0 &&
        cm_monotonic_now() >= group->recovery_retry && group->identity.primary_view_version == version;
    group->recovery_retry = run ? cm_monotonic_now() + MICROSECS_PER_SECOND : group->recovery_retry;
    cm_spin_unlock(&group->lock);
    if (!run) {
        return;
    }
    cm_spin_lock(&group->lock, NULL);
    uint32 source = (uint32)__builtin_ctzll(missing);
    for (uint32 offset = 0; offset < session->kernel->db.ctrl.core.node_count; offset++) {
        uint32 candidate = (group->recovery_cursor + offset) % session->kernel->db.ctrl.core.node_count;
        if (missing & (UINT64_C(1) << candidate)) {
            source = candidate;
            break;
        }
    }
    group->recovery_cursor = (source + 1) % session->kernel->db.ctrl.core.node_count;
    group->recovery_source = source;
    group->recovery_result = OG_EAGAIN;
    group->recovery_active = OG_TRUE;
    cm_spin_unlock(&group->lock);
    para_repl_frozen_t *frozen = calloc(1, sizeof(*frozen));
    aligned_buf_t payload = {0};
    para_repl_send_channel_t transport = {0};
    transport.group = group;
    status_t status = frozen == NULL ? OG_ERROR : para_repl_frozen_open(session, source, frozen);
    if (status == OG_SUCCESS) {
        status = cm_aligned_malloc(SIZE_M(2), "parallel absent-source relay", &payload);
    }
    if (status == OG_SUCCESS) {
        status = para_repl_connect(&transport);
        if (status == OG_SUCCESS) {
            para_repl_relay_t relay = {0};
            relay.group = group;
            relay.pipe = transport.pipe;
            relay.identity = group->identity;
            relay.identity.src_node_id = source;
            relay.identity.channel_id = 0;
            relay.identity.channel_count = 1;
            relay.identity.generation = 1;
            relay.identity.layout_signature = frozen->layout.signature;
            redo_mb_identity_t identity;
            redo_mailbox_stream_identity(session, source, &identity);
            relay.identity.configuration = identity.configuration;
            relay.identity.history = identity.history;
            relay.deadline = cm_monotonic_now() + 30 * MICROSECS_PER_SECOND;
            if (cm_rand((uchar *)&relay.identity.process_nonce, sizeof(uint64)) == OG_SUCCESS &&
                relay.identity.process_nonce != 0) {
                status = para_repl_relay_source(&relay, frozen, payload.aligned_buf);
            } else {
                status = OG_ERROR;
            }
            knl_disconnect(&transport.pipe);
        }
    }
    cm_aligned_free(&payload);
    if (frozen != NULL) {
        para_repl_frozen_close(frozen);
    }
    if (status != OG_SUCCESS && status != OG_EAGAIN) {
        OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "[PARA REPL] absent source=%u view=%llu catch-up pending; retain archives and retry", source, version);
    }
    cm_spin_lock(&group->lock, NULL);
    group->recovery_result = status;
    group->recovery_active = OG_FALSE;
    group->recovery_source = status == OG_SUCCESS ? OG_INVALID_ID32 : source;
    cm_spin_unlock(&group->lock);
}

static void para_repl_sender_proc(thread_t *thread)
{
    para_repl_send_channel_t *channel = thread->argument;
    para_repl_send_group_t *group = channel->group;
    cm_set_thread_name("para_log_sender");
    para_repl_bind_numa((int32)group->plan.homes[channel->id]);
    for (;;) {
        if (channel->id == 0) {
            para_repl_prepare_route(group);
        }
        cm_spin_lock(&group->lock, NULL);
        bool32 stop = group->stopping;
        bool32 connect = para_repl_sender_connect_allowed(channel);
        if (connect) {
            channel->active = OG_TRUE;
        }
        cm_spin_unlock(&group->lock);
        if (stop) {
            return;
        }
        if (!connect) {
            cm_sleep(PARA_REPL_POLL_MS);
            continue;
        }
        if (para_repl_connect(channel) != OG_SUCCESS) {
            para_repl_sender_error(channel, PARA_REPL_ERROR_CONNECT, OG_ERROR);
            cm_spin_lock(&group->lock, NULL);
            channel->active = OG_FALSE;
            para_repl_reset_group(group);
            cm_spin_unlock(&group->lock);
            cm_sleep(1000);
            continue;
        }
        cm_spin_lock(&group->lock, NULL);
        channel->sequence = 0;
        channel->acknowledged = 0;
        channel->pending_bytes = 0;
        channel->last_send = 0;
        channel->last_reply = cm_monotonic_now();
        channel->readable = !group->stopping && !group->reconnecting;
        cm_spin_unlock(&group->lock);
        for (;;) {
            date_t now = cm_monotonic_now();
            cm_spin_lock(&group->lock, NULL);
            stop = group->stopping || group->reconnecting;
            bool32 timed_out = now - channel->last_reply >=
                (date_t)__atomic_load_n(&group->sender->timeout, __ATOMIC_ACQUIRE) * MICROSECS_PER_SECOND;
            cm_spin_unlock(&group->lock);
            if (stop) {
                break;
            }
            if (channel->id == 0 && lsnd_para_rebalance(group->sender)) {
                break;
            }
            if (channel->id == 0) {
                para_repl_recover_sources(group);
            }
            uint64 sent = channel->sequence; /* only this snd increments the sequence */
            if (timed_out || para_repl_send_heartbeat(channel) != OG_SUCCESS) {
                para_repl_sender_error(channel, PARA_REPL_ERROR_TRANSFER, OG_ERROR);
                cm_spin_lock(&group->lock, NULL);
                para_repl_reset_group(group);
                cm_spin_unlock(&group->lock);
                break;
            }
            if (channel->sequence == sent) {
                cm_timedwait_eventfd(&channel->wakeup, 1);
            }
        }
        para_repl_sender_disconnect(channel);
    }
}

static status_t para_repl_receive_available(para_repl_send_channel_t *channel, char *buffer, uint32 size,
    int32 *received)
{
    if (channel->pipe.type == CS_TYPE_SSL) {
        uint32 wait_event = CS_WAIT_FOR_READ;
        return cs_ssl_recv(&channel->pipe.link.ssl, buffer, size, received, &wait_event);
    }
    if (channel->pipe.type != CS_TYPE_TCP) {
        return OG_ERROR;
    }
    /* cs_tcp_recv retries EAGAIN internally; a shared ACK poller must instead yield immediately. */
    *received = recv(channel->pipe.link.tcp.sock, buffer, size, 0);
    if (*received > 0) {
        return OG_SUCCESS;
    }
    if (*received < 0) {
        int32 code = cm_get_sock_error();
#ifdef WIN32
        if (code == WSAEWOULDBLOCK) {
            *received = 0;
            return OG_SUCCESS;
        }
#endif
        if (code == EINTR || code == EAGAIN || code == EWOULDBLOCK) {
            *received = 0;
            return OG_SUCCESS;
        }
        OG_THROW_ERROR(ERR_TCP_RECV, "tcp", code);
    } else {
        OG_THROW_ERROR(ERR_PEER_CLOSED, "tcp");
    }
    return OG_ERROR;
}

/* Called only by the existing global ACK receiver, with the lsnd registry pinned. */
bool32 para_repl_sender_poll(lsnd_t *sender)
{
    para_repl_send_group_t *group = sender->para_group;
    bool32 worked = OG_FALSE;
    cm_spin_lock(&group->lock, NULL);
    for (uint32 i = 0; i < group->identity.channel_count && !group->reconnecting && !group->stopping; i++) {
        para_repl_send_channel_t *channel = &group->channels[i];
        int32 received = 0;
        if (!channel->readable) {
            continue;
        }
        /* A bounded partial-frame read: a slow peer cannot block all other channels. */
        uint32 size = (channel->received < sizeof(rep_msg_header_t)) ? sizeof(rep_msg_header_t) :
            sizeof(channel->io->response);
        /* Both transports are nonblocking. SSL may have plaintext pending with no socket POLLIN. */
        status_t status = para_repl_receive_available(channel, (char *)&channel->io->response + channel->received,
            size - channel->received, &received);
        if (status != OG_SUCCESS || received < 0) {
            para_repl_sender_error_locked(channel, PARA_REPL_ERROR_ACK, OG_ERROR);
            para_repl_reset_group(group);
            break;
        }
        if (received == 0) {
            continue;
        }
        worked = OG_TRUE;
        channel->received += (uint32)received;
        if (channel->received >= sizeof(rep_msg_header_t) &&
            (channel->io->response.header.type != REP_PARA_CHANNEL_RESP ||
             channel->io->response.header.size != sizeof(channel->io->response))) {
            para_repl_sender_error_locked(channel, PARA_REPL_ERROR_ACK, OG_ERROR);
            para_repl_reset_group(group);
            break;
        }
        if (channel->received != sizeof(channel->io->response)) {
            continue;
        }
        para_repl_channel_resp_t *resp = &channel->io->response.body;
        if (!para_repl_same_group(&resp->request.identity, &group->identity) ||
            resp->request.lane_mask != group->plan.masks[i] ||
            resp->request.identity.channel_id != channel->id || resp->request.sequence <= channel->acknowledged ||
            resp->request.sequence != channel->acknowledged + 1 || resp->request.sequence > channel->sequence ||
            (resp->request.operation == PARA_REPL_DATA && resp->request.range.bytes > channel->pending_bytes) ||
            memcmp(&resp->request, &channel->pending[resp->request.sequence % PARA_REPL_SEND_WINDOW],
                sizeof(resp->request)) != 0 || resp->bound_count == 0 ||
            resp->bound_count > group->identity.channel_count ||
            resp->channels_ready != (resp->bound_count == group->identity.channel_count) ||
            resp->result > PARA_REPL_NEED_REPAIR || resp->padding != 0 || resp->route_reserved != 0 ||
            (resp->request.operation == PARA_REPL_REPAIR && resp->result == 0) ||
            (resp->result != PARA_REPL_NEED_REPAIR && resp->reserved != 0) ||
            (resp->result == PARA_REPL_NEED_REPAIR &&
                ((resp->request.operation != PARA_REPL_QUERY && resp->request.operation != PARA_REPL_REPAIR) ||
                 resp->request.range.lane >= group->identity.lane_count ||
                 !(group->plan.masks[i] & (UINT64_C(1) << resp->request.range.lane)) ||
                 resp->reserved == PARA_REPL_REPAIR_NONE || resp->reserved >= PARA_REPL_REPAIR_REASON_COUNT)) ||
            resp->data_ready != (resp->request.operation != PARA_REPL_BIND && resp->result == 0)) {
            para_repl_sender_error_locked(channel, PARA_REPL_ERROR_ACK, OG_ERROR);
            para_repl_reset_group(group);
            break;
        }
        if (lsnd_para_peer_view(sender, resp) != OG_SUCCESS) {
            para_repl_sender_error_locked(channel, PARA_REPL_ERROR_ACK, OG_ERROR);
            para_repl_reset_group(group);
            break;
        }
        group->peer_sources = resp->receiver_sources;
        group->peer_finals = resp->receiver_finals;
        group->peer_complete_frontier = resp->receiver_complete_frontier;
        if (resp->result == PARA_REPL_RETRY && resp->request.operation == PARA_REPL_DATA) {
            /* Later queued ranges depend on this frame. Re-QUERY the entire
             * group instead of accepting a hole or replaying speculative ends. */
            para_repl_reset_group(group);
            break;
        }
        if (resp->result == PARA_REPL_NEED_REPAIR) {
            uint32 lane = resp->request.range.lane;
            group->repair_reason[lane] = resp->reserved;
            __atomic_store_n(&sender->para_needs_repair, OG_TRUE, __ATOMIC_RELEASE);
            para_repl_sender_error_locked(channel, PARA_REPL_ERROR_QUERY, OG_ERROR);
            OG_LOG_RUN_ERR("[PARA REPL] peer source=%u lane=%u needs repair: %s",
                group->identity.src_node_id, lane, para_repl_repair_reason_name(resp->reserved));
            para_repl_reset_group(group);
            /* Revalidate periodically so a completed BUILD can resume without
             * restarting the primary; never treat this response as an ACK. */
            group->retry_after = cm_monotonic_now() + 30 * MICROSECS_PER_SECOND;
            break;
        }
        if (resp->data_ready) {
            uint32 lane = resp->request.range.lane;
            if (lane >= group->identity.lane_count) {
                para_repl_sender_error_locked(channel, PARA_REPL_ERROR_ACK, OG_ERROR);
                para_repl_reset_group(group);
                break;
            }
            para_repl_pos_t expected = resp->request.range.start;
            if (resp->request.operation == PARA_REPL_DATA) {
                expected.end_offset += resp->request.range.bytes;
            } else if (resp->request.operation == PARA_REPL_SWITCH) {
                expected = resp->request.next;
            } else if (resp->request.operation == PARA_REPL_BARRIER) {
                expected = group->peer_end[lane];
            }
            if (lane >= group->identity.lane_count ||
                (group->plan.masks[i] & (UINT64_C(1) << lane)) == 0 ||
                !para_repl_position_valid(group->layout, lane, &resp->durable) ||
                (resp->request.operation != PARA_REPL_QUERY &&
                    memcmp(&expected, &resp->durable, sizeof(expected)) != 0)) {
                para_repl_sender_error_locked(channel, PARA_REPL_ERROR_ACK, OG_ERROR);
                para_repl_reset_group(group);
                break;
            }
            group->peer_end[lane] = resp->durable;
            if (resp->request.operation == PARA_REPL_QUERY || resp->request.operation == PARA_REPL_SWITCH) {
                group->sent_end[lane] = resp->durable;
            }
            channel->queried_lanes |= UINT64_C(1) << lane;
            if (resp->request.operation == PARA_REPL_BARRIER) {
                if (resp->request.barrier_id != group->barrier_id || resp->request.frontier_lsn != group->barrier_lsn ||
                    group->barrier_phase != 2) {
                    para_repl_sender_error_locked(channel, PARA_REPL_ERROR_ACK, OG_ERROR);
                    para_repl_reset_group(group);
                    break;
                }
                group->barrier_acked |= UINT64_C(1) << lane;
                if (group->barrier_acked == para_repl_all_lanes(group->identity.lane_count)) {
                    group->certified_lsn = group->barrier_lsn;
                    group->barrier_phase = 0;
                    group->last_barrier = cm_monotonic_now();
                }
            }
        }
        channel->error_stage = PARA_REPL_ERROR_NONE;
        channel->error_result = OG_SUCCESS;
        channel->acknowledged = resp->request.sequence;
        if (resp->request.operation == PARA_REPL_DATA) {
            channel->pending_bytes -= resp->request.range.bytes;
        }
        if (channel->wakeup_ready) {
            cm_notify_eventfd(&channel->wakeup);
        }
        channel->last_reply = cm_monotonic_now();
        channel->received = 0;
        channel->attached = OG_TRUE;
        if (resp->request.operation == PARA_REPL_QUERY && resp->data_ready) {
            uint64 queried = 0;
            for (uint32 c = 0; c < group->identity.channel_count; c++) {
                queried |= group->channels[c].queried_lanes;
            }
            if (queried == para_repl_all_lanes(group->identity.lane_count)) {
                if (resp->build_id != 0) {
                    group->handoff_build_id = resp->build_id;
                    group->handoff_retry = 0;
                }
                knl_securec_check(memset_sp(group->repair_reason, sizeof(group->repair_reason), 0,
                    sizeof(group->repair_reason)));
                __atomic_store_n(&sender->para_needs_repair, OG_FALSE, __ATOMIC_RELEASE);
                group->sender->tmp_async = OG_FALSE;
            }
        }
        if (sender->tmp_async && resp->data_ready) {
            bool32 caught_up = OG_TRUE;
            for (uint32 lane = 0; lane < group->identity.lane_count && caught_up; lane++) {
                para_repl_pos_t cut;
                int32 lrc;
                uint32 owner = group->plan.owner[lane];
                caught_up = (group->channels[owner].queried_lanes & (UINT64_C(1) << lane)) != 0 &&
                    para_repl_read_durable_cut(sender->session, lane, &cut, &lrc) &&
                    para_repl_cut_covered(group->layout, lane, &group->peer_end[lane], &cut);
            }
            if (caught_up) {
                sender->tmp_async = OG_FALSE;
                OG_LOG_RUN_INF("[PARA REPL] durable ACK caught up source=%u destination=%u",
                    group->identity.src_node_id, sender->dest_info.attr_idx);
            }
        }
        cm_notify_eventfd(&sender->session->kernel->lsnd_ctx.eventfd);
        group->peer_ready |= resp->channels_ready;
        bool32 ready = group->peer_ready;
        for (uint32 c = 0; c < group->identity.channel_count && ready; c++) {
            ready = group->channels[c].attached;
        }
        if (ready && !group->channels_ready) {
            group->channels_ready = OG_TRUE;
            __atomic_store_n(&sender->para_channels_ready, OG_TRUE, __ATOMIC_RELEASE);
            OG_LOG_RUN_INF("[PARA REPL] channels bound source=%u dest=%u lanes=%u channels=%u generation=%llu "
                "data_ready=0", group->identity.src_node_id, sender->dest_info.attr_idx,
                group->identity.lane_count, group->identity.channel_count,
                (unsigned long long)group->identity.generation);
        }
    }
    cm_spin_unlock(&group->lock);
    return worked;
}

static uint64 para_repl_archive_peer_limit(knl_session_t *session, uint64 checkpoint,
    uint32 lane, const para_repl_pos_t *empty)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PRIMARY(&session->kernel->db) ||
        session->kernel->attr.arch_ignore_standby) {
        return checkpoint;
    }
    lsnd_context_t *registry = &session->kernel->lsnd_ctx;
    cm_latch_s(&registry->latch, session->id, OG_FALSE, NULL);
    for (uint32 dest = 1; dest < OG_MAX_ARCH_DEST && checkpoint != 0; dest++) {
        const arch_attr_t *attr = &session->kernel->attr.arch_attr[dest];
        if (!attr->enable || attr->dest_mode != LOG_ARCH_DEST_SERVICE ||
            attr->role_valid == VALID_FOR_STANDBY_ROLE) {
            continue;
        }
        uint64 durable = 0;
        /* An enabled destination without a live group/certificate must retain
         * history too, including startup and a lost connection. */
        for (uint32 i = 0; i < registry->standby_num; i++) {
            lsnd_t *sender = registry->lsnd[i];
            if (sender == NULL || sender->para_group == NULL || sender->is_disable ||
                sender->dest_info.attr_idx != dest || !lsnd_para_destination_valid(sender)) {
                continue;
            }
            para_repl_send_group_t *group = sender->para_group;
            cm_spin_lock(&group->lock, NULL);
            if (!group->stopping && !group->reconnecting) {
                if (empty == NULL) {
                    durable = MIN(group->certified_lsn, group->peer_complete_frontier);
                } else if (lane < group->identity.lane_count && group->channels_ready) {
                    uint32 owner = group->plan.owner[lane];
                    const para_repl_pos_t *position = &group->peer_end[lane];
                    if (owner < group->identity.channel_count &&
                        (group->channels[owner].queried_lanes & (UINT64_C(1) << lane)) &&
                        (position->rst_id > empty->rst_id ||
                         (position->rst_id == empty->rst_id && position->asn > empty->asn))) {
                        durable = checkpoint;
                    }
                }
            }
            cm_spin_unlock(&group->lock);
            break;
        }
        checkpoint = MIN(checkpoint, durable);
    }
    cm_unlatch(&registry->latch, NULL);
    return checkpoint;
}

uint64 para_repl_archive_limit(knl_session_t *session, uint64 checkpoint)
{
    return para_repl_archive_peer_limit(session, checkpoint, 0, NULL);
}

bool32 para_repl_archive_empty_consumed(knl_session_t *session, uint32 lane, uint32 rst_id, uint32 asn)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PRIMARY(&session->kernel->db) ||
        lane >= session->kernel->db.ctrl.core.para_log_groups || asn == 0 || asn == OG_INVALID_ASN) {
        return OG_FALSE;
    }
    para_repl_pos_t empty = {rst_id, asn, 0, 0, 0};
    /* An empty generation still provides the ASN+1 bridge for source resume.
     * Keep it until every enabled peer has acknowledged a later generation. */
    return para_repl_archive_peer_limit(session, 1, lane, &empty) == 1;
}

status_t para_repl_wait_commit(knl_session_t *session)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PRIMARY(&session->kernel->db)) {
        return OG_SUCCESS;
    }
    if (MODE_MAX_PROTECTION(&session->kernel->db)) {
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "maximum protection with parallel dual-cluster replication");
        return OG_ERROR;
    }
    if (!MODE_MAX_AVAILABILITY(&session->kernel->db) || session->curr_lrc < 0) {
        return OG_SUCCESS;
    }
    uint32 lanes = session->kernel->db.ctrl.core.para_log_groups;
    if (lanes == 0 || lanes > CPU_SEG_MAX_NUM || session->commit_wal_group >= lanes) {
        return OG_ERROR;
    }
    para_repl_pos_t cuts[CPU_SEG_MAX_NUM] = {0};
    uint64 mask = 0;
    for (uint32 lane = 0; lane < lanes; lane++) {
        int32 need = lane == session->commit_wal_group ? session->curr_lrc : session->commit_copied_lrc[lane];
        if (need < 0) {
            continue;
        }
        int32 flushed;
        if (!para_repl_read_durable_cut(session, lane, &cuts[lane], &flushed) ||
            !para_log_lrc_reached(flushed, need)) {
            OG_LOG_RUN_ERR("[PARA REPL] commit has no durable source cut lane=%u lrc=%d", lane, need);
            return OG_ERROR;
        }
        mask |= UINT64_C(1) << lane;
    }
    lsnd_context_t *registry = &session->kernel->lsnd_ctx;
    date_t begin = cm_monotonic_now();
    for (;;) {
        if (lsnd_para_wait_should_exit(session) || !DB_IS_PRIMARY(&session->kernel->db) ||
            !MODE_MAX_AVAILABILITY(&session->kernel->db)) {
            return OG_SUCCESS; /* Match serial wait interruption after local redo is durable. */
        }
        uint32 eligible = 0, covered = 0, affirm = 0, affirm_covered = 0;
        uint32 quorum = session->kernel->attr.quorum_any;
        cm_latch_s(&registry->latch, session->id, OG_FALSE, NULL);
        for (uint32 i = 0; i < registry->standby_num; i++) {
            lsnd_t *sender = registry->lsnd[i];
            if (sender == NULL || sender->para_group == NULL || sender->is_disable ||
                (quorum == 0 && sender->dest_info.sync_mode != LOG_NET_TRANS_MODE_SYNC)) {
                continue;
            }
            para_repl_send_group_t *group = sender->para_group;
            cm_spin_lock(&group->lock, NULL);
            bool32 ready = !sender->tmp_async && group->channels_ready && !group->reconnecting;
            bool32 done = ready;
            for (uint32 lane = 0; lane < lanes && done; lane++) {
                if (mask & (UINT64_C(1) << lane)) {
                    done = para_repl_cut_covered(group->layout, lane, &group->peer_end[lane], &cuts[lane]);
                }
            }
            if (ready && !done && sender->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC && cm_monotonic_now() - begin >=
                (date_t)__atomic_load_n(&sender->timeout, __ATOMIC_ACQUIRE) * MICROSECS_PER_SECOND * REPL_WAIT_MULTI) {
                /* MAX_AVAILABILITY retains serial's timeout-to-local-commit behavior.
                 * Do not touch serial destination counters for a parallel group. */
                sender->tmp_async = OG_TRUE;
                ready = OG_FALSE;
                OG_LOG_RUN_WAR("[PARA REPL] degrade source=%u destination=%u after durable ACK timeout",
                    group->identity.src_node_id, sender->dest_info.attr_idx);
            }
            if (ready) {
                eligible++;
                covered += done;
                if (sender->dest_info.affirm_mode == LOG_ARCH_AFFIRM) {
                    affirm++;
                    affirm_covered += done;
                }
            }
            cm_spin_unlock(&group->lock);
        }
        cm_unlatch(&registry->latch, NULL);
        if (eligible == 0 || (quorum != 0 && covered >= MIN(quorum, eligible)) ||
            (quorum == 0 && ((affirm != 0 && affirm_covered == affirm) || (affirm == 0 && covered != 0)))) {
            return OG_SUCCESS;
        }
        cm_timedwait_eventfd(&registry->eventfd, 1);
    }
}

void para_repl_sender_stop(lsnd_t *sender)
{
    para_repl_send_group_t *group = sender->para_group;
    if (group == NULL) {
        return;
    }
    cm_spin_lock(&group->lock, NULL);
    group->stopping = OG_TRUE;
    para_repl_reset_group(group);
    cm_spin_unlock(&group->lock);
    for (uint32 i = 0; group->channels != NULL && i < group->identity.channel_count; i++) {
        if (group->channels[i].started) {
            cm_close_thread(&group->channels[i].thread);
        }
    }
    for (uint32 i = 0; group->channels != NULL && i < group->identity.channel_count; i++) {
        cm_aligned_free(&group->channels[i].payload);
        if (group->channels[i].wakeup_ready) {
            cm_release_eventfd(&group->channels[i].wakeup);
        }
        para_repl_free_local(group->channels[i].io, sizeof(para_repl_channel_io_t), group->channels[i].io_on_numa);
    }
    free(group->channels);
    free(group->layout);
    free(group);
    sender->para_group = NULL;
    __atomic_store_n(&sender->para_needs_repair, OG_FALSE, __ATOMIC_RELEASE);
    sender->is_disable = OG_TRUE;
}

status_t para_repl_sender_start(knl_session_t *session, uint32 dest_idx, lsnd_t **result)
{
    arch_attr_t *attr = &session->kernel->attr.arch_attr[dest_idx];
    uint32 lanes = session->kernel->db.ctrl.core.para_log_groups;
    uint32 count = para_log_dual_cluster_channel_count(session, lanes);
    if (!DB_IS_PRIMARY(&session->kernel->db) || lanes > CPU_SEG_MAX_NUM || count == 0 ||
        MODE_MAX_PROTECTION(&session->kernel->db)) {
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "parallel dual-cluster sender role, layout or protection mode");
        return OG_ERROR;
    }
    lsnd_t *sender = *result;
    if (sender == NULL) {
        sender = calloc(1, sizeof(*sender));
        if (sender == NULL) {
            return OG_ERROR;
        }
        *result = sender;
    }
    knl_securec_check(memset_sp(sender, sizeof(*sender), 0, sizeof(*sender)));
    sender->session = session;
    sender->is_disable = OG_TRUE;
    sender->tmp_async = OG_TRUE;
    sender->timeout = session->kernel->attr.repl_wait_timeout;
    sender->dest_info.attr_idx = dest_idx;
    sender->active_dest_idx = dest_idx;
    sender->peer_node_id = OG_INVALID_ID32;
    sender->route_target_node_id = OG_INVALID_ID32;
    sender->route_target_cluster_epoch = OG_INVALID_ID32;
    sender->route_target_view_version = OG_INVALID_ID64;
    sender->route_failed_cluster_epoch = OG_INVALID_ID32;
    sender->route_failed_view_version = OG_INVALID_ID64;
    sender->rebalance_previous_dest = OG_INVALID_ID32;
    sender->rebalance_previous_node = OG_INVALID_ID32;
    sender->dest_info.peer_port = attr->service.port;
    sender->dest_info.sync_mode = attr->net_mode;
    sender->dest_info.affirm_mode = attr->affirm_mode;
    knl_securec_check(strcpy_sp(sender->dest_info.peer_host, sizeof(sender->dest_info.peer_host), attr->service.host));
    knl_securec_check(strcpy_sp(sender->dest_info.local_host, sizeof(sender->dest_info.local_host), attr->local_host));
    para_repl_send_group_t *group = calloc(1, sizeof(*group));
    if (group == NULL) {
        return OG_ERROR;
    }
    sender->para_group = group;
    __atomic_store_n(&sender->para_needs_repair, OG_FALSE, __ATOMIC_RELEASE);
    group->sender = sender;
    group->recovery_source = OG_INVALID_ID32;
    group->identity.version = PARA_REPL_CHANNEL_VERSION;
    group->identity.mapping_version = PARA_REPL_MAPPING_VERSION;
    group->identity.src_node_id = session->kernel->id;
    group->identity.lane_count = lanes;
    group->identity.channel_count = count;
    group->identity.generation = 1;
    group->layout = calloc(1, sizeof(*group->layout));
    if (group->layout == NULL || para_repl_load_layout(session, session->kernel->id, OG_TRUE,
        group->layout) != OG_SUCCESS || para_repl_make_plan(group->layout, count, &group->plan) != OG_SUCCESS) {
        para_repl_sender_stop(sender);
        return OG_ERROR;
    }
    para_repl_refresh_identity(group);
    group->channels = calloc(count, sizeof(*group->channels));
    if (group->channels == NULL || cm_rand((uchar *)&group->identity.process_nonce, sizeof(uint64)) != OG_SUCCESS ||
        group->identity.process_nonce == 0) {
        para_repl_sender_stop(sender);
        return OG_ERROR;
    }
    for (uint32 i = 0; i < count; i++) {
        group->channels[i].group = group;
        group->channels[i].id = i;
        group->channels[i].io = para_repl_alloc_local(sizeof(para_repl_channel_io_t),
            (int32)group->plan.homes[i], &group->channels[i].io_on_numa);
        if (group->channels[i].io == NULL) {
            para_repl_sender_stop(sender);
            return OG_ERROR;
        }
        cm_init_eventfd(&group->channels[i].wakeup);
        group->channels[i].wakeup_ready = OG_TRUE;
        if (cm_create_thread(para_repl_sender_proc, 0, &group->channels[i], &group->channels[i].thread) != OG_SUCCESS) {
            para_repl_sender_stop(sender);
            return OG_ERROR;
        }
        group->channels[i].started = OG_TRUE;
        OG_LOG_RUN_INF("[PARA REPL] start snd source=%u dest=%u channel=%u lane_mask=%llu numa=%u layout=%llu",
            group->identity.src_node_id, dest_idx, i, (unsigned long long)group->plan.masks[i], group->plan.homes[i],
            (unsigned long long)group->layout->signature);
    }
    sender->is_disable = OG_FALSE;
    return OG_SUCCESS;
}

/* Reuse slots across reconnects; receiver_close frees the pool after all agents release it. */
lrcv_context_t *para_repl_receiver_alloc(knl_session_t *session)
{
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    cm_spin_lock(&mgr->lock, NULL);
    if (mgr->para_closed) {
        cm_spin_unlock(&mgr->lock);
        return NULL;
    }
    if (mgr->para_channels == NULL) {
        mgr->para_channels = calloc(1, sizeof(para_repl_recv_mgr_t));
    }
    para_repl_recv_mgr_t *parallel = mgr->para_channels;
    if (parallel == NULL || parallel->closing) {
        cm_spin_unlock(&mgr->lock);
        return NULL;
    }
    para_repl_receiver_t *slot = parallel->receivers;
    while (slot != NULL && slot->context.session != NULL) {
        slot = slot->next;
    }
    if (slot == NULL && parallel->capacity < PARA_REPL_RECV_LIMIT) {
        slot = calloc(1, sizeof(*slot));
        if (slot != NULL) {
            slot->next = parallel->receivers;
            parallel->receivers = slot;
            parallel->capacity++;
        }
    }
    if (slot != NULL) {
        /* No previous agent can reference the context after publishing session == NULL. */
        knl_securec_check(memset_sp(&slot->context, sizeof(slot->context), 0, sizeof(slot->context)));
        slot->context.para_channel = slot;
        slot->local_numa = -1;
        slot->context.session = session;
    }
    cm_spin_unlock(&mgr->lock);
    return slot == NULL ? NULL : &slot->context;
}

status_t para_repl_receiver_open(knl_session_t *session)
{
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    cm_spin_lock(&mgr->lock, NULL);
    if (mgr->para_channels != NULL && mgr->para_channels->closing) {
        cm_spin_unlock(&mgr->lock);
        OG_LOG_RUN_ERR("[PARA REPL] receiver shutdown is still draining");
        return OG_ERROR;
    }
    mgr->para_closed = OG_FALSE;
    cm_spin_unlock(&mgr->lock);
    return OG_SUCCESS;
}

bool32 para_repl_receiver_active(knl_session_t *session)
{
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_recv_mgr_t *parallel = mgr->para_channels;
    bool32 active = OG_FALSE;
    for (para_repl_receiver_t *slot = parallel == NULL ? NULL : parallel->receivers;
        slot != NULL; slot = slot->next) {
        if (slot->context.session != NULL) {
            active = OG_TRUE;
            break;
        }
    }
    cm_spin_unlock(&mgr->lock);
    return active;
}

void para_repl_receiver_set_timeout(knl_session_t *session, uint32 timeout)
{
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_recv_mgr_t *parallel = mgr->para_channels;
    for (para_repl_receiver_t *slot = parallel == NULL ? NULL : parallel->receivers;
        slot != NULL; slot = slot->next) {
        __atomic_store_n(&slot->context.timeout, timeout, __ATOMIC_RELEASE);
    }
    cm_spin_unlock(&mgr->lock);
}

lrcv_context_t *para_repl_receiver_find(knl_session_t *session)
{
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_recv_mgr_t *parallel = mgr->para_channels;
    para_repl_receiver_t *slot = parallel == NULL ? NULL : parallel->receivers;
    while (slot != NULL && slot->context.session != session) {
        slot = slot->next;
    }
    cm_spin_unlock(&mgr->lock);
    return slot == NULL ? NULL : &slot->context;
}

/* Caller holds mgr->lock. A single disconnect invalidates this source's entire group. */
static void para_repl_close_recv_group(para_repl_recv_group_t *group)
{
    group->closing = OG_TRUE;
    for (uint32 i = 0; i < group->identity.channel_count; i++) {
        para_repl_receiver_t *slot = group->channels[i];
        if (slot != NULL) {
            slot->context.thread.closed = OG_TRUE;
            if (slot->context.pipe != NULL) {
                cs_shutdown(slot->context.pipe);
            }
        }
    }
}

static int32 para_repl_choose_numa(para_repl_recv_mgr_t *parallel, uint64 allowed, uint32 seed)
{
    int32 best = -1;
    for (uint32 i = 0; i < CPU_SEG_MAX_NUM; i++) {
        uint32 n = (seed + i) % CPU_SEG_MAX_NUM;
        if ((allowed & (UINT64_C(1) << n)) != 0 &&
            (best < 0 || parallel->numa_load[n] < parallel->numa_load[best])) {
            best = (int32)n;
        }
    }
    return best;
}

static status_t para_repl_bind_receiver(para_repl_receiver_t *slot, const para_repl_channel_req_t *request)
{
    const para_repl_identity_t *id = &request->identity;
    knl_session_t *session = slot->context.session;
    core_ctrl_t *core = &session->kernel->db.ctrl.core;
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        DB_STATUS(session) < DB_STATUS_MOUNT || !para_repl_valid_identity(id) ||
        !__atomic_load_n(&session->kernel->redo_source_ctx.files_ready, __ATOMIC_ACQUIRE) ||
        id->src_dbid != core->dbid || id->src_node_id >= core->node_count ||
        id->primary_view_version < __atomic_load_n(&session->kernel->redo_source_ctx.para_primary_view, __ATOMIC_ACQUIRE) ||
        (id->primary_view_bitmap & ~para_repl_all_lanes(core->node_count)) != 0 ||
        id->cluster_epoch != core->cluster_epoch || core->para_log_mode != PARA_LOG_DB_MODE_PARA ||
        id->lane_count != core->para_log_groups ||
        (id->channel_count > PARA_LOG_DUAL_CLUSTER_MAX_CHANNELS && id->channel_count != id->lane_count)) {
        return OG_ERROR;
    }
    uint64 all = para_repl_all_lanes(id->lane_count);
    if (request->lane_mask == 0 || (request->lane_mask & ~all) != 0 ||
        (uint32)__builtin_popcountll(request->lane_mask) > id->lane_count - id->channel_count + 1 ||
        (id->channel_count == 1 && request->lane_mask != all) ||
        (slot->group != NULL && (!para_repl_same_group(&slot->identity, id) ||
            slot->identity.channel_id != id->channel_id || slot->lane_mask != request->lane_mask))) {
        return OG_ERROR;
    }
    redo_mb_identity_t identity;
    redo_mailbox_stream_identity(session, id->src_node_id, &identity);
    if (id->configuration != identity.configuration || id->history != identity.history) {
        return OG_ERROR;
    }
    para_repl_layout_t *candidate = NULL;
    if (slot->group == NULL && id->channel_id == 0) {
        candidate = calloc(1, sizeof(*candidate));
        if (candidate == NULL) {
            OG_LOG_RUN_ERR("[PARA REPL] unable to allocate source %u lane/file layout", id->src_node_id);
            return OG_ERROR;
        }
        if (para_repl_load_layout(session, id->src_node_id, OG_FALSE, candidate) != OG_SUCCESS) {
            free(candidate);
            return OG_ERROR;
        }
        if (candidate->signature != id->layout_signature) {
            OG_LOG_RUN_ERR("[PARA REPL] source %u lane/file layout mismatch: primary=%llu standby=%llu",
                id->src_node_id, (unsigned long long)id->layout_signature, (unsigned long long)candidate->signature);
            free(candidate);
            return OG_ERROR;
        }
    }
    uint64 allowed_nodes = slot->group == NULL ? para_repl_allowed_nodes() : 0;
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_recv_mgr_t *parallel = mgr->para_channels;
    para_repl_recv_group_t *group = &parallel->sources[id->src_node_id];
    status_t result = OG_ERROR;
    if (!parallel->closing && !slot->context.thread.closed) {
        if (group->bound_count == 0 && id->channel_id == 0 && candidate != NULL && group->layout == NULL &&
            (group->identity.process_nonce != id->process_nonce || id->generation > group->identity.generation)) {
            if (group->identity.src_dbid != id->src_dbid || group->identity.history != id->history ||
                group->identity.configuration != id->configuration ||
                group->identity.layout_signature != id->layout_signature) {
                knl_securec_check(memset_sp(group->errors, sizeof(group->errors), 0, sizeof(group->errors)));
                group->publish_result = OG_SUCCESS;
                group->publish_failures = 0;
            }
            group->identity = *id;
            group->closing = OG_FALSE;
            group->assigned_lanes = 0;
            group->ready_count = 0;
            group->layout = candidate;
            candidate = NULL;
        }
        if (!group->closing && group->layout != NULL && para_repl_same_group(&group->identity, id) &&
            (group->channels[id->channel_id] == NULL || group->channels[id->channel_id] == slot)) {
            if (group->channels[id->channel_id] == NULL) {
                if ((group->assigned_lanes & request->lane_mask) != 0) {
                    cm_spin_unlock(&mgr->lock);
                    free(candidate);
                    return OG_ERROR;
                }
                if (group->bound_count + 1 == id->channel_count &&
                    (group->assigned_lanes | request->lane_mask) != all) {
                    para_repl_close_recv_group(group);
                    cm_spin_unlock(&mgr->lock);
                    free(candidate);
                    return OG_ERROR;
                }
                group->channels[id->channel_id] = slot;
                group->bound_count++;
                group->assigned_lanes |= request->lane_mask;
                slot->group = group;
                slot->identity = *id;
                slot->lane_mask = request->lane_mask;
                slot->local_numa = para_repl_choose_numa(parallel, allowed_nodes, id->src_node_id + id->channel_id);
                if (slot->local_numa >= 0) {
                    parallel->numa_load[slot->local_numa] += (uint32)__builtin_popcountll(slot->lane_mask);
                }
                slot->context.src_dbid = id->src_dbid;
                slot->context.src_node_id = id->src_node_id;
                OG_LOG_RUN_INF("[PARA REPL] bind recv source=%u channel=%u bound=%u/%u generation=%llu "
                    "lane_mask=%llu local_numa=%d layout=%llu",
                    id->src_node_id, id->channel_id, group->bound_count, id->channel_count,
                    (unsigned long long)id->generation, (unsigned long long)slot->lane_mask, slot->local_numa,
                    (unsigned long long)group->layout->signature);
            }
            result = OG_SUCCESS;
        }
    }
    cm_spin_unlock(&mgr->lock);
    free(candidate);
    return result;
}

static bool32 para_repl_receiver_canceled(void *arg)
{
    lrcv_context_t *receiver = arg;
    return receiver->thread.closed;
}

static status_t para_repl_receiver_ready(para_repl_receiver_t *slot)
{
    lrcv_mgr_t *mgr = &slot->context.session->kernel->lrcv_mgr;
    status_t result = OG_ERROR;
    cm_spin_lock(&mgr->lock, NULL);
    if (slot->group != NULL && !slot->group->closing && !slot->context.thread.closed && slot->io != NULL) {
        if (!slot->ready) {
            slot->ready = OG_TRUE;
            slot->group->ready_count++;
        }
        result = OG_SUCCESS;
    }
    cm_spin_unlock(&mgr->lock);
    return result;
}

static status_t para_repl_receiver_apply(para_repl_receiver_t *slot)
{
    knl_session_t *session = slot->context.session;
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    para_repl_channel_req_t *request = &slot->io->request.body;
    para_repl_channel_resp_t *response = &slot->io->response.body;
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_store_t *store = slot->group->store;
    cm_spin_unlock(&mgr->lock);
    if (store == NULL && slot->identity.channel_id == 0) {
        if (para_repl_store_open(session, slot->group->layout, &store) != OG_SUCCESS) {
            para_repl_receiver_error(slot, request->range.lane, PARA_REPL_ERROR_QUERY, OG_ERROR);
            return OG_ERROR;
        }
        if (store->recovery != NULL && store->recovery->final_point.lfn > slot->identity.primary_view_version) {
            para_repl_store_close(session, &store);
            return OG_ERROR;
        }
        /* Parallel publications carry their primary membership scope, including
         * nonterminal baselines; an older FINAL cannot terminate a newer lifetime. */
        store->mailbox->final_point.lfn = slot->identity.primary_view_version;
        cm_spin_lock(&mgr->lock, NULL);
        slot->group->store = store;
        cm_spin_unlock(&mgr->lock);
    }
    if (store == NULL) {
        response->result = PARA_REPL_RETRY;
        return OG_SUCCESS;
    }
    status_t status;
    switch (request->operation) {
        case PARA_REPL_REPAIR:
            /* The source can only report the generation this receiver is
             * actually waiting for. A stale request cannot poison a new BUILD. */
            if (!store->initialized[request->range.lane] ||
                memcmp(&store->lanes[request->range.lane].durable, &request->range.start,
                    sizeof(request->range.start)) != 0) {
                response->result = PARA_REPL_RETRY;
                return OG_SUCCESS;
            }
            store->repair_reason[request->range.lane] = request->reserved;
            status = OG_ERROR;
            break;
        case PARA_REPL_QUERY:
            status = para_repl_store_query(session, store, request->range.lane, &response->durable);
            break;
        case PARA_REPL_DATA:
            status = para_repl_store_append(session, store, &request->range,
                slot->payload.aligned_buf, request->range.bytes, &response->durable);
            break;
        case PARA_REPL_SWITCH:
            status = para_repl_store_switch(session, store, request->range.lane, &request->range.start, &request->next);
            if (status == OG_SUCCESS) {
                response->durable = request->next;
            }
            break;
        case PARA_REPL_BARRIER:
            status = para_repl_store_barrier(session, store, request->range.lane, request->barrier_id,
                request->frontier_lsn, &request->range.start);
            if (status == OG_SUCCESS) {
                response->durable = store->lanes[request->range.lane].durable;
            }
            break;
        case PARA_REPL_FINAL: {
            uint32 lane = request->range.lane;
            if (request->identity.primary_view_version == 0 ||
                (request->identity.primary_view_bitmap & (UINT64_C(1) << slot->identity.src_node_id)) ||
                memcmp(&request->range.start, &store->lanes[lane].durable, sizeof(para_repl_pos_t)) != 0) {
                status = OG_ERROR;
                break;
            }
            status = para_repl_store_barrier(session, store, lane, request->barrier_id,
                request->frontier_lsn, &request->range.start);
            if (status == OG_SUCCESS && store->barrier_mask == para_repl_all_lanes(store->layout->lane_count)) {
                cm_spin_lock(&store->metadata_lock, NULL);
                store->mailbox->flags |= REDO_MB_FINAL;
                store->mailbox->final_point.lfn = request->identity.primary_view_version;
                store->revision++;
                cm_spin_unlock(&store->metadata_lock);
                status = para_repl_store_publish(session, store);
                slot->context.terminal = status == OG_SUCCESS;
            }
            if (status == OG_SUCCESS) {
                response->durable = store->lanes[lane].durable;
            }
            break;
        }
        default:
            return OG_ERROR;
    }
    if (status == OG_SUCCESS && request->operation == PARA_REPL_QUERY) {
        /* The last QUERY publishes the complete baseline before DATA is
         * admitted. This also prevents reconnecting recovery quanta from
         * repeatedly racing the asynchronous first publication. */
        status = para_repl_store_publish(session, store);
    }
    if (status == OG_EAGAIN) {
        response->result = PARA_REPL_RETRY;
        return OG_SUCCESS;
    }
    /* Error classification must not promote a network/payload error to a
     * permanent disk-repair decision. Keep the failed lane visible after exit. */
    uint32 lane = request->range.lane;
    uint32 stage = PARA_REPL_ERROR_NONE;
    switch (request->operation) {
        case PARA_REPL_QUERY: stage = PARA_REPL_ERROR_QUERY; break;
        case PARA_REPL_DATA:
            stage = status == OG_SUCCESS ? PARA_REPL_ERROR_PAYLOAD : store->failure_stage[lane];
            break;
        case PARA_REPL_SWITCH: stage = PARA_REPL_ERROR_SWITCH; break;
        case PARA_REPL_BARRIER:
        case PARA_REPL_FINAL: stage = PARA_REPL_ERROR_BARRIER; break;
        default: stage = PARA_REPL_ERROR_TRANSFER; break;
    }
    para_repl_receiver_error(slot, lane, stage, status);
    if (request->operation == PARA_REPL_QUERY || request->operation == PARA_REPL_REPAIR) {
        cm_spin_lock(&mgr->lock, NULL);
        if (status == OG_SUCCESS || store->repair_reason[lane] != PARA_REPL_REPAIR_NONE) {
            slot->group->errors[lane].repair_reason = store->repair_reason[lane];
        }
        cm_spin_unlock(&mgr->lock);
        if (status != OG_SUCCESS && store->repair_reason[lane] != PARA_REPL_REPAIR_NONE) {
            if (para_repl_store_repair(session, store, lane) != OG_SUCCESS) {
                OG_LOG_RUN_ERR("[PARA REPL] source=%u durable repair marker publication pending",
                    slot->identity.src_node_id);
            }
            response->result = PARA_REPL_NEED_REPAIR;
            response->reserved = store->repair_reason[lane];
            response->data_ready = OG_FALSE;
            OG_LOG_RUN_ERR("[PARA REPL] source=%u lane=%u needs repair: %s", slot->identity.src_node_id,
                lane, para_repl_repair_reason_name(response->reserved));
            return OG_SUCCESS; /* Deliver the diagnosis before closing the source group. */
        }
    }
    response->data_ready = status == OG_SUCCESS;
    return status;
}

static void para_repl_receiver_writer(thread_t *thread)
{
    para_repl_receiver_t *slot = thread->argument;
    cm_set_thread_name("para_recv_io");
    para_repl_bind_numa(slot->local_numa);
    while (!thread->closed) {
        if (__atomic_load_n(&slot->job_state, __ATOMIC_ACQUIRE) != 1) {
            if (slot->identity.channel_id == 0 && cm_monotonic_now() - slot->last_publish >= 5000) {
                lrcv_mgr_t *mgr = &slot->context.session->kernel->lrcv_mgr;
                cm_spin_lock(&mgr->lock, NULL);
                para_repl_store_t *store = slot->group->store;
                cm_spin_unlock(&mgr->lock);
                status_t published = para_repl_store_publish(slot->context.session, store);
                cm_spin_lock(&mgr->lock, NULL);
                slot->group->publish_result = published;
                if (published != OG_SUCCESS) {
                    slot->group->publish_failures++;
                }
                cm_spin_unlock(&mgr->lock);
                if (published != OG_SUCCESS) {
                    OG_LOG_RUN_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                        "[PARA REPL] source %u publication pending", slot->identity.src_node_id);
                }
                slot->last_publish = cm_monotonic_now();
            }
            cm_timedwait_eventfd(&slot->work_event, 1);
            continue;
        }
        slot->job_result = para_repl_receiver_apply(slot);
        __atomic_store_n(&slot->job_state, 2, __ATOMIC_RELEASE);
        cm_notify_eventfd(&slot->done_event);
    }
}

static status_t para_repl_receiver_submit(para_repl_receiver_t *slot)
{
    if (!slot->writer_started) {
        cm_init_eventfd(&slot->work_event);
        cm_init_eventfd(&slot->done_event);
        if (cm_create_thread(para_repl_receiver_writer, 0, slot, &slot->writer_thread) != OG_SUCCESS) {
            cm_release_eventfd(&slot->work_event);
            cm_release_eventfd(&slot->done_event);
            return OG_ERROR;
        }
        slot->writer_started = OG_TRUE;
    }
    __atomic_store_n(&slot->job_state, 1, __ATOMIC_RELEASE);
    cm_notify_eventfd(&slot->work_event);
    while (__atomic_load_n(&slot->job_state, __ATOMIC_ACQUIRE) != 2) {
        if (slot->context.thread.closed) {
            return OG_ERROR;
        }
        cm_timedwait_eventfd(&slot->done_event, 1);
    }
    __atomic_store_n(&slot->job_state, 0, __ATOMIC_RELEASE);
    return slot->job_result;
}

static status_t para_repl_receiver_run(lrcv_context_t *receiver)
{
    para_repl_receiver_t *slot = receiver->para_channel;
    cm_set_thread_name("para_log_recv");
    while (!receiver->thread.closed) {
        uint32 timeout = (uint32)MIN((uint64)__atomic_load_n(&receiver->timeout, __ATOMIC_ACQUIRE) *
            MILLISECS_PER_SECOND, (uint64)OG_MAX_INT32);
        para_repl_channel_io_t bootstrap;
        para_repl_channel_io_t *io = slot->io == NULL ? &bootstrap : slot->io;
        int32 received = 0;
        OG_RETURN_IFERR(cs_read_stream_cancelable(receiver->pipe, (char *)&io->request.header, timeout,
            sizeof(io->request.header), &received, para_repl_receiver_canceled, receiver));
        if (received == sizeof(io->request.header) &&
            (io->request.header.type == REP_ROUTE_PROBE_REQ ||
             io->request.header.type == REP_ROUTE_REBALANCE_PROBE_REQ)) {
            /* Route probes share replication login, but never bind or own redo.
             * Do not accept this control protocol on an established data stream. */
            if (slot->group != NULL || slot->sequence != 0 ||
                io->request.header.size != sizeof(rep_msg_header_t) + sizeof(rep_route_probe_req_t)) {
                return OG_ERROR;
            }
            rep_route_probe_req_t request;
            OG_RETURN_IFERR(cs_read_stream_cancelable(receiver->pipe, (char *)&request, timeout,
                sizeof(request), &received, para_repl_receiver_canceled, receiver));
            if (received != sizeof(request)) {
                return OG_ERROR;
            }
            return lrcv_process_route_probe(receiver, io->request.header.type, &request);
        }
        if (received != sizeof(io->request.header) || io->request.header.type != REP_PARA_CHANNEL_REQ ||
            io->request.header.size < sizeof(io->request) ||
            io->request.header.size - sizeof(io->request) > PARA_REPL_MAX_PAYLOAD) {
            OG_LOG_RUN_ERR("[PARA REPL] reject message type=%u size=%u; expected channel protocol",
                io->request.header.type, io->request.header.size);
            return OG_ERROR;
        }
        OG_RETURN_IFERR(cs_read_stream_cancelable(receiver->pipe, (char *)&io->request.body, timeout,
            sizeof(io->request.body), &received, para_repl_receiver_canceled, receiver));
        if (received != sizeof(io->request.body) || !para_repl_valid_identity(&io->request.body.identity) ||
            io->request.body.sequence <= slot->sequence ||
            io->request.body.operation > PARA_REPL_REPAIR ||
            (io->request.body.operation == PARA_REPL_REPAIR ?
                (io->request.body.reserved != PARA_REPL_REPAIR_ARCHIVE_LOST &&
                 io->request.body.reserved != PARA_REPL_REPAIR_SOURCE_CORRUPT &&
                 io->request.body.reserved != PARA_REPL_REPAIR_NO_BASELINE) : io->request.body.reserved != 0) ||
            io->request.body.range.reserved != 0 ||
            (io->request.body.operation != PARA_REPL_BARRIER && io->request.body.operation != PARA_REPL_FINAL &&
                (io->request.body.barrier_id != 0 || io->request.body.frontier_lsn != 0)) ||
            (io->request.body.operation != PARA_REPL_BIND &&
                (io->request.body.range.lane >= io->request.body.identity.lane_count ||
                 (io->request.body.lane_mask & (UINT64_C(1) << io->request.body.range.lane)) == 0)) ||
            io->request.header.size - sizeof(io->request) !=
                (io->request.body.operation == PARA_REPL_DATA ? io->request.body.range.bytes : 0) ||
            (io->request.body.operation != PARA_REPL_DATA && io->request.body.range.bytes != 0) ||
            para_repl_bind_receiver(slot, &io->request.body) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[PARA REPL] reject bind source=%u channel=%u generation=%llu",
                io->request.body.identity.src_node_id, io->request.body.identity.channel_id,
                (unsigned long long)io->request.body.identity.generation);
            return OG_ERROR;
        }
        slot->sequence = io->request.body.sequence;
        if (slot->io == NULL) {
            para_repl_bind_numa(slot->local_numa);
            slot->io = para_repl_alloc_local(sizeof(*slot->io), slot->local_numa, &slot->io_on_numa);
            if (slot->io == NULL) {
                return OG_ERROR;
            }
        }
        if (io != slot->io) {
            slot->io->request = io->request;
        }
        if (slot->io->request.body.operation == PARA_REPL_DATA) {
            uint32 bytes = slot->io->request.body.range.bytes;
            if (bytes == 0 || bytes > PARA_REPL_MAX_PAYLOAD) {
                return OG_ERROR;
            }
            if (slot->payload_capacity < bytes) {
                cm_aligned_free(&slot->payload);
                slot->payload_capacity = 0;
                OG_RETURN_IFERR(cm_aligned_malloc(bytes, "parallel receiver payload", &slot->payload));
                slot->payload_capacity = bytes;
            }
            OG_RETURN_IFERR(cs_read_stream_cancelable(receiver->pipe, slot->payload.aligned_buf, timeout,
                bytes, &received, para_repl_receiver_canceled, receiver));
            if (received < 0 || (uint32)received != bytes) {
                return OG_ERROR;
            }
        }
        OG_RETURN_IFERR(para_repl_receiver_ready(slot));
        knl_securec_check(memset_sp(&slot->io->response, sizeof(slot->io->response), 0, sizeof(slot->io->response)));
        slot->io->response.header.type = REP_PARA_CHANNEL_RESP;
        slot->io->response.header.size = sizeof(slot->io->response);
        slot->io->response.body.request = io->request.body;
        slot->io->response.body.data_ready = OG_FALSE;
        slot->io->response.body.reserved = 0;
        slot->io->response.body.build_id = receiver->session->kernel->db.ctrl.core.redo_build_id;
        lrcv_para_peer_view(receiver->session, &slot->io->response.body);
        if (slot->io->request.body.operation != PARA_REPL_BIND) {
            OG_RETURN_IFERR(para_repl_receiver_submit(slot));
        }
        lrcv_mgr_t *mgr = &receiver->session->kernel->lrcv_mgr;
        cm_spin_lock(&mgr->lock, NULL);
        slot->io->response.body.bound_count = slot->group->ready_count;
        slot->io->response.body.channels_ready = !slot->group->closing &&
            slot->group->ready_count == slot->group->identity.channel_count &&
            slot->group->assigned_lanes == para_repl_all_lanes(slot->group->identity.lane_count);
        cm_spin_unlock(&mgr->lock);
        /* Only the completed I/O job can set data_ready or a durable endpoint. */
        OG_RETURN_IFERR(cs_write_stream_timeout(receiver->pipe, (char *)&slot->io->response,
            sizeof(slot->io->response), 0, 1000));
        if (slot->io->response.body.result == PARA_REPL_NEED_REPAIR) {
            return OG_ERROR;
        }
        if (receiver->terminal) {
            return OG_SUCCESS;
        }
    }
    return OG_SUCCESS;
}

status_t para_repl_receiver_proc(lrcv_context_t *receiver)
{
    status_t status = para_repl_receiver_run(receiver);
    para_repl_receiver_t *slot = receiver->para_channel;
    if (status != OG_SUCCESS && !receiver->thread.closed && slot->group != NULL) {
        lrcv_mgr_t *mgr = &receiver->session->kernel->lrcv_mgr;
        cm_spin_lock(&mgr->lock, NULL);
        for (uint32 lane = 0; lane < slot->identity.lane_count; lane++) {
            if (!(slot->lane_mask & (UINT64_C(1) << lane))) {
                continue;
            }
            /* Keep a specific I/O/continuity failure recorded by the worker. */
            uint32 stage = slot->group->errors[lane].stage;
            if (stage == PARA_REPL_ERROR_NONE || stage == PARA_REPL_ERROR_TRANSFER) {
                slot->group->errors[lane].stage = PARA_REPL_ERROR_TRANSFER;
                slot->group->errors[lane].result = status;
                slot->group->errors[lane].channel = slot->identity.channel_id;
                slot->group->errors[lane].count++;
            }
        }
        cm_spin_unlock(&mgr->lock);
    }
    return status;
}

void para_repl_receiver_release(lrcv_context_t *receiver)
{
    para_repl_receiver_t *slot = receiver->para_channel;
    lrcv_mgr_t *mgr = &receiver->session->kernel->lrcv_mgr;
    if (slot->writer_started) {
        slot->writer_thread.closed = OG_TRUE;
        cm_notify_eventfd(&slot->work_event);
        cm_close_thread(&slot->writer_thread);
        cm_release_eventfd(&slot->work_event);
        cm_release_eventfd(&slot->done_event);
        slot->writer_started = OG_FALSE;
    }
    slot->job_state = 0;
    cm_aligned_free(&slot->payload);
    slot->payload_capacity = 0;
    para_repl_free_local(slot->io, sizeof(para_repl_channel_io_t), slot->io_on_numa);
    slot->io = NULL;
    slot->io_on_numa = OG_FALSE;
    para_repl_layout_t *layout = NULL;
    para_repl_store_t *store = NULL;
    cm_spin_lock(&mgr->lock, NULL);
    if (slot->group != NULL) {
        para_repl_recv_group_t *group = slot->group;
        para_repl_close_recv_group(group);
        if (group->channels[slot->identity.channel_id] == slot) {
            group->channels[slot->identity.channel_id] = NULL;
            group->bound_count--;
            if (slot->ready) {
                group->ready_count--;
            }
            group->assigned_lanes &= ~slot->lane_mask;
            if (group->bound_count == 0) {
                store = group->store;
                group->store = NULL;
                layout = group->layout;
                group->layout = NULL;
            }
        }
        if (slot->local_numa >= 0) {
            mgr->para_channels->numa_load[slot->local_numa] -= (uint32)__builtin_popcountll(slot->lane_mask);
        }
        slot->group = NULL;
    }
    slot->sequence = 0;
    slot->ready = OG_FALSE;
    receiver->terminal = OG_FALSE;
    slot->lane_mask = 0;
    slot->local_numa = -1;
    receiver->pipe = NULL;
    knl_session_t *session = receiver->session;
    receiver->session = NULL;
    cm_spin_unlock(&mgr->lock);
    para_repl_store_close(session, &store);
    free(layout);
}

void para_repl_receiver_close(knl_session_t *session)
{
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    for (;;) {
        bool32 active = OG_FALSE;
        cm_spin_lock(&mgr->lock, NULL);
        mgr->para_closed = OG_TRUE;
        para_repl_recv_mgr_t *parallel = mgr->para_channels;
        if (parallel != NULL) {
            parallel->closing = OG_TRUE;
            for (para_repl_receiver_t *slot = parallel->receivers; slot != NULL; slot = slot->next) {
                if (slot->context.session != NULL) {
                    active = OG_TRUE;
                    slot->context.thread.closed = OG_TRUE;
                    if (slot->context.pipe != NULL) {
                        cs_shutdown(slot->context.pipe);
                    }
                }
            }
        }
        if (!active) {
            mgr->para_channels = NULL;
            cm_spin_unlock(&mgr->lock);
            if (parallel != NULL) {
                for (uint32 source = 0; source < OG_MAX_INSTANCES; source++) {
                    para_repl_store_close(session, &parallel->sources[source].store);
                    free(parallel->sources[source].layout);
                }
                para_repl_receiver_t *slot = parallel->receivers;
                while (slot != NULL) {
                    para_repl_receiver_t *next = slot->next;
                    free(slot);
                    slot = next;
                }
                free(parallel);
            }
            return;
        }
        cm_spin_unlock(&mgr->lock);
        cm_sleep(PARA_REPL_POLL_MS);
    }
}
