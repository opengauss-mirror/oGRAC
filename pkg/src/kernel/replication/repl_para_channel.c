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
#include "knl_redo_mailbox.h"
#include "cm_encrypt.h"
#include "cs_tcp.h"
#include "cs_ssl.h"

#define PARA_REPL_POLL_MS 10
#define PARA_REPL_HEARTBEAT_US MICROSECS_PER_SECOND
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
    para_repl_layout_t *layout;
    para_repl_plan_t plan;
    para_repl_send_channel_t *channels;
} para_repl_send_group_t;

typedef struct st_para_repl_recv_group {
    para_repl_identity_t identity;
    uint32 bound_count;
    uint32 ready_count;
    bool32 closing;
    uint64 assigned_lanes;
    para_repl_layout_t *layout;
    struct st_para_repl_receiver *channels[CPU_SEG_MAX_NUM];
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
} para_repl_receiver_t;

typedef struct st_para_repl_recv_mgr {
    para_repl_recv_group_t sources[OG_MAX_INSTANCES];
    para_repl_receiver_t *receivers;
    uint32 capacity;
    bool32 closing;
    uint32 numa_load[CPU_SEG_MAX_NUM]; /* all sources on this standby share the placement budget */
} para_repl_recv_mgr_t;

static bool32 para_repl_same_group(const para_repl_identity_t *a, const para_repl_identity_t *b)
{
    return a->version == b->version && a->src_dbid == b->src_dbid && a->src_node_id == b->src_node_id &&
        a->cluster_epoch == b->cluster_epoch && a->lane_count == b->lane_count &&
        a->channel_count == b->channel_count && a->mapping_version == b->mapping_version &&
        a->process_nonce == b->process_nonce && a->generation == b->generation &&
        a->configuration == b->configuration && a->history == b->history &&
        a->layout_signature == b->layout_signature;
}

static bool32 para_repl_valid_identity(const para_repl_identity_t *id)
{
    return id->version == PARA_REPL_CHANNEL_VERSION && id->mapping_version == PARA_REPL_MAPPING_VERSION &&
        id->src_node_id < OG_MAX_INSTANCES && id->lane_count > 0 && id->lane_count <= CPU_SEG_MAX_NUM &&
        id->channel_count > 0 && id->channel_count <= id->lane_count &&
        id->channel_id < id->channel_count && id->process_nonce != 0 && id->generation != 0;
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
}

/* Caller holds the sender group lock. Socket ownership remains with its snd. */
static void para_repl_reset_group(para_repl_send_group_t *group)
{
    if (!group->reconnecting) {
        group->retry_after = cm_monotonic_now() + MICROSECS_PER_SECOND;
    }
    group->reconnecting = OG_TRUE;
    group->channels_ready = OG_FALSE;
    group->peer_ready = OG_FALSE;
    __atomic_store_n(&group->sender->para_channels_ready, OG_FALSE, __ATOMIC_RELEASE);
    for (uint32 i = 0; group->channels != NULL && i < group->identity.channel_count; i++) {
        group->channels[i].attached = OG_FALSE;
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

const char *para_repl_sender_status(lsnd_t *sender)
{
    /* View readers need no reference to a group that shutdown may already be freeing. */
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

static status_t para_repl_send_heartbeat(para_repl_send_channel_t *channel)
{
    para_repl_send_group_t *group = channel->group;
    para_repl_channel_io_t *io = channel->io;
    io->request.header.type = REP_PARA_CHANNEL_REQ;
    io->request.header.size = sizeof(io->request);
    cm_spin_lock(&group->lock, NULL);
    io->request.body.identity = group->identity;
    io->request.body.identity.channel_id = channel->id;
    io->request.body.lane_mask = group->plan.masks[channel->id];
    io->request.body.sequence = ++channel->sequence;
    cm_spin_unlock(&group->lock);
    return cs_write_stream_timeout(&channel->pipe, (char *)&io->request, sizeof(io->request), 0, 1000);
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
    cm_spin_unlock(&group->lock);
}

static void para_repl_sender_proc(thread_t *thread)
{
    para_repl_send_channel_t *channel = thread->argument;
    para_repl_send_group_t *group = channel->group;
    cm_set_thread_name("para_log_sender");
    para_repl_bind_numa((int32)group->plan.homes[channel->id]);
    for (;;) {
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
            if (timed_out || (now - channel->last_send >= PARA_REPL_HEARTBEAT_US &&
                para_repl_send_heartbeat(channel) != OG_SUCCESS)) {
                cm_spin_lock(&group->lock, NULL);
                para_repl_reset_group(group);
                cm_spin_unlock(&group->lock);
                break;
            }
            if (now - channel->last_send >= PARA_REPL_HEARTBEAT_US) {
                channel->last_send = now;
            }
            cm_sleep(PARA_REPL_POLL_MS);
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
void para_repl_sender_poll(lsnd_t *sender)
{
    para_repl_send_group_t *group = sender->para_group;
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
            para_repl_reset_group(group);
            break;
        }
        if (received == 0) {
            continue;
        }
        channel->received += (uint32)received;
        if (channel->received >= sizeof(rep_msg_header_t) &&
            (channel->io->response.header.type != REP_PARA_CHANNEL_RESP ||
             channel->io->response.header.size != sizeof(channel->io->response))) {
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
            resp->request.sequence > channel->sequence || resp->bound_count == 0 ||
            resp->bound_count > group->identity.channel_count ||
            resp->channels_ready != (resp->bound_count == group->identity.channel_count) ||
            resp->data_ready || resp->reserved != 0) {
            para_repl_reset_group(group);
            break;
        }
        channel->acknowledged = resp->request.sequence;
        channel->last_reply = cm_monotonic_now();
        channel->received = 0;
        channel->attached = OG_TRUE;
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
        para_repl_free_local(group->channels[i].io, sizeof(para_repl_channel_io_t), group->channels[i].io_on_numa);
    }
    free(group->channels);
    free(group->layout);
    free(group);
    sender->para_group = NULL;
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
    group->sender = sender;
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

status_t para_repl_receiver_proc(lrcv_context_t *receiver)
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
        if (received != sizeof(io->request.header) || io->request.header.type != REP_PARA_CHANNEL_REQ ||
            io->request.header.size != sizeof(io->request)) {
            OG_LOG_RUN_ERR("[PARA REPL] reject message type=%u size=%u; expected channel protocol",
                io->request.header.type, io->request.header.size);
            return OG_ERROR;
        }
        OG_RETURN_IFERR(cs_read_stream_cancelable(receiver->pipe, (char *)&io->request.body, timeout,
            sizeof(io->request.body), &received, para_repl_receiver_canceled, receiver));
        if (received != sizeof(io->request.body) || io->request.body.sequence <= slot->sequence ||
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
        OG_RETURN_IFERR(para_repl_receiver_ready(slot));
        slot->io->response.header.type = REP_PARA_CHANNEL_RESP;
        slot->io->response.header.size = sizeof(slot->io->response);
        slot->io->response.body.request = io->request.body;
        slot->io->response.body.data_ready = OG_FALSE;
        slot->io->response.body.reserved = 0;
        lrcv_mgr_t *mgr = &receiver->session->kernel->lrcv_mgr;
        cm_spin_lock(&mgr->lock, NULL);
        slot->io->response.body.bound_count = slot->group->ready_count;
        slot->io->response.body.channels_ready = !slot->group->closing &&
            slot->group->ready_count == slot->group->identity.channel_count &&
            slot->group->assigned_lanes == para_repl_all_lanes(slot->group->identity.lane_count);
        cm_spin_unlock(&mgr->lock);
        /* No redo has been accepted. Never fabricate an LFN, durable ACK or data-ready flag. */
        OG_RETURN_IFERR(cs_write_stream_timeout(receiver->pipe, (char *)&slot->io->response,
            sizeof(slot->io->response), 0, 1000));
    }
    return OG_SUCCESS;
}

void para_repl_receiver_release(lrcv_context_t *receiver)
{
    para_repl_receiver_t *slot = receiver->para_channel;
    lrcv_mgr_t *mgr = &receiver->session->kernel->lrcv_mgr;
    para_repl_free_local(slot->io, sizeof(para_repl_channel_io_t), slot->io_on_numa);
    slot->io = NULL;
    slot->io_on_numa = OG_FALSE;
    para_repl_layout_t *layout = NULL;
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
    slot->lane_mask = 0;
    slot->local_numa = -1;
    receiver->pipe = NULL;
    receiver->session = NULL;
    cm_spin_unlock(&mgr->lock);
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
