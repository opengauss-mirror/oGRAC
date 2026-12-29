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
#include "mes_log_module.h"
#include "cm_ip.h"
#include "cm_memory.h"
#include "cm_timer.h"
#include "cm_spinlock.h"
#include "cm_sync.h"
#include "cm_malloc.h"
#include "cs_tcp.h"
#include "mes_msg_pool.h"
#include "rc_reform.h"
#include "mes_tcp.h"

#define MES_HOST_NAME(id) ((char *)g_mes.profile.inst_arr[id].ip)

static mes_scn_fallback_notify_cb_t g_mes_scn_fallback_notify_cb = NULL;

void mes_set_scn_fallback_notify_cb(mes_scn_fallback_notify_cb_t cb)
{
    g_mes_scn_fallback_notify_cb = cb;
}

/*
 * Control-plane one-shot messages (e.g. SCN fallback notify) hit the accept
 * listener before MES_CMD_CONNECT; handle inline and disconnect.
 */
static bool32 mes_tcp_try_handle_ctrl_message(cs_pipe_t *pipe, mes_message_t *msg)
{
    if (msg->head->cmd == (uint8)MES_CMD_SHMEM_SCN_FALLBACK_NOTIFY) {
        uint64 seed_scn = 0;

        if (msg->head->size >= sizeof(mes_message_head_t) + sizeof(uint64)) {
            seed_scn = *(uint64 *)(msg->buffer + sizeof(mes_message_head_t));
        }
        cs_disconnect(pipe);
        if (g_mes_scn_fallback_notify_cb != NULL) {
            g_mes_scn_fallback_notify_cb((uint32)msg->head->src_inst, seed_scn);
        }
        return OG_TRUE;
    }

    return OG_FALSE;
}

#define MES_CHANNEL_TIMEOUT (50)

#define MES_SESSION_TO_CHANNEL_ID(sid) (uint8)((sid) % g_mes.profile.channel_num)

// pipe
static void mes_close_send_pipe(mes_channel_t *channel)
{
    cm_thread_lock(&channel->lock);
    if (!channel->send_pipe_active) {
        OG_LOG_RUN_WAR("[mes] close send pipe[not active], channel id %u,"
            "send pipe socket %d closed %d, recv pipe socket %d closed %d",
            channel->id, channel->send_pipe.link.tcp.sock, channel->send_pipe.link.tcp.closed,
            channel->recv_pipe.link.tcp.sock, channel->recv_pipe.link.tcp.closed);
        cm_thread_unlock(&channel->lock);
        return;
    }
    OG_LOG_RUN_WAR("[mes] close send pipe, channel id %u,"
        "send pipe socket %d closed %d, recv pipe socket %d closed %d",
        channel->id, channel->send_pipe.link.tcp.sock, channel->send_pipe.link.tcp.closed,
        channel->recv_pipe.link.tcp.sock, channel->recv_pipe.link.tcp.closed);
    cs_disconnect(&channel->send_pipe);
    channel->send_pipe_active = OG_FALSE;
    cm_thread_unlock(&channel->lock);
    return;
}

static void mes_close_recv_pipe(mes_channel_t *channel)
{
    cm_thread_lock(&channel->lock);
    if (!channel->recv_pipe_active) {
        OG_LOG_RUN_WAR("[mes] close recv pipe[not active], channel id %u,"
            "send pipe socket %d closed %d, recv pipe socket %d closed %d",
            channel->id, channel->send_pipe.link.tcp.sock, channel->send_pipe.link.tcp.closed,
            channel->recv_pipe.link.tcp.sock, channel->recv_pipe.link.tcp.closed);
        cm_thread_unlock(&channel->lock);
        return;
    }
    OG_LOG_RUN_WAR("[mes] close recv pipe, channel id %u,"
        "send pipe socket %d closed %d, recv pipe socket %d closed %d",
        channel->id, channel->send_pipe.link.tcp.sock, channel->send_pipe.link.tcp.closed,
        channel->recv_pipe.link.tcp.sock, channel->recv_pipe.link.tcp.closed);
    cs_disconnect(&channel->recv_pipe);
    channel->recv_pipe_active = OG_FALSE;
    cm_thread_unlock(&channel->lock);
    return;
}

static void mes_close_channel(mes_channel_t *channel)
{
    mes_close_send_pipe(channel);
    cm_thread_lock(&channel->recv_pipe_lock);
    mes_close_recv_pipe(channel);
    cm_thread_unlock(&channel->recv_pipe_lock);
}

// channel
static status_t mes_alloc_channels(void)
{
    errno_t ret;
    uint32 alloc_size;
    char *temp_buf;
    uint32 i;
    uint32 j;
    mes_channel_t *channel;

    // alloc channel
    if (g_mes.profile.channel_num == 0) {
        OG_THROW_ERROR_EX(ERR_MES_CREATE_AREA, "channel_num %u is invalid", g_mes.profile.channel_num);
        return OG_ERROR;
    }

    alloc_size = sizeof(mes_channel_t *) * OG_MAX_INSTANCES +
                 sizeof(mes_channel_t) * OG_MAX_INSTANCES * g_mes.profile.channel_num;
    temp_buf = (char *)malloc(alloc_size);
    if (temp_buf == NULL) {
        OG_THROW_ERROR_EX(ERR_MES_CREATE_AREA, "allocate mes_channel_t failed, channel_num %u alloc size %u",
                          g_mes.profile.channel_num, alloc_size);
        return OG_ERROR;
    }
    ret = memset_sp(temp_buf, alloc_size, 0, alloc_size);
    if (ret != EOK) {
        cm_free(temp_buf);
        OG_THROW_ERROR(ERR_SYSTEM_CALL, ret);
        return OG_ERROR;
    }

    g_mes.mes_ctx.channels = (mes_channel_t **)temp_buf;
    temp_buf += (sizeof(mes_channel_t *) * OG_MAX_INSTANCES);
    for (i = 0; i < OG_MAX_INSTANCES; i++) {
        g_mes.mes_ctx.channels[i] = (mes_channel_t *)temp_buf;
        temp_buf += sizeof(mes_channel_t) * g_mes.profile.channel_num;
    }

    // init channel
    for (i = 0; i < OG_MAX_INSTANCES; i++) {
        for (j = 0; j < g_mes.profile.channel_num; j++) {
            channel = &g_mes.mes_ctx.channels[i][j];
            cm_init_thread_lock(&channel->lock);
            cm_init_thread_lock(&channel->recv_pipe_lock);
            init_msgqueue(&channel->msg_queue);
        }
    }

    return OG_SUCCESS;
}

static void mes_free_channels(void)
{
    if (g_mes.mes_ctx.channels != NULL) {
        free(g_mes.mes_ctx.channels);
        g_mes.mes_ctx.channels = NULL;
    }
}

static status_t mes_init_channels(void)
{
    // alloc channel
    if (mes_alloc_channels() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("mes_alloc_channels failed.");
        return OG_ERROR;
    }

    // init msgqueue
    init_msgqueue(&g_mes.mq_ctx.local_queue);

    return OG_SUCCESS;
}

static void mes_stop_channels(void)
{
    uint32 i;
    if (g_mes.profile.channel_num == 0) {
        OG_LOG_RUN_ERR("channel_num %u is invalid", g_mes.profile.channel_num);
        return;
    }
    for (i = 0; i < g_mes.profile.inst_count; i++) {
        mes_tcp_disconnect(i);
    }
}

static void mes_destroy_channels(void)
{
    mes_stop_channels();
    mes_free_channels();
}

// listener
static status_t mes_init_pipe(cs_pipe_t *pipe)
{
    link_ready_ack_t ack;
    uint32 proto_code = 0;
    int32 size;

    if (cs_read_bytes(pipe, (char *)&proto_code, sizeof(proto_code), &size) != OG_SUCCESS) {
        cs_disconnect(pipe);
        OG_LOG_RUN_ERR("[mes]:cs_read_bytes failed.");
        return OG_ERROR;
    }

    if (sizeof(proto_code) != size || proto_code != OG_PROTO_CODE) {
        OG_THROW_ERROR(ERR_INVALID_PROTOCOL);
        return OG_ERROR;
    }

    ack.endian = (IS_BIG_ENDIAN ? (uint8)1 : (uint8)0);
    ack.handshake_version = CS_LOCAL_VERSION;
    ack.flags = 0;

    if (cs_send_bytes(pipe, (char *)&ack, sizeof(link_ready_ack_t)) != OG_SUCCESS) {
        cs_disconnect(pipe);
        OG_LOG_RUN_ERR("[mes]:cs_read_bytes failed.");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t mes_read_message(cs_pipe_t *pipe, mes_message_t *msg)
{
    char *buf;

    if (cs_read_fixed_size(pipe, msg->buffer, sizeof(mes_message_head_t)) != OG_SUCCESS) {
        cs_disconnect(pipe);
        OG_LOG_RUN_ERR("mes read message head failed.");
        return OG_ERROR;
    }

    if (mes_check_msg_head(msg->head) != OG_SUCCESS) {
        OG_THROW_ERROR_EX(ERR_MES_ILEGAL_MESSAGE, "message length %u, cmd=%u, rsn=%u, src_inst=%u, dst_inst=%u,"
            " src_sid=%u, dst_sid=%u.", msg->head->size, msg->head->cmd, msg->head->rsn, msg->head->src_inst,
            msg->head->dst_inst, msg->head->src_sid, msg->head->dst_sid);
        return OG_ERROR;
    }

    buf = msg->buffer + sizeof(mes_message_head_t);
    if (cs_read_fixed_size(pipe, buf, msg->head->size - sizeof(mes_message_head_t)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("mes read message body failed.");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t mes_ssl_inner_accept(cs_pipe_t *pipe)
{
    mes_message_t msg;
    bool32 ready;
    mes_channel_t *channel;

    status_t err = cs_ssl_accept(g_mes.mes_ctx.recv_ctx, pipe);
    if (err == OG_ERROR) {
        OG_LOG_RUN_ERR("[mes] ssl accept failed.");
        return OG_ERROR;
    }

    char *msg_buf = (char *)malloc(MES_512K_MESSAGE_BUFFER_SIZE);
    if (msg_buf == NULL) {
        OG_LOG_RUN_ERR("[mes] malloc failed.");
        return OG_ERROR;
    }
    MES_MESSAGE_ATTACH(&msg, msg_buf);

    if (cs_wait(pipe, CS_WAIT_FOR_READ, OG_CONNECT_TIMEOUT, &ready) != OG_SUCCESS) {
        cm_free(msg_buf);
        OG_LOG_RUN_ERR("[mes]: wait failed.");
        return OG_ERROR;
    }

    if (mes_read_message(pipe, &msg) != OG_SUCCESS) {
        cm_free(msg_buf);
        OG_LOG_RUN_ERR("[mes]: read message failed.");
        return OG_ERROR;
    }

    if (mes_tcp_try_handle_ctrl_message(pipe, &msg)) {
        cm_free(msg_buf);
        return OG_SUCCESS;
    }

    if (msg.head->cmd != (uint8)MES_CMD_CONNECT) {
        OG_THROW_ERROR_EX(ERR_MES_INVALID_CMD, "when building connection type %u", msg.head->cmd);
        cm_free(msg_buf);
        return OG_ERROR;
    }
    if (msg.head->src_sid >= g_mes.profile.channel_num) {
        OG_THROW_ERROR_EX(ERR_MES_ILEGAL_MESSAGE, "when building connection src_sid invalid %u", msg.head->src_sid);
        cm_free(msg_buf);
        return OG_ERROR;
    }

    channel = &g_mes.mes_ctx.channels[msg.head->src_inst][msg.head->src_sid];
    cm_thread_lock(&channel->recv_pipe_lock);
    mes_close_recv_pipe(channel);
    cm_thread_lock(&channel->lock);

    channel->recv_pipe = *pipe;
    channel->recv_pipe_active = OG_TRUE;

    cm_thread_unlock(&channel->lock);
    cm_thread_unlock(&channel->recv_pipe_lock);
    CM_MFENCE;

    OG_LOG_RUN_INF("[mes] mes_accept: channel id %u receive ok,"
        "send pipe socket %d closed state %d, recv pipe socket %d closed state %d",
        channel->id, channel->send_pipe.link.ssl.tcp.sock, channel->send_pipe.link.ssl.tcp.closed,
        channel->recv_pipe.link.ssl.tcp.sock, channel->recv_pipe.link.ssl.tcp.closed);

    cm_free(msg_buf);
    return OG_SUCCESS;
}

static status_t mes_accept(cs_pipe_t *pipe)
{
    mes_message_t msg;
    bool32 ready;
    mes_channel_t *channel;

    if (mes_init_pipe(pipe) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[mes]: init pipe failed.");
        return OG_ERROR;
    }

    char *msg_buf = (char *)malloc(MES_512K_MESSAGE_BUFFER_SIZE);
    if (msg_buf == NULL) {
        OG_LOG_RUN_ERR("[mes] malloc failed.");
        return OG_ERROR;
    }
    MES_MESSAGE_ATTACH(&msg, msg_buf);

    if (cs_wait(pipe, CS_WAIT_FOR_READ, OG_CONNECT_TIMEOUT, &ready) != OG_SUCCESS) {
        cm_free(msg_buf);
        OG_LOG_RUN_ERR("[mes]: wait failed.");
        return OG_ERROR;
    }

    if (mes_read_message(pipe, &msg) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[mes]: read message failed.");
        cm_free(msg_buf);
        return OG_ERROR;
    }

    if (mes_tcp_try_handle_ctrl_message(pipe, &msg)) {
        cm_free(msg_buf);
        return OG_SUCCESS;
    }

    if (msg.head->cmd != (uint8)MES_CMD_CONNECT) {
        OG_THROW_ERROR_EX(ERR_MES_INVALID_CMD, "when building connection type %u", msg.head->cmd);
        cm_free(msg_buf);
        return OG_ERROR;
    }
    if (msg.head->src_sid >= g_mes.profile.channel_num) {
        OG_THROW_ERROR_EX(ERR_MES_ILEGAL_MESSAGE, "when building connection src_sid invalid %u", msg.head->src_sid);
        cm_free(msg_buf);
        return OG_ERROR;
    }

    channel = &g_mes.mes_ctx.channels[msg.head->src_inst][msg.head->src_sid];
    cm_thread_lock(&channel->recv_pipe_lock);
    mes_close_recv_pipe(channel);
    cm_thread_lock(&channel->lock);
    channel->recv_pipe = *pipe;
    channel->recv_pipe_active = OG_TRUE;
    cm_thread_unlock(&channel->lock);
    cm_thread_unlock(&channel->recv_pipe_lock);
    CM_MFENCE;

    OG_LOG_RUN_INF("[mes] mes_accept: channel id %u receive ok,"
        "send pipe socket %d closed state %d, recv pipe socket %d closed state %d",
        channel->id, channel->send_pipe.link.tcp.sock, channel->send_pipe.link.tcp.closed,
        channel->recv_pipe.link.tcp.sock, channel->recv_pipe.link.tcp.closed);

    cm_free(msg_buf);
    return OG_SUCCESS;
}

static status_t mes_tcp_accept(tcp_lsnr_t *lsnr, cs_pipe_t *pipe)
{
    return mes_accept(pipe);
}

static status_t mes_ssl_accept(tcp_lsnr_t *lsnr, cs_pipe_t *pipe)
{
    return mes_ssl_inner_accept(pipe);
}

static status_t mes_start_lsnr(void)
{
    char *lsnr_host = MES_HOST_NAME(g_mes.profile.inst_id);
    errno_t ret = strncpy_s(g_mes.mes_ctx.lsnr.tcp.host[0], CM_MAX_IP_LEN, lsnr_host, CM_MAX_IP_LEN);
    MEMS_RETURN_IFERR(ret);
    g_mes.mes_ctx.lsnr.tcp.port = g_mes.profile.inst_arr[g_mes.profile.inst_id].port;
    g_mes.mes_ctx.lsnr.tcp.type = LSNR_TYPE_MES;

    if (!g_mes.profile.use_ssl) {
        if (cs_start_tcp_lsnr(&(g_mes.mes_ctx.lsnr.tcp), mes_tcp_accept, OG_FALSE) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[mes]:Start tcp lsnr failed.");
            return OG_ERROR;
        }
    } else {
        if (cs_start_ssl_lsnr(&(g_mes.mes_ctx.lsnr.tcp), mes_ssl_accept, OG_FALSE) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[mes]:Start ssl lsnr failed.");
            return OG_ERROR;
        }
    }

    printf("MES: LSNR %s:%hu\n", lsnr_host, g_mes.mes_ctx.lsnr.tcp.port);
    OG_LOG_RUN_INF("[mes] MES LSNR %s:%u\n", lsnr_host, g_mes.mes_ctx.lsnr.tcp.port);

    return OG_SUCCESS;
}

static void mes_stop_lsnr(void)
{
    errno_t ret;

    cs_stop_tcp_lsnr(&(g_mes.mes_ctx.lsnr.tcp));
    ret = memset_sp(g_mes.mes_ctx.lsnr.tcp.host[0], CM_MAX_IP_LEN, 0, CM_MAX_IP_LEN);
    MEMS_RETVOID_IFERR(ret);
}

static status_t mes_ssl_decode_key_pwd(char *enc_data, uint16 enc_len, char *plain_data, int16 plain_len)
{
    /* encode key password with base64 and decode here, use other encode alg if you need */
    if (EVP_DecodeBlock((uchar *)plain_data, (uchar *)enc_data, enc_len) == OG_ERROR) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t mes_init_ssl(void)
{
    ssl_ctx_t *ssl_ctx = NULL;
    if (g_mes.profile.use_ssl) {
        ssl_config_t ssl_config = {0};
        ssl_auth_file_t *auth_file = mes_get_ssl_auth_file();
        ssl_config.ca_file = auth_file->ca_file;
        ssl_config.cert_file = auth_file->cert_file;
        ssl_config.key_file = auth_file->key_file;
        ssl_config.crl_file = auth_file->crl_file;
        ssl_config.verify_peer = g_mes.profile.ssl_verify_peer;
        char plain_pwd[OG_PASSWD_MAX_LEN] = {0};
        char *enc_pwd = mes_get_ssl_auth_file()->key_pwd;
        if (!CM_IS_EMPTY_STR(enc_pwd)) {
            OG_RETURN_IFERR(mes_ssl_decode_key_pwd(enc_pwd, strlen(enc_pwd), plain_pwd, sizeof(OG_PASSWD_MAX_LEN)));
            ssl_config.key_password = plain_pwd;
        }


        ssl_ctx = cs_ssl_create_acceptor_fd(&ssl_config);
        if (ssl_ctx == NULL) {
            OG_LOG_RUN_ERR("mes init ssl server ogx failed.");
            return OG_ERROR;
        }
        g_mes.mes_ctx.recv_ctx = ssl_ctx;
        OG_LOG_RUN_INF("mes init ssl server ogx success.");
    }
    return OG_SUCCESS;
}

// init
status_t mes_init_tcp(void)
{
    if (mes_init_message_pool() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("mes_init_message_pool failed.");
        return OG_ERROR;
    }

    if (mes_init_channels() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("mes_init_channels failed.");
        return OG_ERROR;
    }

    if (mes_init_ssl() != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (mes_start_lsnr() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("mes_start_lsnr failed.");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

void mes_destroy_tcp(void)
{
    // stop listen
    mes_stop_lsnr();

    // destroy channels
    mes_destroy_channels();

    mes_destory_message_pool();

    // free ssl ogx
    if (g_mes.profile.use_ssl) {
        cs_ssl_free_context(g_mes.mes_ctx.recv_ctx);
    }

    return;
}

static status_t mes_ssl_parse_url(const char *url, char *path, uint16 *port)
{
    text_t text;
    text_t part1;
    text_t part2;
    cm_str2text((char *)url, &text);
    (void)cm_split_rtext(&text, ':', '\0', &part1, &part2);
    OG_RETURN_IFERR(cm_text2str(&part1, path, OG_FILE_NAME_BUFFER_SIZE));
    if (!cm_is_short(&part2)) {
        OG_THROW_ERROR(ERR_CLT_INVALID_ATTR, "URL", url);
        return OG_ERROR;
    }

    if (cm_text2uint16(&part2, port) != OG_SUCCESS) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

/*
 * MES outbound handshake must not hold channel->lock: cs_connect() can block
 * for OG_CONNECT_TIMEOUT waiting for the peer listener's ack, while the peer
 * listener's mes_accept() installs recv_pipe under the same channel->lock.
 * Two nodes connecting to each other at the same time can otherwise block
 * both single-threaded listeners on channel->lock until the 60s timeout.
 * Build the new connection locally and publish it only after the handshake.
 */
static void mes_init_send_pipe(cs_pipe_t *pipe)
{
    errno_t rc_memzero = memset_s(pipe, sizeof(*pipe), 0, sizeof(*pipe));
    MEMS_RETVOID_IFERR(rc_memzero);
    pipe->connect_timeout = OG_CONNECT_TIMEOUT;
    pipe->l_onoff = 1;
    pipe->l_linger = 1;
}

static bool32 mes_install_send_pipe(mes_channel_t *channel, const cs_pipe_t *pipe)
{
    cm_thread_lock(&channel->lock);
    if (channel->send_pipe_active || channel->thread.closed || channel->is_disconnct) {
        cm_thread_unlock(&channel->lock);
        return OG_FALSE;
    }
    channel->send_pipe = *pipe;
    channel->send_pipe_active = OG_TRUE;
    cm_thread_unlock(&channel->lock);
    return OG_TRUE;
}

static void mes_ssl_try_connect(mes_channel_t *channel)
{
    char peer_url[MES_URL_BUFFER_SIZE];
    char *remote_host = MES_HOST_NAME(MES_INSTANCE_ID(channel->id));
    mes_message_head_t head = { 0 };
    cs_pipe_t conn_pipe;

    int32 ret = snprintf_s(peer_url, MES_URL_BUFFER_SIZE, MES_URL_BUFFER_SIZE, "%s:%u", remote_host,
        g_mes.profile.inst_arr[MES_INSTANCE_ID(channel->id)].port);
    if (ret < 0) {
        MES_LOGGING(MES_LOGGING_CONNECT, "snprintf_s error %d", ret);
        return;
    }

    char url_path[OG_FILE_NAME_BUFFER_SIZE];
    uint16 url_port;
    OG_RETVOID_IFERR(mes_ssl_parse_url((const char *)&peer_url[0], url_path, &url_port));

    mes_init_send_pipe(&conn_pipe);
    ssl_link_t *link = &conn_pipe.link.ssl;
    socket_attr_t sock_attr = {.connect_timeout = conn_pipe.connect_timeout,
        .l_onoff = conn_pipe.l_onoff, .l_linger = conn_pipe.l_linger };

    /* create socket */
    if (cs_tcp_connect(url_path, url_port, &link->tcp, NULL, &sock_attr) != OG_SUCCESS) {
        MES_LOGGING(MES_LOGGING_CONNECT, "can't establish an connection to %s, channel id %u", peer_url, channel->id);
        return;
    }

    status_t err = cs_ssl_connect(channel->send_ctx, &conn_pipe);
    if (err == OG_ERROR) {
        OG_LOG_RUN_ERR("[mes] ssl connect failed, channel id %u", channel->id);
        cs_tcp_disconnect(&link->tcp);
        return;
    }

    /* send connect info */
    head.cmd = MES_CMD_CONNECT;
    head.src_inst = g_mes.profile.inst_id;
    head.src_sid = MES_CHANNEL_ID(channel->id);  // use sid represent channel id.
    head.size = sizeof(mes_message_head_t);

    if (cs_send_bytes(&conn_pipe, (char *)&head, sizeof(mes_message_head_t)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[mes] cs_send_bytes failed. peer %s channel id %u, send pipe socket %d closed %d, recv pipe socket %d closed %d",
            peer_url, channel->id, conn_pipe.link.ssl.tcp.sock, conn_pipe.link.ssl.tcp.closed,
            channel->recv_pipe.link.ssl.tcp.sock, channel->recv_pipe.link.ssl.tcp.closed);
        cs_disconnect(&conn_pipe);
        return;
    }

    if (!mes_install_send_pipe(channel, &conn_pipe)) {
        cs_disconnect(&conn_pipe);
        return;
    }

    printf("mes connect to channel peer %s, success\n", peer_url);
    OG_LOG_RUN_INF("[mes] connect to channel peer %s, success. channel id %u, send pipe socket %d closed %d, recv pipe socket %d closed %d",
        peer_url, channel->id, channel->send_pipe.link.ssl.tcp.sock, channel->send_pipe.link.ssl.tcp.closed,
        channel->recv_pipe.link.ssl.tcp.sock, channel->recv_pipe.link.ssl.tcp.closed);
}

// connect
static void mes_tcp_try_connect(mes_channel_t *channel)
{
    int32 ret;
    char peer_url[MES_URL_BUFFER_SIZE];
    char *remote_host = MES_HOST_NAME(MES_INSTANCE_ID(channel->id));
    mes_message_head_t head = { 0 };
    cs_pipe_t conn_pipe;

    ret = snprintf_s(peer_url, MES_URL_BUFFER_SIZE, MES_URL_BUFFER_SIZE, "%s:%u", remote_host,
                     g_mes.profile.inst_arr[MES_INSTANCE_ID(channel->id)].port);
    if (ret < 0) {
        MES_LOGGING(MES_LOGGING_CONNECT, "snprintf_s error %d", ret);
        return;
    }

    mes_init_send_pipe(&conn_pipe);
    if (cs_connect((const char *)&peer_url[0], &conn_pipe, NULL, NULL, NULL) != OG_SUCCESS) {
        MES_LOGGING(MES_LOGGING_CONNECT, "can't establish an connection to %s, channel id %u", peer_url, channel->id);
        return;
    }

    head.cmd = MES_CMD_CONNECT;
    head.src_inst = g_mes.profile.inst_id;
    head.src_sid = MES_CHANNEL_ID(channel->id);  // use sid represent channel id.
    head.size = sizeof(mes_message_head_t);

    if (cs_send_bytes(&conn_pipe, (char *)&head, sizeof(mes_message_head_t)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("cs_send_bytes failed. peer %s channel id %u,"
            "send pipe socket %d closed %d, recv pipe socket %d closed %d",
            peer_url, channel->id, conn_pipe.link.tcp.sock, conn_pipe.link.tcp.closed,
            channel->recv_pipe.link.tcp.sock, channel->recv_pipe.link.tcp.closed);
        cs_disconnect(&conn_pipe);
        return;
    }

    if (!mes_install_send_pipe(channel, &conn_pipe)) {
        cs_disconnect(&conn_pipe);
        return;
    }

    printf("mes connect to channel peer %s, success\n", peer_url);
    OG_LOG_RUN_INF("[mes] connect to channel peer %s, success. channel id %u,"
        "send pipe socket %d closed %d, recv pipe socket %d closed %d",
        peer_url, channel->id, channel->send_pipe.link.tcp.sock, channel->send_pipe.link.tcp.closed,
        channel->recv_pipe.link.tcp.sock, channel->recv_pipe.link.tcp.closed);
}

static status_t mes_read_message_head(mes_channel_t *channel, mes_message_head_t *head)
{
    cs_pipe_t *pipe = &channel->recv_pipe;
    if (cs_read_fixed_size(pipe, (char *)head, sizeof(mes_message_head_t)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("mes read message head failed and disconnect. pipe socket %d closed %d",
            pipe->link.tcp.sock, pipe->link.tcp.closed);
        mes_close_recv_pipe(channel);
        return OG_ERROR;
    }

    MES_LOG_HEAD_AND_PIPE(head, pipe);  // check whether the message read by the TCP is correct.

    if (mes_check_msg_head(head) != OG_SUCCESS) {
        OG_THROW_ERROR_EX(ERR_MES_ILEGAL_MESSAGE, "message length %u excced, cmd=%u, rsn=%u,"
            "channel id %u, src_inst=%u, dst_inst=%u, src_sid=%u, dst_sid=%u, pipe socket %d, closed %d.",
            head->size, channel->id, head->cmd, head->rsn, head->src_inst, head->dst_inst, head->src_sid,
            head->dst_sid, pipe->link.tcp.sock, pipe->link.tcp.closed);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

// recive
static EXTER_ATTACK void mes_process_event(mes_channel_t *channel)
{
    mes_message_t msg;
    uint64 stat_time = 0;
    mes_message_head_t head;

    mes_get_consume_time_start(&stat_time);

    if (mes_read_message_head(channel, &head) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[mes]mes_read_message head failed. channel id %u,"
            "send pipe socket %d closed %d, recv pipe socket %d closed %d",
            channel->id, channel->send_pipe.link.tcp.sock, channel->send_pipe.link.tcp.closed,
            channel->recv_pipe.link.tcp.sock, channel->recv_pipe.link.tcp.closed);
        return;
    }

    mes_get_message_buf(&msg, &head);

    errno_t ret = memcpy_s(msg.buffer, sizeof(mes_message_head_t), &head, sizeof(mes_message_head_t));
    MEMS_RETVOID_IFERR(ret);

    if (cs_read_fixed_size(&channel->recv_pipe, msg.buffer + sizeof(mes_message_head_t),
                           msg.head->size - sizeof(mes_message_head_t)) != OG_SUCCESS) {
        mes_release_message_buf(msg.buffer);
        OG_LOG_RUN_ERR("mes read message body failed. channel id %u,"
            "send pipe socket %d closed %d, recv pipe socket %d closed %d",
            channel->id, channel->send_pipe.link.tcp.sock, channel->send_pipe.link.tcp.closed,
            channel->recv_pipe.link.tcp.sock, channel->recv_pipe.link.tcp.closed);
        return;
    }

    mes_consume_with_time(msg.head->cmd, MES_TIME_READ_MES, stat_time);

    cm_atomic_inc(&(channel->recv_count));

    if (g_mes.crc_check_switch) {
        if (mes_message_vertify_cks(&msg) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[mes] check cks failed, cmd=%u, rsn=%u, src_inst=%u, dst_inst=%u", msg.head->cmd,
                msg.head->rsn, msg.head->src_inst, msg.head->dst_sid);
            return;
        }
    }

    mes_process_message(&channel->msg_queue, MES_CHANNEL_ID(channel->id), &msg, stat_time);
    return;
}

static void mes_channel_entry(thread_t *thread)
{
    bool32 ready = OG_FALSE;
    mes_channel_t *channel = (mes_channel_t *)thread->argument;

    OG_LOG_RUN_INF("mes_channel_entry: channel id %u.", channel->id);

    cm_set_thread_name("mes_channel_entry");

    while (!thread->closed) {
        if (!channel->send_pipe_active) {
            cs_tcp_set_connect_cancel(&thread->closed);
            if (!g_mes.profile.use_ssl) {
                mes_tcp_try_connect(channel);
            } else {
                mes_ssl_try_connect(channel);
            }
            cs_tcp_set_connect_cancel(NULL);
        }

        cm_thread_lock(&channel->recv_pipe_lock);
        if (!channel->recv_pipe_active) {
            cm_thread_unlock(&channel->recv_pipe_lock);
            cm_sleep(MES_CHANNEL_TIMEOUT);
            continue;
        }

        if (cs_wait(&channel->recv_pipe, CS_WAIT_FOR_READ, MES_CHANNEL_TIMEOUT, &ready) != OG_SUCCESS) {
            MES_LOGGING(MES_LOGGING_RECV, "channel id %u recv pipe closed,"
                "send pipe socket %d closed %d, recv pipe socket %d closed %d",
                channel->id, channel->send_pipe.link.tcp.sock, channel->send_pipe.link.tcp.closed,
                channel->recv_pipe.link.tcp.sock, channel->recv_pipe.link.tcp.closed);
            mes_close_recv_pipe(channel);
            cm_thread_unlock(&channel->recv_pipe_lock);
            continue;
        }

        if (!ready) {
            cm_thread_unlock(&channel->recv_pipe_lock);
            continue;
        }

        mes_process_event(channel);
        cm_thread_unlock(&channel->recv_pipe_lock);
    }
    if (!channel->sync_stop) {
        mes_close_channel(channel);
        channel->is_disconnct = OG_FALSE;
    }
    OG_LOG_RUN_WAR("[mes] channel entry thread exit, channel id: %u", channel->id);
}

// connect interface
status_t mes_tcp_connect(uint32 inst_id)
{
    uint32 i;
    mes_channel_t *channel;

    ssl_config_t ssl_config = {0};
    if (g_mes.profile.use_ssl) {
        ssl_auth_file_t *auth_file = mes_get_ssl_auth_file();
        ssl_config.ca_file = auth_file->ca_file;
        ssl_config.cert_file = auth_file->cert_file;
        ssl_config.key_file = auth_file->key_file;
        ssl_config.crl_file = auth_file->crl_file;
        ssl_config.verify_peer = g_mes.profile.ssl_verify_peer;
        char plain_pwd[OG_PASSWD_MAX_LEN] = { 0 };
        char *enc_pwd = mes_get_ssl_auth_file()->key_pwd;
        if (!CM_IS_EMPTY_STR(enc_pwd)) {
            OG_RETURN_IFERR(mes_ssl_decode_key_pwd(enc_pwd, strlen(enc_pwd), plain_pwd, sizeof(OG_PASSWD_MAX_LEN)));
            ssl_config.key_password = plain_pwd;
        }
    }

    for (i = 0; i < g_mes.profile.channel_num; i++) {
        channel = &g_mes.mes_ctx.channels[inst_id][i];
        channel->id = (inst_id << 8) | i;

        if (g_mes.profile.use_ssl) {
            channel->send_ctx = cs_ssl_create_connector_fd(&ssl_config);
            if (channel->send_ctx == NULL) {
                OG_LOG_RUN_ERR("[mes] init ssl clinet ogx failed.");
                return OG_ERROR;
            }
            OG_LOG_RUN_INF("mes init channel %d ssl send ogx success", channel->id);
        }

        if (cm_create_thread(mes_channel_entry, 0, (void *)channel, &channel->thread) != OG_SUCCESS) {
            OG_THROW_ERROR_EX(ERR_MES_INIT_FAIL, "create thread channel entry failed, node id %u channel id %u",
                              inst_id, i);
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

void mes_tcp_disconnect(uint32 inst_id)
{
    uint32 i;
    mes_channel_t *channel;

    for (i = 0; i < g_mes.profile.channel_num; i++) {
        channel = &g_mes.mes_ctx.channels[inst_id][i];
        channel->sync_stop = OG_TRUE;
        cm_close_thread(&channel->thread);
        mes_close_channel(channel);
        if (g_mes.profile.use_ssl) {
            cs_ssl_free_context(channel->send_ctx);
        }
        OG_LOG_RUN_INF("mes disconnect finish");
    }
}

void mes_tcp_disconnect_async(uint32 inst_id)
{
    uint32 i;
    mes_channel_t *channel = NULL;

    OG_LOG_RUN_INF("mes disconnect async start");
    for (i = 0; i < g_mes.profile.channel_num; i++) {
        channel = &g_mes.mes_ctx.channels[inst_id][i];
        channel->sync_stop = OG_FALSE;
        channel->is_disconnct = OG_TRUE;
        cm_close_thread_nowait(&channel->thread);
    }

    for (i = 0; i < g_mes.profile.channel_num; i++) {
        channel = &g_mes.mes_ctx.channels[inst_id][i];
        while ((channel->is_disconnct == OG_TRUE) && (channel->is_send_msg == OG_TRUE)) {
            cm_sleep(1);
        }
    }
    OG_LOG_RUN_INF("mes disconnect async finish");
}

static bool32 mes_check_dst_alive(uint32_t inst_id)
{
    bool32 is_alive = rc_get_check_inst_alive(inst_id);
    OG_LOG_RUN_INF("mes check dest alive :inst %u is alive %u", inst_id, is_alive);
    return is_alive;
}

// send
status_t mes_tcp_send_data(const void *msg_data)
{
    uint64 stat_time = 0;
    mes_message_head_t *head = (mes_message_head_t *)msg_data;
    mes_channel_t *channel = &g_mes.mes_ctx.channels[head->dst_inst][MES_SESSION_TO_CHANNEL_ID(head->src_sid)];

    cm_thread_lock(&channel->lock);
    channel->is_send_msg = OG_TRUE;
    if (channel->is_disconnct == OG_TRUE) {
        channel->is_send_msg = OG_FALSE;
        cm_thread_unlock(&channel->lock);
        OG_LOG_RUN_WAR("[mes]channle(%u) from %u to %u will be closed, cmd=%u, rsn=%u, src_sid=%u, dst_sid=%u",
            channel->id, head->src_inst, head->dst_inst, head->cmd, head->rsn, head->src_sid, head->dst_sid);
        return OG_ERROR;
    }

    if (!channel->send_pipe_active) {
        channel->is_send_msg = OG_FALSE;
        cm_thread_unlock(&channel->lock);
        MES_LOGGING(MES_LOGGING_SEND, "send pipe from %u to %u is not ready,"
            "cmd=%u, rsn=%u, src_sid=%u, dst_sid=%u",
            head->src_inst, head->dst_inst, head->cmd, head->rsn,
            head->src_sid, head->dst_sid);
        return OG_ERROR;
    }

    mes_get_consume_time_start(&stat_time);
    if (cs_send_fixed_size(&channel->send_pipe, (char *)msg_data, head->size, head->dst_inst, mes_check_dst_alive) !=
        OG_SUCCESS) {
        channel->is_send_msg = OG_FALSE;
        cm_thread_unlock(&channel->lock);
        mes_close_send_pipe(channel);
        MES_LOGGING(MES_LOGGING_SEND, "cs send fixed size from %u to %u failed, cmd=%u, rsn=%u, src_sid=%u, dst_sid=%u",
                    head->src_inst, head->dst_inst, head->cmd, head->rsn, head->src_sid, head->dst_sid);
        return OG_ERROR;
    }

    MES_LOG_HEAD_AND_PIPE(head, &channel->send_pipe);

    channel->is_send_msg = OG_FALSE;
    mes_consume_with_time(head->cmd, MES_TIME_SEND_IO, stat_time);

    cm_thread_unlock(&channel->lock);

    cm_atomic_inc(&(channel->send_count));

    return OG_SUCCESS;
}

// cms send
status_t mes_cms_tcp_send_data(const void *msg_data)
{
    uint64 stat_time = 0;
    mes_message_head_t *head = (mes_message_head_t *)msg_data;
    mes_channel_t *channel = &g_mes.mes_ctx.channels[head->dst_inst][MES_SESSION_TO_CHANNEL_ID(head->src_sid)];

    cm_thread_lock(&channel->lock);
    channel->is_send_msg = OG_TRUE;
    if (channel->is_disconnct == OG_TRUE) {
        channel->is_send_msg = OG_FALSE;
        cm_thread_unlock(&channel->lock);
        OG_LOG_RUN_WAR("[mes]channle(%u) from %u to %u will be closed, cmd=%u, rsn=%u, src_sid=%u, dst_sid=%u",
            channel->id, head->src_inst, head->dst_inst, head->cmd, head->rsn, head->src_sid, head->dst_sid);
        return OG_ERROR;
    }

    if (!channel->send_pipe_active) {
        channel->is_send_msg = OG_FALSE;
        cm_thread_unlock(&channel->lock);
        MES_LOGGING(MES_LOGGING_SEND, "send pipe from %u to %u is not ready,"
            "cmd=%u, rsn=%u, src_sid=%u, dst_sid=%u",
            head->src_inst, head->dst_inst, head->cmd, head->rsn,
            head->src_sid, head->dst_sid);
        return OG_ERROR;
    }

    mes_get_consume_time_start(&stat_time);
    if (cs_send_fixed_size(&channel->send_pipe, (char *)msg_data, head->size, head->dst_inst, NULL) !=
        OG_SUCCESS) {
        channel->is_send_msg = OG_FALSE;
        cm_thread_unlock(&channel->lock);
        mes_close_send_pipe(channel);
        MES_LOGGING(MES_LOGGING_SEND, "cs send fixed size from %u to %u failed, cmd=%u, rsn=%u, src_sid=%u, dst_sid=%u",
                    head->src_inst, head->dst_inst, head->cmd, head->rsn, head->src_sid, head->dst_sid);
        return OG_ERROR;
    }

    MES_LOG_HEAD_AND_PIPE(head, &channel->send_pipe);

    channel->is_send_msg = OG_FALSE;
    mes_consume_with_time(head->cmd, MES_TIME_SEND_IO, stat_time);

    cm_thread_unlock(&channel->lock);

    cm_atomic_inc(&(channel->send_count));

    return OG_SUCCESS;
}

status_t mes_tcp_send_bufflist(mes_bufflist_t *buff_list)
{
    uint64 stat_time = 0;
    mes_message_head_t *head = (mes_message_head_t *)(buff_list->buffers[0].buf);
    mes_channel_t *channel = &g_mes.mes_ctx.channels[head->dst_inst][MES_SESSION_TO_CHANNEL_ID(head->src_sid)];

    cm_thread_lock(&channel->lock);
    channel->is_send_msg = OG_TRUE;
    if (channel->is_disconnct == OG_TRUE) {
        channel->is_send_msg = OG_FALSE;
        cm_thread_unlock(&channel->lock);
        OG_LOG_RUN_WAR("[mes]channle(%u) from %u to %u will be closed, cmd=%u, rsn=%u, src_sid=%u, dst_sid=%u",
            channel->id, head->src_inst, head->dst_inst, head->cmd, head->rsn, head->src_sid, head->dst_sid);
        return OG_ERROR;
    }

    if (!channel->send_pipe_active) {
        channel->is_send_msg = OG_FALSE;
        cm_thread_unlock(&channel->lock);
        MES_LOGGING(MES_LOGGING_SEND, "send pipe from %u to %u is not ready, cmd=%u, rsn=%u, src_sid=%u, dst_sid=%u",
                    head->src_inst, head->dst_inst, head->cmd, head->rsn, head->src_sid, head->dst_sid);
        return OG_ERROR;
    }

    mes_get_consume_time_start(&stat_time);
    for (int i = 0; i < buff_list->cnt; i++) {
        if (cs_send_fixed_size(&channel->send_pipe, buff_list->buffers[i].buf, buff_list->buffers[i].len,
                               head->dst_inst, mes_check_dst_alive) != OG_SUCCESS) {
            channel->is_send_msg = OG_FALSE;
            cm_thread_unlock(&channel->lock);
            mes_close_send_pipe(channel);
            MES_LOGGING(MES_LOGGING_SEND,
                        "cs send fixed size from %u to %u failed, cmd=%u, rsn=%u, src_sid=%u, dst_sid=%u",
                        head->src_inst, head->dst_inst, head->cmd, head->rsn, head->src_sid, head->dst_sid);
            return OG_ERROR;
        }
    }

    channel->is_send_msg = OG_FALSE;
    mes_consume_with_time(head->cmd, MES_TIME_SEND_IO, stat_time);

    cm_thread_unlock(&channel->lock);

    cm_atomic_inc(&(channel->send_count));

    return OG_SUCCESS;
}

bool32 mes_tcp_connection_ready(uint32 inst_id)
{
    uint32 i;
    mes_channel_t *channel;

    for (i = 0; i < g_mes.profile.channel_num; i++) {
        channel = &g_mes.mes_ctx.channels[inst_id][i];
        if ((!channel->send_pipe_active) || (!channel->recv_pipe_active) ||
            (channel->send_pipe.link.tcp.closed) || (channel->recv_pipe.link.tcp.closed)) {
            return OG_FALSE;
        }
    }

    return OG_TRUE;
}

mes_channel_stat_t mes_tcp_get_channel_state(uint32 inst_id)
{
    if (mes_tcp_connection_ready(inst_id)) {
        return MES_CHANNEL_CONNECTED;
    }
    return MES_CHANNEL_UNCONNECTED;
}

bool32 mes_ssl_connection_ready(uint32 inst_id)
{
    uint32 i;
    mes_channel_t *channel;

    for (i = 0; i < g_mes.profile.channel_num; i++) {
        channel = &g_mes.mes_ctx.channels[inst_id][i];
        if ((!channel->send_pipe_active) || (!channel->recv_pipe_active) ||
            (channel->send_pipe.link.ssl.tcp.closed) || (channel->recv_pipe.link.ssl.tcp.closed)) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

status_t mes_tcp_send_scn_fallback_notify(uint32 dst_inst, uint64 seed_scn)
{
    char peer_url[MES_URL_BUFFER_SIZE];
    cs_pipe_t pipe;
    ssl_ctx_t *ssl_ctx = NULL;
    char send_buf[sizeof(mes_message_head_t) + sizeof(uint64)];
    mes_message_head_t *head = (mes_message_head_t *)send_buf;
    status_t status;
    int32 ret;
    errno_t err;

    if (dst_inst >= OG_MAX_INSTANCES || dst_inst == g_mes.profile.inst_id) {
        return OG_ERROR;
    }
    if (CM_IS_EMPTY_STR(g_mes.profile.inst_arr[dst_inst].ip) || g_mes.profile.inst_arr[dst_inst].port == 0) {
        OG_LOG_RUN_ERR("[mes] no valid ip/port for scn fallback notify to inst %u", dst_inst);
        return OG_ERROR;
    }

    ret = snprintf_s(peer_url, MES_URL_BUFFER_SIZE, MES_URL_BUFFER_SIZE, "%s:%u", MES_HOST_NAME(dst_inst),
        g_mes.profile.inst_arr[dst_inst].port);
    if (ret < 0) {
        return OG_ERROR;
    }

    err = memset_sp(&pipe, sizeof(pipe), 0, sizeof(pipe));
    MEMS_RETURN_IFERR(err);
    pipe.connect_timeout = OG_CONNECT_TIMEOUT;
    pipe.l_onoff = 1;
    pipe.l_linger = 1;

    if (g_mes.profile.use_ssl) {
        char url_path[OG_FILE_NAME_BUFFER_SIZE];
        uint16 url_port;
        socket_attr_t sock_attr = { .connect_timeout = pipe.connect_timeout,
            .l_onoff = pipe.l_onoff,
            .l_linger = pipe.l_linger };
        if (mes_ssl_parse_url((const char *)&peer_url[0], url_path, &url_port) != OG_SUCCESS) {
            return OG_ERROR;
        }
        if (cs_tcp_connect(url_path, url_port, &pipe.link.tcp, NULL, &sock_attr) != OG_SUCCESS) {
            MES_LOGGING(MES_LOGGING_CONNECT, "scn fallback notify connect to %s failed", peer_url);
            return OG_ERROR;
        }
    } else if (cs_connect(peer_url, &pipe, NULL, NULL, NULL) != OG_SUCCESS) {
        MES_LOGGING(MES_LOGGING_CONNECT, "scn fallback notify connect to %s failed", peer_url);
        return OG_ERROR;
    }

    if (g_mes.profile.use_ssl) {
        ssl_config_t ssl_config = { 0 };
        ssl_auth_file_t *auth_file = mes_get_ssl_auth_file();
        ssl_config.ca_file = auth_file->ca_file;
        ssl_config.cert_file = auth_file->cert_file;
        ssl_config.key_file = auth_file->key_file;
        ssl_config.crl_file = auth_file->crl_file;
        ssl_config.verify_peer = g_mes.profile.ssl_verify_peer;
        char plain_pwd[OG_PASSWD_MAX_LEN] = { 0 };
        char *enc_pwd = mes_get_ssl_auth_file()->key_pwd;
        if (!CM_IS_EMPTY_STR(enc_pwd)) {
            if (mes_ssl_decode_key_pwd(enc_pwd, strlen(enc_pwd), plain_pwd, OG_PASSWD_MAX_LEN) != OG_SUCCESS) {
                cs_disconnect(&pipe);
                return OG_ERROR;
            }
            ssl_config.key_password = plain_pwd;
        }
        ssl_ctx = cs_ssl_create_connector_fd(&ssl_config);
        if (ssl_ctx == NULL) {
            OG_LOG_RUN_ERR("[mes] create ssl connector for scn fallback notify failed");
            cs_disconnect(&pipe);
            return OG_ERROR;
        }
        if (cs_ssl_connect(ssl_ctx, &pipe) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[mes] ssl handshake for scn fallback notify to %s failed", peer_url);
            cs_ssl_free_context(ssl_ctx);
            cs_disconnect(&pipe);
            return OG_ERROR;
        }
    }

    err = memset_sp(send_buf, sizeof(send_buf), 0, sizeof(send_buf));
    if (err != EOK) {
        if (ssl_ctx != NULL) {
            cs_ssl_free_context(ssl_ctx);
        }
        cs_disconnect(&pipe);
        return OG_ERROR;
    }
    head->cmd = (uint8)MES_CMD_SHMEM_SCN_FALLBACK_NOTIFY;
    head->src_inst = (uint8)g_mes.profile.inst_id;
    head->dst_inst = (uint8)dst_inst;
    head->size = (uint32)sizeof(send_buf);
    *(uint64 *)(send_buf + sizeof(mes_message_head_t)) = seed_scn;

    status = cs_send_bytes(&pipe, send_buf, sizeof(send_buf));

    if (ssl_ctx != NULL) {
        cs_ssl_free_context(ssl_ctx);
    }
    cs_disconnect(&pipe);

    if (status != OG_SUCCESS) {
        MES_LOGGING(MES_LOGGING_CONNECT, "send scn fallback notify to %s failed", peer_url);
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[mes] scn fallback notify sent to inst %u seed=%llu (%s)", dst_inst, (unsigned long long)seed_scn,
        peer_url);
    return OG_SUCCESS;
}
