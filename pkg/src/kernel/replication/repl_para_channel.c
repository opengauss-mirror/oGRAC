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
#include "zstd.h"
#include "lz4.h"
#ifndef WIN32
#include "cm_futex.h"
#include <poll.h>
#include <sys/ioctl.h>
#endif

#define PARA_REPL_POLL_MS 10
#define PARA_REPL_REUSE_PROBE_US (100 * MICROSECS_PER_MILLISEC)
#define PARA_REPL_HEARTBEAT_US MICROSECS_PER_SECOND
/* Bound outstanding DATA descriptors and bytes independently of lane count. */
#define PARA_REPL_SEND_WINDOW 8
#define PARA_REPL_SYNC_WINDOW 1
#define PARA_REPL_SEND_BYTES SIZE_M(8)
#define PARA_REPL_LAG_SAMPLES 64
/* A dying group and its replacement can coexist until the old agents exit. */
#define PARA_REPL_RECV_LIMIT (2 * OG_MAX_INSTANCES * CPU_SEG_MAX_NUM)

static status_t para_repl_wire_buffer(aligned_buf_t *buffer, uint32 *capacity, uint32 bytes)
{
    if (*capacity >= bytes) return OG_SUCCESS;
    cm_aligned_free(buffer);
    *capacity = 0;
    OG_RETURN_IFERR(cm_aligned_malloc(bytes, "parallel compressed payload", buffer));
    *capacity = bytes;
    return OG_SUCCESS;
}

static status_t para_repl_encode_payload(uint32 algorithm, para_repl_channel_req_t *request,
    const char *raw, aligned_buf_t *buffer, uint32 *capacity, const char **wire, uint32 *bytes)
{
    request->reserved = request->operation == PARA_REPL_REPAIR ? request->reserved : 0;
    *wire = raw;
    *bytes = request->operation == PARA_REPL_DATA ? request->range.bytes : 0;
    if (*bytes == 0 || algorithm == COMPRESS_NONE) return OG_SUCCESS;
    if (*bytes > PARA_REPL_MAX_PAYLOAD || (algorithm != COMPRESS_ZSTD && algorithm != COMPRESS_LZ4)) {
        return OG_ERROR;
    }
    uint32 bound = algorithm == COMPRESS_ZSTD ? (uint32)ZSTD_compressBound(*bytes) :
        (uint32)LZ4_compressBound((int)*bytes);
    OG_RETURN_IFERR(para_repl_wire_buffer(buffer, capacity, bound));
    size_t compressed;
    if (algorithm == COMPRESS_ZSTD) {
        compressed = ZSTD_compress(buffer->aligned_buf, *capacity, raw, *bytes, 1);
        if (ZSTD_isError(compressed)) {
            OG_LOG_RUN_ERR("[PARA REPL] failed to compress(zstd) redo payload");
            return OG_ERROR;
        }
    } else {
        compressed = (size_t)LZ4_compress_default(raw, buffer->aligned_buf, (int)*bytes, (int)*capacity);
        if (compressed == 0) {
            OG_LOG_RUN_ERR("[PARA REPL] failed to compress(lz4) redo payload");
            return OG_ERROR;
        }
    }
    if (compressed != 0 && compressed < *bytes) {
        request->reserved = algorithm;
        *wire = buffer->aligned_buf;
        *bytes = (uint32)compressed;
    }
    return OG_SUCCESS;
}

static bool32 para_repl_payload_valid(const para_repl_channel_req_t *request, uint32 wire_bytes)
{
    if (request->operation != PARA_REPL_DATA) return wire_bytes == 0;
    uint32 raw_bytes = request->range.bytes;
    if (raw_bytes == 0 || raw_bytes > PARA_REPL_MAX_PAYLOAD) return OG_FALSE;
    if (request->reserved == COMPRESS_NONE) return wire_bytes == raw_bytes;
    return (request->reserved == COMPRESS_ZSTD || request->reserved == COMPRESS_LZ4) &&
        wire_bytes != 0 && wire_bytes < raw_bytes;
}

static status_t para_repl_decode_payload(uint32 algorithm, const char *wire, uint32 bytes,
    char *raw, uint32 raw_bytes)
{
    if (algorithm == COMPRESS_ZSTD) {
        size_t frame = ZSTD_findFrameCompressedSize(wire, bytes);
        if (ZSTD_isError(frame) || frame != bytes) return OG_ERROR;
        size_t size = ZSTD_decompress(raw, raw_bytes, wire, bytes);
        return !ZSTD_isError(size) && size == raw_bytes ? OG_SUCCESS : OG_ERROR;
    }
    if (algorithm == COMPRESS_LZ4) {
        int size = LZ4_decompress_safe(wire, raw, (int)bytes, (int)raw_bytes);
        return size == (int)raw_bytes ? OG_SUCCESS : OG_ERROR;
    }
    return OG_ERROR;
}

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
    aligned_buf_t wire_payload;
    uint32 wire_capacity;
    uint32 poll_lane;
    uint64 queried_lanes;
    para_repl_channel_req_t pending[PARA_REPL_SEND_WINDOW];
    date_t pending_time[PARA_REPL_SEND_WINDOW];
    uint64 ack_latency_us;
    char *control;
    uint32 control_capacity;
    uint64 pending_bytes;
    cm_thread_eventfd_t wakeup;
    bool32 wakeup_ready;
    uint32 error_stage;
    int32 error_result;
    uint64 failure_count;
} para_repl_send_channel_t;

typedef struct st_para_repl_progress {
    para_repl_pos_t position;
    uint64 lsn;
    date_t flush_time;
} para_repl_progress_t;

typedef struct st_para_repl_sample {
    date_t observed;
    para_repl_progress_t lanes[CPU_SEG_MAX_NUM];
} para_repl_sample_t;

typedef struct st_para_apply_watch {
    uint64 applied;
    date_t since;
    date_t sampled;
} para_apply_watch_t;

/* Only report an observed gap. A follower may report checkpoint progress instead of live replay. */
static void para_repl_watch_apply(para_apply_watch_t *watch, uint64 applied, uint64 complete, date_t now)
{
    if (applied >= complete || complete == OG_INVALID_ID64) {
        watch->since = 0;
    } else if (watch->since == 0 || watch->applied != applied ||
        now - watch->sampled > 3 * PARA_REPL_HEARTBEAT_US) {
        watch->since = now;
    }
    watch->sampled = now;
    watch->applied = applied;
}

static bool32 para_repl_apply_wait(const para_apply_watch_t *watch, uint64 applied, uint64 complete)
{
    return watch->since != 0 && complete != OG_INVALID_ID64 && applied == watch->applied && applied < complete &&
        watch->sampled - watch->since >= 60 * MICROSECS_PER_SECOND &&
        cm_monotonic_now() - watch->sampled <= 3 * PARA_REPL_HEARTBEAT_US;
}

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
    uint64 applied_lsn, checkpoint_lsn;
    uint64 backup_generation;
    para_repl_sample_t *history;
    uint64 samples;
    date_t last_sample;
    para_apply_watch_t apply_watch;
    para_repl_progress_t flush_anchor[CPU_SEG_MAX_NUM], replay_anchor[CPU_SEG_MAX_NUM];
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
    uint64 reuse_mask;
    bool32 reuse_degraded; /* survives reconnect until the durable vector catches up */
    para_repl_reuse_wait_t reuse_wait[CPU_SEG_MAX_NUM];
    date_t reuse_probe[CPU_SEG_MAX_NUM];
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

typedef struct st_para_repl_observation {
    para_repl_pos_t tail;
    uint64 lsn, age_ms;
    int64 flush_lag_ms, replay_lag_ms;
    date_t received_time;
} para_repl_observation_t;

typedef struct st_para_repl_recv_group {
    para_apply_watch_t apply_watch;
    para_repl_observation_t observations[CPU_SEG_MAX_NUM]; /* mgr->lock; diagnostics only */
    para_repl_pos_t received[CPU_SEG_MAX_NUM]; /* mgr->lock; observation only, never an ACK/replay certificate */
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

typedef struct st_para_repl_rx_frame {
    para_repl_channel_io_t io;
} para_repl_rx_frame_t;

/* One writer-owned batch and one receive buffer per channel. A batch holds
 * either one control request or consecutive DATA for one lane/file. */
typedef struct st_para_repl_rx_batch {
    para_repl_rx_frame_t frames[PARA_REPL_SEND_WINDOW];
    aligned_buf_t payload;
    uint32 capacity;
    uint32 bytes;
    uint32 count;
} para_repl_rx_batch_t;

typedef struct st_para_repl_receiver {
    lrcv_context_t context;
    struct st_para_repl_receiver *next;
    para_repl_recv_group_t *group;
    para_repl_identity_t identity;
    uint64 sequence;
    uint64 lane_mask;
    int32 local_numa;
    para_repl_rx_batch_t *batches;
    para_repl_rx_batch_t *job;
    bool32 io_on_numa;
    bool32 ready;
    aligned_buf_t wire_payload;
    uint32 wire_capacity;
    thread_t writer_thread;
    bool32 writer_started;
    cm_thread_eventfd_t work_event;
    cm_thread_eventfd_t done_event;
    uint32 job_state;
    status_t job_result;
    thread_t publisher;
    bool32 publisher_started;
} para_repl_receiver_t;

typedef struct st_para_repl_recv_mgr {
    para_repl_recv_group_t sources[OG_MAX_INSTANCES];
    para_repl_receiver_t *receivers;
    uint32 capacity;
    bool32 closing;
    uint32 numa_load[CPU_SEG_MAX_NUM]; /* all sources on this standby share the placement budget */
    rep_bak_task_t backup_task;
    uint32 backup_source;
    uint64 backup_generation;
    uint64 backup_nonce;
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

static void para_repl_progress_lag(para_repl_send_group_t *group, uint32 lane,
    int64 *flush, int64 *replay, uint64 *age);

static void para_repl_sample_progress(para_repl_send_group_t *group)
{
    if (!para_log_dual_cluster_enabled(group->sender->session) || group->history == NULL) return;
    date_t now = cm_monotonic_now();
    cm_spin_lock(&group->lock, NULL);
    if (!group->seeded || !group->channels_ready || group->reconnecting || group->stopping ||
        now - group->last_sample < PARA_REPL_HEARTBEAT_US) {
        cm_spin_unlock(&group->lock);
        return;
    }
    group->last_sample = now;
    uint64 generation = group->identity.generation;
    cm_spin_unlock(&group->lock);
    para_repl_sample_t sample = {0};
    sample.observed = now;
    for (uint32 lane = 0; lane < group->identity.lane_count; lane++) {
        para_repl_progress_t *progress = &sample.lanes[lane];
        int32 lrc;
        if (group->identity.cascading) break;
        if (!para_repl_read_durable_progress(group->sender->session, lane, &progress->position,
            &lrc, &progress->lsn, &progress->flush_time)) return;
    }
    if (group->identity.cascading) {
        redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
        if (snapshot == NULL) return;
        para_repl_pos_t cuts[CPU_SEG_MAX_NUM];
        status_t status = para_repl_cascade_snapshot(group->sender->session, group->layout, snapshot, cuts);
        free(snapshot);
        if (status != OG_SUCCESS) return;
        for (uint32 lane = 0; lane < group->identity.lane_count; lane++) sample.lanes[lane].position = cuts[lane];
        /* The intermediary does not know the primary's flush clock/LSN for
         * this tail. Keep both unknown instead of relabeling the certificate. */
    }
    cm_spin_lock(&group->lock, NULL);
    if (generation == group->identity.generation && !group->reconnecting && !group->stopping) {
        group->history[group->samples++ % PARA_REPL_LAG_SAMPLES] = sample;
        for (uint32 lane = 0; lane < group->identity.lane_count; lane++) {
            int64 flush, replay;
            uint64 age;
            para_repl_progress_lag(group, lane, &flush, &replay, &age);
        }
    }
    cm_spin_unlock(&group->lock);
}

/* Measure from the latest observation of a covered tail, not its original
 * flush time. Otherwise the first write after hours of idle time counts the
 * entire idle interval as lag. A missing baseline remains unknown. */
static void para_repl_progress_lag(para_repl_send_group_t *group, uint32 lane,
    int64 *flush, int64 *replay, uint64 *age)
{
    *flush = *replay = -1;
    *age = OG_INVALID_ID64;
    if (group->samples == 0 || group->history == NULL) return;
    const para_repl_sample_t *latest = &group->history[(group->samples - 1) % PARA_REPL_LAG_SAMPLES];
    const para_repl_progress_t *tail = &latest->lanes[lane];
    *age = (uint64)MAX((date_t)0, cm_monotonic_now() - latest->observed) / MICROSECS_PER_MILLISEC;
    bool32 initialized = (group->channels[group->plan.owner[lane]].queried_lanes & (UINT64_C(1) << lane)) != 0;
    if (!initialized || group->reconnecting || group->stopping) return;
    if (para_repl_cut_covered(group->layout, lane, &group->peer_end[lane], &tail->position)) {
        *flush = 0;
        group->flush_anchor[lane] = *tail;
        group->flush_anchor[lane].flush_time = latest->observed;
    }
    if (tail->lsn != 0 && group->applied_lsn >= tail->lsn) {
        *replay = 0;
        group->replay_anchor[lane] = *tail;
        group->replay_anchor[lane].flush_time = latest->observed;
    }
    for (uint64 n = 0; n < MIN(group->samples, PARA_REPL_LAG_SAMPLES) && (*flush < 0 || *replay < 0); n++) {
        const para_repl_sample_t *sample = &group->history[(group->samples - 1 - n) % PARA_REPL_LAG_SAMPLES];
        const para_repl_progress_t *point = &sample->lanes[lane];
        if (point->flush_time == 0 || tail->flush_time < sample->observed) continue;
        int64 lag = (tail->flush_time - sample->observed) / MICROSECS_PER_MILLISEC;
        if (*flush < 0 && para_repl_cut_covered(group->layout, lane, &group->peer_end[lane], &point->position)) {
            *flush = lag;
            group->flush_anchor[lane] = *point;
            group->flush_anchor[lane].flush_time = sample->observed;
        }
        if (*replay < 0 && point->lsn != 0 && group->applied_lsn >= point->lsn) {
            *replay = lag;
            group->replay_anchor[lane] = *point;
            group->replay_anchor[lane].flush_time = sample->observed;
        }
    }
    para_repl_progress_t *f = &group->flush_anchor[lane], *r = &group->replay_anchor[lane];
    if (*flush < 0 && f->flush_time > 0 && tail->flush_time >= f->flush_time &&
        para_repl_cut_covered(group->layout, lane, &group->peer_end[lane], &f->position))
        *flush = (tail->flush_time - f->flush_time) / MICROSECS_PER_MILLISEC;
    if (*replay < 0 && r->flush_time > 0 && tail->flush_time >= r->flush_time && group->applied_lsn >= r->lsn)
        *replay = (tail->flush_time - r->flush_time) / MICROSECS_PER_MILLISEC;
}

void para_repl_sender_lag(lsnd_t *sender, int64 *flush, int64 *replay)
{
    *flush = *replay = -1;
    if (!para_log_dual_cluster_enabled(sender->session) || sender->para_group == NULL) return;
    para_repl_send_group_t *group = sender->para_group;
    cm_spin_lock(&group->lock, NULL);
    int64 worst_flush = 0, worst_replay = 0;
    for (uint32 lane = 0; lane < group->identity.lane_count; lane++) {
        int64 f, r;
        uint64 age;
        para_repl_progress_lag(group, lane, &f, &r, &age);
        worst_flush = f < 0 || worst_flush < 0 ? -1 : MAX(worst_flush, f);
        worst_replay = r < 0 || worst_replay < 0 ? -1 : MAX(worst_replay, r);
    }
    *flush = worst_flush;
    *replay = worst_replay;
    cm_spin_unlock(&group->lock);
}

/* Take the source snapshot before acquiring the receiver registry lock. */
static para_publication_stat_t para_repl_publication_stat(redo_source_context_t *ctx, uint32 source)
{
    cm_spin_lock(&ctx->lock, NULL);
    para_publication_stat_t stat = ctx->para_view[source];
    if (stat.reason == PARA_REPL_REPAIR_NONE && ctx->para_damage[source].reason != PARA_REPL_REPAIR_NONE) {
        stat.lane = ctx->para_damage[source].lane;
        stat.reason = ctx->para_damage[source].reason;
    }
    cm_spin_unlock(&ctx->lock);
    return stat;
}

static void para_repl_reuse_stat(const para_repl_reuse_wait_t *wait, para_repl_lane_stat_t *stat)
{
    if (wait->target_lsn != 0) {
        stat->reuse_file = wait->next.file_id;
        stat->reuse_lsn = wait->target_lsn;
        stat->reuse_wait_ms = (cm_monotonic_now() - wait->since) / MICROSECS_PER_MILLISEC;
    }
}

bool32 para_repl_lane_stat(knl_session_t *session, uint32 index, para_repl_lane_stat_t *stat)
{
    if (!para_log_dual_cluster_enabled(session) || stat == NULL) {
        return OG_FALSE;
    }
    bool32 sending = (index & PARA_REPL_STAT_SEND_FLAG) != 0;
    index &= ~PARA_REPL_STAT_SEND_FLAG;
    uint32 owner = index / CPU_SEG_MAX_NUM;
    uint32 lane = index % CPU_SEG_MAX_NUM;
    knl_securec_check(memset_sp(stat, sizeof(*stat), 0, sizeof(*stat)));
    stat->lane = lane;
    stat->local_flushed_lrc = -1;
    stat->backlog_bytes = -1;
    stat->total_backlog_bytes = stat->flush_lag_ms = stat->replay_lag_ms = -1;
    stat->sample_age_ms = OG_INVALID_ID64;
    if (DB_IS_PRIMARY(&session->kernel->db) || sending) {
        lsnd_context_t *registry = &session->kernel->lsnd_ctx;
        cm_latch_s(&registry->latch, session->id, OG_FALSE, NULL);
        lsnd_t *sender = owner < registry->standby_num ? registry->lsnd[owner] : NULL;
        para_repl_send_group_t *group = sender == NULL ? NULL : sender->para_group;
        if (group == NULL || lane >= group->identity.lane_count) {
            cm_unlatch(&registry->latch, NULL);
            return OG_FALSE;
        }
        cm_spin_lock(&group->lock, NULL);
        stat->sending = OG_TRUE;
        stat->source = group->identity.src_node_id;
        stat->destination = sender->dest_info.attr_idx;
        stat->channels = group->identity.channel_count;
        stat->channel = group->plan.owner[lane];
        para_repl_send_channel_t *channel = &group->channels[stat->channel];
        stat->thread_id = (uint64)channel->thread.id;
        stat->connected = channel->attached && !group->reconnecting && !group->stopping;
        stat->initialized = (channel->queried_lanes & (UINT64_C(1) << lane)) != 0;
        stat->synchronous = !sender->tmp_async && sender->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC;
        stat->generation = group->identity.generation;
        stat->sequence = channel->sequence;
        stat->acknowledged = channel->acknowledged;
        stat->durable = group->peer_end[lane];
        if (group->reuse_mask & (UINT64_C(1) << lane)) {
            para_repl_reuse_stat(&group->reuse_wait[lane], stat);
        }
        if (stat->initialized) {
            stat->sent = group->sent_end[lane];
            stat->received = group->peer_end[lane]; /* strongest receive position confirmed by the peer */
        }
        stat->ack_latency_us = channel->ack_latency_us;
        stat->applied_lsn = group->applied_lsn;
        stat->checkpoint_lsn = group->checkpoint_lsn;
        stat->certified_lsn = group->certified_lsn;
        para_repl_progress_lag(group, lane, &stat->flush_lag_ms, &stat->replay_lag_ms, &stat->sample_age_ms);
        if (group->samples != 0) {
            const para_repl_progress_t *sample = &group->history[(group->samples - 1) % PARA_REPL_LAG_SAMPLES].lanes[lane];
            stat->primary_tail = sample->position;
            stat->source_lsn = sample->lsn;
            if (group->identity.cascading) stat->local_tail = sample->position;
        }
        for (uint64 seq = channel->acknowledged + 1; stat->connected && seq <= channel->sequence; seq++) {
            const para_repl_channel_req_t *pending = &channel->pending[seq % PARA_REPL_SEND_WINDOW];
            if (pending->operation == PARA_REPL_DATA && pending->range.lane == lane) {
                stat->inflight_bytes += pending->range.bytes;
            }
        }
        bool32 local = group->identity.cascading ? group->samples != 0 :
            para_repl_read_durable_cut(session, lane, &stat->local_tail, &stat->local_flushed_lrc);
        if (local && stat->initialized &&
            para_repl_same_file(&stat->local_tail, &stat->durable) &&
            stat->local_tail.end_offset >= stat->durable.end_offset) {
            stat->backlog_bytes = (int64)(stat->local_tail.end_offset - stat->durable.end_offset);
        }
        stat->error_stage = channel->error_stage;
        stat->error_result = channel->error_result;
        stat->failure_count = channel->failure_count;
        stat->repair_reason = group->repair_reason[lane];
        stat->primary_version = group->identity.primary_view_version;
        stat->primary_sources = group->identity.primary_view_bitmap;
        stat->peer_sources = group->peer_sources;
        stat->peer_finals = group->peer_finals;
        stat->peer_complete_frontier = group->peer_complete_frontier;
        stat->recovery_source = group->recovery_source;
        stat->recovery_result = group->recovery_result;
        cm_spin_lock(&sender->lock, NULL);
        stat->active_destination = sender->active_dest_idx;
        stat->peer_node = sender->peer_node_id;
        cm_spin_unlock(&sender->lock);
        cm_spin_unlock(&group->lock);
        if (stat->initialized && stat->connected) {
            uint64 bytes;
            if (para_repl_source_backlog(session, group->layout, lane, &stat->durable, &stat->local_tail, &bytes) == OG_SUCCESS)
                stat->total_backlog_bytes = (int64)bytes;
        }
        cm_unlatch(&registry->latch, NULL);
        return OG_TRUE;
    }
    if (!DB_IS_PHYSICAL_STANDBY(&session->kernel->db) || owner >= OG_MAX_INSTANCES ||
        owner >= session->kernel->db.ctrl.core.node_count || lane >= session->kernel->db.ctrl.core.para_log_groups) {
        return OG_FALSE;
    }
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    para_publication_stat_t published = para_repl_publication_stat(ctx, owner);
    bool32 repair = (__atomic_load_n(&ctx->para_repair_sources, __ATOMIC_ACQUIRE) & (UINT64_C(1) << owner)) != 0;
    bool32 damaged = repair && published.reason != PARA_REPL_REPAIR_NONE && published.lane == lane;
    stat->source = owner;
    stat->destination = session->kernel->id;
    stat->certified_lsn = repair ? 0 : published.certified_lsn;
    if (damaged) {
        stat->repair_reason = published.reason;
    }
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_recv_mgr_t *parallel = mgr->para_channels;
    para_repl_recv_group_t *group = parallel == NULL ? NULL : &parallel->sources[owner];
    uint64 scope = MAX(group == NULL ? 0 : group->identity.primary_view_version,
        __atomic_load_n(&session->kernel->redo_source_ctx.para_primary_view, __ATOMIC_ACQUIRE));
    bool32 final = !repair && scope != 0 &&
        __atomic_load_n(&session->kernel->redo_source_ctx.para_final_version[owner], __ATOMIC_ACQUIRE) == scope;
    if (group == NULL || lane >= group->identity.lane_count ||
        (group->layout == NULL && group->errors[lane].count == 0 && group->publish_failures == 0 && !final)) {
        cm_spin_unlock(&mgr->lock);
        return damaged;
    }
    para_repl_receiver_t *receiver = NULL;
    for (uint32 c = 0; c < group->identity.channel_count; c++) {
        if (group->channels[c] != NULL && (group->channels[c]->lane_mask & (UINT64_C(1) << lane))) {
            receiver = group->channels[c];
            stat->channel = c;
            break;
        }
    }
    if (receiver == NULL && group->errors[lane].count == 0 && group->publish_failures == 0 && !final) {
        cm_spin_unlock(&mgr->lock);
        return damaged;
    }
    stat->received = group->received[lane];
    const para_repl_observation_t *observation = &group->observations[lane];
    if (observation->received_time != 0) {
        stat->primary_tail = observation->tail;
        stat->source_lsn = observation->lsn;
        stat->flush_lag_ms = observation->flush_lag_ms;
        stat->replay_lag_ms = observation->replay_lag_ms;
        if (observation->age_ms != OG_INVALID_ID64) {
            uint64 elapsed = (uint64)MAX((date_t)0, cm_monotonic_now() - observation->received_time) / MICROSECS_PER_MILLISEC;
            if (elapsed <= OG_INVALID_ID64 - observation->age_ms) stat->sample_age_ms = observation->age_ms + elapsed;
        }
    }
    stat->applied_lsn = __atomic_load_n(&session->kernel->redo_source_ctx.para_applied_lsn[owner], __ATOMIC_ACQUIRE);
    stat->checkpoint_lsn = __atomic_load_n(&session->kernel->redo_source_ctx.para_checkpoint_lsn[owner], __ATOMIC_ACQUIRE);
    stat->channels = group->identity.channel_count;
    stat->generation = group->identity.generation;
    stat->primary_version = group->identity.primary_view_version;
    stat->primary_sources = group->identity.primary_view_bitmap;
    stat->source_final = final;
    stat->connected = receiver != NULL && receiver->ready && !group->closing;
    stat->thread_id = receiver == NULL ? 0 : (uint64)receiver->context.thread.id;
    stat->error_stage = group->errors[lane].stage;
    stat->error_result = group->errors[lane].result;
    stat->failure_count = group->errors[lane].count;
    /* A quarantined source rejects QUERY on every lane. Only the recorded lane failed. */
    if (!repair || published.reason == PARA_REPL_REPAIR_NONE) {
        stat->repair_reason = group->errors[lane].repair_reason;
    }
    stat->publish_result = group->publish_result;
    stat->publish_failures = group->publish_failures;
    if (receiver == NULL) {
        stat->channel = group->errors[lane].channel;
    }
    para_repl_store_t *store = group->store;
    if (store != NULL) {
        cm_spin_lock(&store->metadata_lock, NULL);
        stat->initialized = store->initialized[lane];
        stat->durable = store->lanes[lane].durable;
        para_repl_reuse_stat(&store->reuse_wait[lane], stat);
        if (stat->initialized) stat->local_tail = stat->durable;
        stat->revision = store->revision;
        stat->published_revision = store->published_revision;
        repair |= (store->mailbox->flags & REDO_MB_REBUILD) != 0;
        stat->certified_lsn = repair ? 0 : store->published_frontier;
        stat->source_final = !repair && scope != 0 && store->published_final_view == scope;
        if (stat->received.asn == 0) {
            stat->received = stat->durable;
        }
        if (stat->initialized && stat->primary_tail.asn != 0 &&
            !(__atomic_load_n(&session->kernel->redo_source_ctx.para_repair_sources, __ATOMIC_ACQUIRE) &
              (UINT64_C(1) << owner))) {
            if (para_repl_cut_covered(store->layout, lane, &stat->durable, &stat->primary_tail)) stat->flush_lag_ms = 0;
            if (stat->source_lsn != 0 && stat->applied_lsn >= stat->source_lsn) stat->replay_lag_ms = 0;
        }
        cm_spin_unlock(&store->metadata_lock);
    }
    cm_spin_unlock(&mgr->lock);
    return OG_TRUE;
}

bool32 para_repl_sender_replay_covers(lsnd_t *sender, uint64 lsn)
{
    para_repl_send_group_t *group = sender->para_group;
    if (!para_log_dual_cluster_enabled(sender->session) || group == NULL || lsn == 0 || lsn == OG_INVALID_ID64) {
        return OG_FALSE;
    }
    cm_spin_lock(&group->lock, NULL);
    bool32 covered = group->channels_ready && !group->stopping && !group->reconnecting && group->applied_lsn >= lsn;
    cm_spin_unlock(&group->lock);
    return covered;
}

const char *para_repl_summary_status(const para_repl_summary_t *summary)
{
    if (summary->needs_repair) return "NEED_REPAIR";
    if (summary->final) return "FINAL";
    if (summary->bound_channels == 0) return "DISCONNECTED";
    if (!summary->connected) return "CONNECTED";
    if (summary->ready_lanes != summary->lanes) return "INITIALIZING";
    if (summary->apply_wait) return "APPLY_WAIT";
    if (!summary->sending) return "RECEIVING";
    return summary->caught_up_lanes == summary->lanes ? "STREAMING" : "CATCHING_UP";
}

bool32 para_repl_sender_summary(lsnd_t *sender, para_repl_summary_t *summary)
{
    knl_securec_check(memset_sp(summary, sizeof(*summary), 0, sizeof(*summary)));
    if (!para_log_dual_cluster_enabled(sender->session) || sender->para_group == NULL || sender->is_disable) {
        return OG_FALSE;
    }
    para_repl_send_group_t *group = sender->para_group;
    cm_spin_lock(&group->lock, NULL);
    summary->enabled = summary->sending = OG_TRUE;
    summary->source = group->identity.src_node_id;
    summary->destination = sender->dest_info.attr_idx;
    summary->lanes = group->identity.lane_count;
    summary->channels = group->identity.channel_count;
    summary->certified_lsn = group->certified_lsn;
    summary->complete_lsn = group->peer_complete_frontier;
    summary->apply_wait = para_repl_apply_wait(&group->apply_watch, group->applied_lsn, summary->complete_lsn);
    summary->needs_repair = __atomic_load_n(&sender->para_needs_repair, __ATOMIC_ACQUIRE);
    uint64 queried = 0;
    if (!group->reconnecting && !group->stopping) {
        for (uint32 c = 0; c < summary->channels; c++) {
            summary->bound_channels += group->channels[c].attached;
            queried |= group->channels[c].queried_lanes;
        }
        summary->ready_lanes = (uint32)__builtin_popcountll(queried);
        for (uint32 lane = 0; lane < summary->lanes; lane++) {
            para_repl_pos_t cut; int32 lrc;
            bool32 local;
            if (group->identity.cascading) {
                local = group->samples != 0;
                if (local) cut = group->history[(group->samples - 1) % PARA_REPL_LAG_SAMPLES].lanes[lane].position;
            } else local = para_repl_read_durable_cut(sender->session, lane, &cut, &lrc);
            if ((queried & (UINT64_C(1) << lane)) &&
                local &&
                para_repl_cut_covered(group->layout, lane, &group->peer_end[lane], &cut)) {
                summary->caught_up_lanes++;
            }
        }
    }
    summary->connected = summary->channels != 0 && summary->bound_channels == summary->channels;
    summary->synchronous = !sender->tmp_async && sender->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC;
    cm_spin_lock(&sender->lock, NULL);
    summary->active_destination = sender->active_dest_idx;
    summary->peer_node = sender->peer_node_id;
    cm_spin_unlock(&sender->lock);
    cm_spin_unlock(&group->lock);
    return OG_TRUE;
}

bool32 para_repl_receiver_summary(knl_session_t *session, uint32 source, para_repl_summary_t *summary)
{
    knl_securec_check(memset_sp(summary, sizeof(*summary), 0, sizeof(*summary)));
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        source >= session->kernel->db.ctrl.core.node_count || source >= OG_MAX_INSTANCES) return OG_FALSE;
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    redo_source_context_t *ctx = &session->kernel->redo_source_ctx;
    para_publication_stat_t published = para_repl_publication_stat(ctx, source);
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_recv_group_t *group = mgr->para_channels == NULL ? NULL : &mgr->para_channels->sources[source];
    summary->needs_repair = (__atomic_load_n(&ctx->para_repair_sources, __ATOMIC_ACQUIRE) & (UINT64_C(1) << source)) != 0;
    uint64 scope = MAX(group == NULL ? 0 : group->identity.primary_view_version,
        __atomic_load_n(&ctx->para_primary_view, __ATOMIC_ACQUIRE));
    summary->final = scope != 0 && __atomic_load_n(&ctx->para_final_version[source], __ATOMIC_ACQUIRE) == scope;
    if ((group == NULL || group->identity.lane_count == 0) && !summary->needs_repair && !summary->final) {
        cm_spin_unlock(&mgr->lock);
        return OG_FALSE;
    }
    summary->enabled = OG_TRUE; summary->source = source;
    summary->certified_lsn = published.certified_lsn;
    summary->lanes = session->kernel->db.ctrl.core.para_log_groups;
    summary->complete_lsn = __atomic_load_n(&ctx->para_complete_frontier, __ATOMIC_ACQUIRE);
    if (group != NULL) {
        summary->channels = group->identity.channel_count;
        summary->apply_wait = para_repl_apply_wait(&group->apply_watch,
            __atomic_load_n(&ctx->para_applied_lsn[source], __ATOMIC_ACQUIRE), summary->complete_lsn);
        summary->bound_channels = group->closing ? 0 : group->ready_count;
        summary->connected = summary->channels != 0 && summary->bound_channels == summary->channels &&
            group->assigned_lanes == para_repl_all_lanes(summary->lanes);
        for (uint32 lane = 0; lane < group->identity.lane_count; lane++)
            summary->needs_repair |= group->errors[lane].repair_reason != PARA_REPL_REPAIR_NONE;
        if (group->store != NULL) {
            para_repl_store_t *store = group->store;
            cm_spin_lock(&store->metadata_lock, NULL);
            summary->ready_lanes = (uint32)__builtin_popcountll(store->initialized_mask);
            summary->certified_lsn = store->published_frontier;
            summary->needs_repair |= (store->mailbox->flags & REDO_MB_REBUILD) != 0;
            summary->final = scope != 0 && store->published_final_view == scope;
            cm_spin_unlock(&store->metadata_lock);
        }
    }
    if (summary->needs_repair) {
        summary->certified_lsn = 0;
        summary->final = OG_FALSE;
    }
    cm_spin_unlock(&mgr->lock);
    return OG_TRUE;
}

static bool32 para_repl_same_group(const para_repl_identity_t *a, const para_repl_identity_t *b)
{
    return a->version == b->version && a->src_dbid == b->src_dbid && a->src_node_id == b->src_node_id &&
        a->cluster_epoch == b->cluster_epoch && a->lane_count == b->lane_count &&
        a->channel_count == b->channel_count && a->mapping_version == b->mapping_version &&
        a->process_nonce == b->process_nonce && a->generation == b->generation &&
        a->configuration == b->configuration && a->history == b->history &&
        a->layout_signature == b->layout_signature && a->primary_view_version == b->primary_view_version &&
        a->primary_view_bitmap == b->primary_view_bitmap && a->cascading == b->cascading;
}

static bool32 para_repl_valid_identity(const para_repl_identity_t *id)
{
    return id->version == PARA_REPL_CHANNEL_VERSION && id->mapping_version == PARA_REPL_MAPPING_VERSION &&
        id->src_node_id < OG_MAX_INSTANCES && id->lane_count > 0 && id->lane_count <= CPU_SEG_MAX_NUM &&
        id->channel_count > 0 && id->channel_count <= id->lane_count &&
        id->channel_id < id->channel_count && id->process_nonce != 0 && id->generation != 0 &&
        id->primary_view_version != 0 && id->primary_view_bitmap != 0 && id->cascading <= 1;
}

bool32 para_repl_cascade_terminal(knl_session_t *session)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        session->kernel->id >= OG_MAX_INSTANCES) return OG_FALSE;
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_recv_mgr_t *parallel = mgr->para_channels;
    bool32 terminal = parallel != NULL && parallel->sources[session->kernel->id].identity.cascading != 0;
    cm_spin_unlock(&mgr->lock);
    return terminal;
}

bool32 para_repl_cascade_view(knl_session_t *session, uint64 *bitmap, uint64 *version)
{
    *bitmap = *version = 0;
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ||
        session->kernel->id >= OG_MAX_INSTANCES) return OG_FALSE;
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_recv_mgr_t *parallel = mgr->para_channels;
    para_repl_recv_group_t *upstream = parallel == NULL ? NULL : &parallel->sources[session->kernel->id];
    bool32 ready = upstream != NULL && !parallel->closing && !upstream->closing &&
        upstream->identity.cascading == 0 && upstream->ready_count != 0 &&
        upstream->ready_count == upstream->identity.channel_count;
    if (ready) {
        *bitmap = upstream->identity.primary_view_bitmap;
        *version = upstream->identity.primary_view_version;
    }
    cm_spin_unlock(&mgr->lock);
    return ready;
}

bool32 para_repl_cascade_reuse_allowed(knl_session_t *session, uint32 source, uint32 lane,
    const para_repl_pos_t *end)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) return OG_TRUE;
    if (para_repl_cascade_terminal(session)) return OG_TRUE;
    if (BAK_IS_FULL_BUILDING(&session->kernel->backup_ctx.bak)) return OG_FALSE;
    if (source != session->kernel->id || session->kernel->attr.arch_ignore_standby) return OG_TRUE;
    lsnd_context_t *registry = &session->kernel->lsnd_ctx;
    bool32 allowed = OG_TRUE;
    cm_latch_s(&registry->latch, session->id, OG_FALSE, NULL);
    for (uint32 dest = 1; dest < OG_MAX_ARCH_DEST && allowed; dest++) {
        const arch_attr_t *attr = &session->kernel->attr.arch_attr[dest];
        if (!attr->enable || attr->dest_mode != LOG_ARCH_DEST_SERVICE ||
            attr->role_valid == VALID_FOR_PRIMARY_ROLE || attr->net_mode != LOG_NET_TRANS_MODE_ASYNC) continue;
        allowed = OG_FALSE;
        for (uint32 i = 0; i < registry->standby_num; i++) {
            lsnd_t *sender = registry->lsnd[i];
            if (sender == NULL || sender->is_disable || sender->para_group == NULL ||
                sender->dest_info.attr_idx != dest || !lsnd_para_destination_valid(sender)) continue;
            para_repl_send_group_t *group = sender->para_group;
            cm_spin_lock(&group->lock, NULL);
            if (group->identity.cascading && lane < group->identity.lane_count) {
                uint32 channel = group->plan.owner[lane];
                allowed = !group->reconnecting &&
                    (group->channels[channel].queried_lanes & (UINT64_C(1) << lane)) &&
                    para_repl_cut_covered(group->layout, lane, &group->peer_end[lane], end);
            }
            cm_spin_unlock(&group->lock);
            break;
        }
    }
    cm_unlatch(&registry->latch, NULL);
    return allowed;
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
    group->identity.cascading = DB_IS_PHYSICAL_STANDBY(&session->kernel->db) ? 1 : 0;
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
    group->reuse_mask = 0;
    group->peer_ready = OG_FALSE;
    group->sender->tmp_async = OG_TRUE;
    group->barrier_phase = 0;
    group->barrier_acked = 0;
    group->samples = 0;
    group->last_sample = 0;
    group->apply_watch = (para_apply_watch_t){0};
    knl_securec_check(memset_sp(group->flush_anchor, sizeof(group->flush_anchor), 0, sizeof(group->flush_anchor)));
    knl_securec_check(memset_sp(group->replay_anchor, sizeof(group->replay_anchor), 0, sizeof(group->replay_anchor)));
    knl_securec_check(memset_sp(group->source_problem, sizeof(group->source_problem), 0, sizeof(group->source_problem)));
    group->certified_lsn = 0;
    group->handoff_build_id = 0;
    group->handoff_retry = 0;
    group->peer_sources = group->peer_finals = 0;
    group->peer_complete_frontier = 0;
    group->applied_lsn = group->checkpoint_lsn = 0;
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
    if (group->identity.cascading) {
        uint64 bitmap, version;
        if (!para_repl_cascade_view(group->sender->session, &bitmap, &version)) return OG_FALSE;
        if (group->identity.primary_view_bitmap == 0 || group->identity.primary_view_version == 0)
            para_repl_refresh_identity(group);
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

static status_t para_repl_prepare_cascade_barrier(para_repl_send_group_t *group)
{
    knl_session_t *session = group->sender->session;
    uint64 bitmap, version;
    if (!para_repl_cascade_view(session, &bitmap, &version)) return OG_SUCCESS;
    cm_spin_lock(&group->lock, NULL);
    bool32 changed = bitmap != group->identity.primary_view_bitmap || version != group->identity.primary_view_version;
    if (changed) para_repl_reset_group(group);
    cm_spin_unlock(&group->lock);
    if (changed) return OG_SUCCESS;
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    if (snapshot == NULL) return OG_ERROR;
    para_repl_pos_t cuts[CPU_SEG_MAX_NUM], received[CPU_SEG_MAX_NUM];
    status_t status = para_repl_cascade_snapshot(session, group->layout, snapshot, cuts);
    uint64 ceiling = status == OG_SUCCESS ? snapshot->frontier_lsn : 0;
    free(snapshot);
    if (status != OG_SUCCESS) return status == OG_EAGAIN ? OG_SUCCESS : status;
    cm_spin_lock(&group->lock, NULL);
    bool32 ready = group->barrier_phase != 2 && !group->reconnecting && !group->stopping;
    uint64 queried = 0, generation = group->identity.generation;
    for (uint32 c = 0; c < group->identity.channel_count; c++) queried |= group->channels[c].queried_lanes;
    ready &= queried == para_repl_all_lanes(group->identity.lane_count);
    if (ready) {
        group->proof_scanning = OG_TRUE;
        knl_securec_check(memcpy_sp(received, sizeof(received), group->peer_end, sizeof(received)));
    }
    cm_spin_unlock(&group->lock);
    if (!ready) return OG_SUCCESS;
    uint64 safe;
    uint32 failed_lane = OG_INVALID_ID32;
    status = para_repl_source_prefix_checked(session, group->layout, received, cuts, ceiling, &safe,
        para_repl_proof_poll, group, &failed_lane);
    cm_spin_lock(&group->lock, NULL);
    group->proof_scanning = OG_FALSE;
    if ((status == PARA_REPL_SOURCE_LOST || status == PARA_REPL_SOURCE_CORRUPT) &&
        failed_lane < group->identity.lane_count && generation == group->identity.generation) {
        group->source_problem[failed_lane] = status == PARA_REPL_SOURCE_LOST ?
            PARA_REPL_REPAIR_ARCHIVE_LOST : PARA_REPL_REPAIR_SOURCE_CORRUPT;
        group->source_problem_cut[failed_lane] = cuts[failed_lane];
        status = OG_EAGAIN;
    }
    if (status == OG_SUCCESS && safe != 0 && generation == group->identity.generation &&
        !group->reconnecting && !group->stopping) {
        group->barrier_id++;
        group->barrier_lsn = safe; /* bounded by the upstream certificate, never a local LRC */
        knl_securec_check(memcpy_sp(group->barrier_cuts, sizeof(group->barrier_cuts), received, sizeof(received)));
        group->barrier_acked = 0;
        group->barrier_phase = 2;
    }
    cm_spin_unlock(&group->lock);
    return status == OG_EAGAIN ? OG_SUCCESS : status;
}

static status_t para_repl_prepare_barrier(para_repl_send_group_t *group)
{
    uint64 bitmap, version;
    if (!lsnd_para_primary_view(group->sender->session, &bitmap, &version)) {
        return OG_SUCCESS;
    }
    if (group->identity.cascading) return para_repl_prepare_cascade_barrier(group);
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
    if (group->identity.cascading) return;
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

/* Under group->lock. A barrier for the sealed prefix must remain sendable
 * while the standby waits for its checkpoint to release the next file. */
static bool32 para_repl_park_lane(para_repl_send_group_t *group, para_repl_channel_req_t *request)
{
    uint32 lane = request->range.lane;
    if (request->operation != PARA_REPL_BIND || !(group->reuse_mask & (UINT64_C(1) << lane))) {
        return OG_FALSE;
    }
    if (cm_monotonic_now() < group->reuse_probe[lane]) {
        return OG_TRUE;
    }
    /* Retry the same SWITCH without reopening a possibly recycled source file. */
    request->operation = PARA_REPL_SWITCH;
    request->next = group->reuse_wait[lane].next;
    return OG_FALSE;
}

static status_t para_repl_send_heartbeat(para_repl_send_channel_t *channel)
{
    para_repl_send_group_t *group = channel->group;
    if (channel->id == 0) {
        para_repl_build_handoff(group);
        para_repl_sample_progress(group);
    }
    para_repl_channel_io_t *io = channel->io;
    para_repl_channel_req_t request = {0};
    cm_spin_lock(&group->lock, NULL);
    bool32 drained = channel->acknowledged == channel->sequence;
    /* On a dedicated synchronous lane, let later flushes coalesce at the
     * source until the durable ACK wakes this sender. Keep the full window
     * for bulk transfers. */
    uint32 window = PARA_REPL_SEND_WINDOW;
    if (channel->pending_bytes < PARA_REPL_SEND_BYTES / PARA_REPL_SEND_WINDOW &&
        group->identity.channel_count == group->identity.lane_count && !group->identity.cascading &&
        !group->sender->tmp_async && group->sender->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC &&
        !MODE_MAX_PERFORMANCE(&group->sender->session->kernel->db)) {
        window = PARA_REPL_SYNC_WINDOW;
    }
    bool32 available = channel->sequence - channel->acknowledged < window &&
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
        status_t status;
        if (group->identity.cascading) {
            redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
            para_repl_pos_t cuts[CPU_SEG_MAX_NUM];
            status = snapshot == NULL ? OG_ERROR :
                para_repl_cascade_snapshot(group->sender->session, group->layout, snapshot, cuts);
            free(snapshot);
        } else status = para_repl_source_seed(group->sender->session, group->layout);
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
            bool32 parked = para_repl_park_lane(group, &request);
            cm_spin_unlock(&group->lock);
            if (parked) {
                continue;
            }
            if (request.operation != PARA_REPL_BIND) {
                if (request.operation == PARA_REPL_SWITCH && !drained) {
                    channel->poll_lane = lane;
                }
                break;
            }
            if (!baselined) {
                continue;
            }
            if (channel->payload_capacity == 0) {
                uint64 capacity = SIZE_M(2);
                for (uint32 g = 0; g < lanes; g++) {
                    if (group->plan.masks[channel->id] & (UINT64_C(1) << g)) {
                        const para_repl_lane_layout_t *source = &group->layout->lanes[g];
                        if (group->identity.cascading) {
                            capacity = MAX(capacity, (uint64)OG_MAX_LOG_GROUP_SIZE + PARA_LOG_GROUP_CKS_SIZE);
                        } else {
                            capacity = MAX(capacity, source->writer->flush_buf_size);
                        }
                    }
                }
                /* The writer's staging size is a hint, not a wire requirement. A channel
                 * can read both 512-byte and 4 KiB files with the same buffer. */
                capacity = MIN(capacity, (uint64)PARA_REPL_MAX_PAYLOAD);
                capacity = CM_CALC_ALIGN(capacity, (uint64)FILE_BLOCK_SIZE_4096);
                if (cm_aligned_malloc((int64)capacity, "parallel sender payload", &channel->payload) != OG_SUCCESS) {
                    return OG_ERROR;
                }
                channel->payload_capacity = (uint32)capacity;
            }
            bool32 sealed;
            status_t status = para_repl_source_read(group->sender->session, group->layout, &request.range,
                &channel->payload, &channel->payload_capacity, PARA_REPL_MAX_PAYLOAD, &sealed, &request.next);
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
    const char *wire;
    uint32 wire_bytes;
    OG_RETURN_IFERR(para_repl_encode_payload(group->sender->dest_info.compress_alg, &request,
        channel->payload.aligned_buf, &channel->wire_payload, &channel->wire_capacity, &wire, &wire_bytes));
    io->request.header.size = sizeof(io->request) + wire_bytes;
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
    if (request.operation == PARA_REPL_BIND) {
        for (uint32 n = 0; n < group->identity.lane_count; n++) {
            uint32 lane = channel->poll_lane++ % group->identity.lane_count;
            if (group->plan.masks[channel->id] & (UINT64_C(1) << lane)) {
                request.range.lane = lane;
                break;
            }
        }
    }
    if (group->samples != 0) {
        const para_repl_progress_t *progress = &group->history[(group->samples - 1) % PARA_REPL_LAG_SAMPLES].lanes[request.range.lane];
        request.source_tail = progress->position;
        request.source_lsn = progress->lsn;
        para_repl_progress_lag(group, request.range.lane, &request.flush_lag_ms, &request.replay_lag_ms, &request.sample_age_ms);
    }
    channel->pending[request.sequence % PARA_REPL_SEND_WINDOW] = request;
    channel->pending_time[request.sequence % PARA_REPL_SEND_WINDOW] = cm_monotonic_now();
    if (request.operation == PARA_REPL_DATA) {
        channel->pending_bytes += request.range.bytes;
        group->sent_end[request.range.lane] = request.range.start;
        group->sent_end[request.range.lane].end_offset += request.range.bytes;
    }
    io->request.body = request;
    cm_spin_unlock(&group->lock);
    OG_RETURN_IFERR(cs_write_stream_timeout(&channel->pipe, (char *)&io->request, sizeof(io->request), 0, 1000));
    if (request.operation == PARA_REPL_DATA) {
        OG_RETURN_IFERR(cs_write_stream_timeout(&channel->pipe, wire, wire_bytes, 0, 1000));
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
    if (channel->id == 0) {
        lsnd_abr_task_t *task = &group->sender->abr_task;
        cm_spin_lock(&task->lock, NULL);
        task->executing = OG_FALSE; /* pending task can be resent after the entire source reconnects */
        group->sender->para_abr_sequence = 0; /* old-tag replies cannot cross the closed socket */
        cm_spin_unlock(&task->lock);
    }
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

/* BUILD has no previous receiver position to anchor a missing slot. Require
 * the complete online inventory and an independently persisted CURRENT per lane.
 * The ordinary BUILD staging pass validates every group up to each captured end. */
static status_t para_repl_frozen_build_ends(knl_session_t *session, const para_repl_frozen_t *frozen,
    uint64 *ends)
{
    const para_repl_layout_t *layout = &frozen->layout;
    dtc_node_ctrl_t saved;
    OG_RETURN_IFERR(redo_mailbox_read_node(session, layout->source, &saved));
    if (saved.log_hwm != layout->file_hwm) {
        return OG_ERROR;
    }
    for (uint32 id = 0; id < layout->file_hwm; id++) {
        const log_file_t *file = &frozen->files[id];
        const log_file_head_t *head = &file->head;
        ends[id] = 0;
        if (layout->files[id].source_status != OG_SUCCESS || file->ctrl == NULL) {
            OG_LOG_RUN_ERR("[BUILD PARA] unavailable frozen source=%u slot=%u", layout->source, id);
            return OG_ERROR;
        }
        if (LOG_IS_DROPPED(file->ctrl->flg) || head->asn == 0 || head->asn == OG_INVALID_ASN) {
            continue;
        }
        if (head->block_size == 0 || head->rst_id != session->kernel->db.ctrl.core.resetlogs.rst_id ||
            (head->dbid != 0 && head->dbid != session->kernel->db.ctrl.core.dbid) ||
            head->write_pos / head->block_size > OG_INVALID_ID32) {
            return OG_ERROR;
        }
        ends[id] = ((uint64)head->asn << 32) | (head->write_pos / head->block_size);
    }
    for (uint32 lane = 0; lane < layout->lane_count; lane++) {
        const para_repl_pos_t *tail = &frozen->cuts[lane];
        uint32 slot = saved.para_log_last[lane];
        if (frozen->repair_reason[lane] != PARA_REPL_REPAIR_NONE || tail->asn == 0 ||
            slot >= layout->lanes[lane].file_count || layout->lanes[lane].file_ids[slot] != tail->file_id) {
            OG_LOG_RUN_ERR("[BUILD PARA] unconfirmed CURRENT source=%u lane=%u slot=%u", layout->source, lane, slot);
            return OG_ERROR;
        }
        const log_file_t *file = &frozen->files[tail->file_id];
        if (tail->end_offset == (uint64)file->ctrl->size) {
            continue;
        }
        /* Reform must already have reconciled the head. Never silently cut a
         * same-generation suffix, or extend the head while a node is joining. */
        aligned_buf_t block;
        OG_RETURN_IFERR(cm_aligned_malloc(file->ctrl->block_size, "BUILD frozen EOF", &block));
        status_t status = cm_read_device(file->ctrl->type, file->handle, tail->end_offset,
            block.aligned_buf, file->ctrl->block_size);
        if (status == OG_SUCCESS) {
            const log_group_t *next = (const log_group_t *)block.aligned_buf;
            if (next->rst_id == tail->rst_id && next->asn == tail->asn) {
                OG_LOG_RUN_ERR("[BUILD PARA] source=%u lane=%u ASN=%u has data beyond recovered end=%llu",
                    layout->source, lane, tail->asn, tail->end_offset);
                status = OG_ERROR;
            }
        }
        cm_aligned_free(&block);
        OG_RETURN_IFERR(status);
    }
    return OG_SUCCESS;
}

status_t para_repl_frozen_build_snapshot(knl_session_t *session, const para_repl_layout_t *layout,
    uint64 *ends, uint64 *cut)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PRIMARY(&session->kernel->db) ||
        layout == NULL || ends == NULL || cut == NULL || layout->source == session->kernel->id) {
        return OG_ERROR;
    }
    para_repl_frozen_t *frozen = calloc(1, sizeof(*frozen));
    if (frozen == NULL) {
        return OG_ERROR;
    }
    status_t status = para_repl_frozen_open(session, layout->source, frozen);
    if (status == OG_SUCCESS) {
        status = frozen->layout.signature == layout->signature && frozen->layout.file_hwm == layout->file_hwm ?
            para_repl_frozen_build_ends(session, frozen, ends) : OG_ERROR;
    }
    if (status == OG_SUCCESS) {
        *cut = frozen->lsn;
    }
    para_repl_frozen_close(frozen);
    return status;
}

typedef struct st_para_repl_relay {
    const para_repl_frozen_t *source;
    para_repl_send_group_t *group;
    para_repl_identity_t identity;
    cs_pipe_t pipe;
    uint64 sequence;
    uint64 barrier_id;
    date_t deadline;
} para_repl_relay_t;

static bool32 para_repl_result_valid(const para_repl_channel_resp_t *resp)
{
    if (resp->result != PARA_REPL_WAIT_REUSE) {
        return resp->result <= PARA_REPL_NEED_REPAIR;
    }
    return resp->request.operation == PARA_REPL_SWITCH && !resp->data_ready &&
        resp->request.range.lane < CPU_SEG_MAX_NUM &&
        resp->reuse_lsn != 0 && resp->reuse_lsn != OG_INVALID_ID64;
}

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
        if (relay->source != NULL && request->operation != PARA_REPL_BIND &&
            request->range.lane < relay->source->layout.lane_count &&
            relay->source->repair_reason[request->range.lane] == PARA_REPL_REPAIR_NONE) {
            request->source_tail = relay->source->cuts[request->range.lane];
            request->source_lsn = relay->source->lsn;
            request->flush_lag_ms = request->replay_lag_ms = -1;
        }
        const char *wire;
        uint32 wire_bytes;
        para_repl_send_channel_t *channel = &relay->group->channels[0];
        OG_RETURN_IFERR(para_repl_encode_payload(relay->group->sender->dest_info.compress_alg, request, payload,
            &channel->wire_payload, &channel->wire_capacity, &wire, &wire_bytes));
        io.request.body = *request;
        io.request.header.type = REP_PARA_CHANNEL_REQ;
        io.request.header.size = sizeof(io.request) + wire_bytes;
        OG_RETURN_IFERR(cs_write_stream_timeout(&relay->pipe, (char *)&io.request, sizeof(io.request), 0, 1000));
        if (request->range.bytes != 0) {
            OG_RETURN_IFERR(cs_write_stream_timeout(&relay->pipe, wire, wire_bytes, 0, 1000));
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
            response->padding != 0 || response->route_reserved != 0 || !para_repl_result_valid(response) ||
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
        if (response->result == PARA_REPL_RETRY || response->result == PARA_REPL_WAIT_REUSE) {
            return OG_EAGAIN; /* Other lanes and prefix certificates must be able to make progress. */
        }
        relay->deadline = cm_monotonic_now() + 30 * MICROSECS_PER_SECOND;
        if (request->operation != PARA_REPL_BIND) {
            *durable = response->durable;
        }
        return OG_SUCCESS;
    }
}

static status_t para_repl_relay_source(para_repl_relay_t *relay, para_repl_frozen_t *frozen, aligned_buf_t *payload)
{
    uint32 capacity = SIZE_M(2);
    relay->source = frozen;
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
                &request.range, payload, &capacity, PARA_REPL_MAX_PAYLOAD, &sealed, &request.next);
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
            status_t status = para_repl_relay_rpc(relay, &request, payload->aligned_buf, &ends[lane]);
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
    if (group->identity.cascading) return; /* serial-compatible: never relay another node's source */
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
                status = para_repl_relay_source(&relay, frozen, &payload);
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
            cm_spin_lock(&group->lock, NULL);
            bool32 control = channel->id == 0 && group->channels_ready && !group->reconnecting && !group->stopping;
            bool32 backup_current = group->backup_generation == group->identity.generation;
            uint64 applied_lsn = group->applied_lsn;
            cm_spin_unlock(&group->lock);
            if (control &&
                lsnd_para_send_control(group->sender, &channel->pipe, backup_current, applied_lsn) != OG_SUCCESS) {
                para_repl_sender_reconnect(group->sender);
                break;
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

/* Readiness is a hint only. Poll outside both locks and never dereference
 * a saved channel or receive from a saved descriptor after a reconnect. */
void para_repl_wait_readable(para_repl_ack_wait_t *wait)
{
#ifndef WIN32
    (void)poll(wait->sockets, wait->count, 1);
#else
    cm_sleep(1);
#endif
}

#ifndef WIN32
/* A commit drops the registry latch before sleeping. The notification word
 * must outlive reconnects and destination removal. Only peer_end proves ACK. */
static atomic32_t g_para_repl_ack_seq[CPU_SEG_MAX_NUM];
#endif

/* Under group->lock, after matching generation, channel, sequence and request.
 * A wait completes the RPC only. Only a validated SWITCH can advance peer_end. */
static void para_repl_switch_wait(para_repl_send_group_t *group, const para_repl_channel_resp_t *resp)
{
    uint32 lane = resp->request.range.lane;
    uint64 bit = UINT64_C(1) << lane;
    para_repl_reuse_wait_t *wait = &group->reuse_wait[lane];
    lsnd_t *sender = group->sender;
    date_t now = cm_monotonic_now();
    if (resp->result == PARA_REPL_WAIT_REUSE) {
        if (!(group->reuse_mask & bit)) {
            group->reuse_mask |= bit;
            *wait = (para_repl_reuse_wait_t){resp->request.next, resp->reuse_lsn, now};
            OG_LOG_RUN_INF("[PARA REPL] WAIT_REUSE source=%u dest=%u lane=%u file=%u next_asn=%u target_lsn=%llu",
                group->identity.src_node_id, sender->dest_info.attr_idx, lane, wait->next.file_id, wait->next.asn,
                (unsigned long long)wait->target_lsn);
        }
        if (MODE_MAX_AVAILABILITY(&sender->session->kernel->db) &&
            sender->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC) {
            group->reuse_degraded = OG_TRUE;
            sender->tmp_async = OG_TRUE;
        }
    }
    if (!(group->reuse_mask & bit)) {
        return;
    }
    if (!resp->data_ready) {
        group->reuse_probe[lane] = now + PARA_REPL_REUSE_PROBE_US;
        return;
    }
    group->reuse_mask &= ~bit;
    OG_LOG_RUN_INF("[PARA REPL] WAIT_REUSE released source=%u dest=%u lane=%u file=%u wait_ms=%llu",
        group->identity.src_node_id, sender->dest_info.attr_idx, lane, wait->next.file_id,
        (unsigned long long)((now - wait->since) / MICROSECS_PER_MILLISEC));
}

/* Called only by the existing global ACK receiver, with the lsnd registry pinned. */
bool32 para_repl_sender_poll(lsnd_t *sender, para_repl_ack_wait_t *wait)
{
    para_repl_send_group_t *group = sender->para_group;
#ifndef WIN32
    uint64 wake_lanes = 0;
    const bool32 lane_notify = !MODE_MAX_PERFORMANCE(&sender->session->kernel->db);
#else
    const bool32 lane_notify = OG_FALSE;
#endif
    bool32 worked = OG_FALSE;
    cm_spin_lock(&group->lock, NULL);
    for (uint32 i = 0; i < group->identity.channel_count && !group->reconnecting && !group->stopping; i++) {
        para_repl_send_channel_t *channel = &group->channels[i];
        int32 received = 0;
        if (!channel->readable) {
            continue;
        }
        /* A bounded partial-frame read: a slow peer cannot block all other channels. */
        bool32 auxiliary = channel->received >= sizeof(rep_msg_header_t) &&
            channel->io->response.header.type != REP_PARA_CHANNEL_RESP;
        uint32 size = channel->received < sizeof(rep_msg_header_t) ? sizeof(rep_msg_header_t) :
            (auxiliary ? channel->io->response.header.size : sizeof(channel->io->response));
        char *target = auxiliary ? channel->control + channel->received - sizeof(rep_msg_header_t) :
            (char *)&channel->io->response + channel->received;
        /* Both transports are nonblocking. SSL may have plaintext pending with no socket POLLIN. */
        status_t status = para_repl_receive_available(channel, target, size - channel->received, &received);
        if (status != OG_SUCCESS || received < 0) {
            para_repl_sender_error_locked(channel, PARA_REPL_ERROR_ACK, OG_ERROR);
            para_repl_reset_group(group);
            break;
        }
        if (received == 0) {
#ifndef WIN32
            if (channel->pipe.type == CS_TYPE_TCP && wait->count < CPU_SEG_MAX_NUM) {
                wait->sockets[wait->count++] = (struct pollfd){channel->pipe.link.tcp.sock, POLLIN, 0};
            }
#endif
            continue;
        }
        worked = OG_TRUE;
        channel->received += (uint32)received;
        rep_msg_header_t *header = &channel->io->response.header;
        bool32 normal = header->type == REP_PARA_CHANNEL_RESP && header->size == sizeof(channel->io->response);
        bool32 abr = channel->id == 0 && group->channels_ready && header->type == REP_ABR_RESP &&
            header->size == sizeof(*header) + sizeof(rep_abr_resp_t) + sender->session->kernel->attr.page_size;
        bool32 backup = channel->id == 0 && group->channels_ready && header->type == REP_RECORD_BACKUPSET_REQ &&
            header->size == sizeof(*header) + sizeof(bak_record_t);
        if (channel->received >= sizeof(*header) && (!normal && !abr && !backup)) {
            para_repl_sender_error_locked(channel, PARA_REPL_ERROR_ACK, OG_ERROR);
            para_repl_reset_group(group);
            break;
        }
        if (channel->received >= sizeof(*header) && !normal) {
            if (channel->received == header->size) {
                status = lsnd_para_receive_control(sender, header->type, channel->control,
                    header->size - sizeof(*header));
                if (status == OG_SUCCESS && backup) {
                    group->backup_generation = group->identity.generation;
                }
                channel->received = 0;
                channel->last_reply = cm_monotonic_now();
                if (status != OG_SUCCESS) {
                    para_repl_sender_error_locked(channel, PARA_REPL_ERROR_ACK, status);
                    para_repl_reset_group(group);
                    break;
                }
            }
            continue;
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
            !para_repl_result_valid(resp) || resp->padding != 0 || resp->route_reserved != 0 ||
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
        group->applied_lsn = MAX(group->applied_lsn, resp->applied_lsn);
        group->checkpoint_lsn = MAX(group->checkpoint_lsn, resp->checkpoint_lsn);
        /* A local sampling tick does not prove the standby has replied. */
        if (channel->id == 0 && resp->data_ready && resp->channels_ready) {
            para_repl_watch_apply(&group->apply_watch, group->applied_lsn,
                group->peer_complete_frontier, cm_monotonic_now());
        }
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
#ifndef WIN32
            if (lane_notify) {
                wake_lanes |= UINT64_C(1) << lane;
            }
#endif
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
        if (resp->request.operation == PARA_REPL_SWITCH && !group->reconnecting) {
            para_repl_switch_wait(group, resp);
        }
        channel->error_stage = PARA_REPL_ERROR_NONE;
        channel->error_result = OG_SUCCESS;
        channel->acknowledged = resp->request.sequence;
        if (resp->request.operation == PARA_REPL_DATA) {
            channel->ack_latency_us = (uint64)(cm_monotonic_now() -
                channel->pending_time[resp->request.sequence % PARA_REPL_SEND_WINDOW]);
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
                /* QUERY restores offsets, but cannot prove catch-up after WAIT_REUSE. */
                if (!group->reuse_degraded) {
                    sender->tmp_async = OG_FALSE;
                }
            }
        }
        if (sender->tmp_async && group->reuse_mask == 0 && resp->data_ready) {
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
                group->reuse_degraded = OG_FALSE;
                sender->tmp_async = OG_FALSE;
                OG_LOG_RUN_INF("[PARA REPL] durable ACK caught up source=%u destination=%u",
                    group->identity.src_node_id, sender->dest_info.attr_idx);
            }
        }
        if (!lane_notify) {
            cm_notify_eventfd(&sender->session->kernel->lsnd_ctx.eventfd);
        }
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
#ifndef WIN32
    /* Wake outside the group lock so waiters can immediately recheck coverage. */
    while (wake_lanes != 0) {
        uint32 lane = (uint32)__builtin_ctzll(wake_lanes);
        wake_lanes &= wake_lanes - 1;
        (void)cm_atomic32_inc(&g_para_repl_ack_seq[lane]);
        cm_futex_wake_value(&g_para_repl_ack_seq[lane], CM_FUTEX_WAKE_ALL);
    }
#endif
    return worked;
}

static uint64 para_repl_archive_peer_limit(knl_session_t *session, uint64 checkpoint,
    uint32 lane, const para_repl_pos_t *empty)
{
    if (!para_log_dual_cluster_enabled(session) ||
        (!DB_IS_PRIMARY(&session->kernel->db) && !DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) ||
        session->kernel->attr.arch_ignore_standby || para_repl_cascade_terminal(session)) {
        return checkpoint;
    }
    lsnd_context_t *registry = &session->kernel->lsnd_ctx;
    cm_latch_s(&registry->latch, session->id, OG_FALSE, NULL);
    for (uint32 dest = 1; dest < OG_MAX_ARCH_DEST && checkpoint != 0; dest++) {
        const arch_attr_t *attr = &session->kernel->attr.arch_attr[dest];
        if (!attr->enable || attr->dest_mode != LOG_ARCH_DEST_SERVICE ||
            (DB_IS_PRIMARY(&session->kernel->db) ? attr->role_valid == VALID_FOR_STANDBY_ROLE :
                (attr->role_valid == VALID_FOR_PRIMARY_ROLE || attr->net_mode != LOG_NET_TRANS_MODE_ASYNC))) {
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
    if (!para_log_dual_cluster_enabled(session) ||
        (!DB_IS_PRIMARY(&session->kernel->db) && !DB_IS_PHYSICAL_STANDBY(&session->kernel->db)) ||
        lane >= session->kernel->db.ctrl.core.para_log_groups || asn == 0 || asn == OG_INVALID_ASN) {
        return OG_FALSE;
    }
    para_repl_pos_t empty = {rst_id, asn, 0, 0, 0};
    /* An empty generation still provides the ASN+1 bridge for source resume.
     * Keep it until every enabled peer has acknowledged a later generation. */
    return para_repl_archive_peer_limit(session, 1, lane, &empty) == 1;
}

/* Caller holds the sender registry latch. A disconnected AFFIRM destination
 * still counts in maximum protection, even while its group is being rebuilt. */
uint32 para_repl_protection_destinations(knl_session_t *session, uint32 quorum, uint32 *affirm)
{
    uint32 count = 0;
    *affirm = 0;
    for (uint32 i = 1; i < OG_MAX_ARCH_DEST; i++) {
        const arch_attr_t *attr = &session->kernel->attr.arch_attr[i];
        if (!attr->enable || attr->dest_mode != LOG_ARCH_DEST_SERVICE || attr->role_valid == VALID_FOR_STANDBY_ROLE ||
            (quorum == 0 && attr->net_mode != LOG_NET_TRANS_MODE_SYNC)) {
            continue;
        }
        count++;
        *affirm += (attr->affirm_mode == LOG_ARCH_AFFIRM);
    }
    return count;
}

static bool32 para_repl_commit_satisfied(bool32 protection, uint32 quorum, uint32 eligible, uint32 covered,
    uint32 affirm, uint32 affirm_covered)
{
    if (!protection && eligible == 0) {
        return OG_TRUE;
    }
    if (quorum != 0) {
        return covered >= (protection ? quorum : MIN(quorum, eligible));
    }
    return affirm != 0 ? affirm_covered == affirm : covered != 0;
}
status_t para_repl_wait_commit(knl_session_t *session)
{
    if (!para_log_dual_cluster_enabled(session) || !DB_IS_PRIMARY(&session->kernel->db)) {
        return OG_SUCCESS;
    }
    if (MODE_MAX_PERFORMANCE(&session->kernel->db) || session->curr_lrc < 0) {
        return OG_SUCCESS;
    }
    /* Dictionary initialization precedes lsnd_init. CREATE DATABASE also installs
     * catalog scripts and its install record before the first standby BUILD. */
    if (MODE_MAX_PROTECTION(&session->kernel->db) && (session->kernel->db.status == DB_STATUS_INIT_PHASE2 ||
        (session->bootstrap && !session->kernel->db.ctrl.core.build_completed) || session->para_install_commit)) {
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
        repl_mode_t mode = session->kernel->db.ctrl.core.protect_mode;
        if (lsnd_para_wait_should_exit(session) || !DB_IS_PRIMARY(&session->kernel->db) ||
            mode == MAXIMUM_PERFORMANCE) {
            return OG_SUCCESS; /* Match serial wait interruption after local redo is durable. */
        }
        bool32 protection = mode == MAXIMUM_PROTECTION;
        uint32 eligible = 0, covered = 0, affirm = 0, affirm_covered = 0;
#ifndef WIN32
        atomic32_t *wake_seq = NULL;
        uint32 expected = 0;
#endif
        uint32 quorum = session->kernel->attr.quorum_any;
        cm_latch_s(&registry->latch, session->id, OG_FALSE, NULL);
        if (protection && quorum == 0) {
            (void)para_repl_protection_destinations(session, quorum, &affirm);
        }
        for (uint32 i = 0; i < registry->standby_num; i++) {
            lsnd_t *sender = registry->lsnd[i];
            if (sender == NULL || sender->para_group == NULL || sender->is_disable ||
                (quorum == 0 && sender->dest_info.sync_mode != LOG_NET_TRANS_MODE_SYNC) ||
                (protection && !lsnd_para_destination_valid(sender))) {
                continue;
            }
            para_repl_send_group_t *group = sender->para_group;
            cm_spin_lock(&group->lock, NULL);
            /* In protection mode a recovering sender can satisfy this transaction
             * before it catches up with unrelated writes on other lanes. */
            bool32 ready = group->channels_ready && !group->reconnecting;
            ready &= protection ? !group->stopping && !__atomic_load_n(&sender->para_needs_repair, __ATOMIC_ACQUIRE) :
                !sender->tmp_async;
            bool32 done = ready;
            for (uint32 lane = 0; lane < lanes && done; lane++) {
                if (mask & (UINT64_C(1) << lane)) {
                    uint32 owner = group->plan.owner[lane];
                    if (protection && !(group->channels[owner].queried_lanes & (UINT64_C(1) << lane))) {
                        done = OG_FALSE;
                        break;
                    }
                    done = para_repl_cut_covered(group->layout, lane, &group->peer_end[lane], &cuts[lane]);
#ifndef WIN32
                    /* Snapshot under the same lock as peer_end to close the
                     * check-to-sleep race. Always recheck all cuts on wake. */
                    if (!done && wake_seq == NULL) {
                        wake_seq = &g_para_repl_ack_seq[lane];
                        expected = (uint32)cm_atomic32_get(wake_seq);
                    }
#endif
                }
            }
            if (!protection && ready && !done && sender->dest_info.sync_mode == LOG_NET_TRANS_MODE_SYNC &&
                cm_monotonic_now() - begin >=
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
                    affirm += !protection;
                    affirm_covered += done;
                }
            }
            cm_spin_unlock(&group->lock);
        }
        cm_unlatch(&registry->latch, NULL);
        if (para_repl_commit_satisfied(protection, quorum, eligible, covered, affirm, affirm_covered)) {
            return OG_SUCCESS;
        }
#ifndef WIN32
        if (wake_seq != NULL) {
            (void)cm_futex_wait_value(wake_seq, expected, 1);
        } else {
            cm_timedwait_eventfd(&registry->eventfd, 1);
        }
#else
        cm_timedwait_eventfd(&registry->eventfd, 1);
#endif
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
        cm_aligned_free(&group->channels[i].wire_payload);
        free(group->channels[i].control);
        if (group->channels[i].wakeup_ready) {
            cm_release_eventfd(&group->channels[i].wakeup);
        }
        para_repl_free_local(group->channels[i].io, sizeof(para_repl_channel_io_t), group->channels[i].io_on_numa);
    }
    free(group->channels);
    free(group->history);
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
    bool32 cascading = DB_IS_PHYSICAL_STANDBY(&session->kernel->db);
    if ((!DB_IS_PRIMARY(&session->kernel->db) && !cascading) ||
        (cascading && attr->net_mode != LOG_NET_TRANS_MODE_ASYNC) || lanes > CPU_SEG_MAX_NUM || count == 0) {
        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "parallel dual-cluster sender role or layout");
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
    sender->dest_info.compress_alg = attr->compress_alg;
    knl_securec_check(strcpy_sp(sender->dest_info.peer_host, sizeof(sender->dest_info.peer_host), attr->service.host));
    knl_securec_check(strcpy_sp(sender->dest_info.local_host, sizeof(sender->dest_info.local_host), attr->local_host));
    para_repl_send_group_t *group = calloc(1, sizeof(*group));
    if (group == NULL) {
        return OG_ERROR;
    }
    sender->para_group = group;
    __atomic_store_n(&sender->para_needs_repair, OG_FALSE, __ATOMIC_RELEASE);
    group->sender = sender;
    group->history = calloc(PARA_REPL_LAG_SAMPLES, sizeof(*group->history));
    if (group->history == NULL) {
        para_repl_sender_stop(sender);
        return OG_ERROR;
    }
    group->recovery_source = OG_INVALID_ID32;
    group->identity.version = PARA_REPL_CHANNEL_VERSION;
    group->identity.mapping_version = PARA_REPL_MAPPING_VERSION;
    group->identity.src_node_id = session->kernel->id;
    group->identity.lane_count = lanes;
    group->identity.channel_count = count;
    group->identity.generation = 1;
    group->layout = calloc(1, sizeof(*group->layout));
    if (group->layout == NULL || para_repl_load_layout(session, session->kernel->id, !cascading,
        group->layout) != OG_SUCCESS) {
        para_repl_sender_stop(sender);
        return OG_ERROR;
    }
    if (cascading) {
        for (uint32 lane = 0; lane < lanes; lane++) group->layout->lanes[lane].home_numa = 0;
    }
    if (para_repl_make_plan(group->layout, count, &group->plan) != OG_SUCCESS) {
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
        if (i == 0) {
            group->channels[i].control_capacity = MAX(sizeof(bak_record_t),
                sizeof(rep_abr_resp_t) + session->kernel->attr.page_size);
            group->channels[i].control = malloc(group->channels[i].control_capacity);
            if (group->channels[i].control == NULL) {
                para_repl_sender_stop(sender);
                return OG_ERROR;
            }
        }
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
            group->apply_watch = (para_apply_watch_t){0};
            knl_securec_check(memset_sp(group->received, sizeof(group->received), 0, sizeof(group->received)));
            knl_securec_check(memset_sp(group->observations, sizeof(group->observations), 0, sizeof(group->observations)));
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
    if (slot->group != NULL && !slot->group->closing && !slot->context.thread.closed && slot->batches != NULL) {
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
    para_repl_rx_batch_t *job = slot->job;
    para_repl_channel_req_t *request = &job->frames[0].io.request.body;
    para_repl_channel_resp_t *response = &job->frames[0].io.response.body;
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
        case PARA_REPL_DATA: {
            const para_repl_range_t *ranges[PARA_REPL_SEND_WINDOW];
            for (uint32 i = 0; i < job->count; i++) {
                ranges[i] = &job->frames[i].io.request.body.range;
            }
            status = para_repl_store_append(session, store, ranges, job->count,
                job->payload.aligned_buf, job->bytes, &response->durable);
            break;
        }
        case PARA_REPL_SWITCH:
            status = para_repl_store_switch(session, store, request->range.lane, &request->range.start,
                &request->next, &response->reuse_lsn);
            if (status == OG_EAGAIN && response->reuse_lsn != 0) {
                response->result = PARA_REPL_WAIT_REUSE;
                return OG_SUCCESS;
            }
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
                memcmp(&request->range.start, &store->lanes[lane].durable, sizeof(para_repl_pos_t)) != 0 ||
                para_repl_flush_lane_head(session, store, lane) != OG_SUCCESS) {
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
    if (status == OG_SUCCESS && request->operation == PARA_REPL_DATA) {
        /* The receiver may already have observed the next batch. Never move
         * its receive watermark back to the writer's durable position. */
        rcy_throughput_note_recv(job->bytes);
    } else if (status == OG_SUCCESS) {
        cm_spin_lock(&mgr->lock, NULL);
        slot->group->received[request->range.lane] = response->durable;
        cm_spin_unlock(&mgr->lock);
    }
    return status;
}

/* The channel owns its group reference until both helper threads join.
 * Periodic mirror writes must not queue lane zero's DATA behind DSS IO.
 * SWITCH, FINAL and barrier callers still publish synchronously under the
 * same store publication latch. */
static void para_repl_receiver_publish(thread_t *thread)
{
    para_repl_receiver_t *slot = thread->argument;
    knl_session_t *session = slot->context.session;
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    cm_set_thread_name("para_publish");
    while (!thread->closed) {
        cm_sleep(5);
        cm_spin_lock(&mgr->lock, NULL);
        para_repl_store_t *store = slot->group->closing ? NULL : slot->group->store;
        cm_spin_unlock(&mgr->lock);
        if (store == NULL || thread->closed) {
            continue;
        }
        status_t published = para_repl_store_publish(session, store);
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
    }
}

static void para_repl_receiver_writer(thread_t *thread)
{
    para_repl_receiver_t *slot = thread->argument;
    cm_set_thread_name("para_recv_io");
    para_repl_bind_numa(slot->local_numa);
    while (!thread->closed) {
        if (__atomic_load_n(&slot->job_state, __ATOMIC_ACQUIRE) != 1) {
            cm_timedwait_eventfd(&slot->work_event, 1);
            continue;
        }
        slot->job_result = para_repl_receiver_apply(slot);
        __atomic_store_n(&slot->job_state, 2, __ATOMIC_RELEASE);
        cm_notify_eventfd(&slot->done_event);
    }
}

static status_t para_repl_receiver_submit(para_repl_receiver_t *slot, para_repl_rx_batch_t *batch)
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
        if (slot->identity.channel_id == 0) {
            if (cm_create_thread(para_repl_receiver_publish, 0, slot, &slot->publisher) != OG_SUCCESS) {
                return OG_ERROR;
            }
            slot->publisher_started = OG_TRUE;
        }
    }
    slot->job = batch;
    __atomic_store_n(&slot->job_state, 1, __ATOMIC_RELEASE);
    cm_notify_eventfd(&slot->work_event);
    return OG_SUCCESS;
}

static status_t para_repl_receiver_wait(para_repl_receiver_t *slot)
{
    while (__atomic_load_n(&slot->job_state, __ATOMIC_ACQUIRE) != 2) {
        if (slot->context.thread.closed) {
            return OG_ERROR;
        }
        cm_timedwait_eventfd(&slot->done_event, 1);
    }
    __atomic_store_n(&slot->job_state, 0, __ATOMIC_RELEASE);
    return slot->job_result;
}

void para_repl_backup_trigger(knl_session_t *session)
{
    if (!para_log_dual_cluster_enabled(session)) {
        return;
    }
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_recv_mgr_t *parallel = mgr->para_channels;
    if (parallel != NULL && parallel->backup_task.status == BAK_TASK_DONE) {
        parallel->backup_task.failed = OG_TRUE;
        parallel->backup_task.error_no = ERR_SEND_RECORD_REQ_FAILED;
        for (uint32 source = 0; source < OG_MAX_INSTANCES; source++) {
            para_repl_recv_group_t *group = &parallel->sources[source];
            para_repl_receiver_t *slot = group->channels[0];
            if (slot == NULL || !slot->ready || group->closing || group->ready_count != group->identity.channel_count) {
                continue;
            }
            parallel->backup_source = source;
            parallel->backup_generation = group->identity.generation;
            parallel->backup_nonce = group->identity.process_nonce;
            parallel->backup_task.failed = OG_FALSE;
            parallel->backup_task.status = BAK_TASK_WAIT_PROCESS;
            break;
        }
    }
    cm_spin_unlock(&mgr->lock);
}

status_t para_repl_backup_wait(knl_session_t *session)
{
    if (!para_log_dual_cluster_enabled(session)) {
        return OG_ERROR;
    }
    lrcv_mgr_t *mgr = &session->kernel->lrcv_mgr;
    for (;;) {
        cm_spin_lock(&mgr->lock, NULL);
        para_repl_recv_mgr_t *parallel = mgr->para_channels;
        rep_bak_task_t task = {0};
        if (parallel != NULL && !parallel->closing) {
            task = parallel->backup_task;
        } else {
            task.failed = OG_TRUE;
            task.error_no = ERR_SEND_RECORD_REQ_FAILED;
        }
        cm_spin_unlock(&mgr->lock);
        if (session->canceled || session->killed) {
            cm_spin_lock(&mgr->lock, NULL);
            parallel = mgr->para_channels;
            if (parallel != NULL && parallel->backup_task.status != BAK_TASK_DONE) {
                /* The legacy backup reply has no request token. Close this
                 * generation before another backup may reuse the task. */
                para_repl_close_recv_group(&parallel->sources[parallel->backup_source]);
                parallel->backup_task.failed = OG_TRUE;
                parallel->backup_task.error_no = ERR_SEND_RECORD_REQ_FAILED;
                parallel->backup_task.status = BAK_TASK_DONE;
            }
            cm_spin_unlock(&mgr->lock);
            OG_THROW_ERROR(session->canceled ? ERR_OPERATION_CANCELED : ERR_OPERATION_KILLED);
            return OG_ERROR;
        }
        if (task.status == BAK_TASK_DONE) {
            if (task.failed) {
                OG_THROW_ERROR(task.error_no);
                return OG_ERROR;
            }
            return OG_SUCCESS;
        }
        cm_sleep(10);
    }
}

static status_t para_repl_receiver_backup(para_repl_receiver_t *slot)
{
    lrcv_mgr_t *mgr = &slot->context.session->kernel->lrcv_mgr;
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_recv_mgr_t *parallel = mgr->para_channels;
    bool32 send = slot->ready && slot->identity.channel_id == 0 && !slot->group->closing &&
        parallel->backup_source == slot->identity.src_node_id &&
        parallel->backup_nonce == slot->identity.process_nonce &&
        parallel->backup_generation == slot->identity.generation && parallel->backup_task.status == BAK_TASK_WAIT_PROCESS;
    if (send) {
        parallel->backup_task.status = BAK_TASK_WAIT_RESPONSE;
    }
    cm_spin_unlock(&mgr->lock);
    return send ? lrcv_send_record_backupset(&slot->context) : OG_SUCCESS;
}

static status_t para_repl_receiver_control(para_repl_receiver_t *slot, const rep_msg_header_t *header, uint32 timeout)
{
    if (!slot->ready || slot->identity.channel_id != 0 || slot->group == NULL) {
        return OG_ERROR;
    }
    union { rep_abr_req_t abr; bool32 failed; } body;
    uint32 size = header->size - sizeof(*header);
    if (!((header->type == REP_ABR_REQ && size == sizeof(body.abr)) ||
          (header->type == REP_RECORD_BACKUPSET_RESP && size == sizeof(body.failed)))) {
        return OG_ERROR;
    }
    int32 received;
    OG_RETURN_IFERR(cs_read_stream_cancelable(slot->context.pipe, (char *)&body, timeout, size,
        &received, para_repl_receiver_canceled, &slot->context));
    if (received < 0 || (uint32)received != size) {
        return OG_ERROR;
    }
    if (header->type == REP_ABR_REQ) {
        return lrcv_para_receive_control(&slot->context, &body.abr);
    }
    if (body.failed > OG_TRUE) {
        return OG_ERROR;
    }
    lrcv_mgr_t *mgr = &slot->context.session->kernel->lrcv_mgr;
    cm_spin_lock(&mgr->lock, NULL);
    para_repl_recv_mgr_t *parallel = mgr->para_channels;
    if (parallel->backup_source == slot->identity.src_node_id &&
        parallel->backup_nonce == slot->identity.process_nonce &&
        parallel->backup_generation == slot->identity.generation && parallel->backup_task.status == BAK_TASK_WAIT_RESPONSE) {
        parallel->backup_task.failed = body.failed;
        parallel->backup_task.error_no = body.failed ? ERR_RECORD_BACKUP_FAILED : 0;
        parallel->backup_task.status = BAK_TASK_DONE;
    }
    cm_spin_unlock(&mgr->lock);
    return OG_SUCCESS;
}

static status_t para_repl_rx_reserve(para_repl_rx_batch_t *batch, uint32 bytes)
{
    if (bytes == 0 || bytes > PARA_REPL_MAX_PAYLOAD ||
        (batch->count != 0 && (bytes > PARA_REPL_SEND_BYTES || batch->bytes > PARA_REPL_SEND_BYTES - bytes))) {
        return OG_ERROR;
    }
    uint32 needed = batch->bytes + bytes;
    if (needed <= batch->capacity) {
        return OG_SUCCESS;
    }
    uint32 capacity = MAX(needed, MIN(batch->capacity * 2, PARA_REPL_SEND_BYTES));
    aligned_buf_t buf = {0};
    OG_RETURN_IFERR(cm_aligned_malloc(capacity, "parallel receiver payload", &buf));
    if (batch->bytes != 0) {
        knl_securec_check(memcpy_sp(buf.aligned_buf, capacity, batch->payload.aligned_buf, batch->bytes));
    }
    cm_aligned_free(&batch->payload);
    batch->payload = buf;
    batch->capacity = capacity;
    return OG_SUCCESS;
}

/* Never enter a blocking read with an ACK outstanding. A fragmented frame,
 * a control message or an opaque transport drains the writer first. The
 * normal receive path still validates every header and decoded payload. */
static bool32 para_repl_rx_available(para_repl_receiver_t *slot, para_repl_rx_batch_t *batch)
{
#ifndef WIN32
    cs_pipe_t *pipe = slot->context.pipe;
    if (pipe->type != CS_TYPE_TCP || batch->count + slot->job->count >= PARA_REPL_SEND_WINDOW ||
        batch->bytes >= PARA_REPL_SEND_BYTES || slot->job->bytes >= PARA_REPL_SEND_BYTES - batch->bytes ||
        __atomic_load_n(&slot->job_state, __ATOMIC_ACQUIRE) == 2) {
        return OG_FALSE;
    }
    int sock = pipe->link.tcp.sock;
    int available = 0;
    if (ioctl(sock, FIONREAD, &available) != 0) {
        return OG_FALSE;
    }
    if (available == 0 && batch->count == 0 && slot->done_event.efd >= 0) {
        /* Wake on either input or I/O completion, never wait to fill a batch. */
        struct pollfd fds[2] = {{sock, POLLIN, 0}, {slot->done_event.efd, POLLIN, 0}};
        if (poll(fds, 2, 1) <= 0) {
            return OG_FALSE;
        }
        if (fds[1].revents & POLLIN) {
            /* Consume the notification even if wait() observes DONE immediately.
             * Otherwise an old completion would wake the next batch's poll. */
            cm_timedwait_eventfd(&slot->done_event, 0);
        }
        if (!(fds[0].revents & POLLIN) || ioctl(sock, FIONREAD, &available) != 0) {
            return OG_FALSE;
        }
    }
    para_repl_channel_io_t peek;
    if (available < (int)sizeof(peek.request) ||
        recv(sock, (char *)&peek.request, sizeof(peek.request), MSG_PEEK | MSG_DONTWAIT) != (int)sizeof(peek.request) ||
        peek.request.header.type != REP_PARA_CHANNEL_REQ || peek.request.header.size > (uint32)available ||
        peek.request.body.operation != PARA_REPL_DATA ||
        peek.request.body.range.bytes > PARA_REPL_SEND_BYTES - batch->bytes - slot->job->bytes) {
        return OG_FALSE;
    }
    if (batch->count == 0) {
        return OG_TRUE;
    }
    const para_repl_range_t *first = &batch->frames[0].io.request.body.range;
    const para_repl_range_t *next = &peek.request.body.range;
    return next->lane == first->lane && para_repl_same_file(&first->start, &next->start) &&
        next->start.end_offset >= first->start.end_offset &&
        next->start.end_offset - first->start.end_offset == batch->bytes;
#else
    return OG_FALSE;
#endif
}

static status_t para_repl_rx_reply(para_repl_receiver_t *slot, para_repl_rx_frame_t *frame)
{
    para_repl_channel_io_t *io = &frame->io;
    OG_RETURN_IFERR(cs_write_stream_timeout(slot->context.pipe, (char *)&io->response,
        sizeof(io->response), 0, 1000));
    return io->response.body.result == PARA_REPL_NEED_REPAIR ? OG_ERROR : OG_SUCCESS;
}

static status_t para_repl_rx_drain(para_repl_receiver_t *slot)
{
    para_repl_rx_batch_t *job = slot->job;
    OG_RETURN_IFERR(para_repl_receiver_wait(slot));
    para_repl_channel_resp_t *result = &job->frames[0].io.response.body;
    if (result->request.operation == PARA_REPL_DATA && !result->data_ready) {
        /* A DATA retry invalidates all later ranges, including the fill buffer. */
        OG_RETURN_IFERR(para_repl_rx_reply(slot, &job->frames[0]));
        return OG_ERROR;
    }
    if (job->count > 1) {
        para_repl_pos_t end = result->request.range.start;
        end.end_offset += job->bytes;
        if (memcmp(&end, &result->durable, sizeof(end)) != 0) {
            return OG_ERROR;
        }
    }
    for (uint32 i = 0; i < job->count; i++) {
        para_repl_channel_resp_t *reply = &job->frames[i].io.response.body;
        if (job->count > 1) {
            /* The sender matches each descriptor and exact endpoint in order. */
            reply->durable = reply->request.range.start;
            reply->durable.end_offset += reply->request.range.bytes;
            reply->data_ready = OG_TRUE;
        }
        OG_RETURN_IFERR(para_repl_rx_reply(slot, &job->frames[i]));
    }
    job->count = 0;
    job->bytes = 0;
    slot->job = NULL;
    return OG_SUCCESS;
}

static status_t para_repl_rx_dispatch(para_repl_receiver_t *slot, para_repl_rx_batch_t **fill)
{
    para_repl_rx_batch_t *batch = *fill;
    if (slot->job != NULL) {
        if (para_repl_rx_available(slot, batch)) {
            return OG_SUCCESS;
        }
        OG_RETURN_IFERR(para_repl_rx_drain(slot));
        OG_RETURN_IFERR(para_repl_receiver_ready(slot));
        if (slot->identity.channel_id == 0) {
            OG_RETURN_IFERR(para_repl_receiver_backup(slot));
        }
    }
    uint32 op = batch->frames[0].io.request.body.operation;
    if (op == PARA_REPL_BIND) {
        batch->count = 0;
        return para_repl_rx_reply(slot, &batch->frames[0]);
    }
    OG_RETURN_IFERR(para_repl_receiver_submit(slot, batch));
    para_repl_rx_batch_t *next = &slot->batches[batch == slot->batches ? 1 : 0];
    if (op == PARA_REPL_DATA && para_repl_rx_available(slot, next)) {
        *fill = next;
        return OG_SUCCESS;
    }
    return para_repl_rx_drain(slot);
}
static status_t para_repl_receiver_run(lrcv_context_t *receiver)
{
    para_repl_receiver_t *slot = receiver->para_channel;
    cm_set_thread_name("para_log_recv");
    para_repl_rx_batch_t *batch = NULL;
    while (!receiver->thread.closed) {
        if (slot->ready && slot->job == NULL) {
            OG_RETURN_IFERR(para_repl_receiver_backup(slot));
        }
        uint32 timeout = (uint32)MIN((uint64)__atomic_load_n(&receiver->timeout, __ATOMIC_ACQUIRE) *
            MILLISECS_PER_SECOND, (uint64)OG_MAX_INT32);
        para_repl_channel_io_t bootstrap;
        para_repl_channel_io_t *io = batch == NULL ? &bootstrap : &batch->frames[batch->count].io;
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
            union {
                uint64 aligned;
                char bytes[sizeof(rep_msg_header_t) + sizeof(rep_route_rebalance_probe_resp_t)];
            } response_buffer;
            OG_RETURN_IFERR(cs_read_stream_cancelable(receiver->pipe, (char *)&request, timeout,
                sizeof(request), &received, para_repl_receiver_canceled, receiver));
            if (received != sizeof(request)) {
                return OG_ERROR;
            }
            return lrcv_process_route_probe_with_buffer(receiver, io->request.header.type, &request,
                response_buffer.bytes);
        }
        if (received == sizeof(io->request.header) &&
            (io->request.header.type == REP_ABR_REQ || io->request.header.type == REP_RECORD_BACKUPSET_RESP)) {
            OG_RETURN_IFERR(para_repl_receiver_control(slot, &io->request.header, timeout));
            continue;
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
                 io->request.body.reserved != PARA_REPL_REPAIR_NO_BASELINE) :
                (io->request.body.operation != PARA_REPL_DATA && io->request.body.reserved != 0)) ||
            io->request.body.range.reserved != 0 ||
            (io->request.body.operation != PARA_REPL_BARRIER && io->request.body.operation != PARA_REPL_FINAL &&
                (io->request.body.barrier_id != 0 || io->request.body.frontier_lsn != 0)) ||
            (io->request.body.operation != PARA_REPL_BIND &&
                (io->request.body.range.lane >= io->request.body.identity.lane_count ||
                 (io->request.body.lane_mask & (UINT64_C(1) << io->request.body.range.lane)) == 0)) ||
            !para_repl_payload_valid(&io->request.body, io->request.header.size - sizeof(io->request)) ||
            (io->request.body.operation != PARA_REPL_DATA && io->request.body.range.bytes != 0) ||
            para_repl_bind_receiver(slot, &io->request.body) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[PARA REPL] reject bind source=%u channel=%u generation=%llu",
                io->request.body.identity.src_node_id, io->request.body.identity.channel_id,
                (unsigned long long)io->request.body.identity.generation);
            return OG_ERROR;
        }
        slot->sequence = io->request.body.sequence;
        if (io->request.body.source_tail.asn != 0) {
            para_repl_channel_req_t *request = &io->request.body;
            if (request->range.lane >= slot->identity.lane_count ||
                !(slot->lane_mask & (UINT64_C(1) << request->range.lane)) ||
                !para_repl_position_valid(slot->group->layout, request->range.lane, &request->source_tail) ||
                request->source_lsn == OG_INVALID_ID64 || request->flush_lag_ms < -1 || request->replay_lag_ms < -1) {
                return OG_ERROR;
            }
            lrcv_mgr_t *mgr = &receiver->session->kernel->lrcv_mgr;
            cm_spin_lock(&mgr->lock, NULL);
            slot->group->observations[request->range.lane] = (para_repl_observation_t){request->source_tail,
                request->source_lsn, request->sample_age_ms, request->flush_lag_ms, request->replay_lag_ms, cm_monotonic_now()};
            cm_spin_unlock(&mgr->lock);
        }
        if (batch == NULL) {
            para_repl_bind_numa(slot->local_numa);
            slot->batches = para_repl_alloc_local(2 * sizeof(*batch), slot->local_numa, &slot->io_on_numa);
            if (slot->batches == NULL) {
                return OG_ERROR;
            }
            batch = slot->batches;
            knl_securec_check(memset_sp(batch, 2 * sizeof(*batch), 0, 2 * sizeof(*batch)));
            io = &batch->frames[0].io;
            io->request = bootstrap.request;
        }
        if (slot->job != NULL && io->request.body.operation != PARA_REPL_DATA) {
            return OG_ERROR;
        }
        if (io->request.body.operation == PARA_REPL_DATA) {
            uint32 bytes = io->request.body.range.bytes;
            OG_RETURN_IFERR(para_repl_rx_reserve(batch, bytes));
            char *raw = batch->payload.aligned_buf + batch->bytes;
            uint32 wire_bytes = io->request.header.size - sizeof(io->request);
            uint32 algorithm = io->request.body.reserved;
            char *wire = raw;
            if (algorithm != COMPRESS_NONE) {
                OG_RETURN_IFERR(para_repl_wire_buffer(&slot->wire_payload, &slot->wire_capacity, wire_bytes));
                wire = slot->wire_payload.aligned_buf;
            }
            OG_RETURN_IFERR(cs_read_stream_cancelable(receiver->pipe, wire, timeout,
                wire_bytes, &received, para_repl_receiver_canceled, receiver));
            if (received < 0 || (uint32)received != wire_bytes) {
                return OG_ERROR;
            }
            if (algorithm != COMPRESS_NONE) {
                OG_RETURN_IFERR(para_repl_decode_payload(algorithm, wire, wire_bytes, raw, bytes));
            }
            batch->bytes += bytes;
        }
        OG_RETURN_IFERR(para_repl_receiver_ready(slot));
        knl_securec_check(memset_sp(&io->response, sizeof(io->response), 0, sizeof(io->response)));
        io->response.header.type = REP_PARA_CHANNEL_RESP;
        io->response.header.size = sizeof(io->response);
        io->response.body.request = io->request.body;
        io->response.body.data_ready = OG_FALSE;
        io->response.body.reserved = 0;
        io->response.body.build_id = receiver->session->kernel->db.ctrl.core.redo_build_id;
        lrcv_para_peer_view(receiver->session, &io->response.body);
        redo_source_context_t *source_ctx = &receiver->session->kernel->redo_source_ctx;
        io->response.body.applied_lsn =
            __atomic_load_n(&source_ctx->para_applied_lsn[slot->identity.src_node_id], __ATOMIC_ACQUIRE);
        io->response.body.checkpoint_lsn =
            __atomic_load_n(&source_ctx->para_checkpoint_lsn[slot->identity.src_node_id], __ATOMIC_ACQUIRE);
        lrcv_mgr_t *mgr = &receiver->session->kernel->lrcv_mgr;
        cm_spin_lock(&mgr->lock, NULL);
        io->response.body.bound_count = slot->group->ready_count;
        if (slot->identity.channel_id == 0) {
            para_repl_watch_apply(&slot->group->apply_watch, io->response.body.applied_lsn,
                io->response.body.receiver_complete_frontier, cm_monotonic_now());
        }
        io->response.body.channels_ready = !slot->group->closing &&
            slot->group->ready_count == slot->group->identity.channel_count &&
            slot->group->assigned_lanes == para_repl_all_lanes(slot->group->identity.lane_count);
        if (io->request.body.operation == PARA_REPL_DATA) {
            para_repl_pos_t position = io->request.body.range.start;
            uint32 bytes = io->request.body.range.bytes;
            if (position.end_offset <= OG_INVALID_ID64 - bytes) {
                position.end_offset += bytes;
                slot->group->received[io->request.body.range.lane] = position;
            }
        }
        cm_spin_unlock(&mgr->lock);
        batch->count++;
        OG_RETURN_IFERR(para_repl_rx_dispatch(slot, &batch));
        if (receiver->terminal) {
            return OG_SUCCESS;
        }
    }
    return OG_SUCCESS;
}

status_t para_repl_receiver_proc(lrcv_context_t *receiver)
{
    if (!para_log_dual_cluster_enabled(receiver->session) || receiver->para_channel == NULL) {
        return OG_ERROR;
    }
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
    if (slot->publisher_started) {
        cm_close_thread(&slot->publisher);
        slot->publisher_started = OG_FALSE;
    }
    if (slot->writer_started) {
        slot->writer_thread.closed = OG_TRUE;
        cm_notify_eventfd(&slot->work_event);
        cm_close_thread(&slot->writer_thread);
        cm_release_eventfd(&slot->work_event);
        cm_release_eventfd(&slot->done_event);
        slot->writer_started = OG_FALSE;
    }
    slot->job_state = 0;
    slot->job = NULL;
    if (slot->batches != NULL) {
        cm_aligned_free(&slot->batches[0].payload);
        cm_aligned_free(&slot->batches[1].payload);
        para_repl_free_local(slot->batches, 2 * sizeof(*slot->batches), slot->io_on_numa);
        slot->batches = NULL;
    }
    cm_aligned_free(&slot->wire_payload);
    slot->wire_capacity = 0;
    slot->io_on_numa = OG_FALSE;
    para_repl_layout_t *layout = NULL;
    para_repl_store_t *store = NULL;
    para_repl_recv_group_t *closing_group = NULL;
    cm_spin_lock(&mgr->lock, NULL);
    if (slot->group != NULL) {
        para_repl_recv_mgr_t *parallel = mgr->para_channels;
        if (parallel->backup_source == slot->identity.src_node_id &&
            parallel->backup_nonce == slot->identity.process_nonce &&
            parallel->backup_generation == slot->identity.generation && parallel->backup_task.status != BAK_TASK_DONE) {
            parallel->backup_task.failed = OG_TRUE;
            parallel->backup_task.error_no = ERR_SEND_RECORD_REQ_FAILED;
            parallel->backup_task.status = BAK_TASK_DONE;
        }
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
                closing_group = group;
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
    if (closing_group != NULL) {
        /* Keep BIND fenced by layout and shutdown fenced by session until
         * the old writer finishes flushing its deferred file heads. */
        cm_spin_unlock(&mgr->lock);
        para_repl_store_close(receiver->session, &store);
        cm_spin_lock(&mgr->lock, NULL);
        closing_group->layout = NULL;
    }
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
