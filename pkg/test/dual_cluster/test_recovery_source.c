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
 * -------------------------------------------------------------------------
 *
 * test_recovery_source.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_recovery_source.c
 *
 * -------------------------------------------------------------------------
 */
#include "dtc_recovery.c"
#define REDO_TEST_NO_MAIN
#include "test_redo_source.c"

static instance_t g_instance_storage;
instance_t *g_instance = &g_instance_storage;

static bool32 test_log_point_equal(const log_point_t *left, const log_point_t *right)
{
    return (bool32)(left->rst_id == right->rst_id && left->asn == right->asn &&
                    left->block_id == right->block_id && left->lfn == right->lfn && left->lsn == right->lsn);
}

static void recovery_open(source_fixture_t *fixture, bool32 page_parallel)
{
    source_fixture_open(fixture);
    knl_session_t *session = &fixture->session;
    dtc_rcy_context_t *ctx = DTC_RCY_CONTEXT;
    memset(ctx, 0, sizeof(*ctx));
    ctx->node_count = 2;
    ctx->rcy_nodes = calloc(2, sizeof(dtc_rcy_node_t));
    assert(ctx->rcy_nodes != NULL);
    g_instance_storage.kernel.attr.rcy_node_read_buf_size = 4;
    session->kernel->rcy_ctx.pp.on = page_parallel;
    uint64 tails[OG_MAX_LOG_FILES] = {0};
    for (uint32 id = 0; id < 2; id++) {
        dtc_rcy_node_t *node = &ctx->rcy_nodes[id];
        node->node_id = id;
        ctx->rcy_log_points[id].node_id = id;
        ctx->rcy_log_points[id].rcy_point = dtc_get_ctrl(session, id)->rcy_point;
        node->read_buf_ready = calloc(4, sizeof(bool32));
        node->read_pos = calloc(4, sizeof(uint32));
        node->write_pos = calloc(4, sizeof(uint32));
        node->read_buf = calloc(4, sizeof(aligned_buf_t));
        assert(node->read_buf_ready && node->read_pos && node->write_pos && node->read_buf);
        for (uint32 slot = 0; slot < 4; slot++) {
            node->read_buf[slot].aligned_buf = calloc(1, 512);
            node->read_buf[slot].buf_size = 512;
            assert(node->read_buf[slot].aligned_buf != NULL);
        }
        assert(redo_source_publish_layout(session, id, 0, LOGFILE_SET(session, id), 0, 0,
            &dtc_get_ctrl(session, id)->lrp_point, tails) == OG_SUCCESS);
    }
    assert(dtc_rcy_refresh_frontiers(session, OG_TRUE) == OG_SUCCESS);
    for (uint32 id = 0; id < 2; id++) {
        ctx->rcy_nodes[id].read_owner_epoch = ctx->frontier_ctx.snapshot.sources[id].owner_epoch;
        ctx->rcy_nodes[id].read_configuration = ctx->frontier_ctx.snapshot.sources[id].configuration;
    }
}

static void recovery_close(source_fixture_t *fixture)
{
    dtc_rcy_context_t *ctx = DTC_RCY_CONTEXT;
    for (uint32 id = 0; id < ctx->node_count; id++) {
        dtc_rcy_node_t *node = &ctx->rcy_nodes[id];
        for (uint32 slot = 0; slot < 4; slot++) {
            free(node->read_buf[slot].aligned_buf);
        }
        free(node->read_buf);
        free(node->read_buf_ready);
        free(node->read_pos);
        free(node->write_pos);
    }
    free(ctx->rcy_nodes);
    ctx->rcy_nodes = NULL;
    ctx->node_count = 0;
    source_fixture_close(fixture);
}

static redo_mb_snapshot_t *load_source(knl_session_t *session, uint32 id)
{
    redo_mb_snapshot_t *snapshot = malloc(sizeof(*snapshot));
    bool32 exists = OG_FALSE;
    assert(snapshot != NULL);
    assert(redo_mailbox_load(session, id, snapshot, &exists) == OG_SUCCESS && exists);
    return snapshot;
}

static void activate(knl_session_t *session, uint32 id)
{
    dtc_rcy_frontier_scan_tail(session, id, dtc_rcy_frontier_scan_begin(session, id));
}

static void test_shared_admission(bool32 page_parallel)
{
    source_fixture_t fixture;
    recovery_open(&fixture, page_parallel);
    knl_session_t *session = &fixture.session;
    dtc_rcy_context_t *ctx = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *node = &ctx->rcy_nodes[1];
    ctx->rcy_log_points[1].rcy_point.lsn = 50;

    /* No receiver context or process-local writer generation is needed. */
    assert(redo_source_writer_generation(session, 1) == 0);
    assert(dtc_rcy_min_frontier(session, 0) == 50);
    log_point_t scanned = dtc_get_ctrl(session, 1)->rcy_point;
    scanned.lsn = 100;
    scanned.lfn = 1;
    dtc_rcy_publish_recv_point(node, node->read_owner_epoch, &scanned);
    assert(dtc_rcy_min_frontier(session, 0) == 100);

    assert(redo_source_publish_frontier(session, 1, 200, OG_TRUE) == OG_SUCCESS);
    assert(dtc_rcy_refresh_frontiers(session, OG_TRUE) == OG_SUCCESS);
    activate(session, 1);
    assert(dtc_rcy_min_frontier(session, 0) == 200);

    /* A ready batch in a later ring slot must precede the higher certificate. */
    log_batch_t *queued = (log_batch_t *)node->read_buf[1].aligned_buf;
    queued->space_size = 512;
    queued->lsn = 90;
    node->write_pos[1] = 512;
    __atomic_store_n(&node->read_buf_ready[1], OG_TRUE, __ATOMIC_RELEASE);
    assert(dtc_rcy_min_frontier(session, 0) == 90);
    __atomic_store_n(&node->read_buf_ready[1], OG_FALSE, __ATOMIC_RELEASE);
    assert(dtc_rcy_min_frontier(session, 0) == 200);

    log_point_t unread = {0};
    dtc_rcy_publish_recv_point(node, 0, &unread);
    log_batch_t *batch = (log_batch_t *)node->read_buf[0].aligned_buf;
    batch->head.magic_num = LOG_MAGIC_NUMBER;
    batch->head.point = dtc_get_ctrl(session, 1)->rcy_point;
    batch->head.point.lfn = 1;
    batch->lsn = 100;
    batch->space_size = 512;
    batch->size = sizeof(log_batch_t) + sizeof(log_batch_tail_t);
    log_batch_tail_t *tail = (log_batch_tail_t *)((char *)batch + batch->size - sizeof(*tail));
    tail->magic_num = LOG_MAGIC_NUMBER;
    tail->point = batch->head.point;
    node->blk_size = 512;
    dtc_standby_update_received_watermark(session, 1, 512);
    assert(node->pending_recv_valid && node->recv_generation == 0);
    node->write_pos[0] = 512;
    __atomic_store_n(&node->read_buf_ready[0], OG_TRUE, __ATOMIC_RELEASE);
    dtc_rcy_publish_recv_point(node, node->read_owner_epoch, &node->pending_recv_point);
    assert(dtc_rcy_min_frontier(session, 0) == 100);
    __atomic_store_n(&node->read_buf_ready[0], OG_FALSE, __ATOMIC_RELEASE);

    uint64 seq = 99;
    assert(dtc_rcy_admit_batch(session, 0, 100, &seq) == OG_SUCCESS && seq == 0);
    assert(dtc_rcy_admit_batch(session, 1, 100, &seq) == OG_SUCCESS && seq == 1);
    assert(dtc_rcy_admit_batch(session, 0, 120, &seq) == OG_SUCCESS && seq == 2);
    assert(dtc_rcy_admit_batch(session, 1, 110, &seq) == OG_ERROR);
    assert(ctx->next_admission_seq == 3 && ctx->admitted_batch_lsn == 120);
    cm_reset_error();

    /* Execution completion remains independent of common admission. */
    log_point_t completed = {.rst_id = 1, .asn = 3, .block_id = 2, .lfn = 1, .lsn = 100};
    dtc_rcy_pp_publish_stream_progress(session, 1, &completed, 100);
    log_point_t actual;
    lrpl_read_dtc_curr_point(session, 1, &actual);
    assert(actual.lfn == 1 && actual.lsn == 100);
    completed.lfn = 0;
    dtc_rcy_pp_publish_stream_progress(session, 1, &completed, 90);
    lrpl_read_dtc_curr_point(session, 1, &actual);
    assert(actual.lfn == 1 && actual.lsn == 100);
    recovery_close(&fixture);
}

static void test_disk_identity_and_coverage(bool32 page_parallel)
{
    source_fixture_t fixture;
    recovery_open(&fixture, page_parallel);
    knl_session_t *session = &fixture.session;
    dtc_rcy_context_t *ctx = DTC_RCY_CONTEXT;
    dtc_rcy_node_t *node = &ctx->rcy_nodes[1];
    redo_mb_snapshot_t *snapshot = load_source(session, 1);
    snapshot->flags |= REDO_MB_CERTIFICATE;
    snapshot->frontier_lsn = 500;
    snapshot->files[0].flags = REDO_MB_FILE_READY;
    snapshot->files[0].committed_end = 3;
    snapshot->files[0].last_lfn = 2;
    snapshot->receive_end.block_id = 3;
    snapshot->receive_end.lfn = 2;
    snapshot->receive_end.lsn = 300;
    snapshot->covered_point = snapshot->receive_end;
    log_file_head_t *head = (log_file_head_t *)snapshot->current_head;
    head->write_pos = 1536;
    log_calc_head_checksum(session, head);
    assert(redo_mailbox_save(session, snapshot) == OG_SUCCESS);
    assert(dtc_rcy_refresh_frontiers(session, OG_TRUE) == OG_SUCCESS);
    activate(session, 1);
    assert(dtc_rcy_active_frontier(session, 1) == 0);

    log_point_t scanned = snapshot->covered_point;
    scanned.block_id--; /* Equal LFN alone does not establish full coverage. */
    dtc_rcy_publish_recv_point(node, node->read_owner_epoch, &scanned);
    activate(session, 1);
    assert(dtc_rcy_active_frontier(session, 1) == 0);
    scanned = snapshot->covered_point;
    dtc_rcy_publish_recv_point(node, node->read_owner_epoch, &scanned);
    activate(session, 1);
    assert(dtc_rcy_active_frontier(session, 1) == 500);

    /* Disk owner changes are observable even when this process has no writer. */
    pid_t writer = fork();
    assert(writer >= 0);
    if (writer == 0) {
        session->kernel->id = 1; /* Publisher lives on another standby instance. */
        snapshot->owner_epoch++;
        _exit(redo_mailbox_save(session, snapshot) == OG_SUCCESS ? 0 : 1);
    }
    int writer_status;
    assert(waitpid(writer, &writer_status, 0) == writer && WIFEXITED(writer_status) && WEXITSTATUS(writer_status) == 0);
    free(snapshot);
    snapshot = load_source(session, 1);
    assert(dtc_rcy_refresh_frontiers(session, OG_FALSE) == OG_SUCCESS); /* cached */
    ctx->frontier_ctx.refresh_time = 0;
    assert(dtc_rcy_refresh_frontiers(session, OG_FALSE) == OG_SUCCESS);
    activate(session, 1);
    assert(dtc_rcy_active_frontier(session, 1) == 0);
    node->read_owner_epoch = snapshot->owner_epoch;
    dtc_rcy_publish_recv_point(node, node->read_owner_epoch, &scanned);
    activate(session, 1);
    assert(dtc_rcy_active_frontier(session, 1) == 500);

    /* Advancing another source cannot invalidate this source's scan revision. */
    uint64 revision = dtc_rcy_frontier_scan_begin(session, 1);
    assert(redo_source_publish_frontier(session, 0, 600, OG_TRUE) == OG_SUCCESS);
    ctx->frontier_ctx.refresh_time = 0;
    assert(dtc_rcy_refresh_frontiers(session, OG_FALSE) == OG_SUCCESS);
    assert(dtc_rcy_frontier_scan_begin(session, 1) == revision);
    dtc_rcy_frontier_scan_tail(session, 1, revision);
    assert(dtc_rcy_active_frontier(session, 1) == 500);

    snapshot->flags |= REDO_MB_FINAL;
    snapshot->final_point = snapshot->receive_end;
    assert(redo_mailbox_save(session, snapshot) == OG_SUCCESS);
    assert(dtc_rcy_refresh_frontiers(session, OG_TRUE) == OG_SUCCESS);
    assert(!dtc_rcy_source_is_final(session, 1));
    activate(session, 1);
    assert(dtc_rcy_source_is_final(session, 1));
    assert(dtc_rcy_min_frontier(session, 0) == OG_INVALID_ID64);
    free(snapshot);
    recovery_close(&fixture);
}

static void test_native_recovery_and_fixed_target(void)
{
    source_fixture_t fixture;
    recovery_open(&fixture, OG_FALSE);
    knl_session_t *session = &fixture.session;
    dtc_rcy_context_t *ctx = DTC_RCY_CONTEXT;
    instance_list_t list = {0};
    dtc_rcy_update_rcy_stat(session, &list, 0, 0, dtc_get_ctrl(session, 0));
    log_point_t target = ctx->rcy_stat.rcy_log_points[0].lrp_point;
    redo_mb_snapshot_t *snapshot = load_source(session, 0);
    snapshot->files[0].flags = REDO_MB_FILE_READY;
    snapshot->files[0].committed_end = 2;
    snapshot->files[0].last_lfn = 1;
    snapshot->receive_end.block_id = 2;
    snapshot->receive_end.lfn = 1;
    snapshot->receive_end.lsn = 100;
    ((log_file_head_t *)snapshot->current_head)->write_pos = 1024;
    log_calc_head_checksum(session, (log_file_head_t *)snapshot->current_head);
    assert(redo_mailbox_save(session, snapshot) == OG_SUCCESS);
    assert(dtc_rcy_refresh_frontiers(session, OG_TRUE) == OG_SUCCESS);
    assert(log_cmp_point(&ctx->rcy_stat.rcy_log_points[0].lrp_point, &target) == 0);
    bool32 pending = OG_FALSE;
    assert(dtc_rcy_mailbox_pending(session, &pending) == OG_SUCCESS && pending);

    /* A primary recovery must not even open its former standby mailbox. */
    session->kernel->db.ctrl.core.db_role = REPL_ROLE_PRIMARY;
    char saved[OG_FILE_NAME_BUFFER_SIZE];
    strcpy(saved, session->kernel->db.ctrlfiles.items[0].name);
    strcpy(session->kernel->db.ctrlfiles.items[0].name, "/no-such-native-recovery-mailbox");
    assert(dtc_rcy_refresh_frontiers(session, OG_TRUE) == OG_SUCCESS);
    assert(dtc_rcy_mailbox_pending(session, &pending) == OG_SUCCESS && !pending);
    uint64 seq;
    assert(dtc_rcy_admit_batch(session, 0, 200, &seq) == OG_SUCCESS);
    assert(dtc_rcy_admit_batch(session, 1, 100, &seq) == OG_SUCCESS);
    strcpy(session->kernel->db.ctrlfiles.items[0].name, saved);
    free(snapshot);
    recovery_close(&fixture);
}

static void test_completed_batch_cursor(bool32 page_parallel)
{
    source_fixture_t fixture;
    recovery_open(&fixture, page_parallel);
    knl_session_t *session = &fixture.session;
    dtc_rcy_context_t *ctx = DTC_RCY_CONTEXT;
    log_batch_t batch = {0};
    rcy_batch_trace_t trace = {0};
    aligned_buf_t buffer = {0};
    trace.node_idx = 1;
    buffer.aligned_buf = (char *)&batch;
    ctx->replay_ctx.batch_trace = &trace;
    ctx->replay_ctx.buf_list = &buffer;
    for (uint32 block_size = 512; block_size <= 4096; block_size *= 8) {
        ctx->rcy_nodes[1].blk_size = block_size;
        batch.head.point = (log_point_t){.rst_id = 1, .asn = 43, .block_id = 337947,
                                       .lfn = 31582, .lsn = 100};
        batch.lsn = 100;
        batch.space_size = block_size * 67;
        trace.point = dtc_rcy_make_batch_end_point(&batch, block_size);
        trace.lsn = batch.lsn;
        trace.space_size = batch.space_size;
        uint64 lsn;
        uint32 space;
        log_point_t completed;
        assert(dtc_rcy_slot_batch_view(0, &lsn, &space, &completed));
        assert(completed.block_id == 338014 && completed.lfn == 31582 && completed.lsn == 100);
        assert(completed.rst_id == 1 && completed.asn == 43 && batch.head.point.block_id == 337947);
        ctx->replay_ctx.buf_list = NULL;
        assert(dtc_rcy_slot_batch_view(0, &lsn, &space, &completed));
        assert(test_log_point_equal(&completed, &trace.point));
        ctx->replay_ctx.buf_list = &buffer;
        dtc_rcy_pp_publish_stream_progress(session, 1, &completed, completed.lsn);
        log_point_t published;
        lrpl_read_dtc_curr_point(session, 1, &published);
        assert(test_log_point_equal(&published, &completed));
    }
    assert(!dtc_rcy_batch_end_valid(&batch, 0));
    batch.space_size++;
    assert(!dtc_rcy_batch_end_valid(&batch, 4096));
    batch.space_size = 4096;
    batch.head.point.block_id = OG_INVALID_ID32;
    assert(!dtc_rcy_batch_end_valid(&batch, 4096));
    ctx->replay_ctx.batch_trace = NULL;
    ctx->replay_ctx.buf_list = NULL;
    recovery_close(&fixture);
}

static void test_prefix_proof_requirement(bool32 page_parallel)
{
    source_fixture_t fixture;
    recovery_open(&fixture, page_parallel);
    knl_session_t *session = &fixture.session;
    dtc_rcy_node_t *node = &DTC_RCY_CONTEXT->rcy_nodes[1];
    log_point_t checkpoint = dtc_get_ctrl(session, 1)->rcy_point;
    log_point_t cursor = checkpoint;
    cursor.block_id += 2;
    cursor.lfn += 2;
    cursor.lsn = 300;
    dtc_rcy_source_read_result_t source = {0};
    source.kind = DTC_RCY_SOURCE_WAIT;
    source.owner_epoch = node->read_owner_epoch;
    source.configuration = node->read_configuration;

    /* A new reader has no previous proof. No new DATA is needed to select
     * prefix revalidation once its live cursor is ahead of the checkpoint. */
    assert(node->recv_generation == 0);
    assert(dtc_rcy_standby_prefix_required(session, 1, &source, &cursor));
    assert(!dtc_rcy_standby_prefix_required(session, 1, &source, &checkpoint));

    /* The same epoch can have an insufficient proof, including equal LFN
     * at the wrong physical point. Both require independent revalidation. */
    dtc_rcy_publish_recv_point(node, source.owner_epoch, &checkpoint);
    assert(dtc_rcy_standby_prefix_required(session, 1, &source, &cursor));
    log_point_t short_proof = cursor;
    short_proof.block_id--;
    dtc_rcy_publish_recv_point(node, source.owner_epoch, &short_proof);
    assert(dtc_rcy_standby_prefix_required(session, 1, &source, &cursor));
    dtc_rcy_publish_recv_point(node, source.owner_epoch, &cursor);
    assert(!dtc_rcy_standby_prefix_required(session, 1, &source, &cursor));

    source.owner_epoch++;
    assert(dtc_rcy_standby_prefix_required(session, 1, &source, &cursor));
    source.owner_epoch--;
    source.configuration++;
    assert(dtc_rcy_standby_prefix_required(session, 1, &source, &cursor));
    dtc_get_ctrl(session, 1)->rcy_point = cursor;
    assert(!dtc_rcy_standby_prefix_required(session, 1, &source, &cursor));
    dtc_get_ctrl(session, 1)->rcy_point = checkpoint;
    /* Missing source identity must never mint a new proof. */
    source.owner_epoch = 0;
    assert(!dtc_rcy_standby_prefix_required(session, 1, &source, &cursor));
    recovery_close(&fixture);
}

int main(void)
{
    g_dtc = calloc(1, sizeof(dtc_instance_t));
    assert(g_dtc != NULL);
    for (uint32 mode = 0; mode < 2; mode++) {
        test_shared_admission(mode);
        test_disk_identity_and_coverage(mode);
        test_completed_batch_cursor(mode);
        test_prefix_proof_requirement(mode);
    }
    test_native_recovery_and_fixed_target();
    test_kernel_mailbox();
    free(g_dtc);
    puts("recovery source: both executors use durable mailbox identity, coverage and admission order");
    return 0;
}
