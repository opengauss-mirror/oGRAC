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
 * test_receive_fast_path.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_receive_fast_path.c
 *
 * -------------------------------------------------------------------------
 */
#define main source_regression_main
#include "test_redo_source.c"
#undef main
static status_t fast_mailbox_writer_save(void *writer, redo_mb_snapshot_t *snapshot);
#define redo_mailbox_writer_save fast_mailbox_writer_save
#include "repl_log_recv.c"
#undef redo_mailbox_writer_save

static arch_ctrl_t fast_arch_ctrl;
static bool32 fast_arch_enabled;

arch_ctrl_t *arch_get_archived_log_info(knl_session_t *session, uint32 rst_id, uint32 asn, uint32 dest_pos,
    uint32 node_id)
{
    (void)session;
    (void)dest_pos;
    (void)node_id;
    if (!fast_arch_enabled || fast_arch_ctrl.rst_id != rst_id || fast_arch_ctrl.asn != asn) {
        return NULL;
    }
    return &fast_arch_ctrl;
}

static uint32 sent_acks;
static uint64 last_ack;
static bool32 fail_after_mailbox_save;

static status_t fast_mailbox_writer_save(void *writer, redo_mb_snapshot_t *snapshot)
{
    status_t status = redo_mailbox_writer_save(writer, snapshot);
    if (status == OG_SUCCESS && fail_after_mailbox_save) {
        /* Model an uncertain save: durable selection changed, caller sees failure. */
        fail_after_mailbox_save = OG_FALSE;
        return OG_ERROR;
    }
    return status;
}

uint64 dtc_rcy_get_source_consume_lfn(knl_session_t *session, uint32 node_id)
{
    (void)session;
    (void)node_id;
    return UINT64_MAX;
}

status_t cs_write_stream(cs_pipe_t *pipe, const char *buffer, uint32 size, int32 max_pkg_size)
{
    (void)pipe;
    (void)max_pkg_size;
    const rep_msg_header_t *header = (const rep_msg_header_t *)buffer;
    assert(size == header->size);
    if (header->type == REP_BATCH_RESP) {
        const rep_batch_resp_t *response = (const rep_batch_resp_t *)(buffer + sizeof(*header));
        sent_acks++;
        last_ack = response->flush_point.lfn;
    }
    return OG_SUCCESS;
}

static lrcv_context_t *fast_receiver(source_fixture_t *fixture)
{
    lrcv_context_t *receiver = calloc(1, sizeof(*receiver));
    assert(receiver != NULL);
    receiver->session = &fixture->session;
    receiver->src_dbid = 17;
    receiver->src_node_id = 0;
    receiver->stream_bound = OG_TRUE;
    receiver->timeout = 1;
    receiver->wsub_idx = 2;
    fixture->session.kernel->redo_source_ctx.files_ready = OG_TRUE;
    assert(redo_source_begin_write(&fixture->session, receiver->src_node_id,
        &receiver->storage_generation) == OG_SUCCESS);
    assert(cm_aligned_malloc(8192, "fast receive", &receiver->recv_buf.read_buf) == OG_SUCCESS);
    assert(cm_aligned_malloc(8192, "fast request", &receiver->extend_buf.read_buf) == OG_SUCCESS);
    assert(cm_aligned_malloc(8192, "fast response", &receiver->send_buf.read_buf) == OG_SUCCESS);
    assert(lrcv_file_init(receiver) == OG_SUCCESS);
    lrcv_file_stop_publisher(receiver);
    return receiver;
}

static void fast_close(lrcv_context_t *receiver)
{
    lrcv_async_writer_stop(receiver);
    lrcv_close_stream_files(receiver);
    if (receiver->storage_generation != 0) {
        redo_source_end_write(receiver->session, receiver->src_node_id, receiver->storage_generation);
    }
    cm_aligned_free(&receiver->recv_buf.read_buf);
    cm_aligned_free(&receiver->extend_buf.read_buf);
    cm_aligned_free(&receiver->send_buf.read_buf);
    free(receiver);
}

static void fast_batch(lrcv_context_t *receiver, uint32 file_id, uint32 asn, uint32 block_id, uint64 lfn)
{
    char *buffer = receiver->recv_buf.read_buf.aligned_buf;
    memset(buffer, 0, 512);
    log_batch_t *batch = (log_batch_t *)buffer;
    batch->head.magic_num = LOG_MAGIC_NUMBER;
    batch->head.point.rst_id = 1;
    batch->head.point.asn = asn;
    batch->head.point.block_id = block_id;
    batch->head.point.lfn = lfn;
    batch->lsn = lfn * 10;
    batch->scn = lfn;
    batch->size = sizeof(*batch) + sizeof(log_batch_tail_t);
    batch->space_size = 512;
    *(log_batch_tail_t *)(buffer + batch->size - sizeof(log_batch_tail_t)) = batch->head;
    log_calc_batch_checksum(receiver->session, batch);
    rep_batch_req_t *request = (rep_batch_req_t *)receiver->extend_buf.read_buf.aligned_buf;
    memset(request, 0, sizeof(*request));
    request->src_dbid = 17;
    request->src_node_id = 0;
    request->log_file_id = file_id;
    request->log_point = batch->head.point;
    request->scn = batch->scn;
    receiver->header.size = sizeof(rep_msg_header_t) + sizeof(*request) + batch->size;
}

static void fast_ack(lrcv_context_t *receiver)
{
    receiver->pend_cnt = 1;
    receiver->pend_point[0] = receiver->flush_point;
    receiver->pend_scn[0] = receiver->flush_scn;
    status_t status = lrcv_file_flush_acks(receiver);
    if (status != OG_SUCCESS) {
        fprintf(stderr, "fast_ack failed sent=%u file=%u pend=%u flush=%u-%u/%u/%llu "
                "durable=%u-%u/%u/%llu\n", sent_acks, receiver->stream_curr_file,
                receiver->pend_cnt, receiver->flush_point.rst_id, receiver->flush_point.asn,
                receiver->flush_point.block_id, (unsigned long long)receiver->flush_point.lfn,
                receiver->durable_point.rst_id, receiver->durable_point.asn,
                receiver->durable_point.block_id, (unsigned long long)receiver->durable_point.lfn);
    }
    assert(status == OG_SUCCESS);
    assert(last_ack == receiver->durable_point.lfn);
}

static redo_mb_snapshot_t fast_published(source_fixture_t *fixture)
{
    redo_mb_snapshot_t snapshot;
    bool32 exists = OG_FALSE;
    assert(redo_mailbox_load(&fixture->session, 0, &snapshot, &exists) == OG_SUCCESS && exists);
    return snapshot;
}

static log_file_head_t fast_head(lrcv_context_t *receiver, uint32 file_id)
{
    log_file_head_t head;
    assert(pread(receiver->stream_handle[file_id], &head, sizeof(head), 0) == sizeof(head));
    return head;
}

static void fast_prepare_files(source_fixture_t *fixture, char paths[4][128])
{
    for (uint32 node_id = 0; node_id < 2; node_id++) {
        for (uint32 file_id = 0; file_id < 2; file_id++) {
            uint32 index = node_id * 2 + file_id;
            snprintf(paths[index], sizeof(paths[index]), "/tmp/ograc-fast-redo-XXXXXX");
            int handle = mkstemp(paths[index]);
            assert(handle >= 0 && ftruncate(handle, 8192) == 0);
            log_file_t *file = &LOGFILE_SET(&fixture->session, node_id)->items[file_id];
            snprintf(file->ctrl->name, sizeof(file->ctrl->name), "%s", paths[index]);
            file->head.first = OG_INVALID_ID64;
            log_head_set_file_id(&file->head, file_id);
            log_calc_head_checksum(&fixture->session, &file->head);
            assert(pwrite(handle, &file->head, sizeof(file->head), 0) == sizeof(file->head));
            close(handle);
            ctrlfile_t *control = &fixture->session.kernel->db.ctrlfiles.items[0];
            assert(cm_open_device(control->name, control->type, O_SYNC, &control->handle) == OG_SUCCESS);
            uint32 page_id = db_get_log_ctrl_pageid(file_id, fixture->session.kernel->db.ctrl.log_segment, node_id);
            assert(db_save_ctrl_page(&fixture->session, control, page_id) == OG_SUCCESS);
        }
    }
}

static void test_existing_takeover(bool32 nonempty, bool32 fail_save, bool32 active_target)
{
    source_fixture_t fixture;
    source_fixture_open(&fixture);
    fixture.session.kernel->attr.db_block_checksum = CKS_TYPICAL;
    char paths[4][128];
    fast_prepare_files(&fixture, paths);
    lrcv_context_t *receiver = fast_receiver(&fixture);
    assert(receiver->mailbox_writer != NULL);
    log_file_t *file = &receiver->private_file_set->items[1];
    file->ctrl->status = LOG_FILE_ACTIVE;
    file->head.asn = 4;
    file->head.write_pos = nonempty ? 1024 : 512;
    log_calc_head_checksum(&fixture.session, &file->head);
    assert(pwrite(receiver->stream_handle[1], &file->head, sizeof(file->head), 0) == sizeof(file->head));
    char original[512], actual[512];
    if (nonempty) {
        fast_batch(receiver, 1, 4, 1, 1);
        memcpy(original, receiver->recv_buf.read_buf.aligned_buf, sizeof(original));
        assert(pwrite(receiver->stream_handle[1], original, sizeof(original), 512) == sizeof(original));
    }
    assert(fdatasync(receiver->stream_handle[1]) == 0);
    redo_mb_snapshot_t layout = *receiver->mailbox;
    layout.active_file = active_target ? 1 : 0;
    layout.files[1] = (redo_mb_file_t){1, 4, REDO_MB_FILE_READY | (nonempty ? 0 : REDO_MB_FILE_EMPTY),
        1, nonempty ? 2 : 1, nonempty ? 1 : 0};
    layout.flags |= REDO_MB_CONTINUOUS | REDO_MB_WAIT_REUSE;
    if (nonempty) {
        layout.receive_end = (log_point_t){0};
        layout.receive_end.rst_id = 1;
        layout.receive_end.asn = 4;
        layout.receive_end.block_id = 2;
        layout.receive_end.lfn = 1;
        layout.receive_end.lsn = 10;
    }
    layout.continuous_end = layout.receive_end;
    assert(lrcv_file_save(receiver, &layout) == OG_SUCCESS);
    *receiver->mailbox = layout;
    receiver->stream_active_file = layout.active_file;
    receiver->stream_file_last_lfn[1] = layout.files[1].last_lfn;
    receiver->durable_point = receiver->continuous_point = receiver->flush_point =
        receiver->stream_curr_point = layout.continuous_end;
    log_point_t source = layout.continuous_end;
    source.asn = 4;
    source.block_id = nonempty ? 3 : 2;
    source.lfn = nonempty ? 2 : 1;
    fail_after_mailbox_save = fail_save;
    assert(lrcv_file_rotate(receiver, 1, &source) == (fail_save ? OG_ERROR : OG_SUCCESS));
    redo_mb_snapshot_t committed = fast_published(&fixture);
    assert(committed.current_file == 1 && committed.active_file == 0);
    assert(committed.files[0].flags & REDO_MB_FILE_SEALED);
    assert(!(committed.files[1].flags & REDO_MB_FILE_SEALED));
    assert(!(committed.flags & REDO_MB_WAIT_REUSE) && !committed.reuse.prepared);
    assert(committed.files[1].committed_end == layout.files[1].committed_end);
    assert(committed.files[1].last_lfn == layout.files[1].last_lfn);
    assert(committed.owner_epoch == layout.owner_epoch);
    assert(redo_mb_point_compare(&committed.continuous_end, &layout.continuous_end) == 0);
    if (fail_save) {
        assert(receiver->stream_curr_file == 0 && receiver->mailbox->current_file == 0);
        log_point_t wrong = source;
        wrong.asn++;
        assert(lrcv_file_rotate(receiver, 1, &wrong) == OG_ERROR);
        assert(receiver->stream_curr_file == 0);
        redo_mb_snapshot_t invalid = committed;
        log_file_head_t head = file->head;
        head.write_pos += 512;
        log_calc_head_checksum(&fixture.session, &head);
        memcpy(invalid.current_head, &head, sizeof(head));
        assert(lrcv_file_install_current(receiver, &invalid) == OG_ERROR);
        assert(receiver->stream_curr_file == 0);
        receiver->rotation_pending = OG_TRUE;
        receiver->stream_free_size = 0;
        cm_reset_error();
    }
    uint64 sequence = committed.sequence;
    assert(lrcv_file_rotate(receiver, 1, &source) == OG_SUCCESS);
    assert(fast_published(&fixture).sequence == sequence); /* installation is idempotent */
    assert(receiver->stream_curr_file == 1 && receiver->stream_active_file == 0);
    assert(!receiver->rotation_pending && receiver->stream_free_size > 0);
    assert(receiver->private_file_set->items[0].ctrl->status == LOG_FILE_ACTIVE);
    assert(receiver->stream_file_last_lfn[1] == layout.files[1].last_lfn);
    assert(redo_mb_point_compare(&receiver->stream_curr_point, &layout.continuous_end) == 0);
    assert(fast_head(receiver, 1).write_pos == file->head.write_pos);
    if (nonempty) {
        assert(pread(receiver->stream_handle[1], actual, sizeof(actual), 512) == sizeof(actual));
        assert(memcmp(actual, original, sizeof(actual)) == 0);
        uint64 revision = receiver->publish_revision;
        receiver->publish_revision++;
        receiver->unpublished_bytes = 512;
        assert(lrcv_file_rotate(receiver, 1, &source) == OG_ERROR);
        assert(receiver->publish_revision == revision + 1 && receiver->unpublished_bytes == 512);
        receiver->publish_revision = revision;
        receiver->unpublished_bytes = 0;
        cm_reset_error();
    }
    fast_close(receiver);
    receiver = fast_receiver(&fixture);
    assert(receiver->stream_curr_file == 1 && receiver->stream_active_file == 0);
    fast_batch(receiver, 1, 4, nonempty ? 2 : 1, nonempty ? 2 : 1);
    assert(lrcv_file_batch(receiver) == OG_SUCCESS);
    fast_ack(receiver);
    committed = fast_published(&fixture);
    assert(committed.receive_end.asn == 4 && committed.receive_end.lfn == source.lfn);
    assert(committed.files[1].committed_end == source.block_id);
    fast_close(receiver);
    source_fixture_close(&fixture);
    for (uint32 i = 0; i < 4; i++) {
        unlink(paths[i]);
    }
}

static void test_archived_retransmission_skip(void)
{
    source_fixture_t fixture;
    source_fixture_open(&fixture);
    fixture.session.kernel->attr.db_block_checksum = CKS_TYPICAL;
    fixture.session.kernel->db.cluster_ready = OG_TRUE;
    char paths[4][128];
    fast_prepare_files(&fixture, paths);
    lrcv_context_t *receiver = fast_receiver(&fixture);
    uint32 current = receiver->stream_curr_file;
    receiver->flush_point.lfn = 100;
    fast_arch_ctrl = (arch_ctrl_t){0};
    fast_arch_ctrl.recid = 1;
    fast_arch_ctrl.rst_id = 1;
    fast_arch_ctrl.asn = 4;
    fast_arch_ctrl.block_size = 512;
    fast_arch_ctrl.blocks = 100;
    fast_arch_enabled = OG_TRUE;
    fast_batch(receiver, 1, 4, 1, 1);
    assert(lrcv_file_batch(receiver) == OG_SUCCESS);
    fast_arch_enabled = OG_FALSE;
    assert(receiver->stream_curr_file == current);
    fast_close(receiver);
    source_fixture_close(&fixture);
    for (uint32 i = 0; i < 4; i++) {
        unlink(paths[i]);
    }
}

static uint64 fast_recv_bytes(void)
{
    return (uint64)cm_atomic_get(&g_rcy_throughput.recv_bytes);
}

static uint64 fast_apply_bytes(void)
{
    return (uint64)cm_atomic_get(&g_rcy_throughput.apply_bytes);
}

static int fast_writer(const char *path)
{
    source_fixture_t fixture;
    source_fixture_attach(&fixture, path);
    fixture.session.kernel->attr.db_block_checksum = CKS_TYPICAL;
    lrcv_context_t *receiver = fast_receiver(&fixture);
    for (uint64 lfn = 1; lfn <= 2; lfn++) {
        fast_batch(receiver, 0, 3, (uint32)lfn, lfn);
        assert(lrcv_file_batch(receiver) == OG_SUCCESS);
        fast_ack(receiver);
    }
    assert(sent_acks == 2 && receiver->durable_point.lfn == 2);
    /* Recovery ACK flushes publish immediately so replay cannot race a
     * durable-but-not-yet-visible mailbox prefix. */
    assert(fast_published(&fixture).receive_end.lfn == 2);
    assert(fast_head(receiver, 0).write_pos == 512);
    dtc_node_ctrl_t saved;
    assert(redo_mailbox_read_node(&fixture.session, 0, &saved) == OG_SUCCESS && saved.lrp_point.lfn == 0);
    fast_batch(receiver, 0, 3, 3, 3);
    assert(lrcv_file_batch(receiver) == OG_SUCCESS);
    fast_batch(receiver, 0, 3, 4, 4);
    ((log_batch_t *)receiver->recv_buf.read_buf.aligned_buf)->scn++;
    assert(pwrite(receiver->stream_handle[0], receiver->recv_buf.read_buf.aligned_buf, 512, 4 * 512) == 512);
    fast_batch(receiver, 0, 3, 5, 5);
    assert(pwrite(receiver->stream_handle[0], receiver->recv_buf.read_buf.aligned_buf, 512, 5 * 512) == 512);
    assert(fdatasync(receiver->stream_handle[0]) == 0);
    _exit(0);
}

int main(int argc, char **argv)
{
    g_lrcv_async_write = 0;
    if (argc == 3 && strcmp(argv[1], "--fast-writer") == 0) {
        return fast_writer(argv[2]);
    }
    test_existing_takeover(OG_FALSE, OG_FALSE, OG_TRUE);
    test_existing_takeover(OG_TRUE, OG_FALSE, OG_TRUE);
    test_existing_takeover(OG_FALSE, OG_TRUE, OG_TRUE);
    test_existing_takeover(OG_TRUE, OG_TRUE, OG_TRUE);
    test_existing_takeover(OG_TRUE, OG_TRUE, OG_FALSE);
    test_archived_retransmission_skip();
    if (argc == 2 && strcmp(argv[1], "--existing-takeover") == 0) {
        puts("existing takeover: empty/nonempty files, uncertain save, restart and append passed");
        return 0;
    }
    source_fixture_t fixture;
    source_fixture_open(&fixture);
    char paths[4][128];
    fixture.session.kernel->attr.db_block_checksum = CKS_TYPICAL;
    fast_prepare_files(&fixture, paths);
    /* A lost mailbox after handoff must never be rebuilt from the old LRP. */
    fixture.session.kernel->db.ctrl.core.redo_build_phase = REDO_BUILD_HANDOFF;
    lrcv_context_t *probe = calloc(1, sizeof(*probe));
    assert(probe != NULL);
    probe->session = &fixture.session;
    probe->src_node_id = 0;
    assert(cm_aligned_malloc(8192, "lost BUILD mailbox", &probe->recv_buf.read_buf) == OG_SUCCESS);
    assert(lrcv_file_init(probe) == OG_ERROR);
    lrcv_close_stream_files(probe);
    cm_aligned_free(&probe->recv_buf.read_buf);
    free(probe);
    fixture.session.kernel->db.ctrl.core.redo_build_phase = REDO_BUILD_VERIFIED;
    cm_reset_error();
    pid_t writer = fork();
    assert(writer >= 0);
    if (writer == 0) {
        execl(argv[0], argv[0], "--fast-writer", fixture.path, (char *)NULL);
        _exit(127);
    }
    int child_status;
    assert(waitpid(writer, &child_status, 0) == writer && WIFEXITED(child_status) && WEXITSTATUS(child_status) == 0);
    assert(fast_published(&fixture).receive_end.lfn == 2);
    lrcv_context_t *receiver = fast_receiver(&fixture);
    assert(receiver->durable_point.lfn == 3 && receiver->flush_point.block_id == 4);
    assert(fast_published(&fixture).receive_end.lfn == 3);
    assert(fast_head(receiver, 0).write_pos == 512);
    assert(lrcv_file_prepare(receiver) == OG_SUCCESS);
    assert(receiver->private_node_ctrl->lrp_point.lfn == 0 && receiver->flush_point.lfn == 3);
    uint64 recv_before = fast_recv_bytes();
    fast_batch(receiver, 0, 3, 1, 1);
    assert(lrcv_file_batch(receiver) == OG_SUCCESS);
    assert(fast_recv_bytes() == recv_before);
    recv_before = fast_recv_bytes();
    fast_batch(receiver, 0, 3, 4, 4);
    assert(lrcv_file_batch(receiver) == OG_SUCCESS);
    assert(fast_recv_bytes() == recv_before + 512);
    ctrlfile_t *control = &fixture.session.kernel->db.ctrlfiles.items[0];
    snprintf(control->name, sizeof(control->name), "%s/unavailable", fixture.path);
    fast_ack(receiver);
    assert(lrcv_file_publish_locked(receiver) == OG_ERROR);
    snprintf(control->name, sizeof(control->name), "%s", fixture.path);
    cm_reset_error();
    assert(fast_published(&fixture).receive_end.lfn == 3 && fast_head(receiver, 0).write_pos == 512);
    log_file_head_t visible_head = fast_head(receiver, 0);
    bool32 head_published = OG_FALSE;
    assert(redo_mailbox_adjust_head(&fixture.session, 0, 0, &visible_head, &head_published) == OG_SUCCESS);
    assert(head_published && visible_head.write_pos == 4 * 512 && fast_head(receiver, 0).write_pos == 512);
    __atomic_store_n(&fixture.session.kernel->redo_source_ctx.sources[0].writer_synced,
                     OG_FALSE, __ATOMIC_RELEASE);
    assert(lrcv_file_certify_writer(receiver, 999) == OG_SUCCESS);
    assert(redo_source_writer_synced(&fixture.session, 0));
    __atomic_store_n(&receiver->publish_running, OG_TRUE, __ATOMIC_RELEASE);
    assert(cm_create_thread(lrcv_file_publish_proc, 0, receiver, &receiver->publish_thread) == OG_SUCCESS);
    uint32 retries = 1000;
    redo_mb_snapshot_t snapshot;
    do {
        snapshot = fast_published(&fixture);
        assert(retries-- != 0);
        usleep(1000);
    } while (snapshot.receive_end.lfn != 4 || !(snapshot.flags & REDO_MB_CERTIFICATE));
    lrcv_file_stop_publisher(receiver);
    assert(snapshot.covered_point.lfn == 4 && snapshot.frontier_lsn == 999);
    assert(fast_head(receiver, 0).write_pos == 512);
    log_point_t next = receiver->durable_point;
    next.asn = 4;
    next.block_id = 1;
    next.lfn = 5;
    /*
     * Recovery ACK publication takes publish_latch.  Rotation must drain this
     * pending ACK before taking the same latch, or it recursively acquires an
     * X latch and hangs while rebuilding a rewind file.
     */
    fixture.session.kernel->db.status = DB_STATUS_MOUNT;
    receiver->pend_cnt = 1;
    receiver->pend_point[0] = receiver->durable_point;
    receiver->pend_scn[0] = receiver->flush_scn;
    assert(lrcv_file_rotate(receiver, 1, &next) == OG_SUCCESS);
    assert(receiver->pend_cnt == 0);
    assert(fast_head(receiver, 0).write_pos == 5 * 512);
    assert(fast_published(&fixture).current_file == 1 && fast_published(&fixture).receive_end.lfn == 4);
    fast_batch(receiver, 1, 4, 1, 5);
    assert(lrcv_file_batch(receiver) == OG_SUCCESS);
    fast_ack(receiver);
    assert(fast_head(receiver, 1).write_pos == 512 && fast_published(&fixture).receive_end.lfn == 5);
    fast_close(receiver);
    receiver = fast_receiver(&fixture);
    assert(receiver->durable_point.lfn == 5 && receiver->stream_curr_file == 1);
    assert(fast_head(receiver, 1).write_pos == 512);
    log_point_t completed = {.asn = 3, .block_id = 4, .rst_id = 1, .lfn = 42, .lsn = 420};
    lrpl_publish_dtc_curr_point(&fixture.session, 0, &completed);
    assert(lrcv_applied_lfn_for_switch(receiver) == 42);
    /* Execution completion is not durable authorization to reuse old redo. */
    completed.asn = 4;
    completed.block_id = 2;
    lrpl_publish_dtc_curr_point(&fixture.session, 0, &completed);
    log_point_t reuse = {.rst_id = 1, .asn = 5, .block_id = 1, .lfn = 6};
    assert(lrcv_file_rotate(receiver, 0, &reuse) == OG_ERROR);
    assert(receiver->stream_curr_file == 1 && (receiver->mailbox->flags & REDO_MB_WAIT_REUSE));
    completed.lfn = 0;
    completed.lsn = 0;
    lrpl_publish_dtc_curr_point(&fixture.session, 0, &completed);
    fixture.session.kernel->redo_source_ctx.files_ready = OG_FALSE;
    assert(!lrcv_standby_recovery_active(&fixture.session, 0));
    fixture.session.kernel->redo_source_ctx.files_ready = OG_TRUE;
    assert(lrcv_standby_recovery_active(&fixture.session, 0));
    fixture.session.kernel->db.status = DB_STATUS_CREATING;
    assert(!lrcv_standby_recovery_active(&fixture.session, 0));
    fixture.session.kernel->db.status = DB_STATUS_MOUNT;
    fixture.session.kernel->attr.db_block_checksum = CKS_TYPICAL;
    fast_batch(receiver, 1, 4, 2, 6);
    ((log_batch_t *)receiver->recv_buf.read_buf.aligned_buf)->scn++;
    assert(lrcv_file_batch(receiver) == OG_ERROR);
    cm_reset_error();
    g_lrcv_async_write = 1;
    recv_before = fast_recv_bytes();
    fast_batch(receiver, 1, 4, 2, 6);
    assert(lrcv_file_batch(receiver) == OG_SUCCESS && receiver->durable_point.lfn == 5);
    assert(fast_recv_bytes() == recv_before);
    /*
     * BUILD may leave the in-memory CURRENT head at the copied write_pos even
     * though the drained append's durable point is farther ahead.  The
     * durable same-file point is authoritative and must repair that stale
     * metadata rather than disconnect the stream.
     */
    receiver->private_file_set->items[1].head.write_pos = 2 * 512;
    receiver->mailbox->files[1].last_lfn = 5;
    fast_ack(receiver);
    assert(fast_recv_bytes() == recv_before + 512);
    assert(receiver->durable_point.lfn == 6 && fast_head(receiver, 1).write_pos == 512);
    assert(receiver->private_file_set->items[1].head.write_pos == 3 * 512);
    assert(fast_published(&fixture).receive_end.lfn == 6);
    next.asn = 5;
    next.lfn = 7;
    assert(lrcv_file_rotate(receiver, 0, &next) == OG_ERROR);
    assert(fast_head(receiver, 0).asn == 3);
    g_lrcv_skip_disk_flush = 1;
    fast_batch(receiver, 1, 4, 3, 7);
    assert(lrcv_file_batch(receiver) == OG_ERROR);
    g_lrcv_skip_disk_flush = 0;
    char combined[512];
    fast_batch(receiver, 1, 4, 3, 7);
    memcpy(combined, receiver->recv_buf.read_buf.aligned_buf, 512);
    fast_batch(receiver, 1, 4, 4, 8);
    log_batch_t *last_batch = (log_batch_t *)receiver->recv_buf.read_buf.aligned_buf;
    uint32 last_size = last_batch->size;
    memmove(receiver->recv_buf.read_buf.aligned_buf + 512, last_batch, 512);
    memcpy(receiver->recv_buf.read_buf.aligned_buf, combined, 512);
    rep_batch_req_t *combined_request = (rep_batch_req_t *)receiver->extend_buf.read_buf.aligned_buf;
    combined_request->log_point = ((log_batch_t *)combined)->head.point;
    receiver->header.size = sizeof(rep_msg_header_t) + sizeof(*combined_request) + 512 + last_size;
    assert(lrcv_file_batch(receiver) == OG_SUCCESS);
    fast_ack(receiver);
    assert(receiver->durable_point.lfn == 8 && receiver->flush_scn == 8);
    assert(((log_file_head_t *)receiver->mailbox->current_head)->last == 8);
    /*
     * A rewound sender owns [replay, current].  If the local current slot
     * contains a different incarnation of a replayed prefix, rebuild from the
     * rewind point and append the resent batch instead of reconnecting forever.
     */
    g_lrcv_async_write = 0;
    char damaged_byte = 0x5a;
    assert(pwrite(receiver->stream_handle[1], &damaged_byte, sizeof(damaged_byte), 4 * 512) ==
        sizeof(damaged_byte));
    assert(fdatasync(receiver->stream_handle[1]) == 0);
    fast_batch(receiver, 1, 4, 4, 8);
    assert(lrcv_file_batch(receiver) == OG_SUCCESS);
    assert(receiver->flush_point.lfn == 8);
    fast_ack(receiver);
    assert(receiver->durable_point.lfn == 8);
    assert(receiver->private_file_set->items[1].head.write_pos == 5 * 512);
    assert(lrcv_file_quiesce(receiver, OG_TRUE) == OG_SUCCESS);
    assert(fast_head(receiver, 1).write_pos == 5 * 512);
    uint64 sealed_sequence = fast_published(&fixture).sequence;
    assert(lrcv_file_quiesce(receiver, OG_TRUE) == OG_SUCCESS);
    assert(fast_published(&fixture).sequence == sealed_sequence);
    {
        rcy_pp_batch_slot_t slot = { 0 };
        log_batch_t applied_batch = { 0 };
        uint64 apply_before = fast_apply_bytes();

        applied_batch.space_size = 4096;
        slot.result.buf_base = (char *)&applied_batch;
        rcy_pp_end_batch(&fixture.session, &slot);
        assert(fast_apply_bytes() == apply_before + 4096);
    }
    {
        uint64 recv_total = fast_recv_bytes();
        uint64 apply_total = fast_apply_bytes();

        rcy_throughput_sample();
        usleep(1000);
        rcy_throughput_note_recv(1024);
        rcy_throughput_note_apply(2048);
        rcy_throughput_sample();
        assert(g_rcy_throughput.last_delta_recv == 1024);
        assert(g_rcy_throughput.last_delta_apply == 2048);
        assert(g_rcy_throughput.last_recv_bytes == recv_total + 1024);
        assert(g_rcy_throughput.last_apply_bytes == apply_total + 2048);
        assert(g_rcy_throughput.recv_speed_mbs > 0);
        assert(g_rcy_throughput.apply_speed_mbs > 0);
    }
    fast_close(receiver);
    int damaged = open(paths[1], O_RDWR | O_SYNC);
    assert(damaged >= 0);
    log_file_head_t damaged_head;
    assert(pread(damaged, &damaged_head, sizeof(damaged_head), 0) == sizeof(damaged_head));
    damaged_head.rst_id = 99;
    assert(pwrite(damaged, &damaged_head, sizeof(damaged_head), 0) == sizeof(damaged_head));
    close(damaged);
    receiver = fast_receiver(&fixture);
    assert(receiver->durable_point.lfn == 8 && fast_head(receiver, 1).rst_id == 1);
    assert(fast_head(receiver, 1).write_pos == 5 * 512);
    /* A physical DSS standby has ARCHIVE_LOG_ON in its inherited ctrl, but
     * no local primary archiver. Checkpointed, sealed redo must still wrap. */
    fixture.session.kernel->db.ctrl.core.log_mode = ARCHIVE_LOG_ON;
    dtc_get_ctrl(&fixture.session, 0)->rcy_point = receiver->durable_point;
    assert(db_save_ctrl_page(&fixture.session, &fixture.session.kernel->db.ctrlfiles.items[0],
        CTRL_LOG_SEGMENT) == OG_SUCCESS);
    next = receiver->durable_point;
    next.asn = 5;
    next.block_id = 1;
    next.lfn = 9;
    receiver->pend_cnt = 1;
    receiver->pend_point[0] = receiver->durable_point;
    receiver->pend_scn[0] = receiver->flush_scn;
    receiver->wait_info.waiting = OG_TRUE;
    receiver->wait_info.file_id = 0;
    receiver->wait_info.wait_point = next;
    assert(lrcv_process_switch_wait_private(receiver) == OG_SUCCESS);
    assert(!receiver->wait_info.waiting);
    assert(receiver->wait_info.resume_pending);
    log_point_t later = next;
    later.block_id++;
    later.lfn++;
    assert(!lrcv_switch_resume_allowed(receiver, &later));
    assert(lrcv_switch_resume_allowed(receiver, &next));
    assert(receiver->wait_info.file_id == OG_INVALID_FILEID);
    assert(receiver->wait_info.wait_point.asn == OG_INVALID_ASN);
    assert(receiver->pend_cnt == 0);
    assert(fast_head(receiver, 0).asn == 5 && fast_published(&fixture).receive_end.lfn == 8);
    uint32 damaged_file = receiver->stream_curr_file;
    close(receiver->stream_handle[damaged_file]);
    receiver->stream_handle[damaged_file] = OG_INVALID_HANDLE;
    assert(lrcv_file_scan_tail(receiver) == OG_ERROR);
    fast_close(receiver);
    source_fixture_close(&fixture);
    for (uint32 i = 0; i < 4; i++) {
        unlink(paths[i]);
    }
    puts("receive fast path: throughput accounting, ACK without metadata, tail recovery and rotation passed");
    return 0;
}
