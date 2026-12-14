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
 * test_promote_redo_layout.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_promote_redo_layout.c
 *
 * -------------------------------------------------------------------------
 */
/* Exercise the production handover with a wrapped redo ring and injected
 * distributed-lock/view failures. Device heads use temporary regular files;
 * control and archive services are bounded test doubles. */
#include "repl_log_replay.c"
#include <assert.h>
#include <unistd.h>

bool32 g_cluster_no_cms = OG_FALSE;
static redo_mb_snapshot_t mailbox;
static dtc_node_ctrl_t durable;
static cluster_view_t view = {0};
static status_t load_status, read_status, archive_status, record_status;
static uint32 lock_failures, lock_calls, head_writes, archives, records;
static bool32 change_view_on_lock, change_view_on_archive, change_epoch_on_archive;

void rc_get_cluster_view(cluster_view_t *out, bool32 stable)
{ (void)stable; *out = view; }
bool32 dls_spin_try_lock(knl_session_t *session, drlock_t *lock)
{
    (void)session;
    lock_calls++;
    if (lock_failures != 0) { lock_failures--; return OG_FALSE; }
    if (change_view_on_lock) { view.version++; change_view_on_lock = OG_FALSE; }
    return cm_spin_try_lock(&lock->lock);
}
void dls_spin_unlock(knl_session_t *session, drlock_t *lock)
{ (void)session; cm_spin_unlock(&lock->lock); }
status_t redo_mailbox_load(knl_session_t *session, uint32 node, redo_mb_snapshot_t *out, bool32 *exists)
{ (void)session; (void)node; *out = mailbox; *exists = OG_TRUE; return load_status; }
status_t redo_mailbox_read_node(knl_session_t *session, uint32 node, void *out)
{ (void)session; (void)node; memcpy(out, &durable, sizeof(durable)); return read_status; }
status_t log_verify_head_checksum(knl_session_t *session, log_file_head_t *head, char *name)
{ (void)session; (void)name; return head->dbid == 17 ? OG_SUCCESS : OG_ERROR; }
void log_lock_logfile(knl_session_t *session) { (void)session; }
void log_unlock_logfile(knl_session_t *session) { (void)session; }
void log_flush_head(knl_session_t *session, log_file_t *file)
{
    (void)session;
    head_writes++;
    assert(pwrite(file->handle, &file->head, sizeof(file->head), 0) == sizeof(file->head));
    assert(fdatasync(file->handle) == 0);
}
status_t db_save_log_ctrl(knl_session_t *session, uint32 slot, uint32 node)
{ (void)session; (void)slot; (void)node; return OG_SUCCESS; }
status_t db_save_node_ctrl(knl_session_t *session) { (void)session; return OG_SUCCESS; }
uint64 log_file_freesize(log_file_t *file) { return file->ctrl->size - file->head.write_pos; }
void log_reset_point(knl_session_t *session, log_point_t *point) { session->kernel->redo_ctx.curr_point = *point; }
void log_reset_analysis_point(knl_session_t *session, log_point_t *point) { (void)session; (void)point; }
void arch_reset_archfile(knl_session_t *session, uint32 asn) { (void)session; (void)asn; }
void arch_set_archive_log_name(knl_session_t *session, uint32 rst, uint32 asn, uint32 dest,
    char *name, uint32 size, uint32 node)
{ (void)session; (void)rst; (void)asn; (void)dest; (void)node; snprintf(name, size, "/test/archive"); }
status_t arch_redo_alloc_resource(knl_session_t *session, aligned_buf_t *log, aligned_buf_t *arch,
    knl_compress_t *compress)
{
    (void)session; (void)compress;
    assert(cm_aligned_malloc(4096, "test log", log) == OG_SUCCESS);
    return cm_aligned_malloc(4096, "test archive", arch);
}
void knl_compress_free(compress_algo_e algorithm, knl_compress_t *ctx, bool32 compress)
{ (void)algorithm; (void)ctx; (void)compress; }
status_t arch_archive_file(knl_session_t *session, aligned_buf_t buffer, log_file_t *file,
    const char *name, knl_compress_t *compress)
{
    (void)session; (void)buffer; (void)name; (void)compress;
    assert(head_writes == 0); /* archive must precede every destructive write */
    assert(file->head.asn == 3 && file->head.write_pos == 2048);
    archives++;
    if (change_view_on_archive) { view.version++; change_view_on_archive = OG_FALSE; }
    if (change_epoch_on_archive) { session->kernel->db.ctrl.core.cluster_epoch++; }
    return archive_status;
}
status_t arch_try_record_archinfo(knl_session_t *session, uint32 dest, const char *name, log_file_head_t *head)
{ (void)session; (void)dest; (void)name; (void)head; records++; return record_status; }

static void prepare(knl_session_t *session)
{
    log_context_t *redo = &session->kernel->redo_ctx;
    memset(&mailbox, 0, sizeof(mailbox));
    memset(&durable, 0, sizeof(durable));
    memset(&view, 0, sizeof(view));
    view.version = 1;
    view.bitmap = 3;
    view.is_stable = OG_TRUE;
    load_status = read_status = archive_status = record_status = OG_SUCCESS;
    lock_failures = lock_calls = head_writes = archives = records = 0;
    change_view_on_lock = change_view_on_archive = change_epoch_on_archive = OG_FALSE;
    session->kernel->arch_ctx.is_archive = OG_FALSE;
    redo->logfile_hwm = 4;
    redo->curr_file = 0; /* startup cursor is stale */
    redo->active_file = 2; /* oldest source file will be reused */
    mailbox.file_hwm = 4;
    mailbox.current_file = 1;
    mailbox.active_file = 2;
    mailbox.flags = REDO_MB_FINAL | REDO_MB_CONTINUOUS;
    durable.log_hwm = 4;
    durable.rcy_point.rst_id = 1;
    durable.rcy_point.asn = 27;
    durable.rcy_point.block_id = 4;
    durable.rcy_point.lfn = 100;
    *dtc_my_ctrl(session) = durable;
    mailbox.receive_end = mailbox.continuous_end = mailbox.final_point = durable.rcy_point;
    const uint32 asns[] = {26, 27, 3, 4};
    for (uint32 i = 0; i < 4; i++) {
        log_file_t *file = &redo->files[i];
        file->ctrl->flg = 0;
        file->ctrl->status = LOG_FILE_ACTIVE;
        memset(&file->head, 0, sizeof(file->head));
        file->head.dbid = 17;
        file->head.rst_id = 1;
        file->head.asn = asns[i];
        file->head.block_size = 512;
        file->head.write_pos = 2048;
        assert(pwrite(file->handle, &file->head, sizeof(file->head), 0) == sizeof(file->head));
        assert(pwrite(file->handle, "retained-redo", 13, 512) == 13);
        redo_mb_file_t *range = &mailbox.files[i];
        range->rst_id = 1;
        range->asn = asns[i];
        range->flags = REDO_MB_FILE_READY | REDO_MB_FILE_SEALED;
        range->valid_begin = 1;
        range->committed_end = 4;
        range->last_lfn = i == 1 ? 100 : 10;
    }
    memcpy(mailbox.current_head, &redo->files[1].head, sizeof(log_file_head_t));
}

static void expect_unchanged(knl_session_t *session, status_t expected)
{
    log_file_head_t before[4];
    log_context_t *redo = &session->kernel->redo_ctx;
    for (uint32 i = 0; i < 4; i++) {
        assert(pread(redo->files[i].handle, &before[i], sizeof(before[i]), 0) == sizeof(before[i]));
    }
    assert(lrpl_reset_logfile_for_promote(session) == expected);
    assert(head_writes == 0 && redo->curr_file == 0 && redo->active_file == 2);
    assert(session->kernel->redo_source_ctx.writer_lock[session->kernel->id].lock == 0);
    for (uint32 i = 0; i < 4; i++) {
        log_file_head_t after;
        assert(pread(redo->files[i].handle, &after, sizeof(after), 0) == sizeof(after));
        assert(memcmp(&after, &before[i], sizeof(after)) == 0);
    }
}

int main(void)
{
    knl_session_t session = {0};
    session.kernel = calloc(1, sizeof(knl_instance_t));
    session.stat = calloc(1, sizeof(knl_stat_t));
    assert(session.kernel != NULL && session.stat != NULL);
    session.kernel->attr.clustered = OG_TRUE;
    session.kernel->db.ctrl.core.db_role = REPL_ROLE_PHYSICAL_STANDBY;
    session.kernel->db.ctrl.pages = calloc(CTRL_LOG_SEGMENT + 2, sizeof(ctrl_page_t));
    session.kernel->redo_ctx.files = calloc(4, sizeof(log_file_t));
    assert(session.kernel->db.ctrl.pages != NULL && session.kernel->redo_ctx.files != NULL);
    log_file_ctrl_t controls[4] = {0};
    char paths[4][128];
    for (uint32 i = 0; i < 4; i++) {
        snprintf(paths[i], sizeof(paths[i]), "/tmp/ograc-promote-%u-XXXXXX", i);
        log_file_t *file = &session.kernel->redo_ctx.files[i];
        file->handle = mkstemp(paths[i]);
        assert(file->handle >= 0 && ftruncate(file->handle, 8192) == 0);
        file->ctrl = &controls[i];
        controls[i].file_id = i;
        controls[i].type = DEV_TYPE_FILE;
        controls[i].size = 8192;
        controls[i].block_size = 512;
        snprintf(controls[i].name, sizeof(controls[i].name), "%s", paths[i]);
    }

    prepare(&session);
    session.kernel->arch_ctx.is_archive = OG_TRUE;
    assert(lrpl_reset_logfile_for_promote(&session) == OG_SUCCESS);
    assert(archives == 1 && records == 1 && head_writes == 4);
    assert(session.kernel->redo_ctx.curr_file == 2 && session.kernel->redo_ctx.active_file == 3);
    assert(session.kernel->redo_ctx.files[1].head.asn == 27);
    assert(session.kernel->redo_ctx.files[2].head.asn == 28);
    assert(session.kernel->redo_ctx.curr_point.asn == 28 && session.kernel->redo_ctx.lfn == 100);
    char retained[13];
    assert(pread(session.kernel->redo_ctx.files[1].handle, retained, sizeof(retained), 512) == sizeof(retained));
    assert(memcmp(retained, "retained-redo", sizeof(retained)) == 0);

    /* Replay ahead of durable checkpoint cannot authorize recycling. */
    prepare(&session); durable.rcy_point.asn = 3; durable.rcy_point.lfn = 9;
    expect_unchanged(&session, OG_ERROR);
    /* EOF checkpoint still needs its own file even when tail LFN matches. */
    prepare(&session); durable.rcy_point.asn = 3;
    expect_unchanged(&session, OG_ERROR);
    prepare(&session); mailbox.files[2].last_lfn = 0;
    expect_unchanged(&session, OG_ERROR);
    prepare(&session); mailbox.files[2].flags &= ~REDO_MB_FILE_SEALED;
    expect_unchanged(&session, OG_ERROR);
    prepare(&session); mailbox.files[2].flags |= REDO_MB_FILE_RETIRED;
    expect_unchanged(&session, OG_ERROR);
    prepare(&session); mailbox.reuse.prepared = 1;
    expect_unchanged(&session, OG_ERROR);
    prepare(&session); mailbox.final_point.lfn++;
    expect_unchanged(&session, OG_ERROR);
    prepare(&session); mailbox.files[2].asn = 27;
    expect_unchanged(&session, OG_ERROR);
    prepare(&session); read_status = OG_ERROR;
    expect_unchanged(&session, OG_ERROR);
    prepare(&session); load_status = OG_ERROR;
    expect_unchanged(&session, OG_ERROR);
    prepare(&session); session.kernel->arch_ctx.is_archive = OG_TRUE; archive_status = OG_ERROR;
    expect_unchanged(&session, OG_ERROR);
    assert(archives == 1 && records == 0);
    prepare(&session); session.kernel->arch_ctx.is_archive = OG_TRUE; record_status = OG_ERROR;
    expect_unchanged(&session, OG_ERROR);
    prepare(&session); session.kernel->arch_ctx.is_archive = OG_TRUE; change_epoch_on_archive = OG_TRUE;
    expect_unchanged(&session, OG_ERROR);

    prepare(&session); view.is_stable = OG_FALSE;
    expect_unchanged(&session, OG_EAGAIN);
    assert(lock_calls == 0);
    prepare(&session); change_view_on_lock = OG_TRUE;
    expect_unchanged(&session, OG_EAGAIN);
    prepare(&session); load_status = OG_TIMEDOUT;
    expect_unchanged(&session, OG_EAGAIN);
    prepare(&session); session.kernel->arch_ctx.is_archive = OG_TRUE; change_view_on_archive = OG_TRUE;
    expect_unchanged(&session, OG_EAGAIN);
    prepare(&session); lock_failures = 2;
    expect_unchanged(&session, OG_EAGAIN);
    expect_unchanged(&session, OG_EAGAIN);
    assert(lrpl_reset_logfile_for_promote(&session) == OG_SUCCESS);

    /* Empty successor needs no archive; dropped successors are skipped. */
    prepare(&session);
    mailbox.files[2].flags = REDO_MB_FILE_EMPTY;
    mailbox.files[2].committed_end = mailbox.files[2].valid_begin;
    mailbox.files[2].last_lfn = 0;
    assert(lrpl_reset_logfile_for_promote(&session) == OG_SUCCESS && archives == 0);
    prepare(&session); controls[2].flg |= LOG_FLAG_DROPPED;
    assert(lrpl_reset_logfile_for_promote(&session) == OG_SUCCESS);
    assert(session.kernel->redo_ctx.curr_file == 3 && session.kernel->redo_ctx.active_file == 0);
    session.kernel->id = 1;
    prepare(&session);
    assert(lrpl_reset_logfile_for_promote(&session) == OG_SUCCESS);
    assert(dtc_my_ctrl(&session)->log_last == 2 && dtc_my_ctrl(&session)->log_first == 3);

    for (uint32 i = 0; i < 4; i++) { close(session.kernel->redo_ctx.files[i].handle); unlink(paths[i]); }
    free(session.kernel->db.ctrl.pages);
    free(session.kernel->redo_ctx.files);
    free(session.stat);
    free(session.kernel);
    puts("promote redo layout: durable reuse, EOF retention, archive-before-overwrite and transient retries passed");
    return 0;
}
