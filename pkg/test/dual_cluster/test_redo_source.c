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
 * test_redo_source.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_redo_source.c
 *
 * -------------------------------------------------------------------------
 */
#include "knl_context.h"
#include "knl_redo_source.h"
#include "knl_redo_mailbox.h"
#include "knl_db_ctrl.h"
#include "dtc_database.h"
#include "dtc_context.h"
#include <assert.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/wait.h>

bool32 dtc_switch_in_progress(void)
{
    return OG_FALSE;
}

bool32 dtc_switch_demote_aborted(void)
{
    return OG_FALSE;
}

status_t db_save_node_ctrl(knl_session_t *session)
{
    (void)session;
    return OG_SUCCESS;
}

dtc_instance_t *g_dtc;
bool32 g_cluster_no_cms = OG_TRUE;
static int g_fail_node_save;
static bool32 g_fail_dls_lock;
static int g_fail_layout_save;
static uint32 g_layout_saves;
static uint32 g_checkpoint_requests;
static bool32 g_test_master = OG_TRUE;
static bool32 g_test_replay_owner = OG_TRUE;

bool32 rc_is_master(void)
{
    return g_test_master;
}

bool32 dtc_lrpl_can_recover(knl_session_t *session)
{
    return g_test_replay_owner;
}

void ckpt_trigger(knl_session_t *session, bool32 wait, ckpt_mode_t trigger)
{
    (void)session;
    assert(!wait && trigger == CKPT_TRIGGER_INC);
    g_checkpoint_requests++;
}

uint32 knl_io_flag(knl_session_t *session)
{
    (void)session;
    return O_SYNC;
}

void dls_spin_lock(knl_session_t *session, drlock_t *lock, spin_statis_t *stat)
{
    (void)session;
    cm_spin_lock(&lock->lock, stat);
}

bool32 dls_spin_try_lock(knl_session_t *session, drlock_t *lock)
{
    (void)session;
    return !g_fail_dls_lock && cm_spin_try_lock(&lock->lock);
}

void dls_spin_unlock(knl_session_t *session, drlock_t *lock)
{
    (void)session;
    cm_spin_unlock(&lock->lock);
}

status_t db_save_ctrl_page(knl_session_t *session, ctrlfile_t *file, uint32 page_id)
{
    if (page_id >= session->kernel->db.ctrl.log_segment) {
        g_layout_saves++;
        if (g_fail_layout_save) {
            return OG_ERROR;
        }
    }
    if (g_fail_node_save && page_id >= CTRL_LOG_SEGMENT && page_id < CTRL_LOG_SEGMENT + OG_MAX_INSTANCES) {
        return OG_ERROR;
    }
    ctrl_page_t page = session->kernel->db.ctrl.pages[page_id];
    page.head.pcn++;
    page.tail.pcn = page.head.pcn;
    page_calc_checksum(&page.head, OG_DFLT_CTRL_BLOCK_SIZE);
    return pwrite(file->handle, &page, sizeof(page), (off_t)page_id * sizeof(page)) == sizeof(page) &&
        fdatasync(file->handle) == 0 ? OG_SUCCESS : OG_ERROR;
}

typedef struct source_fixture {
    knl_session_t session;
    cm_stack_t stack;
    char *stack_buffer;
    char path[128];
    bool32 owns_path;
} source_fixture_t;

static void source_fixture_open(source_fixture_t *fixture)
{
    memset(fixture, 0, sizeof(*fixture));
    fixture->owns_path = OG_TRUE;
    fixture->session.kernel = calloc(1, sizeof(knl_instance_t));
    fixture->session.stat = calloc(1, sizeof(knl_stat_t));
    fixture->stack_buffer = malloc(SIZE_K(256));
    assert(fixture->session.kernel != NULL && fixture->session.stat != NULL && fixture->stack_buffer != NULL);
    cm_stack_init(&fixture->stack, fixture->stack_buffer, SIZE_K(256));
    fixture->session.stack = &fixture->stack;
    knl_instance_t *kernel = fixture->session.kernel;
    kernel->attr.clustered = OG_TRUE;
    kernel->attr.enable_dual_cluster = OG_TRUE;
    kernel->db.cluster_ready = OG_TRUE;
    kernel->db.status = DB_STATUS_MOUNT;
    kernel->db.ctrl.core.db_role = REPL_ROLE_PHYSICAL_STANDBY;
    kernel->db.ctrl.core.dbid = 17;
    kernel->db.ctrl.core.cluster_epoch = 7;
    kernel->db.ctrl.core.node_count = 2;
    kernel->db.ctrl.core.build_completed = OG_TRUE;
    kernel->db.ctrl.core.redo_build_phase = REDO_BUILD_VERIFIED;
    kernel->db.ctrl.core.redo_build_id = 1;
    kernel->db.ctrl.log_segment = CTRL_LOG_SEGMENT + OG_MAX_INSTANCES;
    kernel->db.ctrl.pages = calloc(CTRL_MAX_PAGES_CLUSTERED, sizeof(ctrl_page_t));
    assert(kernel->db.ctrl.pages != NULL);
    for (uint32 node_id = 0; node_id < 2; node_id++) {
        dtc_node_ctrl_t *node = dtc_get_ctrl(&fixture->session, node_id);
        node->log_hwm = 2;
        node->log_count = 2;
        node->rcy_point.rst_id = node->lrp_point.rst_id = 1;
        node->rcy_point.asn = node->lrp_point.asn = 3;
        node->rcy_point.block_id = node->lrp_point.block_id = 1;
        node->redo_build_id = 1;
        node->redo_build_end = node->lrp_point;
        logfile_set_t *files = LOGFILE_SET(&fixture->session, node_id);
        files->logfile_hwm = files->log_count = 2;
        for (uint32 file_id = 0; file_id < 2; file_id++) {
            log_file_t *file = &files->items[file_id];
            file->ctrl = (log_file_ctrl_t *)db_get_log_ctrl_item(kernel->db.ctrl.pages, file_id,
                sizeof(log_file_ctrl_t), kernel->db.ctrl.log_segment, node_id);
            file->ctrl->type = DEV_TYPE_FILE;
            file->ctrl->file_id = file_id;
            file->ctrl->node_id = node_id;
            file->ctrl->block_size = 512;
            file->ctrl->size = 8192;
            file->ctrl->status = file_id == 0 ? LOG_FILE_CURRENT : LOG_FILE_UNUSED;
            file->head.rst_id = 1;
            file->head.asn = file_id == 0 ? 3 : OG_INVALID_ASN;
            file->head.block_size = 512;
            file->head.write_pos = 512;
            log_calc_head_checksum(&fixture->session, &file->head);
        }
    }
    for (uint32 page_id = 1; page_id < CTRL_REDO_MAILBOX_BEGIN; page_id++) {
        page_calc_checksum(&kernel->db.ctrl.pages[page_id].head, OG_DFLT_CTRL_BLOCK_SIZE);
    }
    memset(&kernel->db.ctrl.pages[0], 0x5a, sizeof(ctrl_page_t));
    snprintf(fixture->path, sizeof(fixture->path), "/tmp/ograc-source-kernel-XXXXXX");
    int handle = mkstemp(fixture->path);
    assert(handle >= 0);
    size_t size = (size_t)CTRL_MAX_PAGES_CLUSTERED * sizeof(ctrl_page_t);
    assert(write(handle, kernel->db.ctrl.pages, size) == (ssize_t)size);
    assert(fdatasync(handle) == 0);
    close(handle);
    kernel->db.ctrlfiles.count = 1;
    ctrlfile_t *control = &kernel->db.ctrlfiles.items[0];
    snprintf(control->name, sizeof(control->name), "%s", fixture->path);
    control->type = DEV_TYPE_FILE;
    control->block_size = OG_DFLT_CTRL_BLOCK_SIZE;
    control->handle = OG_INVALID_HANDLE;
    redo_source_init(&fixture->session);
}

static void source_fixture_close(source_fixture_t *fixture)
{
    ctrlfile_t *control = &fixture->session.kernel->db.ctrlfiles.items[0];
    if (control->handle != OG_INVALID_HANDLE) {
        close(control->handle);
    }
    if (fixture->owns_path) {
        unlink(fixture->path);
    }
    free(fixture->session.kernel->db.ctrl.pages);
    free(fixture->session.kernel);
    free(fixture->session.stat);
    free(fixture->stack_buffer);
}

typedef struct checkpoint_probe {
    knl_session_t *session;
    log_point_t point;
    volatile bool32 entered;
} checkpoint_probe_t;

static void *source_checkpoint_thread(void *argument)
{
    checkpoint_probe_t *probe = argument;
    assert(redo_source_checkpoint_lock(probe->session, 0, &probe->point) == OG_SUCCESS);
    __atomic_store_n(&probe->entered, OG_TRUE, __ATOMIC_RELEASE);
    redo_source_checkpoint_unlock(probe->session, 0);
    return NULL;
}

#ifndef REDO_TEST_NO_MAIN
static void test_writer_reservation(void)
{
    source_fixture_t fixture;
    source_fixture_open(&fixture);
    knl_session_t *session = &fixture.session;
    uint64 generation = 0;
    g_cluster_no_cms = OG_FALSE;
    g_fail_dls_lock = OG_TRUE;
    assert(redo_source_begin_write(session, 0, &generation) == OG_EAGAIN && generation == 0);
    assert(!session->kernel->redo_source_ctx.sources[0].writer_reserved);
    /* The same denial is required when upgrading a pre-MOUNT reservation. */
    session->kernel->db.status = DB_STATUS_NOMOUNT;
    assert(redo_source_begin_write(session, 0, &generation) == OG_SUCCESS);
    session->kernel->db.status = DB_STATUS_MOUNT;
    assert(redo_source_begin_write(session, 0, &generation) == OG_EAGAIN && generation == 0);
    assert(!session->kernel->redo_source_ctx.sources[0].writer_reserved);
    g_fail_dls_lock = OG_FALSE;
    assert(redo_source_begin_write(session, 0, &generation) == OG_SUCCESS);
    assert(!session->kernel->redo_source_ctx.sources[0].writer_lock_local);
    uint64 nested_generation = 0;
    assert(redo_source_begin_write(session, 0, &nested_generation) == OG_SUCCESS);
    assert(nested_generation == generation);
    redo_source_end_write(session, 0, nested_generation);
    assert(redo_source_writer_active(session, 0));
    redo_source_end_write(session, 0, generation);
    assert(!redo_source_writer_active(session, 0));

    /* BUILD handoff owns the source; runtime binds wait with OG_EAGAIN. */
    session->kernel->redo_source_ctx.handoff_in_progress = OG_TRUE;
    generation = 0;
    assert(redo_source_begin_write(session, 0, &generation) == OG_EAGAIN && generation == 0);
    assert(redo_source_begin_write_handoff(session, 0, &generation) == OG_SUCCESS);
    redo_source_end_write(session, 0, generation);
    session->kernel->redo_source_ctx.handoff_in_progress = OG_FALSE;
    g_cluster_no_cms = OG_TRUE;
    source_fixture_close(&fixture);
}

static void test_archive_generation_after_coalesced_rotation(void)
{
    source_fixture_t fixture;
    source_fixture_open(&fixture);
    knl_session_t *session = &fixture.session;
    logfile_set_t *files = LOGFILE_SET(session, 0);
    files->items[1].ctrl->status = LOG_FILE_ACTIVE;
    files->items[1].head.asn = 2;
    files->items[1].head.write_pos = 1024;
    files->items[0].head.write_pos = 1024;
    uint64 tails[OG_MAX_LOG_FILES] = {10, 9};
    log_point_t end = {.rst_id = 1, .asn = 3, .block_id = 2, .lfn = 10};
    assert(redo_source_publish_layout(session, 0, 0, files, 0, 1, &end, tails) == OG_SUCCESS);
    assert(redo_mailbox_poll(session) == OG_SUCCESS);
    files->items[1].ctrl->archived = OG_TRUE;
    /* The consumer skipped the intermediate publication with CURRENT=1.
     * Slot 1 is ACTIVE both before and after, but now holds another ASN. */
    files->items[1].head.asn = 4;
    files->items[0].head.asn = 5;
    tails[0] = 30;
    tails[1] = 29;
    end.asn = 5;
    end.lfn = 30;
    assert(redo_source_publish_layout(session, 0, 0, files, 0, 1, &end, tails) == OG_SUCCESS);
    assert(redo_mailbox_poll(session) == OG_SUCCESS);
    assert(!files->items[1].ctrl->archived);
    source_fixture_close(&fixture);
}

static void test_stream_and_build_identity(void)
{
    source_fixture_t fixture;
    source_fixture_open(&fixture);
    redo_mb_identity_t stream, other_stream, local, other_local;
    redo_mailbox_stream_identity(&fixture.session, 0, &stream);
    redo_mailbox_identity(&fixture.session, 0, &local);
    fixture.session.kernel->db.ctrl.core.redo_build_id++;
    redo_mailbox_stream_identity(&fixture.session, 0, &other_stream);
    redo_mailbox_identity(&fixture.session, 0, &other_local);
    assert(stream.configuration == other_stream.configuration && stream.history == other_stream.history);
    assert(local.configuration != other_local.configuration);
    source_fixture_close(&fixture);
}

#endif

#ifndef REDO_TEST_NO_MAIN
static void test_kernel_mailbox(void)
{
    source_fixture_t fixture;
    source_fixture_open(&fixture);
    knl_session_t *session = &fixture.session;
    log_point_t end = dtc_get_ctrl(session, 0)->lrp_point;
    logfile_set_t *files = LOGFILE_SET(session, 0);
    uint64 tails[OG_MAX_LOG_FILES] = {0};
    assert(redo_source_publish_layout(session, 0, 0, files, 0, 0, &end, tails) == OG_SUCCESS);
    redo_mb_snapshot_t published;
    bool32 exists = OG_FALSE;
    assert(redo_mailbox_load(session, 0, &published, &exists) == OG_SUCCESS && exists);
    assert(published.identity.node_id == 0 && published.sequence == 1);
    assert(redo_mailbox_load(session, 1, &published, &exists) == OG_SUCCESS && !exists);
    end.block_id = 3;
    end.lfn = 10;
    end.lsn = 100;
    files->items[0].head.write_pos = 1536;
    tails[0] = 10;
    assert(redo_source_publish_layout(session, 0, 0, files, 0, 0, &end, tails) == OG_SUCCESS);
    assert(redo_mailbox_load(session, 0, &published, &exists) == OG_SUCCESS && exists);
    assert(!redo_mailbox_is_visible(session, &published));
    assert(dtc_get_ctrl(session, 0)->lrp_point.lfn == 0);
    int handle = open(fixture.path, O_RDWR);
    assert(handle >= 0);
    unsigned char before[REDO_MB_PAGE_SIZE];
    unsigned char after[REDO_MB_PAGE_SIZE];
    off_t mailbox_offset = (off_t)redo_mb_page_id(0) * REDO_MB_PAGE_SIZE;
    assert(pread(handle, before, sizeof(before), mailbox_offset) == sizeof(before));
    g_fail_node_save = 1;
    assert(redo_mailbox_poll(session) == OG_ERROR);
    assert(session->kernel->redo_source_ctx.consumer_sequence[0] == 0);
    g_fail_node_save = 0;
    g_fail_layout_save = 1;
    uint32 failed_saves = g_layout_saves;
    assert(redo_mailbox_poll(session) == OG_ERROR);
    assert(g_layout_saves > failed_saves);
    failed_saves = g_layout_saves;
    g_fail_layout_save = 0;
    assert(redo_mailbox_poll(session) == OG_SUCCESS);
    assert(g_layout_saves > failed_saves);
    dtc_node_ctrl_t saved;
    assert(redo_mailbox_read_node(session, 0, &saved) == OG_SUCCESS);
    assert(saved.lrp_point.lfn == 10 && saved.rcy_point.lfn == 0);
    assert(redo_mailbox_is_visible(session, &published));
    assert(pread(handle, after, sizeof(after), mailbox_offset) == sizeof(after));
    assert(memcmp(before, after, sizeof(before)) == 0);
    assert(redo_source_publish_frontier(session, 0, 300, OG_TRUE) == OG_SUCCESS);
    redo_frontier_snapshot_t frontiers;
    assert(redo_source_read_frontiers(session, &frontiers) == OG_SUCCESS);
    assert(frontiers.sources[0].present && frontiers.sources[0].covered_point.lfn == 10);
    assert(frontiers.sources[0].frontier_lsn == 300 && !frontiers.sources[1].present);
    assert(redo_source_reset_frontiers(session) == OG_SUCCESS);
    assert(redo_source_read_frontiers(session, &frontiers) == OG_SUCCESS);
    assert(frontiers.sources[0].frontier_lsn == 300);
    assert(redo_mailbox_load(session, 0, &published, &exists) == OG_SUCCESS && exists);
    published.flags |= REDO_MB_WAIT_REUSE;
    assert(redo_mailbox_save(session, &published) == OG_SUCCESS);
    assert(redo_mailbox_is_visible(session, &published));
    session->kernel->db.status = DB_STATUS_RECOVERY;
    uint32 requests = g_checkpoint_requests;
    assert(redo_mailbox_poll(session) == OG_SUCCESS && g_checkpoint_requests == requests + 1);
    assert(redo_mailbox_poll(session) == OG_SUCCESS && g_checkpoint_requests == requests + 1);
    session->kernel->db.status = DB_STATUS_MOUNT;
    uint32 unchanged_layout = g_layout_saves;
    log_point_t later = end;
    later.block_id++;
    later.lfn++;
    files->items[0].head.write_pos = (uint64)later.block_id * 512;
    tails[0] = later.lfn;
    assert(redo_source_publish_layout(session, 0, 0, files, 0, 0, &later, tails) == OG_SUCCESS);
    session->kernel->redo_source_ctx.consumer_save_time[0] = cm_monotonic_now();
    assert(redo_mailbox_poll(session) == OG_SUCCESS && g_layout_saves == unchanged_layout);
    assert(redo_mailbox_read_node(session, 0, &saved) == OG_SUCCESS && saved.lrp_point.lfn == 10);
    assert(redo_mailbox_load(session, 0, &published, &exists) == OG_SUCCESS && exists);
    assert(redo_mailbox_is_visible(session, &published));
    assert(pread(handle, after, sizeof(after), 0) == sizeof(after));
    for (size_t byte = 0; byte < sizeof(after); byte++) {
        assert(after[byte] == 0x5a);
    }
    checkpoint_probe_t probe = {session, end, OG_FALSE};
    assert(redo_source_enter_read(session, 0, &saved.rcy_point) == OG_SUCCESS);
    pthread_t writer;
    assert(pthread_create(&writer, NULL, source_checkpoint_thread, &probe) == 0);
    usleep(10000);
    assert(!__atomic_load_n(&probe.entered, __ATOMIC_ACQUIRE));
    redo_source_leave_read(session, 0);
    assert(pthread_join(writer, NULL) == 0 && probe.entered);
    assert(redo_source_enter_read(session, 0, &saved.rcy_point) == OG_ERROR);
    uint64 generation;
    assert(redo_source_begin_write(session, 0, &generation) == OG_SUCCESS);
    redo_source_set_drained(session, 0, generation, OG_FALSE);
    assert(redo_source_publish_writer_frontier(session, 0, generation, OG_INVALID_ID64, OG_TRUE) == OG_ERROR);
    redo_source_set_drained(session, 0, generation, OG_TRUE);
    assert(redo_source_publish_writer_frontier(session, 0, generation, OG_INVALID_ID64, OG_TRUE) == OG_SUCCESS);
    redo_source_end_write(session, 0, generation);
    close(handle);
    source_fixture_close(&fixture);
}

static void source_fixture_attach(source_fixture_t *fixture, const char *path)
{
    source_fixture_open(fixture);
    unlink(fixture->path);
    snprintf(fixture->path, sizeof(fixture->path), "%s", path);
    snprintf(fixture->session.kernel->db.ctrlfiles.items[0].name,
        sizeof(fixture->session.kernel->db.ctrlfiles.items[0].name), "%s", path);
    fixture->owns_path = OG_FALSE;
    int handle = open(path, O_RDONLY);
    size_t size = (size_t)CTRL_MAX_PAGES_CLUSTERED * sizeof(ctrl_page_t);
    assert(handle >= 0);
    assert(pread(handle, fixture->session.kernel->db.ctrl.pages, size, 0) == (ssize_t)size);
    close(handle);
}

static int source_process_writer(const char *path, uint64 target)
{
    source_fixture_t fixture;
    source_fixture_attach(&fixture, path);
    knl_session_t *session = &fixture.session;
    uint64 generation;
    assert(redo_source_begin_write(session, 0, &generation) == OG_SUCCESS);
    redo_mb_snapshot_t snapshot;
    bool32 exists = OG_FALSE;
    assert(redo_mailbox_load(session, 0, &snapshot, &exists) == OG_SUCCESS);
    log_point_t end = dtc_get_ctrl(session, 0)->lrp_point;
    logfile_set_t *files = LOGFILE_SET(session, 0);
    uint64 tails[OG_MAX_LOG_FILES] = {0};
    if (exists) {
        end = snapshot.receive_end;
        files->items[0].head = *(log_file_head_t *)snapshot.current_head;
        snapshot.owner_epoch++;
        assert(redo_mailbox_save(session, &snapshot) == OG_SUCCESS);
    }
    int handle = open(files->items[0].ctrl->name, O_RDWR | O_SYNC);
    assert(handle >= 0);
    while (end.lfn < target) {
        uint64 payload[512 / sizeof(uint64)];
        for (uint32 word = 0; word < sizeof(payload) / sizeof(payload[0]); word++) {
            payload[word] = end.lfn + 1;
        }
        assert(pwrite(handle, payload, sizeof(payload), (off_t)end.block_id * 512) == sizeof(payload));
        end.block_id++;
        end.lfn++;
        end.lsn = end.lfn * 10;
        files->items[0].head.write_pos = (uint64)end.block_id * 512;
        log_head_set_file_id(&files->items[0].head, 0);
        log_calc_head_checksum(session, &files->items[0].head);
        assert(pwrite(handle, &files->items[0].head, 512, 0) == 512 && fdatasync(handle) == 0);
        tails[0] = end.lfn;
        assert(redo_source_publish_layout(session, 0, generation, files, 0, 0, &end, tails) == OG_SUCCESS);
        uint32 retries = 5000;
        dtc_node_ctrl_t saved;
        for (;;) {
            if (redo_mailbox_read_node(session, 0, &saved) == OG_SUCCESS && saved.lrp_point.lfn == end.lfn) {
                break;
            }
            assert(retries-- != 0);
            usleep(1000);
        }
    }
    close(handle);
    redo_source_end_write(session, 0, generation);
    source_fixture_close(&fixture);
    return 0;
}

static void test_kernel_processes(const char *executable)
{
    source_fixture_t fixture;
    source_fixture_open(&fixture);
    char redo_path[] = "/tmp/ograc-kernel-process-redo-XXXXXX";
    char ctrl_path[128];
    snprintf(ctrl_path, sizeof(ctrl_path), "%s", fixture.path);
    int redo = mkstemp(redo_path);
    assert(redo >= 0 && ftruncate(redo, 8192) == 0);
    assert(fcntl(redo, F_SETFD, FD_CLOEXEC) == 0);
    log_file_ctrl_t *file = LOGFILE_SET(&fixture.session, 0)->items[0].ctrl;
    snprintf(file->name, sizeof(file->name), "%s", redo_path);
    ctrlfile_t *control = &fixture.session.kernel->db.ctrlfiles.items[0];
    assert(cm_open_device(control->name, control->type, O_SYNC, &control->handle) == OG_SUCCESS);
    assert(fcntl(control->handle, F_SETFD, FD_CLOEXEC) == 0);
    assert(db_save_ctrl_page(&fixture.session, control,
        db_get_log_ctrl_pageid(0, fixture.session.kernel->db.ctrl.log_segment, 0)) == OG_SUCCESS);
    for (uint32 round = 1; round <= 2; round++) {
        pid_t child = fork();
        assert(child >= 0);
        if (child == 0) {
            execl(executable, executable, "writer", ctrl_path, round == 1 ? "3" : "6", (char *)NULL);
            _exit(127);
        }
        int status;
        uint32 retries = 10000;
        while (waitpid(child, &status, WNOHANG) == 0) {
            assert(retries-- != 0);
            assert(redo_mailbox_poll(&fixture.session) == OG_SUCCESS);
            usleep(1000);
        }
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        dtc_node_ctrl_t saved;
        assert(redo_mailbox_read_node(&fixture.session, 0, &saved) == OG_SUCCESS);
        assert(saved.lrp_point.lfn == round * 3 && saved.rcy_point.lfn == 0);
        if (round == 1) {
            fixture.owns_path = OG_FALSE;
            source_fixture_close(&fixture);
            source_fixture_attach(&fixture, ctrl_path);
        }
    }
    for (uint64 lfn = 1; lfn <= 6; lfn++) {
        uint64 payload[512 / sizeof(uint64)];
        assert(pread(redo, payload, sizeof(payload), (off_t)lfn * 512) == sizeof(payload));
        for (uint32 word = 0; word < sizeof(payload) / sizeof(payload[0]); word++) {
            assert(payload[word] == lfn);
        }
    }
    fixture.owns_path = OG_TRUE;
    source_fixture_close(&fixture);
    close(redo);
    unlink(redo_path);
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "writer") == 0) {
        return source_process_writer(argv[2], strtoull(argv[3], NULL, 10));
    }
    test_writer_reservation();
    test_stream_and_build_identity();
    test_archive_generation_after_coalesced_rotation();
    test_kernel_mailbox();
    test_kernel_processes(argv[0]);
    puts("kernel mailbox: source isolation, original points, read barrier and independent exec/restart passed");
    return 0;
}
#endif
