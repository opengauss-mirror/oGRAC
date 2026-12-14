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
 * test_replay_files.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_replay_files.c
 *
 * -------------------------------------------------------------------------
 */
/* Exercise the real idle polling function with actual logfile heads. The
 * source include keeps this private implementation out of the public API. */
#include "repl_log_replay.c"
#include <assert.h>
#include <unistd.h>

dtc_instance_t *g_dtc;
static char g_archive_dir[OG_FILE_NAME_BUFFER_SIZE];

void dtc_rcy_snapshot_stream_frontier(knl_session_t *session, uint64 *flushed_lfn, bool32 *bound)
{
    (void)session;
    for (uint32 i = 0; i < OG_MAX_INSTANCES; i++) {
        flushed_lfn[i] = 0;
        bound[i] = OG_FALSE;
    }
}

device_type_t arch_get_device_type(const char *name)
{
    return cm_device_type(name);
}

bool32 db_terminate_lfn_reached(knl_session_t *session, uint64 lfn)
{
    (void)session;
    (void)lfn;
    return OG_FALSE;
}

void arch_set_archive_log_name(knl_session_t *session, uint32 rst_id, uint32 asn, uint32 dest,
                               char *buf, uint32 size, uint32 node_id)
{
    (void)session;
    (void)dest;
    (void)node_id;
    snprintf(buf, size, "%s/%u_%u.arc", g_archive_dir, rst_id, asn);
}

bool32 arch_get_archived_log_name(knl_session_t *session, uint32 rst_id, uint32 asn, uint32 dest,
                                  char *buf, uint32 size, uint32 node_id)
{
    arch_set_archive_log_name(session, rst_id, asn, dest, buf, size, node_id);
    return OG_FALSE;
}

uint32 knl_io_flag(knl_session_t *session)
{
    (void)session;
    return O_SYNC;
}

static void write_head(int fd, log_file_head_t *head)
{
    assert(pwrite(fd, head, sizeof(*head), 0) == sizeof(*head));
    assert(fdatasync(fd) == 0);
}

int main(void)
{
    knl_session_t session = {0};
    session.kernel = calloc(1, sizeof(knl_instance_t));
    session.stat = calloc(1, sizeof(knl_stat_t));
    g_dtc = calloc(1, sizeof(dtc_instance_t));
    assert(session.kernel != NULL && session.stat != NULL && g_dtc != NULL);
    char archive_dir[] = "/tmp/ograc-replay-archives-XXXXXX";
    assert(mkdtemp(archive_dir) != NULL);
    snprintf(g_archive_dir, sizeof(g_archive_dir), "%s", archive_dir);
    g_dtc->profile.node_count = 1;
    session.kernel->db.ctrl.pages = calloc(CTRL_LOG_SEGMENT + 1, sizeof(ctrl_page_t));
    lrpl_context_t *lrpl = &session.kernel->lrpl_ctx;
    lrpl->file_head_snapshot = calloc(OG_MAX_INSTANCES * OG_MAX_LOG_FILES, sizeof(log_file_head_t *));
    assert(session.kernel->db.ctrl.pages != NULL && lrpl->file_head_snapshot != NULL);

    char path[] = "/tmp/ograc-replay-files-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    log_file_ctrl_t file_ctrl = {0};
    snprintf(file_ctrl.name, sizeof(file_ctrl.name), "%s", path);
    logfile_set_t *set = LOGFILE_SET(&session, 0);
    set->logfile_hwm = 1;
    set->items[0].ctrl = &file_ctrl;
    set->items[0].head.asn = 99; /* deliberately stale shared writer cache */
    dtc_node_ctrl_t *ctrl = dtc_get_ctrl(&session, 0);
    ctrl->rcy_point.rst_id = 1;
    ctrl->rcy_point.asn = 20;
    ctrl->rcy_point.block_id = 10;
    log_file_head_t head = {0};
    head.rst_id = 1;
    head.asn = 20;
    head.block_size = 512;
    head.write_pos = 10 * 512;
    head.checksum = OG_INVALID_CHECKSUM;
    write_head(fd, &head);
    assert(dtc_lrpl_files_pending(&session)); /* first observation scans files */
    assert(!dtc_lrpl_files_pending(&session)); /* caught up and unchanged */
    assert(set->items[0].head.asn == 99); /* polling cannot overwrite the writer */

    /* Rebind renumbers the physical file behind the saved local cursor.
     * No receiver watermark or later network arrival can trigger this case. */
    head.asn = 7;
    head.write_pos = 3 * 512;
    write_head(fd, &head);
    assert(dtc_lrpl_files_pending(&session));
    assert(!dtc_lrpl_files_pending(&session));

    /* The snapshot precedes replay: a write during the recovery round is
     * visible to the next poll, even if the physical ASN remains behind. */
    head.write_pos += 512;
    write_head(fd, &head);
    assert(dtc_lrpl_files_pending(&session));
    assert(!dtc_lrpl_files_pending(&session));

    head.asn = OG_INVALID_ASN;
    head.write_pos = 512;
    write_head(fd, &head);
    assert(!dtc_lrpl_files_pending(&session)); /* empty files are not redo */
    head.asn = 21;
    head.write_pos = 2 * 512;
    write_head(fd, &head);
    assert(dtc_lrpl_files_pending(&session));
    assert(dtc_lrpl_files_pending(&session)); /* unread bytes need retries */
    ctrl->rcy_point.asn = 21;
    ctrl->rcy_point.block_id = 2;
    assert(!dtc_lrpl_files_pending(&session));

    /* Single-node replay drains available files even in switch-wait/repair
     * connection states, and promotion waits while local redo remains. */
    session.kernel->redo_ctx.files = set->items;
    session.kernel->redo_ctx.logfile_hwm = 1;
    file_ctrl.block_size = 512;
    set->items[0].head = head;
    lrpl->curr_point = ctrl->rcy_point;
    session.kernel->lrcv_mgr.streams[0].status = LRCV_NEED_REPAIR;
    session.kernel->lrcv_mgr.streams[0].wait_info.waiting = OG_TRUE;
    assert(!lrpl_need_replay(&session, &lrpl->curr_point));
    assert(lrpl_can_failover(&session));
    set->items[0].head.write_pos += 512;
    assert(lrpl_need_replay(&session, &lrpl->curr_point));
    assert(!lrpl_can_failover(&session));
    set->items[0].head = head;

    /* An installed same-ASN archive fills bytes beyond the online file tail.
     * Loading must choose the archive rather than repeatedly read zero bytes. */
    char archive[OG_FILE_NAME_BUFFER_SIZE];
    arch_set_archive_log_name(&session, 1, 21, 0, archive, sizeof(archive), 0);
    int archive_fd = open(archive, O_CREAT | O_RDWR, 0600);
    assert(archive_fd >= 0);
    head.write_pos += 512;
    write_head(archive_fd, &head);
    assert(lrpl_need_replay(&session, &lrpl->curr_point));
    assert(!lrpl_can_failover(&session));
    bool32 is_current;
    assert(lrpl_select_logfile(&session, &lrpl->curr_point, &is_current) == OG_INVALID_ID32);
    assert(!is_current);
    close(archive_fd);
    unlink(archive);
    assert(!lrpl_need_replay(&session, &lrpl->curr_point));
    assert(lrpl_select_logfile(&session, &lrpl->curr_point, &is_current) == 0);
    log_unlatch_file(&session, 0);
    assert(lrpl_can_failover(&session));

    arch_set_archive_log_name(&session, 1, 22, 0, archive, sizeof(archive), 0);
    archive_fd = open(archive, O_CREAT | O_RDWR, 0600);
    assert(archive_fd >= 0);
    head.asn = 22;
    head.write_pos = 2 * 512;
    write_head(archive_fd, &head);
    assert(lrpl_need_replay(&session, &lrpl->curr_point));
    assert(!lrpl_can_failover(&session));
    assert(ftruncate(archive_fd, 0) == 0);
    assert(lrpl_need_replay(&session, &lrpl->curr_point)); /* unreadable archive is not caught up */
    assert(!lrpl_can_failover(&session));
    lrpl->has_gap = OG_TRUE;
    assert(lrpl_can_failover(&session)); /* existing explicit gap policy */
    lrpl->has_gap = OG_FALSE;
    close(archive_fd);
    unlink(archive);

    close(fd);
    unlink(path);
    rmdir(archive_dir);
    free(lrpl->file_head_snapshot[0]);
    free(lrpl->file_head_snapshot);
    free(session.kernel->db.ctrl.pages);
    free(session.kernel);
    free(session.stat);
    free(g_dtc);
    puts("replay file polling regression tests passed");
    return 0;
}
