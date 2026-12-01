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
 * test_build_redo_layout.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_build_redo_layout.c
 *
 * -------------------------------------------------------------------------
 */
#define main source_regression_main
#include "test_redo_source.c"
#undef main
#include "bak_redo_layout.c"

static char wire[SIZE_M(1)];
static size_t wire_size, wire_offset;
static char archive_name[128];

status_t rst_read_data(bak_context_t *ctx, void *buffer, int32 size, int32 *count, bool32 *end, uint64 offset)
{
    (void)ctx;
    (void)offset;
    size_t available = wire_size - wire_offset;
    *count = MIN((size_t)size, available);
    memcpy(buffer, wire + wire_offset, *count);
    wire_offset += *count;
    *end = wire_offset == wire_size;
    return OG_SUCCESS;
}

status_t db_save_core_ctrl(knl_session_t *session) { (void)session; return OG_SUCCESS; }
status_t dtc_save_ctrl(knl_session_t *session, uint32 id) { (void)session; (void)id; return OG_SUCCESS; }
status_t db_save_log_ctrl(knl_session_t *session, uint32 id, uint32 node)
{ (void)session; (void)id; (void)node; return OG_SUCCESS; }

status_t bak_wait_write(bak_t *bak) { (void)bak; return OG_ERROR; }

bool32 arch_get_archived_log_name(knl_session_t *session, uint32 rst, uint32 asn, uint32 dest,
    char *name, uint32 size, uint32 id)
{
    (void)session; (void)rst; (void)dest;
    if (id == 0 && asn == 2 && archive_name[0] != 0) {
        snprintf(name, size, "%s", archive_name);
        return OG_TRUE;
    }
    return OG_FALSE;
}
void arch_set_archive_log_name(knl_session_t *session, uint32 rst, uint32 asn, uint32 dest,
    char *name, uint32 size, uint32 id)
{ (void)session; (void)rst; (void)asn; (void)dest; (void)id; snprintf(name, size, "/missing/build-archive"); }

void arch_set_archive_log_name_with_lsn(knl_session_t *session, uint32 dest, arch_file_name_info_t *info)
{
    (void)session;
    (void)dest;
    snprintf(info->buf, info->buf_size, "/missing/build-archive-with-lsn-%u-%u", info->rst_id, info->asn);
}

status_t arch_process_existed_archfile(knl_session_t *session, const char *name,
    log_file_head_t head, bool32 *ignore_data)
{
    (void)session;
    (void)name;
    (void)head;
    /* The regular archive path validates an existing file and skips rewriting it. */
    *ignore_data = OG_TRUE;
    return OG_SUCCESS;
}

status_t dtc_rst_arch_try_record_archinfo(knl_session_t *session, uint32 dest, const char *name,
    log_file_head_t *head, uint32 id)
{
    (void)session;
    (void)dest;
    (void)name;
    (void)head;
    (void)id;
    return OG_SUCCESS;
}

device_type_t arch_get_device_type(const char *name) { return cm_device_type(name); }

static void append(const void *data, size_t size)
{
    assert(wire_size + size <= sizeof(wire));
    memcpy(wire + wire_size, data, size);
    wire_size += size;
}

static void make_wire(source_fixture_t *fixture, bool32 corrupt, bool32 truncate)
{
    wire_size = wire_offset = 0;
    core_ctrl_t *core = &fixture->session.kernel->db.ctrl.core;
    core->redo_build_phase = REDO_BUILD_RESTORING;
    core->redo_build_id = 0;
    fixture->session.kernel->backup_ctx.bak.is_building = OG_TRUE;
    build_redo_header_t header = {BUILD_REDO_MAGIC, core->dbid, 2, core->resetlogs.rst_id, 1234};
    append(&header, sizeof(header));
    for (uint32 id = 0; id < 2; id++) {
        dtc_node_ctrl_t node = *dtc_get_ctrl(&fixture->session, id);
        node.log_first = 0;
        node.log_last = 1; /* nonzero CURRENT, receive_end in preceding ASN */
        node.lrp_point = (log_point_t){.rst_id = 1, .asn = 3, .block_id = 2, .lfn = 10, .lsn = 100};
        fixture->session.kernel->backup_ctx.bak.record.ctrlinfo.dtc_lrp_point[id] = node.lrp_point;
        fixture->session.kernel->backup_ctx.bak.record.ctrlinfo.dtc_rcy_point[id] =
            (log_point_t){.rst_id = 1, .asn = 3, .block_id = 1, .lfn = 9};
        append(&node, sizeof(node));
        for (uint32 slot = 0; slot < 2; slot++) {
            build_redo_file_t file = {0};
            file.id = slot;
            file.status = slot == 1 ? LOG_FILE_CURRENT : LOG_FILE_ACTIVE;
            file.block_size = 512;
            file.size = 8192;
            file.head.block_size = 512;
            file.head.rst_id = 1;
            file.head.asn = 3 + slot;
            file.head.write_pos = slot == 1 ? 512 : 1024;
            log_head_set_file_id(&file.head, slot);
            log_calc_head_checksum(&fixture->session, &file.head);
            append(&file, sizeof(file));
            if (slot == 0) {
                char data[512] = {0};
                log_batch_t *batch = (log_batch_t *)data;
                batch->head.magic_num = LOG_MAGIC_NUMBER;
                batch->head.point = node.lrp_point;
                batch->head.point.block_id = 1;
                batch->size = sizeof(*batch) + sizeof(log_batch_tail_t);
                batch->space_size = 512;
                batch->lsn = 100;
                *(log_batch_tail_t *)(data + batch->size - sizeof(log_batch_tail_t)) = batch->head;
                log_calc_batch_checksum(&fixture->session, batch);
                if (corrupt && id == 1) {
                    data[100] ^= 1;
                }
                append(data, sizeof(data));
            }
        }
        log_point_t archive_rcy =
            fixture->session.kernel->backup_ctx.bak.record.ctrlinfo.dtc_rcy_point[id];
        uint32 archive_count = archive_rcy.asn <= node.lrp_point.asn - 1 ? 1 : 0;
        append(&archive_count, sizeof(archive_count));
        if (archive_count != 0) {
            build_redo_file_t archive = {0};
            archive.id = BUILD_REDO_ARCHIVE_ID;
            archive.status = LOG_FILE_INACTIVE;
            archive.block_size = 512;
            archive.size = 1024;
            archive.head.dbid = core->dbid;
            archive.head.block_size = 512;
            archive.head.rst_id = archive_rcy.rst_id;
            archive.head.asn = archive_rcy.asn;
            archive.head.write_pos = 1024;
            log_calc_head_checksum(&fixture->session, &archive.head);
            append(&archive, sizeof(archive));
            char archive_body[512] = {0};
            log_batch_t *archive_batch = (log_batch_t *)archive_body;
            archive_batch->head.magic_num = LOG_MAGIC_NUMBER;
            archive_batch->head.point = (log_point_t){.rst_id = archive.head.rst_id,
                .asn = archive.head.asn, .block_id = 1, .lfn = 9, .lsn = 90};
            archive_batch->size = sizeof(*archive_batch) + sizeof(log_batch_tail_t);
            archive_batch->space_size = 512;
            archive_batch->lsn = 90;
            *(log_batch_tail_t *)(archive_body + archive_batch->size - sizeof(log_batch_tail_t)) =
                archive_batch->head;
            log_calc_batch_checksum(&fixture->session, archive_batch);
            append(archive_body, sizeof(archive_body));
        }
    }
    if (!truncate) {
        append(&header, sizeof(header));
    }
}

int main(void)
{
    source_fixture_t fixture;
    source_fixture_open(&fixture);
    fixture.session.kernel->attr.db_block_checksum = CKS_TYPICAL;
    fixture.session.kernel->attr.enable_dual_cluster = OG_FALSE;
    assert(bak_send_redo_layout(&fixture.session) == OG_SUCCESS);
    assert(rst_receive_redo_layout(&fixture.session) == OG_SUCCESS);
    assert(wire_size == 0 && wire_offset == 0);
    fixture.session.kernel->attr.enable_dual_cluster = OG_TRUE;
    char paths[4][128];
    for (uint32 id = 0; id < 2; id++) {
        for (uint32 slot = 0; slot < 2; slot++) {
            snprintf(paths[id * 2 + slot], 128, "/tmp/ograc-build-redo-XXXXXX");
            int handle = mkstemp(paths[id * 2 + slot]);
            assert(handle >= 0 && ftruncate(handle, 8192) == 0);
            close(handle);
            log_file_ctrl_t *ctrl = LOGFILE_SET(&fixture.session, id)->items[slot].ctrl;
            snprintf(ctrl->name, sizeof(ctrl->name), "%s", paths[id * 2 + slot]);
        }
    }
    make_wire(&fixture, OG_TRUE, OG_FALSE);
    assert(rst_receive_redo_layout(&fixture.session) == OG_ERROR);
    assert(fixture.session.kernel->db.ctrl.core.redo_build_phase == REDO_BUILD_RESTORING);
    cm_reset_error();
    make_wire(&fixture, OG_FALSE, OG_TRUE);
    assert(rst_receive_redo_layout(&fixture.session) == OG_ERROR);
    assert(fixture.session.kernel->db.ctrl.core.redo_build_phase == REDO_BUILD_RESTORING);
    cm_reset_error();
    make_wire(&fixture, OG_FALSE, OG_FALSE);
    fixture.session.kernel->backup_ctx.bak.record.ctrlinfo.dtc_rcy_point[0].asn = 2;
    assert(rst_receive_redo_layout(&fixture.session) == OG_ERROR);
    assert(fixture.session.kernel->db.ctrl.core.redo_build_phase == REDO_BUILD_RESTORING);
    cm_reset_error();
    snprintf(archive_name, sizeof(archive_name), "/tmp/ograc-build-archive-XXXXXX");
    int archive_handle = mkstemp(archive_name);
    assert(archive_handle >= 0);
    char archive[1024] = {0};
    log_file_head_t *archive_head = (log_file_head_t *)archive;
    archive_head->dbid = fixture.session.kernel->db.ctrl.core.dbid;
    archive_head->asn = 2;
    archive_head->rst_id = 1;
    archive_head->block_size = 512;
    archive_head->write_pos = sizeof(archive);
    log_calc_head_checksum(&fixture.session, archive_head);
    log_batch_t *archive_batch = (log_batch_t *)(archive + 512);
    archive_batch->head.magic_num = LOG_MAGIC_NUMBER;
    archive_batch->head.point = (log_point_t){.rst_id = 1, .asn = 2, .block_id = 1, .lfn = 9, .lsn = 90};
    archive_batch->size = sizeof(*archive_batch) + sizeof(log_batch_tail_t);
    archive_batch->space_size = 512;
    archive_batch->lsn = 90;
    *(log_batch_tail_t *)((char *)archive_batch + archive_batch->size - sizeof(log_batch_tail_t)) = archive_batch->head;
    log_calc_batch_checksum(&fixture.session, archive_batch);
    assert(write(archive_handle, archive, sizeof(archive)) == sizeof(archive));
    close(archive_handle);
    fixture.session.kernel->backup_ctx.bak.record.ctrlinfo.dtc_rcy_point[0].asn = 2;
    make_wire(&fixture, OG_FALSE, OG_FALSE);
    assert(rst_receive_redo_layout(&fixture.session) == OG_SUCCESS);
    unlink(archive_name);
    archive_name[0] = 0;
    fixture.session.kernel->backup_ctx.bak.record.ctrlinfo.dtc_rcy_point[0].asn = 3;
    make_wire(&fixture, OG_FALSE, OG_FALSE);
    /* The same-ASN case also preserves the actual source CURRENT slot. */
    size_t cursor = sizeof(build_redo_header_t);
    for (uint32 id = 0; id < 2; id++) {
        dtc_node_ctrl_t *node = (dtc_node_ctrl_t *)(wire + cursor);
        node->log_last = 0;
        cursor += sizeof(*node);
        ((build_redo_file_t *)(wire + cursor))->status = LOG_FILE_CURRENT;
        cursor += sizeof(build_redo_file_t) + 512;
        ((build_redo_file_t *)(wire + cursor))->status = LOG_FILE_INACTIVE;
        cursor += sizeof(build_redo_file_t);
        cursor += sizeof(uint32_t); /* archive_count */
    }
    assert(rst_receive_redo_layout(&fixture.session) == OG_SUCCESS);
    assert(dtc_get_ctrl(&fixture.session, 0)->log_last == 0);
    fixture.session.kernel->backup_ctx.bak.record.ctrlinfo.dtc_rcy_point[0].asn = 3;
    fixture.session.kernel->backup_ctx.bak.record.ctrlinfo.dtc_lrp_point[0].lfn = 9;
    make_wire(&fixture, OG_FALSE, OG_FALSE);
    ((dtc_node_ctrl_t *)(wire + sizeof(build_redo_header_t)))->lrp_point.lfn = 9;
    assert(rst_receive_redo_layout(&fixture.session) == OG_SUCCESS);
    assert(fixture.session.kernel->db.ctrl.core.redo_build_phase == REDO_BUILD_VERIFIED);
    for (uint32 id = 0; id < 2; id++) {
        dtc_node_ctrl_t *node = dtc_get_ctrl(&fixture.session, id);
        assert(node->log_last == 1 && node->redo_build_end.asn == 3 && node->redo_build_end.lfn == 10);
        /* Existing recovery cursor was not overwritten by the BUILD evidence. */
        assert(node->lrp_point.lfn == 0);
        int handle = open(paths[id * 2 + 1], O_RDONLY);
        log_file_head_t head;
        assert(pread(handle, &head, sizeof(head), 0) == sizeof(head));
        assert(head.asn == 4 && head.write_pos == 512);
        close(handle);
    }
    for (uint32 i = 0; i < 4; i++) {
        unlink(paths[i]);
    }
    source_fixture_close(&fixture);
    puts("BUILD redo: two sources, original slots, empty next CURRENT, corruption and incomplete handoff passed");
    return 0;
}
