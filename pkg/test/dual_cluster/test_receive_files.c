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
 * test_receive_files.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_receive_files.c
 *
 * -------------------------------------------------------------------------
 */
#include "repl_log_recv.c"
#include <assert.h>

static arch_ctrl_t test_arch_ctrl;

arch_ctrl_t *arch_get_archived_log_info(knl_session_t *session, uint32 rst_id, uint32 asn, uint32 dest_pos,
    uint32 node_id)
{
    (void)session;
    (void)dest_pos;
    (void)node_id;
    if (rst_id != 1 || asn != 9) {
        return NULL;
    }
    return &test_arch_ctrl;
}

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

static void receive_batch(knl_session_t *session, char *buffer, uint32 block, uint64 lfn)
{
    log_batch_t *batch = (log_batch_t *)buffer;
    memset(buffer, 0, 512);
    batch->head.magic_num = LOG_MAGIC_NUMBER;
    batch->head.point.rst_id = 1;
    batch->head.point.asn = 9;
    batch->head.point.block_id = block;
    batch->head.point.lfn = lfn;
    batch->lsn = lfn * 10;
    batch->size = sizeof(*batch) + sizeof(log_batch_tail_t);
    batch->space_size = 512;
    log_batch_tail_t *tail = (log_batch_tail_t *)(buffer + batch->size - sizeof(log_batch_tail_t));
    *tail = batch->head;
    log_calc_batch_checksum(session, batch);
}

int main(void)
{
    knl_session_t session = {0};
    session.kernel = calloc(1, sizeof(knl_instance_t));
    assert(session.kernel != NULL);
    session.kernel->attr.db_block_checksum = CKS_TYPICAL;
    char buffer[1024];
    receive_batch(&session, buffer, 3, 11);
    receive_batch(&session, buffer + 512, 4, 12);
    log_point_t end;
    log_batch_t *first = (log_batch_t *)buffer;
    log_batch_t *second = (log_batch_t *)(buffer + 512);
    assert(lrcv_verify_checksum_batch(&session, first, sizeof(buffer), 512, &end) == OG_SUCCESS);
    assert(end.block_id == 5 && end.lfn == 12);
    assert(lrcv_verify_checksum_batch(&session, first, first->size, 512, &end) == OG_SUCCESS);
    assert(end.block_id == 4 && end.lfn == 11);
    assert(lrcv_verify_checksum_batch(&session, first, first->size - 1, 512, &end) == OG_ERROR);
    assert(lrcv_verify_checksum_batch(&session, first, 513, 512, &end) == OG_ERROR);
    first->size = UINT32_MAX;
    assert(lrcv_verify_checksum_batch(&session, first, sizeof(buffer), 512, &end) == OG_ERROR);
    receive_batch(&session, buffer, 3, 11);
    receive_batch(&session, buffer + 512, 4, 13);
    assert(lrcv_verify_checksum_batch(&session, first, sizeof(buffer), 512, &end) == OG_ERROR);
    receive_batch(&session, buffer + 512, 5, 12);
    assert(lrcv_verify_checksum_batch(&session, first, sizeof(buffer), 512, &end) == OG_ERROR);
    receive_batch(&session, buffer + 512, 4, 12);
    second->scn++;
    assert(lrcv_verify_checksum_batch(&session, first, sizeof(buffer), 512, &end) == OG_ERROR);
    cm_reset_error();
    /* Original checksum semantics: OFF skips CRC, but not batch geometry. */
    session.kernel->attr.db_block_checksum = CKS_OFF;
    assert(lrcv_verify_checksum_batch(&session, first, sizeof(buffer), 512, &end) == OG_SUCCESS);
    assert(lrcv_verify_checksum_batch(&session, first, first->size - 1, 512, &end) == OG_ERROR);
    cm_reset_error();
    session.kernel->attr.db_block_checksum = CKS_TYPICAL;
    session.kernel->db.cluster_ready = OG_TRUE;
    session.kernel->attr.clustered = OG_TRUE;
    session.kernel->attr.enable_dual_cluster = OG_TRUE;
    lrcv_context_t receiver = {0};
    receiver.session = &session;
    receiver.src_node_id = 0;
    receiver.flush_point.lfn = 100;
    test_arch_ctrl.recid = 1;
    test_arch_ctrl.rst_id = 1;
    test_arch_ctrl.asn = 9;
    test_arch_ctrl.block_size = 512;
    test_arch_ctrl.blocks = 100;
    rep_batch_req_t request = {0};
    request.log_point = first->head.point;
    log_point_t archived_end;
    assert(lrcv_archived_batch_is_covered(&receiver, &request, first, first->size, &archived_end) == OG_TRUE);
    request.log_point.block_id++;
    assert(lrcv_archived_batch_is_covered(&receiver, &request, first, first->size, &archived_end) == OG_FALSE);

    log_file_head_t head = {0};
    assert(log_head_file_id(&head) == OG_INVALID_ID32);
    log_head_set_file_id(&head, 255);
    assert(log_head_file_id(&head) == 255 && sizeof(head) == 512);
    head.unused[8] = 0x5a;
    log_head_clear_unused_preserve_file_id(&head);
    assert(log_head_file_id(&head) == 255);
    assert(head.unused[8] == 0);
    head.unused[0] = 0;
    head.unused[8] = 0x5a;
    log_head_clear_unused_preserve_file_id(&head);
    assert(log_head_file_id(&head) == OG_INVALID_ID32);
    assert(head.unused[8] == 0);
    free(session.kernel);
    puts("receive files: bounds, source continuity, checksum and archived slot identity passed");
    return 0;
}
