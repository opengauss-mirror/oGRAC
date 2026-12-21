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
#include "knl_persist_module.h"
#include "knl_abr.h"
#include "cm_file.h"
#include "cs_protocol.h"
#include "knl_context.h"
#include "knl_buffer.h"
#include "repl_log_send.h"
#include "repl_para_channel.h"
#include "dtc_database.h"
#include "cm_dbs_pgpool.h"

// MUST call this function with task lock held.
static inline void abr_set_task(lsnd_abr_task_t *task, uint16 file, uint32 page, char *buf, uint32 buf_size)
{
    task->file = file;
    task->page = page;
    task->buf = buf;
    task->buf_size = buf_size;
    task->running = OG_TRUE;
    task->timestamp = cm_current_time();
}

static bool32 abr_create_task(knl_session_t *session, buf_ctrl_t *ctrl, lsnd_abr_task_t *task, uint64 required_lsn)
{
    uint16 file = ctrl->page_id.file;
    uint32 page = ctrl->page_id.page;
    char *buf = (char *)ctrl->page;

    cm_spin_lock(&task->lock, NULL);
    if (!task->running && !task->succeeded) {
        abr_set_task(task, file, page, buf, DEFAULT_PAGE_SIZE(session));
        task->required_lsn = required_lsn;

        OG_LOG_RUN_INF("[ABR] create ABR task for file %u page %u with lsnd id %u", file, page, task->lsnd_id);
        cm_spin_unlock(&task->lock);
        return OG_TRUE;
    }

    cm_spin_unlock(&task->lock);
    return OG_FALSE;
}

void abr_finish_task(lsnd_abr_task_t *task, bool32 succeeded, const char *buf, uint32 buf_size)
{
    errno_t err;

    cm_spin_lock(&task->lock, NULL);
    if (!task->running) {
        cm_spin_unlock(&task->lock);
        return;
    }
    knl_panic(task->executing);

    if (succeeded && buf != NULL) {
        err = memcpy_sp(task->buf, task->buf_size, buf, buf_size);
        knl_securec_check(err);
    }
    task->succeeded = succeeded;
    task->executing = OG_FALSE;
    task->running = OG_FALSE;
    OG_LOG_RUN_INF("[ABR] finish ABR task state %d for file %u page %u with lsnd id %u",
                   succeeded, task->file, task->page, task->lsnd_id);
    cm_spin_unlock(&task->lock);
}

bool32 abr_notify_task(knl_session_t *session, buf_ctrl_t *ctrl, lsnd_abr_task_t **task_handle)
{
    lsnd_context_t *lsnd_ctx = &session->kernel->lsnd_ctx;
    lsnd_t *lsnd = NULL;
    uint64 curr_lfn = (uint64)session->kernel->lfn;
    time_t now = cm_current_time();
    time_t abr_timeout = (time_t)session->kernel->attr.abr_timeout;
    bool32 notified = OG_FALSE;
    uint16 file = ctrl->page_id.file;
    uint32 page = ctrl->page_id.page;

    if (!session->kernel->attr.enable_abr) {
        OG_LOG_RUN_INF("[ABR] failed to create ABR task for file %u page %u due to abr disabled", file, page);
        return OG_FALSE;
    }

    bool32 parallel = para_log_dual_cluster_enabled(session);
    uint64 curr_lsn = parallel ? session->kernel->lsn : 0;
    if (!parallel && lsnd_ctx->est_standby_num == 0) {
        OG_LOG_RUN_INF("[ABR] failed to create ABR task for file %u page %u due to no valid standby", file, page);
        return OG_FALSE;
    }

    while (cm_current_time() - now < abr_timeout) {
        cm_latch_s(&lsnd_ctx->latch, SESSION_ID_LSND, OG_FALSE, NULL);

        if (!parallel && lsnd_ctx->est_standby_num == 0) {
            cm_unlatch(&lsnd_ctx->latch, NULL);
            return OG_FALSE;
        }

        bool32 has_sender = OG_FALSE;
        for (uint32 i = 0; i < lsnd_ctx->standby_num; i++) {
            lsnd = lsnd_ctx->lsnd[i];
            if (lsnd == NULL || lsnd->is_disable ||
                (parallel ? lsnd->para_group == NULL : lsnd->status < LSND_STATUS_QUERYING)) {
                continue;
            }

            has_sender = OG_TRUE;
            bool32 covered = parallel ?
                para_repl_sender_replay_covers(lsnd, curr_lsn) : lsnd->peer_rcy_point.lfn >= curr_lfn;
            if (covered) {
                *task_handle = &lsnd->abr_task;
                notified = abr_create_task(session, ctrl, *task_handle, curr_lsn);
                break;
            }
        }

        cm_unlatch(&lsnd_ctx->latch, NULL);

        if (parallel && !has_sender) {
            OG_LOG_RUN_INF("[ABR] no parallel sender for file %u page %u", file, page);
            return OG_FALSE;
        }
        if (notified) {
            break;
        }

        if (session->killed || session->canceled || session->force_kill || !session->kernel->attr.enable_abr) {
            OG_LOG_RUN_INF("[ABR] failed to notify for file %u page %u due to session killed %d or abr disabled %d",
                           file, page, (session->killed || session->canceled), !session->kernel->attr.enable_abr);
            return OG_FALSE;
        }

        cm_sleep(10);
    }

    if (!notified) {
        OG_LOG_RUN_INF("[ABR] failed to notify ABR for file %u page %u due to timeout", file, page);
    }

    return notified;
}

static bool32 abr_end_wait(knl_session_t *session, lsnd_abr_task_t *task)
{
    if (!para_log_dual_cluster_enabled(session)) {
        abr_finish_task(task, OG_FALSE, NULL, OG_INVALID_ID32);
        return OG_FALSE;
    }

    /* A pending resend can be running without executing. Consume a reply
     * that won the race with timeout, or retire the task before releasing its buffer. */
    cm_spin_lock(&task->lock, NULL);
    bool32 succeeded = task->succeeded;
    task->running = OG_FALSE;
    task->executing = OG_FALSE;
    task->succeeded = OG_FALSE;
    task->buf = NULL;
    cm_spin_unlock(&task->lock);
    return succeeded;
}

bool32 abr_wait_task_done(knl_session_t *session, lsnd_abr_task_t *task_handle)
{
    lsnd_context_t *lsnd_ctx = &session->kernel->lsnd_ctx;
    lsnd_abr_task_t *task = task_handle;
    time_t abr_time_out = (time_t)session->kernel->attr.abr_timeout;
    time_t now = cm_current_time();
    bool32 is_succeed = OG_FALSE;

    while (cm_current_time() - now < abr_time_out) {
        cm_latch_s(&lsnd_ctx->latch, SESSION_ID_LSND, OG_FALSE, NULL);
        cm_spin_lock(&task->lock, NULL);
        if (!task->running) {
            is_succeed = task->succeeded;
            task->succeeded = OG_FALSE;
            cm_spin_unlock(&task->lock);
            cm_unlatch(&lsnd_ctx->latch, NULL);
            return is_succeed;
        }
        cm_spin_unlock(&task->lock);
        cm_unlatch(&lsnd_ctx->latch, NULL);

        if (session->killed || session->canceled || session->force_kill || !session->kernel->attr.enable_abr) {
            OG_LOG_RUN_INF("[ABR] failed to wait ABR task done due to session killed %d or abr disabled %d",
                           (session->killed || session->canceled), !session->kernel->attr.enable_abr);
            return abr_end_wait(session, task);
        }
        cm_sleep(10);
    }
    OG_LOG_RUN_INF("[ABR] failed to wait ABR task done due to timeout");
    return abr_end_wait(session, task);
}

void abr_try_save_page(knl_session_t *session, page_head_t *page)
{
    page_id_t *page_id = AS_PAGID_PTR(page->id);
    datafile_t *df = DATAFILE_GET(session, page_id->file);
    int32 *handle = DATAFILE_FD(session, page_id->file);
    int64 offset = (int64)page_id->page * PAGE_SIZE(*page);

    knl_panic_log(PAGE_SIZE(*page) > 0, "page size is incorrect, panic info: page %u-%u type %u", page_id->file,
                  page_id->page, page->type);
    knl_panic_log(CHECK_PAGE_PCN(page), "page pcn is abnormal, panic info: page %u-%u type %u", page_id->file,
                  page_id->page, page->type);

    page_calc_checksum(page, DEFAULT_PAGE_SIZE(session));

    if (spc_write_datafile(session, df, handle, offset, page, PAGE_SIZE(*page)) != OG_SUCCESS) {
        spc_close_datafile(df, handle);
        OG_LOG_RUN_WAR("[ABR] failed to write page (file %u, page %u) to datafile %s",
                       (uint32)page_id->file, page_id->page, df->ctrl->name);
    }

    if (db_fdatasync_file(session, *handle) != OG_SUCCESS) {
        OG_LOG_RUN_WAR("[ABR] failed to fdatasync datafile %s", df->ctrl->name);
        spc_close_datafile(df, handle);
    }
}

status_t abr_send_page_fetch_req_to(lsnd_t *lsnd, lsnd_abr_task_t *task, cs_pipe_t *pipe)
{
    rep_msg_header_t rep_msg_header;
    rep_abr_req_t abr_req;
    time_t now = cm_current_time();

    rep_msg_header.size = sizeof(rep_msg_header_t) + sizeof(rep_abr_req_t);
    rep_msg_header.type = REP_ABR_REQ;

    abr_req.lsnd_id = task->lsnd_id;
    abr_req.file = task->file;
    abr_req.page = task->page;
    abr_req.blk_size = task->buf_size;

    lsnd->last_send_time = now;

    if (cs_write_stream(pipe, (char *)&rep_msg_header, sizeof(rep_msg_header_t),
                        (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[ABR] failed to send abr request header to standby");
        return OG_ERROR;
    }

    if (cs_write_stream(pipe, (char *)&abr_req, sizeof(rep_abr_req_t),
                        (int32)cm_atomic_get(&lsnd->session->kernel->attr.repl_pkg_size)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[ABR] failed to send abr request data to standby");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

status_t abr_send_page_fetch_req(lsnd_t *lsnd, lsnd_abr_task_t *task)
{
    return abr_send_page_fetch_req_to(lsnd, task, &lsnd->pipe);
}

bool32 abr_repair_page_from_standy(knl_session_t *session, buf_ctrl_t *ctrl)
{
    lsnd_abr_task_t *handle = NULL;

    if (!abr_notify_task(session, ctrl, &handle)) {
        return OG_FALSE;
    }

    OG_LOG_RUN_WAR("[ABR] find corrupted page(file %u, page %u)", ctrl->page_id.file, ctrl->page_id.page);
    if (abr_wait_task_done(session, handle)) {
        if (CHECK_PAGE_PCN(ctrl->page)) {
            abr_try_save_page(session, ctrl->page);
            OG_LOG_RUN_WAR("[ABR] corrupted page(file %u, page %u) has been fixed successfully",
                           ctrl->page_id.file, ctrl->page_id.page);
            return OG_TRUE;
        } else {
            OG_LOG_RUN_ERR("[ABR] failed to fix corrupted page(file %u, page %u)",
                           ctrl->page_id.file, ctrl->page_id.page);
        }
    }

    return OG_FALSE;
}

status_t abr_wait_paral_rcy_compelte(knl_session_t *session)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    uint64 curr_wait_count = rcy->wait_stats_view[WAIT_RELAPY_COUNT];
    uint32 abr_timeout = session->kernel->attr.abr_timeout;

    if (!rcy->paral_rcy) {
        return OG_SUCCESS;
    }

    // need wait current paral replay completed
    while (rcy->wait_stats_view[WAIT_RELAPY_COUNT] == curr_wait_count) {
        uint32 replay_completed = OG_TRUE;
        for (uint32 i = 0; i < rcy->capacity; i++) {
            if (rcy->bucket[i].head != rcy->bucket[i].tail) {
                replay_completed = OG_FALSE;
            }
        }

        if (replay_completed) {
            return OG_SUCCESS;
        }

        if (abr_timeout == 0) {
            OG_LOG_RUN_ERR("[Log Receiver] ABR standby wait replay timeout");
            return OG_ERROR;
        }
        cm_sleep(MILLISECS_PER_SECOND);
        abr_timeout--;
    }
    return OG_SUCCESS;
}

bool32 abr_verify_pageid(knl_session_t *session, page_id_t page_id)
{
    datafile_t *df = NULL;
    space_t *space = NULL;
    uint32 dw_file_id = session->kernel->db.ctrl.core.dw_file_id;

    knl_panic_log(!IS_INVALID_PAGID(page_id) && page_id.page != 0, "page_id is invalid, panic info: page %u-%u",
                  page_id.file, page_id.page);

    // double write page id
    if (page_id.file == dw_file_id && page_id.page > SPACE_ENTRY_PAGE && page_id.page < DW_SPC_HWM_START) {
        OG_THROW_ERROR(ERR_INVALID_PAGE_ID, ", double write page is unsupported");
        return OG_FALSE;
    }

    df = DATAFILE_GET(session, page_id.file);
    if (!df->ctrl->used || !DATAFILE_IS_ONLINE(df)) {
        OG_THROW_ERROR(ERR_INVALID_PAGE_ID, ", datafile is unused");
        return OG_FALSE;
    }

    if (session->kernel->db.status == DB_STATUS_MOUNT) {
        spc_set_space_id(session);
    }

    if (DF_FILENO_IS_INVAILD(df)) {
        OG_THROW_ERROR(ERR_INVALID_PAGE_ID, ", datafile is unused");
        return OG_FALSE;
    }

    space = SPACE_GET(session, df->space_id);
    if (!SPACE_IS_ONLINE(space) || !space->ctrl->used) {
        OG_THROW_ERROR(ERR_INVALID_PAGE_ID, ", datafile is unused");
        return OG_FALSE;
    }

    if (SPACE_IS_NOLOGGING(space)) {
        if (page_id.page != SPACE_ENTRY_PAGE || df->file_no != 0) { // space head repairing is supported
            OG_THROW_ERROR(ERR_INVALID_PAGE_ID, ", temporary or nologging tablespace page is unsupported");
            return OG_FALSE;
        }
    }

    if ((uint64)df->ctrl->size < (uint64)(page_id.page + 1) * DEFAULT_PAGE_SIZE(session)) {
        OG_THROW_ERROR(ERR_INVALID_PAGE_ID, ", block offset is out of datafile's size");
        return OG_FALSE;
    }

    return OG_TRUE;
}

/*
 * Because we only replay one page when page repairing, datafile can not be created or deleted.
 * When replay rd_spc_create_data_file or rd_spc_remove_datafile, we just init page to zero.
 */
void abr_clear_page(knl_session_t *session, uint32 file_id)
{
    buf_ctrl_t *page_ctrl = session->kernel->rcy_ctx.abr_ctrl;
    errno_t ret;

    if (page_ctrl->page_id.file == file_id) {
        ret = memset_sp(page_ctrl->page, DEFAULT_PAGE_SIZE(session), 0, DEFAULT_PAGE_SIZE(session));
        knl_securec_check(ret);
    }
}

static status_t abr_decompress_and_search_bakfile(bak_t *bak, bak_page_search_t *search_ctx, bool32 last_package,
                                                  uint32 read_size, bool32 *find)
{
    knl_compress_t *compress_ctx = &bak->compress_ctx;
    char *compress_buf = bak->compress_buf;
    char *read_buf = search_ctx->read_buf.aligned_buf;
    uint32 page_size = search_ctx->page_size;
    uint32 left_size = 0;
    uint32 page_index;
    uint32 page_count;
    page_id_t tmp_page_id;
    page_head_t *tmp_page = NULL;
    errno_t ret;

    *find = OG_FALSE;
    knl_compress_set_input(bak->record.attr.compress, compress_ctx, read_buf, read_size);

    for (;;) {
        if (knl_decompress(bak->record.attr.compress, compress_ctx, last_package, compress_buf + left_size,
            BACKUP_BUFFER_SIZE(bak) - left_size) != OG_SUCCESS) {
            return OG_ERROR;
        }

        page_count = compress_ctx->write_len / page_size;
        left_size = compress_ctx->write_len % page_size;

        for (page_index = 0; page_index < page_count; page_index++) {
            tmp_page = (page_head_t *)(compress_buf + page_index * page_size);
            tmp_page_id = AS_PAGID(tmp_page->id);
            if (IS_SAME_PAGID(tmp_page_id, search_ctx->page_id)) {
                *find = OG_TRUE;
                ret = memcpy_sp(read_buf, BACKUP_BUFFER_SIZE(bak), compress_buf + page_index * page_size, page_size);
                knl_securec_check(ret);
                return OG_SUCCESS;
            }
        }
        /* move left data to compress_buf head */
        if (left_size > 0) {
            ret = memmove_s(compress_buf, BACKUP_BUFFER_SIZE(bak), compress_buf + page_count * page_size, left_size);
            knl_securec_check(ret);
        }

        if (compress_ctx->finished) {
            break;
        }
    }
    return OG_SUCCESS;
}

static status_t abr_search_page_from_compress(knl_session_t *session, bak_page_search_t *search_ctx, bool32 *find)
{
    bak_context_t *ogx = &session->kernel->backup_ctx;
    bak_t *bak = &ogx->bak;
    bool32 last_package = OG_FALSE;
    int32 read_size;
    status_t status = OG_SUCCESS;
    uint32 offset = 0;

    *find = OG_FALSE;

    bak->compress_ctx.finished = OG_FALSE;
    bak->compress_ctx.write_len = 0;

    if (knl_compress_init(bak->record.attr.compress, &bak->compress_ctx, OG_FALSE) != OG_SUCCESS) {
        return OG_ERROR;
    }

    while (!last_package) {
        if (cm_read_device_nocheck(search_ctx->file_type, search_ctx->handle, offset, search_ctx->read_buf.aligned_buf,
            BACKUP_BUFFER_SIZE(bak),
            &read_size) != OG_SUCCESS) {
            status = OG_ERROR;
            break;
        }

        last_package = (uint32)read_size < BACKUP_BUFFER_SIZE(bak);
        if (abr_decompress_and_search_bakfile(bak, search_ctx, last_package, (uint32)read_size, find) != OG_SUCCESS) {
            status = OG_ERROR;
            break;
        }
    offset += read_size;
        if (*find) {
            status = OG_SUCCESS;
            break;
        }
    }

    knl_compress_end(bak->record.attr.compress, &bak->compress_ctx, OG_FALSE);
    return status;
}

static status_t abr_get_disk_page_id(bak_page_search_t *search_ctx, int64 offset, page_id_t *page_id)
{
    page_head_t *page = (page_head_t *)search_ctx->read_buf.aligned_buf;
    int32 handle = search_ctx->handle;
    int64 file_size = cm_file_size(handle);
    if (file_size == -1) {
        OG_THROW_ERROR(ERR_SEEK_FILE, 0, SEEK_END, errno);
        return OG_ERROR;
    }

    if (offset < 0 || offset >= file_size) {
        return OG_ERROR;
    }

    if (cm_read_device(search_ctx->file_type, handle, offset, page, search_ctx->page_size) != OG_SUCCESS) {
        *page_id = INVALID_PAGID;
        return OG_ERROR;
    }

    *page_id = AS_PAGID(page->id);
    return OG_SUCCESS;
}

/*
 * In incremental buckup file, pages are sorted incrementally, we can use binary search
 * Can not use to full backup, because it may contain zero-page
 */
static status_t abr_binary_search_bakfile(knl_session_t *session, bak_page_search_t *search_ctx, bool32 *find)
{
    int32 handle = search_ctx->handle;
    uint32 page_size = search_ctx->page_size;
    int64 file_size = cm_file_size(handle);
    int64 high_offset = file_size / (int32)DEFAULT_PAGE_SIZE(session) - 1;
    int64 low_offset = 0;
    int64 mid_offset = (high_offset - low_offset) / 2; /* Binary search, need calculate mid position */
    page_id_t page_id = search_ctx->page_id;
    page_id_t tmp_page_id;

    *find = OG_FALSE;
    if (file_size == 0) {
        return OG_SUCCESS;
    }

    if (file_size < 0) {
        OG_THROW_ERROR(ERR_SEEK_FILE, 0, SEEK_END, errno);
        return OG_ERROR;
    }

    knl_panic_log((uint64)file_size % DEFAULT_PAGE_SIZE(session) == 0,
        "file_size is abnormal, panic info: page %u-%u file_size %llu", page_id.file, page_id.page, (uint64)file_size);

    while (low_offset <= high_offset) {
        /* Binary search, need calculate mid position */
        mid_offset = (high_offset + low_offset) / 2;
        if (abr_get_disk_page_id(search_ctx, mid_offset * page_size, &tmp_page_id) != OG_SUCCESS) {
            return OG_ERROR;
        }

        if (PAGID_LT(tmp_page_id, page_id)) {
            low_offset = mid_offset + 1;
        } else if (PAGID_GT(tmp_page_id, page_id)) {
            high_offset = mid_offset - 1;
        } else {
            if (cm_read_device(search_ctx->file_type, search_ctx->handle, mid_offset * page_size,
                               (void *)search_ctx->read_buf.aligned_buf, page_size) != OG_SUCCESS) {
                return OG_ERROR;
            }
            *find = OG_TRUE;
            return OG_SUCCESS;
        }
    }

    return OG_SUCCESS;
}

/* Replace corrupted page as repaired page */
static status_t abr_flush_repaired_page(knl_session_t *session, page_head_t *page_repaired)
{
    page_id_t page_id = AS_PAGID(page_repaired->id);
    char file_name[OG_FILE_NAME_BUFFER_SIZE] = { 0 };
    uint32 cks_level = session->kernel->attr.db_block_checksum;
    int32 handle = OG_INVALID_HANDLE;
    errno_t errcode;

    if (cks_level == (uint32)CKS_OFF) {
        PAGE_CHECKSUM(page_repaired, DEFAULT_PAGE_SIZE(session)) = OG_INVALID_CHECKSUM;
    } else {
        if (PAGE_SIZE(*page_repaired) != 0) {
            knl_panic_log(PAGE_SIZE(*page_repaired) == DEFAULT_PAGE_SIZE(session), "page_repaired's size is incorrect, "
                          "panic info: page %u-%u type %u", page_id.file, page_id.page, page_repaired->type);
            page_calc_checksum(page_repaired, DEFAULT_PAGE_SIZE(session));
        }
    }

    if (PAGE_SIZE(*page_repaired) == DEFAULT_PAGE_SIZE(session)) {
        knl_panic_log(CHECK_PAGE_PCN(page_repaired), "page_repaired pcn is abnormal, panic info: page %u-%u type %u",
                      page_id.file, page_id.page, page_repaired->type);
    }

    errcode = snprintf_s(file_name, OG_FILE_NAME_BUFFER_SIZE, OG_FILE_NAME_BUFFER_SIZE - 1, "%s/data/page_%u_%u",
                         session->kernel->home, page_id.file, page_id.page);
    knl_securec_check_ss(errcode);

    if (cm_create_file(file_name, O_BINARY | O_SYNC | O_RDWR | O_EXCL, &handle) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (cm_write_file(handle, page_repaired, (int32)DEFAULT_PAGE_SIZE(session)) != OG_SUCCESS) {
        cm_close_file(handle);
        return OG_ERROR;
    }

    cm_close_file(handle);
    return OG_SUCCESS;
}

static status_t abr_replay_page_to_latest(knl_session_t *session, log_point_t curr_point, page_id_t page_id,
                                          page_head_t *page_backup)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    bak_t *bak = &session->kernel->backup_ctx.bak;
    log_point_t lrp_point = { 0 };
    log_batch_t *batch = NULL;
    buf_ctrl_t ctrl;
    bool32 need_more_log = OG_FALSE;
    uint32 data_size = 0;
    errno_t ret;
    uint32 block_size;

    if (PAGE_SIZE(*page_backup) != 0) {
        knl_panic_log(IS_SAME_PAGID(page_id, AS_PAGID(page_backup->id)), "page_id and page_backup's id are not same, "
                      "panic info: page_backup %u-%u page_id %u-%u type %u", AS_PAGID(page_backup->id).file,
                      AS_PAGID(page_backup->id).page, page_id.file, page_id.page, page_backup->type);
    }

    ret = memset_sp(&ctrl, sizeof(ctrl), 0, sizeof(ctrl));
    knl_securec_check(ret);

    OG_LOG_RUN_INF("[ABR] begine to relplay page (%u-%u) from log file:%u, block id:%u, lfn:%llu\n",
                   (uint32)page_id.file, page_id.page, curr_point.asn, curr_point.block_id, (uint64)curr_point.lfn);

    if (bak->lfn > 0) {
        rcy->abr_db_status = DB_STATUS_OPEN;
        lrp_point.lfn = bak->lfn;
        OG_LOG_RUN_INF("abr replay page to latest bak->lfn %llu", bak->lfn);
    } else {
        rcy->abr_db_status = DB_STATUS_MOUNT;
        lrp_point = dtc_my_ctrl(session)->lrp_point;
        OG_LOG_RUN_INF("abr replay page to latest dtc my ctrl [%llu-%llu]", (uint64)lrp_point.lfn, (uint64)lrp_point.lsn);
    }

    OG_LOG_RUN_INF("[ABR] recovery expected least end with file:%u,point:%u,lfn:%llu",
                   lrp_point.asn, lrp_point.block_id, (uint64)lrp_point.lfn);

    if (log_load(session) != OG_SUCCESS) {
        return OG_ERROR;
    }

    session->kernel->db.status = DB_STATUS_RECOVERY;
    session->kernel->redo_ctx.lfn = curr_point.lfn;

    ctrl.page = page_backup;
    ctrl.page_id = page_id;
    rcy->abr_ctrl = &ctrl;
    rcy->abr_rcy_flag = OG_TRUE;
    rcy->rcy_end = OG_FALSE;
    rcy->paral_rcy = OG_FALSE;
    rcy->is_first_arch_file = OG_TRUE;

    if (DB_IS_CLUSTER(session)) {
        return dtc_recover(session);
    }

    while (rcy_load(session, &curr_point, &data_size, &block_size) == OG_SUCCESS) {
        batch = (log_batch_t*)rcy->read_buf.aligned_buf;
        if (log_need_realloc_buf(batch, &rcy->read_buf, "rcy", OG_MAX_BATCH_SIZE)) {
            continue;
        }

        if (rcy_replay(session, &curr_point, data_size, batch, block_size, &need_more_log, NULL, OG_FALSE) !=
            OG_SUCCESS) {
            return OG_ERROR;
        }

        if (session->killed || session->force_kill || session->canceled) {
            rcy->is_working = OG_FALSE;
            session->kernel->db.status = DB_STATUS_MOUNT;
            return OG_ERROR;
        }

        if (!need_more_log) {
            break;
        }
    }

    session->kernel->rcy_ctx.is_working = OG_FALSE;
    session->kernel->db.status = DB_STATUS_MOUNT;
    OG_LOG_RUN_INF("[ABR] replay real end with point [%llu-%u-%u] lfn: %llu",
                   (uint64)curr_point.rst_id, curr_point.asn, curr_point.block_id, (uint64)curr_point.lfn);

    if (curr_point.lfn < lrp_point.lfn) {
        OG_THROW_ERROR(ERR_INVALID_RCV_END_POINT,
                       curr_point.asn, curr_point.block_id, lrp_point.asn, lrp_point.block_id);
        return OG_ERROR;
    }

    if (PAGE_SIZE(*page_backup) == 0 && page_backup->lsn == 0) {
        OG_LOG_RUN_ERR("[ABR] input page is not found in backup or redo log");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static uint32 abr_bak_index_contain_page(knl_session_t *session, bak_t *bak, bak_head_t *head,
                                         page_id_t page_id, uint32 page_size)
{
    uint64 offset = (uint64)page_id.page * page_size;
    uint32 dw_file_id = knl_get_dbwrite_file_id(session);

    for (uint32 id = 0; id < head->file_count; id++) {
        if (bak->files[id].type != BACKUP_DATA_FILE || bak->files[id].id != page_id.file) {
            continue;
        }

        if (bak->is_noparal_version || bak->files[id].sec_end == 0) {
            bak->files[id].sec_start = 0;
            bak->files[id].sec_id = 0;
            if (head->attr.compress != COMPRESS_NONE) {
                bak->files[id].sec_end = SIZE_T(8); // max datafile size
            } else {
                bak->files[id].sec_end = bak->files[id].size;
                uint64 fill_page_num = (page_id.file == dw_file_id) ? (DW_SPC_HWM_START - 1) : 1;
                bak->files[id].sec_end += fill_page_num * page_size;
            }
        }

        if (offset < bak->files[id].sec_start || offset >= bak->files[id].sec_end) {
            continue;
        }

        OG_LOG_RUN_INF("[ABR] abr_bak_index_contain_page for name:%s id:%u type:%u page_id.file:%u", bak->files[id].spc_name, bak->files[id].id,
                       bak->files[id].type, page_id.file);
        return id;
    }

    return OG_INVALID_ID32;
}

static status_t abr_open_bak_file(knl_session_t *session, const char *path, bak_local_t *bak_file, bak_file_type_t file_type,
                           uint32 index, uint32 file_id, uint32 sec_id)
{
    bak_generate_bak_file(session, path, file_type, index, file_id, sec_id, bak_file->name);
    bak_file->type = cm_device_type(bak_file->name);
    OG_LOG_RUN_INF("[ABR] abr_open_bak_file bak_file->name is %s", bak_file->name);
    if (cm_open_device(bak_file->name, cm_device_type(bak_file->name), O_BINARY | O_SYNC | O_RDWR, &bak_file->handle)
        != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BACKUP] failed to open backupset file, path is %s", path);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

/*
 * get rcy point of backup and find backup datafile for corrupted page
 */
static status_t abr_bakfile_contain_page(knl_session_t *session, bak_page_search_t *search_ctx, const char *path,
                                         bak_dependence_t *next_depend)
{
    bak_context_t *ogx = &session->kernel->backup_ctx;
    bak_t *bak = &ogx->bak;
    bak_local_t *bak_handle = &bak->local;
    bak_head_t *bak_head = NULL;

    /* open backup head file */
    OG_LOG_DEBUG_INF("[ABR] backupset path is %s", path);

    if (abr_open_bak_file(session, path, bak_handle, BACKUP_HEAD_FILE, 0, 0, 0) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (rst_restore_backupset_head(session, OG_TRUE) != OG_SUCCESS) {
        cm_close_device(cm_device_type(bak_handle->name), &bak_handle->handle);
        bak_handle->handle = OG_INVALID_HANDLE;
        return OG_ERROR;
    }
    cm_close_device(cm_device_type(bak_handle->name), &bak_handle->handle);
    bak_handle->handle = OG_INVALID_HANDLE;

    bak_head = (bak_head_t *)bak->backup_buf;
    if (bak_head->depend_num > 0) {
        *next_depend = bak->depends[0];
    } else {
        next_depend->file_dest[0] = '\0';
    }

    uint32 id = abr_bak_index_contain_page(session, bak, bak_head, search_ctx->page_id, search_ctx->page_size);
    if (id != OG_INVALID_ID32) {
        search_ctx->sec_start = bak->files[id].sec_start;
        OG_LOG_RUN_INF("[ABR] abr_open_bak_file bak->files[id].id:%u bak_file->name is %s type:%u id:%u", bak->files[id].id , bak_handle->name, bak_handle->type, id);
        if (abr_open_bak_file(session, path, bak_handle, BACKUP_DATA_FILE, id,
                              bak->files[id].id, bak->files[id].sec_id) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    cm_close_device(search_ctx->file_type, &search_ctx->handle);       // try to close last bakfile handle
    search_ctx->handle = bak_handle->handle; // search_ctx->handle is closed at abr_clean_search_context
    search_ctx->file_type = bak_handle->type;
    bak_handle->handle = OG_INVALID_HANDLE;  // bak_handle->handle will not be used
    search_ctx->rcy_point = bak_head->ctrlinfo.rcy_point;

    if (search_ctx->max_rcy_point.asn == OG_INVALID_ASN) {
        if (!DB_CLUSTER_NO_CMS){
            knl_panic(bak_head->ctrlinfo.rcy_point.asn != OG_INVALID_ASN);
        }
        search_ctx->max_rcy_point = bak_head->ctrlinfo.rcy_point;
    }

    OG_LOG_RUN_INF("[ABR] backup rcy point [%llu-%u-%u] lfn:%llu in backup %s",
                   (uint64)bak_head->ctrlinfo.rcy_point.rst_id, bak_head->ctrlinfo.rcy_point.asn,
                   bak_head->ctrlinfo.rcy_point.block_id, (uint64)bak_head->ctrlinfo.rcy_point.lfn, path);
    return OG_SUCCESS;
}

static status_t abr_search_page_from_bakfile(knl_session_t *session, bak_page_search_t *search_ctx, bool32 *find)
{
    bak_context_t *ogx = &session->kernel->backup_ctx;
    bak_t *bak = &ogx->bak;
    int64 file_size;
    uint64 skip_size;
    uint64 offset;
    page_head_t *page_head = NULL;
    uint32 dw_file_id = knl_get_dbwrite_file_id(session);

    if (bak->record.attr.compress != COMPRESS_NONE) {
        if (abr_search_page_from_compress(session, search_ctx, find) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[ABR] failed to search page from compressed file");
            return OG_ERROR;
        }
    } else if (bak->record.attr.level == 1) {
        if (abr_binary_search_bakfile(session, search_ctx, find) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[ABR] failed to binary search page from buckup file");
            return OG_ERROR;
        }
    } else {
        skip_size = (search_ctx->sec_start == 0) ? search_ctx->page_size : search_ctx->sec_start;
        if (search_ctx->page_id.file == dw_file_id && search_ctx->page_id.page != SPACE_ENTRY_PAGE &&
            search_ctx->sec_start == 0) {
            skip_size = (uint64)(DW_SPC_HWM_START - 1) * search_ctx->page_size;
        }
        offset = (uint64)search_ctx->page_id.page * search_ctx->page_size - skip_size;
        file_size = cm_file_size(search_ctx->handle);
        if (file_size < 0 || (offset + search_ctx->page_size) > (uint64)file_size) {
            OG_LOG_RUN_ERR("[ABR] invalid backup file size %lld, page offset is %llu", file_size, offset);
            return OG_ERROR;
        }

        if (cm_read_device(search_ctx->file_type, search_ctx->handle, offset, (void *)search_ctx->read_buf.aligned_buf,
                           search_ctx->page_size) != OG_SUCCESS) {
            return OG_ERROR;
        }
        OG_LOG_DEBUG_INF("[ABR] search_ctx->sec_start %llu, offset %llu", search_ctx->sec_start, offset);

        page_head = (page_head_t *)search_ctx->read_buf.aligned_buf;
        if (page_head->size_units == 0 && AS_PAGID(page_head->id).file == 0 && AS_PAGID(page_head->id).page == 0) {
            /* This page is zero page in full backup, need set find to FALSE */
            *find = OG_FALSE;
        } else {
            *find = OG_TRUE;
        }
    }

    return OG_SUCCESS;
}

static status_t abr_search_page_from_backupset(knl_session_t *session, bak_page_search_t *search_ctx, bool32 *find,
                                        const char *bak_path)
{
    bak_context_t *ogx = &session->kernel->backup_ctx;
    bak_t *bak = &ogx->bak;
    bak_dependence_t next_incr_backup;
    date_t start_time;
    char path[OG_FILE_NAME_BUFFER_SIZE] = { 0 };
    errno_t ret;

    *find = OG_FALSE;
    ret = strcpy_sp(path, OG_FILE_NAME_BUFFER_SIZE, bak_path);
    knl_securec_check(ret);

    while (!(*find)) {
        start_time = cm_now();
        if (abr_bakfile_contain_page(session, search_ctx, path, &next_incr_backup) != OG_SUCCESS) {
            return OG_ERROR;
        }

        if (search_ctx->handle != OG_INVALID_HANDLE) {
            if (abr_search_page_from_bakfile(session, search_ctx, find) != OG_SUCCESS) {
                return OG_ERROR;
            }
        }
        OG_LOG_RUN_INF("[ABR] page search time %lldms, is found %u, backupset %s",
                       (cm_now() - start_time) / (int32)MICROSECS_PER_MILLISEC, (uint32)(*find), path);

        if (CM_IS_EMPTY_STR(next_incr_backup.file_dest)) {
            break; // no more previous increment backup, current backup is full backup (level 0)
        }
        ret = strcpy_sp(path, OG_FILE_NAME_BUFFER_SIZE, next_incr_backup.file_dest);
        knl_securec_check(ret);
    }

    if (!(*find)) {
        search_ctx->rcy_point = search_ctx->max_rcy_point; // not found in all backups, select max rcy point of backups
    }

    if (abr_open_bak_file(session, bak_path, &bak->local, BACKUP_HEAD_FILE, 0, 0, 0) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (rst_restore_backupset_head(session, OG_TRUE) != OG_SUCCESS) {
        cm_close_file(bak->local.handle);
        bak->local.handle = OG_INVALID_HANDLE;
        return OG_ERROR;
    }
    cm_close_file(bak->local.handle);
    bak->local.handle = OG_INVALID_HANDLE;

    return OG_SUCCESS;
}

/*
 * If input corrupted page is not zero page and its checksum is not 0, we verify its checksum firstly.
 * If failed, we continue repair, otherwise, return OG_SUCCESS
 */
bool32 abr_precheck_corrupted_page(knl_session_t *session, page_id_t page_id)
{
    datafile_t *df = DATAFILE_GET(session, page_id.file);
    int32 handle = OG_INVALID_HANDLE;
    int64 offset = (int64)page_id.page * DEFAULT_PAGE_SIZE(session);
    char *buf = (char *)cm_push(session->stack, (uint32)(DEFAULT_PAGE_SIZE(session) + OG_MAX_ALIGN_SIZE_4K));
    page_head_t *page = (page_head_t *)cm_aligned_buf(buf);

    if (spc_read_datafile(session, df, &handle, offset, page, DEFAULT_PAGE_SIZE(session)) != OG_SUCCESS) {
        spc_close_datafile(df, &handle);
        cm_pop(session->stack);
        return OG_FALSE;
    }
    spc_close_datafile(df, &handle);

    if (PAGE_CHECKSUM(page, DEFAULT_PAGE_SIZE(session)) != OG_INVALID_CHECKSUM &&
        page_verify_checksum(page, DEFAULT_PAGE_SIZE(session))) {
        OG_LOG_RUN_WAR("[ABR] input page is not corrupted, block recover will not continue");
        cm_pop(session->stack);
        return OG_TRUE;
    }

    cm_pop(session->stack);
    return OG_FALSE;
}

status_t abr_repair_page_from_backup(knl_session_t *session, bak_page_search_t *search_ctx, const char *path)
{
    page_id_t page_id;
    page_head_t *page = (page_head_t *)search_ctx->read_buf.aligned_buf;
    log_point_t rcy_point;
    bool32 find = OG_FALSE;
    date_t start_time = cm_now();
    errno_t ret;

    if (abr_search_page_from_backupset(session, search_ctx, &find, path) != OG_SUCCESS) {
        return OG_ERROR;
    }

    page_id = search_ctx->page_id;
    rcy_point = search_ctx->rcy_point;

    OG_LOG_RUN_INF("[ABR] total search time %lldms, is found %u",
                   (cm_now() - start_time) / (int32)MICROSECS_PER_MILLISEC, (uint32)find);

    if (find) {
        if (PAGE_CHECKSUM(page, DEFAULT_PAGE_SIZE(session)) != OG_INVALID_CHECKSUM &&
            !page_verify_checksum(page, DEFAULT_PAGE_SIZE(session))) {
            OG_THROW_ERROR(ERR_CHECKSUM_FAILED, path);
            return OG_ERROR;
        }

        knl_panic_log(IS_SAME_PAGID(AS_PAGID(page->id), page_id),
                      "page's id and page_id are not same, panic info: page's id %u-%u page_id %u-%u type %u",
                      AS_PAGID(page->id).file, AS_PAGID(page->id).page, page_id.file, page_id.page, page->type);
        OG_LOG_RUN_INF("[ABR] find page (%u-%u) in backup", page_id.file, page_id.page);
    } else {
        ret = memset_sp(page, DEFAULT_PAGE_SIZE(session), 0, DEFAULT_PAGE_SIZE(session));
        knl_securec_check(ret);
        OG_LOG_RUN_INF("[ABR] dose not find page (%u-%u) in backup", page_id.file, page_id.page);
    }

    start_time = cm_now();
    if (abr_replay_page_to_latest(session, rcy_point, page_id, page) != OG_SUCCESS) {
        return OG_ERROR;
    }
    OG_LOG_RUN_INF("[ABR] page replay time %lldms, from point [%llu-%u-%u] lfn: %llu",
                   (cm_now() - start_time) / (int32)MICROSECS_PER_MILLISEC, (uint64)rcy_point.rst_id, rcy_point.asn,
                   rcy_point.block_id, (uint64)rcy_point.lfn);

    if (abr_flush_repaired_page(session, page) != OG_SUCCESS) {
        return OG_ERROR;
    }

    OG_LOG_RUN_INF("[ABR] page (%u-%u) repair succesefully, lsn %llu, checksum %u",
                   page_id.file, page_id.page, page->lsn, PAGE_CHECKSUM(page, DEFAULT_PAGE_SIZE(session)));
    return OG_SUCCESS;
}

static void abr_clear_search_context(knl_session_t *session, bak_page_search_t *search_ctx)
{
    bak_t *bak = &session->kernel->backup_ctx.bak;

    cm_close_file(search_ctx->handle);
    search_ctx->handle = OG_INVALID_HANDLE;

    cm_aligned_free(&search_ctx->read_buf);

    if (bak->backup_buf != NULL) {
        cm_aligned_free(&bak->align_buf);
        bak->backup_buf = NULL;
        bak->depends = NULL;
        bak->compress_buf = NULL;
        bak->ctrl_backup_buf = NULL;
    }
}

status_t abr_restore_block_recover(knl_session_t *session, knl_restore_t *param)
{
    page_id_t page_id = param->page_need_repair;
    bak_t *bak = &session->kernel->backup_ctx.bak;
    bak_page_search_t search_ctx;

    if (!cm_spin_try_lock(&session->kernel->lock)) {
        OG_THROW_ERROR(ERR_DB_START_IN_PROGRESS);
        return OG_ERROR;
    }

    bak->lfn = param->lfn;
    bak->is_building = OG_FALSE;
    bak->is_first_link = OG_TRUE;
    bak->backup_buf_size = OG_MIN_BACKUP_BUF_SIZE;

    if (cm_text2str(&param->path, bak->record.path, OG_FILE_NAME_BUFFER_SIZE) != OG_SUCCESS) {
        cm_spin_unlock(&session->kernel->lock);
        return OG_ERROR;
    }

    OG_LOG_RUN_INF("[ABR] start reparing corrupted page (file %u, page %u), buckupset path:%s",
                   page_id.file, page_id.page, bak->record.path);

    search_ctx.handle = OG_INVALID_HANDLE;
    search_ctx.page_id = page_id;
    search_ctx.page_size = DEFAULT_PAGE_SIZE(session);
    search_ctx.max_rcy_point.asn = OG_INVALID_ASN;

    if (cm_aligned_malloc((int64)BACKUP_BUFFER_SIZE(bak), "ABR", &search_ctx.read_buf) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)(BACKUP_BUFFER_SIZE(bak)), "page repair");
        OG_LOG_RUN_ERR("[ABR] failed to malloc read buffer");
        cm_spin_unlock(&session->kernel->lock);
        return OG_ERROR;
    }

    if (rst_alloc_resource(session, bak) != OG_SUCCESS) {
        abr_clear_search_context(session, &search_ctx);
        cm_spin_unlock(&session->kernel->lock);
        return OG_ERROR;
    }

    spc_set_space_id(session); // ztrst instance is started as mount, set df->space_id in mount status
    if (abr_repair_page_from_backup(session, &search_ctx, bak->record.path) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[ABR] failed to repair page");
        abr_clear_search_context(session, &search_ctx);
        cm_spin_unlock(&session->kernel->lock);
        return OG_ERROR;
    }

    abr_clear_search_context(session, &search_ctx);
    cm_spin_unlock(&session->kernel->lock);
    return OG_SUCCESS;
}

static status_t abr_replay_file_log(knl_session_t *session, log_point_t rcy_point)
{
    rcy_context_t *rcy = &session->kernel->rcy_ctx;
    log_batch_t *batch = NULL;
    bool32 need_more_log = OG_FALSE;
    uint32 data_size;
    uint32 block_size;
    log_point_t curr_point = rcy_point;
    log_point_t lrp_point = dtc_my_ctrl(session)->lrp_point;
    bool32 origin_paral_rcy = rcy->paral_rcy;
    status_t status = OG_SUCCESS;

    session->kernel->db.status = DB_STATUS_RECOVERY;
    session->kernel->redo_ctx.lfn = rcy_point.lfn;
    rcy->paral_rcy = OG_FALSE;
    rcy->is_first_arch_file = OG_TRUE;

    while (rcy_load(session, &curr_point, &data_size, &block_size) == OG_SUCCESS) {
        batch = (log_batch_t*)rcy->read_buf.aligned_buf;
        if (log_need_realloc_buf(batch, &rcy->read_buf, "rcy", OG_MAX_BATCH_SIZE)) {
            continue;
        }
        if (rcy_replay(session, &curr_point, data_size, batch, block_size, &need_more_log,
                       NULL, OG_FALSE) != OG_SUCCESS) {
            status = OG_ERROR;
            break;
        }

        if (session->killed || session->force_kill || session->canceled) {
            status = OG_ERROR;
            break;
        }

        if (!need_more_log) {
            break;
        }
    }

    session->kernel->rcy_ctx.is_working = OG_FALSE;
    session->kernel->db.status = DB_STATUS_MOUNT;
    rcy->paral_rcy = origin_paral_rcy;

    if (status == OG_ERROR) {
        return OG_ERROR;
    }

    OG_LOG_RUN_INF("[ABR] replay real end with point [%llu-%u-%u] lfn: %llu",
        (uint64)curr_point.rst_id, curr_point.asn, curr_point.block_id, (uint64)curr_point.lfn);

    if (curr_point.lfn < lrp_point.lfn) {
        OG_THROW_ERROR(ERR_INVALID_RCV_END_POINT,
            curr_point.asn, curr_point.block_id, lrp_point.asn, lrp_point.block_id);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t abr_recover_file_lastest(knl_session_t *session, knl_restore_t *param)
{
    bak_context_t *ogx = &session->kernel->backup_ctx;
    bak_t *bak = &ogx->bak;

    if (bak->record.device == DEVICE_DISK) {
        if (abr_open_bak_file(session, bak->record.path, &bak->local, BACKUP_HEAD_FILE, 0, 0, 0) != OG_SUCCESS) {
            return OG_ERROR;
        }

        if (rst_restore_backupset_head(session, OG_FALSE) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    log_point_t rcy_point = bak->rst_file.rcy_point;
    log_point_t lrp_point = dtc_my_ctrl(session)->lrp_point;

    OG_LOG_RUN_INF("[ABR] begin to recover file: id %u, from log file:%u, block id:%u, lfn:%llu\n",
        bak->rst_file.file_id, rcy_point.asn, rcy_point.block_id, (uint64)rcy_point.lfn);

    OG_LOG_RUN_INF("[ABR] recovery file: id %u, expected least end with file:%u,point:%u,lfn:%llu",
        bak->rst_file.file_id, lrp_point.asn, lrp_point.block_id, (uint64)lrp_point.lfn);

    if (log_load(session) != OG_SUCCESS) {
        return OG_ERROR;
    }

    session->kernel->rcy_ctx.repair_file_id = bak->rst_file.file_id;
    session->kernel->rcy_ctx.is_file_repair = OG_TRUE;
    if (abr_replay_file_log(session, rcy_point) != OG_SUCCESS) {
        session->kernel->rcy_ctx.is_file_repair = OG_FALSE;
        return OG_ERROR;
    }

    session->kernel->rcy_ctx.is_file_repair = OG_FALSE;
    return OG_SUCCESS;
}

static datafile_ctrl_t* abr_get_fileid_by_name(knl_session_t *session, text_t *file_name)
{
    database_ctrl_t *ctrl = (database_ctrl_t *)&session->kernel->db.ctrl;
    datafile_ctrl_t *df_ctrl = NULL;

    for (uint32 i = 0; i < OG_MAX_DATA_FILES; i++) {
        df_ctrl = (datafile_ctrl_t *)db_get_ctrl_item(ctrl->pages, i, sizeof(datafile_ctrl_t),
                                                      ctrl->datafile_segment);
        if (cm_filename_equal(file_name, df_ctrl->name)) {
            return df_ctrl;
        }
    }

    return df_ctrl;
}

static status_t abr_init_rst_info(knl_session_t *session, bak_context_t *ogx, knl_restore_t *param)
{
    datafile_ctrl_t *df_ctrl = NULL;

    if (param->file_repair == OG_INVALID_FILEID) {
        df_ctrl = abr_get_fileid_by_name(session, &param->file_repair_name);
        if (df_ctrl == NULL) {
            OG_THROW_ERROR(ERR_FILE_NOT_EXIST, "database", "specifical");
            return OG_ERROR;
        }

        ogx->bak.rst_file.file_id = df_ctrl->id;
    } else {
        ogx->bak.rst_file.file_id = param->file_repair;
    }

    ogx->bak.rst_file.file_type = RESTORE_DATAFILE;
    ogx->bak.rst_file.exist_repair_file = OG_FALSE;

    return OG_SUCCESS;
}

static inline status_t abr_set_build_completed(knl_session_t *session, bak_t *bak, bool32 is_completed)
{
    session->kernel->db.ctrl.core.build_completed = is_completed;
    if (db_save_core_ctrl(session) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[RESTORE] set build completed failed when repair file: %d", bak->rst_file.file_id);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static inline void abr_recover_fail_clean(knl_session_t *session)
{
    bak_t *bak = &session->kernel->backup_ctx.bak;

    buf_expire_datafile_pages(session, bak->rst_file.file_id);
    bak_unload_tablespace(session);
    bak_end(session, OG_TRUE);
}

static inline void abr_save_recover_file(knl_session_t *session)
{
    session->kernel->db.status = DB_STATUS_RECOVERY;
    session->kernel->rcy_ctx.is_file_repair = OG_TRUE;
    ckpt_trigger(session, OG_TRUE, CKPT_TRIGGER_FULL);
    session->kernel->db.status = DB_STATUS_MOUNT;
    session->kernel->rcy_ctx.is_file_repair = OG_FALSE;
}

status_t abr_restore_copy_ctrl(knl_session_t *session, knl_restore_t *param) {
    OG_LOG_RUN_INF("[RESTORE] start copy ctrl");
    knl_instance_t *kernel = (knl_instance_t *)session->kernel;
    database_t *db = &kernel->db;
    ctrlfile_t *ctrlfile = NULL;
    aligned_buf_t buf;
    int32 dst_file;

    if (db->ctrlfiles.count <= 0) {
        OG_LOG_RUN_ERR("[RESTORE] ctrl files not exist");
        return OG_ERROR;
    }
    ctrlfile = &db->ctrlfiles.items[0];

    if (cm_aligned_malloc((int64)(CTRL_MAX_PAGES_CLUSTERED * OG_DFLT_CTRL_BLOCK_SIZE), "ctrl", &buf) !=
        OG_SUCCESS) {
        OG_LOG_RUN_ERR("make ctrl file malloc memory failed");
        return OG_ERROR;
    }
    if (ctrlfile->handle == OG_INVALID_HANDLE) {
        if (cm_open_device(ctrlfile->name, ctrlfile->type, knl_io_flag(session), &ctrlfile->handle) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[RESTORE] failed to open %s ", ctrlfile->name);
            cm_aligned_free(&buf);
            return OG_ERROR;
        }
    }
    if (cm_read_device(ctrlfile->type, ctrlfile->handle, 0,
                       buf.aligned_buf, (int64)CTRL_MAX_PAGES_CLUSTERED * OG_DFLT_CTRL_BLOCK_SIZE) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[RESTORE] failed to read %s offset %lld", ctrlfile->name, (int64)CORE_CTRL_PAGE_ID * ctrlfile->block_size);
        cm_aligned_free(&buf);
        return OG_ERROR;
    }

    OG_LOG_RUN_INF("[RESTORE] ctrl file path %s\n", param->path.str);
    if (cm_create_file(param->path.str, O_BINARY | O_SYNC | O_RDWR | O_EXCL, &dst_file) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("failed to create control file %s\n", param->path.str);
        cm_aligned_free(&buf);
        return OG_ERROR;
    }

    if (cm_write_file(dst_file, buf.aligned_buf, CTRL_MAX_PAGES_CLUSTERED * OG_DFLT_CTRL_BLOCK_SIZE) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("failed to write size %u\n", CTRL_MAX_PAGES_CLUSTERED * OG_DFLT_CTRL_BLOCK_SIZE);
        cm_close_file(dst_file);
        cm_aligned_free(&buf);
        return OG_ERROR;
    }

    cm_aligned_free(&buf);
    cm_close_file(dst_file);
    OG_LOG_RUN_INF("[RESTORE] finish copy ctrl");
    return OG_SUCCESS;
}

status_t abr_restore_flush_page(knl_session_t *session, knl_restore_t *param){
    OG_LOG_RUN_INF("[RESTORE] start flush page");
    int32 handle = OG_INVALID_HANDLE;
    char *buf = NULL;
    int32 read_size;
    page_head_t *page_head = NULL;
    page_id_t *page_id = NULL;
    datafile_t *df = NULL;
    int32 df_handle;
    int64 offset;

    OG_LOG_RUN_INF("data file path %s\n", param->path.str);
    buf = (char *)cm_push(session->stack, DEFAULT_PAGE_SIZE(session));
    if (buf == NULL) {
        OG_LOG_RUN_ERR("failed to malloc buffer size %u\n", DEFAULT_PAGE_SIZE(session));
        return OG_ERROR;
    }
    if (cm_open_file(param->path.str, O_SYNC | O_RDWR | O_BINARY, &handle) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("failed to open data file %s\n", param->path.str);
        cm_pop(session->stack);
        return OG_ERROR;
    }
    if (cm_read_file(handle, buf, DEFAULT_PAGE_SIZE(session), &read_size) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("failed to read data file %s\n", param->path.str);
        cm_pop(session->stack);
        cm_close_file(handle);
        return OG_ERROR;
    }

    page_head = (page_head_t *)buf;
    if (page_head == NULL){
        OG_LOG_RUN_ERR("failed to read data file %s\n", param->path.str);
        cm_pop(session->stack);
        cm_close_file(handle);
        return OG_ERROR;
    }
    page_id = AS_PAGID_PTR(page_head->id);
    df = DATAFILE_GET(session, page_id->file);
    df_handle = session->datafiles[df->ctrl->id];

    offset = DEFAULT_PAGE_SIZE(session) * page_id->page;
    if (df_handle == -1) {
        if (spc_open_datafile(session, df, &df_handle) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[RESTORE] failed to open datafile %s", df->ctrl->name);
            cm_pop(session->stack);
            cm_close_file(handle);
            return OG_ERROR;
        }
    }
    OG_LOG_RUN_INF("[RESTORE] cm write device file:%u page:%u df_name:%s offset:%llu", page_id->file, page_id->page, df->ctrl->name, offset);
    if(cm_write_device(df->ctrl->type, df_handle, offset, page_head, PAGE_SIZE(*page_head)) != OG_SUCCESS){
        OG_LOG_RUN_ERR("[RESTORE] failed write file:%s handle:%u", df->ctrl->name, handle);
        cm_pop(session->stack);
        cm_close_file(handle);
        return OG_ERROR;
    }

    cm_pop(session->stack);
    cm_close_file(handle);
    OG_LOG_RUN_INF("[RESTORE] finish flush page file:%u page:%u", page_id->file, page_id->page);
    return OG_SUCCESS;
}

status_t abr_restore_file_recover(knl_session_t *session, knl_restore_t *param)
{
    bak_context_t *ogx = &session->kernel->backup_ctx;
    bak_t *bak = &ogx->bak;
    uint32 paral_count = param->parallelism == 0 ? BAK_DEFAULT_PARALLELISM : param->parallelism;

    if (bak_set_running(session, ogx) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_BACKUP_IN_PROGRESS, "restore");
        return OG_ERROR;
    }

    if (abr_init_rst_info(session, ogx, param) != OG_SUCCESS) {
        bak_unset_running(session, ogx);
        return OG_ERROR;
    }

    OG_LOG_RUN_INF("[RESTORE] restore file: %d start, device:%d, policy:%s, paral count %u, path:%s",
        bak->rst_file.file_id, param->device, T2S(&param->policy), paral_count, T2S_EX(&param->path));

    if (abr_set_build_completed(session, bak, OG_FALSE) != OG_SUCCESS) {
        bak_unset_running(session, ogx);
        return OG_ERROR;
    }

    if (rst_prepare(session, param) != OG_SUCCESS) {
        bak_end(session, OG_TRUE);
        return OG_ERROR;
    }

    if (rst_proc(session) != OG_SUCCESS) {
        bak_end(session, OG_TRUE);
        return OG_ERROR;
    }

    OG_LOG_RUN_INF("[RESTORE] recover file: %u start, device:%d, policy:%s, path:%s",
        bak->rst_file.file_id, param->device, T2S(&param->policy), T2S_EX(&param->path));

    if (bak_load_tablespaces(session) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[RECOVERY] recover file %u failed when load tablespace in mount mode", bak->rst_file.file_id);
        abr_recover_fail_clean(session);
        return OG_ERROR;
    }

    if (abr_recover_file_lastest(session, param) != OG_SUCCESS) {
        abr_recover_fail_clean(session);
        return OG_ERROR;
    }

    if (abr_set_build_completed(session, bak, OG_TRUE) != OG_SUCCESS) {
        abr_recover_fail_clean(session);
        return OG_ERROR;
    }

    OG_LOG_RUN_INF("[RECOVERY] recovery file %u success", bak->rst_file.file_id);
    abr_save_recover_file(session);
    bak_unload_tablespace(session);
    bak_end(session, OG_TRUE);
    return OG_SUCCESS;
}

/*
    * the nolog_insert page or logging page must be replay some redo logs, these logs handle meta information of pages,
    * format page and maintain space extents list generally.If you add new redo type, please confirm the redo whether
    * modify the meta information of the page.
    */
static bool32 nolog_page_allow_redo_type(log_type_t type)
{
    if (RD_TYPE_IS_ENTER_PAGE(type) || RD_TYPE_IS_LEAVE_PAGE(type)) {
        return OG_TRUE;
    }

    switch (type) {
        /* following redo log must be replay */
        case RD_SPC_CREATE_SPACE:
        case RD_SPC_CREATE_DATAFILE:
        case RD_SPC_INIT_MAP_HEAD:
        case RD_SPC_INIT_MAP_PAGE:
        case RD_SPC_CONCAT_EXTENT:
        case RD_HEAP_CHANGE_LIST:
        case RD_HEAP_SET_MAP:
        case RD_HEAP_CONCAT_PAGE:
        case RD_HEAP_FORMAT_PAGE:
        case RD_HEAP_FORMAT_MAP:
        case RD_HEAP_FORMAT_ENTRY:
        case RD_BTREE_FORMAT_PAGE:
        case RD_BTREE_INIT_ENTRY:
        case RD_BTREE_CHANGE_CHAIN:
        case RD_BTREE_NEXT_DEL_PAGE:
        case RD_BTREE_SET_RECYCLE:
        case RD_BTREE_RECYCLE_PAGE:
        case RD_BTREE_CONCAT_DEL_PAGE:
        case RD_LOB_PAGE_INIT:
        case RD_LOB_PAGE_EXT_INIT:
        case RD_LOGIC_OPERATION:
        case RD_PUNCH_FORMAT_PAGE:
        case RD_UNDO_CREATE_SEGMENT:
        case RD_UNDO_FORMAT_TXN:
        case RD_UNDO_FORMAT_PAGE:
            return OG_TRUE;
        default:
            return OG_FALSE;
    }

    return OG_FALSE;
}

/*
    * This function just is applied to redo type that handle meta information of pages, format page and
    * maintain space extents list etc. If you  add new redo type please confirm your redo type whether it
    * meets the above conditions. Please check it with storage committer!!!
    */
void nolog_page_need_rcy_log(knl_session_t *session, log_entry_t *log, bool32 *need_replay)
{
    knl_panic(nolog_page_allow_redo_type(log->type));
    /*
        * for nologging insert, soft-damage page need to replay space concat extent.
        */
    *need_replay = OG_TRUE;
}

void nolog_page_skip_rcy_log(knl_session_t *session, log_entry_t *log, bool32 *need_replay)
{
    if (session->curr_page == NULL || session->page_stack.depth == 0) {
        *need_replay = OG_TRUE;
        return;
    }

    if (!page_type_suport_nolog_insert(((page_head_t*)session->curr_page)->type)) {
        *need_replay = OG_TRUE;
        return;
    }

    if (!PAGE_IS_SOFT_DAMAGE((page_head_t*)session->curr_page)) {
        *need_replay = OG_TRUE;
        return;
    }

    knl_panic(page_type_suport_nolog_insert(((page_head_t*)session->curr_page)->type));
    *need_replay = OG_FALSE;
    return;
}
