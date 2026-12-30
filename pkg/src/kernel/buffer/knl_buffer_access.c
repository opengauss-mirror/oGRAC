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
#include "knl_buffer_module.h"
#include "knl_buffer_access.h"
#include "knl_parallel_log.h"
#include "knl_buflatch.h"
#include "pcr_heap_scan.h"
#include "knl_abr.h"
#include "dtc_buffer.h"
#include "dtc_drc.h"
#include "dtc_dcs.h"
#include "dtc_context.h"
#include "dtc_database.h"
#include "knl_rbp.h"
#include "dtc_remote_lock.h"
#include "dtc_gbp_server_fault.h"
#include "cm_ub_fault.h"
#include "ub_pool_lifecycle.h"
#include "knl_recovery.h"
#include "knl_ckpt.h"

static inline void buf_free_iocb(knl_aio_iocbs_t *buf_iocbs, buf_iocb_t *buf_iocb);

static inline bool32 buf_rbp_should_mark_dirty(knl_session_t *session)
{
    if (!KNL_RBP_ENABLE(session->kernel)) {
        return OG_FALSE;
    }

    if (DB_NOT_READY(session)) {
        return OG_FALSE;
    }

    if (OGRAC_SESSION_IN_RECOVERY(session)) {
        return OG_FALSE;
    }

    return OG_TRUE;
}

/*
 * initialize async io when kernel starting up
 */
status_t buf_aio_init(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    buf_aio_ctx_t *buf_aio_ctx = &kernel->buf_aio_ctx;
    knl_aio_iocbs_t *knl_iocbs = &kernel->buf_aio_ctx.buf_aio_iocbs;
    buf_iocb_t *buf_iocb = NULL;
    errno_t ret;
    uint32 i;

    /* setup aio context */
    ret = memset_sp(buf_aio_ctx, sizeof(buf_aio_ctx_t), 0, sizeof(buf_aio_ctx_t));
    knl_securec_check(ret);

    if (cm_aio_setup(&kernel->aio_lib, BUF_IOCBS_MAX_NUM, &buf_aio_ctx->io_ctx) != OG_SUCCESS) {
        OG_LOG_RUN_WAR("[BUFFER]: setup asynchronous I/O context failed, errno %d", errno);
        return OG_ERROR;
    }

    /* allocate and initialize kernel iocbs */
    knl_iocbs->iocbs = (buf_iocb_t *)kernel->attr.buf_iocbs;
    ret = memset_sp(knl_iocbs->iocbs, sizeof(buf_iocb_t) * BUF_IOCBS_MAX_NUM, 0,
                    sizeof(buf_iocb_t) * BUF_IOCBS_MAX_NUM);
    knl_securec_check(ret);

    cm_spin_lock(&knl_iocbs->lock, NULL);
    for (i = 0; i < BUF_IOCBS_MAX_NUM - 1; i++) {
        buf_iocb = &knl_iocbs->iocbs[i];
        buf_iocb->next = &knl_iocbs->iocbs[i + 1];
    }
    knl_iocbs->last = &knl_iocbs->iocbs[BUF_IOCBS_MAX_NUM - 1];
    knl_iocbs->first = knl_iocbs->iocbs;
    knl_iocbs->count = BUF_IOCBS_MAX_NUM;
    cm_spin_unlock(&knl_iocbs->lock);

    return OG_SUCCESS;
}

/*
 * async io thread processing, waiting async io event completely and handle it
 */
void buf_aio_proc(thread_t *thread)
{
    knl_instance_t *kernel = (knl_instance_t *)thread->argument;
    buf_aio_ctx_t *buf_aio_ctx = &kernel->buf_aio_ctx;
    knl_aio_iocbs_t *buf_iocbs = &buf_aio_ctx->buf_aio_iocbs;
    cm_io_event_t *events = NULL;
    buf_iocb_t *buf_iocb = NULL;
    int32 aio_ret;
    int32 i;
    uint32 size;

    cm_set_thread_name("buf async prefetch");
    OG_LOG_RUN_INF("buffer async io thread started");

    size = sizeof(cm_io_event_t) * BUF_IOCBS_MAX_NUM;
    events = (cm_io_event_t *)malloc(size);
    if (events == NULL) {
        OG_LOG_RUN_WAR("[BUFFER]failed to allocate memory for aio events");
        return;
    }

    while (!thread->closed) {
        if (cm_aio_getevents(&kernel->aio_lib, buf_aio_ctx->io_ctx, 1, BUF_IOCBS_MAX_NUM, events, &aio_ret) !=
            OG_SUCCESS) {
            continue;
        }

        for (i = 0; i < aio_ret; i++) {
            /* read of a iocb completely, handle event */
            buf_iocb = (buf_iocb_t *)events[i].obj;
            ((cm_io_callback_t)(events[i].data))(buf_aio_ctx->io_ctx, events[i].obj, events[i].res, events[i].res2);

            /* release buffer iocb and large pool page */
            if (buf_iocb->large_pool_id != OG_INVALID_ID32) {
                mpool_free_page(kernel->attr.large_pool, buf_iocb->large_pool_id);
            }
            buf_free_iocb(buf_iocbs, buf_iocb);
        }
    }
    free(events);
    cm_aio_destroy(&kernel->aio_lib, buf_aio_ctx->io_ctx);
    OG_LOG_RUN_INF("buffer async io thread closed");
}

static inline bool32 buf_changed_verifiable(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode, uint8 options)
{
    return (bool32)((mode == LATCH_MODE_X) && !ctrl->is_readonly && !(options & ENTER_PAGE_NO_READ));
}

static bool32 buf_verify_checksum(knl_session_t *session, page_head_t *page, page_id_t page_id)
{
    datafile_t *df = NULL;
    space_t *space = NULL;

    /* curr page may be all zero page,can't use PAGE_TAIL or PAGE_SIZE */
    if (PAGE_CHECKSUM(page, DEFAULT_PAGE_SIZE(session)) == OG_INVALID_CHECKSUM) {
        return OG_TRUE;
    }

    /*
     * nologging table has no redo, so its page maybe partial when db restart and crc maybe not match,
     * but it does not matter, because we will discard its data, so skip crc check.
     */
    if (!SPC_IS_LOGGING_BY_PAGEID(session, page_id)) {
        return OG_TRUE;
    }

    if (!page_verify_checksum(page, DEFAULT_PAGE_SIZE(session))) {
        df = DATAFILE_GET(session, page_id.file);
        space = SPACE_GET(session, df->space_id);
        OG_LOG_RUN_ERR("[BUFFER] page %u-%u corrupted: "
                       "checksum level %s, checksum %u, page size %u, "
                       "page type %s, space name %s, datafile name %s",
                       page_id.file, page_id.page, knl_checksum_level(g_cks_level),
                       PAGE_CHECKSUM(page, DEFAULT_PAGE_SIZE(session)), PAGE_SIZE(*page), page_type(page->type),
                       space->ctrl->name, df->ctrl->name);
        return OG_FALSE;
    }

    return OG_TRUE;
}

static bool32 buf_verify_compress_checksum(knl_session_t *session, page_head_t *page, page_id_t page_id)
{
    datafile_t *df = NULL;
    space_t *space = NULL;

    /* curr page may be all zero page,can't use checksum */
    if (COMPRESS_PAGE_HEAD(page)->checksum == OG_INVALID_CHECKSUM) {
        return OG_TRUE;
    }

    if (!page_compress_verify_checksum(page, DEFAULT_PAGE_SIZE(session))) {
        df = DATAFILE_GET(session, page_id.file);
        space = SPACE_GET(session, df->space_id);
        OG_LOG_RUN_ERR("[BUFFER] page %u-%u corrupted: "
                       "checksum level %s, checksum %u, page size %u, "
                       "page type %s, space name %s, datafile name %s",
                       page_id.file, page_id.page, knl_checksum_level(g_cks_level), COMPRESS_PAGE_HEAD(page)->checksum,
                       PAGE_SIZE(*page), page_type(page->type), space->ctrl->name, df->ctrl->name);
        return OG_FALSE;
    }

    return OG_TRUE;
}

bool32 buf_check_load_page(knl_session_t *session, page_head_t *page, page_id_t page_id, bool32 is_backup_process)
{
    if (!DB_IS_CHECKSUM_OFF(session) && !buf_verify_checksum(session, page, page_id)) {
        OG_LOG_RUN_ERR("[BUFFER] page checksum failed when load page");
        return OG_FALSE;
    }

    /* nothing to do for zero page */
    if (PAGE_SIZE(*page) == 0 && page->lsn == 0) {
        return OG_TRUE;
    }

    if (page->pcn != PAGE_TAIL(page)->pcn) {
        OG_LOG_RUN_ERR("[BUFFER] page_head pcn %u doesn't match with page_tail pcn %u", (uint32)page->pcn,
                       (uint32)PAGE_TAIL(page)->pcn);
        return OG_FALSE;
    }

    if (!IS_SAME_PAGID(AS_PAGID(page->id), page_id)) {
        OG_LOG_RUN_ERR("[BUFFER] read page_id %u-%u doesn't match with expected page_id %u-%u",
                       (uint32)AS_PAGID(page->id).file, (uint32)AS_PAGID(page->id).page, (uint32)page_id.file,
                       (uint32)page_id.page);
        return OG_FALSE;
    }

    /* must after checksum verify */
    if (!is_backup_process && page->encrypted) {
        if (page_decrypt(session, page) != OG_SUCCESS) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

bool32 buf_check_remote_root_page(knl_session_t *session, page_head_t *page)
{
    if (PAGE_SIZE(*page) > DEFAULT_PAGE_SIZE(session)) {
        return OG_FALSE;
    }

    if (page->pcn != PAGE_TAIL(page)->pcn) {
        OG_LOG_RUN_ERR("[BUFFER] page_head pcn %u doesn't match with page_tail pcn %u", (uint32)page->pcn,
                       (uint32)PAGE_TAIL(page)->pcn);
        return OG_FALSE;
    }
    return OG_TRUE;
}

status_t buf_load_page_from_disk(knl_session_t *session, buf_ctrl_t *ctrl, page_id_t page_id)
{
    datafile_t *df = DATAFILE_GET(session, page_id.file);
    int32 *handle = DATAFILE_FD(session, page_id.file);
    space_t *space = SPACE_GET(session, df->space_id);
    int64 offset;
    uint64 lsn = dtc_get_ctrl_lsn(ctrl);

    if (!DATAFILE_IS_ONLINE(df) || df->space_id >= OG_MAX_SPACES || DF_FILENO_IS_INVAILD(df) || space->is_empty) {
        tx_record_sql(session);
        OG_LOG_RUN_ERR("[BUFFER] offlined tablespace %u or datafile of page_id %u-%u", df->space_id,
                       (uint32)page_id.file, (uint32)page_id.page);
        char *space_name = df->space_id >= OG_MAX_SPACES ? "invalid space" : space->ctrl->name;
        OG_THROW_ERROR(ERR_SPACE_OFFLINE, space_name, "buf load page failed");
        return OG_ERROR;
    }

    offset = (int64)page_id.page * DEFAULT_PAGE_SIZE(session);
    knl_begin_session_wait(session, DB_FILE_SEQUENTIAL_READ, OG_TRUE);

    if (spc_read_datafile(session, df, handle, offset, ctrl->page, DEFAULT_PAGE_SIZE(session)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BUFFER] failed to read datafile %s, offset %lld, size %u, error code %d", df->ctrl->name,
                       offset, DEFAULT_PAGE_SIZE(session), errno);
        spc_close_datafile(df, handle);
        knl_end_session_wait(session, DB_FILE_SEQUENTIAL_READ);
        return OG_ERROR;
    }

    knl_end_session_wait(session, DB_FILE_SEQUENTIAL_READ);

    /* generally, one session can not wait for more than 0xffffffffffffffff us */
    session->stat->disk_read_time += session->wait_pool[DB_FILE_SEQUENTIAL_READ].usecs;
    session->stat->disk_reads++;

    if (SECUREC_UNLIKELY(ctrl->page->type == PAGE_TYPE_UNDO)) {
        session->stat->undo_disk_reads++;
    }

    cm_atomic_inc(&session->kernel->total_io_read);
    g_knl_callback.accumate_io(session, IO_TYPE_READ);

    if (!buf_check_load_page(session, ctrl->page, page_id, OG_FALSE)) {
        /*
         * One aligned read can observe a torn 8K write. Read the same page
         * again before treating it as durable corruption.
         */
        OG_LOG_RUN_WAR("[BUFFER] page %u-%u load check failed, retry read", page_id.file, page_id.page);
        knl_begin_session_wait(session, DB_FILE_SEQUENTIAL_READ, OG_TRUE);
        if (spc_read_datafile(session, df, handle, offset, ctrl->page, DEFAULT_PAGE_SIZE(session)) == OG_SUCCESS) {
            knl_end_session_wait(session, DB_FILE_SEQUENTIAL_READ);
            session->stat->disk_read_time += session->wait_pool[DB_FILE_SEQUENTIAL_READ].usecs;
            session->stat->disk_reads++;
            cm_atomic_inc(&session->kernel->total_io_read);
            g_knl_callback.accumate_io(session, IO_TYPE_READ);
            if (buf_check_load_page(session, ctrl->page, page_id, OG_FALSE)) {
                OG_LOG_RUN_WAR("[BUFFER] page %u-%u passed load check on retry", page_id.file, page_id.page);
                if (lsn > ctrl->page->lsn && !OGRAC_SESSION_IN_RECOVERY(session)) {
                    if (session->kernel->attr.enable_gbp && ctrl->disk_expect_lsn != 0) {
                        OG_LOG_RUN_ERR("[BUFFER][%u-%u]: mem>disk on load defer disk_expect local(%llu) "
                            "disk(%llu) expect(%llu)",
                            page_id.file, page_id.page, (uint64)lsn, (uint64)ctrl->page->lsn,
                            (uint64)ctrl->disk_expect_lsn);
                        return OG_SUCCESS;
                    }
                    knl_panic_log(0, "buf load page from disk lsn [%llu-%llu]", (uint64)lsn,
                                  (uint64)ctrl->page->lsn);
                }
                return OG_SUCCESS;
            }
        } else {
            knl_end_session_wait(session, DB_FILE_SEQUENTIAL_READ);
            OG_LOG_RUN_ERR("[BUFFER] failed to reread datafile %s, offset %lld, size %u, error code %d",
                           df->ctrl->name, offset, DEFAULT_PAGE_SIZE(session), errno);
            spc_close_datafile(df, handle);
        }

        /* record alarm log if repair failed */
        OG_LOG_ALARM(WARN_PAGECORRUPTED, "{'page-type':'%s','space-name':'%s','file-name':'%s'}",
                     page_type(ctrl->page->type), space->ctrl->name, df->ctrl->name);

        if (PAGE_IS_HARD_DAMAGE(ctrl->page)) {
            ctrl->page->lsn = 0;
        }
        OG_THROW_ERROR(ERR_PAGE_CORRUPTED, page_id.file, page_id.page);
        return OG_ERROR;
    }

    if (lsn > ctrl->page->lsn && !OGRAC_SESSION_IN_RECOVERY(session)) {
        /*
         * Design §5.7: with disk_expect after GBP eviction, let buf_load_page handle EAGAIN
         * instead of ABORT on mem>disk.
         */
        if (session->kernel->attr.enable_gbp && ctrl->disk_expect_lsn != 0) {
            OG_LOG_RUN_ERR("[BUFFER][%u-%u]: mem>disk on load defer disk_expect local(%llu) disk(%llu) "
                "expect(%llu)",
                page_id.file, page_id.page, (uint64)lsn, (uint64)ctrl->page->lsn,
                (uint64)ctrl->disk_expect_lsn);
            return OG_SUCCESS;
        }
        knl_panic_log(0, "buf load page from disk lsn [%llu-%llu]", (uint64)lsn, (uint64)ctrl->page->lsn);
    }

    return OG_SUCCESS;
}

static bool32 buf_check_load_compress_page(knl_session_t *session, page_head_t *page, page_id_t page_id)
{
    if (!DB_IS_CHECKSUM_OFF(session) && !buf_verify_compress_checksum(session, page, page_id)) {
        OG_LOG_RUN_ERR("[BUFFER] page checksum failed when load compress page");
        return OG_FALSE;
    }

    /* nothing to do for zero page */
    if (PAGE_SIZE(*page) == 0 && page->lsn == 0) {
        return OG_TRUE;
    }

    if (!IS_SAME_PAGID(AS_PAGID(page->id), page_id)) {
        OG_LOG_RUN_ERR("[BUFFER] read page_id %u-%u doesn't match with expected page_id %u-%u",
                       (uint32)AS_PAGID(page->id).file, (uint32)AS_PAGID(page->id).page, (uint32)page_id.file,
                       (uint32)page_id.page);
        return OG_FALSE;
    }

    return OG_TRUE;
}

status_t buf_decompress_group(knl_session_t *session, char *dst, const char *src, uint32 *size)
{
    size_t actual_size;
    uint32 remaining_size;
    uint32 zsize;
    uint32 dst_offset;
    uint32 src_offset;
    compress_page_head_t group_head = { 0 };
    errno_t ret;
    pcb_assist_t pcb_assist;

    if (pcb_get_buf(session, &pcb_assist) != OG_SUCCESS) {
        return OG_ERROR;
    }
    group_head.compressed_size = COMPRESS_PAGE_HEAD(src)->compressed_size;
    group_head.compress_algo = COMPRESS_PAGE_HEAD(src)->compress_algo;
    group_head.group_cnt = COMPRESS_PAGE_HEAD(src)->group_cnt;
    remaining_size = group_head.compressed_size;
    zsize = COMPRESS_PAGE_VALID_SIZE(session);
    dst_offset = 0;
    src_offset = DEFAULT_PAGE_SIZE(session) - zsize;
    *size = 0;
    do {
        if (remaining_size > zsize) {
            actual_size = zsize;
        } else {
            actual_size = remaining_size;
        }

        ret = memcpy_sp((char *)pcb_assist.aligned_buf + dst_offset, DEFAULT_PAGE_SIZE(session) * PAGE_GROUP_COUNT,
                        (char *)src + src_offset, actual_size);
        knl_securec_check(ret);
        remaining_size -= actual_size;
        dst_offset += actual_size;
        src_offset += actual_size + DEFAULT_PAGE_SIZE(session) - zsize;
    } while (remaining_size != 0);

    if (group_head.compress_algo == COMPRESS_ZSTD) {
        actual_size = ZSTD_decompress(dst, DEFAULT_PAGE_SIZE(session) * PAGE_GROUP_COUNT, pcb_assist.aligned_buf,
                                      group_head.compressed_size);
        if (ZSTD_isError(actual_size)) {
            OG_LOG_RUN_ERR("[BUFFER] failed to decompress(zstd) group, first page %u-%u, error code: %lu, reason: %s",
                           AS_PAGID_PTR(((page_head_t *)src)->id)->file, AS_PAGID_PTR(((page_head_t *)src)->id)->page,
                           actual_size, ZSTD_getErrorName(actual_size));
            OG_THROW_ERROR(ERR_DECOMPRESS_ERROR, "zstd", actual_size, ZSTD_getErrorName(actual_size));
            return OG_ERROR;
        }
    } else {
        knl_panic_log(OG_FALSE, "compress algorithm %d not supported", group_head.compress_algo);
    }

    pcb_release_buf(session, &pcb_assist);
    *size = (uint32)actual_size;  // decompress size always equals 64K，convert is safe
    return OG_SUCCESS;
}

static status_t buf_construct_group_members(knl_session_t *session, buf_ctrl_t *head_ctrl, const char *src)
{
    datafile_t *df = DATAFILE_GET(session, head_ctrl->page_id.file);
    space_t *space = SPACE_GET(session, df->space_id);
    status_t status = OG_SUCCESS;
    buf_ctrl_t *ctrl = NULL;

    for (int32 i = (PAGE_GROUP_COUNT - 1); i >= 0; i--) {
        ctrl = head_ctrl->compress_group[i];
        BUF_UNPROTECT_PAGE(ctrl->page);
        errno_t ret = memcpy_sp(ctrl->page, DEFAULT_PAGE_SIZE(session), src + i * DEFAULT_PAGE_SIZE(session),
                                DEFAULT_PAGE_SIZE(session));
        knl_securec_check(ret);
        ctrl->page->compressed = 0;

        if (!buf_check_load_page(session, ctrl->page, ctrl->page_id, OG_FALSE)) {
            if (!abr_repair_page_from_standy(session, ctrl)) {
                /* record alarm log if repair failed */
                OG_LOG_ALARM(WARN_PAGECORRUPTED, "{'page-type':'%s','space-name':'%s','file-name':'%s'}",
                             page_type(ctrl->page->type), space->ctrl->name, df->ctrl->name);
                OG_THROW_ERROR(ERR_PAGE_CORRUPTED, ctrl->page_id.file, ctrl->page_id.page);
                status = OG_ERROR;
                continue;  // continue to look other pages' result
            }
        }

#if defined(__arm__) || defined(__aarch64__)
        CM_MFENCE;
#endif

        BUF_PROTECT_PAGE(ctrl->page);
    }

    return status;
}

static status_t buf_construct_group(knl_session_t *session, buf_ctrl_t *head_ctrl, char *read_buf)
{
    pcb_assist_t unzip_pcb_assist;
    bool32 really_compressed;
    char *src = NULL;
    uint32 size;

    /* we need to rely on the actual compression properties of the page
     * to determine whether it needs to be decompressed */
    really_compressed = ((page_head_t *)read_buf)->compressed;
    if (pcb_get_buf(session, &unzip_pcb_assist) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (SECUREC_UNLIKELY(!really_compressed)) {
        /* Pages are plainly written without compression for some reason */
        src = read_buf;
    } else {
        if (buf_decompress_group(session, unzip_pcb_assist.aligned_buf, read_buf, &size) != OG_SUCCESS) {
            pcb_release_buf(session, &unzip_pcb_assist);
            return OG_ERROR;
        }
        knl_panic_log(size == DEFAULT_PAGE_SIZE(session) * PAGE_GROUP_COUNT, "decompress size %u incorrect", size);
        src = unzip_pcb_assist.aligned_buf;
    }

    if (buf_construct_group_members(session, head_ctrl, src) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BUFFER] construct compress group failed");
        pcb_release_buf(session, &unzip_pcb_assist);
        return OG_ERROR;
    }

    pcb_release_buf(session, &unzip_pcb_assist);
    return OG_SUCCESS;
}

status_t buf_check_load_compress_group(knl_session_t *session, page_id_t head_page_id, const char *read_buf)
{
    datafile_t *df = DATAFILE_GET(session, head_page_id.file);
    space_t *space = SPACE_GET(session, df->space_id);
    page_head_t *compress_page = NULL;
    page_id_t page_id = head_page_id;
    status_t status = OG_SUCCESS;

    /* we only verify compress page here */
    if (!((page_head_t *)read_buf)->compressed) {
        return status;
    }

    for (uint16 i = 0; i < PAGE_GROUP_COUNT; i++) {
        compress_page = (page_head_t *)((char *)read_buf + i * DEFAULT_PAGE_SIZE(session));
        if (!buf_check_load_compress_page(session, compress_page, page_id)) {
            OG_THROW_ERROR(ERR_PAGE_CORRUPTED, page_id.file, page_id.page);
            OG_LOG_ALARM(WARN_PAGECORRUPTED, "{'page-type':'%s','space-name':'%s','file-name':'%s'}",
                         page_type(compress_page->type), space->ctrl->name, df->ctrl->name);
            status = OG_ERROR;
        }
        page_id.page++;
    }

    return status;
}

static status_t buf_read_and_construct(knl_session_t *session, buf_ctrl_t *head_ctrl)
{
    pcb_assist_t pcb_assist;
    page_id_t head_page = head_ctrl->page_id;
    datafile_t *df = DATAFILE_GET(session, head_page.file);
    int32 *handle = DATAFILE_FD(session, head_page.file);
    int64 offset = (int64)head_page.page * DEFAULT_PAGE_SIZE(session);

    space_t *space = SPACE_GET(session, df->space_id);
    if (!SPACE_IS_ONLINE(space) || !DATAFILE_IS_ONLINE(df)) {
        OG_LOG_RUN_ERR("[BUFFER] offlined tablespace or datafile of page_id %u-%u", (uint32)head_page.file,
                       (uint32)head_page.page);
        OG_THROW_ERROR(ERR_SPACE_OFFLINE, space->ctrl->name, "buf load page failed");
        return OG_ERROR;
    }

    if (pcb_get_buf(session, &pcb_assist) != OG_SUCCESS) {
        return OG_ERROR;
    }

    knl_begin_session_wait(session, DB_FILE_SCATTERED_READ, OG_TRUE);
    if (spc_read_datafile(session, df, handle, offset, pcb_assist.aligned_buf,
                          DEFAULT_PAGE_SIZE(session) * PAGE_GROUP_COUNT) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[BUFFER] failed to read datafile %s, offset %lld, size %u, error code %d", df->ctrl->name,
                       offset, DEFAULT_PAGE_SIZE(session) * PAGE_GROUP_COUNT, errno);
        spc_close_datafile(df, handle);
        knl_end_session_wait(session, DB_FILE_SCATTERED_READ);
        pcb_release_buf(session, &pcb_assist);
        return OG_ERROR;
    }
    knl_end_session_wait(session, DB_FILE_SCATTERED_READ);

    session->stat->disk_read_time += session->wait_pool[DB_FILE_SCATTERED_READ].usecs;
    session->stat->disk_reads++;

    if (SECUREC_UNLIKELY(head_ctrl->page->type == PAGE_TYPE_UNDO)) {
        session->stat->undo_disk_reads++;
    }

    cm_atomic_inc(&session->kernel->total_io_read);
    g_knl_callback.accumate_io(session, IO_TYPE_READ);

    if (buf_check_load_compress_group(session, head_ctrl->page_id, pcb_assist.aligned_buf) != OG_SUCCESS) {
        pcb_release_buf(session, &pcb_assist);
        return OG_ERROR;
    }

    if (buf_construct_group(session, head_ctrl, pcb_assist.aligned_buf) != OG_SUCCESS) {
        pcb_release_buf(session, &pcb_assist);
        return OG_ERROR;
    }

    pcb_release_buf(session, &pcb_assist);
    return OG_SUCCESS;
}

static inline void buf_load_update_status(knl_session_t *session, buf_ctrl_t *head_ctrl, status_t read_status)
{
    if (SECUREC_UNLIKELY(read_status != OG_SUCCESS)) {
        for (int32 i = PAGE_GROUP_COUNT - 1; i >= 0; i--) {
            head_ctrl->compress_group[i]->load_status = BUF_LOAD_FAILED;
        }
    } else {
        for (int32 i = PAGE_GROUP_COUNT - 1; i >= 0; i--) {
            head_ctrl->compress_group[i]->load_status = BUF_IS_LOADED;
            head_ctrl->compress_group[i]->force_request = 0;
        }
    }
}

inline status_t buf_load_group(knl_session_t *session, buf_ctrl_t *ctrl)
{
    status_t status;
    buf_ctrl_t *head_ctrl = ctrl->compress_group[0];

    status = buf_read_and_construct(session, head_ctrl);
    buf_load_update_status(session, head_ctrl, status);
    return status;
}

static void buf_aio_prefetch_compress(knl_session_t *session, char *read_buf, buf_ctrl_t *head_ctrl,
                                      uint32 large_pool_id, bool8 is_completed)
{
    status_t status;
    knl_panic_log(PAGE_IS_COMPRESS_HEAD(head_ctrl->page_id),
                  "invalid next extent page id in bitmap file, file:%d, page:%d.", head_ctrl->page_id.file,
                  head_ctrl->page_id.page);

    if (large_pool_id == OG_INVALID_ID32 || !is_completed) {
        status = OG_ERROR;
    } else if (buf_check_load_compress_group(session, head_ctrl->page_id, read_buf) != OG_SUCCESS) {
        status = OG_ERROR;
    } else {
        status = buf_construct_group(session, head_ctrl, read_buf);
    }
    buf_load_update_status(session, head_ctrl, status);

    BUF_PROTECT_PAGE(head_ctrl->page);
    buf_unlatch(session, head_ctrl, OG_TRUE);
}

static void buf_aio_prefetch_normal(knl_session_t *session, const char *read_buf, buf_ctrl_t *ctrl,
                                    uint32 large_pool_id, bool8 is_completed)
{
    errno_t ret;

    if (large_pool_id == OG_INVALID_ID32 || !is_completed) {
        ctrl->load_status = (uint8)BUF_LOAD_FAILED;
        buf_unlatch(session, ctrl, OG_TRUE);
        return;
    }

    BUF_UNPROTECT_PAGE(ctrl->page);
    ret = memcpy_sp(ctrl->page, DEFAULT_PAGE_SIZE(session), read_buf, DEFAULT_PAGE_SIZE(session));
    knl_securec_check(ret);

    if (!buf_check_load_page(session, ctrl->page, ctrl->page_id, OG_FALSE)) {
        if (!abr_repair_page_from_standy(session, ctrl)) {
            ctrl->load_status = (uint8)BUF_LOAD_FAILED;
            buf_unlatch(session, ctrl, OG_TRUE);
            return;
        }
    }

    BUF_PROTECT_PAGE(ctrl->page);
    ctrl->load_status = (uint8)BUF_IS_LOADED;
    ctrl->force_request = 0;
    buf_unlatch(session, ctrl, OG_TRUE);
}

/*
 * async prefetch callback function
 * if read completely, copy page from large pool to data buffer
 */
static void buf_aio_prefetch_ext_callback(cm_io_context_t ogx, cm_iocb_t *iocb, long res, long res2)
{
    buf_iocb_t *buf_iocb = (buf_iocb_t *)iocb;
    knl_session_t *session = buf_iocb->session;
    char *read_buf = buf_iocb->large_buf;
    buf_ctrl_t **ctrls = buf_iocb->ctrls;
    uint32 i;
    uint32 skip;
    bool8 is_completed = OG_TRUE;

    if (res != buf_iocb->page_cnt * DEFAULT_PAGE_SIZE(session)) {
        OG_LOG_RUN_WAR("[BUFFER] failed to read page by async io: res: %ld, error code: %d, page_id:%u-%u", res, errno,
                       (uint32)ctrls[0]->page_id.file, ctrls[0]->page_id.page);
        is_completed = OG_FALSE;
    }

    for (i = 0; i < buf_iocb->page_cnt; i += skip) {
        skip = 1;
        if (ctrls[i] == NULL) {
            continue;
        }

        if (page_compress(session, ctrls[i]->page_id)) {
            buf_aio_prefetch_compress(session, read_buf + i * DEFAULT_PAGE_SIZE(session), ctrls[i],
                                      buf_iocb->large_pool_id, is_completed);
            skip = PAGE_GROUP_COUNT;  // skip all the group
        } else {
            buf_aio_prefetch_normal(session, read_buf + i * DEFAULT_PAGE_SIZE(session), ctrls[i],
                                    buf_iocb->large_pool_id, is_completed);
        }
    }
}

#define BUF_AIO_TRY_TIMES 1000
static buf_iocb_t *buf_alloc_iocb(knl_aio_iocbs_t *iocbs)
{
    buf_iocb_t *iocb = NULL;
    uint32 count = 0;

    for (;;) {
        cm_spin_lock(&iocbs->lock, NULL);
        if (iocbs->count <= 1) {
            cm_spin_unlock(&iocbs->lock);

            if (SECUREC_UNLIKELY(count > BUF_AIO_TRY_TIMES)) {
                break;
            }
            cm_spin_sleep();
            count++;
            continue;
        }
        iocb = iocbs->first;
        iocb->used = 1;
        iocbs->first = iocbs->first->next;
        iocbs->count--;
        iocb->next = NULL;
        cm_spin_unlock(&iocbs->lock);
        break;
    }
    return iocb;
}

static void buf_aio_prefetch_ext_prepare(knl_session_t *session, buf_iocb_t *buf_iocb, page_id_t curr_page,
                                         uint32 count, char *read_buf)
{
    cm_aio_prep_read(&buf_iocb->iocb, *DATAFILE_FD(session, curr_page.file), read_buf,
                     count * DEFAULT_PAGE_SIZE(session), (uint64)(curr_page.page) * DEFAULT_PAGE_SIZE(session));
    cm_aio_set_callback(&buf_iocb->iocb, buf_aio_prefetch_ext_callback);

    buf_iocb->large_buf = read_buf;
    buf_iocb->page_id.file = curr_page.file;
    buf_iocb->page_id.page = curr_page.page;
    buf_iocb->page_cnt = count;
    buf_iocb->session = session->kernel->sessions[SESSION_ID_AIO];
}

static inline void buf_free_iocb(knl_aio_iocbs_t *buf_iocbs, buf_iocb_t *buf_iocb)
{
    cm_spin_lock(&buf_iocbs->lock, NULL);
    buf_iocb->used = 0;
    buf_iocbs->last->next = buf_iocb;
    buf_iocbs->last = buf_iocb;
    buf_iocbs->count++;
    cm_spin_unlock(&buf_iocbs->lock);
}

static void buf_aio_prefetch_clean_status(knl_session_t *session, buf_ctrl_t *ctrl, uint32 *skip)
{
    if (ctrl->load_status != (uint8)BUF_IS_LOADED) {
        if (page_compress(session, ctrl->page_id)) {
            *skip = PAGE_GROUP_COUNT;
            buf_load_update_status(session, ctrl, OG_ERROR);
        } else {
            ctrl->load_status = (uint8)BUF_LOAD_FAILED;
        }
    }
    buf_unlatch(session, ctrl, OG_TRUE);
}

/*
 * if prefetch failed, we need to release large pages and buffer ctrls that have been allocated
 */
static void buf_aio_prefetch_clean(knl_session_t *session, uint32 *mpool_pages, cm_iocb_t **iocbs, uint32 read_times,
                                   uint32 page_cnt_per_time, buf_ctrl_t *first_ctrl)
{
    buf_iocb_t *iocb = NULL;
    buf_ctrl_t *ctrl = NULL;
    uint32 i;
    uint32 j;
    uint32 skip;

    for (i = 0; i < read_times; i++) {
        if (mpool_pages != NULL) {
            mpool_free_page(session->kernel->attr.large_pool, mpool_pages[i]);
        }

        iocb = (buf_iocb_t *)iocbs[i];
        for (j = 0; j < page_cnt_per_time; j += skip) {
            skip = 1;
            ctrl = iocb->ctrls[j];
            /* skip the first page in the extent */
            if (ctrl == NULL || ctrl->page == first_ctrl->page) {
                continue;
            }

            buf_aio_prefetch_clean_status(session, ctrl, &skip);
        }

        buf_free_iocb(&session->kernel->buf_aio_ctx.buf_aio_iocbs, iocb);
    }
}

static status_t buf_aio_submit(knl_session_t *session, datafile_t *df, uint32 read_times, cm_iocb_t **iocbs)
{
    space_t *space = SPACE_GET(session, df->space_id);
    if (!SPACE_IS_ONLINE(space) || !DATAFILE_IS_ONLINE(df)) {
        OG_LOG_RUN_WAR("[BUFFER] tablespace has been dropped");
        return OG_ERROR;
    }

    /* submit prefetch request */
    if (cm_aio_submit(&session->kernel->aio_lib, session->kernel->buf_aio_ctx.io_ctx, (int32)read_times, iocbs) !=
        OG_SUCCESS) {
        OG_LOG_RUN_WAR("[BUFFER] failed to submit aio, error code: %d", errno);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static void buf_aio_alloc_ctrls(knl_session_t *session, buf_ctrl_t *ctrl, page_id_t curr_page, uint32 page_cnt_per_time,
                                buf_iocb_t *buf_iocb)
{
    page_id_t page_id = curr_page;

    if (page_compress(session, ctrl->page_id)) {
        knl_panic_log(PAGE_IS_COMPRESS_HEAD(ctrl->page_id),
                      "Invalid next extent page id in bitmap file, file:%u, page:%u.", ctrl->page_id.file,
                      ctrl->page_id.page);
        knl_panic_log(page_cnt_per_time % PAGE_GROUP_COUNT == 0, "Invalid bitmap file extent size %u.",
                      page_cnt_per_time);
        for (uint32 j = 0; j < page_cnt_per_time; j++) {
            page_id.page = curr_page.page + j;
            if (page_id.page == ctrl->page_id.page) {
                buf_iocb->ctrls[j] = ctrl;
            } else if (PAGE_IS_COMPRESS_HEAD(page_id)) {
                buf_iocb->ctrls[j] = buf_try_alloc_compress(session, page_id, LATCH_MODE_S, ENTER_PAGE_NORMAL,
                                                            BUF_ADD_OLD);
            } else {
                buf_iocb->ctrls[j] = NULL;  // we only store the ctrl of group-head-page
            }
        }
    } else {
        for (uint32 j = 0; j < page_cnt_per_time; j++) {
            page_id.page = curr_page.page + j;
            if (page_id.page == ctrl->page_id.page) {
                buf_iocb->ctrls[j] = ctrl;
            } else {
                buf_iocb->ctrls[j] = buf_try_alloc_ctrl(session, page_id, LATCH_MODE_S, ENTER_PAGE_NORMAL, BUF_ADD_OLD,
                                                        OG_FALSE);
            }
        }
    }
}

/*
 * prefetch extent in background with async io, including 3 steps:
 * 1.partition extent to several prefetch uints, each of which is manged by a buffer iocb.
 * 2.for each buffer iocb, allocate large pool page and buffer ctrls, setup prefetch info and callback function.
 * 3.submit all async read at the same time.
 */
static status_t buf_aio_prefetch_ext(knl_session_t *session, buf_ctrl_t *ctrl, uint32 extent_size)
{
    datafile_t *df = DATAFILE_GET(session, ctrl->page_id.file);
    buf_iocb_t *buf_iocb = NULL;
    uint32 max_cnt = OG_LARGE_PAGE_SIZE / DEFAULT_PAGE_SIZE(session);
    uint32 page_cnt_per_time = extent_size < max_cnt ? extent_size : max_cnt;
    uint32 read_times = extent_size / page_cnt_per_time;

    if (spc_open_datafile(session, df, DATAFILE_FD(session, ctrl->page_id.file)) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[SPACE] failed to open datafile %s", df->ctrl->name);
        return OG_ERROR;
    }

    CM_SAVE_STACK(session->stack);
    uint32 *mpool_pages = (uint32 *)cm_push(session->stack, sizeof(uint32) * read_times);
    char **read_buf = (char **)cm_push(session->stack, sizeof(char *) * read_times);
    cm_iocb_t **iocbs = (cm_iocb_t **)cm_push(session->stack, sizeof(struct iocb *) * read_times);

    page_id_t curr_page = ctrl->page_id;
    for (uint32 i = 0; i < read_times; i++) {
        /* alloc read buffer from large pool */
        mpool_pages[i] = OG_INVALID_ID32;
        if (!mpool_try_alloc_page(session->kernel->attr.large_pool, &mpool_pages[i])) {
            OG_LOG_DEBUG_WAR("[BUFFER] no large pool page available");
            buf_aio_prefetch_clean(session, mpool_pages, iocbs, i, page_cnt_per_time, ctrl);
            CM_RESTORE_STACK(session->stack);
            return OG_ERROR;
        }
        read_buf[i] = mpool_page_addr(session->kernel->attr.large_pool, mpool_pages[i]);

        buf_iocb = buf_alloc_iocb(&session->kernel->buf_aio_ctx.buf_aio_iocbs);
        if (buf_iocb == NULL) {
            OG_LOG_DEBUG_WAR("[BUFFER] no aio resource available");
            buf_aio_prefetch_clean(session, mpool_pages, iocbs, i, page_cnt_per_time, ctrl);
            CM_RESTORE_STACK(session->stack);
            return OG_ERROR;
        }
        buf_iocb->large_pool_id = mpool_pages[i];
        iocbs[i] = &buf_iocb->iocb;
        buf_aio_prefetch_ext_prepare(session, buf_iocb, curr_page, page_cnt_per_time, read_buf[i]);
        session->stat->aio_reads++;

        /* allocate buffer ctrl for prefetch page */
        buf_aio_alloc_ctrls(session, ctrl, curr_page, page_cnt_per_time, buf_iocb);

        curr_page.page += page_cnt_per_time;
    }

    /* submit prefetch request */
    if (buf_aio_submit(session, df, read_times, iocbs) != OG_SUCCESS) {
        buf_aio_prefetch_clean(session, mpool_pages, iocbs, read_times, page_cnt_per_time, ctrl);
        CM_RESTORE_STACK(session->stack);
        return OG_ERROR;
    }

    CM_RESTORE_STACK(session->stack);
    return OG_SUCCESS;
}

static status_t buf_aio_prefetch_page(knl_session_t *session, buf_ctrl_t *ctrl)
{
    knl_instance_t *kernel = session->kernel;
    cm_iocb_t **iocbs = (cm_iocb_t **)cm_push(session->stack, sizeof(struct iocb *));

    buf_iocb_t *buf_iocb = buf_alloc_iocb(&kernel->buf_aio_ctx.buf_aio_iocbs);
    if (buf_iocb == NULL) {
        cm_pop(session->stack);
        return OG_ERROR;
    }

    buf_iocb->large_pool_id = OG_INVALID_ID32;
    iocbs[0] = &buf_iocb->iocb;
    buf_iocb->ctrls[0] = ctrl;

    BUF_UNPROTECT_PAGE(ctrl->page);
    buf_aio_prefetch_ext_prepare(session, buf_iocb, ctrl->page_id, 1, (char *)ctrl->page);
    session->stat->aio_reads++;

    datafile_t *df = DATAFILE_GET(session, ctrl->page_id.file);
    space_t *space = SPACE_GET(session, df->space_id);
    if (!SPACE_IS_ONLINE(space) || !DATAFILE_IS_ONLINE(df)) {
        buf_aio_prefetch_clean(session, NULL, iocbs, 1, 1, ctrl);
        cm_pop(session->stack);
        return OG_ERROR;
    }

    /* submit prefetch request */
    if (cm_aio_submit(&kernel->aio_lib, kernel->buf_aio_ctx.io_ctx, 1, iocbs) != OG_SUCCESS) {
        buf_aio_prefetch_clean(session, NULL, iocbs, 1, 1, ctrl);
        cm_pop(session->stack);
        return OG_ERROR;
    }

    cm_pop(session->stack);
    return OG_SUCCESS;
}

status_t buf_read_page_asynch(knl_session_t *session, page_id_t page_id)
{
    buf_ctrl_t *ctrl = NULL;
    page_id_t head;
    bool32 is_compress = page_compress(session, page_id);

    if (SECUREC_UNLIKELY(session->rcy_group_guard != NULL)) {
        rcy_group_guard_check_page(session, page_id);
    }
    /* page level parallel replay: a fragment may only enter the page it owns */
    if (SECUREC_UNLIKELY(session->rcy_pp_guard_active != 0)) {
        rcy_pp_guard_check_page(session, page_id);
    }

    if (!session->kernel->attr.enable_asynch || session->kernel->attr.enable_dss) {
        return OG_SUCCESS;
    }

    if (is_compress) {
        head = page_first_group_id(session, page_id);
        ctrl = buf_try_alloc_compress(session, head, LATCH_MODE_S, ENTER_PAGE_NORMAL, BUF_ADD_COLD);
    } else {
        ctrl = buf_try_alloc_ctrl(session, page_id, LATCH_MODE_S, ENTER_PAGE_NORMAL, BUF_ADD_COLD, OG_FALSE);
    }
    if (ctrl == NULL) {
        return OG_SUCCESS;
    }

    if (ctrl->load_status == (uint8)BUF_IS_LOADED) {
        buf_unlatch(session, ctrl, OG_TRUE);
        return OG_SUCCESS;
    }

    if (is_compress) {
        if (buf_aio_prefetch_ext(session, ctrl, PAGE_GROUP_COUNT) != OG_SUCCESS) {
            if (ctrl->load_status != (uint8)BUF_IS_LOADED) {
                buf_load_update_status(session, ctrl, OG_ERROR);
            }
            buf_unlatch(session, ctrl, OG_TRUE);
            return OG_ERROR;
        }
    } else {
        if (buf_aio_prefetch_page(session, ctrl) != OG_SUCCESS) {
            if (ctrl->load_status != (uint8)BUF_IS_LOADED) {
                ctrl->load_status = (uint8)BUF_LOAD_FAILED;
            }
            buf_unlatch(session, ctrl, OG_TRUE);
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}
/*
 * skip prefetch if next extent is invalid or extent has already loaded
 */
status_t buf_try_prefetch_next_ext(knl_session_t *session, buf_ctrl_t *ctrl)
{
    datafile_t *df = DATAFILE_GET(session, ctrl->page_id.file);
    space_t *space = SPACE_GET(session, df->space_id);
    page_id_t next_ext = AS_PAGID(ctrl->page->next_ext);
    buf_ctrl_t *next_ctrl = NULL;
    uint32 extent_size;
    uint32 hwm = space->head->hwms[df->file_no];

    if (SPACE_IS_BITMAPMANAGED(space)) {
        if (IS_INVALID_PAGID(next_ext)) {
            return OG_SUCCESS;
        }
    } else {
        if (!spc_is_extent_first(session, space, ctrl->page_id) || IS_INVALID_PAGID(next_ext)) {
            return OG_SUCCESS;
        }
    }

    if (page_compress(session, next_ext)) {
        next_ctrl = buf_try_alloc_compress(session, next_ext, LATCH_MODE_S, ENTER_PAGE_SEQUENTIAL, BUF_ADD_OLD);
    } else {
        next_ctrl = buf_try_alloc_ctrl(session, next_ext, LATCH_MODE_S, ENTER_PAGE_SEQUENTIAL, BUF_ADD_OLD, OG_FALSE);
    }
    if (next_ctrl == NULL) {
        return OG_SUCCESS;
    }

    if (next_ctrl->load_status == (uint8)BUF_IS_LOADED) {
        buf_unlatch(session, next_ctrl, OG_TRUE);
        return OG_SUCCESS;
    }

    if (SPACE_IS_BITMAPMANAGED(space)) {
        extent_size = spc_ext_size_by_id((uint8)ctrl->page->ext_size);
        if (SECUREC_UNLIKELY(next_ctrl->page_id.page + extent_size > hwm)) {
            extent_size = spc_ext_size_by_id(0);
        }
    } else {
        extent_size = space->ctrl->extent_size;
    }

    if (buf_aio_prefetch_ext(session, next_ctrl, extent_size) != OG_SUCCESS) {
        if (next_ctrl->load_status != (uint8)BUF_IS_LOADED) {
            if (page_compress(session, next_ctrl->page_id)) {
                buf_load_update_status(session, next_ctrl, OG_ERROR);
            } else {
                next_ctrl->load_status = (uint8)BUF_LOAD_FAILED;
            }
        }
        buf_unlatch(session, next_ctrl, OG_TRUE);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

/*
 * When DB recover with rbp, buf_load_page will try load page from RBP at first.
 * If page cannot be loaded from RBP, it will be loaded from disk
 */
static status_t buf_load_page_from_RBP(knl_session_t *session, buf_ctrl_t *ctrl, page_id_t page_id,
                                       bool32 *rbp_read_failed)
{
    rbp_context_t *rbp_ctx = &session->kernel->rbp_context;
    rbp_page_status_e status;
    uint32 lock_id = page_id.page % OG_RBP_RD_LOCK_COUNT;

    if (rbp_read_failed != NULL) {
        *rbp_read_failed = OG_FALSE;
    }
    RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] buf_load_page_from_RBP try page %u-%u sid=%u", page_id.file, page_id.page,
                      session->id);
    cm_spin_lock(&rbp_ctx->buf_read_lock[lock_id], NULL);
    if (!KNL_RECOVERY_WITH_RBP(session->kernel)) {
        cm_spin_unlock(&rbp_ctx->buf_read_lock[lock_id]);
        RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] buf_load_page_from_RBP abort rcy_with_rbp=OFF page %u-%u", page_id.file,
                          page_id.page);
        return OG_ERROR; /* recheck rcy_with_rbp flag, if OG_FALSE, all RBP pages are pulled to local buffer */
    }

    knl_begin_session_wait(session, DB_FILE_RBP_READ, OG_TRUE);
    status = knl_read_page_from_rbp(session, ctrl);
    ctrl->rbp_ctrl->page_status = status;
    knl_end_session_wait(session, DB_FILE_RBP_READ);
    cm_spin_unlock(&rbp_ctx->buf_read_lock[lock_id]);

    if (status == RBP_PAGE_ERROR) {
        if (rbp_read_failed != NULL && rbp_knl_dtc_fallback_required(session)) {
            *rbp_read_failed = OG_TRUE;
        }
        RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] buf_load_page_from_RBP error page %u-%u status=%u",
                          page_id.file, page_id.page, (uint32)status);
        return OG_ERROR;
    } else if (status == RBP_PAGE_MISS || status == RBP_PAGE_OLD || status == RBP_PAGE_AHEAD ||
               status == RBP_PAGE_GUARDED) {
        RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] buf_load_page_from_RBP fail page %u-%u status=%u -> load_disk", page_id.file,
                          page_id.page, (uint32)status);
        /* page not exists on rbp */
        return OG_ERROR;
    } else {
        knl_panic_log(CHECK_PAGE_PCN(ctrl->page), "page pcn is abnormal, panic info: ctrl_page %u-%u type %u",
                      ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);
        RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] buf_load_page_from_RBP ok page %u-%u status=%u page_lsn=%llu page_pcn=%u "
                          "is_from_rbp=%u",
                          page_id.file, page_id.page, (uint32)status, (uint64)ctrl->page->lsn,
                          (uint32)ctrl->page->pcn, (uint32)ctrl->rbp_ctrl->is_from_rbp);
        return OG_SUCCESS;
    }
}

/*
 * When DB recover with rbp, current session whether need read page from RBP
 * log analysis session always read page from local disk
 * rbp backround always read page from disk because of it has already pulled page from rbp
 */
static inline bool32 session_need_read_rbp(knl_session_t *session)
{
    if (SESSION_IS_LOG_ANALYZE(session) || SESSION_IS_RBP_BG(session)) {
        return OG_FALSE;
    } else {
        return OG_TRUE;
    }
}

static status_t buf_check_guarded_disk_page(knl_session_t *session, buf_ctrl_t *ctrl, bool32 loaded_guard_disk)
{
    uint64 guard_lsn = ctrl->rbp_ctrl->guard_lsn;
    uint64 disk_lsn = PAGE_GET_LSN(ctrl->page);
    if (disk_lsn < guard_lsn) {
        ctrl->rbp_ctrl->page_status = RBP_PAGE_GUARDED;
        ctrl->rbp_ctrl->rbp_read_version = 0;
        rbp_set_unsafe(session, RD_TYPE_END);
        rbp_knl_mark_dtc_fallback(session, OG_INVALID_ID32, RBP_READ_RESULT_ERROR,
                                  RBP_DTC_FALLBACK_PAGE_READ);
        (void)cm_atomic_inc(&session->kernel->rbp_context.rbp_read_guard_disk_below);
        RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] buf_load_page disk fallback below guard page %u-%u "
                          "disk_lsn=%llu guard_lsn=%llu disk_pcn=%u",
                          ctrl->page_id.file, ctrl->page_id.page, (uint64)disk_lsn, (uint64)guard_lsn,
                          (uint32)ctrl->page->pcn);
        return OG_ERROR;
    }

    if (loaded_guard_disk) {
        (void)cm_atomic_inc(&session->kernel->rbp_context.rbp_read_guard_disk_ok);
    } else {
        (void)cm_atomic_inc(&session->kernel->rbp_context.rbp_read_guard_local_ready);
    }
    ctrl->rbp_ctrl->guard_lsn = 0;
    return OG_SUCCESS;
}

/* If failover with RBP, try load page from RBP. If page is not exists on RBP, load page from disk */
status_t buf_load_page(knl_session_t *session, buf_ctrl_t *ctrl, page_id_t page_id)
{
    status_t status = OG_ERROR;
    bool32 rbp_read_failed = OG_FALSE;
    bool32 loaded_guard_disk = OG_FALSE;
    knl_panic(!(ctrl->is_edp || ctrl->is_dirty) && (!DB_IS_CLUSTER(session) || DCS_BUF_CTRL_IS_OWNER(session, ctrl)));
    if (SECUREC_UNLIKELY(KNL_RECOVERY_WITH_RBP(session->kernel)) && session_need_read_rbp(session)) {
        ctrl->page->lsn = OG_INVALID_LSN; // reset page lsn to 0 here, because it is not loaded from disk
        status = buf_load_page_from_RBP(session, ctrl, page_id, &rbp_read_failed);
    } else if (SECUREC_UNLIKELY(KNL_RECOVERY_WITH_RBP(session->kernel))) {
        RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] buf_load_page skip_RBP_first path page %u-%u sid=%u log_aly=%u rbp_bg=%u",
                          page_id.file, page_id.page, session->id, (uint32)SESSION_IS_LOG_ANALYZE(session),
                          (uint32)SESSION_IS_RBP_BG(session));
    }

    if (status != OG_SUCCESS && !rbp_read_failed) {
        if (SECUREC_UNLIKELY(KNL_RECOVERY_WITH_RBP(session->kernel)) && session_need_read_rbp(session)) {
            RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] buf_load_page fallback_disk page %u-%u after RBP path failed",
                              page_id.file, page_id.page);
            if (ctrl->rbp_ctrl->guard_lsn != 0) {
                (void)cm_atomic_inc(&session->kernel->rbp_context.rbp_read_guard_disk_load);
                loaded_guard_disk = OG_TRUE;
            }
        }
        status = buf_load_page_from_disk(session, ctrl, page_id);
    }

    if (status == OG_SUCCESS && session->kernel->attr.enable_gbp && ctrl->disk_expect_lsn != 0) {
        if (ctrl->page->lsn >= ctrl->disk_expect_lsn) {
            ctrl->disk_expect_lsn = 0;
        } else {
            OG_LOG_RUN_ERR("[BUFFER][%u-%u]: disk older than eviction expect disk_lsn(%llu) disk_expect(%llu)",
                page_id.file, page_id.page, (uint64)ctrl->page->lsn, (uint64)ctrl->disk_expect_lsn);
            ctrl->page->lsn = 0;
            AS_PAGID(ctrl->page->id) = INVALID_PAGID;
            ctrl->load_status = (uint8)BUF_NEED_LOAD;
            cm_reset_error();
            OG_THROW_ERROR(ERR_GBP_MSG_EAGAIN, "disk page older than eviction lsn");
            return OG_ERROR;
        }
    }

    if (SECUREC_UNLIKELY(status == OG_SUCCESS && KNL_RECOVERY_WITH_RBP(session->kernel) &&
        ctrl->rbp_ctrl->guard_lsn != 0)) {
        status = buf_check_guarded_disk_page(session, ctrl, loaded_guard_disk);
    }

    if (status != OG_SUCCESS) {
        ctrl->load_status = (uint8)BUF_LOAD_FAILED;
        OG_LOG_RUN_ERR("[BUFFER][%u-%u][buf load page] failed, load_status:%d, lock_mode:%d", ctrl->page_id.file,
                       ctrl->page_id.page, ctrl->load_status, ctrl->lock_mode);
    } else {
        ctrl->load_status = (uint8)BUF_IS_LOADED;
        ctrl->force_request = 0;
        if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc)) {
            /* The preserved LBP image has been replaced by a fresh load. */
            ctrl->gbp_sf_detached = OG_FALSE;
        }
    }

    return status;
}

static status_t buf_batch_load_pages(knl_session_t *session, char *read_buf, buf_ctrl_t *ctrl, page_id_t begin,
                                     uint32 count, uint8 options)
{
    datafile_t *df = DATAFILE_GET(session, begin.file);
    int32 *handle = DATAFILE_FD(session, begin.file);
    space_t *space = SPACE_GET(session, df->space_id);
    page_id_t page_id = begin;
    buf_ctrl_t **ctrl_array = NULL;
    status_t status = OG_SUCCESS;
    int64 offset;
    uint32 i;
    errno_t ret;

    ctrl_array = (buf_ctrl_t **)cm_push(session->stack, sizeof(buf_ctrl_t *) * count);

    for (i = 0; i < count; i++) {
        page_id.page = begin.page + i;
        if (page_id.page == ctrl->page_id.page) {
            ctrl_array[i] = ctrl;
            continue;
        }

        ctrl_array[i] = buf_try_alloc_ctrl(session, page_id, LATCH_MODE_S, ENTER_PAGE_SEQUENTIAL, BUF_ADD_OLD,
                                           OG_FALSE);
        if (ctrl_array[i] != NULL) {
            knl_panic_log(IS_SAME_PAGID(page_id, ctrl_array[i]->page_id),
                          "the page_id and current ctrl page are not "
                          "same, panic info: ctrl_page %u-%u type %u, page %u-%u",
                          ctrl_array[i]->page_id.file, ctrl_array[i]->page_id.page, ctrl_array[i]->page->type,
                          page_id.file, page_id.page);
        }
    }

    if (DB_IS_CLUSTER(session)) {
        if (dtc_get_exclusive_owner_pages(session, ctrl_array, ctrl, count) != OG_SUCCESS) {
            cm_pop(session->stack);
            OG_LOG_RUN_ERR("[BUFFER][%u-%u][dtc get owner pages] failed", ctrl->page_id.file, ctrl->page_id.page);
            return OG_ERROR;
        }
    }

    do {
        if (options & ENTER_PAGE_NO_READ) {
            break;
        }

        if (!SPACE_IS_ONLINE(space) || !DATAFILE_IS_ONLINE(df)) {
            OG_LOG_RUN_ERR("[BUFFER] offlined tablespace or datafile of page_id %u-%u", (uint32)begin.file,
                           (uint32)begin.page);
            OG_THROW_ERROR(ERR_SPACE_OFFLINE, space->ctrl->name, "buf load page failed");
            status = OG_ERROR;
            break;
        }

        offset = (int64)begin.page * DEFAULT_PAGE_SIZE(session);
        knl_begin_session_wait(session, DB_FILE_SCATTERED_READ, OG_TRUE);

        if (spc_read_datafile(session, df, handle, offset, read_buf, DEFAULT_PAGE_SIZE(session) * count) !=
            OG_SUCCESS) {
            OG_LOG_RUN_ERR("[BUFFER] failed to read datafile %s, offset %lld, size %u, error code %d", df->ctrl->name,
                           offset, DEFAULT_PAGE_SIZE(session) * count, errno);
            spc_close_datafile(df, handle);
            knl_end_session_wait(session, DB_FILE_SCATTERED_READ);
            status = OG_ERROR;
            break;
        }

        knl_end_session_wait(session, DB_FILE_SCATTERED_READ);

        /* generally, one session can not wait for more than 0xffffffffffffffff us */
        session->stat->disk_read_time += session->wait_pool[DB_FILE_SCATTERED_READ].usecs;
        session->stat->disk_reads++;

        if (SECUREC_UNLIKELY(ctrl->page->type == PAGE_TYPE_UNDO)) {
            session->stat->undo_disk_reads++;
        }

        cm_atomic_inc(&session->kernel->total_io_read);
        g_knl_callback.accumate_io(session, IO_TYPE_READ);

        for (i = 0; i < count; i++) {
            if (ctrl_array[i] == NULL) {
                continue;
            }

            knl_panic((!(ctrl_array[i]->is_edp || ctrl_array[i]->is_dirty) &&
                       (ctrl_array[i]->load_status == (uint8)BUF_NEED_LOAD)) &&
                      (!DB_IS_CLUSTER(session) || DCS_BUF_CTRL_IS_OWNER(session, ctrl_array[i])));

            BUF_UNPROTECT_PAGE(ctrl_array[i]->page);
            ret = memcpy_sp(ctrl_array[i]->page, DEFAULT_PAGE_SIZE(session), read_buf + i * DEFAULT_PAGE_SIZE(session),
                            DEFAULT_PAGE_SIZE(session));
            knl_securec_check(ret);

            if (!buf_check_load_page(session, ctrl_array[i]->page, ctrl_array[i]->page_id, OG_FALSE)) {
                if (!abr_repair_page_from_standy(session, ctrl_array[i])) {
                    if (ctrl_array[i]->page_id.page == ctrl->page_id.page) {
                        /* record alarm log if repair failed */
                        OG_LOG_ALARM(WARN_PAGECORRUPTED, "{'page-type':'%s','space-name':'%s','file-name':'%s'}",
                                     page_type(ctrl->page->type), space->ctrl->name, df->ctrl->name);
                        OG_THROW_ERROR(ERR_PAGE_CORRUPTED, ctrl->page_id.file, ctrl->page_id.page);
                        status = OG_ERROR;
                    }
                    continue;
                }
            }

#if defined(__arm__) || defined(__aarch64__)
            CM_MFENCE;
#endif

            BUF_PROTECT_PAGE(ctrl_array[i]->page);
            ctrl_array[i]->force_request = 0;
            ctrl_array[i]->load_status = (uint8)BUF_IS_LOADED;
        }
    } while (0);

    /* set load status and unlatch batch load buffer */
    for (i = 0; i < count; i++) {
        if (ctrl_array[i] == NULL) {
            continue;
        }

        if (ctrl_array[i]->load_status != (uint8)BUF_IS_LOADED) {
            ctrl_array[i]->load_status = (uint8)BUF_LOAD_FAILED;
        }

        /* For the incoming ctrl we do not un_latch it, since the caller wil handl the latch */
        if (ctrl_array[i]->page_id.page != ctrl->page_id.page) {
            buf_unlatch(session, ctrl_array[i], OG_TRUE);
        }
    }

    cm_pop(session->stack);
    return status;
}

/*
 * load pages in batch
 * @param kernel session, current page ctrl, page_id(start load), load count
 * @note only if fail to load current page, can we throw error to caller
 */
static status_t buf_load_pages(knl_session_t *session, buf_ctrl_t *ctrl, page_id_t begin, uint32 total_count_input,
                               uint8 options)
{
    uint32 total_count = total_count_input;
    page_id_t page_id = begin;
    uint32 mpool_page_id;
    uint32 count;

    /* read single page when failed to alloc large page */
    if (total_count == 1 || !mpool_try_alloc_page(session->kernel->attr.large_pool, &mpool_page_id)) {
        return buf_load_page(session, ctrl, ctrl->page_id);
    }

    char *read_buf = mpool_page_addr(session->kernel->attr.large_pool, mpool_page_id);
    uint32 max_count = OG_LARGE_PAGE_SIZE / DEFAULT_PAGE_SIZE(session);
    knl_panic(max_count <= BUF_MAX_PREFETCH_NUM);

    while (total_count > 0) {
        count = total_count < max_count ? total_count : max_count;

        if (buf_batch_load_pages(session, read_buf, ctrl, page_id, count, options) != OG_SUCCESS) {
            mpool_free_page(session->kernel->attr.large_pool, mpool_page_id);
            return OG_ERROR;
        }

        total_count -= count;
        page_id.page += count;
    }

    mpool_free_page(session->kernel->attr.large_pool, mpool_page_id);
    return OG_SUCCESS;
}

static inline uint32 buf_log_entry_length(knl_session_t *session)
{
    uint32 size = session->page_stack.log_begin[session->page_stack.depth - 1];
    size += sizeof(rd_enter_page_t);
    size += LOG_ENTRY_SIZE;
    return size;
}

static void buf_clean_log(knl_session_t *session)
{
    uint32 enter_page_size = LOG_ENTRY_SIZE + CM_ALIGN4(sizeof(rd_enter_page_t));
    log_group_t *group = (log_group_t *)(session->log_buf);
    log_entry_t *entry = (log_entry_t *)(session->log_buf + LOG_GROUP_ACTUAL_SIZE(group) - enter_page_size);

    knl_panic(entry->size == enter_page_size && RD_TYPE_IS_ENTER_PAGE(entry->type));
    log_reduce_group_size(group, enter_page_size);
}

static inline bool32 buf_log_is_nolog_insert(knl_session_t *session, bool32 changed)
{
    log_group_t *group = (log_group_t *)session->log_buf;
    return SECUREC_UNLIKELY(group->nologging_insert && changed && (session->rm->nolog_type == TABLE_LEVEL) &&
                            page_type_suport_nolog_insert(((page_head_t *)CURR_PAGE(session))->type));
}

#ifdef LOG_DIAG
static void buf_validate_page(knl_session_t *session, buf_ctrl_t *ctrl, bool32 changed)
{
    page_head_t *page = (page_head_t *)session->curr_page;
    char *copy_page = NULL;
    log_group_t *group = NULL;
    uint32 depth;
    errno_t ret;

    switch (page->type) {
        case PAGE_TYPE_HEAP_MAP:
            heap_validate_map(session, page);
            break;

        case PAGE_TYPE_HEAP_DATA:
            heap_validate_page(session, page);
            break;

        case PAGE_TYPE_PCRH_DATA:
            pcrh_validate_page(session, page);
            break;

        case PAGE_TYPE_BTREE_NODE:
            btree_validate_page(session, page);
            break;

        case PAGE_TYPE_PCRB_NODE:
            pcrb_validate_page(session, page, NULL);
            break;

        case PAGE_TYPE_LOB_DATA:
            lob_validate_page(session, page);
            break;

        default:
            break;  // missed validate function
    }

    if (DB_NOT_READY(session) || DB_IS_READONLY(session) || OGRAC_PARTIAL_RECOVER_SESSION(session)) {
        return;
    }

    /* oGRAC swap_space maybe changed, but no redo, no dirty, skip it */
    if (DATAFILE_GET(session, ctrl->page_id.file)->space_id == dtc_my_ctrl(session)->swap_space) {
        return;
    }

    if (KNL_RECOVERY_WITH_RBP(session->kernel) && SESSION_IS_RBP_BG(session)) {
        return;
    }

    /* page first load from rbp */
    if (KNL_RECOVERY_WITH_RBP(session->kernel) && ctrl->rbp_ctrl->is_from_rbp && ctrl->is_dirty &&
        ctrl->rbp_ctrl->rbp_read_version == KNL_RBP_READ_VER(session->kernel) && !changed) {
        return;
    }

    depth = session->page_stack.depth - 1;

    if (!changed) {
        if (memcmp(session->log_diag_page[depth] + sizeof(page_head_t), session->curr_page + sizeof(page_head_t),
                   PAGE_VALID_SIZE(session)) != 0) {
            OG_LOG_DEBUG_WAR("WARNING: leave page with no change, but changed [file: %d, page: %d, type: %d].\n",
                             (uint32)AS_PAGID_PTR(page->id)->file, (uint32)AS_PAGID_PTR(page->id)->page,
                             (uint32)page->type);
            knl_panic(0);
        }
        return;
    }

    /* nologging table maybe changed but has no redo, so skip it */
    if (!SPC_IS_LOGGING_BY_PAGEID(session, ctrl->page_id) || !session->rm->logging) {
        return;
    }

    group = (log_group_t *)(session->log_buf);
    if (buf_log_entry_length(session) >= LOG_GROUP_ACTUAL_SIZE(group) && !group->nologging_insert) {
        OG_LOG_DEBUG_WAR("WARNING: leave page with change, but no log [file: %d, page: %d, type: %d].\n",
                         (uint32)AS_PAGID_PTR(page->id)->file, (uint32)AS_PAGID_PTR(page->id)->page,
                         (uint32)page->type);
        knl_panic(0);
    }

    // Check redo log.
    copy_page = (char *)cm_push(session->stack, DEFAULT_PAGE_SIZE(session));
    ret = memcpy_sp(copy_page, DEFAULT_PAGE_SIZE(session), session->log_diag_page[depth], DEFAULT_PAGE_SIZE(session));
    knl_securec_check(ret);

    log_diag_page(session);

    if (memcmp(session->log_diag_page[depth], session->curr_page, DEFAULT_PAGE_SIZE(session)) != 0) {
        if (memcmp(session->log_diag_page[depth], copy_page, DEFAULT_PAGE_SIZE(session)) == 0) {
            OG_LOG_DEBUG_WAR("WARNING: loss log for page [file: %d, page: %d, type: %d].\n",
                             (uint32)AS_PAGID_PTR(page->id)->file, (uint32)AS_PAGID_PTR(page->id)->page,
                             (uint32)page->type);
            knl_panic(0);
        } else {
            OG_LOG_DEBUG_WAR("WARNING: diagnose log failed for page [file: %d, page: %d, type: %d].\n",
                             (uint32)AS_PAGID_PTR(page->id)->file, (uint32)AS_PAGID_PTR(page->id)->page,
                             (uint32)page->type);
            knl_panic(0);
        }
    }
    cm_pop(session->stack);
}
#endif

void buf_log_enter_page(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode, uint8 options)
{
    if (DB_NOT_READY(session)) {
        return;
    }

    if (SECUREC_UNLIKELY(KNL_RECOVERY_WITH_RBP(session->kernel)) && SESSION_IS_RBP_BG(session)) {
        return;
    }

    session->page_stack.log_begin[session->page_stack.depth - 1] = ((log_group_t *)session->log_buf)->size;
#ifdef LOG_DIAG
    errno_t ret;
    ret = memcpy_sp(session->log_diag_page[session->page_stack.depth - 1], DEFAULT_PAGE_SIZE(session), ctrl->page,
                    DEFAULT_PAGE_SIZE(session));
    knl_securec_check(ret);
#endif
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;
    if ((DB_IS_READONLY(session) && !lrpl->is_promoting) || OGRAC_SESSION_IN_RECOVERY(session)) {
        return;
    }

    if (mode == LATCH_MODE_X) {
        rd_enter_page_t redo;

        redo.page = ctrl->page_id.page;
        redo.file = ctrl->page_id.file;
        redo.pcn = ctrl->page->pcn;
        redo.options = options;

        /* because we replay txn page when do log analysis on standby(rbp enabled), we should identify it */
        if (ctrl->is_resident && ctrl->page->type == PAGE_TYPE_TXN) {
            log_put(session, RD_ENTER_TXN_PAGE, &redo, sizeof(rd_enter_page_t), LOG_ENTRY_FLAG_NONE);
        } else {
            log_put(session, RD_ENTER_PAGE, &redo, sizeof(rd_enter_page_t), LOG_ENTRY_FLAG_NONE);
        }
    }
}

static void buf_log_leave_page(knl_session_t *session, buf_ctrl_t *ctrl, bool32 changed)
{
    log_group_t *group = NULL;
    lrpl_context_t *lrpl = &session->kernel->lrpl_ctx;

    if (SECUREC_UNLIKELY(DB_NOT_READY(session) || (DB_IS_READONLY(session) && !lrpl->is_promoting) ||
                         OGRAC_SESSION_IN_RECOVERY(session))) {
        return;
    }

    if (SECUREC_UNLIKELY(KNL_RECOVERY_WITH_RBP(session->kernel)) && SESSION_IS_RBP_BG(session)) {
        return;
    }

    if (session->page_stack.latch_modes[session->page_stack.depth - 1] == LATCH_MODE_X) {
        group = (log_group_t *)(session->log_buf);
        if (SECUREC_LIKELY(buf_log_entry_length(session) != LOG_GROUP_ACTUAL_SIZE(group)) ||
            SECUREC_LIKELY(buf_log_is_nolog_insert(session, changed))) {
#ifdef LOG_DIAG
            /* skip space entry page, because we always record log for entry page even it's nologging */
            if (ctrl->page_id.page > SPACE_ENTRY_PAGE) {
                knl_panic_log(SPC_IS_LOGGING_BY_PAGEID(session, ctrl->page_id),
                              "the space is not logging table space, panic info: page %u-%u type %u",
                              ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);
            }
#endif
            /* there is some other log entry behind RD_ENTER_PAGE, it means the page changed */
            if (ctrl->is_resident && ctrl->page->type == PAGE_TYPE_TXN) {
                /* because we replay txn page when do log analysis on standby(rbp enabled), we should identify it */
                log_put(session, RD_LEAVE_TXN_PAGE, &changed, sizeof(bool32), LOG_ENTRY_FLAG_NONE);
            } else {
                log_put(session, RD_LEAVE_PAGE, &changed, sizeof(bool32), LOG_ENTRY_FLAG_NONE);
            }
        } else {
            /* nologging table maybe changed but has no redo, so skip it */
            if (SPC_IS_LOGGING_BY_PAGEID(session, ctrl->page_id) && session->rm->logging) {
                knl_panic_log(!changed, "the page is changed, panic info: page %u-%u type %u", ctrl->page_id.file,
                              ctrl->page_id.page, ctrl->page->type);
            }
            /* there is only RD_ENTER_PAGE in group, it means the page not changed, we can clean it */
            buf_clean_log(session);
        }
    } else {
        knl_panic_log(!changed, "the page is changed, panic info: page %u-%u type %u", ctrl->page_id.file,
                      ctrl->page_id.page, ctrl->page->type);
    }
}

/**
 * This fucnction is used before repair page using backup
 * If page id is not supported or page is not corrupted on disk, we do not repair
 */
status_t buf_validate_corrupted_page(knl_session_t *session, knl_validate_t *param)
{
    page_id_t page_id = param->page_id;

    if (!abr_verify_pageid(session, page_id)) {
        return OG_ERROR;
    }

    if (session->kernel->db.status == DB_STATUS_OPEN) {
        /* If read page successfully, page is not corrupted */
        if (buf_read_page(session, page_id, LATCH_MODE_S, ENTER_PAGE_NORMAL) == OG_SUCCESS) {
            buf_leave_page(session, OG_FALSE);
            return OG_SUCCESS;
        }
    }

    /**
     * When database status is open, we need check disk page again.
     * Because CRC mode if is FULL, disk page may not be corrupted. We can not repair it
     */
    if (!abr_precheck_corrupted_page(session, page_id)) {
        OG_THROW_ERROR(ERR_PAGE_CORRUPTED, page_id.file, page_id.page);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

bool32 buf_check_loaded_page_checksum(knl_session_t *session, buf_ctrl_t *ctrl, latch_mode_t mode, uint8 options)
{
    if (g_cks_level != CKS_FULL) {
        return OG_TRUE;
    }

    if (!buf_changed_verifiable(session, ctrl, mode, options)) {
        return OG_TRUE;
    }

    return buf_verify_checksum(session, ctrl->page, ctrl->page_id);
}

static inline status_t buf_try_read_rbp_page(knl_session_t *session, buf_ctrl_t *ctrl)
{
    if (ctrl->rbp_ctrl->page_status == RBP_PAGE_NOREAD) {
        ctrl->page->lsn = OG_INVALID_LSN; // page is not loaded, set lsn to 0
        ctrl->rbp_ctrl->page_status = RBP_PAGE_NONE;
        ctrl->rbp_ctrl->guard_lsn = 0;
    }

    if (session_need_read_rbp(session)) {
        return buf_check_page_version(session, ctrl); // if local page is old, read page from rbp
    } else {
        RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] buf_try_read_rbp_page skip_check page %u-%u sid=%u log_aly=%u rbp_bg=%u "
                          "page_status=%u page_lsn=%llu",
                          ctrl->page_id.file, ctrl->page_id.page, session->id, (uint32)SESSION_IS_LOG_ANALYZE(session),
                          (uint32)SESSION_IS_RBP_BG(session), (uint32)ctrl->rbp_ctrl->page_status,
                          (uint64)ctrl->page->lsn);
    }
    return OG_SUCCESS;
}

static inline void buf_read_compress_update_no_read(knl_session_t *session, buf_ctrl_t *head_ctrl)
{
    for (int32 i = PAGE_GROUP_COUNT - 1; i >= 0; i--) {
        head_ctrl->compress_group[i]->page->type = PAGE_TYPE_FREE_PAGE;  // to avoid delayed read to member page
                                                                         // that does't hold x lock, but is set to
                                                                         // loaded and not formated.
        CM_MFENCE;
        head_ctrl->compress_group[i]->load_status = BUF_IS_LOADED;
        if (SECUREC_UNLIKELY(KNL_RBP_ENABLE(session->kernel))) {
            head_ctrl->compress_group[i]->rbp_ctrl->page_status = RBP_PAGE_NOREAD;
            head_ctrl->compress_group[i]->rbp_ctrl->guard_lsn = 0;
        }
    }
}

static status_t buf_read_compress(knl_session_t *session, buf_ctrl_t *ctrl, page_id_t page_id, latch_mode_t mode,
                                  uint8 options)
{
    if (ctrl->load_status == (uint8)BUF_NEED_LOAD) {
        if (options & ENTER_PAGE_NO_READ) {
            knl_panic_log(PAGE_IS_COMPRESS_HEAD(ctrl->page_id), "buf_read_compress er: non head");
            buf_read_compress_update_no_read(session, ctrl);
            return OG_SUCCESS;
        }

        if (buf_load_group(session, ctrl) != OG_SUCCESS) {
            return OG_ERROR;
        }
    } else {
        if (!buf_check_loaded_page_checksum(session, ctrl, mode, options)) {
            OG_THROW_ERROR(ERR_PAGE_CORRUPTED, ctrl->page_id.file, ctrl->page_id.page);
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

static status_t buf_read_normal(knl_session_t *session, buf_ctrl_t *ctrl, page_id_t page_id, latch_mode_t mode,
                                uint8 options)
{
    if (ctrl->load_status == (uint8)BUF_NEED_LOAD) {
        if (options & ENTER_PAGE_NO_READ) {
            ctrl->load_status = (uint8)BUF_IS_LOADED;
            if (SECUREC_UNLIKELY(KNL_RBP_ENABLE(session->kernel))) {
                ctrl->rbp_ctrl->page_status = RBP_PAGE_NOREAD;
                ctrl->rbp_ctrl->guard_lsn = 0;
            }
            return OG_SUCCESS;
        }

        if (buf_load_page(session, ctrl, page_id) != OG_SUCCESS) {
            return OG_ERROR;
        }
    } else {
        if (!buf_check_loaded_page_checksum(session, ctrl, mode, options)) {
            OG_THROW_ERROR(ERR_PAGE_CORRUPTED, ctrl->page_id.file, ctrl->page_id.page);
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

status_t buf_read_page(knl_session_t *session, page_id_t page_id, latch_mode_t mode, uint8 options)
{
    buf_ctrl_t *ctrl = NULL;
    knl_buf_wait_t temp_stat;
    status_t status;

    if (SECUREC_UNLIKELY(IS_INVALID_PAGID(page_id))) {
        OG_LOG_RUN_ERR("[BUFFER] invalid page_id %u-%u", (uint32)page_id.file, (uint32)page_id.page);
        CM_ASSERT(0);
        OG_THROW_ERROR(ERR_INVALID_PAGE_ID, "");
        return OG_ERROR;
    }

    /*
     * Diagnostic for the redo reorder design: while a reorderable group is being
     * replayed, record any page that is entered without being declared by the
     * group's enter-page set.  No-op unless _RCY_CHECK_GROUP_PAGES is enabled.
     */
    if (SECUREC_UNLIKELY(session->rcy_group_guard != NULL)) {
        rcy_group_guard_check_page(session, page_id);
    }
    /* page level parallel replay: a fragment may only enter the page it owns */
    if (SECUREC_UNLIKELY(session->rcy_pp_guard_active != 0)) {
        rcy_pp_guard_check_page(session, page_id);
    }

    if (DB_IS_CLUSTER(session)) {
        buf_read_assist_t ra;
        dtc_read_init(&ra, page_id, mode, options, OG_INVALID_ID64, DTC_BUF_READ_ONE);
        return dtc_read_page(session, &ra);
    }

    stats_buf_init(session, &temp_stat);

    ctrl = page_compress(session, page_id) ? buf_alloc_compress(session, page_id, mode, options)
                                           : buf_alloc_ctrl(session, page_id, mode, options, OG_FALSE);
    if (SECUREC_UNLIKELY(ctrl == NULL)) {
        knl_panic_log(options & ENTER_PAGE_TRY, "options is invalid, panic info: page %u-%u type %u",
                      ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);
        session->curr_page = NULL;
        session->curr_page_ctrl = NULL;
        return OG_SUCCESS;
    }

    BUF_UNPROTECT_PAGE(ctrl->page);
    status = page_compress(session, page_id) ? buf_read_compress(session, ctrl, page_id, mode, options)
                                             : buf_read_normal(session, ctrl, page_id, mode, options);
    if (status != OG_SUCCESS) {
        buf_unlatch(session, ctrl, OG_TRUE);
        return OG_ERROR;
    }

    knl_panic_log(IS_SAME_PAGID(page_id, ctrl->page_id),
                  "page_id and ctrl's page_id are not same, panic info: page %u-%u ctrl page %u-%u type %u",
                  page_id.file, page_id.page, ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);

    if (SECUREC_UNLIKELY(KNL_RBP_ENABLE(session->kernel)) &&
        buf_try_read_rbp_page(session, ctrl) != OG_SUCCESS) {
        buf_unlatch(session, ctrl, OG_TRUE);
        return OG_ERROR;
    }

    session->curr_page = (char *)ctrl->page;
    session->curr_page_ctrl = ctrl;
    session->stat->buffer_gets++;

    if (SECUREC_UNLIKELY(ctrl->page->type == PAGE_TYPE_UNDO)) {
        session->stat->undo_buf_reads++;
    }

#ifdef __PROTECT_BUF__
    if (mode != LATCH_MODE_X && !ctrl->is_readonly) {
        BUF_PROTECT_PAGE(ctrl->page);
    }
#endif

    stats_buf_record(session, &temp_stat, ctrl);
    buf_push_page(session, ctrl, mode);
    buf_log_enter_page(session, ctrl, mode, options);

    return OG_SUCCESS;
}

static status_t buf_read_prefetch_compress(knl_session_t *session, buf_ctrl_t *ctrl, page_id_t page_id,
                                           latch_mode_t mode, uint8 options)
{
    return buf_read_compress(session, ctrl, page_id, mode, options);
}

status_t buf_read_prefetch_normal(knl_session_t *session, buf_ctrl_t *ctrl, page_id_t page_id, latch_mode_t mode,
                                  uint8 options)
{
    datafile_t *df = DATAFILE_GET(session, page_id.file);
    space_t *space = SPACE_GET(session, df->space_id);
    uint32 start_id = spc_first_extent_id(session, space, page_id);
    page_id_t first = page_id;
    uint32 load_count;
    uint32 prefetch_num = MIN(space->ctrl->extent_size, BUF_MAX_PREFETCH_NUM);

    if (page_id.page >= start_id) {
        first.page = page_id.page - ((page_id.page - start_id) % prefetch_num);
        first.aligned = 0;
        load_count = prefetch_num;
    } else {
        load_count = 1;
    }

    if (ctrl->load_status == (uint8)BUF_NEED_LOAD) {
        if (buf_load_pages(session, ctrl, first, load_count, options) != OG_SUCCESS) {
            return OG_ERROR;
        }
    } else {
        if (!buf_check_loaded_page_checksum(session, ctrl, mode, options)) {
            OG_THROW_ERROR(ERR_PAGE_CORRUPTED, ctrl->page_id.file, ctrl->page_id.page);
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}
status_t buf_read_prefetch_page(knl_session_t *session, page_id_t page_id, latch_mode_t mode, uint8 options)
{
    knl_panic_log(!(options & ENTER_PAGE_NO_READ), "buf_read_prefetch_page er:not no read");
    buf_ctrl_t *ctrl = NULL;
    knl_buf_wait_t temp_stat;
    status_t status;

    if (SECUREC_UNLIKELY(IS_INVALID_PAGID(page_id))) {
        OG_LOG_RUN_ERR("[BUFFER] invalid page_id %u-%u", (uint32)page_id.file, (uint32)page_id.page);
        OG_THROW_ERROR(ERR_INVALID_PAGE_ID, "");
        return OG_ERROR;
    }

    if (SECUREC_UNLIKELY(session->rcy_group_guard != NULL)) {
        rcy_group_guard_check_page(session, page_id);
    }
    /* page level parallel replay: a fragment may only enter the page it owns */
    if (SECUREC_UNLIKELY(session->rcy_pp_guard_active != 0)) {
        rcy_pp_guard_check_page(session, page_id);
    }

    /* RTO = 0, disable prefetch when db is recovery from RBP */
    if (KNL_RECOVERY_WITH_RBP(session->kernel)) {
        return buf_read_page(session, page_id, mode, options);
    }

    if (DB_IS_CLUSTER(session)) {
        buf_read_assist_t ra;
        dtc_read_init(&ra, page_id, mode, options, OG_INVALID_ID64, DTC_BUF_PREFETCH_EXT_NUM);
        return dtc_read_page(session, &ra);
    }

    stats_buf_init(session, &temp_stat);

    if (page_compress(session, page_id)) {
        ctrl = buf_alloc_compress(session, page_id, mode, options);
        knl_panic_log(ctrl != NULL, "ctrl alloc failed, panic info: page %u-%u", page_id.file, page_id.page);
        status = buf_read_prefetch_compress(session, ctrl, page_id, mode, options);
    } else {
        ctrl = buf_alloc_ctrl(session, page_id, mode, options, OG_FALSE);
        knl_panic_log(ctrl != NULL, "ctrl alloc failed, panic info: page %u-%u", page_id.file, page_id.page);
        status = buf_read_prefetch_normal(session, ctrl, page_id, mode, options);
    }

    if (status != OG_SUCCESS) {
        buf_unlatch(session, ctrl, OG_TRUE);
        OG_LOG_RUN_ERR("[BUFFER][%u-%u][buf read prefetch] failed, load_status:%d, mode:%d", ctrl->page_id.file,
                       ctrl->page_id.page, ctrl->load_status, mode);
        return OG_ERROR;
    }

    knl_panic_log(IS_SAME_PAGID(page_id, ctrl->page_id),
                  "page_id and ctrl's page_id are not same, panic info: page %u-%u ctrl page %u-%u type %u",
                  page_id.file, page_id.page, ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);

    session->curr_page = (char *)ctrl->page;
    session->curr_page_ctrl = ctrl;
    session->stat->buffer_gets++;

    if (SECUREC_UNLIKELY(ctrl->page->type == PAGE_TYPE_UNDO)) {
        session->stat->undo_buf_reads++;
    }

    stats_buf_record(session, &temp_stat, ctrl);
    buf_push_page(session, ctrl, mode);
    buf_log_enter_page(session, ctrl, mode, options);

    if (session->kernel->attr.enable_asynch && !session->kernel->attr.enable_dss) {
        if (buf_try_prefetch_next_ext(session, ctrl) != OG_SUCCESS) {
            OG_LOG_DEBUG_WAR("[BUFFER] failed to prefetch next extent file : %u , page: %llu",
                             (uint32)ctrl->page_id.file, (uint64)ctrl->page_id.page);
        }
    }

    return OG_SUCCESS;
}

status_t buf_read_prefetch_num_normal(knl_session_t *session, buf_ctrl_t *ctrl, page_id_t page_id,
                                      uint32 prefetch_number, latch_mode_t mode, uint8 options)
{
    uint32 prefetch_num = prefetch_number;
    datafile_t *df = DATAFILE_GET(session, page_id.file);
    space_t *space = SPACE_GET(session, df->space_id);
    uint32 hwm = space->head->hwms[df->file_no];  // do not need SPACE_HEAD_RESIDENT

    if (prefetch_num > BUF_MAX_PREFETCH_NUM) {
        prefetch_num = BUF_MAX_PREFETCH_NUM;
    }

    /* the page no is less than hwm forever */
    if (page_id.page + prefetch_num > hwm) {
        prefetch_num = hwm - page_id.page;
    }

    if (ctrl->load_status == (uint8)BUF_NEED_LOAD) {
        if (buf_load_pages(session, ctrl, page_id, prefetch_num, options) != OG_SUCCESS) {
            return OG_ERROR;
        }
    } else {
        if (!buf_check_loaded_page_checksum(session, ctrl, mode, options)) {
            OG_THROW_ERROR(ERR_PAGE_CORRUPTED, ctrl->page_id.file, ctrl->page_id.page);
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

status_t buf_read_prefetch_page_num(knl_session_t *session, page_id_t page_id, uint32 prefetch_num, latch_mode_t mode,
                                    uint8 options)
{
    buf_ctrl_t *ctrl = NULL;
    knl_buf_wait_t temp_stat;

    if (SECUREC_UNLIKELY(IS_INVALID_PAGID(page_id))) {
        OG_LOG_RUN_ERR("[BUFFER] invalid page_id %u-%u", (uint32)page_id.file, (uint32)page_id.page);
        OG_THROW_ERROR(ERR_INVALID_PAGE_ID, "");
        return OG_ERROR;
    }

    if (SECUREC_UNLIKELY(session->rcy_group_guard != NULL)) {
        rcy_group_guard_check_page(session, page_id);
    }
    /* page level parallel replay: a fragment may only enter the page it owns */
    if (SECUREC_UNLIKELY(session->rcy_pp_guard_active != 0)) {
        rcy_pp_guard_check_page(session, page_id);
    }

    /* RTO = 0, disable prefetch when db is recovery from RBP */
    if (KNL_RECOVERY_WITH_RBP(session->kernel)) {
        return buf_read_page(session, page_id, mode, options);
    }

    if (DB_IS_CLUSTER(session)) {
        buf_read_assist_t ra;
        // prefetch_num less than BUF_MAX_PREFETCH_NUM(128)
        dtc_read_init(&ra, page_id, mode, options, OG_INVALID_ID64, (uint16)prefetch_num);
        return dtc_read_page(session, &ra);
    }

    stats_buf_init(session, &temp_stat);

    ctrl = buf_alloc_ctrl(session, page_id, mode, options, OG_FALSE);
    knl_panic_log(ctrl != NULL, "ctrl alloc failed, panic info: page %u-%u", page_id.file, page_id.page);

    if (ctrl->load_status == (uint8)BUF_NEED_LOAD) {
        if (!buf_read_prefetch_num_normal(session, ctrl, page_id, prefetch_num, mode, options)) {
            buf_unlatch(session, ctrl, OG_TRUE);
            return OG_ERROR;
        }
    } else {
        if (!buf_check_loaded_page_checksum(session, ctrl, mode, options)) {
            OG_THROW_ERROR(ERR_PAGE_CORRUPTED, ctrl->page_id.file, ctrl->page_id.page);
            buf_unlatch(session, ctrl, OG_TRUE);
            return OG_ERROR;
        }
    }

    knl_panic_log(IS_SAME_PAGID(page_id, ctrl->page_id),
                  "page_id and ctrl's page_id are not same, panic info: page %u-%u ctrl_page %u-%u type %u",
                  page_id.file, page_id.page, ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);

    session->curr_page = (char *)ctrl->page;
    session->curr_page_ctrl = ctrl;
    session->stat->buffer_gets++;

    if (SECUREC_UNLIKELY(ctrl->page->type == PAGE_TYPE_UNDO)) {
        session->stat->undo_buf_reads++;
    }

    stats_buf_record(session, &temp_stat, ctrl);
    buf_push_page(session, ctrl, mode);
    buf_log_enter_page(session, ctrl, mode, options);

    return OG_SUCCESS;
}

/*
 * log_set_page_lsn is the last time modify for page when db is open,
 * but it's not the list time modify when db rcy,need checksum again when redo change page
 */
void buf_calc_checksum(knl_session_t *session, buf_ctrl_t *ctrl)
{
    // checksum is invalid if page has changed
    knl_panic_log(PAGE_SIZE(*ctrl->page) != 0, "the page size is abnormal, panic info: page %u-%u type %u size %u",
                  ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type, PAGE_SIZE(*ctrl->page));
    PAGE_CHECKSUM(ctrl->page, PAGE_SIZE(*ctrl->page)) = OG_INVALID_CHECKSUM;

    if (!DB_IS_CHECKSUM_FULL(session)) {
        return;
    }

    page_calc_checksum(ctrl->page, PAGE_SIZE(*ctrl->page));
}

/*
 * Switch-on GBP store-fence handling on page leave.  Outlined so the hot
 * switch-off path of buf_leave_page carries no sigsetjmp or guard scopes.
 */
static __attribute__((noinline)) void dtc_gbp_sf_leave_page_store(knl_session_t *session, buf_ctrl_t *ctrl)
{
    remote_page_info_t *shmem_page_meta = ctrl->shmem_page_meta;
    uint32 leave_home = dtc_gbp_sf_addr_home(shmem_page_meta);
    bool32 leave_guarded = (bool32)(leave_home < DTC_UB_POOL_NODES &&
        leave_home != (uint32)DCS_SELF_INSTID(session));
    uint64 leave_lock_ptr = 0;
    bool32 leave_fault = OG_FALSE;

    if (leave_home < DTC_UB_POOL_NODES && dtc_gbp_sf_is_down(leave_home)) {
        (void)dtc_gbp_sf_detach_ctrl(session, ctrl, leave_home, "leave page");
        if (session->page_stack.depth > 0) {
            session->page_stack.gbp_lock_modes[session->page_stack.depth - 1] = DRC_LOCK_NULL;
        }
        return;
    }
    {
        cm_ub_guard_frame_t *guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (leave_guarded) {
            guard = cm_ub_guard_enter(CM_UB_OBJ_LO(shmem_page_meta),
                CM_UB_OBJ_HI(shmem_page_meta, sizeof(remote_page_info_t)));
            if (guard == NULL) {
                leave_fault = OG_TRUE;
            } else if (sigsetjmp(guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                guard = NULL;
                leave_fault = OG_TRUE;
            }
        }
        if (!leave_fault) {
            leave_lock_ptr = shmem_page_meta->lock_ptr;
        }
    }
    if (!leave_fault) {
        cm_ub_guard_frame_t *lock_guard __attribute__((cleanup(cm_ub_guard_cleanup))) = NULL;
        if (leave_guarded) {
            lock_guard = cm_ub_guard_enter(CM_UB_OBJ_LO((const void *)(uintptr_t)leave_lock_ptr),
                CM_UB_OBJ_HI((const void *)(uintptr_t)leave_lock_ptr, UB_RW_LOCK_SIZE));
            if (lock_guard == NULL) {
                leave_fault = OG_TRUE;
            } else if (sigsetjmp(lock_guard->jb, 1) != 0) {
                cm_ub_guard_leave();
                lock_guard = NULL;
                leave_fault = OG_TRUE;
            }
        }
        if (!leave_fault && !ctrl->gbp_store_pending) {
            drc_gbp_begin_page_store(session, leave_lock_ptr);
            /* Tag the fence owner; later leavers just add their
             * changes and must not publish/clear this fence. */
            ctrl->gbp_dml_base_lsn = ctrl->page->lsn;
            ctrl->gbp_store_owner_sid = (uint16)session->id;
            ctrl->gbp_store_pending = 1;
        } else if (!leave_fault) {
            ub_rw_lock_set_readonly((ub_rw_lock_t *)(uintptr_t)leave_lock_ptr, OG_TRUE,
                "leave_reenter_fence");
        }
    }
    if (leave_fault) {
        dtc_gbp_sf_fault_default_fatal(cm_ub_guard_fault_sig());
        dtc_gbp_sf_mark_down(leave_home, "GBP leave-page fence SIGBUS");
        (void)dtc_gbp_sf_detach_ctrl(session, ctrl, leave_home, "leave fence fault");
        if (session->page_stack.depth > 0) {
            session->page_stack.gbp_lock_modes[session->page_stack.depth - 1] = DRC_LOCK_NULL;
        }
    }
}

void buf_leave_page(knl_session_t *session, bool32 changed)
{
    buf_ctrl_t *ctrl = buf_curr_page(session);

    if (SECUREC_UNLIKELY(ctrl == NULL)) {
        buf_pop_page(session);
        return;
    }

    bool32 rc_on = session->kernel->attr.enable_gbp_rc;

    /* if page is allocated without initialized, then page->size_units=0 */
    if (DB_TO_RECOVERY(session) && ctrl->page->size_units != 0) {
        knl_panic_log(CHECK_PAGE_PCN(ctrl->page), "page pcn is abnormal, panic info: page %u-%u type %u",
                      ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);
    }

#ifdef LOG_DIAG
    buf_validate_page(session, ctrl, changed);
#endif
    if (changed && !PAGE_IS_HARD_DAMAGE_ZERO(ctrl->page)) {
        knl_panic_log(PAGE_SIZE(*ctrl->page) != 0, "the page size is abnormal, panic info: page %u-%u type %u size %u",
                      ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type, PAGE_SIZE(*ctrl->page));

        ctrl->page->pcn++;
        PAGE_TAIL(ctrl->page)->pcn++;
        /* page level parallel replay: trace the change for the panic dump */
        if (SECUREC_UNLIKELY(session->rcy_pp_guard_active != 0)) {
            rcy_pp_note_leave(session, (uint32)ctrl->page_id.file, (uint32)ctrl->page_id.page,
                              (uint32)ctrl->page->pcn);
        }

        if (!ctrl->is_dirty) {
            ctrl->is_dirty = 1;
            if (ENABLE_PARA_LOG_FLUSH(session) && ctrl->dirty_redo_lsn == 0) {
                /*
                 * session->curr_lsn is only this session's previous redo.
                 * ckpt_enque_page replaces it with the kernel lsn before the
                 * redo for this atomic op is assigned.
                 */
                ctrl->dirty_redo_lsn = (session->curr_lsn != 0) ? session->curr_lsn : 1;
            }
            knl_panic_log(session->dirty_count < KNL_MAX_ATOMIC_PAGES,
                          "the dirty page count of current session is abnormal, panic info: page %u-%u type %u "
                          "dirty_count %u changed_count %u rbp_dirty_count %u sid %u dtc_type %u",
                          ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type, session->dirty_count,
                          session->changed_count, session->rbp_dirty_count, session->id,
                          (uint32)session->dtc_session_type);
            if (session->dirty_count > 0) {
                session->dirty_pages[session->dirty_count - 1]->ckpt_next = ctrl;
                ctrl->ckpt_prev = session->dirty_pages[session->dirty_count - 1];
            }
            session->dirty_pages[session->dirty_count++] = ctrl;
        }

        if (!ctrl->is_readonly) {
            buf_pin_gbp_changed_page(session, ctrl);
            ctrl->is_readonly = 1;
            session->changed_pages[session->changed_count++] = ctrl;
            /* Replay applies existing redo without a local WAL copy to settle PENDING. */
            if (ENABLE_PARA_LOG_FLUSH(session) && session->atomic_op) {
                para_log_note_page_redo(session, ctrl);
            }
            knl_panic_log(session->changed_count <= KNL_MAX_ATOMIC_PAGES,
                          "the changed page count of current session "
                          "is abnormal, panic info: page %u-%u type %u changed_count %u",
                          ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type, session->changed_count);
            /*
             * Page level parallel replay: remember which group changed this page, so its lsn
             * is later written with that group's lsn.  A page changed here must not see a
             * higher lsn while its group may still visit it again (see rcy_pp_stamp_pending).
             */
            if (SECUREC_UNLIKELY(session->rcy_pp_worker_id != RCY_PP_NO_WORKER)) {
                rcy_pp_note_changed_page(session, ctrl);
            }
        }

        /* GBP shared ctrls have no per-page RBP control; skip them only while
         * the recovery switch is on (OFF keeps the upstream condition). */
        if (SECUREC_UNLIKELY(buf_rbp_should_mark_dirty(session) &&
            (ctrl->rbp_ctrl != NULL || !rc_on))) {
            bool32 was_rbpdirty = ctrl->rbp_ctrl->is_rbpdirty;
            bool32 enqueue_allowed = was_rbpdirty ? OG_FALSE : rbp_ctrl_may_enqueue(session, ctrl);
            bool32 will_enqueue = (bool32)(!was_rbpdirty && enqueue_allowed);

            ctrl->rbp_ctrl->page_status = RBP_PAGE_NONE;
            ctrl->rbp_ctrl->guard_lsn = 0;
            if (will_enqueue) {
                ctrl->rbp_ctrl->is_rbpdirty = OG_TRUE;
                session->rbp_dirty_pages[session->rbp_dirty_count++] = ctrl;
                knl_panic_log(session->rbp_dirty_count <= KNL_MAX_ATOMIC_PAGES,
                              "rbp_dirty_count is abnormal, panic info: page %u-%u type %u rbp_dirty_count %u",
                              ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type, session->rbp_dirty_count);
            }
        }

        if (session->kernel->attr.enable_gbp && ctrl->shmem_page_meta != NULL) {
            if (SECUREC_LIKELY(!rc_on)) {
                /* Switch-off path: the master store fence protocol, unchanged. */
                if (!ctrl->gbp_store_pending) {
                    drc_gbp_begin_page_store(session, ctrl->shmem_page_meta->lock_ptr);
                    ctrl->gbp_store_pending = 1;
                } else {
                    ub_rw_lock_set_readonly((ub_rw_lock_t *)(uintptr_t)ctrl->shmem_page_meta->lock_ptr, OG_TRUE,
                        "leave_reenter_fence");
                }
            } else {
                dtc_gbp_sf_leave_page_store(session, ctrl);
            }
        }

        if (SECUREC_UNLIKELY(DB_NOT_READY(session))) {
            buf_calc_checksum(session, ctrl);
        }

        session->stat->db_block_changes++;
    }

    buf_log_leave_page(session, ctrl, changed);

    /*
     * Scheme B: release GBP lock before local latch (reverse of enter: latch then GBP).
     * Use per-session page_stack gbp_lock_modes so multi-session S locks on shared ctrl
     * do not clear gbp_lock_mode for other holders.
     * Write path re-acquires GBP X lock at commit in log_set_page_lsn.
     */
    if (session->kernel->attr.enable_gbp && ctrl->shmem_page_meta != NULL) {
        uint32 stack_idx = session->page_stack.depth - 1;
        uint8 gbp_lock_mode = session->page_stack.gbp_lock_modes[stack_idx];

        if (gbp_lock_mode != DRC_LOCK_NULL) {
            if (dtc_buf_gbp_should_unlock_on_leave(session, ctrl, stack_idx, (latch_mode_t)gbp_lock_mode)) {
                status_t ret = rc_on ?
                    dtc_buf_gbp_unhold(session, ctrl, (latch_mode_t)gbp_lock_mode) :
                    dtc_buf_gbp_unhold_base(session, ctrl, (latch_mode_t)gbp_lock_mode);
                if (ret != OG_SUCCESS) {
                    OG_LOG_RUN_ERR("[GBP-LEAVE-BUF][%u-%u] failed to unlock shmem page, gbp_lock %d",
                        ctrl->page_id.file, ctrl->page_id.page, gbp_lock_mode);
                } else {
                    // OG_LOG_DEBUG_INF("[GBP-LEAVE-BUF][%u-%u] unlock shmem page, gbp_lock %d, shared_count: %u, "
                    //     "gbp_count: %u", ctrl->page_id.file, ctrl->page_id.page, gbp_lock_mode,
                    //     ctrl->latch.shared_count, ctrl->gbp_lock_local.s_ref);
                }
            } else {
                OG_LOG_DEBUG_INF("[GBP-LEAVE-BUF][%u-%u]skip gbp unlock on X reenter, gbp_lock %d, depth: %u",
                    ctrl->page_id.file, ctrl->page_id.page, gbp_lock_mode, stack_idx);
            }
            session->page_stack.gbp_lock_modes[stack_idx] = DRC_LOCK_NULL;
        }
    }
    /*
     * Parallel LSN is assigned once in para_log_write, after every page in this
     * atomic op has been modified and before is_readonly is cleared. Assigning it
     * on the first leave lets a later page in the same group keep that early LSN
     * while another session modifies the page and seals a higher LSN in between.
     * Replay is global curr_lsn order and then skips curr_lsn <= page->lsn, so the
     * later modification is never applied.
     */
    buf_unlatch(session, ctrl, OG_TRUE);
    buf_pop_page(session);
}

void buf_unreside(knl_session_t *session, buf_ctrl_t *ctrl)
{
    buf_set_t *set = &session->kernel->buf_ctx.buf_set[ctrl->buf_pool_id];
    buf_bucket_t *bucket = BUF_GET_BUCKET(set, ctrl->bucket_id);

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    if (ctrl->is_resident) {
        ctrl->is_resident = 0;
    }
    cm_spin_unlock(&bucket->lock);
}

void buf_unreside_page(knl_session_t *session, page_id_t page_id)
{
    buf_ctrl_t *ctrl = NULL;

    if (IS_INVALID_PAGID(page_id)) {
        return;
    }

    if (buf_read_page(session, page_id, LATCH_MODE_S, ENTER_PAGE_RESIDENT) != OG_SUCCESS) {
        return;
    }
    ctrl = session->curr_page_ctrl;
    buf_leave_page(session, OG_FALSE);
    buf_unreside(session, ctrl);
}

/*
 * for temp page in buf_enter_temp_page
 * 1) we don't record redo log
 * 2) we don't read page
 */
void buf_enter_temp_page(knl_session_t *session, page_id_t page_id, latch_mode_t mode, uint8 options)
{
    buf_ctrl_t *ctrl = NULL;

    if (SECUREC_UNLIKELY(page_id.page == OG_INVALID_ID32)) {
        knl_panic_log(0, "page number is invalid, panic info: page %u-%u", page_id.file, page_id.page);
    }

    knl_panic(DB_NOT_READY(session) ||
              DATAFILE_GET(session, page_id.file)->space_id == dtc_my_ctrl(session)->swap_space);

    ctrl = buf_alloc_ctrl(session, page_id, mode, options, OG_FALSE);
    knl_panic_log(ctrl != NULL, "ctrl alloc failed, panic info: page %u-%u", page_id.file, page_id.page);

    if (ctrl->load_status != (uint8)BUF_IS_LOADED) {
        ctrl->load_status = (uint8)BUF_IS_LOADED;
    }

    session->curr_page = (char *)ctrl->page;
    session->curr_page_ctrl = ctrl;

    buf_push_page(session, ctrl, mode);

#ifdef __PROTECT_BUF__
    if (mode == LATCH_MODE_X) {
        BUF_UNPROTECT_PAGE(ctrl->page);
    }
#endif
}

/*
 * for temp page in buf_leave_temp_page
 * 1) we don't record redo log
 */
void buf_leave_temp_page(knl_session_t *session)
{
    buf_ctrl_t *ctrl = buf_curr_page(session);
    if (ctrl == NULL) {
        buf_pop_page(session);
        return;
    }

    knl_panic(DB_NOT_READY(session) ||
              DATAFILE_GET(session, ctrl->page_id.file)->space_id == dtc_my_ctrl(session)->swap_space);
    BUF_PROTECT_PAGE(ctrl->page);

    buf_unlatch(session, ctrl, OG_TRUE);
    buf_pop_page(session);
}

status_t buf_claim_shmem_ctrl2hot(knl_session_t *session, page_id_t page_id, uint64 req_version)
{
    buf_bucket_t *bucket = buf_find_bucket_in_remote_ctx(session, page_id, DRC_GBP_BUF_CTX);
    buf_ctrl_t *ctrl = NULL;

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    ctrl = buf_find_from_bucket(bucket, page_id);
    if (ctrl == NULL) {
        cm_spin_unlock(&bucket->lock);
        OG_LOG_DEBUG_ERR("[buffer][%u-%u][buf_claim_shmem_ctrl2hot]: not found in memory", page_id.file, page_id.page);
        return OG_ERROR;
    }
    cm_spin_unlock(&bucket->lock);

    OG_LOG_DEBUG_INF("[buffer][%u-%u][buf_claim_shmem_ctrl2hot]: 5-1.ctrl_dirty=%u, ctrl_remote_dirty=%u,"
                    " ctrl_readonly=%u, in ckpt=%u, ctrl_lock_mode=%u, edp=%d",
                    ctrl->page_id.file, ctrl->page_id.page, ctrl->is_dirty, ctrl->is_remote_dirty, ctrl->is_readonly,
                    ctrl->in_ckpt, ctrl->lock_mode, ctrl->is_edp);

    ctrl->load_status = BUF_IS_LOADED;
    ctrl->lock_mode = DRC_LOCK_EXCLUSIVE;
    ctrl->is_hot = OG_TRUE;

    buf_unlatch_w_bucket(session, ctrl, bucket, OG_TRUE);

    return OG_SUCCESS;
}

status_t buf_invalidate_page_with_version(knl_session_t *session, page_id_t page_id, uint64 req_version)
{
    buf_ctrl_t *ctrl = buf_try_latchx_page(session, page_id, OG_TRUE, OG_FALSE);
    if (ctrl == NULL) {
        OG_LOG_DEBUG_WAR("[buffer][%u-%u][buf_invalidate_page]: not found in memory", page_id.file, page_id.page);
        return OG_SUCCESS;
    }

    OG_LOG_DEBUG_INF("[buffer][%u-%u][buf_invalidate_page]: ctrl_dirty=%u, ctrl_remote_dirty=%u, ctrl_readonly=%u, "
                     "in ckpt=%u, ctrl_lock_mode=%u, edp=%d",
                     ctrl->page_id.file, ctrl->page_id.page, ctrl->is_dirty, ctrl->is_remote_dirty, ctrl->is_readonly,
                     ctrl->in_ckpt, ctrl->lock_mode, ctrl->is_edp);

    SYNC_POINT_GLOBAL_START(OGRAC_DCS_INVALID_REQ_OTHER_ABORT, (int32 *)session, 0);
    SYNC_POINT_GLOBAL_END;
    if (DRC_STOP_DCS_IO_FOR_REFORMING(req_version, session, page_id)) {
        OG_LOG_RUN_ERR("[buffer][%u-%u][reforming, buf_invalidate_page failed]: ctrl_dirty=%u, ctrl_remote_dirty=%u, "
                       "ctrl_readonly=%u, in ckpt=%u, ctrl_lock_mode=%u, edp=%d",
                       ctrl->page_id.file, ctrl->page_id.page, ctrl->is_dirty, ctrl->is_remote_dirty, ctrl->is_readonly,
                       ctrl->in_ckpt, ctrl->lock_mode, ctrl->is_edp);
        buf_unlatch_page(session, ctrl);
        return OG_ERROR;
    }

    if (!DCS_BUF_CTRL_NOT_OWNER(session, ctrl)) {
        OG_LOG_RUN_ERR("[buffer][%u-%u][buf_invalidate_page failed]: is owner ctrl_lock_mode=%u", ctrl->page_id.file,
                       ctrl->page_id.page, ctrl->lock_mode);
        buf_unlatch_page(session, ctrl);
        return OG_ERROR;
    }

    rbp_on_page_owner_migrate_or_invalidate(session, ctrl);

    // If multiple S-readings come later, BUF_LOAD_FAILED can ensure only one invokes DCS page request.
    ctrl->load_status = BUF_LOAD_FAILED;
    ctrl->lock_mode = DRC_LOCK_NULL;

    buf_unlatch_page(session, ctrl);
    return OG_SUCCESS;
}

status_t buf_invalidate_page(knl_session_t *session, page_id_t page_id)
{
    buf_ctrl_t *ctrl = buf_try_latchx_page(session, page_id, OG_TRUE, OG_FALSE);
    if (ctrl == NULL) {
        OG_LOG_DEBUG_WAR("[buffer][%u-%u][buf_invalidate_page]: not found in memory", page_id.file, page_id.page);
        return OG_SUCCESS;
    }

    OG_LOG_DEBUG_INF(
        "[buffer][%u-%u][buf_invalidate_page]: ctrl_dirty=%u, ctrl_remote_dirty=%u, ctrl_readonly=%u, in ckpt=%u, ctrl_lock_mode=%u, edp=%d",
        ctrl->page_id.file, ctrl->page_id.page, ctrl->is_dirty, ctrl->is_remote_dirty, ctrl->is_readonly, ctrl->in_ckpt,
        ctrl->lock_mode, ctrl->is_edp);

    knl_panic(DCS_BUF_CTRL_NOT_OWNER(session, ctrl));

    rbp_on_page_owner_migrate_or_invalidate(session, ctrl);

    // If multiple S-readings come later, BUF_LOAD_FAILED can ensure only one invokes DCS page request.
    ctrl->load_status = BUF_LOAD_FAILED;
    ctrl->lock_mode = DRC_LOCK_NULL;

    buf_unlatch_page(session, ctrl);
    return OG_SUCCESS;
}

status_t buf_invalidate_page_owner(knl_session_t *session, page_id_t page_id, uint64 req_version)
{
    buf_bucket_t *bucket = buf_find_bucket(session, page_id);
    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    buf_ctrl_t *ctrl = buf_find_from_bucket(bucket, page_id);
    if (!ctrl) {
        cm_spin_unlock(&bucket->lock);
        OG_LOG_DEBUG_INF("[buffer][%u-%u][buf_invalidate_page_owner]: fast check, not found in memory", page_id.file,
                         page_id.page);
        return OG_SUCCESS;
    }
    if (!BUF_CAN_EVICT(ctrl)) {
        cm_spin_unlock(&bucket->lock);
        OG_LOG_DEBUG_INF(
            "[buffer][%u-%u][buf_invalidate_page_owner]: fast check, not recyclable and return, ctrl_dirty=%u, ctrl_remote_dirty=%u, ctrl_readonly=%u, in ckpt=%u, ctrl_lock_mode=%u, edp=%d",
            ctrl->page_id.file, ctrl->page_id.page, ctrl->is_dirty, ctrl->is_remote_dirty, ctrl->is_readonly,
            ctrl->in_ckpt, ctrl->lock_mode, ctrl->is_edp);
        return OG_ERROR;
    }
    cm_spin_unlock(&bucket->lock);

    ctrl = buf_try_latchx_page(session, page_id, OG_TRUE, OG_FALSE);
    if (ctrl == NULL) {
        OG_LOG_DEBUG_INF("[buffer][%u-%u][buf_invalidate_page_owner]: not found in memory", page_id.file, page_id.page);
        return OG_SUCCESS;
    }

    OG_LOG_DEBUG_INF(
        "[buffer][%u-%u][buf_invalidate_page_owner]: ctrl_dirty=%u, ctrl_remote_dirty=%u, ctrl_readonly=%u, in ckpt=%u, ctrl_lock_mode=%u, edp=%d",
        ctrl->page_id.file, ctrl->page_id.page, ctrl->is_dirty, ctrl->is_remote_dirty, ctrl->is_readonly, ctrl->in_ckpt,
        ctrl->lock_mode, ctrl->is_edp);

    if (ctrl->lock_mode == DRC_LOCK_NULL) {
        buf_unlatch_page(session, ctrl);
        OG_LOG_DEBUG_INF(
            "[buffer][%u-%u][buf_invalidate_page_owner]: already invalidated, ctrl_dirty=%u, ctrl_remote_dirty=%u, ctrl_readonly=%u, in ckpt=%u, ctrl_lock_mode=%u, edp=%d",
            ctrl->page_id.file, ctrl->page_id.page, ctrl->is_dirty, ctrl->is_remote_dirty, ctrl->is_readonly,
            ctrl->in_ckpt, ctrl->lock_mode, ctrl->is_edp);
        return OG_SUCCESS;
    }

    if (!BUF_IN_USE_IS_RECYCLABLE(ctrl) || ctrl->is_resident || (cm_atomic32_get(&ctrl->ref_num) != 1)) {
        buf_unlatch_page(session, ctrl);
        OG_LOG_RUN_ERR(
            "[buffer][%u-%u][buf_invalidate_page_owner]: not recyclable and return, ctrl_dirty=%u, ctrl_remote_dirty=%u, ctrl_readonly=%u, in ckpt=%u, ctrl_lock_mode=%u, edp=%d",
            ctrl->page_id.file, ctrl->page_id.page, ctrl->is_dirty, ctrl->is_remote_dirty, ctrl->is_readonly,
            ctrl->in_ckpt, ctrl->lock_mode, ctrl->is_edp);
        return OG_ERROR;
    }

    if (DRC_STOP_DCS_IO_FOR_REFORMING(req_version, session, ctrl->page_id)) {
        OG_LOG_RUN_ERR(
            "[buffer][%u-%u][reforming, buf_invalidate_page page failed]: ctrl_dirty=%u, ctrl_remote_dirty=%u, "
            "ctrl_readonly=%u, in ckpt=%u, ctrl_lock_mode=%u, edp=%d",
            ctrl->page_id.file, ctrl->page_id.page, ctrl->is_dirty, ctrl->is_remote_dirty, ctrl->is_readonly,
            ctrl->in_ckpt, ctrl->lock_mode, ctrl->is_edp);
        buf_unlatch_page(session, ctrl);
        return OG_ERROR;
    }

    if (!DCS_BUF_CTRL_IS_OWNER(session, ctrl)) {
        OG_LOG_RUN_ERR("[buffer][%u-%u][buf_invalidate_page failed]: is not owner ctrl_lock_mode=%u",
                       ctrl->page_id.file, ctrl->page_id.page, ctrl->lock_mode);
        buf_unlatch_page(session, ctrl);
        return OG_ERROR;
    }

    rbp_on_page_owner_migrate_or_invalidate(session, ctrl);

    ctrl->load_status = BUF_LOAD_FAILED;
    ctrl->lock_mode = DRC_LOCK_NULL;
    buf_unlatch_page(session, ctrl);

    OG_LOG_DEBUG_INF(
        "[buffer][%u-%u][buf_invalidate_page_owner]: invalidate page owner, ctrl_dirty=%u, ctrl_remote_dirty=%u, ctrl_readonly=%u, in ckpt=%u, ctrl_lock_mode=%u, edp=%d, page type=%d",
        ctrl->page_id.file, ctrl->page_id.page, ctrl->is_dirty, ctrl->is_remote_dirty, ctrl->is_readonly, ctrl->in_ckpt,
        ctrl->lock_mode, ctrl->is_edp, ctrl->page->type);
    return OG_SUCCESS;
}

bool32 buf_clean_edp(knl_session_t *session, edp_page_info_t page)
{
    bool32 latched;
    page_id_t page_id = page.page;
    buf_ctrl_t *ctrl = buf_try_latch_ckpt_page(session, page_id, &latched);
    if (ctrl == NULL) {
        OG_LOG_DEBUG_WAR("[buffer][%u-%u][buf clean edp]: not found in memory", page_id.file, page_id.page);
        return OG_TRUE;
    }

    if (!latched) {
        buf_dec_ref(session, ctrl);
        OG_LOG_DEBUG_WAR("[buffer][%u-%u][buf clean edp]: can't latch page, will retry later", page_id.file,
                         page_id.page);
        return OG_FALSE;
    }
    OG_LOG_DEBUG_INF("[buffer][%u-%u][clean buf edp]: ctrl_dirty=%u, ctrl_remote_dirty=%u, ctrl_readonly=%u, in "
                     "ckpt=%u, ctrl_lock_mode=%u, edp=%d, ack lsn=%llu",
                     ctrl->page_id.file, ctrl->page_id.page, ctrl->is_dirty, ctrl->is_remote_dirty, ctrl->is_readonly,
                     ctrl->in_ckpt, ctrl->lock_mode, ctrl->is_edp, page.lsn);

    if (ctrl->is_edp == 0) {
        buf_unlatch_page(session, ctrl);
        OG_LOG_DEBUG_WAR(
            "[buffer][%u-%u][clean buf edp]: not edp now, ctrl_dirty=%u, ctrl_remote_dirty=%u, ctrl_readonly=%u, in ckpt=%u, ctrl_lock_mode=%u, edp=%d",
            ctrl->page_id.file, ctrl->page_id.page, ctrl->is_dirty, ctrl->is_remote_dirty, ctrl->is_readonly,
            ctrl->in_ckpt, ctrl->lock_mode, ctrl->is_edp);
        return OG_TRUE;
    }

    if (page.lsn == OG_INVALID_ID64) {
        /* On previous owner node, the ctrl is not in memory which may be a clean shared copy ctrl from remote dirty
          owner node and has been swapped out. You can't juge if local dirty page can be cleared.
        */
        buf_ctrl_t *tmp_ctrl =
            (buf_ctrl_t *)cm_push(session->stack,
                                  sizeof(buf_ctrl_t) + (uint32)(DEFAULT_PAGE_SIZE(session) + OG_MAX_ALIGN_SIZE_4K));
        *tmp_ctrl = *ctrl;
        tmp_ctrl->lock_mode = DRC_LOCK_SHARE;
        tmp_ctrl->is_edp = 0;
        tmp_ctrl->is_dirty = 0;
        tmp_ctrl->page = (page_head_t *)cm_aligned_buf((char *)tmp_ctrl + (uint64)sizeof(buf_ctrl_t));
        TO_PAGID_DATA(tmp_ctrl->page_id, tmp_ctrl->page->id);
        tmp_ctrl->page->lsn = 0;
        /*
         * tmp_ctrl is stack-local and only used to compare the disk image with the local EDP image.
         * Do not use buf_load_page() here: recovery with RBP may replace tmp_ctrl from RBP and enqueue it to CKPT.
         */
        if (buf_load_page_from_disk(session, tmp_ctrl, tmp_ctrl->page_id) != OG_SUCCESS) {
            tmp_ctrl->load_status = (uint8)BUF_LOAD_FAILED;
            knl_panic_log(0, "[DCS]buf clean edp page[%u-%u] (lsn:%lld) load from disk failed", ctrl->page_id.file,
                          ctrl->page_id.page, ctrl->page->lsn);
        }
        OG_LOG_RUN_WAR("[DCS]buf clean edp page[%u-%u] with invalid ack lsn, page lsn (%lld) and disk page(%lld).",
                       ctrl->page_id.file, ctrl->page_id.page, ctrl->page->lsn, tmp_ctrl->page->lsn);
        page.lsn = dtc_get_ctrl_lsn(tmp_ctrl);
        cm_pop(session->stack);
    }

    if (page.lsn >= ctrl->page->lsn) {
        dcs_buf_clean_ctrl_edp(session, ctrl, OG_TRUE);
    } else {
        OG_LOG_DEBUG_WAR(
            "[buffer][%u-%u][clean buf edp]: ignore clean edp, request edp lsn (%llu) is smaller than "
            "page lsn (%llu), ctrl_dirty=%u, ctrl_remote_dirty=%u, ctrl_readonly=%u, in ckpt=%u, ctrl_lock_mode=%u,"
            " edp=%d",
            ctrl->page_id.file, ctrl->page_id.page, page.lsn, ctrl->page->lsn, ctrl->is_dirty, ctrl->is_remote_dirty,
            ctrl->is_readonly, ctrl->in_ckpt, ctrl->lock_mode, ctrl->is_edp);
    }

    buf_unlatch_page(session, ctrl);
    return OG_TRUE;
}

buf_ctrl_t *buf_try_latch_ckpt_page(knl_session_t *session, page_id_t page_id, bool32 *latched)
{
    buf_bucket_t *bucket = buf_find_bucket(session, page_id);
    buf_ctrl_t *ctrl = NULL;

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    ctrl = buf_find_from_bucket(bucket, page_id);
    if (ctrl == NULL) {
        cm_spin_unlock(&bucket->lock);
        *latched = OG_FALSE;
        return NULL;
    }
    (void)cm_atomic32_fetch_inc(&ctrl->ref_num);
    if (ctrl->load_status == (uint8)BUF_NEED_LOAD) {
        cm_spin_unlock(&bucket->lock);
        *latched = OG_FALSE;
        return ctrl;
    }
    cm_spin_unlock(&bucket->lock);

    if (!ckpt_try_latch_ctrl(session, ctrl)) {
        OG_LOG_DEBUG_INF("[CKPT] try latch page find gap [%u-%u]", ctrl->page_id.file, ctrl->page_id.page);
        *latched = OG_FALSE;
        return ctrl;
    }

    *latched = OG_TRUE;
    return ctrl;
}

/* This function is only used to latch a page and modify its memory state, not to modify page content.
   for buf_clean_edp and dcs_ckpt_remote_edp_parepare, will try to use ckpt_try_latch */
buf_ctrl_t *buf_try_latchx_page(knl_session_t *session, page_id_t page_id, bool32 check_io, bool32 notify_urgent)
{
    buf_ctrl_t *ctrl = NULL;
    knl_buf_wait_t temp_stat;
    date_t wait_begin = 0;

    knl_panic(!IS_INVALID_PAGID(page_id));

    stats_buf_init(session, &temp_stat);

    for (;;) {
        ctrl = buf_alloc_ctrl(session, page_id, LATCH_MODE_X, ENTER_PAGE_TRY, OG_FALSE);
        if (ctrl == NULL) {
            return NULL;
        }

        if (ctrl->load_status == (uint8)BUF_NEED_LOAD) {
            ctrl->load_status = (uint8)BUF_LOAD_FAILED;
        }

        knl_panic(IS_SAME_PAGID(page_id, ctrl->page_id));

        if (!check_io) {
            break;
        }

        uint32 times = 0;
        uint32 wait_ticks = 0;
        while (ctrl->is_marked) {
            if (wait_ticks >= CKPT_LATCH_WAIT) {
                break;
            }
            times++;
            if (times > OG_SPIN_COUNT) {
                times = 0;
                cm_spin_sleep();
                wait_ticks++;
                continue;
            }
        }

        if (!ctrl->is_marked) {
            break;
        }

        /* Only exclusive cross-node transfer notifies ckpt, and only after this
         * wait has lasted long enough. Other marked-page waits keep retrying
         * without setting dcs_urgent_flush. */
        if (notify_urgent && DB_IS_CLUSTER(session)) {
            if (wait_begin == 0) {
                wait_begin = KNL_NOW(session);
            } else if ((uint64)(KNL_NOW(session) - wait_begin) >=
                       ((uint64)CKPT_URGENT_WAIT_MS * (uint64)MICROSECS_PER_MILLISEC)) {
                session->kernel->ckpt_ctx.dcs_urgent_flush = OG_TRUE;
            }
        }

        buf_unlatch_page(session, ctrl);
        cm_spin_sleep();
    }

    knl_panic(!check_io || !ctrl->is_marked);
    session->stat->buffer_gets++;
    stats_buf_record(session, &temp_stat, ctrl);

    return ctrl;
}

void buf_unlatch_page(knl_session_t *session, buf_ctrl_t *ctrl)
{
    buf_unlatch(session, ctrl, OG_TRUE);
}

void buf_dec_ref(knl_session_t *session, buf_ctrl_t *ctrl)
{
    buf_set_t *set;
    buf_bucket_t *bucket;
    set = &session->kernel->buf_ctx.buf_set[ctrl->buf_pool_id];
    bucket = BUF_GET_BUCKET(set, ctrl->bucket_id);
    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    knl_panic(cm_atomic32_get(&ctrl->ref_num) > 0);
    (void)cm_atomic32_fetch_add(&ctrl->ref_num, -1);
    cm_spin_unlock(&bucket->lock);
}

void buf_set_force_request(knl_session_t *session, page_id_t page_id)
{
    buf_ctrl_t *ctrl = NULL;
    knl_panic(!IS_INVALID_PAGID(page_id));

    ctrl = buf_alloc_ctrl(session, page_id, LATCH_MODE_S, ENTER_PAGE_NORMAL, OG_FALSE);
    knl_panic_log(ctrl != NULL, "ctrl alloc failed, panic info: page %u-%u", page_id.file, page_id.page);

    ctrl->force_request = 1;
    if (ctrl->load_status == (uint8)BUF_NEED_LOAD) {
        ctrl->load_status = (uint8)BUF_LOAD_FAILED;
    }
    knl_panic(IS_SAME_PAGID(page_id, ctrl->page_id));

    buf_unlatch(session, ctrl, OG_TRUE);
}
