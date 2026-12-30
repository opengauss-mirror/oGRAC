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
#include "knl_log_file.h"
#include "cm_file.h"
#include "knl_context.h"
#include "knl_database.h"
#include "knl_ctrl_restore.h"
#include "dtc_database.h"
#include "knl_parallel_log.h"
#include "srv_instance.h"

extern raw_device_op_t g_raw_device_op;

static status_t log_init_build_file(knl_session_t *session, log_file_ctrl_t *file, bool32 *created, char *buffer)
{
    int32 handle = OG_INVALID_HANDLE;
    status_t status;
    bool32 existing = cm_exist_device(file->type, file->name);
    if (existing) {
        status = cm_open_device(file->name, file->type, knl_io_flag(session), &handle);
        if (status == OG_SUCCESS && cm_device_size(file->type, handle) != file->size) {
            OG_THROW_ERROR(ERR_INVALID_PARAMETER, "BUILD redo file size");
            status = OG_ERROR;
        }
    } else if (file->type == DEV_TYPE_RAW) {
        if (g_raw_device_op.raw_create == NULL || g_raw_device_op.raw_open == NULL) {
            OG_THROW_ERROR(ERR_DEVICE_NOT_SUPPORT);
            return OG_ERROR;
        }
        uint32 flags = O_BINARY | O_SYNC | O_RDWR | O_EXCL | knl_io_flag(session);
        status = g_raw_device_op.raw_create(file->name, flags);
        if (status == OG_SUCCESS) {
            /* Record ownership before open so a failed open cannot leave an untracked object. */
            *created = OG_TRUE;
            status = g_raw_device_op.raw_open(file->name, flags, &handle);
        }
    } else {
        status = cm_create_device(file->name, file->type, knl_io_flag(session), &handle);
        if (status == OG_SUCCESS) {
            *created = OG_TRUE;
        }
    }
    if (status != OG_SUCCESS) {
        if (handle != OG_INVALID_HANDLE) {
            cm_close_device(file->type, &handle);
        }
        return status;
    }
    /* Allocation must not replace zeroing: fallocate can advance written_size. */
    if (!existing && (file->type == DEV_TYPE_FILE ||
        (file->type == DEV_TYPE_RAW && g_raw_device_op.raw_fallocate != NULL))) {
        status = cm_prealloc_device(file->type, handle, 0, file->size);
    }
    for (int64 offset = 0; status == OG_SUCCESS && offset < file->size;) {
        /* The BUILD reader may already have lost the coordinator while this
         * writer is formatting a large file. Let the normal rollback run. */
        if (session->kernel->backup_ctx.bak.failed || session->kernel->backup_ctx.bak.build_stopped ||
            session->canceled || session->killed) {
            OG_THROW_ERROR(ERR_OPERATION_CANCELED);
            status = OG_ERROR;
            break;
        }
        uint32 bytes = (uint32)MIN((int64)OG_XPURPOSE_BUFFER_SIZE, file->size - offset);
        status = cm_write_device(file->type, handle, offset, buffer, bytes);
        offset += bytes;
    }
    if (status == OG_SUCCESS) {
        status = cm_fdatasync_device(file->type, handle);
    }
    cm_close_device(file->type, &handle);
    return status;
}

status_t log_build_files_for_build(knl_session_t *session, log_file_ctrl_t **files, uint32 count, bool32 resume)
{
    if (!para_log_dual_cluster_enabled(session) || !BAK_IS_FULL_BUILDING(&session->kernel->backup_ctx.bak)) {
        OG_THROW_ERROR(ERR_INVALID_PARAMETER, "parallel dual-cluster full BUILD redo initialization");
        return OG_ERROR;
    }
    if (count == 0) {
        return OG_SUCCESS;
    }
    if (files == NULL || cm_dbs_is_enable_dbs()) {
        OG_THROW_ERROR(ERR_INVALID_PARAMETER, "parallel redo file initialization");
        return OG_ERROR;
    }
    uint32 file_count = 0;
    for (uint32 i = 0; i < count; i++) {
        if (files[i] == NULL) {
            continue;
        }
        if ((files[i]->type != DEV_TYPE_FILE && files[i]->type != DEV_TYPE_RAW) || files[i]->size <= 0) {
            OG_THROW_ERROR(ERR_INVALID_PARAMETER, "parallel redo build device");
            return OG_ERROR;
        }
        if (cm_device_type(files[i]->name) != files[i]->type) {
            OG_THROW_ERROR(ERR_INVALID_PARAMETER, "BUILD redo device type");
            return OG_ERROR;
        }
        for (uint32 j = 0; j < i; j++) {
            if (files[j] != NULL && strcmp(files[j]->name, files[i]->name) == 0) {
                OG_THROW_ERROR(ERR_INVALID_PARAMETER, "duplicate redo file path");
                return OG_ERROR;
            }
        }
        if (cm_exist_device(files[i]->type, files[i]->name)) {
            int32 handle = OG_INVALID_HANDLE;
            if (cm_open_device(files[i]->name, files[i]->type, knl_io_flag(session), &handle) != OG_SUCCESS) {
                return OG_ERROR;
            }
            int64 size = cm_device_size(files[i]->type, handle);
            cm_close_device(files[i]->type, &handle);
            if (size != files[i]->size) {
                OG_LOG_RUN_ERR("[BUILD] redo file %s size %lld differs from required size %lld",
                    files[i]->name, size, files[i]->size);
                OG_THROW_ERROR(ERR_INVALID_PARAMETER, "BUILD redo file size");
                return OG_ERROR;
            }
        } else if (resume) {
            OG_THROW_ERROR(ERR_FILE_NOT_EXIST, "BUILD redo log", files[i]->name);
            return OG_ERROR;
        }
        file_count++;
    }
    /* Validate every file before overwriting an existing redo file. */
    if (resume) {
        OG_LOG_RUN_INF("[BUILD] preserve %u initialized redo files for log-stage resume", file_count);
        return OG_SUCCESS;
    }
    if (file_count == 0) {
        return OG_SUCCESS;
    }
    bool32 *created = calloc(count, sizeof(bool32));
    if (created == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY_REACH_LIMIT, (int64)(count * sizeof(bool32)));
        return OG_ERROR;
    }
    aligned_buf_t buffer = {0};
    status_t status = cm_aligned_malloc(OG_XPURPOSE_BUFFER_SIZE, "BUILD redo initialization", &buffer);
    if (status == OG_SUCCESS) {
        knl_securec_check(memset_sp(buffer.aligned_buf, OG_XPURPOSE_BUFFER_SIZE, 0, OG_XPURPOSE_BUFFER_SIZE));
        for (uint32 i = 0; i < count && status == OG_SUCCESS; i++) {
            if (session->kernel->backup_ctx.bak.failed || session->kernel->backup_ctx.bak.build_stopped) {
                OG_THROW_ERROR(ERR_OPERATION_CANCELED);
                status = OG_ERROR;
                break;
            }
            if (files[i] != NULL) {
                status = log_init_build_file(session, files[i], &created[i], buffer.aligned_buf);
            }
        }
        cm_aligned_free(&buffer);
    }
    if (status != OG_SUCCESS) {
        int32 code = 0;
        const char *message = NULL;
        source_location_t loc;
        char saved[OG_MESSAGE_BUFFER_SIZE] = {0};
        cm_get_error(&code, &message, &loc);
        if (code != 0 && message != NULL) {
            knl_securec_check(strncpy_s(saved, sizeof(saved), message, sizeof(saved) - 1));
        }
        /* Roll back only files created by this BUILD attempt. */
        for (uint32 i = 0; i < count; i++) {
            if (created[i] && cm_remove_device(files[i]->type, files[i]->name) != OG_SUCCESS) {
                OG_LOG_RUN_WAR("[REDO FILE INIT] failed to remove incomplete file %s", files[i]->name);
            }
        }
        cm_reset_error();
        if (code != 0) {
            (void)cm_revert_error(code, saved, &loc);
        } else {
            OG_THROW_ERROR(ERR_OPERATION_CANCELED);
        }
    }
    free(created);
    return status;
}

static uint32 log_check_logfile_exist(knl_session_t *session, uint32 hwl, const text_t *log_name,
                                      bool32 *exist)
{
    uint32 i;
    log_file_ctrl_t *ctrl = NULL;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);

    for (i = 0; i < hwl; i++) {
        ctrl = logfile_set->items[i].ctrl;
        if (cm_filename_equal(log_name, ctrl->name)) {
            *exist = OG_TRUE;
            return i;
        }
    }

    *exist = OG_FALSE;
    return 0;
}

static bool32 log_check_filepath_exist(text_t *log_name)
{
    char file_name[OG_FILE_NAME_BUFFER_SIZE] = { 0 };
    char file_path[OG_FILE_NAME_BUFFER_SIZE] = { 0 };

    (void)cm_text2str(log_name, file_name, OG_FILE_NAME_BUFFER_SIZE);
    cm_trim_filename(file_name, OG_FILE_NAME_BUFFER_SIZE, file_path);

    if (!cm_exist_device_dir(cm_device_type(file_path), file_path)) {
        log_name->str[strlen(file_path)] = '\0';
        return OG_FALSE;
    }

    return OG_TRUE;
}


static status_t log_precheck(knl_session_t *session, knl_alterdb_def_t *def)
{
    bool32 is_exist = OG_FALSE;
    int64 min_size;
    knl_device_def_t *dev_def = NULL;
    knl_instance_t *kernel = (knl_instance_t *)session->kernel;
    log_file_ctrl_t *ctrl = NULL;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);

    for (uint32 i = 0; i < logfile_set->logfile_hwm; i++) {
        ctrl = logfile_set->items[i].ctrl;
        if (LOG_IS_DROPPED(ctrl->flg)) {
            continue;
        }
    }

    // log_count <= 256, count <= 256, so sum total value is smaller than max uint32 value
    if (logfile_set->log_count + def->logfile.logfiles.count > OG_MAX_LOG_FILES) {
        OG_THROW_ERROR(ERR_TOO_MANY_OBJECTS, OG_MAX_LOG_FILES, "logfile");
        return OG_ERROR;
    }
    // log_count <= 256, count <= 256, so sum total value is smaller than max uint32 value
    if (dtc_my_ctrl(session)->log_count + def->logfile.logfiles.count > OG_MAX_LOG_FILES * OG_MAX_INSTANCES) {
        OG_THROW_ERROR(ERR_TOO_MANY_OBJECTS, OG_MAX_LOG_FILES, "logfile");
        return OG_ERROR;
    }

    min_size = (int64)LOG_MIN_SIZE(session, kernel);
    for (uint32 i = 0; i < def->logfile.logfiles.count; i++) {
        dev_def = (knl_device_def_t *)cm_galist_get(&def->logfile.logfiles, i);
        if (dev_def->size <= min_size) {
            OG_THROW_ERROR(ERR_LOG_FILE_SIZE_TOO_SMALL, min_size);
            return OG_ERROR;
        }

        if (DB_IS_RAFT_ENABLED(kernel) && dev_def->size != ctrl->size) {
            OG_THROW_ERROR(ERR_LOG_SIZE_NOT_MATCH);
            return OG_ERROR;
        }

        if (dev_def->name.str[dev_def->name.len - 1] == '/' || (dev_def->name.str[dev_def->name.len - 1] == '\\')) {
            OG_THROW_ERROR(ERR_LOG_FILE_NAME_MISS);
            return OG_ERROR;
        }

        (void)log_check_logfile_exist(session, logfile_set->logfile_hwm, &dev_def->name, &is_exist);
        if (is_exist) {
            dev_def->name.str[dev_def->name.len] = '\0';
            OG_THROW_ERROR(ERR_OBJECT_EXISTS, "file or directory", dev_def->name.str);
            return OG_ERROR;
        }

        if (!log_check_filepath_exist(&dev_def->name)) {
            OG_THROW_ERROR(ERR_DIR_NOT_EXISTS, dev_def->name.str);
            return OG_ERROR;
        }
    }

    return OG_SUCCESS;
}

static uint32 log_find_hole_idx(knl_session_t *session, uint32 hwm, bool32 *found)
{
    log_file_ctrl_t *ctrl = NULL;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);

    for (uint32 i = 0; i < hwm; i++) {
        ctrl = logfile_set->items[i].ctrl;
        if (LOG_IS_DROPPED(ctrl->flg)) {
            *found = OG_TRUE;
            return i;
        }
    }

    *found = OG_FALSE;
    return OG_INVALID_ID32;
}

status_t db_alter_add_logfile(knl_session_t *session, knl_alterdb_def_t *def)
{
    uint32 slot;
    uint32 hole_inx;
    bool32 hole_found = OG_FALSE;
    knl_device_def_t *dev_def = NULL;
    log_file_t *logfile = NULL;
    knl_instance_t *kernel = (knl_instance_t *)session->kernel;
    rmon_t *rmon_ctx = &session->kernel->rmon_ctx;
    database_t *db = &kernel->db;
    log_context_t *ogx = &kernel->redo_ctx;
    rd_altdb_logfile_t rd;
    int64 block_num;
    errno_t err;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);

    /*
     * Parallel log flush binds every logfile to a lane group through ctrl->group_id, which is
     * only assigned when the logfile set is created (knl_db_create.c). A file added here would
     * carry whatever group_id the recycled ctrl slot happened to hold, so on restart
     * log_file_init() would either attach it to the wrong lane or reject an out-of-range id and
     * refuse to start. Reject the operation until lane-aware add is implemented.
     */
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        OG_THROW_ERROR(ERR_OPERATIONS_NOT_ALLOW, "add logfile with parallel log flush");
        OG_LOG_RUN_ERR("[LOG] add logfile is not supported with parallel log flush");
        return OG_ERROR;
    }

    if (log_precheck(session, def) != OG_SUCCESS) {
        return OG_ERROR;
    }

    for (uint32 i = 0; i < def->logfile.logfiles.count; i++) {
        dev_def = (knl_device_def_t *)cm_galist_get(&def->logfile.logfiles, i);

        hole_inx = log_find_hole_idx(session, logfile_set->logfile_hwm, &hole_found);
        if (hole_found) {
            knl_panic_log(logfile_set->log_count < logfile_set->logfile_hwm,
                          "the log_count is more than log_hwm, "
                          "panic info: log_count %u log_hwm %u",
                          logfile_set->log_count, logfile_set->logfile_hwm);
            slot = hole_inx;
        } else {
            knl_panic_log(logfile_set->log_count == logfile_set->logfile_hwm,
                          "the log_count is not equal to log_hwm, "
                          "panic info: log_count %u log_hwm %u",
                          logfile_set->log_count, logfile_set->logfile_hwm);
            slot = logfile_set->log_count;
        }

        logfile = &logfile_set->items[slot];
        logfile->ctrl = (log_file_ctrl_t *)db_get_log_ctrl_item(db->ctrl.pages, slot, sizeof(log_file_ctrl_t),
                                                                db->ctrl.log_segment, kernel->id);
        logfile->ctrl->file_id = (int32)slot;
        logfile->ctrl->size = dev_def->size;
        logfile->ctrl->node_id = dev_def->node_id;
        logfile->ctrl->block_size = dev_def->block_size == 0 ? OG_DFLT_LOG_BLOCK_SIZE : (uint16)dev_def->block_size;
        block_num = logfile->ctrl->size / (int16)logfile->ctrl->block_size;
        INT32_OVERFLOW_CHECK(block_num);
        (void)cm_text2str(&dev_def->name, logfile->ctrl->name, OG_FILE_NAME_BUFFER_SIZE);
        logfile->ctrl->type = cm_device_type(logfile->ctrl->name);
        logfile->ctrl->status = LOG_FILE_UNUSED;

        if (cm_build_device(logfile->ctrl->name, logfile->ctrl->type, kernel->attr.xpurpose_buf,
            OG_XPURPOSE_BUFFER_SIZE, logfile->ctrl->size, knl_redo_io_flag(session),
            OG_FALSE, &logfile->handle) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DB] failed to build %s ", logfile->ctrl->name);
            return OG_ERROR;
        }

        logfile->head.first = OG_INVALID_ID64;
        logfile->head.last = OG_INVALID_ID64;
        logfile->head.write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), logfile->ctrl->block_size);
        logfile->head.asn = OG_INVALID_ASN;
        logfile->head.block_size = (int32)logfile->ctrl->block_size;
        logfile->head.rst_id = 0;
        logfile->head.cmp_algorithm = COMPRESS_NONE;
        logfile->head.dbid = db->ctrl.core.dbid;
        logfile->head.rcy_off = 0;
        status_t ret = memset_sp(logfile->head.unused, OG_LOG_HEAD_RESERVED_BYTES, 0, OG_LOG_HEAD_RESERVED_BYTES);
        knl_securec_check(ret);

        if (cm_open_device(logfile->ctrl->name, logfile->ctrl->type, knl_redo_io_flag(session),
                           &logfile->handle) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DB] failed to open %s ", logfile->ctrl->name);
            cm_remove_device(logfile->ctrl->type, logfile->ctrl->name);
            return OG_ERROR;
        }
        OG_LOG_RUN_INF_LIMIT(60, "[ARCH_TEST] adr %p, name %s, type %u, mode %u", logfile, logfile->ctrl->name, logfile->ctrl->type, knl_redo_io_flag(session));
        
        if (lsnd_open_specified_logfile(session, slot) != OG_SUCCESS) {
            cm_close_device(logfile->ctrl->type, &logfile->handle);
            cm_remove_device(logfile->ctrl->type, logfile->ctrl->name);
            return OG_ERROR;
        }

        log_lock_logfile(session);
        log_flush_head(session, logfile);
        log_unlock_logfile(session);

        uint32 change_num = hole_found ? 0 : 1;
        dtc_my_ctrl(session)->log_count++;
        dtc_my_ctrl(session)->log_hwm += change_num;
        logfile_set->log_count++;
        logfile_set->logfile_hwm += change_num;

        LOG_SET_DROPPED(logfile->ctrl->flg);

        if (cm_add_device_watch(logfile->ctrl->type, rmon_ctx->watch_fd, logfile->ctrl->name, &logfile->wd) !=
            OG_SUCCESS) {
            OG_LOG_RUN_WAR("[RMON]: failed to add monitor of logfile %s", logfile->ctrl->name);
        }

        rd.op_type = RD_ADD_LOGFILE;
        rd.slot = slot;
        rd.node_id = dev_def->node_id;
        rd.size = logfile->ctrl->size;
        rd.block_size = (int32)logfile->ctrl->block_size;
        err = strcpy_sp(rd.name, OG_FILE_NAME_BUFFER_SIZE, logfile->ctrl->name);
        knl_securec_check(err);
        rd.hole_found = hole_found;
        log_put(session, RD_LOGIC_OPERATION, &rd, sizeof(rd_altdb_logfile_t), LOG_ENTRY_FLAG_NONE);

        knl_commit(session);

        log_lock_logfile(session);
        LOG_UNSET_DROPPED(logfile->ctrl->flg);
        ogx->logfile_hwm = logfile_set->logfile_hwm;
        ogx->files = logfile_set->items;
        log_add_freesize(session, slot);
        log_unlock_logfile(session);
        if (db_save_log_ctrl(session, slot, dev_def->node_id) != OG_SUCCESS) {
            cm_remove_device(logfile->ctrl->type, logfile->ctrl->name);
            CM_ABORT(0, "[DB] ABORT INFO: failed to save whole control file when alter database");
        }
    }

    return OG_SUCCESS;
}

status_t db_alter_drop_logfile(knl_session_t *session, knl_alterdb_def_t *def)
{
    uint32 inx;
    uint32 log_count;
    bool32 is_exist = OG_FALSE;
    knl_device_def_t *dev_def;
    log_file_t *logfile = NULL;
    knl_instance_t *kernel = (knl_instance_t *)session->kernel;
    log_context_t *ogx = &kernel->redo_ctx;
    rmon_t *rmon_ctx = &kernel->rmon_ctx;
    rd_altdb_logfile_t rd;
    errno_t err;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);
    uint32 node_id;

    /*
     * log_file_can_drop() only knows the serial redo_ctx (single curr_file and the
     * forward/backward ring), so under parallel log flush it can approve a file that some other
     * lane is currently writing. Dropping a file would also leave its lane group short of
     * OG_MIN_LOG_FILES, which log_file_init() cannot recover from on restart.
     */
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        OG_THROW_ERROR(ERR_OPERATIONS_NOT_ALLOW, "drop logfile with parallel log flush");
        OG_LOG_RUN_ERR("[LOG] drop logfile is not supported with parallel log flush");
        return OG_ERROR;
    }

    dev_def = (knl_device_def_t *)cm_galist_get(&def->logfile.logfiles, 0);

    inx = log_check_logfile_exist(session, dtc_my_ctrl(session)->log_hwm, &dev_def->name, &is_exist);
    if (!is_exist) {
        OG_THROW_ERROR(ERR_LOG_FILE_NOT_EXIST);
        return OG_ERROR;
    }

    logfile = &logfile_set->items[inx];

    log_count = log_get_count(session);
    if (log_count <= OG_MIN_LOG_FILES) {
        OG_THROW_ERROR(ERR_LOG_FILE_NOT_ENOUGH);
        return OG_ERROR;
    }

    log_lock_logfile(session);
    if (!log_file_can_drop(ogx, inx)) {
        OG_THROW_ERROR(ERR_LOG_IN_USE);
        log_unlock_logfile(session);
        return OG_ERROR;
    }

    if (ENABLE_PARA_LOG_FLUSH(session)) {
        uint32 group_id = logfile->ctrl->group_id;
        para_log_context_t *para_ogx = NULL;
        uint64 free_size = 0;

        if (group_id < CPU_SEG_MAX_NUM) {
            para_ogx = kernel->para_log_ctx[group_id];
        }
        if (para_ogx != NULL) {
            free_size = (uint64)cm_atomic_get(&para_ogx->free_size);
        }
        if (free_size - log_file_freesize(logfile) < LOG_KEEP_SIZE(session, session->kernel)) {
            OG_THROW_ERROR(ERR_LOG_IN_USE);
            log_unlock_logfile(session);
            return OG_ERROR;
        }
    } else if (ogx->free_size - log_file_freesize(logfile) < LOG_KEEP_SIZE(session, session->kernel)) {
        OG_THROW_ERROR(ERR_LOG_IN_USE);
        log_unlock_logfile(session);
        return OG_ERROR;
    }

    /* remove datafile from resource monitor */
    if (cm_file_exist(logfile->ctrl->name)) {
        if (cm_rm_device_watch(logfile->ctrl->type, rmon_ctx->watch_fd, &logfile->wd) != OG_SUCCESS) {
            OG_LOG_RUN_WAR("[RMON]: failed to remove monitor of logfile %s", logfile->ctrl->name);
        }
    }

    cm_close_device(logfile->ctrl->type, &logfile->handle);
    if (cm_remove_device(logfile->ctrl->type, logfile->ctrl->name) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DB] failed to remove %s ", logfile->ctrl->name);
        log_unlock_logfile(session);
        return OG_ERROR;
    }

    rd.op_type = RD_DROP_LOGFILE;
    err = strcpy_sp(rd.name, OG_FILE_NAME_BUFFER_SIZE, logfile->ctrl->name);
    knl_securec_check(err);

    log_decrease_freesize(session, logfile);
    LOG_SET_DROPPED(logfile->ctrl->flg);
    err = memset_sp(logfile->ctrl->name, OG_FILE_NAME_BUFFER_SIZE, 0, OG_FILE_NAME_BUFFER_SIZE);
    knl_securec_check(err);
    node_id = logfile->ctrl->node_id;
    log_unlock_logfile(session);

    dtc_my_ctrl(session)->log_count--;
    logfile_set->log_count--;

    if (db_save_log_ctrl(session, inx, node_id) != OG_SUCCESS) {
        CM_ABORT(0, "[DB] ABORT INFO: failed to save whole control file when alter database");
    }

    lsnd_close_specified_logfile(session, inx);
    log_put(session, RD_LOGIC_OPERATION, &rd, sizeof(rd_altdb_logfile_t), LOG_ENTRY_FLAG_NONE);
    knl_commit(session);
    return OG_SUCCESS;
}

void rd_alter_add_logfile(knl_session_t *session, log_entry_t *log)
{
    rd_altdb_logfile_t *rd = (rd_altdb_logfile_t *)log->data;
    knl_instance_t *kernel = (knl_instance_t *)session->kernel;
    log_context_t *ogx = &kernel->redo_ctx;
    log_file_t *logfile = NULL;
    char dev_name_str[OG_FILE_NAME_BUFFER_SIZE];
    text_t dev_name;
    bool32 is_exist = OG_FALSE;
    errno_t err;
    int32 size;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);

    knl_panic(!DB_IS_CLUSTER(session)); /* redesign in oGRAC for alter add/delete log */

    err = memset_sp(dev_name_str, OG_FILE_NAME_BUFFER_SIZE, 0, OG_FILE_NAME_BUFFER_SIZE);
    knl_securec_check(err);
    if (db_change_storage_path(&kernel->attr.log_file_convert, rd->name, OG_FILE_NAME_BUFFER_SIZE) != OG_SUCCESS) {
        return;
    }
    err = strcpy_sp(dev_name_str, OG_FILE_NAME_BUFFER_SIZE, rd->name);
    knl_securec_check(err);
    dev_name.str = dev_name_str;
    dev_name.len = (uint32)strlen(dev_name_str);
    (void)log_check_logfile_exist(session, dtc_my_ctrl(session)->log_hwm, &dev_name, &is_exist);
    if (is_exist) {
        return;
    }

    if (!session->log_diag) {
        cm_latch_x(&session->kernel->db.ddl_latch.latch, session->id, NULL);
    }

    logfile = &logfile_set->items[rd->slot];
    logfile->ctrl->size = rd->size;
    logfile->ctrl->file_id = (int32)rd->slot;
    logfile->ctrl->node_id = (uint8)rd->node_id;
    logfile->ctrl->block_size = (uint16)rd->block_size;
    err = strcpy_sp(logfile->ctrl->name, OG_FILE_NAME_BUFFER_SIZE, rd->name);
    knl_securec_check(err);
    logfile->ctrl->type = cm_device_type(logfile->ctrl->name);
    logfile->ctrl->status = LOG_FILE_UNUSED;

    if (cm_build_device(logfile->ctrl->name, logfile->ctrl->type, kernel->attr.xpurpose_buf, OG_XPURPOSE_BUFFER_SIZE,
        logfile->ctrl->size, knl_redo_io_flag(session), OG_FALSE, &logfile->handle) != OG_SUCCESS) {
        if (!session->log_diag) {
            cm_unlatch(&session->kernel->db.ddl_latch.latch, NULL);
        }
        OG_LOG_RUN_ERR("[DB] failed to build file %s", logfile->ctrl->name);
        return;
    }

    logfile->head.first = OG_INVALID_ID64;
    logfile->head.last = OG_INVALID_ID64;
    logfile->head.write_pos = CM_CALC_ALIGN(sizeof(log_file_head_t), logfile->ctrl->block_size);
    logfile->head.asn = OG_INVALID_ASN;
    logfile->head.block_size = (int32)logfile->ctrl->block_size;
    logfile->head.rst_id = 0;
    logfile->head.rcy_off = 0;

    if (cm_open_device(logfile->ctrl->name, logfile->ctrl->type, knl_redo_io_flag(session),
        &logfile->handle) != OG_SUCCESS) {
        if (!session->log_diag) {
            cm_unlatch(&session->kernel->db.ddl_latch.latch, NULL);
        }
        OG_LOG_RUN_ERR("[DB] failed to open %s ", logfile->ctrl->name);
        return;
    }

    log_calc_head_checksum(session, &logfile->head);

    err = memset_sp(ogx->logwr_head_buf, logfile->ctrl->block_size, 0, logfile->ctrl->block_size);
    knl_securec_check(err);
    *(log_file_head_t *)ogx->logwr_head_buf = logfile->head;
    size = CM_CALC_ALIGN(sizeof(log_file_head_t), logfile->ctrl->block_size);
    if (cm_write_device(logfile->ctrl->type, logfile->handle, 0, ogx->logwr_head_buf,
        size) != OG_SUCCESS) {
        if (!session->log_diag) {
            cm_unlatch(&session->kernel->db.ddl_latch.latch, NULL);
        }
        OG_LOG_RUN_ERR("[DB] failed to write %s ", logfile->ctrl->name);
        OG_THROW_ERROR(ERR_FLUSH_REDO_FILE_FAILED, logfile->ctrl->name, 0, sizeof(log_file_head_t));
        cm_close_device(logfile->ctrl->type, &logfile->handle);
        return;
    }

    uint32 change_num = rd->hole_found ? 0 : 1;
    dtc_my_ctrl(session)->log_count++;
    dtc_my_ctrl(session)->log_hwm += change_num;
    logfile_set->log_count++;
    logfile_set->logfile_hwm += change_num;

    LOG_SET_DROPPED(logfile->ctrl->flg);

    if (!session->log_diag) {
        cm_unlatch(&session->kernel->db.ddl_latch.latch, NULL);
    }
    log_lock_logfile(session);
    LOG_UNSET_DROPPED(logfile->ctrl->flg);
    ogx->logfile_hwm = logfile_set->logfile_hwm;
    ogx->files = logfile_set->items;
    log_add_freesize(session, rd->slot);
    log_unlock_logfile(session);
    if (db_save_log_ctrl(session, rd->slot, rd->node_id) != OG_SUCCESS) {
        CM_ABORT(0, "[DB] ABORT INFO: failed to save whole control file");
    }

    (void)lsnd_open_specified_logfile(session, rd->slot);
    (void)cm_open_device(logfile->ctrl->name, logfile->ctrl->type, knl_redo_io_flag(session),
                         &kernel->lrpl_ctx.log_handle[rd->slot]);
    if (KNL_RBP_ENABLE(session->kernel)) {
        (void)cm_open_device(logfile->ctrl->name, logfile->ctrl->type, knl_redo_io_flag(session),
                             &kernel->rbp_aly_ctx.log_handle[rd->slot]);
    }
}

void print_alter_add_logfile(log_entry_t *log)
{
    rd_altdb_logfile_t *rd = (rd_altdb_logfile_t *)log->data;
    (void)printf("alter add logfile slot:%u,size:%lld,block_size:%d,name:%s,hole_found:%u\n",
        rd->slot, rd->size, rd->block_size, rd->name, rd->hole_found);
}

void rd_alter_drop_logfile(knl_session_t *session, log_entry_t *log)
{
    rd_altdb_logfile_t *rd = (rd_altdb_logfile_t *)log->data;
    uint32 inx;
    uint32 log_count;
    bool32 is_exist = OG_FALSE;
    char dev_name_str[OG_FILE_NAME_BUFFER_SIZE];
    text_t dev_name;
    log_file_t *logfile = NULL;
    knl_instance_t *kernel = (knl_instance_t *)session->kernel;
    log_context_t *ogx = &kernel->redo_ctx;
    rmon_t *rmon_ctx = &kernel->rmon_ctx;
    lrcv_context_t *lrcv = lrcv_get_local_stream(session);

    if (lrcv == NULL) {
        return;
    }
    errno_t err;
    logfile_set_t *logfile_set = MY_LOGFILE_SET(session);
    knl_panic(!DB_IS_CLUSTER(session));

    err = memset_sp(dev_name_str, OG_FILE_NAME_BUFFER_SIZE, 0, OG_FILE_NAME_BUFFER_SIZE);
    knl_securec_check(err);
    if (db_change_storage_path(&kernel->attr.log_file_convert, rd->name, OG_FILE_NAME_BUFFER_SIZE) != OG_SUCCESS) {
        return;
    }
    err = strcpy_sp(dev_name_str, OG_FILE_NAME_BUFFER_SIZE, rd->name);
    knl_securec_check(err);
    cm_str2text_safe(dev_name_str, (uint32)strlen(dev_name_str), &dev_name);
    inx = log_check_logfile_exist(session, dtc_my_ctrl(session)->log_hwm, &dev_name, &is_exist);
    if (!is_exist) {
        OG_THROW_ERROR(ERR_LOG_FILE_NOT_EXIST);
        return;
    }

    logfile = &logfile_set->items[inx];
    log_count = log_get_count(session);
    if (log_count <= OG_MIN_LOG_FILES) {
        OG_THROW_ERROR(ERR_LOG_FILE_NOT_ENOUGH);
        return;
    }

    if (!session->log_diag) {
        cm_latch_x(&session->kernel->db.ddl_latch.latch, session->id, NULL);
    }

    /* Wait until specified log file can be dropped. */
    for (;;) {
        log_lock_logfile(session);
        if (log_file_can_drop(ogx, inx) || lrcv->wait_info.waiting || session->killed) {
            break;
        }
        log_unlock_logfile(session);
        ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_INC);
        cm_sleep(10);
    }

    lsnd_close_specified_logfile(session, inx);
    cm_close_device(logfile->ctrl->type, &logfile->handle);
    cm_close_device(logfile->ctrl->type, &kernel->lrpl_ctx.log_handle[inx]);
    if (KNL_RBP_ENABLE(kernel)) {
        cm_close_device(logfile->ctrl->type, &kernel->rbp_aly_ctx.log_handle[inx]);
    }

    if (cm_exist_device(logfile->ctrl->type, logfile->ctrl->name)) {
        if (cm_rm_device_watch(logfile->ctrl->type, rmon_ctx->watch_fd, &logfile->wd) != OG_SUCCESS) {
            OG_LOG_RUN_WAR("[RMON]: failed to remove monitor of logfile %s", logfile->ctrl->name);
        }
    }

    if (cm_remove_device(logfile->ctrl->type, logfile->ctrl->name) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[DB] failed to remove %s ", logfile->ctrl->name);
        log_unlock_logfile(session);
        if (!session->log_diag) {
            cm_unlatch(&session->kernel->db.ddl_latch.latch, NULL);
        }
        return;
    }

    log_decrease_freesize(session, logfile);
    LOG_SET_DROPPED(logfile->ctrl->flg);
    err = memset_sp(logfile->ctrl->name, OG_FILE_NAME_BUFFER_SIZE, 0, OG_FILE_NAME_BUFFER_SIZE);
    knl_securec_check(err);
    log_unlock_logfile(session);

    logfile_set->log_count--;
    dtc_node_ctrl_t *ctrl = dtc_get_ctrl(session, session->kernel->id);
    ctrl->log_count--;
    if (db_save_log_ctrl(session, inx, logfile->ctrl->node_id) != OG_SUCCESS) {
        CM_ABORT(0, "[DB] ABORT INFO: failed to save whole control file");
    }

    if (!session->log_diag) {
        cm_unlatch(&session->kernel->db.ddl_latch.latch, NULL);
    }
}

void print_alter_drop_logfile(log_entry_t *log)
{
    rd_altdb_logfile_t *rd = (rd_altdb_logfile_t *)log->data;
    (void)printf("alter drop logfile slot:%u,size:%lld,block_size:%d,name:%s,hole_found:%u\n",
        rd->slot, rd->size, rd->block_size, rd->name, rd->hole_found);
}

status_t db_alter_archive_logfile(knl_session_t *session, knl_alterdb_def_t *def)
{
    knl_device_def_t *device = NULL;
    log_file_t log = { 0 };
    log_file_ctrl_t log_ctrl;
    log_file_t *logfile = &log;
    logfile->ctrl = &log_ctrl;
    aligned_buf_t log_buf;
    aligned_buf_t arch_buf;
    knl_compress_t compress_ctx;
    bool32 is_continue = OG_FALSE;

    if (DB_STATUS(session) != DB_STATUS_NOMOUNT) {
        OG_THROW_ERROR_EX(ERR_INVALID_OPERATION, ", operation only supported in nomount mode");
        return OG_ERROR;
    }

    if (arch_init(session) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (arch_redo_alloc_resource(session, &log_buf, &arch_buf, &compress_ctx) != OG_SUCCESS) {
        return OG_ERROR;
    }

    for (uint32 i = 0; i < def->logfile.logfiles.count; i++) {
        device = (knl_device_def_t *)cm_galist_get(&def->logfile.logfiles, i);
        (void)cm_text2str(&device->name, logfile->ctrl->name, OG_MAX_FILE_NAME_LEN);

        if (ctrl_init_logfile_ctrl(session, logfile) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[DB] failed to get logfile %s ctrl info", logfile->ctrl->name);
            cm_aligned_free(&log_buf);
            cm_aligned_free(&arch_buf);
            cm_aligned_free(&compress_ctx.compress_buf);
            knl_compress_free(DEFAULT_ARCH_COMPRESS_ALGO, &compress_ctx, OG_TRUE);
            return OG_ERROR;
        }

        device_type_t type = cm_device_type(logfile->ctrl->name);
        if (arch_archive_redo(session, logfile, arch_buf, log_buf, &is_continue, &compress_ctx) != OG_SUCCESS) {
            cm_close_device(type, &logfile->handle);
            cm_aligned_free(&log_buf);
            cm_aligned_free(&arch_buf);
            cm_aligned_free(&compress_ctx.compress_buf);
            knl_compress_free(DEFAULT_ARCH_COMPRESS_ALGO, &compress_ctx, OG_TRUE);
            return OG_ERROR;
        }

        cm_close_device(type, &logfile->handle);
    }

    cm_aligned_free(&log_buf);
    cm_aligned_free(&arch_buf);
    cm_aligned_free(&compress_ctx.compress_buf);
    knl_compress_free(DEFAULT_ARCH_COMPRESS_ALGO, &compress_ctx, OG_TRUE);
    return OG_SUCCESS;
}

