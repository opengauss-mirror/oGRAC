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
#include <stdio.h>
#include <dirent.h>
#include <sys/file.h>
#include <string.h>
#include "cms_log_module.h"
#include "cms_cmd_imp.h"
#include "cms_instance.h"
#include "cs_tcp.h"
#include "cms_msg_def.h"
#include "cms_gcc.h"
#include "cms_uds_server.h"
#include "cms_param.h"
#include "cms_stat.h"
#include "cms_client.h"
#include "cms_comm.h"
#include "cm_file.h"
#include "cms_iofence.h"
#include "cm_defs.h"
#include "cms_vote.h"
#include "cms_log.h"
#include "cms_uds_client.h"
#include "cm_dbstor.h"
#include "cm_dbs_file.h"
#include "cms_disk_usage.h"

#define CMS_DISK_USAGE_GIB_BYTES ((double)SIZE_K(1) * SIZE_K(1) * SIZE_K(1))
#define CMS_DISK_USAGE_PERCENT_MAX 100U
#define CMS_DISK_USAGE_PERCENT_PRECISION 1000U
#define CMS_DISK_CMD_ARG_VALUE_INDEX 2
#define CMS_DISK_CMD_ARG_WITH_VALUE 3
#define CMS_DISK_CMD_ARG_EXTRA_INDEX 3
#define CMS_DISK_CMD_ARG_SET_VALUE_INDEX 4
#define CMS_DISK_CMD_ARG_WITH_TWO_VALUES 4
#define CMS_DISK_CMD_ARG_WITH_THREE_VALUES 5

static const char *g_cms_lock_file = "cms_server.lck";

cms_msg_iostat_contrast_t g_cms_iostat_type[CMS_IO_COUNT] = {
    {"CMS_CLI_MSG_REQ_GET_RES_STAT"},
    {"CMS_CLI_MSG_REQ_SET_RES_DATA"},
    {"CMS_CLI_MSG_REQ_GET_RES_DATA"},
    {"CMS_CLI_MSG_REQ_HB"},
    {"CMS_CLI_MSG_RES_IOF_KICK"},
    {"CMS_CLI_MSG_REQ_DIS_CONN"},
    {"CMS_CLI_MSG_REQ_SET_WORK_STAT"},
    {"CMS_STATISTIC_TRY_BE_MASTER"},
    {"CMS_STATISTIC_DETECT_DISK"},
    {"CMS_STATISTIC_HB_AYNC_TIME_GAP"},
};

int32 g_lockConfigHandle = OG_INVALID_HANDLE;

static status_t cm_get_and_flock_conf_file(char *config_name)
{
    char dbs_conf_dir_path[OG_FILE_NAME_BUFFER_SIZE] = "/opt/ograc/dbstor/conf/dbs";

    DIR *dir_ptr;
    struct dirent *entry;

    dir_ptr = opendir(dbs_conf_dir_path);
    if (dir_ptr == NULL) {
        printf("open dbs_conf_dir_path failed!\n");
        return OG_ERROR;
    }

    int32 ret = 0;
    char dbs_conf_file_path[OG_FILE_NAME_BUFFER_SIZE] = { 0 };
    while ((entry = readdir(dir_ptr)) != NULL) {
        if (strstr(entry->d_name, "tool") == NULL) {
            continue;
        }
        ret = memset_s(dbs_conf_file_path, OG_FILE_NAME_BUFFER_SIZE, 0, OG_FILE_NAME_BUFFER_SIZE);
        if (ret != EOK) {
            printf("memset_s dbs_conf_file_path failed!");
            break;
        }
        ret = sprintf_s(dbs_conf_file_path, OG_FILE_NAME_BUFFER_SIZE, "%s/%s", dbs_conf_dir_path, entry->d_name);
        if (ret == -1) {
            printf("Failed to assemble the dbstor conf file path by instance home(%s).\n", dbs_conf_dir_path);
            break;
        }
        if (cm_open_file(dbs_conf_file_path, O_RDWR, &g_lockConfigHandle) != OG_SUCCESS) {
            printf("open dbs_conf_file failed!");
            break;
        }
        if (flock(g_lockConfigHandle, LOCK_EX | LOCK_NB) == 0) {
            ret = strcpy_s(config_name, CM_DBS_CONFIG_FILE_NAME_LEN, entry->d_name);
            if (ret != EOK) {
                printf("strcpy_s config_name failed!");
                return OG_ERROR;
            }
            closedir(dir_ptr);
            return OG_SUCCESS;
        }
        cm_close_file(g_lockConfigHandle);
    }

    closedir(dir_ptr);
    return OG_ERROR;
}

status_t cm_alloc_conf_file_retry(char *config_name)
{
    uint32_t retry_num = CM_WAIT_CONFIG_RETRY_NUM;
    do {
        int32_t ret = memset_s(config_name, CM_DBS_CONFIG_FILE_NAME_LEN, 0, CM_DBS_CONFIG_FILE_NAME_LEN);
        if (ret != EOK) {
            printf("memset_s config_name failed!");
            return OG_ERROR;
        }
        if (cm_get_and_flock_conf_file(config_name) == OG_SUCCESS) {
            return OG_SUCCESS;
        }
        retry_num--;
        cm_sleep(CM_WAIT_CONFIG_INTERVAL_TIME);
    } while (retry_num > 0);

    printf("cm get free dbstor config file timeout, please wait a while and try again.");
    return OG_ERROR;
}

void cm_release_conf_file(void)
{
    (void)flock(g_lockConfigHandle, LOCK_UN);
    cm_close_file(g_lockConfigHandle);
}

static status_t cms_cmd_init_dbs(dbs_init_mode init_mode)
{
    char dbs_cfg_name[CM_DBS_CONFIG_FILE_NAME_LEN] = { "dbstor_config.ini" };
    if (init_mode != DBS_RUN_CMS_SERVER) {
        if (cm_alloc_conf_file_retry(dbs_cfg_name) != OG_SUCCESS) {
            CMS_LOG_INF("cms cmd init dbs havn't dbs chain.");
            return OG_ERROR;
        }
    }
    if (cms_init_dbs_client(dbs_cfg_name, init_mode) != OG_SUCCESS) {
        CMS_LOG_INF("cms cmd init dbs failed, init mode:%d.", init_mode);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t cms_instance_init_with_dbs(dbs_init_mode init_mode)
{
    if (cms_cmd_init_dbs(init_mode) != OG_SUCCESS) {
        CMS_LOG_ERR("cms_cmd_init_dbs init failed.");
        return OG_ERROR;
    }
    if (cms_init_gcc_disk_lock() != OG_SUCCESS) {
        CMS_LOG_ERR("cms_init_gcc_disk_lock init failed.");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t cms_check_server_status(bool32 *is_start)
{
    char file_name[CMS_FILE_NAME_BUFFER_SIZE] = {0};
    int32 server_lock_fd = -1;
    int32 ret = 0;
    ret = snprintf_s(file_name, CMS_FILE_NAME_BUFFER_SIZE, CMS_MAX_FILE_NAME_LEN, "%s/%s",
        g_cms_param->cms_home, g_cms_lock_file);
    if (ret == -1) {
        return OG_ERROR;
    }

    if (cm_open_file(file_name, O_CREAT | O_RDWR | O_BINARY | O_CLOEXEC | O_SYNC | O_DIRECT,
        &server_lock_fd) != OG_SUCCESS) {
        return OG_ERROR;
    }
    
    if (cm_lockw_file_fd(server_lock_fd) == OG_SUCCESS) {
        *is_start = OG_FALSE;
        cm_unlock_file_fd(server_lock_fd);
    } else {
        *is_start = OG_TRUE;
    }
    cm_close_file(server_lock_fd);
    return OG_SUCCESS;
}

int32 cms_server_start(int32 argc, char* argv[])
{
    int32 err_code = 0;
    char dev_type[][CMS_MAX_INFO_LEN] = {{"SD"}, {"FILE"}, {"NFS"}, {"DBS"}, {"LUN"}};
    const char *gcc_type_name = "UNKNOWN";
    const char *err_msg = NULL;
    if (g_cms_param->gcc_type >= CMS_DEV_TYPE_SD && g_cms_param->gcc_type <= CMS_DEV_TYPE_LUN) {
        gcc_type_name = dev_type[g_cms_param->gcc_type - 1];
    }
    cms_printf("NODE_ID     = %hu\n", g_cms_param->node_id);
    cms_printf("CMS_HOME    = %s\n", g_cms_param->cms_home);
    cms_printf("GCC_HOME    = %s\n", g_cms_param->gcc_home);
    cms_printf("CMS GCC_TYPE:%s\n", gcc_type_name);
#ifndef _WIN32
    cms_printf("VERSION     = %s\n", oGRACd_get_dbversion());
#endif
    cms_printf("cms startup...\n");
    if (cms_startup() != OG_SUCCESS) {
        cm_get_error(&err_code, &err_msg, NULL);
        cms_printf("cms startup failed:%s.\n", err_msg);
        return 0;
    }

    return OG_SUCCESS;
}

int32 cms_gcc_delete(int32 argc, char* argv[])
{
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        printf("invalid gcc type.\n");
        return OG_ERROR;
    }

    if (cms_cmd_init_dbs(DBS_RUN_DEL_CMS_GCC) != OG_SUCCESS) {
        printf("init dbs failed, delete gcc failed.\n");
        return OG_ERROR;
    }

    if (cms_delete_gcc() != OG_SUCCESS) {
        printf("delete gcc failed.\n");
        return OG_ERROR;
    }

    printf("delete gcc succeed.\n");
    return OG_SUCCESS;
}

int32 cms_gcc_create(int32 argc, char* argv[])
{
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        printf("invalid gcc type.\n");
        return OG_ERROR;
    }

    if (cms_cmd_init_dbs(DBS_RUN_CREATE_CMS_GCC) != OG_SUCCESS) {
        printf("init dbs failed, create gcc failed.\n");
        return OG_ERROR;
    }

    if (cms_create_gcc() != OG_SUCCESS) {
        printf("create gcc failed.\n");
        return OG_ERROR;
    }

    printf("create gcc succeed.\n");
    return OG_SUCCESS;
}

static status_t cms_create_gcc_mark_file(void)
{
    char mark_file_path[CMS_FILE_NAME_BUFFER_SIZE] = { 0 };
    if (EOK != strcpy_s(mark_file_path, CMS_FILE_NAME_BUFFER_SIZE, g_cms_param->gcc_dir)) {
        printf("Failed to create gcc mark file, strcpy failed\n");
        return OG_ERROR;
    }
    if (EOK != strcat_s(mark_file_path, CMS_FILE_NAME_BUFFER_SIZE, "/gcc_file_mark")) {
        printf("Failed to create gcc mark file, strcat failed\n");
        return OG_ERROR;
    }

    object_id_t gcc_file_handle = { 0 };
    if (cm_get_dbs_last_file_handle(mark_file_path, &gcc_file_handle)) {
        printf("Failed to get gcc mark file handle\n");
        return OG_ERROR;
    }
    printf("create gcc mark file success.\n");
    return OG_SUCCESS;
}

int32 cms_create_mark_file(int32 argc, char* argv[])
{
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        printf("invalid gcc type.\n");
        return OG_ERROR;
    }

    if (cms_cmd_init_dbs(DBS_RUN_CREATE_CMS_GCC_MARK) != OG_SUCCESS) {
        printf("init dbs failed, wait gcc mark file failed.\n");
        return OG_ERROR;
    }

    if (cms_create_gcc_mark_file() != OG_SUCCESS) {
        printf("Failed to create gcc mark file\n");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}


static status_t cms_check_gcc_mark_file(void)
{
    int ret = 0;
    object_id_t gcc_dir_handle = { 0 };
    if (cm_get_dbs_last_dir_handle(g_cms_param->gcc_dir, &gcc_dir_handle)) {
        printf("Failed to get gcc mark dir handle\n");
        return OG_ERROR;
    }
    object_id_t gcc_file_handle = { 0 };
    ret = dbs_global_handle()->dbs_file_open(&gcc_dir_handle, "gcc_file_mark", FILE_TYPE, &gcc_file_handle);
    return (ret == 0 ? OG_SUCCESS : OG_ERROR);
}

int32 cms_check_mark_file(int32 argc, char* argv[])
{
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        printf("invalid gcc type.\n");
        return OG_ERROR;
    }

    if (cms_cmd_init_dbs(DBS_RUN_CHECK_CMS_GCC_MARK) != OG_SUCCESS) {
        printf("init dbs failed, wait gcc mark file failed.\n");
        return OG_ERROR;
    }

    if (cms_check_gcc_mark_file() != OG_SUCCESS) {
        printf("Failed to check gcc mark file, strcat failed\n");
        return OG_ERROR;
    }

    printf("check gcc mark file success.\n");
    return OG_SUCCESS;
}

int32 cms_gcc_list(int32 argc, char* argv[])
{
    printf("gcc:%s\n", g_cms_param->gcc_home);

    return 0;
}

int32 cms_gcc_reset_force(int32 argc, char* argv[])
{
    if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS &&
        cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
        printf("init dbs resource failed, reset gcc force failed.\n");
        CMS_LOG_ERR("init dbs resource failed, reset gcc force failed.");
        return -1;
    }

    if (cms_reset_gcc() != OG_SUCCESS) {
        printf("reset gcc failed.\n");
        return -1;
    }
    printf("reset gcc succeed.\n");
    return 0;
}

int32 cms_gcc_reset(int32 argc, char* argv[])
{
    printf("The operation will reset all data on gcc, are you sure?(y/n)\n");
    if (cms_get_input_confirm() != OG_TRUE) {
        printf("You have cancel reset gcc file.\n");
        return 0;
    }

    if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS &&
        cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
        printf("init dbs resource failed, reset gcc failed.\n");
        CMS_LOG_ERR("init dbs resource failed, reset gcc failed.");
        return -1;
    }

    if (cms_reset_gcc() != OG_SUCCESS) {
        printf("reset gcc failed.\n");
        return -1;
    }
    printf("reset gcc succeed.\n");
    return 0;
}

static void cms_tool_req_common_init(cms_packet_head_t* req, uint8 type, uint32 size)
{
    req->msg_type = type;
    req->msg_size = size;
    req->msg_version = CMS_MSG_VERSION;
    req->msg_seq = cms_uds_cli_get_msg_seq();
    req->src_msg_seq = 0;
    return;
}

static status_t cms_gcc_export_server(char* path, char* err_info, uint32 err_len)
{
    cms_tool_msg_req_gcc_export_t req = {0};
    cms_tool_msg_res_gcc_export_t res = {0};
    errno_t err = strcpy_sp(req.path, CMS_MAX_PATH_LEN, path);
    if (err != EOK) {
        err = strcpy_sp(err_info, err_len, "strcpy path failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    cms_tool_req_common_init(&req.head, CMS_TOOL_MSG_REQ_GCC_EXPORT, sizeof(cms_tool_msg_req_gcc_export_t));
    status_t ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_gcc_export_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        err = strcpy_sp(err_info, CMS_INFO_BUFFER_SIZE, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t cms_tool_gcc_export_adapte_dbs(char *path)
{
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        return OG_SUCCESS;
    }

    if (cms_uds_cli_check_server_online() == OG_SUCCESS) {
        CMS_LOG_INF("cms srv online, export gcc cmd send to srv exec.");
        char err_info[CMS_INFO_BUFFER_SIZE] = {0};
        if (cms_gcc_export_server(path, err_info, CMS_INFO_BUFFER_SIZE) != OG_SUCCESS) {
            printf("%s, export gcc to file %s failed.\n", err_info, path);
            CMS_LOG_ERR("%s, export gcc to file %s failed.", err_info, path);
            return OG_ERROR;
        }
        printf("export gcc to file %s succeed.\n", path);
        CMS_LOG_INF("export gcc to file %s succeed.", path);
        return OG_EAGAIN; // indicate cms tool cmd already proc
    } else {
        CMS_LOG_INF("cms srv not online, export gcc cmd local exec.");
        if (cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

int32 cms_gcc_export(int32 argc, char* argv[])
{
    int32 err_code = 0;
    const char *err_msg = NULL;
    char *path = argv[3];
    if (cm_access_file(path, F_OK) == OG_SUCCESS) {
        printf("The operation will overwrite the current file, are you sure?(y/n)\n");
        if (cms_get_input_confirm() != OG_TRUE) {
            return 0;
        }
    } else {
        cm_reset_error();
    }
    status_t ret = cms_tool_gcc_export_adapte_dbs(path);
    if (ret == OG_ERROR) {
        CMS_LOG_ERR("dbs init failed, export gcc to file %s failed.", path);
        return -1;
    } else if (ret == OG_EAGAIN) {
        return 0;
    }

    if (cms_export_gcc(path, CMS_DEV_TYPE_FILE) == OG_SUCCESS) {
        printf("export gcc to file %s succeed.\n", path);
        CMS_LOG_INF("export gcc to file %s succeed.", path);
    } else {
        cm_get_error(&err_code, &err_msg, NULL);
        printf("%s, export gcc to file %s failed.\n", err_msg, path);
        CMS_LOG_ERR("%s, export gcc to file %s failed.", err_msg, path);
    }
    return OG_SUCCESS;
}

static status_t cms_gcc_import_server(const char* path, char* err_info, uint32 err_len)
{
    cms_tool_msg_req_gcc_import_t req = {0};
    cms_tool_msg_res_gcc_import_t res = {0};
    errno_t err = strcpy_sp(req.path, CMS_MAX_PATH_LEN, path);
    if (err != EOK) {
        err = strcpy_sp(err_info, err_len, "strcpy path failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    cms_tool_req_common_init(&req.head, CMS_TOOL_MSG_REQ_GCC_IMPORT, sizeof(cms_tool_msg_req_gcc_import_t));
    status_t ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_gcc_import_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        err = strcpy_sp(err_info, CMS_INFO_BUFFER_SIZE, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t cms_tool_gcc_import_adapte_dbs(const char *path)
{
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        return OG_SUCCESS;
    }

    if (cms_uds_cli_check_server_online() == OG_SUCCESS) {
        CMS_LOG_INF("cms srv online, import gcc cmd send to srv exec.");
        char err_info[CMS_INFO_BUFFER_SIZE] = {0};
        if (cms_gcc_import_server(path, err_info, CMS_INFO_BUFFER_SIZE) != OG_SUCCESS) {
            printf("%s, import gcc to file %s failed.\n", err_info, path);
            CMS_LOG_ERR("%s, import gcc to file %s failed.", err_info, path);
            return OG_ERROR;
        }
        printf("import gcc to file %s succeed.\n", path);
        CMS_LOG_INF("import gcc to file %s succeed.", path);
        return OG_EAGAIN; // indicate cms tool cmd already proc
    } else {
        CMS_LOG_INF("cms srv not online, import gcc cmd local exec.");
        if (cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

int32 cms_gcc_import(int32 argc, char* argv[])
{
    int32 err_code = 0;
    const char *err_msg = NULL;
    source_location_t loc = { 0, 0 };
    printf("The operation will replace all data on gcc and can not rollback, are you sure?(y/n)\n");
    char* file_name = argv[3];
    cm_remove_extra_delim(file_name, '/');
    if (cm_check_file_path(file_name) != OG_SUCCESS) {
        printf("Please enter a valid path.\n");
        return OG_ERROR;
    }

    if (cms_get_input_confirm() != OG_TRUE) {
        return OG_ERROR;
    }

    status_t ret = cms_tool_gcc_import_adapte_dbs(file_name);
    if (ret == OG_ERROR) {
        CMS_LOG_ERR("import gcc from file %s failed.", file_name);
        return -1;
    } else if (ret == OG_EAGAIN) {
        return 0;
    }

    if (cms_import_gcc(file_name) == OG_SUCCESS) {
        printf("import gcc from file %s succeed.\n", file_name);
        CMS_LOG_INF("import gcc from file %s succeed.", file_name);
    } else {
        cm_get_error(&err_code, &err_msg, &loc);
        if (loc.line > 0) {
            printf("%s (file row:%u), import gcc from file %s failed.\n", err_msg,
                (uint32)loc.line, file_name);
        } else {
            printf("%s, import gcc from file %s failed.\n", err_msg, file_name);
        }
        CMS_LOG_ERR("%s, import gcc from file %s failed.", err_msg, file_name);
    }
    return 0;
}

int32 cms_gcc_backup(int32 argc, char* argv[])
{
    int32 err_code = 0;
    const char *err_msg = NULL;
    if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS &&
        cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
        printf("init dbs resource failed, gcc backup failed.\n");
        CMS_LOG_ERR("init dbs resource failed, gcc backup failed.");
        return 0;
    }

    if (cms_backup_gcc() == OG_SUCCESS) {
        printf("backup gcc succeed.\n");
    } else {
        cm_get_error(&err_code, &err_msg, NULL);
        printf("%s, backup gcc failed.\n", err_msg);
    }
    return OG_SUCCESS;
}

static status_t cms_tool_init(void)
{
    if (cms_load_gcc() != OG_SUCCESS) {
        printf("cms load gcc failed.\n");
        OG_LOG_RUN_ERR("cms load gcc failed.");
        return OG_ERROR;
    }
    OG_RETURN_IFERR(cms_instance_init());
    return OG_SUCCESS;
}

bool32 cms_get_input_confirm(void)
{
    char input[CM_CONFIRM_INPUT_LEN] = { 0 };
    if (fgets(input, CM_CONFIRM_INPUT_LEN, stdin) == NULL) {
        printf("Error reading from your input: %s\n", input);
        return OG_FALSE;
    }

    CMS_LOG_INF("input is %s.", input);
    int32 length = strlen(input);
    if (length == 0 || length > CM_CONFIRM_LEN || input[length - 1] != '\n') {
        printf("Please enter 'y' or 'n'.\n");
        return OG_FALSE;
    }
    
    if (input[0] == 'Y' || input[0] == 'y') {
        return OG_TRUE;
    }

    printf("Process terminated based on your input: %s\n", input);
    return OG_FALSE;
}

static int32 cms_gcc_restore_adapter_dbs(const char* file_name)
{
    if (cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
        printf("dbs init failed, restore gcc failed.\n");
        return 0;
    }

    if (cms_load_gcc() != OG_SUCCESS) {
        printf("cms load gcc failed, restore gcc failed\n");
        return 0;
    }
    cms_init_stat_for_dbs();
    uint64 cms_online_bitmap = 0;
    cms_get_node_view(&cms_online_bitmap);
    if (cms_online_bitmap !=0) {
        cms_print_online_node_info(&cms_online_bitmap);
        printf("node online: %llu, restore gcc failed.\n", cms_online_bitmap);
        return 0;
    }

    printf("cms check server status finish, please ensure all nodes in the cluster are stopped, are you sure?(y/n)\n");
    if (cms_get_input_confirm() != OG_TRUE) {
        return 0;
    }

    printf("The operation will replace all data on gcc and can not rollback, are you sure?(y/n)\n");
    if (cms_get_input_confirm() != OG_TRUE) {
        return 0;
    }
    
    if (cms_restore_gcc(file_name) == OG_SUCCESS) {
        printf("restore gcc from file %s succeed.\n", file_name);
        CMS_LOG_INF("restore gcc from file %s succeed.", file_name);
    } else {
        printf("restore gcc from file %s failed.\n", file_name);
        CMS_LOG_ERR("restore gcc from file %s failed.", file_name);
    }
    return 0;
}

int32 cms_gcc_restore(int32 argc, char* argv[])
{
    uint64 cms_online_bitmap = 0;
    char* file_name = argv[3];
    cm_remove_extra_delim(file_name, '/');
    if (cm_check_file_path(file_name) != OG_SUCCESS) {
        printf("Please enter a valid path.\n");
        return OG_ERROR;
    }

    if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS) {
        return cms_gcc_restore_adapter_dbs(file_name);
    }

    if (cms_tool_init() == OG_SUCCESS && (cms_get_node_view(&cms_online_bitmap) == OG_SUCCESS)) {
        if (cms_online_bitmap != 0) {
            cms_print_online_node_info(&cms_online_bitmap);
            printf("restore gcc failed. Please retry after %us\n", g_cms_param->detect_disk_timeout);
            CMS_LOG_ERR("restore gcc from file %s failed.", file_name);
            return OG_ERROR;
        }
    } else {
        printf("CMS check server stat failed. Ensure all cluster nodes are stopped. Proceed? (y/n)\n");
        CMS_LOG_WAR("cms check server stat failed.");
        if (cms_get_input_confirm() != OG_TRUE) {
            return OG_ERROR;
        }
    }

    int32 err_code = 0;
    const char *err_msg = NULL;
    printf("The operation will replace all data on gcc and can not rollback, are you sure?(y/n)\n");
    if (cms_get_input_confirm() == OG_TRUE) {
        if (cms_restore_gcc(file_name) == OG_SUCCESS) {
            printf("restore gcc from file %s succeed.\n", file_name);
            CMS_LOG_INF("restore gcc from file %s succeed.", file_name);
        } else {
            cm_get_error(&err_code, &err_msg, NULL);
            printf("%s, restore gcc from file %s failed.\n", err_msg, file_name);
            CMS_LOG_ERR("%s, restore gcc from file %s failed.", err_msg, file_name);
        }
    }

    return OG_SUCCESS;
}

static status_t cms_node_list_server(char* err_info, uint32 err_len)
{
    cms_tool_msg_req_node_list_t req = {0};
    cms_tool_msg_res_node_list_t res = {0};
    cms_tool_req_common_init(&req.head, CMS_TOOL_MSG_REQ_NODE_LIST, sizeof(cms_tool_msg_req_node_list_t));
    status_t ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_node_list_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        errno_t err = strcpy_sp(err_info, CMS_INFO_BUFFER_SIZE, res.info);
        cms_securec_check(err);
        return OG_ERROR;
    }
    printf("%-12s%-40s%-40s%-5s\n", "NODE_ID", "NODE NAME", "IP", "PORT");
    for (uint32 i = 0; i < res.node_count; i++) {
        printf("%7u     %-40s%-39s%5u\n", i, res.node_info[i].name, res.node_info[i].ip, res.node_info[i].port);
    }
    return OG_SUCCESS;
}

static status_t cms_tool_node_list_adapte_dbs(void)
{
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        return OG_SUCCESS;
    }
    if (cms_uds_cli_check_server_online() == OG_SUCCESS) {
        CMS_LOG_INF("cms srv online, node list cmd send to srv exec.");
        char err_info[CMS_INFO_BUFFER_SIZE] = {0};
        if (cms_node_list_server(err_info, CMS_INFO_BUFFER_SIZE) != OG_SUCCESS) {
            CMS_LOG_ERR("%s, cms node list failed.", err_info);
        } else {
            CMS_LOG_INF("cms node list succeed.");
        }
        return OG_EAGAIN; // indicate cms tool cmd already proc
    } else {
        CMS_LOG_INF("cms srv not online, node list cmd exec local.");
        if (cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

int32 cms_node_list(int32 argc, char* argv[])
{
    if (cms_tool_node_list_adapte_dbs() != OG_SUCCESS) {
        return OG_SUCCESS;
    }
    if (cms_load_gcc() != OG_SUCCESS) {
        printf("cms load gcc failed.\n");
        OG_LOG_RUN_ERR("cms load gcc failed.");
        return OG_SUCCESS;
    }
    const cms_gcc_t* gcc = cms_get_read_gcc();
    if (gcc->head.magic != CMS_GCC_HEAD_MAGIC) {
        printf("gcc is invalid.");
        OG_LOG_RUN_ERR("gcc is invalid.");
        cms_release_gcc(&gcc);
        return OG_SUCCESS;
    }

    printf("%-12s%-40s%-40s%-5s\n",
        "NODE_ID", "NODE NAME", "IP", "PORT");
    for (uint32 i = 0; i < gcc->head.node_count; i++) {
        const cms_node_def_t* node_def = &gcc->node_def[i];
        if (node_def->magic != CMS_GCC_NODE_MAGIC) {
            continue;
        }
        printf("%7u     %-40s%-39s%5u\n", i, node_def->name, node_def->ip, node_def->port);
    }
    cms_release_gcc(&gcc);
    OG_LOG_RUN_INF("cms node -list succ.");
    return OG_SUCCESS;
}

static inline bool32 cm_bitmap64_exist(uint64 *bitmap, uint8 num)
{
    uint64 position;
    CM_ASSERT(num < OG_MAX_INSTANCES);

    position = (uint64)1 << num;

    position = *bitmap & position;

    return 0 != position;
}

int32 cms_node_connected(int32 argc, char *argv[])
{
    status_t ret = OG_SUCCESS;
    cms_tool_msg_req_node_connected_t req = {0};
    cms_tool_msg_res_node_connected_t res = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    req.head.msg_type = CMS_TOOL_MSG_REQ_NODE_CONNECTED;
    req.head.msg_size = sizeof(cms_tool_msg_req_node_connected_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.src_msg_seq = 0;
    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_node_connected_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret != OG_SUCCESS) {
        printf("%s, cms node -connected send msg failed.", err_info);
        OG_LOG_RUN_ERR("%s, cms node -connected send msg failed.", err_info);
        return 0;
    }
    if (res.result != OG_SUCCESS) {
        printf("%s, cms node -connected msg proc failed.", res.info);
        OG_LOG_RUN_INF("%s, cms node -connected msg proc failed.", res.info);
        return 0;
    }
    uint64 cluster_bitmap = 0;
    bool32 cluster_is_voting = OG_FALSE;
    cluster_bitmap = res.cluster_bitmap;
    cluster_is_voting = res.cluster_is_voting;
    printf("%-12s%-40s%-40s%-12s%-5s\n", "NODE_ID", "NODE_NAME", "IP", "PORT", "VOTING");
    for (uint32 i = 0; i < res.node_count; i++) {
        if (!cm_bitmap64_exist(&cluster_bitmap, i)) {
            continue;
        }
        printf("%7u     %-40s%-40s%-12u%-5s\n", i, res.node_info[i].name, res.node_info[i].ip, res.node_info[i].port,
            cluster_is_voting == OG_TRUE ? "TRUE" : "FALSE");
    }

    return OG_SUCCESS;
}

static status_t cms_resgrp_list_server(char* err_info, uint32 err_len)
{
    cms_tool_msg_req_resgrp_list_t req = {0};
    cms_tool_msg_res_resgrp_list_t res = {0};
    cms_tool_req_common_init(&req.head, CMS_TOOL_MSG_REQ_RESGRP_LIST, sizeof(cms_tool_msg_req_resgrp_list_t));
    status_t ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_resgrp_list_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        errno_t err = strcpy_sp(err_info, CMS_INFO_BUFFER_SIZE, res.info);
        cms_securec_check(err);
        return OG_ERROR;
    }
    printf("RESOURCE_GROUP\n");
    for (uint32 i = 0; i < res.resgrp_cnt; i++) {
        printf("%s\n", res.resgrp_name[i]);
    }
    return OG_SUCCESS;
}

static status_t cms_tool_resgrp_list_adapte_dbs(void)
{
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        return OG_SUCCESS;
    }
    if (cms_uds_cli_check_server_online() == OG_SUCCESS) {
        CMS_LOG_INF("cms srv online, node list cmd send to srv exec.");
        char err_info[CMS_INFO_BUFFER_SIZE] = {0};
        if (cms_resgrp_list_server(err_info, CMS_INFO_BUFFER_SIZE) != OG_SUCCESS) {
            CMS_LOG_ERR("%s, cms resgrp list failed.", err_info);
        } else {
            CMS_LOG_INF("cms resgrp list succeed.");
        }
        return OG_EAGAIN; // indicate cms tool cmd already proc
    } else {
        CMS_LOG_INF("cms srv not online, node list cmd exec local.");
        if (cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

int32 cms_resgrp_list(int32 argc, char* argv[])
{
    if (cms_tool_resgrp_list_adapte_dbs() != OG_SUCCESS) {
        return OG_SUCCESS;
    }

    if (cms_load_gcc() != OG_SUCCESS) {
        printf("cms load gcc failed.\n");
        return OG_SUCCESS;
    }
    const cms_gcc_t* gcc = cms_get_read_gcc();
    if (gcc->head.magic != CMS_GCC_HEAD_MAGIC) {
        printf("gcc is invalid.");
        cms_release_gcc(&gcc);
        return OG_SUCCESS;
    }

    printf("RESOURCE_GROUP\n");
    for (uint32 i = 0; i < CMS_MAX_RESOURCE_GRP_COUNT; i++) {
        const cms_resgrp_t* resgrp = &gcc->resgrp[i];
        if (resgrp->magic != CMS_GCC_RES_GRP_MAGIC) {
            continue;
        }
        printf("%s\n", resgrp->name);
    }

    cms_release_gcc(&gcc);
    return OG_SUCCESS;
}

static status_t cms_res_list_server(int argc, char* grp_name, char* err_info, uint32 err_len)
{
    cms_tool_msg_req_res_list_t req = {0};
    cms_tool_msg_res_res_list_t res = {0};
    cms_tool_req_common_init(&req.head, CMS_TOOL_MSG_REQ_RES_LIST, sizeof(cms_tool_msg_req_res_list_t));
    status_t ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_res_list_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        errno_t err = strcpy_sp(err_info, CMS_INFO_BUFFER_SIZE, res.info);
        cms_securec_check(err);
        return OG_ERROR;
    }
    printf("%-20s%-20s%-24s%-20s%-20s%-20s%-20s%-20s%-20s%-20s%s\n",
        "RESOURCE_NAME", "RESOURCE_TYPE", "RESOURCE_GROUP_NAME", "START_TIMEOUT(ms)", "STOP_TIMEOUT(ms)",
        "CHECK_TIMEOUT(ms)", "CHECK_INTERVAL(ms)", "HB_TIMEOUT(ms)", "RESTART_TIMES", "RESTART_INTERVAL", "SCRIPT");
    for (uint32 i = 0; i < res.res_count; i++) {
        if (argc == 4 && (strcmp(res.res_info[i].grp_name, grp_name) != 0)) {
            continue;
        }
        printf("%-20s%-20s%-24s%17u   %16u    %17u   %18u  %14u  %13d  %16u      %s\n",
            res.res_info[i].name, res.res_info[i].type, res.res_info[i].grp_name, res.res_info[i].start_timeout,
            res.res_info[i].stop_timeout, res.res_info[i].check_timeout, res.res_info[i].check_interval,
            res.res_info[i].hb_timeout, res.res_info[i].restart_times, res.res_info[i].restart_interval,
            res.res_info[i].script);
    }
    return OG_SUCCESS;
}

static status_t cms_tool_res_list_adapte_dbs(int argc, char* grp_name)
{
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        return OG_SUCCESS;
    }
    if (cms_uds_cli_check_server_online() == OG_SUCCESS) {
        CMS_LOG_INF("cms srv online, res list cmd send to srv exec.");
        char err_info[CMS_INFO_BUFFER_SIZE] = {0};
        if (cms_res_list_server(argc, grp_name, err_info, CMS_INFO_BUFFER_SIZE) != OG_SUCCESS) {
            CMS_LOG_ERR("%s, cms res list failed.", err_info);
        } else {
            CMS_LOG_INF("cms res list succeed.");
        }
        return OG_EAGAIN; // indicate cms tool cmd already proc
    } else {
        CMS_LOG_INF("cms srv not online, res list cmd exec local.");
        if (cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

int32 cms_res_list(int32 argc, char* argv[])
{
    if (cms_tool_res_list_adapte_dbs(argc, argv[3]) != OG_SUCCESS) {
        return OG_SUCCESS;
    }
    if (cms_load_gcc() != OG_SUCCESS) {
        printf("cms load gcc failed.\n");
        OG_LOG_RUN_ERR("cms load gcc failed.");
        return OG_SUCCESS;
    }
    const cms_gcc_t* gcc = cms_get_read_gcc();
    if (gcc->head.magic != CMS_GCC_HEAD_MAGIC) {
        printf("gcc is invalid.");
        OG_LOG_RUN_ERR("gcc is invalid.");
        cms_release_gcc(&gcc);
        return OG_SUCCESS;
    }

    printf("%-20s%-20s%-24s%-20s%-20s%-20s%-20s%-20s%-20s%-20s%s\n",
        "RESOURCE_NAME", "RESOURCE_TYPE", "RESOURCE_GROUP_NAME", "START_TIMEOUT(ms)", "STOP_TIMEOUT(ms)",
        "CHECK_TIMEOUT(ms)", "CHECK_INTERVAL(ms)", "HB_TIMEOUT(ms)", "RESTART_TIMES", "RESTART_INTERVAL", "SCRIPT");

    for (uint32 i = 0; i < CMS_MAX_RESOURCE_COUNT; i++) {
        const cms_res_t* res = &gcc->res[i];
        if (res->magic != CMS_GCC_RES_MAGIC) {
            continue;
        }

        if (cms_rbps_res_is_disabled(res->name, res->type)) {
            continue;
        }

        if (argc == 4 && (strcmp(gcc->resgrp[res->grp_id].name, argv[3]) != 0)) {
            continue;
        }

        printf("%-20s%-20s%-24s%17u   %16u    %17u   %18u  %14u  %13d  %16u      %s\n",
            res->name, res->type, gcc->resgrp[res->grp_id].name, res->start_timeout, res->stop_timeout,
            res->check_timeout, res->check_interval, res->hb_timeout, res->restart_times, res->restart_interval,
            res->script);
    }

    cms_release_gcc(&gcc);
    OG_LOG_RUN_INF("cms res -list succ.");
    return OG_SUCCESS;
}

static status_t cms_tool_get_res_stat_list(uint32 res_id, cms_tool_res_stat_list_t* res_list)
{
    cms_tool_msg_req_get_res_stat_t req = {0};
    cms_tool_msg_res_get_res_stat_t res = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    req.head.msg_size = sizeof(cms_tool_msg_req_get_res_stat_t);
    req.head.msg_type = CMS_TOOL_MSG_REQ_GET_RES_STAT;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.msg_version = CMS_MSG_VERSION;
    req.res_id = res_id;

    status_t ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_get_res_stat_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("%s, cms send to server failed, try again.\n", err_info);
        return OG_ERROR;
    }

    if (res.result != OG_SUCCESS) {
        CMS_LOG_ERR("cms server get res stat failed, ret %u.\n", res.result);
        return OG_ERROR;
    }

    errno_t err = memcpy_s(res_list, sizeof(cms_tool_res_stat_list_t), &res.stat, sizeof(cms_tool_res_stat_list_t));
    if (err != EOK) {
        CMS_LOG_ERR("memcpy failed, errno %d", errno);
        return OG_ERROR;
    }

    OG_LOG_DEBUG_INF("get res stat succ, inst count %d", res_list->inst_count);
    return OG_SUCCESS;
}

static status_t cms_tool_get_gcc_info(cms_tool_msg_res_get_gcc_t* res)
{
    cms_tool_msg_req_get_gcc_t req = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    req.head.msg_size = sizeof(cms_tool_msg_req_get_gcc_t);
    req.head.msg_type = CMS_TOOL_MSG_REQ_GET_GCC_INFO;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.msg_version = CMS_MSG_VERSION;

    status_t ret = cms_send_to_server(&req.head, &res->head, sizeof(cms_tool_msg_res_get_gcc_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("%s, cms send to server failed, try again.\n", err_info);
        return OG_ERROR;
    }

    if (res->result != OG_SUCCESS) {
        CMS_LOG_ERR("cms server get res stat failed, ret %u.\n", res->result);
        return OG_ERROR;
    }
    OG_LOG_DEBUG_INF("get gcc info succ");
    return OG_SUCCESS;
}

static bool32 cms_cmd_msg_res_is_vip(const cms_msg_res_t *res)
{
    if (res == NULL) {
        return OG_FALSE;
    }
    if (res->type[0] != '\0' &&
        (cm_strcmpi(res->type, CMS_RES_TYPE_VIP) == 0 || cm_strcmpi(res->type, CMS_RES_TYPE_SCANVIP) == 0)) {
        return OG_TRUE;
    }
    if (cm_strcmpni(res->name, "scanvip", 7) == 0) {
        return OG_TRUE;
    }
    return (cm_strcmpni(res->name, "vip", 3) == 0);
}

/* cms_stat -res vip|scanvip: filter by type/prefix; otherwise exact resource name. */
static bool32 cms_stat_res_name_match(const char *filter, const char *res_name, const char *res_type)
{
    if (filter == NULL) {
        return OG_TRUE;
    }
    if (cm_strcmpi(filter, res_name) == 0) {
        return OG_TRUE;
    }
    if (cm_strcmpi(filter, "vip") == 0) {
        if (res_type != NULL && cm_strcmpi(res_type, CMS_RES_TYPE_VIP) == 0) {
            return OG_TRUE;
        }
        return (cm_strcmpni(res_name, "vip", 3) == 0 && cm_strcmpni(res_name, "scanvip", 7) != 0);
    }
    if (cm_strcmpi(filter, "scanvip") == 0) {
        if (res_type != NULL && cm_strcmpi(res_type, CMS_RES_TYPE_SCANVIP) == 0) {
            return OG_TRUE;
        }
        return (cm_strcmpni(res_name, "scanvip", 7) == 0);
    }
    return OG_FALSE;
}

static uint32 cms_stat_float_ip_show_node(uint32 run_node, uint32 home_node, uint32 node_count)
{
    uint32 show_node = (run_node != CMS_RES_INVALID_NODE_ID) ? run_node : home_node;
    if (show_node >= node_count) {
        show_node = 0;
    }
    return show_node;
}

static void cms_print_stat_header(void)
{
    printf("%-9s%-10s%-8s%-12s%-14s%-12s%-13s%-14s%-9s%-11s%-11s%-24s%-24s%s\n",
           "NODE_ID", "NAME", "STAT", "PRE_STAT", "TARGET_STAT", "WORK_STAT", "SESSION_ID", "INSTANCE_ID",
           "ROLE", "HOME_NODE", "RUN_NODE", "LAST_CHECK", "HB_TIME", "STAT_CHANGE");
}

static void cms_print_node_str(uint32 node_id, char *buf, uint32 buf_size)
{
    if (node_id == CMS_RES_INVALID_NODE_ID) {
        (void)snprintf_s(buf, buf_size, buf_size - 1, "-");
    } else {
        (void)snprintf_s(buf, buf_size, buf_size - 1, "%u", node_id);
    }
}

static status_t cms_stat_from_server()
{
    cms_tool_msg_res_get_gcc_t res_gcc = {0};
    OG_RETURN_IFERR(cms_tool_get_gcc_info(&res_gcc));
    cms_print_stat_header();
    uint8 master_node_id = -1;
    for (uint32 i = 0; i < res_gcc.res_count; i++) {
        const cms_msg_res_t* res = &res_gcc.res_list[i];
        if (res->magic != CMS_GCC_RES_MAGIC) {
            continue;
        }
        cms_tool_res_stat_list_t res_list;
        OG_RETURN_IFERR(cms_tool_get_res_stat_list(res->res_id, &res_list));
        master_node_id = res_list.master_inst_id;

        if (cms_cmd_msg_res_is_vip(res)) {
            uint32 show_node = (res->run_node != CMS_RES_INVALID_NODE_ID) ? res->run_node : res->home_node;
            if (show_node >= res_list.inst_count) {
                show_node = 0;
            }
            cms_msg_res_stat_t* res_stat = &res_list.stat_list[show_node];
            char last_check[32];
            char stat_change[32];
            char hb_time[32];
            char home_str[16];
            char run_str[16];
            cms_date2str(res_stat->last_check, last_check, sizeof(last_check));
            cms_date2str(res_stat->last_stat_change, stat_change, sizeof(stat_change));
            cms_date2str(res_stat->hb_time, hb_time, sizeof(hb_time));
            cms_print_node_str(res->home_node, home_str, sizeof(home_str));
            cms_print_node_str(res->run_node, run_str, sizeof(run_str));
            if (cm_now() > res_stat->last_check + res->hb_timeout * MICROSECS_PER_MILLISEC &&
                res_stat->target_stat != CMS_RES_OFFLINE && res_stat->cur_stat != CMS_RES_OFFLINE) {
                res_stat->cur_stat = CMS_RES_UNKNOWN;
            }
            printf("%7u  %-10s%-8s%-12s%-14s%9d   %10lld   %11lld   %-9s%-11s%-11s%-24s%-24s%s\n",
                   show_node, res->name, cms_stat_str(res_stat->cur_stat), cms_stat_str(res_stat->pre_stat),
                   cms_stat_str(res_stat->target_stat), (int32)res_stat->work_stat, (int64)res_stat->session_id,
                   (int64)res_stat->inst_id, "", home_str, run_str, last_check, hb_time, stat_change);
            continue;
        }

        for (uint32 node_id = 0; node_id < res_list.inst_count; node_id++) {
            cms_msg_res_stat_t* res_stat = &res_list.stat_list[node_id];
            if (cm_now() > res_stat->last_check + res->hb_timeout * MICROSECS_PER_MILLISEC &&
                res_stat->target_stat != CMS_RES_OFFLINE && res_stat->cur_stat != CMS_RES_OFFLINE) {
                res_stat->cur_stat = CMS_RES_UNKNOWN;
            }

            char last_check[32];
            char stat_change[32];
            char hb_time[32];
            cms_date2str(res_stat->last_check, last_check, sizeof(last_check));
            cms_date2str(res_stat->last_stat_change, stat_change, sizeof(stat_change));
            cms_date2str(res_stat->hb_time, hb_time, sizeof(hb_time));
            printf("%7u  %-10s%-8s%-12s%-14s%9d   %10lld   %11lld   %-9s%-11s%-11s%-24s%-24s%s\n",
                   node_id, res->name, cms_stat_str(res_stat->cur_stat), cms_stat_str(res_stat->pre_stat),
                   cms_stat_str(res_stat->target_stat), (int32)res_stat->work_stat, (int64)res_stat->session_id,
                   (int64)res_stat->inst_id, master_node_id == node_id ? "REFORMER" : "",
                   "-", "-", last_check, hb_time, stat_change);
        }
    }
    return OG_SUCCESS;
}

int32 cms_stat_cluster(int32 argc, char* argv[])
{
    if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS) {
        if (cms_stat_from_server() == OG_SUCCESS) {
            return OG_SUCCESS;
        } else {
            OG_RETURN_IFERR(cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL));
        }
    }

    cms_res_stat_t res_stat;
    if (cms_load_gcc() != OG_SUCCESS) {
        printf("cms load gcc failed.\n");
        return OG_ERROR;
    }
    OG_RETURN_IFERR(cms_instance_init());

    cms_print_stat_header();
    const cms_gcc_t* gcc = cms_get_read_gcc();
    for (uint32 res_id = 0; res_id < CMS_MAX_RESOURCE_COUNT; res_id++) {
        const cms_res_t* res = &gcc->res[res_id];
        if (res->magic != CMS_GCC_RES_MAGIC) {
            continue;
        }
        if (cms_rbps_res_is_disabled(res->name, res->type)) {
            continue;
        }

        uint8 master_node_id = -1;
        (void)cms_get_res_master(res_id, &master_node_id);

        if (cms_res_is_float_ip_res(res)) {
            uint32 show_node = (res->run_node != CMS_RES_INVALID_NODE_ID) ? res->run_node : res->home_node;
            if (show_node >= gcc->head.node_count) {
                show_node = 0;
            }
            if (get_res_stat(show_node, res_id, &res_stat) != OG_SUCCESS) {
                cms_release_gcc(&gcc);
                printf("get resource stat failed.");
                return OG_ERROR;
            }
            char last_check[32];
            char stat_change[32];
            char hb_time[32];
            char home_str[16];
            char run_str[16];
            cms_date2str(res_stat.last_check, last_check, sizeof(last_check));
            cms_date2str(res_stat.last_stat_change, stat_change, sizeof(stat_change));
            cms_date2str(res_stat.hb_time, hb_time, sizeof(hb_time));
            cms_print_node_str(res->home_node, home_str, sizeof(home_str));
            cms_print_node_str(res->run_node, run_str, sizeof(run_str));
            if (cm_now() > res_stat.last_check + res->hb_timeout * MICROSECS_PER_MILLISEC &&
                res_stat.target_stat != CMS_RES_OFFLINE && res_stat.cur_stat != CMS_RES_OFFLINE) {
                res_stat.cur_stat = CMS_RES_UNKNOWN;
            }
            printf("%7u  %-10s%-8s%-12s%-14s%9d   %10lld   %11lld   %-9s%-11s%-11s%-24s%-24s%s\n",
                   show_node, res->name, cms_stat_str(res_stat.cur_stat), cms_stat_str(res_stat.pre_stat),
                   cms_stat_str(res_stat.target_stat), (int32)res_stat.work_stat, (int64)res_stat.session_id,
                   (int64)res_stat.inst_id, "", home_str, run_str, last_check, hb_time, stat_change);
            continue;
        }

        for (uint32 node_id = 0; node_id < gcc->head.node_count; node_id++) {
            const cms_node_def_t* node_def = &gcc->node_def[node_id];
            if (node_def->magic != CMS_GCC_NODE_MAGIC) {
                continue;
            }
            if (get_res_stat(node_id, res_id, &res_stat) != OG_SUCCESS) {
                cms_release_gcc(&gcc);
                printf("get resource stat failed.");
                return OG_ERROR;
            }

            if (cm_now() > res_stat.last_check + res->hb_timeout * MICROSECS_PER_MILLISEC &&
                res_stat.target_stat != CMS_RES_OFFLINE && res_stat.cur_stat != CMS_RES_OFFLINE) {
                res_stat.cur_stat = CMS_RES_UNKNOWN;
            }

            char last_check[32];
            char stat_change[32];
            char hb_time[32];
            cms_date2str(res_stat.last_check, last_check, sizeof(last_check));
            cms_date2str(res_stat.last_stat_change, stat_change, sizeof(stat_change));
            cms_date2str(res_stat.hb_time, hb_time, sizeof(hb_time));
            printf("%7u  %-10s%-8s%-12s%-14s%9d   %10lld   %11lld   %-9s%-11s%-11s%-24s%-24s%s\n",
                   node_id, res->name, cms_stat_str(res_stat.cur_stat), cms_stat_str(res_stat.pre_stat),
                   cms_stat_str(res_stat.target_stat), (int32)res_stat.work_stat, (int64)res_stat.session_id,
                   (int64)res_stat.inst_id, master_node_id == node_id ? "REFORMER" : "", "-", "-",
                   last_check, hb_time, stat_change);
        }
    }

    cms_release_gcc(&gcc);
    return OG_SUCCESS;
}

static const cms_msg_res_t* cms_find_from_gcc_info(const cms_tool_msg_res_get_gcc_t* res_gcc, const char* name)
{
    const cms_msg_res_t* res = NULL;
    for (uint32 res_id = 0; res_id < res_gcc->res_count; res_id++) {
        if (res_gcc->res_list[res_id].magic == CMS_GCC_RES_MAGIC &&
            cm_strcmpi(res_gcc->res_list[res_id].name, name) == 0) {
            res = &res_gcc->res_list[res_id];
            break;
        }
    }
    return res;
}

static status_t cms_stat_res_from_server(char* name)
{
    cms_tool_msg_res_get_gcc_t res_gcc = {0};
    OG_RETURN_IFERR(cms_tool_get_gcc_info(&res_gcc));
    if (name != NULL && cms_find_from_gcc_info(&res_gcc, name) == NULL &&
        cm_strcmpi(name, "vip") != 0 && cm_strcmpi(name, "scanvip") != 0) {
        printf("resource [%s] not found.\n", name);
        return OG_ERROR;
    }

    char last_check[32];
    char stat_change[32];
    uint32 matched = 0;
    printf("%-10s%-32s%-12s%-12s%-14s%-12s%-27s%s\n",
           "NODE_ID", "RESOURCE_NAME", "STAT", "PRE_STAT", "TARGET_STAT", "WORK_STAT", "LAST_CHECK", "STAT_CHANGE");

    for (uint32 id = 0; id < res_gcc.res_count; id++) {
        const cms_msg_res_t* res = &res_gcc.res_list[id];
        if (res->magic != CMS_GCC_RES_MAGIC ||
            !cms_stat_res_name_match(name, res->name, res->type)) {
            continue;
        }
        matched++;
        cms_tool_res_stat_list_t res_list;
        OG_RETURN_IFERR(cms_tool_get_res_stat_list(res->res_id, &res_list));

        /* Float-IP: one cluster row (holder), not per-node like db/dss. */
        if (cms_cmd_msg_res_is_vip(res)) {
            uint32 show_node = cms_stat_float_ip_show_node(res->run_node, res->home_node, res_gcc.node_count);
            cms_msg_res_stat_t* res_stat = &res_list.stat_list[show_node];
            if (res_stat->cur_stat != CMS_RES_OFFLINE &&
                cm_now() > res_stat->last_check + res->hb_timeout * MICROSECS_PER_MILLISEC) {
                res_stat->cur_stat = CMS_RES_UNKNOWN;
            }
            cms_date2str(res_stat->last_check, last_check, sizeof(last_check));
            cms_date2str(res_stat->last_stat_change, stat_change, sizeof(stat_change));
            printf("%-10u%-32s%-12s%-12s%-14s%-12d%-27s%s\n",
                   show_node, res->name, cms_stat_str(res_stat->cur_stat), cms_stat_str(res_stat->pre_stat),
                   cms_stat_str(res_stat->target_stat), (int32)res_stat->work_stat, last_check, stat_change);
            continue;
        }

        for (uint32 node_id = 0; node_id < res_gcc.node_count; node_id++) {
            const cms_msg_node_def_t *node_def = &res_gcc.node_def_list[node_id];
            if (node_def->magic != CMS_GCC_NODE_MAGIC) {
                continue;
            }

            cms_msg_res_stat_t* res_stat = &res_list.stat_list[node_id];
            if (res_stat->cur_stat != CMS_RES_OFFLINE &&
                cm_now() > res_stat->last_check + res->hb_timeout * MICROSECS_PER_MILLISEC) {
                res_stat->cur_stat = CMS_RES_UNKNOWN;
            }

            cms_date2str(res_stat->last_check, last_check, sizeof(last_check));
            cms_date2str(res_stat->last_stat_change, stat_change, sizeof(stat_change));
            printf("%-10u%-32s%-12s%-12s%-14s%-12d%-27s%s\n",
                   node_id, res->name, cms_stat_str(res_stat->cur_stat), cms_stat_str(res_stat->pre_stat),
                   cms_stat_str(res_stat->target_stat), (int32)res_stat->work_stat, last_check, stat_change);
        }
    }
    if (name != NULL && matched == 0) {
        printf("resource [%s] not found.\n", name);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

int32 cms_stat_res(int32 argc, char* argv[])
{
    char* name = (argc == 4 ? argv[3] : NULL);
    if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS) {
        OG_RETURN_IFSUC(cms_stat_res_from_server(name)); // if success, return.
        OG_RETURN_IFERR(cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL));
    }

    char last_check[32];
    char stat_change[32];
    cms_res_stat_t res_stat;

    OG_RETURN_IFERR(cms_tool_init());

    const cms_gcc_t* gcc = cms_get_read_gcc();
    if (name != NULL && cms_find_res(gcc, name) == NULL &&
        cm_strcmpi(name, "vip") != 0 && cm_strcmpi(name, "scanvip") != 0) {
        printf("resource [%s] not found.\n", name);
        cms_release_gcc(&gcc);
        return OG_ERROR;
    }

    uint32 matched = 0;
    printf("%-10s%-32s%-12s%-12s%-14s%-12s%-27s%s\n",
           "NODE_ID", "RESOURCE_NAME", "STAT", "PRE_STAT", "TARGET_STAT", "WORK_STAT", "LAST_CHECK", "STAT_CHANGE");

    for (uint32 id = 0; id < CMS_MAX_RESOURCE_COUNT; id++) {
        const cms_res_t* res = &gcc->res[id];
        if (res->magic != CMS_GCC_RES_MAGIC ||
            !cms_stat_res_name_match(name, res->name, res->type)) {
            continue;
        }
        if (cms_rbps_res_is_disabled(res->name, res->type)) {
            continue;
        }
        matched++;

        /* Float-IP: one cluster row (holder), not per-node like db/dss. */
        if (cms_res_is_float_ip_res(res)) {
            uint32 show_node = cms_stat_float_ip_show_node(res->run_node, res->home_node, gcc->head.node_count);
            if (get_res_stat(show_node, id, &res_stat) != OG_SUCCESS) {
                cms_release_gcc(&gcc);
                printf("get resource stat failed.");
                return OG_ERROR;
            }
            if (res_stat.cur_stat != CMS_RES_OFFLINE &&
                cm_now() > res_stat.last_check + res->hb_timeout * MICROSECS_PER_MILLISEC) {
                res_stat.cur_stat = CMS_RES_UNKNOWN;
            }
            cms_date2str(res_stat.last_check, last_check, sizeof(last_check));
            cms_date2str(res_stat.last_stat_change, stat_change, sizeof(stat_change));
            printf("%-10u%-32s%-12s%-12s%-14s%-12d%-27s%s\n",
                   show_node, res->name, cms_stat_str(res_stat.cur_stat), cms_stat_str(res_stat.pre_stat),
                   cms_stat_str(res_stat.target_stat), (int32)res_stat.work_stat, last_check, stat_change);
            continue;
        }

        for (uint32 node_id = 0; node_id < gcc->head.node_count; node_id++) {
            const cms_node_def_t *node_def = &gcc->node_def[node_id];
            if (node_def->magic != CMS_GCC_NODE_MAGIC) {
                continue;
            }

            if (get_res_stat(node_id, id, &res_stat) != OG_SUCCESS) {
                cms_release_gcc(&gcc);
                printf("get resource stat failed.");
                return OG_ERROR;
            }

            if (res_stat.cur_stat != CMS_RES_OFFLINE &&
                cm_now() > res_stat.last_check + res->hb_timeout * MICROSECS_PER_MILLISEC) {
                res_stat.cur_stat = CMS_RES_UNKNOWN;
            }

            cms_date2str(res_stat.last_check, last_check, sizeof(last_check));
            cms_date2str(res_stat.last_stat_change, stat_change, sizeof(stat_change));
            printf("%-10u%-32s%-12s%-12s%-14s%-12d%-27s%s\n",
                   node_id, res->name, cms_stat_str(res_stat.cur_stat), cms_stat_str(res_stat.pre_stat),
                   cms_stat_str(res_stat.target_stat), (int32)res_stat.work_stat, last_check, stat_change);
        }
    }

    if (name != NULL && matched == 0) {
        printf("resource [%s] not found.\n", name);
        cms_release_gcc(&gcc);
        return OG_ERROR;
    }

    cms_release_gcc(&gcc);
    return OG_SUCCESS;
}

static status_t cms_stat_node_from_server(uint32 sp_node_id)
{
    cms_tool_msg_res_get_gcc_t res_gcc = {0};
    OG_RETURN_IFERR(cms_tool_get_gcc_info(&res_gcc));
    uint16 master = res_gcc.master_node_id;
    printf("%-10s%-32s%-14s\n",
           "NODE_ID", "NODE_NAME", "ROLE");
    for (uint32 node_id = 0; node_id < res_gcc.node_count; node_id++) {
        const cms_msg_node_def_t* node_def = &res_gcc.node_def_list[node_id];
        if (node_def->magic != CMS_GCC_NODE_MAGIC ||
           (sp_node_id != CMS_MAX_NODE_COUNT && node_id != sp_node_id)) {
            continue;
        }
        printf("%7u   %-32s%-14s\n",
            node_id, node_def->name, master == node_id ? "server" : "agent");
    }

    return OG_SUCCESS;
}

int32 cms_stat_node(int32 argc, char* argv[])
{
    uint32 sp_node_id = CMS_MAX_NODE_COUNT;
    if (argc == 4) {
        sp_node_id = atoi(argv[3]);
    }
    if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS) {
        if (cms_stat_node_from_server(sp_node_id) == OG_SUCCESS) {
            return OG_SUCCESS;
        } else {
            OG_RETURN_IFERR(cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL));
        }
    }

    if (cms_load_gcc() != OG_SUCCESS) {
        printf("cms load gcc failed.\n");
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(cms_instance_init());

    printf("%-10s%-32s%-14s\n",
           "NODE_ID", "NODE_NAME", "ROLE");

    uint16 master;
    if (cms_get_master_node(&master) != OG_SUCCESS) {
        master = -1;
    }

    const cms_gcc_t* gcc = cms_get_read_gcc();
    for (uint32 node_id = 0; node_id < gcc->head.node_count; node_id++) {
        const cms_node_def_t* node_def = &gcc->node_def[node_id];
        if (node_def->magic != CMS_GCC_NODE_MAGIC ||
           (sp_node_id != CMS_MAX_NODE_COUNT && node_id != sp_node_id)) {
            continue;
        }
        printf("%7u   %-32s%-14s\n",
            node_id, node_def->name, master == node_id ? "server" : "agent");
    }

    cms_release_gcc(&gcc);
    return OG_SUCCESS;
}

static status_t cms_stat_server_from_server(uint16 sp_node_id)
{
    cms_tool_msg_res_get_gcc_t res_gcc = {0};
    OG_RETURN_IFERR(cms_tool_get_gcc_info(&res_gcc));
    cms_tool_msg_req_get_srv_stat_t req = {0};
    cms_tool_msg_res_get_srv_stat_t res = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    req.head.msg_type = CMS_TOOL_MSG_REQ_GET_SRV_STAT;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.msg_size = sizeof(cms_tool_msg_req_get_srv_stat_t);
    req.head.msg_version = CMS_MSG_VERSION;

    printf("%-10s%-10s%-10s%-10s%-12s\n", "NODE_ID", "SRV_READY", "SEND_QUE", "RECV_QUE", "TIME_GAP(ms)");
    for (uint32 node_id = 0; node_id < res_gcc.node_count; node_id++) {
        if (res_gcc.node_def_list[node_id].magic != CMS_GCC_NODE_MAGIC ||
            (sp_node_id != CMS_MAX_NODE_COUNT && node_id != sp_node_id)) {
            continue;
        }
        req.target_node = node_id;
        if (cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_get_srv_stat_t),
            CMS_CLIENT_REQUEST_TIMEOUT, err_info) != OG_SUCCESS || res.result != OG_SUCCESS) {
            CMS_LOG_ERR("cms stat server node(%u) failed, ret %d, err_info(%s).\n", node_id, res.result, err_info);
            continue;
        }

        printf("%-10u%-10s%-10llu%-10llu%-12lld\n", node_id, res.server_stat_ready == OG_TRUE ? "TRUE" : "FALSE",
            res.send_que_count, res.recv_que_count, res.cluster_gap / 1000);
    }
    return OG_SUCCESS;
}

int32 cms_stat_server(int32 argc, char* argv[])
{
    uint16 sp_node_id = CMS_MAX_NODE_COUNT;
    if (argc == 4) {
        if (cm_str2uint16(argv[3], &sp_node_id) != OG_SUCCESS) {
            printf("node_id is invalid, get server stat failed.\n");
            return OG_SUCCESS;
        }
        if (sp_node_id >= CMS_MAX_NODE_COUNT) {
            printf("node_id is out of range, get server stat failed.\n");
            return OG_SUCCESS;
        }
    }
    if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS) {
        if (cms_stat_server_from_server(sp_node_id) == OG_SUCCESS) {
            return OG_SUCCESS;
        } else {
            OG_RETURN_IFERR(cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL));
        }
    }
    cms_tool_msg_req_get_srv_stat_t req = {0};
    cms_tool_msg_res_get_srv_stat_t res = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};

    OG_RETURN_IFERR(cms_load_gcc());
    const cms_gcc_t* gcc = cms_get_read_gcc();
    req.head.msg_type = CMS_TOOL_MSG_REQ_GET_SRV_STAT;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.msg_size = sizeof(cms_tool_msg_req_get_srv_stat_t);
    req.head.msg_version = CMS_MSG_VERSION;

    printf("%-10s%-10s%-10s%-10s%-12s\n", "NODE_ID", "SRV_READY", "SEND_QUE", "RECV_QUE", "TIME_GAP(ms)");
    for (uint32 node_id = 0; node_id < gcc->head.node_count; node_id++) {
        if (gcc->node_def[node_id].magic != CMS_GCC_NODE_MAGIC ||
            (sp_node_id != CMS_MAX_NODE_COUNT && node_id != sp_node_id)) {
            continue;
        }
        req.target_node = node_id;
        if (cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_get_srv_stat_t),
            CMS_CLIENT_REQUEST_TIMEOUT, err_info) != OG_SUCCESS || res.result != OG_SUCCESS) {
            continue;
        }

        printf("%-10u%-10s%-10llu%-10llu%-12lld\n", node_id, res.server_stat_ready == OG_TRUE ? "TRUE" : "FALSE",
            res.send_que_count, res.recv_que_count, res.cluster_gap / 1000);
    }
    cms_release_gcc(&gcc);
    return OG_SUCCESS;
}

void cms_print_iostat_inner(cms_tool_msg_res_iostat_t *res, char *msg_name, uint8 msg_type)
{
    if ((res->detail[msg_type].back_good + res->detail[msg_type].back_bad) != 0) {
        printf("%-35s  %-12lld  %-12lld  %-12lld  %-20lld  "
            "%-20lld  %-20lld  %-20lld \n",
            msg_name, res->detail[msg_type].start, res->detail[msg_type].back_good, res->detail[msg_type].back_bad,
            res->detail[msg_type].total_time / (res->detail[msg_type].back_good + res->detail[msg_type].back_bad),
            res->detail[msg_type].max_time, res->detail[msg_type].min_time, res->detail[msg_type].total_time);
    } else {
        printf("%-35s  %-12lld  %-12lld  %-12lld  %-20lld  "
            "%-20lld  %-20lld  %-20lld \n",
            msg_name, res->detail[msg_type].start, res->detail[msg_type].back_good, res->detail[msg_type].back_bad,
            res->detail[msg_type].total_time / (res->detail[msg_type].back_good + res->detail[msg_type].back_bad + 1),
            res->detail[msg_type].max_time, res->detail[msg_type].min_time, res->detail[msg_type].total_time);
    }
}

void cms_print_iostat(cms_tool_msg_res_iostat_t *res_msg, uint8 msg_type)
{
    cms_print_iostat_inner(res_msg, g_cms_iostat_type[msg_type].msg_name, msg_type);
}

void cms_print_index(void)
{
    char *msg_type = "MSG_TYPE";
    char *msg_all = "MSG_ALL";
    char *back_good = "BACK_GOOD";
    char *back_bad = "BACK_BAD";
    char *avg_us = "AVG_US";
    char *max_us = "MAX_US";
    char *min_us = "MIN_US";
    char *total_us = "TOTAL_US";
    printf("%-35s  %-12s  %-12s  %-12s  %-20s  %-20s  %-20s  %-20s \n", msg_type, msg_all, back_good, back_bad, avg_us,
        max_us, min_us, total_us);
}

void cms_print_disk_iostat(cms_tool_msg_res_disk_iostat_t *res_msg)
{
    if (res_msg->detail.disk_io_slow == OG_TRUE) {
        printf("%llu\n", res_msg->detail.avg_ms);
    } else {
        printf("0\n");
    }
}

int32 cms_iostat(int32 argc, char *argv[])
{
    status_t ret = OG_SUCCESS;
    cms_tool_msg_req_iostat_t req = {0};
    cms_tool_msg_res_iostat_t res = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_GET_IOSTAT;
    req.head.msg_size = sizeof(cms_tool_msg_req_iostat_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_iostat_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret != OG_SUCCESS) {
        printf("%s, iostat failed.\n", err_info);
        return OG_ERROR;
    }
    if (res.result != OG_SUCCESS) {
        printf("get iostat failed.\n");
        return OG_ERROR;
    }

    cms_print_index();
    for (uint8 i = 0; i < CMS_IO_COUNT; i++) {
        cms_print_iostat(&res, i);
    }
    return OG_SUCCESS;
}

int32 cms_iostat_reset(int32 argc, char *argv[])
{
    status_t ret = OG_SUCCESS;
    cms_tool_msg_req_reset_iostat_t req = {0};
    cms_tool_msg_res_reset_iostat_t res = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_RESET_IOSTAT;
    req.head.msg_size = sizeof(cms_tool_msg_req_reset_iostat_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_reset_iostat_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret != OG_SUCCESS) {
        printf("%s, reset iostat failed.\n", err_info);
        return OG_ERROR;
    }
    if (res.result != OG_SUCCESS) {
        printf("reset iostat failed.\n");
        return OG_ERROR;
    }
    printf("reset cms iostat success.\n");
    return OG_SUCCESS;
}

int32 cms_local_disk_iostat(int32 argc, char *argv[])
{
    status_t ret = OG_SUCCESS;
    cms_tool_msg_req_disk_iostat_t req = {0};
    cms_tool_msg_res_disk_iostat_t res = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    req.head.msg_type = CMS_TOOL_MSG_REQ_GET_DISK_IOSTAT;
    req.head.msg_size = sizeof(cms_tool_msg_req_disk_iostat_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_disk_iostat_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret != OG_SUCCESS) {
        printf("%s, disk iostat failed.\n", err_info);
        return OG_ERROR;
    }
    if (res.result != OG_SUCCESS) {
        printf("get disk iostat failed.\n");
        return OG_ERROR;
    }
    cms_print_disk_iostat(&res);
    return OG_SUCCESS;
}

static double cms_disk_usage_bytes_to_gib(uint64 bytes)
{
    return (double)bytes / CMS_DISK_USAGE_GIB_BYTES;
}

static void CmsPrintDiskUsageItem(CmsDiskUsageItemT *item)
{
    const char *type = (item->item_type == CMS_DISK_USAGE_TYPE_LOCAL) ? "LOCAL" : "DSS";
    char time_str[OG_MAX_TIME_STRLEN] = {0};
    if (item->last_check_time != 0) {
        cms_date2str(item->last_check_time, time_str, sizeof(time_str));
    } else {
        errno_t err = strcpy_sp(time_str, sizeof(time_str), "NA");
        if (err != EOK) {
            time_str[0] = '\0';
        }
    }

    if (item->valid == OG_FALSE) {
        return;
    }

    if (item->collect_success != OG_TRUE) {
        printf("%-6s %-12s %-32s %-10s %-10s %-10s %-8s %-9u %-8s %-20s %s\n",
            type, item->name, item->source, "NA", "NA", "NA", "NA", item->threshold_percent, "ERROR", time_str,
            item->info);
        return;
    }

    printf("%-6s %-12s %-32s %-10.3f %-10.3f %-10.3f %-8.3f %-9u %-8s %-20s %s\n",
        type, item->name, item->source, cms_disk_usage_bytes_to_gib(item->total_bytes),
        cms_disk_usage_bytes_to_gib(item->used_bytes), cms_disk_usage_bytes_to_gib(item->free_bytes),
        (double)item->use_percent_x1000 / CMS_DISK_USAGE_PERCENT_PRECISION, item->threshold_percent,
        item->alarm == OG_TRUE ? "WARN" : "OK", time_str, item->info);
}

static void CmsPrintDiskUsage(CmsToolMsgResDiskUsageT *resMsg)
{
    CmsDiskUsageSnapshotT *snapshot = &resMsg->snapshot;
    printf("DISK_USAGE_CHECK_INTERVAL = %u\n", snapshot->interval_sec);
    printf("DISK_USAGE_THRESHOLD = %u\n", snapshot->threshold_percent);
    printf("DISK_USAGE_PROTECT_ENABLE = %s\n",
        snapshot->write_protect_config.protect_enabled == OG_TRUE ? "TRUE" : "FALSE");
    printf("DISK_USAGE_WRITE_PROTECT_COOLDOWN = %u\n", snapshot->write_protect_config.cooldown_sec);
    printf("DISK_USAGE_WRITE_PROTECT_STATE = %s\n", snapshot->write_protect_config.state);
    printf("%-6s %-12s %-32s %-10s %-10s %-10s %-8s %-9s %-8s %-20s %s\n",
        "TYPE", "NAME", "SOURCE", "TOTAL_GB", "USED_GB", "FREE_GB", "USE%", "THRESHOLD", "STATUS",
        "LAST_CHECK", "INFO");
    CmsPrintDiskUsageItem(&snapshot->local);
    for (uint32 i = 0; i < snapshot->dss_count; i++) {
        CmsPrintDiskUsageItem(&snapshot->dss[i]);
    }
}

static int32 cms_query_disk_usage(CmsToolMsgResDiskUsageT *res, const char *operation)
{
    status_t ret = OG_SUCCESS;
    CmsToolMsgReqDiskUsageT req = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_GET_DISK_USAGE;
    req.head.msg_size = sizeof(CmsToolMsgReqDiskUsageT);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    ret = cms_send_to_server(&req.head, &res->head, sizeof(CmsToolMsgResDiskUsageT),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret != OG_SUCCESS) {
        printf("%s, %s failed.\n", err_info, operation);
        return OG_ERROR;
    }
    if (res->result != OG_SUCCESS) {
        printf("get disk usage failed.\n");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static const char *cms_disk_write_protect_get_set_key(const char *item)
{
    if (strcmp(item, "threshold") == 0) {
        return "_DISK_USAGE_THRESHOLD";
    }
    if (strcmp(item, "cooldown") == 0) {
        return "_DISK_USAGE_READONLY_COOLDOWN";
    }
    if (strcmp(item, "interval") == 0) {
        return "_DISK_USAGE_CHECK_INTERVAL";
    }
    return NULL;
}

static const char *cms_disk_write_protect_normalize_value(const char *key, const char *value)
{
    if (strcmp(key, "_DISK_USAGE_PROTECT_ENABLE") == 0) {
        if (cm_strcmpi(value, "TRUE") == 0) {
            return "TRUE";
        }
        if (cm_strcmpi(value, "FALSE") == 0) {
            return "FALSE";
        }
    }
    return value;
}

static int32 cms_disk_write_protect_update_config(const char *key, const char *value)
{
    const char *normalizedValue = cms_disk_write_protect_normalize_value(key, value);
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    if (cms_disk_usage_update_config(key, normalizedValue, err_info, sizeof(err_info)) != OG_SUCCESS) {
        printf("update disk write protection failed: %s\n", err_info);
        return OG_ERROR;
    }
    printf("update disk write protection succeed, %s = %s\n", key, normalizedValue);
    return OG_SUCCESS;
}

static int32 cms_disk_write_protect_show(void)
{
    CmsToolMsgResDiskUsageT res = {0};
    if (cms_query_disk_usage(&res, "diskreadonly show") != OG_SUCCESS) {
        return OG_ERROR;
    }
    CmsPrintDiskUsage(&res);
    return OG_SUCCESS;
}

static int32 cms_disk_write_protect_disable_now(void)
{
    status_t ret = OG_SUCCESS;
    CmsToolMsgReqDiskWriteProtectDisableT req = {0};
    CmsToolMsgResDiskWriteProtectDisableT res = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_DISK_WRITE_PROTECT_DISABLE;
    req.head.msg_size = sizeof(CmsToolMsgReqDiskWriteProtectDisableT);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    ret = cms_send_to_server(&req.head, &res.head, sizeof(CmsToolMsgResDiskWriteProtectDisableT),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret != OG_SUCCESS) {
        printf("%s, disable disk write protection failed.\n", err_info);
        return OG_ERROR;
    }
    if (res.result != OG_SUCCESS) {
        printf("disable disk write protection failed: %s\n", res.err_info);
        return OG_ERROR;
    }
    printf("disk write protection disabled.\n");
    return OG_SUCCESS;
}

int32 cms_disk_readonly(int32 argc, char *argv[])
{
    if (argc < CMS_DISK_CMD_ARG_WITH_VALUE) {
        printf("invalid diskreadonly argument.\n");
        return OG_ERROR;
    }

    if (strcmp(argv[CMS_DISK_CMD_ARG_VALUE_INDEX], "-show") == 0 &&
        argc == CMS_DISK_CMD_ARG_WITH_VALUE) {
        return cms_disk_write_protect_show();
    }
    if (strcmp(argv[CMS_DISK_CMD_ARG_VALUE_INDEX], "-recover-now") == 0 &&
        argc == CMS_DISK_CMD_ARG_WITH_VALUE) {
        return cms_disk_write_protect_disable_now();
    }
    if (strcmp(argv[CMS_DISK_CMD_ARG_VALUE_INDEX], "-auto_change") == 0 &&
        argc == CMS_DISK_CMD_ARG_WITH_TWO_VALUES) {
        return cms_disk_write_protect_update_config("_DISK_USAGE_PROTECT_ENABLE", argv[CMS_DISK_CMD_ARG_EXTRA_INDEX]);
    }
    if (strcmp(argv[CMS_DISK_CMD_ARG_VALUE_INDEX], "-set") == 0 &&
        argc == CMS_DISK_CMD_ARG_WITH_THREE_VALUES) {
        const char *key = cms_disk_write_protect_get_set_key(argv[CMS_DISK_CMD_ARG_EXTRA_INDEX]);
        if (key == NULL) {
            printf("invalid diskreadonly set item. usage: cms diskreadonly -set threshold|cooldown|interval [VALUE]\n");
            return OG_ERROR;
        }
        return cms_disk_write_protect_update_config(key, argv[CMS_DISK_CMD_ARG_SET_VALUE_INDEX]);
    }

    printf("invalid diskreadonly argument.\n");
    return OG_ERROR;
}

static status_t cms_cmd_proc_start_res(const char* name, cms_msg_scope_t scope, uint16 target_node, uint32 timeout_ms)
{
    CMS_LOG_INF("start resource, name:%s, target_node:%u", name, target_node);
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    cms_tool_msg_req_start_res_t req = {0};
    cms_tool_msg_res_start_res_t res = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_START_RES;
    req.head.msg_size = sizeof(cms_tool_msg_req_start_res_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.src_msg_seq = 0;
    req.scope = scope;
    req.target_node = target_node;
    req.timeout = timeout_ms;
    err = strcpy_sp(req.name, CMS_NAME_BUFFER_SIZE, name);
    if (err != EOK) {
        printf("strcpy name failed, start resource failed.\n");
        return OG_ERROR;
    }

    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_start_res_t),
        timeout_ms, err_info);
    if (ret != OG_SUCCESS) {
        printf("%s, start resource failed.\n", err_info);
        return ret;
    }
    if (res.result != OG_SUCCESS) {
        printf("%s, start resource failed.\n", res.info);
        return OG_ERROR;
    }
    printf("start resource succeed.\n");
    return OG_SUCCESS;
}

int32 cms_res_start_cmd(int32 argc, char *argv[])
{
    uint32 timeout = CMS_CMD_START_ALL_TMOUT_MS;
    cms_res_t res = {0};
    const char* name = argv[3];
    
    uint32 name_len = (uint32)strlen(name);
    if (name_len > CMS_MAX_NAME_LEN) {
        printf("resource name is too long (maximum %u).\n", CMS_MAX_NAME_LEN);
        CMS_LOG_ERR("resource name is too long (maximum %u).", CMS_MAX_NAME_LEN);
        return OG_ERROR;
    }
    if (!cms_check_name_valid(name, name_len)) {
        printf("resource name is invalid.\n");
        CMS_LOG_ERR("resource name is invalid.");
        return OG_ERROR;
    }

    // param 5 is the user-specified timeout period
    if (argc == 5) {
        // Parameter 4 indicates the timeout period set by the user.
        if (cm_str2uint32(argv[4], &timeout) != OG_SUCCESS) {
            printf("timeout value is invalid.\n");
            return OG_ERROR;
        }
    }

    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        if (cms_load_gcc() != OG_SUCCESS) {
            printf("cms load gcc failed.\n");
            CMS_LOG_INF("cms load gcc failed.");
            return OG_ERROR;
        }
        if (cms_get_res_by_name(name, &res) != OG_SUCCESS) {
            printf("resource does not exist.\n");
            return OG_ERROR;
        }
    }

    status_t ret = cms_cmd_proc_start_res(name, CMS_MSG_SCOPE_CLUSTER, OG_MAX_UINT16, timeout);
    if (ret == OG_ERROR) {
        CMS_LOG_ERR("start resource %s failed.\n", name);
    }
    return ret;
}

int32 cms_res_start_with_node(int32 argc, char* argv[])
{
    uint16 node_id = -1;
    cms_res_t res = {0};
    cms_res_stat_t res_stat = {0};
    const char* name = argv[3];

    uint32 name_len = (uint32)strlen(name);
    if (name_len > CMS_MAX_NAME_LEN) {
        printf("resource name is too long (maximum %u).\n", CMS_MAX_NAME_LEN);
        return OG_ERROR;
    }
    
    if (!cms_check_name_valid(name, name_len)) {
        printf("resource name is invalid.\n");
        return OG_ERROR;
    }

    if (cm_str2uint16(argv[5], &node_id) != OG_SUCCESS) {
        printf("node id is invalid.\n");
        return OG_ERROR;
    }

    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        if (cms_load_gcc() != OG_SUCCESS) {
            printf("cms load gcc failed.\n");
            return OG_ERROR;
        }

        if (cms_get_res_by_name(name, &res) != OG_SUCCESS) {
            printf("resource does not exist.\n");
            return OG_ERROR;
        }
        if (cms_rbps_res_is_disabled(res.name, res.type)) {
            printf("rbps disabled by USE_RBP=FALSE, start resource failed.\n");
            return OG_ERROR;
        }
        
        OG_RETURN_IFERR(cms_instance_init());
        if (get_res_stat(node_id, res.res_id, &res_stat) != OG_SUCCESS) {
            printf("get resource stat failed.\n");
            return OG_ERROR;
        }

        /*
         * Float-IP: peer detect may leave a stale ONLINE+JOINED slot on the
         * target while the address is bound elsewhere. Skip client short-circuit
         * and always send start; server ensure_exclusive + local IP check make
         * the operation idempotent.
         */
        if (!cms_res_is_float_ip_res(&res) && res_stat.cur_stat == CMS_RES_ONLINE) {
            if (res_stat.work_stat == RC_JOINING) {
                printf("resource is being started.\n");
                return OG_SUCCESS;
            }
            if (res_stat.work_stat == RC_JOINED) {
                printf("resource has been started already.\n");
                return OG_SUCCESS;
            }
        }
    }
    return cms_cmd_proc_start_res(name, CMS_MSG_SCOPE_NODE, node_id, CMS_CMD_START_ALL_TMOUT_MS);
}

static status_t cms_cmd_proc_stop_res(const char* name, cms_msg_scope_t scope, uint16 target_node)
{
    CMS_LOG_INF("start stop resource, name:%s, target_node:%u", name, target_node);
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    cms_tool_msg_req_stop_res_t req = {0};
    cms_tool_msg_res_stop_res_t res = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_STOP_RES;
    req.head.msg_size = sizeof(cms_tool_msg_req_stop_res_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.src_msg_seq = 0;
    req.scope = scope;
    req.target_node = target_node;
    err = strcpy_sp(req.name, CMS_NAME_BUFFER_SIZE, name);
    if (err != EOK) {
        printf("strcpy name failed, stop resource failed.\n");
        return OG_ERROR;
    }

    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_stop_res_t),
        CMS_CMSTOOL_REQUEST_TIMEOUT, err_info);
    if (ret != OG_SUCCESS) {
        printf("%s, stop resource failed.\n", err_info);
        CMS_LOG_ERR("stop resource failed, ret result.");
        return ret;
    }
    if (res.result != OG_SUCCESS) {
        printf("%s, stop resource failed.\n", res.info);
        CMS_LOG_ERR("stop resource failed, res result.");
        return OG_ERROR;
    }
    printf("stop resource succeed.\n");
    CMS_LOG_INF("stop resource succeed");
    return OG_SUCCESS;
}

int32 cms_res_stop_cmd(int32 argc, char* argv[])
{
    cms_res_t res = {0};
    const char* name = argv[3];
    uint32 name_len = (uint32)strlen(name);
    if (name_len > CMS_MAX_NAME_LEN) {
        printf("resource name is too long (maximum %u), stop resource failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(name, name_len)) {
        printf("resource name is invalid, stop resource failed.\n");
        return OG_SUCCESS;
    }

    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        if (cms_load_gcc() != OG_SUCCESS) {
            printf("cms load gcc failed.\n");
            return OG_SUCCESS;
        }
        if (cms_get_res_by_name(name, &res) != OG_SUCCESS) {
            printf("resource does not exist.\n");
            return OG_ERROR;
        }
    }
    return cms_cmd_proc_stop_res(name, CMS_MSG_SCOPE_CLUSTER, OG_MAX_UINT16);
}

int32 cms_res_stop_with_node(int32 argc, char* argv[])
{
    uint16 node_id = -1;
    cms_res_t res = {0};
    cms_res_stat_t res_stat = {0};
    const char* name = argv[3];

    uint32 name_len = (uint32)strlen(name);
    if (name_len > CMS_MAX_NAME_LEN) {
        printf("resource name is too long (maximum %u).\n", CMS_MAX_NAME_LEN);
        return OG_ERROR;
    }
    
    if (!cms_check_name_valid(name, name_len)) {
        printf("resource name is invalid.\n");
        return OG_ERROR;
    }

    if (cm_str2uint16(argv[5], &node_id) != OG_SUCCESS) {
        printf("node id is invalid.\n");
        return OG_ERROR;
    }

    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        if (cms_load_gcc() != OG_SUCCESS) {
            printf("cms load gcc failed.\n");
            return OG_ERROR;
        }

        if (cms_get_res_by_name(name, &res) != OG_SUCCESS) {
            printf("resource does not exist.\n");
            return OG_ERROR;
        }

        OG_RETURN_IFERR(cms_instance_init());
        if (get_res_stat(node_id, res.res_id, &res_stat) != OG_SUCCESS) {
            printf("get resource stat failed.\n");
            return OG_ERROR;
        }
        
        if (res_stat.cur_stat == CMS_RES_OFFLINE && res_stat.work_stat == RC_JOINING) {
            printf("resource has already been stopped.\n");
            return OG_SUCCESS;
        }
    }

    return cms_cmd_proc_stop_res(name, CMS_MSG_SCOPE_NODE, node_id);
}

int32 cms_res_stop_with_node_force(int32 argc, char* argv[])
{
    uint16 node_id = -1;
    cms_res_t res = {0};
    const char* name = argv[3];

    uint32 name_len = (uint32)strlen(name);
    if (name_len > CMS_MAX_NAME_LEN) {
        printf("resource name is too long (maximum %u).\n", CMS_MAX_NAME_LEN);
        return OG_ERROR;
    }
    
    if (!cms_check_name_valid(name, name_len)) {
        printf("resource name is invalid.\n");
        return OG_ERROR;
    }

    // 5:subscript of the fifth input parameter
    if (cm_str2uint16(argv[5], &node_id) != OG_SUCCESS) {
        printf("node id is invalid.\n");
        return OG_ERROR;
    }

    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        if (cms_load_gcc() != OG_SUCCESS) {
            printf("cms load gcc failed.\n");
            return OG_ERROR;
        }

        if (cms_get_res_by_name(name, &res) != OG_SUCCESS) {
            printf("resource does not exist.\n");
            return OG_ERROR;
        }
    }

    return cms_cmd_proc_stop_res(name, CMS_MSG_SCOPE_NODE_FORCE, node_id);
}

// This function is reserved for optimizing stop server
status_t cms_stop_server(char* err_info)
{
    CMS_LOG_INF("start stop server");
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    cms_tool_msg_req_stop_srv_t req = {0};
    cms_tool_msg_res_stop_srv_t res = {0};
    req.head.msg_type = CMS_TOOL_MSG_REQ_STOP_SRV;
    req.head.msg_size = sizeof(cms_tool_msg_req_stop_srv_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.src_msg_seq = 0;

    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_stop_srv_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    CMS_LOG_INF("start stop server success");
    return ret;
}

int32 cms_server_stop(int32 argc, char* argv[])
{
    status_t ret = OG_SUCCESS;
    bool32 is_start = OG_FALSE;

    ret = cms_check_server_status(&is_start);
    if (ret != OG_SUCCESS) {
        printf("get cms server status failed.\n");
        return ret;
    }

    if (!is_start) {
        printf("cms server is not start.\n");
        return OG_SUCCESS;
    }

    ret = system("ps -ef | grep 'cms server -start' | grep -v grep | awk '{print $2}' | xargs kill -9 2>/dev/null");
    if (ret != 0) {
        printf("stop cms server failed.\n");
        return OG_ERROR;
    }
    printf("stop cms server succeed.\n");
    return OG_SUCCESS;
}

status_t cms_add_res_local(cms_res_desc_t* cms_res_desc)
{
    status_t ret = OG_SUCCESS;
    const char *err_msg = NULL;
    errno_t err = EOK;
    int32 err_code = 0;
    if (cms_lock_gcc_disk() != OG_SUCCESS) {
        CMS_LOG_ERR("cms lock gcc disk failed");
        printf("cms lock gcc disk failed. \n");
        return OG_ERROR;
    }
    ret = cms_add_res(cms_res_desc->name, cms_res_desc->type, cms_res_desc->group, cms_res_desc->attrs);
    cms_unlock_gcc_disk();
    if (ret == OG_ERROR) {
        cm_get_error(&err_code, &err_msg, NULL);
        err = strcpy_sp(cms_res_desc->err_info, CMS_INFO_BUFFER_SIZE, err_msg);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    return OG_SUCCESS;
}

status_t cms_add_res_server(cms_res_desc_t* cms_res_desc)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    cms_tool_msg_req_add_res_t req = {0};
    cms_tool_msg_res_add_res_t res = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_ADD_RES;
    req.head.msg_size = sizeof(cms_tool_msg_req_add_res_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.src_msg_seq = 0;
    err = strcpy_sp(req.name, CMS_NAME_BUFFER_SIZE, cms_res_desc->name);
    if (err != EOK) {
        err = strcpy_sp(cms_res_desc->err_info, CMS_INFO_BUFFER_SIZE, "strcpy name failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    err = strcpy_sp(req.type, CMS_NAME_BUFFER_SIZE, cms_res_desc->type);
    if (err != EOK) {
        err = strcpy_sp(cms_res_desc->err_info, CMS_INFO_BUFFER_SIZE, "strcpy type failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    err = strcpy_sp(req.group, CMS_NAME_BUFFER_SIZE, cms_res_desc->group);
    if (err != EOK) {
        err = strcpy_sp(cms_res_desc->err_info, CMS_INFO_BUFFER_SIZE, "strcpy group failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    err = strcpy_sp(req.attrs, CMS_RES_ATTRS_BUFFER_SIZE, cms_res_desc->attrs);
    if (err != EOK) {
        err = strcpy_sp(cms_res_desc->err_info, CMS_INFO_BUFFER_SIZE, "strcpy attrs failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_add_res_t),
        CMS_CLIENT_REQUEST_TIMEOUT, cms_res_desc->err_info);
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        err = strcpy_sp(cms_res_desc->err_info, CMS_INFO_BUFFER_SIZE, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return ret;
}

static int32 cms_cmd_proc_add_res(char* name, char* type, char* group, char* attrs)
{
    CMS_LOG_INF("start add resource, name:%s, type:%s, group:%s, attrs:%s", name, type, group, attrs);
    cms_disk_lock_t master_lock = {0};
    status_t ret = OG_SUCCESS;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};

    if (cms_check_master_lock_status(&master_lock) != OG_SUCCESS) {
        cms_disk_lock_destroy(&master_lock);
        printf("check master_lock failed, add resource failed.\n");
        return OG_SUCCESS;
    }

    // inst_id equals -1 means that no master is currently aviliable
    // when the master is faulty, inst_id equals old_master_id util new master emerges
    if (master_lock.inst_id == -1) {
        if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS &&
            cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
            printf("cms instance init with dbs, add resource failed.\n");
            cms_disk_lock_destroy(&master_lock);
            return ret;
        }
        cms_res_desc_t cms_res_desc = { name, type, group, attrs, err_info };
        ret = cms_add_res_local(&cms_res_desc);
        if (ret != OG_SUCCESS) {
            printf("%s, add resource failed.\n", err_info);
            cms_disk_lock_destroy(&master_lock);
            return ret;
        }
    } else {
        cms_res_desc_t cms_res_desc = { name, type, group, attrs, err_info };
        ret = cms_add_res_server(&cms_res_desc);
        if (ret != OG_SUCCESS) {
            printf("%s, add resource failed.\n", err_info);
            cms_disk_lock_destroy(&master_lock);
            return ret;
        }
    }
    printf("add resource succeed.\n");
    cms_disk_lock_destroy(&master_lock);
    CMS_LOG_INF("add resource succeed");
    return OG_SUCCESS;
}

int32 cms_res_add(int32 argc, char* argv[])
{
    char* name = argv[3];
    char* type = argv[5];
    char* attrs = argv[7];
    uint32 name_len = (uint32)strlen(name);
    uint32 type_len = (uint32)strlen(type);

    if (name_len > CMS_MAX_NAME_LEN) {
        printf("resource name is too long (maximum %u), add resource failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(name, name_len)) {
        printf("resource name is invalid, add resource failed.\n");
        return OG_SUCCESS;
    }

    if (type_len > CMS_MAX_NAME_LEN) {
        printf("resource type name is too long (maximum %u), add resource failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(type, type_len)) {
        printf("resource type name is invalid, add resource failed.\n");
        return OG_SUCCESS;
    }

    if ((uint32)strlen(attrs) > CMS_MAX_RES_ATTRS_LEN) {
        printf("attribute text is too long (maximum %u), add resource failed.\n", CMS_MAX_RES_ATTRS_LEN);
        return OG_SUCCESS;
    }

    return cms_cmd_proc_add_res(name, type, "default", attrs);
}

int32 cms_res_add_without_attr(int32 argc, char* argv[])
{
    char* name = argv[3];
    char* type = argv[5];
    uint32 name_len = (uint32)strlen(name);
    uint32 type_len = (uint32)strlen(type);

    if (name_len > CMS_MAX_NAME_LEN) {
        printf("resource name is too long (maximum %u), add resource failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(name, name_len)) {
        printf("node name is invalid, add resource failed.\n");
        return OG_SUCCESS;
    }

    if (type_len > CMS_MAX_NAME_LEN) {
        printf("resource type name is too long (maximum %u), add resource failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(type, type_len)) {
        printf("resource type name is invalid, add resource failed.\n");
        return OG_SUCCESS;
    }

    return cms_cmd_proc_add_res(name, type, "default", "");
}

int32 cms_res_add_with_grp(int32 argc, char* argv[])
{
    char* name = argv[3];
    char* type = argv[5];
    char* group = argv[7];
    char* attrs = argv[9];
    uint32 name_len = (uint32)strlen(name);
    uint32 type_len = (uint32)strlen(type);
    uint32 group_len = (uint32)strlen(group);
    if (name_len > CMS_MAX_NAME_LEN) {
        printf("resource name is too long (maximum %u), add resource failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }
    if (!cms_check_name_valid(name, name_len)) {
        printf("resource name is invalid, add res failed.\n");
        return OG_SUCCESS;
    }

    if (type_len > CMS_MAX_NAME_LEN) {
        printf("resource type name is too long (maximum %u), add resource failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }
    if (!cms_check_name_valid(type, type_len)) {
        printf("resource type name is invalid, add resource failed.\n");
        return OG_SUCCESS;
    }

    if (group_len > CMS_MAX_NAME_LEN) {
        printf("resource group name is too long (maximum %u), add resource failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(group, group_len)) {
        printf("resource group name is invalid, add resource failed.\n");
        return OG_SUCCESS;
    }

    if ((uint32)strlen(attrs) > CMS_MAX_RES_ATTRS_LEN) {
        printf("attribute text is too long (maximum %u), add resource failed.\n", CMS_MAX_RES_ATTRS_LEN);
        return OG_SUCCESS;
    }

    return cms_cmd_proc_add_res(name, type, group, attrs);
}

int32 cms_res_add_with_grp_without_attr(int32 argc, char* argv[])
{
    char* name = argv[3];
    char* type = argv[5];
    char* group = argv[7];
    uint32 name_len = (uint32)strlen(name);
    uint32 type_len = (uint32)strlen(type);
    uint32 group_len = (uint32)strlen(group);

    if (name_len > CMS_MAX_NAME_LEN) {
        printf("resource name is too long (maximum %u), add resource failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(name, name_len)) {
        printf("node name is invalid, add res failed.\n");
        return OG_SUCCESS;
    }

    if (type_len > CMS_MAX_NAME_LEN) {
        printf("resource type name is too long (maximum %u), add resource failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(type, type_len)) {
        printf("resource type name is invalid, add resource failed.\n");
        return OG_SUCCESS;
    }

    if (group_len > CMS_MAX_NAME_LEN) {
        printf("resource group name is too long (maximum %u), add resource failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(group, group_len)) {
        printf("resource group name is invalid, add resource failed.\n");
        return OG_SUCCESS;
    }

    return cms_cmd_proc_add_res(name, type, group, "");
}

status_t cms_edit_res_local(char* name, char* attrs, char* err_info, uint32 err_len)
{
    status_t ret = OG_SUCCESS;
    const char* err_msg = NULL;
    int32 err_code = 0;
    errno_t err = EOK;
    if (cms_lock_gcc_disk() != OG_SUCCESS) {
        CMS_LOG_ERR("cms lock gcc disk failed");
        printf("cms lock gcc disk failed. \n");
        return OG_ERROR;
    }
    ret = cms_edit_res(name, attrs);
    cms_unlock_gcc_disk();
    if (ret == OG_ERROR) {
        cm_get_error(&err_code, &err_msg, NULL);
        err = strcpy_sp(err_info, err_len, err_msg);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    return OG_SUCCESS;
}

status_t cms_edit_res_server(char* name, char* attrs, char* err_info, uint32 err_len)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    cms_tool_msg_req_edit_res_t req = {0};
    cms_tool_msg_res_edit_res_t res = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_EDIT_RES;
    req.head.msg_size = sizeof(cms_tool_msg_req_edit_res_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.src_msg_seq = 0;
    err = strcpy_sp(req.name, CMS_NAME_BUFFER_SIZE, name);
    if (err != EOK) {
        err = strcpy_sp(err_info, err_len, "strcpy name failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    err = strcpy_sp(req.attrs, CMS_RES_ATTRS_BUFFER_SIZE, attrs);
    if (err != EOK) {
        err = strcpy_sp(err_info, err_len, "strcpy attrs failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_edit_res_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        err = strcpy_sp(err_info, err_len, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return ret;
}

static int32 cms_cmd_proc_edit_res(char* name, char* attrs)
{
    CMS_LOG_INF("start modify resource, name:%s, attrs:%s", name, attrs);
    status_t ret = OG_SUCCESS;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    cms_disk_lock_t master_lock = {0};

    if (cms_check_master_lock_status(&master_lock) != OG_SUCCESS) {
        cms_disk_lock_destroy(&master_lock);
        printf("check master_lock failed, modify resource failed.\n");
        return OG_SUCCESS;
    }

    if (master_lock.inst_id == -1) {
        if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS &&
            cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
            printf("cms instance init with dbs, modify resource failed.\n");
            cms_disk_lock_destroy(&master_lock);
            return OG_ERROR;
        }
        ret = cms_edit_res_local(name, attrs, err_info, CMS_INFO_BUFFER_SIZE);
        if (ret != OG_SUCCESS) {
            cms_disk_lock_destroy(&master_lock);
            printf("%s, modify resource failed.\n", err_info);
            return ret;
        }
    } else {
        ret = cms_edit_res_server(name, attrs, err_info, CMS_INFO_BUFFER_SIZE);
        if (ret != OG_SUCCESS) {
            cms_disk_lock_destroy(&master_lock);
            printf("%s, modify resource failed.\n", err_info);
            return ret;
        }
    }
    cms_disk_lock_destroy(&master_lock);
    printf("modify resource succeed.\n");
    CMS_LOG_INF("modify resource succeed");
    return OG_SUCCESS;
}

int32 cms_res_edit(int32 argc, char* argv[])
{
    char* name = argv[3];
    char* attrs = argv[5];
    uint32 name_len = (uint32)strlen(name);
    if (name_len > CMS_MAX_NAME_LEN) {
        printf("resource name is too long (maximum %u), modify resource failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(name, name_len)) {
        printf("resource name is invalid, modify resource failed.\n");
        return OG_SUCCESS;
    }

    if ((uint32)strlen(attrs) > CMS_MAX_RES_ATTRS_LEN) {
        printf("attribute text is too long (maximum %u), modify resource failed.\n", CMS_MAX_RES_ATTRS_LEN);
        return OG_SUCCESS;
    }

    return cms_cmd_proc_edit_res(name, attrs);
}

static status_t cms_del_res_local(char* name, char* err_info, uint32 err_len)
{
    status_t ret = OG_SUCCESS;
    const char* err_msg = NULL;
    int32 err_code = 0;
    errno_t err = EOK;

    if (cms_lock_gcc_disk() != OG_SUCCESS) {
        CMS_LOG_ERR("cms lock gcc disk failed");
        printf("cms lock gcc disk failed. \n");
        return OG_ERROR;
    }
    ret = cms_del_res(name);
    cms_unlock_gcc_disk();
    if (ret != OG_SUCCESS) {
        cm_get_error(&err_code, &err_msg, NULL);
        err = strcpy_sp(err_info, err_len, err_msg);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    return OG_SUCCESS;
}

static status_t cms_del_res_server(char* name, char* err_info, uint32 err_len)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    cms_tool_msg_req_del_res_t req = {0};
    cms_tool_msg_res_del_res_t res = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_DEL_RES;
    req.head.msg_size = sizeof(cms_tool_msg_req_del_res_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.src_msg_seq = 0;
    err = strcpy_sp(req.name, CMS_NAME_BUFFER_SIZE, name);
    if (err != EOK) {
        err = strcpy_sp(err_info, err_len, "strcpy name failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_del_res_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        err = strcpy_sp(err_info, err_len, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return ret;
}

static int32 cms_cmd_proc_del_res(char* name)
{
    CMS_LOG_INF("start delete resource, name:%s", name);
    status_t ret = OG_SUCCESS;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};
    cms_disk_lock_t master_lock = {0};

    if (cms_check_master_lock_status(&master_lock) != OG_SUCCESS) {
        cms_disk_lock_destroy(&master_lock);
        printf("check master_lock failed, delete resource failed.\n");
        return OG_SUCCESS;
    }

    if (master_lock.inst_id == -1) {
        if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS &&
            cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
            printf("cms instance init with dbs, delete resource failed.\n");
            cms_disk_lock_destroy(&master_lock);
            return OG_ERROR;
        }
        ret = cms_del_res_local(name, err_info, CMS_INFO_BUFFER_SIZE);
        if (ret != OG_SUCCESS) {
            cms_disk_lock_destroy(&master_lock);
            printf("%s, delete resource failed.\n", err_info);
            return ret;
        }
    } else {
        ret = cms_del_res_server(name, err_info, CMS_INFO_BUFFER_SIZE);
        if (ret != OG_SUCCESS) {
            cms_disk_lock_destroy(&master_lock);
            printf("%s, delete resource failed.\n", err_info);
            return ret;
        }
    }
    cms_disk_lock_destroy(&master_lock);
    printf("delete resource succeed.\n");
    CMS_LOG_INF("delete resource succeed");
    return OG_SUCCESS;
}

int32 cms_res_del(int32 argc, char* argv[])
{
    char* name = argv[3];
    uint32 name_len = (uint32)strlen(name);
    if (name_len > CMS_MAX_NAME_LEN) {
        printf("resource name is too long (maximum %u), delete resource failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(name, name_len)) {
        printf("resource name is invalid, delete resource failed.\n");
        return OG_SUCCESS;
    }
    
    return cms_cmd_proc_del_res(name);
}

static status_t cms_add_resgrp_local(char* group, char* err_info, uint32 err_len)
{
    status_t ret = OG_SUCCESS;
    const char* err_msg = NULL;
    int32 err_code = 0;
    errno_t err = EOK;
    if (cms_lock_gcc_disk() != OG_SUCCESS) {
        CMS_LOG_ERR("cms lock gcc disk failed");
        printf("cms lock gcc disk failed. \n");
        return OG_ERROR;
    }
    ret = cms_add_resgrp(group);
    cms_unlock_gcc_disk();
    if (ret != OG_SUCCESS) {
        cm_get_error(&err_code, &err_msg, NULL);
        err = strcpy_sp(err_info, err_len, err_msg);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    return OG_SUCCESS;
}

static status_t cms_add_resgrp_server(char* group, char* err_info, uint32 err_len)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    cms_tool_msg_req_add_grp_t req = {0};
    cms_tool_msg_res_add_grp_t res = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_ADD_GRP;
    req.head.msg_size = sizeof(cms_tool_msg_req_add_grp_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.src_msg_seq = 0;
    err = strcpy_sp(req.group, CMS_NAME_BUFFER_SIZE, group);
    if (err != EOK) {
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy group failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_add_grp_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return ret;
}

static int32 cms_cmd_proc_add_resgrp(char* group)
{
    CMS_LOG_INF("start add resource group:%s", group);
    status_t ret = OG_SUCCESS;
    cms_disk_lock_t master_lock = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};

    if (cms_check_master_lock_status(&master_lock) != OG_SUCCESS) {
        cms_disk_lock_destroy(&master_lock);
        printf("check master_lock failed, add resource group failed.\n");
        return OG_SUCCESS;
    }

    if (master_lock.inst_id == -1) {
        if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS &&
            cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
            printf("cms instance init with dbs, add resource group failed.\n");
            cms_disk_lock_destroy(&master_lock);
            return ret;
        }
        ret = cms_add_resgrp_local(group, err_info, CMS_INFO_BUFFER_SIZE);
        if (ret != OG_SUCCESS) {
            printf("%s, add resource group failed.\n", err_info);
            cms_disk_lock_destroy(&master_lock);
            return ret;
        }
    } else {
        ret = cms_add_resgrp_server(group, err_info, CMS_INFO_BUFFER_SIZE);
        if (ret != OG_SUCCESS) {
            printf("%s, add resource group failed.\n", err_info);
            cms_disk_lock_destroy(&master_lock);
            return ret;
        }
    }
    printf("add resource group succeed.\n");
    cms_disk_lock_destroy(&master_lock);
    CMS_LOG_INF("add resource group succeed");
    return OG_SUCCESS;
}

int32 cms_resgrp_add(int32 argc, char* argv[])
{
    char* group = argv[3];
    uint32 group_len = (uint32)strlen(group);
    if (group_len > CMS_MAX_NAME_LEN) {
        printf("resource group name is too long (maximum %u), add resource group failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(group, group_len)) {
        printf("resource group name is invalid, add resource group failed.\n");
        return OG_SUCCESS;
    }

    return cms_cmd_proc_add_resgrp(group);
}

static status_t cms_del_resgrp_local(char* group, bool32 force, char* err_info, uint32 err_len)
{
    int32 err_code = 0;
    const char *err_msg = NULL;
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    if (cms_lock_gcc_disk() != OG_SUCCESS) {
        CMS_LOG_ERR("cms lock gcc disk failed");
        printf("cms lock gcc disk failed. \n");
        return OG_ERROR;
    }

    if (force) {
        ret = cms_del_resgrp_force(group);
    } else {
        ret = cms_del_resgrp(group);
    }
    cms_unlock_gcc_disk();
    if (ret != OG_SUCCESS) {
        cm_get_error(&err_code, &err_msg, NULL);
        err = strcpy_sp(err_info, err_len, err_msg);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    return OG_SUCCESS;
}

static status_t cms_del_resgrp_server(char* group, bool32 force, char* err_info, uint32 err_len)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    cms_tool_msg_req_del_grp_t req = {0};
    cms_tool_msg_res_del_grp_t res = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_DEL_GRP;
    req.head.msg_size = sizeof(cms_tool_msg_req_del_grp_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.src_msg_seq = 0;
    req.force = force;
    err = strcpy_sp(req.group, CMS_NAME_BUFFER_SIZE, group);
    if (err != EOK) {
        err = strcpy_sp(err_info, err_len, "strcpy group failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_del_grp_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        err = strcpy_sp(err_info, err_len, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return ret;
}

static int32 cms_cmd_proc_del_resgrp(char* group, bool32 force)
{
    CMS_LOG_INF("start delete resource group:%s", group);
    cms_disk_lock_t master_lock = {0};
    status_t ret = OG_SUCCESS;
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};

    if (cms_check_master_lock_status(&master_lock) != OG_SUCCESS) {
        cms_disk_lock_destroy(&master_lock);
        printf("check master_lock failed, delete resource group failed.\n");
        return OG_SUCCESS;
    }

    if (master_lock.inst_id == -1) {
        if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS &&
            cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
            printf("cms instance init with dbs, delete resource group failed.\n");
            cms_disk_lock_destroy(&master_lock);
            return ret;
        }
        ret = cms_del_resgrp_local(group, force, err_info, CMS_INFO_BUFFER_SIZE);
        if (ret != OG_SUCCESS) {
            cms_disk_lock_destroy(&master_lock);
            printf("%s, delete resource group failed.\n", err_info);
            return ret;
        }
    } else {
        ret = cms_del_resgrp_server(group, force, err_info, CMS_INFO_BUFFER_SIZE);
        if (ret != OG_SUCCESS) {
            cms_disk_lock_destroy(&master_lock);
            printf("%s, delete resource group failed.\n", err_info);
            return ret;
        }
    }
    printf("delete resource group succeed.\n");
    cms_disk_lock_destroy(&master_lock);
    CMS_LOG_INF("delete resource group succeed");
    return OG_SUCCESS;
}

int32 cms_resgrp_del(int32 argc, char* argv[])
{
    char* group = argv[3];
    uint32 group_len = (uint32)strlen(group);
    if (group_len > CMS_MAX_NAME_LEN) {
        printf("resource group name is too long (maximum %u), delete resource group failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(group, group_len)) {
        printf("resource group name is invalid, delete resource group failed.\n");
        return OG_SUCCESS;
    }

    if (cm_strcmpi(group, "default") == 0) {
        printf("the resource group 'default' can't be deleted, delete resource group failed.\n");
        return OG_SUCCESS;
    }

    return cms_cmd_proc_del_resgrp(group, OG_FALSE);
}

int32 cms_resgrp_recursive_del(int32 argc, char* argv[])
{
    char* group = argv[4];
    uint32 group_len = (uint32)strlen(group);
    if (group_len > CMS_MAX_NAME_LEN) {
        printf("resource group name is too long (maximum %u), delete resource group failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (cms_load_gcc() != OG_SUCCESS) {
        printf("cms load gcc failed.\n");
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(group, group_len)) {
        printf("resource group name is invalid, delete resource group failed.\n");
        return OG_SUCCESS;
    }

    if (cm_strcmpi(group, "default") == 0) {
        printf("the resource group 'default' can't be deleted, delete resource group failed.\n");
        return OG_SUCCESS;
    }
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        const cms_gcc_t* gcc = cms_get_read_gcc();
        const cms_resgrp_t* resgrp = cms_find_resgrp(gcc, group);
        if (resgrp == NULL) {
            printf("the resource group is not find, delete resource group failed.\n");
            cms_release_gcc(&gcc);
            return OG_SUCCESS;
        }

        if (strcmp(resgrp->name, "default") == 0) {
            printf("the resource group 'default' can't be deleted, delete resource group failed.\n");
            cms_release_gcc(&gcc);
            return OG_SUCCESS;
        }

        if (cms_check_resgrp_has_res(gcc, group)) {
            printf("the resource group has resource(s), delete anyway? (y/n):\n");
            if (cms_get_input_confirm() != OG_TRUE) {
                return OG_SUCCESS;
            }
        }
        cms_release_gcc(&gcc);
    }
    return cms_cmd_proc_del_resgrp(group, OG_TRUE);
}

static status_t cms_add_node_server(uint32 node_id, const char* name, const char* ip, uint32 port, char* err_info)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    cms_tool_msg_req_add_node_t req = {0};
    cms_tool_msg_res_add_node_t res = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_ADD_NODE;
    req.head.msg_size = sizeof(cms_tool_msg_req_add_node_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.src_msg_seq = 0;
    req.port = port;
    req.node_id = node_id;
    err = strcpy_sp(req.name, CMS_NAME_BUFFER_SIZE, name);
    if (err != EOK) {
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy name failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    err = strcpy_sp(req.ip, OG_MAX_INST_IP_LEN, ip);
    if (err != EOK) {
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "strcpy ip failed");
        cms_securec_check(err);
        return OG_ERROR;
    }
    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_add_node_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return ret;
}

static status_t cms_add_node_local(uint32 node_id, const char* name, const char* ip, uint32 port, char* err_info)
{
    int32 err_code = 0;
    const char *err_msg = NULL;
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;

    if (cms_lock_gcc_disk() != OG_SUCCESS) {
        CMS_LOG_ERR("cms lock gcc disk failed");
        printf("cms lock gcc disk failed. \n");
        return OG_ERROR;
    }

    if (node_id == OG_MAX_UINT32) {
        ret = cms_add_node(name, ip, port);
    } else {
        ret = cms_insert_node(node_id, name, ip, port);
    }
    cms_unlock_gcc_disk();
    if (ret != OG_SUCCESS) {
        cm_get_error(&err_code, &err_msg, NULL);
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, err_msg);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    return OG_SUCCESS;
}

static status_t cms_cmd_proc_add_node(uint32 node_id, const char* name, const char* ip, uint32 port)
{
    CMS_LOG_INF("start add node, node id:%u, name:%s, ip:%s, port:%u", node_id, name, ip, port);
    status_t ret = OG_SUCCESS;
    cms_disk_lock_t master_lock = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};

    if (cms_check_master_lock_status(&master_lock) != OG_SUCCESS) {
        cms_disk_lock_destroy(&master_lock);
        printf("check master_lock failed, add node failed.\n");
        return OG_SUCCESS;
    }

    if (master_lock.inst_id == -1) {
        if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS &&
            cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
            printf("cms instance init with dbs, add node failed.\n");
            cms_disk_lock_destroy(&master_lock);
            return ret;
        }
        ret = cms_add_node_local(node_id, name, ip, port, err_info);
        if (ret != OG_SUCCESS) {
            printf("%s, add node failed.\n", err_info);
            cms_disk_lock_destroy(&master_lock);
            return ret;
        }
    } else {
        ret = cms_add_node_server(node_id, name, ip, port, err_info);
        if (ret != OG_SUCCESS) {
            printf("%s, add node failed.\n", err_info);
            cms_disk_lock_destroy(&master_lock);
            return ret;
        }
    }
    printf("add node succeed.\n");
    cms_disk_lock_destroy(&master_lock);
    CMS_LOG_INF("add node succeed");
    return OG_SUCCESS;
}

int32 cms_node_add(int32 argc, char* argv[])
{
    uint32 node_id = OG_MAX_UINT32;
    char* name = argv[3];
    uint32 name_len = (uint32)strlen(name);
    char* ip = argv[4];
    uint32 port;
    
    if (name_len > CMS_MAX_NAME_LEN) {
        printf("node name is too long (maximum %u), add node failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(name, name_len)) {
        printf("node name is invalid, add node failed.\n");
        return OG_SUCCESS;
    }

    if (cm_verify_lsnr_addr(ip, (uint32)strnlen(ip, OG_MAX_INST_IP_LEN - 1), NULL) != OG_SUCCESS) {
        printf("ip is invalid, add node failed.\n");
        return OG_SUCCESS;
    }

    if (cm_str2uint32(argv[5], &port) != OG_SUCCESS) {
        printf("port is invalid, add node failed.\n");
        return OG_SUCCESS;
    }
    if (port == 0 || port > OG_MAX_UINT16) {
        printf("port is out of range, add node failed.\n");
        return OG_SUCCESS;
    }

    return cms_cmd_proc_add_node(node_id, name, ip, port);
}

int32 cms_node_add_with_id(int32 argc, char* argv[])
{
    uint32 node_id;
    char* name = argv[4];
    uint32 name_len = (uint32)strlen(name);
    char* ip = argv[5];
    uint32 port;
    if (cm_str2uint32(argv[3], &node_id) != OG_SUCCESS) {
        printf("node id is invalid, add node failed.\n");
        return OG_SUCCESS;
    }

    if (node_id >= CMS_MAX_NODE_COUNT) {
        printf("node id exceeds the maximum %d, add node failed.\n", CMS_MAX_NODE_COUNT - 1);
        return OG_SUCCESS;
    }

    if (name_len > CMS_MAX_NAME_LEN) {
        printf("node name is too long (maximum %u), add node failed.\n", CMS_MAX_NAME_LEN);
        return OG_SUCCESS;
    }

    if (!cms_check_name_valid(name, name_len)) {
        printf("node name is invalid, add node failed.\n");
        return OG_SUCCESS;
    }

    if (cm_verify_lsnr_addr(ip, (uint32)strnlen(ip, OG_MAX_INST_IP_LEN - 1), NULL) != OG_SUCCESS) {
        printf("ip is invalid, add node failed.\n");
        return OG_SUCCESS;
    }

    if (cm_str2uint32(argv[6], &port) != OG_SUCCESS) {
        printf("port is invalid, add node failed.\n");
        return OG_SUCCESS;
    }

    if (port == 0 || port > OG_MAX_UINT16) {
        printf("port is out of range, add node failed.\n");
        return OG_SUCCESS;
    }

    return cms_cmd_proc_add_node(node_id, name, ip, port);
}

static status_t cms_del_node_local(uint32 node_id, char* err_info)
{
    status_t ret = OG_SUCCESS;
    int32 err_code = 0;
    const char *err_msg = NULL;
    errno_t err = EOK;

    if (cms_lock_gcc_disk() != OG_SUCCESS) {
        CMS_LOG_ERR("cms lock gcc disk failed");
        printf("cms lock gcc disk failed. \n");
        return OG_ERROR;
    }
    if (cms_check_node_dead(node_id) != OG_TRUE){
        CMS_LOG_ERR("node %u is still alive", node_id);
        return OG_ERROR;
    }

    ret = cms_del_node(node_id);
    cms_unlock_gcc_disk();
    if (ret == OG_ERROR) {
        cm_get_error(&err_code, &err_msg, NULL);
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, err_msg);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return ret;
    }
    return OG_SUCCESS;
}

static status_t cms_del_node_server(uint32 node_id, char* err_info)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    cms_tool_msg_req_del_node_t req = {0};
    cms_tool_msg_res_del_node_t res = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_DEL_NODE;
    req.head.msg_size = sizeof(cms_tool_msg_req_del_node_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.src_msg_seq = 0;
    req.node_id = node_id;
    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_del_node_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret == OG_SUCCESS && res.result != OG_SUCCESS) {
        err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, res.info);
        if (SECUREC_UNLIKELY(err != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
            return OG_ERROR;
        }
        cms_securec_check(err);
        return OG_ERROR;
    }
    return ret;
}

static status_t cms_cmd_proc_del_node(uint32 node_id)
{
    CMS_LOG_INF("start delete node, node_id:%u", node_id);
    status_t ret = OG_SUCCESS;
    cms_disk_lock_t master_lock = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};

    if (cms_check_master_lock_status(&master_lock) != OG_SUCCESS) {
        cms_disk_lock_destroy(&master_lock);
        printf("check master_lock failed, delete node failed.\n");
        return OG_SUCCESS;
    }

    if (master_lock.inst_id == -1) {
        if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS &&
            cms_instance_init_with_dbs(DBS_RUN_CMS_LOCAL) != OG_SUCCESS) {
            printf("cms instance init with dbs, delete node failed.\n");
            cms_disk_lock_destroy(&master_lock);
            return ret;
        }
        ret = cms_del_node_local(node_id, err_info);
        if (ret != OG_SUCCESS) {
            printf("%s, delete node failed.\n", err_info);
            cms_disk_lock_destroy(&master_lock);
            return ret;
        }
    } else {
        ret = cms_del_node_server(node_id, err_info);
        if (ret != OG_SUCCESS) {
            printf("%s, delete node failed.\n", err_info);
            cms_disk_lock_destroy(&master_lock);
            return ret;
        }
    }
    printf("delete node succeed.\n");
    cms_disk_lock_destroy(&master_lock);
    CMS_LOG_INF("delete node succeed");
    return OG_SUCCESS;
}

int32 cms_node_del(int32 argc, char* argv[])
{
    uint16 node_id;

    if (cm_str2uint16(argv[3], &node_id) != OG_SUCCESS) {
        printf("node_id is invalid, delete node failed.\n");
        return OG_SUCCESS;
    }

    if (node_id >= CMS_MAX_NODE_COUNT) {
        printf("node id exceeds the maximum %d, delete node failed.\n", CMS_MAX_NODE_COUNT - 1);
        return OG_SUCCESS;
    }
    
    return cms_cmd_proc_del_node(node_id);
}

void cms_date2str(date_t date, char* str, uint32 max_size)
{
    text_t date_text = {str, 0};
    text_t format = {"YYYY-MM-DD HH24:MI:SS.FF", 24};
    cm_date2text_ex(date, &format, 3, &date_text, max_size - 1);
    str[max_size - 1] = 0;
}

#ifdef DB_DEBUG_VERSION
static int32 cms_enable_inject_cmd(int32 argc, uint32 syncpoint_type, uint32 timeout_ms, uint16 execution_num)
{
    status_t ret = OG_SUCCESS;
    cms_tool_msg_req_enable_inject_t req = {0};
    cms_tool_msg_res_enable_inject_t res = {0};
    char err_info[CMS_INFO_BUFFER_SIZE] = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_ENABLE_REJECT;
    req.head.msg_size = sizeof(cms_tool_msg_req_enable_inject_t);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.src_msg_seq = 0;
    req.raise_num = execution_num;
    req.syncpoint_type = syncpoint_type;
    ret = cms_send_to_server(&req.head, &res.head, sizeof(cms_tool_msg_res_enable_inject_t),
        CMS_CLIENT_REQUEST_TIMEOUT, err_info);
    if (ret != OG_SUCCESS) {
        printf("%s, enable inject failed, please use 'cms stat' to check res stat.\n", err_info);
        return OG_ERROR;
    }
    if (res.result != OG_SUCCESS) {
        printf("enable inject failed.\n");
        return OG_ERROR;
    }
    printf("enable inject succeed.\n");
    return OG_SUCCESS;
}

int32 cms_enable_inject(int32 argc, char *argv[])
{
    uint16 execution_num = 0;
    uint32 idx = 0;
    char *input_inject_type = argv[3]; // Parameter 3 indicates the fault injection type.
    for (; idx < CMS_SYNCPOINT_COUNT; idx++) {
        if (strcmp(input_inject_type, g_cms_syncpoint[idx].name) == 0) {
            break;
        }
    }
    if (idx == CMS_SYNCPOINT_COUNT) {
        printf("input invalid inject type, try again.\n");
        return OG_ERROR;
    }
    if (cm_str2uint16(argv[4], &execution_num) != OG_SUCCESS) { // Parameter 4 is the number of executions
        printf("execution num is invalid.\n");
        return OG_ERROR;
    }
    return cms_enable_inject_cmd(argc, idx, CMS_CMD_START_ALL_TMOUT_MS, execution_num);
}
#endif

status_t cms_send_to_server(cms_packet_head_t *req, cms_packet_head_t *res, uint32 res_size, int32 timeout_ms,
    char* err_info)
{
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;
    char CMS_TOOL_RES_TYPE[CMS_MAX_RES_TYPE_LEN] = "TOOL";
    cms_uds_cli_info_t cms_uds_cli_info = { CMS_TOOL_RES_TYPE, CMS_TOOL_INST_ID, OG_FALSE, CMS_CLI_TOOL };
    ret = cms_uds_cli_connect(&cms_uds_cli_info, NULL);
    if (ret != OG_SUCCESS) {
        if (err_info != NULL) {
            err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "connect to server failed");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
            cms_securec_check(err);
        }
        return ret;
    }

    ret = cms_uds_cli_request_sync(req, res, res_size, timeout_ms);
    if (ret != OG_SUCCESS) {
        if (err_info != NULL) {
            err = strcpy_sp(err_info, CMS_MAX_INFO_LEN, "send message to server failed");
            if (SECUREC_UNLIKELY(err != EOK)) {
                OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
                return OG_ERROR;
            }
            cms_securec_check(err);
        }
        cms_uds_cli_disconnect();
        return ret;
    }
    cms_uds_cli_disconnect();
    return OG_SUCCESS;
}

void cms_print_online_node_info(uint64 *cms_online_bitmap)
{
    for (int i = 0; i < OG_MAX_INSTANCES; i++) {
        if (cm_bitmap64_exist(cms_online_bitmap, i)) {
            printf("cms server in node %d is runing, ", i);
            CMS_LOG_INF("cms server in node %d is runing", i);
        }
    }
    return;
}
