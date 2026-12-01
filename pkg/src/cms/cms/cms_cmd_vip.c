/* -------------------------------------------------------------------------
 *  This file is part of the oGRAC project.
 * Copyright (c) 2024 Huawei Technologies Co.,Ltd.
 *
 * oGRAC is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *
 *          http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 * -------------------------------------------------------------------------
 *
 * cms_cmd_vip.c — Oracle srvctl-like VIP / SCAN management commands
 *
 *   cms vip  -status|-config|-start|-stop|check|sync|...
 *   cms scan -status|-config|-start|-stop|check|sync|...
 *
 * IDENTIFICATION
 * src/cms/cms/cms_cmd_vip.c
 * -------------------------------------------------------------------------
 */

#include "cms_log_module.h"
#include "cms_cmd_vip.h"
#include "cms_cmd_imp.h"
#include "cms_param.h"
#include "cms_client.h"
#include "cms_interface.h"
#include "cms_msg_def.h"
#include "cms_gcc.h"
#include "cms_stat.h"
#include "cms_log.h"
#include "cm_file.h"
#include "cm_defs.h"
#include "securec.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>

#define CMS_VIP_CMD_INFO_SIZE   CMS_INFO_BUFFER_SIZE
#define CMS_VIP_CONF_LINE_SIZE  512
#define CMS_VIP_CONF_VAL_SIZE   256

typedef enum en_cms_float_kind {
    CMS_FLOAT_KIND_VIP = 0,
    CMS_FLOAT_KIND_SCAN = 1
} cms_float_kind_t;

static bool32 cms_float_name_ok(const char *name, cms_float_kind_t kind)
{
    if (name == NULL || name[0] == '\0') {
        return OG_FALSE;
    }
    if (kind == CMS_FLOAT_KIND_SCAN) {
        return (cm_strcmpni(name, "scanvip", 7) == 0) ? OG_TRUE : OG_FALSE;
    }
    if (cm_strcmpni(name, "scanvip", 7) == 0) {
        return OG_FALSE;
    }
    return (cm_strcmpni(name, "vip", 3) == 0) ? OG_TRUE : OG_FALSE;
}

static bool32 cms_gcc_res_is_kind(const cms_res_t *res, cms_float_kind_t kind)
{
    if (res == NULL || res->magic != CMS_GCC_RES_MAGIC) {
        return OG_FALSE;
    }
    if (kind == CMS_FLOAT_KIND_SCAN) {
        if (res->type[0] != '\0' && cm_strcmpi(res->type, CMS_RES_TYPE_SCANVIP) == 0) {
            return OG_TRUE;
        }
        return cms_float_name_ok(res->name, CMS_FLOAT_KIND_SCAN);
    }
    if (res->type[0] != '\0' && cm_strcmpi(res->type, CMS_RES_TYPE_VIP) == 0) {
        return OG_TRUE;
    }
    return cms_float_name_ok(res->name, CMS_FLOAT_KIND_VIP);
}

static status_t cms_vip_tool_get_stat(uint32 res_id, cms_tool_res_stat_list_t *out)
{
    cms_tool_msg_req_get_res_stat_t req = {0};
    cms_tool_msg_res_get_res_stat_t res = {0};
    char err_info[CMS_VIP_CMD_INFO_SIZE] = {0};

    req.head.msg_size = sizeof(req);
    req.head.msg_type = CMS_TOOL_MSG_REQ_GET_RES_STAT;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.head.msg_version = CMS_MSG_VERSION;
    req.res_id = res_id;
    if (cms_send_to_server(&req.head, &res.head, sizeof(res), CMS_CLIENT_REQUEST_TIMEOUT, err_info) != OG_SUCCESS) {
        printf("%s, query resource status failed.\n", err_info);
        return OG_ERROR;
    }
    if (res.result != OG_SUCCESS) {
        printf("query resource status failed, result=%d.\n", res.result);
        return OG_ERROR;
    }
    if (memcpy_s(out, sizeof(*out), &res.stat, sizeof(*out)) != EOK) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t cms_vip_tool_start(const char *name, cms_msg_scope_t scope, uint16 target_node)
{
    cms_tool_msg_req_start_res_t req = {0};
    cms_tool_msg_res_start_res_t res = {0};
    char err_info[CMS_VIP_CMD_INFO_SIZE] = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_START_RES;
    req.head.msg_size = sizeof(req);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.scope = scope;
    req.target_node = target_node;
    req.timeout = CMS_CMD_START_ALL_TMOUT_MS;
    if (strcpy_s(req.name, sizeof(req.name), name) != EOK) {
        return OG_ERROR;
    }
    if (cms_send_to_server(&req.head, &res.head, sizeof(res), CMS_CMD_START_ALL_TMOUT_MS, err_info) != OG_SUCCESS) {
        printf("%s, start failed.\n", err_info);
        return OG_ERROR;
    }
    if (res.result != OG_SUCCESS) {
        printf("%s, start failed.\n", res.info);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t cms_vip_tool_stop(const char *name, cms_msg_scope_t scope, uint16 target_node)
{
    cms_tool_msg_req_stop_res_t req = {0};
    cms_tool_msg_res_stop_res_t res = {0};
    char err_info[CMS_VIP_CMD_INFO_SIZE] = {0};

    req.head.msg_type = CMS_TOOL_MSG_REQ_STOP_RES;
    req.head.msg_size = sizeof(req);
    req.head.msg_version = CMS_MSG_VERSION;
    req.head.msg_seq = cms_uds_cli_get_msg_seq();
    req.scope = scope;
    req.target_node = target_node;
    if (strcpy_s(req.name, sizeof(req.name), name) != EOK) {
        return OG_ERROR;
    }
    if (cms_send_to_server(&req.head, &res.head, sizeof(res), CMS_CMSTOOL_REQUEST_TIMEOUT, err_info) != OG_SUCCESS) {
        printf("%s, stop failed.\n", err_info);
        return OG_ERROR;
    }
    if (res.result != OG_SUCCESS) {
        printf("%s, stop failed.\n", res.info);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static void cms_vip_print_node(uint32 node_id, char *buf, uint32 buf_size)
{
    if (node_id == CMS_RES_INVALID_NODE_ID) {
        (void)snprintf_s(buf, buf_size, buf_size - 1, "-");
    } else {
        (void)snprintf_s(buf, buf_size, buf_size - 1, "%u", node_id);
    }
}

static status_t cms_vip_conf_map_get(const char *map, uint32 idx, char *val, uint32 val_len)
{
    char buf[CMS_VIP_CONF_LINE_SIZE];
    char *save = NULL;
    char *tok;
    errno_t err;

    val[0] = '\0';
    if (map == NULL || map[0] == '\0') {
        return OG_ERROR;
    }
    err = strncpy_s(buf, sizeof(buf), map, sizeof(buf) - 1);
    if (err != EOK) {
        return OG_ERROR;
    }
    tok = strtok_s(buf, ",", &save);
    while (tok != NULL) {
        char *colon = strchr(tok, ':');
        if (colon != NULL) {
            *colon = '\0';
            while (*tok == ' ' || *tok == '\t') {
                tok++;
            }
            colon++;
            while (*colon == ' ' || *colon == '\t') {
                colon++;
            }
            if (tok[0] != '\0' && (uint32)atoi(tok) == idx && colon[0] != '\0') {
                return strncpy_s(val, val_len, colon, val_len - 1) == EOK ? OG_SUCCESS : OG_ERROR;
            }
        }
        tok = strtok_s(NULL, ",", &save);
    }
    return OG_ERROR;
}

static status_t cms_vip_conf_get(const char *res_name, const char *key, char *val, uint32 val_len)
{
    char path[CMS_FILE_NAME_BUFFER_SIZE];
    char line[CMS_VIP_CONF_LINE_SIZE];
    char vip_map[CMS_VIP_CONF_LINE_SIZE] = {0};
    char scan_map[CMS_VIP_CONF_LINE_SIZE] = {0};
    char direct[CMS_VIP_CONF_VAL_SIZE] = {0};
    FILE *fp;
    errno_t err;
    bool32 is_scan = OG_FALSE;
    int32 idx = -1;
    const char *p;

    val[0] = '\0';
    if (res_name == NULL || key == NULL) {
        return OG_ERROR;
    }
    if (cm_strcmpi(res_name, "scan") == 0 || cm_strcmpni(res_name, "scanvip", 7) == 0) {
        is_scan = OG_TRUE;
    }
    if (cm_strcmpni(res_name, "scanvip", 7) == 0) {
        p = res_name + 7;
        if (*p != '\0' && isdigit((unsigned char)*p)) {
            idx = atoi(p);
        }
    } else if (cm_strcmpni(res_name, "vip", 3) == 0 && cm_strcmpni(res_name, "scanvip", 7) != 0) {
        p = res_name + 3;
        if (*p != '\0' && isdigit((unsigned char)*p)) {
            idx = atoi(p);
        }
    }

    if (is_scan) {
        err = sprintf_s(path, sizeof(path), "%s/cfg/scan.conf", g_cms_param->cms_home);
    } else {
        err = sprintf_s(path, sizeof(path), "%s/cfg/vip.conf", g_cms_param->cms_home);
    }
    if (err == -1) {
        return OG_ERROR;
    }
    if (!cm_file_exist(path)) {
        err = sprintf_s(path, sizeof(path), "%s/cfg/%s.conf", g_cms_param->cms_home, res_name);
        if (err == -1 || !cm_file_exist(path)) {
            return OG_ERROR;
        }
    }
    fp = fopen(path, "r");
    if (fp == NULL) {
        return OG_ERROR;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *eq;
        char *nl = strchr(line, '\n');
        char *k;
        char *v;
        if (nl != NULL) {
            *nl = '\0';
        }
        if (line[0] == '#' || line[0] == '\0') {
            continue;
        }
        eq = strchr(line, '=');
        if (eq == NULL) {
            continue;
        }
        *eq = '\0';
        k = line;
        v = eq + 1;
        while (*k == ' ' || *k == '\t') {
            k++;
        }
        while (*v == ' ' || *v == '\t') {
            v++;
        }
        if (cm_strcmpi(k, "VIP_MAP") == 0) {
            (void)strncpy_s(vip_map, sizeof(vip_map), v, sizeof(vip_map) - 1);
        } else if (cm_strcmpi(k, "SCAN_VIP_MAP") == 0 || cm_strcmpi(k, "SCAN_VIPS") == 0) {
            (void)strncpy_s(scan_map, sizeof(scan_map), v, sizeof(scan_map) - 1);
        }
        if (cm_strcmpi(k, key) == 0) {
            (void)strncpy_s(direct, sizeof(direct), v, sizeof(direct) - 1);
        }
    }
    (void)fclose(fp);

    /* Map lookup: Node VIP uses VIP_MAP; SCAN uses SCAN_VIP_MAP for VIP/SCAN_VIP. */
    if (idx >= 0) {
        if (is_scan && (cm_strcmpi(key, "VIP") == 0 || cm_strcmpi(key, "SCAN_VIP") == 0)) {
            if (cms_vip_conf_map_get(scan_map, (uint32)idx, val, val_len) == OG_SUCCESS) {
                return OG_SUCCESS;
            }
        } else if (!is_scan && cm_strcmpi(key, "VIP") == 0) {
            if (cms_vip_conf_map_get(vip_map, (uint32)idx, val, val_len) == OG_SUCCESS) {
                return OG_SUCCESS;
            }
        }
    }
    if (cm_strcmpi(key, "HOME_NODE") == 0 && idx >= 0 && !is_scan) {
        (void)snprintf_s(val, val_len, val_len - 1, "%d", idx);
        return OG_SUCCESS;
    }
    if (direct[0] != '\0') {
        return strncpy_s(val, val_len, direct, val_len - 1) == EOK ? OG_SUCCESS : OG_ERROR;
    }
    return OG_ERROR;
}

static uint32 cms_vip_pick_holder_stat(const cms_res_t *res, const cms_tool_res_stat_list_t *stat_list)
{
    uint32 i;

    if (res->run_node != CMS_RES_INVALID_NODE_ID && res->run_node < stat_list->inst_count) {
        if (stat_list->stat_list[res->run_node].target_stat == CMS_RES_ONLINE ||
            stat_list->stat_list[res->run_node].cur_stat == CMS_RES_ONLINE) {
            return res->run_node;
        }
    }
    for (i = 0; i < stat_list->inst_count; i++) {
        if (stat_list->stat_list[i].target_stat == CMS_RES_ONLINE ||
            stat_list->stat_list[i].cur_stat == CMS_RES_ONLINE) {
            return i;
        }
    }
    return CMS_RES_INVALID_NODE_ID;
}

static void cms_vip_print_status_res(const cms_res_t *res, const cms_tool_res_stat_list_t *stat_list,
    const cms_gcc_t *gcc)
{
    char home_str[16];
    char run_str[16];
    char vip[CMS_VIP_CONF_VAL_SIZE] = {0};
    char nic[CMS_VIP_CONF_VAL_SIZE] = {0};
    char port[CMS_VIP_CONF_VAL_SIZE] = {0};
    uint32 holder;
    uint32 show_run;
    const cms_msg_res_stat_t *st;
    const char *node_name = "-";

    holder = cms_vip_pick_holder_stat(res, stat_list);
    show_run = (res->run_node != CMS_RES_INVALID_NODE_ID) ? res->run_node : holder;
    cms_vip_print_node(res->home_node, home_str, sizeof(home_str));
    cms_vip_print_node(show_run, run_str, sizeof(run_str));
    (void)cms_vip_conf_get(res->name, "VIP", vip, sizeof(vip));
    if (vip[0] == '\0') {
        (void)cms_vip_conf_get(res->name, "SCAN_VIP", vip, sizeof(vip));
    }
    (void)cms_vip_conf_get(res->name, "NIC", nic, sizeof(nic));
    if (holder < gcc->head.node_count && gcc->node_def[holder].magic == CMS_GCC_NODE_MAGIC) {
        node_name = gcc->node_def[holder].name;
    }
    st = (holder < stat_list->inst_count) ? &stat_list->stat_list[holder] : NULL;

    printf("Resource name: %s\n", res->name);
    printf("Type         : %s\n",
        res->type[0] ? res->type : (cms_float_name_ok(res->name, CMS_FLOAT_KIND_SCAN) ? "scanvip" : "vip"));
    printf("Home node    : %s\n", home_str);
    printf("Run node     : %s\n", run_str);
    if (holder == CMS_RES_INVALID_NODE_ID) {
        printf("Holder node  : -\n");
    } else {
        printf("Holder node  : %u (%s)\n", holder, node_name);
    }
    printf("VIP address  : %s\n", vip[0] ? vip : "-");
    printf("NIC          : %s\n", nic[0] ? nic : "-");
    printf("Status       : %s\n", st != NULL ? cms_stat_str(st->cur_stat) : "OFFLINE");
    printf("Target       : %s\n", st != NULL ? cms_stat_str(st->target_stat) : "OFFLINE");
    if (cms_float_name_ok(res->name, CMS_FLOAT_KIND_SCAN)) {
        (void)cms_vip_conf_get(res->name, "SCAN_PORT", port, sizeof(port));
        printf("SCAN listener: CMS built-in (port %s)\n", port[0] ? port : "1611");
    }
    printf("\n");
}

static void cms_vip_print_config_res(const cms_res_t *res)
{
    /* Timing / LSNR knobs are hardcoded — do not show obsolete conf keys. */
    static const char *vip_keys[] = {
        "VIP", "NETMASK", "NIC", "HOME_NODE", "VIP_MAP", NULL
    };
    static const char *scan_keys[] = {
        "VIP", "SCAN_VIP", "NETMASK", "NIC",
        "SCAN_PORT", "SCAN_NAME", "SCAN_VIP_MAP", NULL
    };
    const char **keys;
    uint32 i;
    char val[CMS_VIP_CONF_VAL_SIZE];
    char run_str[16];
    bool32 is_scan = cms_float_name_ok(res->name, CMS_FLOAT_KIND_SCAN);

    keys = is_scan ? scan_keys : vip_keys;
    cms_vip_print_node(res->run_node, run_str, sizeof(run_str));
    printf("Resource name: %s\n", res->name);
    printf("Type         : %s\n",
        res->type[0] ? res->type : (is_scan ? "scanvip" : "vip"));
    printf("GCC home_node: %u\n", res->home_node);
    printf("GCC run_node : %s\n", run_str);
    for (i = 0; keys[i] != NULL; i++) {
        if (cms_vip_conf_get(res->name, keys[i], val, sizeof(val)) == OG_SUCCESS && val[0] != '\0') {
            printf("%-18s: %s\n", keys[i], val);
        }
    }
    printf("\n");
}

static status_t cms_vip_do_status(cms_float_kind_t kind, const char *name)
{
    const cms_gcc_t *gcc;
    uint32 res_id;
    uint32 shown = 0;

    if (cms_load_gcc() != OG_SUCCESS) {
        printf("cms load gcc failed.\n");
        return OG_ERROR;
    }
    gcc = cms_get_read_gcc();
    for (res_id = 0; res_id < CMS_MAX_RESOURCE_COUNT; res_id++) {
        const cms_res_t *res = &gcc->res[res_id];
        cms_tool_res_stat_list_t stat_list;

        if (!cms_gcc_res_is_kind(res, kind)) {
            continue;
        }
        if (name != NULL && cm_strcmpi(res->name, name) != 0) {
            continue;
        }
        if (cms_vip_tool_get_stat(res->res_id, &stat_list) != OG_SUCCESS) {
            printf("Resource name: %s\nStatus       : (query failed)\n\n", res->name);
            shown++;
            continue;
        }
        cms_vip_print_status_res(res, &stat_list, gcc);
        shown++;
    }
    cms_release_gcc(&gcc);
    if (shown == 0) {
        if (name != NULL) {
            printf("%s resource [%s] not found.\n",
                kind == CMS_FLOAT_KIND_SCAN ? "SCAN" : "VIP", name);
        } else {
            printf("no %s resource configured.\n",
                kind == CMS_FLOAT_KIND_SCAN ? "SCAN" : "VIP");
        }
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t cms_vip_do_config(cms_float_kind_t kind, const char *name)
{
    const cms_gcc_t *gcc;
    uint32 res_id;
    uint32 shown = 0;

    if (cms_load_gcc() != OG_SUCCESS) {
        printf("cms load gcc failed.\n");
        return OG_ERROR;
    }
    gcc = cms_get_read_gcc();
    for (res_id = 0; res_id < CMS_MAX_RESOURCE_COUNT; res_id++) {
        const cms_res_t *res = &gcc->res[res_id];
        if (!cms_gcc_res_is_kind(res, kind)) {
            continue;
        }
        if (name != NULL && cm_strcmpi(res->name, name) != 0) {
            continue;
        }
        cms_vip_print_config_res(res);
        shown++;
    }
    cms_release_gcc(&gcc);
    if (shown == 0) {
        if (name != NULL) {
            printf("%s resource [%s] not found.\n",
                kind == CMS_FLOAT_KIND_SCAN ? "SCAN" : "VIP", name);
        } else {
            printf("no %s resource configured.\n",
                kind == CMS_FLOAT_KIND_SCAN ? "SCAN" : "VIP");
        }
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t cms_vip_validate_name_arg(const char *name, cms_float_kind_t kind)
{
    uint32 len;

    if (name == NULL) {
        printf("resource name is required.\n");
        return OG_ERROR;
    }
    len = (uint32)strlen(name);
    if (len > CMS_MAX_NAME_LEN || !cms_check_name_valid(name, len)) {
        printf("resource name is invalid.\n");
        return OG_ERROR;
    }
    if (!cms_float_name_ok(name, kind)) {
        printf("resource [%s] is not a %s resource.\n", name,
            kind == CMS_FLOAT_KIND_SCAN ? "SCAN" : "VIP");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t cms_vip_cmd_do_start(cms_float_kind_t kind, const char *name)
{
    OG_RETURN_IFERR(cms_vip_validate_name_arg(name, kind));
    if (cms_vip_tool_start(name, CMS_MSG_SCOPE_CLUSTER, OG_MAX_UINT16) != OG_SUCCESS) {
        return OG_ERROR;
    }
    printf("start %s succeed.\n", name);
    return OG_SUCCESS;
}

static status_t cms_vip_cmd_do_stop(cms_float_kind_t kind, const char *name)
{
    OG_RETURN_IFERR(cms_vip_validate_name_arg(name, kind));
    if (cms_vip_tool_stop(name, CMS_MSG_SCOPE_CLUSTER, OG_MAX_UINT16) != OG_SUCCESS) {
        return OG_ERROR;
    }
    printf("stop %s succeed.\n", name);
    return OG_SUCCESS;
}

int32 cms_vip_status_cmd(int32 argc, char *argv[])
{
    (void)argc;
    (void)argv;
    return cms_vip_do_status(CMS_FLOAT_KIND_VIP, NULL);
}

int32 cms_vip_status_one_cmd(int32 argc, char *argv[])
{
    (void)argc;
    return cms_vip_do_status(CMS_FLOAT_KIND_VIP, argv[3]);
}

int32 cms_vip_config_cmd(int32 argc, char *argv[])
{
    (void)argc;
    (void)argv;
    return cms_vip_do_config(CMS_FLOAT_KIND_VIP, NULL);
}

int32 cms_vip_config_one_cmd(int32 argc, char *argv[])
{
    (void)argc;
    return cms_vip_do_config(CMS_FLOAT_KIND_VIP, argv[3]);
}

int32 cms_vip_start_cmd(int32 argc, char *argv[])
{
    (void)argc;
    return cms_vip_cmd_do_start(CMS_FLOAT_KIND_VIP, argv[3]);
}

int32 cms_vip_stop_cmd(int32 argc, char *argv[])
{
    (void)argc;
    return cms_vip_cmd_do_stop(CMS_FLOAT_KIND_VIP, argv[3]);
}

int32 cms_scan_status_cmd(int32 argc, char *argv[])
{
    (void)argc;
    (void)argv;
    return cms_vip_do_status(CMS_FLOAT_KIND_SCAN, NULL);
}

int32 cms_scan_status_one_cmd(int32 argc, char *argv[])
{
    (void)argc;
    return cms_vip_do_status(CMS_FLOAT_KIND_SCAN, argv[3]);
}

int32 cms_scan_config_cmd(int32 argc, char *argv[])
{
    (void)argc;
    (void)argv;
    return cms_vip_do_config(CMS_FLOAT_KIND_SCAN, NULL);
}

int32 cms_scan_config_one_cmd(int32 argc, char *argv[])
{
    (void)argc;
    return cms_vip_do_config(CMS_FLOAT_KIND_SCAN, argv[3]);
}

int32 cms_scan_start_cmd(int32 argc, char *argv[])
{
    (void)argc;
    return cms_vip_cmd_do_start(CMS_FLOAT_KIND_SCAN, argv[3]);
}

int32 cms_scan_stop_cmd(int32 argc, char *argv[])
{
    (void)argc;
    return cms_vip_cmd_do_stop(CMS_FLOAT_KIND_SCAN, argv[3]);
}

/* P0/P1: conf sync / DNS / listener / deps via vip_conf_tool.py */
static status_t cms_vip_run_conf_tool(const char *action)
{
    char cmd[CMS_FILE_NAME_BUFFER_SIZE * 2];
    char tool[CMS_FILE_NAME_BUFFER_SIZE];
    errno_t err;
    int rc;

    err = sprintf_s(tool, sizeof(tool), "%s/bin/vip_conf_tool.py", g_cms_param->cms_home);
    if (err == -1) {
        return OG_ERROR;
    }
    if (!cm_file_exist(tool)) {
        err = sprintf_s(tool, sizeof(tool), "%s/service/bin/vip_conf_tool.py", g_cms_param->cms_home);
        if (err == -1 || !cm_file_exist(tool)) {
            printf("vip_conf_tool.py not found under CMS_HOME=%s\n", g_cms_param->cms_home);
            return OG_ERROR;
        }
    }
    err = sprintf_s(cmd, sizeof(cmd),
        "python3 -u \"%s\" %s --cms-home \"%s\"", tool, action, g_cms_param->cms_home);
    if (err == -1) {
        return OG_ERROR;
    }
    rc = system(cmd);
    if (rc == -1) {
        printf("failed to exec vip_conf_tool.py %s\n", action);
        return OG_ERROR;
    }
    if (WIFEXITED(rc) && WEXITSTATUS(rc) == 0) {
        return OG_SUCCESS;
    }
    return OG_ERROR;
}

int32 cms_vip_check_cmd(int32 argc, char *argv[])
{
    (void)argc;
    (void)argv;
    return cms_vip_run_conf_tool("all");
}

int32 cms_vip_sync_cmd(int32 argc, char *argv[])
{
    (void)argc;
    (void)argv;
    return cms_vip_run_conf_tool("sync");
}

int32 cms_vip_dns_cmd(int32 argc, char *argv[])
{
    (void)argc;
    (void)argv;
    if (cms_vip_run_conf_tool("dns") != OG_SUCCESS) {
        (void)cms_vip_run_conf_tool("dns-hint");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

int32 cms_vip_listener_cmd(int32 argc, char *argv[])
{
    (void)argc;
    (void)argv;
    return cms_vip_run_conf_tool("listener");
}

int32 cms_vip_deps_cmd(int32 argc, char *argv[])
{
    (void)argc;
    (void)argv;
    return cms_vip_run_conf_tool("deps");
}

int32 cms_scan_check_cmd(int32 argc, char *argv[])
{
    (void)argc;
    (void)argv;
    return cms_vip_run_conf_tool("check");
}

int32 cms_scan_sync_cmd(int32 argc, char *argv[])
{
    (void)argc;
    (void)argv;
    return cms_vip_run_conf_tool("sync");
}

int32 cms_scan_dns_cmd(int32 argc, char *argv[])
{
    return cms_vip_dns_cmd(argc, argv);
}

static void cms_scan_listener_disable_path(char *path, uint32 path_size)
{
    (void)sprintf_s(path, path_size, "%s/cfg/scan_listener.disable", g_cms_param->cms_home);
}

int32 cms_scan_listener_status_cmd(int32 argc, char *argv[])
{
    char path[CMS_FILE_NAME_BUFFER_SIZE];
    char reg_path[CMS_FILE_NAME_BUFFER_SIZE];
    char port[64] = {0};
    char clb[64] = {0};
    char ttl[64] = {0};
    char cmd[CMS_FILE_NAME_BUFFER_SIZE];
    bool32 paused;
    FILE *fp;

    (void)argc;
    (void)argv;
    cms_scan_listener_disable_path(path, sizeof(path));
    paused = cm_file_exist(path) ? OG_TRUE : OG_FALSE;
    (void)cms_vip_conf_get("scan", "SCAN_PORT", port, sizeof(port));
    (void)cms_vip_conf_get("scan", "SCAN_CLB_MODE", clb, sizeof(clb));
    if (clb[0] == '\0') {
        (void)strcpy_s(clb, sizeof(clb), "LONG");
    }
    (void)cms_vip_conf_get("scan", "SCAN_EP_TTL_SEC", ttl, sizeof(ttl));
    if (port[0] == '\0') {
        (void)strcpy_s(port, sizeof(port), "1611");
    }
    if (ttl[0] == '\0') {
        (void)strcpy_s(ttl, sizeof(ttl), "5");
    }
    printf("SCAN listener admin paused: %s\n", paused ? "true" : "false");
    printf("SCAN_PORT                 : %s\n", port);
    printf("SCAN_CLB_MODE             : %s\n", clb);
    printf("SCAN_EP_TTL_SEC           : %s\n", ttl);
    printf("SCAN workers              : 8 (fixed)\n");
    printf("Disable file              : %s\n", path);
    (void)sprintf_s(cmd, sizeof(cmd),
        "ss -ltn 2>/dev/null | grep -E ':%s\\s' || true", port);
    printf("Listening sockets:\n");
    (void)system(cmd);
    (void)sprintf_s(reg_path, sizeof(reg_path), "%s/log/scan_registry.stat", g_cms_param->cms_home);
    printf("Registry file             : %s\n", reg_path);
    fp = fopen(reg_path, "r");
    if (fp != NULL) {
        char line[256];
        printf("Registry snapshot:\n");
        while (fgets(line, sizeof(line), fp) != NULL) {
            printf("  %s", line);
        }
        (void)fclose(fp);
    } else {
        printf("Registry snapshot         : (not yet written; wait ~10s after REG)\n");
    }
    (void)sprintf_s(cmd, sizeof(cmd),
        "VIP=$(awk -F= '/^SCAN_VIP_MAP=|^SCAN_VIPS=/{print $2; exit}' '%s/cfg/scan.conf' 2>/dev/null | "
        "tr ',;' '\\n' | head -1 | awk -F: '{print $NF}'); "
        "if [ -n \"$VIP\" ]; then "
        "python3 -c \"import socket;s=socket.create_connection(('$VIP',%s),2);s.sendall(b'LIST\\n');"
        "print(s.recv(8192).decode());s.close()\" 2>/dev/null || true; fi",
        g_cms_param->cms_home, port);
    printf("Live LIST probe:\n");
    (void)system(cmd);
    if (paused) {
        printf("State: PAUSED (remove disable file or cms scan -listener -start)\n");
    } else {
        printf("State: ACTIVE (binds follow local SCAN VIP ownership)\n");
    }
    return OG_SUCCESS;
}

int32 cms_scan_listener_stop_cmd(int32 argc, char *argv[])
{
    char path[CMS_FILE_NAME_BUFFER_SIZE];
    FILE *fp;

    (void)argc;
    (void)argv;
    cms_scan_listener_disable_path(path, sizeof(path));
    fp = fopen(path, "w");
    if (fp == NULL) {
        printf("cannot write %s\n", path);
        return OG_ERROR;
    }
    (void)fprintf(fp, "paused_by_admin=1\n");
    (void)fclose(fp);
    printf("SCAN listener paused (CMS will unbind within ~1s).\n");
    return OG_SUCCESS;
}

int32 cms_scan_listener_start_cmd(int32 argc, char *argv[])
{
    char path[CMS_FILE_NAME_BUFFER_SIZE];

    (void)argc;
    (void)argv;
    cms_scan_listener_disable_path(path, sizeof(path));
    if (cm_file_exist(path)) {
        (void)cm_remove_file(path);
    }
    printf("SCAN listener resumed (CMS will rebind held SCAN VIPs).\n");
    return OG_SUCCESS;
}

int32 cms_vip_metrics_cmd(int32 argc, char *argv[])
{
    (void)argc;
    (void)argv;
    return cms_vip_run_conf_tool("metrics");
}

int32 cms_vip_lsnr_cmd(int32 argc, char *argv[])
{
    (void)argc;
    (void)argv;
    /* Fixed Oracle RAC-aligned policy; LSNR_MODE conf knob removed. */
    printf("LSNR policy (fixed, Oracle-like; no LSNR_MODE conf):\n");
    printf("  Node VIP : only preferred home updates LSNR_ADDR (fail-fast on drift)\n");
    printf("  SCAN VIP : never touches instance LSNR_ADDR (CMS SCAN Listener binds)\n");
    return OG_SUCCESS;
}
