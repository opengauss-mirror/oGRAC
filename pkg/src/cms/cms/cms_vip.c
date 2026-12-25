/* -------------------------------------------------------------------------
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
 * cms_vip.c — built-in VIP/SCANVIP bind/unbind/check + HOME LSNR (like openGauss CM)
 *
 * IDENTIFICATION
 * src/cms/cms/cms_vip.c
 * -------------------------------------------------------------------------
 */

#include <ctype.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include "cms_log_module.h"
#include "cms_vip.h"
#include "cms_param.h"
#include "cms_stat.h"
#include "cms_scan_listener.h"
#include "cms_log.h"
#include "cms_gcc.h"
#include "cm_date.h"
#include "cm_file.h"
#include "cm_text.h"
#include "securec.h"

static void cms_vip_trim(char *s)
{
    char *end;
    char *p = s;

    if (s == NULL) {
        return;
    }
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (p != s) {
        memmove(s, p, strlen(p) + 1);
    }
    end = s + strlen(s);
    while (end > s && isspace((unsigned char)*(end - 1))) {
        end--;
        *end = '\0';
    }
}

static bool32 cms_vip_is_home(const cms_res_t *res, const cms_vip_conf_t *conf)
{
    uint32 home = CMS_RES_INVALID_NODE_ID;

    if (conf != NULL && conf->home_node < CMS_MAX_NODE_COUNT) {
        home = conf->home_node;
    } else if (res != NULL && res->home_node < CMS_MAX_NODE_COUNT) {
        home = res->home_node;
    }
    if (home == CMS_RES_INVALID_NODE_ID) {
        return OG_FALSE;
    }
    return (home == g_cms_param->node_id) ? OG_TRUE : OG_FALSE;
}

static bool32 cms_vip_is_root(void)
{
    return (geteuid() == 0) ? OG_TRUE : OG_FALSE;
}

static status_t cms_vip_run_cmd(const char *cmd)
{
    int rc;

    if (cmd == NULL || cmd[0] == '\0') {
        return OG_ERROR;
    }
    CMS_LOG_INF("VIP exec: %s", cmd);
    rc = system(cmd);
    if (rc == -1) {
        CMS_LOG_ERR("VIP system() failed, errno=%d[%s], cmd=%s", errno, strerror(errno), cmd);
        return OG_ERROR;
    }
    if (WIFEXITED(rc) && WEXITSTATUS(rc) == 0) {
        return OG_SUCCESS;
    }
    CMS_LOG_WAR("VIP cmd exit=%d, cmd=%s", WIFEXITED(rc) ? WEXITSTATUS(rc) : -1, cmd);
    return OG_ERROR;
}

static void cms_vip_ip_prefix(char *buf, uint32 buf_len)
{
    if (cms_vip_is_root()) {
        (void)sprintf_s(buf, buf_len, "ip");
    } else {
        (void)sprintf_s(buf, buf_len, "sudo -n ip");
    }
}

static void cms_vip_arping_prefix(char *buf, uint32 buf_len)
{
    if (cms_vip_is_root()) {
        (void)sprintf_s(buf, buf_len, "arping");
    } else {
        (void)sprintf_s(buf, buf_len, "sudo -n arping");
    }
}

/* Parse "0:1.2.3.4,1:1.2.3.5" and copy VIP for idx into out. */
static status_t cms_vip_map_lookup(const char *map, uint32 idx, char *out, uint32 out_len)
{
    char buf[512];
    char *save = NULL;
    char *tok;
    errno_t err;

    if (map == NULL || out == NULL || out_len == 0) {
        return OG_ERROR;
    }
    out[0] = '\0';
    err = strncpy_s(buf, sizeof(buf), map, sizeof(buf) - 1);
    if (err != EOK) {
        return OG_ERROR;
    }
    tok = strtok_s(buf, ",", &save);
    while (tok != NULL) {
        char *colon = strchr(tok, ':');
        if (colon != NULL) {
            *colon = '\0';
            cms_vip_trim(tok);
            cms_vip_trim(colon + 1);
            if (tok[0] != '\0' && (uint32)atoi(tok) == idx && colon[1] != '\0') {
                return strncpy_s(out, out_len, colon + 1, out_len - 1) == EOK ? OG_SUCCESS : OG_ERROR;
            }
        }
        tok = strtok_s(NULL, ",", &save);
    }
    return OG_ERROR;
}

static int32 cms_vip_res_index(const char *res_name, bool32 is_scanvip)
{
    const char *p;

    if (res_name == NULL) {
        return -1;
    }
    if (is_scanvip) {
        if (cm_strcmpni(res_name, "scanvip", 7) != 0) {
            return -1;
        }
        p = res_name + 7;
    } else {
        if (cm_strcmpni(res_name, "vip", 3) != 0) {
            return -1;
        }
        p = res_name + 3;
    }
    if (*p == '\0' || !isdigit((unsigned char)*p)) {
        return -1;
    }
    return atoi(p);
}

status_t cms_vip_load_conf(const char *res_name, cms_vip_conf_t *conf)
{
    char path[CMS_FILE_NAME_BUFFER_SIZE];
    char line[512];
    char vip_map[512] = {0};
    char scan_map[512] = {0};
    FILE *fp;
    errno_t err;
    int32 idx;
    bool32 from_canon = OG_FALSE;

    if (res_name == NULL || conf == NULL || g_cms_param == NULL) {
        return OG_ERROR;
    }
    MEMS_RETURN_IFERR(memset_s(conf, sizeof(*conf), 0, sizeof(*conf)));
    conf->home_node = CMS_RES_INVALID_NODE_ID;
    conf->is_scanvip = (cm_strcmpni(res_name, "scanvip", 7) == 0) ? OG_TRUE : OG_FALSE;
    idx = cms_vip_res_index(res_name, conf->is_scanvip);

    /* Prefer cluster-wide vip.conf / scan.conf; fall back to legacy <res>.conf. */
    if (conf->is_scanvip) {
        err = sprintf_s(path, sizeof(path), "%s/cfg/scan.conf", g_cms_param->cms_home);
    } else {
        err = sprintf_s(path, sizeof(path), "%s/cfg/vip.conf", g_cms_param->cms_home);
    }
    if (err == -1) {
        return OG_ERROR;
    }
    if (cm_file_exist(path)) {
        from_canon = OG_TRUE;
    } else {
        err = sprintf_s(path, sizeof(path), "%s/cfg/%s.conf", g_cms_param->cms_home, res_name);
        if (err == -1 || !cm_file_exist(path)) {
            CMS_LOG_ERR("VIP conf not found for %s", res_name);
            return OG_ERROR;
        }
    }

    fp = fopen(path, "r");
    if (fp == NULL) {
        CMS_LOG_ERR("open VIP conf failed: %s", path);
        return OG_ERROR;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *eq;
        char *nl = strchr(line, '\n');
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
        cms_vip_trim(line);
        cms_vip_trim(eq + 1);
        if (cm_strcmpi(line, "VIP") == 0 || cm_strcmpi(line, "SCAN_VIP") == 0) {
            if (conf->vip[0] == '\0') {
                (void)strncpy_s(conf->vip, sizeof(conf->vip), eq + 1, sizeof(conf->vip) - 1);
            }
        } else if (cm_strcmpi(line, "NIC") == 0) {
            (void)strncpy_s(conf->nic, sizeof(conf->nic), eq + 1, sizeof(conf->nic) - 1);
        } else if (cm_strcmpi(line, "NETMASK") == 0) {
            (void)strncpy_s(conf->netmask, sizeof(conf->netmask), eq + 1, sizeof(conf->netmask) - 1);
        } else if (cm_strcmpi(line, "HOME_NODE") == 0) {
            conf->home_node = (uint32)atoi(eq + 1);
        } else if (cm_strcmpi(line, "VIP_MAP") == 0) {
            (void)strncpy_s(vip_map, sizeof(vip_map), eq + 1, sizeof(vip_map) - 1);
        } else if (cm_strcmpi(line, "SCAN_VIP_MAP") == 0 || cm_strcmpi(line, "SCAN_VIPS") == 0) {
            (void)strncpy_s(scan_map, sizeof(scan_map), eq + 1, sizeof(scan_map) - 1);
        }
    }
    (void)fclose(fp);

    if (from_canon && idx >= 0) {
        char mapped[CMS_VIP_IP_LEN] = {0};
        const char *map = conf->is_scanvip ? scan_map : vip_map;
        if (cms_vip_map_lookup(map, (uint32)idx, mapped, sizeof(mapped)) == OG_SUCCESS) {
            (void)strncpy_s(conf->vip, sizeof(conf->vip), mapped, sizeof(conf->vip) - 1);
        }
        if (!conf->is_scanvip) {
            conf->home_node = (uint32)idx;
        }
    }

    if (conf->vip[0] == '\0' || conf->nic[0] == '\0' || conf->netmask[0] == '\0') {
        CMS_LOG_ERR("VIP/NIC/NETMASK incomplete in %s (res=%s)", path, res_name);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static bool32 cms_vip_nic_name_ok(const char *nic)
{
    uint32 i;

    if (nic == NULL || nic[0] == '\0') {
        return OG_FALSE;
    }
    for (i = 0; nic[i] != '\0'; i++) {
        char c = nic[i];
        if (i >= CMS_VIP_NIC_LEN) {
            return OG_FALSE;
        }
        if (!(isalnum((unsigned char)c) || c == '_' || c == '-' || c == '.' || c == ':')) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

/*
 * Same rule as openGauss CM IsNicAvailable(): the NIC is usable only when
 * getifaddrs() reports both IFF_UP and IFF_RUNNING.
 * Lookup is by the configured NIC name. VIP/SCAN observation is published
 * even when this node does not currently hold the address.
 */
bool32 cms_vip_nic_is_up(const char *nic)
{
    struct ifaddrs *if_list = NULL;
    struct ifaddrs *ifa;

    if (!cms_vip_nic_name_ok(nic)) {
        return OG_FALSE;
    }
    if (getifaddrs(&if_list) != 0) {
        return OG_FALSE;
    }
    for (ifa = if_list; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_name == NULL || strcmp(ifa->ifa_name, nic) != 0) {
            continue;
        }
        if ((ifa->ifa_flags & IFF_UP) != 0 && (ifa->ifa_flags & IFF_RUNNING) != 0) {
            freeifaddrs(if_list);
            return OG_TRUE;
        }
    }
    freeifaddrs(if_list);
    return OG_FALSE;
}

bool32 cms_vip_addr_present(const cms_vip_conf_t *conf)
{
    char cmd[CMS_CMD_BUFFER_SIZE];
    char ip_pfx[64];
    int rc;
    errno_t err;

    if (conf == NULL) {
        return OG_FALSE;
    }
    /*
     * Avoid popen+fread: CMS SIGCHLD handling can break popen, and the old
     * CMS_CMD_OUT_BUFFER_SIZE (~256B) truncated multi-VIP iface listings.
     * Use `ip ... to VIP/32` (small output) + grep via system().
     */
    cms_vip_ip_prefix(ip_pfx, sizeof(ip_pfx));
    err = sprintf_s(cmd, sizeof(cmd),
        "%s -4 -o addr show dev %s to %s/32 2>/dev/null | grep -q \" %s/\"",
        ip_pfx, conf->nic, conf->vip, conf->vip);
    if (err == -1) {
        return OG_FALSE;
    }
    rc = system(cmd);
    if (rc == -1) {
        return OG_FALSE;
    }
    return (WIFEXITED(rc) && WEXITSTATUS(rc) == 0) ? OG_TRUE : OG_FALSE;
}

status_t cms_vip_addr_add(const cms_vip_conf_t *conf)
{
    char cmd[CMS_CMD_BUFFER_SIZE];
    char ip_pfx[64];
    errno_t err;

    if (conf == NULL) {
        return OG_ERROR;
    }
    if (cms_vip_addr_present(conf)) {
        return OG_SUCCESS;
    }
    cms_vip_ip_prefix(ip_pfx, sizeof(ip_pfx));
    err = sprintf_s(cmd, sizeof(cmd), "%s addr add %s/%s dev %s",
        ip_pfx, conf->vip, conf->netmask, conf->nic);
    if (err == -1) {
        return OG_ERROR;
    }
    /*
     * Idempotent bind: RTNETLINK File exists yields exit 2. Treat that (or a
     * subsequent present check) as success so start is not failed when IP is up.
     */
    {
        int rc;
        CMS_LOG_INF("VIP exec: %s", cmd);
        rc = system(cmd);
        if (rc == -1) {
            CMS_LOG_ERR("VIP system() failed, errno=%d[%s], cmd=%s", errno, strerror(errno), cmd);
            return OG_ERROR;
        }
        if (WIFEXITED(rc) && WEXITSTATUS(rc) == 0) {
            /* Brief settle/retry: netlink lag or concurrent peer-stop race. */
            {
                uint32 attempt;
                for (attempt = 0; attempt < 5; attempt++) {
                    if (cms_vip_addr_present(conf)) {
                        return OG_SUCCESS;
                    }
                    cm_sleep(100);
                }
            }
            CMS_LOG_ERR("VIP %s not visible on %s after addr add", conf->vip, conf->nic);
            return OG_ERROR;
        }
        if (WIFEXITED(rc) && WEXITSTATUS(rc) == 2) {
            /* RTNETLINK File exists — confirm visible, do not trust exit=2 alone. */
            uint32 attempt;
            CMS_LOG_INF("VIP %s addr add exit=2 on %s, verify present", conf->vip, conf->nic);
            for (attempt = 0; attempt < 5; attempt++) {
                if (cms_vip_addr_present(conf)) {
                    return OG_SUCCESS;
                }
                cm_sleep(100);
            }
            CMS_LOG_ERR("VIP %s exit=2 but not visible on %s", conf->vip, conf->nic);
            return OG_ERROR;
        }
        if (cms_vip_addr_present(conf)) {
            CMS_LOG_INF("VIP %s already on %s after addr add race", conf->vip, conf->nic);
            return OG_SUCCESS;
        }
        CMS_LOG_WAR("VIP cmd exit=%d, cmd=%s", WIFEXITED(rc) ? WEXITSTATUS(rc) : -1, cmd);
        return OG_ERROR;
    }
}

status_t cms_vip_addr_del(const cms_vip_conf_t *conf)
{
    char cmd[CMS_CMD_BUFFER_SIZE];
    char ip_pfx[64];
    errno_t err;

    if (conf == NULL) {
        return OG_ERROR;
    }
    if (!cms_vip_addr_present(conf)) {
        return OG_SUCCESS;
    }
    cms_vip_ip_prefix(ip_pfx, sizeof(ip_pfx));
    err = sprintf_s(cmd, sizeof(cmd), "%s addr del %s/%s dev %s",
        ip_pfx, conf->vip, conf->netmask, conf->nic);
    if (err == -1) {
        return OG_ERROR;
    }
    return cms_vip_run_cmd(cmd);
}

void cms_vip_arping_announce(const cms_vip_conf_t *conf)
{
    char cmd[CMS_CMD_BUFFER_SIZE];
    char arp_pfx[64];
    errno_t err;
    int attempt;
    int rc;
    const int max_retry = 3;

    if (conf == NULL) {
        return;
    }
    cms_vip_arping_prefix(arp_pfx, sizeof(arp_pfx));
    /* Retry ARP announce — switches/NICs may drop the first gratuitous ARP. */
    for (attempt = 1; attempt <= max_retry; attempt++) {
        err = sprintf_s(cmd, sizeof(cmd), "%s -w 1 -c 1 -A -I %s %s >/dev/null 2>&1",
            arp_pfx, conf->nic, conf->vip);
        if (err == -1) {
            return;
        }
        rc = system(cmd);
        if (rc != -1 && WIFEXITED(rc) && WEXITSTATUS(rc) == 0) {
            if (attempt > 1) {
                CMS_LOG_INF("VIP arping ok on retry %d for %s", attempt, conf->vip);
            }
            return;
        }
        CMS_LOG_WAR("VIP arping attempt %d/%d failed for %s (rc=%d)",
            attempt, max_retry, conf->vip, rc);
        cm_sleep(200);
    }
}

static status_t cms_vip_resolve_ogdb_data(char *data_path, uint32 data_len)
{
    const char *env;
    char ograc_home[CMS_PATH_BUFFER_SIZE];
    char install_root[CMS_PATH_BUFFER_SIZE];
    char cand[CMS_PATH_BUFFER_SIZE];
    char ini[CMS_FILE_NAME_BUFFER_SIZE];
    const char *slash;
    errno_t err;

    env = getenv("OGDB_DATA");
    if (env != NULL && env[0] != '\0') {
        err = sprintf_s(ini, sizeof(ini), "%s/cfg/ogracd.ini", env);
        if (err != -1 && cm_file_exist(ini)) {
            return strcpy_s(data_path, data_len, env);
        }
    }

    slash = strrchr(g_cms_param->cms_home, '/');
    if (slash == NULL) {
        return OG_ERROR;
    }
    err = strncpy_s(ograc_home, sizeof(ograc_home), g_cms_param->cms_home,
        (size_t)(slash - g_cms_param->cms_home));
    MEMS_RETURN_IFERR(err);
    slash = strrchr(ograc_home, '/');
    if (slash == NULL) {
        return OG_ERROR;
    }
    err = strncpy_s(install_root, sizeof(install_root), ograc_home, (size_t)(slash - ograc_home));
    MEMS_RETURN_IFERR(err);

    err = sprintf_s(cand, sizeof(cand), "%s/dbdata/local/ograc/tmp/data", install_root);
    if (err != -1) {
        err = sprintf_s(ini, sizeof(ini), "%s/cfg/ogracd.ini", cand);
        if (err != -1 && cm_file_exist(ini)) {
            return strcpy_s(data_path, data_len, cand);
        }
    }
    err = sprintf_s(cand, sizeof(cand), "%s/data", ograc_home);
    if (err != -1) {
        err = sprintf_s(ini, sizeof(ini), "%s/cfg/ogracd.ini", cand);
        if (err != -1 && cm_file_exist(ini)) {
            return strcpy_s(data_path, data_len, cand);
        }
    }
    return OG_ERROR;
}

static status_t cms_vip_resolve_ogsql(char *ogsql, uint32 ogsql_len)
{
    const char *env;
    char ograc_home[CMS_PATH_BUFFER_SIZE];
    char path[CMS_FILE_NAME_BUFFER_SIZE];
    const char *slash;
    errno_t err;

    env = getenv("OGDB_HOME");
    if (env != NULL && env[0] != '\0') {
        err = sprintf_s(path, sizeof(path), "%s/bin/ogsql", env);
        if (err != -1 && cm_file_exist(path) && access(path, X_OK) == 0) {
            return strcpy_s(ogsql, ogsql_len, path);
        }
    }
    slash = strrchr(g_cms_param->cms_home, '/');
    if (slash == NULL) {
        return OG_ERROR;
    }
    err = strncpy_s(ograc_home, sizeof(ograc_home), g_cms_param->cms_home,
        (size_t)(slash - g_cms_param->cms_home));
    MEMS_RETURN_IFERR(err);
    err = sprintf_s(path, sizeof(path), "%s/ograc/server/bin/ogsql", ograc_home);
    if (err != -1 && cm_file_exist(path) && access(path, X_OK) == 0) {
        return strcpy_s(ogsql, ogsql_len, path);
    }
    return OG_ERROR;
}

static status_t cms_vip_ini_lsnr_get(const char *ini_path, char *value, uint32 value_len)
{
    FILE *fp;
    char line[1024];

    value[0] = '\0';
    fp = fopen(ini_path, "r");
    if (fp == NULL) {
        return OG_ERROR;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *eq;
        char *nl = strchr(line, '\n');
        if (nl != NULL) {
            *nl = '\0';
        }
        eq = strchr(line, '=');
        if (eq == NULL) {
            continue;
        }
        *eq = '\0';
        cms_vip_trim(line);
        cms_vip_trim(eq + 1);
        if (cm_strcmpi(line, "LSNR_ADDR") == 0) {
            char *v = eq + 1;
            size_t len;
            if (*v == '"' || *v == '\'') {
                v++;
            }
            len = strlen(v);
            while (len > 0 && (v[len - 1] == '"' || v[len - 1] == '\'' ||
                isspace((unsigned char)v[len - 1]))) {
                v[--len] = '\0';
            }
            (void)fclose(fp);
            return strcpy_s(value, value_len, v);
        }
    }
    (void)fclose(fp);
    return OG_ERROR;
}

static bool32 cms_vip_lsnr_list_has(const char *list, const char *ip)
{
    char tmp[OG_PARAM_BUFFER_SIZE];
    char *tok;
    char *save = NULL;

    if (list == NULL || ip == NULL) {
        return OG_FALSE;
    }
    if (strcpy_s(tmp, sizeof(tmp), list) != EOK) {
        return OG_FALSE;
    }
    tok = strtok_s(tmp, ",", &save);
    while (tok != NULL) {
        cms_vip_trim(tok);
        if (cm_str_equal(tok, ip)) {
            return OG_TRUE;
        }
        tok = strtok_s(NULL, ",", &save);
    }
    return OG_FALSE;
}

static status_t cms_vip_ini_lsnr_set(const char *ini_path, const char *new_val)
{
    char tmp_path[CMS_FILE_NAME_BUFFER_SIZE];
    char line[1024];
    FILE *in;
    FILE *out;
    bool32 replaced = OG_FALSE;
    errno_t err;

    err = sprintf_s(tmp_path, sizeof(tmp_path), "%s.tmp", ini_path);
    if (err == -1) {
        return OG_ERROR;
    }
    in = fopen(ini_path, "r");
    if (in == NULL) {
        return OG_ERROR;
    }
    out = fopen(tmp_path, "w");
    if (out == NULL) {
        (void)fclose(in);
        return OG_ERROR;
    }
    while (fgets(line, sizeof(line), in) != NULL) {
        char key_buf[128];
        char *eq = strchr(line, '=');
        if (eq != NULL) {
            size_t klen = (size_t)(eq - line);
            if (klen > 0 && klen < sizeof(key_buf)) {
                (void)memcpy_s(key_buf, sizeof(key_buf), line, klen);
                key_buf[klen] = '\0';
                cms_vip_trim(key_buf);
                if (cm_strcmpi(key_buf, "LSNR_ADDR") == 0) {
                    (void)fprintf(out, "LSNR_ADDR = %s\n", new_val);
                    replaced = OG_TRUE;
                    continue;
                }
            }
        }
        (void)fputs(line, out);
    }
    (void)fclose(in);
    (void)fclose(out);
    if (!replaced) {
        (void)remove(tmp_path);
        return OG_ERROR;
    }
    if (rename(tmp_path, ini_path) != 0) {
        (void)remove(tmp_path);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static void cms_vip_ini_lsnr_add(const char *data_path, const char *vip)
{
    char ini[CMS_FILE_NAME_BUFFER_SIZE];
    char cur[OG_PARAM_BUFFER_SIZE];
    char neu[OG_PARAM_BUFFER_SIZE];
    errno_t err;

    err = sprintf_s(ini, sizeof(ini), "%s/cfg/ogracd.ini", data_path);
    if (err == -1) {
        return;
    }
    if (cms_vip_ini_lsnr_get(ini, cur, sizeof(cur)) != OG_SUCCESS) {
        return;
    }
    if (cms_vip_lsnr_list_has(cur, vip)) {
        return;
    }
    if (cur[0] == '\0') {
        if (strcpy_s(neu, sizeof(neu), vip) != EOK) {
            return;
        }
    } else {
        err = sprintf_s(neu, sizeof(neu), "%s,%s", cur, vip);
        if (err == -1) {
            return;
        }
    }
    if (cms_vip_ini_lsnr_set(ini, neu) == OG_SUCCESS) {
        CMS_LOG_INF("VIP LSNR ADD fallback: persisted %s into %s", vip, ini);
    }
}

static void cms_vip_ini_lsnr_del(const char *data_path, const char *vip)
{
    char ini[CMS_FILE_NAME_BUFFER_SIZE];
    char cur[OG_PARAM_BUFFER_SIZE];
    char neu[OG_PARAM_BUFFER_SIZE] = {0};
    char tmp[OG_PARAM_BUFFER_SIZE];
    char *tok;
    char *save = NULL;
    bool32 first = OG_TRUE;
    errno_t err;

    err = sprintf_s(ini, sizeof(ini), "%s/cfg/ogracd.ini", data_path);
    if (err == -1) {
        return;
    }
    if (cms_vip_ini_lsnr_get(ini, cur, sizeof(cur)) != OG_SUCCESS) {
        return;
    }
    if (!cms_vip_lsnr_list_has(cur, vip)) {
        return;
    }
    if (strcpy_s(tmp, sizeof(tmp), cur) != EOK) {
        return;
    }
    tok = strtok_s(tmp, ",", &save);
    while (tok != NULL) {
        cms_vip_trim(tok);
        if (tok[0] != '\0' && !cm_str_equal(tok, vip)) {
            if (first) {
                if (strcpy_s(neu, sizeof(neu), tok) != EOK) {
                    return;
                }
                first = OG_FALSE;
            } else {
                size_t len = strlen(neu);
                if (len + 1 + strlen(tok) >= sizeof(neu)) {
                    return;
                }
                neu[len] = ',';
                if (strcpy_s(neu + len + 1, sizeof(neu) - len - 1, tok) != EOK) {
                    return;
                }
            }
        }
        tok = strtok_s(NULL, ",", &save);
    }
    if (neu[0] == '\0') {
        return;
    }
    if (cms_vip_ini_lsnr_set(ini, neu) == OG_SUCCESS) {
        CMS_LOG_INF("VIP LSNR DELETE fallback: removed %s from %s", vip, ini);
    }
}

static bool32 cms_vip_alter_out_ok(const char *action, const char *out)
{
    if (out == NULL) {
        return OG_TRUE;
    }
    if (strstr(out, "already exists") != NULL || strstr(out, "object exists") != NULL) {
        CMS_LOG_INF("VIP LSNR %s: already present", action);
        return OG_TRUE;
    }
    if (strstr(out, "object not exists") != NULL || strstr(out, "does not exist") != NULL) {
        CMS_LOG_INF("VIP LSNR %s: already absent", action);
        return OG_TRUE;
    }
    if (strstr(out, "ERROR") != NULL || strstr(out, "Error") != NULL ||
        strstr(out, "error") != NULL || strstr(out, "failed") != NULL) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

static bool32 cms_vip_alter_lsnr(const char *action, const char *vip)
{
    char data[CMS_PATH_BUFFER_SIZE];
    char ogsql[CMS_FILE_NAME_BUFFER_SIZE];
    char cmd[CMS_CMD_BUFFER_SIZE];
    char out[CMS_CMD_OUT_BUFFER_SIZE];
    FILE *fp;
    size_t n;
    errno_t err;

    if (cms_vip_resolve_ogdb_data(data, sizeof(data)) != OG_SUCCESS) {
        CMS_LOG_WAR("VIP LSNR %s: OGDB_DATA not found, skip", action);
        return OG_FALSE;
    }
    if (cms_vip_resolve_ogsql(ogsql, sizeof(ogsql)) != OG_SUCCESS) {
        CMS_LOG_WAR("VIP LSNR %s: ogsql not found, skip", action);
        return OG_FALSE;
    }
    err = sprintf_s(cmd, sizeof(cmd),
        "%s / as sysdba -q -D %s -c \"ALTER SYSTEM %s LSNR_ADDR '%s';\" 2>&1",
        ogsql, data, action, vip);
    if (err == -1) {
        return OG_FALSE;
    }
    CMS_LOG_INF("VIP LSNR: ALTER SYSTEM %s LSNR_ADDR '%s'", action, vip);
    fp = popen(cmd, "r");
    if (fp == NULL) {
        return OG_FALSE;
    }
    n = fread(out, 1, sizeof(out) - 1, fp);
    (void)pclose(fp);
    out[(n < sizeof(out)) ? n : sizeof(out) - 1] = '\0';
    if (!cms_vip_alter_out_ok(action, out)) {
        CMS_LOG_WAR("VIP LSNR %s %s failed: %s", action, vip, out);
        return OG_FALSE;
    }
    CMS_LOG_INF("VIP LSNR %s %s ok", action, vip);
    return OG_TRUE;
}

/*
 * Fixed listener policy (no configuration option):
 * - SCAN VIP: never ADD to LSNR_ADDR; on start/stop DELETE so ogracd cannot keep
 *   zombie listens on SCAN VIP:port (blocks CMS SCAN listener + F1 GET probe).
 * - Node VIP: only preferred home adds/removes LSNR_ADDR -> drift = fail-fast.
 */
void cms_vip_lsnr_on_start(const cms_res_t *res, const cms_vip_conf_t *conf)
{
    char data[CMS_PATH_BUFFER_SIZE];

    if (res == NULL || conf == NULL) {
        return;
    }
    if (conf->is_scanvip) {
        CMS_LOG_INF("VIP LSNR reclaim DELETE for SCAN VIP, res=%s vip=%s", res->name, conf->vip);
        (void)cms_vip_alter_lsnr("DELETE", conf->vip);
        return;
    }
    if (!cms_vip_is_home(res, conf)) {
        CMS_LOG_INF("VIP LSNR skipped (not home, fail-fast), res=%s", res->name);
        return;
    }
    if (cms_vip_alter_lsnr("ADD", conf->vip)) {
        return;
    }
    if (cms_vip_resolve_ogdb_data(data, sizeof(data)) == OG_SUCCESS) {
        cms_vip_ini_lsnr_add(data, conf->vip);
    }
}

void cms_vip_lsnr_on_stop(const cms_res_t *res, const cms_vip_conf_t *conf)
{
    char data[CMS_PATH_BUFFER_SIZE];

    if (res == NULL || conf == NULL) {
        return;
    }
    if (conf->is_scanvip) {
        /* Keep ogracd off SCAN VIP:port after unbind / drift away. */
        (void)cms_vip_alter_lsnr("DELETE", conf->vip);
        return;
    }
    if (!cms_vip_is_home(res, conf)) {
        CMS_LOG_INF("VIP LSNR skipped (not home, fail-fast), res=%s", res->name);
        return;
    }
    if (cms_vip_alter_lsnr("DELETE", conf->vip)) {
        return;
    }
    if (cms_vip_resolve_ogdb_data(data, sizeof(data)) == OG_SUCCESS) {
        cms_vip_ini_lsnr_del(data, conf->vip);
    }
}

status_t cms_vip_do_start(const cms_res_t *res)
{
    cms_vip_conf_t conf;

    if (res == NULL) {
        return OG_ERROR;
    }
    if (cms_vip_load_conf(res->name, &conf) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (res->home_node < CMS_MAX_NODE_COUNT) {
        conf.home_node = res->home_node;
    }
    if (cms_vip_addr_present(&conf)) {
        cms_vip_arping_announce(&conf);
        cms_vip_lsnr_on_start(res, &conf);
        return OG_SUCCESS;
    }
    if (cms_vip_addr_add(&conf) != OG_SUCCESS) {
        return OG_ERROR;
    }
    cms_vip_arping_announce(&conf);
    cms_vip_lsnr_on_start(res, &conf);
    return OG_SUCCESS;
}

status_t cms_vip_do_stop(const cms_res_t *res)
{
    cms_vip_conf_t conf;

    if (res == NULL) {
        return OG_ERROR;
    }
    if (cms_vip_load_conf(res->name, &conf) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (res->home_node < CMS_MAX_NODE_COUNT) {
        conf.home_node = res->home_node;
    }
    cms_vip_lsnr_on_stop(res, &conf);
    return cms_vip_addr_del(&conf);
}

status_t cms_vip_do_check(const cms_res_t *res, status_t *res_status)
{
    cms_vip_conf_t conf;

    if (res == NULL || res_status == NULL) {
        return OG_ERROR;
    }
    *res_status = OG_ERROR;

    if (cms_vip_load_conf(res->name, &conf) != OG_SUCCESS) {
        return OG_ERROR;
    }
    /*
     * Always verify local address presence. Reporting SUCCESS on non-run_node
     * without an IP made the detect timer mark peer slots ONLINE; then
     * `cms res -start -node <peer>` short-circuited with "already started"
     * and SCAN rebalance could never move the VIP.
     */
    if (!cms_vip_addr_present(&conf)) {
        *res_status = OG_ERROR;
        return OG_SUCCESS;
    }
    /*
     * SCAN VIP (F1): IP on NIC is not enough; require local SCAN listener
     * bound on this VIP and answering a short GET probe. Avoids false ONLINE
     * when ogracd occupies SCAN VIP:port.
     */
    if (conf.is_scanvip && !cms_scan_listener_ip_ready(conf.vip)) {
        CMS_LOG_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "SCANVIP check fail: IP present but listener not ready, res=%s vip=%s",
            res->name, conf.vip);
        *res_status = OG_ERROR;
        return OG_SUCCESS;
    }
    *res_status = OG_SUCCESS;
    return OG_SUCCESS;
}

/* Default ONLINE so upgraded clusters keep running until first explicit stop. */
static bool32 g_cms_vip_desired_online[CMS_MAX_RESOURCE_COUNT];
static uint64 g_cms_vip_desired_gen[CMS_MAX_RESOURCE_COUNT];
static bool32 g_cms_vip_desired_inited = OG_FALSE;

static void cms_vip_desired_init_once(void)
{
    uint32 i;

    if (g_cms_vip_desired_inited) {
        return;
    }
    for (i = 0; i < CMS_MAX_RESOURCE_COUNT; i++) {
        g_cms_vip_desired_online[i] = OG_TRUE;
        g_cms_vip_desired_gen[i] = 1;
    }
    g_cms_vip_desired_inited = OG_TRUE;
}

void cms_vip_desired_set(uint32 res_id, bool32 online)
{
    cms_vip_desired_init_once();
    if (res_id >= CMS_MAX_RESOURCE_COUNT) {
        return;
    }
    /* Same state is not a new command. A repeated ONLINE must not preempt wait. */
    if (g_cms_vip_desired_online[res_id] == online) {
        return;
    }
    g_cms_vip_desired_online[res_id] = online;
    g_cms_vip_desired_gen[res_id]++;
    CMS_LOG_INF("float-IP desired %s, res_id=%u gen=%llu",
        online ? "ONLINE" : "OFFLINE", res_id, (unsigned long long)g_cms_vip_desired_gen[res_id]);
}

bool32 cms_vip_desired_is_online(uint32 res_id)
{
    cms_vip_desired_init_once();
    if (res_id >= CMS_MAX_RESOURCE_COUNT) {
        return OG_FALSE;
    }
    return g_cms_vip_desired_online[res_id];
}

uint64 cms_vip_desired_gen(uint32 res_id)
{
    cms_vip_desired_init_once();
    if (res_id >= CMS_MAX_RESOURCE_COUNT) {
        return 0;
    }
    return g_cms_vip_desired_gen[res_id];
}

static bool32 g_cms_vip_start_inflight[CMS_MAX_RESOURCE_COUNT];

void cms_vip_start_mark(uint32 res_id, bool32 inflight)
{
    if (res_id >= CMS_MAX_RESOURCE_COUNT) {
        return;
    }
    g_cms_vip_start_inflight[res_id] = inflight ? OG_TRUE : OG_FALSE;
}

bool32 cms_vip_start_inflight(uint32 res_id)
{
    if (res_id >= CMS_MAX_RESOURCE_COUNT) {
        return OG_FALSE;
    }
    return g_cms_vip_start_inflight[res_id];
}

bool32 cms_vip_peer_holder_healthy(uint32 res_id)
{
    cms_res_t res;
    cms_res_stat_t st;
    date_t now_time;

    if (cms_get_res_by_id(res_id, &res) != OG_SUCCESS || !cms_res_is_float_ip_res(&res)) {
        return OG_FALSE;
    }
    if (res.run_node == CMS_RES_INVALID_NODE_ID || res.run_node == g_cms_param->node_id ||
        res.run_node >= CMS_MAX_NODE_COUNT) {
        return OG_FALSE;
    }
    if (get_res_stat(res.run_node, res_id, &st) != OG_SUCCESS || st.vip_obs_time == 0) {
        return OG_FALSE;
    }
    /* NIC healthy is not enough. A move unbinds the old holder while run_node is unchanged. */
    if (st.cur_stat != CMS_RES_ONLINE || st.vip_addr_stat != CMS_VIP_ADDR_OK) {
        return OG_FALSE;
    }
    now_time = cm_now();
    return ((uint64)now_time < (uint64)st.vip_obs_time +
        (uint64)CMS_VIP_NIC_OK_STALE_MS * MICROSECS_PER_MILLISEC) ? OG_TRUE : OG_FALSE;
}

bool32 cms_vip_node_holds(uint32 res_id, uint32 node_id)
{
    uint32 waited = 0;

    while (waited <= 3000) {
        cms_res_stat_t st;
        if (get_res_stat(node_id, res_id, &st) == OG_SUCCESS &&
            st.cur_stat == CMS_RES_ONLINE && st.vip_addr_stat == CMS_VIP_ADDR_OK) {
            return OG_TRUE;
        }
        cm_sleep(100);
        waited += 100;
    }
    return OG_FALSE;
}

#define CMS_VIP_MOVE_OUT_MS 20000
static date_t g_cms_vip_move_out_since[CMS_MAX_RESOURCE_COUNT];

void cms_vip_move_out_set(uint32 res_id, bool32 on)
{
    if (res_id >= CMS_MAX_RESOURCE_COUNT) {
        return;
    }
    g_cms_vip_move_out_since[res_id] = on ? cm_now() : 0;
}

bool32 cms_vip_move_out(uint32 res_id)
{
    date_t since;

    if (res_id >= CMS_MAX_RESOURCE_COUNT) {
        return OG_FALSE;
    }
    since = g_cms_vip_move_out_since[res_id];
    if (since == 0) {
        return OG_FALSE;
    }
    if ((uint64)cm_now() > (uint64)since + (uint64)CMS_VIP_MOVE_OUT_MS * MICROSECS_PER_MILLISEC) {
        g_cms_vip_move_out_since[res_id] = 0;
        return OG_FALSE;
    }
    return OG_TRUE;
}
