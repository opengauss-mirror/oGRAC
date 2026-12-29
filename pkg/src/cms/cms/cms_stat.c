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

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "cms_log_module.h"
#include "cm_disk.h"
#include "cms_param.h"
#include "cms_gcc.h"
#include "cm_date.h"
#include "cms_client.h"
#include "cms_msgque.h"
#include "cms_instance.h"
#include "cms_msg_def.h"
#include "cms_uds_server.h"
#include "cms_uds_client.h"
#include "cm_dlock.h"
#include "cm_file.h"
#include "cms_comm.h"
#include "cms_socket.h"
#include "cms_scan_listener.h"
#include "cms_vip.h"
#include "cm_malloc.h"
#include "cms_vote.h"
#include "cms_log.h"
#include "cms_cmd_upgrade.h"
#include "cms_stat.h"
#include "cm_dbstor.h"
#include "cms_cbb.h"
#include "cbb_disklock.h"

#define CMS_DSS_MASTER_LOCK_POS (1073741824)

#if !defined(_WIN32)
extern char **environ;
#endif

void cms_date2str(date_t date, char* str, uint32 max_size);

typedef struct st_cms_stat_buffer {
    uint64 buff[CMS_BLOCK_SIZE / sizeof(uint64)][((sizeof(cms_cluster_stat_t) / CMS_BLOCK_SIZE) + 1)];
}cms_stat_buff_t;

static cms_stat_buff_t g_cms_stat_buff;
cms_cluster_stat_t* g_stat = NULL;
cms_res_session_t g_res_session[CMS_MAX_UDS_SESSION_COUNT];
uint32 g_tool_session_count = CMS_MAX_RESOURCE_COUNT;
thread_lock_t g_session_lock;
thread_lock_t g_node_lock[CMS_MAX_NODE_COUNT];
static volatile bool32 g_cms_local_powering_off = OG_FALSE;
cms_channel_info_t *g_channel_info = NULL;
cms_io_record_wait_t g_cms_io_record_event_wait[CMS_IO_COUNT];

#define CMS_NODE_DISK_HB_POS(node_id) (CMS_CLUSTER_STAT_OFFSET + \
    ((size_t) &(((cms_cluster_stat_t*)NULL)->node_inf[node_id].node_disk_hb)))
#define CMS_RES_STAT_POS(node_id, res_id) (CMS_CLUSTER_STAT_OFFSET + \
    ((size_t) &(((cms_cluster_stat_t*)NULL)->node_inf[node_id].res_stat[res_id])))
#define CMS_CUR_RES_STAT_POS(res_id) (CMS_CLUSTER_STAT_OFFSET + \
    ((size_t) &(((cms_cluster_stat_t*)NULL)->node_inf[g_cms_param->node_id].res_stat[res_id])))
#define CMS_SYNC_CUR_RES_STAT(res_id, res_stat) (stat_write(CMS_RES_STAT_POS(g_cms_param->node_id, (res_id)), \
    (char*)(res_stat), sizeof(cms_res_stat_t)))
#define CMS_MASTER_LOCK_POS (CMS_CLUSTER_STAT_OFFSET + OFFSET_OF(cms_cluster_stat_t, cms_lock))
#define CMS_STAT_LOCK_POS (CMS_CLUSTER_STAT_OFFSET + OFFSET_OF(cms_cluster_stat_t, stat_lock))
#define CMS_RES_LOCK_POS(res_id) (CMS_CLUSTER_STAT_OFFSET + \
    ((size_t) &(((cms_cluster_stat_t*)NULL)->res_lock[res_id])))
#define CMS_RES_DATA_LOCK_POS(res_id, slot_id) (CMS_CLUSTER_STAT_OFFSET + \
    ((size_t)&(((cms_cluster_stat_t*)NULL)->res_data_lock[res_id][slot_id])))
#define CMS_VOTE_DATA_LOCK_POS(node_id, slot_id) (CMS_CLUSTER_STAT_OFFSET + \
    ((size_t) &(((cms_cluster_stat_t *)NULL)->vote_data_lock[node_id][slot_id])))
#define CMS_VOTE_RES_LOCK_POS (CMS_CLUSTER_STAT_OFFSET + OFFSET_OF(cms_cluster_stat_t, vote_result_lock))
#define CMS_RES_START_LOCK_POS (CMS_CLUSTER_STAT_OFFSET + OFFSET_OF(cms_cluster_stat_t, res_start_lock))
#define CMS_VOTE_INFO_LOCK_POS (CMS_CLUSTER_STAT_OFFSET + OFFSET_OF(cms_cluster_stat_t, vote_info_lock))
#define CMS_STAT_HEAD_POS (CMS_CLUSTER_STAT_OFFSET)
#define CMS_CUR_RES_STAT(res_id) (&g_stat->node_inf[g_cms_param->node_id].res_stat[(res_id)])
#define CMS_RES_STAT(node_id, res_id) (&g_stat->node_inf[(node_id)].res_stat[(res_id)])
#define CMS_RES_OFFLINE_RESET_TIMEOUT (15000 * MICROSECS_PER_MILLISEC)
#define CMS_STAT_IS_REGISTER(stat) ((stat).session_id != 0 && (stat).session_id != OG_INVALID_ID64)
#define CMS_RBP_CONF_QUOTE_PAIR_LEN 2
#define CMS_NODE_STAT_POS(node_id) (CMS_CLUSTER_STAT_OFFSET + \
    ((size_t) &(((cms_cluster_stat_t*)NULL)->node_inf[node_id].node_stat[node_id])))
#define CMS_CUR_NODE_STAT (&g_stat->node_inf[g_cms_param->node_id].node_stat[g_cms_param->node_id])
#define CMS_NODE_STAT(node_id) (&g_stat->node_inf[g_cms_param->node_id].node_stat[node_id])
#define CMS_RES_STAT_LOCK_POS(node_id, res_id) (CMS_RES_LOCK_OFFSET + \
    ((size_t)&(((cms_cluster_res_lock_t*)NULL)->res_stat_lock[node_id][res_id])))
#define CMS_MES_CHANNEL_POS (CMS_MES_CHANNEL_OFFSET + \
    ((size_t)&(((cms_mes_channel_t*)NULL)->channel_info[g_cms_param->node_id])))

static thread_lock_t g_res_stat_lock_init_lock;
static bool32 g_res_stat_lock_inited[CMS_MAX_NODE_COUNT][CMS_RES_STAT_MAX_RESOURCE_COUNT];
static bool32 g_res_stat_lock_init_lock_ready = OG_FALSE;

static void cms_ensure_res_stat_lock_init_lock(void)
{
    if (!g_res_stat_lock_init_lock_ready) {
        cm_init_thread_lock(&g_res_stat_lock_init_lock);
        g_res_stat_lock_init_lock_ready = OG_TRUE;
    }
}

static status_t cms_init_one_res_stat_lock(uint32 node_id, uint32 res_id)
{
    if (g_res_stat_lock_inited[node_id][res_id]) {
        return OG_SUCCESS;
    }

    cms_ensure_res_stat_lock_init_lock();
    cm_thread_lock(&g_res_stat_lock_init_lock);
    if (g_res_stat_lock_inited[node_id][res_id]) {
        cm_thread_unlock(&g_res_stat_lock_init_lock);
        return OG_SUCCESS;
    }

    if (cms_disk_lock_init(g_cms_param->gcc_type, g_cms_param->gcc_home, "",
        CMS_RES_STAT_LOCK_POS(node_id, res_id), CMS_RLOCK_RES_STAT_LOCK_START(node_id, res_id),
        CMS_RLOCK_RES_STAT_LOCK_LEN, g_cms_param->node_id,
        &g_cms_inst->res_stat_lock[node_id][res_id], NULL, 0, OG_FALSE) != OG_SUCCESS) {
        cm_thread_unlock(&g_res_stat_lock_init_lock);
        CMS_LOG_ERR("init res stat lock failed, node_id=%u, res_id=%u.", node_id, res_id);
        return OG_ERROR;
    }
    if (g_cms_inst->is_server) {
        cms_disk_unlock(&g_cms_inst->res_stat_lock[node_id][res_id], DISK_LOCK_READ);
    }
    g_res_stat_lock_inited[node_id][res_id] = OG_TRUE;
    cm_thread_unlock(&g_res_stat_lock_init_lock);
    return OG_SUCCESS;
}

cms_disk_lock_t *cms_get_res_stat_lock(uint32 node_id, uint32 res_id)
{
    if (node_id >= CMS_MAX_NODE_COUNT || res_id >= CMS_RES_STAT_MAX_RESOURCE_COUNT) {
        CMS_LOG_ERR("invalid res stat lock index, node_id=%u, res_id=%u.", node_id, res_id);
        return NULL;
    }
    if (cms_init_one_res_stat_lock(node_id, res_id) != OG_SUCCESS) {
        return NULL;
    }
    return &g_cms_inst->res_stat_lock[node_id][res_id];
}

static inline status_t stat_read(uint64 offset, char* data, uint32 size)
{
    cms_local_ctx_t* ogx;
    OG_RETURN_IFERR(cms_get_local_ctx(&ogx));
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        return cm_read_disk(ogx->gcc_handle, offset, data, size);
    }
    if (cm_read_dbs_file(&ogx->gcc_dbs_handle, offset, data, size) != OG_SUCCESS) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static inline status_t stat_write(uint64 offset, char* data, uint32 size)
{
    cms_local_ctx_t* ogx;
    OG_RETURN_IFERR(cms_get_local_ctx(&ogx));
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        return cm_write_disk(ogx->gcc_handle, offset, data, size);
    }
    return cm_write_dbs_file(&ogx->gcc_dbs_handle, offset, data, size);
}

static status_t res_data_read(cms_local_ctx_t* ogx, uint64 offset, char* data, uint32 size)
{
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        return cm_read_disk(ogx->gcc_handle, offset, data, size);
    }
    if (cm_read_dbs_file(&ogx->gcc_dbs_handle, offset, data, size) != OG_SUCCESS) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}
 
static status_t res_data_write(cms_local_ctx_t* ogx, uint64 offset, char* data, uint32 size)
{
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_DBS) {
        return cm_write_disk(ogx->gcc_handle, offset, data, size);
    }
    return cm_write_dbs_file(&ogx->gcc_dbs_handle, offset, data, size);
}

static bool32 res_is_active(cms_disk_lock_t* lock, uint64 inst_id)
{
    cms_res_t res;

    if (cms_node_is_invalid(inst_id)) {
        return OG_FALSE;
    }

    if (cms_get_res_by_id((uint32)lock->int64_param1, &res) != OG_SUCCESS) {
        CMS_LOG_DEBUG_ERR("get res failed, res_id=%lld", lock->int64_param1);
        return OG_TRUE;
    }

    cms_res_stat_t stat;
    if (get_res_stat((uint32)inst_id, (uint32)lock->int64_param1, &stat) != OG_SUCCESS) {
        CMS_LOG_DEBUG_ERR("get res stat failed, inst_id=%lld, res_id=%lld", inst_id, lock->int64_param1);
        return OG_TRUE;
    }

    return (cm_now() <= stat.hb_time + res.hb_timeout * MICROSECS_PER_MILLISEC);
}

static status_t cms_get_node_stat(uint32 node_id, char *node_stat)
{
    if (stat_read(CMS_NODE_STAT_POS(node_id), node_stat, sizeof(cms_node_stat_t)) != OG_SUCCESS) {
        CMS_LOG_ERR("cms read node state fail, node_id=%u", node_id);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

bool32 cms_check_node_dead(uint32 node_id)
{
    char disk_hb[32];
    char now_str[32];
    uint64_t now_time = cm_now();
    cms_node_stat_t *node_stat = CMS_NODE_STAT(node_id);
    OG_RETURN_IFERR(cms_get_node_stat(node_id, (char *)node_stat));
    cms_date2str(node_stat->disk_hb, disk_hb, sizeof(disk_hb));
    cms_date2str(now_time, now_str, sizeof(now_str));

    if (node_stat->disk_hb + CMS_LIVE_DETECT_TIMEOUT * CMS_SECOND_TRANS_MICROSECOND >= now_time) {
        CMS_LOG_INF("deleting node: node %u cms is alive, last disk_hb %s, now time %s", node_id, disk_hb, now_str);
        return OG_FALSE;
    }
    CMS_LOG_INF("deleting node: node %u cms is dead, last disk_hb %s, now time %s", node_id, disk_hb, now_str);
    return OG_TRUE;
}

static status_t cms_sync_cur_res_stat(uint32 res_id, cms_res_stat_t* res_stat)
{
    cms_disk_lock_t *res_stat_lock = cms_get_res_stat_lock(g_cms_param->node_id, res_id);
    if (res_stat_lock == NULL) {
        CMS_LOG_ERR("get res stat lock failed, node_id = %u, res_id = %u.", g_cms_param->node_id, res_id);
        return OG_ERROR;
    }
    if (cms_disk_lock(res_stat_lock, DISK_LOCK_WAIT_TIMEOUT, DISK_LOCK_WRITE) != OG_SUCCESS) {
        CMS_LOG_ERR("cms_disk_lock timeout, node_id = %u, res_id = %u.", g_cms_param->node_id, res_id);
        return OG_ERROR;
    }
    CMS_LOG_DEBUG_INF("[CMS] cms sync cur res stat, stat_ver=%llu, node_id=%u, "
                        "res_id=%u, magic=%llu, session_id=%llu, inst_id=%llu, res_type=%s, cur_stat=%d, "
                        "pre_stat=%d, target_stat=%d, work_stat=%u, hb_time=%lld, last_check=%lld, "
                        "last_stat_change=%lld, restart_count=%d, restart_time=%lld, checking=%d.",
                        g_stat->head.stat_ver, g_cms_param->node_id, res_id, res_stat->magic, res_stat->session_id,
                        res_stat->inst_id, res_stat->res_type, res_stat->cur_stat,
                        res_stat->pre_stat, res_stat->target_stat, res_stat->work_stat,
                        res_stat->hb_time, res_stat->last_check, res_stat->last_stat_change,
                        res_stat->restart_count, res_stat->restart_time, res_stat->checking);

    if (stat_write(CMS_RES_STAT_POS(g_cms_param->node_id, (res_id)), (char*)(res_stat),
        sizeof(cms_res_stat_t)) != OG_SUCCESS) {
        CMS_LOG_ERR("sync cur res stat failed. node_id = %u, res_id = %u.", g_cms_param->node_id, res_id);
        cms_disk_unlock(res_stat_lock, DISK_LOCK_WRITE);
        return OG_ERROR;
    }

    cms_disk_unlock(res_stat_lock, DISK_LOCK_WRITE);
    return OG_SUCCESS;
}

status_t cms_is_all_restart(bool32 *all_restart)
{
    uint32 node_count = cms_get_gcc_node_count();
    cms_node_stat_t *node_stat;
    uint32 detect_timemout = g_cms_param->detect_disk_timeout;
    char disk_hb[32];
    char now_str[32];
    
    for (uint32 node_id = 0; node_id < node_count; node_id++) {
        if (cms_node_is_invalid(node_id) || (node_id == g_cms_param->node_id)) {
            continue;
        }
        node_stat = CMS_NODE_STAT(node_id);
        OG_RETURN_IFERR(cms_get_node_stat(node_id, (char *)node_stat));
        
        uint64_t now_time = cm_now();
        cms_date2str(node_stat->disk_hb, disk_hb, sizeof(disk_hb));
        cms_date2str(now_time, now_str, sizeof(now_str));
        if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS) {
            detect_timemout = CMS_DBS_DETECT_TIMEOUT;
        }

        if (node_stat->disk_hb + detect_timemout * CMS_SECOND_TRANS_MICROSECOND > cm_now()) {
            CMS_LOG_TIMER("node %u cms is online, last disk_hb %s, now time %s", node_id, disk_hb, now_str);
            *all_restart = OG_FALSE;
            return OG_SUCCESS;
        }
        CMS_LOG_TIMER("node %u cms is offline, last disk_hb %s, now time %s", node_id, disk_hb, now_str);
    }
    *all_restart = OG_TRUE;
    CMS_LOG_INF("cms is full retart");
    return OG_SUCCESS;
}

bool32 cms_try_be_new_master(void)
{
    if (cms_disk_try_lock(&g_cms_inst->master_lock, DISK_LOCK_WRITE) != OG_SUCCESS) {
        CMS_LOG_INF("cms is not master node");
        return OG_FALSE;
    }
    return OG_TRUE;
}

static status_t cms_get_dss_current_reformer(uint8* node_id)
{
    uint64 inst_id = OG_INVALID_ID64;
    OG_RETURN_IFERR(cms_disk_lock_get_inst(&g_cms_inst->dss_master_lock, &inst_id));
    if (inst_id == OG_INVALID_ID64) {
        *node_id = OG_INVALID_ID8;
    } else {
        *node_id = (uint16)inst_id;
    }
    return OG_SUCCESS;
}

status_t cms_release_dss_master(uint16 offline_node)
{
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_SD && g_cms_param->gcc_type != CMS_DEV_TYPE_LUN) {
        return OG_SUCCESS;
    }
    uint8 dss_master_id = OG_INVALID_ID8;
    if (cms_get_dss_current_reformer(&dss_master_id) != OG_SUCCESS) {
        CMS_LOG_ERR("get dss current master failed. lock_id: %u", g_cms_inst->dss_master_lock.lock_id);
        return OG_ERROR;
    }
    if (offline_node != OG_INVALID_ID8 && dss_master_id != offline_node) {
        CMS_LOG_ERR("dss current master no need to release. dss_master_id: %u, offline_node: %u",
                    dss_master_id, offline_node);
        return OG_SUCCESS;
    }
    CMS_LOG_INF("dss master OFFLINE, start release dss master lock, dss_master_id: %u, offline_node: %u",
                dss_master_id, offline_node);
    int32 ret;
    int32 retry_times = 0;
    do {
        retry_times++;
        ret = cm_dl_clean(g_cms_inst->dss_master_lock.lock_id, dss_master_id);
        if (ret == OG_SUCCESS) {
            CMS_LOG_INF("release dss master lock success. offline_node: %u, released_node: %u",
                        offline_node, dss_master_id);
            return OG_SUCCESS;
        }
        CMS_LOG_ERR("release dss master lock failed. lock_id: %u, ret: %d, retry_times: %d",
                    g_cms_inst->dss_master_lock.lock_id, ret, retry_times);
        cm_sleep(CMS_RETRY_SLEEP_TIME);
    } while (retry_times <= CMS_DSS_MASTER_RETRY_TIMES);
    CMS_LOG_ERR("release dss master lock failed. dss_master_id: %u, offline_node: %u",
                dss_master_id, offline_node);
    return OG_ERROR;
}

status_t cms_force_release_master_lock(uint16 fault_node)
{
    uint64 inst_id = OG_INVALID_ID64;
    cms_disk_lock_t *master_lock = &g_cms_inst->master_lock;

    if (fault_node >= CMS_MAX_NODE_COUNT) {
        CMS_LOG_ERR("force release master lock failed, invalid fault node %u", fault_node);
        return OG_ERROR;
    }

    /* oGRAC only uses LUN; SD force-clean is not implemented. */
    if (master_lock->type != CMS_DEV_TYPE_LUN) {
        CMS_LOG_INF("force release master lock skip, lock type %d is not lun, fault node %u",
            master_lock->type, fault_node);
        return OG_SUCCESS;
    }

    if (cms_disk_lock_get_inst(master_lock, &inst_id) != OG_SUCCESS) {
        CMS_LOG_ERR("force release master lock: get owner failed, fault node %u", fault_node);
        return OG_ERROR;
    }

    if (inst_id == OG_INVALID_ID64 || inst_id == CM_INVALID_INST_ID) {
        CMS_LOG_INF("force release master lock: no owner, skip clean, fault node %u", fault_node);
        return OG_SUCCESS;
    }

    if (inst_id != (uint64)fault_node) {
        CMS_LOG_INF("force release master lock: owner %llu is not fault node %u, skip clean",
            inst_id, fault_node);
        return OG_SUCCESS;
    }

    CMS_LOG_WAR("force release cms master lock held by fault node %u", fault_node);
    return cms_disk_lock_force_clean(master_lock, inst_id);
}

status_t cms_init_vote_info(void)
{
    bool32 all_restart = OG_FALSE;
    bool32 vote_done = OG_FALSE;
    cms_node_stat_t* node_stat = CMS_CUR_NODE_STAT;
    node_stat->vote_info_status = CMS_INITING_VOTE_INFO;

    if (cms_disk_lock(&g_cms_inst->vote_info_lock, 0, DISK_LOCK_WRITE) != OG_SUCCESS) {
        CMS_LOG_ERR("cms_disk_lock timeout.");
        return OG_ERROR;
    }
    
    for (;;) {
        OG_RETURN_IFERR(cms_is_all_restart(&all_restart));
        if (cms_disk_update_lock(&g_cms_inst->vote_info_lock, DISK_LOCK_WRITE) != OG_SUCCESS) {
            CMS_LOG_ERR("cms maintain res vote init lock failed");
            return OG_ERROR;
        }
        if (all_restart) {
            if (cms_try_be_new_master()) {
                CMS_LOG_INF("cms is full restart, cms master begin to init vote file");
                OG_RETURN_IFERR(cms_init_cluster_vote_info());
                CMS_LOG_INF("vote file init succeed");
                break;
            } else {
                continue;
            }
        }
        OG_RETURN_IFERR(cms_is_vote_done(&vote_done));
        if (vote_done) {
            CMS_LOG_INF("cms is not full restart, begin to init vote round");
            cms_init_vote_round();
            break;
        }
        cm_sleep(CMS_INIT_VTINFO_RETRY_INTERNAL);
    }
    return OG_SUCCESS;
}

static status_t cms_vote_info_lock_init(void)
{
    // init vote info lock
    OG_RETURN_IFERR(cms_disk_lock_init(g_cms_param->gcc_type, g_cms_param->gcc_home, "_vote_info_lock",
        CMS_VOTE_INFO_LOCK_POS, CMS_RLOCK_VOTE_INFO_LOCK_START, CMS_RLOCK_VOTE_INFO_LOCK_LEN, g_cms_param->node_id,
        &g_cms_inst->vote_info_lock, NULL, 0, OG_FALSE));
    return OG_SUCCESS;
}

static uint32 cms_get_file_init_size(const char *filename)
{
    if (strstr(filename, GCC_FILE_MASTER_LOCK_NAME) != NULL) {
        return GCC_FILE_MASTER_LOCK_SIZE;
    }

    if (strstr(filename, GCC_FILE_DETECT_DISK_NAME) != NULL) {
        return GCC_FILE_DETECT_DISK_SIZE;
    }

    if (strstr(filename, GCC_FILE_VOTE_FILE_NAME) != NULL) {
        return GCC_FILE_VOTE_FILE_SIZE;
    }

    if (strstr(filename, GCC_FILE_VOTE_INFO_LOCK_NAME) != NULL) {
        return GCC_FILE_VOTE_INFO_LOCK_SIZE;
    }

    OG_LOG_RUN_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_60, "NOT init the file here by dbstor: %s", (char*)filename);
    return 0;
}

status_t cms_init_file_dbs(object_id_t *handle, const char *filename)
{
    if (handle == NULL || filename == NULL) {
        return OG_ERROR;
    }
    if (strlen(filename) == 0) {
        return OG_SUCCESS;
    }

    uint64 file_size = 0;
    int ret = dbs_global_handle()->dbs_get_file_size(handle, &file_size);
    if (ret != 0) {
        OG_LOG_RUN_ERR("Failed to get file size by dbstor, file: %s", (char*)filename);
        return OG_ERROR;
    }

    if (file_size > 0) {
        CMS_LOG_INF("filename %s is already inited, size %llu", filename, file_size);
        return OG_SUCCESS;
    }

    uint32 init_length = cms_get_file_init_size(filename);
    if (init_length == 0 || init_length > GCC_FILE_VOTE_FILE_SIZE) {
        return OG_SUCCESS;
    }
    char *buf = (char*)malloc(init_length);
    if (buf == NULL) {
        CMS_LOG_ERR("malloc buf failed.");
        return OG_ERROR;
    }

    ret = memset_sp(buf, init_length, 0, init_length);
    if (ret != EOK) {
        free(buf);
        CMS_LOG_ERR("memset_sp failed, ret %d.", ret);
        return OG_ERROR;
    }

    OG_LOG_RUN_INF("init %s by dbstor", (char*)filename);
    ret = cm_write_dbs_file(handle, 0, buf, init_length);
    free(buf);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("init file by dbstor failed.");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

status_t cms_vote_file_init(void)
{
     // init vote_file_fd
    if ((g_cms_param->gcc_type == CMS_DEV_TYPE_FILE) || (g_cms_param->gcc_type == CMS_DEV_TYPE_NFS)) {
        char file_name[CMS_FILE_NAME_BUFFER_SIZE] = { 0 };
        int ret = snprintf_s(file_name, CMS_FILE_NAME_BUFFER_SIZE, CMS_MAX_FILE_NAME_LEN, "%s_vote_file",
            g_cms_param->gcc_home);
        PRTS_RETURN_IFERR(ret);
        if (cm_open_file(file_name, O_CREAT | O_RDWR | O_BINARY | O_CLOEXEC | O_SYNC | O_DIRECT,
            &g_cms_inst->vote_file_fd) != OG_SUCCESS) {
            return OG_ERROR;
        }
    } else if (g_cms_param->gcc_type == CMS_DEV_TYPE_SD || g_cms_param->gcc_type == CMS_DEV_TYPE_LUN) {
        OG_RETURN_IFERR(cm_open_disk(g_cms_param->gcc_home, &g_cms_inst->vote_file_fd));
    } else if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS) {
        char file_path[CMS_FILE_NAME_BUFFER_SIZE] = { 0 };
        int ret = snprintf_s(file_path, CMS_FILE_NAME_BUFFER_SIZE, CMS_MAX_FILE_NAME_LEN, "%s_vote_file",
            g_cms_param->gcc_home);
        PRTS_RETURN_IFERR(ret);
        OG_RETURN_IFERR(cm_get_dbs_last_file_handle(file_path, &g_cms_inst->vote_file_handle)); // create file
    } else {
        CMS_LOG_ERR("invalid device type:%d", g_cms_param->gcc_type);
        return OG_ERROR;
    }

    // init vote result lock
    OG_RETURN_IFERR(cms_disk_lock_init(g_cms_param->gcc_type, g_cms_param->gcc_home, "_vote_file",
        CMS_VOTE_RES_LOCK_POS, CMS_RLOCK_VOTE_RESULT_LOCK_START, CMS_RLOCK_VOTE_RESULT_LOCK_LEN, g_cms_param->node_id,
        &g_cms_inst->vote_result_lock, NULL, 0, OG_FALSE));

    // init vote_lock
    for (int node_id = 0; node_id < CMS_MAX_NODE_COUNT; node_id++) {
        if (cms_node_is_invalid(node_id)) {
            continue;
        }
        for (int slot_id = 0; slot_id < CMS_MAX_VOTE_SLOT_COUNT; slot_id++) {
            OG_RETURN_IFERR(cms_disk_lock_init(g_cms_param->gcc_type, g_cms_param->gcc_home, "_vote_file",
                CMS_VOTE_DATA_LOCK_POS(node_id, slot_id), CMS_RLOCK_VOTE_DATA_LOCK_START(node_id, slot_id),
                CMS_RLOCK_VOTE_DATA_LOCK_LEN, g_cms_param->node_id,
                &g_cms_inst->vote_data_lock[node_id][slot_id], NULL, 0, OG_FALSE));
            cms_disk_unlock(&g_cms_inst->vote_data_lock[node_id][slot_id], DISK_LOCK_READ);
        }
    }
    return OG_SUCCESS;
}

status_t cms_vote_disk_init(void)
{
    if (g_cms_param->split_brain == CMS_OPEN_WITHOUT_SPLIT_BRAIN) {
        CMS_LOG_INF("cms run without split-brain process");
        return OG_SUCCESS;
    }

    OG_RETURN_IFERR(cms_vote_info_lock_init());
    OG_RETURN_IFERR(cms_vote_file_init());
    OG_RETURN_IFERR(cms_init_vote_info());
    return OG_SUCCESS;
}

status_t cms_res_lock_init(void)
{
    cms_ensure_res_stat_lock_init_lock();
    // init res start lock
    OG_RETURN_IFERR(cms_disk_lock_init(g_cms_param->gcc_type, g_cms_param->gcc_home, "", CMS_RES_START_LOCK_POS,
        CMS_RLOCK_RES_START_LOCK_START, CMS_RLOCK_RES_START_LOCK_LEN, g_cms_param->node_id,
        &g_cms_inst->res_start_lock, NULL, CMS_DLOCK_THREAD, OG_FALSE));
    if (g_cms_inst->is_server) {
        cms_disk_unlock(&g_cms_inst->res_start_lock, DISK_LOCK_READ);
    }
    // init res stat lock
    for (int32 node_id = 0; node_id < CMS_MAX_NODE_COUNT; node_id++) {
        if (cms_node_is_invalid(node_id)) {
            continue;
        }
        for (int32 res_id = 0; res_id < CMS_RES_STAT_MAX_RESOURCE_COUNT; res_id++) {
            /* Core db/dss locks stay preallocated. Optional resources get a lock when they exist. */
            if ((uint32)res_id >= CMS_CORE_RES_STAT_LOCK_COUNT && cms_res_is_invalid((uint32)res_id)) {
                continue;
            }
            OG_RETURN_IFERR(cms_init_one_res_stat_lock((uint32)node_id, (uint32)res_id));
        }
        cm_init_thread_lock(&g_node_lock[node_id]);
    }
    // init res data lock
    for (int32 res_id = 0; res_id < CMS_MAX_RESOURCE_COUNT; res_id++) {
        if (cms_res_is_invalid(res_id)) {
            continue;
        }
        OG_RETURN_IFERR(stat_read(CMS_RES_STAT_POS(g_cms_param->node_id, res_id), (char *)CMS_CUR_RES_STAT(res_id),
            sizeof(cms_res_stat_t)));

        CMS_CUR_RES_STAT(res_id)->checking = 0;
        for (int32 slot_id = 0; slot_id < CMS_MAX_RES_SLOT_COUNT; slot_id++) {
            OG_RETURN_IFERR(cms_disk_lock_init(g_cms_param->gcc_type, g_cms_param->gcc_home, "",
                CMS_RES_DATA_LOCK_POS(res_id, slot_id), CMS_RLOCK_RES_DATA_LOCK_START(res_id, slot_id),
                CMS_RLOCK_RES_DATA_LOCK_LEN, g_cms_param->node_id, &g_cms_inst->res_data_lock[res_id][slot_id],
                res_is_active, 0, OG_FALSE));
            g_cms_inst->res_data_lock[res_id][slot_id].int64_param1 = res_id;
            if (g_cms_inst->is_server) {
                cms_disk_unlock(&g_cms_inst->res_data_lock[res_id][slot_id], DISK_LOCK_READ);
            }
        }
    }
    return OG_SUCCESS;
}

status_t cms_init_stat_for_dbs(void)
{
    g_stat = (cms_cluster_stat_t*)(CMS_ALIGN_ADDR_512(&g_cms_stat_buff));
    CM_ASSERT((char*)g_stat + sizeof(cms_cluster_stat_t) < (char*)(&g_cms_stat_buff) + sizeof(cms_stat_buff_t));
    return OG_SUCCESS;
}

static status_t cms_check_stat_layout(void)
{
    cms_cluster_stat_head_t head __attribute__((aligned(CMS_BLOCK_SIZE)));

    if (stat_read(CMS_STAT_HEAD_POS, (char *)&head, sizeof(cms_cluster_stat_head_t)) != OG_SUCCESS) {
        CMS_LOG_ERR("read cms stat head failed when checking layout.");
        return OG_ERROR;
    }
    if (head.magic == 0) {
        return OG_SUCCESS;
    }
    if (head.magic != CMS_STAT_HEAD_MAGIC || head.layout_ver != CMS_STAT_LAYOUT_VERSION) {
        CMS_LOG_ERR("cms stat layout mismatch, disk layout_ver=%llu, expect=%u. rebuild gcc before start.",
            (unsigned long long)head.layout_ver, (uint32)CMS_STAT_LAYOUT_VERSION);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t cms_init_stat(void)
{
    g_stat = (cms_cluster_stat_t*)(CMS_ALIGN_ADDR_512(&g_cms_stat_buff));
    CM_ASSERT((char*)g_stat + sizeof(cms_cluster_stat_t) < (char*)(&g_cms_stat_buff) + sizeof(cms_stat_buff_t));
    OG_RETURN_IFERR(cms_check_stat_layout());

    // init master lock
    OG_RETURN_IFERR(cms_disk_lock_init(g_cms_param->gcc_type, g_cms_param->gcc_home, "_master_lock",
                                       CMS_MASTER_LOCK_POS, CMS_RLOCK_MASTER_LOCK_START, CMS_RLOCK_MASTER_LOCK_LEN,
                                       g_cms_param->node_id, &g_cms_inst->master_lock, NULL, 0, OG_TRUE));
    // init dss master lock
    if (g_cms_param->gcc_type == CMS_DEV_TYPE_LUN || g_cms_param->gcc_type == CMS_DEV_TYPE_SD) {
        OG_RETURN_IFERR(cms_disk_lock_init(g_cms_param->gcc_type, g_cms_param->gcc_home, CMS_DSS_MASTER_LOCK_NAME,
                                           CMS_DSS_MASTER_LOCK_POS, 0, 0, g_cms_param->node_id,
                                           &g_cms_inst->dss_master_lock, NULL, 0, OG_FALSE));
    }    // init cluster stat head lock
    OG_RETURN_IFERR(cms_disk_lock_init(g_cms_param->gcc_type, g_cms_param->gcc_home, "", CMS_STAT_LOCK_POS,
        CMS_RLOCK_STAT_LOCK_START, CMS_RLOCK_STAT_LOCK_LEN, g_cms_param->node_id, &g_cms_inst->stat_lock,
        NULL, CMS_DLOCK_THREAD, OG_FALSE));
    if (g_cms_inst->is_server) {
        cms_disk_unlock(&g_cms_inst->stat_lock, DISK_LOCK_READ);
    }

    OG_RETURN_IFERR(cms_res_lock_init());

    cm_init_thread_lock(&g_session_lock);
    g_tool_session_count = CMS_MAX_RESOURCE_COUNT;
    for (int32 i = 0; i < CMS_MAX_UDS_SESSION_COUNT; i++) {
        cm_init_thread_lock(&g_res_session[i].lock);
        cm_init_thread_lock(&g_res_session[i].uds_lock);
        g_res_session[i].uds_sock = CMS_IO_INVALID_SOCKET;
        g_res_session[i].msg_seq = CMS_IO_INVALID_MSG_SEQ;
    }
    return OG_SUCCESS;
}

status_t cms_lock_stat(uint8 lock_type)
{
    if (cms_disk_lock(&g_cms_inst->stat_lock, STAT_LOCK_WAIT_TIMEOUT, lock_type) != OG_SUCCESS) {
        CMS_LOG_ERR("cms_disk_lock timeout.");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t cms_unlock_stat(uint8 lock_type)
{
    return cms_disk_unlock(&g_cms_inst->stat_lock, lock_type);
}

status_t inc_stat_version(void)
{
    status_t ret;
    OG_RETURN_IFERR(cms_lock_stat(DISK_LOCK_WRITE));

    ret = stat_read(CMS_STAT_HEAD_POS, (char*)(&g_stat->head), sizeof(cms_cluster_stat_head_t));
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("cms read g_stat head failed, g_stat->head.stat_ver = %llu", g_stat->head.stat_ver);
        (void)cms_unlock_stat(DISK_LOCK_WRITE);
        return OG_ERROR;
    }

    g_stat->head.data_ver++;
    g_stat->head.stat_ver++;
    g_stat->head.magic = CMS_STAT_HEAD_MAGIC;
    g_stat->head.layout_ver = CMS_STAT_LAYOUT_VERSION;

    ret = stat_write(CMS_STAT_HEAD_POS, (char*)(&g_stat->head), sizeof(cms_cluster_stat_head_t));
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("cms write g_stat head failed, g_stat->head.stat_ver = %llu", g_stat->head.stat_ver);
        (void)cms_unlock_stat(DISK_LOCK_WRITE);
        return OG_ERROR;
    }

    (void)cms_unlock_stat(DISK_LOCK_WRITE);
    return ret;
}

status_t cms_get_stat_version(uint64* version)
{
    *version = g_stat->head.stat_ver;

    return OG_SUCCESS;
}

void cms_stat_set(cms_res_stat_t* res_stat, cms_stat_t new_stat, bool32* isChanged);

static void cms_exec_res_script_print_log(const char* arg, char *cmd)
{
    if (strcmp(arg, "-check") == 0) {
        CMS_LOG_TIMER("exec script, cmd=%s", cmd);
    } else if (strcmp(arg, "-init_exit_file") == 0) {
        CMS_LOG_DEBUG_INF("exec script, cmd=%s", cmd);
    } else {
        CMS_LOG_INF("exec script, cmd=%s", cmd);
    }
}

static bool32 cm_check_shell_special_character(const char* str)
{
    const char *special_char_buf[] = {"||", ";", "&&", "$", "|", "&", ">>", ">", "<", "`", "\\", "!", "\n", NULL};
    for (uint32 i = 0; special_char_buf[i] != NULL; i++) {
        if (strstr(str, special_char_buf[i]) != NULL) {
            CMS_LOG_ERR("script contains special character: %s", special_char_buf[i]);
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

status_t cms_exec_res_script(const char* script, const char* arg, uint32 timeout_ms, status_t* result)
{
    CMS_LOG_TIMER("begin cms exec res script.");
    char cmd[CMS_CMD_BUFFER_SIZE] = {0};
    const char *interpreter = "/bin/bash";
    const char *suffix = NULL;
    *result = OG_ERROR;
    errno_t ret = EOK;
    if (cm_verify_file_host((char *)script) != OG_SUCCESS) {
        CMS_LOG_ERR("script host is invaild");
        return OG_ERROR;
    }

    suffix = strrchr(script, '.');
    if (suffix != NULL && strcmp(suffix, ".py") == 0) {
        interpreter = "python3";
    }

    if (strncmp(arg, "disable", CMS_MAX_FILE_NAME) == 0) {
        ret = sprintf_s(cmd, CMS_CMD_BUFFER_SIZE,
            "echo 'script begin';timeout %.2f %s %s %s;echo $?;echo 'script end\n';",
            (float)timeout_ms / CMS_TRANS_MS_TO_SECOND_FLOAT, interpreter, script, arg);
    } else {
        ret = sprintf_s(cmd, CMS_CMD_BUFFER_SIZE,
            "echo 'script begin';timeout %.2f %s %s %s %d;echo $?;echo 'script end\n';",
            (float)timeout_ms / CMS_TRANS_MS_TO_SECOND_FLOAT, interpreter, script, arg, (int32)g_cms_param->node_id);
    }
    PRTS_RETURN_IFERR(ret);
    if (cm_check_shell_special_character(script) || cm_check_shell_special_character(arg)) {
        CMS_LOG_ERR("script or arg contains special character, script=%s, arg=%s", script, arg);
        return OG_ERROR;
    }
    FILE* fp = popen(cmd, "r");
    if (fp == NULL) {
        CMS_LOG_WAR("popen failed, cmd=%s, errno %d[%s].", cmd, errno, strerror(errno));
        return OG_ERROR;
    }

    cms_exec_res_script_print_log(arg, cmd);

    char cmd_out[CMS_CMD_OUT_BUFFER_SIZE];
    size_t size = 0;
    size = fread(cmd_out, 1, CMS_MAX_CMD_OUT_LEN, fp);
    (void)pclose(fp);

    if (size == 0 || size >= sizeof(cmd_out)) {
        CMS_LOG_ERR("fread failed, cmd=%s, size=%lu", cmd, size);
        return OG_ERROR;
    }

    cmd_out[size] = 0;
    CMS_LOG_TIMER("end cms exec res script.");

    if (strstr(cmd_out, CMS_TIMEOUT_ERROR_NUMBER) != NULL) {
        *result = OG_TIMEDOUT;
        return OG_SUCCESS;
    }

    if (strstr(cmd_out, "RES_EAGAIN") != NULL) {
        *result = OG_EAGAIN;
        return OG_SUCCESS;
    }

    if (strstr(cmd_out, "RES_SUCCESS") != NULL) {
        *result = OG_SUCCESS;
        return OG_SUCCESS;
    }

    *result = OG_ERROR;
    return OG_SUCCESS;
}

status_t cms_res_init(uint32 res_id, uint32 timeout_ms)
{
    status_t ret;
    status_t result;
    cms_res_t res;
    cms_res_stat_t res_stat;

    OG_RETURN_IFERR(cms_get_res_by_id(res_id, &res));

    get_cur_res_stat(res_id, &res_stat);
    if (res_stat.cur_stat == CMS_RES_ONLINE) {
        CMS_LOG_ERR("resource is ONLINE, no need to init, res_name=%s, res_id=%u", res.name, res_id);
        return OG_ERROR;
    }

    ret = cms_exec_res_script(res.script, "-init", res.start_timeout, &result);
    if (ret == OG_SUCCESS) {
        if (result == OG_SUCCESS) {
            CMS_LOG_INF("exec init script succeed, script=%s, res_id=%u", res.script, res_id);
            ret = cms_res_started(res_id);
        } else {
            CMS_LOG_ERR("exec init script succeed, but result is failed, script=%s, res_id %u", res.script, res_id);
        }
    } else {
        CMS_LOG_ERR("exec init script failed, script=%s, res_id=%u", res.script, res_id);
    }

    return ret;
}

static bool32 is_cur_res_offline(cms_res_status_t *res_stat)
{
    // cur res stat in RC_CMS_REMOTE_CURRENT should be [offline, joining]
    // Otherwise, wait until the offline process ends.
    if (res_stat->stat == CMS_RES_OFFLINE && (res_stat->work_stat == RC_JOINING)) {
        return OG_TRUE;
    }
    CMS_LOG_INF("cur res stat is not [offline joining], res stat[%s, %d]", cms_stat_str(res_stat->stat),
        res_stat->work_stat);
    return OG_FALSE;
}

static bool32 cms_res_stat_steady(cms_res_status_list_t *res_stat_list, cms_res_t *res)
{
    cms_res_status_t *res_stat = NULL;
    uint8 inst_id = 0;
    
    // Prevents the oGRAC from being started too quickly and the target view remains unchanged.
    if (is_cur_res_offline(&res_stat_list->inst_list[g_cms_param->node_id]) == OG_FALSE) {
        return OG_FALSE;
    }

    for (inst_id = 0; inst_id < res_stat_list->inst_count; inst_id++) {
        res_stat = &res_stat_list->inst_list[inst_id];
        if (res_stat->stat == CMS_RES_ONLINE && (res_stat->work_stat != RC_JOINED)) {
            CMS_LOG_INF("reform is in process, inst %d is not steady, stat %s, work_stat %d", inst_id,
                cms_stat_str(res_stat->stat), res_stat->work_stat);
            return OG_FALSE;
        }
        if (res_stat->stat == CMS_RES_OFFLINE && (res_stat->work_stat != RC_JOINING)) {
            CMS_LOG_INF("reform is in process, inst %d is not steady, stat %s, work_stat %d", inst_id,
                cms_stat_str(res_stat->stat), res_stat->work_stat);
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

static status_t cms_check_cluster_reform_stat(uint32 res_id, bool32 *reform_done)
{
    cms_res_status_list_t cur_res_stat;
    cms_res_status_list_t target_res_stat;
    uint32 data_size = 0;
    uint64 data_version = 0;
    cms_res_t res;
    OG_RETURN_IFERR(cms_get_res_by_id(res_id, &res));
    if (cms_stat_get_res_data(res.type, RC_CMS_REMOTE_CURRENT, (char *)&cur_res_stat, sizeof(cms_res_status_list_t),
        &data_size, &data_version) != OG_SUCCESS) {
        CMS_LOG_ERR("cms get res cur cluster stat failed, res_id %u", res_id);
        return OG_ERROR;
    }

    if (cms_stat_get_res_data(res.type, RC_CMS_REMOTE_TARGET, (char *)&target_res_stat, sizeof(cms_res_status_list_t),
        &data_size, &data_version) != OG_SUCCESS) {
        CMS_LOG_ERR("cms get res target cluster stat failed, res_id %u", res_id);
        return OG_ERROR;
    }

    if (cur_res_stat.version < target_res_stat.version) {
        *reform_done = OG_FALSE;
        CMS_LOG_INF("cms cur version %llu less than target version %llu, reform is in process", cur_res_stat.version,
            target_res_stat.version);
        return OG_SUCCESS;
    }

    if (!cms_res_stat_steady(&cur_res_stat, &res)) {
        *reform_done = OG_FALSE;
        CMS_LOG_INF("cms cur res stat is not steady, reform is in process");
        return OG_SUCCESS;
    }

    *reform_done = OG_TRUE;
    return OG_SUCCESS;
}

status_t cms_get_cluster_res_list(uint32 res_id, cms_res_status_list_t *stat, bool full_restart)
{
    uint32 node_count = cms_get_gcc_node_count();

    for (uint32 node_id = 0; node_id < node_count; node_id++) {
        cms_node_def_t node_def;
        if (cms_get_node_by_id(node_id, &node_def) != OG_SUCCESS) {
            continue;
        }

        cms_res_stat_t res_stat;
        status_t status = get_res_stat(node_id, res_id, &res_stat);
        if (status == OG_ERROR || (full_restart == OG_FALSE && status == OG_EAGAIN)) {
            return OG_ERROR;
        }

        if (res_stat.cur_stat == CMS_RES_OFFLINE) {
            stat->inst_list[stat->inst_count].inst_id = (uint8)0xff;
        } else {
            stat->inst_list[stat->inst_count].inst_id = (uint8)res_stat.inst_id;
        }
        stat->inst_list[stat->inst_count].node_id = node_id;
        stat->inst_list[stat->inst_count].stat = res_stat.cur_stat;
        stat->inst_list[stat->inst_count].work_stat = res_stat.work_stat;
        stat->inst_list[stat->inst_count].hb_time = res_stat.hb_time;
        stat->inst_list[stat->inst_count].session_id = res_stat.session_id;
        errno_t ret = strcpy_s(stat->inst_list[stat->inst_count].node_ip, CM_MAX_IP_LEN, node_def.ip);
        MEMS_RETURN_IFERR(ret);
        stat->inst_count++;
    }
    return OG_SUCCESS;
}

#define RETRY_SLEEP_TIME 10
static bool32 res_is_full_restart(uint32 res_id)
{
    cms_res_status_list_t stat;
    errno_t err = memset_s(&stat, sizeof(cms_res_status_list_t), 0, sizeof(cms_res_status_list_t));
    if (err != EOK) {
        CMS_LOG_INF("memset_s failed, ret %d, errno %d[%s]", err, errno, strerror(errno));
        return OG_FALSE;
    }

    for (;;) {
        if (cms_get_cluster_res_list(res_id, &stat, OG_TRUE) != OG_SUCCESS) {
            cm_sleep(RETRY_SLEEP_TIME);
            continue;
        }
        break;
    }
    CMS_LOG_INF("successfully get cluster stat");

    bool32 full_restart = OG_TRUE;
    char hb_str[32];
    for (uint8 i = 0; i < stat.inst_count; i++) {
        cms_date2str(stat.inst_list[i].hb_time, hb_str, sizeof(hb_str));
        if (stat.inst_list[i].stat == CMS_RES_ONLINE &&
            stat.inst_list[i].hb_time + g_cms_param->detect_disk_timeout * MICROSECS_PER_SECOND >= cm_now() &&
            stat.inst_list[i].work_stat == RC_JOINED) {
            CMS_LOG_INF("res(%d) in node(%d) have been jioned to the cluster, res hb_time %s", res_id,
                stat.inst_list[i].node_id, hb_str);
            full_restart = OG_FALSE;
            break;
        }
        CMS_LOG_INF("res(%d) in node(%d) is offline, res stat %s, work_stat %d, hb_time %s", res_id,
            stat.inst_list[i].node_id, cms_stat_str(stat.inst_list[i].stat), stat.inst_list[i].work_stat, hb_str);
    }

    return full_restart;
}

status_t wait_for_cluster_reform_done(uint32 res_id)
{
    bool32 reform_done = OG_TRUE;

    for (;;) {
        if (res_is_full_restart(res_id)) {
            CMS_LOG_INF("res %u is full restart, no need to check reform stat", res_id);
            return OG_SUCCESS;
        }

        if (cms_check_cluster_reform_stat(res_id, &reform_done) != OG_SUCCESS) {
            CMS_LOG_ERR("cms check cluster reform stat failed, res_id %u", res_id);
            return OG_ERROR;
        }

        if (reform_done == OG_FALSE) {
            cm_sleep(CMS_WAIT_REFORM_DONE_INTERNAL);
            continue;
        } else {
            break;
        }
    }
    return OG_SUCCESS;
}

status_t cms_get_start_lock(cms_disk_lock_t *lock, bool32 *cms_get_lock)
{
    uint64 inst_id = OG_INVALID_ID64;
    uint16 node_id = OG_INVALID_ID16;
    if (cms_disk_lock_get_inst(lock, &inst_id) != OG_SUCCESS) {
        CMS_LOG_ERR("cms get lock inst_id failed");
        return OG_ERROR;
    }
    if (inst_id == OG_INVALID_ID64) {
        node_id = OG_INVALID_ID16;
        CMS_LOG_INF("res start lock inst_id %d", node_id);
    } else {
        node_id = (uint16)inst_id;
        CMS_LOG_INF("res start lock locked by node %u", node_id);
    }
    if (node_id == g_cms_param->node_id) {
        *cms_get_lock = OG_TRUE;
    }

    return OG_SUCCESS;
}

void try_lock_start_lock(void)
{
    status_t ret;
    do {
        ret = cms_disk_try_lock(&g_cms_inst->res_start_lock, DISK_LOCK_WRITE);
        cm_sleep(CMS_START_RES_RETRY_INTERNAL);
    } while (ret != OG_SUCCESS);
}

status_t cms_get_res_start_lock(uint32 res_id)
{
    try_lock_start_lock();
    return OG_SUCCESS;
}

static status_t cms_maintain_res_start_lock(uint32 res_id)
{
    status_t ret = cms_disk_update_lock(&g_cms_inst->res_start_lock, DISK_LOCK_WRITE);
    return ret;
}

void cms_release_res_start_lock(uint32 res_id)
{
    cms_disk_unlock(&g_cms_inst->res_start_lock, DISK_LOCK_WRITE);
}

static status_t cms_clear_restart_count(uint32 res_id)
{
    if (cms_res_is_invalid(res_id)) {
        CMS_LOG_ERR("invalid resource, res_id=%u", res_id);
        return OG_ERROR;
    }
    cms_res_stat_t* res_stat = CMS_CUR_RES_STAT(res_id);
    res_stat->restart_count = 0;
    CMS_LOG_INF("clear restart count success, the restart count is (%d).", res_stat->restart_count);
    return OG_SUCCESS;
}

static int64 g_db_wait_dss_start_time[CMS_MAX_RESOURCE_COUNT] = {0};

static bool32 cms_is_dss_mode_db_res(const cms_res_t* res)
{
    return ((g_cms_param->gcc_type == CMS_DEV_TYPE_SD || g_cms_param->gcc_type == CMS_DEV_TYPE_LUN) &&
        cm_strcmpi(res->name, CMS_RES_TYPE_DB) == 0);
}

bool32 cms_res_name_type_is_rbps(const char *name, const char *type)
{
    return ((name != NULL && cm_strcmpi(name, CMS_RES_TYPE_RBPS) == 0) ||
        (type != NULL && cm_strcmpi(type, CMS_RES_TYPE_RBPS) == 0));
}

static bool32 cms_res_name_type_is_vip(const char *name, const char *type)
{
    /* type=vip, or name vip0/vip1/... (exclude scanvip*) */
    if (type != NULL && cm_strcmpi(type, CMS_RES_TYPE_VIP) == 0) {
        return OG_TRUE;
    }
    if (name != NULL && cm_strcmpni(name, "vip", 3) == 0 && cm_strcmpni(name, "scanvip", 7) != 0) {
        return OG_TRUE;
    }
    return OG_FALSE;
}

static bool32 cms_res_name_type_is_scanvip(const char *name, const char *type)
{
    if (type != NULL && cm_strcmpi(type, CMS_RES_TYPE_SCANVIP) == 0) {
        return OG_TRUE;
    }
    if (name != NULL && cm_strcmpni(name, "scanvip", 7) == 0) {
        return OG_TRUE;
    }
    return OG_FALSE;
}

bool32 cms_res_is_script_detect_res(const cms_res_t *res)
{
    return (cm_strcmpi(res->name, CMS_RES_TYPE_DSS) == 0 || cm_strcmpi(res->type, CMS_RES_TYPE_DSS) == 0 ||
        cms_res_name_type_is_rbps(res->name, res->type) ||
        cms_res_name_type_is_vip(res->name, res->type) ||
        cms_res_name_type_is_scanvip(res->name, res->type));
}

bool32 cms_res_is_no_fence_res(const cms_res_t *res)
{
    return (cm_strcmpi(res->type, CMS_RES_TYPE_DSS) == 0 || cm_strcmpi(res->name, CMS_RES_TYPE_DSS) == 0 ||
        cms_res_name_type_is_rbps(res->name, res->type) ||
        cms_res_name_type_is_vip(res->name, res->type) ||
        cms_res_name_type_is_scanvip(res->name, res->type));
}

bool32 cms_res_is_rbps_res(const cms_res_t *res)
{
    return cms_res_name_type_is_rbps(res->name, res->type);
}

bool32 cms_res_is_vip_res(const cms_res_t *res)
{
    return cms_res_name_type_is_vip(res->name, res->type);
}

bool32 cms_res_is_scanvip_res(const cms_res_t *res)
{
    return cms_res_name_type_is_scanvip(res->name, res->type);
}

bool32 cms_res_is_float_ip_res(const cms_res_t *res)
{
    return (cms_res_is_vip_res(res) || cms_res_is_scanvip_res(res));
}

/* Float-IP uses built-in cms_vip_do_*; shell contrl.sh -check is unreliable. */
static bool32 cms_res_use_builtin_vip(const cms_res_t *res)
{
    return (res != NULL && cms_res_is_float_ip_res(res));
}

static char *cms_trim_rbp_conf_token(char *str)
{
    char *begin = str;
    while (*begin != '\0' && isspace((unsigned char)*begin)) {
        begin++;
    }

    char *end = begin + strlen(begin);
    while (end > begin && isspace((unsigned char)*(end - 1))) {
        end--;
        *end = '\0';
    }
    return begin;
}

static char *cms_strip_rbp_conf_quotes(char *str)
{
    uint32 len = (uint32)strlen(str);
    if (len >= CMS_RBP_CONF_QUOTE_PAIR_LEN &&
        ((*str == '"' && str[len - 1] == '"') || (*str == '\'' && str[len - 1] == '\''))) {
        str[len - 1] = '\0';
        return str + 1;
    }
    return str;
}

static bool32 cms_read_use_rbp_from_conf_file(const char *file_name, bool32 *enabled)
{
    FILE *fp = fopen(file_name, "r");
    if (fp == NULL) {
        return OG_FALSE;
    }

    bool32 found = OG_FALSE;
    char line[1024];
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *content = cms_trim_rbp_conf_token(line);
        if (*content == '\0' || *content == '#') {
            continue;
        }

        char *separator = strchr(content, '=');
        if (separator == NULL) {
            continue;
        }
        *separator = '\0';
        char *key = cms_trim_rbp_conf_token(content);
        char *value = cms_trim_rbp_conf_token(separator + 1);
        char *comment = strchr(value, '#');
        if (comment != NULL) {
            *comment = '\0';
            value = cms_trim_rbp_conf_token(value);
        }
        value = cms_strip_rbp_conf_quotes(value);

        if (cm_strcmpi(key, "USE_RBP") == 0) {
            *enabled = (cm_strcmpi(value, "TRUE") == 0) ? OG_TRUE : OG_FALSE;
            found = OG_TRUE;
            break;
        }
    }

    (void)fclose(fp);
    return found;
}

static bool32 cms_read_use_rbp_from_home(const char *home, bool32 *enabled)
{
    if (home == NULL || home[0] == '\0') {
        return OG_FALSE;
    }

    char file_name[CMS_FILE_NAME_BUFFER_SIZE] = {0};
    int32 ret = snprintf_s(file_name, CMS_FILE_NAME_BUFFER_SIZE, CMS_MAX_FILE_NAME_LEN, "%s/cfg/ogracd.ini", home);
    if (ret == -1) {
        return OG_FALSE;
    }
    return cms_read_use_rbp_from_conf_file(file_name, enabled);
}

static bool32 cms_copy_env_value(const char *name, char *value, uint32 value_size)
{
    if (name == NULL || value == NULL || value_size == 0) {
        return OG_FALSE;
    }

#if defined(_WIN32)
    size_t required_size = 0;
    if (getenv_s(&required_size, value, value_size, name) != 0 || required_size == 0 ||
        required_size > value_size) {
        return OG_FALSE;
    }
    return OG_TRUE;
#else
    size_t name_len = strlen(name);
    for (char **envp = environ; envp != NULL && *envp != NULL; envp++) {
        if (strncmp(*envp, name, name_len) != 0 || (*envp)[name_len] != '=') {
            continue;
        }
        const char *env_value = *envp + name_len + 1;
        size_t env_len = strlen(env_value);
        if (env_len >= value_size) {
            return OG_FALSE;
        }
        errno_t err = strncpy_s(value, value_size, env_value, env_len);
        return (err == EOK) ? OG_TRUE : OG_FALSE;
    }
    return OG_FALSE;
#endif
}

bool32 cms_rbps_is_enabled(void)
{
    bool32 enabled = OG_FALSE;
    char home[CMS_FILE_NAME_BUFFER_SIZE] = {0};
    if (cms_copy_env_value("OGDB_DATA", home, CMS_FILE_NAME_BUFFER_SIZE) &&
        cms_read_use_rbp_from_home(home, &enabled)) {
        return enabled;
    }
    if (cms_copy_env_value("OGDB_HOME", home, CMS_FILE_NAME_BUFFER_SIZE) &&
        cms_read_use_rbp_from_home(home, &enabled)) {
        return enabled;
    }
    if (cms_read_use_rbp_from_home(g_cms_param->cms_home, &enabled)) {
        return enabled;
    }
    return OG_FALSE;
}

bool32 cms_rbps_res_is_disabled(const char *name, const char *type)
{
    return (cms_res_name_type_is_rbps(name, type) && !cms_rbps_is_enabled());
}

static bool32 cms_db_wait_dss_timeout(uint32 res_id)
{
    int64 now_time = cm_now();
    if (g_db_wait_dss_start_time[res_id] == 0) {
        g_db_wait_dss_start_time[res_id] = now_time;
        return OG_FALSE;
    }

    return (now_time - g_db_wait_dss_start_time[res_id] >
        (int64)CMS_WAIT_DSS_READY_TIMEOUT * MICROSECS_PER_MILLISEC);
}

static void cms_db_clear_wait_dss(uint32 res_id)
{
    g_db_wait_dss_start_time[res_id] = 0;
}

static status_t wait_for_node_joined(uint32 res_id, uint32 timeout_ms)
{
    cms_res_stat_t res_stat;
    uint64 begin_time = cm_now();
    uint64 now_time = cm_now();

    for (;;) {
        get_cur_res_stat(res_id, &res_stat);
        if (res_stat.cur_stat == CMS_RES_ONLINE && res_stat.work_stat == RC_JOINED) {
            if (cms_clear_restart_count(res_id) != OG_SUCCESS) {
                CMS_LOG_ERR("res %u start failed, clear the restart count failed", res_id);
                return OG_ERROR;
            }
            CMS_LOG_INF("cms start res succeed");
            break;
        }

        CMS_LOG_INF("cms waiting for res jioned");
        if (cms_maintain_res_start_lock(res_id) != OG_SUCCESS) {
            CMS_LOG_ERR("cms maintain res start lock failed, res_id=%u", res_id);
            return OG_ERROR;
        }
        cm_sleep(CMS_WAIT_RES_JOINED_INTERNAL);
        now_time = cm_now();
        if (now_time - begin_time > timeout_ms * MICROSECS_PER_MILLISEC) {
            if (res_stat.cur_stat == CMS_RES_OFFLINE) {
                CMS_LOG_ERR("res %u start failed, cur_stat is offline, work_stat %u", res_id, res_stat.work_stat);
                return OG_ERROR;
            }
        }
    }
    return OG_SUCCESS;
}

status_t cms_wait_res_started(uint32 res_id, uint32 timeout_ms)
{
    cms_res_t res;
    cms_res_stat_t cur;
    uint64 begin_time;
    uint64 gen;
    status_t chk = OG_ERROR;
    uint32 wait_ms;

    /* Float-IP: ONLINE only after Desired ONLINE and local IP is present. */
    if (cms_get_res_by_id(res_id, &res) == OG_SUCCESS && cms_res_is_float_ip_res(&res)) {
        gen = cms_vip_desired_gen(res_id);
        if (!cms_vip_desired_is_online(res_id)) {
            CMS_LOG_WAR("float-IP start aborted: desired OFFLINE, res_id=%u name=%s", res_id, res.name);
            (void)cms_vip_do_stop(&res);
            (void)cms_res_detect_offline(res_id, NULL);
            return OG_ERROR;
        }
        begin_time = cm_now();
        wait_ms = (timeout_ms == 0) ? 5000 : timeout_ms;
        if (wait_ms > 15000) {
            wait_ms = 15000;
        }
        {
            uint32 poll = 0;
            for (;;) {
                cms_res_t cur_res;

                if (!cms_vip_desired_is_online(res_id)) {
                    CMS_LOG_WAR("float-IP start preempted by stop, res_id=%u name=%s", res_id, res.name);
                    (void)cms_vip_do_stop(&res);
                    (void)cms_res_detect_offline(res_id, NULL);
                    if (cms_get_res_by_id(res_id, &cur_res) == OG_SUCCESS &&
                        cur_res.run_node == g_cms_param->node_id) {
                        (void)cms_set_res_run_node(res_id, CMS_RES_INVALID_NODE_ID);
                    }
                    return OG_ERROR;
                }
                if (cms_vip_desired_gen(res_id) != gen) {
                    /* Stop then start already raised Desired again. Keep run_node. */
                    CMS_LOG_WAR("float-IP start superseded, desired still ONLINE, res_id=%u name=%s",
                        res_id, res.name);
                    return OG_ERROR;
                }
                if (cms_vip_do_check(&res, &chk) == OG_SUCCESS && chk == OG_SUCCESS) {
                    break;
                }
                /* A move unbound this holder. Do not bind the address back while move-out is set. */
                if (cms_vip_move_out(res_id)) {
                    CMS_LOG_WAR("float-IP start aborted: move-out, res_id=%u name=%s", res_id, res.name);
                    (void)cms_vip_do_stop(&res);
                    return OG_ERROR;
                }
                if ((poll % 20) == 0) {
                    CMS_LOG_INF("float-IP wait re-bind, res_id=%u name=%s poll=%u", res_id, res.name, poll);
                    (void)cms_vip_do_start(&res);
                    if (cms_res_is_scanvip_res(&res)) {
                        cms_scan_listener_refresh();
                    }
                }
                if ((cm_now() - begin_time) > (uint64)wait_ms * MICROSECS_PER_MILLISEC) {
                    cms_vip_conf_t conf;
                    bool32 nic_up = OG_FALSE;

                    CMS_LOG_ERR("float-IP start timeout: IP not present, res_id=%u name=%s", res_id, res.name);
                    (void)cms_vip_do_stop(&res);
                    (void)cms_res_detect_offline(res_id, NULL);
                    if (cms_vip_load_conf(res.name, &conf) == OG_SUCCESS) {
                        nic_up = cms_vip_nic_is_up(conf.nic);
                    }
                    /*
                     * NIC still up: keep TARGET ONLINE and run_node so local
                     * repair continues. Drift stays gated on NIC health.
                     */
                    if (cms_vip_desired_is_online(res_id) && nic_up) {
                        (void)cms_res_started(res_id);
                    } else if (cms_get_res_by_id(res_id, &cur_res) == OG_SUCCESS &&
                        cur_res.run_node == g_cms_param->node_id) {
                        (void)cms_set_res_run_node(res_id, CMS_RES_INVALID_NODE_ID);
                    }
                    return OG_ERROR;
                }
                poll++;
                cm_sleep(50);
            }
        }
        if (cms_res_started(res_id) != OG_SUCCESS) {
            CMS_LOG_ERR("cms update res target stat online failed");
            (void)cms_vip_do_stop(&res);
            return OG_ERROR;
        }
        if (!cms_vip_desired_is_online(res_id)) {
            CMS_LOG_WAR("float-IP start rolled back after IP up: stop won, res_id=%u name=%s",
                res_id, res.name);
            (void)cms_vip_do_stop(&res);
            (void)cms_res_stopped(res_id);
            (void)cms_res_detect_offline(res_id, NULL);
            return OG_ERROR;
        }
        if (cms_vip_desired_gen(res_id) != gen) {
            CMS_LOG_WAR("float-IP start superseded after IP up, desired still ONLINE, res_id=%u name=%s",
                res_id, res.name);
            return OG_ERROR;
        }
        if (cms_res_detect_online(res_id, NULL) != OG_SUCCESS) {
            CMS_LOG_WAR("float-IP detect_online after start failed, res_id=%u name=%s", res_id, res.name);
        }
        get_cur_res_stat(res_id, &cur);
        if (cur.target_stat == CMS_RES_OFFLINE || !cms_vip_desired_is_online(res_id)) {
            CMS_LOG_WAR("float-IP start rolled back: TARGET/desired OFFLINE, res_id=%u name=%s",
                res_id, res.name);
            (void)cms_vip_do_stop(&res);
            (void)cms_res_detect_offline(res_id, NULL);
            return OG_ERROR;
        }
        if (cms_clear_restart_count(res_id) != OG_SUCCESS) {
            CMS_LOG_WAR("float-IP clear restart count failed, res_id=%u", res_id);
        }
        CMS_LOG_INF("float-IP start OK (IP present), res_id=%u name=%s", res_id, res.name);
        return OG_SUCCESS;
    }

    if (cms_res_started(res_id) != OG_SUCCESS) {
        CMS_LOG_ERR("cms update res target stat online failed");
        return OG_ERROR;
    }
    CMS_LOG_INF("cms update res target stat online succeed");
    return wait_for_node_joined(res_id, timeout_ms);
}

status_t cms_check_res_running(uint32 res_id)
{
    status_t res_status = OG_SUCCESS;
    uint64 res_check_count = 0;
    while (res_status == OG_SUCCESS) {
        if (res_check_count > CMS_CHECK_RES_RUNING_TIMES) {
            CMS_LOG_WAR("cms check res %u is running, no need to start", res_id);
            cms_stat_reset_restart_attr(res_id);
            return OG_ERROR;
        }
        cms_res_check(res_id, &res_status);
        res_check_count++;
        cm_sleep(CMS_START_RES_RETRY_INTERNAL);
    }
    return OG_SUCCESS;
}

status_t cms_check_script_res_stat(cms_res_t res)
{
    status_t res_status = OG_SUCCESS;
    status_t ret;

    ret = cms_res_check(res.res_id, &res_status);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                          "check resource failed, res_id=%u, res_name=%s, script=%s, ret=%d, res_status=%d",
                          res.res_id, res.name, res.script, ret, res_status);
        return OG_ERROR;
    }

    if (res_status == OG_ERROR) {
        if (cms_res_is_float_ip_res(&res)) {
            cms_res_stat_t cur_st;

            if (!cms_vip_desired_is_online(res.res_id)) {
                cms_res_detect_offline(res.res_id, NULL);
                return OG_ERROR;
            }
            /* Non-holder local miss is normal; do not detect_offline. */
            if (res.run_node != CMS_RES_INVALID_NODE_ID &&
                res.run_node != g_cms_param->node_id) {
                return OG_SUCCESS;
            }
            /* Start in flight (TARGET not ONLINE): skip detect_online/offline. */
            get_cur_res_stat(res.res_id, &cur_st);
            if (cur_st.target_stat != CMS_RES_ONLINE) {
                return OG_ERROR;
            }
            /* Move in progress: source unbind is expected. Do not mark OFFLINE or repair yet. */
            if (cms_vip_move_out(res.res_id)) {
                return OG_ERROR;
            }
        }
        CMS_LOG_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                          "resource process is not running, res_id=%u, res_name=%s, script=%s, ret=%d, res_status=%d",
                          res.res_id, res.name, res.script, ret, res_status);
        cms_res_detect_offline(res.res_id, NULL);
        return OG_ERROR;
    }

    if (res_status == OG_TIMEDOUT) {
        CMS_LOG_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                          "check resource stat timeout, res_id=%u, res_name=%s, script=%s",
                          res.res_id, res.name, res.script);
        return OG_ERROR;
    }

    if (res_status == OG_EAGAIN) {
        CMS_LOG_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                          "resource work stat is abnormal, res_id=%u, res_name=%s, script=%s",
                          res.res_id, res.name, res.script);
        return OG_ERROR;
    }
    cms_res_hb(res.res_id);
    return OG_SUCCESS;
}

static status_t cms_start_db_check_dss(uint32 res_id, const cms_res_t* res)
{
    status_t dss_status = OG_SUCCESS;
    status_t ret;
    cms_res_t dss;
    uint32 dss_res_id;

    if (!cms_is_dss_mode_db_res(res)) {
        return OG_SUCCESS;
    }

    CMS_LOG_INF("cms check dss stat before start db, res_id=%u", res_id);
    if (cms_get_res_id_by_type(CMS_RES_TYPE_DSS, &dss_res_id) != OG_SUCCESS) {
        CMS_LOG_ERR("cms get res id failed, res_type %s", CMS_RES_TYPE_DSS);
        return OG_ERROR;
    }

    OG_RETURN_IFERR(cms_get_res_by_id(dss_res_id, &dss));
    ret = cms_res_check(dss.res_id, &dss_status);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                          "check dss failed before start db, res_id=%u, script=%s, ret=%d, dss_status=%d",
                          dss.res_id, dss.script, ret, dss_status);
        return cms_db_wait_dss_timeout(res_id) ? OG_ERROR : OG_EAGAIN;
    }

    if (dss_status == OG_ERROR) {
        CMS_LOG_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                          "dss is not ready before start db, res_id=%u, script=%s, ret=%d, dss_status=%d",
                          dss.res_id, dss.script, ret, dss_status);
        return cms_db_wait_dss_timeout(res_id) ? OG_ERROR : OG_EAGAIN;
    }

    if (dss_status == OG_TIMEDOUT) {
        CMS_LOG_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                          "check dss stat timeout before start db, res_id=%u, script=%s",
                          dss.res_id, dss.script);
        return cms_db_wait_dss_timeout(res_id) ? OG_ERROR : OG_EAGAIN;
    }

    if (dss_status == OG_EAGAIN) {
        CMS_LOG_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                          "dss work stat is abnormal before start db, res_id=%u, script=%s",
                          dss.res_id, dss.script);
        return cms_db_wait_dss_timeout(res_id) ? OG_ERROR : OG_EAGAIN;
    }

    if (dss_status != OG_SUCCESS) {
        CMS_LOG_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                          "unexpected dss status before start db, res_id=%u, script=%s, dss_status=%d",
                          dss.res_id, dss.script, dss_status);
        return OG_ERROR;
    }

    cms_db_clear_wait_dss(res_id);
    return OG_SUCCESS;
}

status_t cms_res_start(uint32 res_id, uint32 timeout_ms)
{
    status_t ret;
    status_t result;
    cms_res_t res;
    cms_res_stat_t res_stat;

    OG_RETURN_IFERR(cms_get_res_by_id(res_id, &res));

    CMS_LOG_INF("begin start res, res_id=%u", res_id);
    if (cms_rbps_res_is_disabled(res.name, res.type)) {
        CMS_LOG_WAR("rbps resource is disabled by USE_RBP=FALSE, start skipped.");
        return OG_ERROR;
    }
    /* LOCAL_REPAIR must not revive float-IP after Desired OFFLINE. */
    if (cms_res_is_float_ip_res(&res) && !cms_vip_desired_is_online(res_id)) {
        CMS_LOG_WAR("float-IP start skipped: desired OFFLINE, res_id=%u name=%s", res_id, res.name);
        return OG_ERROR;
    }
    get_cur_res_stat(res_id, &res_stat);
    if (res_stat.cur_stat == CMS_RES_ONLINE) {
        /* Float-IP: skip only when local IP is present (not script -check). */
        if (cms_res_is_float_ip_res(&res)) {
            status_t chk = OG_ERROR;
            if (cms_vip_do_check(&res, &chk) == OG_SUCCESS && chk == OG_SUCCESS &&
                res_stat.target_stat == CMS_RES_ONLINE) {
                CMS_LOG_INF("float-IP already ONLINE and present, skip start, res_name=%s", res.name);
                return OG_SUCCESS;
            }
            CMS_LOG_WAR("float-IP STAT ONLINE but absent/TARGET not ONLINE, force start, res_name=%s",
                res.name);
        } else {
            CMS_LOG_ERR("resource is ONLINE, no need to start, res_name=%s, res_id=%u", res.name, res_id);
            return OG_SUCCESS;
        }
    }

    ret = cms_start_db_check_dss(res_id, &res);
    if (ret != OG_SUCCESS) {
        if (ret == OG_EAGAIN && timeout_ms == CMS_RES_RESTART_INTERVAL) {
            cms_stat_rollback_restart_attr(res_id);
            CMS_LOG_WAR("delay restart db, dss is not ready, res_id=%u", res_id);
        } else if (ret != OG_EAGAIN) {
            cms_stat_abort_restart_attr(res_id);
        }
        return ret;
    }
    CMS_LOG_INF("begin to get start lock, res_id=%u", res_id);
    if (cms_get_res_start_lock(res_id) != OG_SUCCESS) {
        CMS_LOG_ERR("cms check res start condition failed, res_name=%s, res_id=%u", res.name, res_id);
        return OG_ERROR;
    }

    /* A start that waited on the lock must not bind after another healthy node already holds it. */
    if (cms_res_is_float_ip_res(&res) && cms_vip_move_out(res_id)) {
        CMS_LOG_WAR("float-IP start skipped: move-out, res_id=%u name=%s", res_id, res.name);
        cms_release_res_start_lock(res_id);
        return OG_ERROR;
    }
    if (cms_res_is_float_ip_res(&res) && cms_vip_peer_holder_healthy(res_id)) {
        status_t local_chk = OG_ERROR;
        (void)cms_vip_do_check(&res, &local_chk);
        /*
         * Local repair may yield to a healthy peer. An explicit start on this
         * node must not report success while the peer still holds the address.
         */
        if (local_chk == OG_SUCCESS || timeout_ms == CMS_RES_RESTART_INTERVAL) {
            CMS_LOG_INF("float-IP skip stale start, peer holder healthy, res_id=%u name=%s", res_id, res.name);
            cms_release_res_start_lock(res_id);
            return OG_SUCCESS;
        }
        CMS_LOG_ERR("float-IP explicit start failed, peer still holds, res_id=%u name=%s", res_id, res.name);
        cms_release_res_start_lock(res_id);
        return OG_ERROR;
    }

    get_cur_res_stat(res_id, &res_stat);
    if (res_stat.cur_stat == CMS_RES_ONLINE) {
        if (cms_res_is_float_ip_res(&res)) {
            status_t chk = OG_ERROR;
            if (cms_vip_do_check(&res, &chk) == OG_SUCCESS && chk == OG_SUCCESS &&
                res_stat.target_stat == CMS_RES_ONLINE) {
                CMS_LOG_INF("float-IP already ONLINE and present (locked), skip start, res_name=%s", res.name);
                cms_release_res_start_lock(res_id);
                return OG_SUCCESS;
            }
            CMS_LOG_WAR("float-IP STAT ONLINE but absent under lock, force start, res_name=%s", res.name);
        } else {
            CMS_LOG_ERR("resource is ONLINE, no need to start, res_name=%s, res_id=%u", res.name, res_id);
            cms_release_res_start_lock(res_id);
            return OG_SUCCESS;
        }
    }

    ret = cms_start_db_check_dss(res_id, &res);
    if (ret != OG_SUCCESS) {
        cms_release_res_start_lock(res_id);
        if (ret == OG_EAGAIN && timeout_ms == CMS_RES_RESTART_INTERVAL) {
            cms_stat_rollback_restart_attr(res_id);
            CMS_LOG_WAR("delay restart db after start lock, dss is not ready, res_id=%u", res_id);
        } else if (ret != OG_EAGAIN) {
            cms_stat_abort_restart_attr(res_id);
        }
        return ret;
    }

    if (cms_res_is_script_detect_res(&res)) {
        CMS_LOG_INF("CMS does not need to wait for reform when starting %s", res.name);
    } else if (wait_for_cluster_reform_done(res_id) != OG_SUCCESS) {
        CMS_LOG_ERR("cms wait cluster reform done failed");
        cms_release_res_start_lock(res_id);
        return OG_ERROR;
    }
    CMS_LOG_INF("cms cluster reform done");
    /* VIP/SCANVIP may already be bound (idempotent); do not treat -check success as "already running". */
    if (!cms_res_is_rbps_res(&res) && !cms_res_is_float_ip_res(&res) &&
        cms_check_res_running(res_id) != OG_SUCCESS) {
        cms_release_res_start_lock(res_id);
        return OG_ERROR;
    }

    if (cms_res_use_builtin_vip(&res)) {
        if (cms_vip_move_out(res_id)) {
            CMS_LOG_WAR("float-IP bind skipped: move-out, res_id=%u name=%s", res_id, res.name);
            cms_release_res_start_lock(res_id);
            return OG_ERROR;
        }
        CMS_LOG_INF("begin built-in VIP start, res_id=%u name=%s", res_id, res.name);
        result = cms_vip_do_start(&res);
        ret = OG_SUCCESS;
    } else {
        CMS_LOG_INF("begin to exec start script, res_id=%u script=%s", res_id, res.script);
        ret = cms_exec_res_script(res.script, "-start", res.start_timeout, &result);
    }
    if (ret == OG_SUCCESS) {
        if (result == OG_SUCCESS) {
            CMS_LOG_INF("exec start succeed, script=%s, res_id=%u", res.script, res_id);
            if (cms_res_is_float_ip_res(&res)) {
                (void)cms_set_res_run_node(res_id, g_cms_param->node_id);
                if (cms_res_is_scanvip_res(&res)) {
                    cms_scan_listener_refresh();
                }
            }
            ret = cms_wait_res_started(res_id, timeout_ms);
        } else {
            CMS_LOG_ERR("exec start succeed, but result %u is failed, script=%s, res_id=%u", result, res.script,
                res_id);
            cms_release_res_start_lock(res_id);
            return result;
        }
    } else {
        CMS_LOG_ERR("exec start failed, script=%s, res_id=%u", res.script, res_id);
    }

    cms_release_res_start_lock(res_id);
    CMS_LOG_INF("end start res, res_id=%u, ret = %d", res_id, ret);

    return ret;
}

static status_t cms_scan_wait_listener_unbound(const cms_res_t *res)
{
    cms_vip_conf_t conf;
    uint32 timeout_ms = 3000;

    if (res == NULL || !cms_res_is_scanvip_res(res)) {
        return OG_SUCCESS;
    }
    if (cms_vip_load_conf(res->name, &conf) != OG_SUCCESS || conf.vip[0] == '\0') {
        CMS_LOG_ERR("SCAN stop cannot load vip conf, res=%s", res->name);
        return OG_ERROR;
    }
    if (res->stop_timeout > 0 && res->stop_timeout < timeout_ms) {
        timeout_ms = res->stop_timeout;
    }
    if (cms_scan_listener_wait_unbound(conf.vip, timeout_ms) != OG_SUCCESS) {
        CMS_LOG_ERR("SCAN listener not released after stop, res=%s vip=%s", res->name, conf.vip);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t cms_res_stop_by_force(uint32 res_id, uint8 need_write_disk)
{
    CMS_LOG_INF("begin exec res stop by force, res_id=%u, need_write_disk=%u.", res_id, need_write_disk);
    status_t ret;
    status_t result;
    cms_res_t res;

    OG_RETURN_IFERR(cms_get_res_by_id(res_id, &res));

    /*
     * Float-IP: mark TARGET=OFFLINE before unbinding so self-heal
     * cannot observe "IP missing + TARGET=ONLINE" and auto-repair during stop.
     */
    if (cms_res_is_float_ip_res(&res) && need_write_disk == OG_TRUE) {
        (void)cms_res_stopped(res_id);
    }

    if (cms_res_use_builtin_vip(&res)) {
        CMS_LOG_INF("begin built-in VIP stop_force, res_id=%u name=%s", res_id, res.name);
        result = cms_vip_do_stop(&res);
        ret = OG_SUCCESS;
    } else {
        ret = cms_exec_res_script(res.script, "-stop_force", res.stop_timeout, &result);
    }
    if (ret == OG_SUCCESS) {
        if (result == OG_SUCCESS) {
            CMS_LOG_INF("exec stop by force succeed, script=%s, res_id=%u", res.script, res_id);
            if (cms_res_is_float_ip_res(&res) && res.run_node == g_cms_param->node_id) {
                (void)cms_set_res_run_node(res_id, CMS_RES_INVALID_NODE_ID);
            }
            if (cms_res_is_scanvip_res(&res)) {
                cms_scan_listener_refresh();
                if (cms_scan_wait_listener_unbound(&res) != OG_SUCCESS) {
                    ret = OG_ERROR;
                }
            }
            if (need_write_disk == OG_TRUE) {
                if (cms_res_is_float_ip_res(&res)) {
                    (void)cms_res_detect_offline(res_id, NULL);
                } else if (ret == OG_SUCCESS) {
                    ret = cms_res_stopped(res_id);
                }
            }
        } else {
            CMS_LOG_ERR("exec stop by force succeed, but result is failed, script=%s, res_id=%u", res.script, res_id);
            return result;
        }
    } else {
        CMS_LOG_ERR("exec stop by force failed, script=%s", res.script);
    }
    CMS_LOG_INF("end exec res stop by force succeed, res_id=%u, ret=%d", res_id, ret);
    return ret;
}

status_t cms_res_stop(uint32 res_id, uint8 need_write_disk)
{
    CMS_LOG_INF("begin exec res stop, res_id=%u, need_write_disk=%u.", res_id, need_write_disk);
    status_t ret;
    status_t result;
    cms_res_t res;

    OG_RETURN_IFERR(cms_get_res_by_id(res_id, &res));

    if (cms_res_is_float_ip_res(&res) && need_write_disk == OG_TRUE) {
        (void)cms_res_stopped(res_id);
    }

    if (cms_res_use_builtin_vip(&res)) {
        CMS_LOG_INF("begin built-in VIP stop, res_id=%u name=%s", res_id, res.name);
        result = cms_vip_do_stop(&res);
        ret = OG_SUCCESS;
    } else {
        ret = cms_exec_res_script(res.script, "-stop", res.stop_timeout, &result);
    }
    if (ret == OG_SUCCESS) {
        if (result == OG_SUCCESS) {
            CMS_LOG_INF("exec stop succeed, script=%s, res_id=%u", res.script, res_id);
            if (cms_res_is_float_ip_res(&res) && res.run_node == g_cms_param->node_id) {
                (void)cms_set_res_run_node(res_id, CMS_RES_INVALID_NODE_ID);
            }
            if (cms_res_is_scanvip_res(&res)) {
                cms_scan_listener_refresh();
                if (cms_scan_wait_listener_unbound(&res) != OG_SUCCESS) {
                    ret = OG_ERROR;
                }
            }
            if (need_write_disk == OG_TRUE) {
                if (cms_res_is_float_ip_res(&res)) {
                    (void)cms_res_detect_offline(res_id, NULL);
                } else if (ret == OG_SUCCESS) {
                    ret = cms_res_stopped(res_id);
                }
            }
        } else {
            CMS_LOG_ERR("exec stop succeed, but result is failed, script=%s, res_id=%u", res.script, res_id);
            return result;
        }
    } else {
        CMS_LOG_ERR("exec stop failed, script=%s", res.script);
    }
    CMS_LOG_INF("end exec res stop succeed, res_id=%u, ret=%d", res_id, ret);
    return ret;
}

status_t cms_res_check(uint32 res_id, status_t *res_status)
{
    status_t ret = OG_SUCCESS;
    cms_res_t res;

    OG_RETURN_IFERR(cms_get_res_by_id(res_id, &res));
    if (cms_res_use_builtin_vip(&res)) {
        ret = cms_vip_do_check(&res, res_status);
        if (ret == OG_SUCCESS) {
            CMS_LOG_TIMER("built-in VIP check %s, res_id=%u",
                (*res_status == OG_SUCCESS) ? "ok" : "fail", res_id);
        } else {
            CMS_LOG_TIMER("built-in VIP check error, res_id=%u", res_id);
        }
        return ret;
    }
    ret = cms_exec_res_script(res.script, "-check", res.check_timeout, res_status);
    if (ret == OG_SUCCESS) {
        if (*res_status == OG_SUCCESS) {
            CMS_LOG_TIMER("exec check script succeed, script=%s, res_id=%u", res.script, res_id);
        } else {
            CMS_LOG_TIMER("exec check script succeed, but result is failed, script=%s, res_id=%u", res.script, res_id);
        }
    } else {
        CMS_LOG_TIMER("exec check script failed, script=%s, res_id=%u", res.script, res_id);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

status_t cms_res_reset(uint32 res_id)
{
    status_t ret = OG_SUCCESS;
    status_t result;
    cms_res_t res;

    OG_RETURN_IFERR(cms_get_res_by_id(res_id, &res));

    ret = cms_exec_res_script(res.script, "-reset", res.stop_timeout, &result);
    if (ret == OG_SUCCESS) {
        if (result == OG_SUCCESS) {
            CMS_LOG_INF("exec reset script succeed, res id %u", res_id);
        } else {
            CMS_LOG_ERR("exec reset script succeed, but result is failed, script=%s, res_id=%u", res.script, res_id);
        }
    } else {
        CMS_LOG_ERR("exec reset script failed, script=%s, res_id=%u", res.script, res_id);
    }

    return ret;
}

static status_t update_res_target_stat(uint32 res_id, cms_stat_t target_stat)
{
    if (cms_res_is_invalid(res_id)) {
        CMS_LOG_ERR("invalid resource, res_id=%u", res_id);
        return OG_ERROR;
    }

    cms_res_stat_t* res_stat = CMS_CUR_RES_STAT(res_id);

    cm_thread_lock(&g_res_session[res_id].lock);
    res_stat->target_stat = target_stat;
    if (cms_sync_cur_res_stat(res_id, res_stat) != OG_SUCCESS) {
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }

    cm_thread_unlock(&g_res_session[res_id].lock);

    return OG_SUCCESS;
}

status_t cms_res_started(uint32 res_id)
{
    return update_res_target_stat(res_id, CMS_RES_ONLINE);
}

status_t cms_res_stopped(uint32 res_id)
{
    return update_res_target_stat(res_id, CMS_RES_OFFLINE);
}

status_t cms_res_hb(uint32 res_id)
{
    if (cms_res_is_invalid(res_id)) {
        CMS_LOG_ERR("invalid resource, res_id %u", res_id);
        return OG_ERROR;
    }
    if (cms_stat_is_local_powering_off()) {
        CMS_LOG_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "ignore resource hb, local node is powering off, res_id %u", res_id);
        return OG_SUCCESS;
    }

    cms_res_stat_t* res_stat = CMS_CUR_RES_STAT(res_id);
    res_stat->hb_time = cm_now(); // cluster time
    res_stat->last_check = res_stat->hb_time;

    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_packet_aync_write_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_packet_aync_write_t failed.");
        return OG_ERROR;
    }
    cms_packet_aync_write_t *msg = (cms_packet_aync_write_t *)cms_que_node_data(node);
    biqueue_node_t *node_hb_aync = cms_que_alloc_node(sizeof(cms_hb_aync_start_t));
    if (node_hb_aync == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_hb_aync_start_t failed.");
        cms_que_free_node(node);
        return OG_ERROR;
    }
    cms_hb_aync_start_t *msg_hb_aync = (cms_hb_aync_start_t *)cms_que_node_data(node_hb_aync);
    msg->res_id = res_id;
    (void)cm_gettimeofday(&(msg_hb_aync->hb_time_aync_start));
    cms_enque(&g_hb_aync_gap_que, node_hb_aync);
    cms_enque(&g_cms_inst->aync_write_que, node);

    return OG_SUCCESS;
}

status_t cms_vip_publish_obs(uint32 res_id)
{
    cms_res_t res;
    cms_vip_conf_t conf;
    cms_res_stat_t *res_stat;
    status_t chk = OG_ERROR;
    bool32 nic_up = OG_FALSE;
    uint8 addr_stat = CMS_VIP_ADDR_BAD;
    date_t now_time;
    static uint8 last_nic_ok[CMS_MAX_RESOURCE_COUNT];
    static uint8 last_addr[CMS_MAX_RESOURCE_COUNT];
    biqueue_node_t *node;
    cms_packet_aync_write_t *msg;
    biqueue_node_t *node_hb_aync;
    cms_hb_aync_start_t *msg_hb_aync;

    if (cms_get_res_by_id(res_id, &res) != OG_SUCCESS || !cms_res_is_float_ip_res(&res)) {
        return OG_SUCCESS;
    }
    if (cms_stat_is_local_powering_off()) {
        return OG_SUCCESS;
    }

    if (cms_vip_load_conf(res.name, &conf) == OG_SUCCESS) {
        nic_up = cms_vip_nic_is_up(conf.nic);
        if (cms_vip_do_check(&res, &chk) == OG_SUCCESS && chk == OG_SUCCESS) {
            addr_stat = CMS_VIP_ADDR_OK;
        }
    }

    now_time = cm_now();
    res_stat = CMS_CUR_RES_STAT(res_id);
    cm_thread_lock(&g_res_session[res_id].lock);
    if (res_id < CMS_MAX_RESOURCE_COUNT &&
        (last_nic_ok[res_id] != (uint8)nic_up || last_addr[res_id] != addr_stat)) {
        CMS_LOG_INF("float-IP obs res=%s nic_ok=%u addr=%u", res.name, (uint32)nic_up, addr_stat);
        last_nic_ok[res_id] = (uint8)nic_up;
        last_addr[res_id] = addr_stat;
    }
    res_stat->vip_addr_stat = addr_stat;
    /* Refresh the healthy time only while the NIC is up. A down NIC leaves the old time. */
    if (nic_up) {
        res_stat->vip_obs_time = now_time;
    }
    cm_thread_unlock(&g_res_session[res_id].lock);

    node = cms_que_alloc_node(sizeof(cms_packet_aync_write_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_packet_aync_write_t failed.");
        return OG_ERROR;
    }
    msg = (cms_packet_aync_write_t *)cms_que_node_data(node);
    node_hb_aync = cms_que_alloc_node(sizeof(cms_hb_aync_start_t));
    if (node_hb_aync == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_hb_aync_start_t failed.");
        cms_que_free_node(node);
        return OG_ERROR;
    }
    msg_hb_aync = (cms_hb_aync_start_t *)cms_que_node_data(node_hb_aync);
    msg->res_id = res_id;
    (void)cm_gettimeofday(&(msg_hb_aync->hb_time_aync_start));
    cms_enque(&g_hb_aync_gap_que, node_hb_aync);
    cms_enque(&g_cms_inst->aync_write_que, node);
    return OG_SUCCESS;
}

status_t cms_res_detect_online(uint32 res_id, cms_res_stat_t *old_stat)
{
    bool32 is_changed;
    cms_res_t res;
    if (cms_get_res_by_id(res_id, &res) != OG_SUCCESS) {
        CMS_LOG_ERR("invalid resource, res_id=%u", res_id);
        return OG_ERROR;
    }

    cms_res_stat_t* res_stat = CMS_CUR_RES_STAT(res_id);
    if (res_stat == NULL) {
        CMS_LOG_ERR("Here is no space for res_stat.");
        return OG_ERROR;
    }
    cm_thread_lock(&g_res_session[res_id].lock);
    if (cms_stat_is_local_powering_off()) {
        CMS_LOG_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "reject detect resource online, local node is powering off, res_id %u", res_id);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }
    /*
     * Float-IP start owns ONLINE transition (wait_res_started → cms_res_started).
     * Promoting CUR while TARGET is still OFFLINE creates a ghost ONLINE/no-IP
     * that races addr_add and makes peer sticky start time out.
     */
    if (cms_res_is_float_ip_res(&res) && res_stat->target_stat == CMS_RES_OFFLINE) {
        CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "float-IP skip detect_online while TARGET OFFLINE (start in flight), res=%s", res.name);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_SUCCESS;
    }
    if (old_stat != NULL && res_stat->cur_stat != old_stat->cur_stat) {
        CMS_LOG_INF("res stat has been changed, res_stat = %d, old_stat = %d", res_stat->cur_stat, old_stat->cur_stat);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }
    res_stat->last_stat_change = cm_now();
    res_stat->work_stat = 1;
    res_stat->hb_time = cm_now();
    res_stat->session_id = res_id;
    res_stat->inst_id = g_cms_param->node_id;
    if (res_stat->target_stat != CMS_RES_OFFLINE) {
        res_stat->target_stat = CMS_RES_ONLINE;
    }
    if (cms_res_is_script_detect_res(&res)) {
        int result = snprintf_s(res_stat->res_type, CMS_MAX_RES_TYPE_LEN, CMS_MAX_RES_TYPE_LEN - 1, "%s", res.type);
        if (result == OG_ERROR) {
            CMS_LOG_ERR("Use snprintf_s on res_type failed.");
            cm_thread_unlock(&g_res_session[res_id].lock);
            return OG_ERROR;
        }
    }
    cms_stat_set(res_stat, CMS_RES_ONLINE, &is_changed);
    if (!(is_changed)) {
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_SUCCESS;
    }

    CMS_LOG_INF("cms_res_detect_online, res name=%s", res.name);
    if (cms_sync_cur_res_stat(res_id, res_stat) != OG_SUCCESS) {
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }

    if (inc_stat_version() != OG_SUCCESS) {
        CMS_LOG_ERR("cms inc stat version fialed, g_stat->head.stat_ver = %llu", g_stat->head.stat_ver);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }

    uint64 version = g_stat->head.stat_ver;

    cm_thread_unlock(&g_res_session[res_id].lock);

    cms_do_try_master();

    cms_stat_chg_notify_to_cms(res_id, version);

    return OG_SUCCESS;
}

uint32 cms_online_res_count(uint32 res_id, iofence_type_t iofence_type)
{
    uint32 online_node_count = 0;
    uint32 node_count = cms_get_gcc_node_count();

    for (uint32 node_id = 0; node_id < node_count; node_id++) {
        if (node_id == g_cms_param->node_id) {
            if (iofence_type == IOFENCE_BY_DETECT_OFFLINE) {
                continue;
            }
            if (g_stat->node_inf[node_id].res_stat[(res_id)].cur_stat == CMS_RES_ONLINE) {
                online_node_count++;
                continue;
            }
        }

        CMS_RETRY_IF_ERR(stat_read(CMS_RES_STAT_POS(node_id, res_id), (char *)CMS_RES_STAT(node_id, res_id),
            sizeof(cms_res_stat_t)));

        if (g_stat->node_inf[node_id].res_stat[(res_id)].cur_stat == CMS_RES_ONLINE) {
            online_node_count++;
        }
    }
    return online_node_count;
}

status_t cms_res_detect_offline(uint32 res_id, cms_res_stat_t *old_stat)
{
    bool32 is_changed;
    cms_res_t res;
    if (cms_get_res_by_id(res_id, &res) != OG_SUCCESS) {
        CMS_LOG_ERR("invalid resource, res_id %u", res_id);
        return OG_ERROR;
    }

    cms_res_stat_t* res_stat = CMS_CUR_RES_STAT(res_id);
    cm_thread_lock(&g_res_session[res_id].lock);
    if (old_stat != NULL && res_stat->cur_stat != old_stat->cur_stat) {
        CMS_LOG_INF("res stat has been changed, res_stat %d, old_stat %d", res_stat->cur_stat, old_stat->cur_stat);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }

    cm_thread_lock(&g_res_session[res_id].uds_lock);
    if (g_res_session[res_id].uds_sock != CMS_IO_INVALID_SOCKET) {
        CMS_LOG_INF("close uds sock, sock %d, res id %u, res name %s", g_res_session[res_id].uds_sock,
            res_id, res.name);
        cms_socket_close(g_res_session[res_id].uds_sock);
        g_res_session[res_id].uds_sock = CMS_IO_INVALID_SOCKET;
    }
    cm_thread_unlock(&g_res_session[res_id].uds_lock);

    CMS_SYNC_POINT_GLOBAL_START(CMS_RES_LOCAL_TO_OFFLINE_ABORT, NULL, 0);
    CMS_SYNC_POINT_GLOBAL_END;

    if (res_stat->cur_stat == CMS_RES_OFFLINE) {
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_SUCCESS;
    }

    /* Float-IP absence must not IOFENCE/kick the CMS node. */
    if (!cms_res_is_float_ip_res(&res) && !cms_res_is_no_fence_res(&res) &&
        res_stat->target_stat != CMS_RES_OFFLINE) {
        try_cms_kick_node(g_cms_param->node_id, res_id, IOFENCE_BY_DETECT_OFFLINE);
    }
    cms_stat_set(res_stat, CMS_RES_OFFLINE, &is_changed);
    res_stat->restart_count = res.restart_times;
    if (cms_sync_cur_res_stat(res_id, res_stat) != OG_SUCCESS) {
        CMS_LOG_ERR("sync curr res stat failed, res id %u, res stat %d", res_id, res_stat->cur_stat);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }
    if (cm_strcmpi(res.type, CMS_RES_TYPE_DSS) == 0) {
        OG_RETURN_IFERR(cms_release_dss_master(g_cms_param->node_id));
    }
    // The g_res_session[res_id].lock may not be released due to the iofence failure.
    cm_thread_unlock(&g_res_session[res_id].lock);
    CMS_SYNC_POINT_GLOBAL_START(CMS_DETECT_OFFLINE_BEFORE_INCVER_ABORT, NULL, 0);
    CMS_SYNC_POINT_GLOBAL_END;

    cm_thread_lock(&g_res_session[res_id].lock);
    if (inc_stat_version() != OG_SUCCESS) {
        CMS_LOG_ERR("cms inc stat version fialed, g_stat->head.stat_ver = %llu", g_stat->head.stat_ver);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }
    uint64 version = g_stat->head.stat_ver;
    CMS_LOG_WAR("cms detect res offline, res id %u, res name %s stat ver %llu", res_id, res.name, version);
    cm_thread_unlock(&g_res_session[res_id].lock);

    cms_do_try_master();
    if (res_stat->pre_stat != CMS_RES_UNKNOWN && res_stat->last_check +
        res.hb_timeout * MICROSECS_PER_MILLISEC > cm_now()) {
    }
    cms_stat_chg_notify_to_cms(res_id, version);

    return OG_SUCCESS;
}

void cms_tool_detect_offline(uint32 session_id)
{
    cm_thread_lock(&g_session_lock);
    if (g_res_session[session_id].uds_sock != CMS_IO_INVALID_SOCKET) {
        cms_socket_close(g_res_session[session_id].uds_sock);
        g_res_session[session_id].uds_sock = CMS_IO_INVALID_SOCKET;
        g_res_session[session_id].msg_seq = CMS_IO_INVALID_MSG_SEQ;
        g_tool_session_count--;
    }
    cm_thread_unlock(&g_session_lock);
    return;
}

void cms_stat_update_restart_attr(uint32 res_id)
{
    cms_res_stat_t* res_stat = CMS_CUR_RES_STAT(res_id);
    if (res_stat->restart_count != -1 && res_stat->restart_count > 0) {
        res_stat->restart_count = res_stat->restart_count - 1;
    }
    res_stat->restart_time = cm_now();
}

void cms_stat_rollback_restart_attr(uint32 res_id)
{
    cms_res_t res;
    if (cms_get_res_by_id(res_id, &res) != OG_SUCCESS) {
        CMS_LOG_ERR("invalid resource, res_id %u", res_id);
        return;
    }

    cms_res_stat_t* res_stat = CMS_CUR_RES_STAT(res_id);
    if (res_stat->restart_count != -1 && res_stat->restart_count < res.restart_times) {
        res_stat->restart_count = res_stat->restart_count + 1;
    }
    CMS_LOG_INF("rollback restart count success, the restart count is (%d).", res_stat->restart_count);
}

void cms_stat_abort_restart_attr(uint32 res_id)
{
    cms_res_stat_t* res_stat = CMS_CUR_RES_STAT(res_id);
    res_stat->restart_count = 0;
    res_stat->restart_time = cm_now();
    CMS_LOG_ERR("abort restart, the restart count is (%d).", res_stat->restart_count);
}

void cms_stat_reset_restart_attr(uint32 res_id)
{
    cms_res_t res;
    if (cms_get_res_by_id(res_id, &res) != OG_SUCCESS) {
        CMS_LOG_ERR("invalid resource, res_id %u", res_id);
        return;
    }

    cms_res_stat_t* res_stat = CMS_CUR_RES_STAT(res_id);
    res_stat->restart_count = res.restart_times;
    CMS_LOG_INF("reset restart count success, the restart count is (%d).", res_stat->restart_count);
}

status_t cms_res_no_hb(uint32 res_id)
{
    if (cms_res_is_invalid(res_id)) {
        CMS_LOG_ERR("invalid resource, res_id=%u", res_id);
        return OG_ERROR;
    }

    cms_res_stat_t* res_stat = CMS_CUR_RES_STAT(res_id);
    res_stat->last_check = cm_now(); // cluster time

    biqueue_node_t *node = cms_que_alloc_node(sizeof(cms_packet_aync_write_t));
    if (node == NULL) {
        CMS_LOG_ERR("cms malloc msg cms_packet_aync_write_t failed.");
        return OG_ERROR;
    }
    cms_packet_aync_write_t* msg = (cms_packet_aync_write_t*)cms_que_node_data(node);
    msg->res_id = res_id;
    cms_enque(&g_cms_inst->aync_write_que, node);

    return OG_SUCCESS;
}

status_t get_res_stat(uint32 node_id, uint32 res_id, cms_res_stat_t* res_stat)
{
    status_t ret;
    errno_t errcode;

    if (cms_node_is_invalid(node_id)) {
        CMS_LOG_ERR("invalid node id, node_id=%u", node_id);
        return OG_ERROR;
    }
    int retry_count = 0;

    cm_thread_lock(&g_node_lock[node_id]);

    cms_res_stat_t res_cur_stat __attribute__((aligned(512)));

    cms_disk_lock_t *res_stat_lock = cms_get_res_stat_lock(node_id, res_id);
    if (res_stat_lock == NULL) {
        CMS_LOG_ERR("get res stat lock failed, node_id=%u, res_id=%u.", node_id, res_id);
        cm_thread_unlock(&g_node_lock[node_id]);
        return OG_ERROR;
    }
    if (cms_disk_lock(res_stat_lock, DISK_LOCK_WAIT_TIMEOUT, DISK_LOCK_READ) != OG_SUCCESS) {
        CMS_LOG_ERR("cms_disk_lock timeout.");
        cm_thread_unlock(&g_node_lock[node_id]);
        return OG_ERROR;
    }
retry:

    errcode = memset_s(&res_cur_stat, sizeof(cms_res_stat_t), 0, sizeof(cms_res_stat_t));
    if (errcode != EOK) {
        CMS_LOG_ERR("stat read memset_s failed");
        cms_disk_unlock(res_stat_lock, DISK_LOCK_READ);
        cm_thread_unlock(&g_node_lock[node_id]);
        return OG_ERROR;
    }

    ret = stat_read(CMS_RES_STAT_POS(node_id, res_id), (char *)&res_cur_stat, sizeof(cms_res_stat_t));
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("stat read failed");
        cms_disk_unlock(res_stat_lock, DISK_LOCK_READ);
        cm_thread_unlock(&g_node_lock[node_id]);
        return OG_ERROR;
    }

    /*
     * A freshly prepared GCC disk has all-zero resource slots (never
     * registered).  Treat that as an offline placeholder instead of an error:
     * otherwise res_is_full_restart() loops forever on cms_get_cluster_stat
     * and the first resource can never register on a clean deployment.
     */
    if (res_cur_stat.magic == 0 && res_cur_stat.inst_id == 0 && res_cur_stat.res_type[0] == '\0' &&
        res_cur_stat.cur_stat == CMS_RES_UNKNOWN && res_cur_stat.pre_stat == CMS_RES_UNKNOWN) {
        CMS_LOG_INF("[CMS] empty res stat slot treated as offline, node_id=%u, res_id=%u", node_id, res_id);
        res_cur_stat.cur_stat = CMS_RES_OFFLINE;
        res_cur_stat.pre_stat = CMS_RES_OFFLINE;
        res_cur_stat.target_stat = CMS_RES_OFFLINE;
        res_cur_stat.inst_id = OG_INVALID_ID64;
        res_cur_stat.session_id = OG_INVALID_ID64;
        res_cur_stat.work_stat = 0;
        res_cur_stat.hb_time = 0;
        res_cur_stat.last_check = 0;
        res_cur_stat.last_stat_change = 0;
        res_cur_stat.restart_count = 0;
        res_cur_stat.restart_time = 0;
        res_cur_stat.checking = 0;
        errno_t err = memcpy_s(res_stat, sizeof(cms_res_stat_t), &res_cur_stat, sizeof(cms_res_stat_t));
        cms_disk_unlock(res_stat_lock, DISK_LOCK_READ);
        cm_thread_unlock(&g_node_lock[node_id]);
        return err == EOK ? OG_SUCCESS : OG_ERROR;
    }

    CMS_LOG_DEBUG_INF("[CMS] get_res_stat: stat_ver=%llu, node_id=%u, "
                        "res_id=%u, magic=%llu, session_id=%llu, inst_id=%llu, res_type=%s, cur_stat=%d, "
                        "pre_stat=%d, target_stat=%d, work_stat=%u, hb_time=%lld, last_check=%lld, "
                        "last_stat_change=%lld, restart_count=%d, restart_time=%lld, checking=%d.",
                        g_stat->head.stat_ver, node_id, res_id, res_cur_stat.magic, res_cur_stat.session_id,
                        res_cur_stat.inst_id, res_cur_stat.res_type, res_cur_stat.cur_stat,
                        res_cur_stat.pre_stat, res_cur_stat.target_stat, res_cur_stat.work_stat,
                        res_cur_stat.hb_time, res_cur_stat.last_check, res_cur_stat.last_stat_change,
                        res_cur_stat.restart_count, res_cur_stat.restart_time, res_cur_stat.checking);

    // when read failed, retry 5 times.
    if ((res_cur_stat.cur_stat == CMS_RES_OFFLINE && res_cur_stat.inst_id != OG_INVALID_ID64) ||
        (res_cur_stat.cur_stat != CMS_RES_OFFLINE && res_cur_stat.inst_id >= OG_MAX_INSTANCES)) {
        CMS_LOG_ERR("[CMS] ERROR INFO: invalid inst_id after stat read, stat_ver=%llu, node_id=%u, "
                            "res_id=%u, magic=%llu, session_id=%llu, inst_id=%llu, res_type=%s, cur_stat=%d, "
                            "pre_stat=%d, target_stat=%d, work_stat=%u, hb_time=%lld, last_check=%lld, "
                            "last_stat_change=%lld, restart_count=%d, restart_time=%lld, checking=%d.",
                            g_stat->head.stat_ver, node_id, res_id, res_cur_stat.magic, res_cur_stat.session_id,
                            res_cur_stat.inst_id, res_cur_stat.res_type, res_cur_stat.cur_stat,
                            res_cur_stat.pre_stat, res_cur_stat.target_stat, res_cur_stat.work_stat,
                            res_cur_stat.hb_time, res_cur_stat.last_check, res_cur_stat.last_stat_change,
                            res_cur_stat.restart_count, res_cur_stat.restart_time, res_cur_stat.checking);
        retry_count++;
        if (retry_count >= CMS_READ_RES_STAT_FAILED_RETRY) {
            CMS_LOG_ERR("retry %d times and failed, get invalid inst_id after stat read. return ERROR.", CMS_READ_RES_STAT_FAILED_RETRY);
            errno_t err = memcpy_s(res_stat, sizeof(cms_res_stat_t), &res_cur_stat, sizeof(cms_res_stat_t));
            MEMS_RETURN_IFERR(err);
            cms_disk_unlock(res_stat_lock, DISK_LOCK_READ);
            cm_thread_unlock(&g_node_lock[node_id]);
            return OG_EAGAIN;
        } else {
            goto retry;
        }
    }
    cms_disk_unlock(res_stat_lock, DISK_LOCK_READ);

    errno_t err = memcpy_s(res_stat, sizeof(cms_res_stat_t), &res_cur_stat, sizeof(cms_res_stat_t));
    cm_thread_unlock(&g_node_lock[node_id]);
    MEMS_RETURN_IFERR(err);

    return OG_SUCCESS;
}

void get_cur_res_stat(uint32 res_id, cms_res_stat_t* res_stat)
{
    cm_thread_lock(&g_res_session[res_id].lock);
    errno_t ret = memcpy_s(res_stat, sizeof(cms_res_stat_t), CMS_CUR_RES_STAT(res_id), sizeof(cms_res_stat_t));
    cm_thread_unlock(&g_res_session[res_id].lock);
    MEMS_RETVOID_IFERR(ret);
}

void cms_stat_set_local_powering_off(void)
{
    g_cms_local_powering_off = OG_TRUE;
    CMS_LOG_WAR("cms local resource powering-off fence is set");
}

bool32 cms_stat_is_local_powering_off(void)
{
    return g_cms_local_powering_off;
}

void cms_stat_set(cms_res_stat_t* res_stat, cms_stat_t new_stat, bool32* isChanged)
{
    char hb_time[32];
    char last_check[32];

    if (new_stat == CMS_RES_ONLINE && cms_stat_is_local_powering_off()) {
        CMS_LOG_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "reject set resource online, local node is powering off");
        *isChanged = OG_FALSE;
        return;
    }

    if (res_stat->cur_stat != new_stat) {
        res_stat->pre_stat = res_stat->cur_stat;
        res_stat->cur_stat = new_stat;
        res_stat->last_stat_change = cm_now(); // cluster time
        if (new_stat == CMS_RES_OFFLINE) {
            res_stat->inst_id = OG_INVALID_ID64;
            res_stat->session_id = OG_INVALID_ID64;
            res_stat->work_stat = 0;
            res_stat->hb_time = 0;
            res_stat->restart_time = cm_now();
        }

        cms_date2str(res_stat->hb_time, hb_time, sizeof(hb_time));
        cms_date2str(res_stat->last_check, last_check, sizeof(last_check));

        CMS_LOG_INF("resource state changed, version=%lld, res_type=%s, session_id=%lld, inst_id=%lld,"
                    "cur_stat=%s, work_stat=%d, pre_stat=%s, target_stat=%s, hb_time=%s, last_check=%s",
                    g_stat->head.stat_ver,
                    res_stat->res_type,
                    res_stat->session_id,
                    res_stat->inst_id,
                    cms_stat_str(res_stat->cur_stat),
                    (int)res_stat->work_stat,
                    cms_stat_str(res_stat->pre_stat),
                    cms_stat_str(res_stat->target_stat),
                    hb_time, last_check);
        *isChanged = OG_TRUE;
    } else {
        *isChanged = OG_FALSE;
    }
}

status_t cms_stat_force_local_res_offline(void)
{
    for (uint32 res_id = 0; res_id < CMS_MAX_RESOURCE_COUNT; res_id++) {
        cms_res_t res;
        bool32 is_changed = OG_FALSE;
        if (cms_get_res_by_id(res_id, &res) != OG_SUCCESS) {
            continue;
        }

        cms_res_stat_t *res_stat = CMS_CUR_RES_STAT(res_id);
        cm_thread_lock(&g_res_session[res_id].lock);
        res_stat->target_stat = CMS_RES_OFFLINE;
        res_stat->restart_count = 0;
        cms_stat_set(res_stat, CMS_RES_OFFLINE, &is_changed);
        if (cms_sync_cur_res_stat(res_id, res_stat) != OG_SUCCESS) {
            CMS_LOG_ERR("force local res offline sync failed, res_id %u, res_name %s", res_id, res.name);
            cm_thread_unlock(&g_res_session[res_id].lock);
            continue;
        }
        cm_thread_unlock(&g_res_session[res_id].lock);
        CMS_LOG_WAR("force local res offline, res_id %u, res_name %s, changed %u",
            res_id, res.name, is_changed);
    }

    if (inc_stat_version() != OG_SUCCESS) {
        CMS_LOG_ERR("force local res offline inc stat version failed");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static void cms_get_res_init_info(const char *res_type, uint32 res_id, res_init_info_t *res_info)
{
    uint32 data_size;
    uint64 data_version;

    bool32 full_restart = res_is_full_restart(res_id);
    if (!full_restart) {
        CMS_LOG_INF("res is not full restart");
        for (;;) {
            if (cms_stat_get_res_data(res_type, RC_REFORM_TRIGGER_VERSION, (char *)&res_info->trigger_version,
                sizeof(uint64), &data_size, &data_version) != OG_SUCCESS) {
                cm_sleep(RETRY_SLEEP_TIME);
                continue;
            }
            break;
        }
        CMS_LOG_INF("cms get trigger_version = %lld", res_info->trigger_version);
        for (;;) {
            if (cms_stat_get_res_data(res_type, RC_CMS_REMOTE_CURRENT, (char *)&res_info->res_stat,
                sizeof(cms_res_status_list_t), &data_size, &data_version) != OG_SUCCESS) {
                cm_sleep(RETRY_SLEEP_TIME);
                continue;
            }
            break;
        }
    }
}

static status_t cms_res_register_conn(socket_t sock, cms_cli_msg_req_conn_t *req, uint32 res_id, cms_res_stat_t
    *res_stat, uint64 *version)
{
    bool32 is_changed;
    cm_thread_lock(&g_res_session[res_id].lock);
    if (cms_stat_is_local_powering_off()) {
        CMS_LOG_WAR("reject resource register, local node is powering off, res_id %u", res_id);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }
    res_stat->inst_id = req->inst_id;
    res_stat->hb_time = cm_now(); // cluster time
    res_stat->target_stat = CMS_RES_ONLINE;
    res_stat->last_check = res_stat->hb_time;
    cms_stat_set(res_stat, CMS_RES_ONLINE, &is_changed);
    res_stat->session_id = res_id;
    res_stat->work_stat = 0;
    errno_t err = strcpy_s(res_stat->res_type, sizeof(res_stat->res_type), req->res_type);
    if (err != EOK) {
        cm_thread_unlock(&g_res_session[res_id].lock);
        OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
        return OG_ERROR;
    }
    if (cms_sync_cur_res_stat(res_id, res_stat) != OG_SUCCESS) {
        CMS_LOG_ERR("cms sync cur res stat failed");
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }
    CMS_SYNC_POINT_GLOBAL_START(CMS_REG_ONLINE_BEFORE_INCVER_ABORT, NULL, 0);
    CMS_SYNC_POINT_GLOBAL_END;

    if (inc_stat_version() != OG_SUCCESS) {
        CMS_LOG_ERR("cms inc stat version failed");
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }

    *version = g_stat->head.stat_ver;
    g_res_session[res_id].uds_sock = sock;
    g_res_session[res_id].type = CMS_CLI_RES;
    cm_thread_unlock(&g_res_session[res_id].lock);
    return OG_SUCCESS;
}

status_t cms_res_connect(socket_t sock, cms_cli_msg_req_conn_t *req, cms_cli_msg_res_conn_t *res)
{
    uint32 res_id;
    cms_res_stat_t *res_stat;
    uint64 version = 0;
    
    CMS_LOG_INF("process resource connect, res_type %s, inst_id %u", req->res_type, req->inst_id);
    // find resource
    if (cms_get_res_id_by_type(req->res_type, &res_id) != OG_SUCCESS) {
        CMS_LOG_ERR("cms get res id failed, res_type %s", req->res_type);
        return OG_ERROR;
    }
    if (req->is_retry_conn) {
        CMS_LOG_INF("cli retry connect, res id %u, inst_id %u", res_id, req->inst_id);
        if (cms_stat_is_local_powering_off()) {
            CMS_LOG_WAR("reject resource retry connect, local node is powering off, res_id %u", res_id);
            return OG_ERROR;
        }
        res_stat = CMS_CUR_RES_STAT(res_id);
        cm_thread_lock(&g_res_session[res_id].lock);
        res_stat->hb_time = cm_now(); // cluster time
        res_stat->last_check = res_stat->hb_time;
        res_stat->session_id = res_id;
        g_res_session[res_id].uds_sock = sock;
        g_res_session[res_id].type = CMS_CLI_RES;
        version = g_stat->head.stat_ver;
        cm_thread_unlock(&g_res_session[res_id].lock);
    } else {
        // get trigger_version and cur res_stat before set CMS_RES_ONLINE
        cms_get_res_init_info(req->res_type, res_id, &res->res_init_info);
        res_stat = CMS_CUR_RES_STAT(res_id);

        CMS_SYNC_POINT_GLOBAL_START(CMS_RES_OFFLINE_TO_ONLINE_ABORT, NULL, 0);
        CMS_SYNC_POINT_GLOBAL_END;
        if (cms_res_register_conn(sock, req, res_id, res_stat, &version) != OG_SUCCESS) {
            CMS_LOG_ERR("cms resgister conn failed, res_id %u", res_id);
            return OG_ERROR;
        }
        cms_do_try_master();
        cms_stat_chg_notify_to_cms(res_id, version);
    }

    res->head.msg_size = sizeof(cms_cli_msg_res_conn_t);
    res->head.msg_type = CMS_CLI_MSG_RES_CONNECT;
    res->head.msg_version = CMS_MSG_VERSION;
    res->head.msg_seq = cm_now();
    res->head.src_msg_seq = req->head.msg_seq;
    res->session_id = res_stat->session_id;
    res->result = OG_SUCCESS;
    CMS_LOG_INF("resource connected and state changed, version %llu, res_type %s, session_id %llu, inst_id %llu,"
        "cur_stat %s, work_stat %d, pre_stat %s, target_stat %s", version, res_stat->res_type, res_stat->session_id,
        res_stat->inst_id, cms_stat_str(res_stat->cur_stat), (int32)res_stat->work_stat,
        cms_stat_str(res_stat->pre_stat), cms_stat_str(res_stat->target_stat));
    CMS_SYNC_POINT_GLOBAL_START(CMS_RES_CONN_SLEEP, NULL, 0);
    CMS_SYNC_POINT_GLOBAL_END;
    return OG_SUCCESS;
}

status_t cms_tool_connect(socket_t sock, cms_cli_msg_req_conn_t *req, cms_cli_msg_res_conn_t *res)
{
    cm_thread_lock(&g_session_lock);
    if (g_tool_session_count >= CMS_MAX_UDS_SESSION_COUNT) {
        CMS_LOG_ERR("tool session count exceed max count, cli session count %u", g_tool_session_count);
        cm_thread_unlock(&g_session_lock);
        return OG_ERROR;
    }

    for (int32 i = CMS_MAX_RESOURCE_COUNT; i < CMS_MAX_UDS_SESSION_COUNT; i++) {
        if (g_res_session[i].uds_sock == CMS_IO_INVALID_SOCKET) {
            g_res_session[i].uds_sock = sock;
            g_res_session[i].msg_seq = CMS_IO_INVALID_MSG_SEQ;
            g_res_session[i].type = CMS_CLI_TOOL;
            res->head.msg_size = sizeof(cms_cli_msg_res_conn_t);
            res->head.msg_type = CMS_CLI_MSG_RES_CONNECT;
            res->head.msg_version = CMS_MSG_VERSION;
            res->head.msg_seq = cm_now();
            res->head.src_msg_seq = req->head.msg_seq;
            res->session_id = i;
            res->master_id = (g_cms_inst->is_dbstor_cli_init == OG_FALSE ? OG_INVALID_ID64 : 0);
            res->result = OG_SUCCESS;
            g_tool_session_count++;
            cm_thread_unlock(&g_session_lock);
            return OG_SUCCESS;
        }
    }
    CMS_LOG_WAR("tool connect failed, can't get avaliable session, res_type %s, inst_id %u, session count %u",
        req->res_type, req->inst_id, g_tool_session_count);
    cm_thread_unlock(&g_session_lock);
    return OG_ERROR;
}

static void cms_stat_get_uds_lock(uint64 session_id, uint8 msg_type)
{
    if (cms_cli_is_tool(msg_type)) {
        cm_thread_lock(&g_session_lock);
    } else {
        cm_thread_lock(&g_res_session[session_id].uds_lock);
    }
    return;
}

static void cms_stat_get_uds_unlock(uint64 session_id, uint8 msg_type)
{
    if (cms_cli_is_tool(msg_type)) {
        cm_thread_unlock(&g_session_lock);
    } else {
        cm_thread_unlock(&g_res_session[session_id].uds_lock);
    }
    return;
}

status_t cms_stat_get_uds(uint64 session_id, socket_t *uds_sock, uint8 msg_type, uint64 src_msg_seq)
{
    if (session_id >= CMS_MAX_UDS_SESSION_COUNT) {
        return OG_ERROR;
    }

    cms_stat_get_uds_lock(session_id, msg_type);
    uint64 session_msg_seq = g_res_session[session_id].msg_seq;
    if (cms_cli_is_tool(msg_type)) {
        if (src_msg_seq != session_msg_seq) {
            CMS_LOG_WAR("invalid src msg_seq %llu, session msg seq is %llu", src_msg_seq, session_msg_seq);
            cms_stat_get_uds_unlock(session_id, msg_type);
            return OG_ERROR;
        }
    }
    if (g_res_session[session_id].uds_sock == CMS_IO_INVALID_SOCKET) {
        cms_stat_get_uds_unlock(session_id, msg_type);
        CMS_LOG_WAR("invalid session uds sock");
        return OG_ERROR;
    }

    *uds_sock = g_res_session[session_id].uds_sock;
    cms_stat_get_uds_unlock(session_id, msg_type);
    return OG_SUCCESS;
}

status_t cms_res_dis_conn(const char* res_type, uint32 inst_id)
{
    bool32 is_changed = OG_FALSE;
    uint32 res_id = -1;
    status_t ret = OG_SUCCESS;
    errno_t err = EOK;

    CMS_LOG_INF("begin res disconnect, res_type %s, inst_id %u", res_type, inst_id);
    ret = cms_get_res_id_by_type(res_type, &res_id);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("get res id by type failed, res type %s", res_type);
        return ret;
    }
    cms_res_stat_t* res_stat = CMS_CUR_RES_STAT(res_id);
    cm_thread_lock(&g_res_session[res_id].lock);
    res_stat->target_stat = CMS_RES_OFFLINE;
    cms_stat_set(res_stat, CMS_RES_OFFLINE, &is_changed);
    res_stat->inst_id = OG_INVALID_ID64;
    res_stat->session_id = OG_INVALID_ID64;
    res_stat->work_stat = 0;
    err = strcpy_s(res_stat->res_type, sizeof(res_stat->res_type), res_type);
    if (err != EOK) {
        CMS_LOG_ERR("strcpy_s failed, ret %d, errno %d[%s]", err, errno, strerror(errno));
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }
    
    ret = cms_sync_cur_res_stat(res_id, res_stat);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("sync curr res stat failed, ret %d, res id %u", ret, res_id);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }

    ret = inc_stat_version();
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("inc stat version failed, ret %d", ret);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }

    uint64 version = g_stat->head.stat_ver;
    cm_thread_unlock(&g_res_session[res_id].lock);
    cms_do_try_master();

    CMS_LOG_INF("res disconnect succ, state changed, version %lld, res_type %s, session_id %lld, inst_id %lld, "
        "cur_stat %s, work_stat %d, pre_stat %s, target_stat %s", version, res_stat->res_type, res_stat->session_id,
        res_stat->inst_id, cms_stat_str(res_stat->cur_stat), (int32)res_stat->work_stat,
        cms_stat_str(res_stat->pre_stat), cms_stat_str(res_stat->target_stat));

    cms_stat_chg_notify_to_cms(res_id, version);
    return OG_SUCCESS;
}

status_t cms_res_set_workstat(const char* res_type, uint32 inst_id, uint8 work_stat)
{
    bool32 is_changed;
    uint32 res_id;
    // find resource
    OG_RETURN_IFERR(cms_get_res_id_by_type(res_type, &res_id));

    cms_res_stat_t* res_stat = CMS_CUR_RES_STAT(res_id);
    cm_thread_lock(&g_res_session[res_id].lock);
    if (cms_stat_is_local_powering_off()) {
        CMS_LOG_WAR("reject set work stat, local node is powering off, res_id %u", res_id);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }
    res_stat->last_stat_change = cm_now(); // cluster time
    res_stat->work_stat = work_stat;
    res_stat->hb_time = cm_now(); // cluster time
    cms_stat_set(res_stat, CMS_RES_ONLINE, &is_changed);
    if (cms_sync_cur_res_stat(res_id, res_stat) != OG_SUCCESS) {
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }
    if (work_stat == 1) {
        CMS_SYNC_POINT_GLOBAL_START(CMS_SET_JOINED_BEFORE_INCVER_ABORT, NULL, 0);
        CMS_SYNC_POINT_GLOBAL_END;
    }

    if (inc_stat_version() != OG_SUCCESS) {
        CMS_LOG_ERR("cms inc stat version fialed, g_stat->head.stat_ver = %llu", g_stat->head.stat_ver);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }

    uint64 version = g_stat->head.stat_ver;
    cm_thread_unlock(&g_res_session[res_id].lock);

    CMS_LOG_INF("resource setworkstat, state changed, version=%lld, session_id=%lld, inst_id=%lld, "
        "cur_stat=%s, work_stat=%d, pre_stat=%s, target_stat=%s", version, res_stat->session_id,
        res_stat->inst_id, cms_stat_str(res_stat->cur_stat), (int32)res_stat->work_stat,
        cms_stat_str(res_stat->pre_stat), cms_stat_str(res_stat->target_stat));

    cms_stat_chg_notify_to_cms(res_id, version);
    cms_do_try_master();
    return OG_SUCCESS;
}

status_t cms_stat_chg_notify_to_cms(uint32 res_id, uint64 version)
{
#ifdef DB_DEBUG_VERSION
    cms_version_t fake_local_version = { 1, 0, 0, 1 };
    cms_version_t cluster_version;
    cms_get_gcc_ver(&cluster_version.main_ver, &cluster_version.major_ver,
        &cluster_version.revision, &cluster_version.inner);
    CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20, "The cluster version is %d.%d.%d.%d",
        cluster_version.main_ver, cluster_version.major_ver, cluster_version.revision, cluster_version.inner);
    if (cms_cur_version_is_higher_or_equal(cluster_version, fake_local_version)) {
        cms_msg_req_stat_chg_new_t stat_chg_new;
        MEMS_RETURN_IFERR(memset_s(&stat_chg_new, sizeof(stat_chg_new), 0, sizeof(cms_msg_req_stat_chg_new_t)));
        stat_chg_new.head.dest_node = g_cms_param->node_id;
        stat_chg_new.head.src_node = -1;
        stat_chg_new.head.msg_size = sizeof(cms_msg_req_stat_chg_new_t);
        stat_chg_new.head.msg_type = CMS_MSG_REQ_STAT_CHG_NEW;
        stat_chg_new.head.msg_version = CMS_MSG_VERSION;
        stat_chg_new.head.src_msg_seq = 0;
        stat_chg_new.head.msg_seq = cm_now();
        stat_chg_new.res_id = res_id;
        stat_chg_new.version = version;
        stat_chg_new.fake_flag = 1;
        CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20, "cms is trying to send the CMS_MSG_REQ_STAT_CHG_NEW");
        cms_broadcast_srv_msg(&stat_chg_new.head);
        CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20, "cms broad cast srv msg stat change, res id %u, version %llu",
            res_id, version);
        return OG_SUCCESS;
    }
#endif
    cms_msg_req_stat_chg_t stat_chg;
    MEMS_RETURN_IFERR(memset_s(&stat_chg, sizeof(stat_chg), 0, sizeof(cms_msg_req_stat_chg_t)));
    stat_chg.head.dest_node = g_cms_param->node_id;
    stat_chg.head.src_node = -1;
    stat_chg.head.msg_size = sizeof(cms_msg_req_stat_chg_t);
    stat_chg.head.msg_type = CMS_MSG_REQ_STAT_CHG;
    stat_chg.head.msg_version = CMS_MSG_VERSION;
    stat_chg.head.src_msg_seq = 0;
    stat_chg.head.msg_seq = cm_now();
    stat_chg.res_id = res_id;
    stat_chg.version = version;
    cms_broadcast_srv_msg(&stat_chg.head);
    CMS_LOG_INF_LIMIT(LOG_PRINT_INTERVAL_SECOND_20, "cms broad cast srv msg stat change, res id %u, version %llu",
        res_id, version);
    return OG_SUCCESS;
}

status_t cms_get_stat_version_ex(uint64 version, cms_res_status_list_t* stat)
{
    status_t ret;

    ret = cms_lock_stat(DISK_LOCK_READ);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("lock stat failed");
        return ret;
    }

    ret = stat_read(CMS_STAT_HEAD_POS, (char*)(&g_stat->head), sizeof(cms_cluster_stat_head_t));
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("stat read failed");
        (void)cms_unlock_stat(DISK_LOCK_READ);
        return OG_ERROR;
    }
    stat->version = g_stat->head.stat_ver;
    (void)cms_unlock_stat(DISK_LOCK_READ);

    return OG_SUCCESS;
}

status_t cms_get_cluster_stat(uint32 res_id, uint64 version, cms_res_status_list_t* stat_list)
{
    status_t ret = OG_SUCCESS;
    uint8 master_node_id = -1;
    CMS_LOG_DEBUG_INF("begin get cluster stat, res id %u, version %llu", res_id, version);
    if (cms_res_is_invalid(res_id)) {
        CMS_LOG_ERR("invalid resource, res_id %u", res_id);
        return OG_ERROR;
    }

    ret = cms_get_res_master(res_id, &master_node_id);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("get res master failed, ret %d, res_id %u", ret, res_id);
        return ret;
    }
    stat_list->master_inst_id = master_node_id;

    ret = cms_get_stat_version_ex(version, stat_list);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("get cluster stat version failed, ret %d, res_id %u, version %llu", ret, res_id, version);
        return ret;
    }

    ret = cms_get_cluster_res_list(res_id, stat_list, OG_FALSE);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("get cluster stat failed, ret %d, res_id %u", ret, res_id);
        return ret;
    }

    CMS_LOG_DEBUG_INF("get cluster stat succ, res id %u, stat version %llu, reformer %u", res_id, stat_list->version,
        stat_list->master_inst_id);
    return OG_SUCCESS;
}

status_t cms_get_cluster_stat_bytype(const char* res_type, uint64 version, cms_res_status_list_t* stat_list)
{
    status_t ret = OG_SUCCESS;
    uint32 res_id = -1;
    CMS_LOG_DEBUG_INF("begin get cluster stat by type, version %llu", version);
    ret = cms_get_res_id_by_type(res_type, &res_id);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("get res id by type failed,not found ret %d.", ret);
        return OG_ERROR;
    }

    ret = cms_get_cluster_stat(res_id, version, stat_list);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("get cluster stat failed, res id %u, version %llu", res_id, version);
        return ret;
    }

    CMS_LOG_DEBUG_INF("get cluster stat by type succ, stat version %llu, reformer %u",
        stat_list->version, stat_list->master_inst_id);
    return OG_SUCCESS;
}

static status_t cms_stat_set_res_data_inner(uint32 res_id, uint32 slot_id, char* data,
    uint32 data_size, uint64 old_version)
{
    if (slot_id >= CMS_MAX_RES_SLOT_COUNT) {
        CMS_LOG_ERR("invalid slot id, slot_id=%u", slot_id);
        return OG_ERROR;
    }

    cms_local_ctx_t* ogx;
    OG_RETURN_IFERR(cms_get_local_ctx(&ogx));

    uint64 offset = CMS_RES_DATA_GCC_OFFSET(res_id, slot_id);
    uint32 write_size = data_size + OFFSET_OF(cms_res_data_t, data);
    uint32 align_size = CM_ALIGN_512(write_size);
    cms_res_data_t *res_data = (cms_res_data_t*)cm_malloc_align(CMS_BLOCK_SIZE, align_size);
    if (res_data == NULL) {
        CMS_LOG_ERR("cm_malloc_align failed, alloc_size=%u", align_size);
        return OG_ERROR;
    }
    errno_t err = memset_s(res_data, align_size, 0, align_size);
    if (err != EOK) {
        CM_FREE_PTR(res_data);
        return OG_ERROR;
    }

    if (res_data_read(ogx, offset, (char *)res_data, CMS_BLOCK_SIZE) != OG_SUCCESS) {
        CM_FREE_PTR(res_data);
        return OG_ERROR;
    }

    if (res_data->magic == CMS_RES_DATA_MAGIC) {
        if (old_version != OG_INVALID_ID64 && res_data->version != old_version) {
            CMS_LOG_ERR("set resource data failed, version mismatch, data version=%lld, expect version=%lld",
                        res_data->version, old_version);
            CM_FREE_PTR(res_data);
            return OG_ERROR;
        }
        res_data->version++;
    } else {
        res_data->magic = CMS_RES_DATA_MAGIC;
        res_data->version = 1;
    }

    res_data->data_size = data_size;
    errno_t ret = memcpy_s(res_data->data, sizeof(res_data->data) - OFFSET_OF(cms_res_data_t, data), data, data_size);
    if (ret != EOK) {
        CM_FREE_PTR(res_data);
        return OG_ERROR;
    }

    if (res_data_write(ogx, offset, (char *)res_data, align_size) != OG_SUCCESS) {
        CM_FREE_PTR(res_data);
        return OG_ERROR;
    }

    CM_FREE_PTR(res_data);

    return OG_SUCCESS;
}

status_t cms_stat_set_res_data(const char* res_type, uint32 slot_id, char* data, uint32 data_size, uint64 old_version)
{
    uint32 res_id;
    if (slot_id >= CMS_MAX_RES_SLOT_COUNT) {
        CMS_LOG_ERR("invalid slot_id:%u", slot_id);
        return OG_ERROR;
    }
    OG_RETURN_IFERR(cms_get_res_id_by_type(res_type, &res_id));

    if (cms_disk_lock(&g_cms_inst->res_data_lock[res_id][slot_id], STAT_LOCK_WAIT_TIMEOUT, DISK_LOCK_WRITE) !=
        OG_SUCCESS) {
        CMS_LOG_ERR("cms_disk_lock timeout");
        return OG_ERROR;
    }

    if (data_size > CMS_MAX_RES_DATA_SIZE) {
        CMS_LOG_ERR("invalid data size, data size = %u", data_size);
        cms_disk_unlock(&g_cms_inst->res_data_lock[res_id][slot_id], DISK_LOCK_WRITE);
        return OG_ERROR;
    }

    if (cms_stat_set_res_data_inner(res_id, slot_id, data, data_size, old_version) != OG_SUCCESS) {
        cms_disk_unlock(&g_cms_inst->res_data_lock[res_id][slot_id], DISK_LOCK_WRITE);
        return OG_ERROR;
    }

    cms_disk_unlock(&g_cms_inst->res_data_lock[res_id][slot_id], DISK_LOCK_WRITE);

    CMS_LOG_DEBUG_INF("resource set data succeed, notify to all instances, slot=%u, old_version=%lld",
        slot_id, old_version);
    cms_stat_chg_notify_to_cms(res_id, 0);

    return OG_SUCCESS;
}

static status_t cms_stat_get_res_data_inner(uint32 res_id, uint32 slot_id, char* data, uint32 max_size,
    uint32* data_size, uint64* data_version)
{
    if (slot_id >= CMS_MAX_RES_SLOT_COUNT) {
        CMS_LOG_ERR("invalid slot_id:%u", slot_id);
        return OG_ERROR;
    }

    uint32 size = CM_ALIGN_512(sizeof(cms_res_data_t));
    cms_res_data_t *res_data = (cms_res_data_t*)cm_malloc_align(CMS_BLOCK_SIZE, size);
    if (res_data == NULL) {
        CMS_LOG_ERR("cm_malloc_align failed, alloc_size=%u", size);
        return OG_ERROR;
    }

    cms_local_ctx_t* ogx;
    if (cms_get_local_ctx(&ogx) != OG_SUCCESS) {
        CM_FREE_PTR(res_data);
        return OG_ERROR;
    }

    uint64 offset = CMS_RES_DATA_GCC_OFFSET(res_id, slot_id);
    if (res_data_read(ogx, offset, (char *)res_data, CMS_BLOCK_SIZE) != OG_SUCCESS) {
        CM_FREE_PTR(res_data);
        return OG_ERROR;
    }

    if (res_data->magic != CMS_RES_DATA_MAGIC) {
        CMS_LOG_ERR("resource data not exists, res_id=%u, slot_id=%u", res_id, slot_id);
        CM_FREE_PTR(res_data);
        return OG_ERROR;
    }

    uint32 total_size = res_data->data_size + OFFSET_OF(cms_res_data_t, data);
    total_size = CM_ALIGN_512(total_size);
    if (total_size > CMS_BLOCK_SIZE) {
        if (res_data_read(ogx, offset + CMS_BLOCK_SIZE, (char *)res_data + CMS_BLOCK_SIZE,
                          total_size - CMS_BLOCK_SIZE) != OG_SUCCESS) {
            CM_FREE_PTR(res_data);
            return OG_ERROR;
        }
    }

    *data_size = res_data->data_size;
    *data_version = res_data->version;
    errno_t ret = memcpy_s(data, max_size, res_data->data, res_data->data_size);
    CM_FREE_PTR(res_data);
    MEMS_RETURN_IFERR(ret);

    return OG_SUCCESS;
}

status_t cms_stat_get_res_data(const char* res_type, uint32 slot_id, char* data, uint32 max_size,
    uint32* data_size, uint64* data_version)
{
    uint32 res_id;
    if (slot_id >= CMS_MAX_RES_SLOT_COUNT) {
        CMS_LOG_ERR("invalid slot_id:%u", slot_id);
        return OG_ERROR;
    }
    OG_RETURN_IFERR(cms_get_res_id_by_type(res_type, &res_id));

    if (cms_disk_lock(&g_cms_inst->res_data_lock[res_id][slot_id], STAT_LOCK_WAIT_TIMEOUT,
        DISK_LOCK_READ) != OG_SUCCESS) {
        CMS_LOG_ERR("cms_disk_lock timeout");

        return OG_ERROR;
    }

    if (cms_stat_get_res_data_inner(res_id, slot_id, data, max_size, data_size, data_version) != OG_SUCCESS) {
        cms_disk_unlock(&g_cms_inst->res_data_lock[res_id][slot_id], DISK_LOCK_READ);
        return OG_ERROR;
    }

    cms_disk_unlock(&g_cms_inst->res_data_lock[res_id][slot_id], DISK_LOCK_READ);

    return OG_SUCCESS;
}

static status_t cms_elect_res_reformer_continue(uint32 res_id, uint8 reformer, uint8* new_reformer)
{
    cms_res_stat_t res_stat;
    *new_reformer = OG_INVALID_ID8;
    for (uint32 node_id = 0; node_id < CMS_MAX_NODE_COUNT; node_id++) {
        if (cms_node_is_invalid(node_id)) {
            continue;
        }

        if (get_res_stat(node_id, res_id, &res_stat) != OG_SUCCESS) {
            continue;
        }

        // resource is online and joined
        if (res_stat.cur_stat == CMS_RES_ONLINE && res_stat.work_stat == 1) {
            *new_reformer = node_id;
            CMS_LOG_INF("resource's reformer elect, res_id=%u, new reformer=%u", res_id, *new_reformer);
            break;
        }

        // resource is online and joining
        if (res_stat.cur_stat == CMS_RES_ONLINE && res_stat.work_stat == 0) {
            if (*new_reformer == OG_INVALID_ID8) {
                *new_reformer = node_id;
                CMS_LOG_INF("resource's tmp reformer elect, res_id=%u, new reformer=%u", res_id, *new_reformer);
            }
        }
    }
    if (*new_reformer != OG_INVALID_ID8) {
        CMS_LOG_INF("resource's reformer elect success, res_id=%u, new reformer=%u", res_id, (uint32)(*new_reformer));
    }
    return OG_SUCCESS;
}

static status_t cms_elect_res_reformer(uint32 res_id, uint8 reformer, uint8* new_reformer)
{
    cms_res_stat_t res_stat;
    bool32 do_elect = OG_FALSE;

    if (reformer == OG_INVALID_ID8) {
        do_elect = OG_TRUE;
        CMS_LOG_DEBUG_INF("resource's reformer not exist, do elect, res_id=%u, reformer=%u", res_id, reformer);
    } else if (cms_node_is_invalid(reformer)) {
        do_elect = OG_TRUE;
        CMS_LOG_DEBUG_INF("resource's reformer is invalid, do elect, res_id=%u, reformer=%u", res_id, reformer);
    } else {
        if (get_res_stat(reformer, res_id, &res_stat) != OG_SUCCESS) {
            CMS_LOG_ERR("get resource's reformer stat failed, res_id=%u, reformer=%u", res_id, reformer);
            return OG_ERROR;
        }

        if (res_stat.cur_stat != CMS_RES_ONLINE) {
            CMS_LOG_INF("stat of resource's reformer is not online, do elect, res_id=%u, reformer=%u",
                res_id, reformer);
            do_elect = OG_TRUE;
        }
    }

    if (!do_elect) {
        return OG_SUCCESS;
    }

    if (cms_elect_res_reformer_continue(res_id, reformer, new_reformer) != OG_SUCCESS) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t cms_record_io_stat_reset(void)
{
    status_t ret = OG_SUCCESS;
    cms_io_record_wait_t *event_wait;
    for (uint32 i = 0; i < CMS_IO_COUNT; i++) {
        event_wait = &g_cms_io_record_event_wait[i];
        ret = memset_s(&(event_wait->detail), sizeof(cms_io_record_detail_t), 0, sizeof(cms_io_record_detail_t));
        if (SECUREC_UNLIKELY(ret != EOK)) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, ret);
            return OG_ERROR;
        }
        if (ret != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[io record] init io record failed, event %u", i);
            return ret;
        }
        event_wait->detail.min_time = OG_INVALID_ID64;
    }
    return ret;
}

void cms_record_io_stat_begin(cms_io_record_event_t event, timeval_t *tv_begin)
{   
    atomic_t *start = &(g_cms_io_record_event_wait[event].detail.start);
    (void)cm_gettimeofday(tv_begin);
    cm_atomic_inc(start);
}

void cms_record_io_stat_end(cms_io_record_event_t event, timeval_t *tv_begin, status_t stat)
{
    cms_io_record_detail_t *detail = &(g_cms_io_record_event_wait[event].detail);
    if (cm_atomic_get(&(detail->start)) == 0) {
        return;
    }

    timeval_t tv_end;
    (void)cm_gettimeofday(&tv_end);
    uint64 cost_time = TIMEVAL_DIFF_US(tv_begin, &tv_end);

    cm_atomic_add(&(detail->total_time), cost_time);
    if (detail->max_time < cost_time) {
        cm_atomic_set(&(detail->max_time), cost_time);
    }
    if (detail->min_time > cost_time) {
        cm_atomic_set(&(detail->min_time), cost_time);
    }
    if (stat == OG_SUCCESS) {
        cm_atomic_add(&(detail->total_good_time), cost_time);
        cm_atomic_inc(&(detail->back_good));
    } else {
        cm_atomic_add(&(detail->total_bad_time), cost_time);
        cm_atomic_inc(&(detail->back_bad));
    }
}

status_t cms_try_be_master(void)
{
    cms_res_reformer_t reformers;
    timeval_t tv_begin;

    if (cms_stat_is_local_powering_off()) {
        CMS_LOG_WAR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
            "skip try be master, local node is powering off");
        return OG_SUCCESS;
    }
    cms_record_io_stat_begin(CMS_IO_RECORD_TRY_BE_MASTER, &tv_begin);
    OG_RETURN_IFERR(cms_disk_lock_get_data(&g_cms_inst->master_lock, (char *)&reformers, sizeof(cms_res_reformer_t)));

    for (uint32 res_id = 0; res_id < CMS_MAX_RESOURCE_COUNT; res_id++) {
        if (cms_res_is_invalid(res_id)) {
            continue;
        }
        cms_res_t res;
        if (cms_get_res_by_id(res_id, &res) != OG_SUCCESS) {
            CMS_LOG_ERR("get reformer res failed, res_id=%u", res_id);
            continue;
        }

        if (cms_res_is_no_fence_res(&res)) {
            continue;
        }

        if (reformers.magic == CMS_REFORMER_MAGIC) {
            (void)cms_elect_res_reformer(res_id, reformers.reformer[res_id], &reformers.reformer[res_id]);
            CMS_LOG_DEBUG_INF("get reformer %u, res_id %u", reformers.reformer[res_id], res_id);
        } else {
            (void)cms_elect_res_reformer(res_id, OG_INVALID_ID8, &reformers.reformer[res_id]);
            CMS_LOG_DEBUG_INF("get reformer OG_INVALID_ID8, res_id %u", res_id);
        }
    }

    reformers.magic = CMS_REFORMER_MAGIC;

    OG_RETURN_IFERR(cms_disk_lock_set_data(&g_cms_inst->master_lock, (char *)&reformers, sizeof(cms_res_reformer_t)));

    uint64 inst_id = OG_INVALID_ID64;
    if (cms_disk_lock_get_inst(&g_cms_inst->master_lock, &inst_id) != OG_SUCCESS) {
        CMS_LOG_WAR("cms get server master failed");
    }
    if (cms_disk_try_lock(&g_cms_inst->master_lock, DISK_LOCK_WRITE) == OG_SUCCESS &&
        (inst_id != g_cms_param->node_id)) {
        CMS_LOG_INF("cms master changed, old master %llu, new master %u", inst_id, g_cms_param->node_id);
    }
    cms_record_io_stat_end(CMS_IO_RECORD_TRY_BE_MASTER, &tv_begin, OG_SUCCESS);
    return OG_SUCCESS;
}

static status_t cms_get_master_id_with_dbs(cms_disk_lock_t* master_lock)
{
    uint64 inst_id = OG_INVALID_ID64;
    if (cms_uds_cli_get_server_master_id(&inst_id) != OG_SUCCESS) {
        CMS_LOG_INF("check master status: srv not exist.");
        master_lock->inst_id = -1;
    } else {
        master_lock->inst_id = (int64)inst_id;
    }
    master_lock->type = CMS_DEV_TYPE_DBS;
    return  OG_SUCCESS;
}

status_t cms_check_master_lock_status(cms_disk_lock_t* master_lock)
{
    if (g_cms_param->gcc_type == CMS_DEV_TYPE_DBS) {
        return cms_get_master_id_with_dbs(master_lock);
    }
    OG_RETURN_IFERR(cms_disk_lock_init(g_cms_param->gcc_type, g_cms_param->gcc_home, "", CMS_MASTER_LOCK_POS,
        CMS_RLOCK_MASTER_LOCK_START, CMS_RLOCK_MASTER_LOCK_LEN, g_cms_param->node_id, master_lock, NULL, 0, OG_FALSE));
    uint64 inst_id = OG_INVALID_ID64;
    if (cms_disk_lock_get_inst(master_lock, &inst_id) != OG_SUCCESS) {
        CMS_LOG_ERR("cms get server master failed");
        return OG_ERROR;
    }
    if (inst_id == OG_INVALID_ID64) {
        master_lock->inst_id = -1;
    } else {
        master_lock->inst_id = (int64)inst_id;
    }
    return OG_SUCCESS;
}

status_t cms_get_master_node(uint16* node_id)
{
    uint64 inst_id = OG_INVALID_ID64;
    OG_RETURN_IFERR(cms_disk_lock_get_inst(&g_cms_inst->master_lock, &inst_id));
    if (inst_id == OG_INVALID_ID64) {
        *node_id = OG_INVALID_ID16;
    } else {
        *node_id = (uint16)inst_id;
    }
    return OG_SUCCESS;
}

status_t cms_get_res_master(uint32 res_id, uint8* node_id)
{
    cms_res_t res;
    if (cms_get_res_by_id(res_id, &res) == OG_SUCCESS && cms_res_is_rbps_res(&res)) {
        *node_id = OG_INVALID_ID8;
        return OG_SUCCESS;
    }

    cms_res_reformer_t reformers;
    OG_RETURN_IFERR(cms_disk_lock_get_data(&g_cms_inst->master_lock, (char *)&reformers, sizeof(cms_res_reformer_t)));
    if (reformers.magic == CMS_REFORMER_MAGIC) {
        *node_id = reformers.reformer[res_id];
    }
    if (g_cms_param->gcc_type != CMS_DEV_TYPE_LUN && g_cms_param->gcc_type != CMS_DEV_TYPE_SD) {
        return OG_SUCCESS;
    }
    if (cms_get_res_by_id(res_id, &res) != OG_SUCCESS) {
        CMS_LOG_ERR("get reformer res failed, res_id=%u", res_id);
        return OG_ERROR;
    }

    if (cm_strcmpi(res.type, CMS_RES_TYPE_DSS) != 0) {
        return OG_SUCCESS;
    }
    
    return cms_get_dss_current_reformer(node_id);
}

status_t cms_is_master(bool32* is_master)
{
    uint16 node_id;
    if (cms_get_master_node(&node_id) != OG_SUCCESS) {
        CMS_LOG_ERR("cms get master node failed");
        return OG_ERROR;
    }
    if (node_id >= CMS_MAX_NODE_COUNT) {
        CMS_LOG_ERR("cms get master node failed, master node %d", node_id);
        return OG_ERROR;
    }

    *is_master = (node_id == g_cms_param->node_id);

    return OG_SUCCESS;
}

status_t cms_get_res_session(cms_res_session_t* sessions, uint32 size)
{
    errno_t ret = memcpy_s(sessions, size, g_res_session, sizeof(g_res_session));
    MEMS_RETURN_IFERR(ret);
    return OG_SUCCESS;
}

void cms_record_io_aync_hb_gap_end(biqueue_node_t *node_hb_aync, status_t stat)
{
    if (node_hb_aync != NULL) {
        cm_atomic_inc(&(g_cms_io_record_event_wait[CMS_IO_RECORD_HB_AYNC_TIME_GAP].detail.start));
        cms_hb_aync_start_t *hb_write_aync = (cms_hb_aync_start_t *)cms_que_node_data(node_hb_aync);
        cms_record_io_stat_end(CMS_IO_RECORD_HB_AYNC_TIME_GAP, &(hb_write_aync->hb_time_aync_start), stat);
        cms_que_free_node(node_hb_aync);
    }
}

status_t cms_aync_update_res_hb(cms_res_stat_t *res_stat_disk, uint32 res_id)
{
    cms_res_stat_t *res_stat = CMS_CUR_RES_STAT(res_id);
    biqueue_node_t *node_hb_aync = cms_deque(&g_hb_aync_gap_que);
    cm_thread_lock(&g_res_session[res_id].lock);
    if (cms_stat_is_local_powering_off()) {
        cm_thread_unlock(&g_res_session[res_id].lock);
        cms_record_io_aync_hb_gap_end(node_hb_aync, OG_SUCCESS);
        return OG_SUCCESS;
    }

    cms_disk_lock_t *res_stat_lock = cms_get_res_stat_lock(g_cms_param->node_id, res_id);
    if (res_stat_lock == NULL) {
        CMS_LOG_ERR("get res stat lock failed, node_id = %u, res_id = %u.", g_cms_param->node_id, res_id);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }
    if (cms_disk_lock(res_stat_lock, DISK_LOCK_WAIT_TIMEOUT, DISK_LOCK_WRITE) != OG_SUCCESS) {
        CMS_LOG_ERR("cms_disk_lock timeout, node_id = %u, res_id = %u.", g_cms_param->node_id, res_id);
        cm_thread_unlock(&g_res_session[res_id].lock);
        return OG_ERROR;
    }
    if (stat_read(CMS_CUR_RES_STAT_POS(res_id), (char *)res_stat_disk, sizeof(cms_res_stat_t)) != OG_SUCCESS) {
        CMS_LOG_ERR("read state fail, node_id=%u, res_id=%u", g_cms_param->node_id, res_id);
        cms_disk_unlock(res_stat_lock, DISK_LOCK_WRITE);
        cm_thread_unlock(&g_res_session[res_id].lock);
        cms_record_io_aync_hb_gap_end(node_hb_aync, OG_ERROR);
        return OG_ERROR;
    }
    res_stat_disk->hb_time = res_stat->hb_time;
    res_stat_disk->last_check = res_stat->last_check;
    res_stat_disk->vip_addr_stat = res_stat->vip_addr_stat;
    res_stat_disk->vip_obs_time = res_stat->vip_obs_time;
    /* Heartbeat write also persists the latest float-IP NIC healthy time and address observation. */
    CMS_LOG_DEBUG_INF("[CMS] cms aync update res hb, stat_ver=%llu, node_id=%u, "
                        "res_id=%u, magic=%llu, session_id=%llu, inst_id=%llu, res_type=%s, cur_stat=%d, "
                        "pre_stat=%d, target_stat=%d, work_stat=%u, hb_time=%lld, last_check=%lld, "
                        "last_stat_change=%lld, restart_count=%d, restart_time=%lld, checking=%d.",
                        g_stat->head.stat_ver, g_cms_param->node_id, res_id, res_stat_disk->magic, res_stat_disk->session_id,
                        res_stat_disk->inst_id, res_stat_disk->res_type, res_stat_disk->cur_stat,
                        res_stat_disk->pre_stat, res_stat_disk->target_stat, res_stat_disk->work_stat,
                        res_stat_disk->hb_time, res_stat_disk->last_check, res_stat_disk->last_stat_change,
                        res_stat_disk->restart_count, res_stat_disk->restart_time, res_stat_disk->checking);
    if (stat_write(CMS_CUR_RES_STAT_POS(res_id), (char *)res_stat_disk, sizeof(cms_res_stat_t)) != OG_SUCCESS) {
        CMS_LOG_ERR("aync_write res failed, res_id=%u", res_id);
        cms_disk_unlock(res_stat_lock, DISK_LOCK_WRITE);
        cm_thread_unlock(&g_res_session[res_id].lock);
        cms_record_io_aync_hb_gap_end(node_hb_aync, OG_ERROR);
        return OG_ERROR;
    }
    cms_disk_unlock(res_stat_lock, DISK_LOCK_WRITE);
    
    cm_thread_unlock(&g_res_session[res_id].lock);
    cms_record_io_aync_hb_gap_end(node_hb_aync, OG_SUCCESS);
    return OG_SUCCESS;
}

void cms_stat_aync_write_entry(thread_t * thread)
{
    cms_res_stat_t *res_stat_disk = (cms_res_stat_t *)thread->argument;
    uint64 last_check = cm_now();

    while (!thread->closed) {
        biqueue_node_t *node = cms_deque(&g_cms_inst->aync_write_que);
        if (node == NULL) {
            continue;
        }

        uint64 now_time = cm_now();
        uint64 hb_aync_update_internal = cm_now() - last_check;
        if (hb_aync_update_internal > CMS_HB_AYNC_UPDATE_INTERNAL * MICROSECS_PER_MILLISEC) {
            CMS_LOG_WAR("cms update hb internal elapsed %llu(ms)", (hb_aync_update_internal / MICROSECS_PER_MILLISEC));
        }
        last_check = now_time;

        cms_packet_aync_write_t *aync_wr = (cms_packet_aync_write_t *)cms_que_node_data(node);
        uint32 res_id = aync_wr->res_id;
        if (cms_aync_update_res_hb(res_stat_disk, res_id) != OG_SUCCESS) {
            CMS_LOG_ERR("cms update res hb failed, res_id %u", res_id);
        }
        cms_que_free_node(node);
    }
    CM_FREE_PTR(res_stat_disk);
}

status_t cms_stat_read_from_disk(uint32 node_id, uint32 res_id, cms_res_stat_t **resRef)
{
    cms_res_stat_t *stat = CMS_RES_STAT(node_id, res_id);
    if (stat_read(CMS_RES_STAT_POS(node_id, res_id), (char*)(stat), sizeof(cms_res_stat_t)) != OG_SUCCESS) {
        CMS_LOG_ERR("read state fail, node_id=%u, res_id=%u", node_id, res_id);
        return OG_ERROR;
    }
    CMS_LOG_INF("[CMS] cms_stat_read_from_disk read res stat succ, node_id, stat_ver=%llu, node_id=%u, "
                        "res_id=%u, magic=%llu, session_id=%llu, inst_id=%llu, res_type=%s, cur_stat=%d, "
                        "pre_stat=%d, target_stat=%d, work_stat=%u, hb_time=%lld, last_check=%lld, "
                        "last_stat_change=%lld, restart_count=%d, restart_time=%lld, checking=%d.",
                        g_stat->head.stat_ver, node_id, res_id, stat->magic, stat->session_id,
                        stat->inst_id, stat->res_type, stat->cur_stat,
                        stat->pre_stat, stat->target_stat, stat->work_stat,
                        stat->hb_time, stat->last_check, stat->last_stat_change,
                        stat->restart_count, stat->restart_time, stat->checking);
    *resRef = stat;
    return OG_SUCCESS;
}

status_t cms_stat_write_to_disk(uint32 node_id, uint32 res_id, cms_res_stat_t *stat)
{
    CMS_LOG_DEBUG_INF("[CMS] cms stat write to disk, stat_ver=%llu, node_id=%u, "
                        "res_id=%u, magic=%llu, session_id=%llu, inst_id=%llu, res_type=%s, cur_stat=%d, "
                        "pre_stat=%d, target_stat=%d, work_stat=%u, hb_time=%lld, last_check=%lld, "
                        "last_stat_change=%lld, restart_count=%d, restart_time=%lld, checking=%d.",
                        g_stat->head.stat_ver, node_id, res_id, stat->magic, stat->session_id,
                        stat->inst_id, stat->res_type, stat->cur_stat,
                        stat->pre_stat, stat->target_stat, stat->work_stat,
                        stat->hb_time, stat->last_check, stat->last_stat_change,
                        stat->restart_count, stat->restart_time, stat->checking);

    if (stat_write(CMS_RES_STAT_POS(node_id, res_id), (char*)(stat), sizeof(cms_res_stat_t)) != OG_SUCCESS) {
        CMS_LOG_ERR("write state fail, node_id=%u, res_id=%u", node_id, res_id);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t cms_update_disk_hb(void)
{
    cms_node_stat_t* node_stat = CMS_CUR_NODE_STAT;
    node_stat->status = ONLINE;
    node_stat->disk_hb = cm_now(); // cluster time

    if (stat_write(CMS_NODE_STAT_POS(g_cms_param->node_id), (char *)node_stat, sizeof(cms_node_stat_t)) != OG_SUCCESS) {
        CMS_LOG_ERR("update cms disk hb failed, node_id=%u", g_cms_param->node_id);
        return OG_ERROR;
    }
    if (node_stat->vote_info_status == CMS_INITING_VOTE_INFO) {
        cms_disk_unlock(&g_cms_inst->vote_info_lock, DISK_LOCK_WRITE);
        node_stat->vote_info_status = CMS_INIT_VOTE_INFO_DONE;
    }
    return OG_SUCCESS;
}

status_t cms_server_stat(uint32 node_id, bool32* cms_online)
{
    /* -1 unknown, 0 offline, 1 online. Log only on transition to avoid VIP/SCAN
     * arb hot-path flooding cms_srv.rlog (issue #537). */
    static int8 last_online[CMS_MAX_NODE_COUNT];
    static bool32 last_online_inited = OG_FALSE;
    cms_node_stat_t *node_stat;
    char disk_hb[32];
    char now_str[32];
    bool32 online;
    int8 cur;
    uint32 i;

    if (!last_online_inited) {
        for (i = 0; i < CMS_MAX_NODE_COUNT; i++) {
            last_online[i] = -1;
        }
        last_online_inited = OG_TRUE;
    }

    node_stat = CMS_NODE_STAT(node_id);
    OG_RETURN_IFERR(cms_get_node_stat(node_id, (char *)node_stat));

    uint64_t now_time = cm_now();
    cms_date2str(node_stat->disk_hb, disk_hb, sizeof(disk_hb));
    cms_date2str(now_time, now_str, sizeof(now_str));
    online = (node_stat->disk_hb + g_cms_param->detect_disk_timeout * CMS_SECOND_TRANS_MICROSECOND > cm_now()) ?
        OG_TRUE : OG_FALSE;
    *cms_online = online;
    cur = online ? 1 : 0;

    if (node_id < CMS_MAX_NODE_COUNT && last_online[node_id] != cur) {
        if (online) {
            CMS_LOG_INF("node %u cms is online, last disk_hb %s, now time %s", node_id, disk_hb, now_str);
        } else {
            CMS_LOG_INF("node %u cms is offline, last disk_hb %s, now time %s", node_id, disk_hb, now_str);
        }
        last_online[node_id] = cur;
    }
    return OG_SUCCESS;
}

status_t cms_get_node_view(uint64* cms_online_bitmap)
{
    uint32 node_count = cms_get_gcc_node_count();
    bool32 cms_online = OG_FALSE;

    for (uint32 node_id = 0; node_id < node_count; node_id++) {
        if (cms_node_is_invalid(node_id)) {
            continue;
        }
        OG_RETURN_IFERR(cms_server_stat(node_id, &cms_online));
        if (cms_online) {
            // update online bitmap
            *cms_online_bitmap |= ((uint64)1 << node_id);
        }
    }
    return OG_SUCCESS;
}

status_t cms_init_mes_channel_version(void)
{
    status_t ret;
    cms_local_ctx_t* ogx;
    g_channel_info = (cms_channel_info_t*)cm_malloc_align(CMS_BLOCK_SIZE, sizeof(cms_channel_info_t));
    if (g_channel_info == NULL) {
        CMS_LOG_ERR("[CMS] cms allocate memory failed.");
        return OG_ERROR;
    }
    OG_RETURN_IFERR(cms_get_local_ctx(&ogx));
    ret = res_data_read(ogx, CMS_MES_CHANNEL_POS, (char*)g_channel_info, sizeof(cms_channel_info_t));
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("cms read mes channel info failed, ret %d.", ret);
        return OG_ERROR;
    }
    g_channel_info->channel_version++;
    g_channel_info->magic = CMS_CHANNEL_VERSION_MAGIC;

    ret = res_data_write(ogx, CMS_MES_CHANNEL_POS, (char*)g_channel_info, sizeof(cms_channel_info_t));
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("cms write mes channel info failed, ret %d.", ret);
        return OG_ERROR;
    }
    CMS_LOG_INF("cms init mes channel info success, curr version %llu.", g_channel_info->channel_version);
    return ret;
}

status_t cms_get_mes_channel_version(uint64* version)
{
    *version = g_channel_info->channel_version;
    return OG_SUCCESS;
}

status_t cms_get_cluster_res_list_4tool(uint32 res_id, cms_tool_res_stat_list_t *res_stat_list)
{
    status_t ret = OG_SUCCESS;
    CMS_LOG_DEBUG_INF("begin get cluster stat by type");
    uint8 master_node_id;
    ret = cms_get_res_master(res_id, &master_node_id);
    if (ret != OG_SUCCESS) {
        CMS_LOG_ERR("get res master failed, ret %d, res_id %u", ret, res_id);
        return ret;
    }
    res_stat_list->master_inst_id = master_node_id;
    uint32 node_count = cms_get_gcc_node_count();
    res_stat_list->inst_count = node_count;
    for (uint32 node_id = 0; node_id < node_count; node_id++) {
        cms_res_stat_t res_stat;
        if (get_res_stat(node_id, res_id, &res_stat) != OG_SUCCESS) {
            CMS_LOG_ERR("get res stat failed, node_id %d, res_id %u", node_id, res_id);
            return OG_ERROR;
        }

        res_stat_list->stat_list[node_id].session_id = res_stat.session_id;
        res_stat_list->stat_list[node_id].inst_id = res_stat.inst_id;
        res_stat_list->stat_list[node_id].hb_time = res_stat.hb_time;
        res_stat_list->stat_list[node_id].last_check = res_stat.last_check;
        res_stat_list->stat_list[node_id].last_stat_change = res_stat.last_stat_change;
        res_stat_list->stat_list[node_id].pre_stat = res_stat.pre_stat;
        res_stat_list->stat_list[node_id].cur_stat = res_stat.cur_stat;
        res_stat_list->stat_list[node_id].target_stat = res_stat.target_stat;
        res_stat_list->stat_list[node_id].work_stat = res_stat.work_stat;
    }

    CMS_LOG_DEBUG_INF("get cluster stat by type succ, reformer %u", res_stat_list->master_inst_id);
    return OG_SUCCESS;
}

static status_t cms_res_list_info_copy(const cms_gcc_t* gcc, cms_tool_msg_res_get_gcc_t* gcc_info)
{
    errno_t err = EOK;
    uint32 res_cnt = 0;
    for (uint32 res_id = 0; res_id < CMS_MAX_RESOURCE_COUNT; res_id++) {
        const cms_res_t* gcc_res = &gcc->res[res_id];
        if (gcc_res->magic != CMS_GCC_RES_MAGIC) {
            continue;
        }
        if (cms_rbps_res_is_disabled(gcc_res->name, gcc_res->type)) {
            continue;
        }
        gcc_info->res_list[res_cnt].magic = gcc_res->magic;
        gcc_info->res_list[res_cnt].hb_timeout = gcc_res->hb_timeout;
        gcc_info->res_list[res_cnt].res_id = res_id;
        gcc_info->res_list[res_cnt].home_node = gcc_res->home_node;
        gcc_info->res_list[res_cnt].run_node = gcc_res->run_node;
        err = strncpy_sp(gcc_info->res_list[res_cnt].name, CMS_NAME_BUFFER_SIZE, gcc_res->name, CMS_NAME_BUFFER_SIZE);
        if (err != EOK) {
            CMS_LOG_ERR("cms get gcc info 4tool res strncpy_sp res name failed.");
            return OG_ERROR;
        }
        err = strncpy_sp(gcc_info->res_list[res_cnt].type, CMS_NAME_BUFFER_SIZE, gcc_res->type, CMS_NAME_BUFFER_SIZE);
        if (err != EOK) {
            CMS_LOG_ERR("cms get gcc info 4tool res strncpy_sp res type failed.");
            return OG_ERROR;
        }
        if ((++res_cnt) >= CMS_RESOURCE_COUNT) {
            CMS_LOG_WAR("cms get gcc info 4tool res number(%u) over max number.", res_cnt);
            break;
        }
    }
    gcc_info->res_count = res_cnt;
    return OG_SUCCESS;
}

status_t cms_get_gcc_info_4tool(cms_tool_msg_res_get_gcc_t* gcc_info)
{
    uint16 master_node_id;
    if (cms_get_master_node(&master_node_id) != OG_SUCCESS) {
        CMS_LOG_ERR("cms get master node failed");
        return OG_ERROR;
    }
    gcc_info->master_node_id = master_node_id;
    
    const cms_gcc_t* gcc = cms_get_read_gcc();
    if (cms_res_list_info_copy(gcc, gcc_info) != OG_SUCCESS) {
        cms_release_gcc(&gcc);
        return OG_ERROR;
    }
    uint32 node_count = 0;
    errno_t err = EOK;
    for (uint32 node_id = 0; node_id < gcc->head.node_count; node_id++) {
        const cms_node_def_t* node_def = &gcc->node_def[node_id];
        if (node_def->magic != CMS_GCC_NODE_MAGIC) {
            continue;
        }
        gcc_info->node_def_list[node_count].magic = CMS_GCC_NODE_MAGIC;
        err = strncpy_sp(gcc_info->node_def_list[node_count].name, CMS_NAME_BUFFER_SIZE,
                         node_def->name, CMS_NAME_BUFFER_SIZE);
        if (err != EOK) {
            CMS_LOG_ERR("cms get gcc info 4tool res strncpy_sp node name failed.");
            cms_release_gcc(&gcc);
            return OG_ERROR;
        }
        if ((++node_count) >= CMS_NODES_COUNT) {
            CMS_LOG_WAR("cms get gcc info 4tool node number(%u) over max number.", node_count);
            break;
        }
    }
    gcc_info->node_count = node_count;
    cms_release_gcc(&gcc);
    return OG_SUCCESS;
}

status_t cms_uds_set_session_seq(cms_packet_head_t* head)
{
    if (!cms_cli_is_tool(head->msg_type)) {
        return OG_SUCCESS;
    }

    uint64 sid = head->uds_sid;
    if (sid < CMS_MAX_RESOURCE_COUNT || sid >= CMS_MAX_UDS_SESSION_COUNT) {
        CMS_LOG_ERR("invalid session id %llu", sid);
        return OG_ERROR;
    }

    cm_thread_lock(&g_session_lock);
    socket_t sock = g_res_session[sid].uds_sock;
    uint64 msg_seq = g_res_session[sid].msg_seq;
    if (sock == CMS_IO_INVALID_SOCKET) {
        cm_thread_unlock(&g_session_lock);
        CMS_LOG_ERR("invalid session uds_sock %d", sock);
        return OG_ERROR;
    }

    if (msg_seq != CMS_IO_INVALID_MSG_SEQ) {
        cm_thread_unlock(&g_session_lock);
        CMS_LOG_ERR("session is dealing with last msg %llu, uds sock %d", msg_seq, sock);
        return OG_ERROR;
    }

    g_res_session[sid].msg_seq = head->msg_seq;
    cm_thread_unlock(&g_session_lock);
    CMS_LOG_INF("set session id %llu, sock %d, msg seq %llu", sid, sock, head->msg_seq);
    return OG_SUCCESS;
}

bool32 cms_cli_is_tool(uint8 msg_type)
{
   return msg_type >= CMS_TOOL_MSG_REQ_ADD_NODE && msg_type <= CMS_TOOL_MSG_RES_RES_LIST;
}
