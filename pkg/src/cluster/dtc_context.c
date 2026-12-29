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
#include "knl_cluster_module.h"
#include "dtc_context.h"
#include "dtc_ub_reclaim.h"
#include "mes_func.h"
#include "mes_config.h"
#include "dtc_drc.h"
#include "knl_context.h"
#include "knl_log.h"
#include "dtc_dmon.h"
#include "dtc_context.h"
#include "dtc_dcs.h"
#include "dtc_dls.h"
#include "dtc_tran.h"
#include "dtc_backup.h"
#include "dtc_ckpt.h"
#include "dtc_log.h"
#include "dtc_view.h"
#include "dtc_btree.h"
#include "dtc_dc.h"
#include "dtc_reform.h"
#include "dtc_smon.h"
#include "dtc_rbp_rt_aly.h"
#include "dtc_switchover.h"
#include "repl_log_recv.h"
#include "cm_io_record.h"
#include "tms_monitor.h"
#include "cs_ub.h"
#include "cm_ubs_mem.h"
#include "dtc_remote_buffer.h"
#include "dtc_shmem_scn.h"
#include "dtc_gbp_drop.h"

#define DTC_BUFFER_POOL_NUM (4)
#define DTC_MSG_BUFFER_QUEUE_NUM (8)
#define DTC_FIRST_BUFFER_LENGTH (64)
#define DTC_SECOND_BUFFER_LENGTH (128)
#define DTC_THIRD_BUFFER_LENGTH MES_MESSAGE_BUFFER_SIZE
#define DTC_FOURTH_BUFFER_LENGTH MES_512K_MESSAGE_BUFFER_SIZE
#define DTC_FIRST_BUFFER_MULTIPLE (256)
#define DTC_SECOND_BUFFER_MULTIPLE (128)
#define DTC_FOURTH_BUFFER_MULTIPLE (0.03125)

static dtc_instance_t g_dtc_instance;
dtc_instance_t *g_dtc = &g_dtc_instance;
dtc_processor_t g_processors[MES_CMD_CEIL] = { 0 };
char dtc_mes_cpu_info_str[OG_MES_MAX_CPU_STR];

// add function
static status_t dtc_register_proc_func(mes_command_t command_type, dtc_message_proc_t proc, bool32 is_enqueue,
                                       const char *func_name)
{
    errno_t ret;

    if (command_type >= MES_CMD_CEIL) {
        OG_THROW_ERROR_EX(ERR_MES_INVALID_CMD, "register mes command type(%d) is invalid.", command_type);
        return OG_ERROR;
    }

    g_processors[command_type].proc = proc;
    g_processors[command_type].is_enqueue = is_enqueue;
    ret = strncpy_s(g_processors[command_type].name, OG_MAX_NAME_LEN, func_name, strlen(func_name));
    if (ret != EOK) {
        OG_THROW_ERROR_EX(ERR_MES_INVALID_CMD, "register func name (%s) is invalid.", func_name);
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static void dtc_process_message(uint32 work_idx, mes_message_t *msg)
{
    dtc_processor_t *processor = &g_processors[msg->head->cmd];
    knl_session_t *session = g_dtc->session_pool.kernel_sessions[work_idx];

    if (processor->proc == NULL) {
        OG_LOG_RUN_ERR("The processing function of this message is NULL, cmd=%u", msg->head->cmd);
        return;
    }

    processor->proc(session, msg);

    return;
}
#ifdef DB_DEBUG_VERSION
static void dtc_proc_syncpoint_msg(void *session, mes_message_t *msg)
{
    CM_EXIT_WITH_LOG(OG_FALSE, "syncpoint match exit!");
}
#endif
static status_t dtc_register_proc(void)
{
    knl_securec_check(dtc_register_proc_func(MES_CMD_CONNECT, NULL, OG_TRUE, "connect"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_MSG_ACK, mes_process_msg_ack, OG_FALSE, "msg ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_BROADCAST_ACK, mes_process_broadcast_ack, OG_FALSE, "broadcast ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_PAGE_ACK, mes_process_msg_ack, OG_FALSE, "page ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_INVLDT_REQ, dcs_process_invld_req, OG_TRUE, "invalidate req"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_INVLDT_ACK, mes_process_msg_ack, OG_FALSE, "invalidate ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_ASK_MASTER, dcs_process_ask_master_for_page, OG_TRUE, "ask master"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_TRY_ASK_MASTER, dcs_process_try_ask_master_for_page, OG_TRUE, "try ask master"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_TRY_ASK_MASTER_ACK, mes_process_msg_ack, OG_FALSE, "try ask master ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_ASK_OWNER, dcs_process_ask_owner_for_page, OG_TRUE, "ask owner"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_ASK_OWNER_TO_GBP, dcs_process_ask_owner_for_page_to_gbp, OG_TRUE,
                                             "ask owner move page to GBP"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_PAGE_READY, mes_process_msg_ack, OG_FALSE, "owner ack page ready"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_PAGE_READY_GBP, mes_process_msg_ack, OG_FALSE,
                                             "owner ack page ready in GBP to Master"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_MASTER_ACK_NEED_LOAD, mes_process_msg_ack, OG_FALSE, "master ack need load"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_MASTER_ACK_ALREADY_OWNER, mes_process_msg_ack, OG_FALSE,
                                             "master ack requester already owner"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_MASTER_ACK_OWNER, mes_process_msg_ack, OG_FALSE,
                                             "master ack requester other owner"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_MASTER_ACK_CHECK_GBP, mes_process_msg_ack, OG_FALSE,
                                             "master ack requester to resend request to check GBP"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_CLAIM_OWNER_REQ, dcs_process_claim_ownership_req, OG_TRUE,
                                             "claim ownership req"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_CLAIM_OWNER_REQ_BATCH, dcs_process_claim_ownership_req_batch,
                                             OG_TRUE, "claim ownership req batch"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_RECYCLE_OWNER_REQ, dcs_process_recycle_owner, OG_TRUE, "recycle owner req"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_NOTIFY_MASTER_CLEAN_EDP_REQ,
                                             dcs_process_notify_master_clean_edp_req, OG_TRUE, "notify clean edp req"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_NOTIFY_CLEAN_EDP_ACK, mes_process_msg_ack, OG_FALSE, "notify clean edp ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_CLEAN_EDP_REQ, dcs_process_clean_edp_req, OG_TRUE, "clean edp req"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_EDPINFO_REQ, dcs_process_edpinfo_req, OG_TRUE, "edp info req"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_EDPINFO_ACK, mes_process_msg_ack, OG_FALSE, "edp info req"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_REQUEST_LOCK, dls_process_lock_msg, OG_TRUE, "process dls lock msg"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_TRY_REQUEST_LOCK, dls_process_lock_msg, OG_TRUE, "process try dls lock msg"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_RELEASE_LOCK, dls_process_lock_msg, OG_TRUE, "process dls release lock msg"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_TRY_RELEASE_LOCK, dls_process_lock_msg, OG_TRUE,
                                             "process try dls release lock msg"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_CLAIM_LOCK, dls_process_lock_msg, OG_TRUE, "process dls claim lock msg"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_CANCLE_LOCK, dls_process_lock_msg, OG_TRUE, "process dls cancle lock msg"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_LOCK_ACK, mes_process_msg_ack, OG_FALSE, "process dls lock msg ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_REQUEST_LATCH_S, dls_process_lock_msg, OG_TRUE, "process dls latch_s msg"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_REQUEST_LATCH_X, dls_process_lock_msg, OG_TRUE, "process dls latch_x msg"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_WAIT_TXN, dls_process_txn_msg, OG_TRUE, "process dls txn wait msg"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_AWAKE_TXN, dls_process_txn_msg, OG_TRUE, "process dls txn awake msg"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_TXN_ACK, mes_process_msg_ack, OG_FALSE, "process dls txn ack msg"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_SCN_REQ, dtc_process_scn_req, OG_TRUE, "SCN request"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_TXN_SCN_BROADCAST, tx_process_scn_broadcast, OG_FALSE, "TXN SCN broadcast"));
#ifdef _DEBUG
    knl_securec_check(dtc_register_proc_func(NEW_MES_CMD_TXN_SCN_BROADCAST, new_tx_process_scn_broadcast, OG_FALSE,
                                             "NEW TXN SCN broadcast"));
    OG_LOG_RUN_INF("The new_tx_process_scn_broadcast is registered.");
#endif
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_SCN_BROADCAST, dtc_process_scn_broadcast, OG_FALSE, "SCN broadcast"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_LSN_BROADCAST, dtc_process_lsn_broadcast, OG_TRUE, "LSN broadcast"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_TXN_INFO_REQ, dtc_process_txn_info_req, OG_TRUE, "TXN info request"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_TXN_INFO_ACK, mes_process_msg_ack, OG_FALSE, "TXN info ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_TXN_SNAPSHOT_REQ, dtc_process_txn_snapshot_req, OG_TRUE,
                                             "TXN snapshot request"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_TXN_SNAPSHOT_ACK, mes_process_msg_ack, OG_FALSE, "TXN snapshot ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_TXN_WAIT, mes_process_msg_ack, OG_FALSE, "TXN wait"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_PCR_REQ_MASTER, dcs_process_pcr_req_master, OG_TRUE, "PCR request master"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_PCR_REQ_OWNER, dcs_process_pcr_req_owner, OG_TRUE, "PCR request owner"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_PCR_REQ, dcs_process_pcr_request, OG_TRUE, "PCR request"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_PCR_ACK, mes_process_msg_ack, OG_FALSE, "PCR ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_CHECK_VISIBLE, dcs_process_check_visible, OG_TRUE, "row check visible"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_CHECK_VISIBLE_ACK, mes_process_msg_ack, OG_FALSE, "row check visible ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_ERROR_MSG, mes_process_msg_ack, OG_FALSE, "error msg"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_GET_VIEW_INFO_REQ, dtc_view_process_get_view_info, OG_TRUE,
                                             "process dtc view msg"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_DDL_BROADCAST, dcs_process_ddl_broadcast, OG_TRUE, "ddl broadcast"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_DDL_BROADCAST_ACK, mes_process_broadcast_ack, OG_FALSE, "ddl broadcast ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_BLOCK_FILE, bak_process_block_file, OG_TRUE, "bak block file"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_UNBLOCK_FILE, bak_process_unblock_file, OG_TRUE, "bak unblock file"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_CKPT_TRIGGER, dtc_process_ckpt_trigger, OG_TRUE, "dtc ckpt trigger"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_CKPT_TRIGGER_ACK, mes_process_msg_ack, OG_FALSE, "dtc ckpt trigger ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_LOG_SWITCH, dtc_process_log_switch, OG_TRUE, "dtc log switch"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_LOG_SWITCH_SUCCESS, mes_process_msg_ack, OG_FALSE,
                                             "dtc log switch success ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_LOG_SWITCH_FAIL, mes_process_msg_ack, OG_FALSE, "dtc log switch fail ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_CREATE_OBJ_NAME_BROADCAST_ACK, mes_process_msg_ack, OG_FALSE,
                                             "ddl create obj name broadcast ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_GET_LOG_CURR_ASN, dtc_process_get_log_curr_asn, OG_TRUE,
                                             "dtc get log curr asn"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_GET_LOG_CURR_ASN_ACK, mes_process_msg_ack, OG_FALSE,
                                             "dtc get log curr asn ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_GET_LOG_CURR_SIZE, dtc_process_get_log_curr_size, OG_TRUE,
                                             "dtc get log curr size"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_GET_LOG_CURR_SIZE_ACK, mes_process_msg_ack, OG_FALSE,
                                             "dtc get log curr size ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_SET_LOG_CTRL, dtc_bak_process_set_log_ctrl, OG_TRUE, "dtc set log ctrl"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_SET_LOG_CTRL_ACK, mes_process_msg_ack, OG_FALSE, "dtc set log ctrl ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_BAK_PRECHECK, bak_process_precheck, OG_TRUE, "dtc bak precheck"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_BAK_PRECHECK_ACK, mes_process_msg_ack, OG_FALSE, "dtc bak prechecke ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_UNLATCH_LOGFILE, dtc_process_unlatch_logfile, OG_TRUE, "dtc unlatch logfile"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_UNLATCH_LOGFILE_ACK, mes_process_msg_ack, OG_FALSE, "dtc unlatch logfile ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_SET_LOG_LSN, dtc_process_set_lsn, OG_TRUE, "dtc set lsn"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_SET_LOG_LSN_ACK, mes_process_msg_ack, OG_FALSE, "dtc set lsn ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_BAK_GET_CTRL, dtc_process_bak_get_ctrl, OG_TRUE, "dtc get ctrl"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_BAK_GET_CTRL_ACK, mes_process_msg_ack, OG_FALSE, "dtc get ctrl ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_BTREE_ROOT_PAGE, dtc_btree_process_root_page, OG_TRUE, "btree root page"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_BROADCAST_DATA, dtc_process_broadcast_data, OG_TRUE, "broadcast data"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_BROADCAST_DATA_ACK, mes_process_msg_ack, OG_FALSE, "broadcast data ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_BROADCAST_USER, dtc_process_broadcast_data, OG_TRUE, "broadcast user"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_CLAIM_OWNER_ACK, mes_process_msg_ack, OG_FALSE, "claim ownership ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DTC_VIEW_INFO_REQ, dtc_view_process_get_view_info, OG_TRUE,
                                             "process dtc view msg"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DTC_VIEW_CONVERTING_PAGE_CNT_ACK, mes_process_msg_ack, OG_FALSE,
                                             "dtc_view ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DTC_VIEW_INFO_ACK, mes_process_msg_ack, OG_FALSE, "dtc view ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_RELEASE_OWNER_ACK, mes_process_msg_ack, OG_FALSE, "release owner ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DTC_VIEW_BUFFER_CTRL_REQ, dtc_view_process_get_buffer_ctrl_info,
                                             OG_FALSE, "process get buffer ctrl msg"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_DTC_VIEW_BUFFER_CTRL_ACK, mes_process_msg_ack, OG_FALSE, "buffer_ctrl msg ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_JOIN_CLUSTER_DONE, NULL, OG_FALSE, "notify join member reform done"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_LEAVE_CLUSTER_DONE, NULL, OG_FALSE, "notify leave member reform done"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_NOTIFY_REMASTER_STATUS, drc_process_remaster_status_notify,
                                             OG_FALSE, "drc notify remaster status"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DRC_REMASTER_TASK, drc_accept_remaster_task, OG_TRUE,
                                             "drc accept the remaster task from master"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_ACCEPT_REMASTER_TASK_ACK, mes_process_msg_ack, OG_FALSE,
                                             "drc accept the remaster task ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DRC_REMASTER_TASK_ACK, drc_process_remaster_task_ack, OG_FALSE,
                                             "ask master to complete one remaster task"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_MGRT_MASTER_DATA, drc_process_mgrt_data, OG_FALSE,
                                             "drc process the migrated data"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_SEND_RCY_SET, dtc_process_rcy_set, OG_TRUE, "dtc process recovery set"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_BROADCAST_TARGET_PART, drc_accept_target_part, OG_TRUE,
                                             "drc accept the target partition and switch"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_BROADCAST_REMASTER_DONE, drc_accept_remaster_done, OG_TRUE,
                                             "drc broadcast remaster done"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_MGRT_MASTER_DATA_ACK, mes_process_msg_ack, OG_FALSE, "migrate data msg ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_DEAD_LOCK_SID, dtc_smon_process_get_sid, OG_TRUE, "smon get remote sid"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_DEAD_LOCK_SID_ACK, mes_process_msg_ack, OG_FALSE, "smon get remote sid ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_TXN, dtc_smon_process_txn_dlock, OG_TRUE,
                                             "smon get remote dead lock txn"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_TXN_ACK, mes_process_msg_ack, OG_FALSE,
                                             "smon get remote dead lock txn ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_DEAD_LOCK_ROWID, dtc_smon_process_get_wrid, OG_TRUE, "smon get remote row id"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_ROWID_ACK, mes_process_msg_ack, OG_FALSE,
                                             "smon get remote row id ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_CHECK_TABLE, dtc_smon_process_check_tlock_msg, OG_TRUE,
                                             "smon check table lock"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_CHECK_TABLE_ACK, mes_process_msg_ack, OG_FALSE,
                                             "smon check table lock ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_WAIT_TABLES, dtc_smon_process_wait_tlocks_msg, OG_TRUE,
                                             "smon get table lock"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_WAIT_SHARED_TABLES, dtc_smon_process_wait_tlocks_msg,
                                             OG_TRUE, "smon get wait table shared locks"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_GET_TABLE, dtc_smon_process_wait_tlock_msg, OG_TRUE,
                                             "smon get wait table shared locks"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_TABLES_ACK, mes_process_msg_ack, OG_FALSE,
                                             "smon get wait table locks ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_WAIT_RM, dtc_smon_process_get_tlock_msg, OG_TRUE,
                                             "smon get one table lock"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_GET_RM, dtc_smon_process_get_tlock_msg, OG_TRUE,
                                             "smon get one table lock by itl"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_TABLE_ACK, mes_process_msg_ack, OG_FALSE,
                                             "smon get one table lock ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_WAIT_EVENT, dtc_smon_process_wait_event_msg, OG_TRUE,
                                             "smon get session wait table"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_WAIT_EVENT_ACK, mes_process_msg_ack, OG_FALSE,
                                             "smon get session wait table ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_GET_ITL, dtc_smon_process_get_ilock_msg, OG_TRUE,
                                             "smon get one itl lock"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_GET_ITL_ACK, mes_process_msg_ack, OG_FALSE,
                                             "smon get one itl lock ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_CHECK_ITL, dtc_smon_process_check_se_msg, OG_TRUE,
                                             "smon get itl session status"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_CHECK_ITL_ACK, mes_process_msg_ack, OG_FALSE,
                                             "smon get itl session status ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DEAD_LOCK_SQL, dtc_smon_process_deadlock_sql, OG_TRUE,
                                             "smon get sql statement"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_DEAD_LOCK_SQL_ACK, mes_process_msg_ack, OG_FALSE, "smon get sql statement ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_CHECK_DDL_ENABLED, dtc_process_check_ddl_enabled, OG_TRUE,
                                             "ddl check ddl enabled"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_CHECK_DDL_ENABLED_ACK, mes_process_broadcast_ack, OG_FALSE,
                                             "ddl check ddl enabled ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_CKPT_EDP_BROADCAST_TO_MASTER,
                                             dcs_process_ckpt_edp_broadcast_to_master_req, OG_TRUE,
                                             "broadcast ckpt edp broadcast to master"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_CKPT_EDP_BROADCAST_TO_OWNER,
                                             dcs_process_ckpt_edp_broadcast_to_owner_req, OG_TRUE,
                                             "broadcast ckpt edp broadcast to owner"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_GDV_PREP_AND_EXEC_ACK, mes_process_msg_ack, OG_FALSE, "get stmt id for gdv"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_GDV_FETCH_ROW_ACK, mes_process_msg_ack, OG_FALSE, "gdv fetch row ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_CKPT_REQ, dcs_process_ckpt_request, OG_TRUE, "ckpt req"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_BAK_RUNNING, dtc_process_running, OG_TRUE, "check bak running"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_BAK_RUNNING_ACK, mes_process_msg_ack, OG_FALSE, "check bak running ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_SEND_PAGE_INFO, drc_process_send_page_info, OG_TRUE, "send page info"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_SEND_PAGE_INFO_ACK, drc_process_remaster_recovery_task_ack,
                                             OG_FALSE, "send page info ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_BROADCAST_INVALIDATE_DC, dtc_process_broadcast_data, OG_TRUE,
                                             "broadcast invalidate dc"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_RECOVERY_LOCK_RES, drc_process_recovery_lock_res, OG_TRUE, "send page info"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_RECOVERY_LOCK_RES_ACK, drc_process_remaster_recovery_task_ack,
                                             OG_FALSE, "send page info ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_BROADCAST_CHANGE_STATUS, rc_accept_status_change, OG_TRUE,
                                             "drc accept to change the status"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_SEND_RCY_SET_ACK, dtc_process_rcy_set_ack, OG_TRUE,
                                             "dtc process recovery set ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_SEND_RCY_SET_ERR_ACK, dtc_process_rcy_set_err_ack, OG_TRUE,
                                             "dtc process recovery set error ack"));
#ifdef DB_DEBUG_VERSION
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_SYNCPOINT_ABORT, dtc_proc_syncpoint_msg, OG_FALSE, "syncpoint abort"));
#endif
    knl_securec_check(dtc_register_proc_func(MES_CMD_RECYCLE_DLS_MASTER, drc_process_recycle_lock_master, OG_TRUE,
                                             "recycle lock master"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_RECYCLE_DLS_MASTER_ACK, mes_process_msg_ack, OG_FALSE,
                                             "recycle lock master ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_CLEAN_GRANTED_MAP, dls_process_lock_msg, OG_TRUE,
                                             "process dls clean granted_map msg"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_UPGRADE_CTRL_VERSION, dtc_process_upgrade_ctrl_version, OG_TRUE,
                                             "upgrade ctrl version broadcast"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_UPGRADE_CTRL_VERSION_ACK, mes_process_broadcast_ack, OG_FALSE,
                                             "upgrade ctrl version ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_ARCH_SET_REQ, dcs_process_arch_set_request, OG_TRUE, "arch set req"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_CHECK_ARCH_DEST_REQ, dcs_process_check_archive_dest,
        OG_TRUE, "check arch dest req"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_CHECK_ARCH_DEST_ACK, mes_process_msg_ack,
        OG_FALSE, "check arch dest ack"));
    knl_securec_check(
        dtc_register_proc_func(MES_CMD_TIME_BROADCAST, dtc_process_time_broadcast, OG_FALSE, "TIME broadcast"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_SHMEM_SCN_FALLBACK_NOTIFY, NULL, OG_FALSE,
                                             "SHMEM SCN fallback notify"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_SET_INCREMENT_UNBLOCK, dtc_bak_process_set_inc_unblock, OG_TRUE,
        "set bak increment unblock"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_SET_INCREMENT_UNBLOCK_ACK, mes_process_msg_ack, OG_FALSE,
        "set bak increment unblock ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_VERIFY_REMASTER_PARAM, drc_process_remaster_param_verify, OG_FALSE,
                                             "drc verify remaster params"));

    knl_securec_check(dtc_register_proc_func(MES_CMD_BROADCAST_REMOTE_BUF_MMAP, drc_process_remote_buf_mmap, OG_FALSE,
                                             "REMOTE BUF MAP broadcast"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_MASTER_ACK_ALREADY_IN_GBP, mes_process_msg_ack, OG_FALSE,
                                             "notify requester get page from gbp"));

    knl_securec_check(dtc_register_proc_func(MES_CMD_DTC_SWITCH_DEMOTE_REQ, dtc_switch_process_demote_req,
                                             OG_TRUE, "cluster switch demote req"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DTC_SWITCH_DEMOTE_ACK, dtc_switch_process_demote_ack,
                                             OG_TRUE, "cluster switch demote ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DTC_SWITCH_PREPARE_ACK, dtc_switch_process_prepare_ack,
                                             OG_TRUE, "cluster switch mailbox prepare ack"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DTC_SWITCH_DEMOTE_DECISION,
                                             dtc_switch_process_demote_decision, OG_TRUE,
                                             "cluster switch demote decision"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DTC_SWITCH_PROMOTE_NOTIFY, dtc_switch_process_promote_notify,
                                             OG_TRUE, "cluster switch promote notify"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DTC_SWITCH_COORDINATE_REQ, dtc_switch_process_coordinate_req,
                                             OG_TRUE, "cluster switch coordinate req"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DTC_SWITCH_REQUEST_REPLY, dtc_switch_process_request_reply,
                                             OG_TRUE, "cluster switch request reply"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DTC_SWITCH_STANDBY_CHECK, dtc_switch_process_standby_check,
                                             OG_TRUE, "cluster switch standby check"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_DTC_SWITCH_CANCEL, dtc_switch_process_cancel,
                                             OG_TRUE, "cluster switch cancel"));
    knl_securec_check(dtc_register_proc_func(MES_CMD_GBP_DROP_PAGE, dtc_process_gbp_drop_page, OG_TRUE,
                                             "gbp drop page"));
    for (uint32 i = 0; i < MES_CMD_CEIL; i++) {
        mes_set_msg_enqueue(i, g_processors[i].is_enqueue);
    }

    mes_register_proc_func(dtc_process_message);

    return OG_SUCCESS;
}

static void dtc_set_command_group(void)
{
    // group 0
    for (uint32 i = 0; i < MES_CMD_CEIL; i++) {
        mes_set_command_task_group(i, MES_TASK_GROUP_ZERO);
    }

    // group 1
    mes_set_command_task_group(MES_CMD_CKPT_EDP_BROADCAST_TO_MASTER, MES_TASK_GROUP_ONE);
    mes_set_command_task_group(MES_CMD_CKPT_EDP_BROADCAST_TO_OWNER, MES_TASK_GROUP_ONE);

    // group 2
    mes_set_command_task_group(MES_CMD_CLEAN_EDP_REQ, MES_TASK_GROUP_TWO);
    mes_set_command_task_group(MES_CMD_NOTIFY_MASTER_CLEAN_EDP_REQ, MES_TASK_GROUP_TWO);

    // group 3
    mes_set_command_task_group(MES_CMD_TXN_INFO_REQ, MES_TASK_GROUP_THREE);
    mes_set_command_task_group(MES_CMD_CLAIM_OWNER_REQ, MES_TASK_GROUP_THREE);
    mes_set_command_task_group(MES_CMD_CLAIM_OWNER_REQ_BATCH, MES_TASK_GROUP_THREE);

    // group 4, serialized
    mes_set_command_task_group(MES_CMD_DDL_BROADCAST, MES_TASK_GROUP_FOUR);
    mes_set_command_task_group(MES_CMD_CHECK_DDL_ENABLED, MES_TASK_GROUP_FOUR);
    mes_set_command_task_group(MES_CMD_CREATE_OBJ_NAME_BROADCAST, MES_TASK_GROUP_FOUR);
    mes_set_command_task_group(MES_CMD_BROADCAST_USER, MES_TASK_GROUP_FOUR);
    mes_set_command_task_group(MES_CMD_BROADCAST_INVALIDATE_DC, MES_TASK_GROUP_FOUR);
    return;
}

static status_t dtc_set_group_task_num(void)
{
    uint32 group_task[MES_TASK_GROUP_ALL];
    uint32 task_num = g_dtc->profile.task_num;

    group_task[MES_TASK_GROUP_ONE] = (uint32)(task_num * g_dtc->profile.ckpt_notify_task_ratio);
    group_task[MES_TASK_GROUP_TWO] = (uint32)(task_num * g_dtc->profile.clean_edp_task_ratio);
    group_task[MES_TASK_GROUP_THREE] = (uint32)(task_num * g_dtc->profile.txn_info_task_ratio);
    group_task[MES_TASK_GROUP_FOUR] = 1;
    group_task[MES_TASK_GROUP_ZERO] = task_num - (group_task[MES_TASK_GROUP_ONE] + group_task[MES_TASK_GROUP_TWO] +
                                                  group_task[MES_TASK_GROUP_THREE] + group_task[MES_TASK_GROUP_FOUR]);

    for (uint32 i = 0; i < MES_TASK_GROUP_ALL; i++) {
        if (mes_set_group_task_num(i, group_task[i]) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("[mes]: mes_set_group_task_num %u failed.", i);
            return OG_ERROR;
        }
    }

    dtc_set_command_group();

    return OG_SUCCESS;
}

static void dtc_set_mes_buffer_pool(mes_profile_t *profile)
{
    uint32 buffer_count = g_dtc->profile.mes_pool_size;
    profile->buffer_pool_attr.pool_count = DTC_BUFFER_POOL_NUM;

    mes_buffer_attr_t buf_pool_attr[MES_MAX_BUFFER_STEP_NUM] = {
        {DTC_MSG_BUFFER_QUEUE_NUM, DTC_FIRST_BUFFER_LENGTH, buffer_count * DTC_FIRST_BUFFER_MULTIPLE}, // 64B buffer
        {DTC_MSG_BUFFER_QUEUE_NUM, DTC_SECOND_BUFFER_LENGTH, buffer_count * DTC_SECOND_BUFFER_MULTIPLE}, // 128B buffer
        {DTC_MSG_BUFFER_QUEUE_NUM, DTC_THIRD_BUFFER_LENGTH, buffer_count}, // 32K buffer
        {DTC_MSG_BUFFER_QUEUE_NUM, DTC_FOURTH_BUFFER_LENGTH, buffer_count * DTC_FOURTH_BUFFER_MULTIPLE} // 128K buffer
    };

    for (uint32 pool_idx = 0; pool_idx < profile->buffer_pool_attr.pool_count; pool_idx++) {
        profile->buffer_pool_attr.buf_attr[pool_idx].queue_count = buf_pool_attr[pool_idx].queue_count;
        profile->buffer_pool_attr.buf_attr[pool_idx].count = buf_pool_attr[pool_idx].count;
        profile->buffer_pool_attr.buf_attr[pool_idx].size = buf_pool_attr[pool_idx].size;
    }
}

static status_t dtc_set_mes_profile_attr(mes_profile_t *profile)
{
    profile->inst_id = g_dtc->profile.inst_id;
    profile->inst_count = g_dtc->profile.node_count;
    profile->pipe_type = g_dtc->profile.pipe_type;
    profile->pool_size = g_dtc->profile.mes_pool_size;
    profile->channel_num = g_dtc->profile.channel_num;
    profile->reactor_thread_num = g_dtc->profile.reactor_thread_num;
    profile->work_thread_num = g_dtc->profile.task_num;
    profile->conn_by_profile = g_dtc->profile.conn_by_profile;
    profile->channel_version = OG_INVALID_ID64;
    profile->upgrade_time_ms = g_dtc->profile.upgrade_time_ms;
    profile->degrade_time_ms = g_dtc->profile.degrade_time_ms;
    profile->set_cpu_affinity = OG_TRUE;
    return (profile->inst_count >= OG_MAX_INSTANCES ? OG_ERROR : OG_SUCCESS);
}

static status_t dtc_set_mes_ip(mes_profile_t *profile)
{
    errno_t ret;
    for (int i = 0; i < profile->inst_count; i++) {
        profile->inst_lsid[i] = get_config_lsid(i);
        OG_LOG_RUN_INF("instance %d get lsid 0x%x.", i, profile->inst_lsid[i]);
        ret = strncpy_s(profile->inst_arr[i].ip, OG_MAX_INST_IP_LEN, g_dtc->profile.nodes[i],
                        strnlen(g_dtc->profile.nodes[i], OG_MAX_INST_IP_LEN - 1));
        if (ret != EOK) {
            OG_THROW_ERROR(ERR_SYSTEM_CALL, (ret));
            return OG_ERROR;
        }
        profile->inst_arr[i].port = g_dtc->profile.ports[i];
        OG_LOG_RUN_INF("dtc init node(%u) profile ip_addrs(%s) port(%u).", i, profile->inst_arr[i].ip,
                       profile->inst_arr[i].port);
    }
    return OG_SUCCESS;
}

static status_t dtc_set_mes_profile(void)
{
    mes_profile_t profile;
    errno_t ret = memset_sp(&profile, sizeof(mes_profile_t), 0, sizeof(mes_profile_t));
    knl_securec_check(ret);

    if (dtc_set_mes_profile_attr(&profile) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("dtc_set_mes_profile_attr failed, inst count(%u).", profile.inst_count);
        return OG_ERROR;
    }

    dtc_set_mes_buffer_pool(&profile);

    if (dtc_set_mes_ip(&profile) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("dtc_set_mes_ip failed.");
        return OG_ERROR;
    }

    if (mes_set_profile(&profile) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("mes_set_profile failed.");
        return OG_ERROR;
    }

    if (mes_set_uc_dpumm_config_path(g_instance->home) != OG_SUCCESS) {
        OG_LOG_RUN_ERR("mes_set_uc_dpumm_config_path failed.");
        return OG_ERROR;
    }

    if (dtc_set_group_task_num() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("mes_set_profile failed.");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

status_t dtc_startup(void)
{
    knl_instance_t *kernel = g_dtc->kernel;

    g_dtc->profile.inst_id = kernel->dtc_attr.inst_id;
    g_dtc->profile.node_count = kernel->db.ctrl.core.node_count;

    if ((kernel->attr.enable_gbp || kernel->attr.enable_scn_ubsmem) &&
        ub_init_ubsm_mem() != OG_SUCCESS) {
        OG_LOG_RUN_WAR("UB shared memory is unavailable, disable GBP/SCN UB features for this instance");
        kernel->attr.enable_gbp = OG_FALSE;
        kernel->attr.enable_scn_ubsmem = OG_FALSE;
    }
    dtc_switch_init();

    if (drc_init() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("drc_init failed.");
        return OG_ERROR;
    }

    if (shmem_scn_init() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[SHMEM-SCN] init failed.");
        return OG_ERROR;
    }

    if (shmem_scn_prepare_persist() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[SHMEM-SCN] prepare persist file failed");
        return OG_ERROR;
    }

    if (dtc_register_proc() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("dtc_register_proc_func failed.");
        return OG_ERROR;
    }

    if (dtc_init_proc_sessions() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("dtc_init_proc_sessions failed.");
        return OG_ERROR;
    }

    if (dtc_set_mes_profile() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("dtc_set_mes_profile failed.");
        return OG_ERROR;
    }

    if (tms_monitor_init() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("init_thread_monitor_server failed.");
        return OG_ERROR;
    }

    if (mes_startup() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("mes_startup failed.");
        return OG_ERROR;
    }

    if (dmon_startup() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("dmon_startup failed.");
        return OG_ERROR;
    }

    if (record_io_stat_init() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("init io stat record failed.");
        return OG_ERROR;
    }

    if (init_dtc_rc() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("init_dtc_rc failed.");
        return OG_ERROR;
    }

    if ((g_instance->kernel.attr.enable_gbp || g_instance->kernel.attr.enable_scn_ubsmem) &&
        shmem_scn_sync_to_ub() != OG_SUCCESS) {
        OG_LOG_RUN_WAR("[SHMEM-SCN] sync to UB deferred at startup, will retry at db open");
    }

    if ((g_instance->kernel.attr.enable_gbp || g_instance->kernel.attr.enable_scn_ubsmem) &&
        shmem_scn_start_persist() != OG_SUCCESS) {
        OG_LOG_RUN_ERR("[SHMEM-SCN] start persist thread failed");
        return OG_ERROR;
    }

    OG_LOG_RUN_INF("dtc_startup finish, memory usage=%lu", cm_print_memory_usage());
    return OG_SUCCESS;
}

static int drc_unmap_shm(remote_sga_t *remote_sga, uint32 inst_count)
{
    bool all_unmap = true;
    /* Match dtc_mmap_remote_data_buf(): the mapping also contains locks, queues,
     * flush LSNs and the SCN/transaction regions beyond the page-buffer area.
     * The switch-off path unmapped remote_buf_alloc_size, which never matches the mapped
     * length: ubsmem_shmem_unmap fails with 6010 and the pool survives shutdown,
     * so the next restart refuses the existing allocation. Keep the mapped
     * length unconditionally (base bug fix). */
    uint64 data_buf_size = remote_sga->remote_total_pool_size;

    for (uint32 i = 0; i < inst_count; i++) {
        if (remote_sga->map_success[i] == OG_FALSE) {
            continue;
        }
        char data_buf_name[MAX_REGION_NAME_DESC_LENGTH] = { 0 };
        int ret = sprintf_s(data_buf_name, sizeof(data_buf_name), "data_buf_part_%d", i);
        if (ret < EOK) {
            OG_LOG_RUN_ERR("Failed to format data buffer name. error:%d", ret);
            all_unmap = false;
            continue;
        }
        ret = ubsmem_shmem_unmap(remote_sga->remote_buf_addr[i], data_buf_size);
        if (ret != UBSM_OK) {
            OG_LOG_RUN_ERR("Failed to unmap data buffer %s on node_id %u, addr: %p , error:%d", data_buf_name, i,
                           remote_sga->remote_buf_addr[i], ret);
            all_unmap = false;
            continue;
        }
        remote_sga->map_success[i] = OG_FALSE;
        remote_sga->remote_buf_addr[i] = NULL;
        OG_LOG_RUN_INF("Successfully unmap data buffer %s.", data_buf_name);
    }

    if (!all_unmap) {
        OG_LOG_RUN_ERR("Failed to unmap all data buffers.");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t drc_deinit_ubsm_mem(remote_sga_t *remote_sga, uint32 inst_count)
{
    int ret = drc_unmap_shm(remote_sga, inst_count);
    if (ret != OG_SUCCESS) {
        OG_LOG_RUN_ERR("Failed to unmap shm region. ret:%d", ret);
        return ret;
    }
    uint32 inst_id = g_instance->kernel.id;
    ret = ub_delete_shm(inst_id);
    if (ret != OG_SUCCESS) {
        OG_LOG_RUN_ERR("Failed to delete shm region. ret:%d", ret);
        return ret;
    }
    ret = ub_delete_shm_region(inst_id);
    if (ret != OG_SUCCESS) {
        OG_LOG_RUN_ERR("Failed to delete shm region. ret:%d", ret);
        return ret;
    }
    ret = ubsmem_finalize();
    if (ret != UBSM_OK) {
        OG_LOG_RUN_ERR("ubsmem_finalize failed. error:%d", ret);
        return ret;
    }
    OG_LOG_RUN_INF("ubsm_mem deinit success.");
    return OG_SUCCESS;
}

void dtc_shutdown(knl_session_t *session, bool32 need_ckpt)
{
    dtc_rbp_rt_aly_close(session);

    drc_res_ctx_t *ogx = DRC_RES_CTX;

    if (session->kernel->attr.enable_gbp && !session->kernel->attr.enable_gbp_rc) {
        /* Switch-off teardown while the recovery engine is off. */
        shmem_scn_cleanup();
        if (drc_deinit_ubsm_mem(&ogx->remote_sga, g_dtc->profile.node_count) != OG_SUCCESS) {
            OG_LOG_RUN_ERR("failed to deinit ubsm_mem");
        }
        free_dtc_rc();
        dmon_close();
    } else if (session->kernel->attr.enable_gbp) {
        dtc_ub_reclaim_prepare_shutdown();
        /* Shutdown owns its final detach. A background collector must not
         * unmap our SGA before GC/SCN and other remaining users are stopped. */
        dtc_ub_reclaim_stop();
        if (need_ckpt && g_rc_ctx != NULL && g_rc_ctx->started) {
            /* Keep the pools, remaster workers and channels alive through LEAVE. */
            rc_reform_trigger_enable();
            free_cms_rc(OG_FALSE);
        }
        dmon_close();
        cm_close_thread(&g_drc_res_ctx.gc_thread);
        shmem_scn_cleanup();
        (void)dtc_ub_reclaim_shutdown(session, need_ckpt);
        free_dtc_rc();
        /* Pool tasks exclusively own unmap; legacy teardown must not retry an
         * SDK result whose outcome is unknown or delete a surviving allocation. */
        if (need_ckpt && dtc_ub_local_state(session->kernel->id) == UB_LOCAL_DEALLOCATED) {
            (void)ub_delete_shm_region(session->kernel->id);
        }
        if (need_ckpt && dtc_ub_local_state(session->kernel->id) == UB_LOCAL_DEALLOCATED &&
            !ogx->remote_sga.map_success[0] && !ogx->remote_sga.map_success[1]) {
            (void)ubsmem_finalize();
        }
    } else if (session->kernel->attr.enable_scn_ubsmem) {
        /* SCN-only dedicated UB: region already torn down in shmem_scn_cleanup. */
        shmem_scn_cleanup();
        if (ubsmem_finalize() != UBSM_OK) {
            OG_LOG_RUN_ERR("ubsmem_finalize failed for SCN-only UB");
        }
        free_dtc_rc();
        dmon_close();
    } else {
        /* Switch-off path: no GBP and no SCN-UB region to tear down. */
        shmem_scn_cleanup();
        free_dtc_rc();
        dmon_close();
    }
    mes_clean();
    tms_monitor_deinit();
    if (!DB_CLUSTER_NO_CMS) {
        cms_res_inst_unregister();
    }
}
