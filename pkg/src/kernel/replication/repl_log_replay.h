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
 * repl_log_replay.h
 *
 *
 * IDENTIFICATION
 * src/kernel/replication/repl_log_replay.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef __REPL_LOG_REPLAY_H__
#define __REPL_LOG_REPLAY_H__

#include "knl_log.h"
#include "knl_archive.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct st_lrpl_arch_file {
    uint32 asn;
    char file_name[OG_FILE_NAME_BUFFER_SIZE];
    int32 handle;
    log_file_head_t head;
} lrpl_arch_file_t;

typedef struct st_lrpl_context {
    thread_t thread;
    thread_t promote_thread;
    aligned_buf_t *read_buf;
    log_point_t curr_point;
    log_point_t dtc_curr_point[OG_MAX_INSTANCES];
    /*
     * Seqlock for dtc_curr_point.  The PP producer publishes after every
     * retired batch fence while the receiver samples the point for file
     * reuse.  lsn alone is atomic, but log_point_t is larger than one word.
     */
    volatile uint64 dtc_curr_point_seq[OG_MAX_INSTANCES];
    log_point_t begin_point;
    bool32 is_replaying;
    bool32 is_closing;
    bool32 reform_replay_owner;
    bool32 is_done;
    /*
     * Set by the recovery path when a continuous-apply cycle ends while some
     * source stream still has received-but-unapplied redo (e.g. batches held
     * back by the cross-node drain barrier).  The LRPL idle-skip logic keeps
     * starting cycles while this flag is set, so gated redo is replayed as
     * soon as the slow stream's frontier catches up.  Cleared by the cycle
     * that observes every stream fully applied.
     */
    bool32 pending_gated_redo;
    bool32 retry_recovery_lrp;
    bool32 has_gap;
    volatile bool32 recovery_need_repair;
    bool32 is_promoting;
    bool32 promote_failed; /* checked checkpoint failed; observed by the switch worker */
    date_t begin_time;
    date_t end_time;
    arch_file_t arch_file;
    int32 log_handle[OG_MAX_LOG_FILES];
    uint32 replay_fail_cnt : 7;
    uint32 load_fail_cnt : 4;
    uint32 reserved : 21;
    bool32 redo_is_reload;
    bool32 file_offset_repaired;
    log_file_head_t **file_head_snapshot; // private disk heads used by idle polling
    double lrpl_speed; // M/us
} lrpl_context_t;

void lrpl_publish_dtc_curr_point(knl_session_t *session, uint32 node_id, const log_point_t *point);
void lrpl_read_dtc_curr_point(knl_session_t *session, uint32 node_id, log_point_t *point);

#define STANDBY_LRPL_WAIT_SLEEP_TIME 1000

void lrpl_proc(thread_t *thread);
status_t lrpl_init(knl_session_t *session);
void lrpl_close(knl_session_t *session);
/* DTC standby LRPL ownership follows the reform master. */
status_t dtc_lrpl_start_master(knl_session_t *session);
void dtc_lrpl_stop_master(knl_session_t *session);
void dtc_lrpl_stop_for_reform(knl_session_t *session);
void dtc_lrpl_stop_for_promote(knl_session_t *session);
bool32 dtc_lrpl_uses_reform_owner(knl_session_t *session);
bool32 dtc_lrpl_can_recover(knl_session_t *session);
/*
 * Adopt the local source's durable mailbox layout before primary redo starts.
 * Receivers and standby replay must be stopped before calling this function.
 * Validate the replay boundary and next slot before changing any file heads.
 * OG_EAGAIN means no redo heads were changed: retry after writer handover or
 * cluster stabilization. Other errors are not treated as temporary lock busy.
 */
void lrpl_reset_logfile_for_promote(knl_session_t *session);
status_t lrpl_prepare_archfile(knl_session_t *session, log_point_t *point, bool32 *reset);
bool32 lrpl_need_replay(knl_session_t *session, log_point_t *point);
bool32 lrpl_replay_blocked(knl_session_t *session);
void lrpl_set_recovery_need_repair(knl_session_t *session, bool32 need_repair);
bool32 lrpl_recovery_need_repair(knl_session_t *session);
status_t lrpl_log_size_btw_2points(knl_session_t *session, log_point_t begin, log_point_t end, uint64 *file_size);
char* dtc_get_lrpl_status(knl_session_t *session);
status_t dtc_cal_lrpl_redo_size(knl_session_t *session, uint32* redo_recovery_size, double* redo_recovery_time);
status_t dtc_cal_redo_size_by_node_id(knl_session_t *session, uint32 node_id, uint32* redo_recovery_size);
void dtc_lrpl_proc_loop(thread_t *thread);
void lrpl_proc(thread_t *thread);

#ifdef __cplusplus
}
#endif

#endif
