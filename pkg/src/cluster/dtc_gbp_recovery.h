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
 */
#ifndef DTC_GBP_RECOVERY_H
#define DTC_GBP_RECOVERY_H

#include "knl_session.h"
#include "knl_buffer.h"
#include "rc_reform.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Internal retry, consumed by dtc_read_page before returning to its caller. */
#define DTC_GBP_RETRY ((status_t)1)
/* A recovery publication has a coverage certificate, not a fictitious local redo record. */
#define GBP_LOG_OWNER_RECOVERED ((uint16)0xFFFE)

/* _ENABLE_GBP_RC switch. When FALSE every caller must follow the base behavior. */
bool32 dtc_gbp_rc_enabled(void);

status_t dtc_gbp_recovery_prepare(knl_session_t *session, reform_info_t *info);
status_t dtc_gbp_pool_init_guard(char *pool_base);
void dtc_gbp_pool_publish_layout(char *pool_base);
status_t dtc_gbp_recovery_rebuild(knl_session_t *session);
status_t dtc_gbp_recovery_analysis_done(knl_session_t *session);
status_t dtc_gbp_recovery_before_publish(knl_session_t *session);
status_t dtc_gbp_recovery_open(void);
status_t dtc_gbp_recovery_wait_handoff(knl_session_t *session);
void dtc_gbp_recovery_close(void);
/* Clears the post-recovery quarantine once the retired pool is gone, so the
 * next reform may initialize a fresh epoch. */
void dtc_gbp_recovery_reset(void);
bool32 dtc_gbp_recovery_active(void);
bool32 dtc_gbp_recovery_take_interrupted(void);
bool32 dtc_gbp_recovery_force(page_id_t page_id);
bool32 dtc_gbp_recovery_keep_local(page_id_t page_id);
bool32 dtc_gbp_recovery_skip_redo(knl_session_t *session, page_id_t page_id);
bool32 dtc_gbp_recovery_readable(knl_session_t *session, page_id_t page_id);
bool32 dtc_gbp_recovery_allocation_allowed(void);
bool32 dtc_gbp_recovery_log_covered(remote_page_info_t *meta, uint64 lsn);
/* Admits a page whose GBP log owner is the aborted node after recovery is complete.
 * For an inventory page still bound to the survivor pool, lazily replaces the stale
 * owner with a RECOVERED certificate so later reads take the fast path as well. */
bool32 dtc_gbp_recovery_admit_departed_peer(knl_session_t *session, buf_ctrl_t *ctrl, uint64 page_lsn);
/* Uses a covered LBP image when the shared GBP version was published ahead of the
 * aborted node's durable redo.  The caller must hold the page latch; on success the
 * ctrl is returned to BUF_IS_LOADED and the caller must not install the shared page. */
bool32 dtc_gbp_recovery_try_local_image(knl_session_t *session, buf_ctrl_t *ctrl);
/* True when a foreground access must yield this page to the in-flight recovery:
 * the page is in the recovery inventory and the caller is not the recovery worker.
 * The caller releases its page latch and retries instead of entering the GBP load
 * path, whose peer-flush/admission gates are closed for the whole recovery. */
bool32 dtc_gbp_recovery_foreground_defer(knl_session_t *session, buf_ctrl_t *ctrl);
status_t dtc_gbp_recovery_prepare_ctrl(knl_session_t *session, buf_ctrl_t *ctrl, uint8 options,
    bool32 *handled);
bool32 dtc_gbp_recovery_private(buf_ctrl_t *ctrl);
/* Pins span preparation through the final I/O completion callback, even before a crash. */
bool32 dtc_gbp_ckpt_begin(remote_page_info_t *meta);
void dtc_gbp_ckpt_end(remote_page_info_t *meta);
bool32 dtc_gbp_ckpt_idle(void);
bool32 dtc_gbp_recovery_release_ready(uint32 *home, bool32 *leave);
uint64 dtc_gbp_recovery_epoch(void);
status_t dtc_gbp_recovery_forget_pool(uint32 home);

status_t drc_rebuild_gbp_page(knl_session_t *session, page_id_t page_id,
    remote_page_info_t *meta, page_head_t *page);
status_t drc_adopt_gbp_page(knl_session_t *session, page_id_t page_id, uint64 lsn);
bool32 drc_gbp_binding_matches(page_id_t page_id, remote_page_info_t *meta, page_head_t *page);
/* A bounded lookup/latch operation; never waits for readonly, reload, or another holder. */
buf_ctrl_t *buf_try_latch_gbp_recovery(knl_session_t *session, page_id_t page_id, bool32 allocate);

#ifdef __cplusplus
}
#endif

#endif
