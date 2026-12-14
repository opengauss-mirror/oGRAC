/* Copyright (c) 2026 Huawei Technologies Co., Ltd. All rights reserved.
 * Licensed under Mulan PSL v2. */
#ifndef DTC_GBP_SERVER_FAULT_H
#define DTC_GBP_SERVER_FAULT_H

#include "cm_defs.h"
#include "knl_session.h"
#include "knl_buffer.h"
#include <signal.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Internal statuses of the server-fault path.  They are positive values, so
 * every caller must consume them explicitly; the ordinary OG_SUCCESS/OG_ERROR
 * contract is unchanged for all other paths.
 */
#define DTC_GBP_STORE_ABANDONED ((status_t)2)
#define DTC_GBP_HOME_DOWN ((status_t)3)
#define DTC_GBP_GUARD_UNAVAILABLE ((status_t)4)

/* Server-fault handling is part of the process-crash recovery feature: it is
 * enabled exactly when GBP and _ENABLE_GBP_RC are both on. */
bool32 dtc_gbp_sf_enabled(void);

/* Address-range decisions never dereference the mapped pool. */
uint32 dtc_gbp_sf_addr_home(const void *address);
bool32 dtc_gbp_sf_addr_down(const void *address);
bool32 dtc_gbp_sf_is_down(uint32 node);

/* Record that a peer pool is no longer backed by a live server.  Idempotent;
 * revokes every reader's admission bit so the pool can later reach idle. */
void dtc_gbp_sf_mark_down(uint32 node, const char *reason);

/*
 * Probe an aborted peer pool before the process-crash recovery consumes it.
 * readable=OG_TRUE means the shared memory survived (process crash); any
 * SIGBUS/SIGSEGV inside the pool or an invalid header yields readable=OG_FALSE
 * and does not mark the node down by itself.
 */
status_t dtc_gbp_sf_probe_pool(knl_session_t *session, uint32 node, bool32 *readable);

/*
 * Preserving detach of one local ctrl bound to a down home.  The page image,
 * its LSN/PCN, dirty flags, checkpoint queue entry and GBP version provenance
 * are kept; only the binding to the unreachable shared slot is dropped.  A
 * dirty page is adopted as a local exclusive owner so a later remaster cannot
 * overwrite it.  The caller must hold the page latch and no bucket spinlock.
 */
status_t dtc_gbp_sf_detach_ctrl(knl_session_t *session, buf_ctrl_t *ctrl, uint32 home, const char *reason);
status_t dtc_gbp_sf_detach_all(knl_session_t *session, uint32 home);
status_t dtc_gbp_sf_detach_dead_writer(knl_session_t *session, uint32 dead);

/*
 * True when a ctrl was detached from a dead peer pool during this server-fault
 * epoch and therefore carries the only authoritative image: with no shared
 * binding left, a foreground store must stamp its LSN locally instead of
 * tripping the cluster owner assertion.
 */
bool32 dtc_gbp_sf_local_authority(const buf_ctrl_t *ctrl);

/*
 * End of a server-fault recovery: detach every dead binding, forget the dead
 * node's SCN slot, drain local users, seal the pool and physically unmap it
 * (never deallocate).  DTC_GBP_RETRY means a bounded wait should be repeated.
 */
status_t dtc_gbp_sf_cleanup(knl_session_t *session, uint32 home);

/* Rejoin: a down node whose old mapping was physically unmapped can map a
 * new pool generation.  The down bit stays set until the new mapping is
 * attached, so no reader can touch the fixed address in between. */
bool32 dtc_gbp_sf_remap_needed(uint32 node);
status_t dtc_gbp_sf_prepare_remap(uint32 node);
void dtc_gbp_sf_on_pool_mapped(uint32 node);
/* True between a completed server-fault cleanup and the node's next successful
 * rejoin mapping: a reform carrying that node again must not quarantine the
 * freshly created pool as if it were the crashed one. */
void dtc_gbp_sf_mark_recovered(uint32 node);
bool32 dtc_gbp_sf_was_recovered(uint32 node);
/* On-demand rejoin mapping for a node whose old pool was unmapped.  Returns
 * OG_SUCCESS once the new generation is mapped and admitted. */
status_t dtc_gbp_sf_try_remap(knl_session_t *session, uint32 node);

/*
 * Guarded reads of a peer pool's flush_lsn / timeline words.  The inline
 * drc_get_node_* helpers only admit the pool through the lifecycle scope;
 * a pool that dies between admission and the read still faults unguarded.
 * faulted=OG_TRUE means the pool faulted (and was marked down); the returned
 * value is then the cached retired value and the caller should retry.
 */
uint64 dtc_gbp_sf_peer_flush_lsn(uint32 node, bool32 *faulted);
uint64 dtc_gbp_sf_peer_timeline(uint32 node, bool32 *faulted);

/*
 * _ENABLE_GBP_RC=FALSE keeps the legacy fatal behaviour: a fault caught only
 * because a guard window happened to be armed must still reach the blackbox
 * handler instead of being silently retried.  callers invoke this right after
 * cm_ub_guard_leave() in the non-zero sigsetjmp branch.
 */
static inline void dtc_gbp_sf_fault_default_fatal(int sig)
{
    if (!dtc_gbp_sf_enabled() && sig != 0) {
        (void)raise(sig);
    }
}

#ifdef __cplusplus
}
#endif

#endif
