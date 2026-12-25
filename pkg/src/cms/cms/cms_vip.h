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
 * cms_vip.h - built-in Node VIP / SCAN VIP data-plane (CM-like, no contrl.sh)
 *
 * IDENTIFICATION
 * src/cms/cms/cms_vip.h
 * -------------------------------------------------------------------------
 */
#ifndef CMS_VIP_H
#define CMS_VIP_H

#include "cm_defs.h"
#include "cms_defs.h"
#include "cms_gcc.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CMS_VIP_IP_LEN          64
#define CMS_VIP_NIC_LEN         64
#define CMS_VIP_MASK_LEN        16

#define CMS_VIP_ADDR_UNKNOWN    0
#define CMS_VIP_ADDR_OK         1
#define CMS_VIP_ADDR_BAD        2
/* NIC healthy time not refreshed for this long is treated as NIC abnormal. */
#define CMS_VIP_NIC_OK_STALE_MS 5000

typedef struct st_cms_vip_conf {
    char vip[CMS_VIP_IP_LEN];
    char nic[CMS_VIP_NIC_LEN];
    char netmask[CMS_VIP_MASK_LEN];
    uint32 home_node;
    bool32 is_scanvip;
} cms_vip_conf_t;

status_t cms_vip_load_conf(const char *res_name, cms_vip_conf_t *conf);
bool32 cms_vip_addr_present(const cms_vip_conf_t *conf);
bool32 cms_vip_nic_is_up(const char *nic);
status_t cms_vip_addr_add(const cms_vip_conf_t *conf);
status_t cms_vip_addr_del(const cms_vip_conf_t *conf);
void cms_vip_arping_announce(const cms_vip_conf_t *conf);

/* LSNR: Node VIP only on home; SCAN VIP DELETE-only (reclaim port from ogracd). */
void cms_vip_lsnr_on_start(const cms_res_t *res, const cms_vip_conf_t *conf);
void cms_vip_lsnr_on_stop(const cms_res_t *res, const cms_vip_conf_t *conf);

status_t cms_vip_do_start(const cms_res_t *res);
status_t cms_vip_do_stop(const cms_res_t *res);
status_t cms_vip_do_check(const cms_res_t *res, status_t *res_status);

/*
 * Cluster desired state for float-IP (admin start/stop). Arbitration and
 * local repair must not resurrect a resource after intentional stop.
 * Generation bumps only when the desired state changes, so a repeated
 * ONLINE start does not look like a stop to an in-flight wait.
 */
void cms_vip_desired_set(uint32 res_id, bool32 online);
bool32 cms_vip_desired_is_online(uint32 res_id);
uint64 cms_vip_desired_gen(uint32 res_id);
void cms_vip_start_mark(uint32 res_id, bool32 inflight);
bool32 cms_vip_start_inflight(uint32 res_id);
/* Peer still owns the resource and its NIC healthy time is fresh. */
bool32 cms_vip_peer_holder_healthy(uint32 res_id);
/* Holder was unbound for a move. Local repair must wait until run_node changes or the mark expires. */
void cms_vip_move_out_set(uint32 res_id, bool32 on);
bool32 cms_vip_move_out(uint32 res_id);
/* Wait briefly until node_id reports the float-IP ONLINE with the address present. */
bool32 cms_vip_node_holds(uint32 res_id, uint32 node_id);

#ifdef __cplusplus
}
#endif

#endif
