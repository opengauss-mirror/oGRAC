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

typedef struct st_cms_vip_conf {
    char vip[CMS_VIP_IP_LEN];
    char nic[CMS_VIP_NIC_LEN];
    char netmask[CMS_VIP_MASK_LEN];
    uint32 home_node;
    bool32 is_scanvip;
} cms_vip_conf_t;

status_t cms_vip_load_conf(const char *res_name, cms_vip_conf_t *conf);
bool32 cms_vip_addr_present(const cms_vip_conf_t *conf);
status_t cms_vip_addr_add(const cms_vip_conf_t *conf);
status_t cms_vip_addr_del(const cms_vip_conf_t *conf);
void cms_vip_arping_announce(const cms_vip_conf_t *conf);

/* LSNR: Node VIP only on home; SCAN VIP never touches LSNR_ADDR. */
void cms_vip_lsnr_on_start(const cms_res_t *res, const cms_vip_conf_t *conf);
void cms_vip_lsnr_on_stop(const cms_res_t *res, const cms_vip_conf_t *conf);

status_t cms_vip_do_start(const cms_res_t *res);
status_t cms_vip_do_stop(const cms_res_t *res);
status_t cms_vip_do_check(const cms_res_t *res, status_t *res_status);

/*
 * Cluster desired state for float-IP (admin start/stop). Arbitration and
 * local repair must not resurrect a resource after intentional stop.
 * Generation bumps on every set so an in-flight start can detect preemption.
 */
void cms_vip_desired_set(uint32 res_id, bool32 online);
bool32 cms_vip_desired_is_online(uint32 res_id);
uint64 cms_vip_desired_gen(uint32 res_id);

#ifdef __cplusplus
}
#endif

#endif
