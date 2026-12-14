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
 * -------------------------------------------------------------------------
 *
 * knl_log_point.h
 *
 *
 * IDENTIFICATION
 * src/upgrade_check/knl_log_point.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef __KNL_LOG_POINT_H__
#define __KNL_LOG_POINT_H__

#include "cm_types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct st_log_point {
    uint32 asn;  // log file id
    uint32 block_id;
    uint64 rst_id : 18;
    uint64 lfn : 46;
    uint64 lsn;
} log_point_t;

#ifdef __cplusplus
}
#endif

#endif
