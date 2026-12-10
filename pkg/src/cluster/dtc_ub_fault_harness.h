/* -------------------------------------------------------------------------
 * Copyright (c) 2026 Huawei Technologies Co., Ltd.
 * Licensed under the Mulan PSL v2. See http://license.coscl.org.cn/MulanPSL2.
 *
 * dtc_ub_fault_harness.h — persistent UB shared-memory fault injection.
 *
 * Test-only helper.  See dtc_ub_fault_harness.c for the command protocol.
 * ------------------------------------------------------------------------- */
#ifndef DTC_UB_FAULT_HARNESS_H
#define DTC_UB_FAULT_HARNESS_H

#include "cm_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Start the command-file poller when OGRAC_UB_FAULT_CMD is set.  Idempotent
 * and a no-op otherwise, so it can be called unconditionally from pool init. */
void dtc_ub_fault_harness_start(void);

#ifdef __cplusplus
}
#endif

#endif /* DTC_UB_FAULT_HARNESS_H */
