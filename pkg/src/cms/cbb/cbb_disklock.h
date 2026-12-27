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
 * cms_cbb.h
 *
 *
 * IDENTIFICATION
 * src/cms/cbb/cbb_disklock.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef __CBB_DISKLOCK_H__
#define __CBB_DISKLOCK_H__

#define CM_MAX_DISKLOCK_COUNT (8192)
#define CM_MAX_PATH_SIZE (256)
#define CM_MAX_INST_COUNT (64)

#define CM_DL_ERR_IO (1)
#define CM_DL_ERR_OCCUPIED (2)
#define CM_DL_ERR_INVALID_LOCK_ID (3)
#define CM_DL_ERR_TIMEOUT (4)
#define CM_DL_ERR_INVALID_PARAM (5)
#define CM_DL_ERR_INVALID_LOCKSTAT (6)

#define CM_INVALID_LOCK_ID ((unsigned int)-1)
#define CM_INVALID_INST_ID ((unsigned long long)-1)

/* Shared lease configuration for the DSS master lock (DSS CM lock and CMS
 * dss_master_lock are the same on-disk lock).  CMS previously used
 * CMS_DISK_LOCK_TIMEOUT (10s) for this lock; both sides now default to 5s
 * so expired-owner checks use the same lease window. */
#define CM_DL_DSS_MASTER_LEASE_ENV "DSS_CM_LEASE_SEC"
#define CM_DL_DSS_MASTER_LEASE_DEFAULT_SEC (5)
#define CM_DL_DSS_MASTER_LEASE_MIN_SEC (5)
#define CM_DL_DSS_MASTER_LEASE_MAX_SEC (3600)

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Get the DSS master lock lease from DSS_CM_LEASE_SEC environment variable.
 * When the env var is unset, the default lease is returned. When it is set,
 * it must be a decimal integer in [MIN_SEC, MAX_SEC], otherwise startup fails.
 * @param [out] lease_sec: configured lease in seconds
 * @return OG_SUCCESS success
 * @return OG_ERROR invalid env var value
 */
int cm_dl_get_dss_master_lease_sec(unsigned int *lease_sec);

/**
 * Allocate a disk lock: reserve CM_MAX_INST_COUNT*(BLOCK_SIZE + 1) for the disk lock area.
 * @param [in] path: disk path
 * @param [in] offset: start position of the lock located, 8K aligned.
 * @param [in] inst_id: base on 0, less than CM_MAX_INST_COUNT.
 * @return >= 0 lock_id
 * @return CM_INVALID_LOCK_ID fail
 */
unsigned int cm_dl_alloc(const char *path, unsigned long long offset, unsigned long long inst_id);

/**
 * Allocate a lease disk lock: reserve CM_MAX_INST_COUNT*(BLOCK_SIZE + 1) for the disk lock area.
 * @param [in] path: disk path
 * @param [in] offset: start position of the lock located, 8K aligned.
 * @param [in] inst_id: base on 0, less than CM_MAX_INST_COUNT.
 * @param [in] lease_sec: lease duration, unit second
 * @return >= 0 lock_id
 * @return CM_INVALID_LOCK_ID fail
 */
unsigned int cm_dl_alloc_lease(
    const char *path, unsigned long long offset, unsigned long long inst_id, unsigned int lease_sec);

/**
 * Deallocate a disk lock.
 * @param [in] lock_id: lock_id
 * @return 0 success
 * @return != 0 fail
 */
int cm_dl_dealloc(unsigned int lock_id);

/**
 * Try lock.
 * @param [in] lock_id: lock_id
 * @param [in] timeout_ms: wait time, unit: ms. If timeout_ms is greater than 0, wait for the specified time.
 *                         If timeout_ms is equal to 0, do not wait. If timeout_ms is less than 0, wait forever.
 * @return 0 success
 * @return != 0 fail
 */
int cm_dl_lock(unsigned int lock_id, int timeout_ms);

/**
 * Unlock.
 * @param [in] lock_id: lock_id
 * @return 0 success
 * @return != 0 fail
 */
int cm_dl_unlock(unsigned int lock_id);

/**
 * Clean the lock of other instance.
 * @param [in] lock_id: lock_id
 * @param [in] inst_id: target inst_id
 * @return 0 success
 * @return != 0 fail
 */
int cm_dl_clean(unsigned int lock_id, unsigned long long inst_id);

/**
 * Get the lock's owner.
 * @param [in] lock_id: lock_id
 * @param [out] inst_id: owner's inst_id. If the lock does not have an owner, CM_INVALID_INST_ID will be returned.
 * @return 0 success
 * @return != 0 fail
 */
int cm_dl_getowner(unsigned int lock_id, unsigned long long *inst_id);

/**
 * Get the lock's data.
 * @param [in] lock_id: lock_id
 * @param [out] data: owner's lock data buffer. If the lock does not have an owner, it will be padded with 0.
 * @param [in] size: size of owner's lock data buffer.
 * @return 0 success
 * @return != 0 fail
 */
int cm_dl_get_data(unsigned int lock_id, char* data, uint32 size);

/**
 * Set the lock's data.
 * @param [in] lock_id: lock_id
 * @param [in] data: lock data buffer to set.
 * @param [in] size: size of buffer.
 * @return 0 success
 * @return != 0 fail
 */
int cm_dl_set_data(unsigned int lock_id, char* data, uint32 size);

/**
 * Get the lock's time.
 * @param [in] lock_id: lock_id
 * @param [out] locktime: locktime of the lock. If the lock does not have an owner, 0 will be returned. 
 * @return 0 success
 * @return != 0 fail
 */
int cm_dl_getlocktime(unsigned int lock_id, unsigned long long *locktime);

#ifdef __cplusplus
}
#endif

#endif
