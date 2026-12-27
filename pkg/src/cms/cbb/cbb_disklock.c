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
#include <pthread.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include "securec.h"
#include "cm_error.h"
#include "cbb_disklock.h"
#include "cbb_test_log.h"
#include "cm_date.h"

#define CM_BLOCK_SIZE (512)
#define CM_ALIGN_SIZE (512)
#define DISK_LOCK_BODY_LEN (128)
#define CM_LOCK_FULL_SIZE (CM_BLOCK_SIZE * (CM_MAX_INST_COUNT + 1))
#define CM_DL_MAGIC (0xFEDCBA9801234567ULL)
#define CM_DL_PROC_VER (1)
#define CM_MAX_RETRY_WAIT_TIME_MS (200)

/*
 * Disk lock timestamps are shared between CMS and DSS, whose g_timer()
 * host_tz_offset may differ (CMS may be UTC+8 while DSS writes UTC).  Use
 * UTC for every timestamp persisted to the lock device or compared across
 * processes; cm_now() must not be used here because it adds the local
 * process's timezone offset.
 */
static inline date_t cm_dl_shared_now(void)
{
    return cm_utc_now();
}

int cm_dl_get_dss_master_lease_sec(unsigned int *lease_sec)
{
    if (lease_sec == NULL) {
        LOG("DL:invalid lease_sec output pointer.");
        return OG_ERROR;
    }

    const char *value = getenv(CM_DL_DSS_MASTER_LEASE_ENV);
    if (value == NULL) {
        *lease_sec = CM_DL_DSS_MASTER_LEASE_DEFAULT_SEC;
        return OG_SUCCESS;
    }

    unsigned long lease = 0;
    int valid = (value[0] != '\0');
    for (const char *p = value; valid && *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            valid = 0;
            break;
        }
        unsigned long digit = (unsigned long)(*p - '0');
        if (lease > ((unsigned long)CM_DL_DSS_MASTER_LEASE_MAX_SEC - digit) / 10) {
            valid = 0;
            break;
        }
        lease = lease * 10 + digit;
    }
    if (!valid || lease < CM_DL_DSS_MASTER_LEASE_MIN_SEC) {
        LOG("DL:invalid %s=%s, expected integer in [%u, %u].",
            CM_DL_DSS_MASTER_LEASE_ENV, value, CM_DL_DSS_MASTER_LEASE_MIN_SEC,
            CM_DL_DSS_MASTER_LEASE_MAX_SEC);
        return OG_ERROR;
    }
    *lease_sec = (unsigned int)lease;
    return OG_SUCCESS;
}

typedef enum e_lockstatus { LS_NO_LOCK = 0, LS_PRE_LOCK = 1, LS_LOCKED = 2 } lockstatus_t;
typedef enum e_locktype { LT_NORMAL = 0, LT_LEASE = 1} locktype_t;
typedef enum e_checkperiod {CP_PRE_CHECK = 0, CP_CONFIRM = 1} checkperiod_t;

#ifdef __cplusplus
extern "C" {
#endif

typedef union u_dl_stat {
    struct {
        unsigned long long magic;
        unsigned long long proc_ver;
        unsigned long long inst_id;
        unsigned long long locked;
        date_t lock_time;
        date_t unlock_time;
        char data[DISK_LOCK_BODY_LEN];
    };
    struct {
        char placeholder[CM_BLOCK_SIZE];
    };
} dl_stat_t;

typedef struct st_dl_stat {
    date_t peer_lock_time;
    date_t lock_hb_time;
} dl_hb_t;

typedef struct st_dl_lock {
    char path[CM_MAX_PATH_SIZE];
    unsigned long long offset;
    unsigned long long inst_id;
    int fd;
    unsigned int lease_sec;
    locktype_t type;
    dl_stat_t *lock_stat;
    dl_hb_t *hb;
    char data[DISK_LOCK_BODY_LEN];
} cm_dl_t;

typedef struct st_dl_ctx {
    cm_dl_t lock_info[CM_MAX_DISKLOCK_COUNT];
    pthread_mutex_t lock;
} dl_ctx_t;

static dl_ctx_t g_dl_ctx;

static int cm_dl_unlock_inner(unsigned int lock_id, unsigned long long inst_id);

unsigned int cm_dl_alloc(const char *path, unsigned long long offset, unsigned long long inst_id)
{
    if (path == NULL) {
        LOG("DL:invalid path[NULL].");
        return CM_INVALID_LOCK_ID;
    }

    size_t len = strlen(path);
    if (len == 0 || len > CM_MAX_PATH_SIZE - 1) {
        LOG("DL:invalid path length.");
        return CM_INVALID_LOCK_ID;
    }

    if ((offset & (CM_ALIGN_SIZE - 1)) != 0) {
        LOG("DL:invalid offset:not %d aligned.", CM_ALIGN_SIZE);
        return CM_INVALID_LOCK_ID;
    }

    if (inst_id >= CM_MAX_INST_COUNT) {
        LOG("DL:invalid inst_id[%lld].", inst_id);
        return CM_INVALID_LOCK_ID;
    }

    if (pthread_mutex_lock(&g_dl_ctx.lock) != 0) {
        LOG("DL:pthread_mutex_lock failed.");
        return CM_INVALID_LOCK_ID;
    }

    unsigned int id = 0;
    for (; id < CM_MAX_DISKLOCK_COUNT; id++) {
        if (g_dl_ctx.lock_info[id].fd <= 0) {
            g_dl_ctx.lock_info[id].fd = OG_MAX_INT32;
            break;
        }
    }

    if (pthread_mutex_unlock(&g_dl_ctx.lock) != 0) {
        LOG("DL:pthread_mutex_unlock failed.");
        return CM_INVALID_LOCK_ID;
    }

    if (id >= CM_MAX_DISKLOCK_COUNT) {
        LOG("DL:insufficient lock area.");
        return CM_INVALID_LOCK_ID;
    }

    int fd = open(path, O_RDWR | O_DIRECT | O_SYNC);
    if (fd < 0) {
        g_dl_ctx.lock_info[id].fd = 0;
        LOG("DL:open path failed:%d,%s.", errno, strerror(errno));
        (void)close(fd);
        return CM_INVALID_LOCK_ID;
    }

    int64 size = lseek64(fd, 0, SEEK_END);
    if (size < (off_t)offset + CM_LOCK_FULL_SIZE) {
        (void)close(fd);
        g_dl_ctx.lock_info[id].fd = 0;
        LOG("DL:insufficient path size:%lld,%s.", size, strerror(errno));
        return CM_INVALID_LOCK_ID;
    }

    dl_stat_t *lock_stat = (dl_stat_t *)aligned_alloc(CM_BLOCK_SIZE, CM_BLOCK_SIZE * (CM_MAX_INST_COUNT + 1));
    if (lock_stat == NULL) {
        (void)close(fd);
        g_dl_ctx.lock_info[id].fd = 0;
        LOG("DL:insufficient memory.");
        return CM_INVALID_LOCK_ID;
    }

    errno_t errcode = strcpy_sp(g_dl_ctx.lock_info[id].path, CM_MAX_PATH_SIZE, path);
    if (errcode != EOK) {
        (void)close(fd);
        g_dl_ctx.lock_info[id].fd = 0;
        free(lock_stat);
        LOG("DL:strcpy_sp failed.");
        return CM_INVALID_LOCK_ID;
    }

    g_dl_ctx.lock_info[id].lock_stat = lock_stat;
    g_dl_ctx.lock_info[id].hb = NULL;
    g_dl_ctx.lock_info[id].fd = fd;
    g_dl_ctx.lock_info[id].offset = offset;
    g_dl_ctx.lock_info[id].inst_id = inst_id;
    g_dl_ctx.lock_info[id].type = LT_NORMAL;

    LOG("DL:cm_dl_alloc succeed:%s:%lld.", path, offset);

    return id;
}

int cm_dl_dealloc(unsigned int lock_id)
{
    if (lock_id >= CM_MAX_DISKLOCK_COUNT) {
        LOG("DL:invalid lock_id:%u.", lock_id);
        return CM_DL_ERR_INVALID_LOCK_ID;
    }

    cm_dl_t *lock_info = &g_dl_ctx.lock_info[lock_id];
    if (lock_info->fd <= 0) {
        LOG("DL:invalid lock not ready,lock_id:%u.", lock_id);
        return CM_DL_ERR_INVALID_LOCK_ID;
    }

    LOG("DL:cm_dl_dealloc:%s:%lld.", lock_info->path, lock_info->offset);
    
    if (lock_info->lock_stat != NULL) {
        free(lock_info->lock_stat);
        lock_info->lock_stat = NULL;
    }

    if(lock_info->hb != NULL) {
        free(lock_info->hb);
        lock_info->hb = NULL;
    }

    (void)close(lock_info->fd);
    lock_info->fd = 0;

    return OG_SUCCESS;
}

/*
 * Both cm_dl_getlockstat() and cm_dl_check_lock() read the peer slots.  Keep
 * the lease heartbeat observation in one place so a peer that has already
 * been watched for a full lease through cm_dl_getowner() is not given a
 * second full lease window when cm_dl_lock() later calls cm_dl_check_lock().
 */
static void cm_dl_track_peer_hb(unsigned int lock_id, cm_dl_t *lock_info, unsigned long long inst_id,
    date_t lock_time)
{
    dl_hb_t *hb;

    if (lock_info->type != LT_LEASE || lock_info->hb == NULL || inst_id >= CM_MAX_INST_COUNT) {
        return;
    }
    hb = &lock_info->hb[inst_id];
    if (lock_time == hb->peer_lock_time) {
        return;
    }
    hb->peer_lock_time = lock_time;
    hb->lock_hb_time = cm_monotonic_now();
    LOG("DL:update hb:peer_lock_time=%lld,lock_hb_time=%lld,lock_id:%u.",
        hb->peer_lock_time, hb->lock_hb_time, lock_id);
}

static int cm_dl_check_lock(unsigned int lock_id, checkperiod_t checkperiod)
{
    cm_dl_t *lock_info = &g_dl_ctx.lock_info[lock_id];
    dl_stat_t *lock_stat = lock_info->lock_stat;

    ssize_t size = pread(lock_info->fd, lock_stat, CM_LOCK_FULL_SIZE, (off_t)lock_info->offset);
    if (size != CM_LOCK_FULL_SIZE) {
        LOG("DL:read path failed:%d,%s.", errno, strerror(errno));
        return CM_DL_ERR_IO;
    }

    for (unsigned long long inst_id = 0; inst_id < CM_MAX_INST_COUNT; inst_id++) {
        if (inst_id == lock_info->inst_id) {
            continue;
        }

        lock_stat = &lock_info->lock_stat[inst_id + 1];
        if (lock_stat->magic != CM_DL_MAGIC) {
            continue;
        }

        if (lock_stat->locked == LS_NO_LOCK) {
            continue;
        }

        if (lock_info->type == LT_NORMAL) {
            return CM_DL_ERR_OCCUPIED;
        } else if (lock_info->type == LT_LEASE) {
            LOG("DL:check lease:%d.", checkperiod);
            if (checkperiod == CP_CONFIRM) {
                LOG("DL:return CM_DL_ERR_OCCUPIED lease:%d,lock_id:%u.", checkperiod, lock_id);
                return CM_DL_ERR_OCCUPIED;
            }

            dl_hb_t *hb = &lock_info->hb[inst_id];
            LOG("DL:lock_time=%lld,peer_lock_time=%lld,lock_id:%u.", lock_stat->lock_time, hb->peer_lock_time, lock_id);
            cm_dl_track_peer_hb(lock_id, lock_info, inst_id, lock_stat->lock_time);

            LOG("DL:now=%lld,lock_hb_time=%lld,lease_ns=%lld.",
                cm_monotonic_now(),
                hb->lock_hb_time,
                lock_info->lease_sec * MICROSECS_PER_SECOND);

            if (cm_monotonic_now() - hb->lock_hb_time > lock_info->lease_sec * MICROSECS_PER_SECOND) {
                LOG("DL:release lock,inst_id=%llu,lock_id:%u.", inst_id, lock_id);
                cm_dl_unlock_inner(lock_id, inst_id);
            } else {
                LOG("DL:CM_DL_ERR_OCCUPIED,lock_id:%u.", lock_id);
                return CM_DL_ERR_OCCUPIED;
            }
        }
    }

    return OG_SUCCESS;
}

static int cm_dl_lock_inner(unsigned int lock_id)
{
    int ret = 0;

    ret = cm_dl_check_lock(lock_id, CP_PRE_CHECK);
    if (ret != OG_SUCCESS) {
        return ret;
    }

    cm_dl_t *lock_info = &g_dl_ctx.lock_info[lock_id];
    dl_stat_t *lock_stat = &lock_info->lock_stat[lock_info->inst_id + 1];

    lock_stat->magic = CM_DL_MAGIC;
    lock_stat->proc_ver = CM_DL_PROC_VER;
    lock_stat->inst_id = lock_info->inst_id;
    lock_stat->lock_time = cm_dl_shared_now();
    lock_stat->locked = LS_PRE_LOCK;
    MEMS_RETURN_IFERR(memcpy_s(lock_stat->data, DISK_LOCK_BODY_LEN, lock_info->data, DISK_LOCK_BODY_LEN));
    ssize_t size = pwrite(
        lock_info->fd, lock_stat, CM_BLOCK_SIZE, (off_t)(lock_info->offset + CM_BLOCK_SIZE * (lock_info->inst_id + 1)));
    if (size != CM_BLOCK_SIZE) {
        LOG("DL:write path failed:size=%lu,%d,%s.", size, errno, strerror(errno));
        return CM_DL_ERR_IO;
    }

    ret = cm_dl_check_lock(lock_id, CP_CONFIRM);
    if (ret != OG_SUCCESS) {
        (void)cm_dl_unlock_inner(lock_id, lock_info->inst_id);
        return ret;
    }

    lock_stat->locked = LS_LOCKED;
    size = pwrite(
        lock_info->fd, lock_stat, CM_BLOCK_SIZE, (off_t)(lock_info->offset + CM_BLOCK_SIZE * (lock_info->inst_id + 1)));
    if (size != CM_BLOCK_SIZE) {
        (void)cm_dl_unlock_inner(lock_id, lock_info->inst_id);
        LOG("DL:write path failed:size=%lu,%d,%s.", size, errno, strerror(errno));
        return CM_DL_ERR_IO;
    }

    LOG("DL:lock sucess inst_id:%llu, lock_id:%u.", lock_stat->inst_id, lock_id);
    return OG_SUCCESS;
}

int cm_dl_lock(unsigned int lock_id, int timeout_ms)
{
    LOG("DL:start lock lock_id:%u.", lock_id);
    int ret;

    if (lock_id >= CM_MAX_DISKLOCK_COUNT) {
        LOG("DL:invalid lock_id:%u.", lock_id);
        return CM_DL_ERR_INVALID_LOCK_ID;
    }

    cm_dl_t *lock_info = &g_dl_ctx.lock_info[lock_id];
    if (lock_info->fd <= 0) {
        LOG("DL:invalid lock not ready,lock_id:%u.", lock_id);
        return CM_DL_ERR_INVALID_LOCK_ID;
    }

    unsigned long long start = cm_monotonic_now();
    do {
        ret = cm_dl_lock_inner(lock_id);
        if (ret != CM_DL_ERR_OCCUPIED) {
            break;
        }

        unsigned long long now = cm_monotonic_now();
        if (timeout_ms >= 0) {
            if (now - start > (unsigned long long)timeout_ms * MICROSECS_PER_MILLISEC) {
                LOG("DL:lock timeout lock_id:%u, start:%llu, end:%llu.", lock_id, start, now);
                return CM_DL_ERR_TIMEOUT;
            }
        }

        unsigned long long random_time = 
            ((start + now) & (CM_MAX_INST_COUNT - 1)) * (CM_MAX_RETRY_WAIT_TIME_MS / CM_MAX_INST_COUNT) + 
            lock_info->inst_id;
        cm_sleep(random_time);
        LOG("DL:wait for retry:%lldms,lock_id:%u.", random_time, lock_id);
    } while (OG_TRUE);
        
    LOG("DL:finish lock lock_id:%u, ret:%d.", lock_id, ret);
    return ret;
}

static int cm_dl_unlock_inner(unsigned int lock_id, unsigned long long inst_id)
{
    if (inst_id >= CM_MAX_INST_COUNT) {
        LOG("DL:invalid inst_id[%lld].", inst_id);
        return CM_DL_ERR_INVALID_PARAM;
    }

    cm_dl_t *lock_info = &g_dl_ctx.lock_info[lock_id];
    dl_stat_t *lock_stat = &lock_info->lock_stat[inst_id + 1];

    lock_stat->magic = CM_DL_MAGIC;
    lock_stat->proc_ver = CM_DL_PROC_VER;
    lock_stat->inst_id = inst_id;
    lock_stat->unlock_time = cm_dl_shared_now();
    lock_stat->locked = LS_NO_LOCK;

    ssize_t size = 
        pwrite(lock_info->fd, lock_stat, CM_BLOCK_SIZE, (off_t)(lock_info->offset + CM_BLOCK_SIZE * (inst_id + 1)));
    if (size != CM_BLOCK_SIZE) {
        LOG("DL:write path failed:%d,%s.", errno, strerror(errno));
        return CM_DL_ERR_IO;
    }
    LOG("DL:unlock sucess inst_id:%llu, lock_id:%u.", lock_stat->inst_id, lock_id);
    return OG_SUCCESS;
}

int cm_dl_unlock(unsigned int lock_id)
{
    if (lock_id >= CM_MAX_DISKLOCK_COUNT) {
        LOG("DL:invalid lock_id:%u.", lock_id);
        return CM_DL_ERR_INVALID_LOCK_ID;
    }

    cm_dl_t *lock_info = &g_dl_ctx.lock_info[lock_id];
    if (lock_info->fd <= 0) {
        LOG("DL:invalid lock not ready,lock_id:%u.", lock_id);
        return CM_DL_ERR_INVALID_LOCK_ID;
    }

    return cm_dl_unlock_inner(lock_id, lock_info->inst_id);
}

int cm_dl_clean(unsigned int lock_id, unsigned long long inst_id)
{
    if (lock_id >= CM_MAX_DISKLOCK_COUNT) {
        LOG("DL:invalid lock_id:%u.", lock_id);
        return CM_DL_ERR_INVALID_LOCK_ID;
    }

    cm_dl_t *lock_info = &g_dl_ctx.lock_info[lock_id];
    if (lock_info->fd <= 0) {
        LOG("DL:invalid lock not ready,lock_id:%u.", lock_id);
        return CM_DL_ERR_INVALID_LOCK_ID;
    }

    return cm_dl_unlock_inner(lock_id, inst_id);
}

static int cm_dl_getlockstat(unsigned int lock_id, dl_stat_t **lock_stat)
{
    if (lock_id >= CM_MAX_DISKLOCK_COUNT) {
        LOG("DL:invalid lock_id:%u.", lock_id);
        return CM_DL_ERR_INVALID_LOCK_ID;
    }

    if (lock_stat == NULL) {
        LOG("DL:invalid lock_stat.");
        return CM_DL_ERR_INVALID_PARAM;
    }

    cm_dl_t *lock_info = &g_dl_ctx.lock_info[lock_id];
    dl_stat_t *lock_stat_x = lock_info->lock_stat;

    ssize_t size = pread(lock_info->fd, lock_stat_x, CM_LOCK_FULL_SIZE, (off_t)lock_info->offset);
    if(size != CM_LOCK_FULL_SIZE) {
        LOG("DL:read path failed:%d,%s.", errno, strerror(errno));
        return CM_DL_ERR_IO;
    }

    *lock_stat = NULL;
    for (unsigned long long x_inst_id = 0; x_inst_id < CM_MAX_INST_COUNT; x_inst_id++) {
        dl_stat_t *peer = &lock_stat_x[x_inst_id + 1];

        /*
         * The standby polls cm_dl_getowner() every 500ms while a peer owns
         * the lock.  Track the peer lock_time here too, so when the peer
         * stops refreshing the observation window already covers the lease
         * period and cm_dl_check_lock() does not start a second full lease
         * wait before reclaiming the expired slot.
         */
        if (x_inst_id != lock_info->inst_id && peer->magic == CM_DL_MAGIC &&
            peer->locked != LS_NO_LOCK) {
            cm_dl_track_peer_hb(lock_id, lock_info, x_inst_id, peer->lock_time);
        }
        if (peer->locked == LS_LOCKED) {
            /*
             * An expired lease belongs to a dead owner.  Reporting it as the
             * owner would keep the surviving standby from ever trying to take
             * the lock, so the CMS io-fence can never complete after a server
             * fault; treat an expired slot as unlocked here.
             */
            if (lock_info->type == LT_LEASE) {
                unsigned long long now = cm_dl_shared_now();
                unsigned long long lock_time = peer->lock_time;
                if (now > lock_time &&
                    now - lock_time > (unsigned long long)lock_info->lease_sec * MICROSECS_PER_SECOND) {
                    continue;
                }
            }
            if (*lock_stat == NULL) {
                *lock_stat = peer;
            } else {
                LOG("DL:This lock hash more than one owner:inst1=%lld,inst2=%lld.", (*lock_stat)->inst_id, x_inst_id);
                return CM_DL_ERR_INVALID_LOCKSTAT;
            }
        }
    }

    return OG_SUCCESS;
}

int cm_dl_getowner(unsigned int lock_id, unsigned long long *inst_id)
{
    dl_stat_t *lock_stat = NULL;
    int ret = cm_dl_getlockstat(lock_id, &lock_stat);
    if (ret != OG_SUCCESS) {
        return ret;
    }

    if (lock_stat == NULL) {
        *inst_id = CM_INVALID_INST_ID;
    } else {
        *inst_id = lock_stat->inst_id;
    }

    return OG_SUCCESS;
}

int cm_dl_set_data(unsigned int lock_id, char* data, uint32 size)
{
    cm_dl_t *lock_info = &g_dl_ctx.lock_info[lock_id];
    if (lock_info->fd <= 0) {
        LOG("DL:invalid lock not ready,lock_id:%u.", lock_id);
        return CM_DL_ERR_INVALID_LOCK_ID;
    }
    MEMS_RETURN_IFERR(memcpy_s(lock_info->data, size, data, MIN(size, DISK_LOCK_BODY_LEN)));
    return OG_SUCCESS;
}

int cm_dl_get_data(unsigned int lock_id, char* data, uint32 size)
{
    dl_stat_t *lock_stat = NULL;
    int ret = cm_dl_getlockstat(lock_id, &lock_stat);
    if (ret != OG_SUCCESS) {
        return ret;
    }
    
    if (lock_stat == NULL) {
        LOG("DL:Get lock data, the lock is unlocked, lock_id:%u.", lock_id);
        MEMS_RETURN_IFERR(memset_s(data, size, 0, size));
        return OG_SUCCESS;
    }
    cm_dl_t *lock_info = &g_dl_ctx.lock_info[lock_id];
    unsigned long long now = cm_dl_shared_now();
    if (lock_info->type == LT_LEASE) {
        if (now > lock_stat->lock_time && now - lock_stat->lock_time > lock_info->lease_sec * MICROSECS_PER_SECOND) {
            LOG("DL:Get lock data, the lock is timeout, lock_time:%llu, now:%llu, release_sec:%u, lock_id:%u.",
                lock_stat->lock_time, now, lock_info->lease_sec, lock_id);
            MEMS_RETURN_IFERR(memset_s(data, size, 0, size));
            return OG_SUCCESS;
        }
    }
    
    MEMS_RETURN_IFERR(memcpy_s(data, size, lock_stat->data, MIN(size, DISK_LOCK_BODY_LEN)));
    LOG("DL:Get lock data success, lock_id:%u.", lock_id);
    return OG_SUCCESS;
}

int cm_dl_getlocktime(unsigned int lock_id, unsigned long long *locktime)
{
    dl_stat_t *lock_stat = NULL;
    int ret = cm_dl_getlockstat(lock_id, &lock_stat);
    if (ret != OG_SUCCESS) {
        return ret;
    }

    if (lock_stat == NULL) {
        *locktime = 0;
    } else {
        *locktime = lock_stat->lock_time;
    }

    return OG_SUCCESS;
}

unsigned int cm_dl_alloc_lease(
    const char *path, unsigned long long offset, unsigned long long inst_id, unsigned int lease_sec)
{
    unsigned int lock_id = cm_dl_alloc(path, offset, inst_id);
    if (lock_id == CM_INVALID_LOCK_ID) {
        return CM_INVALID_LOCK_ID;
    }

    dl_hb_t *hb = (dl_hb_t *)malloc(sizeof(dl_hb_t) * CM_MAX_INST_COUNT);
    if (hb == NULL) {
        cm_dl_dealloc(lock_id);
        LOG("DL:insufficient memory.");
        return CM_INVALID_LOCK_ID;
    }

    errno_t errcode = memset_sp(hb, sizeof(dl_hb_t) * CM_MAX_INST_COUNT, 0, sizeof(dl_hb_t) * CM_MAX_INST_COUNT);
    if (errcode != EOK) {
        cm_dl_dealloc(lock_id);
        free(hb);
        LOG("DL:memset_sp failed.");
        return CM_INVALID_LOCK_ID;
    }

    cm_dl_t *lock_info = &g_dl_ctx.lock_info[lock_id];
    lock_info->type = LT_LEASE;
    lock_info->lease_sec = lease_sec;
    lock_info->hb = hb;

    return lock_id;
}

#ifdef __cplusplus
}
#endif