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
#include "ub_pool_lifecycle.h"
#include "knl_buffer_module.h"
#include "knl_buffer.h"
#include "knl_buffer_access.h"
#include "knl_buflatch.h"
#include "pcr_heap.h"
#include "dtc_buffer.h"
#include "dtc_drc.h"
#include "dtc_dcs.h"
#include "dtc_context.h"
#include "dtc_recovery.h"
#include "dtc_database.h"
#include "knl_rbp.h"
#include "dtc_remote_lock.h"
#include "dtc_remote_buffer.h"
#include "cm_memory.h"
#include "knl_ckpt.h"
#include "knl_remote_buffer.h"
#include "dtc_gbp_recovery.h"

/* Non-try GBP alloc: limited recycle+ckpt rounds (no infinite while). */
#define GBP_GET_CTRL_MAX_RETRY    3U

#define BUF_PAGE_COST (DEFAULT_PAGE_SIZE(session) + BUCKET_TIMES * sizeof(buf_bucket_t) + sizeof(buf_ctrl_t))
#define BUF_PAGE_COST_WITH_RBP (BUF_PAGE_COST + sizeof(buf_rbp_ctrl_t))

uint32 g_cks_level;
uint32 g_page_protect_check = 0;

static bool32 buf_rbp_post_recovery_check_enabled(knl_session_t *session)
{
    if (!rbp_db_enforce_primary_style_invariants(session) || !DB_IS_OPEN(session)) {
        return OG_FALSE;
    }

    if (DB_IS_CLUSTER(session) && g_dtc != NULL) {
        dtc_rcy_context_t *dtc_rcy = DTC_RCY_CONTEXT;
        rbp_context_t *rbp_context = &session->kernel->rbp_context;

        if (OGRAC_SESSION_IN_RECOVERY(session) || dtc_rcy->in_progress || dtc_rcy->phase == PHASE_RECOVERY ||
            rbp_context->dtc_read_active || rbp_context->dtc_read_node_count > 0) {
            return OG_FALSE;
        }
    }

    return OG_TRUE;
}

#define MAX_TOUCH_NUM 3

static const remote_page_info_t g_invalid_shmem_page_metadata = {
    .lock_ptr = OG_INVALID_ID64,
    .head_lsn = 0,
    .ckpt_flush_state = 0,
    .page_id = OG_INVALID_ID32,
    .file_id = OG_INVALID_ID16,
    .claimed_owner = OG_INVALID_ID8,
    .touch_number = OG_INVALID_ID16,
    .ref_num = OG_INVALID_ID16,
    .xlog_owner_node = OG_INVALID_ID16,
    .xlog_owner_node_timeline_id = { OG_INVALID_ID8, OG_INVALID_ID8, OG_INVALID_ID8, OG_INVALID_ID8, OG_INVALID_ID8,
                             OG_INVALID_ID8 },
    .is_hot = 0,
    .generation = 0,
};


static void buf_init_list(buf_set_t *set)
{
    for (uint32 i = 0; i < LRU_LIST_TYPE_COUNT; i++) {
        set->list[i] = g_init_list_t;
        set->list[i].type = i;
    }
}

static buf_ctrl_t g_init_buf_ctrl = { .bucket_id = OG_INVALID_ID32,
                                      .gbp_lock_local.s_ref = 0,
                                      .gbp_lock_local.ww_ref = 0,
                                      .gbp_lock_local.edge_lock = 0 };

status_t buf_init(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    buf_context_t *ogx = &kernel->buf_ctx;
    buf_set_t *set = NULL;
    uint64 offset;

    g_cks_level = kernel->attr.db_block_checksum;

    for (uint32 i = 0; i < ogx->buf_set_count; i++) {
        set = &ogx->buf_set[i];
        set->lock = 0;
        set->size = kernel->attr.data_buf_part_size;
        set->addr = kernel->attr.data_buf + i * kernel->attr.data_buf_part_align_size;
        cm_init_cond(&set->set_cond);
        /* set->size <= 32T, BUF_PAGE_COST >= 8360, set->capacity cannot overflow */
        set->capacity = (uint32)(set->size / (KNL_RBP_ENABLE(kernel) ? BUF_PAGE_COST_WITH_RBP : BUF_PAGE_COST));
        set->hwm = 0;
        set->meta_buf = NULL;
        set->page_buf = set->addr;
        offset = (uint64)DEFAULT_PAGE_SIZE(session) * set->capacity;
        set->ctrls = (buf_ctrl_t *)(set->addr + offset);
        offset += (uint64)set->capacity * sizeof(buf_ctrl_t);
        if (KNL_RBP_ENABLE(kernel)) {
            set->rbp_ctrls = (buf_rbp_ctrl_t *)(set->addr + offset);
            offset += set->capacity * sizeof(buf_rbp_ctrl_t);
        } else {
            set->rbp_ctrls = NULL;
        }
        set->buckets = (buf_bucket_t *)(set->addr + offset);
        set->bucket_num = BUCKET_TIMES * set->capacity;

        knl_reset_large_memory((char *)set->buckets, (uint64)sizeof(buf_bucket_t) * set->bucket_num);
        buf_init_list(set);
    }

    if (kernel->attr.enable_asynch && !session->kernel->attr.enable_dss) {
        return buf_aio_init(session);
    }

    cm_init_thread_lock(&ogx->buf_mutex);

    return OG_SUCCESS;
}

static inline uint32 buf_lru_get_list_len(buf_ctrl_t *list_start, buf_ctrl_t *list_end, uint8 in_old)
{
    uint32 len = 0;

    buf_ctrl_t *ctrl = list_start;
    while (ctrl != NULL) {
        len++;
        knl_panic_log(ctrl->in_old == in_old, "curr ctrl's in_old status is abnormal in LRU list, panic info: "
                      "page %u-%u type %u ctrl's in_old status %u current in_old status %u",
                      ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type, ctrl->in_old, in_old);
        if (ctrl == list_end) {
            break;
        }
        ctrl = ctrl->next;
    }
    return len;
}

static inline bool32 buf_lru_list_has_old(buf_lru_list_t *list)
{
    return (bool32)(list->type == LRU_LIST_MAIN || list->type == LRU_LIST_SCAN);
}

static inline void buf_lru_add_head(buf_lru_list_t *list, buf_ctrl_t *ctrl)
{
    ctrl->prev = NULL;
    ctrl->next = list->lru_first;

    if (list->lru_first != NULL) {
        list->lru_first->prev = ctrl;
    }

    list->lru_first = ctrl;
    if (list->lru_last == NULL) {
        list->lru_last = ctrl;
    }

    if (list->lru_old != NULL) {
        ctrl->in_old = 0;
    } else {
        ctrl->in_old = 1;
    }
    list->count++;
}

void buf_lru_add_tail(buf_lru_list_t *list, buf_ctrl_t *ctrl)
{
    ctrl->in_old = 1;
    ctrl->prev = list->lru_last;
    ctrl->next = NULL;

    if (list->lru_last != NULL) {
        list->lru_last->next = ctrl;
    }

    list->lru_last = ctrl;
    if (list->lru_first == NULL) {
        list->lru_first = ctrl;
    }

    if (list->lru_old != NULL) {
        list->old_count++;
    }
    list->count++;
}

/* adjust the LRU old list head pointer, so that the length of the old blocks list is at the OLD_RATION point */
static void buf_lru_adjust_old_len(buf_lru_list_t *list)
{
    if (list->lru_old == NULL) {
        return;
    }

    uint32 new_len = (uint32)(BUF_LRU_OLD_RATIO * list->count);
    knl_panic_log(list->count >= BUF_LRU_OLD_MIN_LEN,
                  "the buffer count of LRU list is abnormal, panic info: buffer counts %u", list->count);

#ifdef BUF_CHECK_OLD_BUF_LIST_LEN
    buf_assert_old_list_len(list);
#endif

    if (list->old_count + BUF_LRU_OLD_TOLERANCE < new_len) {
        while (list->old_count < new_len) {
            knl_panic_log(list->lru_old->in_old == 1, "the lru_old is not in_old.");
            knl_panic_log(list->lru_old->prev != NULL,
                          "the old list walks off the LRU head, panic info: count %u old_count %u new_len %u",
                          list->count, list->old_count, new_len);
            ++list->old_count;
            list->lru_old = list->lru_old->prev;
            knl_panic_log(list->lru_old->in_old == 0, "the lru_old is in_old.");
            list->lru_old->in_old = 1;
        }
#ifdef BUF_CHECK_OLD_BUF_LIST_LEN
        buf_assert_old_list_len(list);
#endif
        return;
    }

    if (list->old_count > BUF_LRU_OLD_TOLERANCE + new_len) {
        while (list->old_count > new_len) {
            knl_panic_log(list->lru_old->in_old == 1, "the lru_old is not in_old.");
            knl_panic_log(list->lru_old->next != NULL,
                          "the old list walks off the LRU tail, panic info: count %u old_count %u new_len %u",
                          list->count, list->old_count, new_len);
            list->lru_old->in_old = 0;
            list->lru_old = list->lru_old->next;
            knl_panic_log(list->lru_old->in_old == 1, "the lru_old is not in_old.");
            --list->old_count;
        }
#ifdef BUF_CHECK_OLD_BUF_LIST_LEN
        buf_assert_old_list_len(list);
#endif
        return;
    }

    return;
}

/*
 * add a page to the head of the old list
 */
static inline void buf_lru_add_old(buf_lru_list_t *list, buf_ctrl_t *ctrl)
{
    ctrl->in_old = 1;
    ctrl->prev = NULL;
    ctrl->next = list->lru_old;

    knl_panic_log(list->lru_old != NULL, "the lru_old is NULL, panic info: page %u-%u type %u",
                  ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);

    if (list->lru_old->prev != NULL) {
        list->lru_old->prev->next = ctrl;
    }
    ctrl->prev = list->lru_old->prev;
    list->lru_old->prev = ctrl;

    if (list->lru_first == list->lru_old) {
        list->lru_first = ctrl;
    }

    list->lru_old = ctrl;

    list->old_count++;
    list->count++;
}

void buf_lru_add_ctrl(buf_lru_list_t *list, buf_ctrl_t *ctrl, buf_add_pos_t pos)
{
    knl_panic_log(list->type != LRU_LIST_WRITE, "write list should not be operated with buf_lru_add_ctrl");
    ctrl->list_id = list->type;

    if (pos == BUF_ADD_HOT || ctrl->is_pinned) {
        buf_lru_add_head(list, ctrl);
    } else if (pos == BUF_ADD_COLD || list->lru_old == NULL) {
        buf_lru_add_tail(list, ctrl);
    } else {
        buf_lru_add_old(list, ctrl);
    }

    if (buf_lru_list_has_old(list) && list->count == BUF_LRU_OLD_MIN_LEN) {
        knl_panic_log(list->lru_old == NULL, "the lru_old is not NULL, panic info: page %u-%u type %u, "
                      "lru_old_page %u-%u type %u", ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type,
                      list->lru_old->page_id.file, list->lru_old->page_id.page, list->lru_old->page->type);
        knl_panic_log(list->lru_first->in_old == 1, "the lru_first is not in_old, panic info: page %u-%u type %u",
                      ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);
        knl_panic_log(list->old_count == 0, "old buffer count in LRU list is abnormal, panic info: page %u-%u type %u "
                      "old_count %u", ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type, list->old_count);
        list->lru_old = list->lru_first;
        list->old_count = list->count;
    }

#ifdef BUF_CHECK_OLD_BUF_LIST_LEN
    if (list->lru_old != NULL) {
        buf_assert_old_list_len(list);
    }
#endif
}

void buf_remove_ctrl(buf_lru_list_t *list, buf_ctrl_t *ctrl)
{
    if (ctrl->prev != NULL) {
        ctrl->prev->next = ctrl->next;
    }

    if (ctrl->next != NULL) {
        ctrl->next->prev = ctrl->prev;
    }

    if (list->lru_last == ctrl) {
        list->lru_last = ctrl->prev;
    }
    if (list->lru_first == ctrl) {
        list->lru_first = ctrl->next;
    }

    knl_panic_log(list->count > 0, "the buffer count of lru_list is abnormal, panic info: page %u-%u type %u count %u",
                  ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type, list->count);
    list->count--;
}

void buf_lru_remove_ctrl(buf_lru_list_t *list, buf_ctrl_t *ctrl)
{
    knl_panic_log(list->count > 0, "the buffer count of lru_list is abnormal, panic info: page %u-%u type %u count %u",
                  ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type, list->count);
    buf_remove_ctrl(list, ctrl);
    if (!buf_lru_list_has_old(list)) {
        ctrl->prev = NULL;
        ctrl->next = NULL;
        return;
    }

    if (list->lru_old == ctrl) {
        knl_panic_log(list->lru_old->in_old == 1, "the lru_old page is not in_old, panic info: page %u-%u type %u",
                      ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);
        if (ctrl->prev != NULL) {
            list->lru_old = ctrl->prev;
            knl_panic_log(list->lru_old->in_old == 0, "the lru_old page is in_old, panic info: page %u-%u type %u",
                          ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);
            list->lru_old->in_old = 1;
        } else {
            list->lru_old = ctrl->next;
            list->old_count--;
            knl_panic_log(list->lru_old != NULL, "the lru_old is NULL, panic info: page %u-%u type %u",
                          ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);
            knl_panic_log(list->lru_old->in_old == 1, "the lru_old page is not in_old, panic info: page %u-%u type %u",
                          ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);
        }
    } else {
        if (list->lru_old != NULL && ctrl->in_old) {
            list->old_count--;
        }
    }

    ctrl->prev = NULL;
    ctrl->next = NULL;

    if (list->count == BUF_LRU_OLD_MIN_LEN - 1) {
        knl_panic_log(list->lru_old != NULL, "the lru_old is NULL, panic info: page %u-%u type %u",
                      ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);
        knl_panic_log(list->lru_old->in_old == 1, "the lru_old page is not in_old, panic info: page %u-%u type %u",
                      ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);
        buf_ctrl_t *tmp = list->lru_first;
        while (tmp != NULL && tmp != list->lru_old) {
            knl_panic_log(tmp->in_old == 0, "curr ctrl is in old, panic info: page %u-%u type %u",
                          ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);
            tmp->in_old = 1;
            tmp = tmp->next;
        }
        list->lru_old = NULL;
        list->old_count = 0;
    }

    knl_panic_log((list->count < BUF_LRU_OLD_MIN_LEN && list->lru_old == NULL) ||
                  (list->count >= BUF_LRU_OLD_MIN_LEN && list->lru_old != NULL),
                  "panic info: page %u-%u type %u", ctrl->page_id.file, ctrl->page_id.page, ctrl->page->type);

#ifdef BUF_CHECK_OLD_BUF_LIST_LEN
    if (list->lru_old != NULL) {
        buf_assert_old_list_len(list);
    }
#endif
}

/* add source list to tail of target list */
static void buf_lru_append_list_inner(buf_lru_list_t *target, buf_lru_list_t *source)
{
    if (source->lru_first != NULL) {
        source->lru_first->prev = target->lru_last;
    }

    if (target->lru_last != NULL) {
        target->lru_last->next = source->lru_first;
    }

    if (target->lru_first == NULL) {
        target->lru_first = source->lru_first;
    }

    target->lru_last = source->lru_last;
    target->count += source->count;
}

void buf_lru_append_list(buf_lru_list_t *target, buf_lru_list_t *source)
{
    if (source->count == 0) {
        return;
    }

    cm_spin_lock(&target->lock, NULL);
    buf_ctrl_t *cur_ctrl = source->lru_first;
    uint32 count = source->count;
    while (cur_ctrl != NULL && count > 0) {
        cur_ctrl->list_id = target->type;
        cur_ctrl = cur_ctrl->next;
        count--;
    }
    buf_lru_append_list_inner(target, source);
    cm_spin_unlock(&target->lock);
}

/* move ctrl to hot point of lru list */
static inline void buf_lru_shift_ctrl(buf_lru_list_t *list, buf_ctrl_t *ctrl)
{
    buf_lru_remove_ctrl(list, ctrl);
    buf_lru_add_ctrl(list, ctrl, BUF_ADD_HOT);
}

/*
 * page flushed to disk, but it has not flushed to rbp.
 * it can be reclaimed after it has been flushed to disk.
 * in such case, becuause ctrl is reused and a new page enters,
 * the page will not be flushed to rbp,
 * so, we must notice rbp, it maybe has gap.
 */
static void buf_check_rbp_queue_gap(knl_session_t *session, buf_ctrl_t *item)
{
    if (item->rbp_ctrl->is_rbpdirty) {
        if (item->bucket_id != OG_INVALID_ID32) {
            buf_set_t *set = &session->kernel->buf_ctx.buf_set[item->buf_pool_id];
            buf_bucket_t *bucket = BUF_GET_BUCKET(set, item->bucket_id);
            buf_latch_x(session, bucket, item, OG_TRUE);
            /*
             * Prefer snapshot detach before this ctrl is reused.  If memory is
             * unavailable, the detach helper drops the queue item and forces a
             * RBP gap, preserving recovery correctness without blocking recycle.
             */
            if (!rbp_try_detach_pending_page(session, item)) {
                item->load_status = BUF_NEED_LOAD;
            }
            buf_unlatch(session, item, OG_FALSE);
        } else {
            rbp_queue_set_gap(session, item);
        }
    }
}

static void buf_init_ctrl(knl_session_t *session, buf_set_t *set, buf_ctrl_t *item, bool32 from_hwm, uint32 options)
{
    page_head_t *page = item->page;

    /*
     * Only local buffer ctrls carry a per-page RBP control.  The GBP shared
     * sets built by drc_init_remote_buf_struct have no rbp_ctrls region and
     * buf_alloc_hwm_shmem() leaves rbp_ctrl NULL.  With the recovery switch on,
     * skip the RBP branch for such ctrls; with the switch off this is the
     * upstream condition and the upstream NULL dereference is preserved.
     */
    if (SECUREC_UNLIKELY(KNL_RBP_ENABLE(session->kernel) &&
        (item->rbp_ctrl != NULL || !session->kernel->attr.enable_gbp_rc))) {
        buf_ctrl_t init_ctrl_with_rbp = g_init_buf_ctrl;

        init_ctrl_with_rbp.rbp_ctrl = item->rbp_ctrl;
        if (!from_hwm) {
            buf_check_rbp_queue_gap(session, item);
        }
        cm_spin_lock(&item->rbp_ctrl->init_lock, NULL);
        *item = init_ctrl_with_rbp;
        item->page = page;
        /* do not memset pending RBP queue state while the writer may still own an item */
        item->rbp_ctrl->is_from_rbp = OG_FALSE;
        item->rbp_ctrl->rbp_read_version = 0;
        item->rbp_ctrl->page_status = RBP_PAGE_NONE;
        item->rbp_ctrl->guard_lsn = 0;
        cm_spin_unlock(&item->rbp_ctrl->init_lock);
    } else {
        *item = g_init_buf_ctrl;
        item->page = page;
    }

    /*
     * strategy to add page to different list with different options:
     * 1. use scan list only if  buffer size is little.
     * 2. otherwise, add page to main list if resident.
     * 3. otherwise, add page to scan list if allocate from hwm or enter page with SEQUENTIAL.
     * 4. otherwise, add page to main list.
     */
    if (set->capacity < BUF_OPTIMIZE_MIN_PAGES) {
        item->list_id = LRU_LIST_SCAN;
        return;
    }

    if (options & ENTER_PAGE_RESIDENT) {
        item->list_id = LRU_LIST_MAIN;
        return;
    }

    if (from_hwm || (options & ENTER_PAGE_SEQUENTIAL)) {
        item->list_id = LRU_LIST_SCAN;
    } else {
        item->list_id = LRU_LIST_MAIN;
    }
}

static inline uint32 buf_bucket_hash(page_id_t page_id, uint32 range)
{
    /* after mod range, the result is less than 0xffffffff */
    return (HASH_SEED * page_id.page + page_id.file) * HASH_SEED % range;
}

static inline uint32 buf_get_pool_id_by_hash(uint32 hash_val, uint32 pool_num)
{
    return hash_val % pool_num;
}

static inline uint32 buf_get_bucket_id_by_hash(uint32 hash_val, uint32 bucket_num)
{
    return hash_val % bucket_num;
}

static inline int32 buf_find_visited(buf_bucket_t **bucket_visited, uint32 bucket_visisted_num,
    buf_bucket_t *cur_bucket)
{
    int i;
    for (i = 0; i < bucket_visisted_num; i++) {
        if (cur_bucket == bucket_visited[i]) {
            return i;
        }
    }
    return -1;
}

static inline bool32 buf_can_expire(buf_ctrl_t *ctrl, buf_expire_type_t expire_type)
{
    if (dtc_gbp_recovery_keep_local(ctrl->page_id)) {
        return OG_FALSE;
    }
    if (expire_type == BUF_EVICT) {
        return BUF_CAN_EVICT(ctrl);
    } else if (SECUREC_UNLIKELY(expire_type == BUF_EXPIRE_PAGE)) {
        return BUF_CAN_EXPIRE_PAGE(ctrl);
    } else if (SECUREC_UNLIKELY(expire_type == BUF_EXPIRE_CACHE)) {
        return BUF_CAN_EXPIRE_CACHE(ctrl);
    }
    return OG_FALSE;
}


static bool32 buf_gbp_can_expire_shmem(buf_ctrl_t *ctrl, buf_expire_type_t expire_type)
{
    DTC_UB_SCOPE_OR_RETURN(0);
    // TOODO: This should be an atomic load from shmem with UB API
    remote_page_info_t *shmem_meta = ctrl->shmem_page_meta;
    uint16 ref_num = shmem_meta->ref_num;
    uint16 touch_num = shmem_meta->touch_number;
    ctrl->ref_num = ref_num;
    ctrl->touch_number = touch_num;
    if (expire_type == BUF_EVICT) {
        return !(ref_num > 0) && !(touch_num >= MAX_TOUCH_NUM);
    } else if (SECUREC_UNLIKELY(expire_type == BUF_EXPIRE_PAGE)) {
        // TOODO
    } else if (SECUREC_UNLIKELY(expire_type == BUF_EXPIRE_CACHE)) {
        // TOODO
    }
    return OG_FALSE;
}

void buf_verify_page_on_disk(knl_session_t *session, buf_ctrl_t *ctrl, page_head_t *page, int32 *datafiles,
    char *read_buf, const char *reason)
{
    page_id_t page_id = (ctrl != NULL) ? ctrl->page_id : AS_PAGID(page->id);
    if (page_compress(session, page_id) || page->type == PAGE_TYPE_PUNCH_PAGE || PAGE_SIZE(*page) == 0) {
        return;
    }

    datafile_t *df = DATAFILE_GET(session, page_id.file);
    int32 *handle = &datafiles[page_id.file];
    int64 offset = (int64)page_id.page * DEFAULT_PAGE_SIZE(session);
    page_head_t *diskPage = (page_head_t *)read_buf;

    if (spc_read_datafile(session, df, handle, offset, diskPage, DEFAULT_PAGE_SIZE(session)) != OG_SUCCESS) {
        knl_panic_log(0, "[PAGE_PROTECT][DISK_CHECK_LOAD_FAIL] reason=%s page=%u-%u mem_lsn=%llu mem_pcn=%u "
                      "offset=%lld dirty=%u remote_dirty=%u edp=%u marked=%u in_ckpt=%u lock=%u ctrl=%p datafile=%s",
                      reason, page_id.file, page_id.page, (uint64)page->lsn, (uint32)page->pcn, offset,
                      (ctrl != NULL) ? (uint32)ctrl->is_dirty : 0,
                      (ctrl != NULL) ? (uint32)ctrl->is_remote_dirty : 0,
                      (ctrl != NULL) ? (uint32)ctrl->is_edp : 0,
                      (ctrl != NULL) ? (uint32)ctrl->is_marked : 0,
                      (ctrl != NULL) ? (uint32)ctrl->in_ckpt : 0,
                      (ctrl != NULL) ? (uint32)ctrl->lock_mode : 0,
                      (void *)ctrl, df->ctrl->name);
    }

    bool32 same_page = IS_SAME_PAGID(page_id, AS_PAGID(diskPage->id));
    bool32 lsn_regress = diskPage->lsn < page->lsn;
    bool32 pcn_regress = (diskPage->lsn == page->lsn && (int32)(page->pcn - diskPage->pcn) > 0);
    if (!same_page || lsn_regress || pcn_regress) {
        knl_panic_log(0, "[PAGE_PROTECT][DISK_PAGE_OLDER] reason=%s page=%u-%u disk_page=%u-%u "
                      "mem_lsn=%llu mem_pcn=%u disk_lsn=%llu disk_pcn=%u offset=%lld dirty=%u remote_dirty=%u "
                      "edp=%u marked=%u in_ckpt=%u lock=%u load=%u edp_map=%llu latest_lfn=%llu ctrl=%p regress=%s "
                      "datafile=%s",
                      reason, page_id.file, page_id.page, AS_PAGID(diskPage->id).file,
                      AS_PAGID(diskPage->id).page, (uint64)page->lsn, (uint32)page->pcn,
                      (uint64)diskPage->lsn, (uint32)diskPage->pcn, offset,
                      (ctrl != NULL) ? (uint32)ctrl->is_dirty : 0,
                      (ctrl != NULL) ? (uint32)ctrl->is_remote_dirty : 0,
                      (ctrl != NULL) ? (uint32)ctrl->is_edp : 0,
                      (ctrl != NULL) ? (uint32)ctrl->is_marked : 0,
                      (ctrl != NULL) ? (uint32)ctrl->in_ckpt : 0,
                      (ctrl != NULL) ? (uint32)ctrl->lock_mode : 0,
                      (ctrl != NULL) ? (uint32)ctrl->load_status : 0,
                      (ctrl != NULL) ? (uint64)ctrl->edp_map : 0,
                      (ctrl != NULL) ? (uint64)ctrl->lastest_lfn : 0,
                      (void *)ctrl, !same_page ? "page_id" : (lsn_regress ? "lsn" : "pcn"), df->ctrl->name);
    }
}

static inline void buf_expire_compress_remove(buf_bucket_t **bucket_visited, uint32 bucket_visisted_num,
    int32 *map_ctrl_to_bucket, buf_ctrl_t *head, buf_expire_type_t expire_type)
{
    for (int i = 0; i < PAGE_GROUP_COUNT; i++) {
        buf_remove_from_bucket(bucket_visited[map_ctrl_to_bucket[i]], head->compress_group[i]);
        head->compress_group[i]->bucket_id = OG_INVALID_ID32;
        if (SECUREC_UNLIKELY(expire_type == BUF_EXPIRE_PAGE)) {
            head->compress_group[i]->is_resident = 0;
        }
    }

    for (int i = 0; i < bucket_visisted_num; i++) {
        cm_spin_unlock(&bucket_visited[i]->lock);
    }
}

static inline void buf_expire_compress_link_member(knl_session_t *session, buf_set_t *set, buf_lru_list_t *list,
    buf_ctrl_t *head)
{
    buf_lru_list_t *scan_list = &set->scan_list;
    buf_lru_list_t *actual_add_list = list;
    bool32 is_write_list = (list->type == LRU_LIST_WRITE);

    if (SECUREC_UNLIKELY(is_write_list)) {
        // write list can not be linked with usual way. we change to scan list.
        cm_spin_lock(&scan_list->lock, &session->stat->spin_stat.stat_buffer);
        actual_add_list = scan_list;
    }
    
    for (int i = 1; i < PAGE_GROUP_COUNT; i++) {
        buf_ctrl_t *cur_ctrl = head->compress_group[i];
        head->compress_group[i] = NULL; // decouple member from head
        cur_ctrl->compress_group[0] = NULL; // decouple head from member
        buf_lru_add_ctrl(actual_add_list, cur_ctrl, BUF_ADD_COLD);
    }
    head->compress_group[0] = NULL; // clean head to head.

    if (SECUREC_UNLIKELY(is_write_list)) {
        cm_spin_unlock(&scan_list->lock);
    }
}

static void buf_compress_cold_down(knl_session_t *session, buf_ctrl_t *head)
{
    uint32 i;
    buf_ctrl_t *cur_ctrl = NULL;

    for (i = 0; i < PAGE_GROUP_COUNT; i++) {
        cur_ctrl = head->compress_group[i];

        /* after all the members linked later, it can be seen here, so it can not be null */
        knl_panic_log(cur_ctrl != NULL, "A null ctrl appears in compress group, head file:%u, pageid:%u, index:%u",
            head->page_id.file, head->page_id.page, i);

        cur_ctrl->touch_number /= BUF_AGE_DECREASE_FACTOR;
    }
}

static uint32 buf_expire_compress(knl_session_t *session, buf_set_t *set, buf_lru_list_t *list, buf_ctrl_t *head,
                                  buf_expire_type_t expire_type)
{
    uint32 i;
    buf_ctrl_t *cur_ctrl = NULL;
    buf_bucket_t *cur_bucket = NULL;
    buf_bucket_t *bucket_visited[PAGE_GROUP_COUNT];
    int32 map_ctrl_to_bucket[PAGE_GROUP_COUNT];
    uint32 bucket_visisted_num = 0;

    knl_panic(PAGE_IS_COMPRESS_HEAD(head->page_id));

    /*
     * try locking the bucket of the group ctrls and poll the ctrl status,
     * if any trial or poll fails, cancel the locks and return false.
     * only when all the ctrls are locked, we then can evict them.
     */
    for (i = 0; i < PAGE_GROUP_COUNT; i++) {
        cur_ctrl = head->compress_group[i];
        knl_panic_log(cur_ctrl != NULL, "member is not in buffer:%d, page:%d-%d, expire:%d, list:%d",
            i, cur_ctrl->page_id.file, cur_ctrl->page_id.page, expire_type, list->type);

        buf_set_t* cur_set = &session->kernel->buf_ctx.buf_set[cur_ctrl->buf_pool_id];
        cur_bucket = BUF_GET_BUCKET(cur_set, cur_ctrl->bucket_id);

        int visited_id = buf_find_visited(bucket_visited, bucket_visisted_num, cur_bucket);
        if (visited_id != -1) {
            if (buf_can_expire(cur_ctrl, expire_type)) {
                map_ctrl_to_bucket[i] = visited_id;
                continue;
            }
        } else if (cm_spin_timed_lock(&cur_bucket->lock, 100)) {
            if (buf_can_expire(cur_ctrl, expire_type)) {
                map_ctrl_to_bucket[i] = bucket_visisted_num;
                bucket_visited[bucket_visisted_num++] = cur_bucket;
                continue;
            }
            cm_spin_unlock(&cur_bucket->lock);
        }

        break; // to fail the expiration
    }

    /* cancel the bucket locks if not all ctrls are reached */
    if (i < PAGE_GROUP_COUNT) {
        for (i = 0; i < bucket_visisted_num; i++) {
            cm_spin_unlock(&bucket_visited[i]->lock);
        }
        buf_compress_cold_down(session, head);
        return 0; // fail
    }

    /* Now, it is safe to expire the group ctrls
     * Step 1. remove the ctrls from their buckets, exipre the ctrls, and release the locks of the buckets.
     * Step 2. link the member ctrls to list (we now simply choose the current list), and set NULL to all member
               pointers.
    */
    buf_expire_compress_remove(bucket_visited, bucket_visisted_num, map_ctrl_to_bucket, head, expire_type);
    buf_expire_compress_link_member(session, set, list, head);
    return PAGE_GROUP_COUNT; // successful number
}

static uint32 buf_expire_normal(knl_session_t *session, buf_set_t *set, buf_ctrl_t *ctrl, buf_expire_type_t expire_type)
{
    if (!buf_can_expire(ctrl, expire_type)) {
        ctrl->touch_number /= BUF_AGE_DECREASE_FACTOR;
        return 0; // fail
    }

    buf_bucket_t *bucket = BUF_GET_BUCKET(set, ctrl->bucket_id);

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    if (!buf_can_expire(ctrl, expire_type)) {
        cm_spin_unlock(&bucket->lock);
        return 0; // fail
    }
    buf_remove_from_bucket(bucket, ctrl);
    cm_spin_unlock(&bucket->lock);

    ctrl->bucket_id = OG_INVALID_ID32;
    if (SECUREC_UNLIKELY(expire_type == BUF_EXPIRE_PAGE)) {
        ctrl->is_resident = 0;
    }
    ctrl->is_edp = 0;
    ctrl->edp_map = 0;

    return 1; // successful number
}
static uint32 buf_gbp_expire_normal_shmem(knl_session_t *session, buf_set_t *set, buf_ctrl_t *ctrl,
                                      buf_expire_type_t expire_type)
{
    DTC_UB_SCOPE_OR_RETURN(0);
    remote_page_info_t *shmem_meta = ctrl->shmem_page_meta;
    if (!buf_gbp_can_expire_shmem(ctrl, expire_type)) {
        // TOODO: this should be an atomic UB store
        shmem_meta->touch_number = ctrl->touch_number / BUF_AGE_DECREASE_FACTOR;
        return 0;  // fail
    }

    buf_bucket_t *bucket = BUF_GET_BUCKET(set, ctrl->bucket_id);
    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    // Check again
    if (!buf_gbp_can_expire_shmem(ctrl, expire_type)) {
        cm_spin_unlock(&bucket->lock);
        return 0;  // fail
    }
    cm_spin_unlock(&bucket->lock);
    if (SECUREC_UNLIKELY(expire_type == BUF_EXPIRE_PAGE)) {
        ctrl->is_resident = 0;
    }
    return 1;  // successful number
}


uint32 buf_expire_cache(knl_session_t *session, buf_set_t *set)
{
    buf_ctrl_t *item = NULL;
    buf_ctrl_t *shift = NULL;
    uint32 total = 0;
    buf_lru_list_t *list = NULL;

    for (uint32 i = 0; i < LRU_LIST_WRITE; i++) {
        list = &set->list[i];
        cm_spin_lock(&list->lock, &session->stat->spin_stat.stat_buffer);
        item = list->lru_last;
        /* List count will increase since compression members will be added to list tail.
         * On the other way, un-expired will be moved to list head.
         * We snap the list count, and traverse the snaped no matter how the list changes.
         */
        uint32 snap_count = list->count;
        for (uint32 j = 0; j < snap_count; j++) {
            shift = item;
            item = item->prev;

            if (shift->bucket_id == OG_INVALID_ID32) {
                continue;
            }

            uint32 expired_num;
            if (BUF_IS_COMPRESS(shift)) {
                expired_num = buf_expire_compress(session, set, list, shift, BUF_EXPIRE_CACHE);
            } else {
                expired_num = buf_expire_normal(session, set, shift, BUF_EXPIRE_CACHE);
            }
            total += expired_num;

            if (expired_num == 0 && !BUF_CAN_EXPIRE_CACHE(shift)) {
                buf_lru_shift_ctrl(list, shift);
            }
        }
        cm_spin_unlock(&list->lock);
    }
    return total;
}

void buf_expire_page(knl_session_t *session, page_id_t page_id)
{
    buf_ctrl_t *ctrl = NULL;
    buf_bucket_t *bucket = NULL;
    uint8 list_id;
    buf_lru_list_t *list = NULL;

    if (IS_INVALID_PAGID(page_id)) {
        return;
    }

    uint32 hash_val = buf_page_hash_value(page_id);
    uint32 buf_pool_id = buf_get_pool_id_by_hash(hash_val, session->kernel->buf_ctx.buf_set_count);
    buf_set_t *set = &session->kernel->buf_ctx.buf_set[buf_pool_id];
    uint32 hash_id = buf_get_bucket_id_by_hash(hash_val, set->bucket_num);
    bucket = BUF_GET_BUCKET(set, hash_id);

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    ctrl = buf_find_from_bucket(bucket, page_id);
    if (ctrl == NULL) {
        cm_spin_unlock(&bucket->lock);
        return;
    }

    /* Skip non-head compressed page */
    if (BUF_IS_COMPRESS(ctrl) && !PAGE_IS_COMPRESS_HEAD(page_id)) {
        cm_spin_unlock(&bucket->lock);
        return;
    }

    /* We shoul lock the list to avoid potential bug. If we do not do this, another session may
     * see a ctrl with a valid bucket, but then it's bucket becomes invalid when accessing.
     * To lock the list, the bucket must be released first. We can re-lock it after locking the list
     */
    list_id = ctrl->list_id; // snap the list id before unlocking bucket.
    if (SECUREC_UNLIKELY(list_id >= LRU_LIST_TYPE_COUNT)) {
        cm_spin_unlock(&bucket->lock);
        return;
    }

    list = &set->list[list_id];
    cm_spin_unlock(&bucket->lock);

    cm_spin_lock(&list->lock, &session->stat->spin_stat.stat_buffer);
    /* The ctrl may have chaned after we lock the list,
     * if so,  we skip this expireation.
     */
    if (ctrl->bucket_id == OG_INVALID_ID32 || ctrl->list_id != list_id ||
        !IS_SAME_PAGID(ctrl->page_id, page_id)) {
        cm_spin_unlock(&list->lock);
        return;
    }

    if (BUF_IS_COMPRESS(ctrl)) {
        buf_expire_compress(session, set, list, ctrl, BUF_EXPIRE_PAGE);
    } else {
        buf_expire_normal(session, set, ctrl, BUF_EXPIRE_PAGE);
    }

    cm_spin_unlock(&list->lock);
}

static bool32 buf_is_cold_dirty_general(knl_session_t *session, buf_ctrl_t *head)
{
    uint32 i;
    buf_ctrl_t *cur_ctrl = NULL;

    if (head->is_dirty && !BUF_IS_HOT(head)) {
        return OG_TRUE;
    }

    if (!BUF_IS_COMPRESS(head)) {
        return OG_FALSE;
    }

    for (i = 1; i < PAGE_GROUP_COUNT; i++) {
        cur_ctrl = head->compress_group[i];

        /* after all the members linked later, it can be seen here, so it can not be null */
        knl_panic_log(cur_ctrl != NULL, "A null ctrl appears in compress group, head file:%u, pageid:%u, index:%u",
            head->page_id.file, head->page_id.page, i);

        if (cur_ctrl->is_dirty && !BUF_IS_HOT(cur_ctrl)) {
            return OG_TRUE;
        }
    }
    
    return OG_FALSE;
}

static bool32 buf_can_evict_general(knl_session_t *session, buf_ctrl_t *head)
{
    uint32 i;
    buf_ctrl_t *cur_ctrl = NULL;

    if (!buf_can_expire(head, BUF_EVICT)) {
        return OG_FALSE;
    }

    if (!BUF_IS_COMPRESS(head)) {
        return OG_TRUE;
    }

    for (i = 1; i < PAGE_GROUP_COUNT; i++) {
        cur_ctrl = head->compress_group[i];

        /* after all the members linked later, it can be seen here, so it can not be null */
        knl_panic_log(cur_ctrl != NULL, "A null ctrl appears in compress group, head file:%u, pageid:%u, index:%u",
            head->page_id.file, head->page_id.page, i);

        if (!buf_can_expire(cur_ctrl, BUF_EVICT)) {
            return OG_FALSE;
        }
    }

    return OG_TRUE;
}

static void buf_move_clean_list(knl_session_t *session, buf_set_t *set, buf_lru_list_t *list)
{
    buf_ctrl_t *shift = NULL;
    uint32 moved = 0;

    cm_spin_lock(&list->lock, &session->stat->spin_stat.stat_buffer);
    buf_ctrl_t *item = list->lru_last;
    while (item != NULL && moved < BUF_MOVE_CLEAN_BATCH) {
        shift = item;
        item = shift->prev;
        buf_lru_remove_ctrl(list, shift);
        buf_add_pos_t pos = shift->is_resident ? BUF_ADD_HOT : BUF_ADD_COLD;
        buf_lru_add_ctrl(&set->scan_list, shift, pos);
        moved++;
    }
    cm_spin_unlock(&list->lock);
    cm_release_cond(&set->set_cond);
}

static bool32 buf_gbp_shmem_ctrl_is_reusable(buf_ctrl_t *ctrl)
{
    remote_page_info_t *meta = NULL;

    if (ctrl == NULL || ctrl->bucket_id != OG_INVALID_ID32 || ctrl->shmem_page_meta == NULL) {
        return OG_FALSE;
    }
    meta = ctrl->shmem_page_meta;
    if (meta->is_hot != OG_FALSE || gbp_slot_names_live_page(meta)) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

/* Without the slot X lock. need_ckpt is set when the image is stable but the cursor is still behind. */
static bool32 buf_gbp_shmem_flush_ready(buf_ctrl_t *ctrl, bool32 *need_ckpt)
{
    remote_page_info_t *meta = ctrl->shmem_page_meta;
    uint32 page_size;
    uint64 head;
    uint64 tail;
    uint64 state;

    if (need_ckpt != NULL) {
        *need_ckpt = OG_FALSE;
    }
    if (meta == NULL || ctrl->shmem_page_addr == NULL || meta->generation == UINT32_MAX) {
        return OG_FALSE;
    }
    page_size = g_dtc->kernel->attr.page_size;
    head = meta->head_lsn;
    tail = *gbp_tail_ptr_from_page(ctrl->shmem_page_addr, page_size);
    state = gbp_ckpt_get_state(meta);
    if (gbp_ckpt_state_is_marked(state) || head == 0 || head != tail) {
        return OG_FALSE;
    }
    if (gbp_ckpt_state_lsn(state) < head) {
        if (need_ckpt != NULL) {
            *need_ckpt = OG_TRUE;
        }
        return OG_FALSE;
    }
    return OG_TRUE;
}

static bool32 buf_gbp_shmem_flush_recheck(buf_ctrl_t *ctrl, uint64 lock_ptr, uint64 head_lsn)
{
    remote_page_info_t *meta = ctrl->shmem_page_meta;
    uint32 page_size;
    uint64 tail;
    uint64 state;

    if (meta == NULL || ctrl->shmem_page_addr == NULL || meta->lock_ptr != lock_ptr) {
        return OG_FALSE;
    }
    if (ctrl->is_hot == OG_FALSE || meta->is_hot == OG_FALSE) {
        return OG_FALSE;
    }
    if (meta->file_id != ctrl->page_id.file || meta->page_id != ctrl->page_id.page) {
        return OG_FALSE;
    }
    if (meta->head_lsn != head_lsn || meta->head_lsn == 0 || meta->generation == UINT32_MAX) {
        return OG_FALSE;
    }
    page_size = g_dtc->kernel->attr.page_size;
    tail = *gbp_tail_ptr_from_page(ctrl->shmem_page_addr, page_size);
    state = gbp_ckpt_get_state(meta);
    if (meta->head_lsn != tail || gbp_ckpt_state_is_marked(state) || gbp_ckpt_state_lsn(state) < meta->head_lsn) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

status_t buf_gbp_shmem_evict(knl_session_t *session, buf_ctrl_t *shmem_ctrl, remote_page_info_t *out_shmem_page_meta,
                         bool32 list_locked)
{
    if (session == NULL || !session->kernel->attr.enable_gbp) {
        return OG_ERROR;
    }
    DTC_UB_SCOPE_OR_RETURN(OG_ERROR);
    // retreive shmem set from global buffer context
    remote_buf_context_t *shmem_ctx = DRC_GBP_BUF_CTX;

    uint32 hash_val = buf_page_hash_value(shmem_ctrl->page_id);
    uint32 buf_pool_id = buf_get_pool_id_by_hash(hash_val, shmem_ctx->buf_set_count);
    buf_set_t *shmem_set = &shmem_ctx->buf_set[buf_pool_id];

    if (shmem_ctrl->shmem_page_meta == NULL) {
        OG_LOG_RUN_ERR("[BUF] shmem_page_meta is NULL");
        return OG_ERROR;
    }

    uint64 lock_ptr = shmem_ctrl->shmem_page_meta->lock_ptr;

    knl_begin_session_wait(session, GBP_EVICT, OG_TRUE);

    // Acquire global lock
    status_t ret = drc_gbp_distribute_lock(session, lock_ptr, shmem_ctrl->page_id, LATCH_MODE_X);
    if (ret != OG_SUCCESS) {
        knl_end_session_wait(session, GBP_EVICT);
        return ret;
    }

    // Copy the published image first. DRC keeps this head_lsn; the slot itself is tombstoned below.
    errno_t err = memcpy_s(out_shmem_page_meta, sizeof(remote_page_info_t), shmem_ctrl->shmem_page_meta,
                           sizeof(remote_page_info_t));
    knl_securec_check(err);

    {
        remote_page_info_t *meta = shmem_ctrl->shmem_page_meta;
        uint32 old_gen = meta->generation;
        uint32 page_size = DEFAULT_PAGE_SIZE(session);
        uint32 new_gen = (old_gen == UINT32_MAX) ? UINT32_MAX : (old_gen + 1);

        meta->is_hot = OG_FALSE;
        CM_MFENCE;
        if (shmem_ctrl->shmem_page_addr != NULL) {
            *gbp_tail_ptr_from_page(shmem_ctrl->shmem_page_addr, page_size) = 0;
        }
        err = memcpy_s(meta, sizeof(remote_page_info_t), &g_invalid_shmem_page_metadata, sizeof(remote_page_info_t));
        knl_securec_check(err);
        meta->lock_ptr = lock_ptr;
        meta->generation = new_gen;
        meta->is_hot = OG_FALSE;
        gbp_ckpt_set_state(meta, 0);
    }

    // Release and free global lock
    ret = drc_gbp_distribute_unlock(session, lock_ptr, shmem_ctrl->page_id, LATCH_MODE_X);
    if (ret != OG_SUCCESS) {
        knl_end_session_wait(session, GBP_EVICT);
        return ret;
    }

    buf_lru_list_t *curr_list = &shmem_set->list[shmem_ctrl->list_id];

    // Remove from shmem hash bucket so future lookups won't find this page in shmem
    if (shmem_ctrl->bucket_id == OG_INVALID_ID32) {
        knl_end_session_wait(session, GBP_EVICT);
        return OG_ERROR;
    }

    buf_bucket_t *bucket = BUF_GET_BUCKET(shmem_set, shmem_ctrl->bucket_id);
    if (bucket == NULL) {
        knl_end_session_wait(session, GBP_EVICT);
        return OG_ERROR;
    }

    shmem_ctrl->bucket_id = OG_INVALID_ID32;
    shmem_ctrl->load_status = (uint8)BUF_NEED_LOAD;
    shmem_ctrl->lock_mode = DRC_LOCK_NULL;
    shmem_ctrl->is_hot = OG_FALSE;
    shmem_ctrl->is_in_gbp = OG_FALSE;
    shmem_ctrl->gbp_slot_generation = 0;

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    buf_remove_from_bucket(bucket, shmem_ctrl);
    cm_spin_unlock(&bucket->lock);

    // Keep ctrl in shmem LRU, but move it to the tail.
    // If the caller already holds the list lock, do not take it again.
    if (!list_locked) {
    cm_spin_lock(&curr_list->lock, &session->stat->spin_stat.stat_buffer);
    }
    buf_lru_remove_ctrl(curr_list, shmem_ctrl);
    buf_lru_add_tail(curr_list, shmem_ctrl);
    if (!list_locked) {
    cm_spin_unlock(&curr_list->lock);
    }

    knl_end_session_wait(session, GBP_EVICT);
    return OG_SUCCESS;
}

/*
 * JOIN REFORM demotion: make the GBP slot image durable, then evict it.
 * Returns OG_SUCCESS when the page no longer has a GBP binding (also when the
 * slot is already gone), DTC_GBP_RETRY when the caller should retry (image not
 * yet flushed, slot changed under us, or UB admission closed), and OG_ERROR on
 * an unrecoverable eviction failure.
 */
status_t buf_gbp_demote_for_remaster(knl_session_t *session, page_id_t page_id)
{
    ub_access_scope_t scope __attribute__((cleanup(dtc_ub_scope_leave))) = dtc_ub_scope_all();

    if (session == NULL || !session->kernel->attr.enable_gbp_rc || IS_INVALID_PAGID(page_id)) {
        return OG_ERROR;
    }
    if (!scope.entered) {
        /* UB admission is closed: do not mistake it for a vanished slot. */
        return DTC_GBP_RETRY;
    }

    buf_ctrl_t *ctrl = buf_find_shmem_by_pageid(session, page_id);
    remote_page_info_t *meta = (ctrl == NULL) ? NULL : ctrl->shmem_page_meta;
    if (ctrl == NULL || meta == NULL || meta->generation == UINT32_MAX ||
        meta->file_id != page_id.file || meta->page_id != page_id.page) {
        /* Slot already evicted/reclaimed or tombstoned: only the DRC hot stat can remain. */
        return drc_gbp_demote_clear_hot_stat(session, page_id);
    }

    uint64 head_lsn = meta->head_lsn;
    if (head_lsn != 0) {
        bool32 need_ckpt = OG_FALSE;
        if (!buf_gbp_shmem_flush_ready(ctrl, &need_ckpt)) {
            if (need_ckpt) {
                ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_CLEAN);
            }
            return DTC_GBP_RETRY;
        }
    }

    /*
     * The slot image is durable.  The eviction revalidates (lock_ptr,
     * head_lsn) under the slot X lock and returns DTC_GBP_RETRY if a writer
     * advanced the page meanwhile, so retry with a fresh identity.
     */
    return drc_gbp_demote_shmem_page_by_ctrl(session, ctrl, meta->lock_ptr, head_lsn);
}

/*
 * search a single LRU to reclaim a ctrl for use. strategy:
 * 1.if exceed searching threshold, waiting for cleaning up dirty page.
 * 2.move cold dirty page to write list.
 * 3.move hot page to the main list.
 * 4.move page unreclaimable to hot point of current list.
 */
static buf_ctrl_t *buf_recycle(knl_session_t *session, buf_set_t *set, buf_lru_list_t *list)
{
    buf_ctrl_t *shift = NULL;
    // Get the maximum number of pages we are allowed to scan to avoid CPU spikes
    uint32 threshold = BUF_LRU_SEARCH_THRESHOLD(set, session);
    uint32 step = 0;
    buf_lru_list_t dirty_list = g_init_list_t;
    dirty_list.type = LRU_LIST_TEMP;
    uint32 expired_num;

    cm_spin_lock(&list->lock, &session->stat->spin_stat.stat_buffer);
    // Start searching from the tail (the "coldest" end) of the LRU list
    buf_ctrl_t *item = list->lru_last;

    while (item != NULL) {
        /* if exceed threshold, stop and wait for cleaning */
        if (step + set->write_list.count > threshold) {
            item = NULL;
            break;
        }

        if (item->bucket_id == OG_INVALID_ID32) {
            /* The page has been invalided, so directly reuse it */
            break;
        }
        /* * STEP 2: Try to evict the page.
         * Logic differs slightly for compressed vs. normal pages.
         * 'buf_expire' checks if the page is pinned or in use.
         */
        if (BUF_IS_COMPRESS(item)) {
            expired_num = buf_expire_compress(session, set, list, item, BUF_EVICT);
        } else {
            expired_num = buf_expire_normal(session, set, item, BUF_EVICT);
        }
        step++;
        if (expired_num != 0) {
            // Success! We found a page that was successfully evicted/flushed.
            break;  // We evict a page to reuse.
        }

        /* * STEP 3: Maintenance of non-evictable pages.
         * If we couldn't reuse 'item', we analyze why and move it so it doesn't
         * block the tail of the LRU.
         */
        shift = item;
        item = item->prev;
        if (buf_is_cold_dirty_general(session, shift)) {
            /* * If the page is "cold" (not used recently) but "dirty" (modified),
             * we can't reuse it yet. Move it to the 'write_list' so the
             * background writer can flush it to disk.
             */
            buf_lru_remove_ctrl(list, shift);
            shift->list_id = LRU_LIST_TEMP;
            buf_lru_add_tail(&dirty_list, shift);
        } else if (!buf_can_evict_general(session, shift)) {
            /* * If the page is currently pinned (being read/written) or "hot",
             * move it toward the head (hot end) of the list. This "recycles"
             * the position so we don't keep hitting this busy page.
             */
            buf_lru_shift_ctrl(list, shift);
        }
    }

    /*
     * Now we either find a page to reuse, or reach the threshold or end of the list.
     * If we reach the threshold or end of the list, the item would point to NULL.
     */
    if (item != NULL) {
        buf_lru_remove_ctrl(list, item);
        item->list_id = list->type;
        session->stat->buffer_recycle_step += step;
    }

    if (list->type == LRU_LIST_SCAN && set->clean_list.count > 0) {
        buf_move_clean_list(session, set, &set->clean_list);
    }

    buf_lru_adjust_old_len(list);
    cm_spin_unlock(&list->lock);
    // Batch add any dirty pages found during the scan to the global write list
    buf_lru_append_list(&set->write_list, &dirty_list);

    /* * CLUSTER LOGIC: In a distributed DB, if we recycle a page we "own",
     * we must notify the Distributed Resource Management (DRC) that we
     * no longer hold this cached copy.
     */
    if (DB_IS_CLUSTER(session) && (item != NULL) && DCS_BUF_CTRL_IS_OWNER(session, item)) {
        drc_buf_res_try_recycle(session, item->page_id);
    }

    return item;
}

/*
 * Never call ckpt_trigger while holding GBP LRU list->lock — that starved MES.
 * Fire once after unlock.
 */
static inline void buf_gbp_recycle_shmem_ckpt_after_unlock(knl_session_t *session, bool32 need_ckpt_pending)
{
    if (!need_ckpt_pending) {
        return;
    }
    ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_CLEAN);
}

/*
 * After releasing list->lock to wait on slot X, re-check the victim under list lock
 * before invalidate/remove. Another recycle may have already tombstoned or reused it.
 */
static bool32 buf_gbp_recycle_shmem_victim_still_valid(buf_ctrl_t *item, buf_lru_list_t *list, page_id_t expect_page,
                                                  uint64 expect_lock_ptr)
{
    remote_page_info_t *meta = NULL;

    if (item == NULL || list == NULL) {
        return OG_FALSE;
    }
    if (item->list_id != list->type) {
        return OG_FALSE;
    }
    if (!IS_SAME_PAGID(item->page_id, expect_page)) {
        return OG_FALSE;
    }
    meta = item->shmem_page_meta;
    if (item->bucket_id == OG_INVALID_ID32 || item->is_hot == OG_FALSE || meta == NULL ||
        meta->is_hot == OG_FALSE) {
        return OG_FALSE;
    }
    if (meta->lock_ptr != expect_lock_ptr) {
        return OG_FALSE;
    }
    if (meta->file_id != expect_page.file || meta->page_id != expect_page.page) {
        return OG_FALSE;
    }
    return OG_TRUE;
}

/*
 * Reclaim a ctrl from the global buffer pool (GBP) so it can hold a page loaded from shared memory.
 * Only reached when the UB scenario is enabled (attr.enable_gbp).
 * Only master prepares slots for promotion; hot pages in this node's shmem belong to this node.
 *
 * Hot eviction must NOT block on slot X while holding list->lock (MES/TMS starvation).
 * Pattern: pick under list lock → unlock → X → re-lock → revalidate → invalidate/remove → unlock → unlock X.
 */
static buf_ctrl_t *buf_gbp_recycle_shmem(knl_session_t *session, buf_set_t *shmem_set, buf_lru_list_t *list)
{
    DTC_UB_SCOPE_OR_RETURN(NULL);
    buf_ctrl_t *shift = NULL;
    /*
     * Cap via _GBP_RECYCLE_SCAN_BUDGET / _GBP_RECYCLE_NEED_CKPT_EARLY (defaults 128/16).
     * Keep well below historical capacity*lru_search_threshold (~70k) that starved MES.
     */
    uint32 threshold = session->kernel->attr.gbp_recycle_scan_budget;
    uint32 need_ckpt_early = session->kernel->attr.gbp_recycle_need_ckpt_early;
    uint32 step = 0;
    uint32 expired_num;
    uint32 need_ckpt_cnt = 0;
    bool32 need_ckpt_pending = OG_FALSE;
    page_id_t victim_page = INVALID_PAGID;

    if (!session->kernel->attr.enable_gbp) {
        return NULL;
    }
    if (threshold < OG_MIN_GBP_RECYCLE_SCAN_BUDGET) {
        threshold = OG_DEFAULT_GBP_RECYCLE_SCAN_BUDGET;
    }
    if (need_ckpt_early < OG_MIN_GBP_RECYCLE_NEED_CKPT_EARLY) {
        need_ckpt_early = OG_DEFAULT_GBP_RECYCLE_NEED_CKPT_EARLY;
    }
    if (need_ckpt_early > threshold) {
        need_ckpt_early = threshold;
    }

    cm_spin_lock(&list->lock, &session->stat->spin_stat.stat_buffer);
    buf_ctrl_t *item = list->lru_last;

    // Find one victim. A live page id is never reused; only a tombstone or an empty slot is.
    while (item != NULL) {
        bool32 need_ckpt = OG_FALSE;
        remote_page_info_t *meta = item->shmem_page_meta;

        step++;
        if (step > threshold) {
            item = NULL;
            break;
        }
        if (buf_gbp_shmem_ctrl_is_reusable(item)) {
            break;
        }
        if (item->bucket_id == OG_INVALID_ID32 || item->is_hot == OG_FALSE || meta == NULL ||
            meta->is_hot == OG_FALSE) {
            shift = item;
            item = item->prev;
            buf_lru_shift_ctrl(list, shift);
            continue;
        }
        if (!buf_gbp_shmem_flush_ready(item, &need_ckpt)) {
            if (need_ckpt) {
                /* Defer ckpt; do not shift every need_ckpt page under spinlock. */
                need_ckpt_pending = OG_TRUE;
                need_ckpt_cnt++;
                item = item->prev;
                if (need_ckpt_cnt >= need_ckpt_early) {
                    item = NULL;
                    break;
                }
                continue;
            }
            shift = item;
            item = item->prev;
            buf_lru_shift_ctrl(list, shift);
            continue;
        }
        if (BUF_IS_COMPRESS(item)) {
            expired_num = 0;
        } else {
            expired_num = buf_gbp_expire_normal_shmem(session, shmem_set, item, BUF_EVICT);
        }
        if (expired_num != 0) {
            break;
        }
        shift = item;
        item = item->prev;
        buf_lru_shift_ctrl(list, shift);
    }

    if (item == NULL) {
        cm_spin_unlock(&list->lock);
        buf_gbp_recycle_shmem_ckpt_after_unlock(session, need_ckpt_pending);
        return NULL;
    }

    victim_page = item->page_id;
    remote_page_info_t *shmem_meta = item->shmem_page_meta;
    uint64 lock_ptr = (shmem_meta == NULL) ? 0 : shmem_meta->lock_ptr;
    uint64 snapped_head = (shmem_meta == NULL) ? 0 : shmem_meta->head_lsn;
    status_t ret = OG_SUCCESS;
    bool32 evict_hot = (bool32)(item->bucket_id != OG_INVALID_ID32 && item->is_hot == OG_TRUE &&
        shmem_meta != NULL && shmem_meta->is_hot != OG_FALSE);

    if (!evict_hot) {
        /* Reusable / cold path: remove under list lock (no slot X). */
        buf_lru_remove_ctrl(list, item);
        item->list_id = list->type;
        session->stat->buffer_recycle_step += step;
        buf_lru_adjust_old_len(list);
        cm_spin_unlock(&list->lock);
        buf_gbp_recycle_shmem_ckpt_after_unlock(session, need_ckpt_pending);
        return item;
    }

    /*
     * Hot path: drop list->lock before blocking on slot X, then re-lock and revalidate.
     * Fire deferred ckpt now so it is not delayed across a long X wait.
     */
    cm_spin_unlock(&list->lock);
    buf_gbp_recycle_shmem_ckpt_after_unlock(session, need_ckpt_pending);
    need_ckpt_pending = OG_FALSE;

    do {
        ret = drc_gbp_distribute_lock(session, lock_ptr, victim_page, LATCH_MODE_X);
        if (ret != OG_SUCCESS) {
            cm_sleep(1);
        }
    } while (ret != OG_SUCCESS);

    cm_spin_lock(&list->lock, &session->stat->spin_stat.stat_buffer);

    if (!buf_gbp_recycle_shmem_victim_still_valid(item, list, victim_page, lock_ptr)) {
        (void)drc_gbp_distribute_unlock(session, lock_ptr, victim_page, LATCH_MODE_X);
        cm_spin_unlock(&list->lock);
        return NULL;
    }

    if (!buf_gbp_shmem_flush_recheck(item, lock_ptr, snapped_head)) {
        (void)drc_gbp_distribute_unlock(session, lock_ptr, victim_page, LATCH_MODE_X);
        buf_lru_shift_ctrl(list, item);
        cm_spin_unlock(&list->lock);
        return NULL;
    }

    if (DB_IS_CLUSTER(session)) {
        ret = drc_gbp_invalidate_shmem_page_by_ctrl(session, item, OG_TRUE);
        if (ret != OG_SUCCESS) {
            (void)drc_gbp_distribute_unlock(session, lock_ptr, victim_page, LATCH_MODE_X);
            buf_lru_shift_ctrl(list, item);
            cm_spin_unlock(&list->lock);
            return NULL;
        }
    }

    buf_lru_remove_ctrl(list, item);
    item->list_id = list->type;
    session->stat->buffer_recycle_step += step;
    buf_lru_adjust_old_len(list);
    cm_spin_unlock(&list->lock);

    (void)drc_gbp_distribute_unlock(session, lock_ptr, victim_page, LATCH_MODE_X);
    item->gbp_lock_mode = DRC_LOCK_NULL;
    item->gbp_store_pending = 0;
    if (SECUREC_UNLIKELY(session->kernel->attr.enable_gbp_rc)) {
        item->gbp_dml_base_lsn = 0;
        item->gbp_store_owner_sid = 0;
    }

    return item;
}

/*
 * allocate buffer ctrl from hwm of buffer set, and added to aux list
 */
static buf_ctrl_t *buf_alloc_hwm(knl_session_t *session, buf_set_t *set)
{
    if (set->hwm >= set->capacity) {
        return NULL;
    }

    cm_spin_lock(&set->lock, &session->stat->spin_stat.stat_buffer);
    if (SECUREC_UNLIKELY(set->hwm >= set->capacity)) {
        cm_spin_unlock(&set->lock);
        return NULL;
    }

    uint32 id = set->hwm;
    set->hwm++;
    buf_ctrl_t *ctrl = &set->ctrls[id];
    cm_spin_unlock(&set->lock);

    *ctrl = g_init_buf_ctrl;
    if (SECUREC_UNLIKELY(KNL_RBP_ENABLE(session->kernel))) {
        ctrl->rbp_ctrl = &set->rbp_ctrls[id];
    } else {
        ctrl->rbp_ctrl = NULL;
    }

    ctrl->page = (page_head_t *)(set->page_buf + (uint64)DEFAULT_PAGE_SIZE(session) * id);
    return ctrl;
}

static inline void buf_bind_compound_shmem_slot(buf_set_t *shmem_set, buf_ctrl_t *ctrl, uint32 id)
{
    DTC_UB_SCOPE_OR_RETURN();
    uint32 page_size = g_dtc->kernel->attr.page_size;

    ctrl->shmem_page_meta = gbp_meta_at(shmem_set, id);
    ctrl->shmem_page_addr = gbp_page_at(shmem_set, id, page_size);
    ctrl->page = ctrl->shmem_page_addr;
}

static buf_ctrl_t *buf_alloc_hwm_shmem(knl_session_t *session, buf_set_t *shmem_set)
{
    if (shmem_set->hwm >= shmem_set->capacity) {
        return NULL;
    }
    cm_spin_lock(&shmem_set->lock, &session->stat->spin_stat.stat_buffer);
    if (SECUREC_UNLIKELY(shmem_set->hwm >= shmem_set->capacity)) {
        cm_spin_unlock(&shmem_set->lock);
        return NULL;
    }
    uint32 id = shmem_set->hwm++;
    buf_ctrl_t *ctrl = &shmem_set->ctrls[id];
    cm_spin_unlock(&shmem_set->lock);

    *ctrl = g_init_buf_ctrl;

    buf_bind_compound_shmem_slot(shmem_set, ctrl, id);
    return ctrl;
}

/*
 * method to alloc ctrl:
 * 1.allocate ctrl from hwm first
 * 2.recycle ctrl from AUX list,if access by sequatial,jump to 4.
 * 3.recycle ctrl from MAIN list.
 * 4.trigger page clean to release dirty page.
 */

static void buf_get_ctrl(knl_session_t *session, buf_set_t *set, uint32 options, buf_ctrl_t **ctrl)
{
    buf_ctrl_t *item = NULL;
    uint32 timeout_ms = session->kernel->attr.page_clean_wait_timeout;

    item = buf_alloc_hwm(session, set);
    if (item != NULL) {
        buf_init_ctrl(session, set, item, OG_TRUE, options);
        *ctrl = item;
        return;
    }

    for (;;) {
        item = buf_recycle(session, set, &set->scan_list);
        if (item == NULL && !(options & ENTER_PAGE_SEQUENTIAL)) {
            item = buf_recycle(session, set, &set->main_list);
        }
        if (item != NULL) {
            session->stat->buffer_recycle_cnt++;
            break;
        }

        ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_CLEAN);

        if (timeout_ms == 0) {
            knl_wait_for_tick(session);
        } else {
            (void)cm_wait_cond(&set->set_cond, timeout_ms);
        }
        session->stat->buffer_recycle_wait++;
    }

    if (SECUREC_UNLIKELY((g_page_protect_check & PAGE_PROTECT_CHECK_EVICT) &&
        item->load_status == (uint8)BUF_IS_LOADED)) {
        char *buf = (char *)cm_push(session->stack, DEFAULT_PAGE_SIZE(session) + OG_MAX_ALIGN_SIZE_4K);
        if (buf != NULL) {
            buf_verify_page_on_disk(session, item, item->page, session->datafiles, cm_aligned_buf(buf), "evict_reuse");
            cm_pop(session->stack);
        } else {
            OG_LOG_RUN_ERR_LIMIT(LOG_PRINT_INTERVAL_SECOND_20,
                "[PAGE_PROTECT] cannot allocate eviction readback buffer, skipping check for page %u-%u",
                item->page_id.file, item->page_id.page);
        }
    }
    buf_init_ctrl(session, set, item, OG_FALSE, options);
    *ctrl = item;
}

static inline void buf_bind_ctrl_shmem_after_init(buf_set_t *set, buf_ctrl_t *ctrl)
{
    uint32 id = (uint32)(ctrl - set->ctrls);
    CM_ASSERT(id < set->capacity);
    buf_bind_compound_shmem_slot(set, ctrl, id);
}

static void buf_get_ctrl_shmem(knl_session_t *session, buf_set_t *shmem_set, uint32 options, page_id_t page_id,
    buf_ctrl_t **ctrl)
{
    buf_ctrl_t *item = NULL;
    uint32 timeout_ms = session->kernel->attr.page_clean_wait_timeout;
    bool32 gbp_try = (bool32)((options & ENTER_PAGE_GBP_TRY) != 0);
    uint32 max_retry = gbp_try ? 1U : GBP_GET_CTRL_MAX_RETRY;
    uint32 attempt;

    *ctrl = NULL;
    item = buf_alloc_hwm_shmem(session, shmem_set);
    if (item != NULL) {
        buf_init_ctrl(session, shmem_set, item, OG_TRUE, options);
        /* Must re-bind after buf_init_ctrl() resets the ctrl */
        buf_bind_ctrl_shmem_after_init(shmem_set, item);
        item->is_hot = OG_TRUE;
        *ctrl = item;
        return;
    }

    /*
     * Bounded recycle: migrate (GBP_TRY) gets one pass then NULL so caller can skip CONVERTING_TO_GBP.
     * Other GBP alloc paths get a few short recycle+ckpt rounds — never spin forever.
     */
    for (attempt = 0; attempt < max_retry && item == NULL; attempt++) {
        item = buf_gbp_recycle_shmem(session, shmem_set, &shmem_set->scan_list);
        if (item == NULL && !(options & ENTER_PAGE_SEQUENTIAL)) {
            item = buf_gbp_recycle_shmem(session, shmem_set, &shmem_set->main_list);
        }
        if (item == NULL) {
            ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_CLEAN);
            session->stat->gbp_buffer_recycle_wait++;
            if (gbp_try) {
                break;
            }
            if (timeout_ms == 0) {
                knl_wait_for_tick(session);
            } else {
                (void)cm_wait_cond(&shmem_set->set_cond, timeout_ms);
            }
        } else {
            session->stat->gbp_buffer_recycle_cnt++;
        }
    }

    if (item == NULL) {
        *ctrl = NULL;
        return;
    }

    buf_init_ctrl(session, shmem_set, item, OG_FALSE, options);
    /* Must re-bind after buf_init_ctrl() resets the ctrl */
    buf_bind_ctrl_shmem_after_init(shmem_set, item);
    item->is_hot = OG_TRUE;
    *ctrl = item;
}

static void buf_latch_get_latch(knl_session_t *session, buf_bucket_t *bucket, buf_ctrl_t *ctrl, latch_mode_t mode)
{
    uint32 times = 0;
    bool32 lock_needed = OG_FALSE;

    if (mode != LATCH_MODE_X) {
        buf_latch_s(session, bucket, ctrl, (mode == LATCH_MODE_FORCE_S), lock_needed);
        return;
    }

    wait_event_t event = ctrl->transfer_status == BUF_TRANS_TRY_REMOTE ? GC_BUFFER_BUSY : BUFFER_BUSY_WAIT;

    for (;;) {
        while (ctrl->is_readonly && ctrl->latch.xsid != session->id) {
            knl_begin_session_wait(session, event, OG_TRUE);
            if (!lock_needed) {
                cm_spin_unlock(&bucket->lock);
                lock_needed = OG_TRUE;
            }

            times++;
            if (SECUREC_UNLIKELY(times > OG_SPIN_COUNT)) {
                times = 0;
                SPIN_STAT_INC(&session->stat_page, r_sleeps);
                cm_spin_sleep();
            }
        }

        buf_latch_x(session, bucket, ctrl, lock_needed);
        if (ctrl->is_readonly && ctrl->latch.xsid != session->id) {
            buf_unlatch_w_bucket(session, ctrl, bucket, OG_FALSE);
            lock_needed = OG_TRUE;  // always need lock after latched on time since bucket is released.
            continue;
        }

        ctrl->latch.xsid = session->id;
        knl_end_session_wait(session, event);
        return;
    }
}

static void buf_latch_ctrl(knl_session_t *session, buf_bucket_t *bucket, buf_ctrl_t *ctrl, latch_mode_t mode)
{
    uint32 times = 0;

    buf_latch_get_latch(session, bucket, ctrl, mode);

    // Wait other session to finish IO read.
    while (ctrl->load_status != (uint8)BUF_IS_LOADED) {
        if (ctrl->load_status == (uint8)BUF_LOAD_FAILED) {
            if (mode == LATCH_MODE_X) {
                // no need for concurrent control with x lock.
                ctrl->load_status = (uint8)BUF_NEED_LOAD;
                break;
            }

            /*
             * For current buffer load, if someone failed to load the page,
             * the current session need to reload again.
             */
            cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
            if (ctrl->load_status != (uint8)BUF_LOAD_FAILED) {
                cm_spin_unlock(&bucket->lock);
                continue;
            }

            ctrl->load_status = (uint8)BUF_NEED_LOAD;
            cm_spin_unlock(&bucket->lock);
            ctrl->remote_access = 0;
            break;
        }

        /*
         * With X latch already held, no other session can be loading this ctrl.
         * A failed GBP migrate may leave NEED_LOAD without LOAD_FAILED and would
         * otherwise spin forever in READ_BY_OTHER_SESSION. Only the GBP path may
         * leave this state; non-UB keeps the original wait behavior.
         */
        if (session->kernel->attr.enable_gbp && mode == LATCH_MODE_X &&
            ctrl->load_status == (uint8)BUF_NEED_LOAD) {
            break;
        }

        knl_begin_session_wait(session, READ_BY_OTHER_SESSION, OG_TRUE);
        times++;
        if (times > OG_SPIN_COUNT) {
            times = 0;
            SPIN_STAT_INC(&session->stat_page, r_sleeps);
            cm_spin_sleep();
        }
    }
    knl_end_session_wait(session, READ_BY_OTHER_SESSION);
}

static inline void buf_init_ctrl_options(knl_session_t *session, buf_ctrl_t *ctrl, uint32 options)
{
    if (options & ENTER_PAGE_RESIDENT) {
        ctrl->is_resident = 1;
    } else if (options & ENTER_PAGE_PINNED) {
        ctrl->is_pinned = 1;
    }
}

static void buf_set_ctrl_options(knl_session_t *session, buf_set_t *set, buf_ctrl_t *ctrl, uint32 options)
{
    if ((options & ENTER_PAGE_RESIDENT) && !ctrl->is_resident) {
        buf_bucket_t *bucket = BUF_GET_BUCKET(set, ctrl->bucket_id);

        cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
        if (!ctrl->is_resident) {
            ctrl->is_resident = 1;
        }
        cm_spin_unlock(&bucket->lock);
        return;
    }

    if ((options & ENTER_PAGE_PINNED) && !ctrl->is_pinned) {
        ctrl->is_pinned = 1;
    }

    /* we don't need to make accurate statistics */
    if ((options & ENTER_PAGE_FROM_REMOTE) && ctrl->remote_access < OG_REMOTE_ACCESS_LIMIT) {
        ctrl->remote_access++;
    }
}

/* update ctrl touch number when access is outside time window */
static inline void buf_update_ctrl_touch_nr(knl_session_t *session, buf_ctrl_t *item, uint32 options)
{
    date_t systime = KNL_NOW(session);
    if (systime > item->access_time + BUF_ACCESS_WINDOW) {
        item->touch_number++;
        if (options & ENTER_PAGE_HIGH_AGE) {
            item->touch_number += (BUF_TCH_AGE - 1);
        }
        item->access_time = systime;
    }
}

buf_ctrl_t *buf_alloc_ctrl(knl_session_t *session, page_id_t page_id, latch_mode_t mode, uint32 options,
                           bool32 in_shmem)
{
    DTC_UB_SCOPE_OR_RETURN(NULL);
    uint32 hash_val = buf_page_hash_value(page_id);
    uint32 buf_set_count = in_shmem ? DRC_GBP_BUF_CTX->buf_set_count : session->kernel->buf_ctx.buf_set_count;
    uint32 buf_pool_id = buf_get_pool_id_by_hash(hash_val, buf_set_count);
    buf_set_t *set = in_shmem ? &DRC_GBP_BUF_CTX->buf_set[buf_pool_id] : &session->kernel->buf_ctx.buf_set[buf_pool_id];

    datafile_t *df = DATAFILE_GET(session, page_id.file);
    buf_ctrl_t *item = NULL;

    if (!in_shmem && SECUREC_UNLIKELY(df->in_memory)) {
        item = (buf_ctrl_t *)(df->addr + page_id.page * sizeof(buf_ctrl_t));
        if (!item->is_pinned) {
            item->is_pinned = 1;
            item->load_status = (uint8)BUF_NEED_LOAD;
        }
        return NULL;
    }

    uint32 hash_id = buf_get_bucket_id_by_hash(hash_val, set->bucket_num);
    buf_bucket_t *bucket = BUF_GET_BUCKET(set, hash_id);

    /* lock bucket to find page ctrl and release lock after latching */
    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    item = buf_find_from_bucket(bucket, page_id);
    /* nothing to do when page is not in buffer with enter page try */
    if (SECUREC_UNLIKELY((options & ENTER_PAGE_TRY) &&
                         (item == NULL || (!DB_IS_CLUSTER(session) && item->load_status != BUF_IS_LOADED)))) {
        cm_spin_unlock(&bucket->lock);
        return NULL;
    }

    if (item != NULL) {
        (void)cm_atomic32_fetch_inc(&item->ref_num);
        buf_latch_ctrl(session, bucket, item, mode);
        buf_set_ctrl_options(session, set, item, options);
        buf_update_ctrl_touch_nr(session, item, options);

        knl_panic_log(IS_SAME_PAGID(page_id, item->page_id), "the page_id and item's page_id are not same, "
                      "panic info: item page %u-%u type %u curr page %u-%u",
                      item->page_id.file, item->page_id.page, item->page->type, page_id.file, page_id.page);
        knl_panic_log(item->buf_pool_id == buf_pool_id, "item ctrl's buf_pool_id is not equal curr buf_pool_id, "
                      "panic info: page %u-%u type %u item buf_pool_id %u buf_pool_id %u", item->page_id.file,
                      item->page_id.page, item->page->type, item->buf_pool_id, buf_pool_id);
        return item;
    }
    cm_spin_unlock(&bucket->lock);

    if (in_shmem) {
        knl_begin_session_wait(session, GBP_BUFFER_POOL_ALLOC, OG_FALSE);
        buf_get_ctrl_shmem(session, set, options, page_id, &item);
        knl_end_session_wait(session, GBP_BUFFER_POOL_ALLOC);
    } else {
        knl_begin_session_wait(session, BUFFER_POOL_ALLOC, OG_FALSE);
        buf_get_ctrl(session, set, options, &item);
        knl_end_session_wait(session, BUFFER_POOL_ALLOC);
    }

    if (in_shmem && item == NULL) {
        return NULL;
    }

    /*
     * Baseline migrate alloc: do not reserve/bump generation here. Generation is bumped only in
     * buf_gbp_shmem_evict; owner copy publishes page id + gen. Pre-publish reserve broke hot migrate.
     */
    if (in_shmem) {
        item->page_id = page_id;
        if (item->shmem_page_meta != NULL) {
            /* Unpublished garbage: do not carry UINT32_MAX into claim/publish. */
            if (item->shmem_page_meta->generation == UINT32_MAX &&
                !gbp_slot_names_live_page(item->shmem_page_meta)) {
                item->shmem_page_meta->generation = 0;
            }
            item->gbp_slot_generation = item->shmem_page_meta->generation;
        } else {
            item->gbp_slot_generation = 0;
        }
    }

    /*
     * if the same page ctrl has been added to bucket concurrently,
     * add the ctrl to aux list allocated by self.
     */
    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    buf_ctrl_t *temp = buf_find_from_bucket(bucket, page_id);
    if (SECUREC_UNLIKELY(temp != NULL)) {
        (void)cm_atomic32_fetch_inc(&temp->ref_num);
        buf_latch_ctrl(session, bucket, temp, mode);
        if (in_shmem) {
            /* Baseline: drop the unused slot on cold LRU; do not open-reservation-retire. */
            item->is_hot = OG_FALSE;
        }
        buf_set_ctrl_options(session, set, temp, options);
        knl_panic_log(IS_SAME_PAGID(page_id, temp->page_id), "the page_id and temp's page_id are not same, "
                      "panic info: temp page %u-%u type %u curr page %u-%u",
                      temp->page_id.file, temp->page_id.page, temp->page->type, page_id.file, page_id.page);
        knl_panic_log(temp->buf_pool_id == buf_pool_id, "temp ctrl's buf_pool_id is not equal curr buf_pool_id, "
                      "panic info: page %u-%u type %u temp buf_pool_id %u buf_pool_id %u", temp->page_id.file,
                      temp->page_id.page, temp->page->type, temp->buf_pool_id, buf_pool_id);

        cm_spin_lock(&set->scan_list.lock, &session->stat->spin_stat.stat_buffer);
        buf_lru_add_ctrl(&set->scan_list, item, BUF_ADD_COLD);
        cm_spin_unlock(&set->scan_list.lock);
        return temp;
    }

    cm_atomic32_set(&item->ref_num, 1);
    item->page_id = page_id;
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        item->para_redo_pub = 0;
    }
    item->bucket_id = hash_id;
    item->buf_pool_id = buf_pool_id;
    buf_init_ctrl_options(session, item, options);
    buf_add_to_bucket(bucket, item);

    /* latch the ctrl directly causing no concurrent operations on it */
    if (mode != LATCH_MODE_X) {
        buf_latch_s(session, bucket, item, (mode == LATCH_MODE_FORCE_S), OG_FALSE);
    } else {
        buf_latch_x(session, bucket, item, OG_FALSE);
        item->latch.xsid = session->id;
    }

    /* add resident page to hot point of main list exclude situatuion with little buffer size */
    if (!page_compress(session, item->page_id)) {
        // compress page is not added here
        buf_add_pos_t add_pos = (options & ENTER_PAGE_RESIDENT) ? BUF_ADD_HOT : BUF_ADD_OLD;
        cm_spin_lock(&set->list[item->list_id].lock, &session->stat->spin_stat.stat_buffer);
        buf_lru_add_ctrl(&set->list[item->list_id], item, add_pos);
        cm_spin_unlock(&set->list[item->list_id].lock);
    }

    if (options & ENTER_PAGE_HIGH_AGE) {
        item->touch_number += (BUF_TCH_AGE - 1);
    }
    item->access_time = KNL_NOW(session);

    return item;
}

/*
 * return NULL if the page is loaded or loading by others at this time,
 * otherwise, latch the page and return
 */
buf_ctrl_t *buf_try_latch_gbp_recovery(knl_session_t *session, page_id_t page_id, bool32 allocate)
{
    uint32 hash = buf_page_hash_value(page_id);
    uint32 pool = buf_get_pool_id_by_hash(hash, session->kernel->buf_ctx.buf_set_count);
    buf_set_t *set = &session->kernel->buf_ctx.buf_set[pool];
    uint32 bucket_id = buf_get_bucket_id_by_hash(hash, set->bucket_num);
    buf_bucket_t *bucket = BUF_GET_BUCKET(set, bucket_id);
    buf_ctrl_t *fresh = NULL;
    for (;;) {
        cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
        buf_ctrl_t *ctrl = buf_find_from_bucket(bucket, page_id);
        if (ctrl != NULL) {
            /*
             * A replay session may re-enter a page it left changed in the same
             * replay group: buf_leave_page sets is_readonly and the pin is
             * reset only at group end (log_set_page_lsn).  The ordinary
             * X-latch wait allows exactly this self-held readonly case
             * (latch.xsid == session->id); mirror it here or replay spins on
             * its own pin until the 60s page-wait panic.
             */
            bool32 self_readonly = (bool32)(ctrl->is_readonly && ctrl->latch.xsid == session->id);
            if (ctrl->latch.stat != LATCH_STATUS_IDLE || (ctrl->is_readonly && !self_readonly) ||
                ctrl->is_marked || ctrl->gbp_store_pending || ctrl->gbp_reload_in_progress) {
                cm_spin_unlock(&bucket->lock);
                ctrl = NULL;
            } else {
                ctrl->ref_num++;
                ctrl->latch.stat = LATCH_STATUS_X;
                ctrl->latch.sid = session->id;
                ctrl->latch.xsid = session->id;
                cm_spin_unlock(&bucket->lock);
            }
            if (fresh != NULL) {
                cm_spin_lock(&set->scan_list.lock, NULL);
                buf_lru_add_ctrl(&set->scan_list, fresh, BUF_ADD_COLD);
                cm_spin_unlock(&set->scan_list.lock);
            }
            return ctrl;
        }
        if (fresh != NULL) {
            fresh->ref_num = 1;
            fresh->page_id = page_id;
            fresh->bucket_id = bucket_id;
            fresh->buf_pool_id = pool;
            fresh->latch.stat = LATCH_STATUS_X;
            fresh->latch.sid = session->id;
            fresh->latch.xsid = session->id;
            buf_add_to_bucket(bucket, fresh);
            cm_spin_unlock(&bucket->lock);
            cm_spin_lock(&set->list[fresh->list_id].lock, NULL);
            buf_lru_add_ctrl(&set->list[fresh->list_id], fresh, BUF_ADD_OLD);
            cm_spin_unlock(&set->list[fresh->list_id].lock);
            return fresh;
        }
        cm_spin_unlock(&bucket->lock);
        if (!allocate || page_compress(session, page_id) || DATAFILE_GET(session, page_id.file)->in_memory) {
            return NULL;
        }
        fresh = buf_alloc_hwm(session, set);
        bool32 from_hwm = fresh != NULL;
        if (fresh == NULL) {
            fresh = buf_recycle(session, set, &set->scan_list);
        }
        if (fresh == NULL) {
            fresh = buf_recycle(session, set, &set->main_list);
        }
        if (fresh == NULL) {
            ckpt_trigger(session, OG_FALSE, CKPT_TRIGGER_CLEAN);
            return NULL;
        }
        buf_init_ctrl(session, set, fresh, from_hwm, ENTER_PAGE_NORMAL);
        /* Recheck identity under the bucket after the allocation, without waiting on a raced holder. */
    }
}

buf_ctrl_t *buf_try_alloc_ctrl(knl_session_t *session, page_id_t page_id, latch_mode_t mode, uint32 options,
                               buf_add_pos_t add_pos, bool32 in_shmem)
{
    uint32 hash_val = buf_page_hash_value(page_id);
    uint32 buf_set_count = in_shmem ? DRC_GBP_BUF_CTX->buf_set_count : session->kernel->buf_ctx.buf_set_count;
    uint32 buf_pool_id = buf_get_pool_id_by_hash(hash_val, buf_set_count);
    buf_set_t *set = in_shmem ? &DRC_GBP_BUF_CTX->buf_set[buf_pool_id] : &session->kernel->buf_ctx.buf_set[buf_pool_id];

    datafile_t *df = DATAFILE_GET(session, page_id.file);
    buf_ctrl_t *item = NULL;

    if (SECUREC_UNLIKELY(df->in_memory)) {
        item = (buf_ctrl_t *)(df->addr + page_id.page * sizeof(buf_ctrl_t));
        if (!item->is_resident) {
            item->is_resident = 1;
            item->load_status = (uint8)BUF_NEED_LOAD;
        }
        return NULL;
    }

    uint32 hash_id = buf_get_bucket_id_by_hash(hash_val, set->bucket_num);
    buf_bucket_t *bucket = BUF_GET_BUCKET(set, hash_id);

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    item = buf_find_from_bucket(bucket, page_id);
    if (item != NULL) {
        if ((item->load_status == (uint8)BUF_LOAD_FAILED) && (!DB_IS_CLUSTER(session))) {
            (void)cm_atomic32_fetch_inc(&item->ref_num);
            buf_latch_ctrl(session, bucket, item, mode);
            /* page maybe has been loaded by others after latching */
            if (item->load_status == (uint8)BUF_NEED_LOAD) {
                knl_panic_log(IS_SAME_PAGID(page_id, item->page_id), "the page_id and item's page_id are not same, "
                              "panic info: item page %u-%u type %u curr page %u-%u",
                              item->page_id.file, item->page_id.page, item->page->type, page_id.file, page_id.page);
                knl_panic_log(item->buf_pool_id == buf_pool_id, "item ctrl's buf_pool_id is not equal curr "
                    "buf_pool_id, panic info: page %u-%u type %u item buf_pool_id %u buf_pool_id %u",
                    item->page_id.file, item->page_id.page, item->page->type, item->buf_pool_id, buf_pool_id);
                return item;
            } else {
                buf_unlatch_w_bucket(session, item, bucket, OG_TRUE);
                return NULL;
            }
        } else {
            knl_panic_log(IS_SAME_PAGID(page_id, item->page_id), "the page_id and item's page_id are not same, "
                          "panic info: item page %u-%u type %u curr page %u-%u",
                          item->page_id.file, item->page_id.page, item->page->type, page_id.file, page_id.page);
            knl_panic_log(item->buf_pool_id == buf_pool_id, "item ctrl's buf_pool_id is not equal curr buf_pool_id, "
                          "panic info: page %u-%u type %u item buf_pool_id %u buf_pool_id %u", item->page_id.file,
                          item->page_id.page, item->page->type, item->buf_pool_id, buf_pool_id);
            cm_spin_unlock(&bucket->lock);
            return NULL;
        }
    }
    cm_spin_unlock(&bucket->lock);

    if (in_shmem) {
        knl_begin_session_wait(session, GBP_BUFFER_POOL_ALLOC, OG_FALSE);
        buf_get_ctrl_shmem(session, set, options, page_id, &item);
        knl_end_session_wait(session, GBP_BUFFER_POOL_ALLOC);
        if (item == NULL) {
            return NULL;
        }
    } else {
        knl_begin_session_wait(session, BUFFER_POOL_ALLOC, OG_FALSE);
        buf_get_ctrl(session, set, options, &item);
        knl_end_session_wait(session, BUFFER_POOL_ALLOC);
    }

    /*
     * if anyone has just added the same page ctrl to bucket,
     * release the allocated ctrl to the tail of LRU queue.
     */
    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    buf_ctrl_t *temp = buf_find_from_bucket(bucket, page_id);
    if (SECUREC_UNLIKELY(temp != NULL)) {
        if ((temp->load_status == (uint8)BUF_LOAD_FAILED) && (!DB_IS_CLUSTER(session))) {
            (void)cm_atomic32_fetch_inc(&temp->ref_num);
            buf_latch_ctrl(session, bucket, temp, mode);

            cm_spin_lock(&set->scan_list.lock, &session->stat->spin_stat.stat_buffer);
            buf_lru_add_ctrl(&set->scan_list, item, BUF_ADD_COLD);
            cm_spin_unlock(&set->scan_list.lock);

            /* page maybe has been loaded by others after latching */
            if (temp->load_status == (uint8)BUF_NEED_LOAD) {
                knl_panic_log(IS_SAME_PAGID(page_id, temp->page_id), "the page_id and temp's page_id are not same, "
                              "panic info: temp page %u-%u type %u curr page %u-%u", temp->page_id.file,
                              temp->page_id.page, temp->page->type, page_id.file, page_id.page);
                knl_panic_log(temp->buf_pool_id == buf_pool_id, "temp ctrl's buf_pool_id is not equal curr "
                    "buf_pool_id, panic info: page %u-%u type %u temp buf_pool_id %u buf_pool_id %u",
                    temp->page_id.file, temp->page_id.page, temp->page->type, temp->buf_pool_id, buf_pool_id);
                return temp;
            } else {
                buf_unlatch_w_bucket(session, temp, bucket, OG_TRUE);
                return NULL;
            }
        } else {
            knl_panic_log(IS_SAME_PAGID(page_id, temp->page_id),
                "curr page_id and temp's page_id are not same, panic info: temp page %u-%u type %u curr page %u-%u",
                temp->page_id.file, temp->page_id.page, temp->page->type, page_id.file, page_id.page);
            cm_spin_unlock(&bucket->lock);

            cm_spin_lock(&set->scan_list.lock, &session->stat->spin_stat.stat_buffer);
            buf_lru_add_ctrl(&set->scan_list, item, BUF_ADD_COLD);
            cm_spin_unlock(&set->scan_list.lock);
            return NULL;
        }
    }

    cm_atomic32_set(&item->ref_num, 1);
    item->page_id = page_id;
    if (ENABLE_PARA_LOG_FLUSH(session)) {
        item->para_redo_pub = 0;
    }
    item->bucket_id = hash_id;
    item->buf_pool_id = buf_pool_id;
    buf_init_ctrl_options(session, item, options);
    buf_add_to_bucket(bucket, item);

    /* latch the ctrl directly causing no concurrent operations on it */
    if (mode != LATCH_MODE_X) {
        buf_latch_s(session, bucket, item, (mode == LATCH_MODE_FORCE_S), OG_FALSE);
    } else {
        buf_latch_x(session, bucket, item, OG_FALSE);
        item->latch.xsid = session->id;
    }

    if (!page_compress(session, item->page_id)) {
        cm_spin_lock(&set->list[item->list_id].lock, &session->stat->spin_stat.stat_buffer);
        buf_lru_add_ctrl(&set->list[item->list_id], item, add_pos);
        cm_spin_unlock(&set->list[item->list_id].lock);
    }
    knl_panic_log(IS_SAME_PAGID(page_id, item->page_id), "the page_id and item's page_id are not same, panic info: "
                  "page %u-%u type %u", item->page_id.file, item->page_id.page, item->page->type);
    knl_panic_log(item->buf_pool_id == buf_pool_id, "item's buf_pool_id is not equal curr buf_pool_id, panic info: "
                  "page %u-%u type %u item buf_pool_id %u curr buf_pool_id %u", item->page_id.file,
                  item->page_id.page, item->page->type, item->buf_pool_id, buf_pool_id);

    item->access_time = KNL_NOW(session);
    return item;
}

static inline void buf_alloc_link_head(knl_session_t *session, buf_ctrl_t *head_ctrl, uint32 options,
    buf_add_pos_t add_pos)
{
    uint32 buf_pool_id = buf_get_pool_id(head_ctrl->page_id, session->kernel->buf_ctx.buf_set_count);
    buf_set_t *set = &session->kernel->buf_ctx.buf_set[buf_pool_id];

    /* The head_ctrl->list_id may be changed later (from main to scan) by re-balance function.
     * We use the snapped id to lock/unlock the list, and once we have lock the list, the on-list
     * status polling is guranteed to be correct (wether or not it is on the snapped list).
     * There is case that the head has been on list. We only link it when it is not on.
     */
    uint8 list_id = head_ctrl->list_id;
    /* The head is stashed on a thread local list (LRU_LIST_TEMP), which is out of set->list. Its owner
     * will link it back, so there is nothing to do here.
     */
    if (SECUREC_UNLIKELY(list_id >= LRU_LIST_TYPE_COUNT)) {
        return;
    }

    cm_spin_lock(&set->list[list_id].lock, &session->stat->spin_stat.stat_buffer);
    if (SECUREC_LIKELY(!BUF_ON_LIST(head_ctrl))) {
        buf_lru_add_ctrl(&set->list[list_id], head_ctrl, add_pos);
    }
    cm_spin_unlock(&set->list[list_id].lock);
}

static void buf_alloc_member(knl_session_t *session, buf_ctrl_t *head_ctrl, page_id_t wanted_page,
    latch_mode_t mode, uint32 options)
{
    page_id_t head_page = head_ctrl->page_id;
    page_id_t member_page = head_page;

    if (SECUREC_UNLIKELY(head_ctrl->compress_group[0] != NULL)) {
        /* Need alloc member, but all the group seems have been in memery
         * and linked together.
         * Such case can heppen if a session loaded failed, while a second session get the
         * head before the group is expired.
         * We do some assersions for such rare event.
         */
        page_id_t test_page = head_page;
        for (int i = 1; i < PAGE_GROUP_COUNT; i++) {
            test_page.page = head_page.page + i;
            knl_panic(head_ctrl->compress_group[i] != NULL);
            knl_panic(IS_SAME_PAGID(head_ctrl->compress_group[i]->page_id, test_page));
            knl_panic(head_ctrl->compress_group[i]->load_status != BUF_IS_LOADED); // may be transient need_load
                // status as another session calls buf_alloc_compress with this page
            knl_panic(head_ctrl->compress_group[i]->compress_group[0] == head_ctrl);
            knl_panic(head_ctrl->compress_group[i]->bucket_id != OG_INVALID_ID32);
        }
    }

    head_ctrl->compress_group[0] = head_ctrl;
    for (int i = 1; i < PAGE_GROUP_COUNT; i++) {
        member_page.page = head_page.page + i;
        latch_mode_t real_mode = LATCH_MODE_S;
        uint32 real_options = ENTER_PAGE_NORMAL;
        if (member_page.page == wanted_page.page || (options & ENTER_PAGE_NO_READ)) {
            real_mode = mode;
            real_options = options;
        }

        buf_ctrl_t *member_ctrl = buf_alloc_ctrl(session, member_page, real_mode, real_options, OG_FALSE);
        knl_panic(member_ctrl != NULL);
        knl_panic(member_ctrl->load_status == BUF_NEED_LOAD);

        member_ctrl->compress_group[0] = head_ctrl; // so from member we can access head
        head_ctrl->compress_group[i] = member_ctrl; // from head we can access each member
        if (member_page.page != wanted_page.page) {
            buf_unlatch(session, member_ctrl, OG_TRUE);
        }
    }

    if (wanted_page.page != head_page.page) {
        // only keep the wanted ctrl latched finally.
        buf_unlatch(session, head_ctrl, OG_TRUE);
    }
}

/*
 * Head ctrl should be added to list after alloc member. We should do the adding action
 * after the group pointers are set, so that it can access members from head once the head
 * ctrl is exposed on the list.
 */
buf_ctrl_t *buf_alloc_compress(knl_session_t *session, page_id_t wanted_page, latch_mode_t mode, uint32 options)
{
    buf_ctrl_t *ctrl = NULL;
    page_id_t head_page = page_first_group_id(session, wanted_page);
    buf_add_pos_t add_pos = (options & ENTER_PAGE_RESIDENT) ? BUF_ADD_HOT : BUF_ADD_OLD;

    while (OG_TRUE) {
        ctrl = buf_alloc_ctrl(session, wanted_page, mode, options, OG_FALSE);
        if (ctrl == NULL) {
            // options with ENTER_PAGE_TRY
            return NULL;
        }

        knl_panic(ctrl->load_status == BUF_IS_LOADED || ctrl->load_status == BUF_NEED_LOAD);
        if (ctrl->load_status == BUF_IS_LOADED) {
            return ctrl;
        }

        if (wanted_page.page == head_page.page) {
            break; // Get head with need_load status
        }

        // Member with need_load status, we should unlatch it and compete the head.
        knl_panic_log(!(options & ENTER_PAGE_NO_READ), "First no read must come with a head page:%d-%d",
            wanted_page.file, wanted_page.page);
        ctrl->load_status = (uint8)BUF_LOAD_FAILED; // so it can be latched again.
        buf_unlatch(session, ctrl, OG_TRUE);

        // Use buf_try_alloc_ctrl instead of buf_alloc_member to avoid deadlock.
        ctrl = buf_try_alloc_ctrl(session, head_page, LATCH_MODE_S, ENTER_PAGE_NORMAL, add_pos, OG_FALSE);
        if (ctrl != NULL) {
            knl_panic(ctrl->load_status == BUF_NEED_LOAD);
            break; // Get head with need_load status
        }

        // Head is loaded or loading by another session, wait a tick to alloc wanted again.
        knl_wait_for_tick(session);
    }

    buf_alloc_member(session, ctrl, wanted_page, mode, options);
    buf_alloc_link_head(session, ctrl, options, add_pos);
    return ctrl->compress_group[wanted_page.page - head_page.page];
}

buf_ctrl_t *buf_try_alloc_compress(knl_session_t *session, page_id_t wanted_page, latch_mode_t mode, uint32 options,
    buf_add_pos_t add_pos)
{
    knl_panic(!(options & ENTER_PAGE_NO_READ)); // pre-read should not come with no read.

    buf_ctrl_t *ctrl = NULL;
    page_id_t head_page = page_first_group_id(session, wanted_page);

    ctrl  = buf_try_alloc_ctrl(session, wanted_page, mode, options, add_pos, OG_FALSE);
    if (ctrl == NULL) {
        return NULL;
    }

    if (wanted_page.page != head_page.page) {
        ctrl->load_status = (uint8)BUF_LOAD_FAILED; // so it can be latched again.
        buf_unlatch(session, ctrl, OG_TRUE);
        ctrl = buf_try_alloc_ctrl(session, head_page, LATCH_MODE_S, ENTER_PAGE_NORMAL, add_pos, OG_FALSE);
        if (ctrl == NULL) {
            return NULL;
        }
    }

    knl_panic(ctrl->load_status == BUF_NEED_LOAD);

    buf_alloc_member(session, ctrl, wanted_page, mode, options);
    buf_alloc_link_head(session, ctrl, options, add_pos);
    return ctrl->compress_group[wanted_page.page - head_page.page];
}

buf_ctrl_t *buf_find_by_pageid(knl_session_t *session, page_id_t page_id)
{
    buf_ctrl_t *ctrl = NULL;
    buf_bucket_t *bucket = NULL;

    uint32 hash_val = buf_page_hash_value(page_id);
    uint32 buf_pool_id = buf_get_pool_id_by_hash(hash_val, session->kernel->buf_ctx.buf_set_count);

    buf_set_t *set = &session->kernel->buf_ctx.buf_set[buf_pool_id];
    uint32 hash_id = buf_get_bucket_id_by_hash(hash_val, set->bucket_num);
    bucket = BUF_GET_BUCKET(set, hash_id);

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    ctrl = buf_find_from_bucket(bucket, page_id);
    cm_spin_unlock(&bucket->lock);

    return ctrl;
}

buf_bucket_t *buf_find_bucket_in_remote_ctx(knl_session_t *session, page_id_t page_id, remote_buf_context_t *ctx)
{
    buf_bucket_t *bucket = NULL;
    uint32 hash_val = buf_page_hash_value(page_id);
    uint32 buf_pool_id = buf_get_pool_id_by_hash(hash_val, ctx->buf_set_count);
    buf_set_t *set = &ctx->buf_set[buf_pool_id];
    uint32 hash_id = buf_get_bucket_id_by_hash(hash_val, set->bucket_num);
    bucket = BUF_GET_BUCKET(set, hash_id);
    return bucket;
}

/** Finds a shmem buffer control by page id in the shmem buffer context. */
buf_ctrl_t *buf_find_shmem_by_pageid(knl_session_t *session, page_id_t page_id)
{
    DTC_UB_SCOPE_OR_RETURN(NULL);
    buf_ctrl_t *ctrl = NULL;
    buf_bucket_t *bucket = buf_find_bucket_in_remote_ctx(session, page_id, DRC_GBP_BUF_CTX);

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    ctrl = buf_find_from_bucket(bucket, page_id);
    cm_spin_unlock(&bucket->lock);

    return ctrl;
}

/*
 * stash page that ckpt marked to list temporary
 */
void buf_stash_marked_page(buf_set_t *set, buf_lru_list_t *list, buf_ctrl_t *ctrl)
{
    cm_spin_lock(&set->write_list.lock, NULL);
    if (ctrl->list_id != LRU_LIST_WRITE || set->write_list.count == 0) {
        cm_spin_unlock(&set->write_list.lock);
        return;
    }
    buf_lru_remove_ctrl(&set->write_list, ctrl);
    ctrl->list_id = LRU_LIST_TEMP;
    cm_spin_unlock(&set->write_list.lock);
    buf_lru_add_tail(list, ctrl);
}

void buf_balance_set_list(buf_set_t *set)
{
    buf_ctrl_t *shift = NULL;
    buf_lru_list_t *list = &set->main_list;
    uint32 visited = 0;
    cm_spin_lock(&list->lock, NULL);
    buf_ctrl_t *item = list->lru_last;

    while (visited < BUF_BALANCE_BATCH) {
        if (item == NULL || item == list->lru_old) {
            break;
        }
        visited++;

        if (!BUF_CAN_EXPIRE_CACHE(item)) {
            item = item->prev;
            continue;
        }

        shift = item;
        item = item->prev;
        buf_lru_remove_ctrl(list, shift);
        cm_spin_lock(&set->scan_list.lock, NULL);
        buf_lru_add_ctrl(&set->scan_list, shift, BUF_ADD_OLD);
        cm_spin_unlock(&set->scan_list.lock);
    }
    cm_spin_unlock(&list->lock);
}

/*
 * Only running when recover or failover with RBP
 * check current page lsn, if curr_lsn is not expect lsn, try pull this page from RBP, and replace as rbp page
 * then update this ctrl's rbp_read_version, make sure same page pull from RBP at most once.
 */
static inline bool32 buf_rbp_status_needs_disk(rbp_page_status_e status)
{
    return (bool32)(status == RBP_PAGE_MISS || status == RBP_PAGE_OLD ||
                    status == RBP_PAGE_AHEAD || status == RBP_PAGE_GUARDED);
}

static status_t buf_try_load_rbp_fallback_page_from_disk(knl_session_t *session, buf_ctrl_t *ctrl,
                                                         page_id_t page_id, uint64 min_lsn,
                                                         const char *reason)
{
    uint64 before_lsn = PAGE_GET_LSN(ctrl->page);
    uint64 guard_lsn = ctrl->rbp_ctrl->guard_lsn;

    if (before_lsn != OG_INVALID_LSN && (min_lsn == 0 || before_lsn >= min_lsn) &&
        (guard_lsn == 0 || before_lsn >= guard_lsn)) {
        if (guard_lsn != 0) {
            (void)cm_atomic_inc(&session->kernel->rbp_context.rbp_read_guard_local_ready);
        }
        ctrl->rbp_ctrl->guard_lsn = 0;
        return OG_SUCCESS;
    }

    if (guard_lsn != 0) {
        (void)cm_atomic_inc(&session->kernel->rbp_context.rbp_read_guard_disk_load);
    }
    ctrl->rbp_ctrl->is_from_rbp = OG_FALSE;
    if (buf_load_page_from_disk(session, ctrl, page_id) != OG_SUCCESS) {
        CM_ABORT(0, "[RBP] ABORT INFO: failed to load %u-%u from disk after RBP fallback, reason=%s",
                 page_id.file, page_id.page, reason);
    }

    RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] rbp disk fallback page %u-%u reason=%s before_lsn=%llu "
                      "min_lsn=%llu guard_lsn=%llu disk_lsn=%llu disk_pcn=%u",
                      page_id.file, page_id.page, reason, (uint64)before_lsn, (uint64)min_lsn,
                      (uint64)guard_lsn, (uint64)PAGE_GET_LSN(ctrl->page), (uint32)ctrl->page->pcn);
    if (guard_lsn != 0 && PAGE_GET_LSN(ctrl->page) < guard_lsn) {
        ctrl->rbp_ctrl->page_status = RBP_PAGE_GUARDED;
        ctrl->rbp_ctrl->rbp_read_version = 0;
        rbp_set_unsafe(session, RD_TYPE_END);
        rbp_knl_mark_dtc_fallback(session, OG_INVALID_ID32, RBP_READ_RESULT_ERROR, RBP_DTC_FALLBACK_PAGE_READ);
        (void)cm_atomic_inc(&session->kernel->rbp_context.rbp_read_guard_disk_below);
        RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] rbp disk fallback page %u-%u is below guard, reason=%s "
                          "disk_lsn=%llu guard_lsn=%llu",
                          page_id.file, page_id.page, reason, (uint64)PAGE_GET_LSN(ctrl->page),
                          (uint64)guard_lsn);
        return OG_ERROR;
    }
    if (guard_lsn != 0) {
        (void)cm_atomic_inc(&session->kernel->rbp_context.rbp_read_guard_disk_ok);
    }
    ctrl->rbp_ctrl->guard_lsn = 0;
    if (min_lsn != 0 && PAGE_GET_LSN(ctrl->page) < min_lsn) {
        RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] rbp disk fallback page %u-%u is still below target, reason=%s "
                          "disk_lsn=%llu target_lsn=%llu",
                          page_id.file, page_id.page, reason, (uint64)PAGE_GET_LSN(ctrl->page), (uint64)min_lsn);
    }
    return OG_SUCCESS;
}

status_t buf_check_page_version(knl_session_t *session, buf_ctrl_t *ctrl)
{
    knl_instance_t *kernel = session->kernel;
    log_context_t *redo = &kernel->redo_ctx;
    page_id_t page_id = ctrl->page_id;
    rbp_analyse_item_t *item = NULL;
    bool32 update_rbp_read_version = OG_TRUE;
    bool32 need_disk_reload = OG_FALSE;
    bool32 need_partial_guard_resolve = OG_FALSE;
    uint64 partial_guard_expect_lsn = 0;
    uint64 disk_reload_min_lsn = 0;
    const char *disk_reload_reason = "rbp fallback";
    status_t status = OG_SUCCESS;

    /* read latest page versioin */
    if (KNL_RECOVERY_WITH_RBP(kernel) && ctrl->rbp_ctrl->rbp_read_version != KNL_RBP_READ_VER(kernel)) {
        RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] buf_check_page_version enter page %u-%u ctrl_rbp_ver=%u knl_rbp_ver=%u "
                         "page_lsn=%llu page_pcn=%u load_status=%u sid=%u",
                         page_id.file, page_id.page, (uint32)ctrl->rbp_ctrl->rbp_read_version,
                         (uint32)KNL_RBP_READ_VER(kernel), (uint64)ctrl->page->lsn, ctrl->page->pcn,
                         (uint32)ctrl->load_status, session->id);
        uint32 lock_id = page_id.page % OG_RBP_RD_LOCK_COUNT;

        cm_spin_lock(&kernel->rbp_context.buf_read_lock[lock_id], NULL);
        if (!KNL_RECOVERY_WITH_RBP(kernel)) {
            item = NULL; /* check rcy_with_rbp again, if not recover with rbp, do not read rbp */
            RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] buf_check_page_version recheck rcy_with_rbp=OFF page %u-%u, skip RBP",
                             page_id.file, page_id.page);
        } else {
            item = rbp_aly_get_page_item(session, page_id);
        }

        if (dtc_rcy_rbp_partial_enabled(session)) {
            rbp_partial_item_t *partial_item = dtc_rcy_rbp_partial_get_item(page_id);
            uint64 expect_lsn = dtc_rcy_rbp_partial_get_expect_lsn(partial_item);
            uint64 local_guard_lsn = dtc_rcy_rbp_partial_get_local_guard_lsn(partial_item);
            bool32 partial_need_replay = (bool32)(partial_item != NULL && partial_item->rcy_item != NULL &&
                partial_item->rcy_item->need_replay && expect_lsn != 0);
            uint32 verify_node_id = 0;
            bool32 partial_need_rbp = (bool32)(partial_need_replay && partial_item->required &&
                dtc_rcy_rbp_partial_item_in_jumped_window(session, partial_item, &verify_node_id));
            bool32 below_local_guard = (bool32)(local_guard_lsn != 0 &&
                (ctrl->page->lsn == OG_INVALID_LSN || ctrl->page->lsn < local_guard_lsn));

            if (local_guard_lsn > ctrl->rbp_ctrl->guard_lsn) {
                ctrl->rbp_ctrl->guard_lsn = local_guard_lsn;
            }
            if (partial_need_replay && partial_item->required && !partial_need_rbp && ctrl->page->lsn < expect_lsn) {
                update_rbp_read_version = OG_FALSE;
            }

            if (partial_need_rbp && below_local_guard) {
                need_partial_guard_resolve = OG_TRUE;
                partial_guard_expect_lsn = expect_lsn;
                update_rbp_read_version = OG_FALSE;
                RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] partial local guard fallback page %u-%u "
                                  "page_lsn=%llu guard_lsn=%llu expect_lsn=%llu",
                                  page_id.file, page_id.page, (uint64)ctrl->page->lsn,
                                  (uint64)local_guard_lsn, (uint64)expect_lsn);
            } else if (partial_need_rbp && partial_item->selected_pulled && ctrl->page->lsn < expect_lsn) {
                ctrl->rbp_ctrl->rbp_read_version = KNL_RBP_READ_VER(session->kernel);
                need_disk_reload = (bool32)(ctrl->page->lsn == OG_INVALID_LSN);
                disk_reload_reason = need_disk_reload ? "partial selected_pulled zero page" : disk_reload_reason;
                RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] partial skip_on_demand_pull selected_pulled page %u-%u "
                                 "page_lsn=%llu expect_lsn=%llu expect_lfn=%llu page_pcn=%u required=%u "
                                 "verify_node=%u verified=%u",
                                 page_id.file, page_id.page, (uint64)ctrl->page->lsn, (uint64)expect_lsn,
                                 (uint64)partial_item->expect_lfn, (uint32)ctrl->page->pcn,
                                 (uint32)partial_item->required, verify_node_id, (uint32)partial_item->verified);
            } else if (partial_need_rbp && ctrl->page->lsn < expect_lsn) {
                RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] partial on_demand_pull BEGIN page %u-%u page_lsn=%llu "
                                 "expect_lsn=%llu expect_lfn=%llu enter_upper_lsn=%llu page_pcn=%u required=%u "
                                 "verify_node=%u",
                                 page_id.file, page_id.page, (uint64)ctrl->page->lsn, (uint64)expect_lsn,
                                 (uint64)partial_item->expect_lfn,
                                 (uint64)partial_item->rcy_item->last_dirty_lsn,
                                 (uint32)ctrl->page->pcn, (uint32)partial_item->required, verify_node_id);
                knl_begin_session_wait(session, DB_FILE_RBP_READ, OG_TRUE);
                ctrl->rbp_ctrl->page_status = knl_read_page_from_rbp(session, ctrl);
                knl_end_session_wait(session, DB_FILE_RBP_READ);
                if (ctrl->rbp_ctrl->page_status == RBP_PAGE_ERROR) {
                    update_rbp_read_version = OG_FALSE;
                    if (rbp_knl_dtc_fallback_required(session)) {
                        status = OG_ERROR;
                    } else if (ctrl->page->lsn == OG_INVALID_LSN) {
                        need_disk_reload = OG_TRUE;
                    }
                } else if (ctrl->rbp_ctrl->page_status == RBP_PAGE_GUARDED) {
                    /*
                     * Do not use expect_lsn as a disk-load threshold here.  It is the final tail-redo
                     * target, not proof that disk is newer than the current in-memory baseline.
                     * Resolve this page after releasing buf_read_lock, using guard_lsn as the only
                     * physical baseline lower bound, exactly as selected/batch pull does.
                     */
                    need_partial_guard_resolve = OG_TRUE;
                    partial_guard_expect_lsn = expect_lsn;
                    update_rbp_read_version = OG_FALSE;
                } else if (buf_rbp_status_needs_disk((rbp_page_status_e)ctrl->rbp_ctrl->page_status)) {
                    /*
                     * Match selected/batch install semantics: MISS/OLD/AHEAD does not prove disk is
                     * newer than a valid in-memory baseline.  Only an invalid ctrl needs disk as the
                     * last physical baseline; expect_lsn remains the tail-redo target, not a disk bound.
                     */
                    if (ctrl->page->lsn == OG_INVALID_LSN) {
                        need_disk_reload = OG_TRUE;
                        disk_reload_min_lsn = 0;
                        disk_reload_reason = "partial on-demand invalid local page";
                    }
                } else if (ctrl->page->lsn == OG_INVALID_LSN) {
                    need_disk_reload = OG_TRUE;
                    disk_reload_min_lsn = 0;
                    disk_reload_reason = "partial on-demand zero page";
                }
                RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] partial on_demand_pull END page %u-%u page_status=%u "
                                 "page_lsn=%llu page_pcn=%u is_from_rbp=%u",
                                 page_id.file, page_id.page, (uint32)ctrl->rbp_ctrl->page_status,
                                 (uint64)ctrl->page->lsn, (uint32)ctrl->page->pcn,
                                 (uint32)ctrl->rbp_ctrl->is_from_rbp);
            } else if (partial_need_rbp) {
                dtc_rcy_rbp_partial_mark_item_verified(partial_item);
                RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] partial skip_pull page_lsn>=expect page %u-%u page_lsn=%llu "
                                 "expect_lsn=%llu expect_lfn=%llu enter_upper_lsn=%llu page_pcn=%u required=%u "
                                 "verify_node=%u",
                                 page_id.file, page_id.page, (uint64)ctrl->page->lsn, (uint64)expect_lsn,
                                 (uint64)partial_item->expect_lfn,
                                 (uint64)partial_item->rcy_item->last_dirty_lsn,
                                 (uint32)ctrl->page->pcn, (uint32)partial_item->required, verify_node_id);
            } else if (partial_need_replay) {
                RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] partial skip_rbp_pull page %u-%u page_lsn=%llu expect_lsn=%llu "
                                 "expect_lfn=%llu enter_upper_lsn=%llu page_pcn=%u required=%u in_jumped_window=0 "
                                 "defer_read_version=%u",
                                 page_id.file, page_id.page, (uint64)ctrl->page->lsn, (uint64)expect_lsn,
                                 (uint64)partial_item->expect_lfn,
                                 (uint64)partial_item->rcy_item->last_dirty_lsn,
                                 (uint32)ctrl->page->pcn, (uint32)partial_item->required,
                                 (uint32)!update_rbp_read_version);
            } else {
                RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] partial no_replay_item page %u-%u page_lsn=%llu page_pcn=%u "
                                 "has_item=%u required=%u has_rcy_item=%u need_replay=%u expect_lsn=%llu",
                                 page_id.file, page_id.page, (uint64)ctrl->page->lsn, (uint32)ctrl->page->pcn,
                                 (uint32)(partial_item != NULL), (uint32)(partial_item != NULL &&
                                 partial_item->required), (uint32)(partial_item != NULL &&
                                 partial_item->rcy_item != NULL), (uint32)(partial_item != NULL &&
                                 partial_item->rcy_item != NULL && partial_item->rcy_item->need_replay),
                                 (uint64)expect_lsn);
            }
        } else if (item != NULL) {
            if (ctrl->page->lsn < item->lsn) {
                RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] on_demand_pull BEGIN page %u-%u page_lsn=%llu expect_item_lsn=%llu "
                                 "page_pcn=%u",
                                 page_id.file, page_id.page, (uint64)ctrl->page->lsn, (uint64)item->lsn,
                                 (uint32)ctrl->page->pcn);
                knl_begin_session_wait(session, DB_FILE_RBP_READ, OG_TRUE);
                ctrl->rbp_ctrl->page_status = knl_read_page_from_rbp(session, ctrl);
                knl_end_session_wait(session, DB_FILE_RBP_READ);
                if (ctrl->rbp_ctrl->page_status == RBP_PAGE_ERROR) {
                    update_rbp_read_version = OG_FALSE;
                    if (rbp_knl_dtc_fallback_required(session)) {
                        status = OG_ERROR;
                    } else if (ctrl->page->lsn == OG_INVALID_LSN) {
                        need_disk_reload = OG_TRUE;
                    }
                } else if (buf_rbp_status_needs_disk((rbp_page_status_e)ctrl->rbp_ctrl->page_status)) {
                    need_disk_reload = OG_TRUE;
                    disk_reload_min_lsn = item->lsn;
                    disk_reload_reason = "on-demand no usable RBP page";
                } else if (ctrl->page->lsn == OG_INVALID_LSN) {
                    need_disk_reload = OG_TRUE;
                    disk_reload_min_lsn = 0;
                    disk_reload_reason = "on-demand zero page";
                }
                RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] on_demand_pull END page %u-%u page_status=%u page_lsn=%llu "
                                 "page_pcn=%u is_from_rbp=%u",
                                 page_id.file, page_id.page, (uint32)ctrl->rbp_ctrl->page_status,
                                 (uint64)ctrl->page->lsn, (uint32)ctrl->page->pcn,
                                 (uint32)ctrl->rbp_ctrl->is_from_rbp);
            } else {
                /*
                 * page lsn >= expect lsn (item->lsn), we must set item->is_verified here, otherwise
                 * 1. this page is modified by this session and page lsn update to new lsn
                 * 2. this page is flushed to disk and recycled, not in buffer, this page's disk lsn > expect lsn
                 * 3. in rbp_process_batch_read_resp, find this page is not loaded to disk, so curr_page_lsn == 0
                 * 4. in rbp_page_verify, item->is_verified == 0 && rbp_page_lsn == expect_lsn, this page is HIT page
                 * 5. in rbp_process_batch_read_resp, rbp_page_lsn > curr_page_lsn(0) && is HIT page, will be replace
                 * 6. but this page's disk lsn > expect lsn == rbp_page_lsn
                 */
                item->is_verified = 1;
                /* v6: local page itself becomes the winning candidate, so record it beside verified state. */
                item->best_lsn = ctrl->page->lsn;
                RBP_BUF_TRACE_LOG("[RBP_BUF_TRACE] skip_pull page_lsn>=item_lsn page %u-%u page_lsn=%llu item_lsn=%llu "
                                 "page_pcn=%u (mark item verified)",
                                 page_id.file, page_id.page, (uint64)ctrl->page->lsn, (uint64)item->lsn,
                                 (uint32)ctrl->page->pcn);
            }
        } else {
            RBP_BUF_TRACE_LOG(
                "[RBP_BUF_TRACE] no_analysis_item page %u-%u page_lsn=%llu page_pcn=%u (rbp_aly_get_page_item NULL)",
                page_id.file, page_id.page, (uint64)ctrl->page->lsn, (uint32)ctrl->page->pcn);
        }
        if (update_rbp_read_version) {
            ctrl->rbp_ctrl->rbp_read_version = KNL_RBP_READ_VER(kernel);
        }
        cm_spin_unlock(&kernel->rbp_context.buf_read_lock[lock_id]);

        if (status != OG_SUCCESS) {
            return status;
        }
        if (need_partial_guard_resolve) {
            rbp_page_status_e page_status =
                rbp_knl_resolve_partial_guarded_page(session, ctrl, partial_guard_expect_lsn);
            if (page_status != RBP_PAGE_HIT && page_status != RBP_PAGE_USABLE) {
                return OG_ERROR;
            }
        }
        if (need_disk_reload) {
            status = buf_try_load_rbp_fallback_page_from_disk(session, ctrl, page_id, disk_reload_min_lsn,
                                                              disk_reload_reason);
            if (status != OG_SUCCESS) {
                return status;
            }
        }
    }

    /* page should have the latest version */
    if (redo->last_rcy_with_rbp && buf_rbp_post_recovery_check_enabled(session) && ctrl->page->lsn > 0) {
        uint64 expect_lsn = rbp_aly_get_page_lsn(session, page_id);
        knl_panic_log(ctrl->page->lsn >= expect_lsn, "ctrl page lsn is smaller than expect, panic info: page %u-%u "
                      "type %u ctrl lsn %llu expect_lsn %llu",
                      page_id.file, page_id.page, ctrl->page->type, ctrl->page->lsn, expect_lsn);
    }

    /* after recovery, usable page should be replayed */
    if (redo->last_rcy_with_rbp && ctrl->rbp_ctrl->page_status == RBP_PAGE_USABLE &&
        buf_rbp_post_recovery_check_enabled(session)) {
        knl_panic_log(0, "[RBP] usable page %u-%u is not replayed after recover", page_id.file, page_id.page);
    }
    return OG_SUCCESS;
}

/*
 * After failover with RBP, some local buffer page is old, when use page through buf_enter_page, we can auto update it
 * as new page from RBP. But resident pages is used as memery when read it, not through buf_enter_page.So we should let
 * resident page use buf_check_page_version at least once, to ensure this page can be updated by RBP.
 */
static bool32 buf_session_gbp_x_covers_s(knl_session_t *session, buf_ctrl_t *ctrl)
{
    if (ctrl == NULL || ctrl->shmem_page_meta == NULL || !session->kernel->attr.enable_gbp) {
        return OG_FALSE;
    }

    for (uint32 i = 0; i < session->page_stack.depth; i++) {
        if (session->page_stack.pages[i] == ctrl &&
            session->page_stack.gbp_lock_modes[i] == LATCH_MODE_X) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

bool32 buf_check_resident_page_version(knl_session_t *session, page_id_t page_id)
{
    DTC_UB_SCOPE_OR_RETURN(0);
    /*
     * Cluster: DCS fast path + optional RBP pull (when KNL_RBP_ENABLE), aligned with non-cluster resident refresh.
     */
    if (DB_IS_CLUSTER(session)) {
        buf_bucket_t *bucket = buf_find_bucket(session, page_id);

        cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
        buf_ctrl_t *ctrl = buf_find_from_bucket(bucket, page_id);
        /*
         * ctrl->lock_mode of page in gbp is must NULL, there is indicated that newest page is in local buffer,
         * and others node no write at the same time(ctrl->transfer_status != BUF_TRANS_REL_OWNER), so we must
         * read page for gbp because newest gbp page is in remote shmemory.
         */
        if ((ctrl != NULL) &&
                dcs_local_page_usable(session, (buf_ctrl_t *)ctrl, LATCH_MODE_S) &&
                (ctrl->transfer_status != BUF_TRANS_REL_OWNER)) {
            cm_spin_unlock(&bucket->lock);
            return OG_TRUE;
        }

        if (session->kernel->attr.enable_gbp && ctrl != NULL && ctrl->shmem_page_meta != NULL &&
            ctrl->transfer_status != BUF_TRANS_REL_OWNER) {
            if (buf_session_gbp_x_covers_s(session, ctrl)) {
                cm_spin_unlock(&bucket->lock);
                return OG_TRUE;
            }
            if (dtc_buf_session_owns_gbp_store_fence(session, ctrl)) {
                cm_spin_unlock(&bucket->lock);
                return OG_TRUE;
            }
        }

        cm_spin_unlock(&bucket->lock);

        uint32 depth = session->page_stack.depth;
        while (depth > 0) {
            if (IS_SAME_PAGID(session->page_stack.pages[depth - 1]->page_id, page_id)) {
                return OG_TRUE;
            }
            depth--;
        }

        if (KNL_RBP_ENABLE(session->kernel) && !SESSION_IS_LOG_ANALYZE(session) && !SESSION_IS_RBP_BG(session)) {
            buf_bucket_t *rbp_bucket = buf_find_bucket(session, page_id);
            status_t rbp_status = OG_SUCCESS;

            cm_spin_lock(&rbp_bucket->lock, &session->stat->spin_stat.stat_bucket);
            buf_ctrl_t *rbp_ctrl = buf_find_from_bucket(rbp_bucket, page_id);
            if (rbp_ctrl != NULL) {
                rbp_status = buf_check_page_version(session, rbp_ctrl);
            }
            cm_spin_unlock(&rbp_bucket->lock);
            if (rbp_status != OG_SUCCESS) {
                return OG_FALSE;
            }
        }

        buf_enter_page(session, page_id, LATCH_MODE_S, ENTER_PAGE_NORMAL);
        buf_leave_page(session, OG_FALSE);
        return OG_TRUE;
    }

    if (SECUREC_LIKELY(!KNL_RECOVERY_WITH_RBP(session->kernel))) {
        return OG_FALSE;
    }

    if (SESSION_IS_LOG_ANALYZE(session) || SESSION_IS_RBP_BG(session)) {
        return OG_TRUE;
    }

    uint32 depth = session->page_stack.depth;
    while (depth > 0) {
        if (IS_SAME_PAGID(session->page_stack.pages[depth - 1]->page_id, page_id)) {
            return OG_TRUE;  // resident page has been enter by self
        }
        depth--;
    }

    buf_bucket_t *bucket = buf_find_bucket(session, page_id);
    status_t rbp_status = OG_SUCCESS;

    cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
    buf_ctrl_t *ctrl = buf_find_from_bucket(bucket, page_id);
    if (ctrl != NULL) {
        rbp_status = buf_check_page_version(session, ctrl);
    }
    cm_spin_unlock(&bucket->lock);
    if (rbp_status != OG_SUCCESS) {
        return OG_FALSE;
    }

    return OG_TRUE;
}

bool32 buf_check_resident_page_version_with_ctrl(knl_session_t *session, void *buf_ctrl, page_id_t page_id)
{
    if (DB_IS_CLUSTER(session)) {
        buf_ctrl_t *ctrl = (buf_ctrl_t *)buf_ctrl;
        if (ctrl != NULL && IS_SAME_PAGID(ctrl->page_id, page_id) &&
            dcs_local_page_usable(session, ctrl, LATCH_MODE_S) &&
            (ctrl->transfer_status != BUF_TRANS_REL_OWNER)) {
            if (IS_SAME_PAGID(ctrl->page_id, page_id)) {
                return OG_TRUE;
            }
        }

        if (session->kernel->attr.enable_gbp && ctrl != NULL && IS_SAME_PAGID(ctrl->page_id, page_id) &&
            ctrl->shmem_page_meta != NULL && ctrl->transfer_status != BUF_TRANS_REL_OWNER) {
            if (buf_session_gbp_x_covers_s(session, ctrl)) {
                return OG_TRUE;
            }
            if (dtc_buf_session_owns_gbp_store_fence(session, ctrl)) {
                return OG_TRUE;
            }
        }
    }

    return buf_check_resident_page_version(session, page_id);
}

void buf_expire_datafile_pages(knl_session_t *session, uint32 file_id)
{
    buf_context_t *ogx = &session->kernel->buf_ctx;

    for (uint32 i = 0; i < ogx->buf_set_count; i++) {
        buf_set_t *set = &ogx->buf_set[i];
        for (uint32 j = 0; j < set->hwm; j++) {
            buf_ctrl_t *ctrl = &set->ctrls[j];
            if (ctrl->page_id.file != file_id || ctrl->bucket_id == OG_INVALID_ID32) {
                continue;
            }

            buf_bucket_t *bucket = BUF_GET_BUCKET(set, ctrl->bucket_id);
            cm_spin_lock(&bucket->lock, &session->stat->spin_stat.stat_bucket);
            ctrl->bucket_id = OG_INVALID_ID32;
            ctrl->is_resident = 0;
            buf_remove_from_bucket(bucket, ctrl);
            cm_spin_unlock(&bucket->lock);
        }
    }
}

static bool32 pcb_get_buf_from_vm(knl_session_t *session, char **buf, uint32 *buf_id)
{
    pcb_context_t *com_ctx = &session->kernel->compress_buf_ctx;
    compress_buf_ctrl_t *buf_com_ctrl = NULL;
    uint32 i;

    if (!session->kernel->attr.tab_compress_enable_buf) {
        return OG_FALSE;
    }

    cm_spin_lock(&com_ctx->lock, NULL);
    if (com_ctx->opt_count > 0) {
        for (i = 0; i < MAX_PCB_VM_COUNT; i++) {
            if (!com_ctx->com_bufs[i].used) {
                buf_com_ctrl = &com_ctx->com_bufs[i];
                break;
            }
        }

        if (buf_com_ctrl != NULL) {
            buf_com_ctrl->used = OG_TRUE;
            com_ctx->opt_count--;
            *buf = buf_com_ctrl->vm_page->data;
            *buf_id = i;
            cm_spin_unlock(&com_ctx->lock);
            return OG_TRUE;
        }
    }

    cm_spin_unlock(&com_ctx->lock);
    return OG_FALSE;
}
static void pcb_assist_init(pcb_assist_t *pcb_assist)
{
    pcb_assist->ori_buf = NULL;
    pcb_assist->aligned_buf = NULL;
    pcb_assist->buf_id = 0;
    pcb_assist->from_vm = OG_TRUE;
}

/*
* Get temporary buffer of group pages from page compress buf context
* if vm pages of page compress buf context are all used currently,we alloc buffer from system.
*/
status_t pcb_get_buf(knl_session_t *session, pcb_assist_t *pcb_assist)
{
    pcb_assist_init(pcb_assist);
    if (!pcb_get_buf_from_vm(session, &pcb_assist->ori_buf, &pcb_assist->buf_id)) {
        pcb_assist->ori_buf = (char *)malloc(DEFAULT_PAGE_SIZE(session) * PAGE_GROUP_COUNT + OG_MAX_ALIGN_SIZE_4K);
        pcb_assist->from_vm = OG_FALSE;
    }

    if (pcb_assist->ori_buf == NULL) {
        pcb_assist->aligned_buf = NULL;
        OG_LOG_RUN_ERR("[BUFFER] alloc memory for compress table failed");
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)DEFAULT_PAGE_SIZE(session) * PAGE_GROUP_COUNT, "table compress");
        return OG_ERROR;
    }

    pcb_assist->aligned_buf = cm_aligned_buf(pcb_assist->ori_buf);

    return OG_SUCCESS;
}

static void pcb_release_buf_from_vm(knl_session_t *session, uint32 buf_id)
{
    pcb_context_t *com_ctx = &session->kernel->compress_buf_ctx;

    cm_spin_lock(&com_ctx->lock, NULL);
    com_ctx->com_bufs[buf_id].used = OG_FALSE;
    com_ctx->opt_count++;
    cm_spin_unlock(&com_ctx->lock);
}

void pcb_release_buf(knl_session_t *session, pcb_assist_t *pcb_assist)
{
    if (!pcb_assist->from_vm) {
        if (pcb_assist->ori_buf != NULL) {
            free(pcb_assist->ori_buf);
            pcb_assist->ori_buf = NULL;
        }
        return;
    }

    pcb_release_buf_from_vm(session, pcb_assist->buf_id);
}

/*
* Initialize page compress buf context,it alloc some vm pages for temporary buffer of page compress
*/
status_t pcb_init_ctx(knl_session_t *session)
{
    knl_instance_t *kernel = session->kernel;
    pcb_context_t *com_ctx = &kernel->compress_buf_ctx;
    uint32 vmid;

    if (!kernel->attr.tab_compress_enable_buf) {
        com_ctx->opt_count = 0;
        return OG_SUCCESS;
    }

    uint32 vm_count = kernel->attr.tab_compress_buf_size / OG_VMEM_PAGE_SIZE;

    cm_spin_lock(&com_ctx->lock, NULL);
    for (uint32 i = 0; i < vm_count; i++) {
        vm_page_t *vm_page = NULL;
        if (vm_alloc(session, session->temp_pool, &vmid) != OG_SUCCESS) {
            cm_spin_unlock(&com_ctx->lock);
            return OG_ERROR;
        }

        if (vm_open(session, session->temp_pool, vmid, &vm_page) != OG_SUCCESS) {
            vm_free(session, session->temp_pool, vmid);
            cm_spin_unlock(&com_ctx->lock);
            return OG_ERROR;
        }

        com_ctx->com_bufs[i].used = OG_FALSE;
        com_ctx->com_bufs[i].vm_page = vm_page;
        com_ctx->opt_count++;
    }
    cm_spin_unlock(&com_ctx->lock);
    return OG_SUCCESS;
}

buf_bucket_t *buf_find_bucket(knl_session_t *session, page_id_t page_id)
{
    uint32 hash_val = buf_page_hash_value(page_id);
    uint32 buf_pool_id = buf_get_pool_id_by_hash(hash_val, session->kernel->buf_ctx.buf_set_count);
    buf_set_t *set = &session->kernel->buf_ctx.buf_set[buf_pool_id];
    buf_bucket_t *bucket = NULL;
    uint32 hash_id = buf_get_bucket_id_by_hash(hash_val, set->bucket_num);
    bucket = BUF_GET_BUCKET(set, hash_id);
    return bucket;
}

