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
 * test_archive_role_reuse.c
 *
 *
 * IDENTIFICATION
 * test/dual_cluster/test_archive_role_reuse.c
 *
 * -------------------------------------------------------------------------
 */
/* The runner includes the actual lifecycle functions from knl_archive.c.
 * Real threads run complete iterations; archive I/O is a controlled double. */
#include "knl_archive_module.h"
#include "knl_context.h"
#include "knl_archive.h"
#include "cm_dbs_ulog.h"
#include <assert.h>
#include <pthread.h>

static bool32 use_dbstor, pending, hold_archive, entered;
static uint32 completed, cleaned, created, allocated, released;
static status_t reload_status;

bool32 cm_dbs_is_enable_dbs(void) { return use_dbstor; }
uint32 cm_dbs_get_deploy_mode(void) { return DBSTOR_DEPLOY_MODE_NO_NAS; }

static void worker_init(knl_session_t *session, arch_proc_context_t *proc, uint64 *sleep_time)
{ (void)session; (void)proc; *sleep_time = 1; }
static bool32 need_archive(arch_proc_context_t *proc, log_context_t *redo)
{ (void)proc; (void)redo; return __atomic_load_n(&pending, __ATOMIC_ACQUIRE); }
static void archive_one(knl_session_t *session, arch_proc_context_t *proc)
{
    (void)session;
    assert(proc->cmp_ctx.compress_level == 1);
    __atomic_store_n(&entered, OG_TRUE, __ATOMIC_RELEASE);
    while (__atomic_load_n(&hold_archive, __ATOMIC_ACQUIRE)) { cm_sleep(1); }
    __atomic_store_n(&pending, OG_FALSE, __ATOMIC_RELEASE);
    __atomic_add_fetch(&completed, 1, __ATOMIC_RELEASE);
}
static void check_continuous(arch_proc_context_t *proc) { (void)proc; }
static void clean_archive(arch_proc_context_t *proc)
{ (void)proc; __atomic_add_fetch(&cleaned, 1, __ATOMIC_RELEASE); }
const arch_func_context g_arch_func[] = {
    { .proc_init_func = worker_init, .need_archive_func = need_archive, .archive_func = archive_one,
      .check_cont_archived_log_func = check_continuous, .arch_auto_clean_func = clean_archive }
};
void arch_print_dtc_time_interval(timeval_t *point) { (void)point; }
void arch_write_proc_all(thread_t *thread) { (void)thread; }
static knl_session_t *test_session;
status_t arch_update_arch_ctrl(uint32 node_id)
{
    (void)node_id;
    for (uint32 i = 0; i < OG_MAX_ARCH_DEST; i++) {
        arch_proc_context_t *proc = &test_session->kernel->arch_ctx.arch_proc[i];
        assert(proc->read_thread.id == 0 || __atomic_load_n(&proc->role_paused, __ATOMIC_ACQUIRE));
    }
    return reload_status;
}
void arch_init_arch_files_size(knl_session_t *session, uint32 dest)
{
    arch_proc_context_t *proc = &session->kernel->arch_ctx.arch_proc[dest];
    proc->curr_arch_size += 10;
    proc->last_archived_log.asn = 42;
}
void arch_set_tmp_filename(char *name, arch_proc_context_t *proc, uint32 node)
{ (void)proc; (void)node; name[0] = '\0'; }
device_type_t arch_get_device_type(const char *path) { (void)path; return DEV_TYPE_FILE; }
status_t arch_clear_tmp_file(device_type_t type, char *path)
{ (void)type; (void)path; return OG_SUCCESS; }
status_t arch_init_proc_resource(knl_session_t *session, arch_proc_context_t *proc)
{ (void)session; allocated++; proc->cmp_ctx.compress_level++; return OG_SUCCESS; }
void arch_release_proc_resource(arch_proc_context_t *proc)
{ (void)proc; released++; }

static status_t create_counted(thread_entry_t entry, uint32 stack_size, void *argument, thread_t *thread)
{
    created++;
    return cm_create_thread(entry, stack_size, argument, thread);
}
#define cm_create_thread create_counted
#include "archive_role_functions.inc"
#undef cm_create_thread

static void wait_flag(bool32 *flag)
{
    for (uint32 i = 0; i < 5000; i++) {
        if (__atomic_load_n(flag, __ATOMIC_ACQUIRE)) { return; }
        cm_sleep(1);
    }
    assert(!"archive worker did not reach expected state");
}
static void wait_completed(uint32 target)
{
    for (uint32 i = 0; i < 5000; i++) {
        if (__atomic_load_n(&completed, __ATOMIC_ACQUIRE) >= target) { return; }
        cm_sleep(1);
    }
    assert(!"archive worker did not resume");
}
static void *pause_worker(void *argument)
{
    status_t *result = argument;
    *result = arch_pause_primary(test_session);
    return NULL;
}

int main(void)
{
    knl_session_t session = {0};
    session.kernel = calloc(1, sizeof(knl_instance_t));
    assert(session.kernel != NULL);
    test_session = &session;
    session.kernel->db.status = DB_STATUS_OPEN;
    session.kernel->attr.clustered = OG_TRUE;
    session.kernel->attr.enable_dual_cluster = OG_TRUE;
    session.kernel->db.cluster_ready = OG_TRUE;
    session.kernel->db.ctrl.core.db_role = REPL_ROLE_PRIMARY;
    session.kernel->db.ctrl.core.log_mode = ARCHIVE_LOG_ON;
    arch_context_t *ctx = &session.kernel->arch_ctx;
    ctx->data_type = ARCH_DATA_TYPE_FILE;
    arch_proc_context_t *proc = &ctx->arch_proc[0];
    proc->session = &session;
    proc->arch_id = 1;
    proc->enabled = OG_TRUE;
    strcpy(proc->arch_dest, "/test/archive");
    assert(arch_start_proc_primary(&session) == OG_SUCCESS);
    assert(created == 1 && allocated == 1);
    pthread_t original = proc->read_thread.id;

    /* Pause cannot acknowledge while an iteration still accesses its files. */
    __atomic_store_n(&hold_archive, OG_TRUE, __ATOMIC_RELEASE);
    __atomic_store_n(&pending, OG_TRUE, __ATOMIC_RELEASE);
    wait_flag(&entered);
    pthread_t controller;
    status_t pause_status = OG_ERROR;
    uint32 old_cleaned = __atomic_load_n(&cleaned, __ATOMIC_ACQUIRE);
    assert(pthread_create(&controller, NULL, pause_worker, &pause_status) == 0);
    wait_flag(&proc->role_pause_requested);
    cm_sleep(5);
    assert(!__atomic_load_n(&proc->role_paused, __ATOMIC_ACQUIRE));
    __atomic_store_n(&hold_archive, OG_FALSE, __ATOMIC_RELEASE);
    assert(pthread_join(controller, NULL) == 0 && pause_status == OG_SUCCESS);
    assert(__atomic_load_n(&cleaned, __ATOMIC_ACQUIRE) > old_cleaned);

    for (uint32 round = 0; round < 3; round++) {
        session.kernel->db.ctrl.core.db_role = REPL_ROLE_PHYSICAL_STANDBY;
        proc->last_file_id = proc->next_file_id = 7;
        proc->curr_arch_size = 999;
        proc->last_archived_log.asn = 999;
        assert(arch_start_proc_primary(&session) == OG_SUCCESS);
        assert(proc->read_thread.id == original && created == 1 && allocated == 1 && released == 0);
        assert(proc->last_file_id == OG_INVALID_ID32 && proc->next_file_id == OG_INVALID_ID32);
        assert(proc->curr_arch_size == 10 && proc->last_archived_log.asn == 42);
        session.kernel->db.ctrl.core.db_role = REPL_ROLE_PRIMARY;
        uint32 target = __atomic_load_n(&completed, __ATOMIC_ACQUIRE) + 1;
        __atomic_store_n(&pending, OG_TRUE, __ATOMIC_RELEASE);
        wait_completed(target);
        assert(arch_pause_primary(&session) == OG_SUCCESS);
    }

    /* A preparation failure stays parked; aborted demote can resume it. */
    reload_status = OG_ERROR;
    assert(arch_start_proc_primary(&session) == OG_ERROR);
    assert(__atomic_load_n(&proc->role_paused, __ATOMIC_ACQUIRE));
    reload_status = OG_SUCCESS;
    arch_resume_primary(&session);
    uint32 target = __atomic_load_n(&completed, __ATOMIC_ACQUIRE) + 1;
    __atomic_store_n(&pending, OG_TRUE, __ATOMIC_RELEASE);
    wait_completed(target);

    /* First promotion can create a missing worker alongside an existing one. */
    arch_proc_context_t *second = &ctx->arch_proc[1];
    second->session = &session;
    second->arch_id = 2;
    second->enabled = OG_TRUE;
    strcpy(second->arch_dest, "/test/archive2");
    session.kernel->db.ctrl.core.db_role = REPL_ROLE_PHYSICAL_STANDBY;
    assert(arch_start_proc_primary(&session) == OG_SUCCESS);
    assert(created == 2 && allocated == 2 && proc->read_thread.id == original);
    /* Disabled destinations with existing workers must also be quiesced. */
    second->enabled = OG_FALSE;
    assert(arch_pause_primary(&session) == OG_SUCCESS);
    assert(__atomic_load_n(&second->role_paused, __ATOMIC_ACQUIRE));
    use_dbstor = OG_TRUE;
    assert(arch_pause_primary(&session) == OG_SUCCESS);
    arch_resume_primary(&session);
    assert(__atomic_load_n(&proc->role_pause_requested, __ATOMIC_ACQUIRE));
    use_dbstor = OG_FALSE;
    session.kernel->db.cluster_ready = OG_FALSE;
    assert(arch_pause_primary(&session) == OG_SUCCESS);
    arch_resume_primary(&session);
    assert(__atomic_load_n(&proc->role_pause_requested, __ATOMIC_ACQUIRE));
    session.kernel->db.cluster_ready = OG_TRUE;
    cm_close_thread(&proc->read_thread);
    cm_close_thread(&second->read_thread);
    free(session.kernel);
    puts("archive role reuse: pause acknowledgment, repeated reuse, abort resume and first creation passed");
    return 0;
}
