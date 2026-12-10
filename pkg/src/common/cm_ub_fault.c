/*
 * UB access fault dispatcher.
 *
 * Handler rules:
 * - only touch the calling thread's prepared guard frame and the saved
 *   handlers; no logging, allocation, locks, SDK, MES or page access;
 * - recover only when a frame is armed and the fault address belongs to the
 *   range registered for that window (test injection bypasses the range);
 * - everything else is forwarded to the previous handler (blackbox).
 */
#include "cm_ub_fault.h"

#include <string.h>

#include "cm_log.h"

#ifndef MODULE_ID
#define MODULE_ID COMMON
#endif

__thread cm_ub_guard_tls_t g_cm_ub_guard;

static struct sigaction g_cm_ub_old_sigbus;
static struct sigaction g_cm_ub_old_sigsegv;

static cm_ub_guard_frame_t *cm_ub_top_frame(void)
{
    if (g_cm_ub_guard.depth == 0) {
        return NULL;
    }
    return &g_cm_ub_guard.frame[g_cm_ub_guard.depth - 1];
}

static void cm_ub_chain(int sig, siginfo_t *info, void *context)
{
    struct sigaction *old = (sig == SIGBUS) ? &g_cm_ub_old_sigbus : &g_cm_ub_old_sigsegv;

    if ((old->sa_flags & SA_SIGINFO) != 0 && old->sa_sigaction != NULL) {
        old->sa_sigaction(sig, info, context);
        return;
    }
    if (old->sa_handler != SIG_DFL && old->sa_handler != SIG_IGN) {
        old->sa_handler(sig);
        return;
    }
    /* Preserve the fatal outcome when no recoverable predecessor exists. */
    (void)sigaction(sig, old, NULL);
    (void)raise(sig);
}

static bool cm_ub_signal_recoverable(int sig, siginfo_t *info)
{
    if (info == NULL) {
        return false;
    }
    if (sig == SIGSEGV) {
        return info->si_code == SEGV_MAPERR || info->si_code == SEGV_ACCERR;
    }
    if (sig == SIGBUS) {
        /* UB link/pool loss arrives as SI_KERNEL or BUS_OBJERR.  Alignment
         * (BUS_ADRALN) and machine-check (BUS_MCEERR_*) faults are software or
         * hardware defects and must keep their fatal diagnostics. */
        return info->si_code == SI_KERNEL || info->si_code == BUS_OBJERR;
    }
    return false;
}

static void cm_ub_fault_handler(int sig, siginfo_t *info, void *context)
{
    cm_ub_guard_frame_t *frame = cm_ub_top_frame();

    if (frame == NULL || frame->armed == 0) {
        cm_ub_chain(sig, info, context);
        return;
    }

    uintptr_t addr;

    if (!cm_ub_signal_recoverable(sig, info)) {
        cm_ub_chain(sig, info, context);
        return;
    }
    /*
     * SIGBUS UB-class faults cover UB link/SError failures.  An asynchronous
     * SError is drained by esb and its si_addr is not the guarded access
     * address (often 0 or unrelated), so an address filter would push a real
     * UB fault to blackbox.  While this thread has an armed guard frame the
     * fault can only belong to the guarded UB window: accept it without the
     * range check, like the SCN jump_active path.
     *
     * SIGSEGV is synchronous and si_addr is reliable; a wild/NULL pointer
     * inside a (possibly large) guarded window must keep its diagnostic, so it
     * still has to fall inside the registered range (or be drained by the
     * window-edge barrier).
     */
    if (sig != SIGBUS && !frame->at_barrier) {
        addr = (uintptr_t)info->si_addr;
        if (addr < frame->lo || addr >= frame->hi) {
            cm_ub_chain(sig, info, context);
            return;
        }
    }

    frame->fault_addr = (info != NULL) ? (uintptr_t)info->si_addr : 0;
    frame->fault_code = (info != NULL) ? info->si_code : 0;
    frame->fault_sig = sig;
    frame->armed = 0;
    siglongjmp(frame->jb, 1);
}

/* Set once during startup from _ENABLE_GBP_RC. FALSE makes the whole guard
 * API inert: handlers are not installed, no frame can be armed, and the undo
 * stack never records anything. */
static bool g_cm_ub_fault_enabled;

static inline bool cm_ub_fault_enabled(void)
{
    return __atomic_load_n(&g_cm_ub_fault_enabled, __ATOMIC_ACQUIRE);
}

void cm_ub_fault_init(bool enable_gbp_rc)
{
    struct sigaction sa;
    struct sigaction cur;

    /* Switch-off path: no guard is ever armed for this feature, so leave the
     * master signal handlers exactly as they were. */
    __atomic_store_n(&g_cm_ub_fault_enabled, enable_gbp_rc, __ATOMIC_RELEASE);
    if (!enable_gbp_rc) {
        return;
    }

    (void)memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = cm_ub_fault_handler;
    sa.sa_flags = SA_SIGINFO;
    (void)sigemptyset(&sa.sa_mask);

    if (sigaction(SIGBUS, NULL, &cur) == 0) {
        if (!((cur.sa_flags & SA_SIGINFO) != 0 && cur.sa_sigaction == cm_ub_fault_handler)) {
            g_cm_ub_old_sigbus = cur;
        }
    } else {
        (void)memset(&g_cm_ub_old_sigbus, 0, sizeof(g_cm_ub_old_sigbus));
    }
    (void)sigaction(SIGBUS, &sa, NULL);

    if (sigaction(SIGSEGV, NULL, &cur) == 0) {
        if (!((cur.sa_flags & SA_SIGINFO) != 0 && cur.sa_sigaction == cm_ub_fault_handler)) {
            g_cm_ub_old_sigsegv = cur;
        }
    } else {
        (void)memset(&g_cm_ub_old_sigsegv, 0, sizeof(g_cm_ub_old_sigsegv));
    }
    (void)sigaction(SIGSEGV, &sa, NULL);
}

/* Test-only cap (0 = disabled): makes guard entry fail at a chosen depth so
 * the NULL/retry contract of the slot and fence call sites can be exercised
 * deterministically (harness arm-guard-depth). */
volatile int32_t g_cm_ub_test_guard_cap;

static uint32_t cm_ub_guard_depth_limit(void)
{
    int32_t cap = g_cm_ub_test_guard_cap;
    if (cap > 0 && (uint32_t)cap < CM_UB_GUARD_MAX_DEPTH) {
        return (uint32_t)cap;
    }
    return CM_UB_GUARD_MAX_DEPTH;
}

bool cm_ub_guard_available(void)
{
    if (SECUREC_LIKELY(!cm_ub_fault_enabled())) {
        return false;
    }
    return g_cm_ub_guard.depth < cm_ub_guard_depth_limit();
}

cm_ub_guard_frame_t *cm_ub_guard_enter(uintptr_t lo, uintptr_t hi)
{
    cm_ub_guard_tls_t *tls = &g_cm_ub_guard;
    cm_ub_guard_frame_t *frame;

    if (!cm_ub_guard_available()) {
        return NULL;
    }
    frame = &tls->frame[tls->depth];
    frame->armed = 0;
    frame->at_barrier = 0;
    frame->lo = lo;
    frame->hi = hi;
    frame->fault_addr = 0;
    frame->fault_code = 0;
    frame->fault_sig = 0;
    frame->undo_mark = tls->undo_depth;
    tls->depth++;
    frame->armed = 1;
    return frame;
}

static void cm_ub_undo_apply(const cm_ub_undo_t *undo)
{
    if (undo->type == CM_UB_UNDO_LOCK) {
        /* Same release as cm_spin_unlock(): spinlock_t is a volatile uint32. */
        __atomic_store_n((uint32_t *)(uintptr_t)undo->target, 0, __ATOMIC_SEQ_CST);
    } else if (undo->type == CM_UB_UNDO_REF) {
        /* Linux (non-WIN32) atomic32_t is volatile int32, not long: an 8-byte
         * atomic on a 4-byte-aligned field raises SIGBUS (BUS_ADRALN) on aarch64. */
        (void)__atomic_add_fetch((int32_t *)(uintptr_t)undo->target, undo->delta, __ATOMIC_SEQ_CST);
    }
}

/* Applying an undo entry is itself a memory access: the recorded lock/ref may
 * belong to a buffer ctrl (or session stack) that was released or reused while
 * the entry lingered, and a real UB fabric error makes the atomic fault.  Run
 * it inside a one-entry guard so a stale target is skipped and logged instead
 * of taking down the instance from guard-leave. */
static bool32 cm_ub_undo_apply_guarded(cm_ub_undo_t *undo)
{
    uintptr_t target = (uintptr_t)undo->target;
    /* Both locks and atomic32_t refs are 4-byte aligned on this platform. */
    uint32_t length = (uint32_t)sizeof(uint32_t);
    cm_ub_guard_frame_t *frame;

    if (target == 0 || (target & (length - 1)) != 0) {
        OG_LOG_RUN_ERR("[UB-GUARD] skip misaligned undo type=%u target=%p delta=%d site=%u",
            (uint32)undo->type, undo->target, undo->delta, undo->site);
        return OG_FALSE;
    }
    frame = cm_ub_guard_enter(target, target + length);
    if (frame == NULL) {
        return OG_FALSE;
    }
    if (sigsetjmp(frame->jb, 1) != 0) {
        int32 sig = frame->fault_sig;
        int32 code = frame->fault_code;
        uintptr_t addr = frame->fault_addr;
        cm_ub_guard_leave();
        OG_LOG_RUN_ERR("[UB-GUARD] skip stale undo type=%u target=%p delta=%d site=%u sig=%d code=%d addr=0x%llx",
            (uint32)undo->type, undo->target, undo->delta, undo->site, (int)sig, (int)code,
            (unsigned long long)addr);
        return OG_FALSE;
    }
    cm_ub_undo_apply(undo);
    cm_ub_guard_leave();
    return OG_TRUE;
}

static void cm_ub_undo_unwind_to(uint32_t mark)
{
    cm_ub_guard_tls_t *tls = &g_cm_ub_guard;

    while (tls->undo_depth > mark) {
        cm_ub_undo_t *undo;

        tls->undo_depth--;
        undo = &tls->undo[tls->undo_depth];
        /* Runs after siglongjmp, so logging is safe here; this pinpoints which
         * push site left the entry and whether it belongs to an earlier guard. */
        OG_LOG_RUN_WAR("[UB-GUARD] unwind type=%u target=%p delta=%d site=%u depth=%u mark=%u",
            (uint32)undo->type, undo->target, undo->delta, undo->site, tls->undo_depth + 1, mark);
        (void)cm_ub_undo_apply_guarded(undo);
    }
}

/* An undo entry is only recoverable when some armed guard frame can unwind it.
 * Call sites outside a GBP guard window (self-pool accesses, non-GBP users of
 * the shared lock library) must not grow the stack: there is no fault that
 * would unwind it, and popping it later would be misattributed. */
static bool cm_ub_undo_armed(uint32_t site, const volatile void *target, uint8_t type)
{
    cm_ub_guard_tls_t *tls = &g_cm_ub_guard;

    (void)site;
    (void)target;
    (void)type;
    return tls->depth != 0 && tls->frame[tls->depth - 1].armed != 0;
}

void cm_ub_undo_push_lock(const volatile void *lock, uint32_t site)
{
    cm_ub_guard_tls_t *tls = &g_cm_ub_guard;

    if (SECUREC_LIKELY(!cm_ub_fault_enabled())) {
        return;
    }
    if (tls->undo_depth >= CM_UB_UNDO_MAX) {
        OG_LOG_RUN_ERR("[UB-GUARD] undo stack full pushing lock %p site=%u", lock, site);
        return;
    }
    if (!cm_ub_undo_armed(site, lock, CM_UB_UNDO_LOCK)) {
        return;
    }
    tls->undo[tls->undo_depth].type = CM_UB_UNDO_LOCK;
    tls->undo[tls->undo_depth].target = lock;
    tls->undo[tls->undo_depth].delta = 0;
    tls->undo[tls->undo_depth].site = site;
    tls->undo_depth++;
}

void cm_ub_undo_pop_lock(const volatile void *lock)
{
    cm_ub_guard_tls_t *tls = &g_cm_ub_guard;

    if (SECUREC_LIKELY(!cm_ub_fault_enabled()) || tls->depth == 0) {
        return;
    }
    if (tls->undo_depth == 0 || tls->undo[tls->undo_depth - 1].type != CM_UB_UNDO_LOCK ||
        tls->undo[tls->undo_depth - 1].target != lock) {
        OG_LOG_RUN_ERR("[UB-GUARD] undo pop lock %p out of order (depth %u)", lock, tls->undo_depth);
        return;
    }
    tls->undo_depth--;
}

void cm_ub_undo_push_ref(const volatile void *ref, int32_t delta, uint32_t site)
{
    cm_ub_guard_tls_t *tls = &g_cm_ub_guard;

    if (SECUREC_LIKELY(!cm_ub_fault_enabled())) {
        return;
    }
    if (tls->undo_depth >= CM_UB_UNDO_MAX) {
        OG_LOG_RUN_ERR("[UB-GUARD] undo stack full pushing ref %p site=%u", ref, site);
        return;
    }
    if (!cm_ub_undo_armed(site, ref, CM_UB_UNDO_REF)) {
        return;
    }
    tls->undo[tls->undo_depth].type = CM_UB_UNDO_REF;
    tls->undo[tls->undo_depth].target = ref;
    tls->undo[tls->undo_depth].delta = delta;
    tls->undo[tls->undo_depth].site = site;
    tls->undo_depth++;
}

void cm_ub_undo_pop_ref(const volatile void *ref, int32_t delta)
{
    cm_ub_guard_tls_t *tls = &g_cm_ub_guard;

    if (SECUREC_LIKELY(!cm_ub_fault_enabled()) || tls->depth == 0) {
        return;
    }
    if (tls->undo_depth == 0 || tls->undo[tls->undo_depth - 1].type != CM_UB_UNDO_REF ||
        tls->undo[tls->undo_depth - 1].target != ref || tls->undo[tls->undo_depth - 1].delta != delta) {
        OG_LOG_RUN_ERR("[UB-GUARD] undo pop ref %p/%d out of order (depth %u)", ref, delta, tls->undo_depth);
        return;
    }
    tls->undo_depth--;
}

void cm_ub_guard_leave(void)
{
    cm_ub_guard_tls_t *tls = &g_cm_ub_guard;
    cm_ub_guard_frame_t *frame;

    if (SECUREC_LIKELY(!cm_ub_fault_enabled()) || tls->depth == 0) {
        return;
    }
    frame = &tls->frame[tls->depth - 1];
    /*
     * Window-edge ESB.  The guarded accesses may have raised a deferred SError
     * that the CPU has not delivered yet; dsb nsh retires the stores and esb
     * drains the pending abort at this instruction.  Doing it while the frame
     * is still armed keeps the fault inside the guarded window: the dispatcher
     * can longjmp to the caller instead of the error surfacing after the frame
     * is gone (wrong scope / blackbox).  If the barrier itself faults, the
     * handler leaves the frame on the stack with fault_sig set; the fault path
     * calls cm_ub_guard_leave() again and skips this barrier to finish the
     * unwind and disarm.
     */
    if (frame->armed != 0 && frame->fault_sig == 0) {
        frame->at_barrier = 1;
        CM_UB_ESB_BARRIER();
        frame->at_barrier = 0;
    }
    /* A faulted window aborts whatever lock/ref bookkeeping the guarded code
     * pushed after the window was armed; a normal window must have unwound
     * its entries itself. */
    if (frame->fault_sig != 0 || tls->undo_depth != frame->undo_mark) {
        if (frame->fault_sig == 0) {
            OG_LOG_RUN_ERR("[UB-GUARD] undo stack unbalanced on normal leave: depth %u mark %u",
                tls->undo_depth, frame->undo_mark);
        }
        cm_ub_undo_unwind_to(frame->undo_mark);
    }
    tls->depth--;
    frame->armed = 0;
    /* Preserve the captured fault across cleanup windows: the fault path pops
     * its own frame and then runs guarded helpers (unlock/reload) whose normal
     * leaves must not overwrite the signal/code/address being reported. */
    if (frame->fault_sig != 0) {
        tls->last_sig = frame->fault_sig;
        tls->last_code = frame->fault_code;
        tls->last_addr = frame->fault_addr;
    }
}

int cm_ub_guard_fault_sig(void)
{
    return cm_ub_fault_enabled() ? g_cm_ub_guard.last_sig : 0;
}

int cm_ub_guard_fault_code(void)
{
    return cm_ub_fault_enabled() ? g_cm_ub_guard.last_code : 0;
}

uintptr_t cm_ub_guard_fault_addr(void)
{
    return cm_ub_fault_enabled() ? g_cm_ub_guard.last_addr : 0;
}
