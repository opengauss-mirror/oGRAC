/*
 * UB access fault capture for GBP page fallback.
 *
 * A process-wide SIGBUS/SIGSEGV dispatcher routes a fault to the current
 * thread's armed UB leaf window and longjmps back to it.  Faults outside an
 * armed window (or outside the registered UB address range) are handed to the
 * previously installed handler (the blackbox fatal dump), so unrelated
 * crashes keep their diagnostics.
 *
 * The guarded region must contain only the raw UB access and, at most, the
 * reviewed lock/page operation it belongs to.  setjmp/longjmp cannot restore
 * local locks or ref counts, so callers must treat the guarded result as
 * "shared state unknown" and let the close/abandon protocol resolve the page.
 */
#ifndef CM_UB_FAULT_H
#define CM_UB_FAULT_H

#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CM_UB_GUARD_MAX_DEPTH 8

/* Window-edge barrier: dsb nsh retires the guarded stores, then esb drains a
 * deferred async abort at a known instruction while the guard frame is still
 * armed.  Without it an SError raised by a UB link failure can surface after
 * cm_ub_guard_leave() (frame gone): the dispatcher then has no window to jump
 * to and the fault escalates instead of being recovered. */
#if defined(__aarch64__) && defined(ENABLE_ARM64_ESB)
#define CM_UB_ESB_BARRIER()                              \
    do {                                                 \
        __asm__ __volatile__("dsb nsh" ::: "memory");    \
        __asm__ __volatile__("esb" ::: "memory");        \
    } while (0)
#else
#define CM_UB_ESB_BARRIER() __sync_synchronize()
#endif
/* Undo stack for lock/ref bookkeeping performed inside a guarded window.
 * The fault path unwinds these entries before continuing, so a SIGBUS that
 * arrives while a spinlock or a local UB-lock ref is held does not leak
 * either one. */
#define CM_UB_UNDO_MAX 32
/* Page range helper for guarded objects whose type is not visible at the
 * call site (e.g. the UB lock word). */
#define CM_UB_PAGE_LO(ptr) ((uintptr_t)(ptr) & ~(uintptr_t)0xFFF)
#define CM_UB_PAGE_HI(ptr) (CM_UB_PAGE_LO(ptr) + (uintptr_t)0x1000)
/* A guarded object may start near the end of a page and continue into the next
 * one (e.g. a remote_page_info_t at offset 0xff8 whose ckpt word is at +0x30).
 * Page-of-start alone leaves that suffix outside the range and turns the fault
 * into an unhandled SIGSEGV; cover the page of the object's last byte. */
#define CM_UB_OBJ_LO(ptr) CM_UB_PAGE_LO(ptr)
#define CM_UB_OBJ_HI(ptr, size) (CM_UB_PAGE_HI((uintptr_t)(ptr) + (uintptr_t)(size) - 1))

typedef enum st_cm_ub_undo_type {
    CM_UB_UNDO_LOCK = 1, /* target is a spinlock_t held by this thread */
    CM_UB_UNDO_REF = 2   /* target is an atomic32_t ref; unwind adds delta */
} cm_ub_undo_type_t;

typedef struct st_cm_ub_undo {
    uint8_t type;
    const volatile void *target;
    int32_t delta;
    uint32_t site; /* line of the push site (diagnostics only) */
} cm_ub_undo_t;

typedef struct st_cm_ub_guard_frame {
    sigjmp_buf jb;
    volatile sig_atomic_t armed;
    volatile sig_atomic_t at_barrier; /* executing dsb nsh; esb: an async abort
                                       * drained here belongs to this window
                                       * even though si_addr may be unrelated */
    volatile uintptr_t lo;
    volatile uintptr_t hi;
    volatile uintptr_t fault_addr;
    volatile int fault_code;
    volatile int fault_sig;
    uint32_t undo_mark;               /* undo depth when the window was armed */
} cm_ub_guard_frame_t;

typedef struct st_cm_ub_guard_tls {
    uint32_t depth;
    int last_sig;
    int last_code;
    uintptr_t last_addr;
    uint32_t undo_depth;
    cm_ub_undo_t undo[CM_UB_UNDO_MAX];
    cm_ub_guard_frame_t frame[CM_UB_GUARD_MAX_DEPTH];
} cm_ub_guard_tls_t;

extern __thread cm_ub_guard_tls_t g_cm_ub_guard;

/* Test-only: cap the guard depth for fail-safe testing (0 = disabled).  A
 * positive cap below CM_UB_GUARD_MAX_DEPTH makes cm_ub_guard_available() and
 * cm_ub_guard_enter() fail at that nesting depth, so callers exercise their
 * NULL/retry contract (harness arm-guard-depth). */
extern volatile int32_t g_cm_ub_test_guard_cap;

/* Install the dispatcher in front of the current SIGBUS/SIGSEGV handlers.
 * Idempotent; call again after the blackbox handler is (re)registered.
 * enable_gbp_rc=FALSE keeps the master handlers untouched. */
void cm_ub_fault_init(bool enable_gbp_rc);

/* Push and arm a guard frame.  Returns NULL when nesting is too deep.
 *
 * Stage 1 contract: NULL means "no guarded UB access is possible here".  New
 * slot/fence code must treat it as a retry/fail condition instead of touching
 * the shared slot unguarded (see cm_ub_guard_available()).  Legacy call sites
 * still perform the access unguarded on NULL; they are being migrated. */
cm_ub_guard_frame_t *cm_ub_guard_enter(uintptr_t lo, uintptr_t hi);
/* True when another guard frame can be pushed on this thread. */
bool cm_ub_guard_available(void);
void cm_ub_guard_leave(void);


/* Undo-stack bookkeeping for the lock library.  Push immediately after
 * acquiring a local spinlock / changing a local ref and pop on the normal
 * path; if a SIGBUS aborts the current guard window, cm_ub_guard_leave()
 * applies whatever is still above the frame's undo_mark in LIFO order.
 *
 * Invariant: between popping an entry and releasing its lock/ref no shared
 * memory may be accessed; otherwise a fault in that gap would leave the
 * stack and the real state disagreeing. */
void cm_ub_undo_push_lock(const volatile void *lock, uint32_t site);
void cm_ub_undo_pop_lock(const volatile void *lock);
void cm_ub_undo_push_ref(const volatile void *ref, int32_t delta, uint32_t site);
void cm_ub_undo_pop_ref(const volatile void *ref, int32_t delta);

/* GCC cleanup helper: declare
 *   cm_ub_guard_frame_t *g __attribute__((cleanup(cm_ub_guard_cleanup))) = ...;
 * so every normal return pops the guard; the fault path must call
 * cm_ub_guard_leave() itself and set the variable to NULL.
 * Inline so an unarmed (NULL) guard on a switch-off path costs one branch,
 * not a cross-TU call.  The scope-exit call is emitted on every path. */
static inline void cm_ub_guard_cleanup(cm_ub_guard_frame_t **frame)
{
    if (frame != NULL && *frame != NULL) {
        cm_ub_guard_leave();
        *frame = NULL;
    }
}

/* Last captured fault, valid after cm_ub_guard_leave() returned from a
 * nonzero sigsetjmp branch. */
int cm_ub_guard_fault_sig(void);
int cm_ub_guard_fault_code(void);
uintptr_t cm_ub_guard_fault_addr(void);

#ifdef __cplusplus
}
#endif

#endif /* CM_UB_FAULT_H */
