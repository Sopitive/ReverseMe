// tests/live_target/ptracer_any.c -- LD_PRELOAD helper for the live tests: lets any process of this user ptrace the
// Wine process it is preloaded into (Yama PR_SET_PTRACER_ANY), so tests that attach need not set ptrace_scope=0.
// Wine itself calls prctl(PR_SET_PTRACER, <wineserver pid>) at start-up, which would replace an exception set once,
// so prctl is interposed: every PR_SET_PTRACER becomes PR_SET_PTRACER_ANY (which includes the wineserver).
// (A `syscall` made from the PE side would not do: Wine dispatches those as NT system calls.)
// Build: gcc -shared -fPIC -O1 -o ptracer_any.so ptracer_any.c
#include <stdarg.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif
int prctl(int option, ...) {
    va_list ap; va_start(ap, option);
    unsigned long a2 = va_arg(ap, unsigned long), a3 = va_arg(ap, unsigned long), a4 = va_arg(ap, unsigned long), a5 = va_arg(ap, unsigned long);
    va_end(ap);
    if (option == PR_SET_PTRACER) a2 = (unsigned long)-1;
    return (int)syscall(SYS_prctl, option, a2, a3, a4, a5);
}
__attribute__((constructor)) static void rm_ptracer_any(void) { prctl(PR_SET_PTRACER, (unsigned long)-1, 0, 0, 0); }
