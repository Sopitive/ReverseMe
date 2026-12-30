#pragma once
/* fnmatch: '*' and '?' only (the one caller matches "*.proj"). */
#include "rm_win_posix.h"
#define FNM_NOMATCH 1
static inline int rmwin_fnmatch_ci(const char* p, const char* s) {
    if (!*p) return *s ? FNM_NOMATCH : 0;
    if (*p == '*') { for (;; ++s) { if (rmwin_fnmatch_ci(p + 1, s) == 0) return 0; if (!*s) return FNM_NOMATCH; } }
    if (!*s) return FNM_NOMATCH;
    if (*p == '?' || *p == *s) return rmwin_fnmatch_ci(p + 1, s + 1);
    return FNM_NOMATCH;
}
static inline int fnmatch(const char* pat, const char* str, int) { return rmwin_fnmatch_ci(pat, str); }
