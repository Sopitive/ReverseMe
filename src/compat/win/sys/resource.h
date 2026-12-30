#pragma once
#include "../rm_win_posix.h"
#define PRIO_PROCESS 0
static inline int setpriority(int, int, int nice_val) { return rmwin_set_priority(nice_val); }
