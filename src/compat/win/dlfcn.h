#pragma once
/* dlopen/dlsym over LoadLibraryA/GetProcAddress (win_posix.cpp). */
#include "rm_win_posix.h"
#define RTLD_LAZY   1
#define RTLD_NOW    2
#define RTLD_LOCAL  0
#define RTLD_GLOBAL 0x100
#define dlopen  rmwin_dlopen
#define dlsym   rmwin_dlsym
#define dlclose rmwin_dlclose
#define dlerror rmwin_dlerror
