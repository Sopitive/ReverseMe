#pragma once
/* Read-only file mapping only (the tool never writes through a map). */
#include "../rm_win_posix.h"
#define PROT_NONE  0
#define PROT_READ  1
#define PROT_WRITE 2
#define MAP_SHARED  1
#define MAP_PRIVATE 2
#define MAP_FAILED ((void*)-1)
#define MS_SYNC 4
#define mmap(a, l, p, f, fd, o) rmwin_mmap((a), (l), (p), (f), (fd), (long long)(o))
#define munmap(a, l)            rmwin_munmap((a), (l))
static inline int msync(void*, size_t, int) { return 0; }
static inline int madvise(void*, size_t, int) { return 0; }
#define MADV_SEQUENTIAL 2
#define MADV_WILLNEED   3
#define MADV_RANDOM     1
