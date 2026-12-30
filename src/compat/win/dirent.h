#pragma once
/* opendir/readdir/closedir over FindFirstFileA (win_posix.cpp). */
#include "rm_win_posix.h"
#ifdef __cplusplus
extern "C" {
#endif
#define DT_UNKNOWN 0
#define DT_DIR     4
#define DT_REG     8
struct dirent { unsigned char d_type; char d_name[1024]; };
typedef struct rmwin_DIR DIR;
DIR*           opendir(const char* path);
struct dirent* readdir(DIR* d);
int            closedir(DIR* d);
#ifdef __cplusplus
}
#endif
