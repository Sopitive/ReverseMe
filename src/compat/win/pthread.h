#pragma once
/* The one pthread use (dc::OnBigStack: a thread with a 1 GiB stack). */
#include "rm_win_posix.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct { size_t stacksize; } pthread_attr_t;
typedef void* pthread_t;
int pthread_attr_init(pthread_attr_t* a);
int pthread_attr_destroy(pthread_attr_t* a);
int pthread_attr_setstacksize(pthread_attr_t* a, size_t n);
int pthread_create(pthread_t* t, const pthread_attr_t* a, void* (*fn)(void*), void* arg);
int pthread_join(pthread_t t, void** ret);
#ifdef __cplusplus
}
#endif
