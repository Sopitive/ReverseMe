/* =============================================================================
 * rm_win_posix.h -- the POSIX surface the portable ReverseMe sources use,
 * supplied on Windows (clang-cl + MSVC STL/UCRT). Force-included into every
 * Windows TU by build.sh (RM_TARGET=windows); never seen by the Linux build.
 *
 * Rules:
 *  - NO <windows.h> here: platform_compat.h/winnt_compat.h define DWORD, WCHAR,
 *    IMAGE_* etc. themselves and would clash. Anything that needs Win32 is
 *    implemented in win_posix.cpp behind a neutral rmwin_* signature.
 *  - LP64 parity: Linux 'long' is 64-bit, Windows 'long' is 32-bit. The
 *    strto(u)l/atol family is redirected to the 64-bit variants so an address
 *    parsed with strtoul behaves exactly as on Linux.
 *  - Files are binary: O_RDONLY & co. carry _O_BINARY, and main() switches the
 *    default fmode + stdio to binary, so output bytes match the Linux build.
 * ===========================================================================*/
#ifndef RM_WIN_POSIX_H
#define RM_WIN_POSIX_H
#ifdef _WIN32

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS 1
#endif
#ifndef _CRT_NONSTDC_NO_DEPRECATE
#define _CRT_NONSTDC_NO_DEPRECATE 1
#endif
#ifndef NOMINMAX
#define NOMINMAX 1
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <io.h>
#include <direct.h>
#include <process.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <malloc.h>
#ifdef __cplusplus
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cwchar>
#include <string>
#include <filesystem>   /* before the rename() macro below: it declares filesystem::rename */
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef intptr_t ssize_t;
typedef int pid_t;
typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef unsigned short mode_t_rm;
#define mode_t mode_t_rm
typedef unsigned int useconds_t;
typedef int socklen_t;

/* ---- neutral helpers implemented in win_posix.cpp ---------------------- */
int         rmwin_readlink(const char* path, char* buf, size_t n);
int         rmwin_usleep(unsigned long long us);
int         rmwin_setenv(const char* k, const char* v, int overwrite);
int         rmwin_unsetenv(const char* k);
char*       rmwin_mkdtemp(char* tmpl);
int         rmwin_mkstemp(char* tmpl);
char*       rmwin_realpath(const char* p, char* resolved);
long        rmwin_nprocs(void);
const char* rmwin_strsignal(int sig);
void*       rmwin_mmap(void* addr, size_t len, int prot, int flags, int fd, long long off);
int         rmwin_munmap(void* addr, size_t len);
void*       rmwin_dlopen(const char* name, int flags);
void*       rmwin_dlsym(void* h, const char* sym);
int         rmwin_dlclose(void* h);
const char* rmwin_dlerror(void);
int         rmwin_set_priority(int nice_val);
void        rmwin_init_stdio(void);
void        rmwin_install_crash_handler(void (*fn)(unsigned code, const char* what));
const char* rmwin_tmpdir(void);
int         rmwin_rename(const char* from, const char* to);   /* POSIX rename: REPLACES an existing target */
int         rmwin_kill(int pid, int sig);                      /* POSIX kill shim: SIGKILL/SIGTERM -> TerminateProcess */

struct rmwin_rusage_tv { long long tv_sec; long long tv_usec; };
struct rusage { struct rmwin_rusage_tv ru_utime, ru_stime; long long ru_maxrss; };
#define RUSAGE_SELF 0
#define RUSAGE_CHILDREN (-1)   /* reported as zero: workers are separate processes */
int rmwin_getrusage(int who, struct rusage* ru);
#define getrusage rmwin_getrusage

#ifdef __cplusplus
}
#endif

/* ---- LP64 parity: 64-bit 'long' parsing --------------------------------- */
#define strtoul  strtoull
#define strtol   strtoll
#define atol     atoll

/* ---- rename: the sources write tmp + rename() over the old file (atomic replace).
 * The CRT's rename() refuses an existing target, so route it to MoveFileExW(REPLACE). */
#define rename(a, b) rmwin_rename((a), (b))
#ifdef __cplusplus
namespace std { using ::rmwin_rename; }   /* keeps `std::rename(a, b)` call sites compiling */
#endif

/* ---- files: always binary ----------------------------------------------- */
#undef O_RDONLY
#undef O_WRONLY
#undef O_RDWR
#define O_RDONLY (_O_RDONLY | _O_BINARY)
#define O_WRONLY (_O_WRONLY | _O_BINARY)
#define O_RDWR   (_O_RDWR | _O_BINARY)
#ifndef O_CLOEXEC
#define O_CLOEXEC _O_NOINHERIT
#endif
#ifndef O_NONBLOCK
#define O_NONBLOCK 0
#endif

/* 64-bit stat everywhere (the default MSVC 'stat' has a 32-bit st_size). */
#define stat  _stat64
#define fstat _fstat64
#ifndef S_ISDIR
#define S_ISDIR(m) (((m) & _S_IFMT) == _S_IFDIR)
#endif
#ifndef S_ISREG
#define S_ISREG(m) (((m) & _S_IFMT) == _S_IFREG)
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* ---- unistd-ish ---------------------------------------------------------- */
#ifndef F_OK
#define F_OK 0
#define W_OK 2
#define R_OK 4
#define X_OK 0   /* _access has no execute bit; X_OK would raise an invalid-parameter fault */
#endif
#define _SC_NPROCESSORS_ONLN 84
static inline long sysconf(int name) { return name == _SC_NPROCESSORS_ONLN ? rmwin_nprocs() : -1; }
#define readlink(p, b, n) rmwin_readlink((p), (b), (n))
#define usleep(us)        rmwin_usleep((unsigned long long)(us))
static inline unsigned int sleep(unsigned int s) { rmwin_usleep((unsigned long long)s * 1000000ull); return 0; }
#define setenv   rmwin_setenv
#define unsetenv rmwin_unsetenv
#define mkdtemp  rmwin_mkdtemp
#define mkstemp  rmwin_mkstemp
#define realpath rmwin_realpath
#define strsignal rmwin_strsignal
#define strcasecmp  _stricmp
#define strncasecmp _strnicmp
static inline uid_t getuid(void)  { return 0; }
static inline uid_t geteuid(void) { return 0; }
static inline int ftruncate(int fd, long long n) { return _chsize_s(fd, n) == 0 ? 0 : -1; }
static inline int fsync(int fd) { return _commit(fd); }
static inline ssize_t pwrite(int fd, const void* b, size_t n, long long off) {
    if (_lseeki64(fd, off, SEEK_SET) < 0) return -1; return (ssize_t)_write(fd, b, (unsigned)n); }
static inline ssize_t pread(int fd, void* b, size_t n, long long off) {
    if (_lseeki64(fd, off, SEEK_SET) < 0) return -1; return (ssize_t)_read(fd, b, (unsigned)n); }
static inline struct tm* gmtime_r(const time_t* t, struct tm* out) { return gmtime_s(out, t) == 0 ? out : NULL; }
static inline struct tm* localtime_r(const time_t* t, struct tm* out) { return localtime_s(out, t) == 0 ? out : NULL; }
static inline char* strndup(const char* s, size_t n) {
    size_t l = strnlen(s, n); char* r = (char*)malloc(l + 1); if (r) { memcpy(r, s, l); r[l] = 0; } return r; }
static inline void* memmem(const void* h, size_t hl, const void* n, size_t nl) {
    const unsigned char* a = (const unsigned char*)h; if (nl == 0) return (void*)h; if (hl < nl) return NULL;
    for (size_t i = 0; i + nl <= hl; ++i) if (a[i] == *(const unsigned char*)n && memcmp(a + i, n, nl) == 0) return (void*)(a + i);
    return NULL; }

#ifdef __cplusplus
/* POSIX mkdir(path, mode); MSVC only has mkdir(path). */
static inline int mkdir(const char* p, int) { return _mkdir(p); }
#endif

/* ---- signals the sources name (only meaningful on Linux) ---------------- */
#ifndef SIGBUS
#define SIGBUS  10
#endif
#ifndef SIGKILL
#define SIGKILL 9
#endif
#ifndef SIGPIPE
#define SIGPIPE 13
#endif
#ifndef SIGTRAP
#define SIGTRAP 5
#endif

#endif /* _WIN32 */
#endif /* RM_WIN_POSIX_H */
