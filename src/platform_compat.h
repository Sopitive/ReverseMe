#ifndef RM_PLATFORM_COMPAT_H
#define RM_PLATFORM_COMPAT_H
/* =============================================================================
 * platform_compat.h — Windows(MSVC) -> Linux(clang++/g++) platform shim.
 *
 * The one place that maps the Windows types, macros, intrinsics and CRT / OS calls
 * the sources use onto POSIX / libstdc++. Include it first.
 *
 * Only primitives with a correct Linux equivalent are here. The PE structs are in
 * winnt_compat.h; live-process code has its own backend per system.
 *
 * Three things to watch:
 *   1. LLP64 vs LP64 — Windows 'long'/'unsigned long' are 32-bit; on Linux
 *      they are 64-bit. Every Windows integer type below is pinned to a
 *      FIXED WIDTH via <cstdint>. DWORD is uint32_t, never 'unsigned long'.
 *   2. wchar_t is 16-bit on Windows, 32-bit on Linux. PE Unicode is UTF-16, so
 *      WCHAR is char16_t here (NOT the 32-bit wchar_t). Any PE UTF-16 literal
 *      compared against file bytes must be a u"..." (char16_t) literal.
 *   3. Struct packing — RM_PACKED carries __attribute__((packed)); the
 *      #pragma pack(push,1)/pop pairs in the sources compile unchanged on
 *      clang/gcc, so they are left as-is.
 * ===========================================================================*/

/* ---- platform marker ---------------------------------------------------- */
/* build.sh also passes -DRM_LINUX; guard so the two definitions never clash.
 * The Windows build (clang-cl, RM_TARGET=windows) compiles these SAME portable
 * sources: it gets POSIX from src/compat/win (force-included rm_win_posix.h)
 * and does NOT define RM_LINUX. Sections marked "(not on _WIN32)" below are
 * skipped there because the MSVC CRT already provides those names. */
#if !defined(RM_LINUX) && !defined(_WIN32)
#define RM_LINUX 1
#endif

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <cctype>

#include <strings.h>   /* strcasecmp / strncasecmp                */
#include <unistd.h>    /* dup/dup2/close/isatty/ftruncate/getpid  */
#include <fcntl.h>     /* open, O_RDONLY                          */
#include <sys/stat.h>  /* fstat                                   */
#include <sys/mman.h>  /* mmap/munmap/msync                       */

#include <thread>      /* Sleep                                   */
#include <chrono>      /* GetTickCount / GetTickCount64           */

/* =============================================================================
 * 1. FIXED-WIDTH WINDOWS INTEGER TYPEDEFS  (landmine #1)
 *    Never map any of these onto 'long'/'unsigned long'.
 * ===========================================================================*/
typedef uint8_t   BYTE;
typedef uint8_t   UCHAR;
typedef uint16_t  WORD;
typedef uint16_t  USHORT;
typedef uint32_t  DWORD;
typedef uint32_t  ULONG;      /* Windows ULONG is 32-bit — the whole point. */
typedef uint32_t  UINT;
typedef int32_t   LONG;       /* Windows LONG is 32-bit. */
typedef int32_t   INT;
typedef int16_t   SHORT;
typedef uint64_t  QWORD;
typedef uint64_t  ULONGLONG;
typedef int64_t   LONGLONG;
typedef uint64_t  DWORD64;
typedef uint64_t  ULONG64;
typedef uint64_t  DWORDLONG;

typedef int       BOOL;       /* Win32 BOOL is a 32-bit int. */
typedef uint8_t   BOOLEAN;

typedef char      CHAR;
/* WCHAR is UTF-16 for PE data — 16-bit, NOT the 32-bit Linux wchar_t. */
typedef char16_t  WCHAR;

/* Pointer-ish types actually referenced by the sources. */
typedef void*        PVOID;
typedef const void*  LPCVOID;
typedef void*        LPVOID;
typedef uint8_t*     PBYTE;
typedef uint8_t*     PUCHAR;
typedef uint32_t*    PDWORD;
typedef size_t       SIZE_T;
typedef ptrdiff_t    SSIZE_T;
typedef uintptr_t    ULONG_PTR;
typedef uintptr_t    DWORD_PTR;
typedef intptr_t     LONG_PTR;
typedef uintptr_t    UINT_PTR;

/* HANDLE / module handles. These let struct members and locals that hold a
 * Windows handle keep compiling; they do NOT make the handle-based Win32 APIs
 * (CreateFile/MapViewOfFile/...) exist: use MappedFile (below). */
typedef void*     HANDLE;
typedef void*     HMODULE;
typedef void*     HINSTANCE;

#ifndef INVALID_HANDLE_VALUE
#define INVALID_HANDLE_VALUE ((HANDLE)(LONG_PTR)-1)
#endif

/* _s CRT return type. */
typedef int errno_t;

/* Boolean constants. TRUE/FALSE only appear in Windows-only (drop-guarded)
 * code today, but defining them keeps those blocks compilable while guarded. */
#ifndef TRUE
#define TRUE  1
#endif
#ifndef FALSE
#define FALSE 0
#endif

/* MAX_PATH — used for fixed path buffers. POSIX PATH_MAX is 4096; keep the
 * generous Windows value so existing buffer sizes stay valid. */
#ifndef MAX_PATH
#define MAX_PATH 260
#endif

/* =============================================================================
 * 2. COMPILER KEYWORD / INTRINSIC MACROS
 * ===========================================================================*/
/* __forceinline -> always_inline. (Not currently used in real code; defensive
 * and required by the deliverable.) */
#ifndef __forceinline
#define __forceinline inline __attribute__((always_inline))
#endif

/* __declspec(X) -> nothing. No real __declspec(align(...)) survives in the
 * ported set; alignment/packing goes through RM_PACKED. */
#ifndef __declspec
#define __declspec(x)
#endif

/* Packing/alignment attribute for the few 1-byte-packed cache/PE structs that
 * are written with attributes rather than #pragma pack. */
#define RM_PACKED __attribute__((packed))

/* __debugbreak() -> trap. */
#ifndef __debugbreak
#define __debugbreak() __builtin_trap()
#endif

/* _byteswap_* -> compiler builtins (defensive; do not rely on MSVC names). */
#ifndef _byteswap_ushort
#define _byteswap_ushort(x) __builtin_bswap16(x)
#endif
#ifndef _byteswap_ulong
#define _byteswap_ulong(x)  __builtin_bswap32(x)
#endif
#ifndef _byteswap_uint64
#define _byteswap_uint64(x) __builtin_bswap64(x)
#endif

/* =============================================================================
 * 3. STRUCTURED EXCEPTION HANDLING (__try / __except / __finally)
 *
 * There is no SEH on Linux. Every __try in the shared sources is a crash guard whose
 * filter is EXCEPTION_EXECUTE_HANDLER, so it is lowered to plain code:
 *
 *     __try { BODY } __except(FILTER) { HANDLER }  ->  if (true) { BODY } else { HANDLER }
 *     __try { BODY } __finally { CLEANUP }         ->  if (true) { BODY } CLEANUP
 *
 * A hardware fault in BODY therefore ends the process here instead of reaching HANDLER.
 * GetExceptionCode/GetExceptionInformation are stubs so stray references compile.
 * ===========================================================================*/
#ifndef __try
#define __try        if (true)
#endif
#ifndef __except
#define __except(x)  else
#endif
#ifndef __finally
#define __finally    /* nothing: the following block runs unconditionally */
#endif

#ifndef EXCEPTION_EXECUTE_HANDLER
#define EXCEPTION_EXECUTE_HANDLER    1
#define EXCEPTION_CONTINUE_SEARCH    0
#define EXCEPTION_CONTINUE_EXECUTION (-1)
#endif

static inline unsigned long GetExceptionCode(void) { return 0; }
static inline void*         GetExceptionInformation(void) { return nullptr; }

#ifdef _WIN32
#define sscanf_s sscanf   /* MSVC sscanf_s wants buffer sizes the callers never pass */
#else /* sections 4-6 (not on _WIN32: the MSVC CRT has all of these) */
/* =============================================================================
 * 4. SAFE-CRT (_s) SHIMS  — return errno_t (0 == success), matching the MS ABI
 *    so callers that check `!= 0` behave identically.
 * ===========================================================================*/
static inline errno_t fopen_s(FILE** f, const char* name, const char* mode) {
    if (!f) return 22 /*EINVAL*/;
    *f = std::fopen(name, mode);
    return *f ? 0 : (errno ? errno : -1);
}

static inline errno_t freopen_s(FILE** f, const char* name, const char* mode, FILE* stream) {
    if (!f) return 22 /*EINVAL*/;
    *f = std::freopen(name, mode, stream);
    return *f ? 0 : (errno ? errno : -1);
}

/* sprintf_s(buf, size, fmt, ...) — bounded, always NUL-terminates. Returns 0
 * on success, -1 on truncation/error (MS returns -1 on failure). */
static inline int sprintf_s(char* buf, size_t size, const char* fmt, ...) {
    if (!buf || size == 0) return -1;
    va_list ap; va_start(ap, fmt);
    int n = std::vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return (n < 0 || (size_t)n >= size) ? -1 : n;
}

/* vsprintf_s counterpart. */
static inline int vsprintf_s(char* buf, size_t size, const char* fmt, va_list ap) {
    if (!buf || size == 0) return -1;
    int n = std::vsnprintf(buf, size, fmt, ap);
    return (n < 0 || (size_t)n >= size) ? -1 : n;
}

/* sscanf_s on Linux has no runtime buffer-size args, so drop straight through
 * to sscanf. (Only meaningful for %s/%c width — none of the ported call sites
 * pass size args; this is provided defensively per the deliverable.) */
#define sscanf_s sscanf   /* (both platforms: callers pass no buffer sizes) */

static inline errno_t strcpy_s(char* dst, size_t size, const char* src) {
    if (!dst || !src || size == 0) return 22 /*EINVAL*/;
    size_t n = std::strlen(src);
    if (n + 1 > size) { dst[0] = '\0'; return 34 /*ERANGE*/; }
    std::memcpy(dst, src, n + 1);
    return 0;
}

static inline errno_t strncpy_s(char* dst, size_t size, const char* src, size_t count) {
    if (!dst || size == 0) return 22 /*EINVAL*/;
    if (!src) { dst[0] = '\0'; return count == 0 ? 0 : 22; }
    size_t n = std::strlen(src);
    if (count != (size_t)-1 /*_TRUNCATE*/ && n > count) n = count;
    if (n + 1 > size) { dst[0] = '\0'; return 34 /*ERANGE*/; }
    std::memcpy(dst, src, n);
    dst[n] = '\0';
    return 0;
}

static inline errno_t memcpy_s(void* dst, size_t dstSize, const void* src, size_t count) {
    if (count == 0) return 0;
    if (!dst) return 22 /*EINVAL*/;
    if (!src || dstSize < count) {
        if (dst && dstSize) std::memset(dst, 0, dstSize);
        return 22;
    }
    std::memcpy(dst, src, count);
    return 0;
}

static inline errno_t memmove_s(void* dst, size_t dstSize, const void* src, size_t count) {
    if (count == 0) return 0;
    if (!dst || !src) return 22 /*EINVAL*/;
    if (dstSize < count) return 34 /*ERANGE*/;
    std::memmove(dst, src, count);
    return 0;
}

/* _chsize_s(fd, size) -> ftruncate. Used by the script verb's stdout capture.
 * Returns 0 on success to match the _s ABI. */
static inline errno_t _chsize_s(int fd, long long size) {
    return ftruncate(fd, (off_t)size) == 0 ? 0 : (errno ? errno : -1);
}

/* gmtime_s(struct tm* out, const time_t* t) — MS argument order & return
 * (0 == success). POSIX gmtime_r has the arguments reversed and returns a
 * pointer, so this adapter is required for correctness. */
static inline errno_t gmtime_s(struct tm* out, const time_t* t) {
    if (!out || !t) return 22 /*EINVAL*/;
    return gmtime_r(t, out) ? 0 : (errno ? errno : -1);
}

/* =============================================================================
 * 5. STRING / CASE-INSENSITIVE COMPARE + PARSE
 * ===========================================================================*/
#ifndef _stricmp
#define _stricmp  strcasecmp
#endif
#ifndef _strnicmp
#define _strnicmp strncasecmp
#endif

/* _strtoui64(str, endptr, base) -> strtoull (unsigned 64-bit is uint64 on both
 * LP64 and LLP64, so strtoull is the correct width here). */
#ifndef _strtoui64
#define _strtoui64(s, e, b) strtoull((s), (e), (b))
#endif

/* =============================================================================
 * 6. LOW-LEVEL FILE-DESCRIPTOR CRT (used by the script verb's fd-level
 *    stdout/stderr capture — all clean POSIX equivalents, no wchar involved).
 * ===========================================================================*/
#ifndef _fileno
/* stdout / stderr may be TermSafe.h streams, which have no descriptor of their own */
#define _fileno(f) ((f) == stdout ? 1 : (f) == stderr ? 2 : fileno(f))
#endif
#ifndef _dup
#define _dup    dup
#endif
#ifndef _dup2
#define _dup2   dup2
#endif
#ifndef _close
#define _close  close
#endif
#ifndef _isatty
#define _isatty isatty
#endif

#endif /* !_WIN32 (sections 4-6) */

/* =============================================================================
 * 7. THREADING / TIME
 * ===========================================================================*/
static inline void Sleep(unsigned long ms) {
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

/* GetTickCount64 -> milliseconds on a monotonic clock. GetTickCount is the
 * 32-bit-wrapping variant; keep it consistent by truncating the same source. */
static inline unsigned long long GetTickCount64(void) {
    return (unsigned long long)std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}
static inline unsigned long GetTickCount(void) {
    return (unsigned long)(GetTickCount64() & 0xFFFFFFFFull);
}

/* GetCurrentProcessId -> getpid. Used for per-process temp-file / cache names. */
static inline DWORD GetCurrentProcessId(void) {
    return (DWORD)getpid();
}

/* =============================================================================
 * 8. mmap-BASED RAII FILE MAPPING  (replaces CreateFileMapping+MapViewOfFile)
 *
 *    RM::MappedFile mf;
 *    if (mf.open(path)) { const uint8_t* p = mf.data; size_t n = mf.size; ... }
 *
 * Read-only, whole-file, private mapping (the tool never writes through the
 * map).
 * ===========================================================================*/
namespace RM {

class MappedFile {
public:
    const uint8_t* data = nullptr;
    size_t         size = 0;

    MappedFile() = default;
    ~MappedFile() { close(); }

    /* non-copyable, movable */
    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;
    MappedFile(MappedFile&& o) noexcept { steal(o); }
    MappedFile& operator=(MappedFile&& o) noexcept {
        if (this != &o) { close(); steal(o); }
        return *this;
    }

    bool valid() const { return data != nullptr; }

    bool open(const char* path) {
        close();
        int fd = ::open(path, O_RDONLY);
        if (fd < 0) return false;

        struct stat st{};
        if (::fstat(fd, &st) != 0 || st.st_size <= 0) { ::close(fd); return false; }

        size_t len = (size_t)st.st_size;
        void* p = ::mmap(nullptr, len, PROT_READ, MAP_PRIVATE, fd, 0);
        ::close(fd);                 /* the mapping keeps its own reference */
        if (p == MAP_FAILED) return false;

        map_  = p;
        mlen_ = len;
        data  = (const uint8_t*)p;
        size  = len;
        return true;
    }

    void close() {
        if (map_) {
            ::munmap(map_, mlen_);   /* read-only map: no msync needed */
            map_  = nullptr;
            mlen_ = 0;
        }
        data = nullptr;
        size = 0;
    }

private:
    void steal(MappedFile& o) {
        map_  = o.map_;  mlen_ = o.mlen_;  data = o.data;  size = o.size;
        o.map_ = nullptr; o.mlen_ = 0; o.data = nullptr; o.size = 0;
    }
    void*  map_  = nullptr;
    size_t mlen_ = 0;
};

} /* namespace RM */

#endif /* RM_PLATFORM_COMPAT_H */
