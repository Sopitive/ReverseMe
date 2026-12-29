#pragma once
// ---------------------------------------------------------------------------
// StoreAnchor.h — ONE place that decides where the `.reverseme/` store lives.
//
// WHY: StoreRoot() (annotations) and CacheRoot() (analysis index) both used a
// bare CWD-relative ".reverseme\..." path. Run the tool from a different
// directory and it silently forked a SEPARATE, empty store — a `tag` written
// from x64/Release became invisible to a `digest --where name:~` run from the
// repo root, and vice-versa. The symptom is a zero result that reads as
// "absent" when it only ever meant "looking in the wrong folder".
//
// Anchor rule (stable, and a no-op for the normal `run from x64/Release` case):
//   1. an explicit per-store env override (REVERSEME_ANNOT_DIR / _CACHE_DIR)
//      still wins — resolved by the caller, before this is consulted;
//   2. REVERSEME_ROOT names the directory that CONTAINS `.reverseme`;
//   3. else, if the CURRENT directory already holds a `.reverseme`, use it
//      (preserves any existing per-directory store — no silent migration);
//   4. else anchor beside the EXE. The exe lives in x64/Release, which is where
//      the store already is, so this makes the location independent of CWD.
//
// The resolved ABSOLUTE store path is printed to stderr once per process, so a
// wrong CWD is loud instead of silent. stderr (not stdout) keeps --json clean.
// ---------------------------------------------------------------------------
#include <string>
#include <cstdio>

#include "rm_config.h"
#if defined(RM_LINUX) || defined(_WIN32)   // Windows: same code over compat/win POSIX
// Linux port: /proc/self/exe + getenv + stat/realpath replace the Win32 path
// helpers. Path separators become '/'. The anchor rules are unchanged.
#include "platform_compat.h"
#include <unistd.h>       // readlink
#include <sys/stat.h>     // stat
#include <climits>        // PATH_MAX
#include <cstdlib>        // getenv, realpath
#else
#include <windows.h>
#endif

namespace rmstore {

#if defined(RM_LINUX) || defined(_WIN32)   // Windows: same code over compat/win POSIX

inline std::string ExeDir() {
    char buf[PATH_MAX] = {};
    ssize_t n = ::readlink("/proc/self/exe", buf, sizeof buf - 1);
    if (n <= 0) return std::string(".");
    std::string p(buf, (size_t)n);
    size_t s = p.find_last_of("/\\");
    return (s == std::string::npos) ? std::string(".") : p.substr(0, s);
}

inline bool IsDir(const std::string& p) {
    struct stat st{};
    return ::stat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

// Directory that CONTAINS the `.reverseme` store (NOT including `.reverseme`).
//
// Linux rule 4 differs from Windows: the binary lives in <repo>/build, and the
// real store (annotations = every function NAME the tool knows) lives in
// <repo>/.reverseme. Anchoring beside the exe made every run from a foreign CWD
// read an empty build/.reverseme — `func`/`digest` then showed no names at all.
// So walk UP from the exe dir and take the first ancestor whose store holds
// annotations (a git worktree under <repo>/.claude/worktrees/… thereby shares
// the main checkout's names); failing that, the first ancestor with any store.
// Why AnchorDir() chose what it chose -- printed next to the store path.
inline std::string& AnchorWhy() { static std::string w; return w; }

inline std::string AnchorDir() {
    if (const char* env = ::getenv("REVERSEME_ROOT"); env && *env) { AnchorWhy() = "REVERSEME_ROOT"; return env; }
    if (IsDir(".reverseme/annotations")) { AnchorWhy() = "store in the current directory"; return "."; }
    std::string firstStore;
    for (std::string d = ExeDir(); !d.empty(); ) {
        if (IsDir(d + "/.reverseme/annotations")) { AnchorWhy() = "nearest store with annotations above the exe"; return d; }
        if (firstStore.empty() && IsDir(d + "/.reverseme")) firstStore = d;
        size_t s = d.find_last_of('/');
        if (s == std::string::npos || s == 0) break;
        d = d.substr(0, s);
    }
    if (IsDir(".reverseme")) { AnchorWhy() = "store in the current directory (no annotations yet)"; return "."; }
    AnchorWhy() = firstStore.empty() ? "beside the exe (no store found -- set REVERSEME_ROOT)" : "nearest store above the exe (no annotations yet)";
    return firstStore.empty() ? ExeDir() : firstStore;
}

// Full path of a `.reverseme` sub-store, e.g. leaf = "annotations" or "cache".
inline std::string SubDir(const char* leaf) {
    std::string a = AnchorDir();
    std::string rel = std::string(".reverseme/") + leaf;
    return (a == ".") ? rel : (a + "/" + rel);
}

// Make a wrong CWD visible: print the resolved absolute store root once, with
// the rule that picked it (`why` overrides, e.g. "REVERSEME_ANNOT_DIR").
inline void AnnounceOnce(const std::string& resolved, const char* why = nullptr) {
    static bool done = false;
    if (done) return;
    done = true;
    char full[PATH_MAX] = {};
    const char* r = ::realpath(resolved.c_str(), full);
    std::string abs = r ? std::string(full) : resolved;
    fprintf(stderr, "[ReverseMe] store: %s%s%s%s\n", abs.c_str(), why ? "  (" : (AnchorWhy().empty() ? "" : "  ("),
            why ? why : AnchorWhy().c_str(), (why || !AnchorWhy().empty()) ? ")" : "");
}

#else  // ---- original Windows implementation ----

inline std::string ExeDir() {
    char buf[MAX_PATH * 2] = {};
    DWORD n = GetModuleFileNameA(nullptr, buf, (DWORD)sizeof buf);
    std::string p(buf, n ? n : 0);
    size_t s = p.find_last_of("\\/");
    return (s == std::string::npos) ? std::string(".") : p.substr(0, s);
}

// Directory that CONTAINS the `.reverseme` store (NOT including `.reverseme`).
inline std::string AnchorDir() {
    char env[MAX_PATH * 2] = {};
    DWORD n = GetEnvironmentVariableA("REVERSEME_ROOT", env, (DWORD)sizeof env);
    if (n > 0 && n < sizeof env) return env;
    DWORD at = GetFileAttributesA(".reverseme");
    if (at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_DIRECTORY))
        return ".";                       // an existing CWD store keeps winning
    return ExeDir();
}

// Full path of a `.reverseme` sub-store, e.g. leaf = "annotations" or "cache".
inline std::string SubDir(const char* leaf) {
    std::string a = AnchorDir();
    std::string rel = std::string(".reverseme\\") + leaf;
    return (a == ".") ? rel : (a + "\\" + rel);
}

// Make a wrong CWD visible: print the resolved absolute store root once.
inline void AnnounceOnce(const std::string& resolved, const char* why = nullptr) {
    static bool done = false;
    if (done) return;
    done = true;
    char full[MAX_PATH * 2] = {};
    DWORD n = GetFullPathNameA(resolved.c_str(), (DWORD)sizeof full, full, nullptr);
    std::string abs = (n > 0 && n < sizeof full) ? std::string(full) : resolved;
    fprintf(stderr, "[ReverseMe] store: %s%s%s%s\n", abs.c_str(), why ? "  (" : "", why ? why : "", why ? ")" : "");
}

#endif

} // namespace rmstore
