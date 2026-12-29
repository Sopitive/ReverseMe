#pragma once
// hybrid/Toolchain.h -- the clang invocations the hybrid engine makes (same target flags as `emit`'s
// Makefile) and small helpers. Port of tools/hybrid/rmh/toolchain.py.
//
// hybrid code must be position-fixed C with no runtime of its own (no stack protector, no probes we
// cannot bind) and MUST carry real x64 unwind data on every function, even a leaf: EmitAsm/Build key a
// function's prologue and its `.rmc_*` chunk boundaries off the `.seh_proc`/`.seh_*` directives this
// emits, and the original (MSVC-built) module always has one too.
#include <cstdint>
#include <string>
#include <vector>
#include <fstream>
#include <cstdlib>
#ifdef _WIN32
#include "compat/win/rm_win_extra.h"   // rmwin::RunWait
#else
#include <unistd.h>
#include <sys/wait.h>
#include <fcntl.h>
#endif

namespace hybrid {

inline std::string clangBin() { const char* e = getenv("RM_CLANG"); return (e && *e) ? e : "clang"; }

// Run a command; return its exit code. On POSIX, the child's stderr is captured into `errOut` (stdout is
// discarded -- clang writes its real output to the `-o` file). On a nonzero code the caller shows errOut.
inline int RunTool(const std::vector<std::string>& args, std::string& errOut) {
    errOut.clear();
#ifdef _WIN32
    (void)errOut; return rmwin::RunWait(args, {}, /*stdoutToStderr*/false);
#else
    int pfd[2]; if (pipe(pfd) != 0) return -1;
    fflush(stdout); fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        close(pfd[0]); dup2(pfd[1], 2); close(pfd[1]);
        int dn = open("/dev/null", O_WRONLY); if (dn >= 0) { dup2(dn, 1); close(dn); }
        std::vector<char*> av; for (auto& a : args) av.push_back(const_cast<char*>(a.c_str())); av.push_back(nullptr);
        execvp(av[0], av.data()); _exit(127);
    }
    close(pfd[1]);
    char buf[8192]; ssize_t n;
    while ((n = read(pfd[0], buf, sizeof buf)) > 0) errOut.append(buf, (size_t)n);
    close(pfd[0]);
    int st = 0; if (waitpid(pid, &st, 0) < 0) return -1;
    if (errOut.size() > 3000) errOut.resize(3000);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
#endif
}

// Run a command capturing its STDOUT into `out` (stderr inherited); returns the exit code. Env is
// inherited -- the project layer sets REVERSEME_ROOT / REVERSEME_ANNOT_DIR in-process before calling.
inline int RunCaptureOut(const std::vector<std::string>& args, std::string& out) {
    out.clear();
#ifdef _WIN32
    const char* t = getenv("TEMP"); std::string tmp = std::string((t && *t) ? t : ".") + "/rm_hybrid_cap.tmp";
    int rc = rmwin::RunFiles(args, "NUL", tmp);
    std::ifstream f(tmp, std::ios::binary); if (f) out.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return rc;
#else
    int pfd[2]; if (pipe(pfd) != 0) return -1;
    fflush(stdout); fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        close(pfd[0]); dup2(pfd[1], 1); close(pfd[1]);
        std::vector<char*> av; for (auto& a : args) av.push_back(const_cast<char*>(a.c_str())); av.push_back(nullptr);
        execvp(av[0], av.data()); _exit(127);
    }
    close(pfd[1]);
    char buf[65536]; ssize_t n;
    while ((n = read(pfd[0], buf, sizeof buf)) > 0) out.append(buf, (size_t)n);
    close(pfd[0]);
    int st = 0; if (waitpid(pid, &st, 0) < 0) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
#endif
}

inline bool ReadFileBytes(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream f(path, std::ios::binary); if (!f) return false;
    out.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>()); return true;
}
inline bool ReadFileText(const std::string& path, std::string& out) {
    std::ifstream f(path, std::ios::binary); if (!f) return false;
    out.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>()); return true;
}
inline bool WriteFileText(const std::string& path, const std::string& text) {
    std::ofstream f(path, std::ios::binary); if (!f) return false; f.write(text.data(), (std::streamsize)text.size()); return (bool)f;
}
inline bool WriteFileBytes(const std::string& path, const std::vector<uint8_t>& bytes) {
    std::ofstream f(path, std::ios::binary); if (!f) return false; f.write((const char*)bytes.data(), (std::streamsize)bytes.size()); return (bool)f;
}

// Target / language / codegen flags -- parity with rmh/toolchain.py.
inline std::vector<std::string> ClangTarget() { return {"-target", "x86_64-pc-windows-msvc", "-msse4.2", "-mpopcnt"}; }
inline std::vector<std::string> ClangLang()   { return {"-fms-extensions", "-std=gnu17", "-flax-vector-conversions=all",
    "-fno-builtin", "-fwrapv", "-fno-strict-aliasing", "-fno-delete-null-pointer-checks", "-w", "-g0"}; }
inline std::vector<std::string> ClangCodegen(){ return {"-fno-stack-protector", "-fasynchronous-unwind-tables", "-fdata-sections"}; }   // (each data object its own section: a unit places only the data it references, Build.h RestSections)

// clang -S <src> -o <outS>: returns the assembly text (also leaves it at outS). false + err on failure.
inline bool CToAsm(const std::string& src, const std::vector<std::string>& incDirs, const std::string& opt,
                   const std::string& outS, std::string& asmText, std::string& err,
                   const std::vector<std::string>& extra = {}) {
    std::vector<std::string> cmd = { clangBin(), "-S" };
    for (auto& a : ClangTarget()) cmd.push_back(a);
    for (auto& a : ClangLang())   cmd.push_back(a);
    for (auto& a : ClangCodegen())cmd.push_back(a);
    cmd.push_back(opt);
    for (auto& d : incDirs) { cmd.push_back("-I"); cmd.push_back(d); }
    for (auto& e : extra) cmd.push_back(e);
    cmd.push_back(src); cmd.push_back("-o"); cmd.push_back(outS);
    std::string e; int rc = RunTool(cmd, e);
    if (rc != 0) { err = e.empty() ? "clang -S failed (code " + std::to_string(rc) + ")" : e; return false; }
    if (!ReadFileText(outS, asmText)) { err = "clang produced no assembly at " + outS; return false; }
    return true;
}

// clang -x assembler -c <sPath> -o <oPath>
inline bool AsmToObj(const std::string& sPath, const std::string& oPath, std::string& err) {
    std::vector<std::string> cmd = { clangBin(), "-x", "assembler", "-c", "-target", "x86_64-pc-windows-msvc", sPath, "-o", oPath };
    std::string e; int rc = RunTool(cmd, e);
    if (rc != 0) { err = e.empty() ? "clang assemble failed (code " + std::to_string(rc) + ")" : e; return false; }
    return true;
}

// assemble asm text into an object, return its bytes.
inline bool AsmTextToObj(const std::string& text, const std::string& workdir, const std::string& tag,
                         std::vector<uint8_t>& out, std::string& err) {
    std::string sp = workdir + "/" + tag + ".s", op = workdir + "/" + tag + ".o";
    if (!WriteFileText(sp, text)) { err = "cannot write " + sp; return false; }
    if (!AsmToObj(sp, op, err)) return false;
    if (!ReadFileBytes(op, out)) { err = "no object produced at " + op; return false; }
    return true;
}

}  // namespace hybrid
