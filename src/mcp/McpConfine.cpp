// McpConfine.cpp -- the second wall behind McpReadOnly.cpp. A server without --allow-write and --allow-live starts each
// command so that the kernel itself refuses what a read-only command never needs: writing outside the analysis cache,
// starting any program but this one, and TCP connections (Linux 5.13+, Landlock; the TCP part 6.7+). Elsewhere, and on
// older kernels, the list alone decides and the start message says so.
#include "mcp/McpPlatform.h"

#ifdef __linux__
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fcntl.h>
#include <link.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

extern char** environ;
#endif

namespace rmmcp {
namespace plat {

#ifdef __linux__
namespace {

// linux/landlock.h, spelled out: the build systems' headers may be older than the kernel that runs this
constexpr long kCreate = 444, kAddRule = 445, kRestrict = 446;
struct RulesetAttr { uint64_t fs, net; };
struct __attribute__((packed)) PathAttr { uint64_t allowed; int32_t fd; };
enum : uint64_t { kExec = 1u << 0, kWriteFile = 1u << 1, kRemoveDir = 1u << 4, kRemoveFile = 1u << 5, kMakeChar = 1u << 6, kMakeDir = 1u << 7,
                  kMakeReg = 1u << 8, kMakeSock = 1u << 9, kMakeFifo = 1u << 10, kMakeBlock = 1u << 11, kMakeSym = 1u << 12, kRefer = 1u << 13,
                  kTruncate = 1u << 14 };
constexpr uint64_t kBindTcp = 1, kConnectTcp = 2;

bool Allow(int ruleset, const std::string& path, uint64_t rights) {
    int fd = ::open(path.c_str(), O_PATH | O_CLOEXEC);
    if (fd < 0) return false;
    PathAttr a{ rights, fd };
    const bool ok = ::syscall(kAddRule, ruleset, 1 /*LANDLOCK_RULE_PATH_BENEATH*/, &a, 0) == 0;
    ::close(fd);
    return ok;
}
std::string Interpreter() {     // the dynamic loader: the kernel opens it "for execution" too
    std::string s;
    ::dl_iterate_phdr([](dl_phdr_info* i, size_t, void* out) {
        for (int k = 0; k < i->dlpi_phnum; ++k)
            if (i->dlpi_phdr[k].p_type == PT_INTERP) *(std::string*)out = (const char*)(i->dlpi_addr + i->dlpi_phdr[k].p_vaddr);
        return 1; }, &s);       // the first entry is the program itself
    return s;
}

} // namespace

const Confine* ReadOnlyConfine(const std::vector<std::string>& writable, const std::string& tempDir, std::string& note) {
    static Confine c;
    const long abi = ::syscall(kCreate, nullptr, 0, 1 /*LANDLOCK_CREATE_RULESET_VERSION*/);
    if (abi < 1) { note = "no kernel sandbox here (needs Linux 5.13 with Landlock): the list of read-only commands alone decides"; return nullptr; }
    const uint64_t write = kWriteFile | kRemoveDir | kRemoveFile | kMakeDir | kMakeReg | kMakeSym | (abi >= 2 ? kRefer : 0) | (abi >= 3 ? kTruncate : 0);
    RulesetAttr a{ write | kExec | kMakeChar | kMakeSock | kMakeFifo | kMakeBlock, abi >= 4 ? kBindTcp | kConnectTcp : 0 };
    const int rs = (int)::syscall(kCreate, &a, abi >= 4 ? sizeof a : sizeof a.fs, 0);
    if (rs < 0) { note = "the kernel sandbox could not be set up"; return nullptr; }
    std::error_code ec;
    bool ok = true;
    for (const std::string& d : writable) { std::filesystem::create_directories(d, ec); Allow(rs, d, write); }
    std::filesystem::create_directories(tempDir, ec);
    ok = Allow(rs, tempDir, write) && ok;
    Allow(rs, "/dev/null", kWriteFile | (abi >= 3 ? kTruncate : 0));
    ok = Allow(rs, SelfExe(), kExec) && ok;
    if (const std::string ld = Interpreter(); !ld.empty()) ok = Allow(rs, ld, kExec) && ok;
    if (!ok) { ::close(rs); note = "the kernel sandbox could not be set up (cache folder not writable?)"; return nullptr; }
    for (char** e = environ; *e; ++e) if (std::string(*e).rfind("TMPDIR=", 0) != 0) c.env.push_back(*e);
    c.env.push_back("TMPDIR=" + tempDir);
    c.ruleset = rs;
    note = abi >= 4 ? "commands are confined by the kernel: no writing outside the cache, no other programs, no TCP"
                    : "commands are confined by the kernel: no writing outside the cache, no other programs (TCP needs Linux 6.7)";
    return &c;
}

bool EnterConfine(const Confine& c) {       // in the child, between fork and exec: system calls only
    return ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && ::syscall(kRestrict, c.ruleset, 0) == 0;
}
#else
const Confine* ReadOnlyConfine(const std::vector<std::string>&, const std::string&, std::string& note) {
    note = "no kernel sandbox on this system: the list of read-only commands alone decides";
    return nullptr;
}
bool EnterConfine(const Confine&) { return false; }
#endif

} // namespace plat
} // namespace rmmcp
