// live/LiveTarget.cpp -- see LiveTarget.h.
#include "live/LiveTarget.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#ifndef _WIN32
#include <dirent.h>
#include <fcntl.h>
#include <sys/uio.h>
#include <unistd.h>
#else
#include "live/OsWin.h"
#endif

namespace livetgt {

#ifndef _WIN32
size_t Read(int pid, uint64_t a, void* b, size_t n) {
    iovec l{ b, n }; iovec r{ (void*)a, n };
    ssize_t g = process_vm_readv(pid, &l, 1, &r, 1, 0);
    return g < 0 ? 0 : (size_t)g;
}

bool WriteForce(int pid, uint64_t a, const void* b, size_t n) {
    char p[64]; snprintf(p, sizeof p, "/proc/%d/mem", pid);
    int fd = open(p, O_RDWR | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t w = pwrite(fd, b, n, (off_t)a);
    close(fd);
    return w == (ssize_t)n;
}
#else
size_t Read(int pid, uint64_t a, void* b, size_t n) { return liveos::Read(pid, a, b, n); }
bool WriteForce(int pid, uint64_t a, const void* b, size_t n) { return liveos::Write(pid, a, b, n); }
#endif

namespace {
bool PeSize(int pid, uint64_t base, uint64_t& size) {
    uint16_t mz = 0; if (Read(pid, base, &mz, 2) != 2 || mz != 0x5A4D) return false;
    uint32_t lfa = 0; if (Read(pid, base + 0x3C, &lfa, 4) != 4 || lfa < 0x40 || lfa > 0x1000) return false;
    uint32_t sig = 0; if (Read(pid, base + lfa, &sig, 4) != 4 || sig != 0x00004550) return false;
    uint16_t magic = 0; if (Read(pid, base + lfa + 24, &magic, 2) != 2 || magic != 0x20B) return false;
    uint32_t si = 0; if (Read(pid, base + lfa + 80, &si, 4) != 4 || si < 0x1000 || si > (1u << 31)) return false;
    size = si; return true;
}
}

std::vector<Image> Images(int pid) {
    struct Reg { uint64_t lo; std::string path; };
    std::vector<Reg> regs;
#ifndef _WIN32
    char mp[64]; snprintf(mp, sizeof mp, "/proc/%d/maps", pid);
    FILE* f = fopen(mp, "r"); if (!f) return {};
    char line[1024];
    while (fgets(line, sizeof line, f)) {
        unsigned long long a = 0, b = 0; char perms[8] = {0}, path[768] = {0};
        int got = sscanf(line, "%llx-%llx %7s %*x %*x:%*x %*d %767[^\n]", &a, &b, perms, path);
        if (got < 3) continue;
        char* p = path; while (*p == ' ') ++p;
        regs.push_back({ a, std::string(p) });
    }
    fclose(f);
#else
    for (auto& r : liveos::Regions(pid)) if (r.perm[3] != 's') regs.push_back({ r.lo, r.path });   // s: a file open as data
#endif
    std::sort(regs.begin(), regs.end(), [](const Reg& x, const Reg& y) { return x.lo < y.lo; });
    std::vector<Image> out;
    for (auto& r : regs) {
        bool cov = false; for (auto& m : out) if (r.lo >= m.base && r.lo < m.end) { cov = true; break; }
        if (cov) continue;
        uint64_t sz = 0; if (!PeSize(pid, r.lo, sz)) continue;
        std::string nm;
        if (!r.path.empty() && r.path[0] != '[') { auto sl = r.path.find_last_of("/\\"); nm = sl == std::string::npos ? r.path : r.path.substr(sl + 1); }
        if (nm.empty()) { char b[40]; snprintf(b, sizeof b, "image_%llx", (unsigned long long)r.lo); nm = b; }
        out.push_back({ nm, r.path, r.lo, r.lo + sz });
    }
    return out;
}

#ifndef _WIN32
int TaskCount(int pid) {
    char p[64]; snprintf(p, sizeof p, "/proc/%d/task", pid);
    DIR* d = opendir(p); if (!d) return 0;
    int n = 0; while (dirent* e = readdir(d)) if (e->d_name[0] != '.') ++n;
    closedir(d); return n;
}
#else
int TaskCount(int pid) { return (int)liveos::Threads(pid).size(); }
#endif

bool Target::open(int p, bool quiet, std::string& err) {
    pid = p;
    images = Images(pid);
    if (images.empty()) { err = "no PE images mapped in pid " + std::to_string(pid); return false; }
    for (auto& m : images) ranges.push_back({ m.name, m.base, m.end });
    for (auto& m : images) res.mods.push_back({ m.name, m.path, m.base, m.end });
    res.natives = profsym::NativeMods(pid);
    res.build({}, {}, [quiet](const std::string& s) { if (!quiet) fprintf(stderr, "  %s\n", s.c_str()); });
    wc = liveunwind::WalkCacheNew();
    return true;
}

Target::~Target() { if (wc) liveunwind::WalkCacheFree(wc); }

const Image* Target::imageOf(uint64_t a) const {
    for (auto& m : images) if (a >= m.base && a < m.end) return &m;
    return nullptr;
}

liveunwind::ReadFn Target::reader() const {
    int p = pid;
    return [p](uint64_t a, void* b, size_t n) -> size_t { return Read(p, a, b, n); };
}

uint64_t Target::funcStart(uint64_t pc) {
    if (!imageOf(pc)) return 0;
    uint64_t regs[16] = {0};
    auto fr = liveunwind::Walk(regs, pc, ranges, reader(), 1, wc);
    return fr.empty() ? 0 : fr[0].func;
}

std::string Target::label(uint64_t pc, bool exact) {
    const Image* m = imageOf(pc);
    if (!m) {
        liveprof::FrameSym fs = res.label(pc, 0, "");
        return fs.label;
    }
    uint64_t look = exact ? pc : pc - 1;           // a return address belongs to the call before it
    uint64_t fn = funcStart(look);
    if (!fn && exact) {
        // an exported or PDB-named entry with no .pdata of its own (a thunk): try the address itself
        liveprof::FrameSym fs = res.label(pc, pc, m->name);
        if (fs.label.find("!sub_") == std::string::npos) return fs.label;
    }
    liveprof::FrameSym fs = res.label(pc, fn, m->name);
    if (fn && pc != fn) { char b[32]; snprintf(b, sizeof b, "+0x%llX", (unsigned long long)(pc - fn)); fs.label += b; }
    return fs.label;
}

double Seconds(const std::string& s) {
    if (s.empty()) return -1;
    char* e = nullptr; double v = strtod(s.c_str(), &e);
    if (e == s.c_str()) return -1;
    std::string u = e;
    if (u.empty() || u == "s") return v;
    if (u == "ms") return v / 1000.0;
    if (u == "m" || u == "min") return v * 60.0;
    return -1;
}

} // namespace livetgt
