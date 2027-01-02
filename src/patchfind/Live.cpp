// patchfind/Live.cpp -- the code of a running process against the file it was loaded from. Memory is read, nothing else: no thread is
// stopped, nothing is attached. Relocations are applied to the file first, as the loader did; import addresses are looked at on their own.
#include "patchfind/PatchFind.h"
#include "capstone/capstone.h"
#include <cerrno>
#ifdef _WIN32
#include "live/OsWin.h"
#elif defined(__linux__)
#include <sys/uio.h>
#include <unistd.h>
#endif

namespace patchfind {
namespace {

struct Region { uint64_t lo = 0, hi = 0, off = 0; bool x = false; std::string path; };
struct Loaded { std::string name, path; uint64_t base = 0, size = 0; };

std::string Base(const std::string& p) { const size_t s = p.find_last_of("/\\"); return s == std::string::npos ? p : p.substr(s + 1); }
std::string Lower(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }

#ifdef _WIN32
size_t ReadSome(int pid, uint64_t a, void* dst, size_t n) { return liveos::Read(pid, a, dst, n); }
std::string Problem(int pid) { return liveos::OpenProblem(pid); }
std::vector<Region> Regions(int pid) {
    std::vector<Region> v; for (auto& r : liveos::Regions(pid)) v.push_back({ r.lo, r.hi, 0, r.perm.size() > 2 && r.perm[2] == 'x', r.path });
    for (size_t i = 1; i < v.size(); ++i) if (v[i].path == v[i - 1].path && v[i].lo == v[i - 1].hi) v[i].off = 1;   // not the start of the file
    return v;
}
#elif defined(__linux__)
size_t ReadSome(int pid, uint64_t a, void* dst, size_t n) {
    iovec l{ dst, n }, r{ (void*)(uintptr_t)a, n }; const ssize_t g = process_vm_readv(pid, &l, 1, &r, 1, 0); return g > 0 ? (size_t)g : 0;
}
std::vector<Region> Regions(int pid) {
    std::vector<Region> v; FILE* f = fopen(("/proc/" + std::to_string(pid) + "/maps").c_str(), "r"); if (!f) return v;
    std::string line; char b[1024];
    while (fgets(b, sizeof b, f)) {
        line += b; if (line.back() != '\n') continue;
        line.pop_back(); unsigned long long lo, hi, off; char perm[8]; int at = 0;
        if (sscanf(line.c_str(), "%llx-%llx %7s %llx %*s %*s %n", &lo, &hi, perm, &off, &at) >= 4) v.push_back({ lo, hi, off, perm[2] == 'x', at && (size_t)at < line.size() ? line.substr(at) : "" });
        line.clear();
    }
    fclose(f); return v;
}
std::string Problem(int pid) {
    auto v = Regions(pid); if (v.empty()) return access(("/proc/" + std::to_string(pid)).c_str(), F_OK) ? "there is no process " + std::to_string(pid) : "the memory map of process " + std::to_string(pid) + " cannot be read (it belongs to another user?)";
    uint8_t b; errno = 0; for (auto& r : v) if (!r.path.empty() && r.path[0] == '/' && ReadSome(pid, r.lo, &b, 1)) return "";
    return "the memory of process " + std::to_string(pid) + " cannot be read" + (errno == EPERM ? ": the system does not allow it (Linux: kernel.yama.ptrace_scope is 1 or more, so only a parent process or root may read it)" : "");
}
#else
size_t ReadSome(int, uint64_t, void*, size_t) { return 0; }
std::vector<Region> Regions(int) { return {}; }
std::string Problem(int) { return "looking at a running process is not supported on this system"; }
#endif
bool ReadAll(int pid, uint64_t a, void* dst, size_t n) { return ReadSome(pid, a, dst, n) == n; }

// Every PE image in the process: a file mapped from its start, with a PE header there.
std::vector<Loaded> Modules(int pid, const std::vector<Region>& rs) {
    std::vector<Loaded> v; std::set<uint64_t> seen;
    for (auto& r : rs) {
        if (r.off || r.path.empty() || !seen.insert(r.lo).second) continue;
        uint8_t h[0x1000]; if (r.hi - r.lo < sizeof h || !ReadAll(pid, r.lo, h, sizeof h) || h[0] != 'M' || h[1] != 'Z') continue;
        uint32_t nt, size; memcpy(&nt, h + 0x3C, 4); if (nt > sizeof h - 0x100 || memcmp(h + nt, "PE\0\0", 4)) continue;
        memcpy(&size, h + nt + 24 + 56, 4);
        // a file that is only mapped to be read (not loaded) has no code pages
        bool x = false; for (auto& q : rs) if (q.x && q.lo >= r.lo && q.lo < r.lo + size) x = true;
        if (x) v.push_back({ Base(r.path), r.path, r.lo, size });
    }
    return v;
}
const Loaded* Pick(const std::vector<Loaded>& v, const std::string& want) {
    const std::string w = Lower(Base(want));
    for (auto& m : v) { const std::string n = Lower(m.name); if (w.empty() ? n.size() > 4 && n.substr(n.size() - 4) == ".exe" : n == w || n == w + ".dll" || n == w + ".exe" || n.substr(0, n.rfind('.')) == w) return &m; }
    return nullptr;
}

} // namespace

bool LiveFile(int pid, const std::string& module, std::string& path, uint64_t& base, std::string& err) {
    err = Problem(pid); if (!err.empty()) return false;
    const auto v = Modules(pid, Regions(pid)); auto m = Pick(v, module);
    if (!m) { err = module.empty() ? "process " + std::to_string(pid) + " has no Windows program loaded" : "process " + std::to_string(pid) + " has not loaded " + module; return false; }
    path = m->path; base = m->base; return true;
}

bool Live(int pid, const std::string& module, const NameFn& name, Report& r, std::string& err, std::string* filePath) {
    err = Problem(pid); if (!err.empty()) return false;
    const auto regions = Regions(pid); const auto mods = Modules(pid, regions); auto me = Pick(mods, module);
    if (!me) { err = module.empty() ? "process " + std::to_string(pid) + " has no Windows program loaded" : "process " + std::to_string(pid) + " has not loaded " + module; return false; }
    if (filePath) *filePath = me->path;
    Mod o; if (!Load(me->path, o, err)) { err += " (the file the process has loaded)"; return false; }
    // the same file? It may have been replaced by an update while the program runs
    { uint8_t h[0x1000]; uint32_t nt = 0, stamp = 0, size = 0; if (ReadAll(pid, me->base, h, sizeof h)) { memcpy(&nt, h + 0x3C, 4); if (nt < 0xE00) { memcpy(&stamp, h + nt + 8, 4); memcpy(&size, h + nt + 80, 4); } }
      if (stamp != o.stamp || size != o.im.sizeOfImage) { err = me->path + " is not the file the process loaded: it was replaced since then (header in memory: time stamp " + Num(stamp) + ", file: " + Num(o.stamp) + ")"; return false; } }
    r.mode = "live"; r.file = me->path; r.pid = pid; r.base = me->base; r.notes = o.notes;
    if (me->base != o.im.base && o.relocs.empty()) r.notes.push_back("the program is not at its preferred address and the file has no relocation table: addresses in the code may show up as changes");
    Rebase(o, me->base);

    dc::Image now = o.im; uint64_t other = 0;
    auto readPage = [&](uint32_t a, uint32_t n, std::vector<uint8_t>& b) { b.assign(n, 0); return ReadAll(pid, me->base + a, b.data(), n); };
    for (size_t i = 0; i < o.im.secs.size(); ++i) {
        auto& s = o.im.secs[i]; if (!s.exec()) continue;
        if (s.write()) r.notes.push_back("section " + s.name + " is writable code: the program may change it itself");
        std::vector<uint8_t> b;
        const uint32_t top = (uint32_t)std::min<uint64_t>(o.im.img.size(), (uint64_t)s.va + std::max(s.vsize, 1u));
        for (uint32_t a = s.va; a < top; a = (a & ~0xFFFu) + 0x1000) {
            const uint32_t n = std::min(top, (a & ~0xFFFu) + 0x1000) - a;
            if (!readPage(a, n, b)) { r.unreadable += n; continue; }
            if (memcmp(b.data(), &o.im.img[a], n)) { std::vector<uint8_t> c; if (readPage(a, n, c) && c != b) { ++other; b = c; } }
            memcpy(&now.img[a], b.data(), n);
        }
    }
    if (other) r.notes.push_back(std::to_string(other) + " page(s) of code changed while they were being read; the later state is shown");
    if (r.unreadable) r.notes.push_back(Num(r.unreadable) + " bytes of code could not be read and were not compared");

    // names for addresses outside the program: another module, its export, or memory that belongs to none
    std::map<uint64_t, std::pair<bool, Mod>> cache;
    auto owner = [&](uint64_t va) -> const Loaded* { for (auto& m : mods) if (va >= m.base && va < m.base + m.size) return &m; return nullptr; };
    auto modOf = [&](const Loaded* l) -> const Mod* { auto it = cache.find(l->base); if (it == cache.end()) { it = cache.emplace(l->base, std::make_pair(false, Mod())).first; std::string e; it->second.first = Load(l->path, it->second.second, e); } return it->second.first ? &it->second.second : nullptr; };
    auto nameIn = [&](const Loaded* l, uint64_t va) { const Mod* q = modOf(l); return l->name + "!" + (q ? Place(*q, nullptr, (uint32_t)(va - l->base)) : Num(va - l->base)); };
    Cs cs;
    std::function<std::string(uint64_t, int)> far = [&](uint64_t va, int hops) -> std::string {
        if (auto l = owner(va)) return l == me ? Place(o, name, (uint32_t)(va - me->base)) : nameIn(l, va);
        std::string file; bool have = false; for (auto& g : regions) if (va >= g.lo && va < g.hi) { have = true; if (!g.path.empty() && g.path[0] == '/') file = Base(g.path) + "+" + Num(va - g.lo + g.off); }
        if (!have) return Num(va) + " (no memory there)";
        if (!file.empty()) return file;
        std::string s = Num(va) + " (memory of no module)"; uint8_t b[32] = {}; if (hops >= 4 || ReadSome(pid, va, b, 32) < 16) return s;
        uint64_t to = 0; int32_t d; memcpy(&d, b + 1, 4);      // a relay: follow it to who is behind
        if (b[0] == 0xE9) to = va + 5 + (int64_t)d;
        else if (b[0] == 0xFF && b[1] == 0x25) { memcpy(&d, b + 2, 4); if (!ReadAll(pid, va + 6 + (int64_t)d, &to, 8)) to = 0; }
        else if ((b[0] & 0xFE) == 0x48 && (b[1] & 0xF8) == 0xB8) memcpy(&to, b + 2, 8);
        return to ? s + ", which leads to " + far(to, hops + 1) : s;
    };

    // Import addresses. In the code they are no change; where they point is checked against the modules that are loaded.
    uint32_t cells = 0;
    for (auto& c : o.im.iat) {
        uint64_t v = 0; if (!o.im.valid(c.first, 8)) continue;
        if (o.im.isExec(c.first)) memcpy(&now.img[c.first], &o.im.img[c.first], 8);
        if (!ReadAll(pid, me->base + c.first, &v, 8) || !v) continue;
        ++cells; auto l = owner(v); std::string why;
        if (l == me) { if (v == o.im.u64(c.first)) continue; }                        // a delay import that was not used yet
        if (l && l != me) { const Mod* q = modOf(l); if (!q || q->im.exports.count((uint32_t)(v - l->base)) || q->starts.count((uint32_t)(v - l->base)) || !q->im.isExec((uint32_t)(v - l->base))) continue; why = "the address is not the start of a function that " + l->name + " exports"; }
        else if (!l) { bool so = false; for (auto& g : regions) if (v >= g.lo && v < g.hi && !g.path.empty() && g.path[0] == '/') so = true; if (so) continue; why = "the address belongs to no loaded module"; }
        else why = "the address is in the program itself";
        Patch p; p.rva = c.first; p.size = 8; p.kind = "import"; p.conf = l ? Conf::Medium : Conf::High; p.target = v; p.targetText = far(v, 0); if (auto s = o.im.sectionOf(c.first)) p.section = s->name;
        p.newB.resize(8); memcpy(p.newB.data(), &v, 8); auto dll = o.im.iatDll.find(c.first);
        p.text = "import " + (dll == o.im.iatDll.end() ? "" : dll->second + "!") + c.second + " leads to " + p.targetText; p.evidence.push_back(why); r.patches.push_back(p);
    }
    std::vector<Patch> imports; imports.swap(r.patches);

    DiffOptions opt; opt.data = false; opt.outside = [&](uint64_t va) { return far(va, 0); };
    opt.loader = [&](const Patch& p) { for (auto it = o.loaderSites.lower_bound(p.rva > 8 ? p.rva - 8 : 0); it != o.loaderSites.end() && *it < p.rva + p.size; ++it) return true; return false; };
    DiffImages(o, now, name, opt, r); LinkCaves(r, now);
    r.patches.insert(r.patches.end(), imports.begin(), imports.end());
    std::sort(r.patches.begin(), r.patches.end(), [](const Patch& a, const Patch& b) { return a.rva < b.rva; });
    r.notes.push_back(std::to_string(o.relocs.size()) + " relocated addresses and " + std::to_string(cells) + " import addresses were set by the loader and are not listed as changes; data was not compared, a program changes it all the time");
    return true;
}

} // namespace patchfind
