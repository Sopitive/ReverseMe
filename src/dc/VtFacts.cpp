// dc/VtFacts.cpp -- fold the per-function observations of a module sweep into ModuleFacts (see VtFacts.h).
#include "dc/VtFacts.h"
#include <algorithm>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <set>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_set>

namespace dc {

namespace {
// Functions whose address is stored in data / taken with lea, and the targets of every rip-relative lea.
void ScanAddressTaken(const Image& im, const std::unordered_set<uint32_t>& fns, std::unordered_set<uint32_t>& taken, std::unordered_set<uint32_t>& leaTargets) {
    // CFG images list every function whose address is taken (the GFIDS table): the linker's own answer, merged with the scans below
    { uint32_t e = im.u32(0x3C);
      if (e && im.u32(e) == 0x4550 && im.u16(e + 24) == 0x20B && im.u32(e + 24 + 108) > 10) {
          uint32_t lc = im.u32(e + 24 + 112 + 10 * 8), sz = im.u32(e + 24 + 112 + 10 * 8 + 4);
          if (lc && sz >= 0x94 && im.valid(lc, 0x94)) {
              uint32_t tab = im.vaToRva(im.u64(lc + 0x80)); uint64_t cnt = im.u64(lc + 0x88); uint32_t stride = 4 + ((im.u32(lc + 0x90) >> 28) & 0xF);
              if (tab != 0xFFFFFFFFu && cnt < (1u << 24))
                  for (uint64_t i = 0; i < cnt; ++i) { uint32_t f = im.u32(tab + (uint32_t)(i * stride)); if (fns.count(f)) taken.insert(f); }
          } } }
    for (auto& s : im.secs) {
        uint32_t len = std::max(s.vsize, s.rawsize);
        if (!s.exec()) {
            for (uint32_t r = (s.va + 7) & ~7u; r + 8 <= s.va + len; r += 8) {
                uint32_t f = im.vaToRva(im.u64(r)); if (f != 0xFFFFFFFFu && fns.count(f)) taken.insert(f); }
            continue;
        }
        for (uint32_t r = s.va; r + 7 <= s.va + len; ++r) {
            uint8_t rex = im.u8(r);
            if ((rex != 0x48 && rex != 0x4C) || im.u8(r + 1) != 0x8D || (im.u8(r + 2) & 0xC7) != 0x05) continue;
            uint32_t t = r + 7 + im.u32(r + 3);
            leaTargets.insert(t); if (fns.count(t)) taken.insert(t);
        }
    }
}
bool Derives(const ClassHier& H, int d, int c) {   // d is c or has c as a non-virtual subobject-0 base
    if (d == c) return true;
    for (auto& b : H.cls[d].bases) if (b.cls == c && b.pdisp == -1 && b.mdisp == 0) return true;
    return false;
}
int ClassOf(const ClassHier& H, const VtObs& o) {
    if (o.cls >= 0) return o.cls;
    if (o.vt) { auto it = H.vtOff.find(o.vt); if (it != H.vtOff.end() && it->second == 0) return H.classOfVt(o.vt); }
    return -1;
}
int Join(const ClassHier& H, const std::vector<int>& cs) {
    for (int c : cs) if (c < 0) return -1;
    for (int c : cs) { bool all = true; for (int d : cs) if (!Derives(H, d, c)) { all = false; break; } if (all) return c; }
    return -1;
}
} // namespace

ModuleFacts BuildFacts(const Image& im, const ClassHier& H, const std::vector<std::pair<uint32_t, VtObs>>& obs, const std::vector<uint32_t>& fnStarts) {
    ModuleFacts F;
    std::unordered_set<uint32_t> fns(fnStarts.begin(), fnStarts.end()), taken, leas;
    ScanAddressTaken(im, fns, taken, leas);
    for (auto& e : im.exports) taken.insert(e.first);
    std::map<std::pair<uint32_t, int>, std::vector<const VtObs*>> args;
    std::map<uint32_t, std::vector<const VtObs*>> ptrs, objs, fps;
    for (auto& po : obs) {
        const VtObs& o = po.second;
        if (o.kind == VtObs::Arg) args[{ o.target, o.idx }].push_back(&o);
        else if (o.kind == VtObs::GlobalPtr) ptrs[o.target].push_back(&o);
        else if (o.kind == VtObs::FnPtr) fps[o.target].push_back(&o);
        else objs[o.target].push_back(&o);
    }
    for (auto& [key, v] : args) {
        if (taken.count(key.first) || !fns.count(key.first)) continue;
        uint32_t vt = v[0]->vt; bool sameVt = vt != 0; std::vector<int> cs;
        for (auto* o : v) { if (o->vt != vt) sameVt = false; cs.push_back(ClassOf(H, *o)); }
        int c = sameVt ? ClassOf(H, *v[0]) : Join(H, cs);
        if (!sameVt && c < 0) continue;
        auto& pv = F.paramVt.try_emplace(key.first, std::array<uint32_t, 4>{ 0, 0, 0, 0 }).first->second;
        auto& pc = F.paramCls.try_emplace(key.first, std::array<int, 4>{ -1, -1, -1, -1 }).first->second;
        if (sameVt) pv[key.second] = vt;
        pc[key.second] = c;
    }
    for (auto& [g, v] : ptrs) {
        bool escaped = false; for (uint32_t a = g; a < g + 8; ++a) if (leas.count(a)) escaped = true;
        if (escaped) continue;
        uint32_t vt = v[0]->vt; bool ok = vt != 0; for (auto* o : v) if (o->vt != vt) ok = false;
        if (ok) F.ptrVt[g] = vt;
    }
    for (auto& [g, v] : objs) {
        uint32_t vt = v[0]->vt; bool ok = vt != 0; for (auto* o : v) if (o->vt != vt) ok = false;
        if (ok) F.objVt[g] = vt;
    }
    for (auto& [g, v] : fps) {
        bool escaped = false; for (uint32_t a = g; a < g + 8; ++a) if (leas.count(a)) escaped = true;
        if (escaped) continue;
        uint32_t f = v[0]->vt; bool ok = f != 0 && fns.count(f);
        for (auto* o : v) if (o->vt != f) ok = false;
        uint32_t init = im.vaToRva(im.u64(g));                        // the value the image ships with
        if (init != 0xFFFFFFFFu && im.u64(g) != 0 && init != f) ok = false;
        if (ok) F.fnPtr[g] = f;
    }
    return F;
}

// ---- persistence -------------------------------------------------------------------------------------------------------
namespace {
const char kMagic[8] = { 'D', 'C', 'V', 'T', 'F', 0, 0, 1 };
void ToolId(uint64_t& stamp, uint64_t& size) {
    stamp = size = 0; char exe[4096]; ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1); if (n <= 0) return;
    exe[n] = 0; struct stat st{}; if (stat(exe, &st) == 0) { stamp = (uint64_t)st.st_mtime; size = (uint64_t)st.st_size; }
}
void P32(std::vector<uint8_t>& b, uint32_t v) { b.insert(b.end(), (uint8_t*)&v, (uint8_t*)&v + 4); }
}

bool SaveFacts(const std::string& file, const uint8_t sha[32], const ModuleFacts& f) {
    std::vector<uint8_t> b(kMagic, kMagic + 8); b.insert(b.end(), sha, sha + 32);
    uint64_t st, sz; ToolId(st, sz); b.insert(b.end(), (uint8_t*)&st, (uint8_t*)&st + 8); b.insert(b.end(), (uint8_t*)&sz, (uint8_t*)&sz + 8);
    P32(b, (uint32_t)f.paramVt.size()); for (auto& [k, a] : f.paramVt) { P32(b, k); for (int i = 0; i < 4; ++i) P32(b, a[i]); }
    P32(b, (uint32_t)f.paramCls.size()); for (auto& [k, a] : f.paramCls) { P32(b, k); for (int i = 0; i < 4; ++i) P32(b, (uint32_t)a[i]); }
    P32(b, (uint32_t)f.ptrVt.size()); for (auto& [k, v] : f.ptrVt) { P32(b, k); P32(b, v); }
    P32(b, (uint32_t)f.objVt.size()); for (auto& [k, v] : f.objVt) { P32(b, k); P32(b, v); }
    P32(b, (uint32_t)f.fnPtr.size()); for (auto& [k, v] : f.fnPtr) { P32(b, k); P32(b, v); }
    std::string tmp = file + "." + std::to_string((long)getpid()) + ".tmp";
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644); if (fd < 0) return false;
    bool w = write(fd, b.data(), b.size()) == (ssize_t)b.size(); close(fd);
    if (!w || rename(tmp.c_str(), file.c_str()) != 0) { unlink(tmp.c_str()); return false; }
    return true;
}

bool LoadFacts(const std::string& file, const uint8_t sha[32], ModuleFacts& f) {
    int fd = open(file.c_str(), O_RDONLY); if (fd < 0) return false;
    struct stat st{}; if (fstat(fd, &st) != 0 || st.st_size < 64 || st.st_size > (off_t)(256u << 20)) { close(fd); return false; }
    std::vector<uint8_t> b((size_t)st.st_size); size_t off = 0;
    while (off < b.size()) { ssize_t r = read(fd, b.data() + off, b.size() - off); if (r <= 0) break; off += (size_t)r; }
    close(fd); if (off != b.size()) return false;
    uint64_t ts, tz; ToolId(ts, tz);
    static const bool anyTool = getenv("REVERSEME_DEVIRT_FACTS_ANYTOOL") != nullptr;   // development: reuse facts across tool rebuilds
    if (memcmp(b.data(), kMagic, 8) || memcmp(b.data() + 8, sha, 32) || (!anyTool && (memcmp(b.data() + 40, &ts, 8) || memcmp(b.data() + 48, &tz, 8)))) return false;
    size_t p = 56; bool bad = false;
    auto g32 = [&]() { uint32_t v = 0; if (p + 4 > b.size()) { bad = true; return v; } memcpy(&v, &b[p], 4); p += 4; return v; };
    f = ModuleFacts();
    for (uint32_t n = g32(), i = 0; i < n && !bad; ++i) { uint32_t k = g32(); std::array<uint32_t, 4> a; for (auto& x : a) x = g32(); f.paramVt[k] = a; }
    for (uint32_t n = g32(), i = 0; i < n && !bad; ++i) { uint32_t k = g32(); std::array<int, 4> a; for (auto& x : a) x = (int)g32(); f.paramCls[k] = a; }
    for (uint32_t n = g32(), i = 0; i < n && !bad; ++i) { uint32_t k = g32(), v = g32(); f.ptrVt[k] = v; }
    for (uint32_t n = g32(), i = 0; i < n && !bad; ++i) { uint32_t k = g32(), v = g32(); f.objVt[k] = v; }
    for (uint32_t n = g32(), i = 0; i < n && !bad; ++i) { uint32_t k = g32(), v = g32(); f.fnPtr[k] = v; }
    return !bad;
}

} // namespace dc
