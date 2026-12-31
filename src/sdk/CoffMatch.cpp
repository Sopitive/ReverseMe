// sdk/CoffMatch.cpp -- reading COFF objects and static libraries, and matching their functions (CoffMatch.h).
#include "sdk/CoffMatch.h"
#include <algorithm>
#include <cstring>
#include <fstream>
#include <iterator>
#include <mutex>

namespace libmatch {
namespace {

const uint32_t kHead = 4;
const uint32_t kStrong = 32;                        // this many fixed bytes identify a function on their own when found once
const size_t kLimit = 4000;

template <class T> T Rd(const std::string& d, size_t o) { T v{}; if (o + sizeof(T) <= d.size()) memcpy(&v, d.data() + o, sizeof(T)); return v; }

// The runs of fixed bytes of a function: offset, length.
std::vector<std::pair<uint32_t, uint32_t>> FixedRuns(const Fn& f) {
    std::vector<std::pair<uint32_t, uint32_t>> r; uint32_t p = 0;
    for (auto& x : f.rel) { if (x.at > p) r.push_back({ p, x.at - p }); p = std::max<uint32_t>(p, x.at + (uint32_t)x.width); }
    if (f.code.size() > p) r.push_back({ p, (uint32_t)f.code.size() - p });
    return r;
}

// The function starts of the image where f's fixed bytes are.
std::vector<uint32_t> Places(const Image& img, const Fn& f) {
    std::vector<uint32_t> out; auto runs = FixedRuns(f); if (runs.empty()) return out;
    auto same = [&](const char* b) { for (auto& r : runs) if (memcmp(b + r.first, f.code.data() + r.first, r.second)) return false; return true; };
    if (runs[0].first == 0 && runs[0].second >= kHead) {      // nearly all: look only where a function starts with these bytes
        auto it = img.heads.find(Rd<uint32_t>(f.code, 0)); if (it == img.heads.end()) return out;
        for (uint32_t x : it->second) if (const char* b = img.At(x, f.code.size())) if (same(b)) { out.push_back(x); if (out.size() > kLimit) break; }
        return out;
    }
    auto key = runs[0]; for (auto& r : runs) if (r.second > key.second) key = r;
    std::string needle = f.code.substr(key.first, key.second);
    for (auto& t : img.text)
        for (size_t p = t.second.find(needle); p != std::string::npos; p = t.second.find(needle, p + 1)) {
            if (p < key.first) continue;
            size_t q = p - key.first; if (q + f.code.size() > t.second.size() || !img.starts.count(t.first + (uint32_t)q)) continue;
            if (same(t.second.data() + q)) { out.push_back(t.first + (uint32_t)q); if (out.size() > kLimit) return out; }
        }
    return out;
}

// (symbol, address) the image's relocation fields give for a match at rva.
std::vector<std::pair<int, int64_t>> Refs(const Image& img, const Fn& f, uint32_t rva) {
    std::vector<std::pair<int, int64_t>> out; const char* b = img.At(rva, f.code.size()); if (!b) return out;
    for (auto& r : f.rel) if (r.type >= 4 && r.type <= 9 && r.at + 4 <= f.code.size()) {   // IMAGE_REL_AMD64_REL32[_1.._5]
        int32_t disp; memcpy(&disp, b + r.at, 4);
        out.push_back({ r.sym, (int64_t)rva + r.at + 4 + disp - r.add });                  // the field's addend already counts the bytes after it
    }
    return out;
}

// Where the matches so far say each symbol is, and how many say so.
struct Where {
    std::unordered_map<int, std::vector<std::pair<int64_t, int>>> at;
    void vote(int s, int64_t a) { auto& v = at[s]; for (auto& x : v) if (x.first == a) { ++x.second; return; } v.push_back({ a, 1 }); }
    int total(int s) const { auto it = at.find(s); int n = 0; if (it != at.end()) for (auto& x : it->second) n += x.second; return n; }
    bool known(int s, int64_t& a) const {
        auto it = at.find(s); if (it == at.end()) return false;
        int best = 0, second = 0;
        for (auto& x : it->second) { if (x.second > best) { second = best; best = x.second; a = x.first; } else second = std::max(second, x.second); }
        return second == 0 || best > 2 * second;
    }
};

} // namespace

int Intern(const std::string& s) {
    static std::mutex m; static std::unordered_map<std::string, int> t;
    std::lock_guard<std::mutex> g(m); return t.emplace(s, (int)t.size()).first->second;
}

const char* Unusable(const std::string& d) {
    if (d.size() < 20) return "empty";
    uint16_t mach = Rd<uint16_t>(d, 0), second = Rd<uint16_t>(d, 2);
    if (mach == 0 && second == 0xFFFF) return Rd<uint16_t>(d, 4) == 0 ? "import stub" : "built with /GL (link-time code: no machine code inside)";
    return mach == 0x8664 ? nullptr : "32-bit or another machine";
}

std::vector<FnP> ReadArchive(const std::string& d, const std::string& name, std::map<std::string, int>& skipped) {
    std::vector<FnP> fns; std::string longs; size_t p = 8;
    if (d.compare(0, 8, "!<arch>\n") != 0) { skipped["not a library"] = 1; return fns; }
    while (p + 60 <= d.size()) {
        size_t size = strtoull(d.substr(p + 48, 10).c_str(), nullptr, 10); std::string n = d.substr(p, 16);
        while (!n.empty() && isspace((unsigned char)n.back())) n.pop_back();
        std::string body = d.substr(p + 60, size); p += 60 + size + (size & 1);
        if (n == "//") { longs = body; continue; }
        if (n == "/" || n == "/<HYBRIDMAP>/" || n == "/<ECSYMBOLS>/") continue;
        if (n.size() > 1 && n[0] == '/' && std::all_of(n.begin() + 1, n.end(), [](char c) { return c >= '0' && c <= '9'; })) {
            size_t o = strtoull(n.c_str() + 1, nullptr, 10); n = o < longs.size() ? longs.substr(o, longs.find_first_of(std::string("\0\n", 2), o) - o) : "";
        }
        if (const char* why = Unusable(body)) { ++skipped[why]; continue; }
        while (!n.empty() && n.back() == '/') n.pop_back();
        n = n.substr(n.find_last_of("/\\") + 1);
        auto got = ReadCoff(body, name + ":" + n); fns.insert(fns.end(), got.begin(), got.end());
    }
    return fns;
}

std::vector<FnP> ReadCoff(const std::string& d, const std::string& obj) {
    std::vector<FnP> out; if (Unusable(d)) return out;
    uint16_t nsec = Rd<uint16_t>(d, 2), opt = Rd<uint16_t>(d, 16); uint32_t symoff = Rd<uint32_t>(d, 8), nsym = Rd<uint32_t>(d, 12);
    if ((uint64_t)symoff + 18ull * nsym > d.size()) return out;
    size_t strs = symoff + 18 * (size_t)nsym;
    struct Sym { std::string name; uint32_t val = 0; int16_t sec = 0; uint16_t type = 0; int key = -1; };
    std::unordered_map<uint32_t, Sym> syms; std::vector<uint32_t> order;
    for (uint32_t i = 0; i < nsym;) {
        size_t o = symoff + 18 * (size_t)i; Sym s;
        if (Rd<uint32_t>(d, o) == 0) { size_t a = strs + Rd<uint32_t>(d, o + 4); if (a < d.size()) s.name = d.c_str() + a; }
        else { s.name.assign(d, o, 8); while (!s.name.empty() && !s.name.back()) s.name.pop_back(); }
        s.val = Rd<uint32_t>(d, o + 8); s.sec = Rd<int16_t>(d, o + 12); s.type = Rd<uint16_t>(d, o + 14);
        s.key = Intern((uint8_t)d[o + 16] == 2 ? s.name : obj + '\0' + s.name);
        order.push_back(i); syms.emplace(i, std::move(s)); i += 1 + (uint8_t)d[o + 17];
    }
    for (int k = 0; k < nsec; ++k) {
        size_t o = 20 + (size_t)opt + 40 * (size_t)k;
        uint32_t size = Rd<uint32_t>(d, o + 16), raw = Rd<uint32_t>(d, o + 20), rel = Rd<uint32_t>(d, o + 24), flags = Rd<uint32_t>(d, o + 36); uint32_t nrel = Rd<uint16_t>(d, o + 32);
        if (!(flags & 0x20) || !size || !raw || (uint64_t)raw + size > d.size()) continue;
        uint32_t r0 = 0; if ((flags & 0x01000000) && nrel == 0xFFFF) { nrel = Rd<uint32_t>(d, rel); r0 = 1; }   // more than 65535: the count is in the first one
        std::string code = d.substr(raw, size); std::vector<Rel> rs;
        for (uint32_t r = r0; r < nrel; ++r) {
            uint32_t at = Rd<uint32_t>(d, rel + 10 * (size_t)r), s = Rd<uint32_t>(d, rel + 10 * (size_t)r + 4); uint16_t t = Rd<uint16_t>(d, rel + 10 * (size_t)r + 8);
            int w = t == 1 ? 8 : 4; auto it = syms.find(s); if ((uint64_t)at + (uint64_t)w > size || it == syms.end()) continue;
            int64_t add = w == 8 ? Rd<int64_t>(code, at) : Rd<int32_t>(code, at);
            rs.push_back({ at, w, t, it->second.key, add }); memset(&code[at], 0, (size_t)w);
        }
        std::stable_sort(rs.begin(), rs.end(), [](const Rel& a, const Rel& b) { return a.at < b.at; });
        std::vector<const Sym*> st; for (uint32_t i : order) { auto& s = syms[i]; if (s.sec == k + 1 && s.type == 0x20) st.push_back(&s); }
        std::sort(st.begin(), st.end(), [](const Sym* a, const Sym* b) { return a->val != b->val ? a->val < b->val : a->name < b->name; });
        for (size_t q = 0; q < st.size(); ++q) {
            uint32_t v = st[q]->val, end = q + 1 < st.size() ? st[q + 1]->val : size; if (v > size || end > size) continue;
            auto f = std::make_shared<Fn>(); f->name = st[q]->name; f->key = st[q]->key; f->obj = obj; f->code = code.substr(v, end - v);
            uint32_t fields = 0; for (auto& r : rs) if (r.at >= v && r.at < end) { f->rel.push_back({ r.at - v, r.width, r.type, r.sym, r.add }); fields += (uint32_t)r.width; }
            f->fixed = f->code.size() > fields ? (uint32_t)f->code.size() - fields : 0; out.push_back(f);
        }
    }
    return out;
}

bool Image::Load(const std::string& path, std::string& err) {
    std::ifstream f(path, std::ios::binary); if (!f) { err = "cannot read " + path; return false; }
    d.assign(std::istreambuf_iterator<char>(f), {}); uint32_t e = Rd<uint32_t>(d, 0x3C);
    if (d.compare(0, 2, "MZ") != 0 || e > d.size() || d.compare(e, 4, std::string("PE\0\0", 4)) != 0) { err = path + " is not a Windows program"; return false; }
    if (Rd<uint16_t>(d, e + 24) != 0x20B) { err = path + " is not a 64-bit program"; return false; }
    uint16_t n = Rd<uint16_t>(d, e + 6), opt = Rd<uint16_t>(d, e + 20); base = Rd<uint64_t>(d, e + 48);
    for (int i = 0; i < n; ++i) {
        size_t o = e + 24 + (size_t)opt + 40 * (size_t)i; uint32_t vs = Rd<uint32_t>(d, o + 8), va = Rd<uint32_t>(d, o + 12), rs = Rd<uint32_t>(d, o + 16), rp = Rd<uint32_t>(d, o + 20);
        if ((Rd<uint32_t>(d, o + 36) & 0x20000000) && rp < d.size()) text.push_back({ va, d.substr(rp, std::min(rs, vs)) });
    }
    return true;
}
const char* Image::At(uint32_t rva, size_t n) const {
    for (auto& t : text) if (t.first <= rva && (uint64_t)rva + n <= (uint64_t)t.first + t.second.size()) return t.second.data() + (rva - t.first);
    return nullptr;
}
void Image::SetStarts(const std::set<uint32_t>& s) {
    starts.clear(); heads.clear(); starts.insert(s.begin(), s.end());
    for (uint32_t x : s) if (const char* b = At(x, kHead)) { uint32_t h; memcpy(&h, b, 4); heads[h].push_back(x); }
}

Result MatchAll(const Image& img, const std::vector<FnP>& fns) {
    Result R; R.st.compiled = fns.size();
    struct Cand { FnP f; std::vector<uint32_t> at; std::vector<std::vector<std::pair<int, int64_t>>> refs; };   // refs: per place
    std::vector<Cand> cand;
    for (auto& f : fns) {
        f->at = -1; f->also.clear(); if (f->fixed < 1) continue;
        auto c = Places(img, *f);
        c.erase(std::remove_if(c.begin(), c.end(), [&](uint32_t x) { auto it = img.sizes.find(x); return it != img.sizes.end() && it->second && !(it->second <= f->code.size() && f->code.size() <= it->second + 15); }), c.end());
        if (c.empty()) continue;
        Cand k{ f, std::move(c), {} }; for (uint32_t x : k.at) k.refs.push_back(Refs(img, *f, x));
        cand.push_back(std::move(k));
    }
    Where where; std::unordered_map<uint32_t, FnP> taken; std::vector<uint32_t> takenOrder;
    auto accept = [&](const FnP& f, uint32_t rva) {
        f->at = rva; taken[rva] = f; takenOrder.push_back(rva); where.vote(f->key, rva);
        for (auto& r : Refs(img, *f, rva)) where.vote(r.first, r.second);
    };
    // place -> the different functions that fit it (one symbol compiled into several objects is one function)
    using Rivals = std::unordered_map<uint32_t, std::set<int>>;
    Rivals alone; for (auto& c : cand) for (uint32_t x : c.at) alone[x].insert(c.f->key);
    for (auto& c : cand) if (c.at.size() == 1 && c.f->fixed >= kStrong && !taken.count(c.at[0]) && alone[c.at[0]].size() == 1) accept(c.f, c.at[0]);
    R.st.alone = taken.size();
    for (;;) {
        bool moved = false; struct Fit { FnP f; std::vector<std::pair<uint32_t, int>> at; }; std::vector<Fit> fitting; Rivals at;
        for (auto& c : cand) {
            if (c.f->at >= 0) continue;
            int64_t own = 0; bool haveOwn = where.known(c.f->key, own); Fit fit{ c.f, {} };
            for (size_t i = 0; i < c.at.size(); ++i) {
                uint32_t x = c.at[i]; if (taken.count(x) || (haveOwn && own != x)) continue;
                size_t agree = 0; bool no = false; int64_t k;
                for (auto& r : c.refs[i]) if (where.known(r.first, k)) { if (k != r.second) { no = true; break; } ++agree; }
                if (no) continue;
                // how well it is tied to the place: 3 its own name leads here, 2 everything it mentions agrees, 1 something does
                fit.at.push_back({ x, haveOwn ? 3 : !c.refs[i].empty() && agree == c.refs[i].size() ? 2 : agree ? 1 : 0 });
            }
            if (fit.at.empty()) continue;
            for (auto& x : fit.at) at[x.first].insert(c.f->key);
            fitting.push_back(std::move(fit));
        }
        for (auto& f : fitting) for (auto& x : f.at) if (x.second == 3) { if (!taken.count(x.first)) { accept(f.f, x.first); moved = true; } break; }   // named by its callers: certain
        if (moved) continue;
        auto only = [](const Fit& f, int least, int most, uint32_t& x) { int n = 0; for (auto& y : f.at) if (y.second >= least && y.second <= most) { x = y.first; ++n; } return n == 1; };
        uint32_t x = 0;
        for (auto& f : fitting)                                                         // the only function that fits its only place
            if (only(f, 1, 3, x) && !taken.count(x) && at[x].size() == 1 && (f.at.size() == 1 || f.f->fixed >= 12)) { accept(f.f, x); moved = true; }
        if (moved) continue;
        int64_t k;
        for (auto& f : fitting)                                                         // several functions with the same code and the same callees: the linker keeps one for all
            if (only(f, 2, 2, x) && !taken.count(x) && f.f->fixed >= 12 && !where.known(f.f->key, k)) { accept(f.f, x); moved = true; }
        if (!moved) break;
    }
    R.st.byReference = taken.size() - R.st.alone;
    for (uint32_t rva : takenOrder) {                                                   // a match the others contradict is not one
        FnP& f = taken[rva]; int64_t k; bool no = where.known(f->key, k) && k != f->at;
        if (!no) for (auto& r : Refs(img, *f, rva)) if (where.known(r.first, k) && k != r.second) { no = true; break; }
        if (no) { f->at = -1; ++R.st.contradicted; } else R.ok.push_back(f);
    }
    // other functions the same bytes could be: identical code (the linker folds such functions into one), and nothing says no
    for (auto& c : cand) for (size_t i = 0; i < c.at.size(); ++i) {
        uint32_t x = c.at[i]; auto it = taken.find(x); if (it == taken.end()) continue;
        Fn& g = *it->second; if (g.at < 0 || g.key == c.f->key || g.name == c.f->name || (c.f->at >= 0 && c.f->at != x)) continue;
        int64_t k; bool no = where.known(c.f->key, k) && k != x;
        for (auto& r : c.refs[i]) if (!no && where.known(r.first, k) && k != r.second) no = true;
        if (!no && std::find(g.also.begin(), g.also.end(), c.f->name) == g.also.end()) g.also.push_back(c.f->name);
    }
    for (auto& f : R.ok) {
        bool p = where.total(f->key) > 1; if (!p) for (auto& r : Refs(img, *f, (uint32_t)f->at)) if (where.total(r.first) > 1) { p = true; break; }
        R.st.crossChecked += p;
    }
    // where the library's other functions must be: referenced there, but the bytes differ (flags, an assembler version)
    std::unordered_map<uint32_t, size_t> seen;
    for (auto& f : fns) {
        int64_t a; if (f->at >= 0 || !where.known(f->key, a) || a < 0 || a > 0xFFFFFFFFll || !img.starts.count((uint32_t)a) || taken.count((uint32_t)a)) continue;
        auto it = seen.emplace((uint32_t)a, R.near.size()); if (it.second) R.near.push_back({ (uint32_t)a, f }); else R.near[it.first->second].second = f;
    }
    return R;
}

} // namespace libmatch
