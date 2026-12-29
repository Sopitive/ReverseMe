#pragma once
// sdk/Load.h -- fill an sdk::Input from a module: the persistent index (functions, call edges, string
// references, indirect tables), the name provider and the mapped image. Included INTO Cli.cpp (uses
// OpenIndexFor, LoadPeImage, rmnames); not standalone.
#include "Input.h"
#include "IndirectEdges.h"

namespace sdk {

struct Loaded {
    Input in; std::string modName, path, sha;
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    bool loadedNames = false;
};

inline bool Load(const std::string& modTok, const std::string& dll, Loaded& L, bool wantNames = true) {
    uint64_t base = 0;
    if (!AnnotTarget(modTok, dll, L.modName, L.path, base, L.sha)) return false;
    bincache::View v; std::string sha2; uint64_t b2 = 0;
    if (!OpenIndexFor(L.modName, L.path, v, sha2, b2)) return false;
    Input& I = L.in; I.base = base;
    uint32_t N = v.hdr->fnCount;
    std::vector<uint32_t> ord(N); for (uint32_t i = 0; i < N; ++i) ord[i] = i;
    std::sort(ord.begin(), ord.end(), [&](uint32_t a, uint32_t b) { return v.fns[a].begin < v.fns[b].begin; });
    for (uint32_t k = 0; k < N; ++k) { const auto& fe = v.fns[ord[k]];
        if (!I.fb.empty() && fe.begin == I.fb.back()) continue;            // duplicate start
        I.fb.push_back(fe.begin); I.fe.push_back(fe.end > fe.begin ? fe.end : fe.begin + fe.size); }
    size_t n = I.fb.size(); I.out.assign(n, {}); I.in.assign(n, {}); I.strs.assign(n, {});
    I.name.assign(n, ""); I.nameBy.assign(n, ""); I.fnTables.assign(n, {}); I.dataIn.assign(n, {}); I.disp.assign(n, {}); I.glob.assign(n, {}); I.vslot.assign(n, {});
    std::map<std::string, uint32_t> sid;
    for (size_t i = 0; i < n; ++i) {
        const bincache::FnEntry* fe = v.find(I.fb[i]); if (!fe) continue;
        uint32_t m = 0; const int64_t* a = v.span(*fe, bincache::SP_CALL, m);
        for (uint32_t k = 0; k < m; ++k) { int t = I.fnAt((uint32_t)a[k]); if (t >= 0 && (size_t)t != i) I.out[i].push_back((uint32_t)t); }
        std::sort(I.out[i].begin(), I.out[i].end()); I.out[i].erase(std::unique(I.out[i].begin(), I.out[i].end()), I.out[i].end());
        for (uint32_t t : I.out[i]) I.in[t].push_back((uint32_t)i);
        { uint32_t vn = 0; const int64_t* vv = v.span(*fe, bincache::SP_VSLOT, vn); for (uint32_t k = 0; k < vn; ++k) if (vv[k] >= 0 && vv[k] < 0x800) I.vslot[i].push_back((uint16_t)vv[k]); }
        { uint32_t gn = 0; const int64_t* gv = v.span(*fe, bincache::SP_GLOBAL, gn); for (uint32_t k = 0; k < gn; ++k) I.glob[i].push_back((uint32_t)gv[k]); }
        { uint32_t dn = 0; const int64_t* dv = v.span(*fe, bincache::SP_DISP_ALL, dn);
          for (uint32_t k = 0; k < dn; ++k) if (dv[k] >= 0x8 && dv[k] < 0x2000) I.disp[i].push_back((uint16_t)dv[k]); }
        for (uint32_t k = 0; k < fe->strCnt; ++k) { const char* s = v.str(*fe, k); if (!s || !*s) continue;
            auto it = sid.find(s); uint32_t id;
            if (it == sid.end()) { id = (uint32_t)I.strText.size(); sid[s] = id; I.strText.push_back(s); } else id = it->second;
            I.strs[i].push_back(id); }
        std::sort(I.strs[i].begin(), I.strs[i].end()); I.strs[i].erase(std::unique(I.strs[i].begin(), I.strs[i].end()), I.strs[i].end());
    }
    // data tables: every (table rva) -> the functions stored in it; data_ptr cells record their cell rva
    std::map<uint32_t, std::vector<uint32_t>> tab;
    for (uint64_t k = 0; v.ind && k < v.hdr->indCount; ++k) { const bincache::IndRec& r = v.ind[k];
        int d = I.fnStart(r.dst); if (d < 0) continue;
        if (r.kind == iedge::K_DATAPTR && r.site) I.dataIn[(size_t)d].push_back(r.site);
        if ((r.kind == iedge::K_TABLE || r.kind == iedge::K_VTSLOT) && r.aux) { tab[r.aux].push_back((uint32_t)d); I.vtab[r.aux].push_back({ r.slot, (uint32_t)d }); } }
    for (auto& kv : tab) { auto& t = kv.second; std::sort(t.begin(), t.end()); t.erase(std::unique(t.begin(), t.end()), t.end());
        if (t.size() < 2) continue;
        uint32_t id = (uint32_t)I.tables.size(); I.tables.push_back(t); for (uint32_t f : t) I.fnTables[f].push_back(id); }
    if (wantNames) { const rmnames::Provider& P = rmnames::For(L.modName, L.path, base);
        for (auto& kv : P.best) { int f = I.fnStart(kv.first); if (f < 0 || rmnames::IsAutoName(kv.second.name)) continue;
            I.name[(size_t)f] = kv.second.name; I.nameBy[(size_t)f] = kv.second.by; } L.loadedNames = true; }
    if (!LoadPeImage(L.path, L.img, L.secs)) { std::cerr << "[ERROR] cannot read " << L.path << "\n"; return false; }
    for (auto& s : L.secs) if (!(s.ch & 0x20000000u) && s.rs) I.dataRanges.push_back({ s.va, std::min(s.rs, s.vs ? s.vs : s.rs) });
    { uint32_t e = 0; if (L.img.size() > 0x40) memcpy(&e, &L.img[0x3C], 4);
      if (e && (size_t)e + 168 <= L.img.size()) { memcpy(&I.excRva, &L.img[e + 24 + 112 + 24], 4); memcpy(&I.excSize, &L.img[e + 24 + 112 + 28], 4); } }
    Loaded* Lp = &L;
    auto secOf = [Lp](uint32_t r) -> const ExSec* { for (auto& s : Lp->secs) if (r >= s.va && r < s.va + (std::max)(s.vs, s.rs)) return &s; return nullptr; };
    I.rd = [Lp, secOf](uint32_t r, void* d, size_t k) { const ExSec* s = secOf(r); if (!s) return false; uint32_t o = r - s->va;
        if ((uint64_t)o + k > s->rs) return false; size_t fo = (size_t)s->rp + o; if (fo + k > Lp->img.size()) return false; memcpy(d, &Lp->img[fo], k); return true; };
    I.isCode = [secOf](uint32_t r) { const ExSec* s = secOf(r); return s && (s->ch & 0x20000000u); };
    I.cstr = [Lp, secOf](uint32_t r) { std::string o; const ExSec* s = secOf(r); if (!s) return o; uint32_t off = r - s->va;
        for (; off < s->rs && o.size() < 200; ++off) { size_t fo = (size_t)s->rp + off; if (fo >= Lp->img.size()) break; char c = (char)Lp->img[fo];
            if (!c) return o; if ((unsigned char)c < 0x20 || (unsigned char)c > 0x7E) return std::string(); o += c; } return std::string(); };
    return true;
}

} // namespace sdk
