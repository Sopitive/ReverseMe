#pragma once
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
// =============================================================================
// ClassModel.h -- the MSVC RTTI class model  (BENCHMARK R9)
//
//   classes <module> [pattern] [--max N | --all] [--json]
//   class   <module> <ClassName | vtable addr> [--json]
//
// Getting from `c_http_post_stream` to its methods used to take five calls and hand
// arithmetic (findstr the TypeDescriptor, dataxref it, COL = ref - 0xC, bytesearch the
// COL, vtable). Every x64 COL is self-describing, so the whole model is one scan:
//
//   vtable[-1] -> COL {sig=1, offset, cdOffset, pTD, pCHD, pSelf}      (RVAs, x64)
//   CHD {sig, attributes, numBaseClasses, pBaseClassArray}
//   BCD {pTD, numContainedBases, PMD{mdisp,pdisp,vdisp}, attributes}   array[0] = the class
//
// The BCD array is the class's base tree in depth-first pre-order; numContainedBases is
// each node's subtree size, which is enough to recover the DIRECT bases. A class has one
// vtable per polymorphic subobject: COL.offset is that subobject's offset, which matches
// a base's PMD.mdisp -- that is how a secondary vtable is paired with the base it overrides.
//
// Included by Cli.cpp after NativeBridge.h (uses LoadPeImage, ExSec, FindModulePath,
// ResolveModuleName, rmnames, JsonEsc). Not a standalone header.
// =============================================================================

namespace clsm {

struct Vt { uint32_t rva = 0, col = 0, offset = 0, slots = 0; std::vector<uint32_t> fns; };
struct Base { std::string name; uint32_t td = 0, mdisp = 0, contained = 0, attrs = 0; int pdisp = -1; bool direct = false; };
struct Cls {
    std::string name, decorated, kind; uint32_t td = 0, chd = 0, chdAttrs = 0;
    std::vector<Vt> vts;                 // sorted by offset
    std::vector<Base> bases;             // all ancestors in BCD order (array[1..])
    std::vector<std::string> derived;    // classes that list this one as a DIRECT base
};

// ".?AVc_foo@ns@@" -> "ns::c_foo"; templates ("?$name@args@@") -> "name<args>" (args left decorated).
inline std::string DecodeTd(const std::string& dec, std::string& kind) {
    kind = "class"; std::string b = dec;
    if (b.rfind(".?A", 0) == 0 && b.size() > 4) { char t = b[3]; kind = t == 'U' ? "struct" : t == 'W' ? "enum" : "class"; b = b.substr(4); }
    if (b.size() >= 2 && b.compare(b.size() - 2, 2, "@@") == 0) b.resize(b.size() - 2);
    std::vector<std::string> parts; size_t i = 0;
    while (i < b.size()) {
        if (b.compare(i, 2, "?$") == 0) {                       // template: name@args...@ -- keep the name, elide args
            size_t e = b.find('@', i + 2); if (e == std::string::npos) { parts.push_back(b.substr(i)); break; }
            // the argument list runs to the next "@@" (loose for nested templates); kept in its
            // decorated spelling so two instantiations never print the same name
            size_t z = b.find("@@", e + 1);
            std::string args = b.substr(e + 1, z == std::string::npos ? std::string::npos : z - e - 1);
            parts.push_back(b.substr(i + 2, e - i - 2) + "<" + args + ">");
            i = (z == std::string::npos) ? b.size() : z + 2; continue; }
        size_t e = b.find('@', i);
        parts.push_back(b.substr(i, e == std::string::npos ? std::string::npos : e - i));
        if (e == std::string::npos) break; i = e + 1;
    }
    std::string q; for (size_t k = parts.size(); k-- > 0; ) { if (parts[k].empty()) continue; if (!q.empty()) q += "::"; q += parts[k]; }
    return q.empty() ? dec : q;
}

struct Model {
    uint64_t base = 0;
    std::map<std::string, Cls> byName;                   // display name -> class (decorated name breaks ties)
    std::map<uint32_t, std::string> nameOfTd;
    std::map<uint32_t, std::pair<std::string, size_t>> vtIndex;   // vtable rva -> (class, vt index)

    bool build(const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint64_t imageBase) {
        base = imageBase;
        auto secOf = [&](uint32_t r) -> const ExSec* { for (auto& s : secs) if (r >= s.va && r < s.va + (std::max)(s.vs, s.rs)) return &s; return nullptr; };
        auto rd = [&](uint32_t r, void* d, size_t n) -> bool { const ExSec* s = secOf(r); if (!s) return false; uint32_t o = r - s->va;
            if (o + n > s->rs) return false; size_t fo = (size_t)s->rp + o; if (fo + n > img.size()) return false; memcpy(d, &img[fo], n); return true; };
        auto u32 = [&](uint32_t r) { uint32_t v = 0; rd(r, &v, 4); return v; };
        auto isCode = [&](uint64_t va) { if (va < base) return false; const ExSec* s = secOf((uint32_t)(va - base)); return s && (s->ch & 0x20000000u); };
        auto tdName = [&](uint32_t td) -> std::string { std::string n; char c = 0;
            for (uint32_t i = 0; i < 1024 && rd(td + 0x10 + i, &c, 1) && c; ++i) n += c; return n; };
        auto validCol = [&](uint32_t col) { return u32(col) == 1 && u32(col + 0x14) == col && u32(col + 0xC) != 0; };
        auto clsFor = [&](uint32_t td) -> Cls& {
            auto it = nameOfTd.find(td);
            if (it != nameOfTd.end()) return byName[it->second];
            std::string dec = tdName(td), kind, nm = DecodeTd(dec, kind);
            if (byName.count(nm) && byName[nm].td != td) nm += " [" + dec + "]";   // distinct types, same display
            nameOfTd[td] = nm; Cls& c = byName[nm]; c.name = nm; c.decorated = dec; c.kind = kind; c.td = td; return c; };
        for (auto& s : secs) {
            if (s.ch & 0x20000000u) continue;
            uint32_t end = s.va + (std::min)(s.rs, (std::max)(s.vs, s.rs));
            for (uint32_t r = (s.va + 7) & ~7u; r + 16 <= end; r += 8) {
                uint64_t meta = 0, first = 0;
                if (!rd(r, &meta, 8) || meta < base || meta - base > 0xFFFFFFFFull) continue;
                uint32_t col = (uint32_t)(meta - base);
                if (!validCol(col)) continue;
                if (!rd(r + 8, &first, 8) || !isCode(first)) continue;
                Vt v; v.rva = r + 8; v.col = col; v.offset = u32(col + 4);
                uint64_t q = 0; uint32_t p = v.rva;
                while (p + 8 <= end && rd(p, &q, 8) && isCode(q)) { v.fns.push_back((uint32_t)(q - base)); p += 8; }
                v.slots = (uint32_t)v.fns.size();
                uint32_t td = u32(col + 0xC), chd = u32(col + 0x10);
                Cls& c = clsFor(td);
                if (!c.chd && chd) {
                    c.chd = chd; c.chdAttrs = u32(chd + 4);
                    uint32_t nb = u32(chd + 8), arr = u32(chd + 0xC);
                    if (nb > 0 && nb < 256 && arr) {
                        std::vector<Base> all;
                        for (uint32_t k = 0; k < nb; ++k) { uint32_t bcd = u32(arr + 4 * k); if (!bcd) break;
                            Base b; b.td = u32(bcd); b.contained = u32(bcd + 4); b.mdisp = u32(bcd + 8); b.pdisp = (int)u32(bcd + 0xC); b.attrs = u32(bcd + 0x14);
                            all.push_back(b); }
                        // direct bases: children of node 0 in the pre-order tree
                        for (size_t k = 1; k < all.size(); ) { all[k].direct = true; k += 1 + all[k].contained; }
                        for (size_t k = 1; k < all.size(); ++k) { all[k].name = clsFor(all[k].td).name; c.bases.push_back(all[k]); }
                    }
                }
                Cls& c2 = byName[nameOfTd[td]];
                c2.vts.push_back(v);
                r = p - 8;
            }
        }
        for (auto& kv : byName) {
            std::sort(kv.second.vts.begin(), kv.second.vts.end(), [](const Vt& a, const Vt& b) { return a.offset < b.offset || (a.offset == b.offset && a.rva < b.rva); });
            for (size_t i = 0; i < kv.second.vts.size(); ++i) vtIndex[kv.second.vts[i].rva] = { kv.first, i };
            for (auto& b : kv.second.bases) if (b.direct) { auto it = byName.find(b.name); if (it != byName.end()) it->second.derived.push_back(kv.first); }
        }
        return true;
    }
    const Cls* find(const std::string& q) const {
        auto it = byName.find(q); if (it != byName.end()) return &it->second;
        std::string l = rmnames::Lower(q);
        for (auto& kv : byName) if (rmnames::Lower(kv.first) == l || rmnames::Lower(kv.second.decorated) == l) return &kv.second;
        return nullptr;
    }
    // the vtable of `base` that a subobject at `offset` of a derived class overrides
    const Vt* baseVt(const Cls& b, uint32_t relOffset) const {
        for (auto& v : b.vts) if (v.offset == relOffset) return &v; return nullptr; }
};

} // namespace clsm

namespace clsm {

struct Loaded { std::string module, path; uint64_t base = 0; std::vector<uint8_t> img; std::vector<ExSec> secs; Model m; };
inline bool Load(const std::string& modTok, const std::string& dll, Loaded& L) {
    L.module = ResolveModuleName(TrimCopy(modTok));
    if (!dll.empty()) { L.path = dll; if (!ReadPeImageBase(L.path, L.base)) { std::cerr << "[ERROR] can't read --dll path\n"; return false; } }
    else if (!FindModulePath(L.module, L.path, L.base)) { std::cerr << "[ERROR] couldn't find " << L.module << " on disk. Pass --dll <path>.\n"; return false; }
    if (!LoadPeImage(L.path, L.img, L.secs)) { std::cerr << "[ERROR] couldn't load PE image\n"; return false; }
    return L.m.build(L.img, L.secs, L.base);
}

inline std::string BasesLine(const Cls& c) {
    std::string s;
    for (auto& b : c.bases) if (b.direct) { s += s.empty() ? " : " : ", "; if (b.pdisp != -1) s += "virtual "; s += b.name; }
    return s;
}

// classes <module> [pattern] [--max N | --all] [--json]
inline int RunClasses(int argc, char** argv) {
    std::string dll, pat; bool json = false, all = false; long maxN = 0; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--json") json = true; else if (a == "--all") all = true;
        else if ((a == "--max" || a == "--limit") && i + 1 < argc) maxN = atol(argv[++i]);
        else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme classes <module> [pattern] [--max N=200 | --all] [--json]\n"
                                    "   every RTTI class: vtables, slot count, direct bases (`class <module> <name>` for one)\n"; return rmhelp::UsageHint("classes"); }
    for (size_t i = 1; i < pos.size(); ++i) { if (!pat.empty()) pat += " "; pat += pos[i]; }
    Loaded L; if (!Load(pos[0], dll, L)) return 2;
    std::string pl = rmnames::Lower(pat);
    long cap = all ? 0 : (maxN ? maxN : 200), shown = 0, matched = 0;
    std::ostringstream o; if (json) o << "{\"module\":\"" << JsonEsc(L.module) << "\",\"classes\":[";
    for (auto& kv : L.m.byName) {
        const Cls& c = kv.second;
        if (!pl.empty() && rmnames::Lower(c.name).find(pl) == std::string::npos) continue;
        ++matched; if (cap && shown >= cap) continue; ++shown;
        uint32_t prim = c.vts.empty() ? 0 : c.vts[0].rva, slots = c.vts.empty() ? 0 : c.vts[0].slots;
        if (json) {
            o << (shown > 1 ? "," : "") << "{\"name\":\"" << JsonEsc(c.name) << "\",\"decorated\":\"" << JsonEsc(c.decorated) << "\",\"kind\":\"" << c.kind
              << "\",\"vtables\":" << c.vts.size() << ",\"primary_vtable\":\"0x" << std::hex << std::uppercase << prim << std::dec << "\",\"slots\":" << slots << ",\"bases\":[";
            size_t k = 0; for (auto& b : c.bases) if (b.direct) o << (k++ ? "," : "") << "\"" << JsonEsc(b.name) << "\"";
            o << "],\"derived\":" << c.derived.size() << "}";
        } else
            printf("  %-56s vt %s+0x%-8X %3u slot(s)%s%s%s\n", (c.kind + " " + c.name).c_str(), L.module.c_str(), prim, slots,
                   c.vts.size() > 1 ? (" +" + std::to_string(c.vts.size() - 1) + " vt").c_str() : "",
                   BasesLine(c).c_str(), c.derived.empty() ? "" : ("   <- " + std::to_string(c.derived.size()) + " derived").c_str());
    }
    if (json) { o << "],\"matched\":" << matched << ",\"shown\":" << shown << "}\n"; std::cout << o.str(); return 0; }
    printf("// classes %s%s: %ld of %zu RTTI class(es) (from every COL; bases without a vtable have none)\n", L.module.c_str(), pat.empty() ? "" : (" ~ \"" + pat + "\"").c_str(), matched, L.m.byName.size());
    if (shown < matched) printf("// ... %ld more (capped at %ld; --max N or --all)\n", matched - shown, cap);
    return 0;
}
} // namespace clsm

namespace clsm {
// class <module> <ClassName | vtable addr> [--json]
inline int RunClass(int argc, char** argv) {
    std::string dll; bool json = false; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i]; else if (a == "--json") json = true; else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme class <module> <ClassName | vtable addr> [--json]\n"
                                       "   hierarchy, vtable(s), slot -> function with inherited/override/new marks\n"; return rmhelp::UsageHint("class"); }
    std::string q; for (size_t i = 1; i < pos.size(); ++i) { if (!q.empty()) q += " "; q += pos[i]; }
    Loaded L; if (!Load(pos[0], dll, L)) return 2;
    const Cls* c = L.m.find(q);
    if (!c) {   // a vtable address (or a name that resolves to one)
        uint32_t r = 0; std::string err;
        if (rmnames::Resolve(rmnames::For(L.module, L.path, L.base), q, r, err)) {
            auto it = L.m.vtIndex.find(r); if (it != L.m.vtIndex.end()) c = &L.m.byName.at(it->second.first); }
    }
    if (!c) {
        std::vector<std::string> near; std::string l = rmnames::Lower(q);
        for (auto& kv : L.m.byName) if (rmnames::Lower(kv.first).find(l) != std::string::npos) { near.push_back(kv.first); if (near.size() >= 10) break; }
        std::cerr << "[ERROR] no RTTI class '" << q << "' in " << L.module << " (" << L.m.byName.size() << " classes)";
        if (!near.empty()) { std::cerr << "\n        close matches:"; for (auto& n : near) std::cerr << " " << n; }
        std::cerr << "\n"; return 4;
    }
    const auto& P = rmnames::For(L.module, L.path, L.base);
    auto fnName = [&](uint32_t r) { return P.display(r); };
    auto hex = [](uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return std::string(b); };
    // which base a subobject vtable at `off` overrides: the shallowest non-virtual ancestor at that mdisp
    auto providerOf = [&](uint32_t off) -> const Base* {
        for (auto& b : c->bases) if (b.pdisp == -1 && b.mdisp == off) return &b; return nullptr; };
    std::ostringstream o;
    if (json) o << "{\"module\":\"" << JsonEsc(L.module) << "\",\"name\":\"" << JsonEsc(c->name) << "\",\"decorated\":\"" << JsonEsc(c->decorated)
                << "\",\"kind\":\"" << c->kind << "\",\"type_descriptor\":\"" << hex(L.base + c->td) << "\",\"bases\":[";
    else {
        printf("%s %s%s\n", c->kind.c_str(), c->name.c_str(), BasesLine(*c).c_str());
        printf("  decorated %s   TypeDescriptor %s   CHD %s%s\n", c->decorated.c_str(), hex(L.base + c->td).c_str(), hex(L.base + c->chd).c_str(),
               (c->chdAttrs & 3) ? ((c->chdAttrs & 2) ? "  (virtual inheritance)" : "  (multiple inheritance)") : "");
        if (!c->bases.empty()) printf("  ancestors (BCD order; mdisp = subobject offset):\n");
    }
    size_t k = 0;
    for (auto& b : c->bases) {
        if (json) o << (k++ ? "," : "") << "{\"name\":\"" << JsonEsc(b.name) << "\",\"direct\":" << (b.direct ? "true" : "false") << ",\"mdisp\":" << b.mdisp
                    << ",\"virtual\":" << (b.pdisp != -1 ? "true" : "false") << "}";
        else printf("    %s%-50s mdisp +0x%X%s\n", b.direct ? "" : "  ", b.name.c_str(), b.mdisp, b.pdisp != -1 ? "  virtual" : "");
    }
    if (json) { o << "],\"derived\":["; k = 0; for (auto& d : c->derived) o << (k++ ? "," : "") << "\"" << JsonEsc(d) << "\""; o << "],\"vtables\":["; }
    else if (!c->derived.empty()) { printf("  derived (%zu):", c->derived.size()); size_t n = 0;
        for (auto& d : c->derived) { if (n++ >= 12) { printf(" … +%zu", c->derived.size() - 12); break; } printf(" %s", d.c_str()); } printf("\n"); }
    size_t vi = 0;
    for (auto& v : c->vts) {
        const Base* pb = providerOf(v.offset);
        const Cls* bc = pb ? L.m.find(pb->name) : nullptr;
        const Vt* bv = bc ? L.m.baseVt(*bc, 0) : nullptr;
        if (json) o << (vi++ ? "," : "") << "{\"vtable\":\"" << hex(L.base + v.rva) << "\",\"rva\":\"" << hex(v.rva) << "\",\"offset\":" << v.offset
                    << ",\"col\":\"" << hex(L.base + v.col) << "\",\"overrides\":\"" << (bc ? JsonEsc(bc->name) : "") << "\",\"slots\":[";
        else printf("\n  vtable %s (%s+0x%X)  subobject +0x%X  %u slot(s)%s\n", hex(L.base + v.rva).c_str(), L.module.c_str(), v.rva, v.offset, v.slots,
                    bc ? ("   base vtable: " + bc->name).c_str() : "");
        for (size_t i = 0; i < v.fns.size(); ++i) {
            uint32_t f = v.fns[i]; std::string mark = "new";
            if (bv && i < bv->fns.size()) mark = (bv->fns[i] == f) ? "inherited" : "override";
            else if (!bc && !pb && v.offset == 0 && c->bases.empty()) mark = "new";
            std::string nm = fnName(f); bool autoNm = rmnames::IsAutoName(nm);
            char vfn[160]; snprintf(vfn, sizeof vfn, "%s::vf%zu", c->name.c_str(), i);
            if (json) o << (i ? "," : "") << "{\"slot\":" << i << ",\"fn\":\"" << hex(f) << "\",\"name\":\"" << JsonEsc(nm) << "\",\"mark\":\"" << mark << "\"}";
            else printf("    [%3zu] +0x%-3zX %s  %-52s %-9s%s\n", i, i * 8, hex(L.base + f).c_str(), nm.c_str(), mark.c_str(),
                        autoNm ? ("  (" + std::string(vfn) + ")").c_str() : "");
        }
        if (json) o << "]}";
    }
    if (json) { o << "]}\n"; std::cout << o.str(); }
    else printf("\n// marks: inherited = same function as the base vtable's slot; override = base has the slot, different fn; new = beyond the base's slots\n");
    return 0;
}
} // namespace clsm
