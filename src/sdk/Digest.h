#pragma once
// sdk/Digest.h -- call-chain digests: for an entry point, a short report that reads as a summary: the callee tree (depth 3),
// the classes it touches, the fields it reads and writes (by name where a class is known), its strings and constants.
#include "TypesApply.h"
#include "TypesInfer.h"
#include "Tidy3.h"

namespace sdkverb {

struct DigestCtx {
    Ctx* C = nullptr; const std::map<uint32_t, std::string>* nm = nullptr; const Tidy* T = nullptr; std::map<std::pair<uint32_t, int>, std::string> argCls;
    std::map<std::string, std::map<int64_t, std::string>> flat;      // class -> offset -> "member" (own + inherited fields)
    libsig::Image im; csh h = 0; bool ok = false;
    ~DigestCtx() { if (ok) cs_close(&h); }
};

inline bool InitDigest(DigestCtx& D, Ctx& C, const std::map<uint32_t, std::string>& nm, const Tidy& T) {
    D.C = &C; D.nm = &nm; D.T = &T; std::string err; if (!D.im.Load(C.L.path, err) || cs_open(CS_ARCH_X86, CS_MODE_64, &D.h) != CS_ERR_OK) return false; cs_option(D.h, CS_OPT_DETAIL, CS_OPT_ON); D.ok = true;
    if (auto* t = static_cast<SdkTypes*>(C.typesDb.get())) D.argCls = t->argCls;
    if (Stitched* S = StitchedOf(C)) { std::map<std::string, const sdk::HkClass*> by; for (auto& c : S->classes) by[c.name] = &c;
        for (auto& c : S->classes) { auto& m = D.flat[sdk::Ident(c.name)]; std::vector<const sdk::HkClass*> chain; for (const sdk::HkClass* k = &c; k && chain.size() < 32;) { chain.push_back(k); auto p = by.find(k->parentName); k = (p == by.end() || k->parentName.empty()) ? nullptr : p->second; }
            for (auto it = chain.rbegin(); it != chain.rend(); ++it) for (auto& mm : (*it)->mem) if (!mm.name.empty()) m[mm.offset] = mm.name; } }
    return true;
}

inline std::string FieldName(const DigestCtx& D, const std::string& cls, int64_t off) {
    auto c = D.flat.find(cls); if (c != D.flat.end()) { auto it = c->second.upper_bound(off); if (it != c->second.begin()) { --it; if (it->first == off) return cls + "." + it->second; if (off - it->first < 16) return cls + "." + it->second + "+" + std::to_string(off - it->first); } }
    char b[32]; snprintf(b, sizeof b, "+0x%llX", (unsigned long long)off); return cls + b;
}

inline std::string DigestOf(DigestCtx& D, size_t f, int depth) {
    const sdk::Input& I = D.C->L.in; std::ostringstream o; auto nameOf = [&](size_t g) { auto it = D.nm->find(I.fb[g]); if (it != D.nm->end()) return it->second; char b[32]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(I.base + I.fb[g])); return std::string(b); };
    std::set<size_t> seen; std::vector<std::pair<size_t, int>> tree; std::function<void(size_t, int)> walk = [&](size_t g, int d) { if (!seen.insert(g).second) return; tree.push_back({ g, d }); if (d >= depth) return;
        std::vector<uint32_t> cs; for (uint32_t t : I.out[g]) if (D.C->isMem[t] && !sdk::IsHub(I, t) && I.size(t) > 8) cs.push_back(t);
        std::sort(cs.begin(), cs.end(), [&](uint32_t a, uint32_t b) { return I.size(a) > I.size(b); }); if (cs.size() > 8) cs.resize(8); for (uint32_t t : cs) walk(t, d + 1); };
    walk(f, 0);
    std::set<std::string> rd, wr, classes; std::set<std::string> strs; std::set<uint64_t> imms; std::set<std::string> subs;
    for (auto& tn : tree) { size_t g = tn.first; ArgUse u = ScanArgUse(D.h, D.im, I.fb[g], I.fe[g]);
        bool any = false; for (int a = 1; a <= 4; ++a) if (D.argCls.count({ I.fb[g], a - 1 })) any = true;
        for (int a = 1; a <= 4; ++a) { auto ac = D.argCls.find({ I.fb[g], a - 1 }); std::string cl; bool guess = false;
            if (ac != D.argCls.end()) cl = ac->second; else if (!any && a == 1 && !D.T->cls[g].empty() && D.flat.count(D.T->cls[g])) { cl = D.T->cls[g]; guess = true; }   // a method filed under a class: `this` is argument 1
            if (cl.empty()) continue; classes.insert(cl + (guess ? "?" : ""));
            for (int64_t off : u.rd[a]) rd.insert(FieldName(D, cl, off)); for (int64_t off : u.wr[a]) wr.insert(FieldName(D, cl, off)); }
        if (tn.second <= 1) { for (uint64_t v : u.imm) imms.insert(v); for (uint32_t id : I.strs[g]) if (I.strText[id].size() >= 4 && strs.size() < 8) strs.insert(sdk::Clip(I.strText[id], 70)); }
        if (!D.T->sub[g].empty()) subs.insert(D.T->sub[g]); }
    o << "### `" << nameOf(f) << "` " << Hex(I.fb[f]) << " (" << I.size(f) << " bytes, " << I.in[f].size() << " callers" << (D.T->cls[f].empty() ? "" : ", class " + D.T->cls[f]) << (D.T->sub[f].empty() ? "" : ", " + D.T->sub[f]) << ")\n\n";
    o << "- callers:"; size_t k = 0; for (uint32_t c : I.in[f]) { if (k++ >= 6) { o << " ..."; break; } o << " `" << nameOf(c) << "`" << (D.C->isMem[c] ? "" : " (outside)"); } o << "\n- calls (depth " << depth << "):\n";
    for (auto& tn : tree) if (tn.second > 0) o << std::string((size_t)tn.second * 2, ' ') << "- `" << nameOf(tn.first) << "` " << I.size(tn.first) << "b\n";
    auto join = [&](const std::set<std::string>& s, size_t lim) { std::string r; size_t n = 0; for (auto& x : s) { if (n++ >= lim) { r += " ..."; break; } r += (r.empty() ? "" : ", ") + x; } return r.empty() ? std::string("-") : r; };
    o << "- classes touched: " << join(classes, 8) << "\n- fields read: " << join(rd, 14) << "\n- fields written: " << join(wr, 14) << "\n- subsystems: " << join(subs, 6) << "\n- strings: " << join(strs, 6) << "\n- constants:";
    size_t n = 0; for (uint64_t v : imms) { if (n++ >= 8) { o << " ..."; break; } float fl; uint32_t b32 = (uint32_t)v; memcpy(&fl, &b32, 4); char bb[64]; if ((b32 >> 23 & 0xFF) > 100 && (b32 >> 23 & 0xFF) < 150) snprintf(bb, sizeof bb, " 0x%llX(~%g)", (unsigned long long)v, fl); else snprintf(bb, sizeof bb, " 0x%llX", (unsigned long long)v); o << bb; }
    if (!n) o << " -"; o << "\n\n"; return o.str();
}

} // namespace sdkverb
