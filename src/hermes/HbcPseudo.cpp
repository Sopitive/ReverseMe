// hermes/HbcPseudo.cpp -- Decompiler: parameter names, enclosing-environment chains, entry point.
#include "hermes/HbcStructInt.h"
#include <cstring>
#include <set>
namespace hbc {

std::string Decompiler::ParamName(uint32_t fn, uint32_t k) const {
    int mi = fn < ix_.modOf.size() ? ix_.modOf[fn] : -1;
    if (mi >= 0 && ix_.mods[mi].fn == fn) {
        static const char* const nm[] = { "this", "global", "require", "importDefault", "importAll", "module", "exports", "dependencyMap" };
        if (k < 8) return nm[k];
    }
    return k == 0 ? "this" : "a" + std::to_string(k);
}

const std::map<uint32_t, std::string>& Decompiler::LocalSlots(uint32_t fn) {
    auto it = slotCache_.find(fn); if (it != slotCache_.end()) return it->second;
    if (slotBusy_[fn]) { static const std::map<uint32_t, std::string> none; return none; }
    slotBusy_[fn] = true; FnCtx c(*this, fn); c.Run(); slotBusy_[fn] = false;
    return slotCache_[fn] = c.slotsOut;
}

std::vector<const std::map<uint32_t, std::string>*> Decompiler::ChainOf(uint32_t fn) {
    auto it = chainCache_.find(fn); if (it != chainCache_.end()) return it->second;
    chainCache_[fn] = {};                                               // cycle guard
    uint32_t p = fn < ix_.parent.size() ? ix_.parent[fn] : Index::kNone; std::vector<const std::map<uint32_t, std::string>*> r;
    if (p != Index::kNone) {
        if (histFn_ != p) {                                             // decode the parent once, remember where it creates each closure
            histFn_ = p; hist_.clear(); siteOf_.clear(); const Func& pf = b_.funcs[p]; Insn in; uint32_t off = 0;
            while (off < pf.size && b_.Decode(pf, off, in) && !in.bad) {
                hist_.push_back(in); off += in.len;
                if (IsClosureName(in.Info().name) && !siteOf_.count(in.v[2])) siteOf_[in.v[2]] = (int)hist_.size() - 1;
            }
        }
        const std::vector<Insn>& h = hist_; auto sit = siteOf_.find(fn); int site = sit == siteOf_.end() ? -1 : sit->second;
        if (site >= 0) {
            uint32_t env = h[site].v[1]; int d = -1;
            for (int k = site - 1; k >= 0; --k) if (WritesDst(h[k].Info()) && h[k].v[0] == env) { d = k; break; }
            if (d >= 0) {
                std::string dn = h[d].Info().name; auto outer = ChainOf(p);
                if (dn == "CreateEnvironment" || dn == "CreateInnerEnvironment") { r.push_back(&LocalSlots(p)); r.insert(r.end(), outer.begin(), outer.end()); }
                else if (dn == "GetEnvironment") { uint32_t k = h[d].v[1]; if (k <= outer.size()) r.assign(outer.begin() + k, outer.end()); }
            }
        }
    }
    return chainCache_[fn] = r;
}

Pseudo Decompiler::Run(uint32_t fn) {
    Pseudo p; if (fn >= b_.funcs.size()) { p.notes.push_back("no such function"); return p; }
    FnCtx c(*this, fn);
    if (!c.Run()) { p.notes.push_back("could not decode the function body"); return p; }
    Structurer s(c); s.Run(); p.lines = s.out;
    std::set<std::string> seen; int mi = fn < ix_.modOf.size() ? ix_.modOf[fn] : -1;
    for (const PLine& l : p.lines) {                                   // legend: which module each mNNN / dNNN / aNNN name stands for
        const std::string& t = l.text;
        for (size_t i = 0; i < t.size(); ++i) {
            if ((t[i] != 'm' && t[i] != 'd' && t[i] != 'a') || (i && (isalnum((unsigned char)t[i - 1]) || t[i - 1] == '_' || t[i - 1] == '$' || t[i - 1] == '.'))) continue;
            size_t e = i + 1; while (e < t.size() && isdigit((unsigned char)t[e])) ++e;
            if (e == i + 1 || (e < t.size() && (isalnum((unsigned char)t[e]) || t[e] == '_'))) continue;
            std::string name = t.substr(i, e - i); uint32_t id = (uint32_t)atol(name.c_str() + 1);
            auto it = ix_.modById.find(id); if (it == ix_.modById.end() || !seen.insert(name).second) continue;
            if (mi >= 0) { bool dep = false; for (uint32_t d : ix_.mods[mi].deps) if (d == id) dep = true; if (!dep) { seen.erase(name); continue; } }
            const Module& m = ix_.mods[it->second];
            p.imports.push_back({ name, "module #" + std::to_string(id) + (m.hint.empty() ? "" : " {" + m.hint + "}") });
        }
    }
    if (!c.f.handlers.empty()) p.notes.push_back("exception handlers are shown as comments (try/catch is not reconstructed)");
    return p;
}

std::string Pseudo::Text() const {
    std::string o; for (const std::string& n : notes) o += "// note: " + n + "\n";
    for (auto& im : imports) o += "// " + im.first + " = " + im.second + "\n";
    for (const PLine& l : lines) { o += std::string((size_t)l.indent * 2, ' ') + l.text + "\n"; }
    return o;
}

} // namespace hbc
