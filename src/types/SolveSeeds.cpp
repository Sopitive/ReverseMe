// types/SolveSeeds.cpp — high-confidence anchors (RTTI, tagdefs) and the solver driver.
#include "types/Solve.h"
#include <algorithm>
#include <cstdio>
#include <set>
#include <functional>

namespace types {

// Primary (offset 0) vtables label the object they are stored into; a virtual function's
// `this` is the LEAST derived class whose primary vtable holds it (an inherited slot is
// still a base-class method).
void Solver::seedRtti() {
    std::unordered_map<std::string, int> lab;
    auto labelOf = [&](const std::string& c) { auto it = lab.find(c); if (it != lab.end()) return it->second;
        Label l; l.kind = 1; l.name = c; labels_.push_back(l); int id = (int)labels_.size() - 1; lab[c] = id; return id; };
    std::unordered_map<uint32_t, std::set<std::string>> owners;
    for (auto& v : in_.vtables) {
        vtAny_[v.rva] = 1;
        if (v.offset != 0) continue;
        vtLabel_[v.rva] = labelOf(v.cls);
        for (uint32_t f : v.fns) owners[f].insert(v.cls);
    }
    for (auto& [f, cls] : in_.thisClass) thisLabel_[f] = labelOf(cls);      // the class layer: an explicit membership beats the vtable-derived guess
    auto isBase = [&](const std::string& base, const std::string& of) {
        auto it = in_.classes.find(of); if (it == in_.classes.end()) return false;
        for (auto& b : it->second.bases) if (b.first == base && b.second == 0) return true;
        return false; };
    for (auto& [cls, l] : lab) {
        auto it = in_.classes.find(cls); if (it == in_.classes.end()) continue;
        for (auto& b : it->second.bases) { auto lb = lab.find(b.first); if (b.second == 0 && lb != lab.end() && lb->second != l) baseOf_.insert({ lb->second, l }); }
    }
    for (auto& [f, cs] : owners) {
        if (cs.size() > 64) continue;   // shared stubs (purecall, empty methods): no single `this`
        for (auto& x : cs) {
            bool all = true; for (auto& y : cs) if (y != x && !isBase(x, y)) { all = false; break; }
            if (all) { thisLabel_[f] = labelOf(x); break; }
        }
    }
}

namespace {
std::string Ident(const std::string& s) {
    std::string o; for (char c : s) o += (isalnum((unsigned char)c) ? (char)c : '_');
    if (o.empty() || isdigit((unsigned char)o[0])) o = "_" + o; return o;
}
} // namespace

// A seeded node: the tag struct's exact layout, nested inline structs flattened
// ("outer_inner"), blocks as their runtime {count, address, definition} triple.
int Solver::seedTagStruct(int ts, std::map<int, int>& made) {
    auto it = made.find(ts); if (it != made.end()) return it->second;
    const TagStruct& S = in_.tagStructs[ts];
    Origin o; o.kind = O_SEED; o.a = (uint32_t)ts; o.score = 10;
    int n = newNode(o); made[ts] = n;
    Label l; l.kind = 2; l.name = S.name; l.tagStruct = ts; labels_.push_back(l);
    n_[n].label[0] = (int)labels_.size() - 1; n_[n].seedSize = S.size;
    auto add = [&](int64_t off, uint32_t size, uint8_t kind, const std::string& name, uint32_t count) {
        FInfo& fi = n_[n].f[off];
        fi.sizes |= size == 1 ? 1 : size == 2 ? 2 : size == 4 ? 4 : size == 8 ? 8 : size == 16 ? 16 : 32;
        fi.kinds |= kind; fi.seed = 1; fi.count = count;
        names_.push_back(name); fi.name = (int)names_.size() - 1; };
    std::function<void(const TagStruct&, int64_t, const std::string&, int)> flat = [&](const TagStruct& T, int64_t base, const std::string& pre, int depth) {
        for (auto& f : T.fields) {
            std::string nm = pre + Ident(f.name.empty() ? "unnamed" : f.name);
            int64_t off = base + f.off;
            if (f.type == "block" && f.size == 12) { add(off, 4, K_INT, nm + "_count", 1); add(off + 4, 4, K_INT, nm + "_address", 1); add(off + 8, 4, K_INT, nm + "_definition", 1); }
            else if (f.sub >= 0 && f.type == "struct" && depth < 8) flat(in_.tagStructs[f.sub], off, nm + "_", depth + 1);
            else if (f.size == 1 || f.size == 2 || f.size == 4 || f.size == 8) add(off, f.size, f.kind, nm, 1);
            else if (f.kind == K_FLOAT && f.size % 4 == 0) add(off, 4, K_FLOAT, nm, f.size / 4);   // real point/vector/color: float[n]
            else if (f.size) add(off, 1, K_INT, nm, f.size);                                       // strings, refs, data: bytes
        }
    };
    flat(S, 0, "", 0);
    return n;
}

void Solver::seedTags() {
    std::map<int, int> made;
    for (auto& g : in_.tagGroups) if (g.root >= 0) groupNode_[g.tag] = seedTagStruct(g.root, made);
}

void Solver::run(const FactSet& fs) {
    fs_ = &fs;
    seedRtti();
    seedTags();
    classifyCallees();
    for (auto& f : fs.fns) for (auto& t : f.terms) if (t.k == TK::Global) gAddrs_.push_back(t.a);
    std::sort(gAddrs_.begin(), gAddrs_.end()); gAddrs_.erase(std::unique(gAddrs_.begin(), gAddrs_.end()), gAddrs_.end());
    // bottom-up: callee parameters carry their full evidence before callers bind to them
    std::unordered_map<uint32_t, int> idx; for (size_t i = 0; i < fs.fns.size(); ++i) idx[fs.fns[i].rva] = (int)i;
    std::vector<std::vector<int>> g(fs.fns.size());
    for (size_t i = 0; i < fs.fns.size(); ++i) { std::set<int> cs;
        for (auto& s : fs.fns[i].sites) { auto it = idx.find(s.target); if (s.target && it != idx.end() && it->second != (int)i) cs.insert(it->second); }
        g[i].assign(cs.begin(), cs.end()); }
    std::vector<int> lv = SccLevels(g);
    std::vector<int> order(fs.fns.size()); for (size_t i = 0; i < order.size(); ++i) order[i] = (int)i;
    std::stable_sort(order.begin(), order.end(), [&](int a, int b) { return lv[a] < lv[b]; });
    for (int i : order) if (fs.fns[i].ok) processFn(fs.fns[i]);
    if (rules_ & R_CLASSES) unifyByLabel();
}

} // namespace types
