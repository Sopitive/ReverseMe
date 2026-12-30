// types/DbBuild2.cpp — the second half of Db::Build: type names, signatures,
// globals, stats.
#include "types/Db.h"
#include "types/Solve.h"
#include <cstdio>
#include <unordered_map>

namespace types {

namespace {
std::string Ident(const std::string& s) {
    std::string o;
    for (char c : s) o += (isalnum((unsigned char)c) || c == '_') ? c : '_';
    if (o.empty() || isdigit((unsigned char)o[0])) o = "t_" + o;
    return o;
}
std::string FnLabel(const Inputs& in, uint32_t rva) {
    std::string n = in.fnName ? in.fnName(rva) : "";
    if (!n.empty() && n.back() == '?') n.pop_back();          // guessed names keep their stem
    if (n.empty()) { char b[24]; snprintf(b, sizeof b, "%X", rva); n = b; }
    return n;
}
std::string NameFromOrigin(const Inputs& in, const Origin& o) {
    char b[24];
    switch (o.kind) {
    case O_PARAM: snprintf(b, sizeof b, "_a%lld", (long long)o.b + 1); return "t_" + FnLabel(in, o.a) + b;
    case O_RET: return "t_" + FnLabel(in, o.a) + "_ret";
    case O_GLOBAL: {
        std::string g = in.dataName ? in.dataName(o.a) : "";
        if (g.empty()) { snprintf(b, sizeof b, "g_%X", o.a); g = b; }
        return "t_" + g;
    }
    default: return "";
    }
}
} // namespace

void BuildRest(Db& db, const Inputs& in, const FactSet& fs, Solver& S, const std::vector<int>& typeOf) {
    // names (unique)
    for (size_t i = 0; i < S.n_.size(); ++i) {
        int id = typeOf[i]; if (id < 0) continue;
        Type& T = db.types_[id];
        std::string n = !T.seed.empty() ? T.seed : "";
        if (n.empty() && (int)i == S.find(std::max(0, S.tlsNode_)).first && S.tlsNode_ >= 0) n = "t_tls";   // the module's TLS block
        for (auto& o : S.n_[i].origins) { if (!n.empty()) break; n = NameFromOrigin(in, o); }
        if (n.empty()) n = "t_" + std::to_string(id);
        n = Ident(n);
        std::string u = n; for (int k = 2; db.byName_.count(u); ++k) u = n + "_" + std::to_string(k);
        T.name = u; db.byName_[u] = id;
    }
    auto valFor = [&](int node, uint8_t size, bool isFloat) {
        ValType v; v.size = size ? size : 8;
        v.kind = isFloat ? K_FLOAT : K_INT;
        if (node >= 0) {
            auto [r, off] = S.find(node);
            if (typeOf[r] >= 0) { v.kind = K_PTR; v.size = 8; v.pointee = typeOf[r]; v.delta = (int32_t)off; }
            else if (uint16_t sc = S.scalarOf_[r]) { v.kind = K_PTR; v.size = 8; v.tKind = sc >> 8; v.tSize = sc & 0xFF; }
        }
        return v;
    };
    // signatures
    for (auto& f : fs.fns) {
        if (!f.ok) continue;
        Signature sg; sg.rva = f.rva; sg.variadic = f.variadic;
        for (size_t k = 0; k < f.params.size(); ++k) {
            auto it = S.paramNode_.find(((uint64_t)f.rva << 8) | k);
            sg.params.push_back(valFor(it == S.paramNode_.end() ? -1 : it->second, f.params[k].size, f.params[k].isFloat));
            if ((S.rules_ & Solver::R_GENERIC) && S.generic_.count(((uint64_t)f.rva << 8) | k) && sg.params.back().kind == K_PTR) {
                ValType v; v.kind = K_PTR; v.size = 8; sg.params.back() = v; }     // opaque: void *
            ++db.st_.params;
            if (sg.params.back().kind == K_PTR) { ++db.st_.paramsPtr; if (sg.params.back().pointee >= 0) ++db.st_.paramsStruct; }
            if (sg.params.back().kind) ++db.st_.paramsTyped;
        }
        if (f.retSize) {
            auto it = S.retNode_.find(f.rva);
            sg.ret = valFor(it == S.retNode_.end() ? -1 : it->second, f.retSize, f.retFloat);
        }
        db.sigIdx_[f.rva] = (int)db.sigs_.size(); db.sigs_.push_back(std::move(sg));
        ++db.st_.analysed;
    }
    db.st_.functions = fs.fns.size();
    // globals whose address is used as a struct pointer
    for (auto& [rva, node] : S.globalNode_) {
        auto [r, off] = S.find(node);
        if (typeOf[r] < 0 || off != 0) continue;
        GlobalVar g; g.rva = rva; g.type = typeOf[r];
        g.name = in.dataName ? in.dataName(rva) : "";
        db.globIdx_[rva] = (int)db.globals_.size(); db.globals_.push_back(g);
    }
    db.st_.globals = db.globals_.size();
    db.st_.types = db.types_.size();
    for (auto& T : db.types_) {
        std::unordered_map<std::string, int> seen;          // field names unique per struct
        for (auto& F : T.fields) {
            if (F.name.empty()) continue;
            if (seen[F.name]++) { char b[24]; snprintf(b, sizeof b, "_%X", (unsigned)F.off); F.name += b; }
        }
        db.st_.fields += T.fields.size();
        if (T.origin != "inferred") ++db.st_.seededTypes;
        for (auto& F : T.fields) if (F.flags & F_CONFLICT) ++db.st_.conflicts;
    }
}

} // namespace types
