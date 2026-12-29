// import/TypeMerge.cpp -- JSON for structs / typedefs / enums, layout checks, merge with the store.
#include "import/TypeInt.h"
#include <functional>

namespace rmimport {

using rmjson::Value; using rmjson::Object; using rmjson::Array;

static bool ParseSet(const Value& structs, const Value& typedefs, types::UserTypes& u, std::vector<std::string>& diags, std::string& err) {
    Object root; root["format"] = "reverseme-usertypes-1"; root["structs"] = structs; root["typedefs"] = typedefs;
    return types::ParseUserTypesJson(rmjson::Dump(Value(root)), u, diags, err);
}

// parse the set; a typedef the reader rejects (a cycle, a name it cannot resolve) is dropped and counted, never fatal
static bool ParseSetRobust(BuildCtx& cx, const Value& structs, Value& typedefs, types::UserTypes& u, std::vector<std::string>& diags, std::string& err) {
    for (int guard = 0; guard < 2000; ++guard) {
        u = types::UserTypes{}; diags.clear();
        if (ParseSet(structs, typedefs, u, diags, err)) return true;
        if (err.compare(0, 8, "typedef ") != 0) return false;
        std::string name = err.substr(8, err.find(':') - 8);
        Array keep; bool dropped = false;
        for (auto& t : typedefs.a) { if (t["name"].str() == name) { dropped = true; continue; } keep.push_back(t); }
        if (!dropped) return false;
        cx.rep.why("typedef dropped (the reader rejected it)", name + ": " + err);
        typedefs = Value(keep);
    }
    return false;
}

static Value TypedefsJson(BuildCtx& cx) {
    Array out; std::set<std::string> done; std::map<std::string, const TypedefRec*> byC;
    for (auto* t : cx.tds) if (cx.tm.count(t) && cx.mp.typedefC.count(t->name) && cx.mp.typedefC[t->name] != "void") byC[cx.mp.typedefC[t->name]] = t;
    for (auto& e : cx.d.enums) {
        const char* ty = e.width == 1 ? "uint8_t" : e.width == 2 ? "uint16_t" : e.width == 8 ? "uint64_t" : "uint32_t";
        std::string c = cx.mp.typedefC[e.name];
        Object o; o["name"] = c; o["type"] = ty; out.push_back(o); done.insert(c);
        cx.rep.enumsHeader += EnumText(e, c); ++cx.rep.enums;
        cx.rep.why("enum kept as an integer typedef (enumerators in the import-enums header)", e.name + " (" + std::to_string(e.values.size()) + " value(s))");
    }
    std::function<void(const std::string&)> emit = [&](const std::string& c) {
        if (done.count(c)) return; done.insert(c);
        const TypedefRec* t = byC[c]; const Mapped& m = cx.tm[t];
        std::string base = m.spelling.substr(0, m.spelling.find(' '));
        if (byC.count(base) && base != c) emit(base);
        if (m.fnptr) cx.rep.why("function-pointer typedef kept as void *", t->name + " = " + t->type);
        Object o; o["name"] = c; o["type"] = m.spelling;
        if (!m.dims.empty()) { Array a; for (auto x : m.dims) a.push_back((long long)x); o["dims"] = a; }
        out.push_back(o);
    };
    for (auto& [c, t] : byC) emit(c);
    return out;
}

static Value StructsJson(BuildCtx& cx, TypeReport* rep) {
    Array a;
    for (size_t i = 0; i < cx.d.structs.size(); ++i) {
        auto it = cx.mp.structC.find(cx.d.structs[i].name); if (it == cx.mp.structC.end()) continue;
        a.push_back(StructJson(cx.d.structs[i], it->second, cx.mp, cx.bad[i], cx.defined, rep));
    }
    std::set<std::string> have(cx.defined);
    for (auto& w : cx.mp.forwardWanted) {
        std::string c = CName(w); if (have.count(c) || cx.mp.typedefC.count(w)) continue; have.insert(c);
        Object o; o["name"] = c; o["union"] = false; o["size"] = 0; o["defined"] = false; o["fields"] = Array{}; a.push_back(o);
        if (rep) rep->why("pointer target not defined in the database (forward declaration)", w);
    }
    return a;
}

// members whose mapped size disagrees with the database size -> bytes (second pass)
static bool FindSizeMismatch(BuildCtx& cx, const types::UserTypes& u) {
    bool any = false;
    for (auto& [c, si] : cx.structIdx) {
        int sid = u.find(c); if (sid < 0) continue;
        std::map<uint32_t, std::vector<uint32_t>> at;
        for (auto& m : u.structs[sid].m) if (m.anon < 0) at[m.off].push_back(m.total());
        const StructRec& s = cx.d.structs[si];
        for (size_t i = 0; i < s.members.size(); ++i) {
            const Member& m = s.members[i]; if (m.bitfield || m.size <= 0 || cx.bad[si].count((int)i)) continue;
            auto it = at.find((uint32_t)m.off); if (it == at.end()) continue;
            bool ok = false; for (auto t : it->second) ok |= (int64_t)t == m.size;
            if (!ok) { cx.bad[si].insert((int)i); any = true; }
        }
    }
    return any;
}

bool BuildMerge(BuildCtx& cx, std::string& err) {
    TypeReport& rep = cx.rep; std::vector<std::string> diags; types::UserTypes N;
    Value tds = TypedefsJson(cx);
    if (!ParseSetRobust(cx, StructsJson(cx, nullptr), tds, N, diags, err)) { err = "types: " + err; return false; }
    FindSizeMismatch(cx, N);
    Value sj = StructsJson(cx, &rep);
    N = types::UserTypes{}; diags.clear();
    if (!ParseSetRobust(cx, sj, tds, N, diags, err)) { err = "types: " + err; return false; }
    for (auto& g : diags) { ++rep.sizeFlags; rep.why("struct layout larger than the database size (flagged)", g); }
    for (auto& [c, si] : cx.structIdx) {
        int sid = N.find(c); if (sid < 0) continue;
        int64_t end = 0; for (auto& m : N.structs[sid].m) end = std::max<int64_t>(end, (int64_t)m.off + m.total());
        if (end < cx.d.structs[si].size) rep.why("trailing bytes not covered by members (gap, not an error)", cx.d.structs[si].name + ": members end at " + std::to_string(end) + ", size " + std::to_string(cx.d.structs[si].size));
    }
    return MergeInto(cx, N, err);
}

} // namespace rmimport
