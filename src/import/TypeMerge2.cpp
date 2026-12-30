// import/TypeMerge2.cpp -- merge the imported user types into the store's (user's names win).
#include "import/TypeInt.h"
#include <functional>

namespace rmimport {

using rmjson::Value; using rmjson::Object; using rmjson::Array;

static Value Load(const types::UserTypes& u) {
    Value v; std::string e; rmjson::Parse(types::UserTypesJson(u), v, e); return v;
}

// new entries of `key` ("structs" | "typedefs") into `out`; same name + same text = unchanged,
// different = replaced with --force else the existing one is kept
static void MergeList(BuildCtx& cx, const Value& oldV, const Value& newV, const char* key, Array& out, size_t& nNew, size_t& nSame,
                      size_t& nChanged, size_t& nKept) {
    out = oldV[key].a; std::map<std::string, size_t> at;
    for (size_t i = 0; i < out.size(); ++i) at[out[i]["name"].str()] = i;
    for (auto& e : newV[key].a) {
        std::string n = e["name"].str(); bool fwd = e.has("defined") && !e["defined"].boolean();
        auto it = at.find(n);
        if (it == at.end()) { at[n] = out.size(); out.push_back(e); if (fwd) ++cx.rep.forwardDecl; else ++nNew; continue; }
        if (fwd) continue;
        if (rmjson::Dump(out[it->second]) == rmjson::Dump(e)) { ++nSame; continue; }
        if (cx.force || (out[it->second].has("defined") && !out[it->second]["defined"].boolean())) { out[it->second] = e; ++nChanged; continue; }
        ++nKept; cx.rep.why("kept the existing user type (different layout; --force replaces it)", n);
        if (getenv("RM_IDB_DEBUG") && std::string(key)=="structs") {
            int64_t os = out[it->second].has("size") ? (int64_t)out[it->second]["size"].n : -1;
            int64_t ns = e.has("size") ? (int64_t)e["size"].n : -1;
            if (os != ns) fprintf(stderr, "[idb-size-mismatch] %s  store=%lld native=%lld\n", n.c_str(), (long long)os, (long long)ns);
        }
    }
}

// typedefs refer to earlier typedefs only (the JSON reader resolves them in order)
static Array Ordered(const Array& in) {
    std::map<std::string, const Value*> by; for (auto& t : in) by[t["name"].str()] = &t;
    Array out; std::set<std::string> done;
    std::function<void(const Value&)> emit = [&](const Value& t) {
        std::string n = t["name"].str(); if (!done.insert(n).second) return;
        std::string ty = t["type"].str(), base = ty.substr(0, ty.find(' '));
        auto it = by.find(base); if (it != by.end() && base != n) emit(*it->second);
        out.push_back(t);
    };
    for (auto& t : in) emit(t);
    return out;
}

bool MergeInto(BuildCtx& cx, const types::UserTypes& N, std::string& err) {
    Value oldV = Load(cx.store.t), newV = Load(N);
    for (auto& s : newV["structs"].a) if (s["defined"].boolean()) ++cx.rep.structsSeen;
    Array ss, td; size_t a = 0, b = 0, c = 0;
    MergeList(cx, oldV, newV, "structs", ss, cx.rep.structsNew, cx.rep.structsSame, cx.rep.structsChanged, cx.rep.structsKept);
    MergeList(cx, oldV, newV, "typedefs", td, cx.rep.typedefsNew, cx.rep.typedefsSame, a, cx.rep.typedefsKept);
    (void)b; (void)c;
    Object root; root["format"] = "reverseme-usertypes-1";
    root["source"] = oldV["source"].str().empty() ? "import:" + cx.d.tool : oldV["source"].str();
    root["structs"] = ss; root["typedefs"] = Ordered(td); root["aliases"] = oldV["aliases"]; root["asserts"] = oldV["asserts"];
    types::UserTypes fin; std::vector<std::string> diags;
    if (!types::ParseUserTypesJson(rmjson::Dump(Value(root)), fin, diags, err)) { err = "merged user types do not parse: " + err; return false; }
    // Enums are degraded to int typedefs above; keep their value->name map (keyed by the C-safe typedef
    // name) so a constant passed to an enum-typed slot can print as its enumerator (decompiler emit).
    fin.enums = cx.store.t.enums;   // existing
    for (auto& e : cx.d.enums) {
        auto it = cx.mp.typedefC.find(e.name);
        std::string cn = it != cx.mp.typedefC.end() ? it->second : e.name;
        if (cn.empty() || cn == "void") continue;
        auto& m = fin.enums[cn];
        for (auto& v : e.values) if (!v.name.empty()) m.emplace((int64_t)v.value, v.name);
    }
    // Virtual methods: class C name -> vtable slot -> method, for the decompiler's devirtualization emit.
    fin.vmethods = cx.store.t.vmethods;   // existing
    for (auto& s : cx.d.structs) {
        if (s.vmethods.empty()) continue;
        auto it = cx.mp.structC.find(s.name);
        std::string cn = it != cx.mp.structC.end() ? it->second : s.name;
        if (cn.empty()) continue;
        auto& m = fin.vmethods[cn];
        for (auto& vm : s.vmethods) if (!vm.name.empty()) m[vm.slot] = types::UserTypes::UVMethod{vm.name, vm.proto, vm.nargs};
    }
    if (!cx.dry) cx.store.t = std::move(fin);
    return true;
}

} // namespace rmimport
