// types/UserJson2.cpp — reading the JSON form of user types (`types <m> import x.json`).
#include "types/User.h"
#include <cstring>   // rm_json.h uses strlen
#include "rm_json.h"
#include <functional>

namespace types {

using rmjson::Value;

bool ParseUserTypesJson(const std::string& text, UserTypes& u, std::vector<std::string>& diags, std::string& err) {
    Value root;
    if (!rmjson::Parse(text, root, err)) return false;
    const Value& ss = root.isArr() ? root : root["structs"];
    if (!ss.isArr()) { err = "expected {\"structs\": [...]} or an array of structs"; return false; }
    u.source = root["source"].str();
    // 1. names first, so fields can point at any struct
    for (size_t i = 0; i < ss.size(); ++i) {
        std::string n = ss[i]["name"].str();
        if (n.empty()) { err = "struct #" + std::to_string(i) + " has no name"; return false; }
        if (u.find(n) >= 0) { err = "struct " + n + " listed twice"; return false; }
        UStruct S; S.name = n; S.orig = ss[i]["orig"].str(); S.isUnion = ss[i]["union"].boolean(); S.line = (int)ss[i]["line"].num();
        u.byName[n] = (int)u.structs.size(); u.structs.push_back(S);
    }
    {   // a typedef may name another one (listed later, e.g. alphabetically): retry until none is left
        std::vector<const Value*> todo; for (auto& t : root["typedefs"].a) todo.push_back(&t);
        while (!todo.empty()) {
            std::vector<const Value*> later; std::string firstErr;
            for (const Value* t : todo) {
                UTypedef td; td.name = (*t)["name"].str(); std::string e;
                if (!u.parseType((*t)["type"].str(), td.ty, e)) { later.push_back(t); if (firstErr.empty()) firstErr = "typedef " + td.name + ": " + e; continue; }
                for (auto& d : (*t)["dims"].a) td.dims.push_back((uint32_t)d.num());
                u.typedefs[td.name] = td;
            }
            if (later.size() == todo.size()) { err = firstErr; return false; }
            todo.swap(later);
        }
    }
    int anonN = 0;
    std::vector<char> state(ss.size(), 0);   // 0 todo, 1 in progress, 2 done
    std::function<bool(int, const Value&)> fill;
    std::function<bool(int)> finish = [&](int s) -> bool {
        if (s >= (int)ss.size() || state[s] == 2) return true;
        if (state[s] == 1) { err = "struct " + u.structs[s].name + " contains itself by value"; return false; }
        state[s] = 1;
        if (ss[s].has("defined") && !ss[s]["defined"].boolean()) { state[s] = 2; return true; }   // forward-declared only
        if (!fill(s, ss[s])) return false;
        state[s] = 2; return true;
    };
    fill = [&](int sid, const Value& def) -> bool {
        uint32_t end = 0;
        for (auto& f : def["fields"].a) {
            UMember m; m.name = f["name"].str(); m.off = (uint32_t)f["off"].num();
            for (auto& d : f["dims"].a) m.dims.push_back((uint32_t)d.num());
            const Value& in = f.has("anon") ? f["anon"] : f["struct"];
            if (in.isObj()) {
                UStruct A; A.name = "__anon" + std::to_string(++anonN); A.anon = true; A.isUnion = in["union"].boolean();
                int a = (int)u.structs.size(); u.structs.push_back(A);
                if (!fill(a, in)) return false;
                m.ty.sid = a; m.ty.base = A.name; if (f.has("anon")) m.anon = a;
            } else {
                if (!u.parseType(f["type"].str(), m.ty, err)) { err = u.structs[sid].name + "." + m.name + ": " + err; return false; }
                if (m.ty.isStructVal() && !finish(m.ty.sid)) return false;
            }
            m.elemSize = u.sizeOf(m.ty);
            end = std::max(end, m.off + m.total());
            u.structs[sid].m.push_back(m);
        }
        UStruct& S = u.structs[sid];
        S.size = def.has("size") ? (uint32_t)def["size"].num() : end;
        if (S.size < end) diags.push_back(S.name + ": fields end at " + std::to_string(end) + ", past size " + std::to_string(S.size));
        S.defined = true; S.base = def["base"].str();
        return true;
    };
    for (size_t s = 0; s < ss.size(); ++s) if (!finish((int)s)) return false;
    for (auto& a : root["aliases"].a) { int s = u.find(a["struct"].str()); if (s >= 0) u.byName[a["name"].str()] = s; }
    for (auto& a : root["asserts"].a) {
        UAssert x; x.type = a["type"].str(); x.line = (int)a["line"].num();
        if (a.has("offset")) { x.offsetOf = true; x.field = a["field"].str(); x.value = (uint64_t)a["offset"].num(); }
        else x.value = (uint64_t)a["size"].num();
        u.asserts.push_back(x);
    }
    for (auto& e : root["enums"].a) {
        std::string n = e["name"].str(); if (n.empty()) continue;
        auto& m = u.enums[n];
        for (auto& v : e["values"].a) { int64_t val = (int64_t)v["v"].num(); std::string nm = v["n"].str(); if (!nm.empty()) m.emplace((int64_t)val, nm); }
    }
    for (auto& e : root["vmethods"].a) {
        std::string cls = e["class"].str(); if (cls.empty()) continue;
        auto& m = u.vmethods[cls];
        for (auto& v : e["methods"].a) {
            int64_t slot = (int64_t)v["slot"].num(); std::string nm = v["name"].str(); if (nm.empty()) continue;
            int na = v.has("nargs") ? (int)v["nargs"].num() : -1;
            m[slot] = UserTypes::UVMethod{nm, v["proto"].str(), na};
        }
    }
    return true;
}

} // namespace types
