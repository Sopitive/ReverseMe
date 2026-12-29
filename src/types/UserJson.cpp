// types/UserJson.cpp — the JSON form of user types (import alternative and the store format).
#include "types/User.h"
#include <cstring>   // rm_json.h uses strlen
#include "rm_json.h"
#include <cstdio>
#include <functional>

namespace types {

using rmjson::Value; using rmjson::Object; using rmjson::Array;

static Value TyJ(const UserTypes& u, const UMember& m);

static Value FieldsJ(const UserTypes& u, int sid) {
    Array a;
    for (auto& m : u.structs[sid].m) a.push_back(TyJ(u, m));
    return a;
}

static Value TyJ(const UserTypes& u, const UMember& m) {
    Object f;
    if (!m.name.empty()) f["name"] = m.name;
    f["off"] = (long long)m.off;
    bool inl = m.anon >= 0 || (m.ty.isStructVal() && u.structs[m.ty.sid].anon);
    if (inl) {
        int s = m.anon >= 0 ? m.anon : m.ty.sid;
        Object in; in["union"] = u.structs[s].isUnion; in["size"] = (long long)u.structs[s].size; in["fields"] = FieldsJ(u, s);
        f[m.anon >= 0 ? "anon" : "struct"] = in;
    } else f["type"] = u.spell(m.ty);
    if (!m.dims.empty()) { Array d; for (auto x : m.dims) d.push_back((long long)x); f["dims"] = d; }
    return f;
}

std::string UserTypesJson(const UserTypes& u) {
    Object root; root["format"] = "reverseme-usertypes-1"; root["source"] = u.source;
    Array ss;
    for (size_t i = 0; i < u.structs.size(); ++i) {
        const UStruct& S = u.structs[i];
        if (S.anon) continue;
        Object o; o["name"] = S.name; o["union"] = S.isUnion; o["size"] = (long long)S.size; o["defined"] = S.defined;
        if (!S.base.empty()) o["base"] = S.base;
        if (!S.orig.empty()) o["orig"] = S.orig;
        if (S.line) o["line"] = S.line;
        o["fields"] = FieldsJ(u, (int)i);
        ss.push_back(o);
    }
    root["structs"] = ss;
    Array td;
    for (auto& [n, t] : u.typedefs) {
        Object o; o["name"] = n; o["type"] = u.spell(t.ty);
        if (!t.dims.empty()) { Array d; for (auto x : t.dims) d.push_back((long long)x); o["dims"] = d; }
        td.push_back(o);
    }
    root["typedefs"] = td;
    Array al;
    for (auto& [n, sid] : u.byName) if (u.structs[sid].name != n && !u.structs[sid].anon) { Object o; o["name"] = n; o["struct"] = u.structs[sid].name; al.push_back(o); }
    root["aliases"] = al;
    Array as;
    for (auto& a : u.asserts) {
        Object o; o["type"] = a.type; o["line"] = a.line;
        if (a.offsetOf) { o["field"] = a.field; o["offset"] = (long long)a.value; } else o["size"] = (long long)a.value;
        as.push_back(o);
    }
    root["asserts"] = as;
    Array en;
    for (auto& [name, vals] : u.enums) {
        Object o; o["name"] = name; Array vs;
        for (auto& [v, nm] : vals) { Object e; e["v"] = (long long)v; e["n"] = nm; vs.push_back(e); }
        o["values"] = vs; en.push_back(o);
    }
    root["enums"] = en;
    Array vms;
    for (auto& [cls, slots] : u.vmethods) {
        Object o; o["class"] = cls; Array ms;
        for (auto& [slot, vm] : slots) {
            Object e; e["slot"] = (long long)slot; e["name"] = vm.name; e["proto"] = vm.proto; e["nargs"] = (long long)vm.nargs;
            ms.push_back(e);
        }
        o["methods"] = ms; vms.push_back(o);
    }
    root["vmethods"] = vms;
    return rmjson::Dump(Value(root)) + "\n";
}

} // namespace types
