// import/TypeBuild.cpp -- database types -> user types store: naming, typedefs, enums, degrade, merge.
#include "import/TypeInt.h"
#include "types/UserParse.h"      // ScalarInfo
#include <functional>

namespace rmimport {

using rmjson::Value; using rmjson::Object; using rmjson::Array;

std::string EnumText(const EnumRec& e, const std::string& cname) {
    std::string o = "enum " + cname + " {" + (e.bitfield ? "  // flags" : "") + "\n";
    for (auto& v : e.values) { char b[32]; snprintf(b, sizeof b, " = 0x%llX,\n", (unsigned long long)v.value); o += "    " + v.name + b; }
    return o + "};\n";
}

namespace {
struct Names {
    std::map<std::string, std::string> usedBy;    // C name -> database key that owns it
    std::set<std::string> reserved;               // function / data names of the database: a typedef of the same name would clash in the emitted externs
    std::string claim(const std::string& orig) {
        std::string c = CName(orig); uint8_t sz; bool fl, sg;
        if (types::ScalarInfo(c, sz, fl, sg) || c == "void") c += "_s";
        else if (reserved.count(c)) c += "_t";
        // MSVC names every anonymous type `<unnamed-tag>`, so distinct ones all map to the same C name and
        // collide in the emitted header (a typedef and a struct both `unnamed_tag`). The by-orig idempotency
        // exception below would keep sharing the name for them, so force anonymous placeholders unique.
        bool anon = c == "unnamed" || c == "unnamed_tag";
        std::string u = c; for (int k = 2; usedBy.count(u) && (anon || usedBy[u] != orig); ++k) u = c + "_" + std::to_string(k);
        usedBy[u] = orig; return u;
    }
};

bool Parse(const Value& structs, const Value& typedefs, types::UserTypes& u, std::vector<std::string>& diags, std::string& err) {
    Object root; root["format"] = "reverseme-usertypes-1"; root["structs"] = structs; root["typedefs"] = typedefs;
    return types::ParseUserTypesJson(rmjson::Dump(Value(root)), u, diags, err);
}
}  // namespace

bool BuildUserTypes(const Doc& d, types::UserStore& store, bool force, bool dry, TypeReport& rep, Mapper& mp, std::string& err) {
    Names nm; std::map<std::string, size_t> structIdx;     // C name -> index in d.structs
    std::set<std::string> defined;
    for (auto& n : d.names) if (n.kind != "label") nm.reserved.insert(CName(n.name));
    for (auto& f : d.funcs) if (f.hasName) nm.reserved.insert(CName(f.name));
    for (size_t i = 0; i < d.structs.size(); ++i) {
        const StructRec& s = d.structs[i];
        if (IsCompilerBuiltin(s.name)) { rep.why("compiler built-in type (members of this type become byte blobs, pointers to it void *)", s.name); continue; }
        if (s.size <= 0 && s.members.empty()) { rep.why("declared only (forward declaration)", s.name); continue; }
        std::string c = nm.claim(s.name); mp.structC[s.name] = c; defined.insert(c); structIdx[c] = i;
    }
    for (auto& f : d.funcptrs) mp.fnDefs.insert(f.name);
    for (auto& e : d.enums) mp.typedefC[e.name] = nm.claim(e.name);
    std::vector<const TypedefRec*> tds; std::string sp;
    for (auto& t : d.typedefs) {
        if (mp.fnDefs.count(t.name)) { rep.why("typedef shadowed by a function definition of the same name (kept as void *)", t.name); continue; }
        if (mp.structC.count(t.name) || mp.typedefC.count(t.name)) { rep.why("typedef shadowed by a struct or enum of the same name", t.name); continue; }
        if (Mapper::Scalar(t.name, sp)) continue;               // WORD, DWORD, HANDLE ...: already in the scalar vocabulary
        mp.typedefC[t.name] = nm.claim(t.name); tds.push_back(&t);
    }
    // types the prototypes and globals mention: pointers to undefined ones become forward declarations
    for (auto& f : d.funcs) if (f.hasProto) { if (!f.ret.empty()) mp.map(f.ret); for (auto& p : f.params) mp.map(p.type); }
    for (auto& g : d.globals) mp.map(g.type);
    // typedef targets: iterate until no typedef is dropped (a dropped one invalidates those built on it)
    std::map<const TypedefRec*, Mapped> tm;
    for (bool again = true; again;) {
        again = false;
        for (auto* t : tds) {
            if (!mp.typedefC.count(t->name)) continue;
            Mapped m = mp.map(t->type);
            bool bad = !m.ok || (m.structRef && m.ptr == 0 && !defined.count(m.structName));
            if (bad) { mp.typedefC.erase(t->name); again = true; rep.why("typedef target not mappable (typedef dropped)", t->name + " = " + t->type + (m.why.empty() ? "" : " (" + m.why + ")")); continue; }
            tm[t] = m;
        }
    }
    for (auto* t : tds) if (tm.count(t) && tm[t].isVoid) mp.typedefC[t->name] = "void";
    for (bool again = true; again;) {      // function-pointer typedefs, and typedefs of those
        again = false;
        for (auto* t : tds) if (tm.count(t) && mp.typedefC.count(t->name) && !mp.fnptrC.count(mp.typedefC[t->name])) {
            Mapped m = mp.map(t->type);
            if (m.fnptr || t->funcptr) { mp.fnptrC.insert(mp.typedefC[t->name]); tm[t].fnptr = true; again = true; } }
    }
    // by-value struct cycles: the member that closes one is kept as bytes
    std::map<size_t, std::set<int>> bad; std::map<size_t, int> color;
    std::function<void(size_t)> dfs = [&](size_t si) {
        color[si] = 1;
        const StructRec& s = d.structs[si];
        for (size_t mi = 0; mi < s.members.size(); ++mi) {
            const Member& m = s.members[mi]; if (m.bitfield) continue;
            Mapped t = mp.map(m.type);
            if (!t.ok || !t.structRef || t.ptr != 0 || !structIdx.count(t.structName)) continue;
            size_t to = structIdx[t.structName];
            if (color[to] == 1) bad[si].insert((int)mi); else if (color[to] == 0) dfs(to);
        }
        color[si] = 2;
    };
    for (auto& [c, si] : structIdx) if (color[si] == 0) dfs(si);
    BuildCtx cx{ d, store, force, dry, rep, mp, structIdx, defined, tds, tm, bad };
    return BuildMerge(cx, err);
}

} // namespace rmimport
