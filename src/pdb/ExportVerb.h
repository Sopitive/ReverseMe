#pragma once
// pdb/ExportVerb.h -- `export <module> --to pdb [<file.pdb>]`: the names, prototypes, typed globals and types the user has for a
// program, as a PDB other debuggers and disassemblers load. Included by Cli.cpp (module resolver, names, user types).
#include "PdbWrite.h"
#include "SymStore.h"
#include "elf/ElfPe.h"

namespace rmexport {

// The user's C types as CodeView types.
struct PdbTypes {
    rmpdb::Writer& w; const types::UserTypes& u; std::map<std::string, uint32_t> enums; size_t structs = 0;
    PdbTypes(rmpdb::Writer& wr, const types::UserTypes& ut) : w(wr), u(ut) {
        for (auto& e : u.enums) { auto t = u.typedefs.find(e.first); types::UTy b; if (t != u.typedefs.end()) b = t->second.ty; if (b.isPtr() || b.sid >= 0 || !b.bsize) { b.bsize = 4; b.bsigned = true; b.bfloat = false; b.ptr = 0; b.sid = -1; }
            if (b.bsize == 4) { bool fits = true; for (auto& v : e.second) fits = fits && v.first <= INT32_MAX; b.bsigned = fits; }   // the store keeps only the size; `int` is what an enum is unless a value says otherwise
            enums[e.first] = w.enumeration(e.first, scalar(b), nameFirst(e.second)); }
        for (auto& s : u.structs) if (s.defined && !s.anon) { std::vector<rmpdb::WMember> m; members(s, 0, m, 0); w.define(shown(s), s.isUnion, s.size, m); ++structs; }
        for (auto& t : u.typedefs) if (!enums.count(t.first)) w.alias(t.first, arrays(of(t.second.ty), u.sizeOf(t.second.ty), t.second.dims));
    }
    static std::vector<std::pair<std::string, int64_t>> nameFirst(const std::map<int64_t, std::string>& m) { std::vector<std::pair<std::string, int64_t>> v; for (auto& k : m) v.push_back({ k.second, k.first }); return v; }
    static const std::string& shown(const types::UStruct& s) { return s.orig.empty() ? s.name : s.orig; }
    static uint32_t scalar(const types::UTy& t) {
        if (t.bfloat) return t.bsize == 8 ? 0x41 : 0x40;
        if (t.base == "bool" || t.base == "_Bool") return 0x30;
        if (t.base == "char") return 0x70;
        if (t.base == "wchar_t") return 0x71;
        switch (t.bsize) { case 1: return t.bsigned ? 0x10 : 0x20; case 2: return t.bsigned ? 0x11 : 0x21; case 4: return t.bsigned ? 0x74 : 0x75; case 8: return t.bsigned ? 0x13 : 0x23; case 16: return t.bsigned ? 0x78 : 0x79; }
        return 0x03;                                     // void
    }
    uint32_t of(const types::UTy& t) {
        uint32_t k = t.fnptr && !t.ptr ? 0x603 : t.sid >= 0 ? w.forward(shown(u.structs[t.sid]), u.structs[t.sid].isUnion) : enums.count(t.base) ? enums[t.base] : scalar(t);
        for (int i = 0; i < t.ptr; ++i) k = w.pointer(k);
        return k;
    }
    uint32_t arrays(uint32_t t, uint64_t size, const std::vector<uint32_t>& dims) { for (size_t i = dims.size(); i-- > 0;) { size *= dims[i]; t = w.array(t, size); } return t; }
    void members(const types::UStruct& s, uint64_t at, std::vector<rmpdb::WMember>& out, int depth) {
        for (auto& m : s.m) {
            if (m.anon >= 0 && m.name.empty()) { if (depth < 16) members(u.structs[m.anon], at + m.off, out, depth + 1); continue; }   // reached without a name: written into the parent, as Microsoft's compiler does
            const bool inl = m.anon >= 0; if (inl) inlineStruct(m.anon);
            out.push_back({ m.name, arrays(inl ? w.forward(shown(u.structs[m.anon]), u.structs[m.anon].isUnion) : of(m.ty), m.elemSize, m.dims), at + m.off });
        }
    }
    std::set<int> inlined; void inlineStruct(int i) { if (!inlined.insert(i).second) return; auto& s = u.structs[i]; std::vector<rmpdb::WMember> m; members(s, 0, m, 1); w.define(shown(s), s.isUnion, s.size, m); }
    bool text(const std::string& c, uint32_t& out) { types::UTy t; std::string e; if (c.empty() || !u.parseType(c, t, e)) return false; out = of(t); return true; }
};

inline int Run(int argc, char** argv) {
    std::vector<std::string> pos; std::string dll, to; bool all = false, guesses = true;
    for (int i = 2; i < argc; ++i) { const std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i]; else if (a == "--to" && i + 1 < argc) to = argv[++i]; else if (a == "--all") all = true; else if (a == "--no-guesses") guesses = false;
        else if (a.rfind("--", 0) == 0) { std::cerr << "export: unknown option " << a << "\n"; return rmhelp::UsageHint("export"); } else pos.push_back(a); }
    if (pos.empty() || pos.size() > 2 || to != "pdb") { if (!to.empty() && to != "pdb") std::cerr << "export: only --to pdb is known\n"; return rmhelp::UsageHint("export"); }
    PeGeom g; if (!LoadPeGeom(pos[0], dll, g)) return 1;
    uint32_t e = 0; uint16_t ns = 0, os = 0, machine = 0; memcpy(&e, &g.img[0x3C], 4); memcpy(&machine, &g.img[e + 4], 2); memcpy(&ns, &g.img[e + 6], 2); memcpy(&os, &g.img[e + 20], 2);
    if (rmelf::IsMarked(g.img.data(), g.img.size()) || machine != 0x8664) { std::cerr << "[ERROR] export: a PDB describes Windows x64 programs; " << g.moduleName << " is not one\n"; return 2; }
    rmpdb::Writer w; const symstore::PeId id = symstore::ParseFile(g.path); const size_t sh = (size_t)e + 24 + os;
    if (sh + ns * 40u > g.img.size()) { std::cerr << "[ERROR] export: damaged section table\n"; return 2; }
    w.sectionHeaders.assign(g.img.begin() + sh, g.img.begin() + sh + ns * 40u); w.stamp = id.ts;
    if (id.rsds.ok) { memcpy(w.guid, id.rsds.guid, 16); w.age = id.rsds.age; }

    const rmnames::Provider& names = rmnames::For(g.moduleName, g.path, g.base);
    std::shared_ptr<types::UserStore> us = typescli::LoadUserTypes(g.moduleName, g.path); if (!us) us = std::make_shared<types::UserStore>();
    PdbTypes t(w, us->t); size_t protos = 0, bad = 0;
    std::map<uint32_t, uint32_t> end; { std::vector<std::pair<uint32_t, uint32_t>> f; BuildPdataFns(g, f); for (auto& p : f) end[p.first] = p.second; }
    auto code = [&](uint32_t rva) { const ExSec* s = g.secOf(rva); return s && (s->ch & 0x20000000u); };
    std::map<uint32_t, std::string> fn, var;
    for (auto& k : names.best) { if (!guesses && k.second.guess) continue; (code(k.first) ? fn : var)[k.first] = k.second.name; }
    auto hex = [&](const char* p, uint32_t rva) { char b[40]; snprintf(b, sizeof b, "%s%llX", p, (unsigned long long)(g.base + rva)); return std::string(b); };
    if (all) for (auto& k : end) fn.emplace(k.first, hex("sub_", k.first));
    for (auto& p : us->a.protos) fn.emplace(p.first, p.second.name.empty() ? hex("sub_", p.first) : p.second.name);
    for (auto& p : us->a.globals) var.emplace(p.first, hex("g_", p.first));
    std::set<uint32_t> starts; for (auto& k : fn) starts.insert(k.first); for (auto& k : end) starts.insert(k.first);
    for (auto& k : fn) {
        rmpdb::WFunc f; f.name = k.second; f.rva = k.first; auto it = end.find(k.first);
        if (it != end.end()) f.len = it->second - k.first;
        else if (const ExSec* s = g.secOf(k.first)) {                       // a small function without unwind data: up to the next one, less the filling between them
            auto nx = starts.upper_bound(k.first); uint32_t to2 = std::min(s->va + s->vs, nx == starts.end() ? 0xFFFFFFFFu : *nx);
            auto before = end.lower_bound(k.first); if (before != end.begin() && std::prev(before)->second > k.first) to2 = std::min(to2, std::prev(before)->second);   // a name inside a function
            while (to2 > k.first + 1) { const long long o = g.fileOffOf(to2 - 1); if (o < 0 || g.img[(size_t)o] != 0xCC) break; --to2; }
            f.len = to2 - k.first;
        }
        auto p = us->a.protos.find(k.first); std::vector<uint32_t> args; uint32_t ret = 0x03; bool some = false, variadic = false;
        if (p != us->a.protos.end()) { const auto& q = p->second; some = true; variadic = q.variadic; if (!t.text(q.retC.empty() ? q.ret : q.retC, ret)) { ret = 0x76; ++bad; }
            for (size_t i = 0; i < q.pctext.size() || i < q.ptext.size(); ++i) { uint32_t a = 0x76; if (!t.text(i < q.pctext.size() && !q.pctext[i].empty() ? q.pctext[i] : i < q.ptext.size() ? q.ptext[i] : "", a)) ++bad; args.push_back(a); } }
        for (auto a = us->a.args.lower_bound({ k.first, 0 }); a != us->a.args.end() && a->first.first == k.first; ++a) { uint32_t x; if (a->first.second < 0 || a->first.second > 63 || !t.text(a->second, x)) continue; while (args.size() <= (size_t)a->first.second) args.push_back(0x76); args[a->first.second] = x; some = true; }
        auto r = us->a.rets.find(k.first); if (r != us->a.rets.end()) some |= t.text(r->second, ret); else if (some && p == us->a.protos.end()) ret = 0x76;
        if (some) { f.type = w.procedure(ret, args, variadic); ++protos; }
        w.funcs.push_back(std::move(f));
    }
    size_t typed = 0; for (auto& k : var) { rmpdb::WData d; d.name = k.second; d.rva = k.first; auto q = us->a.globals.find(k.first); if (q != us->a.globals.end() && t.text(q->second, d.type)) ++typed; w.data.push_back(std::move(d)); }

    std::string out = pos.size() > 1 ? pos[1] : "", want = id.rsds.ok ? id.rsds.pdbPath : ""; { const size_t s = want.find_last_of("\\/"); if (s != std::string::npos) want = want.substr(s + 1); }
    // the name comes out of the program: a plain .pdb name, or it is not used (it could name any file of the current folder)
    { std::string ext = want.size() > 4 ? want.substr(want.size() - 4) : ""; for (auto& c : ext) c = (char)tolower((unsigned char)c); if (ext != ".pdb" || !safepath::IsPlainName(want)) want.clear(); }
    if (want.empty()) { want = g.moduleName; const size_t d = want.rfind('.'); if (d != std::string::npos) want.erase(d); want += ".pdb"; }
    if (out.empty()) out = want;
    if (pos.size() < 2) {      // a name nobody typed: never through a link, never over a file that is not a PDB
        std::error_code ec; const auto st = std::filesystem::symlink_status(out, ec); rmpdb::Pdb old;
        if (std::filesystem::exists(st) && (!std::filesystem::is_regular_file(st) || !old.load(out))) { std::cerr << "[ERROR] export: " << out << " exists and is not a PDB; not replaced. Give a file name.\n"; return 2; } }
    { std::error_code ec; if (std::filesystem::exists(out, ec)) { rmpdb::Pdb old; if (old.load(out) && !(old.modules.size() && old.modules[0].name.rfind("reverseme", 0) == 0)) { std::cerr << "[ERROR] export: " << out << " is a PDB that ReverseMe did not write; not replaced. Give another file name.\n"; return 2; } } }
    std::string err; if (!w.Write(out, err)) { std::cerr << "[ERROR] export: " << err << "\n"; return 2; }
    printf("%s: %zu functions (%zu with a prototype), %zu globals (%zu typed), %zu structs, %zu enums\n", out.c_str(), w.funcs.size(), protos, w.data.size(), typed, t.structs, t.enums.size());
    if (bad) printf("note: %zu type(s) in prototypes are not in the type list; written as 64-bit integers\n", bad);
    if (w.funcs.empty() && !t.structs) printf("note: there are no names or types for this program yet (see `reverseme names`, `types ... import`); --all writes every function as sub_<address>\n");
    if (id.rsds.ok) printf("it matches the program's debug record; debuggers look for it as %s, beside the program or on their symbol path\n", want.c_str());
    else printf("note: this program has no debug record, so a debugger cannot check that the PDB belongs to it and will not load it by itself: load it by hand (WinDbg: .reload /i; x64dbg: Symbols, right-click the module, Load symbols)\n");
    return 0;
}

} // namespace rmexport
