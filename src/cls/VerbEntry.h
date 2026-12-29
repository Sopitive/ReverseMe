#pragma once
#include "cls/VerbMain.h"

namespace clsv {

// classes <module> [pattern] ... : without --members the RTTI listing of ClassModel.h, byte for byte
inline int RunClassesEx(int argc, char** argv) {
    bool members = false, json = false, all = false, onlyUser = false, noInfer = false, functions = false; long maxN = 0; std::string dll, src; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--members" || a == "--assoc") members = true; else if (a == "--functions") functions = true;
        else if (a == "--dll" && i + 1 < argc) dll = argv[++i]; else if (a == "--json") json = true; else if (a == "--all") all = true;
        else if (a == "--user") onlyUser = true; else if (a == "--no-infer") noInfer = true; else if (a == "--source" && i + 1 < argc) src = argv[++i];
        else if ((a == "--max" || a == "--limit") && i + 1 < argc) maxN = atol(argv[++i]); else pos.push_back(a); }
    if (!members && !onlyUser && src.empty() && !functions) return clsm::RunClasses(argc, argv);
    if (pos.empty()) return rmhelp::UsageHint("classes");
    std::string pat; for (size_t i = 1; i < pos.size(); ++i) { if (!pat.empty()) pat += " "; pat += pos[i]; }
    Tgt t; if (!Open(pos[0], dll, t)) return 2;
    return ListClasses(t, pat, json, all, maxN, src, onlyUser, noInfer, functions);
}

// class <module> <Class> [--methods|--ctors|--dtors|--tree|--layout] ; class define|assign|unassign|rename|delete|infer|import|export <module> ...
inline int RunClassEx(int argc, char** argv) {
    if (argc >= 3 && IsSub(argv[2])) return SubVerb(argc, argv);
    ShowOpts o; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--methods" || a == "-m") o.methods = true; else if (a == "--ctors" || a == "--ctor") o.ctors = true; else if (a == "--dtors" || a == "--dtor") o.dtors = true;
        else if (a == "--tree") o.tree = true; else if (a == "--layout") o.layout = true; else if (a == "--all") o.all = true; else if (a == "--json") o.json = true;
        else if (a == "--no-infer") o.noInfer = true; else if (a == "--dll" && i + 1 < argc) o.dll = argv[++i]; else pos.push_back(a); }
    if (!WantsShow(o)) {
        if (pos.size() >= 2) {                      // an RTTI class (or vtable) keeps its original output; anything else the model knows is shown by the new view
            clsm::Loaded L; if (clsm::Load(pos[0], o.dll, L)) { std::string q; for (size_t i = 1; i < pos.size(); ++i) { if (!q.empty()) q += " "; q += pos[i]; }
                bool rtti = L.m.find(q) != nullptr;
                if (!rtti) { uint32_t r = 0; std::string e; if (rmnames::Resolve(rmnames::For(L.module, L.path, L.base), q, r, e)) rtti = L.m.vtIndex.count(r) > 0; }
                if (rtti) return clsm::RunClass(argc, argv); }
        } else return clsm::RunClass(argc, argv);
        o.methods = true;
    }
    Tgt t; if (!Open(pos[0], o.dll, t)) return 2;
    std::string q; for (size_t i = 1; i < pos.size(); ++i) { if (!q.empty()) q += " "; q += pos[i]; }
    Db db = LiveDb(t, !o.noInfer, true, o.json); std::vector<std::string> near; const ClassRec* c = FindClass(db, t, q, &near);
    if (!c) { std::cerr << "[ERROR] no class '" << q << "' in " << t.module << " (" << db.classes.size() << " classes)"; if (!near.empty()) { std::cerr << "\n        close matches:"; for (auto& n : near) std::cerr << " " << n; } std::cerr << "\n"; return 4; }
    return ShowClass(t, db, *c, o);
}

// whichvt <module> <fn|rva> : the vtable(s)/slot and owning class of a FUNCTION, from the inferred
// model (361 classes, not just the 6 with RTTI). The function-angle companion to `class <Class>`.
inline int RunWhichVt(int argc, char** argv) {
    bool json = false, noInfer = false; std::string dll; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") json = true; else if (a == "--no-infer") noInfer = true;
        else if (a == "--dll" && i + 1 < argc) dll = argv[++i]; else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme whichvt <module> <fn|rva> [--dll <path>] [--no-infer] [--json]\n"; return rmhelp::UsageHint("whichvt"); }
    Tgt t; if (!Open(pos[0], dll, t)) return 2;
    const rmnames::Provider& P = rmnames::For(t.module, t.path, t.base);
    uint32_t rva = 0; std::string e;
    if (!rmnames::Resolve(P, pos[1], rva, e)) { std::cerr << "[ERROR] whichvt: '" << pos[1] << "' is not an address or a name the store/exports know\n"; return 1; }
    auto nameOf = [&](uint32_t r) { auto ent = P.find(r); return ent ? rmnames::Shown(*ent) : std::string(); };
    auto disp = [&](uint32_t r) { std::string n = nameOf(r); if (!n.empty()) return n; char b[24]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(t.base + r)); return std::string(b); };
    Db db = LiveDb(t, !noInfer, true, true);
    const Member* m = db.primary(rva);
    if (json) {
        printf("{\"target\":\"%s+0x%X\",\"va\":\"0x%llX\",\"name\":\"%s\"", t.module.c_str(), rva, (unsigned long long)(t.base + rva), rmjson::Esc(nameOf(rva)).c_str());
        if (!m) { printf(",\"class\":null}\n"); return 1; }
        auto ci = db.classes.find(m->cls); const ClassRec* c = ci == db.classes.end() ? nullptr : &ci->second;
        printf(",\"class\":\"%s\",\"role\":\"%s\",\"slot\":%d", rmjson::Esc(m->cls).c_str(), rmjson::Esc(RoleText(*m)).c_str(), m->slot);
        printf(",\"vtables\":["); if (c) for (size_t i = 0; i < c->vtables.size(); ++i) printf("%s\"0x%llX\"", i ? "," : "", (unsigned long long)(t.base + c->vtables[i])); printf("]}\n");
        return 0;
    }
    if (!m) {
        printf("// whichvt %s+0x%X  %s\n", t.module.c_str(), rva, disp(rva).c_str());
        printf("//   not a method of any inferred class (%zu classes). It may still be dispatched indirectly\n", db.classes.size());
        printf("//   through a vtable / fn-ptr table with no RTTI or constructor-inferred class to name it.\n");
        printf("//   raw table membership:  reverseme reach %s 0x%llX\n", t.module.c_str(), (unsigned long long)(t.base + rva));
        return 1;
    }
    printf("// whichvt %s+0x%X  %s\n", t.module.c_str(), rva, disp(rva).c_str());
    std::string hdr = rmcls::FuncHeader(db, t.base, rva, 1, nameOf);   // class, bases, vtable(s), slot, siblings (<- this function)
    fputs(hdr.c_str(), stdout);
    return 0;
}

}  // namespace clsv
