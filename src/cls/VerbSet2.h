#pragma once
#include "cls/VerbSet.h"

namespace clsv {

// class assign <module> <function[,function...]> <Class> [--role R] [--rename] [--name N] [--conf C] [--note T] [--vtable ADDR] [--slot N]
inline int Assign(Tgt& t, WOpts& o) {
    if (o.pos.size() != 2 || !GoodClassName(o.pos[1])) { std::cerr << "usage: reverseme class assign <module> <function[,function...]> <Class> [--role ctor|dtor|method|virtual:N|static] [--rename]\n"; return 1; }
    std::vector<uint32_t> fns; if (!ResolveList(t, o.pos[0], fns)) return 1;
    const std::string& cls = o.pos[1]; Role role; int slot = -1; if (!ParseRole(o.role, role, slot)) { std::cerr << "[ERROR] bad --role '" << o.role << "' (ctor dtor deleting-dtor method virtual[:N] static operator thunk)\n"; return 1; }
    if (o.slot >= 0) slot = o.slot;
    std::vector<uint32_t> vts; if (!ResolveVt(t, o.vts, vts)) return 1;
    Db db = LiveDb(t, false, false); bool newClass = !db.classes.count(cls);
    std::vector<std::string> lines; std::ostringstream js; std::vector<std::pair<uint32_t, std::string>> renames; std::string notes;
    for (uint32_t fn : fns) {
        Member m; m.fn = fn; m.cls = cls; m.role = role; m.slot = slot; m.vt = vts.empty() ? 0 : vts[0]; m.conf = o.conf; m.src = "user"; m.by = "user"; m.evidence = o.note; m.ts = StampNow();
        js << (js.tellp() > 0 ? "," : "") << "{\"fn\":\"" << Hex(fn) << "\",\"previous\":" << PrevJson(db, fn) << "}";
        lines.push_back(EmitMember("set", m, t.module));
        if (o.rename) { std::string nn = MemberName(t, fn, cls, role == Role::Unknown ? Role::Method : role, slot, fns.size() == 1 ? o.name : std::string());
            if (!nn.empty()) renames.push_back({ fn, nn }); else notes += "  " + Hex(t.base + fn) + " keeps its name (" + FnName(t, fn) + ")\n"; }
    }
    if (newClass) { ClassRec c; c.name = cls; c.src = "user"; c.conf = "high"; c.by = "user"; c.ts = StampNow(); if (!vts.empty()) c.vtables = vts; lines.insert(lines.begin(), EmitClass("define", c, t.module)); }
    std::string err; if (!WriteLines(t, lines, o.dry, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    std::string rnJson;
    for (auto& r : renames) { if (!SetName(t, r.first, r.second, "class assign --rename", o.dry, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
        rnJson += std::string(rnJson.empty() ? "" : ",") + "{\"fn\":\"" + Hex(r.first) + "\",\"previous\":\"" + annot::Esc(FnName(t, r.first)) + "\",\"name\":\"" + annot::Esc(r.second) + "\"}"; }
    if (o.json) { std::cout << "{\"ok\":true,\"op\":\"assign\",\"class\":\"" << annot::Esc(cls) << "\",\"created_class\":" << (newClass ? "true" : "false") << ",\"dry_run\":" << (o.dry ? "true" : "false")
                            << ",\"assigned\":[" << js.str() << "],\"renamed\":[" << rnJson << "]}\n"; return 0; }
    printf("// %s %zu function(s) %s class %s (role %s)%s\n", o.dry ? "would assign" : "assigned", fns.size(), "to", cls.c_str(), role == Role::Unknown ? "method" : RoleText(Member{ 0, "", role, slot }).c_str(), newClass ? "; class created" : "");
    for (auto& r : renames) printf("//   %s %s -> %s\n", o.dry ? "would rename" : "renamed", Hex(t.base + r.first).c_str(), r.second.c_str());
    fputs(notes.c_str(), stdout); return 0;
}

// class unassign <module> <function[,function...]> [<Class>]
inline int Unassign(Tgt& t, WOpts& o) {
    if (o.pos.empty() || o.pos.size() > 2) { std::cerr << "usage: reverseme class unassign <module> <function[,function...]> [<Class>]\n"; return 1; }
    std::vector<uint32_t> fns; if (!ResolveList(t, o.pos[0], fns)) return 1;
    std::string cls = o.pos.size() > 1 ? o.pos[1] : std::string(); Db db = LiveDb(t, false, false);
    std::vector<std::string> lines; std::ostringstream js;
    for (uint32_t fn : fns) {
        Member m; m.fn = fn; m.cls = cls; m.by = "user"; m.src = "user"; m.ts = StampNow(); lines.push_back(EmitMember("unset", m, t.module, o.forget));
        js << (js.tellp() > 0 ? "," : "") << "{\"fn\":\"" << Hex(fn) << "\",\"previous\":" << PrevJson(db, fn) << "}";
    }
    std::string err; if (!WriteLines(t, lines, o.dry, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    if (o.json) { std::cout << "{\"ok\":true,\"op\":\"unassign\",\"dry_run\":" << (o.dry ? "true" : "false") << ",\"unassigned\":[" << js.str() << "]}\n"; return 0; }
    printf("// %s %zu function(s)%s%s\n", o.dry ? "would unassign" : "unassigned", fns.size(), cls.empty() ? "" : (" from " + cls).c_str(), o.forget ? " (your record is gone; the automatic guess, if any, applies again)" : " (the automatic guess is rejected too, so inference will not bring it back)");
    return 0;
}

// class rename <module> <Class> <NewName> [--rename-members]      class delete <module> <Class>
inline int RenameDelete(Tgt& t, WOpts& o, bool del) {
    size_t need = del ? 1 : 2;
    if (o.pos.size() != need || (!del && !GoodClassName(o.pos[1]))) { std::cerr << (del ? "usage: reverseme class delete <module> <Class>\n" : "usage: reverseme class rename <module> <Class> <NewName> [--rename-members]\n"); return 1; }
    Db db = LiveDb(t, false, false); const ClassRec* c = FindClass(db, t, o.pos[0]); if (!c) { std::cerr << "[ERROR] no class '" << o.pos[0] << "' (see `reverseme classes " << t.module << " --members`)\n"; return 4; }
    std::string old = c->name, err; std::vector<std::string> lines; ClassRec r; r.name = old; r.by = "user"; r.src = "user"; r.ts = StampNow();
    lines.push_back(EmitClass(del ? "delete" : "rename", r, t.module, del ? std::string() : o.pos[1]));
    size_t renamed = 0;
    if (!del && o.renameMembers) for (const Member* m : db.of(old, true)) { auto e = t.P->find(m->fn); if (!e || e->name.compare(0, old.size() + 2, old + "::") != 0) continue;
        if (!SetName(t, m->fn, o.pos[1] + e->name.substr(old.size()), "class rename --rename-members", o.dry, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; } ++renamed; }
    if (!WriteLines(t, lines, o.dry, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    if (o.json) { std::cout << "{\"ok\":true,\"op\":\"" << (del ? "delete" : "rename") << "\",\"class\":\"" << annot::Esc(old) << "\",\"to\":\"" << annot::Esc(del ? "" : o.pos[1]) << "\",\"members_renamed\":" << renamed << "}\n"; return 0; }
    printf("// %s class %s%s%s\n", o.dry ? (del ? "would delete" : "would rename") : (del ? "deleted" : "renamed"), old.c_str(), del ? "" : (" -> " + o.pos[1]).c_str(), renamed ? (" (" + std::to_string(renamed) + " member name(s) updated)").c_str() : "");
    return 0;
}

}  // namespace clsv
