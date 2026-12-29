#pragma once
// cls/VerbSet.h -- define / assign / unassign / rename / delete.
#include "cls/VerbWrite.h"

namespace clsv {

inline bool WriteLines(Tgt& t, const std::vector<std::string>& lines, bool dry, std::string& err) {
    if (dry) return true; return AppendLines(t.sha, lines, err);
}
// a name record (by=user), keeping the tags and note of whatever the store already holds at that address
inline bool SetName(Tgt& t, uint32_t rva, const std::string& name, const std::string& ev, bool dry, std::string& err) {
    if (dry) return true;
    auto cur = annot::Load(t.sha); annot::Record r; auto it = cur.find(rva); if (it != cur.end()) r = it->second;
    r.rva = rva; r.name = name; r.by = "user"; r.confidence = "high"; r.evidence = ev; r.ts = annot::NowStamp(); r.module = t.module;
    if (!r.hasTag("class-member")) r.tags.push_back("class-member");
    bool ok = annot::Append(t.sha, r, err); rmnames::Invalidate(); return ok;
}
inline std::string LeafOf(const std::string& cls) { std::string c, l; if (rmcls::SplitQualified(cls, c, l)) { size_t p = l.find('<'); return p == std::string::npos ? l : l.substr(0, p); } size_t p = cls.find('<'); return p == std::string::npos ? cls : cls.substr(0, p); }

// the name `--rename` gives: "" = keep the one it has
inline std::string MemberName(Tgt& t, uint32_t fn, const std::string& cls, Role role, int slot, const std::string& want) {
    auto e = t.P->find(fn); std::string cur = e ? e->name : std::string();
    if (!want.empty()) return want.find("::") == std::string::npos ? cls + "::" + want : want;
    if (!cur.empty() && cur.find("::") != std::string::npos) return std::string();             // already class-qualified
    if (!cur.empty()) return cls + "::" + cur;
    switch (role) { case Role::Ctor: return cls + "::" + LeafOf(cls); case Role::Dtor: return cls + "::~" + LeafOf(cls);
                    case Role::DeletingDtor: return cls + "::`scalar deleting destructor'";
                    case Role::Virtual: if (slot >= 0) return cls + "::vf" + std::to_string(slot); [[fallthrough]];
                    default: { char b[32]; snprintf(b, sizeof b, "method_%X", fn); return cls + "::" + b; } }
}

inline std::string PrevJson(const Db& db, uint32_t fn) {
    std::string s = "["; auto it = db.byFn.find(fn); bool first = true;
    if (it != db.byFn.end()) for (size_t i : it->second) { const Member& m = db.members[i]; s += std::string(first ? "" : ",") + "{\"class\":\"" + annot::Esc(m.cls) + "\",\"role\":\"" + RoleName(m.role) + "\",\"slot\":" + std::to_string(m.slot)
        + ",\"user\":" + (m.user ? "true" : "false") + ",\"shadowed\":" + (m.shadowed ? "true" : "false") + "}"; first = false; }
    return s + "]";
}

inline int Define(Tgt& t, WOpts& o) {
    if (o.pos.size() != 1 || !GoodClassName(o.pos[0])) { std::cerr << "usage: reverseme class define <module> <Class> [--base B]... [--vtable ADDR]... [--size N] [--kind class|struct] [--note T]\n"; return 1; }
    const std::string& name = o.pos[0]; Db db = LiveDb(t, false, false); bool existed = db.classes.count(name) > 0;
    ClassRec c; c.name = name; c.kind = o.kind.empty() ? "class" : o.kind; c.bases = o.bases; c.basesSet = !o.bases.empty() || o.noBase; c.src = "user"; c.conf = o.conf; c.by = "user"; c.note = o.note; c.ts = StampNow();
    if (o.size >= 0) c.size = (uint32_t)o.size;
    if (!ResolveVt(t, o.vts, c.vtables)) return 1;
    std::vector<std::string> warn; for (auto& b : c.bases) if (!db.classes.count(b)) warn.push_back("base '" + b + "' is not a known class yet (define it too)");
    std::string line = EmitClass("define", c, t.module), err;
    if (!WriteLines(t, { line }, o.dry, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    if (o.json) { std::cout << "{\"ok\":true,\"op\":\"define\",\"class\":\"" << annot::Esc(name) << "\",\"existed\":" << (existed ? "true" : "false") << ",\"dry_run\":" << (o.dry ? "true" : "false") << "}\n"; return 0; }
    for (auto& w : warn) std::cerr << "[WARN] " << w << "\n";
    printf("// %s class %s%s\n", o.dry ? "would define" : (existed ? "updated" : "defined"), name.c_str(), c.bases.empty() ? "" : (" : " + c.bases[0] + (c.bases.size() > 1 ? ", ..." : "")).c_str());
    return 0;
}

}  // namespace clsv
