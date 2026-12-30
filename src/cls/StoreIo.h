#pragma once
// cls/StoreIo.h -- class/member records <-> jsonl lines of the annotation store. Lines carry no "rva" key (see Model.h).
#include "cls/Model.h"
#include "Annotations.h"
#include <cstdlib>

namespace rmcls {

inline std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }
inline bool GetNum(const std::string& line, const char* key, long long& out) {
    std::string s; if (!annot::GetStr(line, key, s) || s.empty()) return false;
    out = strtoll(s.c_str(), nullptr, 0); return true;
}
inline std::string Q(const std::string& s) { return "\"" + annot::Esc(s) + "\""; }

inline std::string EmitClass(const char* op, const ClassRec& c, const std::string& module, const std::string& to = std::string()) {
    std::string o = "{\"kind\":\"class\",\"ver\":1,\"op\":" + Q(op) + ",\"class\":" + Q(c.name);
    if (!to.empty()) o += ",\"to\":" + Q(to);
    o += ",\"ckind\":" + Q(c.kind);
    if (c.basesSet) { o += ",\"bases\":["; for (size_t i = 0; i < c.bases.size(); ++i) o += (i ? "," : "") + Q(c.bases[i]); o += "]"; }
    if (!c.vtables.empty()) { o += ",\"vt\":["; for (size_t i = 0; i < c.vtables.size(); ++i) o += (i ? "," : "") + Q(Hex(c.vtables[i])); o += "]"; }
    if (c.size) o += ",\"size\":" + Q(Hex(c.size));
    o += ",\"src\":" + Q(c.src) + ",\"confidence\":" + Q(c.conf) + ",\"by\":" + Q(c.by) + ",\"note\":" + Q(c.note)
       + ",\"ts\":" + Q(c.ts) + ",\"module\":" + Q(module) + "}";
    return o;
}
inline std::string EmitMember(const char* op, const Member& m, const std::string& module, bool forget = false) {
    std::string o = "{\"kind\":\"member\",\"ver\":1,\"op\":" + Q(op) + ",\"fn\":" + Q(Hex(m.fn)) + ",\"class\":" + Q(m.cls)
        + ",\"role\":" + Q(m.role == Role::Unknown ? "" : RoleName(m.role));
    if (m.slot >= 0) o += ",\"slot\":" + Q(std::to_string(m.slot));
    if (m.vt) o += ",\"vtable\":" + Q(Hex(m.vt));
    if (forget) o += ",\"forget\":\"1\"";
    o += ",\"src\":" + Q(m.src) + ",\"confidence\":" + Q(m.conf) + ",\"by\":" + Q(m.by) + ",\"evidence\":" + Q(m.evidence)
       + ",\"ts\":" + Q(m.ts) + ",\"module\":" + Q(module) + "}";
    return o;
}

// false: not a class/member line (a name record, a blank, a future kind or op) -- the caller skips it.
inline bool ParseRec(const std::string& line, Rec& r) {
    if (line.empty() || line[0] != '{') return false;
    std::string kind, op; if (!annot::GetStr(line, "kind", kind) || !annot::GetStr(line, "op", op)) return false;
    long long n = 0; std::string s;
    if (kind == "class") {
        ClassRec& c = r.c; if (!annot::GetStr(line, "class", c.name) || c.name.empty()) return false;
        if (op == "define") r.kind = Rec::ClassDef; else if (op == "delete") r.kind = Rec::ClassDel;
        else if (op == "rename") { r.kind = Rec::ClassRename; if (!annot::GetStr(line, "to", r.to) || r.to.empty()) return false; }
        else return false;
        annot::GetStr(line, "ckind", c.kind); if (c.kind.empty()) c.kind = "class";
        c.basesSet = annot::GetArr(line, "bases", c.bases);
        std::vector<std::string> vt; if (annot::GetArr(line, "vt", vt)) for (auto& v : vt) c.vtables.push_back((uint32_t)strtoull(v.c_str(), nullptr, 0));
        if (GetNum(line, "size", n)) c.size = (uint32_t)n;
        annot::GetStr(line, "src", c.src); annot::GetStr(line, "confidence", c.conf); annot::GetStr(line, "by", c.by);
        annot::GetStr(line, "note", c.note); annot::GetStr(line, "ts", c.ts);
        return true;
    }
    if (kind == "member") {
        Member& m = r.m; if (!GetNum(line, "fn", n)) return false; m.fn = (uint32_t)n;
        annot::GetStr(line, "class", m.cls); { std::string fg; r.forget = annot::GetStr(line, "forget", fg) && fg == "1"; }
        if (op == "set") r.kind = Rec::MemberSet; else if (op == "unset") r.kind = Rec::MemberUnset; else if (op == "reject") r.kind = Rec::MemberReject;
        else return false;
        if (r.kind == Rec::MemberSet && m.cls.empty()) return false;
        std::string role; annot::GetStr(line, "role", role); int sl = -1; ParseRole(role, m.role, sl);
        if (GetNum(line, "slot", n)) m.slot = (int)n;
        if (GetNum(line, "vtable", n)) m.vt = (uint32_t)n;
        annot::GetStr(line, "src", m.src); annot::GetStr(line, "confidence", m.conf); annot::GetStr(line, "by", m.by);
        annot::GetStr(line, "evidence", m.evidence); annot::GetStr(line, "ts", m.ts);
        return true;
    }
    return false;
}

// Every class/member record of a jsonl file, in order.
inline std::vector<Rec> ReadFile(const std::string& path) {
    std::vector<Rec> v; std::ifstream f(path); std::string line;
    while (std::getline(f, line)) { Rec r; if (ParseRec(line, r)) v.push_back(std::move(r)); }
    return v;
}
// Append lines in ONE write (several agents may append at once -- same rule as annot::Append).
inline bool AppendLines(const std::string& sha, const std::vector<std::string>& lines, std::string& err) {
    annot::EnsureDir(annot::StoreRoot());
    std::ofstream f(annot::PathForBuild(sha), std::ios::app | std::ios::binary);
    if (!f) { err = "cannot open annotation store for write: " + annot::PathForBuild(sha); return false; }
    std::string all; for (auto& l : lines) all += l + "\n";
    f.write(all.data(), (std::streamsize)all.size());
    return (bool)f;
}

}  // namespace rmcls
