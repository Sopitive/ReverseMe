// typediff/TdOut.cpp -- the differences as a change list for people who keep mods working, and as JSON.
#include "Td.h"
#include "winapp/WaJson.h"

namespace td {

const char* GradeName(Grade g) { return g == Grade::Silent ? "silent" : g == Grade::Breaks ? "breaks" : "info"; }
const char* KindName(Kind k) {
    static const char* const n[] = { "field_moved", "slot_moved", "type_changed", "size_changed", "base_changed", "signature_changed", "value_changed", "type_removed", "field_removed", "method_removed", "value_removed", "type_renamed", "field_renamed",
        "method_renamed", "value_renamed", "type_added", "field_added", "method_added", "value_added" };
    return n[(int)k]; }

namespace {
bool Wanted(const TypeDiff& t, const std::string& match) { return match.empty() || wa::IContains(t.name + " " + t.newName, match); }
std::string Pad(std::string s, size_t n) { if (s.size() < n) s.resize(n, ' '); return s; }
std::string Line(const Change& c) {
    const std::string to = " -> ", why = c.why.empty() ? "" : "   (" + c.why + ")"; std::string by; if (c.oldOff >= 0 && c.newOff >= 0 && c.oldOff != c.newOff) by = c.newOff > c.oldOff ? "  +" + wa::Hex((uint64_t)(c.newOff - c.oldOff)) : "  -" + wa::Hex((uint64_t)(c.oldOff - c.newOff));
    switch (c.kind) {
        case Kind::FieldMoved: return Pad(c.member, 28) + " moved         " + c.was + to + c.now + by + why;
        case Kind::SlotMoved: return Pad(c.member, 28) + " virtual slot  " + c.was + to + c.now;
        case Kind::FieldType: return Pad(c.member, 28) + " type          " + c.was + to + c.now;
        case Kind::SizeChanged: return Pad("(size)", 28) + " size          " + c.was + to + c.now + why;
        case Kind::BaseChanged: return Pad("(type)", 28) + " base          " + c.was + to + c.now + why;
        case Kind::Signature: return Pad(c.member, 28) + " signature     " + c.was + "\n" + std::string(47, ' ') + "-> " + c.now;
        case Kind::ValueChanged: return Pad(c.member, 28) + " value         " + c.was + to + c.now + why;
        case Kind::TypeRemoved: return "removed"; case Kind::TypeAdded: return "new";
        case Kind::FieldRemoved: case Kind::MethodRemoved: case Kind::ValueRemoved: return Pad(c.member, 28) + " removed       was " + (c.was.empty() ? "there" : c.was);
        case Kind::TypeRenamed: return "probably renamed: " + c.was + to + c.now + why;
        case Kind::FieldRenamed: case Kind::MethodRenamed: case Kind::ValueRenamed: return Pad(c.member, 28) + " probably now  " + c.now + why;
        default: return Pad(c.member, 28) + " new           " + c.now; } }
}

std::string Text(const std::vector<Result>& rs, const std::string& of, const std::string& nf, const std::string& match) {
    std::string o = "// types of " + of + "  ->  " + nf + "\n"; size_t total = 0;
    for (auto& r : rs) {
        o += "// " + r.source + ": " + std::to_string(r.oldTypes) + " types, now " + std::to_string(r.newTypes) + "; " + std::to_string(r.same) + " of the " + std::to_string(r.compared) + " in both are unchanged\n"; for (auto& n : r.notes) o += "// note: " + n + "\n";
        static const struct { Grade g; const char* head; } parts[] = { { Grade::Silent, "WRONG WITHOUT AN ERROR: code made for the old build goes on and reads, writes or calls something else" },
            { Grade::Breaks, "FAILS: what the old code asks for is not there under that name" }, { Grade::Info, "NEW OR HARMLESS" } };
        for (auto& p : parts) { size_t n = 0; for (auto& t : r.types) if (Wanted(t, match)) for (auto& c : t.changes) n += c.grade == p.g; if (!n) continue; total += n; o += "\n" + std::string(p.head) + " (" + std::to_string(n) + ")\n";
            for (auto& t : r.types) { if (!Wanted(t, match)) continue; bool first = true; for (auto& c : t.changes) { if (c.grade != p.g) continue;
                    if (c.kind == Kind::TypeRemoved || c.kind == Kind::TypeAdded) { o += "  " + t.kind + " " + t.name + "   " + Line(c) + "\n"; continue; }
                    if (first) { o += "  " + t.kind + " " + t.name + (p.g == Grade::Silent && !t.cause.empty() ? "   (" + t.cause + ")" : "") + "\n"; first = false; } o += "      " + Line(c) + "\n"; } } } }
    o += total ? "\n// " + std::to_string(total) + " difference(s)\n" : "// no differences\n"; return o; }

std::string Json(const std::vector<Result>& rs, const std::string& of, const std::string& nf, const std::string& match) {
    wa::W w; w.obj().kv("old", of).kv("new", nf).key("sources").arr();
    for (auto& r : rs) { w.obj().kv("source", r.source).kv("old_types", r.oldTypes).kv("new_types", r.newTypes).kv("compared", r.compared).kv("unchanged", r.same); w.key("grades").obj(); for (Grade g : { Grade::Silent, Grade::Breaks, Grade::Info }) w.kv(GradeName(g), r.count(g)); w.end();
        w.key("notes").arr(); for (auto& n : r.notes) w.val(n); w.end(); w.key("changes").arr();
        for (Grade g : { Grade::Silent, Grade::Breaks, Grade::Info }) for (auto& t : r.types) { if (!Wanted(t, match)) continue; for (auto& c : t.changes) { if (c.grade != g) continue; w.obj().kv("grade", GradeName(g)).kv("kind", KindName(c.kind)).kv("type", t.name).kv("type_kind", t.kind); if (!t.scope.empty()) w.kv("scope", t.scope); if (!t.newName.empty()) w.kv("new_type", t.newName);
                if (!c.member.empty()) w.kv("member", c.member); if (!c.newName.empty()) w.kv("new_name", c.newName); if (!c.was.empty()) w.kv("old", c.was); if (!c.now.empty()) w.kv("new", c.now); if (c.oldOff >= 0) w.kv("old_offset", (long long)c.oldOff); if (c.newOff >= 0) w.kv("new_offset", (long long)c.newOff);
                if (!c.why.empty()) w.kv(c.guess ? "evidence" : "reason", c.why); if (c.guess) w.kv("guess", true); if (g == Grade::Silent && !t.cause.empty()) w.kv("cause", t.cause); w.end(); } }
        w.end().end(); }
    w.end().end(); return w.s + "\n"; }

} // namespace td
