// patchfind/Print.cpp -- the list as text, by function, and as JSON (the same keys as `patches --json`, so one reader takes both).
#include "patchfind/PatchFind.h"
#include "rm_json.h"

namespace patchfind {
namespace {
std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }
bool Weak(const Patch& p) { return p.conf == Conf::Low; }
void Wrap(const char* head, const std::string& s) { printf("      %-5s %s\n", head, s.c_str()); }
}

void PrintText(const Report& r, bool all) {
    const bool find = r.mode == "find"; size_t weak = 0, shown = 0;
    for (auto& p : r.patches) (Weak(p) && !all ? weak : shown)++;
    for (auto& c : r.changes) if (c.conf == Conf::Low && !all) ++weak;
    printf("// patches --%s  %s\n", r.mode.c_str(), r.file.c_str());
    if (!r.other.empty()) printf("//   compared with %s\n", r.other.c_str());
    if (r.pid) printf("//   process %d, loaded at %s\n", r.pid, Hex(r.base).c_str());
    printf("// %zu place(s)%s\n", shown, find ? " that look patched" : " changed");
    std::string last = "\x01";
    for (auto& p : r.patches) {
        if (Weak(p) && !all) continue;
        const std::string g = p.fn ? "function " + p.fnName + "  (rva " + Hex(p.fn) + ")" : p.section.empty() ? "outside every section" : "not in a function: " + p.section;
        if (g != last) printf("\n%s\n", g.c_str());
        last = g;
        printf("  %s  rva %s  %u byte(s)  %s%s\n", Hex(r.base + p.rva).c_str(), Hex(p.rva).c_str(), p.size, p.text.c_str(), p.conf == Conf::Exact ? "" : (std::string("  [confidence: ") + ConfName(p.conf) + "]").c_str());
        if (!p.oldB.empty()) { Wrap("was", HexBytes(p.oldB, 24)); if (!p.oldAsm.empty()) Wrap("", p.oldAsm); }
        if (!p.newB.empty()) { Wrap("now", HexBytes(p.newB, 24)); if (!p.newAsm.empty()) Wrap("", p.newAsm); }
        if (!p.from.empty()) { std::string s; for (size_t i = 0; i < p.from.size() && i < 8; ++i) s += (i ? ", " : "") + Hex(r.base + p.from[i]); Wrap("from", s + (p.from.size() > 8 ? ", ..." : "")); }
        for (auto& e : p.evidence) Wrap(find ? "why" : "note", e);
    }
    if (shown == 0) printf("(none)\n");
    bool head = false;
    for (auto& c : r.changes) if (c.conf != Conf::Low || all) {
        if (!head) printf("\nthe file itself\n"); head = true;
        printf("  %s%s\n", c.text.c_str(), c.conf == Conf::Exact ? "" : (std::string("  [confidence: ") + ConfName(c.conf) + "]").c_str());
    }
    if (!r.harmless.empty()) {
        printf("\nnot patches\n");
        for (auto& h : r.harmless) printf("  %7u  %s (first: rva %s)\n", h.count, h.text.c_str(), Hex(h.example).c_str());
    }
    if (weak) printf("\n%zu weak sign(s) not shown; --all lists them\n", weak);
    for (auto& n : r.notes) printf("note: %s\n", n.c_str());
}

std::string Json(const Report& r, const std::string& module, bool all) {
    using namespace rmjson;
    Object o; o["module"] = module; o["mode"] = r.mode; o["file"] = r.file; o["base"] = Hex(r.base);
    if (!r.other.empty()) o["compared_with"] = r.other;
    if (r.pid) o["pid"] = r.pid;
    auto strs = [](const std::vector<std::string>& v) { Array a; for (auto& s : v) a.push_back(s); return a; };
    Array a; int weak = 0;
    for (auto& p : r.patches) {
        if (Weak(p) && !all) { ++weak; continue; }
        Object x; x["rva"] = Hex(p.rva); x["va"] = Hex(r.base + p.rva); x["size"] = (double)p.size; x["kind"] = p.kind; x["text"] = p.text; x["confidence"] = ConfName(p.conf);
        x["section"] = p.section; x["old"] = HexBytes(p.oldB); x["new"] = HexBytes(p.newB); x["old_asm"] = p.oldAsm; x["new_asm"] = p.newAsm;
        if (p.fn) { Object f; f["rva"] = Hex(p.fn); f["name"] = p.fnName; f["offset"] = (double)(p.rva - p.fn); x["function"] = f; } else x["function"] = Value();
        if (p.target) { Object t; t["va"] = Hex(p.target); t["text"] = p.targetText; if (p.back) t["returns_to"] = Hex(p.back); x["target"] = t; }
        if (!p.from.empty()) { Array f; for (uint32_t q : p.from) f.push_back(Hex(q)); x["reached_from"] = f; }
        x["evidence"] = strs(p.evidence); a.push_back(x);
    }
    o["patches"] = a;
    Array c; for (auto& q : r.changes) { if (q.conf == Conf::Low && !all) { ++weak; continue; } Object x; x["kind"] = q.kind; x["text"] = q.text; x["confidence"] = ConfName(q.conf); if (q.rva) x["rva"] = Hex(q.rva); c.push_back(x); }
    o["file_changes"] = c; o["weak_not_shown"] = weak;
    Array h; for (auto& q : r.harmless) { Object x; x["kind"] = q.key; x["text"] = q.text; x["count"] = (double)q.count; x["example"] = Hex(q.example); h.push_back(x); }
    o["harmless"] = h; o["notes"] = strs(r.notes);
    Object s; s["functions"] = (double)r.functions; s["instructions"] = (double)r.insns; s["code_bytes"] = (double)r.codeBytes; s["unreadable_bytes"] = (double)r.unreadable; o["looked_at"] = s;
    return Dump(Value(o));
}

} // namespace patchfind
