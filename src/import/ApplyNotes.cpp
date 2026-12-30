// import/ApplyNotes.cpp -- comments, bookmarks, locals, stack frames and function-start hints become note
// BLOCKS on the annotation record of their address (one record per rva: name, tags, note).
// Each block is "[import:<tool>] <kind>: text" (continuation lines indented two spaces); a re-import
// replaces the blocks of the categories it covers, so it is idempotent and edits propagate.
#include "import/ApplyInt.h"
#include <regex>

namespace rmimport {

void AddBlock(Ctx& c, uint32_t rva, const std::string& cat, const std::string& kind, const std::string& text) {
    std::string b = kind + ": ";
    for (size_t i = 0; i < text.size(); ++i) { b += text[i]; if (text[i] == '\n') b += "  "; }
    auto& v = c.blocks[rva][cat];
    if (std::find(v.begin(), v.end(), b) == v.end()) v.push_back(b);
}

namespace {
const char* KindName(const std::string& k) {
    if (k == "regular") return "comment";
    if (k == "repeatable") return "repeatable comment";
    if (k == "function") return "function comment";
    if (k == "function-repeatable") return "function repeatable comment";
    if (k == "anterior" || k == "pre") return "anterior comment";
    if (k == "posterior" || k == "post") return "posterior comment";
    if (k == "pseudocode-anchor") return "pseudocode comment";
    if (k == "eol") return "end-of-line comment";
    if (k == "plate") return "plate comment";
    return "comment";
}

// text the PE loader / unwind-table / RTTI passes write on thousands of addresses: not the user's work
bool Boilerplate(const std::string& t, std::string& why) {
    static const std::regex re("^(UWOP_[A-Z0-9_]+|StackCookie|jumptable [0-9A-Fa-f]+ cases? .*|switch [0-9]+ cases|jump table for switch statement)$");
    if (std::regex_match(t, re)) { why = "loader / switch / unwind boilerplate"; return true; }
    // Ghidra's RTTI / vftable analyzers write a plate comment on each structure they create
    static const std::regex rtti("(^| )RTTI (Complete Object Locator|Class Hierarchy Descriptor|Base Class Array|Base Class Descriptor|Type Descriptor)( at \\([-0-9,]+\\))?$|::vftable$|^meta pointer for "
                                 "|^TypeDescriptor\\.name$|^IMAGE_[A-Z0-9_]+$|<<not bound>>");
    if (std::regex_search(t, rtti)) { why = "analyzer-generated RTTI / vftable / import text"; return true; }
    return false;
}
}  // namespace

static void Comments(Ctx& c) {
    Report& r = c.r; std::map<std::string, size_t> freq;
    for (auto& m : c.d.comments) ++freq[m.text];
    size_t in = c.d.comments.size(), boiler = 0, repeated = 0, outside = 0, kept = 0;
    for (auto& m : c.d.comments) {
        std::string why;
        if (!c.o.keepBoilerplate) {
            if (Boilerplate(m.text, why)) { ++boiler; continue; }
            if (freq[m.text] >= 25) { ++repeated; continue; }
        }
        if (!c.e.secOf(m.rva)) { ++outside; r.why("comments", "address outside the image", Hex(m.rva)); continue; }
        AddBlock(c, m.rva, "comments", KindName(m.kind), m.text); ++kept;
    }
    r.c("comments", "in the database") = in;
    r.c("comments", "imported") = kept;
    r.c("comments", "skipped: auto-generated (loader/unwind/switch text)") = boiler;
    r.c("comments", "skipped: same text on 25+ addresses (--keep-boilerplate)") = repeated;
    r.c("comments", "skipped: outside the image") = outside;
}

static void Bookmarks(Ctx& c) {
    size_t n = 0, out = 0;
    for (auto& b : c.d.bookmarks) {
        if (!c.e.secOf(b.rva)) { ++out; c.r.why("bookmarks", "address outside the image", Hex(b.rva)); continue; }
        AddBlock(c, b.rva, "bookmarks", "bookmark", b.description.empty() ? "(no description)" : b.description); ++n;
    }
    c.r.c("bookmarks", "in the database") = c.d.bookmarks.size();
    c.r.c("bookmarks", "imported") = n;
    c.r.c("bookmarks", "skipped: outside the image") = out;
}

static std::string LocText(const Loc& l) {
    if (l.kind == "reg") return "reg " + l.reg;
    if (l.kind == "stack" && l.hasOff) { char b[32]; snprintf(b, sizeof b, "stack %s0x%llX", l.off < 0 ? "-" : "+", (unsigned long long)(l.off < 0 ? -l.off : l.off)); return b; }
    return l.kind.empty() ? "?" : l.kind;
}

static void Locals(Ctx& c) {
    size_t fns = 0, nl = 0, nf = 0;
    for (auto& f : c.d.funcs) {
        if (f.locals.empty() && f.frame.empty()) continue;
        const Sec* s = c.e.secOf(f.start); if (!s || !s->code) continue;
        ++fns;
        for (auto& l : f.locals) { AddBlock(c, f.start, "locals", "local", l.name + " : " + (l.type.empty() ? "?" : l.type) + " @ " + LocText(l.loc) + (l.comment.empty() ? "" : "  // " + l.comment)); ++nl; }
        for (auto& v : f.frame) {
            char b[40]; snprintf(b, sizeof b, " @ frame%+lld", (long long)v.off);
            AddBlock(c, f.start, "locals", "frame", v.name + " : " + v.type + b + (v.comment.empty() ? "" : "  // " + v.comment)); ++nf;
        }
    }
    c.r.c("locals", "functions with named locals / frame variables") = fns;
    c.r.c("locals", "local variables kept as notes (not applied)") = nl;
    c.r.c("locals", "stack-frame variables kept as notes") = nf;
    if (nl + nf) c.r.reasons["locals: kept as notes only (our vN ids carry no stack offset to match IDA/Ghidra names)"] += nl + nf;
}

static void Hints(Ctx& c) {
    Report& r = c.r;
    if (!c.e.haveFnStarts) { r.c("funcs", "index unavailable") = 1; return; }
    std::set<uint32_t> theirs; size_t missing = 0, notCode = 0;
    for (auto& f : c.d.funcs) {
        theirs.insert(f.start);
        const Sec* s = c.e.secOf(f.start);
        if (!s || !s->code) { ++notCode; continue; }
        if (c.e.fnStarts.count(f.start)) continue;
        ++missing; char b[96]; snprintf(b, sizeof b, "[%s, %s)", Hex(f.start).c_str(), Hex(f.end).c_str());
        AddBlock(c, f.start, "funcs", "function-start hint", std::string("the database has a function ") + b + (f.hasName ? " " + f.name : ""));
        r.lines.push_back("funcs: function start the index lacks: " + Hex(f.start) + " " + b + " " + f.name);
    }
    size_t onlyOurs = 0; for (auto s : c.e.fnStarts) if (!theirs.count(s)) ++onlyOurs;
    r.c("funcs", "functions in the database") = c.d.funcs.size();
    r.c("funcs", "also in this tool's index") = c.d.funcs.size() - missing - notCode;
    r.c("funcs", "start hints (database has it, index does not)") = missing;
    r.c("funcs", "in the index only") = onlyOurs;
    r.c("funcs", "skipped: not in code") = notCode;
}

void PhaseNotes(Ctx& c) {
    if (c.active.count("comments")) Comments(c);
    if (c.active.count("bookmarks")) Bookmarks(c);
    if (c.active.count("locals")) Locals(c);
    if (c.active.count("funcs")) Hints(c);
}

} // namespace rmimport
