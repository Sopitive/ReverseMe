// autofix/Tree.cpp -- see Tree.h.
#include "autofix/Tree.h"
#include "triage/Hash.h"
#include <fstream>
#include <sstream>

namespace autofix {

// Raised when the search learns something new: --resume then tries again what an older search gave up on.
static const int kEngine = 3;

std::optional<Str> ReadRaw(const fs::path& p) {
    std::ifstream f(p, std::ios::binary); if (!f) return {};
    std::ostringstream s; s << f.rdbuf(); return s.str();
}
std::optional<Str> ReadText(const fs::path& p) {
    auto s = ReadRaw(p); if (!s || s->find('\r') == Str::npos) return s;
    Str o; for (size_t i = 0; i < s->size(); ++i) { char c = (*s)[i]; if (c == '\r') { o += '\n'; if (i + 1 < s->size() && (*s)[i + 1] == '\n') ++i; } else o += c; }
    return o;
}
bool MoveOver(const fs::path& from, const fs::path& to) { return std::rename(from.string().c_str(), to.string().c_str()) == 0; }
void WriteFile(const fs::path& p, const Str& text) {
    fs::path tmp = p; tmp += ".tmp";
    { std::ofstream f(tmp, std::ios::binary | std::ios::trunc); f << text; if (!f.flush()) throw std::runtime_error("cannot write " + tmp.string()); }
    if (!MoveOver(tmp, p)) throw std::runtime_error("cannot write " + p.string());
}
Json ReadJson(const fs::path& p) { auto s = ReadRaw(p); Json v; Str e; return s && rmjson::Parse(*s, v, e) ? v : Json(); }

Region SplitRegion(const Str& text) {
    static const Re annotation("/\\* .*\\*/$|RM_PROBE\\(|RM_EHA$|RM_GS\\(|RM_GS_STRICT_ON$");
    Lines l = Split(text); int i = 0; const int n = (int)l.size(); while (i < n && annotation.match(l[i])) ++i;
    int j = i; while (j < n && l[j] != "RM_GS_STRICT_OFF") ++j;
    return { Slice(l, 0, i), Join(Slice(l, i, j)), Slice(l, j, n) };
}

bool Tree::open(const Str& path, const Str& mod, Str& err) {
    dir = fs::absolute(path); module = mod;
    static const Re flag("(?:MSVC_VER|MSVC_CL_BUILD|CFLAGS) \\?=|obj/src/.*FILE_"), asC("^obj/src/(.+)\\.obj: FILE_LANG = .*(?:MSVC_LANG_C|/TC)"), va("\"va\":\\s*\"0x([0-9A-Fa-f]+)\""), comment("/\\*.*?\\*/"), name("\\b([A-Za-z_]\\w*)\\s*\\(");
    Lines keep; Match m;
    for (auto& l : Split(ReadText(dir / "Makefile").value_or(""))) {
        if (flag.match(l)) keep.push_back(l);
        if (asC.match(l, m)) cFiles.insert(m[1]);
        if (cflags.empty() && Starts(l, "CFLAGS ?= ")) { std::istringstream s(l.substr(10)); for (Str f; s >> f;) cflags.push_back(f); }
    }
    speedDefault = std::count(cflags.begin(), cflags.end(), "/O2") != 0;
    const char* ver = getenv("RM_MSVC_VER");
    context = std::to_string(kEngine) + "|" + (ver ? ver : "") + "|" + Join(keep);
    if (Json meta = ReadJson(dir / "meta.json"); meta["base"].isStr()) { base = strtoull(meta["base"].s.c_str(), nullptr, 16); hasBase = true; }
    auto man = ReadText(dir / "manifest.jsonl"); if (!man) { err = (dir / "manifest.jsonl").string() + " cannot be read: not a folder `reverseme emit` wrote"; return false; }
    for (auto& l : Split(*man)) if (va.search(l, m)) { Json j; Str e; if (rmjson::Parse(l, j, e)) file.emplace(strtoull(m[1].c_str(), nullptr, 16), j["file"].str()); }
    auto ext = ReadText(dir / "build" / "tree" / "externs.h"); if (!ext) { err = (dir / "build" / "tree" / "externs.h").string() + " cannot be read: run msvcbuild on the tree first"; return false; }
    for (auto& x : Split(*ext)) { Str l = Strip(comment.sub(x, Str())); if (name.search(l, m) && Ends(l, ";")) protos.emplace(m[1], l); }
    return true;
}

Str Tree::region(unsigned long long va, const Str* text) const {
    // It starts at the function's `/* RM:fn 0x<VA> */` marker. Trees emitted before that marker existed only have the block header
    // `/* 0x<VA>  [how] */`; start there instead (recomp1 does the same).
    static const Re header("/\\* 0x([0-9A-Fa-f]+)[ \\t]");
    const Str src = sourceOf(va); if (src.empty()) throw std::runtime_error(F("0x%llX is not in the tree's manifest.jsonl", va));
    std::optional<Str> own; if (!text) { own = ReadText(dir / src); if (!own) throw std::runtime_error("cannot read " + src); text = &*own; }
    const Str mark = F("/* RM:fn 0x%llX */", va); Lines l = Split(*text), out; Match m;
    const bool marked = std::find(l.begin(), l.end(), mark) != l.end();
    for (auto& x : l) {
        const bool head = header.match(x, m), mine = head && strtoull(m[1].c_str(), nullptr, 16) == va, start = marked ? x == mark : mine;
        if (out.empty() ? !start : !start && ((head && (marked || !mine)) || Starts(x, "/* RM:fn "))) { if (out.empty()) continue; break; }
        out.push_back(x);
    }
    if (out.empty()) throw std::runtime_error(F("no C for 0x%llX in ", va) + src);
    return RStrip(Join(out)) + "\n";
}

Externs Tree::externs(unsigned long long va) const {
    static const Re name("\\b([A-Za-z_]\\w*)\\s*\\(");
    Externs e; e.all = &protos; Match m;
    Lines l = Split(ReadText(dir / sourceOf(va)).value_or(""));
    for (size_t i = 1; i < l.size(); ++i) if (l[i] == "{") { const Str& s = l[i - 1]; if (Has(s, "(") && !StartsAny(s, { " ", "\t", "/", "#" }) && name.search(s, m)) e.own.emplace(m[1], Strip(s) + ";  /* in this file */"); }
    return e;
}

Str Tree::key(const Str& text) const { const Str s = context + Str(1, '\0') + Strip(text); return triage::Sha1Hex(s.data(), s.size()).substr(0, 16); }

// A definition whose return or parameter types changed no longer agrees with its declaration in externs.h, and every other caller is
// compiled against that: the whole file would be rejected (C2556 / C2668) and the function lost. Compile it as <own>__rm and let the
// linker resolve <own> to it: same code, no caller sees the difference.
std::optional<Str> Isolate(const Tree& t, const Str& original, const Str& text, const Str& own, const Str& ownFile) {
    static const Re isStatic("\\bstatic\\b"), dropStatic("\\bstatic\\s+"), front("/\\*.*\\*/$|RM_PROBE\\(|RM_EHA$|RM_GS_STRICT|RM_GS\\([^)]*\\)$"), markers("\\bstatic\\s+|^(?:RM_\\w+(?:\\([^)]*\\))?\\s+)+");
    Lines lo = Split(original), ln = Split(text); int so = SigIndex(lo), sn = SigIndex(ln);
    if (so < 0 || sn < 0 || lo[so] == ln[sn] || Has(text, "#define " + own + " ")) return text;
    // a helper private to its file: its callers see it as `static` and keep registers across it, which an alias cannot give
    if (isStatic.search(lo[so])) return {};
    int head = sn; for (int i = 1; i < (int)ln.size(); ++i) if (!front.match(ln[i])) { head = i; break; }
    // (externs.h declares <own> with C linkage; <own>__rm it does not know)
    ln[sn] = (t.cFiles.count(fs::path(ownFile).stem().string()) ? "" : "extern \"C\" ") + dropStatic.sub(ln[sn], Str());
    Lines out = Slice(ln, 0, head), body = Split(Chomp(Join(Slice(ln, head, (int)ln.size()))));
    out.push_back("#pragma comment(linker, \"/alternatename:" + own + "=" + own + "__rm\")"); out.push_back("#define " + own + " " + own + "__rm");
    out.insert(out.end(), body.begin(), body.end()); out.push_back("#undef " + own);
    if (!t.protos.count(own)) out.push_back(markers.sub(RStrip(lo[so]), Str()) + ";");   // only its own file calls it, and declared it by defining it
    return Join(out) + "\n";
}

bool Harmless(const Str& f) { return f == "flags" || f == "scope" || f == "fence"; }
int BehaveRank(const Str& v) { return v == "differs" ? 0 : v == "uncheckable" ? 1 : v == "partial" ? 2 : v == "ok" ? 3 : -1; }

static bool ReplaceOnce(const fs::path& path, const Str& was, const Str& now) {   // only when it is there exactly once
    auto s = ReadRaw(path); if (!s || was.empty()) return false;
    size_t p = s->find(was); if (p == Str::npos || s->find(was, p + was.size()) != Str::npos) return false;
    WriteFile(path, s->substr(0, p) + now + s->substr(p + was.size())); return true;
}

// The edit changes nothing but the return type: every other file declares the old one, and C++ rejects the definition.
static bool ReturnTypeOnly(const Str& edit, const Str& before) {
    static const Re sig("^(.*?)\\b(__fastcall|__cdecl|__stdcall|__vectorcall)\\b(.*)$");
    Lines e = Split(Strip(edit)), b = Split(Strip(before)); Match m, n;
    return sig.match(e[0], m) && sig.match(b[0], n) && m[1] != n[1] && m[3] == n[3] && Slice(e, 1, (int)e.size()) == Slice(b, 1, (int)b.size());
}

// An earlier version changed the signature of file-private functions too, and the compiler then rejects their whole file. Put back
// the C each one had (edits/<RVA>.base.c).
void Repair(const Tree& t) {
    if (!t.hasBase) return;
    std::error_code ec; std::vector<fs::path> kept, sources;
    for (auto& e : fs::directory_iterator(t.dir / "edits", ec)) if (Ends(e.path().filename().string(), ".base.c")) kept.push_back(e.path());
    for (auto& e : fs::directory_iterator(t.dir / "src", ec)) if (e.path().extension() == ".c") sources.push_back(e.path());
    for (auto& k : kept) {
        const Str stem = k.filename().string().substr(0, k.filename().string().size() - 7); fs::path edit = k.parent_path() / (stem + ".c");
        auto now = ReadRaw(edit), before = ReadRaw(k); if (!now || !before || !ReturnTypeOnly(*now, *before)) continue;
        const unsigned long long va = t.base + strtoull(stem.c_str(), nullptr, 16); const Str src = t.sourceOf(va);
        if (src.empty() || !ReplaceOnce(t.dir / src, Strip(*now), Strip(*before))) continue;
        MoveOver(edit, k.parent_path() / (stem + ".old.c")); fs::remove(k);
        printf("0x%llX: put back its earlier C (its new return type contradicts its declaration)\n", va); fflush(stdout);
    }
    static const Re alias("^#define (\\w+) \\1__rm$", rx::kM), marker("^/\\* RM:fn 0x([0-9A-F]+) \\*/$", rx::kM);
    for (auto& path : sources) {
        const Str text = ReadRaw(path).value_or(""); Str now = text;
        if (!Has(text, "__rm")) continue;
        for (auto& d : alias.all(text)) {
            const Str n = d[1]; Match m; if (!Re("^static [^;{}\\n]*\\b" + n + "\\(", rx::kM).search(text)) continue;
            Re apart("^(?:#pragma optimize\\(\"\\w\", on\\)\\n)?#pragma comment\\(linker, \"/alternatename:" + n + "=" + n + "__rm\"\\)\\n(?:.*\\n)*?#undef " + n + "\\n(?:[^\\n]*\\b" + n + "\\([^\\n]*;\\n)?", rx::kM);
            if (!apart.search(now, m)) continue;
            const Str front = now.substr(0, m.start()); auto fns = marker.all(front); if (fns.empty()) continue;
            const unsigned long long va = strtoull(fns.back()[1].c_str(), nullptr, 16); const Str stem = F("%08llX", va - t.base);
            auto old = ReadRaw(t.dir / "edits" / (stem + ".base.c")); if (!old) continue;
            now = front + Chomp(*old) + "\n" + now.substr(m.end());
            WriteFile(t.dir / "edits" / (stem + ".c"), *old);
            printf("0x%llX: put back its earlier C (a file-private function keeps its signature)\n", va); fflush(stdout);
        }
        if (now != text) WriteFile(path, now);
    }
}

// Did a search put more into this function than edits that cannot change what it does?
static bool Unproven(const Tree& t, unsigned long long va) {
    for (auto d : { "autovar", "autovar-quick" }) { const Json r = ReadJson(t.dir / d / F("%llX.json", va)); for (auto& s : r["steps"].a) if (!Harmless(s["family"].str())) return true; }
    return false;
}

// Earlier results that do not do what the original does (the behaviour check has become stricter since): put back the C each started
// from. Only what auto-fix itself wrote: an edit a person made or changed stays. Returns the functions to search again.
std::set<unsigned long long> UndoWrong(const Tree& t, const Json& rows) {
    std::set<unsigned long long> undone; if (!t.hasBase) return undone;
    for (auto& r : rows.a) {
        const Str b = r["behave"].str(); if (r["exact_reloc"].boolean() || r["exact"].boolean() || r["regs_only"].boolean() || BehaveRank(b) < 0 || b == "ok") continue;
        const auto va = (unsigned long long)r["va"].num(); if (b != "differs" && !Unproven(t, va)) continue;
        const fs::path edits = t.dir / "edits"; const Str stem = F("%08llX", va - t.base), src = t.sourceOf(va);
        auto now = ReadRaw(edits / (stem + ".c")), before = ReadRaw(edits / (stem + ".base.c")); if (!now || !before || src.empty()) continue;
        bool mine = false;
        for (auto d : { "autovar", "autovar-quick" }) for (auto x : { ".c", ".applied.c" }) if (auto s = ReadRaw(t.dir / d / (F("%llX", va) + x))) mine |= Strip(SplitRegion(*s).definition) == Strip(*now);
        if (!mine || !ReplaceOnce(t.dir / src, Strip(*now), Strip(*before))) continue;
        MoveOver(edits / (stem + ".c"), edits / (stem + ".old.c")); fs::remove(edits / (stem + ".base.c"));
        undone.insert(va);
    }
    if (!undone.empty()) { printf("%zu earlier results do not behave like the original: put back the C they started from\n", undone.size()); fflush(stdout); }
    return undone;
}

// The functions a run has finished (<out-dir>/summary.jsonl): the C now in place is what the search started from or what it ended
// with. A review search stops at the first C that behaves the same, a quick one never looks for that: neither counts as the other's.
std::set<unsigned long long> Completed(const Tree& t, const fs::path& summary, bool review) {
    std::set<unsigned long long> done; auto log = ReadRaw(summary); if (!log) return done;
    std::unordered_map<unsigned long long, Json> last;       // (the latest record of a function counts)
    for (size_t p = 0; p < log->size();) {
        size_t e = log->find('\n', p); const bool cut = e == Str::npos; if (cut) e = log->size();
        const Str line = log->substr(p, e - p); Json r; Str err;
        if (Strip(line).empty()) { p = e + 1; continue; }
        const bool good = rmjson::Parse(line, r, err);
        if (cut) { if (good) std::ofstream(summary, std::ios::binary | std::ios::app) << '\n'; else fs::resize_file(summary, p); }   // an interrupted write
        p = e + 1; if (!good) continue;
        const Str v = r["best"]["verdict"].str(); const bool exact = v == "exact" || v == "exact_reloc";
        if (r["error"].str().empty() && r["start"].isObj() && (exact || r["review"].boolean() == review)) last[strtoull(r["va"].str().c_str(), nullptr, 16)] = r;
    }
    std::unordered_map<Str, Str> texts;
    for (auto& [va, r] : last) {
        if (r["best"]["verdict"].str() == "compile-error" || r["key"].str().empty()) continue;   // nothing was searched
        const Str src = t.sourceOf(va); if (src.empty()) continue;
        auto i = texts.find(src); if (i == texts.end()) i = texts.emplace(src, ReadText(t.dir / src).value_or("")).first;
        try { const Str k = t.key(t.region(va, &i->second)); if (k == r["key"].str() || k == r["result_key"].str()) done.insert(va); } catch (std::exception&) {}
    }
    return done;
}

}   // namespace autofix
