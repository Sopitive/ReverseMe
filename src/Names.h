#pragma once
// ---------------------------------------------------------------------------
// Names.h  --  THE name provider. Every verb that prints a function/global
// address and every verb that accepts a <fn|rva> argument goes through here.
//
// WHY THIS EXISTS
//   Function names lived in three places (the annotation store, the GUI's .proj
//   labels, the PE export table) and each verb stitched together its own subset
//   with its own resolver. `func` resolved a name, `digest` did not ("+0x0 is not
//   in an executable section"); the decompiler rewrote `sub_<VA>` callee tokens
//   but not the `FUN_<VA>` tail-call tokens; an auto name some classifier had
//   written into the store (`sub_140863160`) was treated as a real name. One
//   provider, one precedence, one resolver.
//
// PRECEDENCE (first hit wins, per RVA):
//   1. project   -- GUI project labels (.proj `labels=`), see ProjectPath(). An
//                   explicit, hand-curated rename in the GUI wins.
//   2. store     -- the annotation store (.reverseme/annotations/<sha16>.jsonl,
//                   last-write-wins per RVA). Written by `tag --name`,
//                   `registrations --apply`, `classify --apply`, `builddiff
//                   --port`, `names import`. Keyed by the binary's SHA-256, so
//                   a different build NEVER picks these up.
//   3. export    -- the PE export directory of the binary itself.
//   4. fallback  -- `sub_<VA>` (rendering only; never stored).
//   Auto-generated names (sub_/FUN_/fn_/nullsub_/j_/loc_/unk_/LAB_/DAT_/…) are
//   NOT names: they are skipped at every layer so they can never shadow a real
//   name from a lower layer.
//
// Process-wide cache: For() loads once per (path, base) per process; call
// Invalidate() after writing to the store.
// ---------------------------------------------------------------------------
#include <string>
#include <algorithm>
#include <vector>
#include <map>
#include <set>
#include <fstream>
#include <sstream>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cctype>
#include <cstdint>
#include <sys/stat.h>
#include "Annotations.h"
#include "SafePath.h"
#include "templ/TCompact.h"   // readable spellings of template names (Display); --full-names turns it off

namespace rmnames {

enum class Src { Project = 0, Store = 1, Export = 2 };
inline const char* SrcName(Src s) {
    switch (s) { case Src::Project: return "project"; case Src::Store: return "store"; case Src::Export: return "export"; }
    return "?";
}

// CONFIDENCE (BENCHMARK R6). A name the GUI PROPAGATED (`*_PROP`) or a record stored with
// confidence=low is a GUESS: on reach_tag_test `sub_1401D1F20` showed as
// `datum_absolute_index_to_index_PROP` while the assert record it guards reads
// `player_mapping_get_input_user(...)`, and it looked exactly as trustworthy as a name read
// out of the engine's own registration table. Guesses are kept (never deleted from the
// store) but RENDERED with a trailing `?` everywhere a name is printed -- listings, call
// lists and dc pseudocode alike -- and the resolver accepts the `?` form back.
// REVERSEME_NAME_GUESS_MARK=0 turns the mark off (e.g. for diffing against old output).
struct Entry {
    std::string name; Src src = Src::Store; std::string by;
    std::string conf;          // store record confidence (high|med|low|""), "" for project/export
    bool guess = false;        // low confidence: rendered as name + "?"
};

inline bool GuessMarkOn() { static int on = -1; if (on < 0) { const char* e = getenv("REVERSEME_NAME_GUESS_MARK"); on = !(e && *e == '0'); } return on == 1; }
inline bool IsGuess(const std::string& name, const std::string& conf, const std::string& by) {
    (void)by;
    if (conf == "low") return true;
    if (name.size() > 5 && name.compare(name.size() - 5, 5, "_PROP") == 0) return true;   // GUI name propagation
    return false;
}
// Display form of a stored name: long template spellings are compacted (templ/TCompact.h) unless
// `--full-names` / REVERSEME_FULL_NAMES=1; every name without a template argument list is returned as is.
inline std::string Shown(const Entry& e) { std::string n = rmtempl::Display(e.name); return (e.guess && GuessMarkOn()) ? n + "?" : n; }
// A displayed name back to the stored one (drops the guess mark).
inline std::string Bare(const std::string& n) { return (n.size() > 1 && n.back() == '?') ? n.substr(0, n.size() - 1) : n; }

inline std::string Lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }

static inline bool AllHex(const std::string& s) {
    if (s.empty()) return false;
    for (char c : s) if (!isxdigit((unsigned char)c)) return false;
    return true;
}

// Is this a tool-generated placeholder rather than a name somebody chose?
// IDA:    sub_ nullsub_ j_ loc_ locret_ unk_ byte_ word_ dword_ qword_ xmmword_ off_ stru_ asc_ algn_ flt_ dbl_ funcs_ def_ jpt_ a<String> (left alone; too ambiguous)
// Ghidra: FUN_ LAB_ DAT_ PTR_ thunk_FUN_ SUB_ UNK_ caseD_ switchD_
// ours:   fn_ sub_
inline bool IsAutoName(const std::string& n) {
    if (n.empty() || n == "(none)" || n == "?") return true;
    static const char* kPrefixHex[] = { "sub_", "fn_", "FUN_", "SUB_", "loc_", "locret_", "unk_", "byte_", "word_",
        "dword_", "qword_", "xmmword_", "ymmword_", "off_", "stru_", "asc_", "algn_", "flt_", "dbl_", "LAB_", "DAT_",
        "PTR_", "UNK_", "thunk_FUN_", "def_", "jpt_", "funcs_", "seg_", "unknown_libname_", "g_", "switchdataD_" };
    for (const char* p : kPrefixHex) {
        size_t k = strlen(p);
        if (n.size() > k && n.compare(0, k, p) == 0) {
            if (strcmp(p, "unknown_libname_") == 0) return true;
            // prefix + hex (4+ digits), or prefix + 6+ hex + _<digits> (IDA/Ghidra dedupe
            // suffix, e.g. FUN_1400A000_1). `g_cafe_state` is NOT auto: suffix must be digits.
            std::string rest = n.substr(k);
            if (AllHex(rest) && rest.size() >= 4) return true;
            size_t us = rest.find('_');
            if (us != std::string::npos && us >= 6 && AllHex(rest.substr(0, us))) {
                std::string suf = rest.substr(us + 1); bool dig = !suf.empty();
                for (char c : suf) if (!isdigit((unsigned char)c)) dig = false;
                if (dig) return true;
            }
        }
    }
    if (n.compare(0, 8, "nullsub_") == 0) return true;      // nullsub_<counter>
    if (n.compare(0, 2, "j_") == 0) return true;            // IDA thunk alias: j_<target>
    if (n.compare(0, 6, "caseD_") == 0 || n.compare(0, 8, "switchD_") == 0) return true;
    return false;
}

// ---------------------------------------------------------------------------
// project (.proj) location -- shared rule with NativeDecompile's GetProjectFor:
//   REVERSEME_PROJECT = a path to a .proj (used verbatim), or a project NAME
//   resolved in REVERSEME_PROJECT_DIR, else $XDG_DATA_HOME/ReverseMe/projects,
//   else ~/.local/share/ReverseMe/projects. Default name "mcc". Missing file =
//   no project layer (silently; it's optional).
// ---------------------------------------------------------------------------
inline bool FileExists(const std::string& p) { struct stat st{}; return ::stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode); }

inline std::string ProjectPath() {
    const char* pe = getenv("REVERSEME_PROJECT");
    std::string name = (pe && *pe) ? pe : "mcc";
    if (name.find('/') != std::string::npos || FileExists(name)) return FileExists(name) ? name : "";
    if (name.size() < 5 || Lower(name.substr(name.size() - 5)) != ".proj") name += ".proj";
    std::string dir;
    if (const char* d = getenv("REVERSEME_PROJECT_DIR"); d && *d) dir = d;
    else if (const char* x = getenv("XDG_DATA_HOME"); x && *x) dir = std::string(x) + "/ReverseMe/projects";
    else if (const char* h = getenv("HOME"); h && *h) dir = std::string(h) + "/.local/share/ReverseMe/projects";
    if (dir.empty()) return "";
    std::string p = dir + "/" + name;
    return FileExists(p) ? p : "";
}

inline void LoadProj(const std::string& projPath, const std::string& moduleName, const std::string& dllPath,
                     uint64_t base, std::map<uint32_t, std::string>& out) {
    std::ifstream f(projPath, std::ios::binary); if (!f) return;
    std::ostringstream ss; ss << f.rdbuf(); std::string all = ss.str();
    std::string wantDll = Lower(dllPath), wantName = Lower(moduleName), wantNoExt = wantName;
    { size_t d = wantNoExt.rfind('.'); if (d != std::string::npos) wantNoExt.erase(d); }
    std::vector<std::string> lines; { size_t s = 0; for (;;) { size_t nl = all.find('\n', s);
        std::string l = all.substr(s, nl == std::string::npos ? std::string::npos : nl - s);
        while (!l.empty() && l.back() == '\r') l.pop_back(); lines.push_back(l); if (nl == std::string::npos) break; s = nl + 1; } }
    for (size_t i = 0; i < lines.size(); ++i) {
        if (lines[i] != "[binary]") continue;
        std::string nm, dll, labels; size_t j = i + 1;
        for (; j < lines.size(); ++j) { const std::string& l = lines[j]; if (!l.empty() && l[0] == '[') break;
            if (l.rfind("name=", 0) == 0) nm = l.substr(5); else if (l.rfind("dll=", 0) == 0) dll = l.substr(4);
            else if (l.rfind("labels=", 0) == 0) labels = l.substr(7); }
        std::string nml = Lower(nm), nmNoExt = nml; { size_t d = nmNoExt.rfind('.'); if (d != std::string::npos) nmNoExt.erase(d); }
        bool match = (!dll.empty() && Lower(dll) == wantDll) || nml == wantName || nmNoExt == wantNoExt;
        if (!match) { i = j - 1; continue; }
        size_t p = 0;
        while (p < labels.size()) { size_t bar = labels.find('|', p);
            std::string part = labels.substr(p, bar == std::string::npos ? std::string::npos : bar - p);
            size_t colon = part.find(':');
            if (colon != std::string::npos) {
                std::string a = part.substr(0, colon); if (a.size() > 2 && a[0] == '0' && (a[1] == 'x' || a[1] == 'X')) a = a.substr(2);
                if (AllHex(a)) { uint64_t v = strtoull(a.c_str(), nullptr, 16);
                    uint32_t rva = (base && v >= base) ? (uint32_t)(v - base) : (uint32_t)v;
                    out[rva] = part.substr(colon + 1); } }
            if (bar == std::string::npos) break; p = bar + 1; }
        return;
    }
}

// ---------------------------------------------------------------------------
// PE export directory (named exports only; forwarders skipped).
// ---------------------------------------------------------------------------
inline void LoadExports(const std::string& path, std::map<uint32_t, std::string>& out) {
    std::ifstream f(path, std::ios::binary); if (!f) return;
    auto rd = [&](uint64_t off, void* dst, size_t n) -> bool { f.clear(); f.seekg((std::streamoff)off); f.read((char*)dst, (std::streamsize)n); return (size_t)f.gcount() == n; };
    uint32_t lfanew = 0; uint16_t mz = 0;
    if (!rd(0, &mz, 2) || mz != 0x5A4D || !rd(0x3C, &lfanew, 4)) return;
    uint32_t sig = 0; if (!rd(lfanew, &sig, 4) || sig != 0x4550) return;
    uint16_t nsec = 0, optSize = 0, magic = 0;
    rd(lfanew + 6, &nsec, 2); rd(lfanew + 20, &optSize, 2);
    uint64_t opt = lfanew + 24; rd(opt, &magic, 2);
    uint64_t ddOff = opt + (magic == 0x20b ? 112 : 96);
    uint32_t expRva = 0, expSize = 0; rd(ddOff, &expRva, 4); rd(ddOff + 4, &expSize, 4);
    if (!expRva || !expSize) return;
    struct S { uint32_t va, vs, rs, rp; }; std::vector<S> secs;
    for (uint16_t i = 0; i < nsec && i < 96; ++i) { uint8_t h[40]; if (!rd(opt + optSize + 40ull * i, h, 40)) break;
        S s; memcpy(&s.vs, h + 8, 4); memcpy(&s.va, h + 12, 4); memcpy(&s.rs, h + 16, 4); memcpy(&s.rp, h + 20, 4); secs.push_back(s); }
    auto fo = [&](uint32_t rva) -> int64_t { for (auto& s : secs) { uint32_t sz = s.vs > s.rs ? s.vs : s.rs;
        if (rva >= s.va && rva < s.va + sz) return (rva - s.va < s.rs) ? (int64_t)s.rp + (rva - s.va) : -1; } return -1; };
    int64_t ed = fo(expRva); if (ed < 0) return;
    uint32_t hdr[10] = {}; if (!rd((uint64_t)ed, hdr, 40)) return;
    uint32_t nFuncs = hdr[5], nNames = hdr[6], aFuncs = hdr[7], aNames = hdr[8], aOrd = hdr[9];
    if (nNames > 1000000 || nFuncs > 1000000) return;
    int64_t fF = fo(aFuncs), fN = fo(aNames), fO = fo(aOrd); if (fF < 0 || fN < 0 || fO < 0) return;
    std::vector<uint32_t> funcs(nFuncs), names(nNames); std::vector<uint16_t> ords(nNames);
    if (nFuncs && !rd((uint64_t)fF, funcs.data(), 4ull * nFuncs)) return;
    if (nNames && (!rd((uint64_t)fN, names.data(), 4ull * nNames) || !rd((uint64_t)fO, ords.data(), 2ull * nNames))) return;
    for (uint32_t i = 0; i < nNames; ++i) {
        if (ords[i] >= nFuncs) continue;
        uint32_t frva = funcs[ords[i]];
        if (!frva || (frva >= expRva && frva < expRva + expSize)) continue;   // forwarder string
        int64_t no = fo(names[i]); if (no < 0) continue;
        char buf[512] = {}; f.clear(); f.seekg(no); f.read(buf, sizeof buf - 1);
        std::string nm(buf); if (nm.empty()) continue;
        if (!out.count(frva)) out[frva] = nm;
    }
}

// ---------------------------------------------------------------------------
// the provider
// ---------------------------------------------------------------------------
struct Provider {
    std::string module, path, sha, projPath;
    uint64_t base = 0;
    bool loaded = false;
    std::map<uint32_t, Entry> best;                      // the winning name per RVA
    std::map<std::string, std::vector<uint32_t>> byLower; // lowercased name -> rvas (precedence order)
    // stats
    size_t projCount = 0, storeNamed = 0, storeAuto = 0, storeUnnamed = 0, exportCount = 0, shadowed = 0;
    std::map<std::string, size_t> storeByBy;             // by -> named records
    std::map<uint32_t, size_t> sharedStubs;              // rva -> distinct names it was given (>=3)
    std::map<uint32_t, std::vector<std::string>> aliases; // rva -> OTHER names folded onto this address (ICF/COMDAT: A<int>::f, A<unsigned>::f); store note `also: a ; b`
    // Link-map facts (`names import-map`), parsed from the store note lines `obj:` / `decorated:` / `size:`.
    struct SrcInfo { std::string obj, decorated; uint32_t size = 0; };
    std::map<uint32_t, SrcInfo> srcInfo;
    std::vector<annot::OtherBuild> others;

    const Entry* find(uint32_t rva) const { auto it = best.find(rva); return it == best.end() ? nullptr : &it->second; }
    // Rendered names (guesses carry the `?` mark). Entry::name is the stored spelling.
    std::string nameOf(uint32_t rva) const { auto e = find(rva); return e ? Shown(*e) : std::string(); }
    std::string display(uint32_t rva) const {
        auto e = find(rva); if (e) return Shown(*e);
        char b[32]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(base + rva)); return b; }
    std::map<uint32_t, std::string> asMap() const { std::map<uint32_t, std::string> m; for (auto& kv : best) m[kv.first] = Shown(kv.second); return m; }
    size_t guesses = 0;

    // A name from a program or its symbols ends up in listings, C comments and scripts: no control characters, no end of a comment.
    static std::string Clean(const std::string& n) {
        for (size_t i = 0; i < n.size(); ++i) if ((unsigned char)n[i] < 0x20 || n[i] == 0x7F || (n[i] == '/' && i && n[i - 1] == '*')) return safepath::Comment(n);
        return n;
    }
    void add(uint32_t rva, const std::string& given, Src s, const std::string& by, const std::string& conf = std::string()) {
        const std::string nm = Clean(given);
        if (IsAutoName(nm)) return;
        if (best.count(rva)) { ++shadowed; return; }
        Entry e{ nm, s, by, conf, IsGuess(nm, conf, by) };
        if (e.guess) ++guesses;
        best[rva] = e;
        byLower[Lower(nm)].push_back(rva);
        // a template name also resolves by its compact spelling (what the listings print)
        if (rmtempl::IsTemplateish(nm)) { std::string d = rmtempl::DisplayRaw(nm); if (d != nm) byLower[Lower(d)].push_back(rva); }
    }

    // note line `also: a ; b ; c` (written by `names import` when several names share one address)
    void AliasesFromNote(uint32_t rva, const std::string& winner, const std::string& note) {
        size_t p = note.rfind("also: ");
        if (p == std::string::npos || (p && note[p - 1] != '\n')) return;
        size_t e = note.find('\n', p); std::string line = note.substr(p + 6, e == std::string::npos ? std::string::npos : e - p - 6);
        size_t a = 0;
        while (a <= line.size()) {
            size_t b = line.find(" ; ", a); std::string nm = line.substr(a, b == std::string::npos ? std::string::npos : b - a);
            if (!nm.empty() && nm != winner && std::find(aliases[rva].begin(), aliases[rva].end(), nm) == aliases[rva].end()) {
                aliases[rva].push_back(nm); byLower[Lower(nm)].push_back(rva);
                if (rmtempl::IsTemplateish(nm)) { std::string d = rmtempl::DisplayRaw(nm); if (d != nm) byLower[Lower(d)].push_back(rva); }
            }
            if (b == std::string::npos) break; a = b + 3;
        }
    }

    void SrcFromNote(uint32_t rva, const std::string& note) {
        if (note.find("obj: ") == std::string::npos && note.find("decorated: ") == std::string::npos) return;
        SrcInfo si; size_t a = 0;
        while (a < note.size()) {
            size_t e = note.find('\n', a); std::string ln = note.substr(a, e == std::string::npos ? std::string::npos : e - a);
            if (ln.compare(0, 5, "obj: ") == 0) si.obj = ln.substr(5);
            else if (ln.compare(0, 11, "decorated: ") == 0) si.decorated = ln.substr(11);
            else if (ln.compare(0, 6, "size: ") == 0) si.size = (uint32_t)strtoul(ln.c_str() + 6, nullptr, 10);
            if (e == std::string::npos) break; a = e + 1;
        }
        if (!si.obj.empty() || !si.decorated.empty()) srcInfo[rva] = std::move(si);
    }

    // The store as last read, in bytes. A process that lives long (the app's, an agent's `repl`) follows it with refresh().
    uint64_t storeSize = 0;
    uint64_t StoreSize() const {
        struct stat st{};
        return sha.empty() || ::stat(annot::PathForBuild(sha).c_str(), &st) != 0 ? 0 : (uint64_t)st.st_size;
    }
    void drop(uint32_t rva) {
        auto it = best.find(rva); if (it == best.end()) return;
        auto& v = byLower[Lower(it->second.name)];
        v.erase(std::remove(v.begin(), v.end(), rva), v.end());
        if (v.empty()) byLower.erase(Lower(it->second.name));
        if (it->second.guess && guesses) --guesses;
        best.erase(it);
    }
    // Records other processes appended since: applied as they are (the store only grows). Anything else -- a shorter file, a bulk
    // import's megabytes -- is read again from the start.
    void refresh() {
        const uint64_t now = StoreSize();
        if (now == storeSize || sha.empty()) return;
        if (now < storeSize || now - storeSize > (4u << 20)) { const std::string m = module, p = path; const uint64_t b = base; *this = Provider(); load(m, p, b); return; }
        std::ifstream f(annot::PathForBuild(sha), std::ios::binary);
        std::string add1((size_t)(now - storeSize), '\0');
        if (!f.seekg((std::streamoff)storeSize) || !f.read(add1.data(), (std::streamsize)add1.size())) return;
        size_t end = add1.rfind('\n');
        if (end == std::string::npos) return;   // a record still being written
        storeSize += end + 1;
        for (size_t a = 0; a <= end; ) {
            size_t e = add1.find('\n', a); const std::string ln = add1.substr(a, e - a); a = e + 1;
            annot::Record r;
            if (ln.empty() || ln[0] != '{' || !annot::Parse(ln, r)) continue;
            const Entry* had = find(r.rva);
            if (had && had->src == Src::Project) continue;   // the project's own name wins, as in load()
            if (sharedStubs.count(r.rva)) continue;
            drop(r.rva);
            if (!r.name.empty() && !IsAutoName(r.name)) { add(r.rva, r.name, Src::Store, r.by, r.confidence); AliasesFromNote(r.rva, r.name, r.note); SrcFromNote(r.rva, r.note); }
        }
    }

    void load(const std::string& moduleName, const std::string& dllPath, uint64_t imageBase) {
        module = moduleName; path = dllPath; base = imageBase; loaded = true;
        // 1. project
        projPath = ProjectPath();
        if (!projPath.empty()) { std::map<uint32_t, std::string> pl; LoadProj(projPath, moduleName, dllPath, base, pl);
            for (auto& kv : pl) if (!IsAutoName(kv.second)) { add(kv.first, kv.second, Src::Project, "proj"); ++projCount; } }
        // 2. store (keyed by build SHA)
        if (!dllPath.empty()) sha = annot::Sha256File(dllPath);
        storeSize = StoreSize();   // before it is read: what is appended meanwhile is picked up by refresh()
        if (!sha.empty()) {
            // Shared stubs: `registrations` names every name->handler pair it reads, and on a
            // release build hundreds of HaloScript/console entries share one stub handler
            // (haloreach.dll+0x198F2C carries 627 names). Last-write-wins would show ONE of them
            // as if it were that function's name. An RVA that history gives >=3 distinct names
            // from the same source is shown as `shared_stub_<VA>`; every one of its names still
            // RESOLVES to it (so `func m load_binary_game_engine` lands on the real handler).
            std::map<uint32_t, std::set<std::string>> hist;
            { std::ifstream hf(annot::PathForBuild(sha)); std::string ln;
              while (std::getline(hf, ln)) { annot::Record hr;
                  if (!ln.empty() && ln[0] == '{' && annot::Parse(ln, hr) && !hr.name.empty() && !IsAutoName(hr.name))
                      hist[hr.rva].insert(hr.by + "\x1f" + hr.name); } }
            for (auto& kv : hist) {
                std::map<std::string, std::set<std::string>> perBy;
                for (auto& bn : kv.second) { size_t k = bn.find('\x1f'); perBy[bn.substr(0, k)].insert(bn.substr(k + 1)); }
                // (only what that verb wrote: a person or an agent renaming one function three times means its last name)
                for (auto& pb : perBy) if (pb.first == "registrations" && pb.second.size() >= 3) {
                    char b[48]; snprintf(b, sizeof b, "shared_stub_%llX", (unsigned long long)(base + kv.first));
                    if (!best.count(kv.first)) { best[kv.first] = Entry{ b, Src::Store, pb.first, "", false }; byLower[Lower(b)].push_back(kv.first); }
                    for (auto& nm : pb.second) byLower[Lower(nm)].push_back(kv.first);
                    sharedStubs[kv.first] = pb.second.size();
                    break;
                }
            }
            for (auto& kv : annot::Load(sha)) {
                const annot::Record& r = kv.second;
                if (sharedStubs.count(kv.first)) { ++storeNamed; ++storeByBy[r.by.empty() ? "(unset)" : r.by]; continue; }
                if (r.name.empty()) { ++storeUnnamed; continue; }
                if (IsAutoName(r.name)) { ++storeAuto; continue; }
                ++storeNamed; ++storeByBy[r.by.empty() ? "(unset)" : r.by];
                add(kv.first, r.name, Src::Store, r.by, r.confidence);
                AliasesFromNote(kv.first, r.name, r.note);
                SrcFromNote(kv.first, r.note);
            }
            // Other builds of THIS module only (another module's file is not "a different build").
            auto stem = [](std::string x) { x = Lower(x); size_t sl = x.find_last_of("/\\"); if (sl != std::string::npos) x = x.substr(sl + 1);
                                             size_t d = x.rfind('.'); if (d != std::string::npos) x.erase(d); return x; };
            for (auto& ob : annot::OtherBuilds(sha)) if (ob.module.empty() || stem(ob.module) == stem(moduleName)) others.push_back(ob);
        }
        // 3. PE exports
        if (!dllPath.empty()) { std::map<uint32_t, std::string> ex; LoadExports(dllPath, ex);
            for (auto& kv : ex) { ++exportCount; add(kv.first, kv.second, Src::Export, "pe-export"); } }
    }
};

// Say what was loaded, once per process, on stderr (never pollutes --json stdout).
// The "other builds" warning is the #1 cause of "I only see sub_ names".
inline void Announce(const Provider& p) {
    static std::set<std::string> done;
    if (!done.insert(p.path).second) return;
    if (getenv("REVERSEME_QUIET_NAMES")) return;
    fprintf(stderr, "[ReverseMe] names: %s sha %s  store=%zu project=%zu export=%zu%s%s\n",
            p.module.c_str(), p.sha.empty() ? "(unhashed)" : p.sha.substr(0, 16).c_str(),
            p.storeNamed, p.projCount, p.exportCount,
            p.projPath.empty() ? "" : "  proj=", p.projPath.c_str());
    if (p.storeNamed == 0 && !p.others.empty()) {
        size_t n = 0; for (auto& o : p.others) n += o.records;
        fprintf(stderr, "[ReverseMe] names: WARNING: the store holds NO names for this build, but %zu record(s) exist for "
                        "%zu OTHER build(s) of %s:\n", n, p.others.size(), p.module.c_str());
        for (auto& o : p.others)
            fprintf(stderr, "[ReverseMe]   %s.jsonl  %zu record(s)%s%s  -- not applied: RVAs differ between builds "
                            "(port them with `builddiff`)\n", o.sha16.c_str(), o.records,
                    o.module.empty() ? "" : "  module=", o.module.c_str());
    }
}

inline std::map<std::string, Provider>& Cache() { static std::map<std::string, Provider> c; return c; }
inline void Invalidate() { Cache().clear(); }

// Called between two commands of a long-lived process (Script.h): nothing holds a Provider then.
inline void RefreshAll() { for (auto& kv : Cache()) kv.second.refresh(); }

inline const Provider& For(const std::string& moduleName, const std::string& dllPath, uint64_t base) {
    char k[40]; snprintf(k, sizeof k, "|%llX", (unsigned long long)base);
    std::string key = dllPath + k;
    auto& c = Cache();
    auto it = c.find(key);
    if (it != c.end()) return it->second;
    Provider& p = c[key];
    p.load(moduleName, dllPath, base);
    Announce(p);
    return p;
}

// ---------------------------------------------------------------------------
// input resolution: ONE parser for every <fn|rva|name> argument.
//   0x1406787800 / 0x678780 / 1406787800 / 678780     -> VA or RVA (VA when >= base)
//   module.exe+0x678780 / module+object_create        -> module prefix stripped
//   object_create (case-insensitive)                  -> provider name
//   object_create+0x10                                -> name + offset
//   sub_140678780 FUN_140678780 fn_140678780 loc_… j_sub_… thunk_FUN_…  -> the VA in the token
//   g_141E80000 qword_… dword_… (the global names the decompiler prints)  -> the VA too
// ---------------------------------------------------------------------------
inline uint32_t VaToRva(uint64_t v, uint64_t base) {
    uint64_t r = (base && v >= base) ? (v - base) : v;
    if (r > 0xFFFFFFFFull) return (uint32_t)(v & 0xFFFFFFFFull);   // relocated high base: low 32 bits
    return (uint32_t)r;
}

inline bool ParseHexTok(std::string t, uint64_t& v) {
    if (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t = t.substr(2);
    while (!t.empty() && (t.back() == 'h' || t.back() == 'H')) t.pop_back();
    std::string u; for (char c : t) if (c != '`' && c != '\'') u += c;     // 1`40678780 (WinDbg) / 0x1'4067'8780
    if (!AllHex(u) || u.size() > 16) return false;
    v = strtoull(u.c_str(), nullptr, 16); return true;
}

inline std::string Trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
}

// Thrown by Resolve() when a NAME (not an address) is carried by more than one address.
// RunCli catches it: exit 2 with every match listed (address, size, name source, a hint).
struct AmbiguousName { std::string name; std::vector<uint32_t> rvas; const Provider* p = nullptr; };
// The rvas of one name, first occurrence kept (precedence order), duplicates dropped.
inline std::vector<uint32_t> DistinctRvas(const std::vector<uint32_t>& v) {
    std::vector<uint32_t> d; for (uint32_t r : v) if (std::find(d.begin(), d.end(), r) == d.end()) d.push_back(r);
    return d;
}
// Every name the provider resolves to more than one address: lowercased name -> rvas.
inline std::map<std::string, std::vector<uint32_t>> Duplicates(const Provider& p) {
    std::map<std::string, std::vector<uint32_t>> out;
    for (auto& kv : p.byLower) { auto d = DistinctRvas(kv.second); if (d.size() > 1) out[kv.first] = d; }
    return out;
}

inline bool Resolve(const Provider& p, const std::string& tokRaw, uint32_t& rva, std::string& err) {
    std::string t = Bare(Trim(tokRaw));          // `foo_PROP?` (a rendered guess) -> foo_PROP
    if (t.empty()) { err = "empty address/name"; return false; }
    // module+X : strip a leading module token (has an extension, or matches the provider's module)
    size_t plus = t.find('+');
    if (plus != std::string::npos) {
        std::string left = Lower(Trim(t.substr(0, plus)));
        std::string mod = Lower(p.module), modNoExt = mod; { size_t d = modNoExt.rfind('.'); if (d != std::string::npos) modNoExt.erase(d); }
        auto endsWith = [&](const std::string& s, const char* e) { size_t n = strlen(e); return s.size() > n && s.compare(s.size() - n, n, e) == 0; };
        if (left == mod || left == modNoExt || endsWith(left, ".exe") || endsWith(left, ".dll") || endsWith(left, ".sys"))
            return Resolve(p, t.substr(plus + 1), rva, err);
    }
    uint64_t v = 0;
    bool prefixed = t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X');
    if (prefixed) { if (!ParseHexTok(t, v)) { err = "can't parse address '" + t + "'"; return false; } rva = VaToRva(v, p.base); return true; }
    std::string l = Lower(t);
    auto it = p.byLower.find(l);
    if (it != p.byLower.end() && !it->second.empty()) {
        // A name on several addresses is never guessed: picking the first one silently
        // decompiled the wrong function. The dispatcher catches this (exit 2, every match).
        std::vector<uint32_t> d = DistinctRvas(it->second);
        if (d.size() > 1) throw AmbiguousName{ t, d, &p };
        rva = d.front();
        return true;
    }
    // bare hex (4+ digits, or an h-suffix)
    if ((AllHex(t) && t.size() >= 4) || (t.size() >= 2 && (t.back() == 'h' || t.back() == 'H') && AllHex(t.substr(0, t.size() - 1)))) {
        if (ParseHexTok(t, v)) { rva = VaToRva(v, p.base); return true; }
    }
    // synthetic names we and IDA/Ghidra print
    for (const char* pre : { "thunk_fun_", "j_sub_", "sub_", "fun_", "fn_", "loc_", "locret_", "lab_", "dat_", "off_", "unk_",
                             "qword_", "dword_", "word_", "byte_", "ptr_", "g_", "xmmword_" }) {
        size_t n = strlen(pre);
        if (l.size() > n && l.compare(0, n, pre) == 0 && ParseHexTok(l.substr(n), v)) { rva = VaToRva(v, p.base); return true; }
    }
    // name+0xOFF
    if (plus != std::string::npos && plus > 0) {
        uint32_t r0 = 0; std::string e2; uint64_t off = 0;
        if (ParseHexTok(Trim(t.substr(plus + 1)), off) && Resolve(p, t.substr(0, plus), r0, e2)) { rva = r0 + (uint32_t)off; return true; }
    }
    // not found: suggest
    std::vector<std::string> hits;
    for (auto& kv : p.byLower) { if (kv.first.find(l) != std::string::npos) { hits.push_back(p.display(kv.second.front())); if (hits.size() >= 8) break; } }
    err = "'" + t + "' is not an address and not a known name in " + p.module +
          " (" + std::to_string(p.best.size()) + " names loaded: store=" + std::to_string(p.storeNamed) +
          " project=" + std::to_string(p.projCount) + " export=" + std::to_string(p.exportCount) + ")";
    if (!hits.empty()) { err += "\n        close matches:"; for (auto& h : hits) err += " " + h; }
    else if (p.storeNamed == 0 && !p.others.empty()) err += "\n        the store has names only for a DIFFERENT build of this module -- see `names " + p.module + " stats`";
    return false;
}

// Rewrite tool-generated tokens (sub_<VA>, fn_<VA>, FUN_<VA>, thunk_FUN_<VA>) in rendered
// text to provider names. Done at RENDER time on purpose: the decompile cache stores
// address-keyed text, so a rename never leaves a stale cached name behind.
inline void RewriteText(std::string& out, const std::map<uint32_t, std::string>& labels, uint64_t base) {
    if (labels.empty() || out.empty()) return;
    std::string res; res.reserve(out.size() + 64);
    auto isW = [](char c) { return isalnum((unsigned char)c) || c == '_'; };
    // functions: thunk_FUN_/FUN_/sub_/fn_<VA>; globals: g_/DAT_/qword_/dword_/off_/unk_<VA> (the
    // decompiler renders RIP globals as g_<VA>), so data labels show by name too.
    static const char* kPre[] = { "thunk_FUN_", "FUN_", "sub_", "fn_", "g_", "DAT_", "PTR_", "qword_", "dword_", "word_", "byte_", "off_", "unk_" };
    size_t i = 0, n = out.size();
    while (i < n) {
        bool done = false;
        if (strchr("sfFtgDPqdwbou", out[i]) && (i == 0 || !isW(out[i - 1]))) {
            for (const char* pre : kPre) {
                size_t k = strlen(pre);
                if (out.compare(i, k, pre) != 0) continue;
                size_t j = i + k; while (j < n && isxdigit((unsigned char)out[j])) ++j;
                if (j == i + k || (j < n && isW(out[j]))) break;            // not <prefix><hex> as a whole token
                uint64_t va = strtoull(out.substr(i + k, j - i - k).c_str(), nullptr, 16);
                uint32_t r = (base && va >= base) ? (uint32_t)(va - base) : (uint32_t)va;
                auto it = labels.find(r);
                if (it != labels.end() && !it->second.empty() && !IsAutoName(it->second)) { res += it->second; i = j; done = true; }
                break;
            }
        }
        if (!done) res += out[i++];
    }
    out.swap(res);
}

} // namespace rmnames
