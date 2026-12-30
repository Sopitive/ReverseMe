#pragma once
// SigsVerb.h -- `sigs`: library signatures (src/LibSig.*, docs/SIGS.md).
//
// Included INTO Cli.cpp after NamesVerb.h and OpenIndexFor, so it uses that TU's
// static helpers: AnnotTarget, OpenIndexFor, JsonEsc, namesverb::DemangleAll.
//
//   reverseme sigs stats
//   reverseme sigs make --lib <name> <a.lib|b.obj>... [--toolset T] [--to F]
//   reverseme sigs make <module> --from-names --lib <name> [--by WHO[,WHO]] [--to F]
//   reverseme sigs <module> match [--lib a,b] [--list] [--json] [--min-concrete N] [--apply [--dry-run]]
#include "LibSig.h"
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
#include <dirent.h>

namespace sigsverb {

inline bool IsDirP(const std::string& p) { struct stat st{}; return ::stat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode); }

// Where signature sets live, searched in this order (a library found twice: the first wins):
//   1. $REVERSEME_SIGDIR (':'-separated; ';' on Windows)
//   2. <dir of the executable>/sigs        -- how the release archives ship them
//   3. $REVERSEME_ROOT/sigs                -- a repo checkout used from a binary built elsewhere
//   4. the repo root: <exe>/../sigs (build/ inside a checkout), then the store's anchor dir
//   5. the store's .reverseme/sigs (generated, never committed)
inline std::vector<std::string> SigDirs() {
#ifdef _WIN32
    const char kSep = ';';
#else
    const char kSep = ':';
#endif
    std::vector<std::string> d; std::set<std::string> seen;
    auto add = [&](const std::string& p) {
        if (p.empty() || !IsDirP(p)) return;
        std::error_code ec; std::string key = std::filesystem::weakly_canonical(std::filesystem::path(p), ec).string();
        if (ec || key.empty()) key = p;
        if (seen.insert(key).second) d.push_back(p); };
    if (const char* e = getenv("REVERSEME_SIGDIR")) { std::string s = e; size_t p = 0;
        while (p <= s.size()) { size_t q = s.find(kSep, p); std::string x = s.substr(p, q == std::string::npos ? std::string::npos : q - p);
            if (!x.empty()) add(x); if (q == std::string::npos) break; p = q + 1; } }
    std::string exe = rmstore::ExeDir();
    add(exe + "/sigs");
    if (const char* r = getenv("REVERSEME_ROOT")) if (*r) add(std::string(r) + "/sigs");
    add(exe + "/../sigs");
    add(rmstore::AnchorDir() + "/sigs");
    add(rmstore::SubDir("sigs"));
    return d;
}

struct SigFile { std::string path, lib; };
inline std::vector<SigFile> ListSigFiles() {
    std::vector<SigFile> out; std::set<std::string> libs;
    for (auto& dir : SigDirs()) {
        DIR* dp = opendir(dir.c_str()); if (!dp) continue;
        std::vector<std::string> names;
        while (dirent* de = readdir(dp)) { std::string n = de->d_name; if (n.size() > 4 && n.compare(n.size() - 4, 4, ".sig") == 0) names.push_back(n); }
        closedir(dp); std::sort(names.begin(), names.end());
        for (auto& n : names) { std::string lib = n.substr(0, n.size() - 4); if (!libs.insert(lib).second) continue; out.push_back({ dir + "/" + n, lib }); }
    }
    return out;
}

inline std::vector<std::string> SplitComma(const std::string& s) {
    std::vector<std::string> v; size_t p = 0;
    while (p <= s.size()) { size_t q = s.find(',', p); std::string x = s.substr(p, q == std::string::npos ? std::string::npos : q - p); if (!x.empty()) v.push_back(x); if (q == std::string::npos) break; p = q + 1; }
    return v;
}

// A set is selected by its file stem; a trailing '*' selects by prefix (`--lib msvc14.29-*`).
inline bool LibSelected(const std::string& lib, const std::vector<std::string>& want) {
    if (want.empty()) return true;
    for (auto& w : want) { if (!w.empty() && w.back() == '*') { if (lib.compare(0, w.size() - 1, w, 0, w.size() - 1) == 0) return true; } else if (lib == w) return true; }
    return false;
}

inline int Usage() {
    std::cerr <<
        "usage: reverseme sigs stats                                   (signature sets found, with counts)\n"
        "       reverseme sigs make --lib <name> <x.lib|y.obj>... [--toolset T] [--to F]   (from COFF archives)\n"
        "       reverseme sigs make <module> --from-names --lib <name> [--by WHO[,WHO]] [--rvas F] [--to F]   (from a named build)\n"
        "       reverseme sigs <module> match [--lib a,b*] [--list] [--json] [--min-concrete N] [--ambiguous]\n"
        "       reverseme sigs <module> match ... --apply [--dry-run]   (writes by=sig:<lib>; never over another name)\n"
        "   sets: $REVERSEME_SIGDIR, <exe dir>/sigs, $REVERSEME_ROOT/sigs, <repo>/sigs, .reverseme/sigs.\n"
        "   See docs/SIGS.md.\n";
    return rmhelp::UsageHint("sigs");
}

inline std::string Base(const std::string& p) { size_t s = p.find_last_of("/\\"); return s == std::string::npos ? p : p.substr(s + 1); }

// The module's function set (the persistent index) and its mapped image.
inline bool LoadTarget(const std::string& modTok, const std::string& dll, std::string& modName, std::string& path, std::string& sha,
                       uint64_t& base, libsig::Image& im, std::vector<libsig::Fn>& fns) {
    if (!AnnotTarget(modTok, dll, modName, path, base, sha)) return false;
    bincache::View v; std::string sha2; uint64_t b2 = 0;
    if (!OpenIndexFor(modName, path, v, sha2, b2)) return false;
    fns.clear(); fns.reserve(v.hdr->fnCount);
    for (uint32_t i = 0; i < v.hdr->fnCount; ++i) fns.push_back({ v.fns[i].begin, v.fns[i].end });
    std::sort(fns.begin(), fns.end(), [](const libsig::Fn& a, const libsig::Fn& b) { return a.begin < b.begin; });
    std::string err; if (!im.Load(path, err)) { std::cerr << "[ERROR] " << err << "\n"; return false; }
    return true;
}

inline std::string DefaultOut(const std::string& lib) {
    std::string exe = rmstore::ExeDir();
    if (IsDirP(exe + "/../sigs")) return exe + "/../sigs/" + lib + ".sig";
    std::string d = rmstore::SubDir("sigs"); std::filesystem::create_directories(d); return d + "/" + lib + ".sig";
}

inline void PrintGen(const libsig::Db& db, const libsig::GenStats& st, const std::string& out) {
    printf("// sigs make %s: %zu member(s): %zu COFF + %zu bigobj object(s), %zu /GL (LTCG IL, no code), %zu import record(s), %zu other\n",
           db.lib.c_str(), st.members, st.coffObjs, st.bigObjs, st.ltcgObjs, st.importObjs, st.otherObjs);
    printf("//   %zu function(s): %zu signature(s) kept, %zu too short, %zu duplicate (same name and bytes)\n", st.functions, db.sigs.size(), st.tooSmall, st.dupSame);
    printf("// wrote %s\n", out.c_str());
}

inline int Make(const std::vector<std::string>& pos, const std::string& lib, const std::string& outArg, const std::string& toolset,
                bool fromNames, const std::string& byList, const std::string& dll, const std::string& rvasFile) {
    if (lib.empty()) { std::cerr << "[ERROR] sigs make needs --lib <name> (the set's file stem, e.g. msvc14.29-libcmt)\n"; return 1; }
    libsig::Db db; db.lib = lib; libsig::GenStats st; std::string err;
    std::string out = outArg.empty() ? DefaultOut(lib) : outArg;
    if (!fromNames) {
        if (pos.size() < 2) return Usage();
        std::string srcs;
        for (size_t i = 1; i < pos.size(); ++i) {
            if (!libsig::GenFromArchive(pos[i], db, st, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
            srcs += (srcs.empty() ? "" : ",") + Base(pos[i]);   // basenames only: paths can carry account names
        }
        db.meta["source"] = srcs; if (!toolset.empty()) db.meta["toolset"] = toolset;
    } else {
        if (pos.size() < 2) { std::cerr << "[ERROR] sigs make <module> --from-names --lib <name>\n"; return 1; }
        std::string modName, path, sha; uint64_t base = 0; libsig::Image im; std::vector<libsig::Fn> fns;
        if (!LoadTarget(pos[1], dll, modName, path, sha, base, im, fns)) return 2;
        auto wantBy = SplitComma(byList);
        // --rvas F: only these functions (any "0x..." token in F, e.g. sigs_eval --emit-credible),
        // named by whatever the store says now (an import never overrides a better name there).
        std::set<uint32_t> only;
        if (!rvasFile.empty()) { std::ifstream f(rvasFile); std::string t; while (f >> t) { size_t p = 0;
            while ((p = t.find("0x", p)) != std::string::npos) { only.insert((uint32_t)strtoul(t.c_str() + p, nullptr, 16)); p += 2; } } }
        std::map<uint32_t, std::string> names;
        for (auto& kv : annot::Load(sha)) {
            const annot::Record& r = kv.second;
            if (r.name.empty() || rmnames::IsAutoName(r.name)) continue;
            bool inOnly = only.count(kv.first) != 0;
            if (!inOnly && (!only.empty() || !wantBy.empty()) && (wantBy.empty() || !LibSelected(r.by, wantBy))) continue;   // `sig:*` = every signature set
            std::string nm = r.name; size_t d = r.note.find("decorated: ");      // keep the decorated spelling when we have it
            if (d != std::string::npos) { size_t e = r.note.find('\n', d); nm = r.note.substr(d + 11, e == std::string::npos ? std::string::npos : e - d - 11); }
            if (nm.compare(0, 13, "FID_conflict:") == 0) nm.erase(0, 13);       // Ghidra FID's ambiguity marker
            names[kv.first] = nm;
        }
        libsig::GenFromImage(im, fns, names, lib, db, st);
        db.meta["source"] = modName + " sha256 " + sha.substr(0, 16) + (wantBy.empty() ? "" : " by=" + byList);
        printf("// %zu named function(s) in the store%s\n", names.size(), wantBy.empty() ? "" : (" with by=" + byList).c_str());
    }
    if (!libsig::SaveDb(db, out, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    PrintGen(db, st, out);
    return 0;
}

inline bool LoadSets(const std::vector<std::string>& want, libsig::Db& db, std::vector<std::string>& used) {
    for (auto& f : ListSigFiles()) {
        if (!LibSelected(f.lib, want)) continue;
        libsig::Db one; std::string err;
        if (!libsig::LoadDb(f.path, one, err)) { std::cerr << "[ERROR] " << err << "\n"; return false; }
        for (auto& s : one.sigs) { if (s.lib.empty()) s.lib = f.lib; db.sigs.push_back(std::move(s)); }
        used.push_back(f.lib);
    }
    db.Index();
    return true;
}

inline int Stats(bool json = false) {
    auto files = ListSigFiles();
    if (json) {      // {dirs:[..], sets:[{lib, path, sigs, code_bytes, refs, checkable_refs, mb, toolset, source}], total}
        auto esc = [](const std::string& x) { std::string o; for (unsigned char c : x) { if (c == '"' || c == '\\') { o += '\\'; o += (char)c; } else if (c < 0x20) o += ' '; else o += (char)c; } return o; };
        printf("{\"dirs\":["); bool f1 = true; for (auto& d : SigDirs()) { printf("%s\"%s\"", f1 ? "" : ",", esc(d).c_str()); f1 = false; }
        printf("],\"sets\":["); size_t tot = 0;
        for (size_t i = 0; i < files.size(); ++i) {
            libsig::Db db; std::string err; if (!libsig::LoadDb(files[i].path, db, err)) { printf("%s{\"lib\":\"%s\",\"error\":\"%s\"}", i ? "," : "", esc(files[i].lib).c_str(), esc(err).c_str()); continue; }
            size_t refs = 0, named = 0, bytes = 0; for (auto& sg : db.sigs) { bytes += sg.bytes.size(); for (auto& r : sg.refs) { ++refs; if (r.kind) ++named; } }
            printf("%s{\"lib\":\"%s\",\"path\":\"%s\",\"sigs\":%zu,\"code_bytes\":%zu,\"refs\":%zu,\"checkable_refs\":%zu,\"toolset\":\"%s\",\"source\":\"%s\"}", i ? "," : "",
                   esc(files[i].lib).c_str(), esc(files[i].path).c_str(), db.sigs.size(), bytes, refs, named, esc(db.meta.count("toolset") ? db.meta["toolset"] : "").c_str(),
                   esc(db.meta.count("source") ? db.meta["source"] : "").c_str());
            tot += db.sigs.size();
        }
        printf("],\"total\":%zu}\n", tot); return 0;
    }
    printf("// signature dirs:"); for (auto& d : SigDirs()) printf(" %s", d.c_str()); printf("\n");
    if (files.empty()) { printf("// no .sig files found (sigs make ... writes one; see docs/SIGS.md)\n"); return 0; }
    size_t tot = 0;
    for (auto& f : files) {
        libsig::Db db; std::string err; if (!libsig::LoadDb(f.path, db, err)) { printf("  %-32s ERROR %s\n", f.lib.c_str(), err.c_str()); continue; }
        size_t refs = 0, named = 0, bytes = 0; for (auto& s : db.sigs) { bytes += s.bytes.size(); for (auto& r : s.refs) { ++refs; if (r.kind) ++named; } }
        std::error_code ec; auto fsz = std::filesystem::file_size(f.path, ec);
        printf("  %-34s %6zu sig(s)  %8zu code bytes  %6zu ref(s) (%zu checkable)  %6.1f MB  %s%s%s\n", f.lib.c_str(), db.sigs.size(), bytes, refs, named,
               ec ? 0.0 : fsz / 1048576.0, db.meta.count("toolset") ? ("toolset " + db.meta["toolset"] + "  ").c_str() : "",
               db.meta.count("source") ? "from " : "", db.meta.count("source") ? db.meta["source"].substr(0, 80).c_str() : "");
        tot += db.sigs.size();
    }
    printf("// %zu set(s), %zu signature(s)\n", files.size(), tot);
    return 0;
}

inline bool IsSigBy(const std::string& by) { return by.compare(0, 4, "sig:") == 0; }

inline int MatchCmd(const std::vector<std::string>& pos, const std::string& dll, const std::vector<std::string>& want, bool list, bool json,
                    bool apply, bool dry, bool showAmb, uint32_t minConcrete) {
    std::string modName, path, sha; uint64_t base = 0; libsig::Image im; std::vector<libsig::Fn> fns;
    if (!LoadTarget(pos[0], dll, modName, path, sha, base, im, fns)) return 2;
    libsig::Db db; std::vector<std::string> used;
    if (!LoadSets(want, db, used)) return 2;
    if (db.sigs.empty()) { std::cerr << "[ERROR] no signatures selected (sigs stats lists the sets)\n"; return 2; }
    libsig::MatchOpts o; o.minConcrete = minConcrete;
    libsig::MatchResult R = libsig::Match(db, im, fns, o);
    // display names: the same demangler `names import` uses
    std::vector<namesverb::Item> items; for (auto& h : R.hits) { namesverb::Item it; it.addr = h.rva; it.isRva = true; it.name = h.name; items.push_back(it); }
    namesverb::DemangleAll(items);
    const rmnames::Provider& P = rmnames::For(modName, path, base);
    std::map<std::string, size_t> perLib; for (auto& h : R.hits) ++perLib[h.lib];
    if (json) {
        std::ostringstream js; js << "{\"module\":\"" << JsonEsc(modName) << "\",\"sha256\":\"" << sha << "\",\"sets\":[";
        for (size_t i = 0; i < used.size(); ++i) js << (i ? "," : "") << "\"" << JsonEsc(used[i]) << "\"";
        js << "],\"signatures\":" << db.sigs.size() << ",\"functions\":" << R.fnsScanned << ",\"hits\":[";
        for (size_t i = 0; i < R.hits.size(); ++i) { auto& h = R.hits[i]; auto e = P.find(h.rva);
            js << (i ? "," : "") << "{\"rva\":" << h.rva << ",\"name\":\"" << JsonEsc(items[i].name) << "\",\"decorated\":\"" << JsonEsc(h.name)
               << "\",\"lib\":\"" << JsonEsc(h.lib) << "\",\"len\":" << h.sigLen << ",\"concrete\":" << h.concrete << ",\"verified\":" << h.verified
               << ",\"existing\":\"" << JsonEsc(e ? e->name : "") << "\",\"existing_by\":\"" << JsonEsc(e ? e->by : "") << "\"}"; }
        js << "],\"ambiguous\":[";
        for (size_t i = 0; i < R.ambiguous.size(); ++i) { js << (i ? "," : "") << "{\"rva\":" << R.ambiguous[i].first << ",\"names\":[";
            for (size_t k = 0; k < R.ambiguous[i].second.size(); ++k) js << (k ? "," : "") << "\"" << JsonEsc(R.ambiguous[i].second[k]) << "\"";
            js << "]}"; }
        js << "]}\n"; std::cout << js.str();
        if (!apply) return 0;
    } else {
        printf("// sigs %s match: %zu signature(s) from %zu set(s) over %zu function(s)\n", modName.c_str(), db.sigs.size(), used.size(), R.fnsScanned);
        printf("//   %zu named; %zu byte match(es) rejected by a reference (import / constant differs), %zu ended early/late,\n"
               "//   %zu ambiguous (several names still fit), %zu too weak (short, nothing confirmed), %zu dropped (one name on several functions)\n",
               R.hits.size(), R.refRejected, R.endRejected, R.ambiguous.size(), R.tooWeak, R.multiSite);
        for (auto& kv : perLib) printf("//   %-34s %zu\n", kv.first.c_str(), kv.second);
        if (list) for (size_t i = 0; i < R.hits.size(); ++i) { auto& h = R.hits[i]; auto e = P.find(h.rva);
            printf("  +0x%-8X %-50s %-26s len %-5u conf %d%s%s\n", h.rva, items[i].name.c_str(), h.lib.c_str(), h.sigLen, h.verified,
                   e ? "   [has name: " : "", e ? (e->name + " by " + e->by + "]").c_str() : ""); }
        if (showAmb) for (auto& a : R.ambiguous) { printf("  ambiguous +0x%-8X", a.first); for (size_t k = 0; k < a.second.size() && k < 4; ++k) printf(" %s", a.second[k].c_str()); printf("%s\n", a.second.size() > 4 ? " ..." : ""); }
    }
    if (!apply) { if (!json) printf("// --apply writes these as by=sig:<set> (an existing name always wins); --list prints them\n"); return 0; }
    size_t nNew = 0, nKept = 0, nSame = 0, nRe = 0; std::vector<annot::Record> writes;
    auto cur = annot::Load(sha);
    for (size_t i = 0; i < R.hits.size(); ++i) {
        const libsig::Hit& h = R.hits[i]; const std::string& nm = items[i].name;
        auto e = P.find(h.rva);
        if (e && !IsSigBy(e->by)) { ++nKept; continue; }                    // user / IDA / registrations / proj / export win
        auto ci = cur.find(h.rva);
        annot::Record r; if (ci != cur.end()) r = ci->second;
        if (ci != cur.end() && r.name == nm && r.by == "sig:" + h.lib) { ++nSame; continue; }
        if (ci != cur.end() && !r.name.empty() && !IsSigBy(r.by) && !rmnames::IsAutoName(r.name)) { ++nKept; continue; }
        (e ? nRe : nNew)++;
        r.rva = h.rva; r.name = nm; r.by = "sig:" + h.lib; r.confidence = "med"; r.module = modName; r.ts = annot::NowStamp();
        r.evidence = "library signature " + h.lib + ": " + h.evidence;
        if (nm != h.name && r.note.find(h.name) == std::string::npos) r.note = "decorated: " + h.name;
        writes.push_back(r);
    }
    fprintf(json ? stderr : stdout, "// apply: %zu new, %zu re-signed, %zu unchanged, %zu kept (function already has a non-signature name)\n", nNew, nRe, nSame, nKept);
    if (dry) { fprintf(json ? stderr : stdout, "// --dry-run: nothing written (%zu record(s) would go to %s)\n", writes.size(), annot::PathForBuild(sha).c_str()); return 0; }
    for (auto& r : writes) { std::string werr; if (!annot::Append(sha, r, werr)) { std::cerr << "[ERROR] " << werr << "\n"; return 2; } }
    rmnames::Invalidate();
    fprintf(json ? stderr : stdout, "// wrote %zu record(s) to %s\n", writes.size(), annot::PathForBuild(sha).c_str());
    return 0;
}

// `sigs <module> clear`: delete every by=sig:* record (e.g. before re-applying a new set).
inline int Clear(const std::string& modTok, const std::string& dll, bool dry) {
    std::string modName, path, sha; uint64_t base = 0;
    if (!AnnotTarget(modTok, dll, modName, path, base, sha)) return 2;
    size_t n = 0;
    for (auto& kv : annot::Load(sha)) {
        if (!IsSigBy(kv.second.by)) continue; ++n; if (dry) continue;
        annot::Record r; r.rva = kv.first; r.by = kv.second.by; r.module = modName; r.ts = annot::NowStamp();
        std::string err; if (!annot::Append(sha, r, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    }
    printf("// %s %zu signature name(s) (by=sig:*) from %s\n", dry ? "would delete" : "deleted", n, annot::PathForBuild(sha).c_str());
    return 0;
}

inline int Run(int argc, char** argv) {
    std::vector<std::string> pos; std::string dll, lib, out, toolset, by, rvasFile; std::vector<std::string> want;
    bool list = false, json = false, apply = false, dry = false, fromNames = false, amb = false; uint32_t minC = 16;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--lib" && i + 1 < argc) { lib = argv[++i]; for (auto& w : SplitComma(lib)) want.push_back(w); }
        else if (a == "--to" && i + 1 < argc) out = argv[++i];          // (--out is the global stdout redirect)
        else if (a == "--toolset" && i + 1 < argc) toolset = argv[++i];
        else if (a == "--by" && i + 1 < argc) by = argv[++i];
        else if (a == "--rvas" && i + 1 < argc) rvasFile = argv[++i];
        else if (a == "--min-concrete" && i + 1 < argc) minC = (uint32_t)atoi(argv[++i]);
        else if (a == "--from-names") fromNames = true;
        else if (a == "--list") list = true; else if (a == "--json") json = true;
        else if (a == "--apply") apply = true; else if (a == "--dry-run" || a == "-n") dry = true;
        else if (a == "--ambiguous") amb = true;
        else pos.push_back(a); }
    if (pos.empty()) return Usage();
    if (pos[0] == "stats" || pos[0] == "list") return Stats(json);
    if (pos[0] == "make") return Make(pos, lib, out, toolset, fromNames, by, dll, rvasFile);
    if (pos.size() >= 2 && pos[1] == "match") return MatchCmd(pos, dll, want, list, json, apply, dry, amb, minC);
    if (pos.size() >= 2 && pos[1] == "clear") return Clear(pos[0], dll, dry);
    static const std::vector<std::string> kSubs = { "stats", "list", "make", "match", "clear" };
    const std::string& bad = pos.size() >= 2 ? pos[1] : pos[0];
    if (pos.size() >= 2 || bad.find('.') == std::string::npos)   // `sigs <module>` alone is a missing subcommand
        return rmhelp::UnknownSub("sigs", bad, kSubs, "reverseme sigs stats | sigs make ... | sigs <module> match|clear ...");
    return Usage();
}

} // namespace sigsverb

static int RunSigs(int argc, char** argv) { return sigsverb::Run(argc, argv); }
