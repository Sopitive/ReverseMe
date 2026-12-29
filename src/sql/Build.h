#pragma once
// sql/Build.h -- `reverseme db <module>`: the analysis as a SQLite database (docs/SQL.md).
//
// A QUERY LAYER, generated: every table is filled from the same structures the CLI verbs
// print from (nbridge::Open = `funcs`, the index = `callers`, ScanPeStrings = `strings`,
// ParsePeImports = `imports`, clsm::Model = `classes`, rmnames = `names`, the type DB and the
// user type store = `types`, libsig = `sigs match`). Nothing here changes how any of those
// store their data.
//
// STALENESS. The database lives at <cache>/<sha16>.sqlite and carries a `meta` table with
// the inputs it was built from (fp_* rows): the binary's sha256, the index (extract version
// + build time + body hash, so a rebuilt tool or index rebuilds it), the names store and
// project file, the user types, the signature sets, the type facts cache, the schema and
// tool versions. `sql` recomputes them on every open and rebuilds on any difference.
//
// Included by Cli.cpp after NativeBridge.h, ClassModel.h, types/CliHook.h and SigsVerb.h.
#include "sql/Sqlite.h"
#include "sql/Schema.h"
#include "sql/Scan.h"
#include "ppc/PpcAnalysis.h"   // Xbox 360 modules: xref rows come from the PowerPC analysis, not the x86 scan
#include "PeRes.h"
#include "cls/Ensure.h"
#include "cls/Header.h"
#include <sys/stat.h>

namespace sqldb {

// A file's identity for the fingerprint: "size:mtime_ns", "-" when missing.
inline std::string FileStamp(const std::string& p) {
    struct stat st{}; if (p.empty() || ::stat(p.c_str(), &st) != 0) return "-";
#if defined(_WIN32)
    long long ns = (long long)st.st_mtime * 1000000000LL;
#else
    long long ns = (long long)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
#endif
    return std::to_string((long long)st.st_size) + ":" + std::to_string(ns);
}

struct Target {
    std::string modTok, modName, path, sha;
    uint64_t base = 0;
    std::string dbPath;
    std::map<std::string, std::string> fp;     // fp_* -> value, compared with the db's meta
};

inline std::string DefaultDbPath(const std::string& sha) {
    bincache::EnsureCacheDir(); return bincache::BinCacheDir(sha) + "/" + sha.substr(0, 16) + ".sqlite";
}

// The inputs a database is built from. Opens (and if needed builds) the index, as `callers`.
inline bool Fingerprint(Target& T, bool wantTypes, std::string& err) {
    bincache::View v; std::string sha2; uint64_t b2 = 0;
    if (!OpenIndexFor(T.modName, T.path, v, sha2, b2)) { err = "no usable index"; return false; }
    char b[160];
    snprintf(b, sizeof b, "fmt%u.extract%u.built%llu.body%016llx.fns%u.ind%llu", v.hdr->formatVersion, v.hdr->extractVersion,
             (unsigned long long)v.hdr->builtUnix, (unsigned long long)v.hdr->bodyHash, v.hdr->fnCount, (unsigned long long)v.hdr->indCount);
    T.fp["fp_sha256"] = T.sha;
    T.fp["fp_index"] = b;
    const char* gm = getenv("REVERSEME_NAME_GUESS_MARK");
    T.fp["fp_names"] = "store " + FileStamp(annot::PathForBuild(T.sha)) + " | project " + rmnames::ProjectPath() + " "
                     + FileStamp(rmnames::ProjectPath()) + " | guessmark " + (gm ? gm : "");
    std::string ud = annot::StoreRoot() + "/usertypes/" + T.sha.substr(0, 16);
    T.fp["fp_usertypes"] = FileStamp(ud + ".types.json") + " " + FileStamp(ud + ".applied.json");
    std::string sigs; for (auto& f : sigsverb::ListSigFiles()) sigs += f.lib + "=" + FileStamp(f.path) + " ";
    T.fp["fp_sigs"] = sigs.empty() ? "-" : sigs;
    std::string facts;
    bool any = getenv("REVERSEME_TYPES_ANY_BUILD_FACTS") != nullptr;
    T.fp["fp_facts"] = types::FactsCached(T.sha, bincache::CacheRoot(), any, &facts) ? facts : (wantTypes ? "extract" : "-");
    T.fp["fp_classes"] = "v" + std::to_string(rmcls::kInferVersion) + " " + FileStamp(rmcls::CacheFile(T.sha));
    T.fp["fp_schema"] = std::to_string(rmsql::kSchemaVersion);
    T.fp["fp_tool"] = std::string(RM_VERSION_STR) + " " + RM_GIT_STR;
    return true;
}

// Is the database at T.dbPath current? `why` says what differs (or that it is missing).
inline bool IsCurrent(const Target& T, std::string& why) {
    struct stat st{}; if (::stat(T.dbPath.c_str(), &st) != 0) { why = "no database yet"; return false; }
    rmsql::Db db; std::string err;
    if (!db.open(T.dbPath, SQLITE_OPEN_READONLY, err) || !db.hasTable("meta")) { why = "unreadable database (" + err + ")"; return false; }
    for (auto& kv : T.fp) {
        rmsql::Stmt s; if (!s.prepare(db.get(), "SELECT value FROM meta WHERE key = ?", err)) { why = err; return false; }
        s.t(1, kv.first);
        std::string have = s.step() == SQLITE_ROW ? s.text(0) : "(none)";
        if (have != kv.second) { why = kv.first.substr(3) + " changed"; return false; }
    }
    return true;
}

// ---- the builder ----------------------------------------------------------------------------
struct Options {
    bool force = false, quiet = false, wantTypes = false, noTypes = false;
    int jobs = 0;
};

struct Builder {
    Target& T; const Options& O;
    rmsql::Db db; std::string err;
    std::map<std::string, std::string> meta;   // written last (with T.fp)
    nbridge::Target nt;                        // `funcs`: functions, names, exports, PE geometry
    bincache::View view;                       // the index: traits, direct + indirect edges
    const rmnames::Provider* P = nullptr;      // names in effect
    std::vector<sqlscan::Fn> scan;             // per-site references, one per index range
    std::map<uint32_t, uint32_t> fnEnd;        // the `funcs` list: start -> end (0 = named, no range)
    std::set<uint32_t> strRvas;                // strings table starts
    std::map<uint32_t, std::pair<std::string, std::string>> gType;   // global rva -> (ctype, origin)
    std::map<uint32_t, uint32_t> gSize;
    std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();

    Builder(Target& t, const Options& o) : T(t), O(o) {}
    void note(const char* fmt, ...) {
        if (O.quiet) return;
        double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        fprintf(stderr, "[db] %6.1fs  ", s);
        va_list ap; va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap); fputc('\n', stderr);
    }
    bool ex(const std::string& sql) { if (db.exec(sql, err)) return true; err = sql.substr(0, 60) + ": " + err; return false; }
    bool prep(rmsql::Stmt& s, const std::string& sql) { return s.prepare(db.get(), sql, err); }
    const ExSec* secOf(uint32_t r) const { return nt.g.secOf(r); }
    std::string secName(uint32_t r) const { const ExSec* s = secOf(r); return s ? std::string(s->name) : std::string(); }
    bool isExec(uint32_t r) const { const ExSec* s = secOf(r); return s && (s->ch & 0x20000000u); }
    void count(const char* table) { meta[std::string("rows_") + table] = db.scalar(std::string("SELECT count(*) FROM ") + table); }

    bool Load();          // gather the module (nt, view, names, scan)
    bool Schema();
    bool Functions();
    bool Xrefs();
    bool StringsImports();
    bool NamesGlobals();
    bool Classes();
    bool ClassAssoc();    // class_defs, class_members (cls/): the class association layer, store + analysis cache + names
    bool Types();
    bool FuncTypes(const types::Db* tdb, const types::UserStore& us);
    bool Sigs();
    bool Templates();     // template families (src/templ/Families.h) from functions, sig_matches and the RTTI tables
    bool PeTables();      // resources, rich_header: read from the file itself
    bool Finish();
};

inline bool Builder::Load() {
    if (!nbridge::Open(T.modName, "", nt, false)) { err = "cannot open " + T.modName; return false; }
    std::string sha2; uint64_t b2 = 0;
    if (!OpenIndexFor(T.modName, T.path, view, sha2, b2)) { err = "no usable index"; return false; }
    P = &rmnames::For(T.modName, T.path, T.base);
    for (auto& f : nt.fns) fnEnd[f.first] = f.second;
    for (auto& kv : nt.names) if (!fnEnd.count(kv.first) && !nt.fnOf(kv.first) && isExec(kv.first)) fnEnd[kv.first] = 0;
    // per-site scan of every indexed range (sql/Scan.h)
    sqlscan::Classifier C;
    for (auto& s : nt.g.secs) if (!(s.ch & 0x20000000u)) C.data.push_back({ s.va, s.va + (std::max)(s.vs, s.rs) });
    { std::vector<ImportEntry> imps; ParsePeImports(nt.g, imps); for (auto& e : imps) C.iat.insert(e.iatRva); }
    scan.resize(view.hdr->fnCount);
    for (uint32_t i = 0; i < view.hdr->fnCount; ++i) { scan[i].begin = view.fns[i].begin; scan[i].end = view.fns[i].end; }
    // Xbox 360 (PowerPC, machine 0x1F2): the x86 capstone scan mis-decodes every word, so its call
    // targets are garbage (and the index's SP_CALL span is empty for PPC). Take the xref rows from the
    // PowerPC analysis instead -- the same edges/refs `callers`, `callees` and `xref` report. PE file
    // headers are always little-endian, even for a big-endian target.
    uint16_t machine = 0;
    if (nt.g.img.size() > 0x40) {
        auto u16le = [&](size_t o) { return o + 2 <= nt.g.img.size() ? (uint32_t)nt.g.img[o] | (uint32_t)nt.g.img[o + 1] << 8 : 0u; };
        uint32_t pe = u16le(0x3c) | u16le(0x3e) << 16;
        if ((size_t)pe + 6 <= nt.g.img.size()) machine = (uint16_t)u16le(pe + 4);
    }
    if (machine == 0x01F2) {
        std::shared_ptr<const ppc::Analysis> A = ppc::GetAnalysis(T.path, err);
        if (!A) { if (err.empty()) err = "PowerPC analysis failed"; return false; }
        std::vector<std::pair<uint32_t, uint32_t>> byBegin;   // (begin, scan index), to find a ref's owning function
        byBegin.reserve(scan.size());
        for (uint32_t i = 0; i < scan.size(); ++i) byBegin.push_back({ scan[i].begin, i });
        std::sort(byBegin.begin(), byBegin.end());
        for (auto& r : A->refs) {
            uint8_t k;
            switch (r.kind) {
                case ppc::RK_CALL: k = sqlscan::K_CALL; break;
                case ppc::RK_TAIL: k = sqlscan::K_TAIL; break;
                case ppc::RK_JUMP: k = sqlscan::K_JUMP; break;
                case ppc::RK_ADDR: k = sqlscan::K_LEA;  break;   // address formed in a register (addr_taken)
                case ppc::RK_READ: k = sqlscan::K_READ; break;
                case ppc::RK_WRITE: k = sqlscan::K_WRITE; break;
                default: continue;   // RK_DATA: the site is a data cell, not inside a function
            }
            auto it = std::upper_bound(byBegin.begin(), byBegin.end(), std::make_pair(r.site, UINT32_MAX));
            if (it == byBegin.begin()) continue;
            --it; sqlscan::Fn& f = scan[it->second];
            if (r.site >= f.begin && r.site < f.end) f.rows.push_back({ r.site, r.target, k });
        }
        note("%zu functions (funcs), %u ranges (PowerPC analysis, %zu refs)", fnEnd.size(), view.hdr->fnCount, A->refs.size());
        return true;
    }
    if (!sqlscan::ScanAll(nt.g.img, nt.g.secs, nt.g.base, C, scan, idx::JobsDefault(O.jobs))) { err = "capstone failed"; return false; }
    note("%zu functions (funcs), %u indexed ranges scanned", fnEnd.size(), view.hdr->fnCount);
    return true;
}

inline bool Builder::Schema() {
    if (!ex("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA locking_mode=EXCLUSIVE; "
            "PRAGMA temp_store=MEMORY; PRAGMA cache_size=-262144; PRAGMA page_size=8192")) return false;
    for (const auto& t : rmsql::kTables)      // the imported tables too (empty), so ledger_v always runs
        if (!strncmp(t.ddl, "CREATE TABLE", 12) && !ex(t.ddl)) return false;
    return ex("BEGIN");
}

inline bool Builder::Functions() {
    rmsql::Stmt s;
    if (!prep(s, "INSERT INTO functions(rva, va, size, end, name, display, name_source, name_by, confidence, is_guess, is_thunk, is_stub, "
                 "is_import_thunk, section, n_insns, n_blocks, in_index) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")) return false;
    std::unordered_map<uint32_t, const sqlscan::Fn*> byBegin; for (auto& f : scan) byBegin[f.begin] = &f;
    for (auto& [rva, end] : fnEnd) {
        uint32_t size = end ? end - rva : 0;
        const rmnames::Entry* e = P->find(rva);
        std::string name = e ? e->name : std::string();
        if (!e) { auto it = nt.names.find(rva); if (it != nt.names.end()) name = it->second; }   // an export the provider skips
        const bincache::FnEntry* fe = view.find(rva);
        auto sc = byBegin.find(rva);
        s.i(1, rva).i(2, (int64_t)(nt.g.base + rva)).i(3, size).i(4, rva + size).tn(5, name).t(6, nt.nameOf(rva));
        if (e) s.t(7, rmnames::SrcName(e->src)).tn(8, e->by).tn(9, e->conf).i(10, e->guess ? 1 : 0);
        else if (!name.empty()) s.t(7, "export").n(8).n(9).i(10, 0);
        else s.n(7).n(8).n(9).i(10, 0);
        if (fe) s.i(11, (fe->flags & bincache::FF_THUNK) ? 1 : 0).i(12, (fe->flags & (bincache::FF_ONLY_RET | bincache::FF_CONST_RET)) ? 1 : 0);
        else s.n(11).n(12);
        if (sc != byBegin.end()) s.i(13, sc->second->importThunk ? 1 : 0); else s.n(13);
        s.tn(14, secName(rva));
        if (fe) s.i(15, fe->insns); else s.n(15);
        if (sc != byBegin.end()) s.i(16, sc->second->blocks); else s.n(16);
        s.i(17, fe ? 1 : 0);
        if (!s.run(err)) return false;
    }
    count("functions");
    return true;
}

inline const char* IndKind(uint16_t k) {
    switch (k) { case iedge::K_VCALL: return "vcall"; case iedge::K_VCAND: return "this_typed"; case iedge::K_TABLE: return "fnptr_table";
                 case iedge::K_ADDR: return "addr_taken"; case iedge::K_VTSLOT: return "vtable_slot"; case iedge::K_DATAPTR: return "data_ptr";
                 default: return "?"; }
}

// Direct sites from the scan, checked against the index's call set per function; then the
// index's indirect edges verbatim.
inline bool Builder::Xrefs() {
    rmsql::Stmt s;
    if (!prep(s, "INSERT INTO xrefs VALUES(?,?,?,?,?,?)")) return false;
    size_t extraIdx = 0, extraScan = 0;
    for (auto& f : scan) {
        std::set<uint32_t> got;
        for (auto& r : f.rows) {
            if (r.kind == sqlscan::K_CALL || r.kind == sqlscan::K_TAIL) got.insert(r.dst);
            s.i(1, f.begin).i(2, r.site).i(3, r.dst).t(4, sqlscan::KindName(r.kind)).n(5).n(6);
            if (!s.run(err)) return false;
        }
        const bincache::FnEntry* fe = view.find(f.begin); if (!fe) continue;
        uint32_t n = 0; const int64_t* a = view.span(*fe, bincache::SP_CALL, n);
        std::set<uint32_t> want; for (uint32_t k = 0; k < n; ++k) want.insert((uint32_t)a[k]);
        for (uint32_t d : want) if (!got.count(d)) {      // an index edge the scan did not reproduce
            ++extraIdx; s.i(1, f.begin).n(2).i(3, d).t(4, "call").n(5).n(6); if (!s.run(err)) return false; }
        for (uint32_t d : got) if (!want.count(d)) ++extraScan;
    }
    for (uint64_t i = 0; view.ind && i < view.hdr->indCount; ++i) {
        const bincache::IndRec& r = view.ind[i];
        if (r.src) s.i(1, r.src); else s.n(1);
        uint32_t site = r.site ? r.site : (r.kind == iedge::K_VTSLOT ? r.aux + 8u * r.slot : 0);
        if (site) s.i(2, site); else s.n(2);
        s.i(3, r.dst).t(4, IndKind(r.kind));
        if (r.kind == iedge::K_ADDR) s.n(5).n(6); else s.i(5, r.aux).i(6, r.slot);
        if (!s.run(err)) return false;
    }
    // data_ptr rows (an 8-byte function pointer stored in data, outside RTTI vtables) are the
    // index's K_DATAPTR records, written by the loop above: the same edges `callers`/`xref`
    // print, with aux = the table run's first cell and slot = the index in that run.
    meta["xref_index_only_edges"] = std::to_string(extraIdx);
    meta["xref_scan_only_edges"] = std::to_string(extraScan);
    count("xrefs");
    note("xrefs: %s rows (%zu index-only / %zu scan-only direct edges)", meta["rows_xrefs"].c_str(), extraIdx, extraScan);
    return true;
}

inline bool Builder::StringsImports() {
    // strings: what `strings <m>` lists by default (min 4, ascii + utf16, no code sections)
    std::vector<FoundStr> hits;
    ScanPeStrings(nt.g.img, nt.g.secs, nt.g.base, 4, true, true, false, "", 0, hits, "");
    std::sort(hits.begin(), hits.end(), [](const FoundStr& a, const FoundStr& b) { return a.rva < b.rva; });
    rmsql::Stmt s, r;
    if (!prep(s, "INSERT INTO strings VALUES(?,?,?,?,?,?)") || !prep(r, "INSERT INTO string_refs VALUES(?,?,?,?)")) return false;
    std::vector<std::pair<uint32_t, uint32_t>> strSpan;     // [start, end) in bytes, sorted by start (hits are)
    for (auto& h : hits) {
        strRvas.insert(h.rva);
        { uint32_t chars = 0; for (unsigned char ch : h.text) if ((ch & 0xC0) != 0x80) ++chars;
          strSpan.push_back({ h.rva, h.rva + (std::string(h.enc) == "utf16" ? 2 * chars : (uint32_t)h.text.size()) }); }
        s.i(1, h.rva).i(2, (int64_t)h.va).t(3, h.text).t(4, h.enc).i(5, (int64_t)h.text.size()).t(6, h.sec);
        if (!s.run(err)) return false;
    }
    for (auto& f : scan) {
        std::set<std::pair<uint32_t, uint32_t>> seen;
        for (auto& x : f.rows) {
            if (x.kind < sqlscan::K_READ) continue;
            uint32_t start = x.dst;
            if (!strRvas.count(x.dst)) {   // a `lea` into the middle of a string (a suffix: `"%s: %d"` + 4)
                if (x.kind == sqlscan::K_WRITE) continue;
                auto it = std::upper_bound(strSpan.begin(), strSpan.end(), std::make_pair(x.dst, 0xFFFFFFFFu));
                if (it == strSpan.begin() || x.dst >= (--it)->second) continue;
                start = it->first;
            }
            if (!seen.insert({ x.site, x.dst }).second) continue;
            r.i(1, f.begin).i(2, x.site).i(3, start).i(4, x.dst - start); if (!r.run(err)) return false;
        }
    }
    count("strings"); count("string_refs");
    // imports + their call/jmp sites: `imports --sites`
    std::vector<ImportEntry> imps; ParsePeImports(nt.g, imps);
    std::set<uint32_t> slots; std::map<uint32_t, std::string> label;
    if (!prep(s, "INSERT OR IGNORE INTO imports VALUES(?,?,?,?,?)")) return false;
    for (auto& e : imps) {
        slots.insert(e.iatRva);
        label[e.iatRva] = e.dll + "!" + (e.byOrdinal ? "#" + std::to_string(e.ordinal) : e.name);
        s.t(1, e.dll); if (e.byOrdinal) s.n(2).i(3, e.ordinal); else s.t(2, e.name).n(3);
        s.i(4, e.iatRva).i(5, (int64_t)e.iatVa);
        if (!s.run(err)) return false;
    }
    std::map<uint32_t, int> cnt; std::map<uint32_t, std::vector<IatCallSite>> sites;
    ScanIatCallSites(nt.g, slots, cnt, &sites);
    if (!prep(r, "INSERT INTO import_refs VALUES(?,?,?,?,?)")) return false;
    for (auto& [slot, v] : sites) for (auto& c : v) {
        uint32_t f = nt.fnOf(c.insnRva);
        if (f) r.i(1, f); else r.n(1);
        r.i(2, c.insnRva).i(3, slot).t(4, label[slot]).t(5, c.isJmp ? "jmp" : "call");
        if (!r.run(err)) return false;
    }
    if (!prep(s, "INSERT INTO exports VALUES(?,?,?,?)")) return false;
    for (auto& x : nt.exports) { s.i(1, x.rva).i(2, x.ord).tn(3, x.name).tn(4, x.fwd); if (!s.run(err)) return false; }
    if (!prep(s, "INSERT INTO sections VALUES(?,?,?,?,?,?,?,?)")) return false;
    for (auto& x : nt.g.secs) {
        s.t(1, x.name).i(2, x.va).i(3, (int64_t)(nt.g.base + x.va)).i(4, x.vs).i(5, x.rs).i(6, x.ch)
         .i(7, (x.ch & 0x20000000u) ? 1 : 0).i(8, (x.ch & 0x80000000u) ? 1 : 0);
        if (!s.run(err)) return false;
    }
    count("imports"); count("import_refs");
    note("strings %s (%s refs), imports %s (%s sites)", meta["rows_strings"].c_str(), meta["rows_string_refs"].c_str(),
         meta["rows_imports"].c_str(), meta["rows_import_refs"].c_str());
    return true;
}

// names in effect, the annotation records, and globals (needs Types() first for gType).
inline bool Builder::NamesGlobals() {
    rmsql::Stmt s;
    if (!prep(s, "INSERT INTO names VALUES(?,?,?,?,?,?,?,?,?)")) return false;
    for (auto& [rva, e] : P->best) {
        s.i(1, rva).t(2, e.name).t(3, rmnames::Shown(e)).t(4, rmnames::SrcName(e.src)).tn(5, e.by).tn(6, e.conf)
         .i(7, e.guess ? 1 : 0).i(8, fnEnd.count(rva) ? 1 : 0).tn(9, secName(rva));
        if (!s.run(err)) return false;
    }
    if (!prep(s, "INSERT INTO annotations VALUES(?,?,?,?,?,?,?,?)")) return false;
    for (auto& [rva, r] : annot::Load(T.sha)) {
        std::string tags; for (auto& t : r.tags) tags += (tags.empty() ? "" : " ") + t;
        s.i(1, rva).tn(2, r.name).tn(3, tags).tn(4, r.note).tn(5, r.confidence).tn(6, r.evidence).tn(7, r.by).tn(8, r.ts);
        if (!s.run(err)) return false;
    }
    // globals: data targets of code, named data, typed data
    std::set<uint32_t> g;
    for (auto& f : scan) for (auto& x : f.rows) if (x.kind >= sqlscan::K_READ) g.insert(x.dst);
    for (auto& kv : P->best) if (secOf(kv.first) && !isExec(kv.first)) g.insert(kv.first);
    for (auto& kv : gType) g.insert(kv.first);
    if (!prep(s, "INSERT INTO globals VALUES(?,?,?,?,?,?,?,?)")) return false;
    for (uint32_t rva : g) {
        const rmnames::Entry* e = P->find(rva);
        auto ty = gType.find(rva); auto sz = gSize.find(rva);
        s.i(1, rva).i(2, (int64_t)(nt.g.base + rva)).tn(3, e ? e->name : std::string()).tn(4, secName(rva));
        if (sz != gSize.end()) s.i(5, sz->second); else s.n(5);
        if (ty != gType.end()) s.t(6, ty->second.first).t(7, ty->second.second); else s.n(6).n(7);
        s.i(8, strRvas.count(rva) ? 1 : 0);
        if (!s.run(err)) return false;
    }
    count("names"); count("annotations"); count("globals");
    note("names %s, annotations %s, globals %s", meta["rows_names"].c_str(), meta["rows_annotations"].c_str(), meta["rows_globals"].c_str());
    return true;
}

inline bool Builder::Classes() {
    clsm::Model cm; cm.build(nt.g.img, nt.g.secs, nt.g.base);
    rmsql::Stmt v, sl, c, b;
    if (!prep(v, "INSERT OR IGNORE INTO vtables VALUES(?,?,?,?,?)") || !prep(sl, "INSERT INTO vtable_slots VALUES(?,?,?)")
        || !prep(c, "INSERT INTO classes VALUES(?,?,?,?,?,?)") || !prep(b, "INSERT INTO class_bases VALUES(?,?,?,?,?)")) return false;
    for (auto& [name, cl] : cm.byName) {
        c.t(1, name).t(2, cl.kind).t(3, cl.decorated).i(4, (int64_t)cl.vts.size()).i(5, (int64_t)cl.bases.size()).i(6, (int64_t)cl.derived.size());
        if (!c.run(err)) return false;
        for (auto& x : cl.vts) {
            v.i(1, x.rva).t(2, name).i(3, x.slots).i(4, x.offset).i(5, x.col); if (!v.run(err)) return false;
            for (size_t i = 0; i < x.fns.size(); ++i) { sl.i(1, x.rva).i(2, (int64_t)i).i(3, x.fns[i]); if (!sl.run(err)) return false; }
        }
        for (auto& bs : cl.bases) {
            b.t(1, name).t(2, bs.name).i(3, bs.direct ? 1 : 0).i(4, bs.mdisp).i(5, bs.pdisp != -1 ? 1 : 0);
            if (!b.run(err)) return false;
        }
    }
    count("vtables"); count("vtable_slots"); count("classes");
    note("classes %s, vtables %s", meta["rows_classes"].c_str(), meta["rows_vtables"].c_str());
    return true;
}

// class association layer: the cache of the structural inference is (re)built when missing, then merged with the store and the names
inline bool Builder::ClassAssoc() {
    rmcls::FnList ranges; for (auto& kv : fnEnd) if (kv.second > kv.first) ranges.push_back({ kv.first, kv.second });
    std::string e2; if (!rmcls::EnsureCache(T.path, T.sha, T.modName, ranges, *P, false, nullptr, e2)) { note("class inference skipped: %s", e2.c_str()); }
    T.fp["fp_classes"] = "v" + std::to_string(rmcls::kInferVersion) + " " + FileStamp(rmcls::CacheFile(T.sha));      // the cache may have just been written
    rmcls::Db d = rmcls::LoadFullDb(T.sha, rmcls::NameRecs(*P, T.sha));
    rmsql::Stmt c, m;
    if (!prep(c, "INSERT INTO class_defs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)") || !prep(m, "INSERT INTO class_members VALUES(?,?,?,?,?,?,?,?,?,?,?)")) return false;
    for (auto& kv : d.classes) {
        const rmcls::ClassRec& r = kv.second; rmcls::ClassCounts n = rmcls::Count(d, r.name);
        std::string bs, vs; for (auto& x : r.bases) bs += (bs.empty() ? "" : ",") + x; for (uint32_t v : r.vtables) vs += (vs.empty() ? "" : ",") + rmcls::Hex(v);
        c.t(1, r.name).t(2, r.kind).t(3, bs).t(4, vs).i(5, r.size).t(6, r.user ? "user" : r.src).t(7, r.conf).i(8, r.user ? 1 : 0).i(9, (int64_t)n.methods).i(10, (int64_t)n.virt).i(11, (int64_t)n.ctors).i(12, (int64_t)n.dtors).t(13, r.note);
        if (!c.run(err)) return false;
    }
    for (auto& mm : d.members) {
        m.i(1, mm.fn).t(2, mm.cls).t(3, rmcls::RoleName(mm.role)).i(4, mm.slot).i(5, mm.vt).t(6, mm.user ? "user" : mm.src).t(7, mm.conf).t(8, mm.by).i(9, mm.user ? 1 : 0).i(10, mm.shadowed ? 1 : 0).t(11, mm.evidence);
        if (!m.run(err)) return false;
    }
    count("class_defs"); count("class_members");
    note("class_defs %s, class_members %s", meta["rows_class_defs"].c_str(), meta["rows_class_members"].c_str());
    return true;
}

// template families: the names, signature hits and RTTI vtables already in the database, grouped
// by template (scope + name + arity). Pure SQL in, rows out: the grouping is rmtempl::BuildFamilies.
inline bool Builder::Templates() {
    std::vector<rmtempl::In> in; rmsql::Stmt q;
    std::map<uint32_t, uint32_t> size;
    if (!prep(q, "SELECT rva, size FROM functions")) return false;
    while (q.step() == SQLITE_ROW) size[(uint32_t)q.int64(0)] = (uint32_t)q.int64(1);
    if (!prep(q, "SELECT rva, name FROM names WHERE name LIKE '%<%' OR name LIKE '?%?$%'")) return false;     // functions and data labels (vftables); raw decorated template names too
    while (q.step() == SQLITE_ROW) {
        uint32_t r = (uint32_t)q.int64(0); auto sz = size.find(r);
        rmtempl::In i; i.rva = r; i.size = sz == size.end() ? 0 : sz->second; i.isData = sz == size.end(); i.src = "names"; i.name = q.text(1); in.push_back(i);
    }
    if (!prep(q, "SELECT func, decorated FROM sig_matches WHERE decorated LIKE '?%?$%'")) return false;
    while (q.step() == SQLITE_ROW) { rmtempl::In i; i.rva = (uint32_t)q.int64(0); i.size = size[i.rva]; i.src = "sig"; i.decorated = q.text(1); in.push_back(i); }
    rmsql::Stmt sl;
    if (!prep(q, "SELECT c.decorated, v.rva, v.n_slots, (SELECT count(*) FROM vtables w WHERE w.class = c.name) "
                 "FROM classes c JOIN vtables v ON v.class = c.name WHERE c.decorated LIKE '%?$%' ORDER BY c.name, v.offset, v.rva")) return false;
    if (!prep(sl, "SELECT slot, func FROM vtable_slots WHERE vtable = ? ORDER BY slot")) return false;
    std::string lastCls; int vi = 0;
    while (q.step() == SQLITE_ROW) {
        std::string dec = q.text(0); uint32_t vrva = (uint32_t)q.int64(1); int64_t nvt = q.int64(3);
        vi = (dec == lastCls) ? vi + 1 : 0; lastCls = dec;
        rmtempl::In d; d.rva = vrva; d.size = (uint32_t)q.int64(2) * 8; d.src = "rtti"; d.decorated = dec; d.isData = true; in.push_back(d);
        sl.i(1, vrva);
        while (sl.step() == SQLITE_ROW) {
            uint32_t fn = (uint32_t)sl.int64(1); if (!fn) continue;
            rmtempl::In i; i.rva = fn; i.size = size[fn]; i.src = "rtti"; i.decorated = dec;
            i.hint = (nvt > 1 ? "vf" + std::to_string(vi) + "_" : std::string("vf")) + std::to_string(sl.int64(0)); in.push_back(i);
        }
        sqlite3_reset(sl.get()); sqlite3_clear_bindings(sl.get());
    }
    rmtempl::Result R = rmtempl::BuildFamilies(in);
    rmsql::Stmt t, ti;
    if (!prep(t, "INSERT INTO templates VALUES(?,?,?,?,?,?,?)") || !prep(ti, "INSERT INTO template_instances VALUES(?,?,?,?,?,?,?,?,?)")) return false;
    for (auto& tp : R.templates) {
        uint32_t lo = 0, hi = 0; bool any = false;
        for (size_t k : tp.inst) { const auto& x = R.insts[k]; if (x.isData || !x.size) continue; if (!any) { lo = hi = x.size; any = true; } else { lo = (std::min)(lo, x.size); hi = (std::max)(hi, x.size); } }
        t.i(1, tp.id).tn(2, tp.scope).t(3, tp.name).i(4, tp.arity).i(5, (int64_t)tp.inst.size());
        if (any) t.i(6, lo).i(7, hi); else t.n(6).n(7);
        if (!t.run(err)) return false;
        for (size_t k : tp.inst) {
            const auto& x = R.insts[k]; std::string a; for (size_t j = 0; j < x.args.size(); ++j) a += (j ? "," : "") + x.args[j];
            ti.i(1, tp.id).i(2, x.rva).t(3, a).i(4, x.size).t(5, x.name).t(6, x.display).tn(7, x.member).t(8, x.src).t(9, x.isData ? "vtable" : "function");
            if (!ti.run(err)) return false;
        }
    }
    count("templates"); count("template_instances");
    note("templates %s, instances %s (names %zu, sigs %zu, rtti %zu)", meta["rows_templates"].c_str(), meta["rows_template_instances"].c_str(), R.fromNames, R.fromSigs, R.fromRtti);
    return true;
}

// user struct members, anonymous aggregates flattened (their members keep their own names)
inline void UserFields(const types::UserTypes& u, int sid, int64_t base, std::vector<std::tuple<int64_t, uint32_t, std::string, std::string, uint32_t>>& out) {
    for (auto& m : u.structs[sid].m) {
        if (m.anon >= 0) { UserFields(u, m.anon, base + m.off, out); continue; }
        std::string dims; for (auto d : m.dims) dims += "[" + std::to_string(d) + "]";
        out.emplace_back(base + m.off, m.elemSize, m.name, u.spell(m.ty) + dims, m.count());
    }
}

inline const char* TypeOrigin(const std::string& o) { return o.compare(0, 3, "tag") == 0 ? "tagdefs" : o.c_str(); }

inline bool Builder::Types() {
    auto us = std::make_shared<types::UserStore>();
    { std::string e; if (!types::LoadUserStore(annot::StoreRoot() + "/usertypes", T.sha, *us, e)) { note("user types ignored: %s", e.c_str()); us = std::make_shared<types::UserStore>(); } }
    std::unique_ptr<types::Db> tdb;
    bool cached = types::FactsCached(T.sha, bincache::CacheRoot(), getenv("REVERSEME_TYPES_ANY_BUILD_FACTS") != nullptr);
    if (!O.noTypes && (cached || O.wantTypes)) {
        if (!cached) note("types: extracting facts (minutes on a large binary; cached for next time)");
        types::Inputs in; in.module = T.modName; typescli::FillInputs(in, T.path, T.base);
        std::string e; tdb = types::Db::Load(in, e, O.jobs);
        if (!tdb) note("types: %s (inferred types left out)", e.c_str());
    }
    meta["types_inferred"] = tdb ? "yes" : (O.noTypes ? "no (--no-types)" : "no (type facts not cached: run `types <m> stats` once, or `db --types`)");
    rmsql::Stmt ty, fl;
    if (!prep(ty, "INSERT OR IGNORE INTO types VALUES(?,?,?,?,?,?,?)") || !prep(fl, "INSERT INTO fields VALUES(?,?,?,?,?,?,?)")) return false;
    const types::UserTypes& u = us->t;
    for (size_t sid = 0; sid < u.structs.size(); ++sid) {
        const types::UStruct& S = u.structs[sid]; if (S.anon) continue;
        std::vector<std::tuple<int64_t, uint32_t, std::string, std::string, uint32_t>> fs; UserFields(u, (int)sid, 0, fs);
        ty.t(1, S.name).i(2, S.size).t(3, "user").tn(4, S.base).i(5, (int64_t)fs.size()).i(6, S.defined ? 1 : 0).n(7);
        if (!ty.run(err)) return false;
        for (auto& [off, sz, nm, ct, cnt] : fs) {
            fl.t(1, S.name).i(2, off).i(3, sz).tn(4, nm).t(5, ct).i(6, cnt).n(7); if (!fl.run(err)) return false; }
    }
    if (tdb) for (const types::Type& Ty : tdb->types()) {
        ty.t(1, Ty.name).i(2, Ty.size).t(3, TypeOrigin(Ty.origin)).tn(4, Ty.seed).i(5, (int64_t)Ty.fields.size())
          .i(6, Ty.sizeExact ? 1 : 0).i(7, Ty.nfns);
        if (!ty.run(err)) return false;
        for (const types::Field& f : Ty.fields) {
            std::string flags;
            if (f.flags & types::F_CONFLICT) flags += "conflict ";
            if (f.flags & types::F_SEED) flags += "seed ";
            if (f.flags & types::F_ARRAY) flags += "array ";
            if (f.flags & types::F_BASE) flags += "base ";
            if (!flags.empty()) flags.pop_back();
            std::string ct = tdb->fieldCType(f); if (ct.empty()) ct = "_BYTE";
            fl.t(1, Ty.name).i(2, f.off).i(3, f.size).t(4, tdb->fieldName(f)).t(5, ct).i(6, f.count).tn(7, flags);
            if (!fl.run(err)) return false;
        }
    }
    return FuncTypes(tdb.get(), *us);
}

// prototypes: the type DB's signatures, user-applied args/returns on top; user_applied verbatim
inline bool Builder::FuncTypes(const types::Db* tdb, const types::UserStore& us) {
    struct Proto { std::string ret; std::vector<std::string> p; std::vector<bool> user; bool variadic = false, anyUser = false; };
    std::map<uint32_t, Proto> pr;
    if (tdb) for (const types::Signature& sg : tdb->sigs_) {
        Proto& x = pr[sg.rva]; x.ret = tdb->cType(sg.ret); x.variadic = sg.variadic;
        for (auto& v : sg.params) { x.p.push_back(tdb->cType(v)); x.user.push_back(false); }
    }
    for (auto& [k, ct] : us.a.args) {
        Proto& x = pr[k.first]; if (x.ret.empty()) x.ret = "?";
        while ((int)x.p.size() <= k.second) { x.p.push_back("?"); x.user.push_back(false); }
        x.p[k.second] = ct; x.user[k.second] = true; x.anyUser = true;
    }
    for (auto& [fn, ct] : us.a.rets) { Proto& x = pr[fn]; x.ret = ct; x.anyUser = true; }
    rmsql::Stmt f, pa, ua;
    if (!prep(f, "INSERT INTO func_types VALUES(?,?,?,?,?)") || !prep(pa, "INSERT INTO params VALUES(?,?,?,?)")
        || !prep(ua, "INSERT INTO user_applied VALUES(?,?,?,?)")) return false;
    for (auto& [rva, x] : pr) {
        std::string proto = x.ret + " " + nt.nameOf(rva) + "(";
        for (size_t i = 0; i < x.p.size(); ++i) proto += (i ? ", " : "") + x.p[i] + (!x.p[i].empty() && x.p[i].back() == '*' ? "" : " ") + "a" + std::to_string(i + 1);
        if (x.variadic) proto += x.p.empty() ? "..." : ", ...";
        proto += ")";
        f.i(1, rva).t(2, proto).t(3, x.ret).i(4, (int64_t)x.p.size()).t(5, x.anyUser ? "user" : "inferred");
        if (!f.run(err)) return false;
        for (size_t i = 0; i < x.p.size(); ++i) {
            pa.i(1, rva).i(2, (int64_t)i).t(3, x.p[i]).t(4, x.user[i] ? "user" : "inferred"); if (!pa.run(err)) return false; }
    }
    auto add = [&](const char* kind, uint32_t fn, const std::string& which, const std::string& ct) {
        ua.t(1, kind).i(2, fn).t(3, which).t(4, ct); return ua.run(err); };
    for (auto& [k, ct] : us.a.args) if (!add("arg", k.first, "a" + std::to_string(k.second + 1), ct)) return false;
    for (auto& [fn, ct] : us.a.rets) if (!add("ret", fn, "", ct)) return false;
    for (auto& [k, ct] : us.a.locals) if (!add("local", k.first, k.second, ct)) return false;
    for (auto& [g, ct] : us.a.globals) {
        if (!add("global", g, "", ct)) return false;
        gType[g] = { ct, "user" };
        types::UTy t; std::string e; if (us.t.parseType(ct, t, e)) gSize[g] = us.t.sizeOf(t);
    }
    if (us.a.tlsIndex && !add("tls", us.a.tlsIndex, "", us.a.tlsType)) return false;
    if (tdb) for (const types::GlobalVar& g : tdb->globals()) {
        if (gType.count(g.rva)) continue;
        if (g.type >= 0) { gType[g.rva] = { tdb->cName(g.type), "inferred" }; if (auto* T2 = tdb->type(g.type)) gSize[g.rva] = T2->size; }
        else if (g.scalar.kind) { gType[g.rva] = { tdb->cType(g.scalar), "inferred" }; gSize[g.rva] = g.scalar.size; }
    }
    count("types"); count("fields"); count("func_types"); count("user_applied");
    note("types %s (%s fields), prototypes %s, user-applied %s; inferred types: %s", meta["rows_types"].c_str(), meta["rows_fields"].c_str(),
         meta["rows_func_types"].c_str(), meta["rows_user_applied"].c_str(), meta["types_inferred"].c_str());
    return true;
}

// library signatures over the indexed ranges: what `sigs <m> match --list` reports
inline bool Builder::Sigs() {
    libsig::Db sdb; std::vector<std::string> used;
    if (!sigsverb::LoadSets({}, sdb, used) || sdb.sigs.empty()) { note("signatures: no sets found"); count("sig_matches"); return true; }
    libsig::Image im; std::string e; if (!im.Load(T.path, e)) { note("signatures: %s", e.c_str()); count("sig_matches"); return true; }
    std::vector<libsig::Fn> fns; fns.reserve(view.hdr->fnCount);
    for (uint32_t i = 0; i < view.hdr->fnCount; ++i) fns.push_back({ view.fns[i].begin, view.fns[i].end });
    std::sort(fns.begin(), fns.end(), [](const libsig::Fn& a, const libsig::Fn& b) { return a.begin < b.begin; });
    libsig::MatchOpts mo; mo.minConcrete = 16;
    libsig::MatchResult R = libsig::Match(sdb, im, fns, mo);
    std::vector<namesverb::Item> items;
    for (auto& h : R.hits) { namesverb::Item it; it.addr = h.rva; it.isRva = true; it.name = h.name; items.push_back(it); }
    namesverb::DemangleAll(items);
    rmsql::Stmt s; if (!prep(s, "INSERT INTO sig_matches VALUES(?,?,?,?,?,?,?)")) return false;
    for (size_t i = 0; i < R.hits.size(); ++i) {
        auto& h = R.hits[i];
        s.i(1, h.rva).t(2, h.lib).t(3, items[i].name).t(4, h.name).i(5, h.sigLen).i(6, h.concrete).i(7, h.verified);
        if (!s.run(err)) return false;
    }
    std::string sets; for (auto& u : used) sets += (sets.empty() ? "" : ",") + u;
    meta["sig_sets"] = sets;
    count("sig_matches");
    note("signatures: %zu hit(s) from %zu set(s)", R.hits.size(), used.size());
    return true;
}

// resources + rich_header: straight from the file (PeFile.h / PeRes.h), nothing else needed
inline bool Builder::PeTables() {
    pefile::Pe pe; std::string e;
    if (!pefile::Load(T.path, pe, e)) { note("pe tables: %s", e.c_str()); count("resources"); count("rich_header"); return true; }
    std::vector<peres::Res> res; std::string why; peres::Walk(pe, res, why);
    rmsql::Stmt s; if (!prep(s, "INSERT INTO resources VALUES(?,?,?,?,?,?)")) return false;
    for (auto& r : res) {
        s.t(1, peres::TypeName(r.type)).t(2, peres::IdName(r.name)).i(3, r.lang.isStr ? 0 : r.lang.id).i(4, r.rva).i(5, r.size).i(6, r.codepage);
        if (!s.run(err)) return false;
    }
    rmsql::Stmt q; if (!prep(q, "INSERT INTO rich_header VALUES(?,?,?,?,?)")) return false;
    for (auto& r : pefile::ParseRich(pe)) {
        q.i(1, r.prodid).i(2, r.build).i(3, r.count).tn(4, pefile::ProdName(r.prodid)).tn(5, pefile::ToolsetHint(r.build));
        if (!q.run(err)) return false;
    }
    count("resources"); count("rich_header");
    return true;
}

// indexes, views, meta (the fingerprint last), statistics for the planner
inline bool Builder::Finish() {
    if (!ex("COMMIT")) return false;
    for (int i = 0; rmsql::kIndexes[i]; ++i) if (!ex(rmsql::kIndexes[i])) return false;
    for (const auto& t : rmsql::kTables) if (!strncmp(t.ddl, "CREATE VIEW", 11) && !ex(t.ddl)) return false;
    meta["module"] = T.modName; meta["path"] = T.path; meta["sha256"] = T.sha;
    { char b[32]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)T.base); meta["image_base"] = b; }
    meta["image_base_int"] = std::to_string((unsigned long long)T.base);
    meta["index_version"] = std::to_string(bincache::kExtractVersion);
    meta["schema_version"] = std::to_string(rmsql::kSchemaVersion);
    meta["tool_version"] = std::string(RM_VERSION_STR) + " (git " + RM_GIT_STR + ", " + RM_DATE_STR + ")";
    { time_t now = time(nullptr); struct tm g; char w[32] = "?"; if (gmtime_s(&g, &now) == 0) strftime(w, sizeof w, "%Y-%m-%dT%H:%M:%SZ", &g); meta["built_utc"] = w; }
    { std::string st; T.fp["fp_facts"] = types::FactsCached(T.sha, bincache::CacheRoot(), getenv("REVERSEME_TYPES_ANY_BUILD_FACTS") != nullptr, &st) ? st : "-"; }
    meta["build_seconds"] = std::to_string(std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count()).substr(0, 6);
    for (auto& kv : T.fp) meta[kv.first] = kv.second;
    rmsql::Stmt s; if (!prep(s, "INSERT OR REPLACE INTO meta VALUES(?,?)")) return false;
    for (auto& kv : meta) { s.t(1, kv.first).t(2, kv.second); if (!s.run(err)) return false; }
    return ex("ANALYZE");
}

inline bool FillFunctionsFromEmit(rmsql::Db& db, std::string& err);
inline bool FillMapSymbols(rmsql::Db& db, const Target& T, std::string& err);   // sql/MapSyms.h
// Imported result tables survive a rebuild: copied from the previous database (same build,
// so the rvas still hold).
inline void CarryOver(rmsql::Db& db, const std::string& oldPath) {
    struct stat st{}; if (::stat(oldPath.c_str(), &st) != 0) return;
    std::string err;
    { rmsql::Stmt a; if (!a.prepare(db.get(), "ATTACH ? AS old", err)) return;
      a.t(1, oldPath); if (a.step() != SQLITE_DONE) return; }
    for (const auto& t : rmsql::kTables) {
        if (!t.optional) continue;
        if (db.scalar(std::string("SELECT count(*) FROM old.sqlite_master WHERE name='") + t.name + "'") != "1") continue;
        db.exec(std::string("DROP TABLE IF EXISTS main.") + t.name, err);
        db.exec(t.ddl, err);
        {   // the columns both versions have (an older schema's table is narrower)
            auto cols = [&](const char* schema) { std::vector<std::string> v; rmsql::Stmt c;
                if (c.prepare(db.get(), std::string("SELECT name FROM pragma_table_info('") + t.name + "', '" + schema + "')", err))
                    while (c.step() == SQLITE_ROW) v.push_back(c.text(0));
                return v; };
            std::vector<std::string> a = cols("main"), b = cols("old"), both;
            for (auto& x : a) if (std::find(b.begin(), b.end(), x) != b.end()) both.push_back(x);
            std::string l; for (auto& x : both) l += (l.empty() ? "" : ", ") + x;
            if (!l.empty()) db.exec(std::string("INSERT INTO main.") + t.name + "(" + l + ") SELECT " + l + " FROM old." + t.name, err);
        }
        db.exec(std::string("INSERT OR REPLACE INTO main.meta SELECT * FROM old.meta WHERE key LIKE 'import_") + t.name + "%'", err);
    }
    if (db.scalar("SELECT count(*) FROM emit") != "0") FillFunctionsFromEmit(db, err);   // functions.probe ...
    db.exec("DETACH old", err);
}

inline bool BuildDb(Target& T, const Options& O, std::string& err) {
    std::string tmp = T.dbPath + "." + std::to_string((long)getpid()) + ".tmp";
    { struct stat st{}; if (::stat(tmp.c_str(), &st) == 0) std::filesystem::remove(tmp); }   // our own stale temp
    Builder B(T, O);
    if (!B.db.open(tmp, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, err)) { err = tmp + ": " + err; return false; }
    bool ok = B.Load() && B.Schema() && B.Functions() && B.Xrefs() && B.StringsImports() && B.Classes() && B.ClassAssoc()
           && B.Types() && B.NamesGlobals() && B.Sigs() && B.Templates() && B.PeTables() && B.Finish();
    if (ok) {
        CarryOver(B.db, T.dbPath);
        { std::string me; FillMapSymbols(B.db, T, me); }   // link-map attribution, when `names import-map --apply` left a sidecar
        std::string secs = std::to_string(std::chrono::duration<double>(std::chrono::steady_clock::now() - B.t0).count()).substr(0, 6);
        B.db.exec("UPDATE meta SET value='" + secs + "' WHERE key='build_seconds'", err);
    } else err = B.err;
    B.db.close();
    if (!ok) { std::error_code ec; std::filesystem::remove(tmp, ec); return false; }
    if (std::rename(tmp.c_str(), T.dbPath.c_str()) != 0) { err = "cannot replace " + T.dbPath; return false; }
    B.note("wrote %s", T.dbPath.c_str());
    return true;
}

// module token -> path, sha, base; dbPath = --out or <cache>/<sha16>.sqlite
inline bool Resolve(const std::string& modTok, const std::string& out, Target& T) {
    T.modTok = modTok;
    if (!AnnotTarget(modTok, "", T.modName, T.path, T.base, T.sha)) return false;
    T.dbPath = out.empty() ? DefaultDbPath(T.sha) : out;
    return true;
}

// Make T.dbPath current (build it when missing or stale). `built` reports a (re)build.
inline bool Ensure(Target& T, const Options& O, bool& built, std::string& err) {
    built = false;
    if (!Fingerprint(T, O.wantTypes, err)) return false;
    std::string why;
    if (!O.force && IsCurrent(T, why)) return true;
    if (O.force) why = "--force";
    if (!O.quiet) fprintf(stderr, "[db] %s: %s -- building %s\n", T.modName.c_str(), why.c_str(), T.dbPath.c_str());
    if (!BuildDb(T, O, err)) return false;
    built = true; return true;
}

// ---- imported result tables (db --import-bytecmp / --import-semantic) ----------------------
inline const rmsql::TableDoc* FindTable(const char* name) {
    for (const auto& t : rmsql::kTables) if (!strcmp(t.name, name)) return &t;
    return nullptr;
}
// Replace table `name` (an optional one) and note the source in meta.
inline bool ReplaceTable(rmsql::Db& db, const char* name, const std::string& src, std::string& err) {
    if (!db.exec(std::string("DROP TABLE IF EXISTS ") + name, err) || !db.exec(FindTable(name)->ddl, err)) return false;
    rmsql::Stmt m; if (!m.prepare(db.get(), "INSERT OR REPLACE INTO meta VALUES(?,?)", err)) return false;
    m.t(1, std::string("import_") + name).t(2, src); return m.run(err);
}

// bytecmp / behavecmp rows.json: [{va, name, orig, new, exact, exact_reloc, regs_only, sim, ni_orig, ni_new[, behave, behave_why,
// behave_cov, behave_seeds, behave_stubs]}, ...]
inline bool ImportBytecmp(const Target& T, const std::string& file, size_t& n, std::string& err) {
    std::ifstream f(file, std::ios::binary); if (!f) { err = "cannot read " + file; return false; }
    std::stringstream ss; ss << f.rdbuf();
    rmjson::Value v; if (!rmjson::Parse(ss.str(), v, err) || !v.isArr()) { err = file + ": " + (err.empty() ? "not a JSON array" : err); return false; }
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err) || !db.exec("BEGIN", err)) return false;
    if (!ReplaceTable(db, "bytecmp", file, err)) return false;
    rmsql::Stmt s; if (!s.prepare(db.get(), "INSERT INTO bytecmp VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", err)) return false;
    auto num = [](const rmjson::Value& x) -> double { return x.type == rmjson::Type::Bool ? (x.b ? 1 : 0) : x.n; };
    n = 0;
    for (size_t i = 0; i < v.size(); ++i) {
        const rmjson::Value& r = v[i]; if (!r.isObj()) continue;
        uint64_t va = (uint64_t)num(r["va"]); uint64_t rva = va >= T.base ? va - T.base : va;
        s.i(1, (int64_t)rva).i(2, (int64_t)(T.base + rva)).tn(3, r["name"].s).i(4, (int64_t)num(r["orig"])).i(5, (int64_t)num(r["new"]))
         .i(6, (int64_t)num(r["exact"])).i(7, (int64_t)num(r["exact_reloc"])).d(8, num(r["sim"]))
         .i(9, (int64_t)num(r["ni_orig"])).i(10, (int64_t)num(r["ni_new"])).i(11, (int64_t)num(r["regs_only"]));
        // behavecmp's fields (absent = not checked: NULL)
        if (r["behave"].isStr()) s.t(12, r["behave"].s).tn(13, r["behave_why"].s); else s.n(12).n(13);
        for (auto [col, key] : { std::pair<int, const char*>{ 14, "behave_cov" }, { 15, "behave_seeds" }, { 16, "behave_stubs" } })
            if (r[key].isNum()) s.i(col, (int64_t)r[key].n); else s.n(col);
        if (!s.run(err)) return false;
        ++n;
    }
    return db.exec("CREATE INDEX IF NOT EXISTS bytecmp_rva ON bytecmp(rva); COMMIT", err);
}

// `compare ... --semantic` text: "0x<rva>: <status>  (<c>/<r> seeds compared, <m> mismatched)  [reason]"
inline bool ImportSemantic(const Target& T, const std::string& file, size_t& n, std::string& err) {
    std::ifstream f(file, std::ios::binary); if (!f) { err = "cannot read " + file; return false; }
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err) || !db.exec("BEGIN", err)) return false;
    if (!ReplaceTable(db, "semantic", file, err)) return false;
    rmsql::Stmt s; if (!s.prepare(db.get(), "INSERT OR REPLACE INTO semantic VALUES(?,?,?,?,?,?)", err)) return false;
    std::string line; n = 0;
    while (std::getline(f, line)) {
        if (line.compare(0, 2, "0x") != 0) continue;
        size_t c = line.find(": "); if (c == std::string::npos) continue;
        uint64_t a = strtoull(line.c_str() + 2, nullptr, 16); uint64_t rva = a >= T.base ? a - T.base : a;
        size_t sp = line.find(' ', c + 2); std::string status = line.substr(c + 2, sp == std::string::npos ? std::string::npos : sp - c - 2);
        unsigned cmp = 0, run = 0, mis = 0; size_t p = line.find('(', c);
        if (p != std::string::npos) sscanf(line.c_str() + p, "(%u/%u seeds compared, %u mismatched", &cmp, &run, &mis);
        std::string reason; size_t lb = line.find("  [", c), rb = line.rfind(']');
        if (lb != std::string::npos && rb != std::string::npos && rb > lb) reason = line.substr(lb + 3, rb - lb - 3);
        s.i(1, (int64_t)rva).t(2, status).i(3, cmp).i(4, run).i(5, mis).tn(6, reason);
        if (!s.run(err)) return false;
        ++n;
    }
    return db.exec("COMMIT", err);
}

// ---- ledger inputs: tools/emit/equiv.py jsonl and an emit tree (db --import-equiv / --import-emit) ----
inline bool ReadJsonl(const std::string& file, std::vector<rmjson::Value>& rows, std::string& err) {
    std::ifstream f(file, std::ios::binary); if (!f) { err = "cannot read " + file; return false; }
    std::string line; size_t ln = 0;
    while (std::getline(f, line)) {
        ++ln; if (line.find_first_not_of(" \t\r") == std::string::npos) continue;
        rmjson::Value v; std::string e;
        if (!rmjson::Parse(line, v, e) || !v.isObj()) { err = file + ":" + std::to_string(ln) + ": not a JSON object line"; return false; }
        rows.push_back(std::move(v));
    }
    return true;
}
// an rva field: a number, or "0x.." text (manifest.jsonl); VAs (>= image base) are reduced to rvas
inline bool RvaOf(const rmjson::Value& v, uint64_t base, uint32_t& rva) {
    uint64_t a;
    if (v.isNum()) a = (uint64_t)v.n; else if (v.isStr() && !v.s.empty()) a = strtoull(v.s.c_str(), nullptr, 0); else return false;
    rva = (uint32_t)(a >= base && base ? a - base : a); return true;
}
// equiv.py's classes -> a verdict (docs/SQL.md): eq = equivalent; ~x = only differs where the ABI leaves
// the value undefined; uncheckable; nounit / nocompile / noload = the check did not run; the rest differ
inline std::string EquivVerdict(const std::string& c) {
    if (c == "eq") return "equivalent";
    if (!c.empty() && c[0] == '~') return "equivalent-soft";
    if (c == "uncheckable") return "uncheckable";
    if (c == "nounit" || c == "nocompile" || c == "noload") return "not-run";
    return "differs";
}

inline bool ImportEquiv(const Target& T, const std::vector<std::string>& files, size_t& n, std::string& err) {
    std::map<uint32_t, rmjson::Value> rows;                       // a later file's row replaces an earlier one
    for (auto& f : files) { std::vector<rmjson::Value> v; if (!ReadJsonl(f, v, err)) return false;
        for (auto& r : v) { uint32_t rva; if (RvaOf(r["rva"], T.base, rva)) rows[rva] = r; } }
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err) || !db.exec("BEGIN", err)) return false;
    std::string src; for (auto& f : files) src += (src.empty() ? "" : ",") + f;
    if (!ReplaceTable(db, "equiv", src, err)) return false;
    rmsql::Stmt s; if (!s.prepare(db.get(), "INSERT INTO equiv VALUES(?,?,?,?,?)", err)) return false;
    n = 0;
    for (auto& [rva, r] : rows) {
        std::string c = r["cls"].s, d = r["detail"].s;
        if (d.empty() && r["example"].isObj()) d = r["example"]["detail"].s;
        s.i(1, rva).t(2, EquivVerdict(c)).t(3, c).i(4, (int64_t)r["seeds"].n).tn(5, d);
        if (!s.run(err)) return false; ++n;
    }
    return db.exec("COMMIT", err);
}

// functions.probe .. ret_narrowed: the emit table's facts per function (NULL where the tree has no row)
inline bool FillFunctionsFromEmit(rmsql::Db& db, std::string& err) {
    static const char* const col[][2] = { { "probe", "probe" }, { "frame", "frame" }, { "eha", "eha" }, { "gs", "gs" },
        { "callee_regs", "callee_regs" }, { "tail", "tail" }, { "ret_width", "ret_width" }, { "lang", "lang" }, { "opt", "opt" },
        { "region_tag", "region_tag" }, { "helpers", "helpers" }, { "ret_void", "ret_void" }, { "ret_narrowed", "ret_narrowed" } };
    std::string q = "UPDATE functions SET ";
    for (size_t i = 0; i < sizeof col / sizeof col[0]; ++i)
        q += std::string(i ? ", " : "") + col[i][0] + " = (SELECT e." + col[i][1] + " FROM emit e WHERE e.rva = functions.rva)";
    return db.exec(q, err);
}

// an emit tree: DIR (manifest.jsonl + compile.jsonl) or one of those files
inline bool ImportEmit(const Target& T, const std::vector<std::string>& paths, size_t& n, std::string& err) {
    struct Row { std::string name, file, calleeRegs, tail, retType, lang, opt, tag, tls, why, errClass, errFirst, retNarrowed, retReason;
                 int64_t emitted = -1, compiled = -1, errors = 0, probe = 0, frame = 0, tailTo = -1, retWidth = -1, eha = 0, gs = 0,
                         helpers = 0, retVoid = -1, paramsNarrowed = 0; };
    std::map<uint32_t, Row> rows; std::vector<std::string> files;
    for (auto& p : paths) { std::error_code ec;
        if (std::filesystem::is_directory(p, ec)) for (const char* nm : { "manifest.jsonl", "compile.jsonl" }) { std::string f = p + "/" + nm; if (std::filesystem::exists(f, ec)) files.push_back(f); }
        else files.push_back(p); }
    if (files.empty()) { err = "no manifest.jsonl / compile.jsonl found"; return false; }
    for (auto& f : files) { std::vector<rmjson::Value> v; if (!ReadJsonl(f, v, err)) return false;
        for (auto& r : v) { uint32_t rva; if (!RvaOf(r["rva"], T.base, rva)) continue; Row& w = rows[rva];
            if (r.has("ok")) { w.compiled = r["ok"].b ? 1 : 0; w.errors = (int64_t)r["errors"].n; w.errClass = r["class"].s; w.errFirst = r["first"].s; continue; }
            w.name = r["name"].s; w.file = r["file"].s; w.emitted = r["emitted"].b ? 1 : 0; w.probe = (int64_t)r["probe"].n; w.frame = (int64_t)r["frame"].n;
            for (size_t i = 0; i < r["callee_regs"].size(); ++i) w.calleeRegs += (i ? "," : "") + (r["callee_regs"][i].isStr() ? r["callee_regs"][i].s : std::to_string((int)r["callee_regs"][i].n));
            for (size_t i = 0; i < r["tls"].size(); ++i) w.tls += (i ? "," : "") + r["tls"][i].s;
            w.tail = r["tail"].s; uint32_t tt; if (RvaOf(r["tail_to"], T.base, tt)) w.tailTo = tt;
            w.retType = r["ret_type"].s; if (r["ret_width"].isNum()) w.retWidth = (int64_t)r["ret_width"].n;
            w.lang = r["lang"].s; w.opt = r["opt"].s; w.tag = r["region_tag"].s; w.eha = r["eha"].b; w.gs = r["gs"].b; w.why = r["why"].s;
            w.helpers = (int64_t)r["helpers"].size(); if (r.has("ret_void")) w.retVoid = r["ret_void"].b ? 1 : 0;
            w.retNarrowed = r["ret_narrowed"].s; w.retReason = r["ret_void"].b ? r["ret_void_reason"].s : r["ret_narrowed_reason"].s;
            w.paramsNarrowed = (int64_t)r["params_narrowed"].size(); } }
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err) || !db.exec("BEGIN", err)) return false;
    std::string src; for (auto& p : paths) src += (src.empty() ? "" : ",") + p;
    if (!ReplaceTable(db, "emit", src, err)) return false;
    rmsql::Stmt s; if (!s.prepare(db.get(), "INSERT INTO emit VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", err)) return false;
    auto in = [&](int k, int64_t v) { if (v < 0) s.n(k); else s.i(k, v); };
    n = 0;
    for (auto& [rva, w] : rows) {
        s.i(1, rva).tn(2, w.name).tn(3, w.file); in(4, w.emitted); in(5, w.compiled); s.i(6, w.errors).tn(7, w.errClass).tn(8, w.errFirst)
         .i(9, w.probe).i(10, w.frame).tn(11, w.calleeRegs).tn(12, w.tail); in(13, w.tailTo);
        s.tn(14, w.retType); in(15, w.retWidth);
        s.tn(16, w.lang).tn(17, w.opt).tn(18, w.tag).i(19, w.eha).i(20, w.gs).tn(21, w.tls).tn(22, w.why);
        if (w.emitted < 0) s.n(23).n(24); else s.i(23, w.helpers).i(24, w.retVoid);
        s.tn(25, w.retNarrowed).tn(26, w.retReason); if (w.emitted < 0) s.n(27); else s.i(27, w.paramsNarrowed);
        if (!s.run(err)) return false; ++n;
    }
    return FillFunctionsFromEmit(db, err) && db.exec("COMMIT", err);
}

} // namespace sqldb
