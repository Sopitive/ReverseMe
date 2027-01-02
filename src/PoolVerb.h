#pragma once
// PoolVerb.h -- `pool`: shared function names across builds, binaries and people (docs/POOL.md).
//
// Included INTO Cli.cpp after SigsVerb.h (uses sigsverb::LoadTarget, AnnotTarget, OpenIndexFor, JsonEsc,
// XdFingerprints / XdParseFpLine / XdFpFile from the xdiff code).
//
//   reverseme pool stats [--pool DIR] [--json]
//   reverseme pool <module> push [--pool DIR] [--as HANDLE] [--notes] [--fuzzy] [--guesses] [--with-sigs] [--dry-run]
//   reverseme pool <module> pull [--pool DIR] [--fuzzy | --fuzzy-all] [--list] [--conflicts] [--json]
//                                [--min-strength N] [--include-self] [--no-bundled] [--team] [--apply [--dry-run]]
//   reverseme pool <module> clear [--dry-run]
//
// WHAT IS SHARED. A pool entry is a KEY, not code: a 64-bit hash of the function's bytes with every
// relocated field masked (branch / call targets, RIP-relative and base-relocated addresses), plus the
// imported API names and constant strings it references. Both sides compute the key the same way, so a
// function compiled the same way in another binary (a static library, a vendored SDK, an engine shared by
// several titles, the next patch of the same game) gets the name without any code leaving the machine.
// The name, its confidence, and (with --notes) the tags and note travel with it.
//
// FUZZY (opt-in on both sides). `push --fuzzy` adds each function's IR fingerprint (`fingerprint`: folded
// constants, strings, switch case sets, callees in order). Those DO contain the binary's strings and
// constants. `pull --fuzzy` matches them with xdiff's matcher (XMatch.h) against this module's
// fingerprints, so names move across builds that were compiled differently. Fuzzy names are guesses:
// they land with confidence low and print with the `?` mark.
//
// PRECISION FIRST. A key that several different names claim, a key found on several functions of the
// target, or a name that would land on two functions: nothing is named. An existing name is never
// replaced, except a guess (confidence low) by an exact match.
#include <dirent.h>
#include <unordered_map>
#include <unordered_set>

namespace poolverb {

constexpr int kFormat = 1;

inline bool IsPoolBy(const std::string& by) { return by.compare(0, 5, "pool:") == 0; }

// Pool folders: --pool DIR, else $REVERSEME_POOL (':'-separated; ';' on Windows), else .reverseme/pool.
// push writes to the first; pull and stats read them all.
inline std::vector<std::string> PoolDirs(const std::string& arg) {
    std::vector<std::string> d;
    auto split = [&](const std::string& s) {
#ifdef _WIN32
        const char sep = ';';
#else
        const char sep = ':';
#endif
        size_t p = 0;
        while (p <= s.size()) { size_t q = s.find(sep, p); std::string x = s.substr(p, q == std::string::npos ? std::string::npos : q - p);
            if (!x.empty()) d.push_back(x); if (q == std::string::npos) break; p = q + 1; } };
    if (!arg.empty()) split(arg);
    else if (const char* e = getenv("REVERSEME_POOL")) split(e);
    if (d.empty()) d.push_back(rmstore::SubDir("pool"));
    return d;
}

inline uint64_t Fnv(const void* p, size_t n, uint64_t h) {
    const uint8_t* b = (const uint8_t*)p;
    for (size_t i = 0; i < n; ++i) { h ^= b[i]; h *= 1099511628211ull; }
    return h;
}

struct Key { uint64_t key = 0; uint32_t len = 0, strength = 0; std::vector<uint32_t> callees; };

// The name-independent key of each function in `want` (all functions when want is null). Uses the
// signature generator's masking (LibSig.cpp GenFromImage); callee names are NOT part of the key (they are
// what is being looked up), imported API names and constant strings are. `callees`: the functions its
// masked rel32 / RIP-relative fields point at, in field order (their keys are checked on pull).
inline std::unordered_map<uint32_t, Key> Keys(const libsig::Image& im, const std::vector<libsig::Fn>& fns, const std::set<uint32_t>* want) {
    std::map<uint32_t, std::string> tok;
    for (auto& f : fns) if (!want || want->count(f.begin)) tok[f.begin] = std::to_string(f.begin);
    std::set<uint32_t> starts; for (auto& f : fns) starts.insert(f.begin);
    libsig::Db db; libsig::GenStats st;
    libsig::GenFromImage(im, fns, tok, "pool", db, st);
    std::unordered_map<uint32_t, Key> out;
    for (auto& s : db.sigs) {
        uint32_t b = (uint32_t)strtoul(s.name.c_str(), nullptr, 10);
        Key k; k.len = (uint32_t)s.bytes.size();
        uint64_t h = 1469598103934665603ull;
        h = Fnv(&k.len, 4, h);
        h = Fnv(s.bytes.data(), s.bytes.size(), h);
        h = Fnv(s.mask.data(), s.mask.size(), h);
        std::vector<const libsig::Ref*> refs; for (auto& r : s.refs) refs.push_back(&r);
        std::sort(refs.begin(), refs.end(), [](const libsig::Ref* a, const libsig::Ref* b) { return a->off < b->off; });
        uint32_t checked = 0;
        for (auto* r : refs) {
            if (r->kind == libsig::RK_IMPORT) { h = Fnv("I", 1, h); h = Fnv(&r->off, 4, h); h = Fnv(r->name.data(), r->name.size(), h); ++checked; }
            else if (r->kind == libsig::RK_DATA) { h = Fnv("D", 1, h); h = Fnv(&r->off, 4, h); h = Fnv(r->data.data(), r->data.size(), h); ++checked; }
            else if (r->enc == libsig::RE_REL32 && r->size == 4 && im.In(b + r->off, 4)) {
                int32_t d; memcpy(&d, &im.img[b + r->off], 4);
                uint32_t t = (uint32_t)((int64_t)b + r->off + 4 + r->k + d);
                if (starts.count(t)) k.callees.push_back(t);
            }
        }
        k.key = h; k.strength = s.concrete + 8 * checked;
        out[b] = std::move(k);
    }
    return out;
}

inline std::string Hex16(uint64_t v) { char b[20]; snprintf(b, sizeof b, "%016llx", (unsigned long long)v); return b; }

// ---- pool files ------------------------------------------------------------------------------------
struct Entry { uint32_t rva = 0; uint64_t key = 0; uint32_t len = 0, strength = 0; std::string name, conf, note; std::vector<std::string> tags; std::vector<uint64_t> ck; };
struct PoolFile {
    std::string path, module, sha, as, made; int format = 0;
    std::vector<Entry> entries;
    std::vector<std::string> fpLines;      // raw `fingerprint` lines (push --fuzzy)
};

inline bool ReadPool(const std::string& path, PoolFile& pf, bool withFp, std::string& err) {
    std::ifstream f(path, std::ios::binary);
    if (!f) { err = "cannot read " + path; return false; }
    pf.path = path; std::string line; bool head = false;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] != '{') continue;
        if (!head) {
            rmjson::Value v; std::string e;
            if (!rmjson::Parse(line, v, e) || !v.has("rmpool")) { err = path + ": not a pool file"; return false; }
            pf.format = (int)v["rmpool"].num(); pf.module = v["module"].str(); pf.sha = v["sha256"].str(); pf.as = v["as"].str(); pf.made = v["made"].str();
            if (pf.format > kFormat) { err = path + ": pool format " + std::to_string(pf.format) + " is newer than this build reads (" + std::to_string(kFormat) + ")"; return false; }
            head = true; continue;
        }
        if (line.compare(0, 8, "{\"t\":\"f\"") == 0) {
            rmjson::Value v; std::string e; if (!rmjson::Parse(line, v, e)) continue;
            Entry en; en.rva = (uint32_t)v["rva"].num(); en.key = strtoull(v["k"].str().c_str(), nullptr, 16);
            en.len = (uint32_t)v["len"].num(); en.strength = (uint32_t)v["str"].num();
            en.name = v["name"].str(); en.conf = v["conf"].str(); en.note = v["note"].str();
            const rmjson::Value& t = v["tags"]; for (size_t i = 0; i < t.size(); ++i) en.tags.push_back(t[i].str());
            const rmjson::Value& c = v["ck"]; for (size_t i = 0; i < c.size(); ++i) en.ck.push_back(strtoull(c[i].str().c_str(), nullptr, 16));
            if (!en.name.empty()) pf.entries.push_back(std::move(en));
        } else if (withFp) pf.fpLines.push_back(line);
    }
    if (!head) { err = path + ": empty pool file"; return false; }
    return true;
}

inline std::vector<std::string> ListPoolFiles(const std::vector<std::string>& dirs) {
    std::vector<std::string> out;
    for (auto& d : dirs) {
        DIR* dp = opendir(d.c_str()); if (!dp) continue;
        std::vector<std::string> names;
        while (dirent* de = readdir(dp)) { std::string n = de->d_name; if (n.size() > 7 && n.compare(n.size() - 7, 7, ".rmpool") == 0) names.push_back(n); }
        closedir(dp); std::sort(names.begin(), names.end());
        for (auto& n : names) out.push_back(d + "/" + n);
    }
    return out;
}

inline std::string SafeFileStem(const std::string& m) {
    std::string o; for (char c : m) o += (isalnum((unsigned char)c) || c == '.' || c == '-' || c == '_') ? c : '_';
    return o.empty() ? "module" : o;
}

// The module: a remembered name (or --dll), or a file path used once (not recorded in dllpaths.txt, the way
// xdiff / builddiff treat their build arguments).
inline bool Target(const std::string& tok, const std::string& dll, std::string& modName, std::string& path, std::string& sha,
                   uint64_t& base, libsig::Image& im, std::vector<libsig::Fn>& fns) {
    std::error_code ec;
    if (!dll.empty() || !std::filesystem::is_regular_file(std::filesystem::path(tok), ec))
        return sigsverb::LoadTarget(tok, dll, modName, path, sha, base, im, fns);
    path = tok; modName = std::filesystem::path(tok).filename().string();
    if (!ReadPeImageBase(WidenUtf8(path), base)) { std::cerr << "[ERROR] can't read " << path << " as a PE file\n"; return false; }
    sha = annot::Sha256File(path);
    if (sha.empty()) { std::cerr << "[ERROR] couldn't hash " << path << "\n"; return false; }
    bincache::View v; std::string sha2; uint64_t b2 = 0;
    if (!OpenIndexFor(modName, path, v, sha2, b2)) return false;
    fns.clear(); fns.reserve(v.hdr->fnCount);
    for (uint32_t i = 0; i < v.hdr->fnCount; ++i) fns.push_back({ v.fns[i].begin, v.fns[i].end });
    std::sort(fns.begin(), fns.end(), [](const libsig::Fn& a, const libsig::Fn& b) { return a.begin < b.begin; });
    std::string err; if (!im.Load(path, err)) { std::cerr << "[ERROR] " << err << "\n"; return false; }
    return true;
}

// The names that ship with ReverseMe: the MSVC runtime, the STL and common open-source libraries, by code hash
// (sigs/pool/*.rmpool; tools/pool makes them). `pull` always looks there too, unless --no-bundled.
inline std::vector<std::string> BundledDirs() {
    std::vector<std::string> out;
    for (auto& d : sigsverb::SigDirs()) if (sigsverb::IsDirP(d + "/pool")) { out.push_back(d + "/pool"); break; }   // the first one found: the others are copies
    return out;
}

// ---- stats ------------------------------------------------------------------------------------------
inline int Stats(const std::string& poolArg, bool json) {
    auto dirs = PoolDirs(poolArg);
    auto files = ListPoolFiles(dirs);
    if (json) printf("{\"dirs\":[");
    else { printf("// pool dirs:"); for (auto& d : dirs) printf(" %s", d.c_str()); printf("\n"); }
    if (json) { for (size_t i = 0; i < dirs.size(); ++i) printf("%s\"%s\"", i ? "," : "", JsonEsc(dirs[i]).c_str()); printf("],\"files\":["); }
    size_t tot = 0, totFp = 0; bool first = true;
    for (auto& p : files) {
        PoolFile pf; std::string err;
        if (!ReadPool(p, pf, true, err)) { if (!json) printf("  ERROR %s\n", err.c_str()); continue; }
        tot += pf.entries.size(); totFp += pf.fpLines.size();
        if (json) { printf("%s{\"path\":\"%s\",\"module\":\"%s\",\"sha256\":\"%s\",\"as\":\"%s\",\"made\":\"%s\",\"names\":%zu,\"fingerprints\":%zu}", first ? "" : ",",
                           JsonEsc(p).c_str(), JsonEsc(pf.module).c_str(), JsonEsc(pf.sha).c_str(), JsonEsc(pf.as).c_str(), JsonEsc(pf.made).c_str(), pf.entries.size(), pf.fpLines.size()); first = false; }
        else printf("  %-28s %s  %6zu name(s)  %6zu fingerprint(s)  %s%s%s\n", pf.module.c_str(), pf.sha.substr(0, 16).c_str(), pf.entries.size(), pf.fpLines.size(),
                    pf.made.c_str(), pf.as.empty() ? "" : "  by ", pf.as.c_str());
    }
    if (json) printf("],\"names\":%zu,\"fingerprints\":%zu}\n", tot, totFp);
    else if (files.empty()) printf("// no pool files (reverseme pool <module> push writes one)\n");
    else printf("// %zu build(s), %zu name(s), %zu fingerprint(s)\n", files.size(), tot, totFp);
    return 0;
}

// ---- push -------------------------------------------------------------------------------------------
// This build's fingerprint file: the current decompiler's (made once, like xdiff), else the newest one an
// earlier decompiler version left in the cache -- the features (constants, strings, case sets, callee order)
// barely move between versions, and re-fingerprinting a large build costs tens of minutes.
inline bool FpFile(const std::string& modName, const std::string& path, const std::string& sha, int jobs, std::string& file) {
    file = XdFpFile(sha);
    if (std::filesystem::exists(file)) return true;
    std::string dir = bincache::CacheRoot() + "/" + sha.substr(0, 16), best; std::filesystem::file_time_type bt{};
    std::error_code ec;
    for (auto& de : std::filesystem::directory_iterator(dir, ec)) {
        std::string n = de.path().filename().string();
        if (n.compare(0, 3, "fp-") || n.size() < 9 || n.compare(n.size() - 6, 6, ".jsonl") || n.find("part") != std::string::npos) continue;
        auto t = de.last_write_time(ec); if (best.empty() || t > bt) { best = de.path().string(); bt = t; }
    }
    if (!best.empty()) { fprintf(stderr, "// pool: using fingerprints from an earlier decompiler version: %s\n", best.c_str()); file = best; return true; }
    bincache::View v; std::string sha2; uint64_t b2 = 0; std::vector<xmatch::Fp> parsed;
    return OpenIndexFor(modName, path, v, sha2, b2) && XdFingerprints(modName, path, sha, v, jobs, parsed);
}

struct PushOpts { std::string poolArg, as; bool notes = false, fuzzy = false, guesses = false, withSigs = false, dry = false, team = false; int jobs = 4; };

inline int Push(const std::string& modTok, const std::string& dll, const PushOpts& o) {
    std::string modName, path, sha; uint64_t base = 0; libsig::Image im; std::vector<libsig::Fn> fns;
    if (!Target(modTok, dll, modName, path, sha, base, im, fns)) return 2;
    const rmnames::Provider& P = rmnames::For(modName, path, base);
    auto recs = annot::Load(sha);
    std::set<uint32_t> want; size_t skGuess = 0, skSig = 0, skPool = 0;
    for (auto& kv : P.best) {
        const rmnames::Entry& e = kv.second;
        if (e.guess && !o.guesses) { ++skGuess; continue; }
        if (sigsverb::IsSigBy(e.by) && !o.withSigs) { ++skSig; continue; }   // `sigs` hands those out already
        if (IsPoolBy(e.by)) { ++skPool; continue; }                          // never re-share what came from a pool
        want.insert(kv.first);
    }
    std::set<uint32_t> starts; for (auto& f : fns) starts.insert(f.begin);
    size_t notFn = 0; for (auto it = want.begin(); it != want.end();) { if (!starts.count(*it)) { ++notFn; it = want.erase(it); } else ++it; }
    auto keys = Keys(im, fns, nullptr);   // every function: callee keys travel with each entry
    std::vector<std::string> lines; size_t tooShort = 0;
    for (uint32_t rva : want) {
        auto k = keys.find(rva); if (k == keys.end()) { ++tooShort; continue; }
        const rmnames::Entry& e = P.best.at(rva);
        std::string nm = e.name, conf = e.guess ? "low" : e.conf;
        if (nm.compare(0, 13, "FID_conflict:") == 0) { nm.erase(0, 13); conf = "low"; }   // Ghidra FID: one of several names that fit
        std::ostringstream js;
        js << "{\"t\":\"f\",\"rva\":" << rva << ",\"k\":\"" << Hex16(k->second.key) << "\",\"len\":" << k->second.len << ",\"str\":" << k->second.strength
           << ",\"name\":\"" << JsonEsc(nm) << "\",\"conf\":\"" << JsonEsc(conf) << "\"";
        if (!k->second.callees.empty()) {
            js << ",\"ck\":[";
            for (size_t i = 0; i < k->second.callees.size(); ++i) { auto c = keys.find(k->second.callees[i]); js << (i ? "," : "") << "\"" << (c == keys.end() ? std::string("0") : Hex16(c->second.key)) << "\""; }
            js << "]";
        }
        if (o.notes) {
            auto r = recs.find(rva);
            if (r != recs.end()) {
                if (!r->second.note.empty()) js << ",\"note\":\"" << JsonEsc(r->second.note) << "\"";
                if (!r->second.tags.empty()) { js << ",\"tags\":["; for (size_t i = 0; i < r->second.tags.size(); ++i) js << (i ? "," : "") << "\"" << JsonEsc(r->second.tags[i]) << "\""; js << "]"; }
            }
        }
        js << "}";
        lines.push_back(js.str());
    }
    std::vector<std::string> fp;
    if (o.fuzzy) {
        std::string file;
        if (!FpFile(modName, path, sha, o.jobs, file)) return 2;
        std::ifstream in(file); std::string line; xmatch::Fp f;
        while (std::getline(in, line)) if (XdParseFpLine(line, f)) fp.push_back(line);
    }
    auto dirs = PoolDirs(o.poolArg);
    std::string out = dirs[0] + "/" + SafeFileStem(modName) + "-" + sha.substr(0, 16) + ".rmpool";
    printf("// pool %s push: %zu named function(s) -> %zu entr%s (%zu too short to key; %zu named data, not shared)%s\n", modName.c_str(), want.size(), lines.size(), lines.size() == 1 ? "y" : "ies",
           tooShort, notFn, o.fuzzy ? (", " + std::to_string(fp.size()) + " fingerprint(s)").c_str() : "");
    printf("//   left out: %zu guess(es) (--guesses), %zu signature name(s) (--with-sigs), %zu pulled from a pool\n", skGuess, skSig, skPool);
    printf("//   shared: code-hash keys + names%s%s\n", o.notes ? " + tags/notes" : "", o.fuzzy ? " + IR fingerprints (these include the binary's strings and constants)" : "");
    if (o.dry) { printf("// --dry-run: nothing written (would write %s)\n", out.c_str()); return 0; }
    std::error_code ec; std::filesystem::create_directories(dirs[0], ec);
    std::string tmp = out + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary);
        if (!f) { std::cerr << "[ERROR] cannot write " << tmp << "\n"; return 2; }
        f << "{\"rmpool\":" << kFormat << ",\"module\":\"" << JsonEsc(modName) << "\",\"sha256\":\"" << sha << "\",\"as\":\"" << JsonEsc(o.as)
          << "\",\"made\":\"" << annot::NowStamp() << "\",\"names\":" << lines.size() << ",\"fingerprints\":" << fp.size() << "}\n";
        for (auto& l : lines) f << l << "\n";
        for (auto& l : fp) f << l << "\n";
        if (!f) { std::cerr << "[ERROR] write failed: " << tmp << "\n"; return 2; }
    }
    (std::filesystem::rename)(tmp, out, ec);
    if (ec) { std::cerr << "[ERROR] cannot write " << out << "\n"; return 2; }
    printf("// wrote %s\n", out.c_str());
    if (o.team) {   // the team's private pool on its team-server (never public)
        teamverb::Conn c; if (!teamverb::LoadConn(c)) { std::cerr << "[ERROR] not connected to a team server (reverseme team connect ...)\n"; return 2; }
        rmjson::Object b; b["file"] = std::filesystem::path(out).filename().string(); b["text"] = teamverb::Slurp(out);
        rmjson::Value rep; std::string why;
        if (!teamverb::Post(c, "/pool/put", b, rep, why)) { std::cerr << "[ERROR] team pool: " << why << "\n"; return 2; }
        printf("// shared with the team's pool on %s\n", c.server.c_str());
    }
    return 0;
}

// pull --team: fetch the team pool's files into a local cache folder, read like any pool folder
inline bool FetchTeamPool(std::string& dir, std::string& why) {
    teamverb::Conn c; if (!teamverb::LoadConn(c)) { why = "not connected to a team server (reverseme team connect ...)"; return false; }
    dir = rmstore::SubDir("team-pool");
    std::error_code ec; std::filesystem::create_directories(dir, ec);
    rmjson::Value rep; if (!teamverb::Post(c, "/pool/list", rmjson::Object{}, rep, why)) return false;
    size_t n = 0;
    for (size_t i = 0; i < rep["files"].size(); ++i) {
        std::string f = rep["files"][i]["file"].str(), local = dir + "/" + f;
        if (!safepath::IsPlainName(f) || f[0] == '.' || !f.ends_with(".rmpool")) { fprintf(stderr, "// team pool: a file name the server gave is not a pool file's; skipped\n"); continue; }
        if (std::filesystem::exists(local, ec) && (double)std::filesystem::file_size(local, ec) == rep["files"][i]["size"].num()) { ++n; continue; }
        rmjson::Object b; b["file"] = f; rmjson::Value g;
        if (!teamverb::Post(c, "/pool/get", b, g, why)) return false;
        if (!teamverb::Spit(local, g["text"].str())) { why = "cannot write " + local; return false; }
        ++n;
    }
    fprintf(stderr, "// team pool: %zu file(s) from %s\n", n, c.server.c_str());
    return true;
}

// ---- pull -------------------------------------------------------------------------------------------
struct PullOpts {
    std::string poolArg; bool fuzzy = false, fuzzyAll = false, list = false, conflicts = false, json = false, apply = false, dry = false, self = false, bundled = true, team = false;
    uint32_t minStrength = 16; int jobs = 4;
};

struct Proposal {
    std::string name, conf, note; std::vector<std::string> tags;
    bool exact = false; char tier = 'X';
    std::set<std::string> sources;                // module@sha16 that agree
};

inline int Pull(const std::string& modTok, const std::string& dll, const PullOpts& o) {
    std::string modName, path, sha; uint64_t base = 0; libsig::Image im; std::vector<libsig::Fn> fns;
    if (!Target(modTok, dll, modName, path, sha, base, im, fns)) return 2;
    std::vector<std::string> dirs = PoolDirs(o.poolArg);
    if (o.team) { std::string td, why; if (!FetchTeamPool(td, why)) { std::cerr << "[ERROR] team pool: " << why << "\n"; return 2; } dirs.push_back(td); }
    if (o.bundled) for (auto& d : BundledDirs()) dirs.push_back(d);
    auto files = ListPoolFiles(dirs);
    std::vector<PoolFile> pools;
    for (auto& p : files) {
        PoolFile pf; std::string err;
        if (!ReadPool(p, pf, o.fuzzy, err)) { std::cerr << "[WARN] " << err << "\n"; continue; }
        if (pf.sha == sha && !o.self) continue;   // this very build: its names are already here
        pools.push_back(std::move(pf));
    }
    if (pools.empty()) { std::cerr << "[ERROR] no pool files from other builds in " << PoolDirs(o.poolArg)[0] << " (pool stats lists them)\n"; return 2; }

    // exact tier: target keys
    auto keys = Keys(im, fns, nullptr);
    std::unordered_map<uint64_t, std::vector<uint32_t>> byKey;
    for (auto& kv : keys) byKey[kv.second.key].push_back(kv.first);
    std::map<uint32_t, std::vector<Proposal>> props;   // target rva -> one proposal per distinct name
    size_t keyHits = 0, generic = 0, weak = 0, calleeRejected = 0;
    auto propose = [&](uint32_t rva, const Entry& en, const std::string& src, bool exact, char tier) {
        auto& v = props[rva];
        for (auto& p : v) if (p.name == en.name && p.exact == exact) { p.sources.insert(src); if (p.note.empty()) p.note = en.note; if (p.tags.empty()) p.tags = en.tags; return; }
        Proposal p; p.name = en.name; p.conf = en.conf; p.note = en.note; p.tags = en.tags; p.exact = exact; p.tier = tier; p.sources.insert(src);
        v.push_back(std::move(p));
    };
    std::unordered_set<uint64_t> poolKeys;
    for (auto& pf : pools) for (auto& en : pf.entries) poolKeys.insert(en.key);
    for (auto& pf : pools) {
        std::string src = pf.module + "@" + pf.sha.substr(0, 16);
        for (auto& en : pf.entries) {
            auto it = byKey.find(en.key); if (it == byKey.end()) continue;
            ++keyHits;
            if (it->second.size() > 1) { ++generic; continue; }   // identical body several times here: a generic helper
            // callees: same key on both sides confirms; a body whose callees mostly differ is another function
            int agree = 0, differ = 0;
            const Key& tk = keys[it->second[0]];
            if (tk.callees.size() == en.ck.size())
                for (size_t i = 0; i < en.ck.size(); ++i) {
                    auto c = keys.find(tk.callees[i]);
                    if (!en.ck[i] || c == keys.end()) continue;
                    if (c->second.key == en.ck[i]) ++agree;
                    else if (poolKeys.count(c->second.key)) ++differ;   // calls a function the pool knows as something else
                    // otherwise the callee changed between the builds: says nothing about this function
                }
            if (differ > agree) { ++calleeRejected; continue; }
            if (en.strength + 8u * (uint32_t)agree < o.minStrength) { ++weak; continue; }
            propose(it->second[0], en, src, true, 'X');
        }
    }
    // fuzzy tier: xdiff's matcher, pool fingerprints (A) against this build's (B)
    size_t fuzzyPairs = 0;
    if (o.fuzzy) {
        std::vector<xmatch::Fp> B; std::string file;
        if (!FpFile(modName, path, sha, o.jobs, file)) return 2;
        { std::ifstream in(file); std::string line; xmatch::Fp f; while (std::getline(in, line)) if (XdParseFpLine(line, f)) B.push_back(std::move(f)); }
        for (auto& pf : pools) {
            if (pf.fpLines.empty()) continue;
            std::vector<xmatch::Fp> A; xmatch::Fp f;
            for (auto& l : pf.fpLines) if (XdParseFpLine(l, f)) A.push_back(std::move(f));
            std::unordered_map<uint32_t, const Entry*> named; for (auto& en : pf.entries) named[en.rva] = &en;
            xmatch::Matcher M;
            std::string src = pf.module + "@" + pf.sha.substr(0, 16);
            for (auto& m : M.Run(A, B)) {
                if (m.tier == 'P' && !o.fuzzyAll) continue;
                auto it = named.find(m.a); if (it == named.end()) continue;
                ++fuzzyPairs;
                propose(m.b, *it->second, src, false, m.tier);
            }
        }
    }

    // decide: exact beats fuzzy; several names = ambiguous; one name on several functions = dropped
    struct Pick { uint32_t rva; const Proposal* p; };
    std::vector<Pick> picks; size_t ambiguous = 0;
    std::vector<std::pair<uint32_t, std::vector<std::string>>> ambList;
    for (auto& [rva, v] : props) {
        bool anyExact = false; for (auto& p : v) anyExact |= p.exact;
        std::vector<const Proposal*> c; for (auto& p : v) if (p.exact == anyExact) c.push_back(&p);
        if (c.size() != 1) { ++ambiguous; std::vector<std::string> n; for (auto* p : c) n.push_back(p->name); ambList.push_back({ rva, n }); continue; }
        picks.push_back({ rva, c[0] });
    }
    std::map<std::string, int> uses; for (auto& pk : picks) ++uses[pk.p->name];
    size_t multi = 0; std::vector<Pick> keep;
    for (auto& pk : picks) { if (uses[pk.p->name] > 1) { ++multi; continue; } keep.push_back(pk); }
    picks.swap(keep);

    const rmnames::Provider& P = rmnames::For(modName, path, base);
    size_t nExact = 0, nFuzzy = 0, nSame = 0, nDiff = 0, nNew = 0;
    for (auto& pk : picks) {
        (pk.p->exact ? nExact : nFuzzy)++;
        auto e = P.find(pk.rva);
        if (!e) ++nNew; else if (e->name == pk.p->name) ++nSame; else ++nDiff;
    }
    auto evidence = [](const Proposal& p) {
        std::string s = p.exact ? "pool: same code hash (relocations masked, imports and constant strings equal) in "
                                : std::string("pool: IR fingerprint match (xdiff tier ") + p.tier + ") with ";
        size_t i = 0; for (auto& x : p.sources) { if (i == 3) { s += " +" + std::to_string(p.sources.size() - 3) + " more"; break; } s += (i++ ? ", " : "") + x; }
        return s;
    };
    if (o.json) {
        std::ostringstream js;
        js << "{\"module\":\"" << JsonEsc(modName) << "\",\"sha256\":\"" << sha << "\",\"pools\":" << pools.size() << ",\"exact\":" << nExact << ",\"fuzzy\":" << nFuzzy
           << ",\"new\":" << nNew << ",\"same\":" << nSame << ",\"differs\":" << nDiff << ",\"ambiguous\":" << ambiguous << ",\"generic\":" << generic << ",\"callee_rejected\":" << calleeRejected << ",\"multi\":" << multi << ",\"names\":[";
        for (size_t i = 0; i < picks.size(); ++i) { auto& pk = picks[i]; auto e = P.find(pk.rva);
            js << (i ? "," : "") << "{\"rva\":" << pk.rva << ",\"name\":\"" << JsonEsc(pk.p->name) << "\",\"exact\":" << (pk.p->exact ? "true" : "false")
               << ",\"tier\":\"" << pk.p->tier << "\",\"sources\":" << pk.p->sources.size() << ",\"existing\":\"" << JsonEsc(e ? e->name : "") << "\",\"existing_by\":\"" << JsonEsc(e ? e->by : "") << "\"}"; }
        js << "]}\n"; std::cout << js.str();
    } else {
        printf("// pool %s pull: %zu build(s) in the pool, %zu function(s) here\n", modName.c_str(), pools.size(), keys.size());
        printf("//   exact: %zu key hit(s); %zu named, %zu skipped as generic (same body several times here), %zu too weak (--min-strength %u),\n"
               "//          %zu rejected (calls functions the pool knows by other names)\n", keyHits, nExact, generic, weak, o.minStrength, calleeRejected);
        if (o.fuzzy) printf("//   fuzzy: %zu fingerprint pair(s) with a name; %zu named (confidence low, printed with `?`)\n", fuzzyPairs, nFuzzy);
        printf("//   %zu ambiguous (several names fit), %zu dropped (one name on several functions)\n", ambiguous, multi);
        printf("//   against this build's names: %zu new, %zu agree, %zu differ%s\n", nNew, nSame, nDiff, nDiff && !o.conflicts ? " (--conflicts lists them)" : "");
        for (auto& pk : picks) {
            auto e = P.find(pk.rva);
            bool isDiff = e && e->name != pk.p->name;
            if (!(o.list && !(e && e->name == pk.p->name)) && !(o.conflicts && isDiff)) continue;
            printf("  +0x%-8X %-50s %s %zu src%s%s\n", pk.rva, pk.p->name.c_str(), pk.p->exact ? "exact" : (std::string("fuzzy-") + pk.p->tier).c_str(), pk.p->sources.size(),
                   isDiff ? "   [has name: " : "", isDiff ? (e->name + " by " + e->by + "]").c_str() : "");
        }
        if (o.list) for (auto& a : ambList) { printf("  ambiguous +0x%-8X", a.first); for (size_t k = 0; k < a.second.size() && k < 4; ++k) printf(" %s", a.second[k].c_str()); printf("\n"); }
    }
    if (!o.apply) { if (!o.json) printf("// --apply writes the new names as by=pool:<source module> (an existing name always wins, except a guess under an exact match)\n"); return 0; }

    auto cur = annot::Load(sha);
    std::vector<annot::Record> writes; size_t kept = 0, same = 0;
    for (auto& pk : picks) {
        const Proposal& p = *pk.p;
        auto e = P.find(pk.rva);
        if (e && e->name == p.name) { ++same; continue; }
        if (e && !IsPoolBy(e->by) && !(p.exact && e->guess)) { ++kept; continue; }
        annot::Record r; auto ci = cur.find(pk.rva); if (ci != cur.end()) r = ci->second;
        r.rva = pk.rva; r.name = p.name; r.module = modName; r.ts = annot::NowStamp();
        std::string first = *p.sources.begin(); r.by = "pool:" + first.substr(0, first.find('@'));
        r.confidence = !p.exact || p.conf == "low" ? "low" : "med";   // a pool name is never stronger than med: nobody here checked it
        r.evidence = evidence(p);
        for (auto& t : p.tags) if (!r.hasTag(t)) r.tags.push_back(t);
        if (r.note.empty() && !p.note.empty()) r.note = p.note;
        writes.push_back(std::move(r));
    }
    fprintf(o.json ? stderr : stdout, "// apply: %zu to write, %zu unchanged, %zu kept (the function already has a name)\n", writes.size(), same, kept);
    if (o.dry) { fprintf(o.json ? stderr : stdout, "// --dry-run: nothing written (%s)\n", annot::PathForBuild(sha).c_str()); return 0; }
    for (auto& r : writes) { std::string err; if (!annot::Append(sha, r, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; } }
    rmnames::Invalidate();
    fprintf(o.json ? stderr : stdout, "// wrote %zu record(s) to %s\n", writes.size(), annot::PathForBuild(sha).c_str());
    return 0;
}

// `pool <module> clear`: delete every by=pool:* name (keeps tags and notes the user added since).
inline int Clear(const std::string& modTok, const std::string& dll, bool dry) {
    std::string modName, path, sha; uint64_t base = 0; std::error_code fe;
    if (dll.empty() && std::filesystem::is_regular_file(std::filesystem::path(modTok), fe)) {
        path = modTok; modName = std::filesystem::path(modTok).filename().string(); sha = annot::Sha256File(path);
        if (sha.empty()) { std::cerr << "[ERROR] couldn't hash " << path << "\n"; return 2; }
    } else if (!AnnotTarget(modTok, dll, modName, path, base, sha)) return 2;
    size_t n = 0;
    for (auto& kv : annot::Load(sha)) {
        if (!IsPoolBy(kv.second.by)) continue; ++n; if (dry) continue;
        annot::Record r; r.rva = kv.first; r.by = kv.second.by; r.module = modName; r.ts = annot::NowStamp();
        std::string err; if (!annot::Append(sha, r, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    }
    printf("// %s %zu pool name(s) (by=pool:*) from %s\n", dry ? "would delete" : "deleted", n, annot::PathForBuild(sha).c_str());
    if (!dry) rmnames::Invalidate();
    return 0;
}

inline int Usage() {
    std::cerr <<
        "usage: reverseme pool stats [--pool DIR] [--json]\n"
        "       reverseme pool <module> push [--pool DIR] [--as HANDLE] [--notes] [--fuzzy] [--guesses] [--with-sigs] [--dry-run]\n"
        "       reverseme pool <module> pull [--pool DIR] [--fuzzy | --fuzzy-all] [--list] [--conflicts] [--json]\n"
        "                                    [--min-strength N] [--include-self] [--no-bundled] [--team] [--apply [--dry-run]]\n"
        "       reverseme pool <module> clear [--dry-run]\n"
        "   pool folders: --pool DIR, $REVERSEME_POOL, else .reverseme/pool. See docs/POOL.md.\n";
    return rmhelp::UsageHint("pool");
}

inline int Run(int argc, char** argv) {
    std::vector<std::string> pos; std::string dll; PushOpts po; PullOpts pl; bool json = false, dry = false;
    po.as = getenv("REVERSEME_POOL_AS") ? getenv("REVERSEME_POOL_AS") : "";
    int jobs = (int)std::max(1u, std::min(8u, std::thread::hardware_concurrency() / 2));
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto val = [&](std::string& dst) { if (i + 1 < argc) dst = argv[++i]; };
        if (a == "--pool") { val(po.poolArg); pl.poolArg = po.poolArg; }
        else if (a == "--dll") val(dll);
        else if (a == "--as") val(po.as);
        else if (a == "--notes") po.notes = true;
        else if (a == "--fuzzy") { po.fuzzy = true; pl.fuzzy = true; }
        else if (a == "--fuzzy-all") { pl.fuzzy = true; pl.fuzzyAll = true; }
        else if (a == "--guesses") po.guesses = true;
        else if (a == "--with-sigs") po.withSigs = true;
        else if (a == "--list") pl.list = true;
        else if (a == "--conflicts") pl.conflicts = true;
        else if (a == "--include-self") pl.self = true;
        else if (a == "--no-bundled") pl.bundled = false;
        else if (a == "--team") { po.team = true; pl.team = true; }
        else if (a == "--apply") pl.apply = true;
        else if (a == "--json") json = true;
        else if (a == "--dry-run" || a == "-n") dry = true;
        else if (a == "--min-strength" && i + 1 < argc) pl.minStrength = (uint32_t)atoi(argv[++i]);
        else if (a == "--jobs" && i + 1 < argc) jobs = std::max(1, atoi(argv[++i]));
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] pool: unknown option " << a << "\n"; return Usage(); }
        else pos.push_back(a);
    }
    po.dry = dry; pl.dry = dry; pl.json = json; po.jobs = pl.jobs = jobs;
    if (pos.size() == 1 && pos[0] == "stats") return Stats(po.poolArg, json);
    if (pos.size() != 2) return Usage();
    const std::string& sub = pos[1];
    if (sub == "push") return Push(pos[0], dll, po);
    if (sub == "pull") return Pull(pos[0], dll, pl);
    if (sub == "clear") return Clear(pos[0], dll, dry);
    return Usage();
}

} // namespace poolverb
