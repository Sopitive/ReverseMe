#pragma once
// code/CodeVerb.h -- `reverseme code index|search|symbols|refs|stats` (docs/release/SQL.md, "Searching code").
// Included by Cli.cpp after sql/SqlDb.h (it reuses sqldb::Resolve and RunEmitVerbs).
#include "code/CodeIndex.h"
#include "code/CodeOut.h"

namespace rmcode {

struct CodeArgs {
    std::string sub, db, query, in = "all", module, decompiled, kind, scope;
    std::vector<std::string> pos, roots, excludes, langs, dcArgs;
    long limit = 20; int ctx = -1; bool json = false, exact = false, literal = false, prune = false, quiet = false, refresh = false, keepOthers = false;
    IndexOpts io;
};

inline bool ParseCodeArgs(int argc, char** argv, CodeArgs& A, std::string& err) {
    if (argc < 3) { err = "missing sub-command"; return false; }
    A.sub = argv[2];
    for (int i = 3; i < argc; ++i) {
        std::string a = argv[i]; auto nx = [&]() -> std::string { return i + 1 < argc ? std::string(argv[++i]) : std::string(); };
        if (a == "--lang") { std::string v = nx(); size_t p = 0; while (p <= v.size()) { size_t c = v.find(',', p); A.langs.push_back(v.substr(p, c == std::string::npos ? std::string::npos : c - p)); if (c == std::string::npos) break; p = c + 1; } }
        else if (a == "--exclude") A.excludes.push_back(nx());
        else if (a == "--decompiled") A.decompiled = nx();
        else if (a == "--in") A.in = nx();
        else if (a == "--module") A.module = nx();
        else if (a == "--context" || a == "-C") A.ctx = atoi(nx().c_str());
        else if (a == "--limit" || a == "--max" || a == "-n") A.limit = atol(nx().c_str());
        else if (a == "--code-db" || a == "--db") A.db = nx();
        else if (a == "--kind") A.kind = nx();
        else if (a == "--scope") A.scope = nx();
        else if (a == "--max-files") A.io.maxFiles = (size_t)atol(nx().c_str());
        else if (a == "--max-bytes") A.io.maxBytes = (size_t)atol(nx().c_str());
        else if (a == "--json") A.json = true;
        else if (a == "--exact") A.exact = true;
        else if (a == "--literal") A.literal = true;
        else if (a == "--prune") A.prune = true;
        else if (a == "--refresh") A.refresh = true;
        else if (a == "--no-refs") A.io.refs = false;
        else if (a == "--no-ignore") A.io.useIgnore = false;
        else if (a == "--all-text") A.io.allText = true;
        else if (a == "--quiet" || a == "-q") A.quiet = true;
        else if (a == "--types" || a == "--no-user-types") A.dcArgs.push_back(a);
        else if ((a == "--jobs" || a == "-j" || a == "--timeout" || a == "--sample") && i + 1 < argc) { A.dcArgs.push_back(a); A.dcArgs.push_back(nx()); }
        else if (a.size() > 1 && a[0] == '-' && a != "-") { err = "unknown option " + a; return false; }
        else A.pos.push_back(a);
    }
    A.io.quiet = A.quiet; A.io.excludes = A.excludes; A.io.langs = A.langs;
    return true;
}

// `--decompiled X`: a decompile-all tree, or a module name (decompile it first, into the cache)
inline int IngestDecompiled(rmsql::Db& db, const CodeArgs& A, IndexStats& st) {
    std::string dir = A.decompiled, module, sha, err; std::error_code ec;
    if (std::filesystem::is_directory(FsP(dir), ec)) {
        std::ifstream mf(FsP(dir + "/meta.json")); std::string mt((std::istreambuf_iterator<char>(mf)), {});
        rmjson::Value m; std::string pe; if (!mt.empty()) rmjson::Parse(mt, m, pe);
        module = m["module"].str(A.module.empty() ? std::filesystem::path(FsP(dir)).filename().string() : A.module);
        std::string path = m["pe"].str(); if (!A.module.empty()) module = A.module;
        sha = !path.empty() ? rm_sha256_hex_file(path.c_str()) : std::string();
        if (sha.empty()) { rmjson::Value dummy; sha = "dir-" + rm_sha256_hex(dir.data(), dir.size()).substr(0, 16); fprintf(stderr, "[code] note: %s/meta.json names no readable binary; its functions are filed under sha %s (join by rva with --module %s)\n", dir.c_str(), sha.c_str(), module.c_str()); }
    } else {
        sqldb::Target T; if (!sqldb::Resolve(A.decompiled, "", T)) return 2;
        module = T.modName; sha = T.sha; dir = bincache::BinCacheDir(sha) + "/" + sha.substr(0, 16) + ".dcall";
        bool have = std::filesystem::exists(FsP(dir + "/manifest.jsonl"), ec);
        if (!have || A.refresh) {
            std::vector<std::string> v = { "reverseme", "decompile-all", A.decompiled, "--out", dir, "--resume" };
            v.insert(v.end(), A.dcArgs.begin(), A.dcArgs.end());
            std::vector<char*> av; for (auto& s : v) av.push_back(const_cast<char*>(s.c_str()));
            fprintf(stderr, "[code] decompiling %s into %s (decompile-all --resume; this is the slow step)\n", module.c_str(), dir.c_str());
            int rc = RunEmitVerbs((int)av.size(), av.data(), true);
            if (rc != 0) { fprintf(stderr, "[ERROR] code index: decompile-all exited %d\n", rc); return 3; }
        }
    }
    if (!IngestFnDir(db, dir, module, sha, A.quiet, st, err, !A.keepOthers)) { fprintf(stderr, "[ERROR] code index: %s\n", err.c_str()); return 3; }
    printf("// decompiled %s (%s): %zu function(s) new/changed, %zu unchanged, %zu removed\n", module.c_str(), sha.substr(0, 16).c_str(), st.fns, st.fnsUnchanged, st.fnsRemoved);
    return 0;
}

} // namespace rmcode
