#pragma once
// GoVerb.h -- `go`: Go binaries -- version, main module and every function name from the runtime's pclntab
// (src/golang/GoPcln.h), for PE and ELF; `--apply` stores the names of a PE build (docs/release/GO.md).
//
// Included INTO Cli.cpp after PoolVerb.h (uses FindModulePath, ResolveModuleName, annot::, rmnames::, JsonEsc).
//
//   reverseme go <file|module> [--funcs [--match TEXT]] [--json]
//   reverseme go <file|module> --apply [--dry-run]
#include "golang/GoPcln.h"

namespace goverb {

inline bool Weak(const rmnames::Entry& e) {   // names a Go symbol table may replace
    return e.guess || e.by.compare(0, 4, "sig:") == 0 || e.by.compare(0, 5, "pool:") == 0 || e.by == "autotag" || e.by == "go:pclntab";
}

inline int Run(int argc, char** argv) {
    std::string tok, match; bool funcs = false, apply = false, dry = false, json = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--funcs") funcs = true;
        else if (a == "--match" && i + 1 < argc) match = argv[++i];
        else if (a == "--apply") apply = true;
        else if (a == "--dry-run" || a == "-n") dry = true;
        else if (a == "--json") json = true;
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] go: unknown option " << a << "\n"; return rmhelp::UsageHint("go"); }
        else if (tok.empty()) tok = a;
        else { std::cerr << "[ERROR] go: one file at a time\n"; return rmhelp::UsageHint("go"); }
    }
    if (tok.empty()) { std::cerr << "usage: reverseme go <file|module> [--funcs [--match TEXT]] [--json] | --apply [--dry-run]\n"; return rmhelp::UsageHint("go"); }
    std::string path = tok, modName; std::error_code ec;
    if (!std::filesystem::is_regular_file(std::filesystem::path(tok), ec)) {
        uint64_t b = 0; std::string p; modName = ResolveModuleName(TrimCopy(tok));
        if (!FindModulePath(modName, p, b)) { std::cerr << "[ERROR] go: no file or module " << tok << "\n"; return 2; }
        path = WideToUtf8(p);
    } else modName = std::filesystem::path(tok).filename().string();
    std::vector<uint8_t> buf;
    { std::ifstream f(path, std::ios::binary); if (!f) { std::cerr << "[ERROR] go: cannot read " << path << "\n"; return 2; }
      buf.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()); }
    gopcln::Info in = gopcln::Read(buf);
    if (!in.found) {
        std::cerr << "[ERROR] go: no Go symbol table (pclntab) in " << path << " -- not a Go binary, or packed\n";
        return 2;
    }
    auto lower = [](std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; };
    std::string lm = lower(match);
    size_t mainFns = 0; for (auto& f : in.funcs) if (f.name.compare(0, 5, "main.") == 0) ++mainFns;

    if (json && !apply) {
        std::ostringstream js;
        js << "{\"file\":\"" << JsonEsc(path) << "\",\"format\":\"" << (in.pe ? "pe" : "elf") << "\",\"go\":\"" << JsonEsc(in.version) << "\",\"pclntab\":\"" << in.goRange
           << "\",\"main\":\"" << JsonEsc(in.mainPath) << "\",\"functions\":" << in.funcs.size() << ",\"main_functions\":" << mainFns;
        if (funcs) {
            js << ",\"funcs\":["; bool first = true;
            for (auto& f : in.funcs) { if (!lm.empty() && lower(f.name).find(lm) == std::string::npos) continue;
                char a[24]; snprintf(a, sizeof a, "0x%llX", (unsigned long long)f.va);
                js << (first ? "" : ",") << "{\"va\":\"" << a << "\",\"name\":\"" << JsonEsc(f.name) << "\"}"; first = false; }
            js << "]";
        }
        js << "}\n"; std::cout << js.str(); return 0;
    }
    if (!apply) {
        if (funcs) {
            size_t n = 0;
            for (auto& f : in.funcs) { if (!lm.empty() && lower(f.name).find(lm) == std::string::npos) continue; printf("0x%-14llX %s\n", (unsigned long long)f.va, f.name.c_str()); ++n; }
            printf("// %zu function(s)\n", n); return 0;
        }
        printf("// %s\n", path.c_str());
        printf("// Go %s (pclntab layout %s), %s, pointer size %u\n", in.version.empty() ? "version unknown" : in.version.c_str(), in.goRange.c_str(), in.pe ? "PE" : "ELF", in.ptrSize);
        if (!in.mainPath.empty()) printf("main module: %s\n", in.mainPath.c_str());
        printf("functions: %zu named by the runtime's symbol table (%zu in package main)\n", in.funcs.size(), mainFns);
        std::map<std::string, size_t> pk;
        for (auto& f : in.funcs) {   // package = text before the first '.' after the last '/'
            size_t sl = f.name.rfind('/', f.name.find('(') == std::string::npos ? std::string::npos : f.name.find('('));
            size_t d = f.name.find('.', sl == std::string::npos ? 0 : sl);
            ++pk[d == std::string::npos ? f.name : f.name.substr(0, d)];
        }
        std::vector<std::pair<size_t, std::string>> top; for (auto& kv : pk) top.push_back({ kv.second, kv.first });
        std::sort(top.rbegin(), top.rend());
        printf("packages: %zu; largest:", pk.size()); for (size_t i = 0; i < top.size() && i < 8; ++i) printf("%s %s (%zu)", i ? "," : "", top[i].second.c_str(), top[i].first); printf("\n");
        printf("\n// `go %s --funcs [--match TEXT]` lists them%s\n", tok.c_str(), in.pe ? "; `--apply` stores them for the other verbs (func, callers, sql...)" : "");
        return 0;
    }
    if (!in.pe) { std::cerr << "[ERROR] go --apply: the names store keys PE builds; " << path << " is ELF (use --funcs)\n"; return 2; }
    std::string sha = annot::Sha256File(path);
    if (sha.empty()) { std::cerr << "[ERROR] go: couldn't hash " << path << "\n"; return 2; }
    const rmnames::Provider& P = rmnames::For(modName, path, in.imageBase);
    std::vector<annot::Record> writes; size_t same = 0, kept = 0, outside = 0;
    for (auto& f : in.funcs) {
        if (f.va < in.imageBase || f.va - in.imageBase > 0xFFFFFFFFull || !gopcln::Mapped(buf, f.va)) { ++outside; continue; }
        uint32_t rva = (uint32_t)(f.va - in.imageBase);
        auto e = P.find(rva);
        if (e && e->name == f.name) { ++same; continue; }
        if (e && !Weak(*e)) { ++kept; continue; }
        annot::Record r; r.rva = rva; r.name = f.name; r.by = "go:pclntab"; r.confidence = "high"; r.module = modName; r.ts = annot::NowStamp();
        r.evidence = "Go runtime symbol table (pclntab " + in.goRange + (in.version.empty() ? "" : ", " + in.version) + ")";
        writes.push_back(std::move(r));
    }
    printf("// go %s --apply: %zu function name(s): %zu to write, %zu already there, %zu kept (named by you or an import), %zu outside the image\n",
           modName.c_str(), in.funcs.size(), writes.size(), same, kept, outside);
    if (dry) { printf("// --dry-run: nothing written (%s)\n", annot::PathForBuild(sha).c_str()); return 0; }
    for (auto& r : writes) { std::string err; if (!annot::Append(sha, r, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; } }
    rmnames::Invalidate();
    printf("// wrote %zu record(s) to %s\n", writes.size(), annot::PathForBuild(sha).c_str());
    return 0;
}

} // namespace goverb
