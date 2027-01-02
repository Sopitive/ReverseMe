#pragma once
// =============================================================================
// SymbolizeVerb.h -- `symbolize` (addr2line / llvm-symbolizer for PE+PDB, inline frames included) and
// `symstore` (keep every build's exe + pdb). Included by Cli.cpp.
//
//   reverseme symbolize victory.exe 0xC79FF7 victory.exe+0x1234        names + inline chain + file:line
//   reverseme symbolize victory.exe < log.txt                           annotate every victory.exe+0x... token
//   reverseme symbolize victory.exe --find State::dispatch              name -> RVA (for bp / --frame-fn)
//   reverseme symstore add target/x86_64-pc-windows-msvc/release/victory.exe
// =============================================================================
#include "dwarf/DwOpen.h"
#include "dwarf/SymFetch.h"
#include "pdb/PdbSym.h"
#include "SymStore.h"
#include "help/Help.h"
#include <iostream>
#include <regex>

namespace symverb {

// Load the PDB that belongs to `pe` (GUID-verified), or `pe` itself when it is a .pdb.
// `forced` = an explicit --pdb FILE; verified too unless noVerify.
inline std::unique_ptr<rmpdb::Symbolizer> LoadFor(const std::string& pe, const std::string& forced, bool noVerify,
                                                  uint64_t& imageBase, std::string& name, std::string& why) {
    auto sy = std::make_unique<rmpdb::Symbolizer>();
    std::string lc = symstore::Lc(pe);
    name = symstore::BaseOf(pe);
    if (lc.size() > 4 && lc.compare(lc.size() - 4, 4, ".pdb") == 0) {
        if (!sy->load(pe)) { why = pe + ": " + sy->err; return nullptr; }
        std::string st = name.substr(0, name.size() - 4); name = st + ".exe"; why = pe + " (used as given; no exe to verify against)";
        return sy;
    }
    symstore::PeId id = symstore::ParseFile(pe);
    if (!id.ok) { why = pe + ": not a PE file"; return nullptr; }
    { std::ifstream f(pe, std::ios::binary); uint8_t h[0x200] = {0}; f.read((char*)h, sizeof h); uint32_t e; memcpy(&e, h + 0x3C, 4);
      if ((uint64_t)e + 24 + 32 <= sizeof h) { uint16_t mg; memcpy(&mg, h + e + 24, 2); if (mg == 0x20B) memcpy(&imageBase, h + e + 24 + 24, 8); else { uint32_t b32; memcpy(&b32, h + e + 24 + 28, 4); imageBase = b32; } } }
    if (!id.rsds.ok) { why = pe + " has no CodeView (RSDS) record: built without a PDB"; if (forced.empty()) return nullptr; }
    std::vector<std::string> cands;
    if (!forced.empty()) cands.push_back(forced);
    else {
        std::string rp = safepath::Recorded(id.rsds.pdbPath); for (auto& c : rp) if (c == '\\') c = '/';
        if (rp.size() > 2 && rp[1] == ':') rp = (toupper((unsigned char)rp[0]) == 'Z') ? rp.substr(2) : std::string();
        if (!rp.empty()) cands.push_back(rp);
        std::string dir = std::filesystem::path(pe).parent_path().string(); if (dir.empty()) dir = ".";
        std::string pbase = symstore::BaseOf(id.rsds.pdbPath), stem = name; { size_t d = stem.rfind('.'); if (d != std::string::npos) stem = stem.substr(0, d); }
        cands.push_back(dir + "/" + pbase); cands.push_back(dir + "/" + stem + ".pdb");
        if (const char* e = getenv("REVERSEME_PDB_PATH"); e && *e) { std::string cur; for (const char* q = e;; ++q) { if (*q == ':' || !*q) { if (!cur.empty()) { cands.push_back(cur + "/" + pbase); cands.push_back(cur + "/" + stem + ".pdb"); } cur.clear(); if (!*q) break; } else cur += *q; } }
        cands.push_back(symstore::FindPdb(id.rsds));
    }
    std::string mismatch; std::error_code ec;
    for (auto& c : cands) {
        if (c.empty() || !std::filesystem::is_regular_file(c, ec)) continue;
        if (id.rsds.ok && !noVerify && !symstore::PdbGuidIs(c, id.rsds.guid)) { if (mismatch.empty()) mismatch = c; continue; }
        if (!sy->load(c)) { why = c + ": " + sy->err; return nullptr; }
        why = c + (id.rsds.ok && !noVerify ? " (GUID matched)" : " (NOT verified)");
        return sy;
    }
    why = "no PDB with GUID " + (id.rsds.ok ? symstore::PdbKey(id.rsds) : std::string("?")) + " for " + name
        + (mismatch.empty() ? std::string(" (looked at the RSDS path, beside the exe, REVERSEME_PDB_PATH, the symbol store)")
                            : ("; " + mismatch + " is a different build (pass --no-verify to use it anyway)"));
    return nullptr;
}

inline std::string FrameText(const rmpdb::SymFrame& f) {
    std::string t = f.name;
    if (!f.inlined && f.offset) { char ob[24]; snprintf(ob, sizeof ob, "+0x%X", f.offset); t += ob; }
    std::string loc = rmpdb::ShortLoc(f); if (!loc.empty()) t += "  " + loc;
    if (f.inlined) t += "   (inlined)";
    if (f.isPublic) t += "   (public symbol)";
    return t;
}

inline int RunSymbolize(int argc, char** argv) {
    std::string pe, forced, findName; bool noVerify = false, ret = false, full = false; std::vector<std::string> addrs;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--pdb" && i + 1 < argc) forced = argv[++i];
        else if (a == "--find" && i + 1 < argc) findName = argv[++i];
        else if (a == "--no-verify") noVerify = true;
        else if (a == "--ret" || a == "--return-address") ret = true;
        else if (a == "--full-path") full = true;
        else if (pe.empty()) pe = a; else addrs.push_back(a); }
    if (pe.empty()) {
        std::cerr << "usage: reverseme symbolize <file.exe|file.dll|file.pdb> [ADDR ...] [--find NAME] [--ret] [--pdb FILE] [--no-verify] [--full-path]\n"
                     "   ADDR = RVA (0x1234), VA (>= image base), or module+0xRVA; no ADDR = annotate stdin\n";
        return rmhelp::UsageHint("symbolize"); }
    uint64_t base = 0; std::string name, why;
    auto sy = LoadFor(pe, forced, noVerify, base, name, why);
    if (!sy) { if (const int rc = rmdwarf::SymbolizeDwarf(argc, argv); rc >= 0) return rc;      // no PDB: DWARF
        std::cerr << "[ERROR] " << why << "\n"; return 3; }
    std::cerr << "// symbols: " << why << "\n";
    std::string nl = symstore::Lc(name);

    if (!findName.empty()) {
        auto hits = sy->find(findName);
        if (hits.empty()) { std::cerr << "no function matching '" << findName << "'\n"; return 1; }
        size_t shown = 0; for (auto* p : hits) { if (shown++ == 40) { printf("... +%zu more\n", hits.size() - 40); break; }
            printf("%s+0x%X  len 0x%X  %s\n", name.c_str(), p->rva, p->len, p->name.c_str()); }
        return 0;
    }
    auto render = [&](uint32_t rva, const std::string& indent) {
        auto fr = sy->lookup(ret && rva ? rva - 1 : rva);
        if (ret && !fr.empty()) fr.back().offset += 1;
        std::string out;
        if (fr.empty()) return indent + "??\n";
        for (auto& f : fr) { std::string t = FrameText(f); if (full && !f.file.empty()) t += "   [" + f.file + "]"; out += indent + t + "\n"; }
        return out;
    };
    auto parse = [&](std::string a, uint32_t& rva) -> bool {
        size_t plus = a.find('+');
        if (plus != std::string::npos) { std::string mod = symstore::Lc(a.substr(0, plus));
            if (mod != nl && mod + ".exe" != nl && mod + ".dll" != nl) return false; a = a.substr(plus + 1); }
        char* end = nullptr; uint64_t v = strtoull(a.c_str(), &end, 16); if (!end || *end) return false;
        if (base && v >= base) v -= base;
        if (v > 0xFFFFFFFFull) return false;
        rva = (uint32_t)v; return true;
    };
    if (!addrs.empty()) {
        int bad = 0;
        for (auto& a : addrs) { uint32_t rva; if (!parse(a, rva)) { std::cerr << "bad address '" << a << "' (RVA, VA, or " << name << "+0xRVA)\n"; ++bad; continue; }
            printf("%s+0x%X\n%s", name.c_str(), rva, render(rva, "  ").c_str()); }
        return bad ? 2 : 0;
    }
    // stdin filter: append the symbol after each "<module>+0x<hex>" token (case-insensitive module name).
    std::string stem = name; { size_t d = stem.rfind('.'); if (d != std::string::npos) stem = stem.substr(0, d); }
    std::regex tok("(" + std::regex_replace(stem, std::regex(R"([.^$|()\[\]{}*+?\\])"), R"(\$&)") + R"((?:\.exe|\.dll)?)\+0x([0-9A-Fa-f]+))", std::regex::icase);
    std::string lineS;
    while (std::getline(std::cin, lineS)) {
        std::string out; auto it = std::sregex_iterator(lineS.begin(), lineS.end(), tok); size_t last = 0;
        for (; it != std::sregex_iterator(); ++it) {
            auto& m = *it; size_t endPos = (size_t)(m.position(0) + m.length(0));
            out += lineS.substr(last, endPos - last); last = endPos;
            uint32_t rva = (uint32_t)strtoul(m[2].str().c_str(), nullptr, 16);
            auto fr = sy->lookup(ret && rva ? rva - 1 : rva);
            if (fr.empty()) continue;
            std::string t; for (size_t i = 0; i < fr.size(); ++i) { if (i) t += " <- "; t += FrameText(fr[i]); }
            out += " {" + t + "}";
        }
        out += lineS.substr(last);
        printf("%s\n", out.c_str());
    }
    return 0;
}

inline int RunSymStore(int argc, char** argv) {
    std::string sub = argc >= 3 ? argv[2] : "";
    auto roots = symstore::Roots();
    if (sub == "add") {
        if (argc < 4) { std::cerr << "usage: reverseme symstore add <file.exe|file.dll> ...\n"; return rmhelp::UsageHint("symstore"); }
        int rc = 0; printf("// store %s\n", roots.front().c_str());
        for (int i = 3; i < argc; ++i) { std::string rep; if (symstore::Add(argv[i], rep)) rc = 1; printf("%s", rep.c_str()); }
        return rc;
    }
    if (sub == "fetch") return rmdwarf::RunSymFetch(argc, argv);
    if (sub == "list" || sub == "ls") {
        std::string want = argc >= 4 ? symstore::Lc(argv[3]) : "";
        std::error_code ec;
        for (auto& r : roots) { printf("// store %s\n", r.c_str());
            std::vector<std::string> names; for (auto& e : std::filesystem::directory_iterator(r, ec)) names.push_back(e.path().filename().string());
            std::sort(names.begin(), names.end());
            for (auto& n : names) { if (!want.empty() && symstore::Lc(n).find(want) == std::string::npos) continue;
                std::vector<std::pair<std::filesystem::file_time_type, std::string>> keys;
                for (auto& k : std::filesystem::directory_iterator(r + "/" + n, ec)) keys.push_back({ k.last_write_time(ec), k.path().filename().string() });
                std::sort(keys.rbegin(), keys.rend());
                printf("  %s  (%zu build%s)\n", n.c_str(), keys.size(), keys.size() == 1 ? "" : "s");
                for (auto& k : keys) { auto f = r + "/" + n + "/" + k.second + "/" + n; uint64_t sz = std::filesystem::file_size(f, ec);
                    auto tt = std::chrono::system_clock::to_time_t(std::chrono::time_point_cast<std::chrono::system_clock::duration>(k.first - std::filesystem::file_time_type::clock::now() + std::chrono::system_clock::now()));
                    char tb[32]; strftime(tb, sizeof tb, "%Y-%m-%d %H:%M", localtime(&tt));
                    printf("    %-44s %s  %8.1f MB\n", k.second.c_str(), tb, ec ? 0.0 : sz / 1048576.0); } } }
        return 0;
    }
    if (sub == "prune") {
        int keep = 20; for (int i = 3; i + 1 < argc; ++i) if (std::string(argv[i]) == "--keep") keep = (std::max)(1, atoi(argv[i + 1]));
        std::error_code ec; size_t removed = 0;
        auto& r = roots.front();
        for (auto& e : std::filesystem::directory_iterator(r, ec)) {
            if (e.path().filename() == "_.debug") { printf("  left alone: %s (one folder for the debug files of all ELF programs)\n", e.path().string().c_str()); continue; }
            std::vector<std::pair<std::filesystem::file_time_type, std::filesystem::path>> keys;
            for (auto& k : std::filesystem::directory_iterator(e.path(), ec)) keys.push_back({ k.last_write_time(ec), k.path() });
            std::sort(keys.rbegin(), keys.rend());
            for (size_t i = (size_t)keep; i < keys.size(); ++i) { removed += std::filesystem::remove_all(keys[i].second, ec) ? 1 : 0; printf("  removed %s\n", keys[i].second.string().c_str()); }
        }
        printf("// pruned %zu build(s) (kept the newest %d per file) in %s\n", removed, keep, r.c_str());
        return 0;
    }
    if (sub == "path") { for (auto& r : roots) printf("%s\n", r.c_str()); return 0; }
    std::cerr << "usage: reverseme symstore add <pe>... | list [name] | prune [--keep N] | path | fetch <program> [--yes]\n"
                 "   store: $REVERSEME_SYMSTORE (':'-separated, first is written) else ~/.cache/reverseme/symstore\n";
    return rmhelp::UsageHint("symstore");
}

} // namespace symverb
