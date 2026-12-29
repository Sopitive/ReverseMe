#pragma once
// hybrid/Hybrid.h -- the single-shot takeover pipeline: take over one or more functions of a module, on a
// COPY, by compiling a source file over the top of their original byte span. Native port of
// tools/hybrid/takeover.py's main(). The `reverseme hybrid` verb (src/HybridVerb.h) calls Takeover().
#include "Build.h"
#include "Chunker.h"
#include "Classify.h"
#include "EmitAsm.h"
#include "Image.h"
#include "Pdata.h"
#include "Pe.h"
#include "Plan.h"
#include "Symbols.h"
#include "Toolchain.h"
#include "Unit.h"
#include <filesystem>
#include <map>
#include <regex>
#include <string>
#include <vector>

namespace hybrid {

struct TakeoverFuncReport {
    std::string name, status, strategy;
    std::vector<long> bytes;                       // per-chunk sizes (empty if none)
    std::vector<std::string> reason;               // "tag: detail"
    std::string line;                              // the one-line describe() for text output
};
struct TakeoverReport {
    std::string module;
    bool wrote = false;
    std::string out;                               // output path when written
    std::vector<TakeoverFuncReport> functions;
};

// lld-link /MAP rows "  sec:off  name  va  object" -> {name: va - base}. A stand-in for a syms.tsv.
inline std::map<std::string, uint32_t> ReadMapDataSymbols(const std::string& path, uint64_t base) {
    std::map<std::string, uint32_t> out; std::string text;
    if (!ReadFileText(path, text)) return out;
    static const std::regex ROW(R"(^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]+\s+(\S+)\s+([0-9a-fA-F]{16})\s)");
    size_t p = 0;
    while (p <= text.size()) {
        size_t nl = text.find('\n', p);
        std::string ln = text.substr(p, nl == std::string::npos ? std::string::npos : nl - p);
        std::smatch m;
        if (std::regex_search(ln, m, ROW)) out[m[1].str()] = (uint32_t)(strtoull(m[2].str().c_str(), nullptr, 16) - base);
        if (nl == std::string::npos) break; p = nl + 1;
    }
    return out;
}

// Returns true when the output was written (built AND passed the safety checks). `err` set on a hard error
// (missing function, compile failure, link failure); a per-function refusal is NOT an error (report says so).
inline bool Takeover(const std::string& dllPath, const std::string& funcsTxt, const std::string& srcPath,
                     const std::string& outPath, const std::vector<std::string>& functions,
                     const std::string& symsTsv, const std::string& mapFile,
                     TakeoverReport& report, std::string& err) {
    std::vector<uint8_t> data;
    if (!ReadFileBytes(dllPath, data)) { err = "cannot read " + dllPath; return false; }
    report.module = std::filesystem::path(dllPath).filename().string();
    PE pe(data);
    uint64_t base = pe.base;

    std::vector<FuncRow> funcs_all = ReadFuncs(funcsTxt, base);
    std::map<std::string, std::pair<uint32_t, uint32_t>> by_name;
    for (auto& f : funcs_all) by_name[f.name] = { f.rva, f.size };
    std::vector<std::string> missing;
    for (auto& f : functions) if (!by_name.count(f)) missing.push_back(f);
    if (!missing.empty()) { err = "not in " + report.module + ": "; for (size_t i = 0; i < missing.size(); ++i) { if (i) err += ", "; err += missing[i]; } return false; }

    std::vector<std::pair<uint32_t, uint32_t>> fnPairs; for (auto& f : funcs_all) fnPairs.push_back({ f.rva, f.size });
    ImageView view(pe, fnPairs);
    Facts facts;
    Syms syms(funcs_all);
    if (!symsTsv.empty()) syms.load_tsv(symsTsv);
    if (!mapFile.empty()) { auto extra = ReadMapDataSymbols(mapFile, base); for (auto& [n, r] : extra) syms.map[n] = r; }

    std::error_code ec;
    std::string outDir = std::filesystem::path(outPath).parent_path().string(); if (outDir.empty()) outDir = ".";
    std::string workdir = outDir + "/.rmh_" + std::filesystem::path(outPath).filename().string() + ".work";
    std::filesystem::create_directories(workdir, ec);

    std::vector<Unit> units;
    std::map<uint32_t, std::string> seenRva;   // a name listed twice, or two names for one address: ONE unit (two would each
                                               // emit a .pdata entry for the same range and be patched twice)
    for (auto& name : functions) {
        auto [rva, size] = by_name[name];
        if (auto it = seenRva.find(rva); it != seenRva.end()) {
            printf("  note: %s is 0x%X, already listed as %s -- taken over once\n", name.c_str(), rva, it->second.c_str());
            continue;
        }
        seenRva[rva] = name;
        Unit u((int)units.size(), rva, name, size);
        auto reasons = Classify(view, facts, rva);
        if (!reasons.empty()) u.refuse(reasons);
        else { auto [end, pad] = view.extent(rva); (void)end; u.original_span = (int64_t)pad - (int64_t)rva; }
        units.push_back(std::move(u));
    }

    std::string sPath = workdir + "/cand.s", asmText;
    if (!CToAsm(srcPath, {}, "-O0", sPath, asmText, err)) return false;
    std::vector<Func> cfuncs; std::vector<std::string> rest;
    parse_asm(asmText, cfuncs, rest);
    std::map<std::string, int> nameToFi; for (size_t i = 0; i < cfuncs.size(); ++i) nameToFi[cfuncs[i].name] = (int)i;
    for (auto& u : units) {
        if (u.statusTag != status::CANDIDATE) continue;
        auto it = nameToFi.find(u.name);
        if (it == nameToFi.end()) u.refuse({ {"not-compiled", srcPath + " has no function named " + u.name} });
        else u.fi = it->second;
    }

    std::map<int, std::vector<long>> sizes;
    if (!cfuncs.empty() && !ProbePlan(cfuncs, rest, workdir, "probe", sizes, err)) return false;
    Area rmx("rmx");
    if (!PlanAll(units, cfuncs, rest, sizes, rmx, workdir, "plan", err)) return false;

    // build on a fresh copy
    PE pe2(data);
    std::map<uint32_t, std::pair<std::vector<uint8_t>, std::vector<uint8_t>>> changes;
    std::vector<Unit*> builtPtrs;
    bool anyPlanned = false; for (auto& u : units) if (u.statusTag == status::PLANNED) anyPlanned = true;
    if (anyPlanned && !ApplyUnits(pe2, units, syms, rmx, workdir, "build", changes, err)) return false;
    for (auto& u : units) if (u.statusTag == status::BUILT) builtPtrs.push_back(&u);

    bool ok = true;
    std::vector<uint8_t> finalBytes;
    if (!builtPtrs.empty()) {
        finalBytes = PeFinalize(pe2);
        PE pe3(finalBytes);
        // each failed check is said, not just counted: "a safety check failed" left a 1300-function run undiagnosable
        int said = 0;
        auto why = [&](const char* fmt, auto... a) { ok = false; if (said++ < 40) { printf("  SAFETY "); printf(fmt, a...); printf("\n"); } };
        for (auto& [rva, ba] : changes) {
            auto& after = ba.second; auto& before = ba.first;
            std::vector<uint8_t> got = pe3.read(rva, (uint32_t)after.size());
            if (got != after) why("byte-diff: 0x%X does not read back as written (%u bytes)", rva, (unsigned)after.size());
            // the recompiled bytes ARE the original bytes (VariantContext_BuildAllowedFeatureMask, 440 bytes): a no-op patch, not a
            // failed one -- what this check exists to catch is a patch that did not land, which `got != after` already says
            else if (before == after) printf("  note: 0x%X recompiled byte-identical to the original (%u bytes)\n", rva, (unsigned)after.size());
        }
        auto table = ReadTable(pe3);
        auto sorted = table; std::sort(sorted.begin(), sorted.end());
        if (table != sorted) why("exception table: not sorted (%u entries)", (unsigned)table.size());
        for (size_t i = 0; i + 1 < table.size(); ++i)
            if (std::get<1>(table[i]) > std::get<0>(table[i + 1]))
                why("exception table: [0x%X,0x%X) overlaps [0x%X,0x%X)", (unsigned)std::get<0>(table[i]), (unsigned)std::get<1>(table[i]),
                    (unsigned)std::get<0>(table[i + 1]), (unsigned)std::get<1>(table[i + 1]));
        for (auto& [b, e, uw] : table) if (!(uw & 1)) { try { Unwind u(pe3, uw); (void)u; } catch (...) { why("unwind: [0x%X,0x%X) unwind 0x%X does not parse", (unsigned)b, (unsigned)e, (unsigned)uw); } }
        if (said > 40) printf("  SAFETY ... %d more\n", said - 40);
    }

    for (auto& u : units) {
        TakeoverFuncReport fr; fr.name = u.name; fr.status = u.statusTag; fr.strategy = u.strategyTag;
        for (auto& c : u.chunks) fr.bytes.push_back(c.size);
        for (auto& r : u.reason) fr.reason.push_back(r.first + ": " + r.second);
        fr.line = u.describe();
        report.functions.push_back(std::move(fr));
    }

    if (!builtPtrs.empty() && ok) {
        if (!WriteFileBytes(outPath, finalBytes)) { err = "cannot write " + outPath; return false; }
        report.wrote = true; report.out = outPath;
        return true;
    }
    return false;
}

}  // namespace hybrid
