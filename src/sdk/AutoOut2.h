#pragma once
// sdk/AutoOut2.h -- CmdAutoOut: the writer of `sdk auto --out`.
#include "AutoOut.h"

namespace sdkverb {

inline int CmdAutoOut(const Args& a, AutoCtx& X, const std::string& mod) {
    const sdk::Input& I = X.L.in; const sdk::Attr& A = X.A; std::string out = a.out; fs::create_directories(out);
    std::vector<size_t> order; for (size_t i = 0; i < A.ps.size(); ++i) if (A.active[i] && A.nMem[i]) order.push_back(i);
    std::sort(order.begin(), order.end(), [&](size_t x, size_t y) { return A.nBytes[x] > A.nBytes[y]; });
    std::vector<std::vector<size_t>> byLib(A.ps.size()); for (size_t f = 0; f < I.n(); ++f) if (A.owner[f] >= 0) byLib[(size_t)A.owner[f]].push_back(f);
    std::ostringstream idx; size_t attr = 0, abytes = 0; Args b = a; std::vector<std::vector<std::string>> rows;
    // Pass 1, per SDK: stitch (vtables, --from), build the recovered types, and decompile the SDKs that have types on their own (the decompiler holds ONE type
    // database at a time); the SDKs without types share a single decompile run. Pass 2 writes the trees.
    struct Saved { std::vector<sdk::NameRec> names; std::vector<sdk::HkClass> classes; std::shared_ptr<void> stitched, typesDb; std::string work; };
    std::map<size_t, Saved> saved; std::vector<uint32_t> rest; std::string restWork = WorkDir(X, "rest");
    for (size_t i : order) { if (A.ps[i].kind != "sdk") continue;
        SetupCtx(X, a, i); X.C.stitched.reset(); X.C.typesDb.reset(); if (a.stitch) StitchInto(a, X.C, A.ps[i].name); if (a.stitch && a.typed) InstallSdkTypes(X.C);
        Saved sv; sv.names = X.C.names; sv.classes = X.C.classes; sv.stitched = X.C.stitched; sv.typesDb = X.C.typesDb; sv.work = restWork;
        std::vector<uint32_t> rv; for (size_t f : byLib[i]) rv.push_back(I.fb[f]);
        if (SdkDb(X.C) && !a.noDecompile) { sv.work = WorkDir(X, A.ps[i].name.c_str()); std::string err; fflush(stdout); int o1 = dup(1); dup2(2, 1); bool okd = RunDecompile(a, X.C, sv.work, rv, err); fflush(stdout); dup2(o1, 1); close(o1);
            if (!okd) { std::cerr << "[ERROR] " << err << "\n"; return 2; } }
        else rest.insert(rest.end(), rv.begin(), rv.end());
        saved[i] = sv; }
    if (!rest.empty() && !a.noDecompile) { SetupCtx(X, a, order[0]); X.C.typesDb.reset(); dcbridge::SetTypes(nullptr); std::string err; fflush(stdout); int o1 = dup(1); dup2(2, 1); bool okd = RunDecompile(a, X.C, restWork, rest, err); fflush(stdout); dup2(o1, 1); close(o1);
        if (!okd) { std::cerr << "[ERROR] " << err << "\n"; return 2; } }
    for (size_t i : order) { attr += A.nMem[i]; abytes += A.nBytes[i];
        std::string dir = out + "/" + A.ps[i].name; fs::create_directories(dir);
        if (A.ps[i].kind == "sdk") { SetupCtx(X, a, i); b.out = dir; Saved& sv = saved[i]; X.C.names = sv.names; X.C.classes = sv.classes; X.C.stitched = sv.stitched; X.C.typesDb = sv.typesDb;
            fflush(stdout); int o1 = dup(1); dup2(2, 1); int rc = ExtractTree(b, X.C, mod, a.noDecompile ? "" : sv.work); fflush(stdout); dup2(o1, 1); close(o1); if (rc != 0) return rc; }
        else WriteLibTsv(X, dir + "/members.tsv", byLib[i], A.ps[i].name.c_str());
        rows.push_back({ A.ps[i].name, A.ps[i].kind, std::to_string(A.nStrong[i]), std::to_string(A.nMem[i]), std::to_string(A.nBytes[i]) }); }
    for (auto& u : X.unk) { std::string dir = out + "/" + u.name; fs::create_directories(dir); std::vector<size_t> fl(u.fns.begin(), u.fns.end());
        WriteLibTsv(X, dir + "/members.tsv", fl, u.name.c_str()); WriteFile(dir + "/profile.prof", ProfileSnippet(u));
        rows.push_back({ u.name, "unknown", "-", std::to_string(u.fns.size()), std::to_string(u.bytes) }); }
    auto res = Residual(a, X); size_t rb = 0; std::ostringstream rt, rl; rt << "rva\tsize\tname\tflag\n";
    for (auto& r : res) { rb += I.size(r.f); rt << Hex(I.fb[r.f]) << "\t" << I.size(r.f) << "\t" << NameFor(X, r.f) << "\t" << r.flag << "\n"; rl << Hex(I.fb[r.f]) << "\n"; }
    WriteFile(out + "/residual.tsv", rt.str()); WriteFile(out + "/residual.rvas", rl.str());
    std::ostringstream lt; lt << "rva\tsize\tlibrary\tkind\tconf\tevidence\tcontested_with\n";
    for (size_t f = 0; f < I.n(); ++f) if (A.owner[f] >= 0) lt << Hex(I.fb[f]) << "\t" << I.size(f) << "\t" << A.Name(f) << "\t" << A.ps[(size_t)A.owner[f]].kind << "\t" << A.conf[f] << "\t" << A.how[f] << "\t" << (A.second[f] >= 0 ? A.ps[(size_t)A.second[f]].name : "") << "\n";
    WriteFile(out + "/libs.tsv", lt.str());
    idx << "# " << mod << ": libraries and game code\n\n- functions: " << I.n() << "; attributed to a library: " << attr << " (" << abytes << " bytes); contested: " << A.contested
        << "\n- **game code to rebuild: " << res.size() << " function(s), " << rb << " bytes** (`residual.tsv`, `residual.rvas`)\n\n| library | kind | strong seeds | functions | bytes |\n|---|---|---:|---:|---:|\n";
    for (auto& r : rows) idx << "| " << (r[1] == "sdk" ? "[" + r[0] + "](" + r[0] + "/index.md)" : r[0]) << " | " << r[1] << " | " << r[2] << " | " << r[3] << " | " << r[4] << " |\n";
    if (!X.unk.empty()) { idx << "\n## Unknown libraries (no profile; evidence for naming them)\n\n";
        for (auto& u : X.unk) { idx << "### " << u.name << "  (" << u.fns.size() << " functions, " << u.bytes << " bytes, 0x" << std::hex << u.lo << "-0x" << u.hi << std::dec << ", confidence " << u.conf << ")\n\n";
            for (auto& e : u.evidence) idx << "- " << e << "\n"; idx << "- profile: `" << u.name << "/profile.prof`\n\n"; } }
    idx << "\n## Feeding the residual to the other tools\n\n```\nreverseme decompile-all " << mod << " --out DIR --list " << out << "/residual.rvas\nreverseme decompile-all " << mod << " --out DIR --residual      # same, computed on the fly\nreverseme emit " << mod << " --out DIR --residual            # libraries stay original machine code (--bytes)\n```\n";
    WriteFile(out + "/index.md", idx.str());
    printf("// sdk auto %s -> %s\n//   %zu library dir(s) + %zu unknown; %zu function(s) attributed; game code to rebuild: %zu function(s), %zu bytes\n//   start at %s/index.md\n", mod.c_str(), out.c_str(), rows.size() - X.unk.size(), X.unk.size(), attr, res.size(), rb, out.c_str());
    return 0;
}

} // namespace sdkverb
