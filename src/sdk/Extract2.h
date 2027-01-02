#pragma once
// sdk/Extract2.h -- CmdExtract: the tree writer.
#include "Index.h"
#include "Tidy3.h"
#include "Digest.h"
#include "Physics.h"

namespace sdkverb {

// names: the store's, then the proposed SDK names (reflection, vtable stitching, --from) for anything still unnamed
inline std::map<uint32_t, std::string> NamesMap(const Ctx& C) {
    const sdk::Input& I = C.L.in; std::map<uint32_t, std::string> nm; const rmnames::Provider& P = rmnames::For(C.L.modName, C.L.path, I.base);
    for (auto& kv : P.best) if (!rmnames::IsAutoName(kv.second.name)) nm[kv.first] = kv.second.name;
    for (auto& n : C.names) if (!nm.count(n.rva)) nm[n.rva] = n.name;
    for (size_t f = 0; f < I.n(); ++f) if (!I.name[f].empty() && !nm.count(I.fb[f])) nm[I.fb[f]] = I.name[f];      // in-memory names (sdk auto: library signatures)
    return nm;
}

// best-known class per function (reflection names, `this` types, field affinity), spread by call-graph consensus; subsystems; reading order
inline Tidy BuildTidyFor(const Ctx& C, const std::map<uint32_t, std::string>& nm, const sdk::GroupOf& G) {
    const sdk::Input& I = C.L.in; std::vector<std::string> cls0(I.n());
    for (size_t f = 0; f < I.n(); ++f) if (C.isMem[f] && G.kind[f] == "classes") cls0[f] = G.name[f];
    if (Stitched* S = StitchedOf(const_cast<Ctx&>(C))) for (auto& kv : S->thisTypes) { int f = I.fnStart(kv.first); if (f >= 0 && C.isMem[(size_t)f] && cls0[(size_t)f].empty()) cls0[(size_t)f] = sdk::Ident(kv.second); }
    if (auto* t = static_cast<SdkTypes*>(C.typesDb.get())) for (auto& kv : t->argCls) if (kv.first.second == 0) { int f = I.fnStart(kv.first.first); if (f >= 0 && C.isMem[(size_t)f] && cls0[(size_t)f].empty()) cls0[(size_t)f] = sdk::Ident(kv.second); }
    return BuildTidy(C, nm, cls0);
}

// sharedWork: a directory `decompile-all` already filled for this module (sdk auto decompiles the union once); "" = decompile here
inline int ExtractTree(const Args& a, Ctx& C, const std::string& mod, const std::string& sharedWork) {
    if (a.out.empty()) { std::cerr << "[ERROR] sdk extract needs --out DIR\n"; return 1; }
    const sdk::Input& I = C.L.in; std::string out = a.out; fs::create_directories(out);
    std::vector<size_t> mem; for (size_t f = 0; f < I.n(); ++f) if (C.isMem[f]) mem.push_back(f);
    if (mem.empty()) { std::cerr << "[ERROR] no member functions at confidence >= " << a.minConf << "\n"; return 1; }
    std::vector<sdk::FieldHit> attr = sdk::AttributeFields(I, C.classes, C.isMem);
    sdk::GroupOf G = sdk::AssignGroups(I, C.R, C.isMem, C.names, C.classes, attr);
    sdk::Boundary B = sdk::ComputeBoundary(I, C.isMem);
    std::map<uint32_t, std::string> nm = NamesMap(C);
    Tidy TD = BuildTidyFor(C, nm, G);
    for (size_t f : mem) if (G.kind[f] == "ranges") { if (!TD.cls[f].empty()) { G.kind[f] = "classes"; G.name[f] = sdk::Ident(TD.cls[f]); } else if (!TD.sub[f].empty()) { G.kind[f] = "subsystems"; G.name[f] = sdk::Ident(TD.sub[f]); } }
    std::map<std::string, std::vector<size_t>> files;                                  // "kind/name" -> member function numbers
    for (size_t f : mem) files[G.kind[f] + "/" + G.name[f]].push_back(f);
    std::string tidyMd = WriteTidyFiles(C, TD, G, nm, out);
    { DigestCtx D; if (InitDigest(D, C, nm, TD)) { std::ostringstream dg; size_t nd = 0; dg << "# Entry point digests: " << C.P().name << " in " << mod << "\n\nThe SDK functions the program calls most, each with what it reaches (callee tree to depth 3), the classes and fields it works on, strings and constants.\n\n";
        for (auto& e : B.entries) { if (nd++ >= 40) break; dg << DigestOf(D, e.fn, 3); } WriteFile(out + "/entry_digests.md", dg.str()); tidyMd += "\nEntry point digests: `entry_digests.md` (" + std::to_string(std::min<size_t>(B.entries.size(), 40)) + " entry points).\n";
        if (Stitched* S = StitchedOf(C)) if (!S->classes.empty()) tidyMd += PhysicsReport(D, FindPhysicsStep(D, *S)); } }
    std::string work = sharedWork; if (work.empty()) { work = bincache::CacheRoot() + "/sdk-work/" + C.L.sha.substr(0, 16) + "-" + C.P().name; fs::create_directories(work); } std::vector<uint32_t> rvas; for (size_t f : mem) rvas.push_back(I.fb[f]);
    size_t okFn = 0, missing = 0;
    if (!a.noDecompile && sharedWork.empty()) { std::string err; if (!RunDecompile(a, C, work, rvas, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; } }
    auto objName = sdk::ObjNames(C.classes); std::map<std::string, const sdk::HkClass*> clsByIdent; for (auto& c : C.classes) clsByIdent[sdk::Ident(c.name)] = &c;
    if (Stitched* S = StitchedOf(C)) for (auto& c : S->classes) if (!clsByIdent.count(sdk::Ident(c.name))) clsByIdent[sdk::Ident(c.name)] = &c;       // classes known only from the other binary
    for (auto& kv : files) {
        std::string body; char h[256];
        snprintf(h, sizeof h, "// sdk extract: %s / %s  (%s, %zu function(s))\n// module %s, minimum confidence %.2f; names marked in index.md\n\n", C.P().name.c_str(), kv.first.c_str(), mod.c_str(), kv.second.size(), C.L.modName.c_str(), a.minConf);
        body += h;
        if (kv.first.compare(0, 8, "classes/") == 0) { auto ci = clsByIdent.find(kv.first.substr(8)); if (ci != clsByIdent.end()) { body += "/*\n" + sdk::Layout(*ci->second, objName) + "*/\n\n"; } }
        for (size_t f : kv.second) {
            snprintf(h, sizeof h, "// ---- %s  %u bytes  conf %.2f  [%s]%s\n", Hex(I.fb[f]).c_str(), I.size(f), C.R.conf[f], EvKinds(C.R, f).c_str(), "");
            body += h; char fn[40]; snprintf(fn, sizeof fn, "/fn/%08X.c", I.fb[f]); std::string t = a.noDecompile ? "" : ReadFile(work + fn);
            if (t.empty()) { body += "// (no decompilation: " + std::string(a.noDecompile ? "--no-decompile" : "the worker produced nothing") + ")\n\n"; ++missing; continue; }
            ++okFn; body += Rename(t, I.base, nm); if (body.back() != '\n') body += "\n"; body += "\n";
        }
        WriteFile(out + "/" + kv.first + ".c", body);
    }
    return WriteIndex(a, C, mod, G, B, attr, nm, files, okFn, missing, tidyMd);
}

inline int CmdExtract(const Args& a, Ctx& C, const std::string& mod) { return ExtractTree(a, C, mod, ""); }

inline int CmdEntryDigest(const Args& a, Ctx& C, const std::string& mod) {
    const sdk::Input& I = C.L.in; sdk::Boundary B = sdk::ComputeBoundary(I, C.isMem); std::vector<sdk::FieldHit> attr = sdk::AttributeFields(I, C.classes, C.isMem);
    sdk::GroupOf G = sdk::AssignGroups(I, C.R, C.isMem, C.names, C.classes, attr); std::map<uint32_t, std::string> nm = NamesMap(C); Tidy TD = BuildTidyFor(C, nm, G);
    DigestCtx D; if (!InitDigest(D, C, nm, TD)) { std::cerr << "[ERROR] cannot read the image\n"; return 2; }
    printf("# Entry point digests: %s in %s\n\n", C.P().name.c_str(), mod.c_str()); size_t n = 0;
    for (auto& e : B.entries) { if (n++ >= (size_t)(a.top > 0 ? a.top : 25)) break; printf("%s", DigestOf(D, e.fn, a.depth > 0 ? a.depth : 3).c_str()); }
    return 0;
}

} // namespace sdkverb
