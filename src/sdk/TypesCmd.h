#pragma once
// sdk/TypesCmd.h -- `sdk types <module> <sdk> [--out FILE] [--apply]`: the recovered struct types.
#include "Extract2.h"

namespace sdkverb {

inline std::string ApplyJson(const SdkTypes& T) {
    std::ostringstream o; o << "{\"args\":["; bool first = true;
    for (auto& kv : T.store->a.args) { char b[32]; snprintf(b, sizeof b, "0x%X", kv.first.first); o << (first ? "" : ",") << "{\"fn\":\"" << b << "\",\"arg\":\"a" << kv.first.second + 1 << "\",\"type\":\"" << JsonEsc(kv.second) << "\"}"; first = false; }
    o << "]}\n"; return o.str();
}

inline void PrintTypesSummary(const SdkTypes& T, const char* head) {
    const sdk::GenStats& g = T.gs;
    printf("%s%zu reflected class(es), %zu struct(s) generated (%zu members: %zu typed, %zu opaque), %zu dropped (layout does not close); `this` typed for %zu function(s)%s\n", head,
           g.classes, g.emitted, g.members, g.typed, g.opaque, g.dropped, T.args, T.note.empty() ? "" : ("; " + T.note).c_str());
}

inline int CmdTypes(const Args& a, Ctx& C, const std::string& mod) {
    SdkTypes T = BuildSdkTypes(C);
    if (!T.ok) { if (!a.out.empty() && !T.header.empty()) WriteFile(a.out, T.header); std::cerr << "[ERROR] " << (T.note.empty() ? "no reflected classes" : T.note) << "\n"; return 1; }
    PrintTypesSummary(T, ("// sdk types " + mod + " " + C.P().name + ": ").c_str());
    if (!a.out.empty()) { std::string p = a.out; WriteFile(p, T.header); WriteFile(p + ".apply.json", ApplyJson(T));
        printf("// wrote %s and %s.apply.json (reverseme types %s import %s; reverseme types %s apply %s.apply.json)\n", p.c_str(), p.c_str(), mod.c_str(), p.c_str(), mod.c_str(), p.c_str()); }
    else if (!a.apply) { printf("%s", T.header.c_str()); }
    if (!a.apply) return 0;
    std::string dir = annot::StoreRoot() + "/usertypes", err; fs::create_directories(dir);
    if (typescli::LoadUserTypes(C.L.modName, C.L.path)) { std::cerr << "[ERROR] this build already has user types; import the header by hand (`types import`) to merge\n"; return 1; }
    if (a.dry) { fprintf(stderr, "// --dry-run: nothing written (%zu struct(s), %zu applied argument(s) would go to %s)\n", T.gs.emitted, T.args, dir.c_str()); return 0; }
    if (!types::SaveUserTypes(dir, *T.store, err) || !types::SaveUserApplied(dir, *T.store, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    printf("// wrote the user types of %s to %s (REVERSEME_ANNOT_DIR redirects the store)\n", C.L.modName.c_str(), dir.c_str()); return 0;
}

} // namespace sdkverb
