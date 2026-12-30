#pragma once
// sdk/Cmds.h -- list / detect / members subcommands.
#include "Verb.h"

namespace sdkverb {

inline std::string Disp(const Ctx& C, size_t f) {
    const sdk::Input& I = C.L.in; if (!I.name[f].empty()) return I.name[f];
    for (auto& n : C.names) if (n.rva == I.fb[f]) return n.name + (n.conf == "low" ? "?" : "");
    char b[32]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(I.base + I.fb[f])); return b;
}
inline std::string EvKinds(const sdk::Result& R, size_t f) { std::string s; for (auto& e : R.ev[f]) { if (!s.empty()) s += ","; s += e.kind; } return s; }
inline std::string EvBrief(const sdk::Result& R, size_t f) {
    for (auto& e : R.ev[f]) if (e.kind == "string" || e.kind == "path" || e.kind == "name" || e.kind == "reflection" || e.kind == "range") return e.detail.size() > 50 ? e.detail.substr(0, 50) : e.detail;
    return R.ev[f].empty() ? "" : R.ev[f][0].detail;
}

struct RunSum { uint32_t lo = 0, hi = 0; size_t n = 0, bytes = 0; };
inline std::vector<RunSum> Runs(const sdk::Input& I, const std::vector<uint8_t>& mem, uint32_t gap) {
    std::vector<RunSum> r;
    for (size_t f = 0; f < I.n(); ++f) { if (!mem[f]) continue;
        if (r.empty() || I.fb[f] - r.back().hi > gap) r.push_back({ I.fb[f], I.fe[f], 0, 0 });
        r.back().hi = I.fe[f]; ++r.back().n; r.back().bytes += I.size(f); }
    return r;
}

inline int CmdList(const Args& a) {
    auto ps = sdk::BuiltinProfiles();
    if (a.json) { printf("{\"profiles\":["); for (size_t i = 0; i < ps.size(); ++i) printf("%s{\"name\":\"%s\",\"desc\":\"%s\",\"string_markers\":%zu,\"path_markers\":%zu,\"name_markers\":%zu,\"reflection\":\"%s\"}", i ? "," : "",
        JsonEsc(ps[i].name).c_str(), JsonEsc(ps[i].desc).c_str(), ps[i].str.size(), ps[i].path.size(), ps[i].fname.size(), ps[i].reflect.c_str()); printf("]}\n"); return 0; }
    printf("// %zu built-in SDK profile(s); add your own with --profile FILE or --seed-* (reverseme help sdk)\n", ps.size());
    for (auto& p : ps) printf("  %-10s %2zu str %2zu path %2zu name%s   %s\n", p.name.c_str(), p.str.size(), p.path.size(), p.fname.size(), p.reflect.empty() ? "" : "  +reflection", p.desc.c_str());
    return 0;
}

} // namespace sdkverb
