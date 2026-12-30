#pragma once
// sdk/Index.h -- the side files of an extract tree: index.md, members.tsv, entry_points.tsv,
// callbacks.tsv, callgraph.tsv, names.tsv, classes.h, and the summary printed on stdout.
#include "Extract.h"
#include <sstream>

namespace sdkverb {

inline std::string NameOf(const Ctx& C, const std::map<uint32_t, std::string>& nm, size_t f) {
    auto it = nm.find(C.L.in.fb[f]); if (it != nm.end()) return it->second; char b[24]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(C.L.in.base + C.L.in.fb[f])); return b;
}

inline int WriteIndex(const Args& a, Ctx& C, const std::string& mod, const sdk::GroupOf& G, const sdk::Boundary& B, const std::vector<sdk::FieldHit>& attr,
                      const std::map<uint32_t, std::string>& nm, const std::map<std::string, std::vector<size_t>>& files, size_t okFn, size_t missing, const std::string& extraMd = "") {
    const sdk::Input& I = C.L.in; const std::string& out = a.out; std::ostringstream o, tsv, ep, cb, cg, nmf; size_t bytes = 0, edgesIn = 0;
    for (size_t f = 0; f < I.n(); ++f) if (C.isMem[f]) bytes += I.size(f);
    tsv << "rva\tsize\tconf\tname\tfile\tevidence\n";
    for (size_t f = 0; f < I.n(); ++f) if (C.isMem[f]) tsv << Hex(I.fb[f]) << "\t" << I.size(f) << "\t" << C.R.conf[f] << "\t" << NameOf(C, nm, f) << "\t" << G.kind[f] << "/" << G.name[f] << ".c\t" << EvKinds(C.R, f) << "\n";
    ep << "rva\tname\tsize\tcallers\tclass\tcaller_functions\n";
    for (auto& e : B.entries) { ep << Hex(I.fb[e.fn]) << "\t" << NameOf(C, nm, e.fn) << "\t" << I.size(e.fn) << "\t" << e.callers.size() << "\t";
        if (attr.size() == I.n() && attr[e.fn].cls >= 0) ep << C.classes[(size_t)attr[e.fn].cls].name; ep << "\t";
        for (size_t k = 0; k < e.callers.size() && k < 16; ++k) ep << (k ? "," : "") << Hex(I.fb[e.callers[k]]) << ":" << NameOf(C, nm, e.callers[k]); ep << "\n"; }
    cb << "rva\tname\tsdk_callers\ttotal_callers\tshared_utility\n";
    for (auto& e : B.callbacks) cb << Hex(I.fb[e.fn]) << "\t" << NameOf(C, nm, e.fn) << "\t" << e.callers.size() << "\t" << I.in[e.fn].size() << "\t" << (I.in[e.fn].size() >= 60 ? 1 : 0) << "\n";
    cg << "from\tto\tkind\n";                                                       // internal | in (outside -> SDK) | out (SDK -> outside)
    for (size_t f = 0; f < I.n(); ++f) for (uint32_t t : I.out[f]) { bool a1 = C.isMem[f], a2 = C.isMem[t]; if (!a1 && !a2) continue;
        cg << Hex(I.fb[f]) << "\t" << Hex(I.fb[t]) << "\t" << (a1 && a2 ? "internal" : a2 ? "in" : "out") << "\n"; if (!a1 && a2) ++edgesIn; }
    nmf << "rva\tkind\tconfidence\tname\tevidence\n"; for (auto& n : C.names) nmf << Hex(n.rva) << "\t" << n.kind << "\t" << n.conf << "\t" << n.name << "\t" << n.evidence << "\n";
    WriteFile(out + "/members.tsv", tsv.str()); WriteFile(out + "/entry_points.tsv", ep.str()); WriteFile(out + "/callbacks.tsv", cb.str());
    WriteFile(out + "/callgraph.tsv", cg.str()); WriteFile(out + "/names.tsv", nmf.str());
    if (!C.classes.empty()) { std::string h = "// reflected classes recovered from " + mod + " (sdk classes)\n\n"; auto obj = sdk::ObjNames(C.classes); for (auto& c : C.classes) h += sdk::Layout(c, obj) + "\n"; WriteFile(out + "/classes.h", h); }
    auto runs = Runs(I, C.isMem, 0x4000);
    o << "# " << C.P().name << " lifted out of " << mod << "\n\n" << "- members: " << files.size() << " file(s), " << (okFn + missing) << " function(s), " << bytes << " bytes, minimum confidence " << a.minConf << "\n"
      << "- decompiled: " << okFn << ", without text: " << missing << "\n- entry points (SDK functions with callers outside): " << B.entries.size() << " (" << edgesIn << " call edges from outside)\n"
      << "- callbacks / host services the SDK calls: " << B.callbacks.size() << "\n- address runs:\n";
    for (auto& r : runs) o << "  - " << Hex(r.lo) << " - " << Hex(r.hi) << ": " << r.n << " function(s), " << r.bytes << " bytes\n";
    o << "\n## Files\n\n| file | functions | bytes |\n|---|---:|---:|\n";
    for (auto& kv : files) { size_t by = 0; for (size_t f : kv.second) by += I.size(f); o << "| [" << kv.first << ".c](" << kv.first << ".c) | " << kv.second.size() << " | " << by << " |\n"; }
    o << "\n## Top entry points\n\n| function | callers | what it works on |\n|---|---:|---|\n";
    for (size_t i = 0; i < B.entries.size() && i < 40; ++i) { auto& e = B.entries[i]; o << "| `" << NameOf(C, nm, e.fn) << "` " << Hex(I.fb[e.fn]) << " | " << e.callers.size() << " | " << (attr.size() == I.n() && attr[e.fn].cls >= 0 ? C.classes[(size_t)attr[e.fn].cls].name : "") << " |\n"; }
    o << "\n## Top callbacks / host services\n\n| function | SDK call sites |\n|---|---:|\n";
    for (size_t i = 0; i < B.callbacks.size() && i < 40; ++i) o << "| `" << NameOf(C, nm, B.callbacks[i].fn) << "` " << Hex(I.fb[B.callbacks[i].fn]) << " | " << B.callbacks[i].callers.size() << " |\n";
    o << extraMd;
    o << "\nSide files: members.tsv, entry_points.tsv, callbacks.tsv, callgraph.tsv, names.tsv" << (C.classes.empty() ? "" : ", classes.h") << ", reading_order.md, unresolved.tsv.\n";
    WriteFile(out + "/index.md", o.str());
    printf("// sdk extract %s %s -> %s\n//   %zu member function(s), %zu bytes, %zu file(s); %zu decompiled, %zu without text\n//   %zu entry point(s) (%zu outside call edge(s)), %zu callback target(s)\n//   start at %s/index.md\n",
           mod.c_str(), C.P().name.c_str(), out.c_str(), (size_t)(okFn + missing), bytes, files.size(), okFn, missing, B.entries.size(), edgesIn, B.callbacks.size(), out.c_str());
    return 0;
}

} // namespace sdkverb
