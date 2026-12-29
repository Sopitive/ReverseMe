#pragma once
// sdk/RefCmd2.h -- the `sdk names` command: merge proposals, print (text / stable JSON), write records.
#include "RefCmd.h"
#include "RefAsn1.h"

namespace sdkverb {

inline int PropRank(const Prop& p) {          // reflection / carried-over names first; then by confidence class, then by tier (anchor and exact bytes first)
    if (p.tier == "reflection") return 0; if (p.tier == "from") return 1;
    int cls = p.conf == "high" ? 0 : p.conf == "med" ? 10 : 20, t = p.tier == "T1" ? 2 : (p.tier == "T3" && !p.applyRef) ? 3 : p.tier == "T2" ? 4 : p.tier == "T3" ? 5 : p.tier == "T5" ? 6 : 7;
    return 2 + cls + t; }

inline void MergeProps(std::vector<Prop>& all) {            // one proposal per address: reflection > from > anchor > T1 > T2 > T5 > T4, then score
    std::stable_sort(all.begin(), all.end(), [](const Prop& x, const Prop& y) { if (x.rva != y.rva) return x.rva < y.rva;
        int rx = PropRank(x), ry = PropRank(y); if (rx != ry) return rx < ry; return x.score > y.score; });
    std::vector<Prop> o; for (auto& p : all) { if (!o.empty() && o.back().rva == p.rva && o.back().kind == p.kind) continue; o.push_back(p); } all.swap(o);
}

inline bool RunRefs(const Args& a, Ctx& C, const std::string& sdkName, const std::vector<Prop>& anchors, std::vector<Prop>& out, std::vector<RefReport>& reps, RefSide** first = nullptr) {
    std::vector<std::string> dirs; { std::stringstream ss(a.ref); std::string d; while (std::getline(ss, d, ',')) if (!d.empty()) dirs.push_back(d); }
    for (auto& d : dirs) { Args b = a; b.ref = d; RefSide* RS = new RefSide; std::vector<Prop> rp; RefReport r1; if (!RunRef(b, C, sdkName, anchors, *RS, rp, r1)) { delete RS; return false; }
        std::map<std::string, size_t> tc; for (auto& p : rp) ++tc[p.tier]; for (auto& kv : tc) r1.tierCounts[kv.first] = kv.second; reps.push_back(r1); for (auto& p : rp) out.push_back(p);
        if (first && reps.size() == 1) *first = RS; else delete RS; }
    return true;
}

inline int CmdNames2(const Args& a, Ctx& C, const std::string& mod, const std::string& sdkName) {
    const sdk::Input& I = C.L.in; const rmnames::Provider& P = rmnames::For(C.L.modName, C.L.path, I.base);
    std::vector<Prop> all = ReflectionProps(C), anchors; RefReport rep; std::vector<RefReport> reps; RefSide* R = new RefSide;
    if (!a.noAnchors) { anchors = AnchorProps(C, sdkName); for (auto& p : anchors) all.push_back(p); }
    if (!a.ref.empty()) { std::vector<Prop> rp; if (!RunRefs(a, C, sdkName, anchors, rp, reps)) return 2; for (auto& p : rp) all.push_back(p); rep = reps[0]; }
    { std::vector<Prop> tmp = all; MergeProps(tmp); std::map<uint32_t, std::string> nameOf; for (auto& p : tmp) if (p.conf != "low") nameOf[p.rva] = p.name;
      for (size_t f = 0; f < I.n(); ++f) { const rmnames::Entry* e = P.find(I.fb[f]); if (e && !rmnames::IsAutoName(e->name) && e->by.compare(0, 4, "sdk:") != 0) nameOf[I.fb[f]] = e->name; }
      for (auto& p : Asn1ItemProps(C, sdkName, nameOf)) all.push_back(p); }
    if (rep.have) { std::map<uint32_t, const Prop*> rbyr; for (auto& p : all) if (p.applyRef) rbyr[p.rva] = &p;       // anchors corroborated (or contradicted) by the reference
        for (auto& p : all) if (p.tier == "T3" && !p.applyRef) { auto it = rbyr.find(p.rva); if (it == rbyr.end()) continue;
            if (it->second->refSymbol == p.name) { if (p.conf == "med") { p.conf = "high"; p.score = 0.97; } p.evidence += " (the reference build agrees)"; }
            else p.evidence += " (the reference build matches `" + it->second->refSymbol + "` here: " + it->second->tier + ")"; } }
    MergeProps(all); const bool hideSynth = C.P().reflect.empty() || !a.ref.empty();            // an SDK without reflection gets no vt<rva>_ names (they are method-table noise)
    size_t synthetic = 0, memCount = 0, namedCount = 0, namedAny = 0, namedLow = 0; std::map<std::string, size_t> tiers; size_t nNew = 0, kept = 0; std::vector<annot::Record> writes;
    if (a.json || hideSynth) { std::vector<Prop> keep; for (auto& p : all) { if (p.evidence.find("an unlabeled table") != std::string::npos || p.evidence.find("class unknown") != std::string::npos) ++synthetic; else keep.push_back(p); } all.swap(keep); }
    for (size_t f = 0; f < I.n(); ++f) if (C.isMem[f]) { ++memCount; const rmnames::Entry* e = P.find(I.fb[f]); if (e && !rmnames::IsAutoName(e->name) && e->by.compare(0, 4, "sdk:") != 0) ++namedCount; }
    { std::set<uint32_t> hit, hitAny; for (auto& p : all) { int f = I.fnStart(p.rva); if (f < 0 || !C.isMem[(size_t)f] || p.kind != "function") continue; if (p.evidence.find("an unlabeled table") != std::string::npos || p.evidence.find("class unknown") != std::string::npos) continue; hitAny.insert(p.rva); if (p.conf != "low") hit.insert(p.rva); }
      for (size_t f = 0; f < I.n(); ++f) if (C.isMem[f]) { const rmnames::Entry* e = P.find(I.fb[f]); bool had = e && !rmnames::IsAutoName(e->name) && e->by.compare(0, 4, "sdk:") != 0; if (hit.count(I.fb[f]) || had) ++namedAny; if (hitAny.count(I.fb[f]) || had) ++namedLow; } }
    for (auto& p : all) { const rmnames::Entry* e = P.find(p.rva); bool have = e && !rmnames::IsAutoName(e->name) && e->by.compare(0, 4, "sdk:") != 0; p.existing = have ? e->name : "";
        ++tiers[p.tier]; if (have) ++kept; else ++nNew;
        std::string by = p.by(C.P().name); bool same = e && e->by == by && e->name == p.name;
        bool synthetic = p.evidence.find("an unlabeled table") != std::string::npos || p.evidence.find("class unknown") != std::string::npos;
        if (!have && !same && !synthetic && p.conf != "low") { annot::Record r; r.rva = p.rva; r.name = p.name; r.by = by; r.confidence = p.conf; r.module = C.L.modName; r.ts = annot::NowStamp();
            r.tags = { "sdk", C.P().name, p.kind, p.tier }; r.evidence = p.evidence; writes.push_back(r); } }
    if (a.json) {
        printf("{\"module\":\"%s\",\"sdk\":\"%s\"", JsonEsc(mod).c_str(), JsonEsc(C.P().name).c_str());
        if (reps.size() > 1) { printf(",\"refs\":["); for (size_t i = 0; i < reps.size(); ++i) { auto& q = reps[i]; printf("%s{\"dir\":\"%s\",\"lib\":\"%s\",\"version\":\"%s\",\"toolset\":\"%s\",\"opt\":\"%s\",\"tiers\":{", i ? "," : "", JsonEsc(q.refDir).c_str(), JsonEsc(q.lib).c_str(), JsonEsc(q.version).c_str(), JsonEsc(q.toolset).c_str(), JsonEsc(q.opt).c_str());
            bool f2 = true; for (auto& kv : q.tierCounts) { printf("%s\"%s\":%zu", f2 ? "" : ",", kv.first.c_str(), kv.second); f2 = false; } printf("}}"); } printf("]"); }
        if (rep.have) printf(",\"ref\":{\"dir\":\"%s\",\"lib\":\"%s\",\"version\":\"%s\",\"toolset\":\"%s\",\"opt\":\"%s\",\"functions\":%zu}", JsonEsc(rep.refDir).c_str(), JsonEsc(rep.lib).c_str(), JsonEsc(rep.version).c_str(), JsonEsc(rep.toolset).c_str(), JsonEsc(rep.opt).c_str(), rep.refFns);
        if (rep.have && !anchors.empty()) printf(",\"anchor_check\":{\"agree\":%zu,\"disagree\":%zu,\"not_comparable\":%zu}", rep.xAgree, rep.xDisagree, rep.xNone);
        printf(",\"members\":%zu,\"named_before\":%zu,\"named_after\":%zu,\"named_fraction\":%.4f,\"named_after_any\":%zu", memCount, namedCount, namedAny, memCount ? (double)namedAny / (double)memCount : 0.0, namedLow);
        printf(",\"tiers\":{"); bool f1 = true; for (auto& kv : tiers) { printf("%s\"%s\":%zu", f1 ? "" : ",", kv.first.c_str(), kv.second); f1 = false; } printf("},\"names\":[");
        for (size_t i = 0; i < all.size(); ++i) { auto& p = all[i];
            printf("%s{\"rva\":%u,\"name\":\"%s\",\"proposed_name\":\"%s\",\"kind\":\"%s\",\"tier\":\"%s\",\"confidence\":\"%s\",\"score\":%.3f,\"evidence\":\"%s\",\"library\":\"%s\",\"ref_symbol\":%s,\"existing\":\"%s\"}",
                   i ? "," : "", p.rva, JsonEsc(p.name).c_str(), JsonEsc(p.name).c_str(), p.kind.c_str(), p.tier.c_str(), p.conf.c_str(), p.score, JsonEsc(p.evidence).c_str(), JsonEsc(p.library.empty() ? C.P().name : p.library).c_str(),
                   p.refSymbol.empty() ? "null" : ("\"" + JsonEsc(p.refSymbol) + "\"").c_str(), JsonEsc(p.existing).c_str()); }
        printf("],\"synthetic_skipped\":%zu,\"new\":%zu,\"kept\":%zu}\n", synthetic, nNew, kept); }
    else { printf("// sdk names %s %s: %zu proposed name(s)%s\n", mod.c_str(), C.P().name.c_str(), all.size(), rep.have ? (" (reference " + rep.lib + " " + rep.version + " " + rep.toolset + "/" + rep.opt + ")").c_str() : "");
        printf("//   members %zu: %zu named before, %zu named with these proposals (%.1f%%; low-confidence ones not counted), %zu if the low-confidence ones count (%.1f%%)\n", memCount, namedCount, namedAny, memCount ? 100.0 * (double)namedAny / (double)memCount : 0.0, namedLow, memCount ? 100.0 * (double)namedLow / (double)memCount : 0.0);
        printf("//   per tier:"); for (auto& kv : tiers) printf(" %s=%zu", kv.first.c_str(), kv.second); printf("\n");
        if (reps.size() > 1) for (auto& q : reps) { printf("//   reference %s %s %s/%s:", q.lib.c_str(), q.version.c_str(), q.toolset.c_str(), q.opt.c_str()); for (auto& kv : q.tierCounts) printf(" %s=%zu", kv.first.c_str(), kv.second); printf("   (%s)\n", q.refDir.c_str()); }
        if (rep.have && !anchors.empty()) { printf("//   anchor cross-check (T3 names vs the unique exact-byte match in the reference): %zu agree, %zu disagree, %zu not comparable\n", rep.xAgree, rep.xDisagree, rep.xNone); for (auto& b : rep.xBad) printf("//     disagree: %s\n", b.c_str()); }
        if (rep.have) printf("//   layout: %zu matched functions in one build order, %zu out of order; %zu pinned by existing names\n", rep.chain, rep.inconsistent, rep.pinned);
        for (auto& p : all) { if (hideSynth && (p.evidence.find("an unlabeled table") != std::string::npos || p.evidence.find("class unknown") != std::string::npos)) continue; printf("  0x%07X %-8s %-4s %-3s %-36s %s%s\n", p.rva, p.kind.c_str(), p.conf.c_str(), p.tier.c_str(), p.name.c_str(), p.evidence.c_str(), p.existing.empty() ? "" : ("   [kept: " + p.existing + "]").c_str()); }
        printf("// %zu new, %zu already have a name (an existing name always wins)\n", nNew, kept); }
    delete R;
    if (!a.apply) { if (!a.json) printf("// --apply writes the new non-low ones as by=sdk:%s[:ref|:anchor] to %s (REVERSEME_ANNOT_DIR for a scratch copy)\n", C.P().name.c_str(), annot::PathForBuild(C.L.sha).c_str()); return 0; }
    if (a.dry) { fprintf(stderr, "// --dry-run: nothing written (%zu record(s))\n", writes.size()); return 0; }
    for (auto& r : writes) { std::string err; if (!annot::Append(C.L.sha, r, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; } }
    rmnames::Invalidate(); fprintf(a.json ? stderr : stdout, "// wrote %zu record(s) to %s\n", writes.size(), annot::PathForBuild(C.L.sha).c_str());
    return 0;
}

} // namespace sdkverb
