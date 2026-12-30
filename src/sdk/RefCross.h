#pragma once
// sdk/RefCross.h -- `sdk names M S --ref DIR --cross OTHER`: the same library in two builds. Match M's members to OTHER's by structure alone
// (no reference involved: Xfer2.h), name both sides from the reference, and count how often the two names of a structural pair agree.
#include "RefEval.h"

namespace sdkverb {

inline int CmdRefCross(const Args& a, Ctx& C, const std::string& mod, const std::string& sdkName) {
    Ctx CB; Args b = a; b.from = ""; b.out = ""; b.cross = ""; b.holdoutRun = false; if (!Prepare(b, a.cross, sdkName, CB)) { std::cerr << "[ERROR] --cross " << a.cross << ": cannot analyse\n"; return 2; }
    std::string ref0 = a.ref.substr(0, a.ref.find(',')); (void)ref0;
    std::vector<Prop> pa, pb, an; RefReport ra, rb; RefSide RA, RB; Args x = a; x.cross = "";
    if (!a.noAnchors) an = AnchorProps(C, sdkName);
    { std::vector<RefReport> rr; if (!RunRefs(x, C, sdkName, an, pa, rr)) return 2; MergeProps(pa); }
    std::vector<Prop> bn; if (!a.noAnchors) bn = AnchorProps(CB, sdkName);
    { std::vector<RefReport> rr; if (!RunRefs(x, CB, sdkName, bn, pb, rr)) return 2; MergeProps(pb); }
    std::map<uint32_t, const Prop*> ma, mb; for (auto& p : pa) if (p.conf != "low") ma[p.rva] = &p; for (auto& p : pb) if (p.conf != "low") mb[p.rva] = &p;
    XSide SA, SB; if (!BuildSide(SA, C, C.isMem) || !BuildSide(SB, CB, CB.isMem)) return 2;
    XRes R = MatchSides(SA, C.isMem, SB, CB.isMem, {}, 0.8, nullptr, true);
    std::map<char, std::array<size_t, 3>> st; std::vector<std::string> bad; const sdk::Input& IA = C.L.in; const sdk::Input& IB = CB.L.in;
    for (auto& m : R.m) { auto& s = st[m.tier]; ++s[0]; auto ia = ma.find(IA.fb[m.a]); auto ib = mb.find(IB.fb[m.b]); if (ia == ma.end() || ib == mb.end()) continue;
        if (ia->second->name == ib->second->name) ++s[1]; else { ++s[2]; if (bad.size() < 15) { char t[256]; snprintf(t, sizeof t, "0x%X %s/%s %s  <>  0x%X %s/%s %s", IA.fb[m.a], ia->second->tier.c_str(), ia->second->conf.c_str(), ia->second->name.c_str(), IB.fb[m.b], ib->second->tier.c_str(), ib->second->conf.c_str(), ib->second->name.c_str()); bad.push_back(t); } } }
    size_t pairs = 0, agree = 0, dis = 0; for (auto& kv : st) { pairs += kv.second[0]; agree += kv.second[1]; dis += kv.second[2]; }
    printf("// sdk names %s %s --ref %s --cross %s\n//   structural pairs (no reference, no names): %zu; both sides named (not low): %zu; the two names agree: %zu, disagree: %zu (%.1f%% agree)\n",
           mod.c_str(), sdkName.c_str(), a.ref.c_str(), a.cross.c_str(), pairs, agree + dis, agree, dis, agree + dis ? 100.0 * agree / (double)(agree + dis) : 0.0);
    for (auto& kv : st) printf("//     structural tier %c: %zu pair(s), %zu comparable, %zu agree, %zu disagree\n", kv.first, kv.second[0], kv.second[1] + kv.second[2], kv.second[1], kv.second[2]);
    for (auto& s : bad) printf("//     disagree: %s\n", s.c_str());
    return 0;
}

} // namespace sdkverb
