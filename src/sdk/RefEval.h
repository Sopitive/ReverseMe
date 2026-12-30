#pragma once
// sdk/RefEval.h -- `sdk names M S --ref DIR --holdout F [--truth TDIR]`: hide a fraction F of the functions whose name is known, run the tiers
// without them, and score every proposal for a hidden function.
//   real binary: the known names are the T3 anchors and the store's real names that equal a reference symbol.
//   --truth TDIR: M is itself a reference build (TDIR/ref.dll, built with other flags / toolset): every function is named by TDIR/ref.names.tsv.
#include "RefCmd2.h"

namespace sdkverb {

struct EvalRow { size_t hidden = 0, proposed = 0, correct = 0; };

inline bool HideName(const std::string& n, double f) { return HiddenName(n, f); }

inline int CmdRefHoldout(const Args& a, Ctx& C, const std::string& mod, const std::string& sdkName) {
    const sdk::Input& I = C.L.in; std::map<size_t, std::pair<std::string, std::string>> truth;      // function -> (name, obj stem)
    sdk::Input& MI = C.L.in;
    if (!a.truth.empty()) {                                                                         // reference-vs-reference: names from the truth table
        std::ifstream f(a.truth + "/ref.names.tsv"); std::string ln; if (!f) { std::cerr << "[ERROR] --truth: no ref.names.tsv in " << a.truth << "\n"; return 2; } std::getline(f, ln);
        while (std::getline(f, ln)) { std::vector<std::string> c; std::stringstream ss(ln); std::string x; while (std::getline(ss, x, '\t')) c.push_back(x);
            if (c.size() < 6 || c[5] != "src") continue; int fn = I.fnStart((uint32_t)strtoul(c[0].c_str(), nullptr, 16)); if (fn < 0) continue; truth[(size_t)fn] = { c[2], ObjStem(c[3]) }; }
        for (size_t k = 0; k < I.n(); ++k) C.isMem[k] = truth.count(k) ? 1 : 0;
    }
    std::vector<Prop> anchors; if (a.truth.empty() && !a.noAnchors) anchors = AnchorProps(C, sdkName);
    RefSide R; std::string err; if (!LoadRef(a.ref, R, err)) { std::cerr << "[ERROR] --ref: " << err << "\n"; return 2; }
    std::unordered_map<std::string, std::vector<size_t>> bySym; for (size_t g = 0; g < R.sym.size(); ++g) if (R.want[g]) bySym[R.sym[g]].push_back(g);
    if (a.truth.empty()) {                                                                          // real binary: anchors + store names that the reference also knows
        for (auto& p : anchors) if (p.conf != "low") { int f = I.fnStart(p.rva); auto it = bySym.find(p.name); if (f >= 0 && it != bySym.end() && it->second.size() == 1) truth[(size_t)f] = { p.name, ObjStem(R.obj[it->second[0]]) }; }
        for (size_t f = 0; f < I.n(); ++f) if (C.isMem[f] && RealName(I, f) && !truth.count(f)) { auto it = bySym.find(I.name[f]); if (it != bySym.end() && it->second.size() == 1) truth[f] = { I.name[f], ObjStem(R.obj[it->second[0]]) }; }
    }
    std::set<size_t> hidden; for (auto& kv : truth) if (HideName(kv.second.first + "@" + kv.second.second, a.holdout)) hidden.insert(kv.first);
    std::vector<std::string> saved; for (size_t f : hidden) { saved.push_back(MI.name[f]); MI.name[f].clear(); }
    if (!a.truth.empty()) for (auto& kv : truth) if (!hidden.count(kv.first)) { MI.name[kv.first] = kv.second.first; MI.nameBy[kv.first] = "truth"; }
    std::vector<Prop> keptAnch; for (auto& p : anchors) { int f = I.fnStart(p.rva); if (f >= 0 && !hidden.count((size_t)f)) keptAnch.push_back(p); }
    std::vector<Prop> props; RefReport rep; RefRun Z; Args b = a; b.ref = a.ref; if (!RunRef(b, C, sdkName, keptAnch, R, props, rep, &Z)) return 2;
    std::map<uint32_t, std::vector<const Prop*>> byRva; for (auto& p : props) byRva[p.rva].push_back(&p);
    std::map<std::string, EvalRow> rows; EvalRow all, app; size_t unscored = 0; std::vector<std::string> wrong;
    for (size_t f : hidden) { const auto& t = truth[f]; ++all.hidden; auto it = byRva.find(I.fb[f]); if (it == byRva.end()) { continue; }
        for (const Prop* p : it->second) { bool ok = p->refSymbol == t.first; std::string key = p->tier + "/" + p->conf; EvalRow& r = rows[key]; ++r.hidden; ++r.proposed; if (ok) ++r.correct; else if (a.all && wrong.size() < 40) wrong.push_back("0x" + [&] { char b[16]; snprintf(b, sizeof b, "%X", p->rva); return std::string(b); }() + " " + p->tier + "/" + p->conf + " proposed " + p->refSymbol + " truth " + t.first); ++all.proposed; if (ok) ++all.correct;
            if (p->conf != "low") { ++app.proposed; if (ok) ++app.correct; } } }
    for (auto& p : props) { int f = I.fnStart(p.rva); if (f >= 0 && !truth.count((size_t)f)) ++unscored; }
    printf("// sdk names %s %s --ref %s --holdout %.2f%s%s\n", mod.c_str(), sdkName.c_str(), a.ref.c_str(), a.holdout, a.truth.empty() ? "" : " --truth ", a.truth.c_str());
    printf("//   %zu functions with a known name; %zu hidden (their names removed from pins and anchors); the rest seed T4 / T5 as pinned pairs (%zu)\n", truth.size(), hidden.size(), rep.pinned);
    printf("//   %-12s %8s %8s %9s\n", "tier/conf", "proposed", "correct", "precision");
    for (auto& kv : rows) printf("//   %-12s %8zu %8zu %8.1f%%\n", kv.first.c_str(), kv.second.proposed, kv.second.correct, kv.second.proposed ? 100.0 * kv.second.correct / kv.second.proposed : 0.0);
    printf("//   all proposals:       %zu of %zu hidden (recall of any: %.1f%%), %zu correct (precision %.1f%%)\n", all.proposed, all.hidden, all.hidden ? 100.0 * all.proposed / all.hidden : 0.0, all.correct, all.proposed ? 100.0 * all.correct / all.proposed : 0.0);
    printf("//   applyable (not low): %zu proposed, %zu correct (precision %.1f%%, recall %.1f%% of hidden)\n", app.proposed, app.correct, app.proposed ? 100.0 * app.correct / app.proposed : 0.0, all.hidden ? 100.0 * app.correct / all.hidden : 0.0);
    for (auto& w : wrong) printf("//   wrong: %s\n", w.c_str());
    printf("//   proposals for functions with no known name (unscored): %zu\n", unscored);
    return 0;
}

} // namespace sdkverb
