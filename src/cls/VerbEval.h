#pragma once
// cls/VerbEval.h -- `class infer <module> --eval`: precision / recall of the STRUCTURAL inference against the module's own `Class::method` names.
// The names are the ground truth and are hidden from the inference (hold-out): InferOpts::useNames = false, the name pass is not run.
#include "cls/VerbInfer.h"

namespace clsv {

inline int Eval(Tgt& t, bool json, bool noMethods, bool listMiss, bool holdout, bool useTypes = false) {
    Ranges(t); InferOpts o; o.useNames = holdout; o.methods = !noMethods; InferResult res; std::string err; if (useTypes) TypeRecs(t, o.seedMembers);
    // --holdout: the names of one half of the functions (by address) stay visible and seed the propagation; the other half is the ground truth
    const rmnames::Provider* P = t.P; auto hidden = [](uint32_t r) { return ((r >> 4) & 1) != 0; };
    NameOf nf = [P, hidden, holdout](uint32_t r) -> std::string { if (holdout && hidden(r)) return std::string(); auto e = P->find(r); return e ? e->name : std::string(); };
    if (!rmcls::Infer(t.path, t.fns, holdout ? nf : NameOf(nullptr), o, res, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
    Db pred = Build(res.recs);
    std::vector<NameEntry> ents = Names(t); std::map<uint32_t, std::string> truth, roleOf;     // fn -> class ; fn -> ctor / dtor / method (as the name spells it)
    for (auto& e : ents) { if (e.guess) continue; std::string c, l; if (!SplitQualified(e.name, c, l)) continue; if (c[0] == '<' || c[0] == '`' || l.empty() || l[0] == '`') continue; if (pred.classes.count(c) && (!holdout || hidden(e.rva))) { truth[e.rva] = c; std::string lb = l.substr(0, l.find('<')), cl = c.substr(c.rfind("::") == std::string::npos ? 0 : c.rfind("::") + 2); cl = cl.substr(0, cl.find('<')); roleOf[e.rva] = lb == cl ? "ctor" : lb == "~" + cl ? "dtor" : l.find("deleting") != std::string::npos ? "deleting-dtor" : "method"; } }
    struct Cnt { size_t truth = 0, covered = 0, correct = 0; }; std::map<std::string, Cnt> bySrc, byConf, byRole; Cnt all; std::vector<std::string> miss;
    for (auto& kv : truth) {
        const Member* p = pred.primary(kv.first); bool cov = p != nullptr; bool ok = false; std::string src = p ? p->src : "-", conf = p ? p->conf : "-";
        if (p) for (const Member* x : pred.of(kv.second)) if (x->fn == kv.first) { ok = true; p = x; src = x->src; conf = x->conf; break; }
        Cnt* cs[] = { &all, &bySrc[src], &byConf[conf], &byRole[roleOf[kv.first]] }; for (Cnt* c : cs) { ++c->truth; c->covered += cov; c->correct += ok; }
        if (cov && !ok && miss.size() < 12) miss.push_back(Hex(t.base + kv.first) + " named " + kv.second + " predicted " + pred.primary(kv.first)->cls + " (" + pred.primary(kv.first)->src + ")");
        else if (!cov && listMiss && miss.size() < 12) miss.push_back(Hex(t.base + kv.first) + " named " + kv.second + " not covered");
    }
    auto pct = [](size_t a, size_t b) { return b ? 100.0 * a / b : 0.0; };
    if (json) {
        std::ostringstream j; auto cj = [&](const Cnt& c) { j << "{\"truth\":" << c.truth << ",\"covered\":" << c.covered << ",\"correct\":" << c.correct << ",\"precision\":" << pct(c.correct, c.covered) << ",\"recall\":" << pct(c.correct, c.truth) << "}"; };
        j << "{\"module\":\"" << annot::Esc(t.module) << "\",\"overall\":"; cj(all); j << ",\"by_source\":{"; size_t k = 0; for (auto& kv : bySrc) { j << (k++ ? "," : "") << "\"" << annot::Esc(kv.first) << "\":"; cj(kv.second); }
        j << "},\"by_confidence\":{"; k = 0; for (auto& kv : byConf) { j << (k++ ? "," : "") << "\"" << kv.first << "\":"; cj(kv.second); }
        j << "},\"by_role\":{"; k = 0; for (auto& kv : byRole) { j << (k++ ? "," : "") << "\"" << kv.first << "\":"; cj(kv.second); } j << "},\"stats\":{\"rtti_classes\":" << res.st.rttiClasses << ",\"discovered\":" << res.st.discovered
          << ",\"ctors\":" << res.st.ctors << ",\"dtors\":" << res.st.dtors << ",\"methods\":" << res.st.methods << "},\"misses\":["; for (size_t i = 0; i < miss.size(); ++i) j << (i ? "," : "") << "\"" << annot::Esc(miss[i]) << "\""; j << "]}\n"; std::cout << j.str(); return 0;
    }
    printf("// class infer --eval%s %s: ground truth = %zu real `Class::method` name(s) of RTTI classes (%s)\n", holdout ? " --holdout" : "", t.module.c_str(), all.truth, holdout ? "half the functions' names seed the inference, the other half is the truth" : "names hidden from the inference");
    auto row = [&](const std::string& k, const Cnt& c) { printf("  %-14s truth %6zu  covered %6zu  correct %6zu   precision %5.1f%%  recall %5.1f%%\n", k.c_str(), c.truth, c.covered, c.correct, pct(c.correct, c.covered), pct(c.correct, c.truth)); };
    row("overall", all); printf("  by source:\n"); for (auto& kv : bySrc) row("  " + kv.first, kv.second); printf("  by confidence:\n"); for (auto& kv : byConf) row("  " + kv.first, kv.second);
    printf("  by the role the name spells:\n"); for (auto& kv : byRole) row("  " + kv.first, kv.second);
    printf("  inferred: %zu RTTI class(es), %zu ctor(s), %zu dtor(s), %zu virtual(s), %zu call-propagated method(s)\n", res.st.rttiClasses, res.st.ctors, res.st.dtors, res.st.virtuals, res.st.methods);
    for (auto& m : miss) printf("  miss: %s\n", m.c_str());
    return 0;
}

}  // namespace clsv
