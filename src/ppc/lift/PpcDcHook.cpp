// Glue between dc::Decompiler (dc/Dc.cpp) and the PowerPC lifter.
#include "PpcLift.h"
#include "dc/Dc.h"

namespace dc {

bool AnalyzePpc(Decompiler& d, const Image& im, uint32_t rva, Function& fn, std::string& err, int depth) {
    std::string e2;
    auto A = ppc::GetAnalysis(im.path, e2);
    if (!A) { err = "ppc analysis: " + e2; return false; }
    ppc::lift::Env env;
    env.noReturn = [&](uint32_t t) { const Summary* s = d.summary(t, depth - 1); return s && s->noReturn; };
    env.fnName = d.fnName;
    ppc::lift::Summaries sums;
    sums.get = [&](uint32_t t) { return d.summary(t, depth - 1); };
    return ppc::lift::AnalyzeFunction(im, *A, rva, fn, err, sums, env);
}

}  // namespace dc
