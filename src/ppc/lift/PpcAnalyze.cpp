// The PowerPC analysis pipeline: the PPC counterpart of Decompiler::analyze (dc/Dc.cpp).
#include "PpcAbi.h"
#include "PpcLifter.h"

namespace ppc {
namespace lift {

using namespace dc;

bool Lift(const Env& env, uint32_t rva, Function& fn, std::string& err) {
    Lifter L(env, fn);
    return L.run(rva, err);
}

bool AnalyzeFunction(const dc::Image& im, const Analysis& A, uint32_t rva, Function& fn, std::string& err, const Summaries& sums, const Env& envIn) {
    Env env = envIn; env.A = &A; env.im = &im;
    SetSimplifyImage(&im);
    if (!Lift(env, rva, fn, err)) return false;
    ConvertStackSlots(fn);
    BuildSSA(fn);
    ResolvePpcCalls(fn, sums.get);
    Optimize(fn);
    InferPpcSignature(fn);
    UndefPpcLiveIns(fn);
    UndefPpcClobbers(fn);
    Optimize(fn);
    return true;
}

}  // namespace lift
}  // namespace ppc
