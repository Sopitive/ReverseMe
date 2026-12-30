#include "PpcLifter.h"

namespace ppc {
namespace lift {

using namespace dc;

// A call: candidate argument registers r3..r10 / f1..f13 are read here (renamed by SSA, pruned by the PPC call resolver);
// the result registers are defined by the call, every other volatile register is left undefined.
void Lifter::emitCall(const EP& target, uint32_t targetRva, bool tail, bool noRet, const std::string& imp, uint64_t ip) {
    Stmt s; s.k = SK::Call; s.ip = ip;
    auto ci = std::make_shared<CallInfo>();
    ci->target = target; ci->targetRva = targetRva; ci->importName = imp; ci->tail = tail; ci->noReturn = noRet;
    for (unsigned r = 3; r <= 10; r++) ci->candArgs.push_back(gpr(r));
    for (unsigned f = 1; f <= 13; f++) ci->candArgs.push_back(fpr(f));
    ci->retSize = 8;
    s.call = ci;
    // defs[0] / defs[1] carry the results (r3 / f1); the others are clobbers: the call defines them with no value
    s.defs = { ph(LocKind::PGpr, 3, 8), ph(LocKind::PFpr, 1, 8) };
    for (unsigned r : {0u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u}) s.defs.push_back(ph(LocKind::PGpr, r, 8));
    for (unsigned f : {0u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u}) s.defs.push_back(ph(LocKind::PFpr, f, 8));
    for (unsigned b = 0; b < 32; b++) { unsigned f = b / 4; if (f == 0 || f == 1 || f >= 5) s.defs.push_back(ph(LocKind::PCr, b, 1)); }
    s.defs.push_back(ph(LocKind::PSpr, kSpLr, 8)); s.defs.push_back(ph(LocKind::PSpr, kSpCtr, 8)); s.defs.push_back(ph(LocKind::PSpr, kSpCa, 1));
    emit(std::move(s));
}

}  // namespace lift
}  // namespace ppc
