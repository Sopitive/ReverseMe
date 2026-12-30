#pragma once
// ppc/lift/PpcLift.h -- PowerPC (Xbox 360) -> dc IR (docs/PPC_DECOMPILER.md).
//
// The lifter produces the same pre-SSA form as the x64 one (blocks of location-based statements) so BuildSSA,
// Optimize, OutOfSSA, Structure and the C printer run unchanged.  Locations use the PPC loc kinds (Ir.h):
// r0..r31, f0..f31, v0..v127, one PCr location per condition-register BIT, lr / ctr / xer.ca.
#include "../Ppc.h"
#include "../PpcAnalysis.h"
#include "dc/Ir.h"
#include "dc/Image.h"
#include "dc/Passes.h"
#include <functional>
#include <string>

namespace ppc {
namespace lift {

struct Env {
    const Analysis* A = nullptr;                    // function model (extent, jump tables, thunks)
    const dc::Image* im = nullptr;
    std::function<bool(uint32_t)> noReturn;         // direct callee never returns (summary driven); may be null
    std::function<std::string(uint32_t)> fnName;    // display name of a function rva; may be null
    uint32_t maxInsns = 60000;
};

// Decode the function owning `rva` and lift it. Statements reference LOCATION vars (version -1).
bool Lift(const Env& env, uint32_t rva, dc::Function& fn, std::string& err);

// The PPC analysis pipeline (replaces Decompiler::analyze for big-endian images): Lift, SSA, calls, optimise, signature.
struct Summaries { std::function<const dc::Summary*(uint32_t)> get; };
bool AnalyzeFunction(const dc::Image& im, const Analysis& A, uint32_t rva, dc::Function& fn, std::string& err,
                     const Summaries& sums, const Env& env);

// Register numbering helpers shared by the lifter passes.
constexpr int kSpLr = 8, kSpCtr = 9, kSpCa = 0x100, kSpOv = 0x101, kSpSo = 0x102;

}  // namespace lift
}  // namespace ppc
