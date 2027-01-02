#pragma once
// dc/Lift.h — x86-64 machine code -> dc IR (blocks of location-based statements).
#include "dc/Ir.h"
#include "dc/Image.h"
#include "dc/Inline.h"
#include <functional>

namespace dc {

// Most stack arguments a call or a parameter list carries (after the four register arguments). Both sides use it: a callee
// whose parameters stopped short turned the rest into uninitialised locals while its callers passed them all
// (sub_1801939F8 takes 30: args 25-30 were stack garbage, one became a pointer at +0x170 BipedInput read -> crash).
// (60: a variadic message builder gets 30, sub_1801047D0 -> sub_180102920)
constexpr int kMaxStackParams = 60;

class GoModule;
class SysvModule;
struct LiftEnv {
    SysvModule* sysv = nullptr;   // a Linux program: the System V convention (SysvAbi.h)
    GoModule* go = nullptr;    // a Go program: its calling convention and function bounds (GoAbi.h)
    const Image* im = nullptr;
    // Direct callee never returns (summary-driven). May be null.
    std::function<bool(uint32_t)> noReturn;
    // Registers a direct callee may change (see Summary::clobbers). May be null.
    std::function<uint32_t(uint32_t)> clobbers;
    // Stack arguments a direct callee's summary takes (beyond the default 12 candidates), -1 when only the call site can tell
    // (no summary, a variadic callee). May be null.
    std::function<int(uint32_t)> stackArgs;
    // Display name of a function rva for annotations; may be null.
    std::function<std::string(uint32_t)> fnName;
    // Collapse mode (Inline.h): regions to lift as a call of their template, by the region's first VA; retKind(template) says
    // what the template returns (0 nothing, 1 an integer in rax, 2 a float in xmm0, -1 do not collapse). Both null: off.
    const std::unordered_map<uint64_t, InlineSite>* collapse = nullptr;
    std::function<int(uint32_t)> retKind;
    uint32_t maxInsns = 60000;
    int retRows = 0;           // callers read xmm0..xmm(retRows-1) after a call (RetUse HvaRowsRead): lift them at each ret as well
    bool retPair = false;      // ... or rdx (RetUse ReturnsPair): Rust's two-word results. Lifted into Term::retRows[0]
    bool tries = false;        // take C++ catch blocks in as blocks of the function (TryCatch.cpp)
    bool keepCookie = false;   // `func --gs-cookie`: keep the /GS __security_check_cookie call visible
};

// Decode the function owning `rva` (follows reachable control flow inside its
// .pdata extent, recovers jump tables, recognises tail calls) and lift it to
// IR. Statements reference LOCATION vars (VarInfo::version == -1).
bool Lift(const LiftEnv& env, uint32_t rva, Function& fn, std::string& err);

// MSVC __chkstk recogniser (by its first bytes).
bool IsChkstk(const Image& im, uint32_t rva);
// Why __chkstk is not a C function (func's text and emit's "not emitted" line).
extern const char* const kChkstkWhy;
// MSVC __security_check_cookie recogniser.
bool IsCookieCheck(const Image& im, uint32_t rva);
// CFG dispatch stub `_guard_dispatch_icall_nop` (`jmp rax`): a call to it calls the function in rax.
bool IsGuardDispatch(const Image& im, uint32_t rva);
// A guard-dispatch stub reached through a read-only pointer slot (`call [__guard_dispatch_icall_fptr]`).
bool IsGuardDispatchSlot(const Image& im, uint32_t slotRva);

} // namespace dc
