#pragma once
// dc/VarLoc.h -- where each printed variable lives at each instruction (the live debugger's local variables).
//
// Right after SSA construction it is known exactly which value every register and stack slot holds at every instruction.
// CaptureVars keeps that (light: definitions, copies, the control flow); ResolveVars, once the C has its names, follows
// it to the printed variables. A variable has a place at an instruction only while that place provably holds the value
// last assigned to it: between two uses the compiler may have reused the register, and then there is none.
#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

namespace dc {

struct Function;
class CPrinter;
struct LineMap;

struct VarTrack {
    struct Def { uint64_t ip = 0; int var = -1; };
    struct Blk { uint64_t start = 0, end = 0; std::vector<int> succ, phis; std::vector<Def> defs; bool dead = false; };
    std::vector<Blk> b;
    int entry = 0;
    std::vector<int> loc;               // variable -> machine location (index into kind / idx)
    std::vector<int> root;              // variable -> the variable it is a copy of, through every copy (itself: none)
    std::vector<uint8_t> low;           // ... and how many low bytes of it are the same
    std::vector<uint8_t> core;          // how many low bytes its defining instruction computes (the rest is their extension)
    std::vector<char> isPhi, liveIn;
    std::vector<char> kind;             // location -> 'r' register, 'x' xmm, 's' stack slot, 0 other
    std::vector<int64_t> idx;           // location -> register number / frame offset
    std::vector<uint8_t> size;
    std::vector<std::pair<uint64_t, int64_t>> sp;   // every instruction -> rsp there, relative to rsp at entry
};

std::shared_ptr<VarTrack> CaptureVars(const Function& fn);
void ResolveVars(const VarTrack& t, Function& fn, CPrinter& P, LineMap& lm);

} // namespace dc
