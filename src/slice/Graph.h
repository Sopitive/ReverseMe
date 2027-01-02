#pragma once
// slice/Graph.h -- the printed function as a graph of statements: control flow as the C text runs, what each statement reads and writes.
//
// Built from the structured tree the printer walked (dc/Printed.h), not from the machine code's blocks: one vertex per printed
// statement, condition and jump, so an answer in vertices is an answer in lines, and a block printed twice is two places.
// A jump has two ways out: where it goes (`succ`) and what would run if it were not there (`fall`, the next statement in the text).
// Control dependence over both is what puts the `return` / `break` / `goto` that skips a statement into that statement's slice
// (Ball & Horwitz, "Slicing programs with arbitrary control flow", 1993); data dependence follows `succ` alone.
#include "dc/Printed.h"
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace slicer {

enum class VK : uint8_t { Entry, Exit, Stmt, Pred, Jump, Return, NoReturn };

// Where a memory access goes. Frame: a fixed frame offset. Global: a fixed image address. Sym: the sum of `terms` (values of
// variables) plus `off`. FrameIdx: somewhere in the frame, by an index. Any: nothing is known.
struct Place { enum K : uint8_t { Frame, Global, Sym, FrameIdx, Any } k = Any; int64_t off = 0; std::vector<dc::EP> terms; std::vector<int> webs; };
struct Mem { Place p; int64_t size = 0; bool maybe = false; };   // maybe: the access may not happen (a compare-exchange, what a callee does with an argument)

// What a call can do to memory the caller sees. bytes: for an argument whose callee touches only [p, p + n) through it and keeps no
// copy, n (0 = unknown); so the address of one frame variable does not give away the whole frame.
enum Effect : unsigned { kWrites = 1, kReads = 2 };
struct Callee { unsigned effect = kWrites | kReads; std::vector<int> bytes; };
using EffectFn = std::function<Callee(const dc::Expr& call)>;

struct Vtx {
    VK k = VK::Stmt;
    const dc::Node* node = nullptr;
    int st = -1;                       // the statement in node's block
    int b = -1;
    std::vector<int> succ; int fall = -1;
    int parent = -1;                   // the condition of the enclosing if / loop / switch
    std::vector<int> use, def, maybeDef;   // variables (webs; the pseudo variables of Graph follow them)
    std::vector<Mem> loads, stores;
    bool readsAll = false, writesAll = false, loop = false, isCall = false;
    bool bareCall = false, otherReads = false;   // `f(x);` and nothing else; something besides a call reads unknown memory
    std::vector<const dc::Expr*> calls;
    std::vector<int64_t> frameArgs;        // frame offsets whose address the statement uses as a value
    int gotoBlock = -1;
    std::vector<int> callBefore;       // NoReturn: the statement that does not return
    int unit = -1;                     // vertices that share a printed line stay or go together
};

struct Graph {
    std::vector<Vtx> v;                // 0 = Entry, 1 = Exit
    int nVar = 0;                      // variables 0..nVar-1; then the pseudo variables
    int vCall() const { return nVar; }      // what a call / unprinted instruction leaves behind for `__result(2)`, `__asm_out()`
    int vCsr() const { return nVar + 1; }   // the floating-point control register
    int vSeg() const { return nVar + 2; }   // gs: / fs: memory a call may change
    bool frameTaken = false;           // the address of a frame variable is used as a value somewhere: pointers and callees can reach the frame
    std::map<std::pair<const dc::Node*, int>, int> stmtAt;   // (Block node, statement) -> vertex
    std::map<const dc::Node*, std::vector<int>> headAt;      // the vertices of a node's own line (condition, for-header, jump, return)
    std::map<const dc::Node*, int> breakAt;                  // Case -> the `break;` implied at its end
    std::map<int, int> labelAt, labelParent;                 // goto target block -> the first vertex after its label / the condition around the label
    std::vector<int> ipdom;
    std::vector<std::vector<int>> cd, cdKids;                // control dependence: vertex -> the conditions / jumps that decide whether it runs, and back
    std::vector<std::vector<int>> pred;                      // reverse of succ
    std::vector<std::string> notes;
};

bool BuildGraph(const dc::PrintedFn& p, const EffectFn& effect, Graph& g, std::string& err);
Place PlaceOf(const dc::EP& addr, const std::function<int(int)>& web);

enum class Alias : uint8_t { No, Maybe, Yes, Covers };
// Does a write to `w` change a read of `r`? same: the variables in the addresses hold the same values at both.
Alias Overlap(const Mem& w, const Mem& r, bool same, bool frameTaken);

} // namespace slicer
