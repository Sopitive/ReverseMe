#pragma once
// dc/Struct.h — control-flow structuring: CFG -> structured AST.
#include "dc/Ir.h"
#include <vector>

namespace dc {

enum class NK : uint8_t {
    Seq,        // kids in order
    Block,      // statements of fn.b[block] (not its terminator)
    If,         // cond; kids[0] = then, kids[1] = else (may be an empty Seq)
    While,      // while (cond) kids[0]; cond == nullptr => while (1)
    DoWhile,    // do kids[0] while (cond)
    For,        // for (init; cond; step) kids[0]; aux = {init block, init stmt, step block, step stmt}
    Switch,     // switch (cond) kids = Case nodes
    Case,       // vals (+ isDefault); kids[0] = body
    Break, Continue,
    Goto,       // goto label of `block`
    Try,        // C++ try block fn.tries[block]: kids[0] = its body, kids[1..] = the catch blocks
    Return,     // return of fn.b[block]'s terminator
    Unreachable // noreturn tail / undecodable
};

struct Node {
    NK k = NK::Seq;
    int block = -1;
    EP cond;
    std::vector<Node> kids;
    std::vector<int64_t> vals;
    std::vector<int> aux;       // For: statements that the loop header prints instead of their blocks
    bool isDefault = false;
    uint64_t ip = 0;            // If / loop / Switch: the branch instruction its condition came from (provenance only)
    Prov src;                   //   ... and the instructions folded into the condition
    int hdrBlock = -1;          // loops: the header block (index)
    uint64_t hdr = 0;           // loops: start address of the header block;  Case: start address of the case body
    Prov back;                  // loops: the back-edge branches
};

// CFG clean-up that makes structuring easier: short-circuit && / || merging,
// jump-table bound check folded into the switch, case index de-biasing.
void PrepareCfg(Function& fn);

// Build the AST. `gotoTargets` receives the blocks that need a label.
Node Structure(Function& fn, std::vector<char>& gotoTargets);

// Pattern rewrites on the AST (while/do-while conditions, trailing continue, ...).
void RefineAst(const Function& fn, Node& root, const std::vector<char>& gotoTargets);

} // namespace dc
