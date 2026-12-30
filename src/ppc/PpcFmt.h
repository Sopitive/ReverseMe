#pragma once
// ppc/PpcFmt.h -- PowerPC assembler syntax for ppc::Insn (extended mnemonics, symbol-aware targets).
#include "Ppc.h"
#include <functional>

namespace ppc {

struct FmtOpts {
    // Name for a branch target / address ("" = print the hex address). Called for direct b/bc targets.
    std::function<std::string(uint32_t)> sym;
    bool aliases = true;   // extended mnemonics (li, mr, blr, slwi, cmpwi, beq ...)
    bool raw = false;      // raw operands exactly as encoded (Capstone-like): no aliases, no symbolisation
};

struct Text { std::string mnem; std::vector<std::string> ops; };

Text FormatParts(const Insn& i, const FmtOpts& o = FmtOpts());
// "mnemonic op, op, op"
std::string Format(const Insn& i, const FmtOpts& o = FmtOpts());
// Mnemonic with Rc / OE / LK / AA suffixes applied to the base mnemonic.
std::string FullMnemonic(const Insn& i);
std::string HexImm(int64_t v, bool uns);
std::string RegName(OK k, unsigned r);
std::string SprName(unsigned spr);
// Alias layer (PpcAlias.cpp): rewrites parts in place when an extended mnemonic applies.
bool ApplyAlias(const Insn& i, Text& t, const FmtOpts& o);

}  // namespace ppc
