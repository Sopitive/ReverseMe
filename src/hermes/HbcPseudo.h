#pragma once
// hermes/HbcPseudo.h -- pseudo-JS decompiler, level 1 (BEST EFFORT, labelled as such): registers -> variables, folded
// expressions, resolved callees/strings, simple if/else/loop structure, labelled gotos otherwise.
#include "hermes/HbcIndex.h"

namespace hbc {

struct PLine { int indent = 0; std::string text; uint32_t off = 0; std::vector<uint32_t> strs; };

struct Pseudo {
    std::vector<PLine> lines; std::vector<std::string> notes;
    std::vector<std::pair<std::string, std::string>> imports;     // m412 -> "module #412 {names it exports}" for the imports the code uses
    std::string Text() const;                                  // header comment + indented lines
};

class Decompiler {
public:
    Decompiler(const Bundle& b, const Index& ix) : b_(b), ix_(ix) {}
    Pseudo Run(uint32_t fn);                                   // never throws; failures become a note + the raw disassembly hint
    // slot names the function `fn` gives its OWN environment (e.g. v3 -> "m412" for a module imported through require)
    const std::map<uint32_t, std::string>& LocalSlots(uint32_t fn);
    std::string ParamName(uint32_t fn, uint32_t k) const;      // metro factory parameters get their conventional names
    // environments visible to `fn`'s closure (innermost first): slot -> name tables of the enclosing functions
    std::vector<const std::map<uint32_t, std::string>*> ChainOf(uint32_t fn);
    const Bundle& b_; const Index& ix_;
private:
    std::map<uint32_t, std::map<uint32_t, std::string>> slotCache_;
    std::map<uint32_t, bool> slotBusy_;
    std::map<uint32_t, std::vector<const std::map<uint32_t, std::string>*>> chainCache_;
    uint32_t histFn_ = 0xFFFFFFFFu; std::vector<Insn> hist_; std::map<uint32_t, int> siteOf_;   // decoded body of the last parent looked at
    friend struct FnCtx;
};

} // namespace hbc
