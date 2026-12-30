#pragma once
// ppc/lift/PpcSemTest.h -- per-instruction differential test of the PowerPC lifter against Unicorn (docs/PPC_DECOMPILER.md, "equivalence").
#include <cstdint>
#include <string>
#include <vector>

namespace ppc {
namespace lift {

struct SemTestOpts {
    int trials = 3;                     // random machine states per instruction word
    int words = 24;                     // distinct words per opcode taken from the corpus
    uint64_t seed = 1;
    std::string only;                   // one base mnemonic
    bool verbose = false;
    std::vector<uint32_t> corpus;       // real instruction words (compiler-emitted: reserved bits are right); empty = random words
};
// Returns the number of mismatches, or -1 when Unicorn is not available (why filled).
int RunSemTest(const SemTestOpts& o, std::string& why);

}  // namespace lift
}  // namespace ppc
