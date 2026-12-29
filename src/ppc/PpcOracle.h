#pragma once
// ppc/PpcOracle.h -- cross-check of the Xenon decoder against Capstone's PowerPC backend on the base ISA.
#include <cstdint>
#include <string>
#include <map>
#include <vector>
namespace ppc {
struct OracleStats {
    bool ok = true;   // false: cs_open(CS_ARCH_PPC) failed (no PPC in this build's Capstone), not "0 of 0 agree"
    uint64_t words = 0, bothValid = 0, onlyMine = 0, onlyCapstone = 0, neither = 0;
    uint64_t nameMismatch = 0, operandMismatch = 0, vmx128Differs = 0;
    std::map<std::string, uint64_t> csOnlyNames;   // mnemonics Capstone decodes and we do not
    std::vector<std::string> samples;      // first few disagreements, formatted
};
// words: big-endian instruction words, each decoded at address base + 4*i
OracleStats RunOracle(const std::vector<uint32_t>& words, uint32_t base, size_t maxSamples = 40);
// Print a report over the executable sections of a PE (plus optional random fuzz words). Returns the number of
// "capstone decodes, we do not" disagreements (the failures that matter).
int RunOracleOnImage(const std::string& pePath, uint64_t fuzzWords, bool verbose);
}
