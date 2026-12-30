#pragma once
// ppc/PpcDis.h -- annotated disassembly of Xbox 360 code: labels, symbolised branch targets, address-formation
// comments (lis/addi -> 0x8248XXXX "string" / function / section+off), jump-table data.
#include "PpcAnalysis.h"
#include "PpcFmt.h"
#include <map>

namespace ppc {

struct DisOpts {
    bool words = true;         // show the raw big-endian word
    bool annotate = true;      // comments for formed addresses, calls, switches
    bool header = true;        // "// module name range" line
    std::string module;        // display name in the header
};

// Symbolic form of an address: function name (+off), "string", or section+off.  "" if it means nothing.
std::string DescribeAddress(const Analysis& A, uint32_t rva, bool allowString = true);

// Disassemble [b, e).  `fnName` labels the first line when non-empty.
std::string DisassembleRange(const Analysis& A, uint32_t b, uint32_t e, const DisOpts& o);
std::string DisassembleFunction(const Analysis& A, const Fn& f, const DisOpts& o);

}  // namespace ppc
