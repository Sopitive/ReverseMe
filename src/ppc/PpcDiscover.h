#pragma once
// ppc/PpcDiscover.h -- internal helpers of the function discovery passes (see PpcDiscover.cpp).
#include "PpcAnalysis.h"
#include <set>

namespace ppc {
namespace disc {

struct Span { uint32_t b = 0, e = 0; const uint8_t* p = nullptr; };   // an executable span of raw bytes

struct RawBr { uint32_t site = 0, target = 0; bool lk = false, cond = false; };

std::vector<Span> ExecSpans(const Image& im);
// Every direct b/bl/bc/bcl in the executable spans.
std::vector<RawBr> ScanBranches(const Image& im, const std::vector<Span>& spans);
// 16-byte XEX import thunk records: {0x01xxxxxx, 0x02xxxxxx, mtctr r11, bctr}
void FindThunks(const Image& im, const std::vector<Span>& spans, std::vector<Thunk>& out);
struct Extent { uint32_t end = 0; bool bad = false /* undecodable word met */, terminated = false; };
// Extent of a non-.pdata function starting at rva `s`, never past `limit`.  `starts` = known function starts (rvas):
// a `b` to one of them is a tail call.  The function ends at the first terminator (blr, bctr, tail `b`) that no
// earlier forward branch jumps beyond.
Extent ExtentFrom(const Image& im, uint32_t s, uint32_t limit, const std::set<uint32_t>& starts);

}  // namespace disc

// edges, funclet classification (PpcFinish.cpp)
void ParseEhRecords(Analysis& A);   // PpcEh.cpp
void BuildRefs(Analysis& A);          // PpcRefs.cpp: jump tables, xrefs
void ScanStrings(Analysis& A);
void BuildVtables(Analysis& A);       // PpcVtables.cpp
void FindIndirectCalls(Analysis& A);  // PpcIndirect.cpp        // PpcStrings.cpp
void FinishAnalysis(Analysis& A, const std::vector<disc::RawBr>& raw);

}  // namespace ppc
