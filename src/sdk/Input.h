#pragma once
// sdk/Input.h -- the facts the SDK detector reads, flattened from the index, the name store and the
// image into plain vectors indexed by FUNCTION NUMBER (position in address order). The detector
// (sdk/Detect.h) sees nothing else, so it is testable without a PE file.
#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace sdk {

struct Input {
    uint64_t base = 0;
    std::vector<uint32_t> fb, fe;                       // function start / end rva, sorted
    std::vector<std::vector<uint32_t>> out, in;         // direct call / tail-jump edges, by function number
    std::vector<std::vector<uint32_t>> strs;            // string ids referenced by each function
    std::vector<std::string> strText;                   // string id -> text
    std::vector<std::string> name, nameBy;              // non-auto name in effect + who wrote it ("" = none)
    std::vector<std::vector<uint32_t>> tables;          // data tables / vtables: member function numbers
    std::vector<std::vector<uint32_t>> fnTables;        // function number -> table ids it sits in
    std::map<uint32_t, std::vector<std::pair<uint16_t, uint32_t>>> vtab;   // table/vtable rva -> (slot, function number)
    std::vector<std::vector<uint16_t>> disp;            // function number -> sorted distinct memory displacements 0x08..0x1FFF it touches
    std::vector<std::vector<uint16_t>> vslot;           // function number -> vtable byte offsets it calls through (call [reg+N])
    std::vector<std::vector<uint32_t>> glob;            // function number -> global / data rvas it references (rip-relative)
    std::vector<std::vector<uint32_t>> dataIn;          // function number -> data cells (rva) that hold its address
    // image access (data section reads for the reflection scan)
    std::function<bool(uint32_t rva, void* dst, size_t n)> rd;
    std::function<bool(uint32_t rva)> isCode;           // rva inside an executable section
    std::function<std::string(uint32_t rva)> cstr;      // zero-terminated ASCII at rva ("" if not text)
    std::vector<std::pair<uint32_t, uint32_t>> dataRanges;   // (rva, length) of the initialised non-executable sections (fingerprint scans)
    uint32_t excRva = 0, excSize = 0;                   // the exception directory (.pdata): RUNTIME_FUNCTION[] -> funclets (sdk/Funclet.h)

    size_t n() const { return fb.size(); }
    int fnAt(uint32_t rva) const {                      // the function containing rva, or -1
        auto it = std::upper_bound(fb.begin(), fb.end(), rva);
        if (it == fb.begin()) return -1;
        size_t i = (size_t)(it - fb.begin()) - 1;
        return rva < fe[i] ? (int)i : -1;
    }
    int fnStart(uint32_t rva) const { int i = fnAt(rva); return i >= 0 && fb[(size_t)i] == rva ? i : -1; }
    uint32_t size(size_t i) const { return fe[i] - fb[i]; }
};

} // namespace sdk
