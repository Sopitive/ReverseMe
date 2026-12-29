#pragma once
// sdk/Detect.h -- step 2: grow the seeds into a membership. Linkers lay one library's objects out
// contiguously and a library's internals call each other, so:
//   closure    a function ALL of whose callers are members is an internal helper (callers only: a game
//              wrapper that calls into the SDK is never pulled in by what it calls);
//   tables     a function stored in a vtable / function table whose other entries are members;
//   runs       an address range bounded by anchors (seed / closure functions) whose gap functions are
//              graph-attached to the range, never to the outside (Havok does not call game code);
//   fill       a function inside a run is a member unless something specific says it is foreign.
// Every membership carries the evidence that produced it (Ev), and the confidence is their noisy-OR.
#include "Seeds.h"
#include <unordered_map>

namespace sdk {

inline bool IsHub(const Input& I, size_t f) { return I.in[f].size() >= 60; }

// Which functions are foreign utilities no library "owns": CRT / signature-named ones.
inline bool IsUtilityName(const std::string& by) { return by.compare(0, 4, "sig:") == 0 && by.find("msvc") != std::string::npos; }

// Mark functions that are evidence AGAINST membership: another SDK's strong seeds, CRT / signature
// names (the compiler's own library), so a run never swallows them and extension stops at them.
inline std::vector<uint8_t> ForeignMask(const Input& I, const std::vector<const Result*>& others) {
    std::vector<uint8_t> m(I.n(), 0);
    for (size_t f = 0; f < I.n(); ++f) {
        if (IsUtilityName(I.nameBy[f])) m[f] = 1;
        for (auto* r : others) if (r->conf[f] >= 0.7) { if (!r->scattered) m[f] = 2; else if (m[f] == 0) m[f] = 3; }   // 3: another library's, but no wall (scattered)
    }
    return m;
}

// Non-hub neighbours of f: callees, callers, and the other entries of every table f sits in.
inline void Neighbours(const Input& I, size_t f, std::vector<uint32_t>& nb) {
    nb.clear();
    for (uint32_t t : I.out[f]) if (!IsHub(I, t)) nb.push_back(t);
    for (uint32_t c : I.in[f]) nb.push_back(c);
    for (uint32_t tb : I.fnTables[f]) if (I.tables[tb].size() <= 400) for (uint32_t x : I.tables[tb]) if (x != f) nb.push_back(x);
}

} // namespace sdk
