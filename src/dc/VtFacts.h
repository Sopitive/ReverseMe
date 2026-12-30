#pragma once
//
// dc/VtFacts.h -- module-wide facts about vtables and classes that no single function shows (`--devirt=cha`).
//
//   paramVt / paramCls   function F's parameter k (rcx, rdx, r8, r9) is, at every direct call site in the module, an object whose
//                        vtable (offset 0) is V / whose static class is C (the join of the callers' classes).
//   ptrVt                global G holds a pointer to an object whose vtable is V, wherever the module stores into G.
//   objVt                global G IS an object (a static instance) whose constructor / initialiser leaves vtable V.
//
// CLOSED WORLD: the facts hold when every caller / writer is code of this image and the function (global) is not reachable
// any other way. Address-taken functions, exported functions and globals whose address is taken with `lea` get no fact.
// Facts are computed by sweeping the module (`VtFactsBuild`), persisted next to the summaries and read by Devirt.cpp.
//
#include "dc/Image.h"
#include "dc/ClassHier.h"
#include <array>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {

// One observation made while analysing a function: what a direct call passed, or what a store put into a global.
struct VtObs {
    enum Kind : uint8_t { Arg = 0, GlobalPtr = 1, GlobalObj = 2, FnPtr = 3 /* target = the global, vt = the function stored (0 unknown) */ };
    uint8_t kind = Arg, idx = 0;
    uint32_t target = 0;       // Arg: callee rva; Global*: the global's rva
    uint32_t vt = 0;           // the vtable proven (0 = unknown)
    int cls = -1;              // static class proven (-1 = unknown)
};

struct ModuleFacts {
    std::unordered_map<uint32_t, std::array<uint32_t, 4>> paramVt;
    std::unordered_map<uint32_t, std::array<int, 4>> paramCls;
    std::unordered_map<uint32_t, uint32_t> ptrVt, objVt;
    std::unordered_map<uint32_t, uint32_t> fnPtr;              // global G holds a function pointer that is always F (written only with constants)
    uint32_t vtFor(uint32_t fn, int k) const { auto it = paramVt.find(fn); return it == paramVt.end() || k < 0 || k > 3 ? 0 : it->second[k]; }
    int clsFor(uint32_t fn, int k) const { auto it = paramCls.find(fn); return it == paramCls.end() || k < 0 || k > 3 ? -1 : it->second[k]; }
    bool operator==(const ModuleFacts& o) const { return paramVt == o.paramVt && paramCls == o.paramCls && ptrVt == o.ptrVt && objVt == o.objVt && fnPtr == o.fnPtr; }
    uint32_t hash() const {   // order-independent digest naming the summary file computed under these facts
        uint64_t h = 0x9E3779B97F4A7C15ull;
        auto mix = [&](uint64_t x) { x *= 0xff51afd7ed558ccdull; x ^= x >> 33; return x; };
        for (auto& [k, a] : paramVt) for (int i = 0; i < 4; ++i) h += mix(((uint64_t)k << 32) ^ a[i] ^ (uint64_t)(i + 1) << 60);
        for (auto& [k, a] : paramCls) for (int i = 0; i < 4; ++i) h += mix(((uint64_t)k << 32) ^ (uint32_t)a[i] ^ (uint64_t)(i + 5) << 58);
        for (auto& [k, v] : ptrVt) h += mix(((uint64_t)k << 32) ^ v ^ 0x1111);
        for (auto& [k, v] : objVt) h += mix(((uint64_t)k << 32) ^ v ^ 0x2222);
        for (auto& [k, v] : fnPtr) h += mix(((uint64_t)k << 32) ^ v ^ 0x3333);
        return (uint32_t)(h ^ (h >> 32)) | 1u;
    }
    size_t size() const { return paramVt.size() + paramCls.size() + ptrVt.size() + objVt.size() + fnPtr.size(); }
};

// All observations of one sweep -> facts. `fnStarts`: every function start (address-taken detection).
ModuleFacts BuildFacts(const Image& im, const ClassHier& H, const std::vector<std::pair<uint32_t, VtObs>>& obs, const std::vector<uint32_t>& fnStarts);

// Persistence: <cache>/<sha16>.dcvtf, keyed like the summary file (sha256 + tool build).
bool SaveFacts(const std::string& file, const uint8_t sha[32], const ModuleFacts& f);
bool LoadFacts(const std::string& file, const uint8_t sha[32], ModuleFacts& f);

} // namespace dc
