#pragma once
// sdk/Vtab.h -- vtable stitching, step 1: every table in the data sections whose entries are (mostly) members
// of the SDK is a vtable candidate. The index already knows the pointer tables (Input::vtab: table rva ->
// (slot, function)); a candidate keeps the entries in slot order with gaps (slot numbers are positions).
#include "Verb.h"

namespace sdkverb {

struct VTable {
    uint32_t rva = 0; std::vector<std::pair<uint16_t, uint32_t>> slots;   // (slot, function number)
    size_t members = 0, substantial = 0; std::string cls, how; int clsConf = 0;   // cls: class name once known; how: where it came from
};

// Scan the initialised data of the image for runs of pointers to function starts, split them where code refers to an
// address inside the run (each vtable is loaded by its own constructors), keep the ones mostly made of SDK members.
inline std::vector<VTable> FindVtables(const Ctx& C) {
    const sdk::Input& I = C.L.in; const std::vector<uint8_t>& mem = C.isMem; std::vector<VTable> out; std::set<uint32_t> refd;
    for (size_t f = 0; f < I.n(); ++f) for (uint32_t g : I.glob[f]) refd.insert(g);
    for (auto& sec : C.L.secs) { if ((sec.ch & 0x20000000u) || !sec.rs || (size_t)sec.rp + sec.rs > C.L.img.size()) continue;
        const uint8_t* p = &C.L.img[sec.rp]; size_t nq = sec.rs / 8;
        for (size_t i = 0; i < nq;) {
            auto fnAt = [&](size_t k) -> int { uint64_t v; memcpy(&v, p + k * 8, 8); if (v < I.base || v - I.base > 0xFFFFFFFFull) return -1; return I.fnStart((uint32_t)(v - I.base)); };
            if (fnAt(i) < 0) { ++i; continue; }
            size_t j = i; while (j < nq && fnAt(j) >= 0) ++j;
            size_t s0 = i; for (size_t k = i; k <= j; ++k) { bool cut = k == j || (k > s0 && refd.count(sec.va + (uint32_t)(k * 8)));
                if (!cut) continue; if (k - s0 >= 3) { VTable v; v.rva = sec.va + (uint32_t)(s0 * 8);
                    for (size_t q = s0; q < k; ++q) { int f = fnAt(q); v.slots.push_back({ (uint16_t)(q - s0), (uint32_t)f });
                        if (I.size((size_t)f) > 16 && !sdk::IsHub(I, (size_t)f)) { ++v.substantial; if (mem[(size_t)f]) ++v.members; } }
                    if (v.substantial >= 2 && v.members * 10 >= v.substantial * 6) out.push_back(v); }
                s0 = k; }
            i = j; } }
    return out;
}

} // namespace sdkverb
