#pragma once
// hybrid/Caves.h -- free executable byte ranges (int3/nop padding) a continuation or hook body may take.
// Port of tools/hybrid/rmh/caves.py. Single-shot takeover uses IsPadding (via Image::extent); Pool /
// GapCaves are here for completeness / the project path.
#include "Pe.h"
#include <algorithm>
#include <cstdint>
#include <vector>

namespace hybrid {

// True if the bytes are only int3 / nop padding (multi-byte nops included).
inline bool IsPadding(const std::vector<uint8_t>& b) {
    if (b.empty()) return true;
    bool allCC = true; for (uint8_t c : b) if (c != 0xCC) { allCC = false; break; }
    if (allCC) return true;
    static const std::vector<std::vector<uint8_t>> NOPS = {
        {0x90}, {0x66,0x90}, {0x0f,0x1f,0x00}, {0x0f,0x1f,0x40,0x00}, {0x0f,0x1f,0x44,0x00,0x00},
        {0x66,0x0f,0x1f,0x44,0x00,0x00}, {0x0f,0x1f,0x80,0x00,0x00,0x00,0x00},
        {0x0f,0x1f,0x84,0x00,0x00,0x00,0x00,0x00}, {0x66,0x0f,0x1f,0x84,0x00,0x00,0x00,0x00,0x00} };
    size_t i = 0, n = b.size();
    while (i < n) {
        if (b[i] == 0xCC) { ++i; continue; }
        bool matched = false;
        for (auto it = NOPS.rbegin(); it != NOPS.rend(); ++it) {   // longest first
            const auto& nop = *it;
            if (i + nop.size() <= n && std::equal(nop.begin(), nop.end(), b.begin() + i)) { i += nop.size(); matched = true; break; }
        }
        if (!matched) return false;
    }
    return true;
}

// Pure padding between functions of .text (end of one function to the start of the next).
inline std::vector<std::pair<uint32_t, uint32_t>> GapCaves(const PE& pe, std::vector<std::pair<uint32_t, uint32_t>> funcs,
                                                           const Sec& text, uint32_t minCave) {
    std::vector<std::pair<uint32_t, uint32_t>> out;
    std::sort(funcs.begin(), funcs.end());
    for (size_t k = 0; k + 1 < funcs.size(); ++k) {
        uint32_t a = funcs[k].first + funcs[k].second, b = funcs[k + 1].first;
        if (b - a >= minCave && text.rva <= a && b <= text.rva + text.rawsize) {
            if (IsPadding(pe.read(a, b - a))) out.push_back({a, b});
        }
    }
    return out;
}

}  // namespace hybrid
