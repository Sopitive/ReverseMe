#pragma once
// hybrid/Pdata.h -- the x64 exception directory (RUNTIME_FUNCTION table) and UNWIND_INFO decoding.
// Port of tools/hybrid/rmh/pdata.py.
#include "Pe.h"
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

namespace hybrid {

inline constexpr int EXC_DIR = 3;
inline constexpr uint8_t UNW_EHANDLER = 1, UNW_UHANDLER = 2, UNW_CHAIN = 4;

inline const std::array<const char*, 16>& UnwindRegs() {
    static const std::array<const char*, 16> r = { "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                                                   "r8","r9","r10","r11","r12","r13","r14","r15" };
    return r;
}

// RUNTIME_FUNCTION rows (begin, end, unwind) from the exception directory.
inline std::vector<std::tuple<uint32_t, uint32_t, uint32_t>> ReadTable(const PE& pe) {
    auto [rva, size] = pe.dd(EXC_DIR);
    std::vector<std::tuple<uint32_t, uint32_t, uint32_t>> out;
    if (!rva) return out;
    uint32_t n = size - size % 12;
    std::vector<uint8_t> raw = pe.read(rva, n);
    auto r32 = [&](size_t o) { return (uint32_t)raw[o] | (uint32_t)raw[o+1]<<8 | (uint32_t)raw[o+2]<<16 | (uint32_t)raw[o+3]<<24; };
    for (uint32_t i = 0; i + 12 <= raw.size(); i += 12) out.emplace_back(r32(i), r32(i + 4), r32(i + 8));
    return out;
}

inline std::vector<uint8_t> TableBytes(const std::vector<std::tuple<uint32_t, uint32_t, uint32_t>>& entries) {
    std::vector<uint8_t> out; out.reserve(entries.size() * 12);
    auto put = [&](uint32_t v) { out.push_back(v & 0xFF); out.push_back((v>>8)&0xFF); out.push_back((v>>16)&0xFF); out.push_back((v>>24)&0xFF); };
    for (auto& [b, e, u] : entries) { put(b); put(e); put(u); }
    return out;
}

struct UnwindCode { uint8_t co, op, info; uint32_t arg; int slots; };

struct Unwind {
    uint32_t rva = 0;
    uint8_t version = 0, flags = 0, prolog = 0, ncodes = 0, frame_reg = 0;
    uint32_t frame_off = 0;
    std::vector<UnwindCode> codes;
    bool hasChain = false, hasHandler = false;
    std::tuple<uint32_t, uint32_t, uint32_t> chain{};
    uint32_t handler = 0;
    uint32_t size = 0;

    // decode the UNWIND_INFO at rva (throws PeError on an out-of-bounds read, like the python's ValueError).
    Unwind(const PE& pe, uint32_t rva_) : rva(rva_) {
        auto h = pe.read(rva, 4);
        version = h[0] & 7; flags = h[0] >> 3; prolog = h[1]; ncodes = h[2];
        frame_reg = h[3] & 15; frame_off = (uint32_t)(h[3] >> 4) * 16;
        std::vector<uint8_t> raw = ncodes ? pe.read(rva + 4, 2 * ncodes) : std::vector<uint8_t>();
        auto u16 = [&](size_t o) { return (uint32_t)raw[o] | (uint32_t)raw[o + 1] << 8; };
        auto u32r = [&](size_t o) { return u16(o) | (u16(o + 2) << 16); };
        int i = 0;
        while (i < ncodes) {
            uint8_t co = raw[2 * i], oi = raw[2 * i + 1];
            uint8_t op = oi & 15, info = oi >> 4;
            int slots = 1;
            switch (op) { case 1: slots = info == 0 ? 2 : 3; break; case 4: slots = 2; break;
                          case 5: slots = 3; break; case 8: slots = 2; break; case 9: slots = 3; break; default: slots = 1; }
            uint32_t arg = 0;
            if (slots == 2) arg = u16(2 * (i + 1));
            else if (slots == 3) arg = u32r(2 * (i + 1));
            codes.push_back({co, op, info, arg, slots});
            i += slots;
        }
        uint32_t tail = rva + 4 + 2 * (((uint32_t)ncodes + 1) & ~1u);
        if (flags & UNW_CHAIN) {
            auto c = pe.read(tail, 12);
            auto r32 = [&](size_t o) { return (uint32_t)c[o] | (uint32_t)c[o+1]<<8 | (uint32_t)c[o+2]<<16 | (uint32_t)c[o+3]<<24; };
            chain = { r32(0), r32(4), r32(8) }; hasChain = true;
        } else if (flags & (UNW_EHANDLER | UNW_UHANDLER)) {
            handler = pe.u32(tail); hasHandler = true;
        }
        size = tail + (hasChain ? 12 : hasHandler ? 4 : 0) - rva;
    }

    // Bytes the prologue puts below the return address (pushes + allocation); nullopt if undecidable (machframe).
    std::optional<long> frame_bytes() const {
        long n = 0;
        for (auto& c : codes) {
            if (c.op == 0) n += 8;
            else if (c.op == 1) n += (c.info == 0) ? (long)c.arg * 8 : (long)c.arg;
            else if (c.op == 2) n += (long)c.info * 8 + 8;
            else if (c.op == 10) return std::nullopt;
        }
        return n;
    }
};

// ("ok"|"chained"|"needs-eh"|"machframe", Unwind) for the function whose primary entry has this UNWIND_INFO.
inline std::string ClassifyUnwind(const PE& pe, uint32_t rva, Unwind& out) {
    out = Unwind(pe, rva);
    if (out.flags & UNW_CHAIN) return "chained";
    if (out.flags & (UNW_EHANDLER | UNW_UHANDLER)) return "needs-eh";
    for (auto& c : out.codes) if (c.op == 10) return "machframe";
    return "ok";
}

}  // namespace hybrid
