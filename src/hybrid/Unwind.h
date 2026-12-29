#pragma once
// hybrid/Unwind.h -- build UNWIND_INFO bytes from clang's .seh_* directives (the prologue the compiler
// really wrote). Port of tools/hybrid/rmh/unwind.py. Throws UnwindError on an un-encodable directive
// (Build turns that into a unit failure, as the python's ValueError does).
#include "Pdata.h"
#include <cstdint>
#include <regex>
#include <stdexcept>
#include <string>
#include <vector>

namespace hybrid {

struct UnwindError : std::runtime_error { using std::runtime_error::runtime_error; };

inline int UnwindRegNo(const std::string& tokIn) {
    std::string tok = tokIn; size_t a = tok.find_first_not_of(" \t"); if (a != std::string::npos) tok = tok.substr(a);
    size_t b = tok.find_last_not_of(" \t"); if (b != std::string::npos) tok = tok.substr(0, b + 1);
    if (!tok.empty() && tok[0] == '%') tok = tok.substr(1);
    auto& regs = UnwindRegs();
    for (int i = 0; i < (int)regs.size(); ++i) if (tok == regs[i]) return i;
    throw UnwindError("unwind: unknown register '" + tok + "'");
}

inline long ParseIntLit(const std::string& s) {   // int(x, 0): 0x.. hex or decimal, like python
    std::string t = s; size_t a = t.find_first_not_of(" \t"); if (a) t = t.substr(a);
    return (long)strtoll(t.c_str(), nullptr, 0);
}

struct UCodeSlot { uint8_t co; uint8_t opbyte; std::vector<uint16_t> extra; };

// ops: (code_offset, kind, args) in program order -> (UNWIND_CODE bytes in reverse order, frame_reg, frame_off).
inline std::vector<uint8_t> EncodeUnwindCodes(const std::vector<std::tuple<uint8_t, std::string, std::vector<std::string>>>& ops,
                                              int& frame_reg, int& frame_off) {
    std::vector<UCodeSlot> slots; frame_reg = 0; frame_off = 0;
    for (auto& [co, kind, a] : ops) {
        if (kind == "pushreg") {
            slots.push_back({co, (uint8_t)(0 | (UnwindRegNo(a.at(0)) << 4)), {}});
        } else if (kind == "stackalloc") {
            long n = ParseIntLit(a.at(0));
            if (n % 8 || n < 8) throw UnwindError("unwind: stack allocation " + std::to_string(n) + " not a multiple of 8");
            if (n <= 128) slots.push_back({co, (uint8_t)(2 | (((n - 8) / 8) << 4)), {}});
            else if (n <= 512 * 1024 - 8) slots.push_back({co, (uint8_t)(1 | (0 << 4)), {(uint16_t)(n / 8)}});
            else slots.push_back({co, (uint8_t)(1 | (1 << 4)), {(uint16_t)(n & 0xFFFF), (uint16_t)(n >> 16)}});
        } else if (kind == "setframe") {
            frame_reg = UnwindRegNo(a.at(0)); frame_off = (int)ParseIntLit(a.at(1));
            if (frame_off % 16 || frame_off > 240) throw UnwindError("unwind: frame offset " + std::to_string(frame_off));
            slots.push_back({co, 3, {}});
        } else if (kind == "savereg") {
            long off = ParseIntLit(a.at(1));
            if (off % 8) throw UnwindError("unwind: savereg offset");
            if (off / 8 < 65536) slots.push_back({co, (uint8_t)(4 | (UnwindRegNo(a.at(0)) << 4)), {(uint16_t)(off / 8)}});
            else slots.push_back({co, (uint8_t)(5 | (UnwindRegNo(a.at(0)) << 4)), {(uint16_t)(off & 0xFFFF), (uint16_t)(off >> 16)}});
        } else if (kind == "savexmm") {
            std::smatch m; std::string x0 = a.at(0);
            if (!std::regex_search(x0, m, std::regex(R"(%xmm(\d+))"))) throw UnwindError("unwind: bad savexmm reg");
            int x = std::stoi(m[1].str()); long off = ParseIntLit(a.at(1));
            if (off % 16) throw UnwindError("unwind: savexmm offset");
            if (off / 16 < 65536) slots.push_back({co, (uint8_t)(8 | (x << 4)), {(uint16_t)(off / 16)}});
            else slots.push_back({co, (uint8_t)(9 | (x << 4)), {(uint16_t)(off & 0xFFFF), (uint16_t)(off >> 16)}});
        } else {
            throw UnwindError("unwind: unsupported directive " + kind);
        }
    }
    std::vector<uint8_t> out;
    for (auto it = slots.rbegin(); it != slots.rend(); ++it) {
        out.push_back(it->co); out.push_back(it->opbyte);
        for (uint16_t e : it->extra) { out.push_back(e & 0xFF); out.push_back(e >> 8); }
    }
    return out;
}

// parse ".seh_<kind> a, b" -> (kind, [args]).
inline bool ParseDirective(const std::string& text, std::string& kind, std::vector<std::string>& args) {
    std::smatch m;
    if (!std::regex_search(text, m, std::regex(R"(\.seh_(\w+)\s*(.*)$)"))) return false;
    kind = m[1].str(); args.clear();
    std::string rest = m[2].str();
    // trim
    size_t a = rest.find_first_not_of(" \t"); if (a == std::string::npos) rest.clear(); else rest = rest.substr(a);
    size_t b = rest.find_last_not_of(" \t"); if (b != std::string::npos) rest = rest.substr(0, b + 1);
    if (!rest.empty()) {
        size_t p = 0;
        while (true) {
            size_t c = rest.find(',', p);
            std::string tok = rest.substr(p, c == std::string::npos ? std::string::npos : c - p);
            size_t ta = tok.find_first_not_of(" \t"); size_t tb = tok.find_last_not_of(" \t");
            args.push_back(ta == std::string::npos ? "" : tok.substr(ta, tb - ta + 1));
            if (c == std::string::npos) break; p = c + 1;
        }
    }
    return true;
}

inline std::vector<uint8_t> UnwindInfo(const std::vector<std::tuple<uint8_t, std::string, std::vector<std::string>>>& ops, int prolog_size) {
    int fr, fo;
    std::vector<uint8_t> codes = EncodeUnwindCodes(ops, fr, fo);
    int n = (int)codes.size() / 2;
    if (n > 255 || prolog_size > 255) throw UnwindError("unwind: prologue too long for UNWIND_INFO");
    std::vector<uint8_t> b = { 1, (uint8_t)prolog_size, (uint8_t)n, (uint8_t)(fr | ((fo / 16) << 4)) };
    b.insert(b.end(), codes.begin(), codes.end());
    if (n % 2) { b.push_back(0); b.push_back(0); }
    return b;
}

// UNWIND_INFO that only chains to the primary entry (the continuation chunks of a split function).
inline std::vector<uint8_t> ChainInfo(uint32_t pbegin, uint32_t pend, uint32_t punwind) {
    std::vector<uint8_t> b = { (uint8_t)(1 | (4 << 3)), 0, 0, 0 };
    auto put = [&](uint32_t v) { b.push_back(v&0xFF); b.push_back((v>>8)&0xFF); b.push_back((v>>16)&0xFF); b.push_back((v>>24)&0xFF); };
    put(pbegin); put(pend); put(punwind);
    return b;
}

inline std::vector<uint8_t> EmptyInfo() { return { 1, 0, 0, 0 }; }

}  // namespace hybrid
