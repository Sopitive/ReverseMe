#pragma once
// strdec/Program.h -- the program as `strings --hidden` sees it: a mapped image, its functions and a compact decode of one
// function. x64 PE only. Everything read from the file is bounds-checked (pefile::Pe).
#include "PeFile.h"
#include <capstone/capstone.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

namespace strdec {

struct Range { uint32_t b, e; };
struct Func { uint32_t rva = 0; std::vector<Range> parts; uint32_t size = 0; };

struct Ins {
    uint32_t id = 0, rva = 0, target = 0;      // target: branch / call destination, 0 = none or not direct
    uint8_t size = 0, n = 0; bool rep = false, vex = false, lock = false;
    uint16_t gprW = 0; uint32_t xmmW = 0;      // registers it writes, in capstone's own opinion
    cs_x86_op op[4];
    uint32_t end() const { return rva + size; }
};

// GPR: number (rax rcx rdx rbx rsp rbp rsi rdi r8-r15), width in bytes, high = ah/ch/dh/bh
struct Reg { int no = -1; int w = 0; bool high = false; };
inline const std::vector<Reg>& RegTable() {
    static const std::vector<Reg> T = [] {
        std::vector<Reg> t(X86_REG_ENDING);
        static const int q[16] = { X86_REG_RAX, X86_REG_RCX, X86_REG_RDX, X86_REG_RBX, X86_REG_RSP, X86_REG_RBP, X86_REG_RSI, X86_REG_RDI, X86_REG_R8, X86_REG_R9, X86_REG_R10, X86_REG_R11, X86_REG_R12, X86_REG_R13, X86_REG_R14, X86_REG_R15 };
        static const int d[16] = { X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX, X86_REG_ESP, X86_REG_EBP, X86_REG_ESI, X86_REG_EDI, X86_REG_R8D, X86_REG_R9D, X86_REG_R10D, X86_REG_R11D, X86_REG_R12D, X86_REG_R13D, X86_REG_R14D, X86_REG_R15D };
        static const int w[16] = { X86_REG_AX, X86_REG_CX, X86_REG_DX, X86_REG_BX, X86_REG_SP, X86_REG_BP, X86_REG_SI, X86_REG_DI, X86_REG_R8W, X86_REG_R9W, X86_REG_R10W, X86_REG_R11W, X86_REG_R12W, X86_REG_R13W, X86_REG_R14W, X86_REG_R15W };
        static const int b[16] = { X86_REG_AL, X86_REG_CL, X86_REG_DL, X86_REG_BL, X86_REG_SPL, X86_REG_BPL, X86_REG_SIL, X86_REG_DIL, X86_REG_R8B, X86_REG_R9B, X86_REG_R10B, X86_REG_R11B, X86_REG_R12B, X86_REG_R13B, X86_REG_R14B, X86_REG_R15B };
        static const int h[4] = { X86_REG_AH, X86_REG_CH, X86_REG_DH, X86_REG_BH };
        for (int i = 0; i < 16; ++i) { t[q[i]] = { i, 8, false }; t[d[i]] = { i, 4, false }; t[w[i]] = { i, 2, false }; t[b[i]] = { i, 1, false }; }
        for (int i = 0; i < 4; ++i) t[h[i]] = { i, 1, true };
        return t;
    }();
    return T;
}
inline Reg RegOf(unsigned r) { auto& t = RegTable(); return r < t.size() ? t[r] : Reg{}; }
inline int VecOf(unsigned r) {
    if (r >= X86_REG_XMM0 && r <= X86_REG_XMM31) return (int)r - X86_REG_XMM0;
    if (r >= X86_REG_YMM0 && r <= X86_REG_YMM31) return (int)r - X86_REG_YMM0;
    return -1;
}
inline bool IsJcc(unsigned id) {
    switch (id) { case X86_INS_JA: case X86_INS_JAE: case X86_INS_JB: case X86_INS_JBE: case X86_INS_JE: case X86_INS_JNE: case X86_INS_JG: case X86_INS_JGE: case X86_INS_JL: case X86_INS_JLE:
        case X86_INS_JO: case X86_INS_JNO: case X86_INS_JP: case X86_INS_JNP: case X86_INS_JS: case X86_INS_JNS: case X86_INS_JRCXZ: case X86_INS_JECXZ: case X86_INS_LOOP: case X86_INS_LOOPE: case X86_INS_LOOPNE: return true;
        default: return false; }
}
inline bool EndsFlow(unsigned id) { return id == X86_INS_JMP || id == X86_INS_RET || id == X86_INS_INT3 || id == X86_INS_UD2 || id == X86_INS_HLT; }

// One capstone handle per thread.
struct Dec {
    csh h = 0; cs_insn* in = nullptr;
    Dec() { if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) == CS_ERR_OK) { cs_option(h, CS_OPT_DETAIL, CS_OPT_ON); in = cs_malloc(h); } }
    ~Dec() { if (in) cs_free(in, 1); if (h) cs_close(&h); }
    Dec(const Dec&) = delete; Dec& operator=(const Dec&) = delete;
};

class Program {
public:
    uint64_t base = 0;
    std::vector<uint8_t> img;                                  // mapped at RVA
    std::vector<pefile::Sec> secs;
    std::vector<uint8_t> file;
    std::vector<Func> fns;                                     // sorted by rva
    std::unordered_map<uint32_t, std::string> imports;         // IAT slot rva -> name
    std::string err;

    static constexpr uint64_t kMaxImage = 1ull << 30;

    bool load(const std::string& path) {
        pefile::Pe pe; if (!pefile::Load(path, pe, err)) return false;
        if (!pe.pe32plus || pe.machine != 0x8664) { err = "hidden strings are only searched in x64 Windows programs (this file is not one)"; return false; }
        base = pe.imageBase; secs = pe.secs;
        uint64_t top = 0x1000;
        for (auto& s : secs) top = std::max<uint64_t>(top, (uint64_t)s.va + std::max(s.vsize, s.rawsize));
        if (top > kMaxImage || (top > (256u << 20) && top / 64 > pe.d.size())) { err = "the section table asks for far more memory than the file can fill: damaged file, or not supported"; return false; }
        if ((base & 0xFFFF) || !base || base > 0x7FFF00000000ull || (base > 0x500000000000ull && base < 0x7F0000000000ull))   // the last range: Emu.h's own memory
            { err = "the image base is not a valid address"; return false; }
        img.assign((size_t)((top + 0xFFFF) & ~0xFFFFull), 0);
        memcpy(img.data(), pe.d.data(), std::min<size_t>(pe.d.size(), secs.empty() ? 0x1000 : std::min<size_t>(secs[0].va, img.size())));
        for (auto& s : secs) {
            if (s.raw >= pe.d.size()) continue;
            size_t n = std::min<size_t>(s.vsize ? std::min(s.rawsize, s.vsize) : s.rawsize, pe.d.size() - s.raw);
            memcpy(&img[s.va], &pe.d[s.raw], n);               // s.va + n <= top by construction
        }
        readImports(pe); readPdata(pe);
        entry_ = pe.u32(pe.nt + 24 + 16); readExports(pe);
        file = std::move(pe.d); return true;
    }
    bool has(uint64_t rva, uint64_t n) const { return rva <= img.size() && n <= img.size() - rva; }
    uint32_t u32(uint64_t r) const { uint32_t v = 0; if (has(r, 4)) memcpy(&v, &img[r], 4); return v; }
    uint64_t u64(uint64_t r) const { uint64_t v = 0; if (has(r, 8)) memcpy(&v, &img[r], 8); return v; }
    const pefile::Sec* sec(uint64_t rva) const { for (auto& s : secs) if (rva >= s.va && rva - s.va < std::max(s.vsize, s.rawsize)) return &s; return nullptr; }
    bool exec(uint64_t rva) const { auto s = sec(rva); return s && (s->ch & 0x20000000u); }
    bool inImage(uint64_t va) const { return va >= base && va - base < img.size(); }
    int indexOf(uint32_t rva) const {
        auto it = std::lower_bound(fns.begin(), fns.end(), rva, [](const Func& f, uint32_t r) { return f.rva < r; });
        return it != fns.end() && it->rva == rva ? (int)(it - fns.begin()) : -1;
    }

    // Decode [b, e) into `out`, stopping at `cap` instructions. Undecodable bytes are stepped over.
    void decode(Dec& d, uint32_t b, uint32_t e, std::vector<Ins>& out, size_t cap) const {
        if (!d.in || b >= e || !has(b, 1)) return;
        e = (uint32_t)std::min<uint64_t>(e, img.size());
        const uint8_t* p = &img[b]; size_t n = e - b; uint64_t a = b;
        while (n && out.size() < cap) {
            if (!cs_disasm_iter(d.h, &p, &n, &a, d.in)) { if (!n) break; ++p; --n; ++a; continue; }
            out.emplace_back(); fill(*d.in, out.back());
        }
    }
    bool decode(Dec& d, const Func& f, std::vector<Ins>& out, size_t cap) const {
        out.clear(); for (auto& r : f.parts) decode(d, r.b, r.e, out, cap);
        return out.size() < cap;
    }

    // Functions without unwind data (leaf functions: where a small decoder lives): the targets of direct calls, the entry
    // point and the exports, each followed to the end of its straight code.
    size_t addLeaves(Dec& d, const std::vector<uint32_t>& targets) {
        std::vector<uint32_t> t = targets; if (!seeded_) { seeded_ = true; t.push_back(entry_); t.insert(t.end(), exports_.begin(), exports_.end()); }
        std::sort(t.begin(), t.end()); t.erase(std::unique(t.begin(), t.end()), t.end());
        std::vector<Range> known; for (auto& f : fns) for (auto& r : f.parts) known.push_back(r);
        std::sort(known.begin(), known.end(), [](const Range& a, const Range& b) { return a.b < b.b; });
        std::vector<Func> add; std::vector<Ins> ins;
        for (size_t i = 0; i < t.size(); ++i) {
            uint32_t r = t[i]; if (!r || !exec(r)) continue;
            auto it = std::upper_bound(known.begin(), known.end(), r, [](uint32_t v, const Range& k) { return v < k.b; });
            if (it != known.begin() && r < (it - 1)->e) continue;
            uint64_t lim = std::min<uint64_t>(img.size(), (uint64_t)r + 0x4000);
            if (it != known.end()) lim = std::min<uint64_t>(lim, it->b);
            if (i + 1 < t.size()) lim = std::min<uint64_t>(lim, t[i + 1]);
            // chunks of 256 instructions: most leaves end in the first
            uint32_t at = r, far = 0, end = 0;
            while (at < lim && !end) {
                ins.clear(); decode(d, at, (uint32_t)lim, ins, 256); if (ins.empty()) break;
                for (auto& x : ins) {
                    if (IsJcc(x.id) || x.id == X86_INS_JMP) if (x.target > far && x.target < lim) far = x.target;
                    if (EndsFlow(x.id) && x.end() > far) { end = x.end(); break; }
                }
                at = ins.back().end();
            }
            if (!end) end = std::min<uint32_t>(at, (uint32_t)lim);
            if (end > r) { Func f; f.rva = r; f.parts.push_back({ r, end }); f.size = end - r; add.push_back(f); }
        }
        fns.insert(fns.end(), add.begin(), add.end());
        std::sort(fns.begin(), fns.end(), [](const Func& a, const Func& b) { return a.rva < b.rva; });
        return add.size();
    }

private:
    uint32_t entry_ = 0; std::vector<uint32_t> exports_; bool seeded_ = false;

    static void fill(const cs_insn& c, Ins& o) {
        o.id = c.id; o.rva = (uint32_t)c.address; o.size = (uint8_t)c.size;
        const cs_x86& x = c.detail->x86; o.n = (uint8_t)std::min<int>(x.op_count, 4);
        for (int i = 0; i < o.n; ++i) o.op[i] = x.operands[i];
        o.rep = x.prefix[0] == X86_PREFIX_REP || x.prefix[0] == X86_PREFIX_REPNE; o.lock = x.prefix[0] == X86_PREFIX_LOCK;
        o.vex = c.mnemonic[0] == 'v' && c.id != X86_INS_VERR && c.id != X86_INS_VERW;
        auto wrote = [&](unsigned r) { Reg g = RegOf(r); if (g.no >= 0) o.gprW |= (uint16_t)(1u << g.no); int v = VecOf(r); if (v >= 0) o.xmmW |= 1u << v; };
        for (int i = 0; i < c.detail->regs_write_count; ++i) wrote(c.detail->regs_write[i]);
        for (int i = 0; i < o.n; ++i) if (x.operands[i].type == X86_OP_REG && ((x.operands[i].access & CS_AC_WRITE) || (i == 0 && !x.operands[i].access))) wrote(x.operands[i].reg);
        if ((c.id == X86_INS_CALL || c.id == X86_INS_JMP || IsJcc(c.id)) && o.n == 1 && x.operands[0].type == X86_OP_IMM) {
            uint64_t t = (uint64_t)x.operands[0].imm; if (t < kMaxImage) o.target = (uint32_t)t;
        }
    }
    std::string cstr(uint64_t r) const { std::string s; while (has(r, 1) && img[r] && s.size() < 256) s += (char)img[r++]; return s; }
    void thunks(uint32_t names, uint32_t slots) {
        for (uint32_t k = 0; k < 65536 && imports.size() < 200000; ++k) {
            uint64_t e = u64((uint64_t)names + k * 8ull); if (!e) break;
            uint64_t slot = (uint64_t)slots + k * 8ull; if (!has(slot, 8)) break;
            imports[(uint32_t)slot] = e >> 63 ? "#" + std::to_string(e & 0xFFFF) : cstr((e & 0x7FFFFFFF) + 2);
        }
    }
    void readImports(const pefile::Pe& pe) {
        uint64_t d = pe.dir[1][0];
        if (d) for (int i = 0; i < 4096 && has(d, 20); ++i, d += 20) { uint32_t ilt = u32(d), iat = u32(d + 16); if (!iat) break; thunks(ilt ? ilt : iat, iat); }
        d = pe.dir[13][0];
        if (d) for (int i = 0; i < 4096 && has(d, 32); ++i, d += 32) { uint32_t iat = u32(d + 12), names = u32(d + 16); if (!iat || !names) break; if (u32(d) & 1) thunks(names, iat); }
    }
    void readExports(const pefile::Pe& pe) {
        uint32_t d = pe.dir[0][0]; if (!d || !has(d, 40)) return;
        uint32_t n = std::min<uint32_t>(u32(d + 20), 1u << 20), t = u32(d + 28);
        for (uint32_t i = 0; i < n && has((uint64_t)t + i * 4ull, 4); ++i) { uint32_t r = u32((uint64_t)t + i * 4ull); if (r && exec(r)) exports_.push_back(r); }
    }
    void readPdata(const pefile::Pe& pe) {
        uint32_t d = pe.dir[3][0]; std::map<uint32_t, std::vector<Range>> by;
        if (d) for (uint64_t o = 0; o + 12 <= pe.dir[3][1] && has(d + o, 12); o += 12) {
            uint32_t b = u32(d + o), e = u32(d + o + 4), uw = u32(d + o + 8);
            if (!b || e <= b || !has(b, e - b) || !exec(b)) continue;
            uint32_t root = b;
            for (int k = 0; k < 32 && has(uw, 4) && (img[uw] >> 3 & 4); ++k) {   // chained unwind data: a piece of an earlier function
                uint64_t c = (uint64_t)uw + 4 + ((img[uw + 2] + 1) & ~1) * 2ull; if (!has(c, 12) || !u32(c)) break;
                root = u32(c); uw = u32(c + 8);
            }
            by[root].push_back({ b, e });
        }
        for (auto& [r, v] : by) {
            std::sort(v.begin(), v.end(), [](const Range& a, const Range& b) { return a.b < b.b; });
            Func f; f.rva = r; uint32_t last = 0;
            for (auto x : v) { x.b = std::max(x.b, last); if (x.e > x.b) { f.parts.push_back(x); f.size += x.e - x.b; last = x.e; } }   // damaged tables overlap
            if (!f.parts.empty()) fns.push_back(f);
        }
    }
};

} // namespace strdec
