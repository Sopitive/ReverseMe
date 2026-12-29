#pragma once
// sdk/RefSig.h -- exact normalised byte signatures of a function (tier T1 of `sdk names --ref`).
// The bytes are hashed with every relocatable field masked: rip-relative displacements, branch / call targets that
// leave the function, absolute addresses inside the image. Level 0 keeps every other immediate and displacement
// (identical code); level 1 masks all immediates and non-rip displacements too (same code up to constants).
#include "../templ/Shape.h"

namespace sdkverb {

struct ByteSigs { uint64_t l0 = 0, l1 = 0; uint32_t ninsn = 0; uint32_t len = 0; };

class SigMaker {
public:
    SigMaker() { if (cs_open(CS_ARCH_X86, CS_MODE_64, &h_) == CS_ERR_OK) { cs_option(h_, CS_OPT_DETAIL, CS_OPT_ON); ok_ = true; } }
    ~SigMaker() { if (ok_) cs_close(&h_); }
    SigMaker(const SigMaker&) = delete; SigMaker& operator=(const SigMaker&) = delete;
    bool ok() const { return ok_; }
    static uint64_t Mix(uint64_t h, uint64_t v) { h ^= v + 0x9E3779B97F4A7C15ull + (h << 6) + (h >> 2); return h * 0x100000001B3ull; }

    ByteSigs Make(const libsig::Image& im, uint32_t begin, uint32_t end) const {
        ByteSigs s; if (!ok_ || end <= begin || !im.In(begin, end - begin)) return s;
        cs_insn* ins = nullptr; size_t n = cs_disasm(h_, im.img.data() + begin, end - begin, im.base + begin, 0, &ins); if (!n) return s;
        uint64_t h0 = 0x1234567ull, h1 = 0x7654321ull; const uint64_t lo = im.base, hi = im.base + im.img.size();
        for (size_t i = 0; i < n; ++i) {
            const cs_insn& in = ins[i]; uint8_t b[16]; memcpy(b, in.bytes, in.size);
            uint8_t m0[16] = {0}, m1[16] = {0}; bool branch = false;
            if (in.detail) { const cs_x86& d = in.detail->x86;
                const bool rel = in.id == X86_INS_CALL || in.id == X86_INS_JMP || (d.op_count == 1 && d.operands[0].type == X86_OP_IMM && in.id >= X86_INS_JAE && in.id <= X86_INS_JS);
                bool rip = false; for (int k = 0; k < d.op_count; ++k) if (d.operands[k].type == X86_OP_MEM && d.operands[k].mem.base == X86_REG_RIP) rip = true;
                if (d.encoding.disp_offset && d.encoding.disp_size) { for (int k = 0; k < d.encoding.disp_size; ++k) { if (rip) m0[d.encoding.disp_offset + k] = m1[d.encoding.disp_offset + k] = 1; else m1[d.encoding.disp_offset + k] = 1; } }
                if (d.encoding.imm_offset && d.encoding.imm_size) {
                    int64_t v = 0; for (int k = 0; k < d.op_count; ++k) if (d.operands[k].type == X86_OP_IMM) v = d.operands[k].imm;
                    bool outside = true; if (rel) { uint64_t t = (uint64_t)v; outside = t < im.base + begin || t >= im.base + end; branch = true; }
                    bool abs = (uint64_t)v >= lo && (uint64_t)v < hi;
                    for (int k = 0; k < d.encoding.imm_size; ++k) { if ((rel && outside) || abs) m0[d.encoding.imm_offset + k] = 1; if (!rel || outside) m1[d.encoding.imm_offset + k] = 1; } } }
            (void)branch;
            for (int k = 0; k < in.size; ++k) { h0 = Mix(h0, m0[k] ? 0x100 : b[k]); h1 = Mix(h1, m1[k] ? 0x100 : b[k]); }
        }
        s.l0 = h0; s.l1 = h1; s.ninsn = (uint32_t)n; s.len = end - begin; cs_free(ins, n); return s;
    }
private:
    csh h_ = 0; bool ok_ = false;
};

} // namespace sdkverb
