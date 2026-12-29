#pragma once
// ---------------------------------------------------------------------------
// templ/Shape.h -- a function's machine code with the template-dependent parts abstracted.
//
// Instantiations of one template are the same code up to constants (element size, array
// length, offsets), registers and callees. Shape(fn) is the instruction stream as
//   mnemonic + operand kinds, registers renamed by first use (rsp/rbp stay),
//   immediates / displacements / index scales removed (they go to `consts`, in order),
//   direct calls and tail jumps removed (they go to `callees`), rip-relative targets
//   removed (`globals`), internal branches replaced by the target instruction's ordinal,
// hashed.  Two functions with the same hash differ only in `consts`, `callees` and `globals`.
//
// The mapping of the image and the function ranges is libsig's (LibSig.h: Image, Fn): the
// same views `sigs match` uses.  Relocated 8-byte fields do not occur in code, so no mask is
// needed here; the abstraction is by operand, not by byte.
// ---------------------------------------------------------------------------
#include "../LibSig.h"
#include <capstone/capstone.h>
#include <cstring>

namespace rmtempl {

struct Fx {
    uint32_t rva = 0, end = 0;
    uint64_t shape = 0;
    uint32_t ninsn = 0;
    std::vector<int64_t> consts;
    std::vector<uint32_t> callees, globals;
    bool ok = false;
};

namespace shape_detail {
inline uint64_t H(uint64_t h, uint64_t v) { h ^= v + 0x9E3779B97F4A7C15ull + (h << 6) + (h >> 2); return h * 0x100000001B3ull; }

// register family: al/ax/eax/rax -> one id; r8b/r8w/r8d/r8 -> one id; xmmN/ymmN -> N
inline int Family(const char* nm) {
    if (!nm) return 0;
    std::string n(nm);
    auto in = [&](std::initializer_list<const char*> l) { for (auto s : l) if (n == s) return true; return false; };
    if (in({ "al", "ah", "ax", "eax", "rax" })) return 1;
    if (in({ "bl", "bh", "bx", "ebx", "rbx" })) return 2;
    if (in({ "cl", "ch", "cx", "ecx", "rcx" })) return 3;
    if (in({ "dl", "dh", "dx", "edx", "rdx" })) return 4;
    if (in({ "sil", "si", "esi", "rsi" })) return 5;
    if (in({ "dil", "di", "edi", "rdi" })) return 6;
    if (in({ "bpl", "bp", "ebp", "rbp" })) return 7;
    if (in({ "spl", "sp", "esp", "rsp" })) return 8;
    if (n.size() >= 2 && n[0] == 'r' && isdigit((unsigned char)n[1])) { int v = atoi(n.c_str() + 1); return 16 + v; }
    if (n.compare(0, 3, "xmm") == 0 || n.compare(0, 3, "ymm") == 0) return 64 + atoi(n.c_str() + 3);
    if (n == "rip") return 100;
    return 200 + (int)std::hash<std::string>()(n) % 50;
}
}

class Shaper {
public:
    Shaper() { if (cs_open(CS_ARCH_X86, CS_MODE_64, &h_) == CS_ERR_OK) { cs_option(h_, CS_OPT_DETAIL, CS_OPT_ON); ok_ = true; } }
    ~Shaper() { if (ok_) cs_close(&h_); }
    Shaper(const Shaper&) = delete; Shaper& operator=(const Shaper&) = delete;
    bool ok() const { return ok_; }

    Fx Extract(const libsig::Image& im, uint32_t begin, uint32_t end) const {
        Fx f; f.rva = begin; f.end = end;
        if (!ok_ || end <= begin || !im.In(begin, end - begin)) return f;
        cs_insn* ins = nullptr;
        size_t n = cs_disasm(h_, im.img.data() + begin, end - begin, im.base + begin, 0, &ins);
        if (!n) return f;
        std::unordered_map<uint64_t, uint32_t> ord;           // address -> instruction ordinal
        for (size_t i = 0; i < n; ++i) ord[ins[i].address] = (uint32_t)i;
        std::unordered_map<int, int> rn;                       // register family -> first-use index
        auto reg = [&](unsigned r, uint64_t& h) {
            if (!r) { h = shape_detail::H(h, 0xFFFF); return; }
            int fam = shape_detail::Family(cs_reg_name(h_, r));
            if (fam == 8 || fam == 7 || fam == 100) { h = shape_detail::H(h, 5000 + (uint64_t)fam); return; }   // rsp / rbp / rip stay literal
            auto it = rn.find(fam); int k;
            if (it == rn.end()) { k = (int)rn.size(); rn[fam] = k; } else k = it->second;
            h = shape_detail::H(h, 7000 + (uint64_t)k);
        };
        uint64_t h = 0x84222325CBF29CE4ull;
        for (size_t i = 0; i < n; ++i) {
            const cs_insn& in = ins[i];
            h = shape_detail::H(h, in.id);
            if (!in.detail) continue;
            const cs_x86& d = in.detail->x86;
            const bool call = in.id == X86_INS_CALL, jmp = in.id == X86_INS_JMP;
            bool jcc = false;
            switch (in.id) { case X86_INS_JAE: case X86_INS_JA: case X86_INS_JBE: case X86_INS_JB: case X86_INS_JE: case X86_INS_JGE: case X86_INS_JG:
                case X86_INS_JLE: case X86_INS_JL: case X86_INS_JNE: case X86_INS_JNO: case X86_INS_JNP: case X86_INS_JNS: case X86_INS_JO:
                case X86_INS_JP: case X86_INS_JS: case X86_INS_JECXZ: case X86_INS_JRCXZ: case X86_INS_LOOP: jcc = true; break; default: break; }
            h = shape_detail::H(h, d.op_count);
            for (int k = 0; k < d.op_count; ++k) {
                const cs_x86_op& o = d.operands[k];
                h = shape_detail::H(h, 11 + (uint64_t)o.type);
                if (o.type == X86_OP_REG) { reg(o.reg, h); h = shape_detail::H(h, o.size); }
                else if (o.type == X86_OP_IMM) {
                    uint64_t t = (uint64_t)o.imm;
                    if (call || jmp || jcc) {
                        auto it = ord.find(t);
                        if (it != ord.end() && !call) h = shape_detail::H(h, 900000 + it->second);          // internal branch: the ordinal
                        else if (t >= im.base && t - im.base < 0xFFFFFFFFull) {
                            f.callees.push_back((uint32_t)(t - im.base)); h = shape_detail::H(h, call ? 31 : 32);   // call / tail jump
                        } else h = shape_detail::H(h, 33);
                    } else { f.consts.push_back(o.imm); h = shape_detail::H(h, o.size); }
                } else if (o.type == X86_OP_MEM) {
                    const cs_x86_op& m = o;
                    h = shape_detail::H(h, m.mem.segment ? 100 + m.mem.segment : 0);
                    if (m.mem.base == X86_REG_RIP) {
                        uint64_t tgt = in.address + in.size + (int64_t)m.mem.disp;
                        if (tgt >= im.base && tgt - im.base < 0xFFFFFFFFull) f.globals.push_back((uint32_t)(tgt - im.base));
                        h = shape_detail::H(h, 77);
                    } else {
                        reg(m.mem.base, h); reg(m.mem.index, h);
                        if (m.mem.index) f.consts.push_back(m.mem.scale);                // scale: 4 vs 8 is an element-size effect
                        f.consts.push_back(m.mem.disp);
                    }
                    h = shape_detail::H(h, o.size);
                }
            }
        }
        f.ninsn = (uint32_t)n; f.shape = h; f.ok = true;
        cs_free(ins, n);
        return f;
    }
private:
    csh h_ = 0; bool ok_ = false;
};

} // namespace rmtempl
