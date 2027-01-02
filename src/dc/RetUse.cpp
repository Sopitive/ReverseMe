//
// dc/RetUse.cpp — module-wide "is the result read" analysis (RetUse.h).
//
#include "mem/Mem.h"
#include "RetUse.h"
#include "Image.h"
#include "Lift.h"
#include "Passes.h"
#include "Prof.h"
#include "capstone/capstone.h"
#include <memory>
#include <memory_resource>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace dc {
namespace {

enum : uint8_t { U_INT = 1, U_FLT = 2, U_W8 = 4, U_R = 8 };   // U_W8: some read takes all 64 bits of rax; U_R: some caller really reads rax
constexpr int kFlow = 4;                               // flow() results: bits kFlow.. say the result flows on to the caller's own return
enum class IK : uint8_t { Other, Call, CallInd, Jmp, JmpInd, Jcc, Ret, Stop, Bad };

// What the analysis needs of one instruction.
struct DI {
    IK k = IK::Bad;
    uint8_t size = 0;
    uint32_t target = 0;        // Call / Jmp / Jcc: the rva (0xFFFFFFFF outside the image)
    uint32_t ref = 0xFFFFFFFFu; // a rip-relative or immediate reference to an image address
    uint32_t slot = 0xFFFFFFFFu; // `call/jmp [rip+X]`: X
    bool rdInt = false, wrInt = false, rdFlt = false, wrFlt = false;   // rax / xmm0: read, fully written
    bool wrIntPart = false;
    bool wrIntLow = false;      // al / ax written (not ah): a narrow result built over whatever rax held
    int8_t leaSlot = -1;        // `lea rcx/rdx/r8/r9, [rip+X]` or `[rsp+X]`: an address goes into that argument register
    bool flags = false;         // ... and computes flags, which may be all it is there for (`or dl, al; je`)
    bool setRdx = false;        // an instruction whose purpose is to put something in rdx (not a multiplication's upper half, not a pop)
    uint8_t argWr = 0;          // bit k: argument register k (rcx rdx r8 r9) is written
    uint8_t argRd = 0;          // bit k: argument register k is read (a zero idiom reads nothing)
    uint8_t argWrW[4] = {0,0,0,0};   // the width argument register k is written with (1 dl, 2 dx, 4 edx, 8 rdx); 0 = not written
    uint16_t xmmWrites = 0;
    int8_t xmmDst = -1, xmmCopySrc = -1;
    uint8_t xmmScalarWidth = 0;
    uint8_t rdX = 0, wrX = 0;   // bit k-1: xmm k (k = 1..3) read / fully written -- an HVA result's rows (HvaRowsRead)
    bool epi = false;           // fits a bare epilogue: add / lea rsp, pop or `mov` restore of a non-volatile (xmm6+), nop
    int8_t narrowMovSrc = -1;   // `mov r8b, dl` / `mov bx, dx`: a 1/2-byte register copy out of argument register k ...
    uint8_t narrowMovW = 0;     // ... of this width (MSVC copies a char parameter that way; an int one with `mov ebx, edx`)
    int8_t extSrc = -1;         // `movzx ebp, r8w` / `movsx eax, dl`: argument register k's low 1/2 bytes widened ...
    uint8_t extW = 0;           // ... from this width (MSVC widens a char / short PARAMETER in the callee; an int one needs nothing)
    int8_t extDst = -1;         // `movzx r8d, byte ptr [r15+2]` / `movsx edx, cx`: argument register k made by widening ...
    uint8_t extDstW = 0;        // ... a value of this width (1 / 2)
    bool rdInt8 = false;        // rax itself (all 64 bits) is read; eax / ax / al are not
    int8_t stkArg = -1;         // a store to an outgoing STACK argument slot (`mov byte ptr [rsp+0x28], 1`): its slot (4..15) ...
    uint8_t stkArgW = 0;        // ... and width     // al / ax / ah written (`sete al`): a result, but the rest of rax stays what it was
};

bool IsRax(unsigned r) { return r == X86_REG_RAX || r == X86_REG_EAX || r == X86_REG_AX || r == X86_REG_AL || r == X86_REG_AH; }
bool IsXmm0(unsigned r) { return r == X86_REG_XMM0 || r == X86_REG_YMM0 || r == X86_REG_ZMM0; }
int XmmIdx(unsigned r) {   // 0..15 for xmm/ymm/zmm k, -1 otherwise
    if (r >= X86_REG_XMM0 && r <= X86_REG_XMM15) return (int)(r - X86_REG_XMM0);
    if (r >= X86_REG_YMM0 && r <= X86_REG_YMM15) return (int)(r - X86_REG_YMM0);
    if (r >= X86_REG_ZMM0 && r <= X86_REG_ZMM15) return (int)(r - X86_REG_ZMM0);
    return -1;
}

// Instructions that replace all of xmm0's low 128 bits (no merge with the old value).
bool FullXmmWrite(const cs_insn& in) {
    const cs_x86& x = in.detail->x86;
    switch (in.id) {
    case X86_INS_MOVAPS: case X86_INS_MOVUPS: case X86_INS_MOVAPD: case X86_INS_MOVUPD: case X86_INS_MOVDQA:
    case X86_INS_MOVDQU: case X86_INS_LDDQU: case X86_INS_MOVD: case X86_INS_MOVQ: case X86_INS_PSHUFD:
    case X86_INS_CVTDQ2PS: case X86_INS_CVTPS2DQ: case X86_INS_CVTTPS2DQ: case X86_INS_CVTPS2PD: case X86_INS_CVTPD2PS:
        return true;
    case X86_INS_MOVSS: case X86_INS_MOVSD:   // from memory: the upper lanes are zeroed
        return x.op_count == 2 && x.operands[1].type == X86_OP_MEM;
    default: break;
    }
    return in.mnemonic[0] == 'v';   // VEX forms zero everything above what they write
}

class Decoder {
public:
    explicit Decoder(const Image& im) : im_(im) {
        cs_open(CS_ARCH_X86, CS_MODE_64, &cs_);
        cs_option(cs_, CS_OPT_DETAIL, CS_OPT_ON);
        in_ = cs_malloc(cs_);
    }
    ~Decoder() { cs_free(in_, 1); cs_close(&cs_); }
    // the whole-program passes are over: single questions later keep only a small part
    void forget() { drop(); most_ = 1u << 17; }
    size_t count() const { return memo_.size(); }
    bool at(uint32_t rva, DI& d);   // memoized: the module scan and every flow() walk decode the same instructions again and again
private:
    bool decode(uint32_t rva, DI& d);
    const Image& im_;
    csh cs_ = 0;
    cs_insn* in_ = nullptr;
    // The cache has its own memory: freed entry by entry it would leave a gigabyte of holes between everything else that was made
    // meanwhile, which the system never gets back.
    std::pmr::monotonic_buffer_resource room_{ 1u << 20 };
    std::pmr::unordered_map<uint32_t, DI> memo_{ &room_ };
    void drop() { std::destroy_at(&memo_); room_.release(); std::construct_at(&memo_, &room_); }
    size_t most_ = ~size_t(0);
};


bool Decoder::at(uint32_t rva, DI& d) {
    auto it = memo_.find(rva);
    if (it != memo_.end()) { d = it->second; return d.k != IK::Bad; }
    bool ok = decode(rva, d);
    if (memo_.size() >= most_) drop();
    if (!ok) d = DI();
    memo_.emplace(rva, d);
    return ok;
}

bool Decoder::decode(uint32_t rva, DI& d) {
    d = DI();
    if (!im_.valid(rva, 1) || !im_.isExec(rva)) return false;
    const uint8_t* code = im_.ptr(rva);
    size_t n = std::min<size_t>(15, im_.img.size() - rva);
    uint64_t va = im_.base + rva;
    if (!cs_disasm_iter(cs_, &code, &n, &va, in_)) return false;
    const cs_insn& in = *in_;
    const cs_x86& x = in.detail->x86;
    d.size = (uint8_t)in.size;
    cs_regs rd, wr; uint8_t nr = 0, nw = 0;
    if (cs_regs_access(cs_, in_, rd, &nr, wr, &nw) != CS_ERR_OK) nr = nw = 0;
    // a zero idiom (`xor eax, eax`, `xorps xmm0, xmm0`) writes without reading
    bool zero = x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG &&
                x.operands[0].reg == x.operands[1].reg &&
                (in.id == X86_INS_XOR || in.id == X86_INS_SUB || in.id == X86_INS_XORPS || in.id == X86_INS_XORPD ||
                 in.id == X86_INS_PXOR);
    // ... and so are the constant idioms `or eax, -1` / `and eax, 0` at 32/64 bits: the result does not depend on the old
    // value. Read as a use, a caller's `or eax, 0FFFFFFFFh` right after `call f` made f's rax "really read" and
    // sub_1804E9ED4 (a float in xmm0, every caller reading xmm0) was typed __int64: its callers' float became 0.0.
    if (!zero && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_IMM && x.operands[0].size >= 4 &&
        ((in.id == X86_INS_OR && ((uint64_t)x.operands[1].imm & (x.operands[0].size >= 8 ? ~0ull : 0xFFFFFFFFull)) == (x.operands[0].size >= 8 ? ~0ull : 0xFFFFFFFFull)) ||
         (in.id == X86_INS_AND && ((uint64_t)x.operands[1].imm & (x.operands[0].size >= 8 ? ~0ull : 0xFFFFFFFFull)) == 0)))
        zero = true;
    for (int i = 0; i < nr && !zero; ++i) { if (IsRax(rd[i])) { d.rdInt = true; if (rd[i] == X86_REG_RAX) d.rdInt8 = true; } if (IsXmm0(rd[i])) d.rdFlt = true; }
    for (int i = 0; i < nw; ++i) {
        if (wr[i] == X86_REG_RAX || wr[i] == X86_REG_EAX) d.wrInt = true;
        if (wr[i] == X86_REG_AX || wr[i] == X86_REG_AL || wr[i] == X86_REG_AH) d.wrIntPart = true;
        if (wr[i] == X86_REG_AX || wr[i] == X86_REG_AL) d.wrIntLow = true;
        if (IsXmm0(wr[i]) && (zero || FullXmmWrite(in))) d.wrFlt = true;
        int xk = XmmIdx(wr[i]);
        if (xk >= 0) d.xmmWrites |= (uint16_t)(1u << xk);
        if (xk >= 1 && xk <= 3 && (zero || FullXmmWrite(in))) d.wrX |= (uint8_t)(1u << (xk - 1));
    }
    for (int i = 0; i < nr && !zero; ++i) { int xk = XmmIdx(rd[i]); if (xk >= 1 && xk <= 3) d.rdX |= (uint8_t)(1u << (xk - 1)); }
    auto argSlot = [](unsigned r) -> int {
        switch (r) {
        case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX: case X86_REG_CL: case X86_REG_CH: return 0;
        case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX: case X86_REG_DL: case X86_REG_DH: return 1;
        case X86_REG_R8: case X86_REG_R8D: case X86_REG_R8W: case X86_REG_R8B: return 2;
        case X86_REG_R9: case X86_REG_R9D: case X86_REG_R9W: case X86_REG_R9B: return 3;
        default: return -1;
        }
    };
    auto regW = [](unsigned r) -> uint8_t {
        switch (r) {
        case X86_REG_CL: case X86_REG_DL: case X86_REG_R8B: case X86_REG_R9B: case X86_REG_CH: case X86_REG_DH: return 1;
        case X86_REG_CX: case X86_REG_DX: case X86_REG_R8W: case X86_REG_R9W: return 2;
        case X86_REG_ECX: case X86_REG_EDX: case X86_REG_R8D: case X86_REG_R9D: return 4;
        default: return 8;
        }
    };
    // (a zero idiom `xor edx, edx` is how MSVC passes 0 at ANY width -- char, short, int: width 0x80 = compatible with all)
    for (int i = 0; i < nw; ++i) { int a = argSlot(wr[i]); if (a >= 0) { d.argWr |= (uint8_t)(1u << a); d.argWrW[a] = zero ? (uint8_t)0x80 : std::max(d.argWrW[a], regW(wr[i])); } }
    for (int i = 0; i < nr && !zero; ++i) { int a = argSlot(rd[i]); if (a >= 0) d.argRd |= (uint8_t)(1u << a); }
    if (x.op_count >= 1 || in.id == X86_INS_NOP) {
        const cs_x86_op* o0 = x.op_count >= 1 ? &x.operands[0] : nullptr;
        const cs_x86_op* o1 = x.op_count >= 2 ? &x.operands[1] : nullptr;
        bool nonVol = false;
        if (o0 && o0->type == X86_OP_REG) {
            unsigned r = o0->reg;
            nonVol = r == X86_REG_RBX || r == X86_REG_RBP || r == X86_REG_RSI || r == X86_REG_RDI || r == X86_REG_R12 ||
                     r == X86_REG_R13 || r == X86_REG_R14 || r == X86_REG_R15 ||
                     (XmmIdx(r) >= 6 && (in.id == X86_INS_MOVAPS || in.id == X86_INS_MOVUPS || in.id == X86_INS_MOVDQA));
        }
        if (in.id == X86_INS_NOP) d.epi = true;
        else if ((in.id == X86_INS_ADD || in.id == X86_INS_LEA) && o0 && o0->type == X86_OP_REG && o0->reg == X86_REG_RSP) d.epi = true;
        else if (in.id == X86_INS_POP && nonVol) d.epi = true;
        else if ((in.id == X86_INS_MOV || in.id == X86_INS_MOVAPS || in.id == X86_INS_MOVUPS || in.id == X86_INS_MOVDQA) && nonVol &&
                 o1 && o1->type == X86_OP_MEM && o1->mem.base == X86_REG_RSP) d.epi = true;
    }
    // the 5th+ arguments: `mov <w> ptr [rsp + 0x20 + 8*j], v` (MSVC's static outgoing-argument area); a bool / char
    // parameter gets a one-byte store (Halo Wars: BAssert::failNoReturn(..., bool, bool) -- `mov byte ptr [rsp+0x28], 1`)
    if ((in.id == X86_INS_MOV || in.id == X86_INS_AND) && x.op_count == 2 && x.operands[0].type == X86_OP_MEM &&
        x.operands[0].mem.base == X86_REG_RSP && x.operands[0].mem.index == X86_REG_INVALID && x.operands[0].mem.segment == X86_REG_INVALID) {
        int64_t disp = x.operands[0].mem.disp;
        bool zeroAnd = in.id == X86_INS_AND && x.operands[1].type == X86_OP_IMM && x.operands[1].imm == 0;
        if ((in.id == X86_INS_MOV || zeroAnd) && disp >= 0x20 && (disp - 0x20) % 8 == 0 && (disp - 0x20) / 8 < 12) {
            d.stkArg = (int8_t)(4 + (disp - 0x20) / 8); d.stkArgW = (uint8_t)x.operands[0].size;
        }
    }
    if (in.id == X86_INS_MOV && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG) {
        int a = argSlot(x.operands[1].reg); uint8_t w = regW(x.operands[1].reg);
        if (a >= 0 && (w == 1 || w == 2) && regW(x.operands[0].reg) == w && x.operands[1].reg != X86_REG_CH && x.operands[1].reg != X86_REG_DH) {
            d.narrowMovSrc = (int8_t)a; d.narrowMovW = w;
        }
    }
    if ((in.id == X86_INS_MOVZX || in.id == X86_INS_MOVSX) && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG) {
        int a = argSlot(x.operands[1].reg); uint8_t w = regW(x.operands[1].reg);
        if (a >= 0 && (w == 1 || w == 2) && x.operands[1].reg != X86_REG_CH && x.operands[1].reg != X86_REG_DH) { d.extSrc = (int8_t)a; d.extW = (uint8_t)(w | (in.id == X86_INS_MOVSX ? 0x80 : 0)); }
    }
    if ((in.id == X86_INS_MOVZX || in.id == X86_INS_MOVSX) && x.op_count == 2 && x.operands[0].type == X86_OP_REG &&
        (x.operands[1].size == 1 || x.operands[1].size == 2) &&
        !(x.operands[1].type == X86_OP_REG && (x.operands[1].reg == X86_REG_AL || x.operands[1].reg == X86_REG_AX))) {
        // (not from al / ax: a call's char / bool result widened for an INT parameter -- `movzx edx, al` before
        //  sub_140754BB0's int; a char parameter takes al as is (sub_14060E070). From memory or another register
        //  (`movzx r8d, dil`, a bool kept across calls) the callers of a real byte parameter widen too: sub_140212940)
        int a = argSlot(x.operands[0].reg);
        if (a >= 0) { d.extDst = (int8_t)a; d.extDstW = x.operands[1].size; }
    }
    if (x.op_count >= 2 && x.operands[0].type == X86_OP_REG &&
        x.operands[0].reg >= X86_REG_XMM0 && x.operands[0].reg <= X86_REG_XMM15) {
        int dst = XmmIdx(x.operands[0].reg);
        if (d.xmmWrites & (1u << dst)) {
            d.xmmDst = (int8_t)dst;
            std::string mn = in.mnemonic;
            if (mn.size() > 2 && mn.compare(mn.size() - 2, 2, "ss") == 0) d.xmmScalarWidth = 4;
            else if (mn.size() > 2 && mn.compare(mn.size() - 2, 2, "sd") == 0) d.xmmScalarWidth = 8;
            else if ((in.id == X86_INS_MOVAPS || in.id == X86_INS_MOVAPD || in.id == X86_INS_MOVUPS ||
                      in.id == X86_INS_MOVUPD || in.id == X86_INS_MOVDQA || in.id == X86_INS_MOVDQU ||
                      in.id == X86_INS_VMOVAPS || in.id == X86_INS_VMOVAPD || in.id == X86_INS_VMOVUPS ||
                      in.id == X86_INS_VMOVUPD || in.id == X86_INS_VMOVDQA || in.id == X86_INS_VMOVDQU) &&
                     x.operands[1].type == X86_OP_REG)
                d.xmmCopySrc = (int8_t)XmmIdx(x.operands[1].reg);
        }
    }
    if (in.id == X86_INS_LEA && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_MEM &&
        x.operands[1].mem.index == X86_REG_INVALID &&
        (x.operands[1].mem.base == X86_REG_RIP || x.operands[1].mem.base == X86_REG_RSP)) {
        unsigned r = x.operands[0].reg;
        if (r == X86_REG_RCX || r == X86_REG_RDX || r == X86_REG_R8 || r == X86_REG_R9) d.leaSlot = (int8_t)argSlot(r);
    }
    auto toRva = [&](uint64_t v) { return v >= im_.base && v - im_.base < im_.sizeOfImage ? (uint32_t)(v - im_.base) : 0xFFFFFFFFu; };
    for (int i = 0; i < x.op_count; ++i) {
        const cs_x86_op& o = x.operands[i];
        if (o.type == X86_OP_MEM && o.mem.base == X86_REG_RIP) {
            uint32_t r = toRva(in.address + in.size + o.mem.disp);
            if (in.id == X86_INS_CALL || in.id == X86_INS_JMP) d.slot = r; else d.ref = r;
        }
        if (o.type == X86_OP_IMM && in.id != X86_INS_CALL && !cs_insn_group(cs_, in_, X86_GRP_JUMP)) {
            uint32_t r = toRva((uint64_t)o.imm);
            if (r != 0xFFFFFFFFu && im_.isExec(r)) d.ref = r;
        }
    }
    d.setRdx = x.op_count >= 1 && x.operands[0].type == X86_OP_REG && argSlot(x.operands[0].reg) == 1 && (x.operands[0].access & CS_AC_WRITE) && !(x.op_count == 1 && (in.id == X86_INS_MUL || in.id == X86_INS_IMUL || in.id == X86_INS_POP)) &&
               in.id != X86_INS_XCHG && in.id != X86_INS_XADD;
    d.flags = !zero && x.eflags && (x.eflags & (X86_EFLAGS_MODIFY_ZF | X86_EFLAGS_RESET_ZF | X86_EFLAGS_UNDEFINED_ZF));
    bool imm = x.op_count == 1 && x.operands[0].type == X86_OP_IMM;
    if (in.id == X86_INS_CALL) { d.k = imm ? IK::Call : IK::CallInd; if (imm) d.target = toRva((uint64_t)x.operands[0].imm); }
    else if (in.id == X86_INS_JMP) { d.k = imm ? IK::Jmp : IK::JmpInd; if (imm) d.target = toRva((uint64_t)x.operands[0].imm); }
    else if (cs_insn_group(cs_, in_, X86_GRP_JUMP)) { d.k = imm ? IK::Jcc : IK::JmpInd; if (imm) d.target = toRva((uint64_t)x.operands[0].imm); }
    else if (in.id == X86_INS_RET || in.id == X86_INS_RETF) d.k = IK::Ret;
    else if (in.id == X86_INS_INT3 || in.id == X86_INS_UD2 || in.id == X86_INS_HLT || in.id == X86_INS_INT) d.k = IK::Stop;
    else d.k = IK::Other;
    return true;
}

struct Site { uint32_t caller, callee, next; };

// ip -> alive masks already followed, for one flow() walk: a flat table cleared by a generation counter (a walk visits at
// most the 4000 steps of its budget, so 16384 slots never fill) instead of a hash map allocated per walk.
struct SeenSet {
    std::vector<uint32_t> key, gen;
    std::vector<uint8_t> val;
    uint32_t cur = 0;
    SeenSet() : key(1 << 14), gen(1 << 14), val(1 << 14) {}
    void reset() { ++cur; }
    uint8_t& at(uint32_t a) {
        const size_t m = key.size() - 1;
        size_t i = (size_t)((a * 2654435761u) >> 12) & m;
        while (gen[i] == cur && key[i] != a) i = (i + 1) & m;
        if (gen[i] != cur) { gen[i] = cur; key[i] = a; val[i] = 0; }
        return val[i];
    }
};

bool RustIn(const Image& im) {   // (g_modMu held)
    static std::unordered_map<const Image*, bool> known; auto it = known.find(&im); if (it != known.end()) return it->second;
    bool hit = false;
    if (!im.be) for (auto& s : im.secs) {
        if (s.exec() || hit) continue;
        const uint32_t n = std::min(s.vsize, s.rawsize); if (!n || !im.valid(s.va, n)) continue;
        const std::string_view t((const char*)im.ptr(s.va), n);
        for (const char* p : { "library/core/src/", "library/std/src/", "library/alloc/src/", "library\\core\\src\\", "library\\std\\src\\", "library\\alloc\\src\\" }) if (t.find(p) != t.npos) { hit = true; break; }
    }
    return known[&im] = hit;
}

// The whole-module state: function entries, call sites, escaped addresses, then the fixpoint.
struct Mod {
    const Image& im;
    Decoder dec;
    SeenSet seen_;
    std::unordered_set<uint32_t> entries;          // function entries (pdata roots, call / tail targets, exports)
    std::unordered_set<uint32_t> writesRax, writesXmm;   // some path writes rax / xmm0 fully (or calls)
    std::unordered_set<uint32_t> escaped;          // addresses referenced other than by a direct call / jump
    std::unordered_set<uint32_t> loadInit;         // functions in a long pure fn-ptr table walked indirectly (CRT _initterm init/term): they run at LOAD, so keep their signature void
    std::vector<Site> sites;
    std::unordered_map<uint32_t, int> hvaRows;   // HvaRowsRead, filled on first use
    const bool rust = RustIn(im); bool havePairs = false; std::unordered_set<uint32_t> pairs, asked; std::vector<Site> rdxSets;   // ReturnsPair; writes of rdx (caller, -, next ip)
    std::unordered_set<uint32_t> called;           // targets of a direct call or tail jump
    std::unordered_set<uint64_t> argPtr;           // (callee << 2 | slot): some caller puts an address in that argument register
    std::unordered_set<uint64_t> argSet;           // (callee << 2 | slot): some caller writes that argument register before the call
    std::unordered_map<uint32_t, uint32_t> siteN;  // direct call / tail-jump sites per callee
    std::unordered_map<uint64_t, uint32_t> argFresh;   // (callee << 2 | slot): sites whose straight-line run WRITES that register and
                                                       // reads it no more before the call -- a value made only for the callee
    std::unordered_map<uint64_t, uint32_t> argByte;       // fresh byte-sized writes: `mov dl, 1`, `movzx edx, byte ptr [..]` / `movzx r8d, dil`, a zero idiom
    std::unordered_map<uint64_t, uint32_t> argExt[2];     // [w-1]: fresh writes that widened a w-byte value (`movzx r8d, byte ptr [..]`)
    std::unordered_map<uint64_t, uint32_t> argExact[3];   // [1/2/4 bytes]: fresh writes of exactly that width (no zero idiom)
    std::unordered_map<uint64_t, uint32_t> argNarrow[3];  // [w-1] for w = 1, 2: of those fresh writes, the ones exactly w bytes wide
    std::unordered_set<uint32_t> sixArgs;                 // callees some site sets the first two stack arguments for
    std::unordered_map<uint64_t, uint32_t> stkNarrow[2];  // the same for STACK argument slots 4..15, keyed callee << 4 | slot
    std::unordered_map<uint64_t, uint8_t> paramMovNarrow;   // (fn << 2 | slot): its entry run copies the INCOMING arg register at that width
    std::unordered_map<uint64_t, uint8_t> paramExtNarrow;   // (fn << 2 | slot): its entry run WIDENS the incoming arg register from that width
    std::unordered_set<uint64_t> argX4, argX8;     // (callee << 2 | slot): some caller puts a float / a double in xmm slot right before the call
    // rax / xmm0 writes (not calls) per function, and the functions where one reaches `ret` unread: a
    // deliberate result (`mov eax, 1; ret`, `mov rax, rcx; ret`) the source returned even when no caller
    // reads it -- it stays (MSVC then emits the same bytes); only leftovers become void
    std::unordered_map<uint32_t, std::vector<std::pair<uint32_t, uint8_t>>> defs;   // root -> (next ip, kind)
    std::unordered_map<uint32_t, std::vector<std::pair<uint32_t, uint8_t>>> callDefs;   // root -> (next ip, kind): the result of `call [import]` / `call reg`
    std::unordered_map<uint32_t, uint8_t> deliberate;
    std::unordered_map<uint32_t, uint8_t> deliberateEpi;   // an import's result reaching ret through a bare epilogue only (pureEpilogue)
    // from `next`, nothing but the epilogue of `root` and its `ret`
    bool pureEpilogue(uint32_t root, uint32_t a) {
        DI d;
        for (int n = 0; n < 24; ++n) {
            if (!dec.at(a, d)) return false;
            if (d.k == IK::Ret) return true;
            if (d.k == IK::Jmp && d.target != 0xFFFFFFFFu && owns(root, d.target) && !isEntry(d.target)) { a = d.target; continue; }
            if (d.k != IK::Other || !d.epi) return false;
            a += d.size;
        }
        return false;
    }
    std::unordered_map<uint32_t, uint8_t> used;
    std::unordered_set<uint32_t> fltAtOnce;         // ... xmm0 and never rax, also of the function a callee ends in a jump to
    std::unordered_map<uint32_t, uint8_t> atOnce;   // what the direct callers read right after the call (readsAtOnce), all of them together
    std::unordered_set<uint32_t> directRead;   // a DIRECT caller's code reads rax right after the call (siteFlow U_R): evidence, not an assumption
    std::unordered_map<uint32_t, uint8_t> readUsed;   // what a caller (or an unknown caller) reads: no 'deliberate' seeding (ReturnUse callersRead)
    std::unordered_map<uint32_t, char> why;        // the first reason a function's result counts as read (diagnostics)
    std::unordered_map<uint32_t, std::vector<std::pair<uint32_t, uint8_t>>> dep;   // caller -> (callee, kinds)
    std::unordered_map<uint32_t, std::vector<std::pair<uint32_t, uint8_t>>> flowDep;   // the call-then-ret part of dep
    uint32_t entryRva = 0;
    std::unordered_map<uint32_t, std::vector<uint32_t>> tailDep;                         // the tail-jump part of dep
    explicit Mod(const Image& i) : im(i), dec(i) {}

    bool isEntry(uint32_t r) const { return entries.count(r) != 0; }
    // the function `root` owns code at r: its .pdata, or (no .pdata) anything that is no other entry
    bool owns(uint32_t root, uint32_t r) const {
        const RuntimeFn* p = im.pdataAt(r);
        if (p) return p->root == root;
        return r == root || !isEntry(r);
    }
    void scanInsn(uint32_t root, uint32_t at, const DI& d, std::vector<uint32_t>& work, std::vector<uint32_t>& more) {
        if (d.ref != 0xFFFFFFFFu) escaped.insert(d.ref);
        if (rust && d.setRdx) rdxSets.push_back({ root, d.flags, at + d.size });
        if (d.wrInt || d.wrIntPart || d.k == IK::Call || d.k == IK::CallInd) writesRax.insert(root);
        if (d.k == IK::Other && (d.wrInt || d.wrIntPart || d.wrFlt))
            defs[root].push_back({ at + d.size, (uint8_t)((d.wrInt || d.wrIntPart ? U_INT : 0) | (d.wrFlt ? U_FLT : 0)) });
        if (d.wrFlt || d.k == IK::Call || d.k == IK::CallInd) writesXmm.insert(root);
        if (d.k == IK::CallInd) {   // an import that returns a value, or a call through a pointer (unknown): its rax
            uint8_t k = U_INT;
            if (d.slot != 0xFFFFFFFFu) {
                auto it = im.iat.find(d.slot);
                if (it != im.iat.end()) {
                    if (const ImportProto* ip = LookupImportProto(it->second)) { k = ip->ret == 'v' ? 0 : (ip->ret == 'f' || ip->ret == 'd') ? U_FLT : U_INT; if (k) k |= U_W8; }
                }
            }
            if (k) callDefs[root].push_back({ at + d.size, k });
            // through a pointer in data (`call [malloc_ex_func]`): what this code does with the result it does with the result of the
            // function the pointer starts with
            if (d.slot != 0xFFFFFFFFu && !im.iat.count(d.slot) && im.valid(d.slot, 8)) {
                const Section* sec = im.sectionOf(d.slot);
                const uint32_t fr = sec && !sec->exec() ? im.vaToRva(im.u64(d.slot)) : 0xFFFFFFFFu;
                if (fr != 0xFFFFFFFFu && isEntry(fr)) sites.push_back({ root, fr, at + d.size });
            }
        }
        if ((d.k == IK::Call || d.k == IK::Jmp) && d.target != 0xFFFFFFFFu && im.isExec(d.target)) {
            if (d.k == IK::Call) {
                if (!IsChkstk(im, d.target) && !IsCookieCheck(im, d.target)) sites.push_back({ root, d.target, at + d.size });
                if (!entries.count(d.target) && !im.pdataAt(d.target)) { entries.insert(d.target); work.push_back(d.target); }
            } else if (!owns(root, d.target)) {
                const RuntimeFn* p = im.pdataAt(d.target);
                uint32_t t = p ? p->root : d.target;
                dep[root].push_back({ t, U_INT | U_FLT | U_W8 | U_R });   // a tail jump: t's result is root's
                tailDep[root].push_back(t);
                if (!p && !entries.count(t)) { entries.insert(t); work.push_back(t); }
            } else if (!im.pdataAt(d.target)) more.push_back(d.target);   // an out-of-line piece of root
        }
        if (d.k == IK::Jcc && d.target != 0xFFFFFFFFu && !im.pdataAt(d.target) && owns(root, d.target)) more.push_back(d.target);
    }
    // every instruction of `root`: its .pdata fragments linearly, then what they jump to outside them
    void scanFunction(uint32_t root, std::vector<uint32_t>& work) {
        std::vector<uint32_t> more;
        std::unordered_set<uint32_t> seen;
        DI d;
        auto frags = im.fragmentsOf(root);
        // a leaf without .pdata (`sub rcx, 10h; jmp f`, `mov rcx, rdx; jmp f`): its straight-line run up to the first
        // ret / jmp is its fragment, so the arguments it makes for a tail target count like any caller's
        bool leafFrag = false;
        if (frags.empty() && !im.pdataAt(root)) {
            uint32_t a = root, end = 0;
            std::vector<uint32_t> at;
            for (int n = 0; n < 64 && dec.at(a, d); ++n) {
                at.push_back(a); a += d.size;
                if (d.k == IK::Ret || d.k == IK::Stop || d.k == IK::Jmp || d.k == IK::JmpInd || d.k == IK::Bad) { end = a; break; }
                if (im.pdataAt(a)) break;
            }
            if (end) { frags.push_back({ root, end }); leafFrag = true; seen.insert(at.begin(), at.end()); }   // (a jcc back into it is not rescanned)
        }
        for (auto& fr : frags) {
            uint8_t pm = 0;   // argument registers holding an address, along the straight-line run so far
            uint8_t wm = 0;   // argument registers written along it
            uint8_t wf = 0;   // argument registers written along it and not read since
            uint8_t ww[4] = {0,0,0,0};   // the width of each argument register's latest write along it
            uint8_t we[4] = {0,0,0,0};   // ... 1 / 2 when that write widened a byte / word (`movzx r8d, byte ptr [..]`)
            uint8_t sw[16] = {0};          // the width of each stack argument slot's latest store along it
            uint8_t xmmWidth[16] = {};   // scalar width of each XMM value on this straight-line path
            bool entryRun = fr.first == root;   // the straight-line start of the function: arg registers still hold the parameters
            uint8_t inArg = 0xF;                  // ... those not yet written
            for (uint32_t a = fr.first; a < fr.second;) {
                if (!dec.at(a, d)) { ++a; pm = 0; std::fill_n(xmmWidth, 16, 0); continue; }
                scanInsn(root, a, d, work, more);
                if (entryRun) {
                    if (d.k != IK::Other) entryRun = false;
                    else {
                        if (d.narrowMovSrc >= 0 && (inArg >> d.narrowMovSrc & 1)) paramMovNarrow.emplace((uint64_t)root << 2 | (uint64_t)d.narrowMovSrc, d.narrowMovW);
                        if (d.extSrc >= 0 && (inArg >> d.extSrc & 1)) paramExtNarrow.emplace((uint64_t)root << 2 | (uint64_t)d.extSrc, d.extW);
                        inArg &= (uint8_t)~d.argWr;
                    }
                }
                if ((d.k == IK::Call || d.k == IK::Jmp) && d.target != 0xFFFFFFFFu && im.isExec(d.target)) {
                    for (int k = 0; k < 4; ++k) if (pm >> k & 1) argPtr.insert((uint64_t)d.target << 2 | (uint64_t)k);
                    for (int k = 0; k < 4; ++k) if (wm >> k & 1) argSet.insert((uint64_t)d.target << 2 | (uint64_t)k);
                    ++siteN[d.target];
                    for (int k = 0; k < 4; ++k) if (wf >> k & 1) {
                        ++argFresh[(uint64_t)d.target << 2 | (uint64_t)k];
                        if (ww[k] == 1 || ww[k] == 2) ++argNarrow[ww[k] - 1][(uint64_t)d.target << 2 | (uint64_t)k];
                        if (ww[k] == 0x80) for (int w = 0; w < 3; ++w) ++argNarrow[w][(uint64_t)d.target << 2 | (uint64_t)k];
                        if (ww[k] == 4) ++argNarrow[2][(uint64_t)d.target << 2 | (uint64_t)k];
                        if (ww[k] == 1 || ww[k] == 2 || ww[k] == 4) ++argExact[ww[k] == 4 ? 2 : ww[k] - 1][(uint64_t)d.target << 2 | (uint64_t)k];
                        if (we[k] == 1 || we[k] == 2) ++argExt[we[k] - 1][(uint64_t)d.target << 2 | (uint64_t)k];
                        if (we[k] == 1 || ww[k] == 1 || ww[k] == 0x80) ++argByte[(uint64_t)d.target << 2 | (uint64_t)k];
                    }
                    for (int k = 0; k < 4; ++k) { if (xmmWidth[k] == 4) argX4.insert((uint64_t)d.target << 2 | (uint64_t)k); if (xmmWidth[k] == 8) argX8.insert((uint64_t)d.target << 2 | (uint64_t)k); }
                    if (sw[4] && sw[5]) sixArgs.insert(d.target);
                    for (int k = 4; k < 16; ++k) if (sw[k] == 1 || sw[k] == 2) ++stkNarrow[sw[k] - 1][(uint64_t)d.target << 4 | (uint64_t)k];
                    pm = wm = wf = 0; for (auto& w : ww) w = 0; for (auto& w : we) w = 0; for (auto& w : sw) w = 0;
                } else if (d.k != IK::Other) { pm = wm = wf = 0; for (auto& w : ww) w = 0; for (auto& w : we) w = 0; for (auto& w : sw) w = 0; }   // a branch, return or indirect call ends the run
                else {
                    if (d.stkArg >= 4 && d.stkArg < 16) sw[d.stkArg] = d.stkArgW;
                    wf &= (uint8_t)~d.argRd; wf |= d.argWr; for (int k = 0; k < 4; ++k) if (d.argWrW[k]) { ww[k] = d.argWrW[k]; we[k] = d.extDst == k ? d.extDstW : 0; }   // (`lea rdx, [rdx+8]` reads then writes: still made for the call)
                    pm &= (uint8_t)~d.argWr; if (d.leaSlot >= 0) pm |= (uint8_t)(1u << d.leaSlot); wm |= d.argWr;
                    uint8_t width = d.xmmCopySrc >= 0 ? xmmWidth[d.xmmCopySrc] : d.xmmScalarWidth;
                    for (uint16_t writes = d.xmmWrites; writes; writes &= writes - 1)
                        xmmWidth[__builtin_ctz((unsigned)writes)] = 0;
                    if (d.xmmDst >= 0) xmmWidth[d.xmmDst] = width;
                }
                // Windows x64 callees preserve the low 128 bits of xmm6..15.
                if (d.k == IK::Call || d.k == IK::CallInd) std::fill_n(xmmWidth, 6, 0);
                else if (d.k != IK::Other) std::fill_n(xmmWidth, 16, 0);
                a += d.size;
            }
        }
        if (!im.pdataAt(root) && !leafFrag) more.push_back(root);
        size_t budget = 20000;
        while (!more.empty() && budget) {
            uint32_t a = more.back(); more.pop_back();
            while (budget-- && seen.insert(a).second && dec.at(a, d)) {
                scanInsn(root, a, d, work, more);
                if (d.k == IK::Ret || d.k == IK::Stop || d.k == IK::Jmp || d.k == IK::JmpInd) break;
                a += d.size;
                if (im.pdataAt(a)) break;   // ran into .pdata code: covered by the linear pass
            }
        }
    }
    void discover();
    uint8_t flow(const Site& s);
    uint8_t readsAtOnce(const Site& s);
    uint8_t entryXmm(uint32_t f);     // xmm0..3 (bits 0..3) a function reads on entry before writing them
    std::unordered_map<uint32_t, uint8_t> entryXmm_;
    uint8_t rdxFlow(const Site& s); bool rdxResult(const Site& s) { return walkRdx(s, true, s.callee != 0) == 2; } uint8_t walkRdx(const Site& s, bool set, bool straight); bool entryReadsRdx(uint32_t f);   // ReturnsPair
    uint8_t hvaFlow(const Site& s);   // xmm1..3 (bits 0..2) the caller reads after the call before rewriting them
    void solve();
    void fillHvaRows();
};

void Mod::discover() {
    for (auto& p : im.pdata) entries.insert(p.root);
    for (auto& e : im.exports) entries.insert(e.first);
    uint32_t pe = im.u32(0x3C), ep = im.u32(pe + 24 + 16);
    if (ep) entries.insert(ep);
    entryRva = ep;
    // leaf functions only data names (vtable slots of this-adjusting thunks, `sub rcx, 10h; jmp f`): no .pdata, no direct
    // caller, so nothing scanned them and the arguments they make for their tail target went uncounted -- sub_1406122F0's
    // two callers are such thunks, it read no parameter, and every `sub rcx, 10h` was dropped from the rebuilt thunks
    for (auto& sec : im.secs) {
        if (sec.exec()) continue;
        uint32_t lo = (sec.va + 7) & ~7u, hi = sec.va + std::min(sec.rawsize, sec.vsize ? sec.vsize : sec.rawsize);
        for (uint32_t a = lo; a + 8 <= hi && im.valid(a, 8); a += 8) {
            uint64_t q = im.u64(a);
            if (q < im.base || q - im.base >= im.sizeOfImage) continue;
            uint32_t t = (uint32_t)(q - im.base);
            if (im.isExec(t) && !im.pdataAt(t)) entries.insert(t);
        }
    }
    // pass 1 finds every call / tail target; pass 2, with the entry set complete, records sites and edges
    for (int pass = 0; pass < 2; ++pass) {
        sites.clear(); rdxSets.clear(); dep.clear(); tailDep.clear(); argPtr.clear(); argSet.clear(); siteN.clear(); argFresh.clear(); argNarrow[0].clear(); argNarrow[1].clear(); argNarrow[2].clear(); argExact[0].clear(); argExact[1].clear(); argExact[2].clear(); argExt[0].clear(); argExt[1].clear(); argByte.clear(); stkNarrow[0].clear(); stkNarrow[1].clear(); sixArgs.clear(); argX4.clear(); argX8.clear(); escaped.clear(); writesRax.clear(); writesXmm.clear(); paramMovNarrow.clear(); paramExtNarrow.clear();
        std::vector<uint32_t> work(entries.begin(), entries.end());
        while (!work.empty()) { uint32_t r = work.back(); work.pop_back(); scanFunction(r, work); }
    }
    // addresses in data: 8-byte pointers (vtables, callback tables) and 4-byte RVAs at any offset (SEH and
    // C++ EH tables, the CFG function table) that name a function entry; .pdata itself names every function
    uint32_t pdLo = im.pdataLo, pdHi = im.pdataHi;
    for (auto& sec : im.secs) {
        if (sec.exec()) continue;
        uint32_t lo = sec.va, hi = sec.va + std::min(sec.rawsize, sec.vsize ? sec.vsize : sec.rawsize);
        for (uint32_t a = lo; a + 4 <= hi && im.valid(a, 4); ++a) {
            if (a >= pdLo && a < pdHi) continue;
            uint32_t v = im.u32(a);
            if (!(a & 3) && entries.count(v)) escaped.insert(v);   // RVA tables are 4-aligned; a misaligned hit is string / table bytes
            if ((a & 7) == 0 && im.valid(a, 8)) {
                uint64_t q = im.u64(a);
                if (q >= im.base && q - im.base < im.sizeOfImage) escaped.insert((uint32_t)(q - im.base));
            }
        }
    }
    if (ep) escaped.insert(ep);
    for (auto& e : im.exports) escaped.insert(e.first);
    // A long contiguous run of 8-byte function pointers in read-only data that no code references by
    // address is a table the CRT walks indirectly at load (the _initterm C++ constructor / terminator
    // tables, bounded by __xc_a..__xc_z). A function reachable only this way RUNS DURING LoadLibrary;
    // if the signature is made non-void, the compiled code computes a return value there and can fault
    // before the globals it reads are initialised (the void emit was hiding that). Mark such functions
    // so the signature stays void. Short / mixed tables (handler descriptor structs, small vtables) and
    // rip-referenced vtables fall below the length cutoff or get broken by a non-pointer entry, so their
    // returns are unaffected.
    for (auto& sec : im.secs) {
        if (sec.exec() || sec.write()) continue;                 // read-only data only
        uint32_t lo = (sec.va + 7) & ~7u;
        uint32_t hi = sec.va + std::min(sec.rawsize, sec.vsize ? sec.vsize : sec.rawsize);
        std::vector<uint32_t> run;
        auto flush = [&] { if (run.size() >= 16) for (uint32_t f : run) loadInit.insert(f); run.clear(); };
        for (uint32_t a = lo; a + 8 <= hi && im.valid(a, 8); a += 8) {
            if (a >= pdLo && a < pdHi) { flush(); continue; }
            uint64_t q = im.u64(a);
            uint32_t r = (uint32_t)(q - im.base);
            if (q >= im.base && (uint64_t)r < im.sizeOfImage && entries.count(r)) run.push_back(r);
            else flush();
        }
        flush();
    }
}

// Follow the caller's code after `call callee` until rax / xmm0 are rewritten: which result is read,
// which flows on to the caller's own return (U_INT | U_FLT << kFlow for "flows"); U_W8: a read takes all of rax.
uint8_t Mod::flow(const Site& s) {
    uint8_t out = 0;
    seen_.reset();
    std::vector<std::pair<uint32_t, uint8_t>> st{ { s.next, U_INT | U_FLT } };
    size_t budget = 4000;
    DI d;
    while (!st.empty()) {
        auto [a, alive] = st.back(); st.pop_back();
        while (alive) {
            if (!budget--) return U_INT | U_FLT | U_W8 | U_R;   // too far: read
            uint8_t& sn = seen_.at(a);
            if ((sn & alive) == alive) break;
            sn |= alive;
            if (!dec.at(a, d)) return U_INT | U_FLT | U_W8 | U_R;
            if (d.rdInt && (alive & U_INT)) out |= U_INT | U_R | (d.rdInt8 ? U_W8 : 0);
            if (d.rdFlt && (alive & U_FLT)) out |= U_FLT;
            bool guard = (d.k == IK::Call && d.target != 0xFFFFFFFFu && IsGuardDispatch(im, d.target)) ||
                         (d.k == IK::CallInd && d.slot != 0xFFFFFFFFu && IsGuardDispatchSlot(im, d.slot));
            if (guard && (alive & U_INT)) out |= U_INT | U_W8 | U_R;     // the CFG dispatch calls rax
            if (d.k == IK::Call && d.target != 0xFFFFFFFFu && (IsChkstk(im, d.target) || IsCookieCheck(im, d.target))) { a += d.size; continue; }
            if (d.k == IK::Call || d.k == IK::CallInd) {   // the callee's own result replaces ours where it writes one
                uint32_t t = d.k == IK::Call ? d.target : 0xFFFFFFFFu;
                bool known = t != 0xFFFFFFFFu && entries.count(t);
                if ((alive & U_FLT) && known && (entryXmm(t) & 1)) out |= U_FLT;   // `call f; call g`, g(f()): xmm0 is where it already has to be
                if (!known || writesRax.count(t)) alive &= ~U_INT;
                if (!known || writesXmm.count(t)) alive &= ~U_FLT;
                a += d.size; continue;
            }
            if (d.wrInt) alive &= ~U_INT;
            // `mov al, 1` / `setcc al` over a callee's rax: the caller now builds its own narrow result there, and what is
            // left of the callee's rax above it is leftover bits, not a read of its result. Counted as one, the CRT's atof
            // (its double in xmm0, rax a leftover of the last call it made) "really" returned an int through a bool getter's
            // `mov al, 1; ret`, was declared void*, and every rebuilt caller stored 0.0 (Halo Wars 0x18008A37C)
            if (d.wrIntLow) alive &= ~U_INT;
            if (d.wrFlt) alive &= ~U_FLT;
            if (d.k == IK::Ret) { out |= alive << kFlow; break; }
            if (d.k == IK::Stop) break;
            if (d.k == IK::JmpInd) {   // a jump table: read; an import tail jump: on to our caller
                if (d.slot != 0xFFFFFFFFu && im.iat.count(d.slot)) out |= alive << kFlow; else out |= alive | ((alive & U_INT) ? U_W8 | U_R : 0);
                break;
            }
            if (d.k == IK::Jmp) {
                if (d.target == 0xFFFFFFFFu) { out |= alive | ((alive & U_INT) ? U_W8 | U_R : 0); break; }
                if (!owns(s.caller, d.target)) { out |= alive << kFlow; break; }   // a tail jump: our caller gets it
                a = d.target; continue;
            }
            if (d.k == IK::Jcc && d.target != 0xFFFFFFFFu) st.push_back({ d.target, alive });
            a += d.size;
        }
    }
    return out;
}

// What the straight code right after the call reads of the result before the next branch or call: U_INT rax, U_FLT xmm0.
uint8_t Mod::readsAtOnce(const Site& s) {
    uint8_t out = 0, alive = U_INT | U_FLT;
    DI d;
    for (uint32_t a = s.next, k = 0; k < 24 && alive && dec.at(a, d); ++k, a += d.size) {
        if (d.k == IK::Call || d.k == IK::CallInd || d.k == IK::Ret || d.k == IK::Stop || d.k == IK::Jmp || d.k == IK::JmpInd || d.k == IK::Jcc) break;
        if (d.rdInt) out |= alive & U_INT;
        if (d.rdFlt) out |= alive & U_FLT;
        if (d.wrInt || d.wrIntLow) alive &= ~U_INT;
        if (d.wrFlt) alive &= ~U_FLT;
    }
    return out;
}

uint8_t Mod::entryXmm(uint32_t f) {
    auto it = entryXmm_.find(f);
    if (it != entryXmm_.end()) return it->second;
    uint8_t out = 0;
    std::unordered_map<uint32_t, uint8_t> seen;
    std::vector<std::pair<uint32_t, uint8_t>> st{ { f, 15 } };
    size_t budget = 600;
    DI d;
    while (!st.empty() && budget) {
        auto [a, alive] = st.back(); st.pop_back();
        while (alive && budget) {
            --budget;
            uint8_t& sn = seen[a];
            if ((sn & alive) == alive) break;
            sn |= alive;
            if (!dec.at(a, d)) break;
            out |= alive & (uint8_t)((d.rdFlt ? 1 : 0) | d.rdX << 1);
            if (d.k == IK::Call || d.k == IK::CallInd || d.k == IK::Ret || d.k == IK::Stop || d.k == IK::JmpInd) break;
            alive &= (uint8_t)~((d.wrFlt ? 1 : 0) | d.wrX << 1);
            if (d.k == IK::Jmp) { if (d.target == 0xFFFFFFFFu) break; a = d.target; continue; }
            if (d.k == IK::Jcc && d.target != 0xFFFFFFFFu) st.push_back({ d.target, alive });
            a += d.size;
        }
    }
    return entryXmm_[f] = out;
}

// Like flow() for xmm1-xmm3: a read before a full write is the caller taking more of the result than xmm0 (a __vectorcall
// HVA: XMMatrixMultiply hands back four rows in xmm0-xmm3). A call or a leaving jump ends the walk (the registers are the
// callee's / nobody's after it); a `ret` passes them on, which the plain x64 ABI never relies on: not counted.
uint8_t Mod::hvaFlow(const Site& s) {
    uint8_t out = 0;
    std::unordered_map<uint32_t, uint8_t> seen;
    std::vector<std::pair<uint32_t, uint8_t>> st{ { s.next, 7 } };
    size_t budget = 2000;
    DI d;
    while (!st.empty()) {
        auto [a, alive] = st.back(); st.pop_back();
        while (alive) {
            if (!budget--) return out;
            uint8_t& sn = seen[a];
            if ((sn & alive) == alive) break;
            sn |= alive;
            if (!dec.at(a, d)) return out;
            out |= d.rdX & alive;
            // (rows handed on untouched: after a call these registers hold nothing but its result, so a function that reads one
            //  on entry gets it -- XMMatrixMultiply(XMMatrixAffineTransformation2D(..), m) only ever moves the row it needs the register of)
            // (only to one that takes a whole matrix: a single register may as well be the caller's own, kept over a callee /GL knows not to touch it)
            if (d.k == IK::Call && d.target != 0xFFFFFFFFu && entries.count(d.target) && entryXmm(d.target) == 15) out |= alive;
            if (d.k == IK::Call || d.k == IK::CallInd || d.k == IK::Ret || d.k == IK::Stop || d.k == IK::JmpInd) break;
            alive &= (uint8_t)~d.wrX;
            if (d.k == IK::Jmp) { if (d.target == 0xFFFFFFFFu || !owns(s.caller, d.target)) break; a = d.target; continue; }
            if (d.k == IK::Jcc && d.target != 0xFFFFFFFFu) st.push_back({ d.target, alive });
            a += d.size;
        }
    }
    return out;
}

void Mod::solve() {
    std::vector<std::pair<uint32_t, uint8_t>> work;
    char reason = 'c';
    auto mark = [&](uint32_t f, uint8_t k) {
        why.emplace(f, reason);
        uint8_t& u = used[f];
        if ((u & k) == k) return;
        uint8_t add = k & ~u;
        u |= k;
        work.push_back({ f, add });
    };
    auto markW8 = [](uint8_t k) { return (uint8_t)(k | ((k & U_INT) ? U_W8 | U_R : 0)); };   // unknown callers: the width is not known
    reason = 'e';
    // A function whose callers are unknown (its address escapes, or nothing here calls it) is read as returning what
    // it itself computes: a write to rax that reaches `ret` (`mov eax, 1`, `lea rax, [..]`, `sete al`), or a callee's
    // result handed on by a tail jump. A function that returns only what a callee left behind (`call g; add rsp, 28h;
    // ret`) is read only when that callee's result is read by someone else; one that leaves nothing in rax is void.
    prof::Mark pm;
    pm("retuse:flow-defs");
    for (auto& [root, v] : defs) {
        for (auto& [next, k] : v) {
            uint8_t r = flow({ root, 0, next });
            uint8_t ret = (r >> kFlow) & k & ~(r & 3);
            if (ret) deliberate[root] |= ret;
        }
    }
    // The result of `call [import]` / `call reg` that reaches `ret`: an import whose prototype returns a value is the
    // function's result even when nothing reads it on the way; a call through a pointer (callee unknown) only when the code
    // read it as a pointer (`test rax, rax`, a base register) -- a value left in rax by a void function's last call is not.
    pm("retuse:flow-calldefs");
    for (auto& [root, v] : callDefs) {
        for (auto& [next, k] : v) {
            uint8_t r = flow({ root, 0, next });
            bool known = (k & U_W8) != 0;
            uint8_t ret = (r >> kFlow) & (k & 3) & (known ? 3 : (r & U_W8 ? 3 : 0));
            // `call [__imp_X]` then only the epilogue: `return X(..)` would have been `jmp [__imp_X]` (MSVC /O1 tail-calls it),
            // so the source called X for its effect and its result is a leftover -- unless an unknown caller may read it
            if (ret && known && pureEpilogue(root, next)) deliberateEpi[root] |= ret;
            else if (ret) deliberate[root] |= ret;
        }
    }
    std::unordered_set<uint32_t> unknown;
    for (auto& s : sites) called.insert(s.callee);
    for (auto& [c, v] : dep) for (auto& e : v) called.insert(e.first);
    reason = 'e';
    auto delibAll = [&](uint32_t e) { uint8_t k = 0; auto a = deliberate.find(e); if (a != deliberate.end()) k |= a->second;
                                      auto b = deliberateEpi.find(e); if (b != deliberateEpi.end()) k |= b->second; return k; };
    for (uint32_t e : escaped) { unknown.insert(e); mark(e, U_FLT | markW8(delibAll(e))); }
    reason = 'n';
    for (uint32_t e : entries) if (!called.count(e)) { unknown.insert(e); mark(e, U_FLT | markW8(delibAll(e))); }
    reason = 'd';
    for (auto& [root, k] : deliberate) if (called.count(root)) mark(root, k);   // kept: what flows into it is used too
    reason = 'c';
    pm("retuse:flow-sites");
    std::vector<uint8_t> siteFlow; siteFlow.reserve(sites.size());
    for (auto& s : sites) {
        uint8_t r = flow(s);
        siteFlow.push_back(r);
        if (r & (U_INT | U_FLT)) mark(s.callee, r & (U_INT | U_FLT | U_W8 | U_R));
        if (r >> kFlow) {
            uint8_t kk = (uint8_t)((r >> kFlow) | U_W8 | U_R);   // (a width read of the caller's own callers reaches the callee through it)
            dep[s.caller].push_back({ s.callee, kk }); flowDep[s.caller].push_back({ s.callee, kk });
        }
    }
    // an exported function or the entry point is an API boundary: what its tail jump returns counts as read; any other
    // function (a callback, a vtable slot) that tail-jumps is judged like one that calls and returns (below)
    reason = 't';
    pm("retuse:propagate");
    for (uint32_t u : unknown) {
        auto it = tailDep.find(u);
        if (it == tailDep.end() || it->second.empty()) continue;
        if (im.exports.count(u) || u == entryRva) mark(u, U_INT | U_W8 | U_R);
        else for (uint32_t g : it->second) flowDep[u].push_back({ g, (uint8_t)(U_INT | U_FLT | U_W8 | U_R) });
    }
    auto propagate = [&]() {
        while (!work.empty()) {   // a caller whose result is used uses what flows into its return
            auto [c, k] = work.back(); work.pop_back();
            auto it = dep.find(c);
            if (it == dep.end()) continue;
            for (auto& [f, kk] : it->second) if (kk & k) mark(f, kk & k);
        }
    };
    propagate();
    // upward: an unknown-caller function that hands on a callee's result, when that result is read elsewhere
    reason = 'u';
    for (bool ch = true; ch;) {
        ch = false;
        for (uint32_t u : unknown) {
            if (used[u] & U_INT) continue;
            auto fd = flowDep.find(u);
            if (fd == flowDep.end()) continue;
            for (auto& [g, kk] : fd->second)
                if ((kk & U_INT) && (used[g] & U_INT)) { mark(u, U_INT | U_W8 | U_R); ch = true; break; }
        }
        propagate();
    }
    // readUsed: only reads -- by a direct caller's code (flow), by an unknown caller (an escaped / uncalled / exported
    // function), and through a caller that hands the result on to a caller that reads it. A result a function computes
    // on purpose that nobody reads is not read here (behavecmp compares a result only where something reads it)
    {
        std::vector<std::pair<uint32_t, uint8_t>> w2;
        auto mark2 = [&](uint32_t f, uint8_t k) { uint8_t& u = readUsed[f]; if ((u & k) == k) return; uint8_t add = k & ~u; u |= k; w2.push_back({ f, add }); };
        for (uint32_t e : unknown) mark2(e, U_INT | U_FLT | U_W8 | U_R);
        for (size_t i = 0; i < sites.size(); ++i) if (siteFlow[i] & (U_INT | U_FLT)) mark2(sites[i].callee, siteFlow[i] & (U_INT | U_FLT | U_W8 | U_R));
        for (size_t i = 0; i < sites.size(); ++i) if ((siteFlow[i] & (U_INT | U_R)) == (U_INT | U_R)) directRead.insert(sites[i].callee);
        for (const Site& s : sites) if (uint8_t k = readsAtOnce(s)) atOnce[s.callee] |= k;
        std::vector<uint32_t> more;
        for (auto& [f, k] : atOnce) if (k == U_FLT) more.push_back(f);
        while (!more.empty()) {
            uint32_t f = more.back(); more.pop_back();
            if (!fltAtOnce.insert(f).second) continue;
            auto td = tailDep.find(f);
            if (td != tailDep.end()) for (uint32_t t : td->second) if (auto ao = atOnce.find(t); ao == atOnce.end() || ao->second == U_FLT) more.push_back(t);
        }
        while (!w2.empty()) {
            auto [c, k] = w2.back(); w2.pop_back();
            auto it = dep.find(c); if (it == dep.end()) continue;
            for (auto& [f, kk] : it->second) if (kk & k) mark2(f, kk & k);
        }
    }
}

} // namespace

// REVERSEME_DC_READABLE_VOID: unset or "0" = readable output keeps the written return (as IDA prints it); "a" = void where every
// direct caller ignores the result (99% of those are void in the source, but IDA keeps them __int64: the agreement gate loses 0.2);
// anything else ("1") = the compilable-mode analysis for every function.
bool ReadableVoidAll() { const char* e = getenv("REVERSEME_DC_READABLE_VOID"); return e && e[0] && strcmp(e, "0") != 0 && strcmp(e, "a") != 0; }
bool ReadableVoidCallersIgnore() { const char* e = getenv("REVERSEME_DC_READABLE_VOID"); return e && strcmp(e, "a") == 0; }
static bool g_voidUnread = ReadableVoidAll();
void SetVoidUnreadReturns(bool on) { g_voidUnread = on; }
bool VoidUnreadReturns() { return g_voidUnread; }

namespace {
// The module scan, built once per image (callers hold the lock).
Mod& ModFor(const Image& im) {
    static std::unordered_map<const Image*, std::unique_ptr<Mod>> mods;
    auto& m = mods[&im];
    if (!m) {
        m.reset(new Mod(im));
        { prof::Scope ps("retuse:discover"); m->discover(); }
        { prof::Scope ps("retuse:solve"); m->solve(); }
        { prof::Scope ps("retuse:hva"); m->fillHvaRows(); }
        static const bool say = getenv("REVERSEME_DEVIRT_PROGRESS") != nullptr;
        if (say) fprintf(stderr, "[warm] program scan: %zu instructions, %zu entries, %zu sites, %zu escaped, %zu argSet, %zu defs; %.0f MB\n", m->dec.count(), m->entries.size(), m->sites.size(), m->escaped.size(), m->argSet.size(), m->defs.size(), mem::Own() / 1048576.0);
        m->dec.forget();      // every instruction of the program: a gigabyte for a 90 MB one. Single questions later decode what they need again.
        mem::GiveBack();
        if (say) fprintf(stderr, "[warm] program scan kept: %.0f MB\n", mem::Own() / 1048576.0);
    }
    return *m;
}
std::mutex g_modMu;
} // namespace

RetUseInfo ReturnUse(const Image& im, uint32_t rva) {
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod* m = &ModFor(im);
    RetUseInfo r;
    // not a function this pass knows, or one nothing here calls (dead, or reached in a way the scan misses:
    // its result is unknown, never `void` with the body gone): assume read
    if (!m->entries.count(rva)) return r;
    auto it = m->used.find(rva);
    uint8_t u = it == m->used.end() ? 0 : it->second;
    { auto w = m->why.find(rva); if (w != m->why.end()) r.why = w->second; }
    if (!(u & U_INT)) r.why = m->called.count(rva) || m->escaped.count(rva) ? (m->escaped.count(rva) ? 'x' : 'a') : 'u';   // unread: a callers ignore it / x escaped / u no direct caller
    r.intRead = (u & U_INT) != 0;
    r.intReallyRead = (u & U_R) != 0 && (u & U_INT) != 0;   // (U_R rides along with a FLOAT flow through a caller's own return: no rax read)
    r.intWide = (u & U_W8) != 0 || !(u & U_R);
    r.fltRead = (u & U_FLT) != 0;
    r.loadInit = m->loadInit.count(rva) != 0;
    r.fltAtOnce = m->fltAtOnce.count(rva) != 0;
    { auto rd = m->readUsed.find(rva); uint8_t k = rd == m->readUsed.end() ? 0 : rd->second; r.callersRead = (k & U_INT) != 0; r.directRead = m->directRead.count(rva) != 0; { auto ao = m->atOnce.find(rva); r.onlyIntAtOnce = ao != m->atOnce.end() && ao->second == U_INT; } r.callersReadWide = (k & U_W8) != 0 || !(k & U_R); }
    if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] retuse 0x%X used %02X why %c deliberate %02X escaped %d called %d callersRead %02X\n", rva, u, r.why ? r.why : '-',
        m->deliberate.count(rva) ? m->deliberate[rva] : 0, (int)m->escaped.count(rva), (int)m->called.count(rva), m->readUsed.count(rva) ? m->readUsed[rva] : 0);
    return r;
}


std::vector<uint32_t> ResultsCallersIgnore(const Image& im) {
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod& m = ModFor(im);
    std::vector<uint32_t> out;
    for (uint32_t e : m.entries) {
        auto it = m.used.find(e);
        if ((it == m.used.end() || !(it->second & U_INT)) && m.called.count(e) && !m.escaped.count(e)) out.push_back(e);
    }
    std::sort(out.begin(), out.end());
    return out;
}

void PrimeReturnUse(const Image& im) {
    { std::lock_guard<std::mutex> lk(g_modMu); ModFor(im); }
    ReturnsPair(im, 0);      // (its table is made with the first question)
}

bool CallerSetsArg(const Image& im, uint32_t rva, int slot) {
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod& m = ModFor(im);
    return slot >= 0 && slot < 4 && m.argSet.count((uint64_t)rva << 2 | (uint64_t)slot) != 0;
}

bool HasDirectCallers(const Image& im, uint32_t rva) {
    std::lock_guard<std::mutex> lk(g_modMu);
    return ModFor(im).called.count(rva) != 0;
}

size_t DirectCallSites(const Image& im, uint32_t rva) {
    std::lock_guard<std::mutex> lk(g_modMu);
    size_t n = 0; for (auto& s : ModFor(im).sites) n += s.callee == rva;
    return n;
}

bool EntryCopiesArgNarrow(const Image& im, uint32_t rva, int slot, int width) {
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod& m = ModFor(im);
    if (slot < 0 || slot >= 4) return false;
    auto it = m.paramMovNarrow.find((uint64_t)rva << 2 | (uint64_t)slot);
    return it != m.paramMovNarrow.end() && it->second == width;
}

int EntryExtendsArgNarrow(const Image& im, uint32_t rva, int slot, int width) {
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod& m = ModFor(im);
    if (slot < 0 || slot >= 4) return 0;
    auto it = m.paramExtNarrow.find((uint64_t)rva << 2 | (uint64_t)slot);
    if (it == m.paramExtNarrow.end() || (it->second & 0x7F) != width) return 0;
    return it->second & 0x80 ? 2 : 1;
}

bool CallersSetArgNarrow(const Image& im, uint32_t rva, int slot, int width) {
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod& m = ModFor(im);
    if (slot < 0 || slot >= 16 || (width != 1 && width != 2)) return false;
    auto sn = m.siteN.find(rva);
    if (sn == m.siteN.end() || sn->second < 2) return false;
    if (slot >= 4) {   // a stack argument: the callers' stores into its slot
        auto st = m.stkNarrow[width - 1].find((uint64_t)rva << 4 | (uint64_t)slot);
        return st != m.stkNarrow[width - 1].end() && (uint64_t)st->second * 4 >= (uint64_t)sn->second * 3;
    }
    auto it = m.argNarrow[width - 1].find((uint64_t)rva << 2 | (uint64_t)slot);
    return it != m.argNarrow[width - 1].end() && (uint64_t)it->second * 4 >= (uint64_t)sn->second * 3;
}

bool CallersExtendArgNarrow(const Image& im, uint32_t rva, int slot, int width) {
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod& m = ModFor(im);
    if (slot < 0 || slot >= 4 || (width != 1 && width != 2)) return false;
    auto sn = m.siteN.find(rva);
    if (sn == m.siteN.end() || sn->second < 1) return false;
    auto it = m.argExt[width - 1].find((uint64_t)rva << 2 | (uint64_t)slot);
    if (it != m.argExt[width - 1].end() && (uint64_t)it->second * 4 >= (uint64_t)sn->second * 3) return true;
    // (a byte parameter: the callers' byte-sized writes of any kind together -- constants `mov dl, 1` beside widened loads)
    if (width == 1) { auto b = m.argByte.find((uint64_t)rva << 2 | (uint64_t)slot); if (b != m.argByte.end() && (uint64_t)b->second * 4 >= (uint64_t)sn->second * 3) return true; }
    return false;
}

int CallersArgWidth(const Image& im, uint32_t rva, int slot) {
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod& m = ModFor(im);
    if (slot < 0 || slot >= 4) return 0;
    auto sn = m.siteN.find(rva);
    if (sn == m.siteN.end() || sn->second < 1) return 0;
    uint64_t key = (uint64_t)rva << 2 | (uint64_t)slot;
    for (int i = 0; i < 3; ++i) {
        auto a = m.argNarrow[i].find(key), x = m.argExact[i].find(key);
        if (a != m.argNarrow[i].end() && x != m.argExact[i].end() && x->second && (uint64_t)a->second * 4 >= (uint64_t)sn->second * 3) return i == 2 ? 4 : i + 1;
    }
    return 0;
}

bool CallersPassSixArgs(const Image& im, uint32_t rva) {
    std::lock_guard<std::mutex> lk(g_modMu);
    return ModFor(im).sixArgs.count(rva) != 0;
}

bool CallersEndWithInt3(const Image& im, uint32_t rva) {
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod& m = ModFor(im);
    size_t n = 0, cc = 0;
    for (auto& st : m.sites) {
        if (st.callee != rva) continue;
        ++n;
        if (im.valid(st.next, 1) && im.img[st.next] == 0xCC) ++cc;
    }
    return n >= 1 && cc * 4 >= n * 3;
}

bool CallersSetArgFresh(const Image& im, uint32_t rva, int slot) {
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod& m = ModFor(im);
    if (slot < 0 || slot >= 4) return false;
    auto sn = m.siteN.find(rva);
    // (one site is enough: written there and not read again before the call, the register is an argument -- the one
    //  caller `mov rcx, [rcx+0A90h]; jmp sub_140956F90` of a `ret` stub lost its argument)
    if (sn == m.siteN.end() || sn->second < 1) return false;
    auto it = m.argFresh.find((uint64_t)rva << 2 | (uint64_t)slot);
    if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] argfresh 0x%X slot %d sites %u fresh %u\n", rva, slot, sn == m.siteN.end() ? 0u : (unsigned)sn->second, it == m.argFresh.end() ? 0u : (unsigned)it->second);
    return it != m.argFresh.end() && (uint64_t)it->second * 4 >= (uint64_t)sn->second * 3;   // >= 75% of the direct sites
}

int CallerXmmArgWidth(const Image& im, uint32_t rva, int slot) {
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod& m = ModFor(im);
    if (slot < 0 || slot >= 4) return 0;
    uint64_t key = (uint64_t)rva << 2 | (uint64_t)slot;
    bool f = m.argX4.count(key) != 0, d = m.argX8.count(key) != 0;
    return f && !d ? 4 : d && !f ? 8 : 0;
}

// One pass over every direct call site. Part of the module scan (ModFor), not of the first question: each forked worker would do it again.
void Mod::fillHvaRows() {
    std::unordered_map<uint32_t, uint8_t> rd;
    for (auto& st : sites) { uint8_t r = hvaFlow(st); if (r) rd[st.callee] |= r; }
    for (auto& [c, r] : rd) { int n = 1; while (n <= 3 && (r & (1u << (n - 1)))) ++n; if (n > 1) hvaRows[c] = n; }
}

int HvaRowsRead(const Image& im, uint32_t rva) {
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod& m = ModFor(im);
    auto it = m.hvaRows.find(rva);
    if (it != m.hvaRows.end()) return it->second;
    return 0;
}

// What becomes of rdx after a call: 1 the caller reads it, 2 it is still there when the caller returns, and rax with it (the pair is
// handed on whole). `set`: after an instruction that wrote rdx: any call or jump away takes it as an argument, and rax does not
// matter. `straight`: ... whose flags may be what it was for: no branch may follow.
uint8_t Mod::rdxFlow(const Site& s) { return walkRdx(s, false, false); }
uint8_t Mod::walkRdx(const Site& s, bool set, bool straight) {
    uint8_t out = 0; std::unordered_set<uint32_t> seen; std::vector<uint32_t> st{ s.next }; size_t budget = 2000; DI d; bool raxGone = false;   // (on any path so far: only makes "handed on" rarer)
    while (!st.empty() && budget) {
        uint32_t a = st.back(); st.pop_back();
        while (budget && seen.insert(a).second) {
            --budget;
            if (!dec.at(a, d)) break;
            if ((d.argRd & 2) || (straight && d.k == IK::Jcc)) return 1;
            if (d.k == IK::Ret) { if (!raxGone) out |= 2; break; }
            if (set && (d.k == IK::Call || d.k == IK::CallInd || d.k == IK::JmpInd || (d.k == IK::Jmp && (d.target == 0xFFFFFFFFu || !owns(s.caller, d.target))))) return 1;
            if (!set && (d.wrInt || d.wrIntPart)) raxGone = true;
            // (a register handed on untouched to a function that reads it on entry is an argument made of the result)
            if (d.k == IK::Call && d.target != 0xFFFFFFFFu && !IsChkstk(im, d.target)) { if (entryReadsRdx(d.target)) return 1; break; }
            if (d.k == IK::CallInd || d.k == IK::Stop || d.k == IK::JmpInd || (d.k == IK::Call && d.target == 0xFFFFFFFFu)) break;
            if (d.argWr & 2) break;
            if (d.k == IK::Jmp) { if (d.target == 0xFFFFFFFFu || !owns(s.caller, d.target)) break; a = d.target; continue; }
            if (d.k == IK::Jcc && d.target != 0xFFFFFFFFu && owns(s.caller, d.target)) st.push_back(d.target);
            a += d.size;
        }
    }
    return out;
}
bool Mod::entryReadsRdx(uint32_t f) {   // on the straight way in, before anything is called
    DI d; for (uint32_t a = f, k = 0; k < 40 && dec.at(a, d); ++k, a += d.size) {
        if (d.argRd & 2) return true;
        if ((d.argWr & 2) || (d.k != IK::Other && !(d.k == IK::Call && IsChkstk(im, d.target)))) return false;
    }
    return false;
}

bool HasRust(const Image& im) { std::lock_guard<std::mutex> lk(g_modMu); return RustIn(im); }

std::string RustLocation(const Image& im, uint32_t rva) {
    if ((rva & 7) || !im.valid(rva, 24)) return "";
    const uint64_t p = im.u64(rva), n = im.u64(rva + 8), lc = im.u64(rva + 16); const uint32_t line = (uint32_t)lc, col = (uint32_t)(lc >> 32), at = im.vaToRva(p);
    if (at == 0xFFFFFFFFu || n < 4 || n > 1024 || !line || line > 1000000 || !col || col > 10000 || !im.valid(at, (uint32_t)n)) return "";
    std::string s((const char*)im.ptr(at), (size_t)n); if (s.compare(s.size() - 3, 3, ".rs") != 0) return "";
    for (unsigned char c : s) if (c < 0x20 || c == 0x7F) return "";
    if (const size_t cut = s.find_last_of("/\\"); cut != s.npos) s = s.substr(cut + 1);
    if (s.find("*/") != s.npos) return "";
    return s + ":" + std::to_string(line) + ":" + std::to_string(col);
}

// library/core/src/fmt/mod.rs: pieces of text with their length in front, places for arguments (0xC0 | which fields follow), 0 at the end.
bool RustTemplate(const Image& im, uint32_t rva, std::string& out) {
    out.clear(); bool text = false, place = false;
    for (uint32_t at = rva; out.size() < 4096 && im.isReadOnlyData(at) && im.valid(at, 3);) {
        const uint8_t n = im.img[at++];
        if (!n) return text && place;
        if (n > 0x80 && n < 0xC0) return false;
        if (n >= 0xC0) { at += (n & 1 ? 4 : 0) + (n & 2 ? 2 : 0) + (n & 4 ? 2 : 0) + (n & 8 ? 2 : 0); out += "{}"; place = true; continue; }
        uint32_t len = n; if (n == 0x80) { len = im.img[at] | im.img[at + 1] << 8; at += 2; }
        if (!len || !im.valid(at, len)) return false;
        for (uint32_t i = 0, more = 0; i < len; ++i) {
            const uint8_t c = im.img[at + i];
            if (more ? (c & 0xC0) != 0x80 : c == 0x7F || (c < 0x20 && c != '\n' && c != '\t' && c != '\r') || (c >= 0x80 && (c < 0xC2 || c > 0xF4))) return false;
            more = more ? more - 1 : c >= 0xF0 ? 3 : c >= 0xE0 ? 2 : c >= 0xC2 ? 1 : 0; if (i + 1 == len && more) return false;
        }
        out.append((const char*)im.ptr(at), len); at += len; text = true;
    }
    return false;
}

bool ReturnsPair(const Image& im, uint32_t rva) {
    if (!HasRust(im)) return false;
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod& m = ModFor(im);
    static const bool trace = getenv("REVERSEME_DC_TRACE") != nullptr;
    if (!m.havePairs) {
        std::unordered_map<uint32_t, std::vector<uint32_t>> gives;   // caller -> the callees whose rdx it hands on
        std::vector<uint32_t> work; auto mark = [&](uint32_t f, const char* why, uint32_t at) { if (!m.pairs.insert(f).second) return; work.push_back(f); if (trace) fprintf(stderr, "[dc] pair 0x%X %s 0x%X\n", f, why, at); };
        for (auto& st : m.sites) { const uint8_t r = m.rdxFlow(st); if (r & 1) mark(st.callee, "read after the call before", st.next); else if (r & 2) gives[st.caller].push_back(st.callee); }
        // no compiler writes a register for nothing: a value put in rdx that nothing reads before the function returns is a result
        // (what is only called through a trait's table has no caller to ask)
        for (auto& w : m.rdxSets) if (!m.pairs.count(w.caller) && m.rdxResult(w)) mark(w.caller, "set before", w.next);
        for (auto& [f, to] : m.tailDep) { auto& g = gives[f]; g.insert(g.end(), to.begin(), to.end()); }
        while (!work.empty()) { const uint32_t f = work.back(); work.pop_back(); auto g = gives.find(f); if (g != gives.end()) for (uint32_t c : g->second) mark(c, "handed on by", f); }
        m.havePairs = true;
    }
    if (!m.pairs.count(rva) && !m.isEntry(rva) && !im.pdataAt(rva) && m.asked.insert(rva).second) {   // a leaf without unwind data that nothing calls directly
        std::unordered_set<uint32_t> seen; std::vector<uint32_t> st{ rva }; DI d; size_t left = 400;
        while (!st.empty() && left) { uint32_t a = st.back(); st.pop_back();
            while (left && seen.insert(a).second && m.dec.at(a, d)) { --left;
                if (d.setRdx && m.rdxResult({ rva, d.flags, a + d.size })) { m.pairs.insert(rva); left = 0; break; }
                if (d.k == IK::Ret || d.k == IK::Stop || d.k == IK::JmpInd) break;
                if ((d.k == IK::Jcc || d.k == IK::Jmp) && d.target != 0xFFFFFFFFu && m.owns(rva, d.target)) st.push_back(d.target);
                if (d.k == IK::Jmp) break; a += d.size; } }
    }
    return m.pairs.count(rva) != 0;
}

bool ArgPtrEvidence(const Image& im, uint32_t rva, int slot) {
    std::lock_guard<std::mutex> lk(g_modMu);
    Mod& m = ModFor(im);
    return slot >= 0 && slot < 4 && m.argPtr.count((uint64_t)rva << 2 | (uint64_t)slot) != 0;
}

} // namespace dc
