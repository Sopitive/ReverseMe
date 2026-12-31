// EmitBytesPrim.cpp — library primitives stay original bytes: libc/CRT string and memory routines, the CRT
// start-up chain, stack probes. A C compiler may turn a copy loop into a call to itself, and a harness stubs them.
// Found by name (store names, signature names), by pattern (rep string instructions, SSE2/AVX compare-and-mask
// loops) and by a user list.
#include "EmitBytes.h"
#include "EmitUtil.h"
#include "dc/Image.h"
#include "dc/Lift.h"
#include <capstone/capstone.h>
#include <regex>

namespace emitall {

namespace {

// (__security_check_cookie has a register contract C cannot keep: it touches only rcx and the flags, and the /GS
// epilogue that calls it already holds the return value in rax. Recompiled, clang used rax as a temporary
// (`mov rax, rcx; shr rax, 48`), so every byte-preserved /GS function returned 0 -- haloreach's object-function
// handler sub_1804B9554 then said "not mine", the evaluator recursed on a self-referencing function until the
// AUDIO thread's stack overflowed, and the main thread waited forever for it at the end of a game.)
bool PrimitiveName(const std::string& n) {
    static const std::regex re(
        "(^|_)(mem(cpy|move|set|cmp|chr|icmp)|str(len|nlen|cpy|ncpy|cmp|ncmp|chr|rchr|str|cat|ncat|icmp|nicmp|spn|cspn|pbrk|dup)|"
        "stricmp|wcs[a-z_]*|wmem[a-z]*|wcsicmp|tolower|toupper)(_s)?(_[0-9A-Fa-f]{8,})?$|"
        "^_*(chkstk|alloca_probe|alloca_probe_16|alloca_probe_8)(_[0-9A-Fa-f]{8,})?$|"
        "^_*scrt_|_DllMainCRTStartup|^_*CRT_INIT|isa_available_init|^_*favor|^_*isa_available|^_*security_init_cookie|^_*security_check_cookie|"
        "^_*vec_(ctor|dtor)|^_*(eh_)?vector_(constructor|destructor)_iterator|^_*report_gsfailure|^_*GSHandler|^_*rm|"
        "^_*(initterm|dyn_tls)|memcpy_repmovs|_erms|_avx|^_*RTC_|^_*guard_",
        std::regex::icase | std::regex::optimize);
    return std::regex_search(n, re);
}

// True if `target` is (transitively, via single-jmp thunks) a register-passthrough `jmp reg` dispatch stub.
// MSVC's apiset/CFG machinery puts the resolved proc in a register, then tail-calls through a chain of
// `jmp <thunk>` ... `jmp rax` stubs; such a thunk cannot be expressed in C without clobbering that register
// (dc renders `jmp reg` as `((fn)0)()`, which clang compiles to `xor eax,eax; jmp rax` -- a call through NULL
// that also destroys the carried pointer). So a single-`jmp` thunk whose chain ends in `jmp reg` is itself a
// register-passthrough primitive and must stay original bytes.
static bool ChainEndsInJmpReg(csh cs, cs_insn* ci, const dc::Image& im, uint64_t base, uint64_t target, int depth) {
    if (depth > 8 || target < base) return false;
    uint32_t rva = (uint32_t)(target - base);
    if (!im.isExec(rva)) return false;
    const uint8_t* p = im.ptr(rva); if (!p) return false;
    size_t left = 16; uint64_t addr = target;
    if (!cs_disasm_iter(cs, &p, &left, &addr, ci) || ci->id != X86_INS_JMP || ci->detail->x86.op_count != 1) return false;
    const cs_x86_op& o = ci->detail->x86.operands[0];
    if (o.type == X86_OP_REG) return true;                                   // jmp reg -- the dispatch stub
    if (o.type == X86_OP_IMM) return ChainEndsInJmpReg(cs, ci, im, base, (uint64_t)o.imm, depth + 1);   // jmp <thunk>
    if (o.type == X86_OP_MEM && o.mem.base == X86_REG_RIP && o.mem.index == X86_REG_INVALID) {   // jmp qword [rip+disp]: routed
        uint64_t cellVa = addr + o.mem.disp;                                 // through __guard_dispatch_icall_fptr; follow the cell's target
        uint32_t cellRva = cellVa >= base ? (uint32_t)(cellVa - base) : 0xFFFFFFFFu;
        if (cellRva == 0xFFFFFFFFu || !im.valid(cellRva, 8)) return false;
        return ChainEndsInJmpReg(cs, ci, im, base, im.u64(cellRva), depth + 1);   // an import thunk's cell holds a hint RVA (< base) -> false
    }
    return false;                                                           // other indirect -- not a passthrough
}

} // namespace

// kind of primitive r is ("" = none), by its machine code
static std::string PrimitiveCode(csh cs, cs_insn* ci, const dc::Image& im, uint32_t b, uint32_t e, uint64_t base) {
    if (e - b > 4096 || e <= b) return {};
    const uint8_t* p = im.ptr(b); size_t left = e - b; uint64_t addr = base + b;
    bool rep = false, mask = false, cmp = false, vec = false, jmpReg = false;
    uint64_t jmpDirect = 0;   // target of a leading `jmp rel32` (a tail-call thunk), to follow for a dispatch chain
    uint64_t jmpMem = 0;      // cell VA of a leading `jmp qword [rip+disp]` (the CFG dispatch routed through a cell)
    int ninsn = 0;
    while (cs_disasm_iter(cs, &p, &left, &addr, ci)) {
        ++ninsn;
        if (ninsn == 1 && ci->id == X86_INS_JMP && ci->detail->x86.op_count == 1) {
            const cs_x86_op& j = ci->detail->x86.operands[0];
            if (j.type == X86_OP_REG) jmpReg = true;
            else if (j.type == X86_OP_IMM) jmpDirect = (uint64_t)j.imm;
            else if (j.type == X86_OP_MEM && j.mem.base == X86_REG_RIP && j.mem.index == X86_REG_INVALID) jmpMem = addr + j.mem.disp;   // addr past the insn
        }
        switch (ci->id) {
        case X86_INS_MOVSB: case X86_INS_MOVSW: case X86_INS_MOVSD: case X86_INS_MOVSQ:
        case X86_INS_STOSB: case X86_INS_STOSW: case X86_INS_STOSD: case X86_INS_STOSQ:
        case X86_INS_CMPSB: case X86_INS_CMPSW: case X86_INS_CMPSD: case X86_INS_CMPSQ:
        case X86_INS_SCASB: case X86_INS_SCASW: case X86_INS_SCASD: case X86_INS_SCASQ:
            if (ci->detail->x86.prefix[0] == X86_PREFIX_REP || ci->detail->x86.prefix[0] == X86_PREFIX_REPNE) {
                // movsd/cmpsd also name SSE scalar forms (no operands in the string form)
                if (ci->detail->x86.op_count == 2 && ci->detail->x86.operands[0].type == X86_OP_REG && ci->id == X86_INS_MOVSD) break;
                rep = true;
            }
            break;
        case X86_INS_PMOVMSKB: case X86_INS_VPMOVMSKB: mask = true; break;
        case X86_INS_PCMPEQB: case X86_INS_VPCMPEQB: case X86_INS_PCMPEQW: case X86_INS_VPCMPEQW: case X86_INS_PCMPISTRI: case X86_INS_PMINUB: case X86_INS_VPMINUB: cmp = true; break;
        case X86_INS_VMOVDQU: case X86_INS_VMOVDQA: case X86_INS_VMOVUPS: vec = true; break;   // AVX copy loops (SSE moves are everywhere)
        default: break;
        }
    }
    if (jmpReg && ninsn == 1) return "indirect-jump";   // `jmp rax`: the CFG dispatch stub; the target is in a register the caller set, C cannot take it
    if (jmpDirect && ninsn == 1 && ChainEndsInJmpReg(cs, ci, im, base, jmpDirect, 0))
        return "indirect-jump";   // `jmp <thunk>` chaining to a `jmp reg` dispatch: also register-passthrough, C cannot preserve it
    if (jmpMem && ninsn == 1) {   // `jmp [__guard_dispatch_icall_fptr]` chaining to a `jmp reg` dispatch: same, keep bytes
        uint32_t cellRva = jmpMem >= base ? (uint32_t)(jmpMem - base) : 0xFFFFFFFFu;
        if (cellRva != 0xFFFFFFFFu && im.valid(cellRva, 8) && ChainEndsInJmpReg(cs, ci, im, base, im.u64(cellRva), 0)) return "indirect-jump";
    }
    // (no "rep-string" class: a small function with `rep stos/movs` is as often game code -- a struct clear, zlib's gen_bitlen --
    //  and dc prints the instruction as its intrinsic, __stosd / __movsb, which MSVC compiles back to it. CRT routines are
    //  caught by name above.)
    (void)rep;
    if (mask && cmp && e - b <= 700) return "simd-compare";
    // (no "vector-copy" class: an unnamed AVX loop is printed as C like any function; the CRT's own copies match by name)
    (void)vec;
    return {};
}

void SelectPrimitives(const Ctx& c, const dc::Image& im, uint32_t entry, const std::string& userFile,
                      std::map<uint32_t, std::string>& out, const std::map<uint32_t, std::string>& extraNames, bool byName) {
    csh cs;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return;
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn* ci = cs_malloc(cs);
    std::set<uint32_t> startup;
    if (entry) {   // the start-up chain: the entry and its direct callees (small ones), two levels
        std::vector<uint32_t> cur{ entry };
        startup.insert(entry);
        for (int depth = 0; depth < 2; ++depth) {
            std::vector<uint32_t> nxt;
            for (uint32_t r : cur) {
                auto fr = im.fragmentsOf(r); uint32_t b = r, e = r + 1;
                if (!fr.empty()) { b = fr[0].first; e = fr[0].second; }
                const uint8_t* p = im.ptr(b); size_t left = e > b ? e - b : 0; uint64_t addr = c.base + b;
                while (left && cs_disasm_iter(cs, &p, &left, &addr, ci))
                    if ((ci->id == X86_INS_CALL || ci->id == X86_INS_JMP) && ci->detail->x86.op_count == 1 && ci->detail->x86.operands[0].type == X86_OP_IMM) {
                        uint32_t t = (uint32_t)(ci->detail->x86.operands[0].imm - c.base);
                        if (im.isFunctionStart(t) && !startup.count(t)) {
                            // "small ones": the CRT's start-up helpers are. An /MD exe's chain reaches the program's own
                            // main at depth 2 (mainCRTStartup -> __scrt_common_main_seh -> main); kept as original bytes
                            // it calls the rebuilt functions with the ORIGINAL's register assumptions (msvcfuzz seed 208:
                            // the rebuilt program printed another checksum, every C function behaving the same)
                            auto tf = im.fragmentsOf(t);
                            uint32_t tsz = tf.empty() ? 0 : tf[0].second - tf[0].first;
                            if (depth >= 1 && tsz > 0x300) continue;
                            startup.insert(t); nxt.push_back(t);
                        }
                    }
            }
            cur = nxt;
        }
    }
    for (auto& f : c.functions) {
        std::string why;
        auto n = c.names.find(f.begin);
        if (!byName) ;
        else if (n != c.names.end() && PrimitiveName(n->second)) why = "name";
        else { auto x = extraNames.find(f.begin); if (x != extraNames.end() && PrimitiveName(x->second)) why = "name"; }
        if (why.empty() && startup.count(f.begin)) why = "startup";
        if (why.empty() && im.isExec(f.begin)) {
            auto fr = im.fragmentsOf(f.begin);
            uint32_t b = f.begin, e = f.end;
            if (!fr.empty()) { b = fr[0].first; e = fr[0].second; }
            why = PrimitiveCode(cs, ci, im, b, e, c.base);
        }
        if (!why.empty() && !dc::IsChkstk(im, f.begin)) out[f.begin] = "primitive:" + why;
        else if (!why.empty()) out[f.begin] = "primitive:" + why;
    }
    cs_free(ci, 1); cs_close(&cs);
    if (!userFile.empty()) {
        std::ifstream in(userFile); std::string l;
        while (std::getline(in, l)) {
            size_t p = l.find_first_not_of(" \t"); if (p == std::string::npos || l[p] == '#') continue;
            uint32_t r = ParseAddr(c, l.substr(p, l.find_first_of(" \t", p) - p));
            out[r] = "primitive:user";
        }
    }
}

} // namespace emitall
