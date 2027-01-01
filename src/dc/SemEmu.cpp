// dc/SemEmu.cpp — the "machine side" of the semantic check (Sem.h): the
// function's original bytes under Unicorn.
//
// libunicorn is loaded at run time with dlopen, so ReverseMe neither links nor
// vendors it. Search order: $REVERSEME_UNICORN (a path to libunicorn.so.2 /
// unicorn.dll), the system library (libunicorn.so.2 / libunicorn.so: the
// distribution's unicorn package -- no Python needed), a copy beside the program,
// and last, for older setups, a pip-installed copy in a <repo>/tools/.uvenv venv.
//
// Memory is mapped lazily: the first touch of any page maps it and fills it
// with SemWorld::initByte, so image pages carry the PE bytes and everything else
// the seeded cells. Calls are not executed: the `call` is stepped once to learn
// its target, then undone, recorded and "returned" from with seeded values. A
// fetch outside the function is a tail call (recorded, then returned from).
#include "dc/Sem.h"
#include "dc/Lift.h"
#include "dc/Passes.h"
#include "capstone/capstone.h"
#include <dlfcn.h>
#ifndef _WIN32
#include <glob.h>
#include <unistd.h>
#else
#include "compat/win/rm_win_extra.h"   // rmwin::ExePath (no <windows.h> outside win_posix/win_process)
#endif
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace dc {
const std::string* SemMemBuiltin(uint64_t va);

namespace {

// ---- the part of the Unicorn 2 C API we use (ABI from unicorn.h / x86.h) ----
typedef struct uc_struct uc_engine;
typedef size_t uc_hook;
enum { UC_ARCH_X86 = 4, UC_MODE_64 = 8, UC_PROT_ALL = 7 };
enum { UC_HOOK_INTR = 1, UC_HOOK_CODE = 4, UC_HOOK_MEM_UNMAPPED = 112, UC_HOOK_MEM_READ = 1024, UC_HOOK_MEM_WRITE = 2048, UC_HOOK_INSN_INVALID = 16384 };
enum { UC_MEM_FETCH_UNMAPPED = 21 };
enum {
    R_RAX = 35, R_RBX = 37, R_RCX = 38, R_RDX = 40, R_RSP = 44, R_RBP = 36, R_RSI = 43, R_RDI = 39,
    R_R8 = 106, R_R9 = 107, R_R10 = 108, R_R11 = 109, R_R12 = 110, R_R13 = 111, R_R14 = 112, R_R15 = 113,
    R_RIP = 41, R_XMM0 = 122, R_GS_BASE = 251,
};
const int kGpr[16] = { R_RAX, R_RCX, R_RDX, R_RBX, R_RSP, R_RBP, R_RSI, R_RDI, R_R8, R_R9, R_R10, R_R11, R_R12, R_R13, R_R14, R_R15 };

struct Api {
    int (*open)(int, int, uc_engine**) = nullptr;
    int (*close)(uc_engine*) = nullptr;
    int (*mem_map)(uc_engine*, uint64_t, size_t, uint32_t) = nullptr;
    int (*mem_write)(uc_engine*, uint64_t, const void*, uint64_t) = nullptr;
    int (*mem_read)(uc_engine*, uint64_t, void*, uint64_t) = nullptr;
    int (*reg_write)(uc_engine*, int, const void*) = nullptr;
    int (*reg_read)(uc_engine*, int, void*) = nullptr;
    int (*hook_add)(uc_engine*, uc_hook*, int, void*, void*, uint64_t, uint64_t, ...) = nullptr;
    int (*context_alloc)(uc_engine*, void**) = nullptr;
    int (*context_save)(uc_engine*, void*) = nullptr;
    int (*context_restore)(uc_engine*, void*) = nullptr;
    int (*context_free)(void*) = nullptr;
    int (*emu_start)(uc_engine*, uint64_t, uint64_t, uint64_t, size_t) = nullptr;
    int (*emu_stop)(uc_engine*) = nullptr;
    const char* (*strerror)(int) = nullptr;
    bool ok = false;
    std::string why;
};

const Api& GetApi() {
    static Api a;
    static bool tried = false;
    if (tried) return a;
    tried = true;
    std::vector<std::string> cands;
    if (const char* e = getenv("REVERSEME_UNICORN")) cands.push_back(e);
#ifdef _WIN32
    // unicorn.dll beside reverseme.exe or on PATH (LoadLibrary searches the exe's directory first),
    // last a pip-installed copy in tools/.uvenv (older setups).
    cands.push_back("unicorn.dll");
    std::string upDir;
    { std::string x = rmwin::ExePath(); if (!x.empty()) { x = x.substr(0, x.find_last_of("\\/")); upDir = x.substr(0, x.find_last_of("\\/")); } }
    for (const char* root : { (const char*)getenv("REVERSEME_ROOT"), (const char*)".", upDir.empty() ? nullptr : upDir.c_str() }) {
        if (!root) continue;
        cands.push_back(std::string(root) + "/tools/.uvenv/Lib/site-packages/unicorn/lib/unicorn.dll");
    }
#else
    cands.push_back("libunicorn.so.2"); cands.push_back("libunicorn.so");
    // beside the program (a release ships it there) and the repo's tools/.uvenv above build/ -- found from the program's
    // own path, so a GUI started from anywhere (no REVERSEME_ROOT, another working directory) still finds it
    std::string self;
    { char b[4096]; ssize_t n = readlink("/proc/self/exe", b, sizeof b - 1); if (n > 0) { b[n] = 0; self = b; } }
    std::string exeDir = self.empty() ? std::string() : self.substr(0, self.rfind('/'));
    if (!exeDir.empty()) { cands.push_back(exeDir + "/libunicorn.so.2"); cands.push_back(exeDir + "/lib/libunicorn.so.2"); }
    // the repo root is any ancestor of the program (build/reverseme, a snapshot in build/snapN/, a packaged tree's bin/)
    std::vector<std::string> roots;
    if (const char* r = getenv("REVERSEME_ROOT")) roots.push_back(r);
    roots.push_back(".");
    for (std::string d = exeDir; !d.empty() && roots.size() < 8; d = d.substr(0, d.rfind('/'))) { roots.push_back(d); if (d.rfind('/') == std::string::npos || d.rfind('/') == 0) break; }
    for (auto& rs : roots) {
        const char* root = rs.c_str();
        glob_t g; std::string pat = std::string(root) + "/tools/.uvenv/lib/python3*/site-packages/unicorn/lib/libunicorn.so.2";
        if (glob(pat.c_str(), 0, nullptr, &g) == 0) for (size_t i = 0; i < g.gl_pathc; ++i) cands.push_back(g.gl_pathv[i]);
        globfree(&g);
    }
#endif
    void* h = nullptr;
    for (auto& c : cands) if ((h = dlopen(c.c_str(), RTLD_NOW | RTLD_LOCAL))) break;
#ifdef _WIN32
    if (!h) { a.why = "unicorn.dll not found (put unicorn.dll next to reverseme.exe, or set REVERSEME_UNICORN=C:\\path\\unicorn.dll)"; return a; }
#else
    if (!h) { a.why = "libunicorn not found (install your distribution's unicorn package -- libunicorn.so.2 -- or set REVERSEME_UNICORN=/path/libunicorn.so.2)"; return a; }
#endif
    auto S = [&](const char* n) { return dlsym(h, n); };
    a.open = (decltype(a.open))S("uc_open"); a.close = (decltype(a.close))S("uc_close");
    a.mem_map = (decltype(a.mem_map))S("uc_mem_map"); a.mem_write = (decltype(a.mem_write))S("uc_mem_write");
    a.mem_read = (decltype(a.mem_read))S("uc_mem_read"); a.reg_write = (decltype(a.reg_write))S("uc_reg_write");
    a.reg_read = (decltype(a.reg_read))S("uc_reg_read"); a.hook_add = (decltype(a.hook_add))S("uc_hook_add");
    a.emu_start = (decltype(a.emu_start))S("uc_emu_start"); a.emu_stop = (decltype(a.emu_stop))S("uc_emu_stop");
    a.strerror = (decltype(a.strerror))S("uc_strerror");
    a.context_alloc = (decltype(a.context_alloc))S("uc_context_alloc"); a.context_save = (decltype(a.context_save))S("uc_context_save");
    a.context_restore = (decltype(a.context_restore))S("uc_context_restore"); a.context_free = (decltype(a.context_free))S("uc_context_free");
    a.ok = a.open && a.close && a.mem_map && a.mem_write && a.mem_read && a.reg_write && a.reg_read && a.hook_add && a.emu_start && a.emu_stop;
    if (!a.ok) a.why = "libunicorn is missing symbols";
    return a;
}


// A pure C math import (libm): its result is a function of its xmm arguments and nothing else, and a compiler may fold or
// inline it (`floor((double)int)` is the int under /fp:fast). Machine vs machine runs it for real instead of recording a
// call with a junk result: false when `n` is not one. Single-precision names work on the low float lane.
bool PureMath(const std::string& n0, uint64_t a0, uint64_t a1, uint64_t& out) {
    std::string n = n0;
    bool f = false;
    static const std::set<std::string> one{ "sqrt", "sin", "cos", "tan", "asin", "acos", "atan", "exp", "log", "log10", "floor", "ceil", "fabs", "round", "trunc", "sinh", "cosh", "tanh" };
    static const std::set<std::string> two{ "atan2", "pow", "fmod", "fmin", "fmax", "hypot" };
    if (!one.count(n) && !two.count(n)) {
        if (n.size() > 1 && n.back() == 'f' && (one.count(n.substr(0, n.size() - 1)) || two.count(n.substr(0, n.size() - 1)))) { n.pop_back(); f = true; }
        else return false;
    }
    auto rd = [&](uint64_t v) -> double { if (f) { float x; uint32_t u = (uint32_t)v; memcpy(&x, &u, 4); return x; } double x; memcpy(&x, &v, 8); return x; };
    double x = rd(a0), y = rd(a1), r = 0;
    if (n == "sqrt") r = std::sqrt(x); else if (n == "sin") r = std::sin(x); else if (n == "cos") r = std::cos(x); else if (n == "tan") r = std::tan(x);
    else if (n == "asin") r = std::asin(x); else if (n == "acos") r = std::acos(x); else if (n == "atan") r = std::atan(x); else if (n == "exp") r = std::exp(x);
    else if (n == "log") r = std::log(x); else if (n == "log10") r = std::log10(x); else if (n == "floor") r = std::floor(x); else if (n == "ceil") r = std::ceil(x);
    else if (n == "fabs") r = std::fabs(x); else if (n == "round") r = std::round(x); else if (n == "trunc") r = std::trunc(x); else if (n == "sinh") r = std::sinh(x);
    else if (n == "cosh") r = std::cosh(x); else if (n == "tanh") r = std::tanh(x); else if (n == "atan2") r = std::atan2(x, y); else if (n == "pow") r = std::pow(x, y);
    else if (n == "fmod") r = std::fmod(x, y); else if (n == "fmin") r = std::fmin(x, y); else if (n == "fmax") r = std::fmax(x, y); else if (n == "hypot") r = std::hypot(x, y);
    if (f) { float fr = (float)r; uint32_t u; memcpy(&u, &fr, 4); out = u; } else memcpy(&out, &r, 8);
    return true;
}

constexpr size_t kMaxCalls = 400;
struct InsnInfo {
    uint8_t size = 0; bool call = false; uint64_t direct = 0;   // rel32 call target
    bool rdtsc = false;
    uint8_t fcmp = 0;   // a float compare / min / max: 4 single, 8 double (NaN watch)
    uint8_t rd = 0, wr = 0;   // volatile gprs read / written (bit 0 rcx, 1 rdx, 2 r8, 3 r9, 4 r10, 5 r11)
    bool wrRax = false;       // writes rax / eax / ax / al / ah
    uint8_t aw[4] = {};       // bytes it writes of rcx rdx r8 r9 (1 / 2 = a partial write that keeps the rest, 8 = all of it; 0 = none)
    uint8_t xRd = 0, xWr[4] = {};   // xmm0..3 read / the bytes of the scalar written (4 or 8)
    uint8_t cmp = 0;          // a compare that decides a jump: 1 a - b, 2 a & b
    struct Opd { int reg = -1, base = -1, index = -1, scale = 1; int64_t disp = 0; uint8_t size = 0, shift = 0; bool mem = false; } ca, cb;   // its operands (reg -1, mem false: the immediate disp)
    uint64_t jump = 0;        // where a direct jump goes
    uint8_t flow = 0;         // 1 a jump that does not fall through, 2 an indirect one, 4 through a register (a switch), 3 the end of a path (ret, int3)
    uint32_t run = 0;         // the run that last executed it (SemRun::pcs gets it once per run)
    uint32_t keepAny = 0;     // the same as keep, without asking the callee's summary (rebuilt code: cl saw the callee itself)
    uint32_t keep = 0;        // a call: volatile gprs the code after it reads before writing (the compiler knew the callee leaves them)
    // indirect call operand: register (reg) or memory [base + index*scale + disp] (uc register ids, -1 = none)
    bool mem = false; int reg = -1, base = -1, index = -1, scale = 1; int64_t disp = 0; bool ripRel = false;
};
// rcx, rdx, r8, r9, r10, r11 (any width) -> bit 0..5; other registers -> -1
int VolBit(unsigned r) {
    switch (r) {
    case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX: case X86_REG_CL: case X86_REG_CH: return 0;
    case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX: case X86_REG_DL: case X86_REG_DH: return 1;
    case X86_REG_R8: case X86_REG_R8D: case X86_REG_R8W: case X86_REG_R8B: return 2;
    case X86_REG_R9: case X86_REG_R9D: case X86_REG_R9W: case X86_REG_R9B: return 3;
    case X86_REG_R10: case X86_REG_R10D: case X86_REG_R10W: case X86_REG_R10B: return 4;
    case X86_REG_R11: case X86_REG_R11D: case X86_REG_R11W: case X86_REG_R11B: return 5;
    default: return -1;
    }
}
// the register-access masks of one decoded instruction (a 32-bit write of r8d defines all of r8; a byte write does not)
void Access(csh cs, cs_insn* ci, InsnInfo& ii) {
    cs_regs rr, ww; uint8_t nr = 0, nw = 0;
    if (cs_regs_access(cs, ci, rr, &nr, ww, &nw) != CS_ERR_OK) return;
    // (`xor r8d, r8d` reads nothing: counted as a read, the call before it was taken to keep r8)
    const bool zero = (ci->id == X86_INS_XOR || ci->id == X86_INS_SUB) && ci->detail->x86.op_count == 2 && ci->detail->x86.operands[0].type == X86_OP_REG &&
                      ci->detail->x86.operands[1].type == X86_OP_REG && ci->detail->x86.operands[0].reg == ci->detail->x86.operands[1].reg && ci->detail->x86.operands[0].size >= 4;
    if (!zero) for (uint8_t k = 0; k < nr; ++k) { int b = VolBit(rr[k]); if (b >= 0) ii.rd |= (uint8_t)(1 << b); }
    {   // (`xorps xmm2, xmm2` is a zero, not a read)
        const cs_x86& x = ci->detail->x86;
        const bool xzero = (ci->id == X86_INS_XORPS || ci->id == X86_INS_XORPD || ci->id == X86_INS_PXOR) && x.op_count == 2 &&
                           x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG && x.operands[0].reg == x.operands[1].reg;
        const bool dbl = ci->id == X86_INS_MOVSD || ci->id == X86_INS_CVTSS2SD || ci->id == X86_INS_CVTSI2SD || ci->id == X86_INS_ADDSD ||
                         ci->id == X86_INS_SUBSD || ci->id == X86_INS_MULSD || ci->id == X86_INS_DIVSD;
        if (!xzero) for (uint8_t k = 0; k < nr; ++k) if (rr[k] >= X86_REG_XMM0 && rr[k] <= X86_REG_XMM3) ii.xRd |= (uint8_t)(1 << (rr[k] - X86_REG_XMM0));
        for (uint8_t k = 0; k < nw; ++k) if (ww[k] >= X86_REG_XMM0 && ww[k] <= X86_REG_XMM3) ii.xWr[ww[k] - X86_REG_XMM0] = dbl ? 8 : 4;
    }
    for (uint8_t k = 0; k < nw; ++k) {
        if (ww[k] == X86_REG_RAX || ww[k] == X86_REG_EAX || ww[k] == X86_REG_AX || ww[k] == X86_REG_AL || ww[k] == X86_REG_AH) ii.wrRax = true;
        int b = VolBit(ww[k]); if (b < 0) continue;
        unsigned w = ww[k];
        bool full = !(w == X86_REG_CL || w == X86_REG_CH || w == X86_REG_CX || w == X86_REG_DL || w == X86_REG_DH || w == X86_REG_DX ||
                      w == X86_REG_R8B || w == X86_REG_R8W || w == X86_REG_R9B || w == X86_REG_R9W || w == X86_REG_R10B || w == X86_REG_R10W ||
                      w == X86_REG_R11B || w == X86_REG_R11W);
        if (full) ii.wr |= (uint8_t)(1 << b); else ii.rd |= (uint8_t)(1 << b);   // a partial write keeps the rest: a read of it
        if (b < 4) {
            bool byte = w == X86_REG_CL || w == X86_REG_DL || w == X86_REG_R8B || w == X86_REG_R9B;
            uint8_t width = full ? 8 : byte ? 1 : 2;   // ch / dh and the 16-bit views: 2
            if (width > ii.aw[b]) ii.aw[b] = width;
        }
    }
}

int UcGpr(unsigned csReg) {
    switch (csReg) {
    case X86_REG_RAX: return R_RAX; case X86_REG_RCX: return R_RCX; case X86_REG_RDX: return R_RDX; case X86_REG_RBX: return R_RBX;
    case X86_REG_RSP: return R_RSP; case X86_REG_RBP: return R_RBP; case X86_REG_RSI: return R_RSI; case X86_REG_RDI: return R_RDI;
    case X86_REG_R8: return R_R8; case X86_REG_R9: return R_R9; case X86_REG_R10: return R_R10; case X86_REG_R11: return R_R11;
    case X86_REG_R12: return R_R12; case X86_REG_R13: return R_R13; case X86_REG_R14: return R_R14; case X86_REG_R15: return R_R15;
    default: return -1;
    }
}

// any width of a general register -> its 64-bit uc id, and the bit its value starts at (ah: 8); -1 for others
int UcSub(unsigned r, uint8_t& shift) {
    shift = 0;
    switch (r) {
    case X86_REG_AH: shift = 8; return R_RAX; case X86_REG_BH: shift = 8; return R_RBX; case X86_REG_CH: shift = 8; return R_RCX; case X86_REG_DH: shift = 8; return R_RDX;
    case X86_REG_EAX: case X86_REG_AX: case X86_REG_AL: return R_RAX; case X86_REG_ECX: case X86_REG_CX: case X86_REG_CL: return R_RCX;
    case X86_REG_EDX: case X86_REG_DX: case X86_REG_DL: return R_RDX; case X86_REG_EBX: case X86_REG_BX: case X86_REG_BL: return R_RBX;
    case X86_REG_ESP: case X86_REG_SP: case X86_REG_SPL: return R_RSP; case X86_REG_EBP: case X86_REG_BP: case X86_REG_BPL: return R_RBP;
    case X86_REG_ESI: case X86_REG_SI: case X86_REG_SIL: return R_RSI; case X86_REG_EDI: case X86_REG_DI: case X86_REG_DIL: return R_RDI;
    case X86_REG_R8D: case X86_REG_R8W: case X86_REG_R8B: return R_R8; case X86_REG_R9D: case X86_REG_R9W: case X86_REG_R9B: return R_R9;
    case X86_REG_R10D: case X86_REG_R10W: case X86_REG_R10B: return R_R10; case X86_REG_R11D: case X86_REG_R11W: case X86_REG_R11B: return R_R11;
    case X86_REG_R12D: case X86_REG_R12W: case X86_REG_R12B: return R_R12; case X86_REG_R13D: case X86_REG_R13W: case X86_REG_R13B: return R_R13;
    case X86_REG_R14D: case X86_REG_R14W: case X86_REG_R14B: return R_R14; case X86_REG_R15D: case X86_REG_R15W: case X86_REG_R15B: return R_R15;
    default: return UcGpr(r);
    }
}

struct Emu;
} // namespace

struct SemEngine {
    const Api* api = nullptr;
    uc_engine* uc = nullptr;
    void* fresh = nullptr;                          // the CPU state of a new emulator
    Emu* cur = nullptr;                             // the run in progress (the hooks' target)
    std::unordered_set<uint64_t> mapped, dirty;     // 64 KiB granules: mapped, and written since they were filled
    std::map<uint64_t, uint8_t> poke;               // of the world the memory was filled for
    uint64_t seed = 0, salt = 0; const Image* im = nullptr; const Function* fn = nullptr;
    std::map<uint64_t, SemJcc> jccs;                // compare -> the jump it decides
    std::unordered_map<uint64_t, InsnInfo> insns;   // the function decoded (without chunks a run adopts)
    bool table = false;                             // it has a switch (a jump through a register)
    std::unordered_set<uint64_t> reach;             // the part of it that can run (empty: unknown, a jump table)
    std::set<int64_t> consts, rspReads;   // (rspReads: the [rsp+N] slots the function reads back itself)
    bool cookie = false;
    uint32_t runs = 0;
    void close() {
        if (fresh && api) api->context_free(fresh);
        if (uc && api) api->close(uc);
        uc = nullptr; fresh = nullptr; mapped.clear(); dirty.clear(); poke.clear();
    }
    ~SemEngine() { close(); }
};
void SemEngineDel::operator()(SemEngine* e) const { delete e; }
SemEnginePtr NewSemEngine() { return SemEnginePtr(new SemEngine()); }

namespace {
struct Emu {
    const Api& U;
    Decompiler& d;
    const Function& fn;
    const SemWorld& W;
    const SemOptions& o;
    SemRun& R;
    uc_engine* uc = nullptr;
    SemEngine& E;
    std::unordered_map<uint64_t, InsnInfo>& insns;  // every decoded instruction of the function
    std::vector<uint64_t> adopted;                  // chunks this run added to insns (taken out again at its end)
    std::unordered_set<uint64_t>& mapped;           // 64 KiB granules
    size_t inherited = 0;                           // granules an earlier run mapped
    bool regionLimit = false;                       // the granule limit was met
    uint64_t lastDirty = ~0ull;
    void touch(uint64_t a, uint64_t n) {            // [a, a + n) is about to change
        for (uint64_t p = a & ~(kGran - 1); n && p <= ((a + n - 1) & ~(kGran - 1)); p += kGran) if (p != lastDirty) { E.dirty.insert(p); lastDirty = p; }
    }
    std::set<uint64_t> written;                     // bytes outside the frame
    // stop reasons set by hooks
    enum class Ev { None, Call, Timestamp, Tail, Return, Trap, Fault, Timeout } ev = Ev::None;
    uint64_t steps = 0;
    uint64_t evAddr = 0, prevIp = 0;
    bool stepping = false, faulted = false;
    uint8_t argW[4] = { 8, 8, 8, 8 };   // bytes of rcx rdx r8 r9 the code last wrote (entry values and callee clobbers: all)
    bool raxSinceCall = true;   // an instruction wrote rax since the last call (SemRun::raxAfterLastCall)
    std::string faultWhy;
    bool unsupported = false;   // stopped at an instruction the emulator does not have
    // probe call-following: the (return address, caller rsp) of each direct in-image call we stepped into instead of stubbing.
    // Its depth gates further following; a callee's `ret` lands back on the return address with rsp restored, and we pop it.
    struct FollowFrame { uint64_t ret, sp, callIp, target; };   // the return address slot is [sp - 8, sp)
    std::vector<FollowFrame> followStack;

    // probe: record what the faulting instruction was doing -- its text, the access, the base register of its memory
    // operand (and that register's value), and the follow chain -- so a finding can be explained in words.
    void noteFault(uint64_t ip, uint64_t addr, uint32_t size, bool write) {
        R.faultIp = ip; R.faultAddr = addr; R.faultSize = size; R.faultWrite = write;
        R.faultReturnSlot = false; R.faultCookieSlot = false;
        R.faultChain.clear(); R.faultChainTo.clear();
        for (auto& f : followStack) { R.faultChain.push_back(f.callIp); R.faultChainTo.push_back(f.target); }
        R.faultInsn.clear(); R.faultBaseReg.clear(); R.faultBase = 0;
        R.faultValueKnown = false; R.faultValue = 0; R.faultValueReg.clear();
        R.faultCopy = false; R.faultCopyName.clear(); R.copyDst = R.copySrc = R.copyLen = 0;
        const Image& im = *W.im;
        uint32_t r = im.vaToRva(ip);
        if (r == 0xFFFFFFFFu || !im.valid(r, 1)) return;
        csh cs;
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return;
        cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
        cs_insn* ci = nullptr;
        size_t n = cs_disasm(cs, im.ptr(r), std::min<size_t>(16, im.img.size() - r), ip, 1, &ci);
        if (n == 1) {
            R.faultInsn = std::string(ci->mnemonic) + (ci->op_str[0] ? " " : "") + ci->op_str;
            bool memSeen = false;
            if (ci->detail)
                for (int k = 0; k < ci->detail->x86.op_count; ++k) {
                    const cs_x86_op& op = ci->detail->x86.operands[k];
                    if (op.type == X86_OP_MEM) {
                        if (memSeen) continue;
                        memSeen = true;
                        if (op.mem.base == X86_REG_INVALID || op.mem.base == X86_REG_RIP) continue;
                        int g = UcGpr(op.mem.base);
                        if (g < 0) continue;
                        R.faultBaseReg = cs_reg_name(cs, op.mem.base);
                        R.faultBase = rr(g);
                        // Unicorn reports a non-canonical access by its low 48 bits (0xFF0000FFFFFF0000 -> 0xFFFFFF0000), which
                        // looks like an ordinary wild address. Recompute the real effective address from the operand.
                        if (size > 0) {
                            int gi = op.mem.index != X86_REG_INVALID ? UcGpr(op.mem.index) : -1;
                            uint64_t ea = R.faultBase + (uint64_t)(int64_t)op.mem.disp + (gi >= 0 ? rr(gi) * (uint64_t)op.mem.scale : 0);
                            if (ea != addr && ((ea ^ addr) & 0x0000FFFFFFFFFFFFull) == 0) R.faultAddr = ea;
                        }
                        continue;
                    }
                    if (!write || R.faultValueKnown) continue;
                    if (op.type == X86_OP_REG) {
                        int g = UcGpr(op.reg);
                        if (g >= 0) { R.faultValue = rr(g); R.faultValueReg = cs_reg_name(cs, op.reg); R.faultValueKnown = true; }
                        else if (op.reg >= X86_REG_XMM0 && op.reg <= X86_REG_XMM15) {
                            uint64_t v[2] = {}; xr(op.reg - X86_REG_XMM0, v);
                            R.faultValue = v[0]; R.faultValueReg = cs_reg_name(cs, op.reg); R.faultValueKnown = true;
                        }
                    } else if (op.type == X86_OP_IMM) {
                        R.faultValue = (uint64_t)op.imm; R.faultValueKnown = true;   // an immediate store
                    }
                }
            // implicit stores (`stosb/w/d/q`) write rax/al/ax/eax
            if (write && !R.faultValueKnown && std::string(ci->mnemonic).rfind("stos", 0) == 0) {
                R.faultValue = rr(R_RAX); R.faultValueReg = "rax"; R.faultValueKnown = true;
            }
            if (R.faultValueKnown && size > 0 && size < 8) R.faultValue &= (1ull << (8 * size)) - 1;
            cs_free(ci, n);
        }
        cs_close(&cs);
        if (write && size > 0) {
            uint64_t slot = 0;
            hitsRetSlot(addr, size, slot);
            if (hitsCookieSlot(addr, size)) R.faultCookieSlot = true;
        }
    }
    // Is the instruction at `ip` a `jmp [rip+disp32]` through a known import (IAT) slot -- the usual import thunk shape
    // (optionally REX.W prefixed)? A followed callee ending this way is calling an import, not jumping to garbage.
    bool isImportThunkJmp(uint64_t ip) const {
        if (!ip || !W.im) return false;
        const Image& im = *W.im;
        uint32_t r = im.vaToRva(ip);
        if (r == 0xFFFFFFFFu || !im.valid(r, 7)) return false;
        uint32_t q = im.u8(r) == 0x48 ? 1 : 0;
        if (im.u8(r + q) != 0xFF || im.u8(r + q + 1) != 0x25) return false;
        uint64_t slot = ip + q + 6 + (int64_t)(int32_t)im.u32(r + q + 2);
        uint32_t sr = im.vaToRva(slot);
        return sr != 0xFFFFFFFFu && im.iat.find(sr) != im.iat.end();
    }
    // probe: does [a, a+n) overlap a saved return address (the probed function's own, or a followed callee's)?
    bool hitsRetSlot(uint64_t a, uint64_t n, uint64_t& slot) const {
        if (!o.strictMem) return false;
        auto over = [&](uint64_t s) { return a < s + 8 && s < a + n; };
        if (over(W.rsp0())) { slot = W.rsp0(); R.faultReturnSlot = true; return true; }
        for (auto& f : followStack) if (over(f.sp - 8)) { slot = f.sp - 8; R.faultReturnSlot = true; return true; }
        return false;
    }
    // probe: the /GS cookie sits just below the saved return address in the common MSVC layout. This is an
    // approximation, but it is enough to say whether a write covers the cookie slot as well as the return.
    bool hitsCookieSlot(uint64_t a, uint64_t n) const {
        if (!o.strictMem || !R.cookieProtected || !n) return false;
        uint64_t s = W.rsp0() - 8;
        return a < s + 8 && s < a + n;
    }

    Emu(const Api& u, Decompiler& dd, const Function& f, const SemWorld& w, const SemOptions& op, SemRun& r, SemEngine& en)
        : U(u), d(dd), fn(f), W(w), o(op), R(r), E(en), insns(en.insns), mapped(en.mapped) {}
    ~Emu() { E.cur = nullptr; for (uint64_t a : adopted) insns.erase(a); }

    static std::string hx(uint64_t v) { char b[20]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }
    bool inFn(uint64_t a) const { return insns.count(a) != 0; }
    // machine vs machine: a jump to code that is no function's start is a piece of this one (a chunk the function model did not
    // list): decode and run it here, as the rebuilt function runs the same code inline
    bool adoptChunk(uint64_t a) {
        if (!o.noRetBySummary) return false;
        // Decode the same bytes this machine executes, including linked local code in a rebuilt image.
        const Image& im = *W.im;
        uint32_t r = im.vaToRva(a);
        if (r == 0xFFFFFFFFu || !im.isExec(r) || insns.size() > 20000) return false;
        if (o.ownTails.count(r)) return decodeRun(a, im);
        if (im.isFunctionStart(r)) return false;
        if (o.funcStarts && o.funcStarts->count(r)) return false;   // a function of its own (a leaf without .pdata): a tail call, not our code
        return decodeRun(a, im);
    }
    // probe + followCalls: we are inside a followed callee (followStack non-empty); decode and run any in-image executable
    // code we reach on demand (the callee's own blocks, and anything it falls into), so its loads/stores run under strict memory.
    bool followAdopt(uint64_t a) {
        if (followStack.empty() || (!o.followCalls && !o.pureCallees.count(followStack.back().target))) return false;
        const Image& im = *W.im;
        uint32_t r = im.vaToRva(a);
        if (r == 0xFFFFFFFFu || !im.isExec(r) || insns.size() > 200000) return false;
        return decodeRun(a, im);
    }
    // Decode one straight run from `a` into `insns` (up to an unconditional transfer). Shared by adoptChunk / followAdopt.
    bool decodeRun(uint64_t a, const Image& im) {
        csh cs;
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return false;
        cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
        uint64_t va = a; int n = 0; bool ok = false;
        while (n++ < 256) {   // one straight run up to an unconditional transfer
            uint32_t rr2 = im.vaToRva(va);
            cs_insn* ci = nullptr;
            size_t got = im.valid(rr2, 1) ? cs_disasm(cs, im.ptr(rr2), std::min<size_t>(16, im.img.size() - rr2), va, 1, &ci) : 0;
            if (got != 1) break;
            if (insns.count(va)) { cs_free(ci, got); break; }
            InsnInfo ii; ii.size = (uint8_t)ci->size; ii.call = ci->id == X86_INS_CALL;
            ii.rdtsc = ci->id == X86_INS_RDTSC;
            if (ii.call && ci->size == 5 && ci->bytes[0] == 0xE8) ii.direct = va + 5 + (int64_t)(int32_t)(ci->bytes[1] | ci->bytes[2] << 8 | ci->bytes[3] << 16 | (uint32_t)ci->bytes[4] << 24);
            else if (ii.call && ci->detail && ci->detail->x86.op_count == 1) {
                const cs_x86_op& op = ci->detail->x86.operands[0];
                if (op.type == X86_OP_REG) ii.reg = UcGpr(op.reg);
                else if (op.type == X86_OP_MEM && op.mem.segment == X86_REG_INVALID) {
                    ii.mem = true; ii.disp = op.mem.disp; ii.scale = op.mem.scale;
                    ii.ripRel = op.mem.base == X86_REG_RIP;
                    ii.base = ii.ripRel ? -1 : UcGpr(op.mem.base); ii.index = UcGpr(op.mem.index);
                }
            }
            insns[va] = ii; adopted.push_back(va); ok = true;
            if (ii.call && ii.direct) {
                uint32_t tr = im.vaToRva(ii.direct);
                if (tr != 0xFFFFFFFFu && IsCookieCheck(im, tr)) R.cookieProtected = true;
            }
            bool end = ci->id == X86_INS_JMP || ci->id == X86_INS_RET || ci->id == X86_INS_INT3;
            va += ci->size;
            cs_free(ci, got);
            if (end) break;
        }
        cs_close(&cs);
        return ok;
    }
    // below 16 MiB nothing of the world lives (heap at kHeap, the image at its base): an access there is a null (or small
    // seeded integer) pointer plus a field offset -- `v1[8852]` of a null v1 reads 0x114A0, past the 64 KiB null page
    static constexpr uint64_t kNullish = 0x1000000;
    static constexpr uint64_t kGran = 0x10000;   // lazily mapped granule (uc_mem_map is slow with many regions)
    // strict memory (probe): an address is reachable only when it is inside the image, inside a declared
    // range (a buffer run or its guard: the guard itself is unmapped, so touching it faults), or already
    // mapped on purpose (the stack, the TEB, a --mem byte run). Everything else is a fault, so an access
    // past a caller's buffer is visible instead of silently landing in seeded heap.
    bool inStrictImage(uint64_t a) const {
        return W.im && a >= W.im->base && a - W.im->base < W.im->img.size();
    }
    bool inDeclared(uint64_t a) const {
        for (auto& [lo, hi] : o.strictRanges) if (a >= lo && a < hi) return true;
        return false;
    }
    // strict mode: which addresses may be mapped (lazily) at all. The stack and TEB spans are large but only
    // a few granules near rsp are ever touched, so they are mapped on demand here rather than pre-mapped.
    // A declared buffer run is reachable; its guard granules are not, so a one-past access faults.
    bool strictMappable(uint64_t a) const {
        if (inStrictImage(a) || inDeclared(a)) return true;
        if (a >= SemWorld::kStackLo && a < SemWorld::kStackTop + 0x1000) return true;
        if (a >= SemWorld::kTeb && a < SemWorld::kTeb + kGran) return true;
        return false;
    }
    // Write the granule's initial content. Outside the image that depends only on the seed and the address, and the same worlds are
    // used for both sides of every function: the last few hundred are kept (24 MiB).
    uint32_t puts = 0;                              // granules this run filled
    void putGranule(uint64_t p) {
        ++puts;
        const Image& im = *W.im;
        const bool shared = p >= im.base + im.img.size() || p + kGran <= im.base;
        static thread_local std::vector<uint8_t> buf(kGran);
        if (!shared) { W.fill(p, buf.data(), kGran); U.mem_write(uc, p, buf.data(), kGran); return; }
        struct Page { uint64_t seed = 0, at = 1, base = 0; uint32_t size = 0; std::vector<uint8_t> b; };
        static thread_local std::vector<Page> cache(384);
        Page& c = cache[(size_t)(((p >> 16) * 0x9E3779B97F4A7C15ull ^ W.seed * 0xD1B54A32D192ED03ull) >> 40) % cache.size()];
        const bool salted = W.salt && p + kGran > SemWorld::kStackLo && p < SemWorld::kStackTop;
        if (salted) c.at = 1;   // (not kept: the cache is by seed)
        if (c.at != p || c.seed != W.seed || c.base != im.base || c.size != im.sizeOfImage) {
            SemWorld plain; plain.seed = W.seed; plain.im = W.im; plain.salt = salted ? W.salt : 0;   // (without this world's pokes)
            c.b.resize(kGran); plain.fill(p, c.b.data(), kGran);
            c.at = salted ? 1 : p; c.seed = W.seed; c.base = im.base; c.size = im.sizeOfImage;
        }
        auto it = W.poke.lower_bound(p);
        if (it == W.poke.end() || it->first >= p + kGran) { U.mem_write(uc, p, c.b.data(), kGran); return; }
        memcpy(buf.data(), c.b.data(), kGran);
        for (; it != W.poke.end() && it->first < p + kGran; ++it) buf[it->first - p] = it->second;
        U.mem_write(uc, p, buf.data(), kGran);
    }
    bool mapPage(uint64_t a) {
        uint64_t p = a & ~(kGran - 1);
        if (mapped.count(p)) return true;
        if (p >= 0x0000800000000000ull - kGran) return false;   // non-canonical / kernel
        // strict mode: a fresh granule is mapped only inside a reachable region; anything else is an
        // out-of-range access (the whole point of the mode).
        if (o.strictMem && !strictMappable(a)) return false;
        if (mapped.size() >= 512) { regionLimit = true; faultWhy = "touched more than 512 distinct 64 KiB regions"; return false; }
        if (U.mem_map(uc, p, kGran, UC_PROT_ALL) != 0) return false;
        putGranule(p);
        mapped.insert(p);
        return true;
    }
    uint64_t rr(int r) { uint64_t v = 0; U.reg_read(uc, r, &v); return v; }
    void rw(int r, uint64_t v) { U.reg_write(uc, r, &v); }
    void xr(int x, uint64_t v[2]) { U.reg_read(uc, R_XMM0 + x, v); }
    void xw(int x, uint64_t lo, uint64_t hi) { uint64_t v[2] = { lo, hi }; U.reg_write(uc, R_XMM0 + x, v); }
    uint64_t rdq(uint64_t a) { uint64_t v = 0; mapPage(a); mapPage(a + 7); U.mem_read(uc, a, &v, 8); return v; }
    // End of the contiguous reachable interval containing `a` (image / stack / TEB / a declared buffer run), or `a`
    // itself when `a` is not reachable. Lets strictFirstBad jump interval-to-interval instead of byte-by-byte.
    uint64_t reachableEnd(uint64_t a) const {
        if (inStrictImage(a)) return W.im->base + W.im->img.size();
        if (a >= SemWorld::kStackLo && a < SemWorld::kStackTop + 0x1000) return SemWorld::kStackTop + 0x1000;
        if (a >= SemWorld::kTeb && a < SemWorld::kTeb + kGran) return SemWorld::kTeb + kGran;
        for (auto& [lo, hi] : o.strictRanges) if (a >= lo && a < hi) return hi;
        return a;   // not reachable
    }
    // First byte of [a, a+len) that is not reachable in strict mode (len>0); a+len when all reachable. Bounded: it
    // steps across whole reachable intervals, so a huge length costs a handful of checks, not `len` of them.
    uint64_t strictFirstBad(uint64_t a, uint64_t len) const {
        uint64_t stop = a + len;
        for (uint64_t cur = a; cur < stop;) {
            uint64_t e = reachableEnd(cur);
            if (e <= cur) return cur;     // cur is in a gap (a guard) -> first bad byte
            if (e >= stop) return stop;   // reachable all the way to the end
            cur = e;                      // jump to the next region boundary and re-check
        }
        return stop;
    }
    bool memOp(const std::string& n, uint64_t dst, uint64_t src, uint64_t len) {
        bool set = n == "memset";
        if (o.strictMem && len > 0) {
            // a memcpy / memset that runs off the end of a caller buffer is exactly the defect probe exists to find;
            // report it at the first bad byte. The bounded check above makes this affordable even for a huge length.
            auto copyFacts = [&]() { R.faultCopy = true; R.faultCopyName = n; R.copyDst = dst; R.copySrc = src; R.copyLen = len;
                                     R.faultValueKnown = false; R.faultValue = 0; R.faultValueReg.clear();
                                     if (hitsCookieSlot(dst, len)) R.faultCookieSlot = true;
                                     uint64_t s = 0; hitsRetSlot(dst, len, s); };
            uint64_t bd = strictFirstBad(dst, len);
            if (bd < dst + len) { noteFault(rr(R_RIP), bd, (uint32_t)std::min<uint64_t>(len, 0xFFFFFFFF), true); copyFacts(); faulted = true; faultWhy = n + " destination out of range at 0x" + hx(bd) + " (ip 0x" + hx(rr(R_RIP)) + ")"; U.emu_stop(uc); return true; }
            if (!set) { uint64_t bs = strictFirstBad(src, len); if (bs < src + len) { noteFault(rr(R_RIP), bs, (uint32_t)std::min<uint64_t>(len, 0xFFFFFFFF), false); copyFacts(); faulted = true; faultWhy = n + " source out of range at 0x" + hx(bs) + " (ip 0x" + hx(rr(R_RIP)) + ")"; U.emu_stop(uc); return true; } }
            uint64_t slot = 0;
            if (hitsRetSlot(dst, len, slot)) { noteFault(rr(R_RIP), slot, (uint32_t)std::min<uint64_t>(len, 0xFFFFFFFF), true); copyFacts(); faulted = true; faultWhy = n + " overwrites a saved return address at 0x" + hx(slot) + " (ip 0x" + hx(rr(R_RIP)) + ")"; U.emu_stop(uc); return true; }
        }
        // A constructor can merge several small zero fills into one large memset.
        // Model both spellings and record the entire destination for comparison.
        const bool compareFill = !o.strictMem && set && len <= 0x100000;
        if (len != 0) {
            // Machine comparisons map low seeded addresses for ordinary loads and
            // stores. A modeled CRT operation must see those same bytes when the
            // compiler folds adjacent stores into a single call.
            const bool lowAddress = dst < kNullish || (!set && src < kNullish);
            if (lowAddress && (o.strictMem || !o.noRetBySummary)) return false;
            if (len > 0x10000 && !o.strictMem && !compareFill) return false;
            if (len > UINT64_MAX - dst || (!set && len > UINT64_MAX - src)) return false;
            for (uint64_t a = dst & ~(kGran - 1); a < dst + len; a += kGran) if (!mapPage(a)) return false;
            if (!set) for (uint64_t a = src & ~(kGran - 1); a < src + len; a += kGran) if (!mapPage(a)) return false;
            if (lowAddress) R.nullPage = true;
            if (!o.strictMem) steps += len / 8;   // (a loop of 64 KiB copies costs what it copies: minutes for the instructions of a second)
            if (len <= 0x10000) {
                std::vector<uint8_t> buf(len, (uint8_t)src);
                if (!set) U.mem_read(uc, src, buf.data(), len);   // (read whole first: memmove's overlap; memcpy's is undefined anyway)
                touch(dst, len); U.mem_write(uc, dst, buf.data(), len);
            } else {
                std::vector<uint8_t> buf(kGran);   // model a large (reachable) copy in <=64 KiB chunks, not one giant buffer
                for (uint64_t off = 0; off < len; off += kGran) {
                    uint64_t c = std::min<uint64_t>(kGran, len - off);
                    if (set) std::fill(buf.begin(), buf.begin() + c, (uint8_t)src);
                    else U.mem_read(uc, src + off, buf.data(), c);
                    touch(dst + off, c); U.mem_write(uc, dst + off, buf.data(), c);
                }
            }
        }
        rw(R_RAX, dst);   // memset / memcpy / memmove return their destination
        {   // the volatile registers a real call leaves as junk (the original's next argument registers must not look set)
            int k = (int)R.calls.size();
            const int gi[5] = { RDX, R8, R9, R10, R11 };
            for (int r : gi) rw(kGpr[r], W.clob(k, r));
            rw(R_RCX, W.clob(k, RCX));
            gOnly = 0; memset(xOnly, 0, 4);
            for (int b = 0; b < 4; ++b) argW[b] = 8;   // (a full write, as fakeReturn records a callee clobber)
        }
        if (len <= 0x10000 || compareFill)
            for (uint64_t i = 0; i < len; ++i) {   // as OnWrite records an instruction's store (bounded: only for ordinary sizes)
                uint64_t a = dst + i;
                if (!W.inFrame(a)) written.insert(a); else { if (o.coverage) frameWritten.insert(a); slotW[a & ~7ull] = 8; }
            }
        return true;
    }

    // the last memory reads outside the frame, newest first
    std::pair<uint64_t, uint8_t> ring[8]; uint64_t ringN = 0;
    bool filledWord(uint64_t a) const { for (uint64_t k = 0; k < 8; ++k) if (R.fillOf.count(a - k)) return true; return false; }
    void recentReads(SemCmp& c) const {
        for (uint64_t k = 0; k < 8 && k < ringN; ++k) c.recent[c.nrecent++] = ring[(ringN - 1 - k) & 7];
        c.calls = (int)R.calls.size();
    }
    void noteWild(uint64_t addr) { if (o.cmplog && !R.wild) { R.wild = true; R.wildAddr = addr; recentReads(R.wildAt); } }
    std::unordered_map<uint64_t, std::pair<size_t, size_t>> cmpAt;   // compare ip -> its first and last entry in R.cmps
    void noteCmp(uint64_t ip, const InsnInfo& ii) {
        auto get = [&](const InsnInfo::Opd& p) -> uint64_t {
            const uint64_t mk = p.size >= 8 ? ~0ull : (1ull << (8 * p.size)) - 1;
            if (p.mem) {
                uint64_t a = (uint64_t)p.disp + (p.base >= 0 ? rr(p.base) : 0) + (p.index >= 0 ? rr(p.index) * (uint64_t)p.scale : 0), v = 0;
                if (a >= 0x0000800000000000ull - 8 || !mapPage(a) || !mapPage(a + p.size - 1)) return 0;
                U.mem_read(uc, a, &v, p.size);
                if (!W.inFrame(a) || filledWord(a)) ring[ringN++ & 7] = { a, p.size };   // (the hook runs before the instruction reads it)
                return v;
            }
            return p.reg >= 0 ? (rr(p.reg) >> p.shift) & mk : (uint64_t)p.disp & mk;
        };
        SemCmp c; c.ip = ip; c.size = ii.ca.size; c.test = ii.cmp == 2;
        c.a = get(ii.ca); c.b = get(ii.cb); recentReads(c);
        auto it = cmpAt.find(ip);
        if (it == cmpAt.end()) { if (R.cmps.size() < 1024) { cmpAt[ip] = { R.cmps.size(), R.cmps.size() }; R.cmps.push_back(c); } }
        else if (it->second.first == it->second.second) { it->second.second = R.cmps.size(); R.cmps.push_back(c); }
        else R.cmps[it->second.second] = c;
    }
    static void OnCode(uc_engine*, uint64_t addr, uint32_t, void* ud) {
        Emu* e = ((SemEngine*)ud)->cur;
        if (e->stepping) return;
        static const bool trace = getenv("REVERSEME_SEM_TRACE") != nullptr;
        if (trace) fprintf(stderr, "[sem] %llX rax=%llX rcx=%llX rdx=%llX rdi=%llX rsp=%llX\n", (unsigned long long)addr,
                           (unsigned long long)e->rr(R_RAX), (unsigned long long)e->rr(R_RCX), (unsigned long long)e->rr(R_RDX),
                           (unsigned long long)e->rr(R_RDI), (unsigned long long)e->rr(R_RSP));
        if (++e->steps > e->o.maxSteps) { e->ev = Ev::Timeout; e->U.emu_stop(e->uc); return; }
        // a followed callee returned: its `ret` landed back on our return address with rsp restored -- leave that frame
        while (!e->followStack.empty() && addr == e->followStack.back().ret && e->rr(R_RSP) == e->followStack.back().sp)
            e->followStack.pop_back();
        const bool leaves = !e->o.outJumps.empty() && e->o.outJumps.count(e->prevIp) && e->W_inImage(e, addr);
        if (leaves || (!e->inFn(addr) && !e->adoptChunk(addr) && !e->followAdopt(addr))) { e->ev = Ev::Tail; e->evAddr = addr; e->U.emu_stop(e->uc); return; }
        auto it = e->insns.find(addr);
        if (e->o.vars && e->followStack.empty()) {
            auto v = e->o.vars->at.find(addr);
            if (v != e->o.vars->at.end() && e->o.vars->seen.size() < 400000) for (auto& a : v->second) {
                uint64_t x[2] = {};
                if (a.kind == 'r') x[0] = e->rr(kGpr[a.n & 15]);
                else if (a.kind == 'x') e->xr((int)a.n, x);
                else { x[0] = e->rdq(e->rr(R_RSP) + (uint64_t)a.n); if (a.size > 8) x[1] = e->rdq(e->rr(R_RSP) + (uint64_t)a.n + 8); }
                e->o.vars->seen.push_back({ addr, a.var, x[0], x[1], a.size, a.kind, a.n });
            }
        }
        if (e->o.coverage && e->followStack.empty()) {
            if (it->second.run != e->E.runs) { it->second.run = e->E.runs; e->R.pcs.insert(addr); }
            if (it->second.fcmp && !e->R.nanSeen)   // any NaN in the xmm registers at a float compare (/fp:fast leaves its result open)
                for (int x = 0; x < 16 && !e->R.nanSeen; ++x) {
                    uint64_t v[2]; e->xr(x, v);
                    if (it->second.fcmp == 4) { uint32_t f = (uint32_t)v[0]; e->R.nanSeen = (f & 0x7F800000u) == 0x7F800000u && (f & 0x7FFFFFu); }
                    else e->R.nanSeen = (v[0] & 0x7FF0000000000000ull) == 0x7FF0000000000000ull && (v[0] & 0xFFFFFFFFFFFFFull);
                }
        }
        if (e->o.cmplog && it->second.cmp) e->noteCmp(addr, it->second);
        for (int b = 0; b < 4; ++b) if (it->second.aw[b]) { e->argW[b] = it->second.aw[b]; e->fresh |= 1u << b; }   // the last write of each argument register
        {   // what only the next call can still read: written, and not read since
            const InsnInfo& in = it->second;
            e->gOnly = (uint8_t)((e->gOnly & ~in.rd) | (in.wr & 0xF));
            for (int x = 0; x < 4; ++x) { if (in.xRd >> x & 1) e->xOnly[x] = 0; if (in.xWr[x]) e->xOnly[x] = in.xWr[x]; }
        }
        if (it->second.wrRax) e->raxSinceCall = true;
        if (it->second.call) { e->ev = Ev::Call; e->evAddr = addr; e->U.emu_stop(e->uc); return; }
        e->prevIp = addr;
        if (it->second.rdtsc) { e->ev = Ev::Timestamp; e->evAddr = addr; e->U.emu_stop(e->uc); }
    }
    static bool OnUnmapped(uc_engine*, int type, uint64_t addr, int size, int64_t, void* ud) {
        Emu* e = ((SemEngine*)ud)->cur;
        if (type == UC_MEM_FETCH_UNMAPPED) {
            if (addr == SemWorld::kRetMagic) { e->ev = Ev::Return; return false; }
            bool img = W_inImage(e, addr);
            if (img && !e->stepping) return e->mapPage(addr);
            if (e->stepping) { return e->mapPage(addr); }
            // probe: a fetch to a non-image address (a corrupted return address, a call through a wild
            // function pointer) is a control-flow defect, not a tail call -- report it as exec.
            if (e->o.strictMem) {
                // ...except a followed callee tail-jumping through an import thunk (`jmp [rip+IATslot]`): that is an
                // import call (memset, etc.), not a corrupted jump. Hand it to the tail handler, which stubs the import
                // and returns, so the probed function keeps running past it instead of a false "bad jump" finding.
                if (!e->followStack.empty() && e->isImportThunkJmp(e->prevIp)) { e->ev = Ev::Tail; e->evAddr = addr; return false; }
                e->noteFault(e->prevIp ? e->prevIp : e->rr(R_RIP), addr, 0, false); e->faulted = true;
                char t[96]; snprintf(t, sizeof t, "execution at unmapped address 0x%llX (ip 0x%llX)", (unsigned long long)addr, (unsigned long long)e->rr(R_RIP));
                e->faultWhy = t; e->U.emu_stop(e->uc); return false;
            }
            e->ev = Ev::Tail; e->evAddr = addr; return false;
        }
        bool ok = e->mapPage(addr);
        if (ok && size > 0) ok = e->mapPage(addr + (uint64_t)size - 1);
        if (!ok) e->noteWild(addr);
        if (!ok) {   // where: the instruction (and its offset in the function) is what a fix starts from
            const char* kind = type == 20 /*UC_MEM_WRITE_UNMAPPED*/ ? "write" : "read";   // (FETCH_UNMAPPED is handled above)
            e->noteFault(e->rr(R_RIP), addr, size > 0 ? (uint32_t)size : 0, type == 20);
            char t[128];
            if (e->o.strictMem)
                snprintf(t, sizeof t, "out-of-range %s of 0x%llX at ip 0x%llX", kind, (unsigned long long)addr, (unsigned long long)e->rr(R_RIP));
            else
                snprintf(t, sizeof t, "access to non-canonical address 0x%llX at ip 0x%llX", (unsigned long long)addr, (unsigned long long)e->rr(R_RIP));
            e->faulted = true; e->faultWhy = t; e->U.emu_stop(e->uc);
        }
        return ok;
    }
    static bool W_inImage(Emu* e, uint64_t a) { return e->W.im && a >= e->W.im->base && a - e->W.im->base < e->W.im->img.size(); }
    static void OnWrite(uc_engine*, int, uint64_t addr, int size, int64_t, void* ud) {
        Emu* e = ((SemEngine*)ud)->cur;
        if (addr < kNullish) { e->R.nullPage = true; e->noteWild(addr); }
        e->touch(addr, size > 0 ? (uint64_t)size : 1);
        uint64_t slot = 0;
        if (e->hitsCookieSlot(addr, size > 0 ? (uint64_t)size : 1)) e->R.faultCookieSlot = true;
        if (!e->faulted && e->hitsRetSlot(addr, size > 0 ? (uint64_t)size : 1, slot)) {
            e->noteFault(e->rr(R_RIP), slot, size > 0 ? (uint32_t)size : 0, true); e->faulted = true;
            e->R.faultReturnSlot = true;   // noteFault used the slot address; the write itself covered it
            if (e->hitsCookieSlot(addr, size > 0 ? (uint64_t)size : 1)) e->R.faultCookieSlot = true;
            e->faultWhy = "return address overwritten at 0x" + hx(slot) + " (ip 0x" + hx(e->rr(R_RIP)) + ")";
            e->U.emu_stop(e->uc);
        }
        for (int i = 0; i < size; ++i) { if (!e->W.inFrame(addr + i)) e->written.insert(addr + i); else if (e->o.coverage) e->frameWritten.insert(addr + i); }
        // the width of the last store into each 8-byte stack slot (`mov dword ptr [rsp+28h], r14d`: an int stack argument whose
        // high dword is stale frame content, not part of the argument)
        if (e->W.inFrame(addr)) {
            uint64_t sl = addr & ~7ull;
            if (!e->R.fillOf.empty()) for (uint64_t q = addr - 7; q < addr + size; ++q) e->R.fillOf.erase(q);
            e->slotW[sl] = addr == sl && size < 8 ? (uint8_t)size : 8; e->slotFresh.insert(sl);
            if (size > 8) for (uint64_t q = sl + 8; q < addr + size; q += 8) e->slotW[q] = 8;
        }
    }
    uint8_t gOnly = 0, xOnly[4] = {};   // SemCall::gOnly / xOnly so far
    uint32_t fresh = 0; std::unordered_set<uint64_t> slotFresh;   // argument registers / stack slots written since the last call
    std::unordered_map<uint64_t, uint64_t> weakFill;   // frame bytes past the modelled part of an object handed to a callee -> that object
    std::unordered_map<uint64_t, uint8_t> slotW;   // stack slot -> bytes its last store wrote
    std::unordered_set<uint64_t> readSeen;
    std::set<uint64_t> objects;                  // the frame addresses this function handed to callees: where its objects start
    std::unordered_set<uint64_t> filled;         // frame bytes a callee of unknown reach was modelled to fill
    std::unordered_set<uint64_t> frameWritten;   // frame bytes this function wrote (an out-parameter fill leaves them alone)
    static void OnRead(uc_engine*, int, uint64_t addr, int size, int64_t, void* ud) {
        Emu* e = ((SemEngine*)ud)->cur;
        if (addr < kNullish) { e->R.nullPage = true; e->noteWild(addr); }
        const bool filledCell = e->o.cmplog && e->W.inFrame(addr) && e->filledWord(addr);   // (what a callee returned through our frame is an input too)
        if (e->o.cmplog && (filledCell || !e->W.inFrame(addr))) e->ring[e->ringN++ & 7] = { addr, (uint8_t)size };
        if ((!filledCell && e->W.inFrame(addr)) || e->R.reads.size() >= 512 || !e->readSeen.insert(addr).second) return;
        e->R.reads.push_back({ addr, (uint8_t)size });
    }
    static void OnIntr(uc_engine*, uint32_t no, void* ud) {
        Emu* e = ((SemEngine*)ud)->cur; e->ev = Ev::Trap; e->faultWhy = "interrupt " + std::to_string(no);
        if (e->o.strictMem && no == 0) e->noteFault(e->rr(R_RIP), 0, 0, false);   // #DE: the div instruction
        e->U.emu_stop(e->uc);
    }
    static bool OnInvalid(uc_engine*, void* ud) {
        Emu* e = ((SemEngine*)ud)->cur; e->ev = Ev::Trap; e->faultWhy = "invalid instruction";
        // a VEX / EVEX prefix (C4, C5, 62): a valid instruction this emulator has no code for, which says nothing about the function
        uint8_t op = 0;
        if (e->U.mem_read(e->uc, e->rr(R_RIP), &op, 1) == 0 && (op == 0xC4 || op == 0xC5 || op == 0x62)) e->unsupported = true;
        return false;
    }

    bool prepare();
    // is the whole granule file-backed image (nothing in it depends on the world's seed)?
    bool fileBytes(uint64_t p) const {
        const Image& im = *W.im;
        if (p < im.base || p + kGran > im.base + im.img.size()) return false;
        uint64_t lo = p - im.base, hi = lo + kGran;
        for (auto& sec : im.secs) if (sec.write() && lo < (uint64_t)sec.va + std::max(sec.vsize, sec.rawsize) && hi > (uint64_t)sec.va + sec.rawsize) return false;
        return true;
    }
    bool decode();
    void recordCall(uint64_t ip, uint64_t target, uint64_t argRsp, bool tail);
    void fakeReturn(int k, uint32_t clobMask, uint8_t retSize);
    void run();
};

bool Emu::decode() {
    csh cs;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return false;
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
    const Image& im = *W.im;
    for (auto& [lo, hi] : fn.liftRanges) {
        uint64_t va = lo, pend = 0; int pendN = 0;   // the last compare, and the instructions since
        while (va < hi) {
            uint32_t r = im.vaToRva(va);
            cs_insn* ci = nullptr;
            size_t n = im.valid(r, 1) ? cs_disasm(cs, im.ptr(r), std::min<size_t>(16, im.img.size() - r), va, 1, &ci) : 0;
            if (n != 1) break;
            InsnInfo ii; ii.size = (uint8_t)ci->size; ii.call = ci->id == X86_INS_CALL;
            ii.rdtsc = ci->id == X86_INS_RDTSC;
            if (fn.ownCalls.count(va)) ii.call = false;   // runs on in this function
            switch (ci->id) {
            case X86_INS_COMISS: case X86_INS_UCOMISS: case X86_INS_MINSS: case X86_INS_MAXSS: case X86_INS_CMPSS: case X86_INS_MINPS: case X86_INS_MAXPS: case X86_INS_CMPPS: ii.fcmp = 4; break;
            case X86_INS_COMISD: case X86_INS_UCOMISD: case X86_INS_MINSD: case X86_INS_MAXSD: case X86_INS_CMPSD: case X86_INS_MINPD: case X86_INS_MAXPD: case X86_INS_CMPPD: ii.fcmp = 8; break;
            default: break;
            }
            if (o.coverage && ci->detail) for (int k = 0; k < ci->detail->x86.op_count; ++k) {
                const cs_x86_op& op = ci->detail->x86.operands[k];
                if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RSP && op.mem.index == X86_REG_INVALID && (op.access & CS_AC_READ) && ci->id != X86_INS_LEA)
                    E.rspReads.insert(op.mem.disp & ~7ll);
            }
            if (o.coverage && (ci->id == X86_INS_CMP || ci->id == X86_INS_TEST) && ci->detail)
                for (int k = 0; k < ci->detail->x86.op_count; ++k) if (ci->detail->x86.operands[k].type == X86_OP_IMM) E.consts.insert(ci->detail->x86.operands[k].imm);
            if (ii.call && ci->size == 5 && ci->bytes[0] == 0xE8) ii.direct = va + 5 + (int64_t)(int32_t)(ci->bytes[1] | ci->bytes[2] << 8 | ci->bytes[3] << 16 | (uint32_t)ci->bytes[4] << 24);
            else if (ii.call && ci->detail && ci->detail->x86.op_count == 1) {
                const cs_x86_op& op = ci->detail->x86.operands[0];
                if (op.type == X86_OP_REG) ii.reg = UcGpr(op.reg);
                else if (op.type == X86_OP_MEM && op.mem.segment == X86_REG_INVALID) {
                    ii.mem = true; ii.disp = op.mem.disp; ii.scale = op.mem.scale;
                    ii.ripRel = op.mem.base == X86_REG_RIP;
                    ii.base = ii.ripRel ? -1 : UcGpr(op.mem.base); ii.index = UcGpr(op.mem.index);
                }
            }
            Access(cs, ci, ii);
            if (ci->detail && cs_insn_group(cs, ci, CS_GRP_JUMP) && ci->detail->x86.op_count == 1 && ci->detail->x86.operands[0].type == X86_OP_IMM) ii.jump = (uint64_t)ci->detail->x86.operands[0].imm;
            if (ci->id == X86_INS_JMP) ii.flow = ii.jump ? 1 : ci->detail && ci->detail->x86.operands[0].type == X86_OP_REG && ci->bytes[0] != 0x48 ? 4 : 2;
            else if (ci->id == X86_INS_RET || ci->id == X86_INS_INT3 || ci->id == X86_INS_UD2) ii.flow = 3;
            if (o.coverage && ci->detail && ci->detail->x86.op_count >= 1) {
                const cs_x86& x = ci->detail->x86;
                const int kind = ci->id == X86_INS_CMP || ci->id == X86_INS_SUB || ci->id == X86_INS_ADD || ci->id == X86_INS_DEC || ci->id == X86_INS_INC ? 1
                               : ci->id == X86_INS_TEST || ci->id == X86_INS_AND ? 2 : 0;
                auto opd = [&](const cs_x86_op& p, InsnInfo::Opd& q) -> bool {
                    q.size = p.size;
                    if (p.type == X86_OP_IMM) { q.disp = p.imm; return true; }
                    if (p.type == X86_OP_REG) { q.reg = UcSub(p.reg, q.shift); return q.reg >= 0; }
                    if (p.type != X86_OP_MEM || p.mem.segment != X86_REG_INVALID) return false;
                    q.mem = true; q.scale = p.mem.scale; q.disp = p.mem.disp;
                    if (p.mem.base == X86_REG_RIP) q.disp += (int64_t)(va + ci->size);
                    else if (p.mem.base != X86_REG_INVALID && (q.base = UcGpr(p.mem.base)) < 0) return false;
                    return p.mem.index == X86_REG_INVALID || (q.index = UcGpr(p.mem.index)) >= 0;
                };
                if (kind && opd(x.operands[0], ii.ca)) {
                    bool ok = true;
                    if (ci->id == X86_INS_DEC || ci->id == X86_INS_INC) { ii.cb.size = ii.ca.size; ii.cb.disp = ci->id == X86_INS_DEC ? 1 : -1; }
                    else ok = x.op_count == 2 && opd(x.operands[1], ii.cb);
                    if (ok && ci->id == X86_INS_ADD) { ok = x.operands[1].type == X86_OP_IMM; ii.cb.disp = -ii.cb.disp; }
                    if (ok) { ii.cmp = (uint8_t)kind; pend = va; pendN = 0; }   // the jump that follows says whether it decides one
                } else if (kind) pend = 0;
                if (cs_insn_group(cs, ci, CS_GRP_JUMP) && ci->id != X86_INS_JMP && x.operands[0].type == X86_OP_IMM && pend && pendN <= 8) {
                    SemJcc& j = E.jccs[pend];
                    if (!j.next) { j.taken = (uint64_t)x.operands[0].imm; j.next = va + ci->size; }
                    j.range |= ci->id == X86_INS_JA || ci->id == X86_INS_JAE || ci->id == X86_INS_JB || ci->id == X86_INS_JBE;
                }
                if (pend && ++pendN > 8) pend = 0;
            }
            insns[va] = ii; va += ci->size;
            if (ii.call && ii.direct) {
                uint32_t tr = im.vaToRva(ii.direct);
                if (tr != 0xFFFFFFFFu && IsCookieCheck(im, tr)) E.cookie = true;
            }
            cs_free(ci, n);
        }
    }
    cs_close(&cs);
    for (auto& kv : insns) if (kv.second.cmp && !E.jccs.count(kv.first)) kv.second.cmp = 0;   // plain arithmetic
    {   // what can run at all: from the entry along the jumps. The range can hold more (the next function, padding, the int3 after a
        // call that never returns): counted as code that did not run, it made a fully run function look barely tested
        std::vector<uint64_t> todo{ fn.base + fn.rva }; std::unordered_set<uint64_t> live; bool& table = E.table; table = false;
        while (!todo.empty()) {
            uint64_t a = todo.back(); todo.pop_back();
            for (;;) {
                auto it = insns.find(a);
                if (it == insns.end() || !live.insert(a).second) break;
                const InsnInfo& ii = it->second;
                if (ii.jump) todo.push_back(ii.jump);
                if (ii.flow == 4) table = true;   // a switch: where it goes is in its table (a tail call through a register has a REX.W prefix)
                if (ii.flow || (ii.call && fn.noRetCallSites.count(a))) break;
                a += ii.size;
            }
        }
        E.reach.clear();
        if (!table) E.reach = std::move(live);
    }
    // each call: the volatile registers the code after it reads before writing them, on any path up to the next call -- and those
    // that call takes as arguments without anyone setting them again (only where this callee is known to leave them alone: else
    // they hold garbage there, which our C passes as 0)
    for (auto& [cva, ii] : insns) {
        if (!ii.call) continue;
        uint8_t keep = 0, keepAny = 0, leaves = 0;
        if (const uint32_t t = ii.direct ? im.vaToRva(ii.direct) : 0xFFFFFFFFu; t != 0xFFFFFFFFu)
            if (const Summary* cs = d.summary(t, d.maxDepth); cs && cs->known)
                for (int b = 0; b < 4; ++b) { static const int arg[4] = { RCX, RDX, R8, R9 }; if (!(cs->clobbers >> arg[b] & 1)) leaves |= (uint8_t)(1 << b); }
        std::vector<std::pair<uint64_t, uint8_t>> todo{ { cva + ii.size, 0 } };   // (address, registers written on the way)
        std::unordered_map<uint64_t, uint8_t> seen;
        for (int left = 400; !todo.empty() && left > 0;) {
            auto [a, written] = todo.back(); todo.pop_back();
            for (; left > 0; --left) {
                auto it = insns.find(a);
                if (it == insns.end()) break;
                const InsnInfo& n = it->second;
                auto [sit, fresh] = seen.emplace(a, written);
                if (!fresh) { if ((sit->second & ~written) == 0) break; written &= sit->second; sit->second = written; }
                keep |= (uint8_t)(n.rd & ~written);
                written |= n.wr;
                if (n.call) {
                    const uint32_t t = n.direct ? im.vaToRva(n.direct) : 0xFFFFFFFFu;
                    if (const Summary* cs = t != 0xFFFFFFFFu ? d.summary(t, d.maxDepth) : nullptr; cs && cs->known)
                        for (size_t j = 0; j < cs->params.size(); ++j) {
                            const int slot = cs->params[j].slot >= 0 ? cs->params[j].slot : (int)j;
                            if (slot < 4 && !cs->params[j].isFloat && !cs->params[j].unread) { keepAny |= (uint8_t)((1 << slot) & ~written); keep |= (uint8_t)((1 << slot) & leaves & ~written); }
                        }
                    break;
                }
                if (n.jump) todo.push_back({ n.jump, written });
                if (n.flow) break;
                a += n.size;
            }
        }
        static const int vol[6] = { RCX, RDX, R8, R9, R10, R11 };
        for (int b = 0; b < 6; ++b) { if (keep & (1 << b)) ii.keep |= 1u << vol[b]; if ((keep | keepAny) & (1 << b)) ii.keepAny |= 1u << vol[b]; }
    }
    return !insns.empty();
}

void Emu::recordCall(uint64_t ip, uint64_t target, uint64_t argRsp, bool tail) {
    SemCall c; c.ip = ip; c.target = target; c.tail = tail;
    auto ii = insns.find(ip);
    if (ii != insns.end()) {
        static const char* gn[16] = { "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15" };
        auto gidx = [](int u) { for (int g = 0; g < 16; ++g) if (kGpr[g] == u) return g; return -1; };
        int bi = ii->second.mem ? gidx(ii->second.base) : -1;
        int ri = ii->second.reg >= 0 ? gidx(ii->second.reg) : -1;
        if (ii->second.mem && bi >= 0) {
            c.base = rr(kGpr[bi]); c.baseReg = gn[bi]; c.slotOff = ii->second.disp;
        } else if (ri >= 0) {
            c.base = rr(kGpr[ri]); c.baseReg = gn[ri];
        }
    }
    for (int r : { R_RCX, R_RDX, R_R8, R_R9 }) c.a.push_back(rr(r));
    for (int k = 0; k < 60; ++k) c.a.push_back(rdq(argRsp + 0x20 + 8 * k));
    for (int x = 0; x < 4; ++x) { uint64_t v[2]; xr(x, v); c.x.push_back(v[0]); }
    raxSinceCall = false;
    c.aw.assign(argW, argW + 4);
    for (int k = 0; k < 60; ++k) { auto f = slotW.find(argRsp + 0x20 + 8 * k); c.aw.push_back(f != slotW.end() ? f->second : 8); }
    c.fresh = fresh & 0xF;
    c.gOnly = gOnly; memcpy(c.xOnly, xOnly, 4); gOnly = 0; memset(xOnly, 0, 4);
    uint64_t lowLocal = ~0ull;   // the first object of the frame an argument points to: the argument area ends below it
    for (int k = 0; k < 60; ++k) {
        const uint64_t v = c.a[k];
        if (W.inFrame(v) && v > argRsp + 0x20) lowLocal = std::min(lowLocal, v);
    }
    // (a slot this function reads back itself is a variable of its own, not an argument)
    for (int k = 0; k < 60; ++k) {
        const uint64_t at = argRsp + 0x20 + 8 * k;
        if (at < lowLocal && slotFresh.count(at) && !E.rspReads.count(0x20 + 8 * k)) c.fresh |= 1ull << (4 + k);
    }
    fresh = 0; slotFresh.clear();
    if (o.noRetBySummary) {
        c.obj.resize(8);
        for (int k = 0; k < 8; ++k) {
            const uint64_t p = c.a[k];
            if (!W.inFrame(p) || p < argRsp || p >= W.rsp0()) continue;
            size_t n = (size_t)std::min<uint64_t>(128, W.rsp0() - p);
            for (uint64_t q : c.a) if (q > p && q < p + n) n = (size_t)(q - p);   // (the next object starts there)
            auto& ob = c.obj[k]; ob.at = p; ob.b.resize(n); ob.own.resize(n);
            mapPage(p); mapPage(p + n - 1); U.mem_read(uc, p, ob.b.data(), n);
            for (size_t b = 0; b < n; ++b) ob.own[b] = frameWritten.count(p + b) != 0;
        }
    }
    R.calls.push_back(c);
}

// The callee "returns": rax/xmm0 get call k's value, the registers its summary
// says it clobbers get garbage (exactly the defs the lifter gave the call).
void Emu::fakeReturn(int k, uint32_t m, uint8_t retSize) {
    // a callee returning n < 8 integer bytes is modelled as zero-extending them (dc reads only those)
    // a callee whose summary never writes rax / xmm0 leaves them (the lifter copies the old value back)
    if (m & 1u) rw(R_RAX, retSize && retSize < 8 ? W.callRet(k) & MaskOf(retSize) : W.callRet(k));
    if (m & (1u << 16)) xw(0, W.callRet(k), W.clob(k, 32));
    const int gi[6] = { RCX, RDX, R8, R9, R10, R11 };
    for (int r : gi) if (m & (1u << r)) rw(kGpr[r], W.clob(k, r));
    for (int b = 0; b < 4; ++b) if (m & (1u << gi[b])) argW[b] = 8;   // a callee's clobber is a full write
    for (int x = 1; x <= 5; ++x) if (m & (1u << (16 + x))) xw(x, W.clob(k, 16 + x), W.clob(k, 32 + x));
}

// The emulator this run starts from: a new one, or the last run's with its registers and memory put back.
bool Emu::prepare() {
    E.api = &U; E.cur = this;
    if (E.uc && (E.im != W.im || E.fn != &fn || !E.fresh || mapped.size() > 64)) E.close();   // (many pages: filling a few again is cheaper)
    if (!E.uc) {
        if (U.open(UC_ARCH_X86, UC_MODE_64, &E.uc) != 0) { E.uc = nullptr; R.end = SemEnd::Unsupported; R.why = "uc_open failed"; return false; }
        uc = E.uc;
        uc_hook h;
        U.hook_add(uc, &h, UC_HOOK_CODE, (void*)&OnCode, &E, 1, 0);
        U.hook_add(uc, &h, UC_HOOK_MEM_UNMAPPED, (void*)&OnUnmapped, &E, 1, 0);
        U.hook_add(uc, &h, UC_HOOK_MEM_WRITE, (void*)&OnWrite, &E, 1, 0);
        if (o.coverage) U.hook_add(uc, &h, UC_HOOK_MEM_READ, (void*)&OnRead, &E, 1, 0);
        U.hook_add(uc, &h, UC_HOOK_INTR, (void*)&OnIntr, &E, 1, 0);
        U.hook_add(uc, &h, UC_HOOK_INSN_INVALID, (void*)&OnInvalid, &E, 1, 0);
        if (U.context_alloc && U.context_save && U.context_restore && U.context_free && U.context_alloc(uc, &E.fresh) == 0) {
            if (U.context_save(uc, E.fresh) != 0) { U.context_free(E.fresh); E.fresh = nullptr; }
        } else E.fresh = nullptr;
        if (E.im != W.im || E.fn != &fn || insns.empty()) {
            insns.clear(); E.consts.clear(); E.rspReads.clear(); E.jccs.clear(); E.cookie = false;
            E.im = W.im; E.fn = &fn;
            if (!decode()) { insns.clear(); R.end = SemEnd::Unsupported; R.why = "decode failed"; return false; }
        }
    } else {
        uc = E.uc;
        U.context_restore(uc, E.fresh);
        auto poked = [](const std::map<uint64_t, uint8_t>& m, uint64_t p) { auto it = m.lower_bound(p); return it != m.end() && it->first < p + kGran; };
        const bool samePoke = E.poke == W.poke;
        for (uint64_t p : mapped) {
            bool stale = E.dirty.count(p) || (!samePoke && (poked(E.poke, p) || poked(W.poke, p)));
            if (!stale && E.salt != W.salt) stale = p + kGran > SemWorld::kStackLo && p < SemWorld::kStackTop;
            if (!stale && E.seed != W.seed) stale = !fileBytes(p);   // the file's own bytes are the same in every world
            if (!stale) continue;
            putGranule(p);
        }
    }
    E.dirty.clear(); E.seed = W.seed; E.salt = W.salt; E.poke = W.poke;
    inherited = mapped.size();
    if (o.cmplog) R.jccs = E.jccs;
    R.consts = E.consts; if (E.cookie) R.cookieProtected = true;
    return true;
}

void Emu::run() {
    if (!prepare()) return;
    if (++E.runs == 0) { for (auto& kv : insns) kv.second.run = 0; E.runs = 1; }
    for (int r = 0; r < 16; ++r) rw(kGpr[r], W.gpr[r]);
    rw(R_RSP, W.rsp0());
    for (int x = 0; x < 16; ++x) xw(x, W.xmm[x][0], W.xmm[x][1]);
    rw(R_GS_BASE, SemWorld::kTeb);
    mapPage(W.rsp0());
    uint64_t pc = fn.base + fn.rva;
    const Image& im = *W.im;
    for (int guard = 0; guard < 100000; ++guard) {
        ev = Ev::None; faultWhy.clear();
        int err = U.emu_start(uc, pc, 0, 0, 0);
        uint64_t rip = rr(R_RIP);
        if (faulted) { R.end = SemEnd::Fault; R.why = faultWhy; break; }
        if (ev == Ev::Return) { R.end = SemEnd::Return; break; }
        if (ev == Ev::Timeout) { R.end = SemEnd::Timeout; R.why = "step budget"; break; }
        if (unsupported) { R.end = SemEnd::Unsupported; R.why = "AVX instructions, which the emulator does not have"; break; }
        if (ev == Ev::Trap) {
            R.end = SemEnd::Halt; R.why = faultWhy;
            // `call X; int3`: the original's compiler knew X does not come back
            if (o.noRetBySummary && !R.calls.empty() && !R.calls.back().tail && faultWhy.find("interrupt 3") != std::string::npos) {
                auto lc = insns.find(R.calls.back().ip);
                if (lc != insns.end() && lc->first + lc->second.size == prevIp) { R.why = "noreturn"; R.haltTarget = R.calls.back().target; }
            }
            break;
        }
        if (ev == Ev::Fault) { R.end = SemEnd::Fault; R.why = faultWhy; break; }
        if (ev == Ev::Timestamp) {
            uint64_t t = W.timestamp(R.timestampReads++);
            rw(R_RAX, (uint32_t)t);
            rw(R_RDX, t >> 32);
            pc = evAddr + insns[evAddr].size;
            continue;
        }
        if (ev == Ev::Call) {
            uint64_t ip = evAddr; uint8_t isz = insns[ip].size;
            uint64_t sp = rr(R_RSP);
            if (o.noRetBySummary && !W.inFrame(sp)) { R.end = SemEnd::Fault; R.why = "a frame of random size (alloca) leaves the stack"; break; }
            if (R.calls.size() >= kMaxCalls) { R.end = SemEnd::Timeout; R.why = "call budget"; break; }
            const InsnInfo& ci = insns[ip];
            uint64_t target = ci.direct;
            std::string impName;   // `call [rip+IAT slot]`: the import dc models by its prototype (ImportProtos.cpp)
            if (!target) {   // indirect: evaluate the operand
                if (ci.reg >= 0) target = rr(ci.reg);
                else if (ci.mem) {
                    uint64_t a = (uint64_t)ci.disp + (ci.ripRel ? ip + isz : 0) + (ci.base >= 0 ? rr(ci.base) : 0) + (ci.index >= 0 ? rr(ci.index) * (uint64_t)ci.scale : 0);
                    a &= 0x000FFFFFFFFFFFFFull;   // (the emulator's own loads and jumps keep 52 bits of an address: the same here)
                    if (a >= 0x0000800000000000ull) { noteWild(a); R.end = SemEnd::Fault; R.why = "call operand at a non-canonical address"; break; }
                    if (ci.ripRel && ci.base < 0 && ci.index < 0) {
                        uint32_t slot = im.vaToRva(a);
                        auto ii = slot != 0xFFFFFFFFu ? im.iat.find(slot) : im.iat.end();
                        if (ii != im.iat.end()) impName = ii->second;
                    }
                    target = rdq(a);
                } else { R.end = SemEnd::Unsupported; R.why = "call operand form"; break; }
            }
            if (o.noRetBySummary) {   // machine vs machine: an import thunk (`jmp [rip+slot]`) is its import: both sides call what the slot holds
                // (the rebuilt layout can run past the original's end over the next function: only its own range is read from it)
                const Image& im = o.ownThunks.count(target) ? *W.im : d.image();
                uint32_t tr = im.vaToRva(target);
                if (tr != 0xFFFFFFFFu && im.valid(tr, 7)) {
                    uint32_t q = im.u8(tr) == 0x48 ? 1 : 0;
                    if (im.u8(tr + q) == 0xFF && im.u8(tr + q + 1) == 0x25) {
                        uint64_t slot = target + q + 6 + (int64_t)(int32_t)im.u32(tr + q + 2);
                        uint32_t sr = im.vaToRva(slot);
                        auto ii = sr != 0xFFFFFFFFu ? im.iat.find(sr) : im.iat.end();
                        if (ii != im.iat.end()) impName = ii->second;
                        target = rdq(slot);
                    }
                }
            }
            uint32_t trva = im.vaToRva(target);
            if (impName.find("security_check_cookie") != std::string::npos) R.cookieProtected = true;
            if (trva != 0xFFFFFFFFu && IsCookieCheck(im, trva)) R.cookieProtected = true;
            bool guarded = false;
            if (trva != 0xFFFFFFFFu && IsGuardDispatch(im, trva)) { target = rr(R_RAX); trva = im.vaToRva(target); guarded = true; }   // CFG dispatch calls rax
            if (trva != 0xFFFFFFFFu && (IsChkstk(im, trva) || IsCookieCheck(im, trva))) { pc = ip + isz; continue; }   // invisible in dc
            if (o.noRetBySummary && !impName.empty()) {   // a pure libm import: its real result, and no call (a compiler may fold it away)
                uint64_t x0[2], x1[2], r; xr(0, x0); xr(1, x1);
                if (PureMath(impName, x0[0], x1[0], r)) { xw(0, r, 0); pc = ip + isz; continue; }
            }
            // memset / memcpy / memmove: their effect, and no call (cl inlines them as rep stos / movups at will, and calls them
            // where it does not: a skipped memset left a frame buffer as seeded junk that the code then copied to a global)
            std::string memName = impName;
            if (memName.empty()) if (const std::string* b = SemMemBuiltin(target)) memName = *b;
            if ((o.noRetBySummary || o.strictMem) && (memName == "memset" || memName == "memcpy" || memName == "memmove") && memOp(memName, rr(R_RCX), rr(R_RDX), rr(R_R8))) {
                pc = ip + isz; continue;
            }
            // probe call-following: step into a direct in-image callee under strict memory rather than stubbing it, so a
            // fault inside the helper (an unbounded write in Bitstream_ReadBytes, a read through a wild pointer) is seen.
            // We perform the call by hand -- push the return address and jump -- so OnCode never re-enters this instruction;
            // the callee runs its own code (decoded on demand by followAdopt) and its `ret` brings us back.
            bool followTarget = ci.direct || (o.followIndirect && trva != 0xFFFFFFFFu && im.isExec(trva));
            if ((o.followCalls || o.pureCallees.count(target)) && (int)followStack.size() < o.followDepth && followTarget && impName.empty()
                && trva != 0xFFFFFFFFu && !fn.noRetCallSites.count(ip)
                && !(trva != 0xFFFFFFFFu && (IsChkstk(im, trva) || IsCookieCheck(im, trva)))) {
                uint64_t ret = ip + isz, sp2 = sp - 8;
                if (mapPage(sp2)) {
                    touch(sp2, 8); U.mem_write(uc, sp2, &ret, 8);
                    rw(R_RSP, sp2);
                    followStack.push_back({ ret, sp, ip, target });   // rsp is back to `sp` once the callee's ret pops this return address
                    pc = target;
                    continue;
                }
            }
            recordCall(ip, target, sp, false);
            R.calls.back().imp = impName;
            if (fn.noRetCallSites.count(ip)) { R.end = SemEnd::Halt; R.why = "noreturn"; R.haltTarget = target; break; }
            if (o.noRetBySummary && !impName.empty() && IsNoReturnImportName(impName)) { R.end = SemEnd::Halt; R.why = "noreturn"; R.haltTarget = target; break; }
            if (o.noRetTargets && o.noRetTargets->count(target)) { R.end = SemEnd::Halt; R.why = "noreturn"; R.haltTarget = target; break; }
            if (o.noRetBySummary && trva != 0xFFFFFFFFu) { const Summary* s = d.summary(trva, d.maxDepth); if (s && s->noReturn) { R.end = SemEnd::Halt; R.why = "noreturn"; R.haltTarget = target; break; } }
            uint32_t m = 0xFFFFFFFFu; uint8_t rs = 0;
            // an indirect call's target is known to dc only when it devirtualised it (or it is the CFG stub's
            // rax): otherwise dc models an unknown callee, and so does the machine side
            bool known = ci.direct || fn.devirt.count(ip) || guarded;
            if (trva != 0xFFFFFFFFu && known) { const Summary* s = d.summary(trva, d.maxDepth); if (s) { m = s->clobbers; rs = s->retFloat ? 0 : s->retSize; } }
            if (!impName.empty()) if (const Summary* is = ImportSummary(impName)) rs = is->retFloat ? 0 : is->retSize;   // an int result is 32 bits
            if (o.noRetBySummary) {   // registers the code after the call reads: the ORIGINAL's compiler knew this callee leaves them
                size_t k = R.calls.size() - 1;
                R.keeps.push_back(ci.keep);
                // the rebuilt run uses the original's mask for the same call: its own reads must not vouch for themselves
                uint32_t keep = o.keepByCall ? (k < o.keepByCall->size() ? (*o.keepByCall)[k] : 0u) : ci.keep;
                // ...except a callee cl compiled in the same object: it saw that callee's code and may keep a volatile register
                // across it (`lea r12, [rdx+18h]` after the call) -- that is the compiler's own verified contract
                if (o.keepByCall && o.sameObjCallees && o.sameObjCallees->count(target)) keep |= ci.keepAny;
                m &= ~keep;
                if (W.clobberAll) m |= 0xFC6u & ~keep;   // rcx rdx r8-r11 (Gpr order: bits 1, 2, 8-11)
            }
            fakeReturn((int)R.calls.size() - 1, m, rs);
            // a static initialised on first use: `_Init_thread_header(&guard); if (guard == -1) { ... }`. The header makes it -1 for the
            // thread that is to do it; skipped, no run ever entered the initialisation
            if (o.noRetBySummary && ci.direct) {
                const uint64_t g = R.calls.back().a[0], nx = ip + isz; const uint32_t nr = im.vaToRva(nx);
                if (nr != 0xFFFFFFFFu && im.valid(nr, 71)) for (uint32_t k = 0; k < 64; ++k) {   // (right after the call, or behind what the source sets up there)
                    const uint8_t op = im.u8(nr + k), rm = im.u8(nr + k + 1);
                    const int64_t disp = (int32_t)im.u32(nr + k + 2);
                    bool minus1 = op == 0x83 && rm == 0x3D && im.u8(nr + k + 6) == 0xFF && nx + k + 7 + disp == g;
                    if (!minus1 && op == 0x39 && (rm & 0xC7) == 0x05 && nx + k + 6 + disp == g) {   // `cmp [guard], edi` with -1 kept in edi
                        const uint8_t rex = k ? im.u8(nr + k - 1) : 0;
                        minus1 = (uint32_t)rr(kGpr[(rm >> 3 & 7) + ((rex & 0xFC) == 0x44 ? 8 : 0)]) == 0xFFFFFFFFu;
                    }
                    if (!minus1 || !mapPage(g)) continue;
                    const uint32_t v = 0xFFFFFFFFu; touch(g, 4); U.mem_write(uc, g, &v, 4); break;
                }
            }
            if (o.noRetBySummary) {   // machine vs machine: what the skipped callee writes through a pointer into our frame (an out-parameter)
                const Summary* s = trva != 0xFFFFFFFFu && known ? d.summary(trva, d.maxDepth) : nullptr;
                const SemCall& c = R.calls.back();
                int k = (int)R.calls.size() - 1;
                int np = s && s->known ? (int)std::min<size_t>(s->params.size(), c.a.size()) : 4;   // a[4 + k] = stack argument k
                for (int j = 0; j < np; ++j) if (W.inFrame(c.a[j]) && c.a[j] >= sp) objects.insert(c.a[j]);
                for (int j = 0; j < np; ++j) {
                    uint64_t p = c.a[j];
                    if (!W.inFrame(p) || p < sp) continue;
                    // known extent: the callee writes that much; unknown: up to 64 bytes, but never a byte this function already
                    // wrote (its live locals, saved registers, a size field it set: GetSystemInfo's struct, an OVERLAPPED)
                    size_t n = 64; bool skipWritten = true;
                    if (s && s->known) { if ((size_t)j >= s->params.size() || s->params[j].isFloat || s->params[j].unread || s->params[j].readOnly) continue; if (s->params[j].extent) { n = std::min<size_t>(s->params[j].extent, 256); skipWritten = false; } }
                    // (an object ends where the next one starts: a smart pointer's made-up content ran over the one beside it, on
                    // the side whose frame has them in that order)
                    size_t end = 0x400;
                    if (skipWritten) { auto nx = objects.upper_bound(p); if (nx != objects.end() && *nx - p < end) end = (size_t)(*nx - p); n = std::min(n, end); }
                    mapPage(p); mapPage(p + n - 1);
                    for (size_t b = 0; b < n; ++b) {
                        if (skipWritten && frameWritten.count(p + b)) continue;
                        if (p + b >= W.rsp0() + 0x28) break;                          // our home slots are ours; above them the caller's
                        // an object below the return address (a local) ends there: past it lie the home slots, where the code
                        // may have saved a callee-saved register (`mov [rsp+10h], rbx`) -- an over-wide extent clobbered it
                        if (p < W.rsp0() && p + b >= W.rsp0()) break;
                        if (p + b >= W.rsp0() && p + b < W.rsp0() + 8) continue;      // never the return address
                        uint8_t v = (uint8_t)(W.fillWord(k, 64 + 8 * j + (int)(b / 8)) >> (8 * (b & 7)));
                        touch(p + b, 1); U.mem_write(uc, p + b, &v, 1); weakFill.erase(p + b); if (o.cmplog && !(b & 7)) R.fillOf[p + b] = SemWorld::FillKey(k, 64 + 8 * j + (int)(b / 8)); if (skipWritten) filled.insert(p + b);
                    }
                    // the rest of an object of unknown size: content by its offset in the object, not by its address -- the two sides
                    // lay their frames out differently. Never over what the function or a modelled fill wrote; the nearest object owns a byte
                    if (skipWritten) for (size_t b = n; b < end && p + b < W.rsp0(); ++b) {
                        const uint64_t q = p + b;
                        if (frameWritten.count(q) || filled.count(q)) continue;
                        auto w = weakFill.find(q);
                        if (w != weakFill.end() && w->second > p) continue;
                        if ((q & 0xFFF) == 0 || b == n) mapPage(q);
                        uint8_t v = (uint8_t)(W.fillWord(1000 + j, 64 + (int)(b / 8)) >> (8 * (b & 7)));
                        touch(q, 1); U.mem_write(uc, q, &v, 1); weakFill[q] = p; if (o.cmplog && !(b & 7)) R.fillOf[q] = SemWorld::FillKey(1000 + j, 64 + (int)(b / 8));
                    }
                }
            }
            pc = ip + isz;
            continue;
        }
        if (ev == Ev::Tail) {
            uint64_t sp = rr(R_RSP);
            { uint32_t gr = im.vaToRva(evAddr); if (gr != 0xFFFFFFFFu && IsGuardDispatch(im, gr)) evAddr = rr(R_RAX); }   // jmp to the CFG dispatch stub
            std::string memName;   // a tail jump to memset / memcpy / memmove (an in-image copy, or a thunk of the import)
            if (const std::string* b = SemMemBuiltin(evAddr)) memName = *b;
            if (o.noRetBySummary) {   // machine vs machine: a tail jump to an import thunk is a tail jump to the import (as for calls)
                const Image& ti = o.ownThunks.count(evAddr) ? *W.im : d.image();
                uint32_t tr = ti.vaToRva(evAddr);
                if (tr != 0xFFFFFFFFu && ti.valid(tr, 7)) {
                    uint32_t q = ti.u8(tr) == 0x48 ? 1 : 0;
                    if (ti.u8(tr + q) == 0xFF && ti.u8(tr + q + 1) == 0x25) {
                        uint64_t slotVa = evAddr + q + 6 + (int64_t)(int32_t)ti.u32(tr + q + 2);
                        uint32_t sr = ti.vaToRva(slotVa);
                        auto ii = sr != 0xFFFFFFFFu ? ti.iat.find(sr) : ti.iat.end();
                        if (memName.empty() && ii != ti.iat.end()) memName = ii->second;
                        evAddr = rdq(slotVa);
                    }
                }
            }
            if (memName.empty()) {   // `jmp [rip+IAT slot]` straight to the import
                uint32_t jr = im.vaToRva(prevIp);
                if (jr != 0xFFFFFFFFu && im.valid(jr, 7)) {
                    uint32_t q = im.u8(jr) == 0x48 ? 1 : 0;
                    if (im.u8(jr + q) == 0xFF && im.u8(jr + q + 1) == 0x25) {
                        uint32_t slot = im.vaToRva(prevIp + q + 6 + (int64_t)(int32_t)im.u32(jr + q + 2));
                        auto ii = slot != 0xFFFFFFFFu ? im.iat.find(slot) : im.iat.end();
                        if (ii != im.iat.end()) memName = ii->second;
                    }
                }
            }
            // done in place as for a call (SemEmu memOp), then the tail callee's return: back to our caller. In probe's
            // strict mode this is how an imported memset/memcpy/memmove reached by following a CRT thunk gets its bounds
            // checked -- the copy is modelled here and an overrun faults, rather than the thunk's `jmp [import]` looking
            // like a bad jump or the copy being invisible.
            if ((o.noRetBySummary || o.strictMem) && (memName == "memset" || memName == "memcpy" || memName == "memmove") && memOp(memName, rr(R_RCX), rr(R_RDX), rr(R_R8))) {
                uint64_t ret = rdq(sp);
                rw(R_RSP, sp + 8);
                if (ret == SemWorld::kRetMagic) { R.end = SemEnd::Return; break; }
                pc = ret; continue;
            }
            recordCall(prevIp, evAddr, sp + 8, true);
            {   // the import a `jmp [rip+IAT slot]` tail-jumps to: a noreturn one ends the run here, as a call to it does
                uint32_t jr = im.vaToRva(prevIp);
                if (jr != 0xFFFFFFFFu && im.valid(jr, 7)) {
                    uint32_t q = im.u8(jr) == 0x48 ? 1 : 0;
                    if (im.u8(jr + q) == 0xFF && im.u8(jr + q + 1) == 0x25) {
                        uint32_t slot = im.vaToRva(prevIp + q + 6 + (int64_t)(int32_t)im.u32(jr + q + 2));
                        auto ii = slot != 0xFFFFFFFFu ? im.iat.find(slot) : im.iat.end();
                        if (ii != im.iat.end()) R.calls.back().imp = ii->second;
                    }
                }
            }
            if (o.noRetBySummary && ((!R.calls.back().imp.empty() && IsNoReturnImportName(R.calls.back().imp)) || (o.noRetTargets && o.noRetTargets->count(evAddr)))) {
                R.end = SemEnd::Halt; R.why = "noreturn"; R.haltTarget = evAddr; break;
            }
            uint32_t trva = im.vaToRva(evAddr);
            uint32_t m = 0xFFFFFFFFu; uint8_t rs = 0;
            if (trva != 0xFFFFFFFFu) { const Summary* s = d.summary(trva, d.maxDepth);
                if (s) { m = s->clobbers; rs = s->retFloat ? 0 : s->retSize; }
                if (s && s->noReturn) { R.end = SemEnd::Halt; R.why = "noreturn"; R.haltTarget = evAddr; break; } }
            {   // `jmp [rip+IAT slot]` (FF 25 disp32, optionally REX.W): an import's int result is 32 bits, as in the lifter
                uint32_t jr = im.vaToRva(prevIp);
                if (jr != 0xFFFFFFFFu && im.valid(jr, 7)) {
                    uint32_t o = im.u8(jr) == 0x48 ? 1 : 0;
                    if (im.u8(jr + o) == 0xFF && im.u8(jr + o + 1) == 0x25) {
                        uint32_t slot = im.vaToRva(prevIp + o + 6 + (int64_t)(int32_t)im.u32(jr + o + 2));
                        auto ii = slot != 0xFFFFFFFFu ? im.iat.find(slot) : im.iat.end();
                        if (ii != im.iat.end()) if (const Summary* is = ImportSummary(ii->second)) rs = is->retFloat ? 0 : is->retSize;
                    }
                }
            }
            // a tail callee that never writes rax / xmm0 returns what they held before the jump (as a call does)
            fakeReturn((int)R.calls.size() - 1, m, rs);
            uint64_t ret = rdq(sp);
            rw(R_RSP, sp + 8);
            if (ret == SemWorld::kRetMagic) { R.end = SemEnd::Return; break; }
            pc = ret;   // a tail call out of a nested frame (shouldn't happen)
            continue;
        }
        if (err != 0) { R.end = SemEnd::Fault; R.why = std::string("unicorn: ") + (U.strerror ? U.strerror(err) : "error") + " at " + std::to_string(rip); break; }
        R.end = SemEnd::Timeout; R.why = "step budget"; break;
    }
    if (R.end == SemEnd::None) { R.end = SemEnd::Timeout; R.why = "event budget"; }
    R.steps = steps; R.regions = puts; R.table = E.table;
    R.insns = insns.size();
    if (!E.reach.empty()) { R.insns = E.reach.size(); for (uint64_t a : R.pcs) R.insns += !E.reach.count(a); }
    R.rax = rr(R_RAX);
    R.raxAfterLastCall = raxSinceCall;
    xr(0, R.xmm0);
    for (int g = 0; g < 16; ++g) R.gprEnd[g] = rr(kGpr[g]);
    for (int x = 0; x < 16; ++x) xr(x, R.xmmEnd[x]);
    for (uint64_t a : written) if (o.coverage && W_inImage(this, a) && im.isExec((uint32_t)(a - im.base))) R.wroteCode = true;
    for (uint64_t a : written) { uint8_t b = 0; U.mem_read(uc, a, &b, 1); R.writes[a] = b; }
}

} // namespace

static std::map<uint64_t, std::string> g_memBuiltins;
void SetSemMemBuiltins(const std::map<uint64_t, std::string>& m) { g_memBuiltins = m; }
const std::string* SemMemBuiltin(uint64_t va) { auto it = g_memBuiltins.find(va); return it != g_memBuiltins.end() ? &it->second : nullptr; }
bool SemEmuAvailable(std::string& why) { const Api& a = GetApi(); why = a.why; return a.ok; }

bool SemEmuRun(Decompiler& d, const Function& lifted, const SemWorld& W, const SemOptions& o, SemRun& out) {
    const Api& a = GetApi();
    if (!a.ok) { out.end = SemEnd::Unsupported; out.why = a.why; return false; }
    if (o.engine && !o.strictMem) {
        SemRun before = out;
        bool again;
        { Emu e(a, d, lifted, W, o, out, *o.engine); e.run(); again = e.regionLimit && e.inherited; }
        if (!again) return true;
        o.engine->close(); out = before;   // pages of earlier runs counted against this one's limit: once more in a new emulator
    }
    SemEngine one;
    Emu e(a, d, lifted, W, o, out, one);
    e.run();
    return true;
}

} // namespace dc
