// live/Unwind.cpp -- see Unwind.h.
#include "live/Unwind.h"
#include <capstone/capstone.h>
#include <algorithm>
#include <cstring>
#include <map>

namespace liveunwind {
namespace {

enum { RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15 };

struct RtFn { uint32_t begin, end, info; };

struct ModInfo {
    bool loaded = false;
    std::vector<RtFn> fns;    // sorted by begin
};

template <class T> bool Rd(const ReadFn& read, uint64_t a, T& v) { return read(a, &v, sizeof v) == sizeof v; }

// The exception directory of a module, read from the process.
void LoadPdata(const ModuleRange& m, const ReadFn& read, ModInfo& mi) {
    mi.loaded = true;
    uint32_t lfa = 0; uint16_t magic = 0;
    if (!Rd(read, m.base + 0x3C, lfa) || !Rd(read, m.base + lfa + 24, magic) || magic != 0x20B) return;
    uint32_t rva = 0, size = 0;
    if (!Rd(read, m.base + lfa + 24 + 112 + 3 * 8, rva) || !Rd(read, m.base + lfa + 24 + 112 + 3 * 8 + 4, size) || !rva || size < 12 || size > (64u << 20)) return;
    std::vector<RtFn> v(size / 12);
    if (read(m.base + rva, v.data(), v.size() * 12) != v.size() * 12) return;
    v.erase(std::remove_if(v.begin(), v.end(), [](const RtFn& f) { return f.end <= f.begin; }), v.end());
    std::sort(v.begin(), v.end(), [](const RtFn& a, const RtFn& b) { return a.begin < b.begin; });
    mi.fns = std::move(v);
}

const RtFn* Lookup(const ModInfo& mi, uint32_t rva) {
    auto it = std::upper_bound(mi.fns.begin(), mi.fns.end(), rva, [](uint32_t r, const RtFn& f) { return r < f.begin; });
    if (it == mi.fns.begin()) return nullptr;
    --it;
    return rva < it->end ? &*it : nullptr;
}

int RegOf(unsigned csReg) {
    switch (csReg) {
        case X86_REG_RAX: return RAX; case X86_REG_RCX: return RCX; case X86_REG_RDX: return RDX; case X86_REG_RBX: return RBX;
        case X86_REG_RSP: return RSP; case X86_REG_RBP: return RBP; case X86_REG_RSI: return RSI; case X86_REG_RDI: return RDI;
        case X86_REG_R8: return R8; case X86_REG_R9: return R9; case X86_REG_R10: return R10; case X86_REG_R11: return R11;
        case X86_REG_R12: return R12; case X86_REG_R13: return R13; case X86_REG_R14: return R14; case X86_REG_R15: return R15;
        default: return -1;
    }
}

// Is rip in an epilog (only pops / add rsp / lea rsp, then ret or a jmp out)? Then run it: true with regs and the
// return taken.
bool Epilog(uint64_t regs[16], uint64_t& rip, const ReadFn& read, const RtFn& fn, uint64_t base) {
    uint8_t b[64]; size_t got = read(rip, b, sizeof b); if (got < 1) return false;
    csh h; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return false;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    uint64_t r[16]; memcpy(r, regs, sizeof r);
    const uint8_t* code = b; size_t left = got; uint64_t a = rip; cs_insn* in = cs_malloc(h);
    bool ok = false, first = true;
    while (left && cs_disasm_iter(h, &code, &left, &a, in)) {
        auto& x = in->detail->x86;
        if (in->id == X86_INS_RET) { uint64_t ra; if (!Rd(read, r[RSP], ra)) break; r[RSP] += 8 + (x.op_count == 1 && x.operands[0].type == X86_OP_IMM ? (uint64_t)x.operands[0].imm : 0); rip = ra; ok = true; break; }
        if (in->id == X86_INS_JMP && x.op_count == 1) {   // a tail call out of the function ends the epilog
            bool out = x.operands[0].type == X86_OP_IMM ? ((uint64_t)x.operands[0].imm < base + fn.begin || (uint64_t)x.operands[0].imm >= base + fn.end) : x.operands[0].type == X86_OP_MEM;
            if (!out || first) break;
            uint64_t ra; if (!Rd(read, r[RSP], ra)) break; r[RSP] += 8; rip = ra; ok = true; break;
        }
        if (in->id == X86_INS_POP && x.op_count == 1 && x.operands[0].type == X86_OP_REG) {
            int k = RegOf(x.operands[0].reg); if (k < 0) break;
            uint64_t v; if (!Rd(read, r[RSP], v)) break; r[RSP] += 8; r[k] = v; first = false; continue;
        }
        if (in->id == X86_INS_ADD && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[0].reg == X86_REG_RSP && x.operands[1].type == X86_OP_IMM) { r[RSP] += (uint64_t)x.operands[1].imm; first = false; continue; }
        if (in->id == X86_INS_LEA && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[0].reg == X86_REG_RSP && x.operands[1].type == X86_OP_MEM && x.operands[1].mem.index == X86_REG_INVALID) {
            int k = RegOf(x.operands[1].mem.base); if (k < 0) break;
            r[RSP] = r[k] + (uint64_t)x.operands[1].mem.disp; first = false; continue;
        }
        break;
    }
    cs_free(in, 1); cs_close(&h);
    if (ok) memcpy(regs, r, sizeof r);
    return ok;
}

// Apply one function's unwind codes. off: rip's offset in the function (only codes for prolog instructions that ran).
// Returns false on unreadable / malformed info. machframe: the return address and rsp came from a machine frame.
bool ApplyCodes(uint64_t regs[16], uint64_t base, uint32_t infoRva, uint32_t off, const ReadFn& read, bool& machframe, uint64_t& rip, int depth = 0) {
    if (depth > 8) return false;
    uint8_t hdr[4]; if (read(base + infoRva, hdr, 4) != 4) return false;
    int ver = hdr[0] & 7, flags = hdr[0] >> 3, prolog = hdr[1], count = hdr[2], freg = hdr[3] & 15, foff = hdr[3] >> 4;
    if (ver != 1 && ver != 2) return false;
    std::vector<uint16_t> codes(count);
    if (count && read(base + infoRva + 4, codes.data(), count * 2) != (size_t)count * 2) return false;
    bool inProlog = off < (uint32_t)prolog;
    for (int i = 0; i < count;) {
        uint16_t c = codes[i];
        int at = c & 0xFF, op = (c >> 8) & 15, info = c >> 12;
        int slots = 1;
        switch (op) { case 1: slots = info == 0 ? 2 : 3; break; case 4: case 8: slots = 2; break; case 5: case 9: slots = 3; break; case 6: slots = ver == 2 ? 2 : 1; break; default: slots = 1; }
        if (op == 6 && ver == 2) { i += slots; continue; }   // epilog descriptors (version 2): not an unwind step
        if (inProlog && at > (int)off) { i += slots; continue; }   // that prolog instruction has not run yet
        switch (op) {
            case 0: { uint64_t v; if (!Rd(read, regs[RSP], v)) return false; regs[info] = v; regs[RSP] += 8; break; }
            case 1: { uint64_t sz = info == 0 ? (uint64_t)codes[i + 1] * 8 : ((uint64_t)codes[i + 1] | ((uint64_t)codes[i + 2] << 16)); regs[RSP] += sz; break; }
            case 2: regs[RSP] += (uint64_t)info * 8 + 8; break;
            case 3: regs[RSP] = regs[freg] - (uint64_t)foff * 16; break;
            case 4: { uint64_t v; if (!Rd(read, regs[RSP] + (uint64_t)codes[i + 1] * 8, v)) return false; regs[info] = v; break; }
            case 5: { uint64_t o = (uint64_t)codes[i + 1] | ((uint64_t)codes[i + 2] << 16), v; if (!Rd(read, regs[RSP] + o, v)) return false; regs[info] = v; break; }
            case 8: case 9: break;   // xmm saves: not in the integer context we track
            case 10: {   // a machine frame (an interrupt / exception): rip and rsp from it
                uint64_t f = regs[RSP] + (info ? 8 : 0), r2, s2;
                if (!Rd(read, f, r2) || !Rd(read, f + 24, s2)) return false;
                rip = r2; regs[RSP] = s2; machframe = true; return true;
            }
            default: break;
        }
        i += slots;
    }
    if (flags & 4) {   // UNW_FLAG_CHAININFO: the parent function's codes, all of them
        uint32_t chained = infoRva + 4 + (uint32_t)((count + 1) & ~1) * 2;
        RtFn p; if (read(base + chained, &p, sizeof p) != sizeof p) return false;
        return ApplyCodes(regs, base, p.info, 0xFFFFFFFF, read, machframe, rip, depth + 1);
    }
    return true;
}

// After a call: is there a call instruction ending right before addr?
bool AfterCall(uint64_t ra, const ReadFn& read) {
    uint8_t b[8]; if (read(ra - 7, b, 7) != 7) return false;
    if (b[2] == 0xE8) return true;                                                  // call rel32
    if (b[1] == 0xFF && ((b[2] >> 3) & 7) == 2 && (b[2] >> 6) == 0 && (b[2] & 7) == 5) return true;   // call [rip+d32]
    if (b[5] == 0xFF && ((b[6] >> 3) & 7) == 2 && (b[6] >> 6) == 3) return true;     // call reg
    if (b[4] == 0x41 && b[5] == 0xFF && ((b[6] >> 3) & 7) == 2 && (b[6] >> 6) == 3) return true;
    if (b[4] == 0xFF && ((b[5] >> 3) & 7) == 2 && (b[5] >> 6) == 1) return true;     // call [reg+d8]
    if (b[1] == 0xFF && ((b[2] >> 3) & 7) == 2 && (b[2] >> 6) == 2) return true;     // call [reg+d32]
    if (b[5] == 0xFF && ((b[6] >> 3) & 7) == 2 && (b[6] >> 6) == 0 && (b[6] & 7) != 4 && (b[6] & 7) != 5) return true;   // call [reg]
    return false;
}

} // namespace

struct WalkCache { std::map<uint64_t, ModInfo> info; };
WalkCache* WalkCacheNew() { return new WalkCache(); }
void WalkCacheFree(WalkCache* c) { delete c; }

std::vector<Frame> Walk(const uint64_t regs0[16], uint64_t rip, const std::vector<ModuleRange>& mods, const ReadFn& read, int maxFrames, WalkCache* cache) {
    std::vector<Frame> out;
    uint64_t regs[16]; memcpy(regs, regs0, sizeof regs);
    std::map<uint64_t, ModInfo> localInfo;
    std::map<uint64_t, ModInfo>& info = cache ? cache->info : localInfo;
    auto modOf = [&](uint64_t a) -> const ModuleRange* { for (auto& m : mods) if (a >= m.base && a < m.end) return &m; return nullptr; };
    std::string how = "rip";   // how this frame's address was found
    for (int n = 0; n < maxFrames && rip; ++n) {
        const ModuleRange* m = modOf(rip);
        const RtFn* fn = nullptr;
        if (m) { auto& mi = info[m->base]; if (!mi.loaded) LoadPdata(*m, read, mi); fn = Lookup(mi, (uint32_t)(rip - m->base)); }
        Frame f; f.pc = rip; f.sp = regs[RSP]; f.module = m ? m->name : ""; f.func = fn ? m->base + fn->begin : 0; f.how = how;
        out.push_back(f);
        uint64_t sp0 = regs[RSP];
        if (fn) {
            uint64_t r2 = rip; bool mf = false;
            if (n == 0 && Epilog(regs, r2, read, *fn, m->base)) { out.back().how += " (in an epilog)"; rip = r2; how = "unwind"; continue; }
            uint64_t save[16]; memcpy(save, regs, sizeof regs);
            if (ApplyCodes(regs, m->base, fn->info, (uint32_t)(rip - m->base - fn->begin), read, mf, r2)) {
                if (mf) { rip = r2; how = "machine frame"; continue; }
                uint64_t ra; if (!Rd(read, regs[RSP], ra)) break;
                regs[RSP] += 8; rip = ra; how = "unwind";
                if (regs[RSP] > sp0) continue;
            }
            memcpy(regs, save, sizeof regs);   // bad unwind info: scan instead
        } else if (m) {   // a PE function without unwind data is a leaf: the return address is at [rsp]
            uint64_t ra; if (!Rd(read, regs[RSP], ra)) break;
            if (modOf(ra) && AfterCall(ra, read)) { regs[RSP] += 8; rip = ra; how = "leaf return"; continue; }
        }
        // no unwind data (Wine's Unix side, generated code): the next stack slot that holds an address right after a
        // call instruction in a module (a guess)
        uint64_t found = 0, at = sp0;
        for (int k = 0; k < 8192; ++k, at += 8) {
            uint64_t v; if (!Rd(read, at, v)) break;
            if (v && modOf(v) && AfterCall(v, read)) { found = v; break; }
        }
        if (!found) break;
        rip = found; regs[RSP] = at + 8; how = "scan";
    }
    return out;
}

namespace {
void FrameRegs(const uint64_t* b, uint64_t regsOut[16], uint64_t& ripOut) {   // b = struct syscall_frame base
    regsOut[RAX] = b[0];  regsOut[RBX] = b[1];  regsOut[RCX] = b[2];  regsOut[RDX] = b[3];
    regsOut[RSI] = b[4];  regsOut[RDI] = b[5];  regsOut[R8]  = b[6];  regsOut[R9]  = b[7];
    regsOut[R10] = b[8];  regsOut[R11] = b[9];  regsOut[R12] = b[10]; regsOut[R13] = b[11];
    regsOut[R14] = b[12]; regsOut[R15] = b[13];
    regsOut[RSP] = b[17]; regsOut[RBP] = b[19];
    ripOut = b[14];
}
}  // namespace

bool WineSyscallFrameAt(const ReadFn& read, uint64_t at, const std::vector<ModuleRange>& mods,
                        uint64_t regsOut[16], uint64_t& ripOut) {
    uint64_t b[20];
    if (read(at, b, sizeof b) != sizeof b) return false;
    bool inMod = false; for (auto& m : mods) if (b[14] >= m.base && b[14] < m.end) { inMod = true; break; }
    if (b[15] != 0x33 || b[18] != 0x2B || !(b[16] & 2) || b[17] < 0x10000 || !inMod) return false;
    FrameRegs(b, regsOut, ripOut);
    return true;
}

bool WineSyscallFrame(const ReadFn& read, uint64_t sp, const std::vector<ModuleRange>& mods,
                      uint64_t regsOut[16], uint64_t& ripOut, size_t maxScan, uint64_t* frameAt) {
    auto inMod = [&](uint64_t a) { for (auto& m : mods) if (a >= m.base && a < m.end) return true; return false; };
    const size_t CH = 4096;
    std::vector<uint64_t> buf;
    sp &= ~7ull;
    for (size_t done = 0; done < maxScan; done += CH) {
        // read one more chunk, keeping the tail of the previous one so a frame straddling chunks is still seen
        size_t keep = buf.size() >= 24 ? 24 : buf.size();
        std::vector<uint64_t> nb(buf.end() - keep, buf.end());
        uint64_t chunkAt = sp + done;
        size_t old = nb.size();
        nb.resize(old + CH / 8);
        size_t got = read(chunkAt, nb.data() + old, CH) / 8;
        nb.resize(old + got);
        buf.swap(nb);
        uint64_t bufAt = chunkAt - old * 8;
        for (size_t k = 14; k + 5 < buf.size(); ++k) {
            const uint64_t* f = &buf[k];                     // f[0]=rip f[1]=cs f[2]=eflags f[3]=rsp f[4]=ss f[5]=rbp
            if (f[1] != 0x33 || f[4] != 0x2B || !(f[2] & 2) || f[3] < 0x10000 || !inMod(f[0])) continue;
            const uint64_t* b = f - 14;                       // struct syscall_frame base
            FrameRegs(b, regsOut, ripOut);
            if (frameAt) *frameAt = bufAt + (uint64_t)(k - 14) * 8;
            return true;
        }
        if (got < CH / 8) break;
    }
    return false;
}

} // namespace liveunwind
