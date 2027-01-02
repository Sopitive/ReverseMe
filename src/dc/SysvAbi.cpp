// dc/SysvAbi.cpp -- what a Linux function takes and returns, and the analysis of one (SysvAbi.h).
#include "dc/SysvAbi.h"
#include "dc/GoAbi.h"
#include "dc/Lift.h"
#include "elf/ElfPe.h"
#include <algorithm>
#include <capstone/capstone.h>
#include <cstring>
#include <deque>
#include <set>

namespace dc {
namespace {
// registers as bits: 0..5 the integer arguments, 6..13 XMM0..7, 14 RAX
constexpr uint32_t kInts = 0x3F, kFloats = 0x3FC0, kArgs = 0x3FFF, kRax = 1u << 14;
enum : uint32_t { kBitRdx = 1u << 2, kBitX0 = 1u << 6, kBitX1 = 1u << 7 };
int BitOf(int kind, int idx) {
    if (kind == 2) return idx < 8 ? 6 + idx : -1;
    if (kind != 1) return -1;
    if (idx == RAX) return 14;
    for (int i = 0; i < 6; ++i) if (kSysvInt[i] == idx) return i;
    return -1;
}
bool LowLaneWrite(unsigned id) {   // the upper lanes stay, and nobody means them
    switch (id) { case X86_INS_CVTSI2SS: case X86_INS_CVTSI2SD: case X86_INS_CVTSS2SD: case X86_INS_CVTSD2SS: case X86_INS_SQRTSS: case X86_INS_SQRTSD:
                  case X86_INS_RCPSS: case X86_INS_RSQRTSS: case X86_INS_ROUNDSS: case X86_INS_ROUNDSD: return true; default: return false; }
}
}  // namespace

std::shared_ptr<SysvModule> SysvModule::Open(const Image& im) {
    if (im.be || !rmelf::IsMarked(im.img.data(), im.img.size())) return nullptr;
    std::shared_ptr<SysvModule> m(new SysvModule(im)); UseLinuxProtos();
    for (auto& f : im.pdata) if (f.end - f.begin <= 16) {          // [endbr64] [bnd] jmp [rip + slot]
        uint32_t r = f.begin; if (im.u32(r) == 0xFA1E0FF3) r += 4; if (im.u8(r) == 0xF2) ++r;
        if (im.u16(r) == 0x25FF) if (auto i = im.iat.find(r + 6 + im.u32(r + 2)); i != im.iat.end()) m->stubs[f.begin] = i->second;
            else if (auto e = im.exports.find(f.begin); e != im.exports.end() && e->second.compare(0, 2, rmelf::kJumpPrefix) == 0) {
                const uint32_t t = im.vaToRva(im.u64(r + 6 + im.u32(r + 2))); if (t != f.begin && im.isFunctionStart(t)) m->own[f.begin] = t;
            }
    }
    for (auto& s : im.secs) if (s.exec()) for (uint32_t r = s.va; r + 7 <= s.va + s.vsize && r + 7 <= im.img.size(); ++r)
        if ((im.img[r] & 0xFB) == 0x48 && im.img[r + 1] == 0x8D && (im.img[r + 2] & 0xC7) == 0x05) m->leas.push_back(r + 7 + im.u32(r + 3));
    std::sort(m->leas.begin(), m->leas.end());
    return m;
}
const std::string* SysvModule::stub(uint32_t rva) const { auto i = stubs.find(rva); return i == stubs.end() ? nullptr : &i->second; }

SysvModule::Fn* SysvModule::at(uint32_t rva) { return im.isFunctionStart(rva) ? &fns[rva] : nullptr; }

SysvModule::Body& SysvModule::body(uint32_t rva, Fn& f) {
    if (f.b) return *f.b;
    f.b = std::make_unique<Body>(); auto& v = f.b->v;
    csh cs; if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return *f.b;
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON); cs_insn* in = cs_malloc(cs);
    for (auto& [lo, hi] : im.fragmentsOf(rva)) {
        if (!im.valid(lo, hi - lo)) continue;
        const uint8_t* p = im.ptr(lo); size_t left = hi - lo; uint64_t va = im.base + lo;
        while (left && v.size() < 200000 && cs_disasm_iter(cs, &p, &left, &va, in)) {
            const cs_x86& x = in->detail->x86; Ins I; I.va = in->address; I.size = (uint8_t)in->size; const unsigned id = in->id;
            const std::string mn = in->mnemonic; const bool ss = mn.size() > 2 && mn.compare(mn.size() - 2, 2, "ss") == 0;
            auto same = [&] { return x.op_count >= 2 && x.operands[0].type == X86_OP_REG && x.operands[x.op_count - 1].type == X86_OP_REG && x.operands[0].reg == x.operands[x.op_count - 1].reg; };
            const bool zero = same() && (id == X86_INS_XOR || id == X86_INS_SUB || id == X86_INS_XORPS || id == X86_INS_PXOR || id == X86_INS_XORPD || id == X86_INS_VPXOR || id == X86_INS_VXORPS || id == X86_INS_VXORPD);
            auto mark = [&](unsigned r, uint32_t& m, bool width) { int k, i, z; if (!RegIndex(r, k, i, z)) return; const int b = BitOf(k, i); if (b < 0) return; m |= 1u << b;
                if (width) I.w[b] = std::max<uint8_t>(I.w[b], (uint8_t)(k == 2 ? ss ? 4 : 8 : z)); };
            cs_regs rr, rw; uint8_t nr = 0, nw = 0; cs_regs_access(cs, in, rr, &nr, rw, &nw);
            if (id == X86_INS_NOP || id == X86_INS_ENDBR64 || id == X86_INS_CALL || id == X86_INS_SYSCALL) { if (id != X86_INS_CALL) nr = 0; nw = 0; }
            const bool low = LowLaneWrite(id) && x.op_count && x.operands[0].type == X86_OP_REG;
            if (!zero) for (int i = 0; i < nr; ++i) if (!(low && rr[i] == x.operands[0].reg && !(x.operands[1].type == X86_OP_REG && x.operands[1].reg == rr[i]))) mark(rr[i], I.reads, true);
            for (int i = 0; i < nw; ++i) mark(rw[i], I.writes, false);
            if (x.op_count && x.operands[0].type == X86_OP_REG && (zero || (x.operands[0].access & CS_AC_WRITE)) && id != X86_INS_NOP) mark(x.operands[0].reg, I.sets, false);
            if (id == X86_INS_CALL) I.kind = 'c'; else if (id == X86_INS_RET) I.kind = 'r'; else if (id == X86_INS_JMP) I.kind = 'j'; else if (mn[0] == 'j') I.kind = 'b';
            else if (id == X86_INS_UD2 || id == X86_INS_HLT || id == X86_INS_INT3) I.kind = 'x';
            if (I.kind && I.kind != 'r' && I.kind != 'x' && x.op_count == 1) {
                if (x.operands[0].type == X86_OP_IMM) I.target = im.base + real(im.vaToRva((uint64_t)x.operands[0].imm));
                else if (x.operands[0].type == X86_OP_MEM && x.operands[0].mem.base == X86_REG_RIP) I.slot = in->address + in->size + x.operands[0].mem.disp;
            }
            // `looks`: read for what it is, not to compute another register's value: an address, a comparison, a store, a loop count
            const bool compares = mn.compare(0, 3, "cmp") == 0 || id == X86_INS_TEST || mn.find("comis") != std::string::npos || id == X86_INS_PUSH || (x.op_count && x.operands[0].type == X86_OP_MEM);
            if (compares) I.looks = I.reads;
            for (int o = 0; o < x.op_count; ++o) if (x.operands[o].type == X86_OP_MEM) { if (x.operands[o].mem.base) mark(x.operands[o].mem.base, I.looks, false); if (x.operands[o].mem.index) mark(x.operands[o].mem.index, I.looks, false); }
            if (id == X86_INS_LEA) { I.looks = 0; if (x.operands[1].mem.base == X86_REG_RIP) I.table = in->address + in->size + x.operands[1].mem.disp; }
            if (I.kind == 'b' && !v.empty() && !v.back().kind) v.back().looks |= v.back().reads & v.back().writes;      // (`sub ecx, 1; jne`)
            if (I.kind == 'j' && x.op_count == 1 && x.operands[0].type == X86_OP_MEM && !I.slot && x.operands[0].mem.index) I.table = (uint64_t)x.operands[0].mem.disp;
            for (int o = 0; o < x.op_count; ++o) { const cs_x86_op& m = x.operands[o];
                if (m.type == X86_OP_MEM && m.mem.base == X86_REG_RSP && m.mem.index == X86_REG_INVALID && id != X86_INS_LEA) I.argEnd = (int)m.mem.disp + m.size; }
            if (id == X86_INS_PUSH) I.move = 8; else if (id == X86_INS_POP) I.move = -8;
            else if ((id == X86_INS_SUB || id == X86_INS_ADD) && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[0].reg == X86_REG_RSP && x.operands[1].type == X86_OP_IMM) I.move = (int)(id == X86_INS_SUB ? x.operands[1].imm : -x.operands[1].imm);
            if (x.op_count == 2 && x.operands[0].type == X86_OP_MEM && x.operands[1].type == X86_OP_REG && (x.operands[0].mem.base == X86_REG_RSP || x.operands[0].mem.base == X86_REG_RBP)) {
                int k, i, z; if (RegIndex(x.operands[1].reg, k, i, z) && (k == 2 || z == 8)) I.save = (int8_t)BitOf(k, i); }
            I.testAl = id == X86_INS_TEST && same() && x.operands[0].reg == X86_REG_AL;
            v.push_back(I);
        }
    }
    cs_free(in, 1); cs_close(&cs);
    std::unordered_map<uint64_t, int> pos; for (size_t k = 0; k < v.size(); ++k) pos[v[k].va] = (int)k;
    f.b->succ.resize(v.size());
    for (size_t k = 0; k < v.size(); ++k) {
        auto& S = f.b->succ[k]; const Ins& I = v[k];
        if (I.kind != 'j' && I.kind != 'r' && I.kind != 'x') if (auto p = pos.find(I.va + I.size); p != pos.end()) S.push_back(p->second);
        if ((I.kind == 'j' || I.kind == 'b') && I.target) if (auto p = pos.find(I.target); p != pos.end()) S.push_back(p->second);
    }
    tables(*f.b, pos);
    return *f.b;
}

// Where a `switch` goes: `jmp reg` through 32-bit offsets from the table a `lea` names (position independent code), or `jmp [reg*8 + table]`.
// The table ends at the first entry that is no instruction of this function, or where the program points at the next table.
void SysvModule::tables(Body& b, const std::unordered_map<uint64_t, int>& pos) {
    for (size_t k = 0; k < b.v.size(); ++k) {
        const Ins& I = b.v[k]; if (I.kind != 'j' || I.target || I.slot) continue;
        auto& S = b.succ[k];
        auto read = [&](uint64_t va, int width) {
            const uint32_t t = im.vaToRva(va); if (t == 0xFFFFFFFFu) return;
            for (uint32_t i = 0; i < 4096 && im.valid(t + i * width, width) && !(i && pointedAt(t + i * width)); ++i) {
                auto p = pos.find(width == 4 ? va + (int64_t)(int32_t)im.u32(t + i * 4) : im.u64(t + i * 8)); if (p == pos.end()) break;
                S.push_back(p->second);
            } };
        if (I.table) read(I.table, 8);
        for (size_t j = k; j-- > 0 && S.empty();) if (b.v[j].table && !b.v[j].kind) read(b.v[j].table, 4);      // the nearest `lea` before it that names one
        std::sort(S.begin(), S.end()); S.erase(std::unique(S.begin(), S.end()), S.end());
    }
}

SysvSig SysvModule::ofImport(const std::string& name) {
    SysvSig s; if (IsNoReturnImportName(name)) s.noReturn = true;
    const Summary* p = ImportSummary(name); if (!p || !p->known) return s;
    s.known = true; s.variadic = p->variadic; s.noReturn |= p->noReturn;
    for (auto& a : p->params) { if (a.isFloat) { if (s.floats < 8) s.width[6 + s.floats++] = a.size; else ++s.stack; } else if (s.ints < 6) s.width[s.ints++] = a.size; else ++s.stack; }
    if (p->retSize) { s.ret = p->retFloat ? 4 : 1; s.retSize = p->retSize; }
    return s;
}

SysvSig SysvModule::callee(const Ins& c, bool withRets, int depth) {
    if (c.slot) { auto i = im.iat.find(im.vaToRva(c.slot)); return i == im.iat.end() ? SysvSig{} : ofImport(i->second); }
    const uint32_t t = c.target ? im.vaToRva(c.target) : 0xFFFFFFFFu; if (t == 0xFFFFFFFFu) return {};
    if (auto* n = stub(t)) return ofImport(*n);
    if (!at(t)) return {};
    params(t); if (withRets) rets(t, depth);
    return fns[t].s;
}

// Registers read before they are written. A call hands on the ones its callee takes and nobody set: those callees come first, and a
// group of functions calling each other is repeated until nothing changes, so the answer does not depend on who asked.
void SysvModule::params(uint32_t root) {
    if (!at(root) || fns[root].params) return;
    struct Node { std::vector<uint32_t> need; std::vector<std::pair<int, uint32_t>> in; int low = 0, num = 0; bool on = false; };
    std::map<uint32_t, Node> N; std::vector<uint32_t> st; int num = 0;
    auto prepare = [&](uint32_t r) {       // which argument registers may still be the caller's, at each call
        Node& n = N[r]; Body& b = body(r, fns[r]); const size_t cnt = b.v.size(); std::vector<uint32_t> live(cnt, 0);
        std::deque<int> q; if (cnt) { live[0] = kArgs | kRax; q.push_back(0); }
        while (!q.empty()) {
            const int k = q.front(); q.pop_front(); const Ins& I = b.v[k];
            const uint32_t out = I.kind == 'c' ? 0 : live[k] & ~I.writes;
            for (int s : b.succ[k]) if (out & ~live[s]) { live[s] |= out; q.push_back(s); }
        }
        for (size_t k = 0; k < cnt; ++k) { const Ins& I = b.v[k];
            if ((I.kind == 'c' || (I.kind == 'j' && b.succ[k].empty())) && live[k] & kArgs) {
                n.in.push_back({ (int)k, live[k] }); const uint32_t t = I.target ? im.vaToRva(I.target) : 0xFFFFFFFFu;
                if (t != 0xFFFFFFFFu && !stub(t) && at(t) && !fns[t].params) n.need.push_back(t); } }
        // what the body itself reads
        SysvSig& s = fns[r].s; uint32_t got = 0; int al = -1;
        for (size_t k = 0; k < cnt; ++k) { const Ins& I = b.v[k]; if (I.testAl && (live[k] & kRax) && al < 0) al = (int)k;
            for (int q2 = 0; q2 < 14; ++q2) if ((I.reads & live[k]) >> q2 & 1) { got |= 1u << q2; s.width[q2] = std::max(s.width[q2], I.w[q2]); } }
        if (al >= 0) {                     // `test al, al` before anything set it: variadic, and the registers it stores away are the `...`
            uint32_t stored = 0; for (size_t k = 0; k < cnt && k < 80; ++k) if (b.v[k].kind == 'c') break; else if (b.v[k].save >= 0 && (live[k] >> b.v[k].save & 1)) stored |= 1u << b.v[k].save;
            if ((stored & kFloats) == kFloats) {
                s.variadic = true; int first = 6; while (first > 0 && (stored >> (first - 1) & 1)) --first;
                got &= ~kFloats & ((1u << first) - 1); for (int i = first; i < 14; ++i) s.width[i] = 0;
            }
        }
        s.ints = s.floats = 0; for (int q2 = 0; q2 < 6; ++q2) if (got >> q2 & 1) s.ints = (uint8_t)(q2 + 1);
        for (int q2 = 0; q2 < 8; ++q2) if (got >> (6 + q2) & 1) s.floats = (uint8_t)(q2 + 1);
        int depth = 0;                     // stack arguments: read above the return address, as far as rsp is followed
        for (size_t k = 0; k < cnt; ++k) { const Ins& I = b.v[k]; if (I.kind && I.kind != 'b' && I.kind != 'c') break; if (!s.variadic && I.argEnd > depth + 8 && !I.move) s.stack = (uint8_t)std::min(kMaxStackParams, std::max<int>(s.stack, (I.argEnd - depth - 8 + 7) / 8)); depth += I.move; }
        s.known = true;
    };
    auto pull = [&](uint32_t r) {
        SysvSig& s = fns[r].s; bool ch = false; if (s.variadic) return false;
        for (auto& [k, live] : N[r].in) {
            const Ins& I = fns[r].b->v[k]; const uint32_t t = I.target ? im.vaToRva(I.target) : 0xFFFFFFFFu;
            const SysvSig c = I.slot || (t != 0xFFFFFFFFu && stub(t)) ? callee(I, false, 0) : t != 0xFFFFFFFFu && fns.count(t) ? fns[t].s : SysvSig{};
            for (int i = 0; i < 6 && i < c.ints; ++i) if (live >> i & 1) { if (c.width[i] > s.width[i]) { s.width[i] = c.width[i]; ch = true; } if (i >= s.ints && c.width[i]) { s.ints = (uint8_t)(i + 1); ch = true; } }
            for (int i = 0; i < 8 && i < c.floats; ++i) if (live >> (6 + i) & 1) { if (c.width[6 + i] > s.width[6 + i]) { s.width[6 + i] = c.width[6 + i]; ch = true; } if (i >= s.floats && c.width[6 + i]) { s.floats = (uint8_t)(i + 1); ch = true; } }
        }
        return ch;
    };
    struct Frame { uint32_t r; size_t i; }; std::vector<Frame> go; auto enter = [&](uint32_t r) { prepare(r); Node& n = N[r]; n.num = n.low = ++num; n.on = true; st.push_back(r); go.push_back({ r, 0 }); };
    enter(root);
    while (!go.empty()) {
        Frame& f = go.back(); Node& n = N[f.r];
        if (f.i < n.need.size()) { const uint32_t t = n.need[f.i++]; auto j = N.find(t); if (j == N.end()) enter(t); else if (j->second.on) n.low = std::min(n.low, j->second.num); continue; }
        const uint32_t r = f.r; go.pop_back(); if (!go.empty()) { Node& p = N[go.back().r]; p.low = std::min(p.low, n.low); }
        if (n.low != n.num) continue;
        std::vector<uint32_t> group; for (;;) { const uint32_t t = st.back(); st.pop_back(); N[t].on = false; group.push_back(t); if (t == r) break; }
        for (bool ch = true; ch;) { ch = false; for (uint32_t t : group) ch |= pull(t); }
        for (uint32_t t : group) fns[t].params = true;
    }
}

const std::vector<uint32_t>& SysvModule::callers(uint32_t target) {
    if (!haveCalls) {
        haveCalls = true;
        for (auto& s : im.secs) if (s.exec()) for (uint32_t r = s.va; im.valid(r, 5) && r + 5 <= s.va + s.vsize; ++r) if (im.img[r] == 0xE8) { const uint32_t t = real(r + 5 + im.u32(r + 1)); if (im.isFunctionStart(t)) calls[t].push_back(r); }
    }
    return calls[target];
}

// What it returns: what its callers read right after the call, and what it sets for nothing but the return.
void SysvModule::rets(uint32_t root, int depth) {
    Fn* f = at(root); if (!f || f->rets) return;
    f->rets = true; SysvSig& s = f->s; Body& b = body(root, *f); const size_t n = b.v.size();     // (one level of a cycle: what is known so far)
    uint32_t got = 0; uint8_t w[16] = {}; auto take = [&](int q, uint8_t z) { got |= 1u << q; w[q] = std::max(w[q], z); };
    constexpr uint32_t kRet = kRax | kBitRdx | kBitX0 | kBitX1;
    // never returns: no way from the entry to a return that does not pass a call that never does
    { std::vector<char> seen(n, 0); std::vector<int> q; if (n) { q.push_back(0); seen[0] = 1; } bool back = !n;
      while (!q.empty() && !back) { const int k = q.back(); q.pop_back(); const Ins& I = b.v[k];
          if (I.kind == 'r') back = true; else if (I.kind == 'x') continue;
          else if (I.kind == 'j' && b.succ[k].empty()) { const SysvSig c = callee(I, depth > 0, depth - 1); if (!c.noReturn) back = true; }
          else if (I.kind == 'c') { const SysvSig c = callee(I, depth > 0, depth - 1); if (c.noReturn) continue; }
          for (int t : b.succ[k]) if (!seen[t]) { seen[t] = 1; q.push_back(t); } }
      s.noReturn = !back; if (s.noReturn) { s.ret = 0; return; } }
    std::vector<uint32_t> from = callers(root); if (from.size() > 32) { std::vector<uint32_t> p; for (size_t k = 0; k < 32; ++k) p.push_back(from[k * from.size() / 32]); from.swap(p); }
    for (uint32_t site : from) {
        const uint32_t o = im.ownerOf(site); Fn* c = at(o); if (!c) continue;
        Body& cb = body(o, *c); const uint64_t va = im.base + site; auto it = std::find_if(cb.v.begin(), cb.v.end(), [&](const Ins& I) { return I.va == va; }); if (it == cb.v.end()) continue;
        std::map<int, uint32_t> seen; std::vector<std::pair<int, uint32_t>> q; for (int t : cb.succ[it - cb.v.begin()]) q.push_back({ t, kRet });
        for (int budget = 300; !q.empty() && budget > 0; --budget) {
            auto [k, open] = q.back(); q.pop_back(); if (!(open & ~seen[k])) continue; seen[k] |= open; const Ins& I = cb.v[k];
            for (int z = 0; z < 15; ++z) if ((I.reads & open) >> z & 1) take(z, I.w[z]);
            if (I.kind == 'c') {           // (a result passed on as an argument without a move: xmm0, or rdx)
                if (const uint32_t t = I.target ? im.vaToRva(I.target) : 0xFFFFFFFFu; t != 0xFFFFFFFFu) { const SysvSig d = callee(I, false, 0);
                    if (d.known && !d.variadic) for (int z = 0; z < 14; ++z) if ((open >> z & 1) && (z < 6 ? z < d.ints : z - 6 < d.floats) && d.width[z]) take(z, d.width[z]); }
                continue; }
            if (I.kind == 'r') { if (o != root && depth > 0) { rets(o, depth - 1); const uint8_t r = fns[o].s.ret; if ((r & 1) && (open & kRax)) take(14, fns[o].s.retSize); if ((r & 4) && (open & kBitX0)) take(6, fns[o].s.retSize); } continue; }
            open &= ~I.writes; if (open) for (int t : cb.succ[k]) q.push_back({ t, open });
        }
    }
    if (n) {                               // backwards: may it be read before the return / does it reach the return as it is
        std::vector<uint32_t> rd(n, 0), ends(n, 0); std::vector<std::vector<int>> pred(n); for (size_t k = 0; k < n; ++k) for (int t : b.succ[k]) pred[t].push_back((int)k);
        std::vector<uint32_t> use(n, 0); uint32_t tail = 0;
        for (size_t k = 0; k < n; ++k) { const Ins& I = b.v[k]; if (I.kind != 'c' && !(I.kind == 'j' && b.succ[k].empty())) continue;
            const SysvSig c = callee(I, I.kind == 'j' && depth > 0, depth - 1); use[k] = c.known && !c.variadic ? ((1u << c.ints) - 1) | (((1u << c.floats) - 1) << 6) : kArgs | kRax;
            if (I.kind == 'j') { if (c.ret & 1) tail |= kRax; if (c.ret & 4) tail |= kBitX0; if ((c.ret & 1) && !w[14]) w[14] = c.retSize; if ((c.ret & 4) && !w[6]) w[6] = c.retSize; } }
        std::deque<int> q; std::vector<char> in(n, 1); for (size_t k = n; k-- > 0;) q.push_back((int)k);
        std::vector<uint32_t> oR(n, 0), oE(n, 0);
        while (!q.empty()) { const int k = q.front(); q.pop_front(); in[k] = 0; const Ins& I = b.v[k]; uint32_t r = 0, e = 0; for (int t : b.succ[k]) { r |= rd[t]; e |= ends[t]; } oR[k] = r; oE[k] = e;
            uint32_t r2, e2; if (I.kind == 'r') { r2 = 0; e2 = kRet; } else if (I.kind == 'c') { r2 = use[k]; e2 = 0; } else if (use[k]) { r2 = use[k]; e2 = 0; } else { r2 = I.reads | (r & ~I.writes); e2 = e & ~I.writes; }
            if (r2 != rd[k] || e2 != ends[k]) { rd[k] = r2; ends[k] = e2; for (int p : pred[k]) if (!in[p]) { in[p] = 1; q.push_back(p); } } }
        uint32_t own = 0; for (size_t k = 0; k < n; ++k) if (!b.v[k].kind) own |= b.v[k].sets & oE[k] & ~oR[k];
        if (!(got & (kRax | kBitX0)) && !(own & (kRax | kBitX0)) && from.empty()) {       // nobody to ask: a sum a loop adds to is read as well, but only to go on with it
            std::vector<uint32_t> lk(n, 0); for (size_t k = n; k-- > 0;) { q.push_back((int)k); in[k] = 1; }
            std::vector<uint32_t> oL(n, 0);
            while (!q.empty()) { const int k = q.front(); q.pop_front(); in[k] = 0; const Ins& I = b.v[k]; uint32_t l = 0; for (int t : b.succ[k]) l |= lk[t]; oL[k] = l;
                const uint32_t l2 = I.kind == 'r' ? 0 : use[k] ? use[k] : I.looks | (l & ~I.writes); if (l2 != lk[k]) { lk[k] = l2; for (int p : pred[k]) if (!in[p]) { in[p] = 1; q.push_back(p); } } }
            for (size_t k = 0; k < n; ++k) if (!b.v[k].kind) own |= b.v[k].sets & oE[k] & ~oL[k] & (kRax | kBitX0);
        }
        if (!(got & (kRax | kBitX0))) { if (own & kRax) take(14, 0); else if (own & kBitX0) take(6, 0); else if (tail && from.empty()) { if (tail & kRax) take(14, w[14]); else take(6, w[6]); }
            else if (from.empty()) for (size_t k = 0; k < n; ++k) {       // nobody to ask, and the last call's result is still there: handed on
                const uint32_t left = oE[k] & ~oR[k]; if (b.v[k].kind != 'c' || !(left & (kRax | kBitX0))) continue;
                const SysvSig c = callee(b.v[k], depth > 0, depth - 1); if ((c.ret & 1) && (left & kRax)) take(14, c.retSize); else if ((c.ret & 4) && (left & kBitX0)) take(6, c.retSize); } }
        // both read: rax holds the result unless this function only ever sets the float
        if ((got & kRax) && (got & kBitX0)) { if ((own & kBitX0) && !(own & kRax)) got &= ~kRax; else if (!(own & kBitX0)) got &= ~kBitX0; }
        if (!w[14]) for (size_t k = 0; k < n; ++k) if (b.v[k].sets & oE[k] & kRax) w[14] = 8;
    }
    s.ret = (uint8_t)((got & kRax ? 1 : 0) | (got & kRax && got & kBitRdx ? 2 : 0) | (got & kBitX0 ? 4 : 0) | (got & kBitX0 && got & kBitX1 ? 8 : 0));
    s.retSize = got & kRax ? std::max<uint8_t>(w[14], 4) : w[6] == 4 ? 4 : 8;
}

const SysvSig& SysvModule::sig(uint32_t rva) {
    static const SysvSig none; std::lock_guard<std::recursive_mutex> lk(mu);
    if (auto* n = stub(rva)) { Fn& f = fns[rva]; if (!f.rets) { f.s = ofImport(*n); f.rets = f.params = true; } return f.s; }
    if (!at(rva)) return none;
    params(rva); rets(rva, 3);
    return fns[rva].s;
}

Summary SysvSummary(const SysvSig& g) {
    Summary s; s.known = g.known; s.noReturn = g.noReturn; s.variadic = g.variadic;
    auto add = [&](bool flt, uint8_t size) { ParamInfo p; p.slot = (int)s.params.size(); p.isFloat = flt; p.size = size ? size : 8; p.unread = !size; p.ty = flt ? Ty::Float : Ty::Int; s.params.push_back(p); };
    for (int i = 0; i < g.ints; ++i) add(false, g.width[i]);
    for (int i = 0; i < g.floats; ++i) add(true, g.width[6 + i]);
    for (int i = 0; i < g.stack; ++i) add(false, 8);
    if (g.ret) { s.retFloat = !(g.ret & 1); s.retSize = g.retSize; }
    return s;
}

// ---- one function ----------------------------------------------------------------------------------------------------
namespace {
EP Piece(const EP& e, uint8_t size) { return size && e->size > size ? Mk(Op::Low, size, { e }) : e; }

// `mov rax, fs:[28h]` ... `call __stack_chk_fail`: the stack protector, not the program
void DropStackProtector(Function& fn) {
    for (size_t b = 0; b < fn.b.size(); ++b) {
        auto& B = fn.b[b]; if (B.dead || (int)b == fn.entry || B.pred.empty()) continue;
        bool is = false; for (auto& s : B.st) if (s.k == SK::Call && s.call && s.call->importName == "__stack_chk_fail") is = true;
        for (int p : B.pred) if (fn.b[p].dead || fn.b[p].t.k != TK::Br || fn.b[p].succ.size() != 2 || fn.b[p].succ[0] == fn.b[p].succ[1]) is = false;
        if (!is) continue;
        for (int p : B.pred) { auto& P = fn.b[p]; const int keep = P.succ[0] == (int)b ? P.succ[1] : P.succ[0]; P.succ = { keep }; P.t.k = TK::Jmp; P.t.cond = nullptr; }
        B.pred.clear();
    }
    PruneUnreachable(fn);
    for (auto& B : fn.b) if (!B.dead) for (auto& s : B.st) ForEachExpr(s, [&](EP& e) { e = Subst(e, [](const EP& x) -> EP {
        return x->op == Op::Intrin && x->name == "__readfsqword" && x->a.size() == 1 && IsConst(x->a[0]) && x->a[0]->k == 0x28 ? IntrinE("__cookie", 8, {}) : nullptr; }); });
}

void ResolveSysvCalls(Function& fn, SysvModule& abi) {
    // al at each variadic call, read before ClassifyCallArgs drops it: a constant, through a copy or two
    std::map<const CallInfo*, int> counts; { std::vector<const Stmt*> def(fn.vars.size(), nullptr);
        for (auto& B : fn.b) if (!B.dead) for (auto& s : B.st) if (s.k == SK::Assign && s.dst >= 0) def[s.dst] = &s;
        for (auto& B : fn.b) if (!B.dead) for (auto& s : B.st) if (s.k == SK::Call && s.call && s.call->raxAtCall) {
            EP e = s.call->raxAtCall; uint64_t v = 0;
            for (int hop = 0; e && hop < 8 && !IsConst(e, &v); ++hop) e = e->op == Op::Var ? def[e->k] ? def[e->k]->val : nullptr : (e->op == Op::ZExt || e->op == Op::Low) ? e->a[0] : nullptr;
            if (e && IsConst(e, &v) && (v & 0xFF) <= 8) counts[s.call.get()] = (int)(v & 0xFF); } }
    ClassifyCallArgs(fn);
    struct Site { Stmt* s; SysvSig g; uint8_t fl = 0; }; std::vector<Site> sites;
    for (auto& B : fn.b) if (!B.dead) for (auto& s : B.st) if (s.k == SK::Call && s.call) {
        CallInfo& ci = *s.call; SysvSig g = ci.importName.empty() ? ci.targetRva ? abi.sig(ci.targetRva) : SysvSig{} : SysvModule::ofImport(ci.importName);
        if (g.ints > 6) g.ints = 6;
        const bool open = !g.known || g.variadic; int ni = g.ints, nf = g.floats, ns = g.stack;
        if (open) {                        // the registers this function set for it; a variadic call says in al how many are floats
            auto fresh = [&](int k) { return k < (int)ci.candFresh.size() && ci.candFresh[k] == 2; };
            for (int i = ni; i < 6 && fresh(i); ++i) ni = i + 1;
            const auto al = counts.find(&ci); const bool counted = al != counts.end();
            if (g.variadic && counted) nf = std::max<int>(nf, al->second); else for (int i = nf; i < 8 && fresh(6 + i); ++i) nf = i + 1;
            if (ni == 6) for (int i = ns; kSysvCands + i < (int)ci.candArgs.size() && fresh(kSysvCands + i); ++i) ns = i + 1;
        }
        std::vector<EP> args; auto add = [&](int k, uint8_t z) { if (k < (int)ci.candArgs.size()) args.push_back(Piece(ci.candArgs[k], z)); };
        for (int i = 0; i < ni; ++i) add(i, i < g.ints ? g.width[i] : 8);
        for (int i = 0; i < nf; ++i) add(6 + i, i < g.floats && g.width[6 + i] ? g.width[6 + i] : 8);
        for (int i = 0; i < ns; ++i) add(kSysvCands + i, 8);
        ci.args = args; ci.arityGuessed = !g.known;
        uint8_t fl = 0; if (g.variadic) for (int i = g.floats; i < nf && ni + i < 8; ++i) fl |= (uint8_t)(1u << (ni + i));      // the printer writes these as doubles
        sites.push_back({ &s, g, fl });
    }
    auto value = [&](Site& x, uint8_t size, bool flt) { CallInfo& ci = *x.s->call; std::vector<EP> ops{ ci.target }; for (auto& a : ci.args) ops.push_back(a);
        EP c = Mk(Op::Call, size, ops, ci.targetRva); auto m = std::const_pointer_cast<Expr>(c); m->ip = x.s->ip; m->guessed = ci.arityGuessed; m->fregs = x.fl; m->name = ci.importName; m->ty = flt ? Ty::Float : Ty::Unk; return c; };
    // which results are really needed: with the candidate arguments gone
    std::vector<std::shared_ptr<CallInfo>> hold; for (auto& x : sites) { x.s->val = value(x, 8, false); hold.push_back(x.s->call); x.s->call = nullptr; }
    const std::vector<char> live = RealUses(fn); for (size_t i = 0; i < sites.size(); ++i) sites[i].s->call = hold[i];
    std::map<const Stmt*, Stmt> second;
    for (auto& x : sites) {
        Stmt& s = *x.s; CallInfo& ci = *s.call; const int rax = s.defs[0], rdx = s.defs[1], x0 = s.defs[2], x1 = s.defs[3];   // (emitSysvCall's order)
        uint8_t ret = x.g.ret; uint8_t size = x.g.retSize;
        if (!x.g.known && !x.g.noReturn) { ret = live[rax] ? 1 : live[x0] ? 4 : 0; size = 8; }
        if (!x.g.known && live[rax] && live[rdx]) ret |= 2;
        const bool flt = !(ret & 1) && (ret & 4); const int first = flt ? x0 : rax, next = flt ? x1 : rdx; std::set<int> gone;
        s.val = value(x, ret ? size : 8, flt); s.dst = ret && live[first] ? first : -1; if (s.dst >= 0) gone.insert(first);
        ci.retSize = ret ? size : 0; ci.retFloat = flt;
        if ((ret & (flt ? 8 : 2)) && live[next]) { Stmt a; a.k = SK::Assign; a.dst = next; a.ip = s.ip; a.val = IntrinE("!__result", flt ? 8 : 8, { Cst(2, 4) }, flt ? Ty::Float : Ty::Unk);
            if (fn.vars[next].size == 16) a.val = IntrinE("_mm_set_sd", 16, { a.val }, Ty::Vec); second[&s] = a; gone.insert(next); }
        if (flt && s.dst >= 0 && fn.vars[x0].size == 16) { /* the printer reads the low lane of an xmm result, as for every float call */ }
        s.uses.clear(); s.defs.erase(std::remove_if(s.defs.begin(), s.defs.end(), [&](int d) { return gone.count(d) != 0; }), s.defs.end());
        s.call = nullptr;
    }
    if (!second.empty()) for (auto& B : fn.b) if (!B.dead) { std::vector<Stmt> v; for (auto& s : B.st) { auto i = second.find(&s); Stmt extra; const bool more = i != second.end(); if (more) extra = i->second; v.push_back(std::move(s)); if (more) v.push_back(extra); } B.st = std::move(v); }
}
}  // namespace

bool AnalyzeSysv(Decompiler& d, const Image& im, SysvModule& abi, uint32_t rva, Function& fn, std::string& err, const std::function<void(const char*)>& stage) {
    LiftEnv env; env.im = &im; env.sysv = &abi; SetSimplifyImage(&im);
    env.noReturn = [&](uint32_t t) { return abi.sig(t).noReturn; };
    fn.sysv = true;
    if (!Lift(env, rva, fn, err)) return false;
    const SysvSig sig = abi.sig(fn.rva); DropStackProtector(fn);
    for (auto& B : fn.b) if (!B.dead && B.t.k == TK::Ret) {
        B.t.retVal = B.t.retXmm = nullptr; if (!sig.ret) continue;
        auto reg = [&](LocKind k, int64_t i, uint8_t z) { return VarE(Placeholder(fn, k, i, z), z); };
        if (sig.ret & 1) { EP a = reg(LocKind::Reg, RAX, 8); B.t.retVal = sig.ret & 2 ? IntrinE("__results", 8, { a, reg(LocKind::Reg, RDX, 8) }) : Piece(a, sig.retSize); }
        else { EP a = Piece(reg(LocKind::Xmm, 0, 16), sig.retSize); if (sig.ret & 8) B.t.retVal = IntrinE("__results", 8, { a, Piece(reg(LocKind::Xmm, 1, 16), 8) }); else B.t.retXmm = a; }
    }
    ThreadFlagBranches(fn); ConvertStackSlots(fn); BuildSSA(fn); UndefLiveInMerges(fn); stage("ssa");
    ResolveSysvCalls(fn, abi); stage("calls"); Optimize(fn); stage("opt1"); RemoveCookie(fn);
    UseInfo U = ComputeUses(fn); std::map<std::pair<int, int64_t>, int> in;
    for (size_t v = 0; v < fn.vars.size(); ++v) if (fn.vars[v].version == 0 && U.uses[v]) { const Loc& l = fn.locs[fn.vars[v].loc]; in[{ (int)l.kind, l.idx }] = (int)v; }
    SysvSig own = sig; if (!own.variadic) for (int k = own.stack; k < kMaxStackParams && in.count({ (int)LocKind::Stack, 8 + 8 * (int64_t)k }); ++k) own.stack = (uint8_t)(k + 1);
    Summary S = SysvSummary(own); std::set<int> isParam;
    for (size_t i = 0; i < S.params.size(); ++i) {
        const int k = (int)i; const auto key = k < own.ints ? std::make_pair((int)LocKind::Reg, (int64_t)kSysvInt[k]) : k < own.ints + own.floats ? std::make_pair((int)LocKind::Xmm, (int64_t)(k - own.ints)) : std::make_pair((int)LocKind::Stack, (int64_t)8 + 8 * (k - own.ints - own.floats));
        if (auto v = in.find(key); v != in.end()) { S.params[i].var = v->second; isParam.insert(v->second); }
    }
    fn.params = S.params; fn.variadic = S.variadic; fn.noReturn = sig.noReturn; fn.retSize = sig.ret & 2 || sig.ret & 8 ? 8 : S.retSize; fn.retFloat = S.retFloat && !(sig.ret & 8); stage("signature");
    // anything else alive at the entry holds nothing this function was given
    for (auto& B : fn.b) { if (B.dead) continue;
        auto rw = [&](const EP& e) -> EP { if (e->op != Op::Var) return nullptr; const VarInfo& vi = fn.vars[(int)e->k]; if (vi.version != 0 || isParam.count((int)e->k)) return nullptr; const Loc& l = fn.locs[vi.loc];
            return l.kind == LocKind::Reg || l.kind == LocKind::Xmm || l.kind == LocKind::Flags ? UndefE(e->size) : nullptr; };
        for (auto& s : B.st) ForEachExpr(s, [&](EP& e) { e = Subst(e, rw); });
        ForEachExpr(B.t, [&](EP& e) { e = Subst(e, rw); }); }
    UndefCallClobbers(fn); Optimize(fn); NarrowSignMasks(fn); NarrowVars(fn); Optimize(fn); if (NarrowExtVars(fn)) Optimize(fn);
    NameSizedStrings(fn, im); for (auto& p : fn.params) if (p.var >= 0) RefineLaneParam(fn, p);
    if (sig.ret & 10) fn.notes.push_back("returns two registers; __results(...) lists them, __result(2) is the second one of the call before it");
    if (sig.ints && sig.floats) fn.notes.push_back("System V: the order of integer and float parameters is not in the machine code; integers are listed first");
    stage("final"); InferPointerParams(fn, [&](uint32_t t) { return d.summary(t, 1); });
    return true;
}

} // namespace dc
