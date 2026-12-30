#pragma once
// ---------------------------------------------------------------------------
// IndirectFlow.h -- per-function resolution of indirect calls (IndirectEdges.h)
//
// A forward "must" dataflow over the function's basic blocks. Each register and
// each tracked memory cell holds an abstract value:
//   VT(v)      the address of vtable v                (lea rax, c_foo::vftable)
//   FN(f)      a slot already loaded out of a vtable   (mov rax, [rax+28h])
//   FRAME(o)   rsp at entry + o                         (lea rcx, [rsp+40h])
//   THIS       the incoming rcx of a method whose class is known (Module::thisClass)
//   VTTHIS     [THIS+0], i.e. the dynamic vtable of a C*
//   OPQ(id)    some value, identified by its defining instruction (copies keep it)
// Memory cells are keyed by (base value, displacement), so a vtable stored at
// [rsp+X] or at [rbx+0] is found again by a load through the same base. Joins
// keep only facts every predecessor agrees on. Stores through an unknown base
// are assumed not to hit a tracked cell, and a call kills the cell of any object
// whose address it receives (a constructor / destructor rewrites the vtable);
// a virtual call through the object itself does not (C++: the dynamic type of a
// live object does not change).
// ---------------------------------------------------------------------------
#include "IndirectEdges.h"
#include <tuple>

namespace iedge {

enum VK : uint8_t { V_UNK = 0, V_VT, V_FN, V_FRAME, V_THIS, V_VTTHIS, V_OPQ };
struct Val {
    uint8_t k = V_UNK; uint32_t a = 0; int64_t o = 0;
    bool operator==(const Val& x) const { return k == x.k && a == x.a && o == x.o; }
    bool operator!=(const Val& x) const { return !(*this == x); }
};
struct MKey {
    uint8_t k = 0; uint32_t a = 0; int64_t d = 0;
    bool operator<(const MKey& x) const { return std::tie(k, a, d) < std::tie(x.k, x.a, x.d); }
    bool operator==(const MKey& x) const { return k == x.k && a == x.a && d == x.d; }
};
struct St {
    Val r[16]; std::map<MKey, Val> m; bool set = false;
    bool operator==(const St& x) const {
        if (set != x.set || m != x.m) return false;
        for (int i = 0; i < 16; ++i) if (r[i] != x.r[i]) return false;
        return true; }
};

inline void Meet(St& into, const St& x) {
    if (!x.set) return;
    if (!into.set) { into = x; return; }
    for (int i = 0; i < 16; ++i) if (into.r[i] != x.r[i]) into.r[i] = Val();
    for (auto it = into.m.begin(); it != into.m.end(); ) {
        auto j = x.m.find(it->first);
        if (j == x.m.end() || j->second != it->second) it = into.m.erase(it); else ++it;
    }
}

struct FnResult {
    std::vector<Rec> recs;
    size_t vsites = 0;      // call/jmp [reg+disp] sites
    size_t vexact = 0;      // ... resolved to one target
    size_t vcand = 0;       // ... resolved to a bounded candidate set
    size_t vthis = 0;       // ... through the vtable of a this-typed method's `this` (any family size)
};

} // namespace iedge

namespace iedge {

struct Analyzer {
    csh h; const Module& M; uint32_t fb, fe; FnResult& out;
    std::set<std::tuple<uint32_t, uint32_t, uint16_t, uint32_t>> seen;   // (dst, site, kind, aux)
    Analyzer(csh hh, const Module& m, uint32_t b, uint32_t e, FnResult& o) : h(hh), M(m), fb(b), fe(e), out(o) {}

    static bool Is64(unsigned r) { return (r >= X86_REG_R8 && r <= X86_REG_R15) || r == X86_REG_RAX || r == X86_REG_RBX ||
        r == X86_REG_RCX || r == X86_REG_RDX || r == X86_REG_RSI || r == X86_REG_RDI || r == X86_REG_RSP || r == X86_REG_RBP; }
    static Val Opq(size_t idx, int g) { Val v; v.k = V_OPQ; v.a = (uint32_t)((idx + 1) * 16 + g); return v; }
    void emit(uint16_t kind, uint32_t dst, uint32_t site, uint32_t aux, uint32_t slot) {
        if (!dst) return;
        if (!seen.insert({ dst, site, kind, aux }).second) return;
        Rec r{}; r.src = fb; r.dst = dst; r.site = site; r.aux = aux; r.kind = kind; r.slot = (uint16_t)std::min<uint32_t>(slot, 0xFFFF);
        out.recs.push_back(r);
    }
    // memory cell named by a [base+disp] operand, when the base is a tracked value
    bool keyOf(const St& s, const cs_x86_op& op, MKey& k) const {
        if (op.type != X86_OP_MEM || op.mem.index != X86_REG_INVALID || op.mem.segment != X86_REG_INVALID) return false;
        int g = fieldpp::gpIndex(op.mem.base); if (g < 0 || !Is64(op.mem.base)) return false;
        const Val& b = s.r[g];
        if (b.k == V_FRAME) { k = { V_FRAME, 0, b.o + op.mem.disp }; return true; }
        if (b.k == V_THIS)  { k = { V_THIS, 0, op.mem.disp }; return true; }
        if (b.k == V_OPQ)   { k = { V_OPQ, b.a, op.mem.disp }; return true; }
        return false;
    }
    static void kill(St& s, const MKey& k, int size) {   // every cell overlapping [d, d+size)
        auto it = s.m.lower_bound({ k.k, k.a, k.d - 7 });
        while (it != s.m.end() && it->first.k == k.k && it->first.a == k.a && it->first.d < k.d + size) it = s.m.erase(it);
    }
    // the function an indirect call through `op` reaches, from the state before the call
    void resolveCall(const St& s, const cs_insn& in, size_t idx) {
        const cs_x86& d = in.detail->x86; if (d.op_count < 1) return;
        const cs_x86_op& op = d.operands[0]; uint32_t site = (uint32_t)(in.address - M.base);
        if (op.type == X86_OP_REG) {
            int g = fieldpp::gpIndex(op.reg); if (g < 0) return;
            const Val& v = s.r[g];
            if (v.k == V_FN) { ++out.vsites; ++out.vexact; emit(K_VCALL, v.a, site, (uint32_t)v.o, (uint32_t)(v.o >> 32)); }
            return;
        }
        if (op.type != X86_OP_MEM || op.mem.base == X86_REG_RIP || op.mem.base == X86_REG_INVALID || op.mem.index != X86_REG_INVALID) return;
        int g = fieldpp::gpIndex(op.mem.base); if (g < 0 || op.mem.disp < 0 || op.mem.disp > 0x7FF8) return;
        ++out.vsites;
        const Val& v = s.r[g]; uint32_t disp = (uint32_t)op.mem.disp;
        if (v.k == V_VT) {
            uint32_t f = M.fnPtrAt(v.a + disp);
            if (f) { ++out.vexact; emit(K_VCALL, f, site, v.a, disp / 8); }
            return;
        }
        if (v.k != V_VTTHIS) return;
        ++out.vthis;
        auto tc = M.thisClass.find(fb); if (tc == M.thisClass.end()) return;
        auto fam = M.family.find(tc->second); if (fam == M.family.end()) return;
        std::vector<std::pair<uint32_t, uint32_t>> cand; std::set<uint32_t> fs;   // (fn, vt)
        for (auto& vc : fam->second) {
            auto sl = M.vtSlots.find(vc.first); if (sl == M.vtSlots.end() || disp / 8 >= sl->second) continue;
            uint32_t f = M.fnPtrAt(vc.first + disp); if (!f) continue;
            auto sh = M.vtShare.find(f); if (sh != M.vtShare.end() && sh->second > kStubShare) continue;
            if (fs.insert(f).second) cand.push_back({ f, vc.first });
        }
        if (cand.empty() || cand.size() > kMaxCand) return;
        ++out.vcand; (void)idx;
        for (auto& c : cand) emit(K_VCAND, c.first, site, c.second, disp / 8);
    }
};

} // namespace iedge

namespace iedge {

// K_ADDR / K_TABLE edges of one instruction (rip-relative operands, imm64 addresses)
inline void RecordRefs(Analyzer& A, const cs_insn& in) {
    const cs_x86& d = in.detail->x86; const Module& M = A.M; uint32_t site = (uint32_t)(in.address - M.base);
    for (int k = 0; k < d.op_count; ++k) {
        const cs_x86_op& op = d.operands[k]; uint32_t x = 0; bool addrOf = false;
        if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RIP && op.mem.index == X86_REG_INVALID) {
            x = (uint32_t)((in.address + in.size + (int64_t)op.mem.disp) - M.base); addrOf = in.id == X86_INS_LEA;
        } else if (op.type == X86_OP_IMM && in.id == X86_INS_MOV && op.size == 8 && (uint64_t)op.imm > M.base &&
                   (uint64_t)op.imm - M.base < 0xFFFFFFFFull) {
            x = (uint32_t)((uint64_t)op.imm - M.base); addrOf = true;
        } else continue;
        if (addrOf && x != A.fb && M.isFn(x)) { A.emit(K_ADDR, x, site, 0, 0); continue; }
        uint32_t idx = 0; const Table* t = M.tableAt(x, idx); if (!t) continue;
        if (addrOf && idx == 0) { for (uint32_t i = 0; i < t->n && i < kMaxTable; ++i) A.emit(K_TABLE, M.fnPtrAt(t->rva + 8 * i), site, t->rva, i); }
        else A.emit(K_TABLE, M.fnPtrAt(x), site, t->rva, idx);
    }
}

// Transfer one instruction. `rec` = record edges (final pass only).
inline void Step(Analyzer& A, St& s, const cs_insn& in, size_t idx, bool rec) {
    const cs_x86& d = in.detail->x86; const Module& M = A.M;
    using fieldpp::gpIndex;
    if (rec) RecordRefs(A, in);
    bool isCall = in.id == X86_INS_CALL;
    bool resolvedV = false;
    if (isCall || in.id == X86_INS_JMP) {
        // a call through the object's own vtable keeps the object's tracked vtable (dynamic type is fixed)
        if (d.op_count >= 1 && d.operands[0].type == X86_OP_MEM && d.operands[0].mem.base != X86_REG_RIP) {
            int g = gpIndex(d.operands[0].mem.base); resolvedV = g >= 0 && (s.r[g].k == V_VT || s.r[g].k == V_VTTHIS); }
        else if (d.op_count >= 1 && d.operands[0].type == X86_OP_REG) { int g = gpIndex(d.operands[0].reg); resolvedV = g >= 0 && s.r[g].k == V_FN; }
        if (rec) A.resolveCall(s, in, idx);
    }
    const cs_x86_op* o0 = d.op_count > 0 ? &d.operands[0] : nullptr;
    const cs_x86_op* o1 = d.op_count > 1 ? &d.operands[1] : nullptr;
    int g0 = (o0 && o0->type == X86_OP_REG) ? gpIndex(o0->reg) : -1;
    bool w64 = o0 && o0->type == X86_OP_REG && Analyzer::Is64(o0->reg);
    Val& rsp = s.r[4];
    if (in.id == X86_INS_MOV && o0 && o1) {
        if (g0 >= 0 && w64 && o1->type == X86_OP_REG && Analyzer::Is64(o1->reg)) { s.r[g0] = s.r[gpIndex(o1->reg)]; return; }
        if (g0 >= 0 && w64 && o1->type == X86_OP_MEM && o1->size == 8) {
            Val v = Analyzer::Opq(idx, g0); int gb = gpIndex(o1->mem.base); MKey k;
            if (gb >= 0 && o1->mem.index == X86_REG_INVALID && o1->mem.base != X86_REG_RIP) {
                const Val& b = s.r[gb];
                if (b.k == V_VT && o1->mem.disp >= 0) { uint32_t f = M.fnPtrAt(b.a + (uint32_t)o1->mem.disp);
                    if (f) { v.k = V_FN; v.a = f; v.o = (int64_t)b.a | ((int64_t)(o1->mem.disp / 8) << 32); } }
                else if (b.k == V_THIS && o1->mem.disp == 0 && !s.m.count({ V_THIS, 0, 0 })) { v = Val(); v.k = V_VTTHIS; }
                else if (A.keyOf(s, *o1, k)) { auto it = s.m.find(k); if (it != s.m.end()) v = it->second; }
            }
            s.r[g0] = v; return;
        }
        if (o0->type == X86_OP_MEM) {
            MKey k; if (!A.keyOf(s, *o0, k)) return;
            Analyzer::kill(s, k, o0->size);
            if (o0->size == 8 && o1->type == X86_OP_REG && Analyzer::Is64(o1->reg)) { const Val& v = s.r[gpIndex(o1->reg)]; if (v.k) s.m[k] = v; }
            return;
        }
    }
    if (in.id == X86_INS_LEA && g0 >= 0 && o1 && o1->type == X86_OP_MEM) {
        Val v = Analyzer::Opq(idx, g0);
        if (w64 && o1->mem.base == X86_REG_RIP) { uint32_t x = (uint32_t)((in.address + in.size + (int64_t)o1->mem.disp) - M.base);
            if (M.isVtable(x)) { v = Val(); v.k = V_VT; v.a = x; } }
        else if (w64 && o1->mem.index == X86_REG_INVALID) { int gb = gpIndex(o1->mem.base);
            if (gb >= 0 && s.r[gb].k == V_FRAME) { v = Val(); v.k = V_FRAME; v.o = s.r[gb].o + o1->mem.disp; } }
        s.r[g0] = v; return;
    }
    if ((in.id == X86_INS_SUB || in.id == X86_INS_ADD) && g0 == 4 && o1 && o1->type == X86_OP_IMM && rsp.k == V_FRAME) {
        rsp.o += in.id == X86_INS_SUB ? -o1->imm : o1->imm; return; }
    if (in.id == X86_INS_PUSH && rsp.k == V_FRAME) {
        rsp.o -= 8; MKey k{ V_FRAME, 0, rsp.o }; Analyzer::kill(s, k, 8);
        if (g0 >= 0 && w64 && s.r[g0].k) s.m[k] = s.r[g0]; return; }
    if (in.id == X86_INS_POP && g0 >= 0 && rsp.k == V_FRAME) {
        auto it = s.m.find({ V_FRAME, 0, rsp.o }); s.r[g0] = it != s.m.end() ? it->second : Analyzer::Opq(idx, g0); rsp.o += 8; return; }
    if (isCall) {
        if (!resolvedV) for (int g : { 1, 2, 8, 9 }) { const Val& v = s.r[g];
            if (v.k == V_FRAME) Analyzer::kill(s, { V_FRAME, 0, v.o }, 8);
            else if (v.k == V_THIS) Analyzer::kill(s, { V_THIS, 0, 0 }, 8);
            else if (v.k == V_OPQ) Analyzer::kill(s, { V_OPQ, v.a, 0 }, 8); }
        for (int g : { 0, 1, 2, 8, 9, 10, 11 }) s.r[g] = Analyzer::Opq(idx, g);
        return;
    }
    // generic: written registers become fresh values, written memory cells are forgotten
    for (int k = 0; k < d.op_count; ++k) if (d.operands[k].type == X86_OP_MEM && (d.operands[k].access & CS_AC_WRITE)) {
        MKey key; if (A.keyOf(s, d.operands[k], key)) Analyzer::kill(s, key, d.operands[k].size ? d.operands[k].size : 8); }
    cs_regs rr, ww; uint8_t nr = 0, nw = 0;
    if (cs_regs_access(A.h, &in, rr, &nr, ww, &nw) == CS_ERR_OK)
        for (uint8_t i = 0; i < nw; ++i) { int g = gpIndex(ww[i]); if (g >= 0) s.r[g] = g == 4 ? Val() : Analyzer::Opq(idx, g); }
}

} // namespace iedge

namespace iedge {

// Analyse one function [b, e): basic blocks, fixpoint, then one recording pass.
inline void AnalyzeFn(csh h, const Module& M, uint32_t b, uint32_t e, FnResult& out) {
    const ExSec* sec = M.secOf(b); if (!sec || !(sec->ch & 0x20000000u) || e <= b) return;
    uint32_t off = b - sec->va; if (off >= sec->rs) return;
    size_t fo = (size_t)sec->rp + off, clen = (std::min)((size_t)(e - b), (size_t)(sec->rs - off));
    if (fo + clen > M.img->size()) return;
    cs_insn* ins = nullptr; size_t n = cs_disasm(h, M.img->data() + fo, clen, M.base + b, 0, &ins);
    if (!n) return;
    struct Freer { cs_insn* p; size_t n; ~Freer() { cs_free(p, n); } } fr{ ins, n };
    std::unordered_map<uint64_t, size_t> at; for (size_t i = 0; i < n; ++i) at[ins[i].address] = i;
    auto isJcc = [](unsigned id) { return id >= X86_INS_JAE && id <= X86_INS_JS && id != X86_INS_JMP; };
    std::vector<char> leader(n + 1, 0); leader[0] = 1;
    for (size_t i = 0; i < n; ++i) {
        const cs_insn& in = ins[i]; if (!in.detail) continue; const cs_x86& d = in.detail->x86;
        bool j = in.id == X86_INS_JMP || isJcc(in.id), end = j || in.id == X86_INS_RET || in.id == X86_INS_INT3;
        if (j && d.op_count >= 1 && d.operands[0].type == X86_OP_IMM) { auto it = at.find((uint64_t)d.operands[0].imm); if (it != at.end()) leader[it->second] = 1; }
        if (end) leader[i + 1] = 1;
    }
    std::vector<size_t> bs; for (size_t i = 0; i < n; ++i) if (leader[i]) bs.push_back(i);
    std::unordered_map<size_t, size_t> blockOf; for (size_t k = 0; k < bs.size(); ++k) blockOf[bs[k]] = k;
    size_t nb = bs.size();
    std::vector<std::vector<size_t>> preds(nb);
    for (size_t k = 0; k < nb; ++k) {
        size_t last = (k + 1 < nb ? bs[k + 1] : n) - 1; const cs_insn& in = ins[last];
        bool fall = in.id != X86_INS_JMP && in.id != X86_INS_RET && in.id != X86_INS_INT3;
        if (fall && k + 1 < nb) preds[k + 1].push_back(k);
        if (in.detail && (in.id == X86_INS_JMP || isJcc(in.id)) && in.detail->x86.op_count >= 1 && in.detail->x86.operands[0].type == X86_OP_IMM) {
            auto it = at.find((uint64_t)in.detail->x86.operands[0].imm); if (it != at.end()) preds[blockOf[it->second]].push_back(k); }
    }
    Analyzer A(h, M, b, e, out);
    St entry; entry.set = true;
    for (int g = 0; g < 16; ++g) { entry.r[g].k = V_OPQ; entry.r[g].a = 0x80000000u | g; }
    entry.r[4] = Val(); entry.r[4].k = V_FRAME;
    if (M.thisClass.count(b)) { entry.r[1] = Val(); entry.r[1].k = V_THIS; }
    std::vector<St> outS(nb);
    auto runBlock = [&](size_t k, bool rec) {
        St s; if (k == 0) s = entry;
        for (size_t p : preds[k]) Meet(s, outS[p]);
        if (!s.set) { s.set = true; for (int g = 0; g < 16; ++g) s.r[g] = Analyzer::Opq(bs[k], g); }   // reached only indirectly
        size_t last = k + 1 < nb ? bs[k + 1] : n;
        for (size_t i = bs[k]; i < last; ++i) if (ins[i].detail) Step(A, s, ins[i], i, rec);
        bool ch = !(s == outS[k]); outS[k] = std::move(s); return ch;
    };
    for (int pass = 0; pass < 12; ++pass) { bool ch = false; for (size_t k = 0; k < nb; ++k) ch |= runBlock(k, false); if (!ch) break; }
    for (size_t k = 0; k < nb; ++k) runBlock(k, true);
}

} // namespace iedge

namespace iedge {

struct Stats { size_t fns = 0, vsites = 0, vexact = 0, vcand = 0, vthis = 0, tables = 0, vtables = 0, thisTyped = 0; size_t byKind[kKinds] = {}; size_t dataPtrs = 0; };

// Every indirect edge of a module. `ranges` = the index's function ranges [begin, end).
inline bool ComputeAll(const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint64_t base,
                       const std::vector<std::pair<uint32_t, uint32_t>>& ranges, int jobs, std::vector<Rec>& out, Stats* st = nullptr) {
    Module M; std::vector<uint32_t> starts; for (auto& r : ranges) starts.push_back(r.first);
    M.Build(img, secs, base, std::move(starts));
    out.clear();
    for (auto& kv : M.cm.byName) for (auto& v : kv.second.vts)
        for (size_t i = 0; i < v.fns.size(); ++i) { if (!M.isFn(v.fns[i])) continue;
            Rec r{}; r.dst = v.fns[i]; r.aux = v.rva; r.kind = K_VTSLOT; r.slot = (uint16_t)std::min<size_t>(i, 0xFFFF); out.push_back(r); }
    // every cell of every fn-ptr table run: the data_ptr edges (src 0, site = the cell)
    for (auto& kv : M.tables) for (uint32_t i = 0; i < kv.second.n; ++i) {
        uint32_t cell = kv.second.rva + 8 * i, f = M.fnPtrAt(cell); if (!f) continue;
        Rec r{}; r.dst = f; r.site = cell; r.aux = kv.second.rva; r.kind = K_DATAPTR; r.slot = (uint16_t)std::min<uint32_t>(i, 0xFFFF); out.push_back(r); }
    int J = jobs > 0 ? jobs : (int)std::max(1u, std::thread::hardware_concurrency());
    std::vector<FnResult> res(ranges.size()); std::atomic<size_t> next{ 0 }; std::atomic<bool> bad{ false };
    auto work = [&]() {
        csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { bad = true; return; }
        cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
        for (size_t i; (i = next++) < ranges.size(); ) AnalyzeFn(h, M, ranges[i].first, ranges[i].second, res[i]);
        cs_close(&h);
    };
    std::vector<std::thread> th; for (int t = 0; t < J; ++t) th.emplace_back(work);
    for (auto& t : th) t.join();
    if (bad) return false;
    Stats S; S.fns = ranges.size(); S.tables = M.tables.size(); S.vtables = M.vtClass.size(); S.thisTyped = M.thisClass.size();
    for (auto& r : res) { S.vsites += r.vsites; S.vexact += r.vexact; S.vcand += r.vcand; S.vthis += r.vthis; out.insert(out.end(), r.recs.begin(), r.recs.end()); }
    for (auto& r : out) if (r.kind < kKinds) ++S.byKind[r.kind];
    if (st) *st = S;
    return true;
}

// Analyse ONE function with a freshly built module (the `vcalls` verb; dc uses its own pass).
inline bool AnalyzeOne(const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint64_t base,
                       const std::vector<std::pair<uint32_t, uint32_t>>& ranges, uint32_t b, uint32_t e, FnResult& out, Module* keep = nullptr) {
    Module local; Module& M = keep ? *keep : local;
    std::vector<uint32_t> starts; for (auto& r : ranges) starts.push_back(r.first);
    M.Build(img, secs, base, std::move(starts));
    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return false;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    AnalyzeFn(h, M, b, e, out); cs_close(&h); return true;
}

} // namespace iedge
