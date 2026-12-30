#include "PpcLifter.h"
#include "../PpcFmt.h"

namespace ppc {
namespace lift {

using namespace dc;

int Lifter::ph(LocKind k, int64_t idx, uint8_t size) {
    int64_t key = ((int64_t)k << 40) | idx;
    auto it = ph_.find(key);
    if (it != ph_.end()) return it->second;
    Loc l; l.kind = k; l.idx = idx; l.size = size;
    int loc = fn.locOf(l);
    int v = fn.newVar(loc, -1, size);
    ph_[key] = v;
    return v;
}

EP Lifter::gpr(unsigned r) { return VarE(ph(LocKind::PGpr, r, 8), 8); }
EP Lifter::gpr4(unsigned r) { return Mk(Op::Low, 4, { gpr(r) }); }
EP Lifter::fpr(unsigned r) { return VarE(ph(LocKind::PFpr, r, 8), 8); }
EP Lifter::cr(unsigned bit) { return VarE(ph(LocKind::PCr, bit, 1), 1); }
EP Lifter::spr(int which, uint8_t size) { return VarE(ph(LocKind::PSpr, which, size), size); }
EP Lifter::vr(unsigned r) { return VarE(ph(LocKind::PVr, r, 16), 16); }

static void Assign(Lifter& L, int dst, const EP& v, uint64_t ip) {
    Stmt s; s.k = SK::Assign; s.dst = dst; s.val = v; s.size = v->size; s.ip = ip;
    L.emit(std::move(s));
}
void Lifter::setGpr(unsigned r, const EP& v, uint64_t ip) { Assign(*this, ph(LocKind::PGpr, r, 8), v->size == 8 ? v : Mk(Op::ZExt, 8, { v }), ip); }
void Lifter::setFpr(unsigned r, const EP& v, uint64_t ip) { Assign(*this, ph(LocKind::PFpr, r, 8), v, ip); }
void Lifter::setVr(unsigned r, const EP& v, uint64_t ip) { Assign(*this, ph(LocKind::PVr, r, 16), v, ip); }
void Lifter::setCr(unsigned bit, const EP& v, uint64_t ip) { Assign(*this, ph(LocKind::PCr, bit, 1), v, ip); }
void Lifter::setSpr(int which, uint8_t size, const EP& v, uint64_t ip) { Assign(*this, ph(LocKind::PSpr, which, size), v, ip); }

void Lifter::store(const EP& addr, const EP& val, uint8_t size, uint64_t ip) {
    Stmt s; s.k = SK::Store; s.addr = addr; s.val = val->size == size ? val : Mk(Op::Low, size, { val }); s.size = size; s.ip = ip;
    emit(std::move(s));
}
EP Lifter::load(const EP& addr, uint8_t size) { return Mk(Op::Load, size, { addr }); }

void Lifter::setCrCmp(unsigned crf, const EP& a, const EP& b, bool sgn, uint64_t ip) {
    setCr(crf * 4 + 0, Mk(sgn ? Op::Slt : Op::Ult, 1, { a, b }), ip);
    setCr(crf * 4 + 1, Mk(sgn ? Op::Sgt : Op::Ugt, 1, { a, b }), ip);
    setCr(crf * 4 + 2, Mk(Op::Eq, 1, { a, b }), ip);
    setCr(crf * 4 + 3, Cst(0, 1), ip);
}
void Lifter::setCr0(const EP& result, uint64_t ip) { setCrCmp(0, result, Cst(0, result->size), true, ip); }

void Lifter::unsupported(const Insn& in) {
    Stmt s; s.k = SK::Asm; s.ip = in.addr; s.text = Format(in);
    emit(std::move(s));
    // what the instruction defines is unknown: its destination registers must not keep a stale value
    uint32_t defs = GprDefs(in);
    for (unsigned r = 0; r < 32; r++) if (defs >> r & 1) setGpr(r, UndefE(8), in.addr);
    if (in.nops && in.ops[0].k == OK::Fpr && in.cls != IC::Store) setFpr(in.ops[0].reg, UndefE(8), in.addr);
    if (in.nops && in.ops[0].k == OK::Vr && in.cls != IC::Store) Assign(*this, ph(LocKind::PVr, in.ops[0].reg, 16), UndefE(16), in.addr);
}

// effective address of a Mem / MemX operand: frame addresses become StackAddr, known constants Global / Const
EP Lifter::effAddr(const Operand& m, uint32_t at) {
    auto base = [&](unsigned r, int64_t off) -> EP {
        if (r == 1) return StackAddrE(st.sp + off);
        if (st.fr[r]) return StackAddrE(*st.fr[r] + off);
        auto it = kc.find(at);
        if (it != kc.end() && it->second.known[r]) {
            uint32_t va = it->second.val[r] + (uint32_t)off, rva;
            if (im.vaToRva(va) != 0xFFFFFFFFu) { rva = im.vaToRva(va); return GlobalE(rva); }
            return Cst(va, 8);
        }
        return off ? Mk(Op::Add, 8, { gpr(r), Cst((uint64_t)off, 8) }) : gpr(r);
    };
    if (m.k == OK::Mem) {
        if (m.base == 0xFF) return Cst((uint64_t)(uint32_t)m.imm, 8);
        return base(m.base, m.imm);
    }
    EP idx = gpr(m.idx);
    if (m.base == 0xFF) return idx;
    auto it = kc.find(at);
    if (it != kc.end() && it->second.known[m.idx] && m.base != 1) return base(m.base, (int64_t)(int32_t)it->second.val[m.idx]);
    return Mk(Op::Add, 8, { gpr(m.base), idx });
}

}  // namespace lift
}  // namespace ppc
