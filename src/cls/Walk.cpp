// cls/Walk.cpp -- WalkFn (see Walk.h).
#include "cls/Walk2.h"

namespace rmcls {

void* WalkOpen() {
    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return nullptr;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON); return (void*)(uintptr_t)h;
}
void WalkClose(void* h) { if (h) { csh c = (csh)(uintptr_t)h; cs_close(&c); } }

static void ClearWritten(csh h, cs_insn* in, WalkSt& st) {
    cs_regs rd, wr; uint8_t nr = 0, nw = 0;
    if (cs_regs_access(h, in, rd, &nr, wr, &nw) != CS_ERR_OK) { for (int i = 0; i < 16; ++i) if (i != 4) st.clear(i); return; }
    for (int i = 0; i < nw; ++i) st.clear(Gpr(wr[i]));
}

FnScan WalkFn(const dc::Image& im, void* hv, uint32_t fn, uint32_t end, const std::unordered_set<uint32_t>& vtSet, bool wantAcc) {
    const bool wantObj = true;
    csh h = (csh)(uintptr_t)hv; FnScan S; S.fn = fn; S.end = end;
    if (!h || end <= fn || !im.valid(fn, end - fn)) return S;
    const uint8_t* code = im.ptr(fn); size_t left = end - fn; uint64_t addr = im.base + fn, base = im.base;
    cs_insn* in = cs_malloc(h); if (!in) return S;
    WalkSt st; st.reset(); S.ok = true;
    while (left > 0 && cs_disasm_iter(h, &code, &left, &addr, in)) {
        ++S.insns; uint32_t site = (uint32_t)(in->address - base); const cs_x86& x = in->detail->x86; bool done = false;
        auto reg = [&](int i) { return x.operands[i].type == X86_OP_REG ? Gpr(x.operands[i].reg) : -1; };
        if (wantAcc) for (int k = 0; k < x.op_count; ++k) {
            const cs_x86_op& op = x.operands[k]; if (op.type != X86_OP_MEM || op.mem.index != X86_REG_INVALID) continue;
            int b = Gpr(op.mem.base); if (b < 0 || st.th[b] == kNoThis) continue;
            Acc a; a.site = site; a.off = (int32_t)(st.th[b] + op.mem.disp); a.size = op.size;
            a.kind = in->id == X86_INS_LEA ? 'a' : (op.access & CS_AC_WRITE) ? ((op.access & CS_AC_READ) ? 'm' : 'w') : 'r'; S.acc.push_back(a); }
        switch (in->id) {
        case X86_INS_LEA: {
            if (x.op_count != 2 || x.operands[0].type != X86_OP_REG || x.operands[1].type != X86_OP_MEM) break;
            int d = reg(0); const x86_op_mem& m = x.operands[1].mem; done = true; if (d < 0) break;
            st.clear(d);
            if (m.base == X86_REG_RIP) { uint64_t t = in->address + in->size + m.disp; uint32_t r = (uint32_t)(t - base); if (t >= base && vtSet.count(r)) st.vt[d] = r;
                else if (t >= base && wantObj) { const dc::Section* sc = im.sectionOf(r); if (sc && !sc->exec() && sc->write()) st.ob[d] = ObjTag(1, r); } }
            else if ((m.base == X86_REG_RSP || m.base == X86_REG_RBP) && m.index == X86_REG_INVALID && Is64(x.operands[0].reg)) st.ob[d] = ObjTag(2, (m.base == X86_REG_RBP ? 0x800000 : 0) + (int64_t)(int32_t)m.disp);
            else if (m.index == X86_REG_INVALID && Gpr(m.base) >= 0 && st.th[Gpr(m.base)] != kNoThis && Is64(x.operands[0].reg)) st.th[d] = st.th[Gpr(m.base)] + m.disp;
            break; }
        case X86_INS_MOV: {
            if (x.op_count != 2) break; done = true;
            if (x.operands[0].type == X86_OP_REG) {
                int d = reg(0), s = reg(1); if (d < 0) break;
                if (s >= 0 && Is64(x.operands[0].reg) && Is64(x.operands[1].reg)) { int64_t t = st.th[s], o = st.ob[s]; uint32_t v = st.vt[s]; bool e = st.edx[s]; st.clear(d); st.th[d] = t; st.ob[d] = o; st.vt[d] = v; st.edx[d] = e; }
                else if (s >= 0 && !Is64(x.operands[0].reg) && !Is64(x.operands[1].reg) && st.edx[s] && x.operands[0].size == 4) { st.clear(d); st.edx[d] = true; }
                else if (x.operands[1].type == X86_OP_MEM && x.operands[1].mem.base == X86_REG_RSP && Is64(x.operands[0].reg) && (st.stk.count(x.operands[1].mem.disp) || st.stkOb.count(x.operands[1].mem.disp))) { int64_t t = st.stk.count(x.operands[1].mem.disp) ? st.stk[x.operands[1].mem.disp] : kNoThis, o = st.stkOb.count(x.operands[1].mem.disp) ? st.stkOb[x.operands[1].mem.disp] : 0; st.clear(d); st.th[d] = t; st.ob[d] = o; }
                else st.clear(d);
            } else if (x.operands[0].type == X86_OP_MEM && x.operands[1].type == X86_OP_REG) {
                const x86_op_mem& m = x.operands[0].mem; int s = reg(1), b = Gpr(m.base);
                if (s >= 0 && Is64(x.operands[1].reg) && b >= 0 && m.index == X86_REG_INVALID) {
                    if (st.vt[s]) { StoreEv e; e.site = site; e.disp = (int32_t)m.disp; e.vt = st.vt[s]; e.reg = b; e.isThis = st.th[b] != kNoThis; e.base = e.isThis ? st.th[b] : 0; S.stores.push_back(e); }
                    if (m.base == X86_REG_RSP) { if (st.th[s] != kNoThis) st.stk[(int32_t)m.disp] = st.th[s]; else st.stk.erase((int32_t)m.disp); if (st.ob[s]) st.stkOb[(int32_t)m.disp] = st.ob[s]; else st.stkOb.erase((int32_t)m.disp); }
                }
            } break; }
        case X86_INS_CALL: {
            done = true;
            if (x.op_count == 1 && x.operands[0].type == X86_OP_IMM) {
                CallEv c; c.site = site; c.target = (uint32_t)(x.operands[0].imm - base); c.thisArg = st.th[1] != kNoThis; c.delta = c.thisArg ? st.th[1] : 0; c.obj = c.thisArg ? 0 : st.ob[1]; S.calls.push_back(c); }
            for (int r : { 0, 1, 2, 8, 9, 10, 11 }) st.clear(r);
            if (wantObj) st.ob[0] = ObjTag(3, site);
            break; }
        case X86_INS_RET: st.reset(); done = true; break;
        case X86_INS_JMP:
            if (x.op_count == 1 && x.operands[0].type == X86_OP_IMM && S.insns <= 4) { S.tail = (uint32_t)(x.operands[0].imm - base); S.adjust = st.th[1] == kNoThis ? 0 : st.th[1]; S.adjThunk = st.th[1] != kNoThis && st.th[1] != 0; }
            st.reset(); done = true; break;
        case X86_INS_ADD: case X86_INS_SUB:
            if (x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_IMM && Is64(x.operands[0].reg)) {
                int d = reg(0); if (d >= 0 && st.th[d] != kNoThis) { st.th[d] += in->id == X86_INS_ADD ? x.operands[1].imm : -x.operands[1].imm; st.vt[d] = 0; done = true; } }
            break;
        case X86_INS_TEST:
            if (x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_IMM && x.operands[0].size == 1 && (x.operands[1].imm == 1 || x.operands[1].imm == 2)) {
                int d = reg(0); if (d >= 0 && st.edx[d]) S.delFlag = true; }
            done = true; break;
        case X86_INS_NOP: case X86_INS_INT3: case X86_INS_PUSH: case X86_INS_CMP: done = true; break;
        default: break;
        }
        if (!done) ClearWritten(h, in, st);
    }
    cs_free(in, 1); return S;
}

}  // namespace rmcls
