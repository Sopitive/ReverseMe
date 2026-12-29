#include "PpcConstFlow.h"
#include "PpcDiscover.h"
#include <algorithm>

namespace ppc {

namespace {

void FindTables(Analysis& A) {
    const Image& im = *A.img;
    for (auto& f : A.fns) {
        if ((f.how & DF_THUNK) || (f.parent && (f.how & DF_ALT))) continue;
        for (uint32_t r = f.b; r < f.e; r += 4) {
            uint32_t w; if (!im.u32(r, w)) break;
            if (w != 0x4E800420) continue;                      // bctr
            JumpTable jt;
            if (RecoverJumpTable(im, f.b, r, f.e, jt)) A.tables.push_back(jt);
        }
    }
    std::sort(A.tables.begin(), A.tables.end(), [](const JumpTable& a, const JumpTable& b) { return a.jmp < b.jmp; });
}

bool InImage(const Image& im, uint32_t va, uint32_t& rva) { return im.rvaOfVa(va, rva); }

void FnRefs(Analysis& A, const Fn& f, std::vector<Ref>& out) {
    const Image& im = *A.img;
    ConstFlowOpts opt; opt.tables = &A.tables;
    RunConstFlow(im, f.b, f.e, opt, [&](uint32_t r, const Insn& in, const ConstRegs& st) {
        if (!in.valid()) return;
        uint32_t rv;
        if (in.cls == IC::Load || in.cls == IC::Store) {
            const Operand& m = in.ops[in.nops - 1];
            MemInfo mi = MemInfoOf(in);
            uint32_t ea = 0; bool ok = false;
            if (m.k == OK::Mem && m.base != 0xFF && st.known[m.base]) { ea = st.val[m.base] + (uint32_t)m.imm; ok = true; }
            else if (m.k == OK::MemX && m.base != 0xFF && st.known[m.base] && st.known[m.idx]) { ea = st.val[m.base] + st.val[m.idx]; ok = true; }
            if (ok && InImage(im, ea, rv)) {
                Ref x; x.site = r; x.target = rv; x.kind = in.cls == IC::Load ? RK_READ : RK_WRITE; x.size = mi.size;
                out.push_back(x);
            }
            return;
        }
        if (in.opc == OPC_addi || in.opc == OPC_ori || in.opc == OPC_addis || in.opc == OPC_oris) {
            if (in.opc == OPC_addi && in.ops[1].reg == 0) return;      // li
            ConstRegs t = st; if (!t.step(in) || !t.known[in.ops[0].reg]) return;
            if (!st.known[in.ops[1].reg]) return;
            if (InImage(im, t.val[in.ops[0].reg], rv)) { Ref x; x.site = r; x.target = rv; x.kind = RK_ADDR; out.push_back(x); }
        }
    });
}

}  // namespace

void BuildRefs(Analysis& A) {
    const Image& im = *A.img;
    FindTables(A);
    std::vector<Ref>& out = A.refs;
    for (auto& e : A.edges) { Ref x; x.site = e.site; x.target = e.target; x.kind = e.kind == EK_CALL ? RK_CALL : e.kind == EK_TAIL ? RK_TAIL : RK_JUMP; out.push_back(x); }
    for (auto& f : A.fns) {
        if ((f.how & DF_THUNK) || (f.how & DF_ALT)) continue;
        FnRefs(A, f, out);
    }
    for (auto& s : im.secs) {                       // pointers stored in data
        if (s.exec() || s.name == ".pdata" || s.name == ".reloc") continue;
        const uint8_t* p = im.at(s.va, 4); if (!p) continue;
        uint32_t n = std::min(s.rawsize, s.vsize ? s.vsize : s.rawsize) / 4;
        for (uint32_t i = 0; i < n; i++) {
            uint32_t v = Be32(p + i * 4), rv;
            if (v && InImage(im, v, rv) && !(rv & 0)) { Ref x; x.site = s.va + i * 4; x.target = rv; x.kind = RK_DATA; x.size = 4; out.push_back(x); }
        }
    }
    std::sort(out.begin(), out.end(), [](const Ref& a, const Ref& b) { return a.target != b.target ? a.target < b.target : a.site < b.site; });
    out.erase(std::unique(out.begin(), out.end(), [](const Ref& a, const Ref& b) { return a.target == b.target && a.site == b.site && a.kind == b.kind; }), out.end());
    out.shrink_to_fit();
}

}  // namespace ppc
