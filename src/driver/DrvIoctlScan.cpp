// driver/IoctlScan.cpp -- the register / spill tracker of FindIoctls (see Ioctl.cpp).
#include "driver/IoctlImpl.h"

namespace drv {

void IoctlScan::Scan(uint32_t fn, const IoT in[16], int depth, bool wdf) {
    if (depth > 3 || !visited.insert(fn).second) return;
    if (depth == 0) src_ = wdf ? "wdf" : "irp";
    const std::vector<pex::Ins>& code = c.Code(fn); if (code.empty()) return;
    IoT r[16]; for (int i = 0; i < 16; ++i) r[i] = in[i];
    std::map<int64_t, IoT> slot; int64_t adj = 0; Bound bound; Table tbl; bool wdfArg = false;
    auto gp = [](int x) { return x >= 0 && x < 16; };
    auto key = [](int b, int64_t disp) { return ((int64_t)(b + 1) << 40) ^ (disp & 0xFFFFFFFFFFLL); };
    for (size_t i = 0; i < code.size(); ++i) {
        const pex::Ins& x = code[i]; const pex::Op& a = x.op[0]; const pex::Op& b = x.op[1];
        switch (x.mn) {
        case pex::M_PUSH: adj += 8; break;
        case pex::M_POP: adj -= 8; if (a.k == pex::Op::R && gp(a.reg)) r[a.reg] = IoT(); break;
        case pex::M_SUB: case pex::M_ADD:
            if (a.k == pex::Op::R && a.reg == pex::RSP && b.k == pex::Op::Imm) { adj += x.mn == pex::M_SUB ? b.imm : -b.imm; break; }
            if (x.mn == pex::M_ADD && a.k == pex::Op::R && gp(a.reg) && b.k == pex::Op::Mem && gp(b.reg) && b.index == pex::RNONE && r[b.reg].k == IoT::Stack && b.imm == 0x18 && b.size == 4 && r[a.reg].k == IoT::Const) {
                r[a.reg].k = IoT::Code; break; }                                       // mov eax, -base; add eax, [stack + 0x18]  =>  eax = IoControlCode - base
            if (a.k == pex::Op::R && gp(a.reg) && b.k == pex::Op::Imm && r[a.reg].k == IoT::Const) { r[a.reg].d += x.mn == pex::M_ADD ? b.imm : -b.imm; break; }
            if (a.k == pex::Op::R && gp(a.reg) && b.k == pex::Op::Imm && r[a.reg].k == IoT::Code) {
                r[a.reg].d += x.mn == pex::M_ADD ? b.imm : -b.imm;
                if (x.mn == pex::M_SUB) Cmp(fn, code, i, b.imm, r[a.reg].d, bound, true);
            } else if (a.k == pex::Op::R && gp(a.reg)) r[a.reg] = IoT();
            break;
        case pex::M_CMP:
            if (a.k == pex::Op::R && gp(a.reg) && b.k == pex::Op::Imm && r[a.reg].k == IoT::Code) Cmp(fn, code, i, b.imm, r[a.reg].d, bound, false);
            break;
        case pex::M_LEA:
            if (a.k == pex::Op::R && gp(a.reg)) {
                IoT v;
                if (b.reg == pex::RIP) { v.k = IoT::Addr; v.d = b.ripTarget; }
                else if (gp(b.reg) && b.index == pex::RNONE && r[b.reg].k == IoT::Code) { v = r[b.reg]; v.d += b.imm; }
                r[a.reg] = v;
            }
            break;
        case pex::M_MOV: case pex::M_MOVZX: case pex::M_MOVSXD: case pex::M_MOVSX:
            if (a.k == pex::Op::R && gp(a.reg)) {
                IoT v;
                if (b.k == pex::Op::Imm && x.mn == pex::M_MOV) { v.k = IoT::Const; v.d = a.size == 4 ? (int64_t)(int32_t)b.imm : b.imm; }
                else if (b.k == pex::Op::R && gp(b.reg)) { if (r[b.reg].k == IoT::Code || x.mn == pex::M_MOV) v = r[b.reg]; if (x.mn == pex::M_MOVSX) v = IoT(); }
                else if (b.k == pex::Op::Mem && gp(b.reg) && b.index == pex::RNONE) {
                    const IoT& base = r[b.reg];
                    if (base.k == IoT::Irp && b.imm == 0xB8) v.k = IoT::Stack;
                    else if (base.k == IoT::Stack && b.imm == 0x18 && b.size == 4) { v.k = IoT::Code; v.d = 0; }
                    else if (wdf && !wdfArg && b.reg == pex::RSP && b.size == 4 && b.imm == 0x28 + adj) { v.k = IoT::Code; wdfArg = true; }
                    else if (b.reg == pex::RSP || b.reg == pex::RBP) { auto it = slot.find(key(b.reg, b.imm)); if (it != slot.end()) v = it->second; }
                } else if (b.k == pex::Op::Mem && gp(b.reg) && gp(b.index) && b.scale == 4 && r[b.reg].k == IoT::Addr && r[b.index].k == IoT::Code) {
                    tbl.set = true; tbl.base = (uint32_t)r[b.reg].d; tbl.rva = tbl.base + (uint32_t)b.imm; tbl.d = r[b.index].d;
                }
                r[a.reg] = v;
            } else if (a.k == pex::Op::Mem && x.mn == pex::M_MOV && (a.reg == pex::RSP || a.reg == pex::RBP) && a.index == pex::RNONE && b.k == pex::Op::R && gp(b.reg))
                slot[key(a.reg, a.imm)] = r[b.reg];
            break;
        case pex::M_JMP:
            if (x.indirect && a.k == pex::Op::R && tbl.set) { JumpTable(fn, code, tbl, bound); tbl = Table(); }
            break;
        case pex::M_CALL: {
            if (x.target && c.IsFnStart(x.target) && depth < 3) {
                IoT args[16]; bool any = false;
                for (int ar : { (int)pex::RCX, (int)pex::RDX, (int)pex::R8, (int)pex::R9 }) { args[ar] = r[ar]; any |= r[ar].k == IoT::Irp || r[ar].k == IoT::Stack || r[ar].k == IoT::Code; }
                if (any) Scan(x.target, args, depth + 1, false);
            }
            for (int v : { (int)pex::RAX, (int)pex::RCX, (int)pex::RDX, (int)pex::R8, (int)pex::R9, (int)pex::R10, (int)pex::R11 }) r[v] = IoT();
            break; }
        case pex::M_JCC: case pex::M_RET: case pex::M_TEST: case pex::M_NOP: case pex::M_INT3: break;
        default: if (a.k == pex::Op::R && gp(a.reg)) r[a.reg] = IoT(); break;
        }
    }
}

} // namespace drv
