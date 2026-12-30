#include "PpcDiscover.h"
#include <algorithm>
#include <map>

namespace ppc {

namespace {

// MSVC RTTI (32-bit): COL {signature 0, offset, cdOffset, pTypeDescriptor, pClassDescriptor}; TypeDescriptor {pVFTable, spare, name[]}
std::string RttiName(const Image& im, uint32_t vt, uint32_t& colOut) {
    uint32_t colVa, col, sig, tdVa, td;
    if (vt < 4 || !im.u32(vt - 4, colVa) || !im.rvaOfVa(colVa, col) || !im.u32(col, sig) || sig != 0) return "";
    if (!im.u32(col + 12, tdVa) || !im.rvaOfVa(tdVa, td)) return "";
    std::string nm;
    for (uint32_t i = 0; i < 256; i++) { uint8_t c; if (!im.u8(td + 8 + i, c) || !c) break; nm += (char)c; }
    if (nm.rfind(".?A", 0) != 0) return "";
    colOut = col;
    return nm;
}

}  // namespace

void BuildVtables(Analysis& A) {
    const Image& im = *A.img;
    std::vector<uint32_t> starts;
    for (auto& f : A.fns) if (!(f.how & DF_FUNCLET)) starts.push_back(f.b);
    auto isStart = [&](uint32_t rva) { return std::binary_search(starts.begin(), starts.end(), rva); };
    uint32_t lo = 0, hi = 0;
    for (auto& s : im.secs) if (s.exec()) { if (!lo || s.va < lo) lo = s.va; hi = std::max(hi, s.va + s.span()); }
    for (auto& s : im.secs) {
        if (s.exec() || s.name == ".pdata" || s.name == ".reloc") continue;
        uint32_t n = std::min(s.rawsize, s.vsize ? s.vsize : s.rawsize) / 4;
        const uint8_t* p = im.at(s.va, 4); if (!p) continue;
        for (uint32_t i = 0; i < n;) {
            auto fnAtI = [&](uint32_t k, uint32_t& out) {
                uint32_t v = Be32(p + k * 4), r;
                if (!im.rvaOfVa(v, r) || r < lo || r >= hi || (r & 3) || !isStart(r)) return false;
                out = r; return true;
            };
            uint32_t r0;
            if (!fnAtI(i, r0)) { i++; continue; }
            Vtable vt; vt.rva = s.va + i * 4; vt.fns.push_back(r0);
            uint32_t k = i + 1, r;
            while (k < n && fnAtI(k, r)) { vt.fns.push_back(r); k++; }
            if (vt.fns.size() >= 2) { vt.rtti = RttiName(im, vt.rva, vt.col); A.vtables.push_back(vt); }
            i = k;
        }
    }
    // constructors: an address-formation of the table followed by a store of that register at offset 0
    std::map<uint32_t, size_t> byRva; for (size_t i = 0; i < A.vtables.size(); i++) byRva[A.vtables[i].rva] = i;
    for (auto& r : A.refs) {
        if (r.kind != RK_ADDR) continue;
        auto it = byRva.find(r.target); if (it == byRva.end()) continue;
        Insn fm; if (!Fetch(im, r.site, fm) || !fm.valid()) continue;
        unsigned reg = fm.ops[0].reg;
        for (int k = 1; k <= 8; k++) {
            Insn in; if (!Fetch(im, r.site + 4 * k, in) || !in.valid()) break;
            if (in.opc == OPC_stw && in.ops[0].reg == reg && in.ops[1].k == OK::Mem && in.ops[1].imm == 0) {
                const Fn* f = A.ownerAt(r.site);
                if (f) { auto& c = A.vtables[it->second].ctors; if (std::find(c.begin(), c.end(), f->b) == c.end()) c.push_back(f->b); }
                break;
            }
            if (GprDefs(in) >> reg & 1) break;
        }
    }
}

}  // namespace ppc
