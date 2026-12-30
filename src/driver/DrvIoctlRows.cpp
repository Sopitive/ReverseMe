// driver/IoctlRows.cpp -- turning compared constants into IOCTL rows, and summarising what each case does.
#include "driver/IoctlImpl.h"

namespace drv {

static size_t IdxOf(const std::vector<pex::Ins>& code, uint32_t rva) {
    size_t lo = 0, hi = code.size();
    while (lo < hi) { size_t m = (lo + hi) / 2; if (code[m].rva < rva) lo = m + 1; else hi = m; }
    return lo < code.size() && code[lo].rva == rva ? lo : (size_t)-1;
}

void IoctlScan::Summarize(const std::vector<pex::Ins>& code, uint32_t handler, Ioctl& row) {
    size_t i = IdxOf(code, handler); if (i == (size_t)-1) return;
    uint32_t limit = handler + 0x140;
    for (; i < code.size() && code[i].rva < limit; ++i) {
        const pex::Ins& x = code[i];
        if (x.mn == pex::M_CALL) {
            if (x.target && c.IsFnStart(x.target)) { if (std::find(row.callees.begin(), row.callees.end(), x.target) == row.callees.end()) row.callees.push_back(x.target); }
            else { std::string n = c.CalleeName(x); if (!n.empty() && std::find(row.imports.begin(), row.imports.end(), n) == row.imports.end()) row.imports.push_back(n); }
        }
        if (x.mn == pex::M_JMP && x.target && c.IsFnStart(x.target) && std::find(row.callees.begin(), row.callees.end(), x.target) == row.callees.end()) row.callees.push_back(x.target);   // a tail call
        if (x.mn == pex::M_RET || x.mn == pex::M_JMP || x.mn == pex::M_INT3 || x.mn == pex::M_UD2) break;
    }
}

void IoctlScan::Row(uint32_t fn, const std::vector<pex::Ins>& code, uint32_t v, uint32_t handler, const char* src) {
    uint32_t dt = v >> 16; if (!dt || dt == 0xFFFF) return;                       // not a CTL_CODE: device type 0 / -1
    for (auto& r : c.R->ioctls) if (r.code == v) return;
    Ioctl r; r.code = v; r.deviceType = dt; r.access = (v >> 14) & 3; r.function = (v >> 2) & 0xFFF; r.method = v & 3;
    r.handler = handler; r.fn = fn; r.source = src; Summarize(code, handler, r); c.R->ioctls.push_back(r);
}

// cmp/sub of a register holding IoControlCode+d against imm; the conditional jumps that follow decide the cases.
void IoctlScan::Cmp(uint32_t fn, const std::vector<pex::Ins>& code, size_t i, int64_t imm, int64_t d, Bound& bound, bool isSub) {
    uint32_t v = (uint32_t)(isSub ? -d : imm - d);                                // cmp: code = imm - d;  sub (d already updated): zero when code = -d
    for (size_t k = i + 1; k < code.size() && k < i + 4 && code[k].mn == pex::M_JCC; ++k) {
        const pex::Ins& j = code[k];
        if (j.cc == pex::C_E && j.target) { Row(fn, code, v, j.target, src_); return; }
        if (j.cc == pex::C_NE && k + 1 < code.size()) { Row(fn, code, v, code[k + 1].rva, src_); return; }
        if (!isSub && (j.cc == pex::C_A || j.cc == pex::C_AE) && imm >= 0 && imm < 4096) { bound.set = true; bound.n = imm + (j.cc == pex::C_AE ? -1 : 0); bound.d = d; }
    }
}

void IoctlScan::JumpTable(uint32_t fn, const std::vector<pex::Ins>& code, const Table& t, const Bound& b) {
    const pex::Fn* f = c.ci.FnAt(fn); if (!f) return;
    int64_t n = b.set ? b.n : 255;
    std::vector<uint32_t> hs;
    for (int64_t k = 0; k <= n; ++k) {
        uint32_t h = t.base + c.ci.U32(t.rva + 4 * (uint32_t)k);          // entries are offsets from the table base (an rva table has base 0)
        if (h < f->begin || h >= f->end) { if (b.set) return; break; }
        hs.push_back(h);
    }
    std::map<uint32_t, size_t> freq; for (uint32_t h : hs) ++freq[h];
    uint32_t def = 0; for (auto& kv : freq) if (hs.size() >= 8 && kv.second * 2 > hs.size()) def = kv.first;     // the "not supported" entry of a dense table
    for (size_t k = 0; k < hs.size(); ++k) if (hs[k] != def) Row(fn, code, (uint32_t)((int64_t)k - t.d), hs[k], "table");
}

} // namespace drv
