#pragma once
// sdk/RefErr.h -- T3 anchor for OpenSSL: ERR_put_error(lib, func, reason, __FILE__, line) call sites carry the numeric function code
// and the source path; the ERR_load_*_strings tables of the same binary map (lib, func) to the function's own name.
#include "RefNames.h"
#include "RefSig.h"

namespace sdkverb {

struct ErrSite { int lib = 0, func = 0; std::string file; uint32_t site = 0; };

inline bool IdentLike(const std::string& s) {
    if (s.size() < 3 || s.size() > 80 || !(isalpha((unsigned char)s[0]) || s[0] == '_')) return false;
    for (char c : s) if (!(isalnum((unsigned char)c) || c == '_')) return false; return true;
}

// {code, name} records: u64 code = lib<<24 | func<<12 (func != 0, reason 0), u64 pointer to an identifier in the image
inline std::map<uint32_t, std::string> ErrFuncTable(const sdk::Input& I, size_t* nrec = nullptr) {
    std::map<uint32_t, std::string> out; std::map<uint32_t, int> dup; size_t recs = 0;
    for (auto& dr : I.dataRanges) {
        std::vector<uint8_t> buf(dr.second); if (!I.rd(dr.first, buf.data(), buf.size())) continue;
        for (size_t o = 0; o + 16 <= buf.size(); o += 8) {
            uint64_t code, ptr; memcpy(&code, &buf[o], 8); memcpy(&ptr, &buf[o + 8], 8);
            if (code == 0 || code > 0xFFFFFFFFull || (code & 0xFFF) != 0 || ((code >> 12) & 0xFFF) == 0 || ((code >> 24) & 0xFF) == 0 || ((code >> 24) & 0xFF) > 0x80) continue;
            if (ptr < I.base || ptr - I.base > 0x7FFFFFFFull) continue; std::string s = I.cstr((uint32_t)(ptr - I.base)); if (!IdentLike(s)) continue;
            uint32_t c = (uint32_t)code; if (out.count(c) && out[c] != s) { ++dup[c]; continue; } out[c] = s; ++recs; } }
    for (auto& kv : dup) out.erase(kv.first); if (nrec) *nrec = recs; return out;
}

inline std::vector<ErrSite> ErrSites(const sdk::Input& I, const libsig::Image& im, csh h, uint32_t b, uint32_t e) {
    std::vector<ErrSite> out; cs_insn* ins = nullptr; size_t n = cs_disasm(h, im.img.data() + b, e - b, im.base + b, 0, &ins); if (!n) return out;
    int64_t ecx = -1, edx = -1, r8 = -1; std::string file;
    for (size_t i = 0; i < n; ++i) { const cs_insn& in = ins[i]; if (!in.detail) continue; const cs_x86& d = in.detail->x86;
        if (in.id == X86_INS_CALL) { if (ecx > 0 && edx > 0 && !file.empty()) { ErrSite s; s.lib = (int)ecx; s.func = (int)edx; s.file = file; s.site = (uint32_t)(in.address - im.base); out.push_back(s); } ecx = edx = r8 = -1; file.clear(); continue; }
        if (d.op_count == 2 && d.operands[0].type == X86_OP_REG) { unsigned r = d.operands[0].reg;
            if (in.id == X86_INS_MOV && d.operands[1].type == X86_OP_IMM) { if (r == X86_REG_ECX) ecx = d.operands[1].imm; else if (r == X86_REG_EDX) edx = d.operands[1].imm; else if (r == X86_REG_R8D) r8 = d.operands[1].imm; }
            else if (in.id == X86_INS_LEA && d.operands[1].type == X86_OP_MEM && d.operands[1].mem.base != X86_REG_RIP && d.operands[1].mem.index == X86_REG_INVALID && (r == X86_REG_ECX || r == X86_REG_EDX || r == X86_REG_R8D)) {
                // lea r8d,[rdx-0x2E]: relative to a register whose value is tracked; lea ecx,[rax+16]: the compiler knows rax == 0 on the error path (only the library number)
                unsigned bs = d.operands[1].mem.base; int64_t v = d.operands[1].mem.disp, *src = bs == X86_REG_RCX || bs == X86_REG_ECX ? &ecx : bs == X86_REG_RDX || bs == X86_REG_EDX ? &edx : bs == X86_REG_R8 || bs == X86_REG_R8D ? &r8 : nullptr;
                bool known = true; if (src) { if (*src < 0) known = false; else v += *src; } else known = r == X86_REG_ECX;
                int64_t& dst = r == X86_REG_ECX ? ecx : r == X86_REG_EDX ? edx : r8; dst = known ? v : -1; }
            else if (in.id == X86_INS_LEA && r == X86_REG_R9 && d.operands[1].type == X86_OP_MEM && d.operands[1].mem.base == X86_REG_RIP) {
                uint64_t t = in.address + in.size + (int64_t)d.operands[1].mem.disp; std::string s = t >= im.base ? I.cstr((uint32_t)(t - im.base)) : ""; if (s.size() > 3 && s.compare(s.size() - 2, 2, ".c") == 0) file = s; } } }
    cs_free(ins, n); return out;
}

} // namespace sdkverb
