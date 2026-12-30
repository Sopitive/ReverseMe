#pragma once
// sdk/RefAsn1.h -- T3 anchor for OpenSSL's ASN.1 item wrappers. IMPLEMENT_ASN1_FUNCTIONS(X) generates X_new, X_free, d2i_X, i2d_X (and X_dup): each is a few
// instructions that load &X_it (an ASN1_ITEM whose `sname` field is the string "X") and tail-call ASN1_item_new / _free / _d2i / _i2d / _dup. Once the generic
// ASN1_item_* function is named (any tier), the wrapper's name follows from the item's own name string.
#include "RefErr.h"

namespace sdkverb {

inline bool ReadAsn1ItemName(const sdk::Input& I, uint32_t rva, std::string& sname) {
    uint8_t b[48]; if (!I.rd(rva, b, sizeof b) || I.isCode(rva)) return false; if (b[0] > 6) return false;      // LLP64: itype char@0, long utype@4, templates@8, long tcount@16, funcs@24, long size@32, sname@40
    int32_t utype; uint64_t ptr; memcpy(&utype, b + 4, 4); memcpy(&ptr, b + 40, 8); if (utype > 0xFF || utype < -1) return false;
    if (ptr < I.base || ptr - I.base > 0x7FFFFFFFull) return false; sname = I.cstr((uint32_t)(ptr - I.base)); return IdentLike(sname);
}

inline std::vector<Prop> Asn1ItemProps(const Ctx& C, const std::string& sdkName, const std::map<uint32_t, std::string>& nameOf) {
    std::vector<Prop> out; if (sdkName != "openssl") return out;
    const sdk::Input& I = C.L.in; libsig::Image im; std::string err; if (!im.Load(C.L.path, err)) return out;
    csh h; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return out; cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    static const std::map<std::string, std::string> kFmt = { { "ASN1_item_new", "%s_new" }, { "ASN1_item_free", "%s_free" }, { "ASN1_item_d2i", "d2i_%s" }, { "ASN1_item_i2d", "i2d_%s" }, { "ASN1_item_dup", "%s_dup" } };
    for (size_t f = 0; f < I.n(); ++f) { if (!C.isMem[f] || I.size(f) > 64) continue;
        cs_insn* ins = nullptr; size_t n = cs_disasm(h, im.img.data() + I.fb[f], I.fe[f] - I.fb[f], im.base + I.fb[f], 0, &ins); if (!n) continue;
        std::set<uint32_t> items; uint32_t callee = 0; bool bad = n > 14;
        for (size_t i = 0; i < n && !bad; ++i) { const cs_insn& in = ins[i]; if (!in.detail) continue; const cs_x86& d = in.detail->x86;
            if (in.id == X86_INS_LEA && d.op_count == 2 && d.operands[1].type == X86_OP_MEM && d.operands[1].mem.base == X86_REG_RIP) { items.insert((uint32_t)(in.address + in.size + (int64_t)d.operands[1].mem.disp - im.base)); }
            else if ((in.id == X86_INS_JMP || in.id == X86_INS_CALL) && d.op_count == 1 && d.operands[0].type == X86_OP_IMM) {
                if (in.id == X86_INS_CALL && i + 1 < n && ins[i + 1].id == X86_INS_SUB && ins[i + 1].detail && ins[i + 1].detail->x86.op_count == 2 && ins[i + 1].detail->x86.operands[1].type == X86_OP_REG && ins[i + 1].detail->x86.operands[1].reg == X86_REG_RAX) continue;   // __chkstk probe
                uint64_t t = (uint64_t)d.operands[0].imm; if (callee || t < im.base) bad = true; else callee = (uint32_t)(t - im.base); } }
        cs_free(ins, n);
        if (bad || items.size() != 1 || !callee) continue;
        auto cn = nameOf.find(callee); if (cn == nameOf.end()) continue; auto fm = kFmt.find(cn->second); if (fm == kFmt.end()) continue;
        std::string sname; if (!ReadAsn1ItemName(I, *items.begin(), sname)) continue;
        Prop p; p.rva = I.fb[f]; char nm[160]; snprintf(nm, sizeof nm, fm->second.c_str(), sname.c_str()); p.name = nm; p.tier = "T3"; p.library = sdkName; p.conf = "med"; p.score = 0.85;
        p.evidence = "T3: loads the ASN1_ITEM whose name string is \"" + sname + "\" and tail-calls " + cn->second + " (IMPLEMENT_ASN1_FUNCTIONS(" + sname + "))"; out.push_back(p); }
    cs_close(&h); return out;
}

} // namespace sdkverb
