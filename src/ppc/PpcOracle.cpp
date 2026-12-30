#include "PpcOracle.h"
#include "Ppc.h"
#include "PpcFmt.h"
#include "PpcImage.h"
#ifdef RM_PPC_NO_CAPSTONE
namespace ppc {
OracleStats RunOracle(const std::vector<uint32_t>&, uint32_t, size_t) { return OracleStats(); }
int RunOracleOnImage(const std::string&, uint64_t, bool) { fprintf(stderr, "[ERROR] built without Capstone\n"); return 2; }
}
#else
#include "capstone/capstone.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>

namespace ppc {

namespace {

std::string Lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
std::string StripName(std::string n) {            // "add.", "addo." -> "add"
    n = Lower(n);
    while (!n.empty() && n.back() == '.') n.pop_back();
    return n;
}

// operand multiset tokens, order-insensitive
std::string Tok(const char* k, long long v) { char b[48]; snprintf(b, sizeof b, "%s%lld", k, v); return b; }
long long NormImm(long long v) { return (v >= -0x8000 && v < 0x10000) ? (v & 0xFFFF) : (long long)(uint32_t)v; }

std::vector<std::string> MineTokens(const Insn& i) {
    std::vector<std::string> t;
    for (int k = 0; k < i.nops; k++) {
        const Operand& o = i.ops[k];
        switch (o.k) {
        case OK::Gpr: if (!(o.zero0 && o.reg == 0)) t.push_back(Tok("r", o.reg)); break;
        case OK::Fpr: t.push_back(Tok("f", o.reg)); break;
        case OK::Vr: t.push_back(Tok("v", o.reg)); break;
        case OK::CrField: t.push_back(Tok("cr", o.reg)); break;
        case OK::CrBit: t.push_back(Tok("cb", o.reg)); break;
        case OK::Spr: t.push_back(i.opc == OPC_mftb ? Tok("i", o.reg) : Tok("spr", o.reg)); break;
        case OK::Imm: if (o.imm == 0 && (i.opc == OPC_dcbt || i.opc == OPC_dcbtst)) break;
                      if (!(k == 1 && (i.opc == OPC_cmp || i.opc == OPC_cmpl || i.opc == OPC_cmpi || i.opc == OPC_cmpli))) t.push_back(Tok("i", NormImm(o.imm))); break;
        case OK::Target: t.push_back(Tok("i", NormImm((long long)(uint32_t)o.imm))); break;
        case OK::Mem: if (o.base != 0xFF) t.push_back(Tok("r", o.base)); t.push_back(Tok("i", NormImm(o.imm))); break;
        case OK::MemX: if (o.base != 0xFF) t.push_back(Tok("r", o.base)); t.push_back(Tok("r", o.idx)); break;
        default: break;
        }
    }
    std::sort(t.begin(), t.end());
    return t;
}

bool RegTok(const char* name, std::string& out) {
    if (!name) return false;
    std::string n = Lower(name);
    int num;
    if (sscanf(n.c_str(), "r%d", &num) == 1 && n[0] == 'r') { out = Tok("r", num); return true; }
    if (n.size() > 1 && n[0] == 'f' && isdigit((unsigned char)n[1])) { out = Tok("f", atoi(n.c_str() + 1)); return true; }
    if (n.size() > 1 && n[0] == 'v' && isdigit((unsigned char)n[1])) { out = Tok("v", atoi(n.c_str() + 1)); return true; }
    { static const char* sub0[] = {"lt", "gt", "eq", "un", "so"};
      for (int k = 0; k < 5; k++) if (n == sub0[k]) { out = Tok("cb", k == 4 ? 3 : k); return true; } }
    if (n.rfind("cr", 0) == 0 && n.size() == 3 && isdigit((unsigned char)n[2])) { out = Tok("cr", n[2] - '0'); return true; }
    if (n.rfind("cr", 0) == 0 && n.size() == 5) {
        static const char* sub[] = {"lt", "gt", "eq", "un"};
        for (int k = 0; k < 4; k++) if (n.compare(3, 2, sub[k]) == 0) { out = Tok("cb", (n[2] - '0') * 4 + k); return true; }
    }
    return false;
}

}  // namespace

OracleStats RunOracle(const std::vector<uint32_t>& words, uint32_t base, size_t maxSamples) {
    OracleStats st;
    csh h;
    // A failed cs_open (this build's vendored Capstone has no PPC arch, see docs/PPC.md) must not
    // come back as an all-zero OracleStats: that reads exactly like "0 mismatches on 0 words",
    // indistinguishable from a real clean pass, which is the one shape of vacuous gate this tool
    // must never produce. ok=false makes the caller print it as a setup failure, not a result.
    if (cs_open(CS_ARCH_PPC, (cs_mode)(CS_MODE_BIG_ENDIAN | CS_MODE_64), &h) != CS_ERR_OK) { st.ok = false; return st; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn* ins = cs_malloc(h);
    for (size_t k = 0; k < words.size(); k++) {
        uint32_t w = words[k], addr = base + (uint32_t)k * 4;
        st.words++;
        Insn mine = Decode(w, addr);
        uint8_t b[4] = {uint8_t(w >> 24), uint8_t(w >> 16), uint8_t(w >> 8), uint8_t(w)};
        const uint8_t* p = b; size_t n = 4; uint64_t a = addr;
        bool cs = cs_disasm_iter(h, &p, &n, &a, ins);
        auto note = [&](const char* why) {
            if (st.samples.size() < maxSamples) {
                char buf[400];
                snprintf(buf, sizeof buf, "%s  %08X @%08X  mine: %s | capstone: %s %s", why, w, addr,
                         mine.valid() ? Format(mine, [] { FmtOpts o; o.raw = true; return o; }()).c_str() : "-",
                         cs ? ins->mnemonic : "-", cs ? ins->op_str : "");
                st.samples.push_back(buf);
            }
        };
        if (!cs && !mine.valid()) { st.neither++; continue; }
        if (cs && !mine.valid()) { st.onlyCapstone++; st.csOnlyNames[StripName(cs_insn_name(h, ins->id) ? cs_insn_name(h, ins->id) : "?")]++; if (!st.csOnlyNames.empty() && st.samples.size() < 2) note("ONLY-CAPSTONE"); continue; }
        if (!cs) { st.onlyMine++; continue; }
        st.bothValid++;
        if (!strncmp(OpcForm(mine.opc), "VX128", 5)) { st.vmx128Differs++; continue; }   // Capstone decodes these words as other (Power ISA 3.x) ops
        std::string cn = StripName(cs_insn_name(h, ins->id) ? cs_insn_name(h, ins->id) : "");
        std::string mn = StripName(mine.mnem);
        // Capstone gives SPR moves their own ids (mflr, mtctr, ...)
        if ((mn == "mfspr" || mn == "mtspr") && cn.size() > 2 && (cn.rfind("mf", 0) == 0 || cn.rfind("mt", 0) == 0) && cn.substr(0, 2) == mn.substr(0, 2)) cn = mn;
        auto isBr = [&](const char* b) { return mn == b && cn.rfind(b, 0) == 0 && cn.find_first_not_of("la", strlen(b)) == std::string::npos; };
        if (mn == "bclr" && cn.rfind("blr", 0) == 0) cn = mn;
        if (mn == "bcctr" && cn.rfind("bctr", 0) == 0) cn = mn;
        if (isBr("b") || isBr("bc") || isBr("bclr") || isBr("bcctr")) cn = mn;
        if ((mn == "cmpi" && (cn == "cmpwi" || cn == "cmpdi")) || (mn == "cmpli" && (cn == "cmplwi" || cn == "cmpldi")) ||
            (mn == "cmp" && (cn == "cmpw" || cn == "cmpd")) || (mn == "cmpl" && (cn == "cmplw" || cn == "cmpld"))) cn = mn;
        if (mine.oe && cn == mn + "o") cn = mn;
        if (mn == "sc" && cn == "scv") cn = mn;
        if (mn == "dcbz128" && cn == "dcbzl") cn = mn;
        if (mn == "ori" && cn == "nop") { st.bothValid += 0; continue; }
        if (mn == "bcctr" && cn == "bctr") cn = mn;
        if (mn == "bclr" && cn == "blr") cn = mn;
        if (cn != mn) { st.nameMismatch++; note("NAME"); continue; }
        if (ins->is_alias) continue;               // alias operands are spelled differently; the real id already matched
        std::vector<std::string> ct;
        if (ins->detail) {
            const cs_ppc& d = ins->detail->ppc;
            for (int j = 0; j < d.op_count; j++) {
                const cs_ppc_op& o = d.operands[j];
                std::string t;
                if (o.type == PPC_OP_REG) { if (RegTok(cs_reg_name(h, o.reg), t)) ct.push_back(t); else ct.push_back(std::string("?") + (cs_reg_name(h, o.reg) ? cs_reg_name(h, o.reg) : "null")); }
                else if (o.type == PPC_OP_IMM) ct.push_back(Tok("i", NormImm(o.imm)));
                else if (o.type == PPC_OP_MEM) {
                    if (o.mem.base && RegTok(cs_reg_name(h, o.mem.base), t)) ct.push_back(t);
                    if (o.mem.offset && RegTok(cs_reg_name(h, o.mem.offset), t)) ct.push_back(t);
                    else ct.push_back(Tok("i", NormImm(o.mem.disp)));
                }
            }
        }
        std::sort(ct.begin(), ct.end());
        std::vector<std::string> mt = MineTokens(mine);
        // branch targets / bo-bi / L / sh forms: compare only what both sides spell the same way
        auto strip = [](std::vector<std::string> v) {
            v.erase(std::remove_if(v.begin(), v.end(), [](const std::string& s) { return s.rfind("spr", 0) == 0 || s.rfind("cb", 0) == 0 || s[0] == '?'; }), v.end());
            return v;
        };
        if (mine.opc == OPC_mfocrf || mine.opc == OPC_mtocrf) continue;   // Capstone spells the FXM mask as a CR field
        if (ct.empty() && (mine.opc == OPC_bclrx || mine.opc == OPC_bcctrx)) continue;   // blr / bctr aliases carry no operands
        if (strip(ct) != strip(mt)) {
            st.operandMismatch++;
            std::string a, b; for (auto& x : strip(ct)) a += x + ","; for (auto& x : strip(mt)) b += x + ",";
            note(("OPERANDS cs[" + a + "] mine[" + b + "]").c_str());
        }
    }
    cs_free(ins, 1);
    cs_close(&h);
    return st;
}

int RunOracleOnImage(const std::string& pePath, uint64_t fuzzWords, bool verbose) {
    std::string err;
    auto im = Image::Get(pePath, err);
    if (!im) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return -1; }
    std::vector<uint32_t> words;
    for (auto& s : im->secs) {
        if (!s.exec()) continue;
        uint32_t len = std::min(s.rawsize, s.vsize ? s.vsize : s.rawsize);
        const uint8_t* p = im->at(s.va, 4); if (!p) continue;
        for (uint32_t o = 0; o + 4 <= len; o += 4) words.push_back(Be32(p + o));
    }
    uint64_t seed = 0x9E3779B97F4A7C15ull;
    std::vector<uint32_t> fuzz;
    for (uint64_t i = 0; i < fuzzWords; i++) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; fuzz.push_back((uint32_t)(seed >> 16)); }
    int bad = 0;
    for (int pass = 0; pass < 2; pass++) {
        const auto& w = pass ? fuzz : words;
        if (w.empty()) continue;
        OracleStats s = RunOracle(w, im->base + 0x530000, verbose ? 80 : 12);
        if (!s.ok) {
            fprintf(stderr, "[ERROR] ppc oracle: this build's Capstone has no PowerPC arch, so the cross-check cannot run "
                            "(not \"0 mismatches\" - rebuild with RM_CAPSTONE_DIR pointed at a PPC-enabled Capstone; see docs/PPC.md)\n");
            return -1;
        }
        printf("%s: %llu words: both decode %llu, only ours %llu (Xenon/VMX128), only Capstone %llu, neither %llu; name mismatches %llu, operand mismatches %llu (+%llu words where Capstone reads a VMX128 encoding as another opcode)\n",
               pass ? "random fuzz" : "image .text", (unsigned long long)s.words, (unsigned long long)s.bothValid, (unsigned long long)s.onlyMine,
               (unsigned long long)s.onlyCapstone, (unsigned long long)s.neither, (unsigned long long)s.nameMismatch, (unsigned long long)s.operandMismatch, (unsigned long long)s.vmx128Differs);
        for (auto& x : s.samples) printf("  %s\n", x.c_str());
        if (verbose && !s.csOnlyNames.empty()) {
            std::vector<std::pair<uint64_t, std::string>> v; for (auto& kv : s.csOnlyNames) v.push_back({kv.second, kv.first});
            std::sort(v.rbegin(), v.rend());
            printf("  Capstone-only mnemonics (post-Xenon ISA extensions):"); for (size_t i = 0; i < v.size() && i < 400; i++) printf(" %s", v[i].second.c_str()); printf("\n");
        }
        bad += (int)s.onlyCapstone;
    }
    return bad;
}

}  // namespace ppc
#endif
