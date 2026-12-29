// DisJson.cpp -- see DisJson.h.
#include "DisJson.h"
#include <cstring>
#include <string>
#include "rm_json.h"
#include "dc/Image.h"
#include "dc/Dc.h"
#include "capstone/capstone.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <sstream>

namespace disjson {

static uint32_t Rd32(const std::vector<uint8_t>& v, size_t o) { uint32_t x = 0; if (o + 4 <= v.size()) memcpy(&x, &v[o], 4); return x; }
static uint16_t Rd16(const std::vector<uint8_t>& v, size_t o) { uint16_t x = 0; if (o + 2 <= v.size()) memcpy(&x, &v[o], 2); return x; }

std::vector<uint32_t> Relocs(const std::vector<uint8_t>& img) {
    std::vector<uint32_t> out;
    if (img.size() < 0x200 || Rd16(img, 0) != 0x5A4D) return out;
    uint32_t pe = Rd32(img, 0x3C), opt = pe + 24;
    if (Rd32(img, pe) != 0x4550 || Rd16(img, opt) != 0x20B) return out;
    uint32_t rva = Rd32(img, opt + 112 + 5 * 8), sz = Rd32(img, opt + 112 + 5 * 8 + 4);
    for (uint32_t p = rva; sz && p + 8 <= rva + sz && p + 8 <= img.size();) {
        uint32_t page = Rd32(img, p), bs = Rd32(img, p + 4);
        if (bs < 8) break;
        for (uint32_t q = p + 8; q + 2 <= p + bs && q + 2 <= img.size(); q += 2) {
            uint16_t e = Rd16(img, q);
            if ((e >> 12) == 10 || (e >> 12) == 3) out.push_back(page + (e & 0xFFF));   // DIR64, HIGHLOW
        }
        p += bs;
    }
    std::sort(out.begin(), out.end());
    return out;
}

static std::string Hex(uint64_t v) { char b[32]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

std::string Jsonl(const std::string& raw, const std::string& pePath, uint32_t fnRva, const std::string& module) {
    std::string err;
    dc::Decompiler* dec = dc::ForPath(pePath, err);
    if (!dec) return "";
    const std::vector<uint8_t>& img = dec->image().img; const uint64_t base = dec->image().base;
    std::vector<uint32_t> relocs = Relocs(img);
    csh cs;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return "";
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
    std::string o;
    o += "{\"t\":\"fn\",\"module\":\"" + rmjson::Esc(module) + "\",\"rva\":\"" + Hex(fnRva) + "\",\"va\":\"" + Hex(base + fnRva) + "\"}\n";
    std::istringstream is(raw); std::string ln;
    while (std::getline(is, ln)) {
        size_t a = ln.find_first_not_of(" \t");
        if (a == std::string::npos) continue;
        if (ln.compare(a, 4, "loc_") == 0) {
            size_t c = ln.find(':', a); std::string name = ln.substr(a, c - a);
            size_t p = ln.find("+0x", c); uint64_t off = p == std::string::npos ? 0 : strtoull(ln.c_str() + p + 3, nullptr, 16);
            o += "{\"t\":\"label\",\"name\":\"" + rmjson::Esc(name) + "\",\"rva\":\"" + Hex(fnRva + off) + "\"}\n";
            continue;
        }
        if (ln.compare(a, 3, "+0x") != 0) continue;
        char* e = nullptr; uint64_t off = strtoull(ln.c_str() + a + 3, &e, 16);
        uint32_t rva = (uint32_t)(fnRva + off);
        if ((size_t)rva + 1 > img.size()) continue;
        cs_insn* ci = nullptr;
        size_t n = cs_disasm(cs, &img[rva], std::min<size_t>(16, img.size() - rva), base + rva, 1, &ci);
        if (n != 1) continue;
        const cs_x86& x = ci->detail->x86;
        bool rip = false;
        for (int i = 0; i < x.op_count; ++i) if (x.operands[i].type == X86_OP_MEM && x.operands[i].mem.base == X86_REG_RIP) rip = true;
        std::string bytes; for (int i = 0; i < ci->size; ++i) { char b[4]; snprintf(b, sizeof b, "%02X", img[rva + i]); bytes += (i ? " " : ""); bytes += b; }
        std::string reloc;
        for (auto it = std::lower_bound(relocs.begin(), relocs.end(), rva); it != relocs.end() && *it < rva + ci->size; ++it)
            reloc += (reloc.empty() ? "" : ",") + std::to_string(*it - rva);
        std::string target;
        if ((ci->id == X86_INS_CALL || ci->id == X86_INS_JMP || (ci->detail->groups_count && [&] { for (int g = 0; g < ci->detail->groups_count; ++g) if (ci->detail->groups[g] == CS_GRP_JUMP) return true; return false; }()))
            && x.op_count == 1 && x.operands[0].type == X86_OP_IMM) target = ",\"target\":\"" + Hex((uint64_t)x.operands[0].imm) + "\"";
        // the text after the byte column: instruction + any `; comment`
        std::string rest = e ? std::string(e) : std::string();
        { size_t k = 0; while (k < rest.size() && rest[k] == ' ') ++k; rest = rest.substr(k);
          for (;;) { size_t sp = rest.find(' '); std::string tok = rest.substr(0, sp);
              bool bt = tok == ".." || (tok.size() == 2 && isxdigit((unsigned char)tok[0]) && isxdigit((unsigned char)tok[1]));
              if (!bt || sp == std::string::npos) break; rest = rest.substr(sp + 1); size_t q = 0; while (q < rest.size() && rest[q] == ' ') ++q; rest = rest.substr(q); } }
        std::string comment; size_t cm = rest.find("   ; ");
        if (cm != std::string::npos) { comment = rest.substr(cm + 5); rest = rest.substr(0, cm); }
        while (!rest.empty() && rest.back() == ' ') rest.pop_back();
        o += "{\"t\":\"insn\",\"va\":\"" + Hex(base + rva) + "\",\"rva\":\"" + Hex(rva) + "\",\"off\":" + std::to_string(off) + ",\"len\":" + std::to_string(ci->size) +
             ",\"bytes\":\"" + bytes + "\",\"mnem\":\"" + rmjson::Esc(ci->mnemonic) + "\",\"ops\":\"" + rmjson::Esc(ci->op_str) + "\",\"text\":\"" + rmjson::Esc(rest) + "\"" +
             ",\"disp_off\":" + std::to_string(x.encoding.disp_offset) + ",\"disp_len\":" + std::to_string(x.encoding.disp_size) +
             ",\"imm_off\":" + std::to_string(x.encoding.imm_offset) + ",\"imm_len\":" + std::to_string(x.encoding.imm_size) +
             ",\"rip_rel\":" + (rip ? "true" : "false") + ",\"is_reloc\":" + (reloc.empty() ? "false" : "true") + ",\"reloc_offs\":[" + reloc + "]" + target +
             (comment.empty() ? "" : ",\"comment\":\"" + rmjson::Esc(comment) + "\"") + "}\n";
        cs_free(ci, n);
    }
    cs_close(&cs);
    return o;
}

} // namespace disjson
