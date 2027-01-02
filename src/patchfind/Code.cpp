// patchfind/Code.cpp -- instructions, places and function owners, shared by the three ways of looking.
#include "patchfind/PatchFind.h"

namespace patchfind {

Cs::Cs() { if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) == CS_ERR_OK) cs_option(h, CS_OPT_DETAIL, CS_OPT_ON); else h = 0; }
Cs::~Cs() { if (h) cs_close(&h); }

const char* ConfName(Conf c) { return c == Conf::Exact ? "exact" : c == Conf::High ? "high" : c == Conf::Medium ? "medium" : "low"; }
bool IsJcc(unsigned id) { return (id >= X86_INS_JAE && id <= X86_INS_JS && id != X86_INS_JMP) || id == X86_INS_JRCXZ || id == X86_INS_JECXZ; }

std::string Num(uint64_t v) { char b[32]; if ((int64_t)v < 0 && (int64_t)v > -4096) snprintf(b, sizeof b, "%lld", (long long)v); else snprintf(b, sizeof b, v < 10 ? "%llu" : "0x%llX", (unsigned long long)v); return b; }

std::vector<uint8_t> BytesAt(const dc::Image& im, uint32_t rva, uint32_t n) {
    std::vector<uint8_t> v(n, 0); for (uint32_t i = 0; i < n; ++i) v[i] = im.u8(rva + i); return v;
}
std::string HexBytes(const std::vector<uint8_t>& b, size_t most) {
    std::string s; char t[4]; const size_t n = most && b.size() > most ? most : b.size();
    for (size_t i = 0; i < n; ++i) { snprintf(t, sizeof t, i ? " %02X" : "%02X", b[i]); s += t; }
    return n < b.size() ? s + " ..." : s;
}
bool Filler(const dc::Image& im, uint32_t b, uint32_t e) {
    if (e <= b) return false;
    for (uint32_t a = b; a < e; ++a) { const uint8_t c = im.u8(a); if (c != 0xCC && c != 0x90 && c != 0) return false; }
    return true;
}

std::vector<Ins> Decode(const Cs& cs, const dc::Image& im, uint32_t b, uint32_t e) {
    std::vector<Ins> v; cs_insn* in = cs.h ? cs_malloc(cs.h) : nullptr; if (!in) return v;
    auto raw = [&](uint32_t a, uint32_t n) {
        Ins x; x.rva = a; x.len = n; x.bad = true; char t[40];
        if (n == 8) { snprintf(t, sizeof t, "dq 0x%llx", (unsigned long long)im.u64(a)); x.text = t; } else x.text = "db " + HexBytes(BytesAt(im, a, n));
        v.push_back(x);
    };
    for (uint32_t a = b; a < e && im.valid(a);) {
        const uint8_t* p = &im.img[a]; size_t n = std::min<size_t>(16, im.img.size() - a); uint64_t va = im.base + a;
        if (!cs_disasm_iter(cs.h, &p, &n, &va, in)) { raw(a, 1); ++a; continue; }
        Ins x; x.rva = a; x.len = in->size; x.id = in->id; x.text = std::string(in->mnemonic) + (in->op_str[0] ? " " : "") + in->op_str;
        const cs_x86& k = in->detail->x86; bool inl = false;
        if (k.op_count == 1 && (x.id == X86_INS_JMP || x.id == X86_INS_CALL || IsJcc(x.id))) {
            if (k.operands[0].type == X86_OP_IMM) x.to = (uint64_t)k.operands[0].imm;
            else if (k.operands[0].type == X86_OP_MEM && k.operands[0].mem.base == X86_REG_RIP && k.operands[0].mem.disp == 0 && x.id == X86_INS_JMP && im.valid(a + x.len, 8)) { inl = true; x.to = im.u64(a + x.len); }
        }
        v.push_back(x); a += x.len;
        if (inl) { raw(a, 8); a += 8; }
    }
    cs_free(in, 1);
    return v;
}
std::string Join(const std::vector<Ins>& v, size_t most) {
    std::string s; size_t n = 0;
    for (size_t i = 0; i < v.size();) {
        size_t k = i + 1; while (k < v.size() && v[k].text == v[i].text && v[i].len == 1) ++k;   // nop x5
        if (n++ == most) { s += "; ... (" + std::to_string(v.size() - i) + " more)"; break; }
        s += (s.empty() ? "" : "; ") + v[i].text + (k - i > 1 ? " x" + std::to_string(k - i) : ""); i = k;
    }
    return s;
}

bool AddedCode(const Cs& cs, const Mod& m, size_t i, Patch& p) {
    auto& s = m.im.secs[i]; uint32_t e = m.sec[i].fileEnd; while (e > s.va && !m.im.u8(e - 1)) --e;
    if (!s.exec() || e <= s.va) return false;
    p.rva = s.va; p.size = e - s.va; p.kind = "added-code"; p.section = s.name; p.text = std::to_string(p.size) + " bytes in the added section " + s.name;
    p.newB = BytesAt(m.im, s.va, std::min(p.size, 4096u)); p.newAsm = Join(Decode(cs, m.im, s.va, std::min(e, s.va + 4096))); return true;
}

uint32_t Owner(const Mod& m, uint32_t rva) {
    if (auto p = m.im.pdataAt(rva)) return p->root;
    auto it = m.starts.upper_bound(rva); if (it == m.starts.begin()) return 0;
    const uint32_t s = std::prev(it)->first;
    if (rva - s > 0x10000) return 0;
    if (m.im.pdataAt(s) || m.im.sectionOf(s) != m.im.sectionOf(rva)) return 0;   // that one ended before
    auto& pd = m.im.pdata;
    auto p = std::upper_bound(pd.begin(), pd.end(), s, [](uint32_t v, const dc::RuntimeFn& f) { return v < f.begin; });
    if (p != pd.end() && p->begin <= rva) return 0;
    for (uint32_t a = s, run = 0; a < rva; ++a) { const uint8_t c = m.im.u8(a); run = c == 0xCC ? run + 1 : 0; if (run >= 2) return 0; }   // padding: it ended
    return s;
}
std::string Place(const Mod& m, const NameFn& name, uint32_t rva) {
    const uint32_t o = Owner(m, rva); char b[48];
    if (o) {
        std::string n = name ? name(o) : "";
        if (n.empty()) { auto it = m.starts.find(o); if (it != m.starts.end()) n = it->second; }
        if (n.empty()) { snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(m.im.base + o)); n = b; }
        if (rva != o) { snprintf(b, sizeof b, "+0x%X", rva - o); n += b; }
        return n;
    }
    if (auto s = m.im.sectionOf(rva)) { snprintf(b, sizeof b, "+0x%X", rva - s->va); return s->name + b; }
    snprintf(b, sizeof b, "rva 0x%X", rva); return b;
}

} // namespace patchfind
