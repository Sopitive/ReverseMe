#include "PpcDis.h"
#include "PpcConstFlow.h"
#include <algorithm>
#include <cstdio>
#include <set>

namespace ppc {

namespace {

std::string Hex(uint32_t v) { char b[16]; snprintf(b, sizeof b, "0x%08X", v); return b; }

std::string Esc(const std::string& s, size_t max = 60) {
    std::string o;
    for (unsigned char c : s) {
        if (o.size() >= max) { o += "..."; break; }
        if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t"; else if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
        else o += (char)c;
    }
    return o;
}

}  // namespace

std::string DescribeAddress(const Analysis& A, uint32_t rva, bool allowString) {
    const Image& im = *A.img;
    if (allowString) if (const StringRef* s = A.stringAt(rva)) return std::string(s->wide ? "L\"" : "\"") + Esc(s->utf8) + "\"";
    for (auto& t : A.tables) if (t.table == rva) return "jump table";
    if (const Fn* f = A.ownerAt(rva)) {
        std::string n = A.nameOf(f->b);
        if (f->b == rva) return n;
        char b[24]; snprintf(b, sizeof b, "+0x%X", rva - f->b); return n + b;
    }
    if (const Sec* s = im.sectionOf(rva)) {
        char b[48]; snprintf(b, sizeof b, "%s+0x%X", s->name.c_str(), rva - s->va); return b;
    }
    return "";
}

std::string DisassembleRange(const Analysis& A, uint32_t b, uint32_t e, const DisOpts& o) {
    const Image& im = *A.img;
    std::string out;
    std::set<uint32_t> labels;
    std::vector<std::pair<uint32_t, uint32_t>> tabs;            // inline jump-table words
    std::map<uint32_t, uint32_t> tableOfWord;
    for (auto& t : A.tables) if (t.jmp >= b && t.jmp < e) {
        tabs.push_back({t.table, t.table + 4 * (uint32_t)t.targets.size()});
        for (uint32_t x : t.targets) labels.insert(x);
    }
    auto inTable = [&](uint32_t r) { for (auto& t : tabs) if (r >= t.first && r < t.second) return true; return false; };
    for (uint32_t r = b; r < e; r += 4) {
        if (inTable(r)) continue;
        Insn in; if (!Fetch(im, r, in) || !in.valid()) continue;
        uint32_t t;
        if (BranchTarget(in, &t) && t >= im.base && !in.lk) { uint32_t tr = t - (uint32_t)im.base; if (tr >= b && tr < e) labels.insert(tr); }
    }
    FmtOpts fo;
    fo.sym = [&](uint32_t va) -> std::string {
        uint32_t rv; if (!im.rvaOfVa(va, rv)) return "";
        if (labels.count(rv) && rv != b) { char s[24]; snprintf(s, sizeof s, "loc_%08X", va); return s; }
        if (const Fn* f = A.fnStart(rv)) return A.nameOf(f->b);
        if (rv >= b && rv < e) { char s[24]; snprintf(s, sizeof s, "loc_%08X", va); return s; }
        return DescribeAddress(A, rv, false);
    };
    // per-instruction comments from constant propagation
    std::map<uint32_t, std::string> note;
    if (o.annotate) {
        ConstFlowOpts cf; cf.tables = &A.tables;
        RunConstFlow(im, b, e, cf, [&](uint32_t r, const Insn& in, const ConstRegs& st) {
            if (!in.valid()) return;
            uint32_t rv;
            if (in.cls == IC::Load || in.cls == IC::Store) {
                const Operand& m = in.ops[in.nops - 1];
                if (m.k == OK::Mem && m.base != 0xFF && st.known[m.base] && im.rvaOfVa(st.val[m.base] + (uint32_t)m.imm, rv)) {
                    note[r] = "[" + Hex(st.val[m.base] + (uint32_t)m.imm) + "] " + DescribeAddress(A, rv, false);
                }
                return;
            }
            if ((in.opc == OPC_addi || in.opc == OPC_ori) && !(in.opc == OPC_addi && in.ops[1].reg == 0) && st.known[in.ops[1].reg]) {
                ConstRegs t = st; t.step(in);
                uint32_t v = t.val[in.ops[0].reg];
                if (t.known[in.ops[0].reg] && im.rvaOfVa(v, rv)) { std::string d = DescribeAddress(A, rv); note[r] = Hex(v) + (d.empty() ? "" : " " + d); }
            }
        });
    }
    char buf[256];
    if (o.header) {
        const Fn* f = A.fnAt(b);
        snprintf(buf, sizeof buf, "// %s  %s  %s..%s  (%u bytes, %u words)\n", o.module.c_str(), f ? A.nameOf(f->b).c_str() : "(no function)",
                 Hex(im.va(b)).c_str(), Hex(im.va(e)).c_str(), e - b, (e - b) / 4);
        out += buf;
    }
    for (uint32_t r = b; r < e; r += 4) {
        uint32_t w; if (!im.u32(r, w)) break;
        const Fn* sf = A.fnStart(r);
        if (sf && !(sf->how & DF_THUNK) && (r == b || (sf->how & DF_ALT))) { out += A.nameOf(r) + ":\n"; }
        else if (labels.count(r) && r != b) { snprintf(buf, sizeof buf, "loc_%08X:\n", im.va(r)); out += buf; }
        std::string line;
        char pre[40];
        if (o.words) snprintf(pre, sizeof pre, "0x%08X  %08X  ", im.va(r), w); else snprintf(pre, sizeof pre, "0x%08X  ", im.va(r));
        line = pre;
        if (inTable(r)) {
            uint32_t tr; line += ".long " + Hex(w);
            if (im.rvaOfVa(w, tr)) { snprintf(buf, sizeof buf, "   ; case -> loc_%08X", w); line += buf; }
        } else {
            Insn in = Decode(w, im.va(r));
            line += Format(in, fo);
            if (const Thunk* th = nullptr) (void)th;
            auto it = note.find(r);
            if (it != note.end()) { line += "   ; " + it->second; }
            if (in.valid() && in.lk && in.opc == OPC_bx) {}
            if (in.valid() && in.opc == OPC_bcctrx && !in.lk) for (auto& t : A.tables) if (t.jmp == r) { snprintf(buf, sizeof buf, "   ; switch, %zu cases, table %s", t.targets.size(), Hex(im.va(t.table)).c_str()); line += buf; }
        }
        out += line + "\n";
    }
    return out;
}

std::string DisassembleFunction(const Analysis& A, const Fn& f, const DisOpts& o) {
    DisOpts oo = o;
    std::string s = DisassembleRange(A, f.b, f.e, oo);
    return s;
}

}  // namespace ppc
