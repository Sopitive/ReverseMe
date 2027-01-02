// dc/GoAbi.cpp -- what a Go function takes and returns, and the analysis of one (GoAbi.h).
//
// Nothing in the file says it outright, but three things do together:
//   parameters  before it calls runtime.morestack a function stores EVERY register argument in its place in the caller's frame,
//               used or not: register, width and order. A small function without that check has its argument layout as the
//               traceback prints it (FUNCDATA_ArgInfo).
//   results     a call leaves nothing else in a register, so what a caller reads after it is a result; and the compiler does
//               not write a register nobody reads, so what a function sets on its way out and leaves is one too.
#include "dc/RetUse.h"
#include "dc/GoAbi.h"
#include "dc/Lift.h"
#include "capstone/capstone.h"
#include <fstream>
#include <cstring>

namespace dc {

namespace {
int Bit(int kind, int idx) {   // 0..8 the integer registers in ABI order, 9..23 X0..X14, -1 neither
    if (kind == 1) { for (int i = 0; i < 9; ++i) if (kGoInt[i] == idx) return i; return -1; }
    return kind == 2 && idx < 15 ? 9 + idx : -1;
}
int BitOf(const GoLoc& l) { return l.reg < 0 ? -1 : l.reg < 16 ? l.reg : l.reg - 16 + 9; }
int RegOf(int bit) { return bit < 9 ? bit : bit - 9 + 16; }
bool Starts(const std::string& s, const char* p) { return s.compare(0, strlen(p), p) == 0; }

bool NeverReturns(const std::string& n) {
    if (!Starts(n, "runtime.") && !Starts(n, "internal/runtime/maps.fatal")) return false;
    static const std::set<std::string> s = { "gopanic", "goPanicIndex", "throw", "fatal", "fatalthrow", "fatalpanic", "goexit", "goexit1", "Goexit", "block", "panicdivide", "panicshift", "panicoverflow", "panicfloat", "panicmem", "panicmemAddr",
        "panicnil", "panicwrap", "panicdottypeE", "panicdottypeI", "panicnildottype", "panicunsafealignment", "panicunsafeslicelen", "panicunsafeslicelen1", "panicunsafeslicenilptr", "panicunsafeslicenilptr1", "panicunsafestringlen",
        "panicunsafestringnilptr", "panicmakeslicelen", "panicmakeslicecap", "panicSimdImm", "panicrangestate", "abort", "badmorestackg0", "badmorestackgsignal", "panicBounds", "panicExtend", "sigpanic", "dieFromSignal", "mustcall_panic" };
    std::string t = n.substr(n.rfind('.') + 1);
    return s.count(t) || Starts(t, "panicIndex") || Starts(t, "goPanic") || Starts(t, "panicSlice");
}
// assembly the compiler calls with register arguments: integer arguments, integer results
// Started by the runtime, or run by `go` / `defer`: nobody takes what they return.
bool NoResults(const std::string& n) {
    if (n == "main.main" || n == "runtime.main") return true;
    size_t d = n.rfind(".init"); if (d != std::string::npos && d && n[d - 1] != ')' && (d + 5 == n.size() || (n[d + 5] == '.' && n.find_first_not_of("0123456789", d + 6) == std::string::npos))) return true;
    for (const char* w : { ".deferwrap", ".gowrap" }) if ((d = n.rfind(w)) != std::string::npos && n.find_first_not_of("0123456789", d + strlen(w)) == std::string::npos) return true;
    return false;
}
const std::pair<int, int>* AsmRegs(const std::string& n) {
    static const std::map<std::string, std::pair<int, int>> t = { { "runtime.memmove", { 3, 0 } }, { "runtime.memequal", { 3, 1 } }, { "runtime.memequal_varlen", { 2, 1 } }, { "runtime.memclrNoHeapPointers", { 2, 0 } }, { "runtime.memhash", { 3, 1 } },
        { "runtime.memhash32", { 2, 1 } }, { "runtime.memhash64", { 2, 1 } }, { "runtime.strhash", { 2, 1 } }, { "runtime.cmpstring", { 4, 1 } }, { "internal/bytealg.Compare", { 6, 1 } }, { "internal/bytealg.Count", { 4, 1 } }, { "internal/bytealg.CountString", { 3, 1 } },
        { "internal/bytealg.IndexByte", { 4, 1 } }, { "internal/bytealg.IndexByteString", { 3, 1 } }, { "internal/runtime/maps.memHashAES", { 3, 1 } }, { "internal/runtime/maps.memHash32AES", { 2, 1 } }, { "internal/runtime/maps.memHash64AES", { 2, 1 } }, { "internal/runtime/maps.strHashAES", { 2, 1 } }, { "runtime.publicationBarrier", { 0, 0 } }, { "runtime.procyield", { 1, 0 } } };
    auto i = t.find(n); return i == t.end() ? nullptr : &i->second;
}
} // namespace

// ---- the module ------------------------------------------------------------------------------------------------------
std::shared_ptr<GoModule> GoModule::Open(const Image& im) {
    if (im.be) return nullptr;
    bool hit = false;                                             // the table's header, before anything is read twice
    for (auto& s : im.secs) for (size_t i = (s.va + 7) & ~7ull; !hit && i + 8 <= std::min<size_t>(im.img.size(), (size_t)s.va + s.rawsize); i += 8) {
        uint32_t m; memcpy(&m, &im.img[i], 4); hit = (m == 0xFFFFFFF1u || m == 0xFFFFFFF0u || m == 0xFFFFFFFAu) && !im.img[i + 4] && !im.img[i + 5] && im.img[i + 6] == 1 && im.img[i + 7] == 8;
    }
    if (!hit) return nullptr;
    std::shared_ptr<GoModule> g(new GoModule(im));
    { std::ifstream f(im.path, std::ios::binary); g->file.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()); }
    g->info = gopcln::Read(g->file); if (!g->info.found) return nullptr;
    g->old = g->info.magic == 0xFFFFFFFAu;
    size_t checks = 0;                                            // `cmp rsp, [r14+10h]`: the goroutine is in r14 only with this convention
    for (auto& f : g->info.funcs) {
        uint32_t r = im.vaToRva(f.va); if (r == 0xFFFFFFFFu || !im.isExec(r)) continue;
        g->fns.push_back({ r, &f });
        static const uint8_t cmp[] = { 0x49, 0x3B, 0x66, 0x10 }; if (im.valid(r, 4) && !memcmp(im.ptr(r), cmp, 4)) ++checks;
    }
    if (g->fns.size() < 16 || checks * 8 < g->fns.size()) return nullptr;
    std::sort(g->fns.begin(), g->fns.end(), [](const Fn& a, const Fn& b) { return a.begin < b.begin; });
    g->st.resize(g->fns.size());
    g->findFuncData();
    return g;
}

int GoModule::index(uint32_t rva) const {
    auto i = std::upper_bound(fns.begin(), fns.end(), rva, [](uint32_t v, const Fn& f) { return v < f.begin; });
    return i == fns.begin() ? -1 : (int)(i - fns.begin()) - 1;
}
bool GoModule::bounds(uint32_t rva, uint32_t& begin, uint32_t& end) const {
    int i = index(rva); if (i < 0) return false;
    begin = fns[i].begin;
    if (i + 1 < (int)fns.size()) end = fns[i + 1].begin; else { auto s = im.sectionOf(begin); end = s ? s->va + s->vsize : begin; }
    return rva < end;
}
std::string GoModule::name(uint32_t rva) const { int i = index(rva); return i >= 0 && fns[i].begin == rva ? fns[i].f->name : ""; }

std::string GoModule::dataName(uint32_t rva) {
    std::lock_guard<std::recursive_mutex> lk(mu);
    if (!haveData) {
        haveData = true;
        if (types && types->ok) {
            auto flat = [](std::string s) { for (size_t k; (k = s.find("interface {}")) != std::string::npos;) s.replace(k, 12, "any"); for (size_t k; (k = s.find("[]")) != std::string::npos;) s.replace(k, 2, "slice_"); for (char& c : s) if (c == '*') c = 'p'; return s; };
            for (auto& [va, t] : types->all) { std::string s = types->Str(va); if (s.size() > 60) continue; data[im.vaToRva(va)] = "type_" + (t.name.empty() || s.find('.') == std::string::npos ? flat(s) : s); }
            for (auto& t : types->tables) data[im.vaToRva(t.va)] = "itab_" + flat(types->Str(t.type)) + "_as_" + types->Str(t.iface);
        }
    }
    auto i = data.find(rva); return i == data.end() ? "" : i->second;
}

bool GoModule::duff(uint32_t at, int& disp, int& bytes) const {
    int i = index(at); if (i < 0) return false;
    const bool zero = fns[i].f->name == "runtime.duffzero", copy = fns[i].f->name == "runtime.duffcopy"; if (!zero && !copy) return false;
    disp = -1; bytes = 0;
    for (uint32_t p = at; im.valid(p, 5);) {
        const uint8_t* c = im.ptr(p);
        if (c[0] == 0xC3) { if (disp < 0) disp = 0; return bytes > 0; }
        if (zero && c[0] == 0x44 && c[1] == 0x0F && c[2] == 0x11 && (c[3] == 0x3F || c[3] == 0x7F)) { if (disp < 0) disp = c[3] == 0x3F ? 0 : c[4]; bytes += 16; p += c[3] == 0x3F ? 4 : 5; }
        else if (c[0] == 0x48 && (c[1] == 0x8D || c[1] == 0x83)) p += 4;                      // lea rdi, [rdi+40h] / add rsi, 10h
        else if (copy && c[0] == 0x0F && (c[1] == 0x10 || c[1] == 0x11)) { if (c[1] == 0x11) bytes += 16; p += 3; }
        else return false;
    }
    return false;
}

// ---- methods whose full type is in the type tables
namespace {
bool Flatten(const gotypes::Reader& r, uint64_t type, std::vector<std::pair<uint8_t, bool>>& out, int depth = 0) {   // scalar pieces (size, float); false: does not go in registers
    using namespace gotypes; auto i = r.all.find(type); if (i == r.all.end() || depth > 12 || out.size() > 24) return false; const Type& t = i->second;
    switch (t.kind) {
        case Float32: out.push_back({ 4, true }); return true;
        case Float64: out.push_back({ 8, true }); return true;
        case Complex64: case Complex128: out.insert(out.end(), 2, { (uint8_t)(t.size / 2), true }); return true;
        case String: case Interface: out.insert(out.end(), 2, { 8, false }); return true;
        case Slice: out.insert(out.end(), 3, { 8, false }); return true;
        case Array: return !t.len || (t.len == 1 && Flatten(r, t.elem, out, depth + 1));
        case Struct: for (auto& f : t.fields) if (!Flatten(r, f.type, out, depth + 1)) return false; return true;
        default: out.push_back({ (uint8_t)(t.size == 1 || t.size == 2 || t.size == 4 ? t.size : 8), false }); return true;
    }
}
bool Assign(const gotypes::Reader& r, const std::vector<uint64_t>& ts, std::vector<GoLoc>& out) {   // false: some of it is on the stack
    int i = 0, x = 0, off = 0;
    for (uint64_t t : ts) { std::vector<std::pair<uint8_t, bool>> p; if (!Flatten(r, t, p)) return false; for (auto& [z, f] : p) { off = (off + z - 1) / z * z; out.push_back({ f ? 16 + x++ : i++, z, off }); off += z; } off = (off + 7) & ~7; if (i > 9 || x > 15) return false; }
    return true;
}
} // namespace

// ---- the argument layouts the traceback uses
void GoModule::findFuncData() {
    types = std::make_unique<gotypes::Reader>(file, info);
    if (types->ok) for (auto& [va, t] : types->all) if (t.kind != gotypes::Interface) for (auto& m : t.methods) {
        auto f = types->all.find(m.type); if (f == types->all.end() || f->second.kind != gotypes::Func || !m.fn) continue;
        Known k; std::vector<uint64_t> in{ va }; in.insert(in.end(), f->second.in.begin(), f->second.in.end());
        k.params = Assign(*types, in, k.s.params); k.rets = Assign(*types, f->second.out, k.s.rets); known[im.vaToRva(m.fn)] = k;
    }
    if (old) for (auto& [va, src] : gotypes::Sources(file, info)) if (src.file.size() > 2 && src.file.compare(src.file.size() - 2, 2, ".s") == 0) asmFns.insert(va);
    if (old || !types->ok) return;
    std::vector<uint64_t> cand;                                   // moduledata: ..., etypes, [itaboffset, itabsize,] rodata, gofunc
    for (auto& s : types->segs) for (uint64_t va = (s.va + 7) & ~7ull; va + 48 <= s.va + s.size && cand.size() < 64; va += 8)
        if (types->word(va) == types->etypes) for (int k = 1; k <= 5; ++k) { uint64_t w = types->word(va + 8 * k); if (w && im.vaToRva(w) != 0xFFFFFFFFu) cand.push_back(w); }
    // the right one: its layouts are what functions with a stack check store
    size_t best = 0;
    for (uint64_t c : cand) {
        goFunc = c; size_t good = 0, n = 0;
        for (size_t i = 0; i < fns.size() && n < 60; i += std::max<size_t>(1, fns.size() / 400)) {
            GoSig s; paramsOf((int)i, s); if (s.params.empty() || s.params.size() > 10) continue;
            ++n; std::vector<GoLoc> a; if (!argInfo((int)i, a)) continue;
            bool same = a.size() >= s.params.size(); for (auto& p : s.params) if (std::none_of(a.begin(), a.end(), [&](const GoLoc& q) { return q.off == p.off && q.size == p.size; })) same = false;
            good += same;
        }
        if (n >= 5 && good * 10 >= n * 9 && good > best) { best = good; cand[0] = c; }
    }
    goFunc = best ? cand[0] : 0;
}

bool GoModule::argInfo(int i, std::vector<GoLoc>& out) const {
    const uint64_t f = fns[i].f->rec, words = old ? 28 : 24; if (!f || f + 64 > file.size()) return false;   // _func: entry, name, args, ... npcdata
    auto u32 = [&](uint64_t o) { return o + 4 <= file.size() ? (uint32_t)gopcln::detail::Rd(&file[o], 4) : 0; };
    const uint32_t npc = u32(f + (old ? 8 : 4) + words); const uint64_t tail = f + (old ? 40 : info.magic == 0xFFFFFFF1u ? 40 : 36); const int nfd = file[tail + 3]; if (nfd <= 5 || npc > 64) return false;
    uint64_t p = tail + 4 + npc * 4, va = 0;
    if (old) { p = (p + 7 - (info.tableOff & 7)) & ~7ull; if (p + 48 > file.size()) return false; va = gopcln::detail::Rd(&file[p + 40], 8); } else { uint32_t o = u32(p + 20); if (o == 0xFFFFFFFFu || !goFunc) return false; va = goFunc + o; }
    uint32_t r = im.vaToRva(va); if (r == 0xFFFFFFFFu) return false;
    for (int k = 0; k < 200 && im.valid(r + k, 2); ++k) {
        uint8_t c = *im.ptr(r + k); if (c == 0xFF) return true;
        if (c >= 0xF0) { if (c == 0xFC || c == 0xFB) return false; continue; }                  // `...`, offset too large: not the whole list
        uint8_t z = *im.ptr(r + ++k); if (z != 1 && z != 2 && z != 4 && z != 8) return false;
        out.push_back({ -1, z, c });
    }
    return false;
}

// ---- instructions
std::vector<GoModule::Ins> GoModule::decode(uint32_t begin, uint32_t end, int maxN) const {
    std::vector<Ins> v; csh cs; if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return v;
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON); cs_insn* in = cs_malloc(cs);
    const uint8_t* p = im.valid(begin) ? im.ptr(begin) : nullptr; size_t left = p ? std::min<size_t>(end - begin, im.img.size() - begin) : 0; uint64_t va = im.base + begin;
    while (left && (int)v.size() < maxN && cs_disasm_iter(cs, &p, &left, &va, in)) {
        const cs_x86& x = in->detail->x86; Ins I; I.va = in->address; I.size = in->size; I.id = in->id;
        const std::string mn = in->mnemonic; const bool ss = mn.size() > 2 && mn.compare(mn.size() - 2, 2, "ss") == 0;
        auto mark = [&](unsigned r, uint32_t& m, bool w) { int k, i, z; if (!RegIndex(r, k, i, z)) return; int b = Bit(k, i); if (b < 0) return; m |= 1u << b; if (w) I.width[b] = std::max<uint8_t>(I.width[b], (uint8_t)(k == 2 ? ss ? 4 : 8 : z)); };
        cs_regs rr, rw; uint8_t nr = 0, nw = 0; cs_regs_access(cs, in, rr, &nr, rw, &nw);
        const bool zero = x.op_count >= 2 && x.operands[0].type == X86_OP_REG && x.operands[x.op_count - 1].type == X86_OP_REG && x.operands[0].reg == x.operands[x.op_count - 1].reg &&
                          (in->id == X86_INS_XOR || in->id == X86_INS_SUB || in->id == X86_INS_SBB || in->id == X86_INS_XORPS || in->id == X86_INS_PXOR || in->id == X86_INS_XORPD);
        const bool nop = in->id == X86_INS_NOP || (in->id == X86_INS_XCHG && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG && x.operands[0].reg == x.operands[1].reg);
        if (nop) nr = nw = 0;                                     // (`nop [rax+rax]` reads nothing)
        if (!zero) for (int i = 0; i < nr; ++i) mark(rr[i], I.reads, true);
        for (int i = 0; i < nw; ++i) mark(rw[i], I.writes, false);
        if (!nop && x.op_count && x.operands[0].type == X86_OP_REG && (zero || (x.operands[0].access & CS_AC_WRITE))) mark(x.operands[0].reg, I.sets, false);
        if (in->id == X86_INS_CALL) I.kind = 'c'; else if (in->id == X86_INS_RET) I.kind = 'r'; else if (in->id == X86_INS_JMP) I.kind = 'j'; else if (mn[0] == 'j') I.kind = 'b'; else if (in->id == X86_INS_UD2 || in->id == X86_INS_INT3) I.kind = 'x';
        if (strchr("cjb", I.kind) && I.kind && x.op_count == 1 && x.operands[0].type == X86_OP_IMM) I.target = (uint64_t)x.operands[0].imm;
        if (x.op_count == 2 && x.operands[0].type == X86_OP_MEM && x.operands[0].mem.base == X86_REG_RSP && x.operands[0].mem.index == X86_REG_INVALID && x.operands[1].type == X86_OP_REG && x.operands[0].mem.disp >= 8 && mn.compare(0, 3, "mov") == 0) {
            int k, i, z; if (RegIndex(x.operands[1].reg, k, i, z)) if (int b = Bit(k, i); b >= 0) { I.spillReg = RegOf(b); I.spillOff = (int)x.operands[0].mem.disp - 8; I.spillSize = k == 2 ? ss ? 4 : 8 : (uint8_t)z; }
        }
        for (int o = 0; o < x.op_count; ++o) { const cs_x86_op& m = x.operands[o]; if (m.type == X86_OP_MEM && m.mem.base == X86_REG_RSP && m.mem.index == X86_REG_INVALID && m.mem.disp >= 8 && in->id != X86_INS_LEA) I.argEnd = (int)m.mem.disp - 8 + m.size; }
        I.frame = in->id == X86_INS_PUSH || (x.op_count && x.operands[0].type == X86_OP_REG && x.operands[0].reg == X86_REG_RSP && (x.operands[0].access & CS_AC_WRITE));
        if (in->id == X86_INS_PUSH) I.move = 8; else if ((in->id == X86_INS_SUB || in->id == X86_INS_ADD) && I.frame && x.op_count == 2 && x.operands[1].type == X86_OP_IMM) I.move = (int)(in->id == X86_INS_SUB ? x.operands[1].imm : -x.operands[1].imm);
        if (x.op_count == 2 && x.operands[1].type == X86_OP_MEM && x.operands[1].mem.base == X86_REG_RSP && x.operands[1].mem.index == X86_REG_INVALID && in->id != X86_INS_LEA) I.loadOff = (int)x.operands[1].mem.disp;
        I.zeroX15 = zero && x.operands[0].reg == X86_REG_XMM15;
        v.push_back(I);
    }
    cs_free(in, 1); cs_close(&cs); return v;
}

const std::vector<uint32_t>& GoModule::callers(uint32_t target) {
    if (!haveCalls) {
        haveCalls = true;
        for (auto& s : im.secs) if (s.exec()) for (uint32_t r = s.va; im.valid(r, 5) && r + 5 <= s.va + s.vsize; ++r) if (im.img[r] == 0xE8) { uint32_t t = r + 5 + im.u32(r + 1); int i = index(t); if (i >= 0 && fns[i].begin == t) calls.push_back({ t, r }); }
        std::sort(calls.begin(), calls.end());
    }
    sites.clear(); for (auto i = std::lower_bound(calls.begin(), calls.end(), std::make_pair(target, 0u)); i != calls.end() && i->first == target; ++i) sites.push_back(i->second);
    return sites;
}

static const bool trace = getenv("REVERSEME_DC_TRACE_GO") != nullptr;

// ---- parameters
void GoModule::paramsOf(int i, GoSig& s) {
    uint32_t b, e; if (!bounds(fns[i].begin, b, e)) return;
    std::vector<Ins> v = decode(b, e); s.spill = 0;
    for (size_t k = 0; k < v.size(); ++k) {
        if (v[k].kind != 'c' || !v[k].target) continue;
        uint32_t t = im.vaToRva(v[k].target); if (t == 0xFFFFFFFFu || !Starts(name(t), "runtime.morestack")) continue;
        std::map<int, GoLoc> at; for (size_t j = k; j-- > 0;) { if (v[j].spillReg < 0) { if (v[j].id == X86_INS_NOP) continue; break; } at[v[j].spillOff] = { v[j].spillReg, v[j].spillSize, v[j].spillOff }; }
        std::vector<GoLoc> all; argInfo(i, all); s.spill = at.empty() ? 1 << 20 : at.begin()->first;
        for (auto& a : all) if (a.off < s.spill && !at.count(a.off)) at[a.off] = a;             // what travels on the stack comes first
        for (auto& [o, l] : at) s.params.push_back(l);
        return;
    }
    s.spill = 1 << 20;
    // no stack check: the layout gives the pieces, the code says which are floats (read before they are written)
    std::map<uint64_t, size_t> pos; for (size_t k = 0; k < v.size(); ++k) pos[v[k].va] = k;
    std::vector<int> seen(v.size(), -1); std::vector<std::pair<size_t, uint32_t>> work{ { 0, 0 } }; uint32_t in = 0; std::vector<uint8_t> w(24, 0);
    while (!work.empty() && !v.empty()) {
        auto [k, done] = work.back(); work.pop_back();
        for (; k < v.size(); ++k) {
            if (seen[k] >= 0 && ((uint32_t)seen[k] & ~done) == 0) break;
            done = seen[k] < 0 ? done : done & (uint32_t)seen[k]; seen[k] = (int)done;
            uint32_t r = v[k].reads & ~done; if (trace && r & ~in) fprintf(stderr, "[go] %s: argument mask %X read at 0x%llX\n", fns[i].f->name.c_str(), r, (unsigned long long)v[k].va); in |= r; for (int q = 0; q < 24; ++q) if (r >> q & 1) w[q] = std::max(w[q], v[k].width[q]);
            done |= v[k].writes;
            if (v[k].kind == 'c') { if (v[k].target) { int c = index(im.vaToRva(v[k].target)); if (c >= 0 && c != i && !st[c].busy) for (auto& p : params(c)) if (int q = BitOf(p); q >= 0 && !(done >> q & 1)) { in |= 1u << q; w[q] = std::max(w[q], p.size); } } done = 0xFFFFFF; }
            if (v[k].target && (v[k].kind == 'b' || v[k].kind == 'j')) { auto p = pos.find(v[k].target); if (p != pos.end()) work.push_back({ p->second, done }); else if (v[k].kind == 'j') { int c = index(im.vaToRva(v[k].target)); if (c >= 0 && c != i && !st[c].busy) for (auto& q : params(c)) if (int z = BitOf(q); z >= 0 && !(done >> z & 1)) { in |= 1u << z; w[z] = std::max(w[z], q.size); } } }
            if (v[k].kind == 'j' || v[k].kind == 'r' || v[k].kind == 'x') break;
        }
    }
    int ni = 0, nf = 0; for (int q = 0; q < 24; ++q) if (in >> q & 1) (q < 9 ? ni = q + 1 : nf = q - 9 + 1);
    std::vector<GoLoc> all; const bool known = argInfo(i, all);
    if (known) {                                                   // pieces the code does not read are integers, unless the float registers it reads need them
        // integer or float register for each piece, so that the widths the code reads fit best over the whole list
        const int n = (int)all.size(), f = nf, g = ni;
        auto cost = [&](int bit, int size) { return !w[bit] ? 1 : w[bit] == size ? 0 : w[bit] < size ? 4 : 12; };
        if (f + g <= n) {
            std::vector<std::vector<int>> best(n + 1, std::vector<int>(n + 1, 1 << 20)); std::vector<std::vector<char>> flt(n + 1, std::vector<char>(n + 1, 0));   // [piece][floats so far]
            for (int x = 0; x <= n; ++x) best[n][x] = x < f || n - x < g ? 1 << 20 : 0;
            for (int k = n; k-- > 0;) for (int x = 0; x <= k; ++x) {
                const int q = k - x; best[k][x] = best[k + 1][x] + (q < 9 ? cost(q, all[k].size) : 0);
                if (x < f && (all[k].size == 4 || all[k].size == 8)) { const int c = best[k + 1][x + 1] + cost(9 + x, all[k].size); if (c < best[k][x]) { best[k][x] = c; flt[k][x] = 1; } }
            }
            for (int k = 0, x = 0; k < n; ++k) { GoLoc l = all[k]; const int q = k - x; if (flt[k][x]) l.reg = 16 + x++; else if (q < 9) l.reg = q; s.params.push_back(l); }
            return;
        }
        s.params.clear();
    }
    for (int q = 0; q < ni; ++q) s.params.push_back({ q, (uint8_t)(w[q] ? w[q] : 8), 8 * q });
    for (int q = 0; q < nf; ++q) s.params.push_back({ 16 + q, (uint8_t)(w[9 + q] ? w[9 + q] : 8), 8 * (ni + q) });
}

// The traceback's layout stops after ten pieces: what the code loads from its caller's area right after them are more.
void GoModule::stackParams(int i, GoSig& s) const {
    uint32_t b, e; if (!bounds(fns[i].begin, b, e)) return; int sp = 0, next = 0, top = 0; const int limit = std::min(s.spill, s.argBytes);
    for (auto& p : s.params) if (p.reg < 0) next = std::max(next, (p.off + p.size + 7) & ~7);
    std::set<int> read, own; bool body = false;
    for (auto& I : decode(b, e)) { if (!body && I.move > 0) { sp += I.move; continue; } body = body || I.kind == 'c'; if (I.loadOff >= sp + 8 && I.loadOff - sp - 8 < limit) read.insert((I.loadOff - sp - 8) & ~7); if (I.spillReg >= 0 && I.spillOff >= sp) read.erase((I.spillOff - sp) & ~7), own.insert((I.spillOff - sp) & ~7); }   // (where it keeps its own register arguments: not from the caller)
    for (int o : read) if (o >= next && !own.count(o)) top = std::max(top, o + 8);
    for (int o = next; o < top; o += 8) s.params.push_back({ -1, 8, o });
}

const std::vector<GoLoc>& GoModule::params(int i) {
    State& t = st[i];
    if (!t.haveP && !t.busy) {
        t.busy = true; const std::string& n = fns[i].f->name; GoSig& s = t.s;
        const uint64_t f = fns[i].f->rec; const bool assembly = old ? asmFns.count(fns[i].f->va) != 0 : f && f + 48 < file.size() && (file[f + (info.magic == 0xFFFFFFF1u ? 41 : 37)] & 4);
        if (f) s.argBytes = (int)gopcln::detail::Rd(&file[f + (old ? 12 : 8)], 4);
        s.noReturn = NeverReturns(n); bool onStack = false;
        if (Starts(n, "runtime.morestack")) s.kind = GoSig::Morestack; else if (Starts(n, "runtime.gcWriteBarrier")) s.kind = GoSig::WriteBarrier; else if (n == "runtime.duffzero") s.kind = GoSig::DuffZero; else if (n == "runtime.duffcopy") s.kind = GoSig::DuffCopy;
        else if (auto* a = AsmRegs(n); a && !(stackArea(i, onStack), onStack)) { for (int k = 0; k < a->first; ++k) s.params.push_back({ k, 8, 8 * k }); for (int k = 0; k < a->second; ++k) s.rets.push_back({ k, 8, 0 }); t.haveR = true; }
        else if (assembly || onStack || stackWrapper(i)) { s.kind = GoSig::StackAbi; t.haveR = true; s.argBytes = std::max(s.argBytes, stackArea(i, onStack)); }
        else {
            auto k = known.find(fns[i].begin); if (k != known.end() && k->second.rets) { s.rets = k->second.s.rets; t.haveR = true; }
            paramsOf(i, s); if (k != known.end() && k->second.params && s.params.size() < k->second.s.params.size()) s.params = k->second.s.params; else if (!(k != known.end() && k->second.params)) stackParams(i, s);
        }
        if (s.kind != GoSig::Normal || s.noReturn || NoResults(n)) t.haveR = true;
        t.busy = false; t.haveP = true;
    }
    return t.s.params;
}

// How much of its caller's outgoing area a routine without a frame uses; first: before it reads any argument register (the stack convention).
int GoModule::stackArea(int i, bool& first) const {
    uint32_t b, e; int end = 0; first = false; if (!bounds(fns[i].begin, b, e)) return 0; bool regs = false; uint32_t done = 0;
    for (auto& I : decode(b, e, 400)) { if (I.frame) break; if (!end && I.argEnd && !regs) first = true; if (I.reads & ~done) regs = true; done |= I.writes; end = std::max(end, I.argEnd); }
    return end;
}

// The compiler's bridge from the stack convention: it makes X15 zero and loads the goroutine before the first call, which code of the
// register convention only does after calling assembly.
bool GoModule::stackWrapper(int i) const {
    uint32_t b, e; if (!bounds(fns[i].begin, b, e)) return false;
    for (auto& I : decode(b, e, 64)) { if (I.kind == 'c' || I.kind == 'r' || I.kind == 'x') return false; if (I.zeroX15) return true; }
    return false;
}

// ---- results
// The registers that hold something at every return, whichever way was taken: a call leaves nothing but its own results. No result can be outside.
uint32_t GoModule::defined(int i, int depth) {
    State& t = st[i]; if (t.def || depth <= 0) return t.def ? t.def & 0xFFFFFF : 0xFFFFFF;
    const std::vector<GoLoc> ps = params(i); if (t.s.kind == GoSig::StackAbi) return t.def = 1u << 31, 0; if (t.s.kind != GoSig::Normal || t.s.noReturn) return 0xFFFFFF;
    if (AsmRegs(fns[i].f->name) && t.haveR) { uint32_t m = 0; for (auto& x : t.s.rets) m |= 1u << BitOf(x); t.def = m | 1u << 31; return m; }
    uint32_t b, e; if (!bounds(fns[i].begin, b, e)) return 0xFFFFFF;
    t.def = 0xFFFFFFFF;                                           // (recursion: no limit from here)
    std::vector<Ins> v = decode(b, e); const size_t n = v.size(); std::unordered_map<uint64_t, size_t> pos; for (size_t k = 0; k < n; ++k) pos[v[k].va] = k;
    uint32_t in0 = 0, out = 0xFFFFFF; for (auto& p : ps) if (int q = BitOf(p); q >= 0) in0 |= 1u << q;
    std::vector<uint32_t> at(n, 0xFFFFFFFF); std::vector<size_t> work{ 0 }; if (n) at[0] = in0;
    auto flow = [&](size_t k, uint32_t m) { if (k < n) { uint32_t x = at[k] == 0xFFFFFFFF ? m : at[k] & m; if (x != at[k]) { at[k] = x; work.push_back(k); } } };
    while (!work.empty() && n) {
        size_t k = work.back(); work.pop_back(); uint32_t m = at[k]; const Ins& I = v[k];
        if (I.kind == 'r') { out &= m; continue; } if (I.kind == 'x') continue;
        if (I.kind == 'c') {
            int c = I.target ? index(im.vaToRva(I.target)) : -1; if (c >= 0) { params(c); const GoSig& g = st[c].s; if (g.noReturn || g.kind == GoSig::Morestack) continue; if (g.kind == GoSig::Normal || g.kind == GoSig::StackAbi) m = defined(c, depth - 1); } else m = 0xFFFFFF;
        } else m |= I.writes;
        if (I.target && I.kind != 'c') { auto p = pos.find(I.target); if (p != pos.end()) flow(p->second, m); else if (I.kind == 'j') { int c = index(im.vaToRva(I.target)); if (c >= 0 && c != i) out &= defined(c, depth - 1); } }
        if (I.kind != 'j') flow(k + 1, m);
    }
    t.def = out | 1u << 31; return out;
}

const std::vector<GoLoc>& GoModule::rets(int i, int depth) { params(i); if (!st[i].haveR && depth > 0 && !st[i].busy) resultsOf(i, st[i].s, depth); return st[i].s.rets; }

void GoModule::resultsOf(int i, GoSig& s, int depth) {
    const uint32_t may = defined(i, 24); st[i].busy = true; uint32_t got = 0; std::vector<uint8_t> w(24, 0); std::map<int, bool> flt;
    uint64_t at = 0;
    auto take = [&](int bit, uint8_t width) { if (!(may >> bit & 1)) return; if (trace && !(got >> bit & 1)) fprintf(stderr, "[go] %s: result %d read at 0x%llX\n", fns[i].f->name.c_str(), bit, (unsigned long long)at); got |= 1u << bit; w[bit] = std::max(w[bit], width); };
    std::vector<uint32_t> from = callers(fns[i].begin); if (from.size() > 48) { std::vector<uint32_t> f; for (size_t k = 0; k < 48; ++k) f.push_back(from[k * from.size() / 48]); from.swap(f); }
    for (uint32_t site : from) {
        uint32_t b, e; if (!bounds(site, b, e)) continue;
        std::vector<std::pair<uint32_t, uint32_t>> work{ { site + 5, 0xFFFFFF } }; std::set<uint32_t> seen; int budget = 120;
        while (!work.empty() && budget > 0) {
            auto [pc, open] = work.back(); work.pop_back(); if (pc < b || pc >= e || !seen.insert(pc).second) continue;
            for (auto& I : decode(pc, e, 32)) {
                if (--budget < 0) break;
                at = I.va;
                for (int q = 0; q < 24; ++q) if (I.reads & open & (1u << q)) take(q, I.width[q]);
                open &= ~I.writes; if (!open) break;
                if (I.kind == 'c') { if (I.target) { int c = index(im.vaToRva(I.target)); if (c >= 0) for (auto& p : params(c)) if (int q = BitOf(p); q >= 0 && (open >> q & 1)) take(q, p.size); } break; }
                if (I.kind == 'r') { int c = index(site); if (c != i) for (auto& r : rets(c, depth - 1)) if (int q = BitOf(r); q >= 0 && (open >> q & 1)) take(q, r.size); break; }
                if (I.kind == 'x') break;
                if (I.target) work.push_back({ im.vaToRva(I.target), open });
                if (I.kind == 'j') break;
            }
        }
    }
    uint32_t b, e; std::vector<int> last; bool any = got != 0;
    if (bounds(fns[i].begin, b, e)) {
        // a register written on the straight way to a return and not read: written to be returned
        std::vector<Ins> v = decode(b, e); const size_t n = v.size(); std::unordered_map<uint64_t, size_t> pos; for (size_t k = 0; k < n; ++k) pos[v[k].va] = k;
        std::vector<uint32_t> rd(n + 1, 0), ends(n + 1, 0), use(n, 0);          // before instruction k: read later, reaches a return as it is
        for (size_t k = 0; k < n; ++k) if (v[k].target && (v[k].kind == 'c' || (v[k].kind == 'j' && !pos.count(v[k].target)))) { int c = index(im.vaToRva(v[k].target)); if (c >= 0) for (auto& p : params(c)) if (int q = BitOf(p); q >= 0) use[k] |= 1u << q; } else if (v[k].kind == 'c') use[k] = 0x1FF;
        auto after = [&](size_t k, uint32_t& r, uint32_t& t) { r = t = 0; const Ins& I = v[k]; if (I.kind != 'j' && I.kind != 'r' && I.kind != 'x') { r = rd[k + 1]; t = ends[k + 1]; } if (I.target && I.kind != 'c') { auto p = pos.find(I.target); if (p != pos.end()) { r |= rd[p->second]; t |= ends[p->second]; } } };
        for (bool ch = true; ch;) {
            ch = false;
            for (size_t k = n; k-- > 0;) {
                uint32_t r, t; after(k, r, t); const Ins& I = v[k];
                if (I.kind == 'r') t = 0xFFFFFF; else if (I.kind == 'c') { r = use[k]; t = 0; } else { r = I.reads | use[k] | (r & ~I.writes); t = I.kind == 'b' ? 0 : t & ~I.writes; }   // (straight to the return: before a branch the register allocator leaves dead moves)
                if (r != rd[k] || t != ends[k]) { rd[k] = r; ends[k] = t; ch = true; }
            }
        }
        bool reload = false;                                      // after morestack every argument is put back, read or not
        for (size_t k = 0; k < n; ++k) {
            uint32_t r, t; after(k, r, t);
            if (v[k].kind == 'c' && v[k].target && Starts(name(im.vaToRva(v[k].target)), "runtime.morestack")) { reload = true; continue; }
            if (reload) { if (v[k].kind) reload = false; continue; }
            if (v[k].kind == 'c') { if (t && v[k].target) last.push_back(index(im.vaToRva(v[k].target))); continue; }
            for (int q = 0; q < 24; ++q) if ((v[k].sets & t & ~r & may) >> q & 1) { if (trace && !(got >> q & 1)) fprintf(stderr, "[go] %s: result %d set at 0x%llX\n", fns[i].f->name.c_str(), q, (unsigned long long)v[k].va); got |= 1u << q; any = true; if (q >= 9 && !w[q]) w[q] = v[k].width[q]; }
        }
    }
    if (!any && from.empty()) for (int c : last) if (c >= 0 && c != i) for (auto& r : rets(c, depth - 1)) if (int q = BitOf(r); q >= 0) take(q, r.size);   // nobody says: a wrapper hands on what it got
    int ni = 0, nf = 0; for (int q = 0; q < 24; ++q) if (got >> q & 1) (q < 9 ? ni = q + 1 : nf = q - 9 + 1);
    s.rets.clear(); for (int q = 0; q < ni; ++q) s.rets.push_back({ q, (uint8_t)(w[q] ? w[q] : 8), 0 }); for (int q = 0; q < nf; ++q) s.rets.push_back({ 16 + q, (uint8_t)(w[9 + q] == 4 ? 4 : 8), 0 });
    st[i].busy = false; if (depth >= 4) st[i].haveR = true;
}

const GoSig& GoModule::sig(uint32_t rva) {
    static const GoSig none; std::lock_guard<std::recursive_mutex> lk(mu);
    int i = index(rva); if (i < 0) return none;
    params(i); if (fns[i].begin != rva && st[i].s.kind == GoSig::Normal) return none;
    rets(i, 4); return st[i].s;
}

Summary GoSummary(const GoSig& g) {
    Summary s; s.known = true; s.noReturn = g.noReturn;
    for (size_t i = 0; i < g.params.size(); ++i) { ParamInfo p; p.slot = (int)i; p.isFloat = g.params[i].reg >= 16; p.size = g.params[i].size; p.ty = p.isFloat ? Ty::Float : Ty::Int; s.params.push_back(p); }
    if (!g.rets.empty()) { s.retSize = g.rets[0].size; s.retFloat = g.rets[0].reg >= 16; }
    return s;
}

// variables something really needs: a call's candidate arguments do not count
std::vector<char> RealUses(const Function& fn) {
    std::vector<char> live(fn.vars.size(), 0); std::vector<int> work; std::vector<const Stmt*> def(fn.vars.size(), nullptr);
    auto use = [&](const EP& e) { if (e) ForEachVar(e, [&](int v) { if (!live[v]) { live[v] = 1; work.push_back(v); } }); };
    auto& f = const_cast<Function&>(fn);
    for (auto& B : f.b) { if (B.dead) continue;
        for (auto& s : B.st) { for (int d : StmtDefs(s)) def[d] = &s;
            if (s.k == SK::Call && s.call) use(s.call->target); else if (s.k == SK::Store || s.k == SK::Call || s.k == SK::Asm || (s.k == SK::Assign && HasSideEffects(s.val))) ForEachExpr(s, [&](EP& e) { use(e); }); }
        ForEachExpr(B.t, [&](EP& e) { use(e); }); }
    while (!work.empty()) { int v = work.back(); work.pop_back(); const Stmt* s = def[v]; if (!s) continue; if (s->k == SK::Phi) { for (int p : s->phi) use(VarE(p, 8)); } else if (s->k == SK::Assign) use(s->val); }
    return live;
}

// the variable that stands for a register or stack slot before SSA
int Placeholder(Function& fn, LocKind k, int64_t idx, uint8_t size) {
    Loc l; l.kind = k; l.idx = idx; l.size = size; int li = fn.locOf(l);
    for (size_t v = 0; v < fn.vars.size(); ++v) if (fn.vars[v].loc == li && fn.vars[v].version == -1) return (int)v;
    return fn.newVar(li, -1, size);
}

// ---- one function ----------------------------------------------------------------------------------------------------
namespace {

EP Piece(const EP& e, uint8_t size) { return e->size > size ? Mk(Op::Low, size, { e }) : e; }

// The runtime's own work a reader does not want: growing the stack at the entry, and telling the garbage collector about a pointer
// before it is stored (the store itself follows on both paths).
void DropRuntimeChecks(Function& fn, GoModule& go) {
    bool barrier = false;
    for (size_t b = 0; b < fn.b.size(); ++b) {
        if (fn.b[b].dead) continue;
        bool drop = false;
        for (auto& s : fn.b[b].st) if (s.k == SK::Call && s.call && s.call->targetRva) { auto k = go.sig(s.call->targetRva).kind; if (k == GoSig::Morestack || k == GoSig::WriteBarrier) { drop = true; barrier |= k == GoSig::WriteBarrier; } }
        if (!drop || (int)b == fn.entry) continue;
        bool all = !fn.b[b].pred.empty();
        for (int p : fn.b[b].pred) if (fn.b[p].dead || fn.b[p].t.k != TK::Br || fn.b[p].succ.size() != 2 || fn.b[p].succ[0] == fn.b[p].succ[1]) all = false;
        if (!all) continue;
        for (int p : fn.b[b].pred) { auto& P = fn.b[p]; int keep = P.succ[0] == (int)b ? P.succ[1] : P.succ[0]; P.succ = { keep }; P.t.k = TK::Jmp; P.t.cond = nullptr; }
        fn.b[b].pred.clear();
    }
    PruneUnreachable(fn);
    if (barrier) fn.notes.push_back("Go: the garbage collector's write barriers are left out");
}

// `mov byte ptr [rsp+10h], 5Bh` into a place nobody filled: the other bytes are nothing, not a value to keep.
void FillUnset(Function& fn) {
    auto rw = [&](const EP& e) -> EP {
        if (e->op != Op::And || e->a.size() != 2 || e->a[1]->op != Op::Const || e->a[0]->op != Op::Var) return nullptr;
        const VarInfo& v = fn.vars[(int)e->a[0]->k]; return v.version == 0 && fn.locs[v.loc].kind == LocKind::Stack && fn.locs[v.loc].idx < 0 ? Cst(0, e->size) : nullptr;
    };
    for (auto& B : fn.b) if (!B.dead) for (auto& s : B.st) ForEachExpr(s, [&](EP& e) { e = Subst(e, rw); });
}

void ResolveGoCalls(Function& fn, GoModule& go) {
    // what a call to an unknown function (an interface method, a closure) takes: a register set for nothing but this call
    std::vector<const Stmt*> def(fn.vars.size(), nullptr); std::vector<int> other(fn.vars.size(), 0);
    for (auto& B : fn.b) if (!B.dead) { for (auto& s : B.st) { for (int d : StmtDefs(s)) def[d] = &s; if (s.k == SK::Phi) continue; if (s.k == SK::Call && s.call) { ForEachVar(s.call->target, [&](int v) { ++other[v]; }); continue; } ForEachExpr(s, [&](EP& e) { ForEachVar(e, [&](int v) { ++other[v]; }); }); } ForEachExpr(B.t, [&](EP& e) { ForEachVar(e, [&](int v) { ++other[v]; }); }); }
    auto staged = [&](EP e) { while (e && e->op == Op::Low) e = e->a[0]; if (!e) return false; if (e->op != Op::Var) return e->op == Op::StackAddr; const Stmt* s = def[(int)e->k]; return s && s->k == SK::Assign && s->dst == (int)e->k && !other[(int)e->k]; };
    auto unset = [&](EP e) { while (e && (e->op == Op::Low || e->op == Op::ZExt)) e = e->a[0]; return e && e->op == Op::Var && fn.vars[(int)e->k].version == 0 && fn.locs[fn.vars[(int)e->k].loc].kind == LocKind::Stack && fn.locs[fn.vars[(int)e->k].loc].idx < 0; };   // a place in the frame nobody filled
    for (auto& B : fn.b) { if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k != SK::Call || !s.call) continue;
            auto ci = s.call; std::vector<EP> args; const GoSig* g = ci->targetRva ? &go.sig(ci->targetRva) : nullptr;
            auto cand = [&](const GoLoc& l) { return l.reg >= 16 ? Piece(ci->candArgs[9 + l.reg - 16], l.size) : l.reg >= 0 ? Piece(ci->candArgs[l.reg], l.size) : l.off / 8 < (int)ci->candArgs.size() - 24 ? Piece(ci->candArgs[24 + l.off / 8], l.size) : UndefE(l.size); };
            if (g && g->kind == GoSig::Normal) for (auto& p : g->params) args.push_back(cand(p));
            else if (!g) { int ni = 0, nf = 0; for (int i = 0; i < 9; ++i) if (staged(ci->candArgs[i])) ni = i + 1; for (int i = 0; i < 15; ++i) if (staged(ci->candArgs[9 + i])) nf = i + 1; if (!ni) ni = 1; for (int i = 0; i < ni; ++i) args.push_back(ci->candArgs[i]); for (int i = 0; i < nf; ++i) args.push_back(Piece(ci->candArgs[9 + i], 8)); }
            else for (int i = 0; i < (g->argBytes + 7) / 8 && 24 + i < (int)ci->candArgs.size(); ++i) { EP a = ci->candArgs[24 + i]; if (unset(a)) break; args.push_back(Subst(a, [&](const EP& e) -> EP { return unset(e) ? Cst(0, e->size) : nullptr; })); }   // assembly: its results' places are not set
            ci->args = args; ci->arityGuessed = !g;
        } }
    auto resolved = [&](Stmt& s) { std::vector<EP> ops{ s.call->target }; for (auto& a : s.call->args) ops.push_back(a); return ops; };
    for (auto& B : fn.b) if (!B.dead) for (auto& s : B.st) if (s.k == SK::Call && s.call) { EP call = Mk(Op::Call, 8, resolved(s), s.call->targetRva); auto m = std::const_pointer_cast<Expr>(call); m->ip = s.ip; m->guessed = s.call->arityGuessed; s.val = call; s.uses.clear(); }
    std::vector<std::shared_ptr<CallInfo>> hold; std::vector<Stmt*> all;
    for (auto& B : fn.b) if (!B.dead) for (auto& s : B.st) if (s.k == SK::Call && s.call) { hold.push_back(s.call); all.push_back(&s); s.call = nullptr; }
    const std::vector<char> live = RealUses(fn); for (size_t i = 0; i < all.size(); ++i) all[i]->call = hold[i];
    // results: defs[0..8] the integer registers, [9..23] the floats
    for (auto& B : fn.b) { if (B.dead) continue;
        for (size_t i = 0; i < B.st.size(); ++i) {
            if (B.st[i].k != SK::Call || !B.st[i].call) continue;
            Stmt& s = B.st[i]; auto ci = s.call; const GoSig* g = ci->targetRva ? &go.sig(ci->targetRva) : nullptr; std::vector<GoLoc> rets;
            if (g) rets = g->rets; else { int ni = 0, nf = 0; for (int q = 0; q < 24; ++q) if (live[s.defs[q]]) (q < 9 ? ni = q + 1 : nf = q - 8); for (int q = 0; q < ni; ++q) rets.push_back({ q, 8, 0 }); for (int q = 0; q < nf; ++q) rets.push_back({ 16 + q, 8, 0 }); }
            std::vector<Stmt> more; std::set<int> gone; const std::vector<int> defs = s.defs; int first = -1;
            for (size_t r = 0; r < rets.size(); ++r) {
                int d = defs[rets[r].reg < 16 ? rets[r].reg : 9 + rets[r].reg - 16]; if (!live[d]) continue; gone.insert(d);
                if (r == 0) { first = d; continue; }
                Stmt a; a.k = SK::Assign; a.dst = d; a.ip = s.ip; const uint8_t z = fn.vars[d].size; EP v = IntrinE("!__result", rets[r].reg >= 16 ? rets[r].size : 8, { Cst(r + 1, 4) }, rets[r].reg >= 16 ? Ty::Float : Ty::Unk); a.val = v->size < z ? Mk(Op::ZExt, z, { v }) : v; more.push_back(a);
            }
            const bool rf = !rets.empty() && rets[0].reg >= 16; const uint8_t rz = rets.empty() ? 8 : rf ? rets[0].size : 8;
            EP call = Mk(Op::Call, rz, resolved(s), ci->targetRva); { auto m = std::const_pointer_cast<Expr>(call); m->ip = s.ip; m->ty = rf ? Ty::Float : Ty::Unk; m->guessed = ci->arityGuessed; }
            s.val = call; s.dst = first; ci->retSize = rets.empty() ? 0 : rz; ci->retFloat = rf; s.call = nullptr; s.uses.clear();
            s.defs.erase(std::remove_if(s.defs.begin(), s.defs.end(), [&](int d) { return gone.count(d) != 0; }), s.defs.end());
            const size_t n = more.size(); B.st.insert(B.st.begin() + i + 1, more.begin(), more.end()); i += n;
        } }
}

void NameEntryRegisters(Function& fn) {
    std::set<int> params; for (auto& p : fn.params) if (p.var >= 0) params.insert(p.var);
    auto rw = [&](const EP& e) -> EP {
        if (e->op != Op::Var) return nullptr; const VarInfo& vi = fn.vars[(int)e->k]; if (vi.version != 0 || params.count((int)e->k)) return nullptr;
        const Loc& l = fn.locs[vi.loc]; if (l.kind != LocKind::Reg && l.kind != LocKind::Xmm && l.kind != LocKind::Flags) return nullptr;
        if (l.kind == LocKind::Xmm && l.idx == 15) return Cst(0, e->size);
        if (l.kind == LocKind::Reg && l.idx == R14) return IntrinE("__goroutine", e->size, {}, Ty::Ptr);
        if (l.kind == LocKind::Reg && l.idx == RDX) return IntrinE("__closure", e->size, {}, Ty::Ptr);
        return UndefE(e->size);
    };
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) ForEachExpr(s, [&](EP& e) { e = Subst(e, rw); }); ForEachExpr(B.t, [&](EP& e) { e = Subst(e, rw); }); }
}

} // namespace

// A string constant is a pointer into one long text without terminators, and a length next to it.
void NameSizedStrings(Function& fn, const Image& im) {
    const bool rust = HasRust(im);
    auto text = [&](const EP& p, const EP& n) -> EP {
        if (!p || !n || p->op != Op::Global || n->op != Op::Const || !n->k || n->k > 4096 || !im.isReadOnlyData((uint32_t)p->k) || !im.valid((uint32_t)p->k, (uint32_t)n->k)) return nullptr;
        const uint8_t* c = im.ptr((uint32_t)p->k); std::string s = "\"";
        for (uint64_t i = 0; i < n->k; ++i) if (c[i] >= 0x80) {   // valid UTF-8 or no text at all
            const int more = c[i] >= 0xF5 || c[i] < 0xC2 ? 0 : c[i] >= 0xF0 ? 3 : c[i] >= 0xE0 ? 2 : 1; if (!more || i + more >= n->k) return nullptr;
            for (int q = 0; q < more; ++q) if ((c[++i] & 0xC0) != 0x80) return nullptr;
        }
        for (uint64_t i = 0; i < n->k; ++i) { uint8_t x = c[i]; if (x == '\n') s += "\\n"; else if (x == '\t') s += "\\t"; else if (x == '\r') s += "\\r"; else if (x == '"' || x == '\\') { s += '\\'; s += (char)x; } else if (x < 0x20 || x == 0x7F) return nullptr; else s += (char)x; }
        return IntrinE(s + "\"", 8, {}, Ty::Ptr);
    };
    auto list = [&](const EP& e) -> EP {
        if ((e->op != Op::Call && !(e->op == Op::Intrin && e->name == "__results")) || e->a.size() < 2) return nullptr;
        std::vector<EP> a = e->a; bool hit = false; for (size_t i = e->op == Op::Call ? 1 : 0; i + 1 < a.size(); ++i) {
            EP n = a[i + 1]; // a message without arguments is (text, length * 2 + 1) where the other calls of the function pass a list of arguments
            if (rust && e->op == Op::Call && i <= 3 && n->op == Op::Const && (n->k & 1) && e->k && ArgPtrEvidence(im, (uint32_t)e->k, (int)i)) n = Cst(n->k >> 1, n->size);
            if (EP t = text(a[i], n)) { a[i] = t; hit = true; }
        }
        if (!hit) return nullptr; auto c = std::make_shared<Expr>(*e); c->a = a; return c;
    };
    auto split = [](const EP& a, EP& base) -> int64_t { if (a->op == Op::Add && a->a[1]->op == Op::Const) { base = a->a[0]; return (int64_t)a->a[1]->k; } if (a->op == Op::StackAddr) { base = StackAddrE(0); return (int64_t)a->k; } base = a; return 0; };
    for (auto& B : fn.b) { if (B.dead) continue;
        for (auto& s : B.st) ForEachExpr(s, [&](EP& e) { e = Subst(e, list); }); ForEachExpr(B.t, [&](EP& e) { e = Subst(e, list); });
        for (size_t i = 0; i < B.st.size(); ++i) for (size_t j = i > 3 ? i - 3 : 0; j < std::min(B.st.size(), i + 4); ++j) {
            Stmt &p = B.st[i], &n = B.st[j]; if (i == j || p.k != SK::Store || n.k != SK::Store || p.size != 8 || n.size != 8) continue;
            EP pb, nb; if (split(n.addr, nb) != split(p.addr, pb) + 8 || !ExprEq(pb, nb)) continue; if (EP t = text(p.val, n.val)) p.val = t;
        } }
}

bool AnalyzeGo(Decompiler& d, const Image& im, GoModule& go, uint32_t rva, Function& fn, std::string& err, const std::function<void(const char*)>& stage) {
    LiftEnv env; env.im = &im; env.go = &go; SetSimplifyImage(&im);
    env.noReturn = [&](uint32_t t) { return go.sig(t).noReturn; };
    if (!Lift(env, rva, fn, err)) return false;
    GoSig sig = go.sig(fn.rva); DropRuntimeChecks(fn, go);
    for (auto& B : fn.b) if (!B.dead && B.t.k == TK::Ret) {
        std::vector<EP> r; for (auto& l : sig.rets) r.push_back(l.reg >= 16 ? VarE(Placeholder(fn, LocKind::Xmm, l.reg - 16, 16), 16) : VarE(Placeholder(fn, LocKind::Reg, kGoInt[l.reg], 8), 8));
        B.t.retVal = B.t.retXmm = nullptr; if (r.empty()) continue;
        if (r.size() == 1) (sig.rets[0].reg >= 16 ? B.t.retXmm : B.t.retVal) = Piece(r[0], sig.rets[0].size);
        else { for (size_t k = 0; k < r.size(); ++k) if (sig.rets[k].reg >= 16) r[k] = Piece(r[k], sig.rets[k].size); B.t.retVal = IntrinE("__results", 8, r); }
    }
    fn.noSaves = true; ThreadFlagBranches(fn); ConvertStackSlots(fn); BuildSSA(fn); stage("ssa");
    FillUnset(fn); ResolveGoCalls(fn, go); stage("calls"); Optimize(fn); stage("opt1");
    UseInfo U = ComputeUses(fn); std::map<std::pair<int, int64_t>, int> in; for (size_t v = 0; v < fn.vars.size(); ++v) if (fn.vars[v].version == 0 && U.uses[v]) { const Loc& l = fn.locs[fn.vars[v].loc]; in[{ (int)l.kind, l.idx }] = (int)v; }
    if (sig.kind == GoSig::StackAbi) { int top = -1; for (int k = 0; k < (sig.argBytes + 7) / 8; ++k) if (in.count({ (int)LocKind::Stack, 8 + 8 * k })) top = k; for (int k = 0; k <= top; ++k) sig.params.push_back({ -1, 8, 8 * k }); }   // what it reads of its caller's area
    Summary S = GoSummary(sig);
    for (size_t i = 0; i < S.params.size(); ++i) { const GoLoc& l = sig.params[i]; auto k = l.reg < 0 ? std::make_pair((int)LocKind::Stack, (int64_t)8 + l.off) : l.reg >= 16 ? std::make_pair((int)LocKind::Xmm, (int64_t)l.reg - 16) : std::make_pair((int)LocKind::Reg, (int64_t)kGoInt[l.reg]); auto f = in.find(k); S.params[i].var = f == in.end() ? -1 : f->second; S.params[i].unread = f == in.end(); }
    fn.params = S.params; fn.noReturn = sig.noReturn; fn.retSize = sig.rets.empty() ? 0 : sig.rets.size() > 1 ? 8 : sig.rets[0].size; fn.retFloat = sig.rets.size() == 1 && sig.rets[0].reg >= 16;
    stage("signature"); NameEntryRegisters(fn); UndefCallClobbers(fn); Optimize(fn); NarrowVars(fn); Optimize(fn); if (NarrowExtVars(fn)) Optimize(fn);
    NameSizedStrings(fn, im); if (sig.rets.size() > 1) fn.notes.push_back("Go: returns " + std::to_string(sig.rets.size()) + " registers; __results(...) lists them, __result(n) is the n-th one of the call before it");
    stage("final"); InferPointerParams(fn, [&](uint32_t t) { return d.summary(t, 1); });
    return true;
}

} // namespace dc
