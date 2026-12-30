#include "PpcCliCommon.h"
#include "../Names.h"
#include <algorithm>
#include <set>

namespace ppc {
namespace cli {

namespace {

std::string Lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }

std::string HowStr(uint32_t how) {
    std::string s;
    auto add = [&](const char* x) { if (!s.empty()) s += ','; s += x; };
    if (how & DF_PDATA) add("pdata");
    if (how & DF_THUNK) add("thunk");
    if (how & DF_FUNCLET) add("funclet");
    if (how & DF_ALT) add("alt-entry");
    if (how & DF_CALL) add("bl-target");
    if (how & DF_TAIL) add("tail-target");
    if (how & DF_PTR) add("data-pointer");
    if (how & DF_ENTRY) add("entry");
    if (how & DF_GAP) add("gap-sweep");
    if (how & DF_MAP) add("named");
    return s;
}

// A->fns is the byte-structural discovery (.pdata/branch-scan/gap-sweep), cached and shared,
// so it knows nothing of the names store. Union in any imported-map function symbol that has
// no .pdata entry and fell in none of the discovered spans (x64's `funcs` does the same thing
// via rmnames srcInfo; see NativeBridge.h RunFuncs). Sized from the map's own record, never
// from guessing: a function whose size wasn't recorded there is skipped rather than shown wrong.
std::vector<Fn> WithMapOnly(const Ctx& c) {
    std::vector<Fn> out = c.A->fns;
    std::set<uint32_t> have; for (auto& f : out) have.insert(f.b);
    const auto& P = rmnames::For(c.mod, c.path, c.base());
    for (auto& kv : P.srcInfo) {
        if (have.count(kv.first) || !kv.second.size) continue;
        if (c.A->ownerAt(kv.first)) continue;   // falls inside a function already found
        Fn f; f.b = kv.first; f.e = kv.first + kv.second.size; f.how = DF_MAP; out.push_back(f);
    }
    std::sort(out.begin(), out.end(), [](const Fn& a, const Fn& b) { return a.b < b.b; });
    return out;
}

}  // namespace

int RunFuncs(Ctx& c, const Args& a) {
    std::string pat;
    for (size_t i = 1; i < a.pos.size(); i++) { if (!pat.empty()) pat += " "; pat += a.pos[i]; }
    pat = Lower(pat);
    long cap = a.has("--all") ? 0 : a.num("--max", 500);
    bool json = a.has("--json");
    std::string srcf = a.str("--src");
    long matched = 0, shown = 0;
    bool first = true;
    std::vector<Fn> fns = WithMapOnly(c);
    if (json) printf("{\"module\":\"%s\",\"functions\":[", JsonEscape(c.mod).c_str());
    else printf("// funcs %s%s: %zu function(s) (.pdata + discovered + named; Xbox 360 PowerPC), names from the annotation store / imported map\n",
                c.mod.c_str(), pat.empty() ? "" : (" ~ \"" + pat + "\"").c_str(), fns.size());
    for (auto& f : fns) {
        std::string nm = c.name(f.b);
        if (!pat.empty() && Lower(nm).find(pat) == std::string::npos) continue;
        std::string how = HowStr(f.how);
        if (!srcf.empty() && how.find(srcf) == std::string::npos) continue;
        if (a.has("--leaf") && (f.how & DF_PDATA)) continue;
        matched++;
        if (cap && shown >= cap) continue;
        shown++;
        if (json) {
            printf("%s{\"rva\":\"0x%X\",\"va\":\"%s\",\"size\":%u,\"name\":\"%s\",\"how\":\"%s\"}", first ? "" : ",", f.b, HexStr(c.va(f.b)).c_str(),
                   f.e - f.b, JsonEscape(nm).c_str(), how.c_str());
            first = false;
        } else printf("  %s  %-48s %s  %u b  [%s]\n", HexStr(c.va(f.b)).c_str(), nm.c_str(), c.modOff(f.b).c_str(), f.e - f.b, how.c_str());
    }
    if (json) { printf("],\"matched\":%ld,\"shown\":%ld}\n", matched, shown); return 0; }
    if (shown < matched) printf("// ... %ld more (capped at %ld; --max N or --all)\n", matched - shown, cap);
    else printf("// %ld match(es)\n", matched);
    return 0;
}

static const Fn* FnArg(Ctx& c, const Args& a, size_t idx, uint32_t* rvaOut = nullptr) {
    if (a.pos.size() <= idx) { std::cerr << "[ERROR] give a function (address or name)\n"; return nullptr; }
    uint32_t r;
    if (!c.resolve(a.pos[idx], r)) return nullptr;
    if (rvaOut) *rvaOut = r;
    const Fn* f = c.A->ownerAt(r);
    if (!f) { std::cerr << "[ERROR] " << c.modOff(r) << " is not inside a known function\n"; return nullptr; }
    return f;
}

int RunEntry(Ctx& c, const Args& a) {
    uint32_t r;
    const Fn* f = FnArg(c, a, 1, &r);
    if (!f) return 2;
    const Analysis& A = *c.A;
    size_t ncallers = 0, ncallees = 0, ndata = 0;
    auto rg = A.refsTo(f->b);
    for (auto p = rg.first; p != rg.second; ++p) { if (p->kind == RK_CALL || p->kind == RK_TAIL) ncallers++; else ndata++; }
    std::set<uint32_t> callees;
    for (auto& e : A.edges) if (e.site >= f->b && e.site < f->e && e.kind != EK_COND) callees.insert(e.target);
    ncallees = callees.size();
    // frame size: stwu r1, -N(r1) in the first instructions
    long frame = 0; bool savesLr = false;
    for (uint32_t x = f->b; x < f->b + 64 && x < f->e; x += 4) {
        Insn in; if (!Fetch(*A.img, x, in)) break;
        if (in.opc == OPC_stwu && in.ops[0].reg == 1 && in.ops[1].base == 1) frame = -in.ops[1].imm;
        if (in.opc == OPC_mfspr && in.ops[1].reg == 8) savesLr = true;
    }
    printf("// Function : %s\n", c.name(f->b).c_str());
    printf("// Entry    : %s\n", HexStr(c.va(f->b)).c_str());
    printf("// Module   : %s   (size %u b, end %s)%s\n", c.modOff(f->b).c_str(), f->e - f->b, HexStr(c.va(f->e)).c_str(),
           r != f->b ? ("   <- " + c.modOff(r) + " is +0x" + [&] { char b[16]; snprintf(b, sizeof b, "%X", r - f->b); return std::string(b); }() + " into it").c_str() : "");
    printf("// Found by : %s%s\n", HowStr(f->how).c_str(), f->parent ? ("   (owner " + c.name(f->parent) + ")").c_str() : "");
    printf("// Frame    : %s, stack %ld bytes%s\n", f->leaf() && !frame ? "leaf (no .pdata, no frame)" : "framed", frame, savesLr ? ", saves LR" : "");
    if (f->how & DF_PDATA) printf("// Prolog   : %u instruction(s) per .pdata\n", f->prolog);
    for (auto& e : A.eh) if (e.fn == f->b)
        printf("// EH       : %s handler %s, %zu funclet(s)%s\n", e.kind == EH_CXX ? "C++" : e.kind == EH_SEH ? "SEH" : "unknown", HexStr(A.img->va(e.handler ? e.handler - (uint32_t)A.img->base : 0)).c_str(), e.funclets.size(), "");
    size_t nv = 0, np = 0, nr = 0; std::string slots;
    for (auto& ic : A.indirect) if (ic.site >= f->b && ic.site < f->e) {
        if (ic.kind == IC_VCALL) { nv++; if (slots.size() < 80) { char b[24]; snprintf(b, sizeof b, " +0x%X", ic.slot); slots += b; } } else if (ic.kind == IC_PTR) np++; else nr++;
    }
    if (nv + np + nr) printf("// Indirect : %zu virtual call(s)%s, %zu through a pointer cell, %zu through a register\n", nv, slots.empty() ? "" : (" [vtable slot" + slots + "]").c_str(), np, nr);
    printf("// Callers  : %zu direct, %zu data/address reference(s)\n", ncallers, ndata);
    printf("// Callees  : %zu distinct\n", ncallees);
    return 0;
}

int RunDigest(Ctx& c, const Args& a) { return RunEntry(c, a); }

int RunExplain(Ctx& c, const Args& a) {
    uint32_t r;
    const Fn* f = FnArg(c, a, 1, &r);
    if (!f) return 2;
    printf("=== EXPLAIN  %s  (%s) ===\n", c.modOff(f->b).c_str(), c.name(f->b).c_str());
    RunEntry(c, a);
    std::set<uint32_t> callees;
    for (auto& e : c.A->edges) if (e.site >= f->b && e.site < f->e && e.kind != EK_COND) callees.insert(e.target);
    printf("\n// calls:\n");
    for (uint32_t t : callees) printf("  %s  %s\n", HexStr(c.va(t)).c_str(), c.name(t).c_str());
    printf("\n// string / address references:\n");
    for (auto& rf : RefsFrom(*c.A, f->b, f->e)) {
        if (rf.kind != RK_ADDR && rf.kind != RK_READ && rf.kind != RK_WRITE) continue;
        std::string d = DescribeAddress(*c.A, rf.target);
        printf("  %s  %-5s %s  %s\n", HexStr(c.va(rf.site)).c_str(), RefKindName(rf.kind), HexStr(c.va(rf.target)).c_str(), d.c_str());
    }
    DisOpts o; o.module = c.mod; o.header = false;
    std::string d = DisassembleFunction(*c.A, *f, o);
    printf("\n// disassembly:\n%s", d.c_str());
    return 0;
}

}  // namespace cli
}  // namespace ppc
