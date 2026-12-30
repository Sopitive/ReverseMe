#include "PpcCli.h"
#include "PpcBench.h"
#include "PpcCliCommon.h"
#include "PpcFmt.h"
#include "PpcOracle.h"
#include "lift/PpcSemTest.h"
#include <algorithm>
#include <cstdio>
#include <set>

namespace ppc {
namespace cli {

namespace {
// The display name is the user's token with any directory part stripped (a bare module name
// stays as-is; a direct filesystem path like "/tmp/x/fixture.pe" or a `.xex` cache's resolved
// path both collapse to the file's own name, matching how x64 modules are shown).
std::string DispName(const std::string& tok) {
    size_t s = tok.find_last_of("/\\");
    return s == std::string::npos ? tok : tok.substr(s + 1);
}
}  // namespace

bool IsPpcFile(const std::string& path) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) return false;
    unsigned char h[0x400]; size_t n = fread(h, 1, sizeof h, f); fclose(f);
    if (n < 4) return false;
    // Raw Xbox 360 containers are always PowerPC: XEX2 (retail) and its XEX1/XEX%/XEX- kin, plus the
    // ELF/"XUIZ" dev forms. The analysis layer converts these to a PE internally, but a cheap magic
    // check here lets callers (e.g. the decompile-prefetch trigger) classify the raw path too.
    if (!memcmp(h, "XEX2", 4) || !memcmp(h, "XEX1", 4) || !memcmp(h, "XEX%", 4)) return true;
    if (n < 0x100 || h[0] != 'M' || h[1] != 'Z') return false;
    uint32_t nt = h[0x3C] | h[0x3D] << 8 | h[0x3E] << 16 | (uint32_t)h[0x3F] << 24;
    if (nt + 6 > n || memcmp(h + nt, "PE\0\0", 4)) return false;
    return IsPpcMachine((uint16_t)(h[nt + 4] | h[nt + 5] << 8));
}

bool CollectNeighbors(const std::string& path, uint32_t rva, std::vector<uint32_t>& out, size_t cap) {
    std::string err;
    auto A = GetAnalysis(path, err);
    if (!A) return false;
    const Fn* f = A->ownerAt(rva);
    if (!f) return false;
    auto isHelper = [](const std::string& n) {
        static const char* p[] = {"__savegprlr", "__restgprlr", "__savefpr", "__restfpr", "__savevmx",
                                   "__restvmx", "__savegpr", "__restgpr", "_savegpr", "_restgpr", nullptr};
        for (const char** q = p; *q; ++q) if (n.rfind(*q, 0) == 0) return true;
        return false;
    };
    std::set<uint32_t> seen;
    auto add = [&](uint32_t t) {
        const Fn* g = A->fnStart(t); uint32_t s = g ? g->b : t;
        if (s && s != f->b && !isHelper(A->nameOf(s))) seen.insert(s);
    };
    // callees / tail-calls out of this function
    for (auto& e : A->edges) if (e.site >= f->b && e.site < f->e && e.kind != EK_COND) add(e.target);
    // callers of this function (the x64 collector warms caller-owners too)
    { auto rg = A->refsTo(f->b); for (auto p = rg.first; p != rg.second; ++p) if (p->kind == RK_CALL || p->kind == RK_TAIL) { const Fn* o = A->ownerAt(p->site); if (o) add(o->b); } }
    // functions whose address this function forms/references (address-taken callees, vtable slots, ...)
    for (auto& ref : A->refs) if (ref.site >= f->b && ref.site < f->e && (ref.kind == RK_ADDR || ref.kind == RK_CALL || ref.kind == RK_TAIL)) { const Fn* g = A->fnStart(ref.target); if (g) add(g->b); }
    for (uint32_t s : seen) { if (out.size() >= cap) break; out.push_back(s); }
    return !out.empty();
}

namespace {

int Decode(const Args& a) {
    uint64_t addr = 0x82000000;
    if (!a.str("--addr").empty()) ParseNum(a.str("--addr"), addr);
    bool raw = a.has("--raw");
    for (size_t i = 1; i < a.pos.size(); i++) {
        uint64_t w; std::string t = a.pos[i];
        if (!ParseNum(t.rfind("0x", 0) == 0 ? t : "0x" + t, w)) { std::cerr << "[ERROR] not a hex word: " << t << "\n"; return 2; }
        Insn in = ppc::Decode((uint32_t)w, (uint32_t)addr);
        FmtOpts fo; fo.raw = raw;
        printf("0x%08X  %08X  %s", (unsigned)addr, (unsigned)w, Format(in, fo).c_str());
        if (in.valid() && a.has("--verbose")) printf("   ; %s form %s class %d%s%s%s%s", in.mnem, OpcForm(in.opc), (int)in.cls, in.rc ? " Rc" : "", in.oe ? " OE" : "", in.lk ? " LK" : "", in.aa ? " AA" : "");
        printf("\n");
        addr += 4;
    }
    return 0;
}

bool OpenCtx(Ctx& c, const Args& a, const std::function<bool(const std::string&, std::string&)>& resolve, bool required) {
    std::string path = a.dll, disp;
    if (path.empty() && !a.pos.empty()) {
        std::string tok = a.pos[0]; disp = DispName(tok);
        FILE* f = fopen(tok.c_str(), "rb");
        if (f) { fclose(f); path = tok; } else if (!resolve(tok, path)) path.clear();
    }
    if (path.empty()) { if (required) std::cerr << "[ERROR] give a module (or --dll <path>)\n"; return false; }
    std::string err;
    if (!c.open(path, err, disp)) { std::cerr << "[ERROR] " << err << "\n"; return false; }
    return true;
}

int Umbrella(const Args& a, const std::function<bool(const std::string&, std::string&)>& resolve) {
    if (a.pos.empty()) {
        std::cerr << "usage: reverseme ppc <decode|dis|lift|semtest|info|bench|oracle> ...\n  ppc decode <hexword>... [--addr A] [--raw] [--verbose]\n"
                     "  ppc dis <module> <fn|addr> [count]\n  ppc info <module>\n  ppc bench <module> [--map <file.map>] [--verbose]\n  ppc oracle <module> [--fuzz N] [--verbose]\n";
        return 2;
    }
    const std::string sub = a.pos[0];
    if (sub == "decode") return Decode(a);
    if (sub == "semtest") {
        lift::SemTestOpts so; so.trials = (int)a.num("--seeds", 3); so.words = (int)a.num("--words", 24); so.seed = (uint64_t)a.num("--seed", 1); so.verbose = a.has("--verbose");
        {   // semtest [<module>] [mnemonic]: the module's code words are the corpus (compiler-emitted encodings: reserved bits are right)
            std::string path = a.dll; size_t k = 1;
            if (path.empty() && a.pos.size() > 1) { FILE* f = fopen(a.pos[1].c_str(), "rb"); if (f) { fclose(f); path = a.pos[1]; k = 2; } else if (resolve(a.pos[1], path)) k = 2; }
            if (a.pos.size() > k) so.only = a.pos[k];
            if (!path.empty()) {
                std::string err; auto im = Image::Get(path, err);
                if (im) for (auto& sec : im->secs) { if (!sec.exec()) continue; const uint8_t* p = im->at(sec.va, 4); if (!p) continue;
                    uint32_t n = std::min(sec.rawsize, sec.vsize ? sec.vsize : sec.rawsize) / 4; size_t step = n / 600000 + 1;
                    for (uint32_t i = 0; i < n; i += (uint32_t)step) so.corpus.push_back(Be32(p + i * 4)); }
            }
        }
        std::string why; int n = lift::RunSemTest(so, why);
        if (n < 0) { printf("// ppc semtest: skipped (%s)\n", why.c_str()); return 3; }
        return n ? 1 : 0;
    }
    if (a.pos.size() < 2 && sub != "decode" && sub != "semtest") { std::cerr << "[ERROR] ppc " << sub << " needs a module\n"; return 2; }
    Args b = a;                       // sub-verbs see (module, addr, ...) like every other verb
    b.pos.erase(b.pos.begin());
    Ctx c;
    b.cmd = "ppc";
    if (sub == "dis") { if (!OpenCtx(c, b, resolve, true)) return 2; return RunDis(c, b); }
    if (sub == "lift") { if (!OpenCtx(c, b, resolve, true)) return 2; return RunLiftStats(c, b); }
    if (sub == "info") {
        if (!OpenCtx(c, b, resolve, true)) return 2;
        const Image& im = *c.A->img;
        printf("// ppc info %s\n  machine 0x%04X  base %s  size 0x%X  entry %s\n  sections %zu, .pdata entries %zu, functions %zu, thunks %zu, EH records %zu, jump tables %zu, vtable candidates %zu, strings %zu, xrefs %zu, indirect calls %zu\n",
               c.mod.c_str(), im.machine, HexStr((uint32_t)im.base).c_str(), im.sizeOfImage, HexStr(im.va(im.entry)).c_str(), im.secs.size(), im.pdata.size(),
               c.A->fns.size(), c.A->thunks.size(), c.A->eh.size(), c.A->tables.size(), c.A->vtables.size(), c.A->strings.size(), c.A->refs.size(), c.A->indirect.size());
        return 0;
    }
    if (sub == "bench" || sub == "oracle") {
        std::string path = a.dll;
        if (path.empty() && b.pos.size() > 0) { FILE* f = fopen(b.pos[0].c_str(), "rb"); if (f) { fclose(f); path = b.pos[0]; } else resolve(b.pos[0], path); }
        if (path.empty()) { std::cerr << "[ERROR] give a module (or --dll <path>)\n"; return 2; }
        if (sub == "bench") return RunBench(path, a.str("--map"), a.has("--json"), a.has("--verbose"));
        int bad = RunOracleOnImage(path, (uint64_t)a.num("--fuzz", 0), a.has("--verbose"));
        return bad < 0 ? 2 : bad ? 1 : 0;
    }
    std::cerr << "[ERROR] unknown ppc sub-command '" << sub << "'\n";
    return 2;
}

}  // namespace

bool Dispatch(int argc, char** argv, const std::function<bool(const std::string&, std::string&)>& resolve, int& rc) {
    if (argc < 2) return false;
    Args a = ParseArgs(argc, argv);
    const std::string& cmd = a.cmd;
    if (cmd == "ppc") { rc = Umbrella(a, resolve); return true; }
    static const char* verbs[] = {"funcs", "func", "decomp", "decompile", "dec", "callers", "callees", "calltree", "callpath", "xref", "dataxref", "xrefdata", "xrefcode", "entry", "strings", "strdump",
                                  "findstr", "readstatic", "staticread", "peek", "sread", "imports", "digest", "explain", "vtable", "classes", "rtti", nullptr};
    // verbs that read x64 code (Capstone x86 decoding, the x64 index, SEH / unwind tables ...): refuse a PowerPC module clearly
    static const char* x64only[] = {"reach", "xrefiat", "table", "fieldio", "fieldrw", "fieldr", "fieldw", "xfieldr", "xfieldw",
                                    "vcalls", "vcall", "vresolve", "guard", "arms", "cases", "argsites", "diffreach", "reached", "reachedwhen", "devirt",
                                    "code", "types", "template", "tlsdir", "tlsindex",
                                    "chainstatic", "instrument", "trace", "hybrid", "sig", "sigs", "inlines", "bdiff", "builddiff", "compare", "funcwrites", "funcstores", nullptr};
    bool mine = false, refuse = false;
    for (const char** v = verbs; *v; v++) if (cmd == *v) mine = true;
    for (const char** v = x64only; *v; v++) if (cmd == *v) refuse = true;
    if (!(mine || refuse) || a.pos.empty()) return false;
    // the module token, possibly `module+0xRVA`
    std::string path = a.dll, tok = a.pos[0], disp;
    if (path.empty()) {
        size_t plus = tok.find('+'); std::string m = plus != std::string::npos && plus > 0 ? tok.substr(0, plus) : tok;
        disp = DispName(m);
        FILE* f = fopen(m.c_str(), "rb");
        if (f) { fclose(f); path = m; } else if (!resolve(m, path)) return false;
    }
    if (!IsPpcFile(path)) return false;
    if (refuse) {
        std::cerr << "[ERROR] `" << cmd << "` does not support Xbox 360 (PowerPC) modules yet (docs/PPC.md). Available: funcs, func (decompile, --asm), callers, callees, calltree, callpath, xref,\n"
                     "        entry, digest, explain, strings, findstr, readstatic, imports, vtable, classes, rtti, sections, addr, names/tag, and `ppc ...`.\n";
        rc = 2; return true;
    }
    if ((cmd == "func" || cmd == "decomp" || cmd == "decompile" || cmd == "dec") &&
        !(a.has("--asm") || a.has("--raw") || a.has("--annotate") || a.opts.count("--bytes") || a.opts.count("--from") || a.opts.count("--to") || a.opts.count("--around") || a.has("--full")))
        return false;                                  // the decompiler path (see docs/PPC_DECOMPILER.md)
    Ctx c; std::string err;
    if (!c.open(path, err, disp)) { std::cerr << "[ERROR] " << err << "\n"; rc = 2; return true; }
    // `module+0xRVA` single-token form -> two positionals
    {
        std::string t = a.pos[0]; size_t plus = t.find('+'); uint64_t off;
        if (plus != std::string::npos && plus > 0 && ParseNum(t.substr(plus + 1), off)) { a.pos[0] = t.substr(0, plus); a.pos.insert(a.pos.begin() + 1, t.substr(plus + 1)); }
    }
    if (cmd == "funcs") rc = RunFuncs(c, a);
    else if (cmd == "func" || cmd == "decomp" || cmd == "decompile" || cmd == "dec") rc = RunDis(c, a);
    else if (cmd == "callers") rc = RunCallers(c, a, true);
    else if (cmd == "callees") rc = RunCallers(c, a, false);
    else if (cmd == "calltree") rc = RunCallTree(c, a);
    else if (cmd == "callpath") rc = RunCallPath(c, a);
    else if (cmd == "xref" || cmd == "dataxref" || cmd == "xrefdata" || cmd == "xrefcode") rc = RunXref(c, a, cmd);
    else if (cmd == "entry") rc = RunEntry(c, a);
    else if (cmd == "strings" || cmd == "strdump") rc = RunStrings(c, a);
    else if (cmd == "findstr") rc = RunFindStr(c, a);
    else if (cmd == "readstatic" || cmd == "staticread" || cmd == "peek" || cmd == "sread") rc = RunReadStatic(c, a);
    else if (cmd == "imports") rc = RunImports(c, a);
    else if (cmd == "digest") rc = RunDigest(c, a);
    else if (cmd == "explain") rc = RunExplain(c, a);
    else if (cmd == "vtable") rc = RunVtable(c, a);
    else if (cmd == "classes") rc = RunClasses(c, a);
    else if (cmd == "rtti") rc = RunRtti(c, a);
    return true;
}

}  // namespace cli
}  // namespace ppc
