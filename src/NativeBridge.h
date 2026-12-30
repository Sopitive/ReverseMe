#pragma once
// =============================================================================
// NativeBridge.h -- native (no Ghidra) implementations of the verbs that the
// Windows build answered through the Ghidra socket bridge / analyzeHeadless:
//
//   xref     <module>+<off> | <module> <addr|name>...   callers of the containing fn
//   entry    <module>+<off> | <module> <addr|name>...   containing function start + name
//   xrefdata <module> <addr|name>                       code refs that are NOT calls + data-table refs
//   exports  <module>                                   PE export directory
//   findstr  <module> <pattern>                         strings + the code that references them
//   funcs    <module> [pattern]                         function list (.pdata) with store names
//   label    <module>+<off> | <module> <addr|name>  <label>   name -> annotation store (by=label)
//
// Included by Cli.cpp right before RunCli(), so it reuses Cli.cpp's statics
// (LoadPeGeom, AnnotTarget, AnnotParseRva, LoadProjectLabels, BuildPdataFns,
// EnclosingFnStart, RunStringsCore, RunDataXref, annot::*). Not a standalone header.
//
// Output keeps the Ghidra bridge's line shapes ("  0x<VA>  in  <fn> (entry: ...)",
// "// Function : / // Entry    :") so scripts written against the Windows build
// keep parsing, and adds module+offset where the bridge printed only a VA.
// =============================================================================
#include <unordered_set>
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`

namespace nbridge {

// ---- target resolution ------------------------------------------------------
struct Target {
    PeGeom g;                                   // module, path, base, raw file bytes, sections
    std::string sha;                            // build hash (annotation-store key)
    std::vector<std::pair<uint32_t, uint32_t>> fns;   // .pdata [begin,end) sorted
    std::map<uint32_t, std::string> names;      // rva -> name (store/project labels, exports)
    std::map<std::string, uint32_t> byName;     // lower(name) -> rva
    struct Exp { uint32_t rva; uint16_t ord; std::string name, fwd; };
    std::vector<Exp> exports;

    long long off(uint32_t rva) const {
        for (auto& s : g.secs) { uint32_t span = (std::max)(s.vs, s.rs);
            if (rva >= s.va && rva < s.va + span) { if (rva - s.va >= s.rs) return -1; return (long long)s.rp + (rva - s.va); } }
        return -1;
    }
    bool rd(uint32_t rva, void* d, size_t n) const { long long o = off(rva); if (o < 0 || (size_t)o + n > g.img.size()) return false; memcpy(d, &g.img[(size_t)o], n); return true; }
    std::string cstr(uint32_t rva) const { std::string s; long long o = off(rva); if (o < 0) return s;
        for (size_t i = (size_t)o; i < g.img.size() && g.img[i] && s.size() < 512; ++i) s += (char)g.img[i]; return s; }

    void ParseExports() {
        exports.clear();
        if (g.img.size() < 0x40) return;
        uint32_t e; memcpy(&e, &g.img[0x3C], 4); if ((size_t)e + 24 + 0x70 + 8 > g.img.size()) return;
        uint16_t magic; memcpy(&magic, &g.img[e + 24], 2);
        size_t dd = (size_t)e + 24 + (magic == 0x20B ? 112 : 96);          // DataDirectory[0]
        if (dd + 8 > g.img.size()) return;
        uint32_t erva, esz; memcpy(&erva, &g.img[dd], 4); memcpy(&esz, &g.img[dd + 4], 4);
        if (!erva || !esz) return;
        uint32_t hdr[10]; if (!rd(erva, hdr, sizeof hdr)) return;
        uint32_t ordBase = hdr[4], nFn = hdr[5], nNames = hdr[6], aFn = hdr[7], aNames = hdr[8], aOrds = hdr[9];
        if (nFn > 0x100000 || nNames > 0x100000) return;
        std::vector<std::string> nameOf(nFn);
        for (uint32_t i = 0; i < nNames; ++i) { uint32_t nr = 0; uint16_t oi = 0;
            if (!rd(aNames + i * 4, &nr, 4) || !rd(aOrds + i * 2, &oi, 2)) break;
            if (oi < nFn) nameOf[oi] = cstr(nr); }
        for (uint32_t i = 0; i < nFn; ++i) { uint32_t fr = 0; if (!rd(aFn + i * 4, &fr, 4) || !fr) continue;
            Exp x{ fr, (uint16_t)(ordBase + i), nameOf[i], "" };
            if (fr >= erva && fr < erva + esz) { x.fwd = cstr(fr); }      // forwarder string, not code
            exports.push_back(std::move(x)); }
        std::stable_sort(exports.begin(), exports.end(), [](const Exp& a, const Exp& b) { return a.rva < b.rva; });
    }

    std::string nameOf(uint32_t rva) const {
        auto it = names.find(rva); if (it != names.end() && !it->second.empty()) return it->second;
        char b[32]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(g.base + rva)); return b; }
    // Containing function: .pdata range (0 = none). `exact` reports whether r IS the start.
    uint32_t fnOf(uint32_t r) const { return EnclosingFnStart(fns, r); }
    uint32_t fnEnd(uint32_t start) const {
        auto it = std::lower_bound(fns.begin(), fns.end(), std::make_pair(start, 0u));
        return (it != fns.end() && it->first == start) ? it->second : 0; }
    // Resolve an address/name token to an RVA.
    // The ONE resolver (Names.h): names before bare hex, `name+0xOFF`, `module+rva`,
    // sub_/FUN_/dword_ forms. The old local resolver read `obj+0x10` as 0x10.
    mutable std::string resolveErr;
    bool resolve(const std::string& tok, uint32_t& rva) const {
        if (rmnames::Resolve(rmnames::For(g.moduleName, g.path, g.base), tok, rva, resolveErr)) return true;
        std::string t = TrimCopy(tok);
        auto it = byName.find(LowerCopy(rmnames::Bare(t))); if (it != byName.end()) { rva = it->second; return true; }
        return false;
    }
};

// Open a module for the bridge verbs. moduleTok may be "module" or "module+off" (the
// caller splits). dll may be empty. withSha: hash the file (label needs it; others only
// use it to read store names, which LoadProjectLabels does on its own).
static bool FinishOpen(Target& t, bool withSha);
static bool Open(const std::string& moduleTok, const std::string& dll, Target& t, bool withSha) {
    if (!LoadPeGeom(moduleTok, dll, t.g)) return false;
    return FinishOpen(t, withSha);
}
// The part of Open after the image is loaded (also used by `instrument` for the modules of a live
// process, whose files are known by path and must not be recorded in dllpaths.txt).
static bool FinishOpen(Target& t, bool withSha) {
    if (withSha) { t.sha = annot::Sha256File(t.g.path); if (t.sha.empty()) { std::cerr << "[ERROR] couldn't hash " << t.g.path << "\n"; return false; } }
    // Function starts from the analyzer (the same list the index/ripxref use): .pdata with
    // chained-unwind fragments folded into their parent, so `entry` inside a cold/chained
    // part returns the real function start. Raw .pdata only if the analyzer fails.
    { NativeAnalyze::Report rep; std::string err;
      if (NativeAnalyze::Analyze(t.g.path, rep, err) && !rep.functions.empty()) {
          for (auto& fe : rep.functions) if (fe.endRva > fe.beginRva) t.fns.push_back({ fe.beginRva, fe.endRva });
          std::sort(t.fns.begin(), t.fns.end()); }
      else BuildPdataFns(t.g, t.fns); }
    t.ParseExports();
    for (auto& x : t.exports) if (!x.name.empty() && x.fwd.empty()) t.names[x.rva] = x.name;
    { std::map<uint32_t, std::string> lab; LoadProjectLabels(t.g.moduleName, t.g.path, t.g.base, lab); for (auto& kv : lab) t.names[kv.first] = kv.second; }
    for (auto& kv : t.names) if (!kv.second.empty()) t.byName.emplace(LowerCopy(rmnames::Bare(kv.second)), kv.first);
    return true;
}

// ---- one-pass code reference scanner ------------------------------------------
// Finds every instruction in the executable sections that references one of
// `targets` by a rel32 branch (call/jmp/jcc) or a RIP-relative memory operand.
// Candidates come from a byte-level pass (cheap), and EVERY candidate is confirmed
// by decoding the instruction with capstone and checking its computed target, so a
// four-byte coincidence in data or padding is never reported.
struct Ref { uint32_t site, target; std::string kind, text; };

static std::vector<Ref> ScanCodeRefs(const Target& t, const std::unordered_set<uint32_t>& targets, bool wantBranch, bool wantRip) {
    std::vector<Ref> out; if (targets.empty()) return out;
    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return out;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    std::set<uint32_t> seenStart;
    const uint64_t base = t.g.base;
    auto confirm = [&](size_t secOff, uint32_t secVa, size_t secLen, const uint8_t* sb, size_t start, uint32_t want, bool branch) {
        uint32_t srva = secVa + (uint32_t)start;
        if (seenStart.count(srva)) return;
        cs_insn* ins = nullptr; size_t avail = (std::min)((size_t)16, secLen - start);
        size_t n = cs_disasm(h, sb + start, avail, base + srva, 1, &ins);
        if (!n) return;
        bool ok = false; std::string kind;
        auto& x = ins[0].detail->x86;
        if (branch) {
            if (x.op_count == 1 && x.operands[0].type == X86_OP_IMM && (uint64_t)x.operands[0].imm == base + want) {
                ok = true;
                kind = ins[0].id == X86_INS_CALL ? "call" : ins[0].id == X86_INS_JMP ? "jmp" : "jcc";
            }
        } else {
            for (int i = 0; i < x.op_count; ++i) { auto& o = x.operands[i];
                if (o.type == X86_OP_MEM && o.mem.base == X86_REG_RIP && o.mem.index == X86_REG_INVALID &&
                    ins[0].address + ins[0].size + o.mem.disp == base + want) {
                    ok = true;
                    if (ins[0].id == X86_INS_LEA) kind = "lea";
                    else if (ins[0].id == X86_INS_CALL) kind = "call [ptr]";
                    else if (ins[0].id == X86_INS_JMP) kind = "jmp [ptr]";
                    else kind = (o.access & CS_AC_WRITE) ? "write" : "read";
                    break; } }
        }
        if (ok) { seenStart.insert(srva); out.push_back({ srva, want, kind, std::string(ins[0].mnemonic) + " " + ins[0].op_str }); }
        cs_free(ins, n);
        (void)secOff;
    };
    for (auto& s : t.g.secs) {
        if (!(s.ch & 0x20000000u)) continue;                    // IMAGE_SCN_MEM_EXECUTE
        size_t len = (std::min)((size_t)s.rs, (size_t)(std::max)(s.vs, 1u));
        if ((size_t)s.rp >= t.g.img.size()) continue;
        len = (std::min)(len, t.g.img.size() - s.rp);
        const uint8_t* b = &t.g.img[s.rp];
        for (size_t i = 0; i + 4 <= len; ++i) {
            int32_t d; memcpy(&d, b + i, 4);
            uint32_t r = s.va + (uint32_t)i;                    // rva of the disp32
            if (wantBranch && i >= 1) {
                uint8_t op = b[i - 1];
                if (op == 0xE8 || op == 0xE9) { uint32_t tg = r + 4 + d; if (targets.count(tg)) confirm(s.rp, s.va, len, b, i - 1, tg, true); }
                if (i >= 2 && b[i - 2] == 0x0F && (op & 0xF0) == 0x80) { uint32_t tg = r + 4 + d; if (targets.count(tg)) confirm(s.rp, s.va, len, b, i - 2, tg, true); }
            }
            if (wantRip && i >= 2 && (b[i - 1] & 0xC7) == 0x05) {   // ModRM mod=00 rm=101 -> [rip+disp32]
                static const int kImm[] = { 0, 1, 2, 4 };
                for (int imm : kImm) { uint32_t tg = r + 4 + imm + d; if (!targets.count(tg)) continue;
                    // opcode+prefixes precede ModRM: try instruction starts 2..7 bytes before the disp.
                    for (int back = 2; back <= 7 && (size_t)back <= i; ++back) {
                        size_t before = out.size(); confirm(s.rp, s.va, len, b, i - back, tg, false);
                        if (out.size() != before) break; } }
            }
        }
    }
    // INSTRUCTION-START FIX (BENCHMARK R4). The RIP candidates above try starts 2..7 bytes
    // before the disp32, shortest first, so `48 8D 0D <d32>` (lea rcx) was first confirmed
    // one byte in, as `8D 0D <d32>` = lea ecx -- same end, same target, wrong site and wrong
    // register. A byte pattern cannot tell those apart; the instruction stream can. Re-anchor
    // every RIP site on a linear decode of its containing function (memoised per function),
    // and keep the byte-level guess only where no function covers the site.
    {
        std::map<uint32_t, std::vector<uint32_t>> starts;     // fn start -> sorted insn starts
        auto insnStarts = [&](uint32_t fb, uint32_t fe) -> const std::vector<uint32_t>& {
            auto it = starts.find(fb); if (it != starts.end()) return it->second;
            std::vector<uint32_t>& v = starts[fb];
            long long o = t.off(fb); if (o < 0 || fe <= fb) return v;
            size_t len = (std::min)((size_t)(fe - fb), t.g.img.size() - (size_t)o);
            cs_option(h, CS_OPT_DETAIL, CS_OPT_OFF);
            const uint8_t* code = &t.g.img[(size_t)o]; size_t sz = len; uint64_t addr = base + fb;
            cs_insn* one = cs_malloc(h);
            while (sz && cs_disasm_iter(h, &code, &sz, &addr, one)) v.push_back((uint32_t)(one->address - base));
            // undecodable byte: skip it and keep going so a single bad byte does not end the map
            while (sz) { ++code; --sz; ++addr; while (sz && cs_disasm_iter(h, &code, &sz, &addr, one)) v.push_back((uint32_t)(one->address - base)); }
            cs_free(one, 1);
            cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
            return v;
        };
        for (auto& r : out) {
            if (r.kind == "call" || r.kind == "jmp" || r.kind == "jcc") continue;   // opcode-anchored already
            uint32_t fb = t.fnOf(r.site); if (!fb) continue;
            uint32_t fe = t.fnEnd(fb); if (!fe || r.site >= fe) continue;
            const auto& v = insnStarts(fb, fe);
            auto it = std::upper_bound(v.begin(), v.end(), r.site);
            if (it == v.begin()) continue;
            uint32_t st = *(it - 1);
            if (st == r.site) continue;
            if (r.site - st > 7) continue;                        // not the same instruction
            long long o = t.off(st); if (o < 0) continue;
            cs_insn* ins = nullptr;
            size_t n = cs_disasm(h, &t.g.img[(size_t)o], (std::min)((size_t)16, t.g.img.size() - (size_t)o), base + st, 1, &ins);
            if (!n) continue;
            bool ok = false; auto& x = ins[0].detail->x86; std::string kind;
            for (int i = 0; i < x.op_count && !ok; ++i) { auto& op = x.operands[i];
                if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RIP && ins[0].address + ins[0].size + op.mem.disp == base + r.target) {
                    ok = true;
                    kind = ins[0].id == X86_INS_LEA ? "lea" : ins[0].id == X86_INS_CALL ? "call [ptr]" : ins[0].id == X86_INS_JMP ? "jmp [ptr]"
                         : (op.access & CS_AC_WRITE) ? "write" : "read"; } }
            if (ok) { r.site = st; r.kind = kind; r.text = std::string(ins[0].mnemonic) + " " + ins[0].op_str; }
            cs_free(ins, n);
        }
    }
    cs_close(&h);
    std::sort(out.begin(), out.end(), [](const Ref& a, const Ref& b) { return a.site < b.site; });
    out.erase(std::unique(out.begin(), out.end(), [](const Ref& a, const Ref& b) { return a.site == b.site && a.target == b.target; }), out.end());
    return out;
}

static std::string ModOff(const Target& t, uint32_t rva) { char b[32]; snprintf(b, sizeof b, "+0x%X", rva); return t.g.moduleName + b; }
static std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

// "  0x<VA>  in  <fn> (entry: <VA>)  [module+off]" -- the bridge's caller line.
static std::string SiteLine(const Target& t, const Ref& r) {
    uint32_t f = t.fnOf(r.site);
    std::string s = "  " + Hex(t.g.base + r.site);
    if (f) s += "  in  " + t.nameOf(f) + " (entry: " + Hex(t.g.base + f) + ")";
    else   s += "  in  (no known function)";
    char k[160]; snprintf(k, sizeof k, "   [%s  %s]  %s", r.kind.c_str(), r.text.c_str(), ModOff(t, r.site).c_str());
    return s + k;
}

// Collect positional tokens, tolerate --dll and other --flags, split module+off.
struct Args { std::string dll; std::vector<std::string> pos; bool json = false, all = false, noIndirect = false; long max = 0; int refs = 10; };
static Args ParseArgs(int argc, char** argv, int first = 2) {
    Args a;
    for (int i = first; i < argc; ++i) { std::string s = TrimCopy(argv[i]);
        if (s == "--dll" && i + 1 < argc) { a.dll = argv[++i]; continue; }
        if ((s == "--max" || s == "--limit") && i + 1 < argc) { a.max = atol(argv[++i]); if (a.max == 0) a.max = -1; continue; }   // 0 = unlimited
        if (s == "--refs" && i + 1 < argc) { a.refs = atoi(argv[++i]); continue; }
        if (s == "--json") { a.json = true; continue; }
        if (s == "--all") { a.all = true; continue; }
        if (s == "--direct" || s == "--no-indirect") { a.noIndirect = true; continue; }
        if (s == "--ghidra") continue;
        if (s.size() > 2 && s[0] == '-' && s[1] == '-') continue;
        a.pos.push_back(s); }
    // module+off as the first token -> module, off
    if (!a.pos.empty()) { std::string f = a.pos[0]; size_t plus = f.find('+');
        if (plus != std::string::npos && plus > 0 && plus + 1 < f.size()) {
            a.pos[0] = TrimCopy(f.substr(0, plus)); a.pos.insert(a.pos.begin() + 1, TrimCopy(f.substr(plus + 1))); } }
    return a;
}

// xref --json: the same facts as the text form, shaped like callers/ripxref --json.
//   {module, query, target:{rva,va,name,size}, containing:bool, sites:[{site,va,kind,text,in,in_rva}],
//    address_taken:[...] (--all) , indirect:[callers' indirect rows], counts:{direct,indirect,address_taken},
//    capped, max}
static std::string XrefJson(const Target& t, const Args& a, const std::string& query, uint32_t rva, uint32_t f,
                            uint32_t tgt, const std::vector<Ref>& refs) {
    auto hx = [](uint64_t v) { char b[24]; snprintf(b, sizeof b, "\"0x%llX\"", (unsigned long long)v); return std::string(b); };
    auto isCall = [](const Ref& r) { return r.kind == "call" || r.kind == "jmp" || r.kind == "jcc"; };
    const long cap = a.max > 0 ? a.max : (a.max < 0 ? 0 : 200);
    auto siteJ = [&](const Ref& r) {
        uint32_t in = t.fnOf(r.site);
        return "{\"site\":" + hx(r.site) + ",\"va\":" + hx(t.g.base + r.site) + ",\"kind\":\"" + JsonEsc(r.kind)
             + "\",\"text\":\"" + JsonEsc(r.text) + "\",\"in\":" + (in ? "\"" + JsonEsc(t.nameOf(in)) + "\"" : std::string("null"))
             + ",\"in_rva\":" + (in ? hx(in) : std::string("null")) + "}"; };
    std::string o = "{\"module\":\"" + JsonEsc(t.g.moduleName) + "\",\"query\":\"" + JsonEsc(query) + "\",\"target\":{\"rva\":" + hx(tgt)
        + ",\"va\":" + hx(t.g.base + tgt) + ",\"name\":\"" + JsonEsc(t.nameOf(tgt)) + "\",\"size\":" + std::to_string(f ? t.fnEnd(f) - f : 0)
        + "},\"query_rva\":" + hx(rva) + ",\"in_function\":" + (f ? "true" : "false") + ",\"sites\":[";
    size_t nCall = 0, nOther = 0; bool capped = false;
    for (auto& r : refs) { if (!isCall(r)) { ++nOther; continue; }
        if (cap && (long)nCall >= cap) { capped = true; ++nCall; continue; }
        o += (nCall ? "," : "") + siteJ(r); ++nCall; }
    o += "]";
    if (a.all) { o += ",\"address_taken\":["; size_t i = 0; for (auto& r : refs) if (!isCall(r)) o += (i++ ? "," : "") + siteJ(r); o += "]"; }
    o += ",\"indirect\":[";
    size_t nInd = 0; cg::Graph G;
    if (!a.noIndirect && IndexGraphOf(t.g.moduleName, t.g.path, G) && G.haveIndirect) {
        clsm::Model cm; bool built = false;
        auto cls = [&](uint32_t vt) -> std::string { if (!built) { built = true; std::vector<uint8_t> im; std::vector<ExSec> ss;
            if (LoadPeImage(t.g.path, im, ss)) cm.build(im, ss, t.g.base); }
            auto it = cm.vtIndex.find(vt); return it == cm.vtIndex.end() ? std::string() : it->second.first; };
        for (auto& e : G.IIn(tgt)) {
            if (cap && (long)nInd >= cap) { capped = true; ++nInd; continue; }
            o += std::string(nInd ? "," : "") + "{\"rva\":" + (e.src ? hx(e.src) : std::string("null"))
               + ",\"name\":" + (e.src ? "\"" + JsonEsc(t.nameOf(e.src)) + "\"" : std::string("null"))
               + ",\"kind\":\"" + iedge::KindName(e.kind) + "\",\"site\":" + hx(e.site) + ",\"aux\":" + hx(e.aux)
               + ",\"slot\":" + std::to_string(e.slot) + ",\"label\":\"" + JsonEsc(iedge::Label(e, t.g.base, cls)) + "\"}";
            ++nInd;
        }
    }
    o += "],\"counts\":{\"direct\":" + std::to_string(nCall) + ",\"indirect\":" + std::to_string(nInd)
       + ",\"address_taken\":" + std::to_string(nOther) + "},\"capped\":" + (capped ? "true" : "false")
       + ",\"max\":" + std::to_string(cap) + ",\"indirect_omitted\":" + (a.noIndirect ? "true" : "false") + "}";
    return o;
}

// ---- xref / entry -------------------------------------------------------------
static int RunXrefEntry(const std::string& cmd, int argc, char** argv) {
    Args a = ParseArgs(argc, argv);
    if (a.pos.size() < 2) { std::cerr << "usage: reverseme " << cmd << " <module>+<rva> | <module> <addr|name>... [--dll <path>]" << (cmd == "xref" ? " [--max N]" : "")
                                      << (cmd == "xref" ? " [--all]   (--all: also list address-taken lea/mov sites)" : "") << "\n"; return rmhelp::UsageHint(cmd.c_str()); }
    Target t; if (!Open(a.pos[0], a.dll, t, false)) return 2;
    int rc = 0;
    const bool xjson = a.json && cmd == "xref";
    std::vector<std::string> jsonDocs;   // xref --json: one object per target
    for (size_t k = 1; k < a.pos.size(); ++k) {
        if (k > 1 && !xjson) printf("\n");
        uint32_t rva = 0;
        if (!t.resolve(a.pos[k], rva)) { std::cerr << "[ERROR] '" << a.pos[k] << "' is not an address and not a name the annotation store / export table knows\n"; rc = 1; continue; }
        uint32_t f = t.fnOf(rva);
        if (cmd == "entry") {
            if (!f) { printf("[ERROR] No function found at: %s  (%s is not inside any known function (.pdata or discovered))\n",
                             Hex(t.g.base + rva).c_str(), ModOff(t, rva).c_str()); rc = 3; continue; }
            printf("// Function : %s\n// Entry    : %s\n", t.nameOf(f).c_str(), Hex(t.g.base + f).c_str());
            printf("// Module   : %s   (size %u b, end %s)%s\n", ModOff(t, f).c_str(), t.fnEnd(f) - f, Hex(t.g.base + t.fnEnd(f)).c_str(),
                   f == rva ? "" : ("   <- " + ModOff(t, rva) + " is +" + Hex(rva - f) + " into it").c_str());
            { std::vector<std::pair<unsigned,unsigned>> sf; std::string se;   // SEH funclet: name its scope-table owner (IDA folds these; we keep them addressable)
              if (NativeAnalyze::SehFunclets(t.g.path, sf, se)) {
                  auto it = std::lower_bound(sf.begin(), sf.end(), std::make_pair((unsigned)f, 0u));
                  if (it != sf.end() && it->first == f)
                      printf("// SEH      : __except filter/handler of %s @ %s\n", t.nameOf(it->second).c_str(), Hex(t.g.base + it->second).c_str()); } }
            continue;
        }
        // xref: callers of the containing function (what the bridge's doXref returned).
        uint32_t tgt = f ? f : rva;
        std::unordered_set<uint32_t> ts{ tgt };
        auto refs = ScanCodeRefs(t, ts, true, true);
        if (a.json) { jsonDocs.push_back(XrefJson(t, a, a.pos[k], rva, f, tgt, refs)); continue; }
        printf("// Callers of: %s @ %s   (%s)%s\n", t.nameOf(tgt).c_str(), Hex(t.g.base + tgt).c_str(), ModOff(t, tgt).c_str(),
               f ? (f == rva ? "" : ("   <- function containing " + ModOff(t, rva)).c_str()) : "   [not inside a known function; xref of the exact address]");
        size_t nCall = 0, nOther = 0;
        // default cap 200 (tag_get has 4,869 sites); --max N sets it, --max 0 / --limit 0 = all
        const long cap = a.max > 0 ? a.max : (a.max < 0 ? 0 : 200);
        for (auto& r : refs) if (r.kind == "call" || r.kind == "jmp" || r.kind == "jcc") {
            if (!cap || (long)nCall < cap) printf("%s\n", SiteLine(t, r).c_str());
            ++nCall; }
        if (cap && (long)nCall > cap) printf("//   ... %ld more call site(s) not printed (--max N; --max 0 for all)\n", (long)nCall - cap);
        for (auto& r : refs) if (!(r.kind == "call" || r.kind == "jmp" || r.kind == "jcc")) ++nOther;
        if (a.all && nOther) { printf("// address-taken / pointer sites (not calls):\n");
            for (auto& r : refs) if (!(r.kind == "call" || r.kind == "jmp" || r.kind == "jcc")) printf("%s\n", SiteLine(t, r).c_str()); }
        // indirect: virtual calls / fn-ptr table loads / address-taken sites and vtable slots (index)
        size_t nInd = 0; cg::Graph G;
        if (!a.noIndirect && IndexGraphOf(t.g.moduleName, t.g.path, G) && G.haveIndirect) {
            clsm::Model cm; bool built = false;
            auto cls = [&](uint32_t vt) -> std::string { if (!built) { built = true; std::vector<uint8_t> im; std::vector<ExSec> ss;
                if (LoadPeImage(t.g.path, im, ss)) cm.build(im, ss, t.g.base); }
                auto it = cm.vtIndex.find(vt); return it == cm.vtIndex.end() ? std::string() : it->second.first; };
            const auto& ie = G.IIn(tgt);
            if (!ie.empty()) printf("// indirect (%zu): virtual calls, fn-ptr tables, address-taken, vtable slots, data pointers  (--direct to omit)\n", ie.size());
            for (auto& e : ie) {
                if ((cap && (long)nInd >= cap)) { ++nInd; continue; }
                std::string lab = iedge::Label(e, t.g.base, cls);
                if (e.src) printf("  %s  in  %s (entry: %s)   [%s]\n", Hex(t.g.base + e.site).c_str(), t.nameOf(e.src).c_str(), Hex(t.g.base + e.src).c_str(), lab.c_str());
                else { uint32_t cell = e.site ? e.site : e.aux + 8u * e.slot;   // data_ptr carries its cell; a vtable slot is aux + 8*slot
                       printf("  %s  data  %s+%s   [%s]\n", Hex(t.g.base + cell).c_str(), t.g.moduleName.c_str(), Hex(cell).c_str(), lab.c_str()); }
                ++nInd;
            }
            if (cap && (long)nInd > cap) printf("//   ... %ld more indirect site(s) not printed (--max N; --max 0 for all)\n", (long)nInd - cap);
        }
        printf("// %zu direct call/jmp site(s)", nCall);
        if (nInd) printf(", %zu indirect", nInd);
        if (nOther) printf("; %zu address-taken code site(s) (lea/mov/[ptr])%s", nOther, a.all ? "" : " -- add --all to list them");
        if (a.noIndirect) printf(".  Indirect dispatch omitted (--direct).\n");
        else printf(".  Indirect calls without static evidence (heap/argument function pointers) are not here: see `reach`.\n");
    }
    if (xjson) {   // one document: the object for a single target, an array for several
        if (jsonDocs.size() == 1) printf("%s\n", jsonDocs[0].c_str());
        else { printf("["); for (size_t i = 0; i < jsonDocs.size(); ++i) printf("%s%s", i ? "," : "", jsonDocs[i].c_str()); printf("]\n"); }
    }
    return rc;
}

// ---- xrefdata -----------------------------------------------------------------
// The bridge's XREFDATA listed every non-call reference to an address. Natively that
// is two passes: instructions that read/write/lea it (RIP-relative), then pointers to it
// stored in data (the `dataxref` engine: VA64 / RVA32 slots in .rdata/.data).
static int RunXrefData(int argc, char** argv) {
    Args a = ParseArgs(argc, argv);
    if (a.pos.size() < 2) { std::cerr << "usage: reverseme xrefdata <module> <addr|name> [--dll <path>] [--max N]   (code read/write/lea sites + data-table pointers)\n"; return rmhelp::UsageHint("xrefdata"); }
    Target t; if (!Open(a.pos[0], a.dll, t, false)) return 2;
    uint32_t rva = 0;
    if (!t.resolve(a.pos[1], rva)) { std::cerr << "[ERROR] can't resolve '" << a.pos[1] << "'\n"; return 1; }
    std::unordered_set<uint32_t> ts{ rva };
    auto refs = ScanCodeRefs(t, ts, false, true);
    printf("// xrefdata %s  (%s): %zu code reference(s) (RIP-relative read/write/lea)\n", ModOff(t, rva).c_str(), Hex(t.g.base + rva).c_str(), refs.size());
    long shown = 0;
    for (auto& r : refs) { if (a.max > 0 && shown >= a.max) { printf("//   (capped at --max %ld)\n", a.max); break; } printf("%s\n", SiteLine(t, r).c_str()); ++shown; }
    fflush(stdout);
    printf("\n");
    // Data-table pointers: hand the same target to the dataxref engine.
    std::vector<std::string> v = { "rm", "dataxref", t.g.moduleName, Hex(rva), "--dll", t.g.path };
    if (a.max > 0) { v.push_back("--max"); v.push_back(std::to_string(a.max)); }
    std::vector<char*> av; for (auto& s : v) av.push_back(const_cast<char*>(s.c_str()));
    DllRecordGuard once;   // an internal hand-off: the path is not the user's --dll
    return RunDataXref((int)av.size(), av.data());
}

// ---- exports ------------------------------------------------------------------
static int RunExports(int argc, char** argv) {
    Args a = ParseArgs(argc, argv);
    if (a.pos.empty()) { std::cerr << "usage: reverseme exports <module> [pattern] [--dll <path>] [--json]\n"; return rmhelp::UsageHint("exports"); }
    Target t; if (!Open(a.pos[0], a.dll, t, false)) return 2;
    std::string pat = a.pos.size() > 1 ? LowerCopy(a.pos[1]) : "";
    if (a.json) {
        printf("{\"module\":\"%s\",\"exports\":[", JsonEsc(t.g.moduleName).c_str()); bool first = true;
        for (auto& x : t.exports) { if (!pat.empty() && LowerCopy(x.name).find(pat) == std::string::npos) continue;
            printf("%s{\"rva\":\"0x%X\",\"va\":\"%s\",\"ordinal\":%u,\"name\":\"%s\"%s%s%s}", first ? "" : ",", x.rva, Hex(t.g.base + x.rva).c_str(), x.ord,
                   JsonEsc(x.name).c_str(), x.fwd.empty() ? "" : ",\"forwarder\":\"", JsonEsc(x.fwd).c_str(), x.fwd.empty() ? "" : "\""); first = false; }
        printf("]}\n"); return 0;
    }
    printf("// exports %s: %zu export(s)\n", t.g.moduleName.c_str(), t.exports.size());
    for (auto& x : t.exports) {
        if (!pat.empty() && LowerCopy(x.name).find(pat) == std::string::npos) continue;
        printf("  %s  %-40s  ord %-5u %s%s\n", Hex(t.g.base + x.rva).c_str(), x.name.empty() ? "(by ordinal)" : x.name.c_str(), x.ord,
               ModOff(t, x.rva).c_str(), x.fwd.empty() ? "" : ("   -> forwarder " + x.fwd).c_str());
    }
    if (t.exports.empty()) printf("  (no export directory)\n");
    return 0;
}

// ---- funcs --------------------------------------------------------------------
static int RunFuncs(int argc, char** argv) {
    Args a = ParseArgs(argc, argv);
    if (a.pos.empty()) { std::cerr << "usage: reverseme funcs <module> [pattern] [--max N=500] [--all] [--json] [--dll <path>]\n"
                                      "   pattern = case-insensitive substring of the name (store/export name, else sub_<VA>)\n"; return rmhelp::UsageHint("funcs"); }
    Target t; if (!Open(a.pos[0], a.dll, t, false)) return 2;
    std::string pat; for (size_t i = 1; i < a.pos.size(); ++i) { if (!pat.empty()) pat += " "; pat += a.pos[i]; }
    pat = LowerCopy(pat);
    long cap = (a.all || a.max < 0) ? 0 : (a.max ? a.max : 500);
    // Every .pdata function, plus named addresses (exports / store names) that .pdata lacks.
    std::map<uint32_t, uint32_t> fn; for (auto& f : t.fns) fn[f.first] = f.second;
    for (auto& kv : t.names) if (!fn.count(kv.first) && !t.fnOf(kv.first)) { const ExSec* s = t.g.secOf(kv.first); if (s && (s->ch & 0x20000000u)) fn[kv.first] = 0; }
    // named-only functions (link-map / export names without .pdata): the size the map import recorded
    std::map<uint32_t, uint32_t> mapSize;
    { const auto& P = rmnames::For(t.g.moduleName, t.g.path, t.g.base);
      for (auto& kv : fn) if (!kv.second) { auto si = P.srcInfo.find(kv.first); if (si != P.srcInfo.end() && si->second.size) mapSize[kv.first] = si->second.size; } }
    for (auto& kv : mapSize) fn[kv.first] = kv.first + kv.second;
    std::map<uint32_t, uint32_t> sehOwner;   // funclet begin -> owner begin, for the "[seh-filter of X]" tag
    { std::vector<std::pair<unsigned,unsigned>> sf; std::string se;
      if (NativeAnalyze::SehFunclets(t.g.path, sf, se)) for (auto& p : sf) sehOwner[p.first] = p.second; }
    long shown = 0, matched = 0; bool first = true;
    if (a.json) printf("{\"module\":\"%s\",\"functions\":[", JsonEsc(t.g.moduleName).c_str());
    else printf("// funcs %s%s: %zu function(s) (.pdata + discovered + named), names from the annotation store / exports\n", t.g.moduleName.c_str(),
                pat.empty() ? "" : (" ~ \"" + pat + "\"").c_str(), fn.size());
    for (auto& kv : fn) {
        std::string nm = t.nameOf(kv.first);
        if (!pat.empty() && LowerCopy(nm).find(pat) == std::string::npos) continue;
        ++matched; if (cap && shown >= cap) continue; ++shown;
        if (a.json) { printf("%s{\"rva\":\"0x%X\",\"va\":\"%s\",\"size\":%u,\"name\":\"%s\"}", first ? "" : ",", kv.first, Hex(t.g.base + kv.first).c_str(),
                             kv.second ? kv.second - kv.first : 0, JsonEsc(nm).c_str()); first = false; }
        else { printf("  %s  %-48s %s  %u b", Hex(t.g.base + kv.first).c_str(), nm.c_str(), ModOff(t, kv.first).c_str(), kv.second ? kv.second - kv.first : 0);
               auto so = sehOwner.find(kv.first); if (so != sehOwner.end()) printf("  [seh-filter of %s]", t.nameOf(so->second).c_str());
               printf("\n"); }
    }
    if (a.json) { printf("],\"matched\":%ld,\"shown\":%ld}\n", matched, shown); return 0; }
    if (shown < matched) printf("// ... %ld more (capped at %ld; --max N or --all)\n", matched - shown, cap);
    else printf("// %ld match(es)\n", matched);
    return 0;
}

// ---- findstr ------------------------------------------------------------------
// Bridge semantics: defined strings containing <pattern> (case-insensitive), each with
// up to 10 referencing instructions and their containing function.
static int RunFindStr(int argc, char** argv) {
    Args a = ParseArgs(argc, argv);
    int minLen = 3;
    for (int i = 2; i + 1 < argc; ++i) if (std::string(argv[i]) == "--min") minLen = (std::max)(1, atoi(argv[i + 1]));
    // --min's value got collected as a positional; drop it.
    { std::vector<std::string> p; for (size_t i = 0; i < a.pos.size(); ++i) { bool isMinVal = false;
        for (int j = 2; j + 1 < argc; ++j) if (std::string(argv[j]) == "--min" && a.pos[i] == argv[j + 1]) isMinVal = true;
        if (!isMinVal) p.push_back(a.pos[i]); } a.pos = p; }
    if (a.pos.size() < 2) { std::cerr << "usage: reverseme findstr <module> <pattern...> [--max N=100] [--refs N=10] [--min N=3] [--dll <path>]\n"; return rmhelp::UsageHint("findstr"); }
    Target t; if (!Open(a.pos[0], a.dll, t, false)) return 2;
    std::string pattern; for (size_t i = 1; i < a.pos.size(); ++i) { if (!pattern.empty()) pattern += " "; pattern += a.pos[i]; }
    std::string pl = LowerCopy(pattern);
    long cap = a.max < 0 ? 1000000 : (a.max ? a.max : 100);
    std::vector<FoundStr> hits;
    ScanPeStrings(t.g.img, t.g.secs, t.g.base, minLen, true, true, false, pl, 0, hits, "");
    std::sort(hits.begin(), hits.end(), [](const FoundStr& x, const FoundStr& y) { return x.rva < y.rva; });
    size_t total = hits.size(); if ((long)hits.size() > cap) hits.resize((size_t)cap);
    std::unordered_set<uint32_t> ts; for (auto& h : hits) ts.insert(h.rva);
    auto refs = ScanCodeRefs(t, ts, false, true);
    std::map<uint32_t, std::vector<const Ref*>> by; for (auto& r : refs) by[r.target].push_back(&r);
    // R7: strings reached through data records ({char* expr; char* file; int line} asserts,
    // format/registration tables). Code `lea`s the RECORD; follow string <- record <- code,
    // and one more hop (record <- table <- code). Reported separately, marked indirect.
    struct Ind { uint32_t site, rec, slot; int k, level; std::string kind; };
    std::map<uint32_t, std::vector<Ind>> ind;                 // string rva -> indirect code sites
    size_t nInd = 0;
    if (!a.noIndirect) {
        uint32_t imgEnd = 0; for (auto& sc : t.g.secs) imgEnd = (std::max)(imgEnd, sc.va + (std::max)(sc.vs, sc.rs));
        auto isPtr = [&](uint64_t v) { return v >= t.g.base && v < t.g.base + imgEnd; };
        // slots in data holding a pointer to one of `want`: value rva -> slot rvas
        auto dataSlots = [&](const std::unordered_set<uint32_t>& want) {
            std::vector<std::pair<uint32_t, uint32_t>> out;                         // (slot, target)
            for (auto& sc : t.g.secs) {
                if ((sc.ch & 0x20000000u) || !(sc.ch & 0x40u) || !sc.rs || (size_t)sc.rp >= t.g.img.size()) continue;
                size_t n = (std::min)((size_t)sc.rs, t.g.img.size() - sc.rp) & ~(size_t)7;
                const uint8_t* d = &t.g.img[sc.rp];
                for (size_t i = 0; i + 8 <= n; i += 8) { uint64_t v; std::memcpy(&v, d + i, 8);
                    if (isPtr(v) && want.count((uint32_t)(v - t.g.base))) out.push_back({ sc.va + (uint32_t)i, (uint32_t)(v - t.g.base) }); }
            }
            return out; };
        auto qwordIsPtr = [&](uint32_t rva) { uint64_t w = 0; return t.rd(rva, &w, 8) && isPtr(w); };
        // record bases for a slot: slot-k, k=0/8/16, when every qword in [base,slot) is a pointer
        auto recBases = [&](uint32_t slot, std::vector<std::pair<uint32_t, int>>& rb) {
            rb.clear(); for (int k = 0; k <= 16; k += 8) { if ((uint32_t)k > slot) break;
                bool ok = true; for (int j = 8; j <= k && ok; j += 8) ok = qwordIsPtr(slot - j);
                if (!ok) break; rb.push_back({ slot - k, k }); } };
        std::vector<std::pair<uint32_t, int>> rb;
        std::map<uint32_t, std::vector<std::tuple<uint32_t, uint32_t, int>>> recOf;   // record -> (string, slot, k)
        for (auto& sl : dataSlots(ts)) { recBases(sl.first, rb); for (auto& r : rb) recOf[r.first].push_back({ sl.second, sl.first, r.second }); }
        std::unordered_set<uint32_t> recs; for (auto& kv : recOf) recs.insert(kv.first);
        // level 2: tables pointing at those records
        std::map<uint32_t, std::vector<std::pair<uint32_t, int>>> tabOf;               // table base -> (record, k)
        if (recs.size() <= 20000) for (auto& sl : dataSlots(recs)) { recBases(sl.first, rb); for (auto& r : rb) tabOf[r.first].push_back({ sl.second, r.second }); }
        std::unordered_set<uint32_t> all = recs; for (auto& kv : tabOf) all.insert(kv.first);
        for (auto& r : ScanCodeRefs(t, all, false, true)) {
            auto ro = recOf.find(r.target);
            if (ro != recOf.end()) for (auto& x : ro->second) { ind[std::get<0>(x)].push_back({ r.site, r.target, std::get<1>(x), std::get<2>(x), 1, r.kind }); ++nInd; }
            auto to = tabOf.find(r.target);
            if (to != tabOf.end()) for (auto& tr : to->second) { auto r2 = recOf.find(tr.first); if (r2 == recOf.end()) continue;
                for (auto& x : r2->second) { ind[std::get<0>(x)].push_back({ r.site, r.target, tr.first, std::get<2>(x), 2, r.kind }); ++nInd; } }
        }
    }
    printf("// findstr %s ~ \"%s\": %zu string(s)%s, %zu code reference(s), %zu indirect via data record(s)%s\n", t.g.moduleName.c_str(), pattern.c_str(), total,
           total > hits.size() ? (" (showing " + std::to_string(hits.size()) + "; --max N)").c_str() : "", refs.size(), nInd,
           a.noIndirect ? " [--direct: not searched]" : "");
    for (auto& h : hits) {
        std::string disp; for (char c : h.text) { if (c == '\n') disp += "\\n"; else if (c == '\r') disp += "\\r"; else disp += c; }
        if (disp.size() > 80) disp = disp.substr(0, 77) + "...";
        printf("  %s  \"%s\"   [%s %s]\n", Hex(h.va).c_str(), disp.c_str(), h.enc, ModOff(t, h.rva).c_str());
        auto it = by.find(h.rva); int n = 0;
        if (it != by.end()) for (auto* r : it->second) { if (n++ >= a.refs) { printf("      ... +%zu more (--refs N)\n", it->second.size() - a.refs); break; }
            uint32_t f = t.fnOf(r->site);
            printf("      <- %s", Hex(t.g.base + r->site).c_str());
            if (f) printf("  in  %s", t.nameOf(f).c_str());
            printf("   [%s]\n", r->kind.c_str()); }
        auto ii = ind.find(h.rva); int m = 0;
        if (ii != ind.end()) for (auto& x : ii->second) { if (m++ >= a.refs) { printf("      ... +%zu more indirect (--refs N)\n", ii->second.size() - a.refs); break; }
            uint32_t f = t.fnOf(x.site);
            printf("      <~ %s", Hex(t.g.base + x.site).c_str());
            if (f) printf("  in  %s", t.nameOf(f).c_str());
            char fld[32] = ""; if (x.k) snprintf(fld, sizeof fld, " field +0x%X", x.k);
            if (x.level == 1) printf("   [%s; indirect: via record %s%s]\n", x.kind.c_str(), ModOff(t, x.rec).c_str(), fld);
            else printf("   [%s; indirect: via table %s -> record %s%s]\n", x.kind.c_str(), ModOff(t, x.rec).c_str(), ModOff(t, x.slot).c_str(), fld); }
        printf("\n");
    }
    return 0;
}

// ---- label --------------------------------------------------------------------
// The bridge renamed the Ghidra function containing <addr>; natively the name goes into
// the annotation store (by=label), which every verb's name lookup already reads.
static int RunLabel(int argc, char** argv) {
    Args a = ParseArgs(argc, argv);
    if (a.pos.size() < 3) { std::cerr << "usage: reverseme label <module>+<rva> <label> | label <module> <addr|name> <label> [--dll <path>]\n"
                                         "   writes the name into the annotation store (by=label); `tag --name` is the full-record form\n"; return rmhelp::UsageHint("label"); }
    Target t; if (!Open(a.pos[0], a.dll, t, true)) return 2;
    std::string label = a.pos.back();
    uint32_t rva = 0;
    if (!t.resolve(a.pos[1], rva)) { std::cerr << "[ERROR] can't resolve '" << a.pos[1] << "'\n"; return 1; }
    uint32_t f = t.fnOf(rva);
    uint32_t at = f ? f : rva;                    // like the bridge: a code address names its function
    auto cur = annot::Load(t.sha);
    annot::Record r; auto it = cur.find(at); std::string prior;
    if (it != cur.end()) { r = it->second; prior = r.name; }
    // A rename is a NEW claim: the overwritten record's confidence and evidence described the
    // OLD name (and carried an import path); keeping them misattributed the new name.
    if (prior != label) {
        std::string priorBy = r.by;
        r.confidence = "high";
        r.evidence = prior.empty() ? "hand label" : ("hand label; replaced '" + prior + "'" + (priorBy.empty() ? "" : " (by " + priorBy + ")"));
    }
    r.rva = at; r.module = t.g.moduleName; r.name = label; r.by = "label"; r.ts = annot::NowStamp();
    std::string err; if (!annot::Append(t.sha, r, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    printf("labeled %s (%s) -> %s%s\n", ModOff(t, at).c_str(), Hex(t.g.base + at).c_str(), label.c_str(),
           prior.empty() || prior == label ? "" : ("   (was '" + prior + "')").c_str());
    if (f && f != rva) printf("// note: %s is inside the function at %s; the function start was labeled (as the Ghidra bridge did).\n", ModOff(t, rva).c_str(), ModOff(t, f).c_str());
    printf("// build %s…  store: annotation store (shown by func/callers/funcs/find)\n", t.sha.substr(0, 16).c_str());
    return 0;
}

} // namespace nbridge
