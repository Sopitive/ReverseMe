// EmitWrite.cpp — writes the source tree and is the `emit` entry point.
#include "EmitLayout.h"
#include "EmitBytes.h"
#include "dc/Bridge.h"
#include "dc/Dc.h"
#include "types/Db.h"
#include "Syms.h"
#include <regex>
#include <chrono>
#include <cmath>
#include <algorithm>
#include <cstring>
#include <filesystem>
#ifdef _WIN32
#include "compat/win/rm_win_extra.h"
#endif
#include <fstream>
#include <iterator>
#include <set>
#include <capstone/capstone.h>

namespace emitall {

int CompileTree(Model& m, const Options& o);   // EmitCompile.cpp

static std::string HexOf(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }
static std::string VA(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

// Keep the public ABI. A small entry function reads the original caller's
// home area before the private implementation can use it for register saves.
static std::string CaptureIncomingHome(const std::string& gen, uint32_t rva, std::string& declarations) {
    if (gen.find("__RM_CAPTURE_HOME(") == std::string::npos ||
        gen.find("ReturnAddress(") != std::string::npos || gen.find("_alloca(") != std::string::npos)
        return gen;
    size_t body = gen.find("\n{\n");
    if (body == std::string::npos) return gen;
    std::string sig = gen.substr(0, body);
    static const std::regex signature(R"(^((?:unsigned |signed )?(?:void|char|short|int|long|__int(?:8|16|32|64)|float|double)) __fastcall \w+\(([^()]*)\)$)");
    std::smatch decl;
    if (!std::regex_match(sig, decl, signature)) return gen;
    const std::string ret = decl[1], params = decl[2];
    // Forward ordinary register parameters only, leaving one register for the captured value.
    static const std::regex param(R"((?:const |unsigned |signed )*(?:char|short|int|long|__int(?:8|16|32|64)|_BYTE|_WORD|_DWORD|_QWORD|_UNKNOWN|float|double|void)[ *]+(a[0-9]+))");
    std::vector<std::string> names;
    if (params != "void") {
        size_t start = 0;
        while (start < params.size()) {
            size_t end = params.find(',', start);
            std::string part = params.substr(start, end - start);
            part.erase(0, part.find_first_not_of(' '));
            std::smatch match;
            if (names.size() == 3 || !std::regex_match(part, match, param)) return gen;
            names.push_back(match[1]);
            if (end == std::string::npos) break;
            start = end + 1;
        }
    }
    static const std::regex load(R"(\*\((_(?:BYTE|WORD|DWORD|QWORD)) \*\)__RM_CAPTURE_HOME\(([0-9]+)\))");
    std::string inner = gen.substr(body);
    std::smatch match;
    if (!std::regex_search(inner, match, load)) return gen;
    std::string read = match[0], type = match[1];
    size_t pos;
    while ((pos = inner.find(read)) != std::string::npos) inner.replace(pos, read.size(), "rm_home_value");
    if (inner.find("__RM_CAPTURE_HOME(") != std::string::npos) return gen;
    std::string args;
    for (const auto& n : names) args += n + ", ";
    std::string helper = "rm_home_body_" + HexOf(rva);
    std::string privateSig = "static __declspec(noinline) " + ret + " __fastcall " + helper + "(" +
                             (names.empty() ? "" : params + ", ") + type + " rm_home_value)";
    declarations += privateSig + ";\n";
    return sig + "\n{\n  " + (ret == "void" ? "" : "return ") + helper + "(" + args + read + ");\n}\n\n" +
           privateSig + inner;
}

// Well-known CRT functions dc reliably uses as a pointer: it emits `p = strchr(..)` and
// `return memset(..)` uncast, so an `__int64` declaration makes those a hard "incompatible integer to
// pointer conversion". Declaring them `void *` (K&R, so arity is still unchecked) matches dc and keeps
// the tree compiling. NOTE this cannot be perfect from the name alone: the same function's result is a
// pointer where one variable holds it and an __int64 where another does (dc types the variable from all
// its uses). `wcspbrk` is the one excluded for that reason (dc stores it in an __int64, so a `void *`
// declaration would instead break with "pointer to integer conversion"). The general fix would be a
// cast at the use site in dc; this name set covers the cases that occur in practice without regressing.
static bool IsPtrRetCrt(const std::string& n) {
    static const std::unordered_set<std::string> s = {
        "memset","memcpy","memmove","memchr","malloc","calloc","realloc","_recalloc","_expand",
        "_aligned_malloc","_aligned_realloc","_aligned_offset_malloc","getenv","_wgetenv",
        "strcpy","strncpy","strcat","strncat","strchr","strrchr","strstr","strpbrk","strtok","mbschr",
        "strdup","_strdup","wcscpy","wcsncpy","wcscat","wcsncat","wcschr","wcsrchr","wcsstr","wcstok",
        "_wcsdup","wmemset","wmemcpy","wmemmove","wmemchr","bsearch","_lfind","_lsearch" };
    return s.count(n) != 0;
}

// One element's initial bytes. A 16-byte element is the _OWORD struct under MSVC ({ lo, hi }) and
// clang's unsigned __int128, which a brace list would initialise from `lo` alone: a shifted constant.
static std::string ElemLit(const uint8_t* p, uint32_t size, bool msvc) {
    char b[80];
    switch (size) {
    case 1: snprintf(b, sizeof b, "0x%X", p[0]); return b;
    case 2: { uint16_t v; memcpy(&v, p, 2); snprintf(b, sizeof b, "0x%X", v); return b; }
    case 4: { uint32_t v; memcpy(&v, p, 4); snprintf(b, sizeof b, "0x%X", v); return b; }
    case 8: { uint64_t v; memcpy(&v, p, 8); snprintf(b, sizeof b, "0x%llXull", (unsigned long long)v); return b; }
    default: {
        uint64_t lo, hi; memcpy(&lo, p, 8); memcpy(&hi, p + 8, 8);
        if (msvc) snprintf(b, sizeof b, "{ 0x%llXll, 0x%llXll }", (unsigned long long)lo, (unsigned long long)hi);
        else snprintf(b, sizeof b, "((_OWORD)0x%llXull << 64 | 0x%llXull)", (unsigned long long)hi, (unsigned long long)lo);
        return b;
    }
    }
}

// A float/double object's initial value as a literal of its own type, bit for bit: an integer literal
// (the bytes as `0x3F800000`) would be converted numerically. clang: a hex float, or __builtin_inf /
// __builtin_nan / __builtin_nans with the payload (every bit kept). MSVC: the shortest decimal that
// round-trips (exact for every finite value); inf / NaN as overflowing constant expressions (NaN
// payloads are not kept: MSVC has no constant NaN with a payload).
static std::string FloatLit(const uint8_t* p, uint32_t size, bool msvc) {
    uint64_t bits = 0;
    memcpy(&bits, p, size);
    bool f = size == 4;
    double v;
    if (f) { float x; memcpy(&x, p, 4); v = x; } else memcpy(&v, p, 8);
    const char* suf = f ? "f" : "";
    std::string sign = (bits >> (f ? 31 : 63)) & 1 ? "-" : "";
    if (std::isnan(v) || std::isinf(v)) {
        if (msvc) return std::isnan(v) ? "(" + sign + "(1e300 * 1e300 * 0.0))" : "(" + sign + "(1e300 * 1e300))";
        uint64_t mant = bits & (f ? 0x7FFFFFull : 0xFFFFFFFFFFFFFull), quiet = f ? 1ull << 22 : 1ull << 51;
        if (!mant) return "(" + sign + "__builtin_inf" + suf + "())";
        char b[48];
        snprintf(b, sizeof b, "(%s__builtin_nan%s%s(\"0x%llX\"))", sign.c_str(), mant & quiet ? "" : "s", suf,
                 (unsigned long long)(mant & quiet ? mant & ~quiet : mant));
        return b;
    }
    char b[48];
    // %.9g spells FLT_MAX 3.40282347e+38, a hair over it as a decimal: MSVC 19.16 rejects it (C2177), later ones round it
    if (msvc && f && std::fabs(v) == 3.4028234663852886e+38) snprintf(b, sizeof b, v < 0 ? "-3.4028234663852886e+38" : "3.4028234663852886e+38");
    else if (msvc) snprintf(b, sizeof b, f ? "%.9g" : "%.17g", v);
    else snprintf(b, sizeof b, "%a", v);
    std::string t = b;
    if (t.find_first_of(".ep") == std::string::npos) t += ".0";
    return t + suf;
}

static std::string CString(const std::string& s) {
    std::string o = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
        else if (c >= 0x20 && c < 0x7F) o += (char)c;
        else { char b[8]; snprintf(b, sizeof b, "\\%03o", c); o += b; }
    }
    return o + "\"";
}

// MSVC spelling of a prototype: no 128-bit integer (a 16-byte value is the _OWORD struct), and an
// unprototyped `T f();` takes any arguments in C++ too
static std::string MsvcDecl(std::string d) {
    // (an imported prototype's `unsigned __int128` arrives as the identifier `unsigned___int128` -- spaces made underscores)
    d = std::regex_replace(d, std::regex(R"(\bunsigned_+__int128\b)"), "_OWORD");
    for (const char* t : { "unsigned __int128", "__int128" })
        for (size_t p; (p = d.find(t)) != std::string::npos;) d.replace(p, strlen(t), "_OWORD");
    if (d.size() >= 3 && d.compare(d.size() - 3, 3, "();") == 0) d.replace(d.size() - 3, 3, "(__RM_ANY);");
    return MsvcVoidPtr(d);
}

// Makefile for --target msvc: cl per file, C++ by default; each file gets the flags of the --flags-map
// region most of its functions sit in, and /Gs0 when most of its framed functions probe small frames
// (only /Gs0 makes `mov eax, N; call __chkstk; sub rsp, rax` for N < 4096). manifest.jsonl has each
// function's own (a per-function builder reads it there).
std::string Model::msvcMakefile() {
    std::map<std::string, std::vector<uint32_t>> files;
    for (auto& [r, f] : fns) if (!leftOut.count(r)) files[group[r]].push_back(r);
    std::string per, notes;
    std::set<std::string> tags;
    for (auto& [gname, rs] : files) {
        std::map<std::string, int> byFlags;
        int small = 0, plain = 0, eha = 0;
        for (uint32_t r : rs) {
            const FnFacts& ff = facts[r];
            ++byFlags[ff.opt];
            eha += ff.eha;
            if (ff.probe && ff.probe < 4096) ++small;
            else if (!ff.probe && ff.frame && ff.frame < 4096) ++plain;
        }
        auto best = std::max_element(byFlags.begin(), byFlags.end(), [](auto& a, auto& b) { return a.second < b.second; });
        std::string fl = best->first;
        if (small > plain && fl.find("/Gs0") == std::string::npos) fl += fl.empty() ? "/Gs0" : " /Gs0";
        {   // one language and one tag per file (splitGroupsByRegion): the compiler for the file's tag is $(MSVC_CL_<tag>)
            const FnFacts& f0 = facts[rs[0]];
            if (!f0.lang.empty()) per += "obj/src/" + gname + ".obj: FILE_LANG = " + (f0.lang == "c" ? "$(MSVC_LANG_C)" : "/TP") + "\n";
            if (!f0.tag.empty()) {
                std::string t;
                for (char ch : f0.tag) t += isalnum((unsigned char)ch) || ch == '.' || ch == '+' || ch == '-' ? ch : '_';
                per += "obj/src/" + gname + ".obj: FILE_TAG = " + t + "\n";
                tags.insert(t);
            }
        }
        int sync = 0;   // the EH tables say which model it was: /EHs (only calls throw) or /EHa
        if (im) for (uint32_t r : rs) sync += dc::SyncEh(*im, r);
        const std::string eh = sync ? "/EHs" : "/EHa";
        if (eha || sync) fl += (fl.empty() ? "" : " ") + eh;   // (only adds unwind state where a function has something to unwind)
        if (!fl.empty()) per += "obj/src/" + gname + ".obj: FILE_FLAGS = " + fl + "\n";
        if (eha && eha < (int)rs.size())
            notes += "# src/" + gname + ".c: " + std::to_string(eha) + " of " + std::to_string(rs.size()) + " functions open with the unwind-state store (manifest \"eha\"); the file gets " + eh + "\n";
        if (byFlags.size() > 1) {
            notes += "# src/" + gname + ".c mixes regions:";
            for (auto& [f, n] : byFlags) notes += " " + std::to_string(n) + " x " + (f.empty() ? "(none)" : f) + ";";
            notes += "\n";
        }
        if (small && plain) notes += "# src/" + gname + ".c: " + std::to_string(small) + " functions probe a small frame, " + std::to_string(plain) + " do not\n";
    }
    std::string tagList;
    if (!tags.empty()) {
        tagList = "# a file whose region has a `tag` uses the compiler $(MSVC_CL_<tag>) when set (a newer cl for a library):\n#  ";
        for (auto& t : tags) tagList += " MSVC_CL_" + t + "=<path to cl>";
        tagList += "\n";
    }
    return "# Generated by `reverseme emit --target msvc`: every src/*.c and globals.c into obj/ with MSVC (`make -j`).\n"
           "# The tree compiles as C++ (MSVC_LANG=/TP, the default; MSVC 19.16 and later) or as C11\n"
           "# (MSVC_LANG=\"/TC /std:c11\", 19.28 and later) with nothing else: no /Zc:preprocessor, no extra flags.\n"
           "# cl needs the compiler's own include path: <intrin.h>, <stdarg.h>, <malloc.h> and the SDK's CRT headers\n"
           "# (a VS developer prompt sets INCLUDE; a wrapper script must set INCLUDE and LIB). A toolchain folder\n"
           "# without them stops at `#include <intrin.h>`.\n"
           "# MSVC_CL may be a wrapper (e.g. a script that runs cl.exe under wine). Not `CL`: cl.exe reads that\n"
           "# environment variable as extra options.\n"
           "# thread-local variables (rm_tls_*): C++ in a newer cl (19.2x) adds a thread-guard check to each access;\n"
           "# `make TLS_FLAGS=/Zc:tlsGuards-` turns it off (cl 19.16 has no such option and no guard)\n"
           "# regions with a language (--flags-map `lang` column) build as C with MSVC_LANG_C (cl 19.28 and later)\n"
           "# the original's toolset and optimisation, as emit read them from the image (" + (msvcGuess.empty() ? std::string("nothing to go on") : msvcGuess) + "):\n"
           "# `reverseme msvcbuild` runs the toolset MSVC_VER names through the wine wrapper unless --msvc-ver / RM_MSVC_VER says otherwise\n"
           "MSVC_VER ?= " + msvcVer + "\n"
           + (msvcBuild.clBuild ? "# exact builds (Rich header): cl " + std::to_string(msvcBuild.clBuild) + ", link " + std::to_string(msvcBuild.linkBuild) +
                 "; every compiler build: " + msvcBuild.mix + "\n"
                 "# (other builds than cl's are other objects: static libraries, the CRT -- only cl's own build reproduces the main code)\n"
                 "# link-time code generation: " + (msvcBuild.ltcgLink ? std::string("the link ran LTCG (POGO \"GCTL\") over ") + std::to_string(msvcBuild.ltcgObjs) +
                 " /GL object(s); every other object was compiled normally -- the tree is built without /GL" : std::string("none (no /GL objects, no POGO \"GCTL\")")) + "\n"
                 + (msvcBuild.features.empty() ? std::string() : "# compile features (VC_FEATURE): " + msvcBuild.features + "\n") +
                 "# `reverseme msvcbuild` warns when the cl it runs is another build than MSVC_CL_BUILD\n"
                 "MSVC_CL_BUILD ?= " + std::to_string(msvcBuild.clBuild) + "\nMSVC_LINK_BUILD ?= " + std::to_string(msvcBuild.linkBuild) + "\n" : std::string()) +
           "MSVC_CL ?= cl\nMSVC_LANG ?= /TP\nMSVC_LANG_C ?= /TC /std:c11\nCFLAGS ?= " + msvcOpt + " /Gy /Oi /fp:precise /GF /GS /Ob1\nTLS_FLAGS ?=\n"
           + tagList +
           "SRCS = $(wildcard src/*.c) globals.c\nOBJS = $(patsubst %.c,obj/%.obj,$(SRCS))\n\n"
           "all: $(OBJS)\n\n"
           "# per-file flags: the --flags-map region (manifest.jsonl \"opt\"), /Gs0 for stack probes (\"probe\") and /EHs or /EHa (what the EH tables say)\n" + per + notes +
           "\nobj/%.obj: %.c externs.h prelude.h\n\t@mkdir -p $(dir $@)\n"
           "\t$(or $(MSVC_CL_$(FILE_TAG)),$(MSVC_CL)) /nologo /c $(or $(FILE_LANG),$(MSVC_LANG)) /W0 $(CFLAGS) $(TLS_FLAGS) $(FILE_FLAGS) /Fo$@ $<\n\n.PHONY: all\n" + dllMakeRules();
}

// The block offsets a function's machine code loads as `mov r32, N` (N small): MSVC loads a thread-local variable's
// section offset that way (a SECREL immediate) and reaches a member of it through the displacement (`[block + r + 18h]`).
// dc folds the two; MsvcTls splits them again at the offset the original loaded, so cl emits the same immediate + disp.
static void TlsOffsetsLoaded(const dc::Image& im, uint64_t base, uint32_t rva, std::set<int64_t>& out) {
    csh cs;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return;
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn* ci = cs_malloc(cs);
    for (auto [b, e] : im.fragmentsOf(rva)) {
        if (e <= b || !im.valid(b, e - b)) continue;
        const uint8_t* p = im.ptr(b); size_t left = e - b; uint64_t addr = base + b;
        while (left && cs_disasm_iter(cs, &p, &left, &addr, ci)) {
            if (ci->id != X86_INS_MOV || ci->detail->x86.op_count != 2) continue;
            const cs_x86_op& d = ci->detail->x86.operands[0];
            const cs_x86_op& v = ci->detail->x86.operands[1];
            if (d.type == X86_OP_REG && d.size == 4 && v.type == X86_OP_IMM && v.imm >= 0 && v.imm < 0x100000) out.insert(v.imm);
        }
    }
    cs_free(ci, 1);
    cs_close(&cs);
}

// ---- hand edits: a function changed in src/<group>.c (in Visual Studio or any editor) since emit wrote it
// Each block of a source file is `/* 0x<VA>  [how] */`, annotation lines (comments, RM_PROBE / RM_EHA / RM_GS macros), then
// the definition. Against emit's own copy of the file (.rm/generated/<group>.c), a block whose text changed is the user's: its
// definition goes to edits/<RVA>.c (and the definition emit had written, the base, to edits/<RVA>.base.c unless one exists),
// where the writer below takes it from -- so an edit survives every later decompile / emit.
static std::map<uint64_t, std::string> SplitBlocks(const std::string& text) {
    std::map<uint64_t, std::string> out;
    uint64_t cur = 0; std::string body;
    size_t p = 0;
    while (p <= text.size()) {
        size_t e = text.find('\n', p); if (e == std::string::npos) e = text.size();
        std::string l = text.substr(p, e - p);
        if (l.compare(0, 5, "/* 0x") == 0 && l.find("  [") != std::string::npos) {
            if (cur) out[cur] = body;
            cur = strtoull(l.c_str() + 3, nullptr, 16); body.clear();
        } else if (cur) body += l + "\n";
        if (e == text.size()) break;
        p = e + 1;
    }
    if (cur) out[cur] = body;
    return out;
}
static std::string DefinitionOf(const std::string& block) {
    std::string out; bool def = false;
    size_t p = 0;
    while (p < block.size()) {
        size_t e = block.find('\n', p); if (e == std::string::npos) e = block.size();
        std::string l = block.substr(p, e - p);
        p = e + 1;
        if (!def) {
            bool annot = (l.compare(0, 3, "/* ") == 0 && l.size() >= 2 && l.compare(l.size() - 2, 2, "*/") == 0) || l.compare(0, 9, "RM_PROBE(") == 0 ||
                         l == "RM_EHA" || l.compare(0, 6, "RM_GS(") == 0 || l == "RM_GS_STRICT_ON";
            if (annot) continue;
            def = true;
        }
        if (l == "RM_GS_STRICT_OFF") break;
        if (IsInlineNote(l)) continue;
        out += l + "\n";
    }
    while (out.size() >= 2 && out.compare(out.size() - 2, 2, "\n\n") == 0) out.pop_back();
    return out;
}
size_t CaptureHandEdits(const std::string& d, uint64_t base) {
    std::error_code ec;
    size_t n = 0;
    for (auto& e : std::filesystem::directory_iterator(d + "/src", ec)) {
        if (e.path().extension() != ".c") continue;
        std::string now, was;
        if (!ReadFile(e.path().string(), now) || !ReadFile(d + "/.rm/generated/" + e.path().filename().string(), was) || now == was) continue;
        auto a = SplitBlocks(was), b = SplitBlocks(now);
        for (auto& [va, txt] : b) {
            auto it = a.find(va);
            if (it == a.end() || it->second == txt || va < base) continue;
            std::string def = DefinitionOf(txt);
            if (def.find_first_not_of(" \t\r\n") == std::string::npos || def == DefinitionOf(it->second)) continue;   // only comments changed
            char hx[16]; snprintf(hx, sizeof hx, "%08X", (uint32_t)(va - base));
            std::filesystem::create_directories(d + "/edits", ec);
            std::string basePath = d + "/edits/" + hx + ".base.c";
            if (!std::filesystem::exists(basePath)) WriteFile(basePath, DefinitionOf(it->second));
            WriteFile(d + "/edits/" + hx + ".c", def);
            ++n;
        }
    }
    return n;
}

// ---- carrying an edit over to changed output: base (what emit wrote when the edit began) -> edit and base -> new, merged by line
std::vector<std::string> LinesOf(const std::string& t) {
    std::vector<std::string> v; size_t p = 0;
    while (p < t.size()) { size_t e = t.find('\n', p); if (e == std::string::npos) e = t.size(); v.push_back(t.substr(p, e - p)); p = e + 1; }
    while (!v.empty() && v.back().empty()) v.pop_back();
    return v;
}
// a[i] stays b[m[i]] (-1: changed), by the longest common subsequence
std::vector<int> KeptLines(const std::vector<std::string>& a, const std::vector<std::string>& b) {
    std::vector<int> m(a.size(), -1);
    size_t lo = 0, ea = a.size(), eb = b.size();
    while (lo < ea && lo < eb && a[lo] == b[lo]) { m[lo] = (int)lo; ++lo; }
    while (ea > lo && eb > lo && a[ea - 1] == b[eb - 1]) { --ea; --eb; m[ea] = (int)eb; }
    const size_t n = ea - lo, w = eb - lo;
    if (!n || !w || n * w > 16000000) return m;
    std::vector<uint16_t> t((n + 1) * (w + 1), 0);
    auto at = [&](size_t i, size_t j) -> uint16_t& { return t[i * (w + 1) + j]; };
    for (size_t i = n; i-- > 0;) for (size_t j = w; j-- > 0;)
        at(i, j) = a[lo + i] == b[lo + j] ? (uint16_t)(at(i + 1, j + 1) + 1) : std::max(at(i + 1, j), at(i, j + 1));
    for (size_t i = 0, j = 0; i < n && j < w;) {
        if (a[lo + i] == b[lo + j]) { m[lo + i] = (int)(lo + j); ++i; ++j; }
        else if (at(i + 1, j) >= at(i, j + 1)) ++i; else ++j;
    }
    return m;
}
// false: both changed the same lines (differently)
static bool Merge3(const std::string& base, const std::string& edit, const std::string& now, std::string& out) {
    const auto b = LinesOf(base), x = LinesOf(edit), y = LinesOf(now);
    const auto mx = KeptLines(b, x), my = KeptLines(b, y);
    out.clear();
    size_t i = 0, p = 0, q = 0;
    while (i < b.size() || p < x.size() || q < y.size()) {
        if (i < b.size() && mx[i] == (int)p && my[i] == (int)q) { out += b[i] + "\n"; ++i; ++p; ++q; continue; }
        size_t j = i;   // the next line all three share
        while (j < b.size() && (mx[j] < (int)p || my[j] < (int)q)) ++j;
        const size_t px = j < b.size() ? (size_t)mx[j] : x.size(), qy = j < b.size() ? (size_t)my[j] : y.size();
        const std::vector<std::string> cb(b.begin() + i, b.begin() + j), cx(x.begin() + p, x.begin() + px), cy(y.begin() + q, y.begin() + qy);
        const auto& take = cx == cb || cx == cy ? cy : cx;
        if (cx != cb && cy != cb && cx != cy) return false;
        for (auto& l : take) out += l + "\n";
        i = j; p = px; q = qy;
    }
    return true;
}
// The declaration lines of a definition (up to its `{`): what callers and the header must agree with.
static std::string HeadOf(const std::string& def) { size_t p = def.find("\n{"); return def.substr(0, p == std::string::npos ? def.size() : p); }
// every function the edit calls is still called by that name in the new output (a callee can be renamed, or become an import's name)
static bool SameCallees(const std::string& edit, const std::string& now) {
    for (size_t p = 0; (p = edit.find("sub_", p)) != std::string::npos;) {
        size_t e = p + 4; while (e < edit.size() && isxdigit((unsigned char)edit[e])) ++e;
        if (now.find(edit.substr(p, e - p)) == std::string::npos) return false;
        p = e;
    }
    return true;
}
// auto-fix wrote this edit (its result file holds the same definition): it can be searched for again on the new C
static bool FromAutoFix(const std::string& d, uint64_t va, const std::string& edit) {
    char hx[24]; snprintf(hx, sizeof hx, "%llX", (unsigned long long)va);
    const auto e = LinesOf(edit);
    for (const char* sub : { "/autovar/", "/autovar-quick/" }) for (const char* ext : { ".c", ".applied.c" }) {
        std::string t;
        if (ReadFile(d + sub + hx + ext, t) && LinesOf(DefinitionOf(t)) == e) return true;
    }
    return false;
}

// an auto-fix edit that was merged stays auto-fix's own: its result file follows
static void TakeOverAutoFix(const std::string& d, uint64_t va, const std::string& edit, const std::string& merged) {
    if (!FromAutoFix(d, va, edit)) return;
    char hx[24]; snprintf(hx, sizeof hx, "%llX", (unsigned long long)va);
    std::string t;
    for (const char* sub : { "/autovar/", "/autovar-quick/" }) for (const char* ext : { ".c", ".applied.c" })
        if (ReadFile(d + sub + hx + ext, t) && LinesOf(DefinitionOf(t)) == LinesOf(edit)) WriteFile(d + sub + hx + ext, merged);
}

void Model::write(const Options& o) {
    std::string d = o.out;
    std::set<uint32_t> exactNow;   // byte-exact in the last build: their C is right whatever dc prints now
    {
        std::string rows;
        if (ReadFile(d + "/build/rows.json", rows))
            for (size_t p = 0; (p = rows.find("\"va\"", p)) != std::string::npos;) {
                const size_t e = std::min(rows.find("\"va\"", p + 4), rows.size());
                size_t v = rows.find(':', p) + 1; while (v < e && (rows[v] == ' ' || rows[v] == '"')) ++v;
                const uint64_t va = strtoull(rows.c_str() + v, nullptr, 0);
                size_t x = rows.find("\"exact_reloc\"", p);
                if (x < e) { x = rows.find(':', x) + 1; while (rows[x] == ' ') ++x; if (rows[x] == 't' || rows[x] == '1') exactNow.insert((uint32_t)(va - base)); }
                p = e;
            }
    }
    // --target msvc: callees the original's callers keep volatile registers live across (FnFacts::calleeSites) are file-local
    // helpers in the source. MSVC allocates registers ACROSS a call only to a `static` callee of the same file (measured,
    // 19.16 /O1, no /GL: `static` -> rcx/rdx stay live across the call; extern -> rbx/rdi saved). Such a callee whose every
    // C reference is in its own file, with no address in data (64-bit base relocation) and no export, is emitted
    // `static __declspec(noinline)` (noinline: MSVC inlines a static helper even at /Ob1; the original kept it a function)
    std::set<uint32_t> staticFns;
    if (msvc) {
        std::set<uint32_t> cand, esc;
        for (auto& [r, ff] : facts) for (auto& st : ff.calleeSites) cand.insert(st.callee);
        if (im) {
            for (uint32_t site : pe.reloc64) {
                if (!im->valid(site, 8)) continue;
                uint64_t v = im->u64(site);
                if (v >= base && v - base < im->sizeOfImage) esc.insert((uint32_t)(v - base));
            }
            for (auto& e : pe.exports) esc.insert(e.rva);
        }
        std::map<uint32_t, std::set<std::string>> refFiles;
        std::map<uint32_t, uint32_t> aRef;   // one referencing function (its region: language, tag, flags)
        for (auto& [r, f] : fns) for (uint32_t c : f.callees) if (c != r) { refFiles[c].insert(group.count(r) ? group[r] : std::string("?")); aRef.emplace(c, r); }
        for (uint32_t c : cand) {
            if (!fns.count(c) || leftOut.count(c) || esc.count(c) || !group.count(c)) continue;
            auto rf = refFiles.find(c);
            if (rf == refFiles.end() || rf->second.empty()) continue;
            if (rf->second.size() != 1) continue;
            const std::string& g = *rf->second.begin();
            if (g == "?") continue;
            // every C reference in ONE other file: the helper lived in that file in the source (our address-bucket grouping
            // split them) -- move it there, then it is file-local like the rest
            if (g != group[c]) {
                const FnFacts& a = facts[c]; const FnFacts& b = facts[aRef[c]];
                if (a.lang != b.lang || a.tag != b.tag || a.opt != b.opt) continue;   // another build region: the file's flags differ
                group[c] = g; groupHow[c] = "static helper of " + g;
            }
            staticFns.insert(c);
        }
    }
    if (msvc) WriteFile(d + "/prelude.h", PreludeTextMsvc());
    else {   // the clang prelude defines freestanding mem* (MSVC-inlined, no import); suppress each that IS a
             // used import so externs.h's __declspec(dllimport) declaration wins instead of a static definition
        std::string gate;
        for (const char* k : { "memset", "memcpy", "memmove", "memcmp", "memchr" }) {
            for (auto& nm : usedImports)
                if (importName[nm] == k) { gate += "#define RM_IMPORT_" + std::string(k) + "\n"; break; }
        }
        WriteFile(d + "/prelude.h", gate + PreludeText());
    }
    // emit --types writes types.h; a plain emit (no DB, or only the user types) keeps the one a typed
    // `decompile-all --types` left in the directory: its text names the inferred t_*_a1 types
    if (dcbridge::Types() && (!dcbridge::Types()->userOnly || !std::ifstream(d + "/types.h").good()))
        WriteFile(d + "/types.h", dcbridge::Types()->header(false));
    if (msvc) {   // decompile-all wrote types.h for clang: MSVC has no void* arithmetic
        std::string th;
        if (ReadFile(d + "/types.h", th) && th.find("void") != std::string::npos) WriteFile(d + "/types.h", MsvcVoidPtr(th));
    }
    if (msvc) { std::string th; if (ReadFile(d + "/types.h", th)) MsvcSetFieldTypes(th); }
    // ---- thread-local variables (msvc): decided before externs.h, which declares them
    MsvcTlsCtx tls;
    if (msvc) {
        for (auto& [r, ob] : objs) tls.cell[ob.name] = r;
        tls.base = base;
        if (const types::Db* db = dcbridge::Types(); db && db->userTlsIndex() && db->userTls() >= 0) {
            tls.ruleCell = db->userTlsIndex();
            tls.ruleType = db->cName(db->userTls());
        } else {   // the typed text names the block (--types: `*(t_tls **)(gs + idx * 8)`): one struct variable for it
            uint32_t flagged = o.tlsIndex ? (uint32_t)(o.tlsIndex >= base && base ? o.tlsIndex - base : o.tlsIndex) : 0;
            tls.ruleCell = flagged;        // --tls-index-global: the index even where no object carries its name
            std::map<std::pair<std::string, uint32_t>, int> votes;
            for (auto& [r, f] : fns) if (!leftOut.count(r)) MsvcTlsVotes(f.text, tls, votes);
            int best = 0;
            for (auto& [k, n] : votes)
                if (n > best && typeNames.count(k.first)) { best = n; tls.ruleType = k.first; tls.ruleCell = k.second; }
            if (best == 0 && flagged) tls.ruleCell = flagged;
        }
        for (auto& [r, f] : fns) {
            if (leftOut.count(r)) continue;
            tls.used.clear();
            tls.secrel.clear();
            if (im && f.text.find("__readgsqword(0x58)") != std::string::npos) TlsOffsetsLoaded(*im, base, r, tls.secrel);
            std::string t = MsvcTls(f.text, tls);
            if (t == f.text) continue;
            msvcSrc[r] = std::move(t);
            tlsUse[r].assign(tls.used.begin(), tls.used.end());
        }
        tlsSites = tls.sites;
        tlsVars = tls.vars; tlsStructCells = tls.structCells;
    }
    // ---- externs.h
    std::string ex = "/* externs.h — every function, global and import the emitted tree references.\n"
                     " * Generated by `reverseme emit`; do not edit (rerun emit). */\n"
                     "#ifndef RM_EXTERNS_H\n#define RM_EXTERNS_H\n#include \"prelude.h\"\n";
    if (!msvc) ex += "/* types.h from the types DB (src/types, `types` verb) plugs in here once it exists */\n"
                     "#if __has_include(\"types.h\")\n#include \"types.h\"\n#endif\n";
    else if (std::ifstream(d + "/types.h").good()) ex += "#include \"types.h\"\n";   // no __has_include in MSVC 19.16 C
    if (msvc) {   // the classes the catch blocks name: the runtime matches them by name, so an empty one of that name is enough
        std::set<std::pair<std::string, std::string>> types;
        static const std::regex ct("\\n *catch \\((?:const )?(class|struct) ([A-Za-z_0-9:]+)");
        for (auto& [r, f] : fns)
            for (std::sregex_iterator it(f.raw.begin(), f.raw.end(), ct), end; it != end; ++it) types.insert({ (*it)[2].str(), (*it)[1].str() });
        if (!types.empty()) ex += "\n/* ---- exception classes caught by name */\n#ifdef __cplusplus\n";
        for (auto& [q, tag] : types) {
            std::string n = q, open, close;
            for (size_t k; (k = n.find("::")) != std::string::npos; n = n.substr(k + 2)) { open += "namespace " + n.substr(0, k) + " { "; close += " }"; }
            ex += open + tag + " " + n + " { char unused; };" + close + "\n";
        }
        if (!types.empty()) ex += "#endif\n";
    }
    // MSVC: an unprototyped declaration is `T f(__RM_ANY)` (`()` in C, `(...)` in C++), and one whose
    // name MSVC already declares with a real prototype is renamed (EmitMsvc.cpp, MsvcCrtName)
    const char* kr = msvc ? "(__RM_ANY);\n" : "();\n";
    std::set<std::string> crt;
    std::map<std::string, std::string> importRet;   // msvc: the return type each import / undeclared helper is declared with
    std::map<std::string, std::string> importProto;   // msvc: the whole declaration of an import taking a float
    std::string imp = "\n/* ---- imports */\n";
    std::unordered_set<std::string> pre = PreludeNamesForEmit();
    if (msvc) for (auto& n : PreludeNamesOf(PreludeTextMsvc())) pre.insert(n);
    std::set<std::string> declared;
    // /Oi intrinsic forms: no declaration of the tree's (MSVC's <string.h> one is in force) and no rename -- `#define memset
    // __rm_crt_memset` made every constant-size memset / memcpy a real call, where the original's was expanded inline
    // (an unrolled array clear, sub_14094CBA0; the 12-byte struct copies). Their return types still feed the casts.
    static const std::map<std::string, std::string> kMsvcIntrinsicCrt = {
        { "memset", "_UNKNOWN *" }, { "memcpy", "_UNKNOWN *" }, { "memcmp", "int" }, { "strlen", "unsigned __int64" },
        { "strcmp", "int" }, { "strcpy", "char *" }, { "strcat", "char *" } };
    for (auto& nm : usedImports) {
        const std::string& cn = importName[nm];
        if (msvc && kMsvcIntrinsicCrt.count(cn)) { importRet[cn] = kMsvcIntrinsicCrt.at(cn); declared.insert(cn); continue; }
        if (pre.count(cn) || !declared.insert(cn).second) continue;
        std::string rt = dcbridge::ImportRetCType(nm);   // a result narrower than the register (dc's prototype table)
        if (rt.empty() && IsPtrRetCrt(cn)) rt = msvc ? "_UNKNOWN *" : "void *";   // msvc: a byte pointer, like dc's arithmetic on it (`strrchr(..) + 1`; void * is C2036)   // pointer-returning CRT: not __int64 (dc uses the result as a pointer)
        // msvc: an import the original only reaches through a thunk was declared WITHOUT dllimport there (Model::thunkOnlyImports)
        const bool viaThunk = msvc && thunkOnlyImports.count(nm);
        const std::string fp = msvc ? dcbridge::ImportFloatParams(nm) : std::string();
        imp += (viaThunk ? std::string() : std::string("__declspec(dllimport) ")) + (rt.empty() ? std::string("__int64") : rt) + " " + cn + (fp.empty() ? std::string(kr) : fp + ";\n");
        importRet[cn] = rt.empty() ? std::string("__int64") : rt;
        if (!fp.empty()) importProto[cn] = importRet[cn] + " " + cn + fp + ";";
        if (msvc && MsvcCrtName(cn)) crt.insert(cn);
    }
    // identifiers dc prints in call position that nothing defines (printer helpers / unknown):
    // declared K&R so the tree compiles; listed in docs/EMIT.md "printer issues" when they show up
    {
        std::set<std::string> und;
        for (auto& [r, f] : fns) for (auto& w : f.calledIds) {
            if (pre.count(w) || importName.count(w) || (reserved.count(w) && !(msvc && MsvcCrtName(w)))) continue;
            if (w == "RM_TLS") continue;   // types.h (user TLS block, `types <m> set-tls-block`)
            if (w.rfind("_mm", 0) == 0 || w.rfind("_MM_", 0) == 0) continue;   // <immintrin.h> / prelude shims; an unknown one shows as a compile error
            if (msvc && (w.rfind("_fxsave", 0) == 0 || w.rfind("_fxrstor", 0) == 0)) continue;   // <immintrin.h> too: instructions, in no library
            if (msvc && w.rfind("__rm_", 0) == 0) continue;   // the MSVC prelude's pseudo-op forms (__rm_shufps3 ...)
            if (w.size() > 1 && (w[0] == 'v' || w[0] == 'a') && std::all_of(w.begin() + 1, w.end(), ::isdigit)) continue;   // locals / params
            und.insert(w);
        }
        if (!und.empty()) imp += "\n/* ---- undeclared helpers dc printed (no definition known) */\n";
        for (auto& n : kMsvcIntrinsicCrt) if (msvc && und.erase(n.first)) importRet[n.first] = n.second;   // (as above: MSVC's own)
        for (auto& w : und) { const char* urt = IsPtrRetCrt(w) ? (msvc ? "_UNKNOWN *" : "void *") : "__int64"; imp += std::string(urt) + " " + w + kr; importRet[w] = urt; if (msvc && MsvcCrtName(w)) crt.insert(w); }
        undeclared = und;
    }
    if (!crt.empty()) {
        ex += "/* MSVC declares these with real prototypes: the tree's unprototyped declarations take another name\n"
              " * and /alternatename links that name (and its __imp_ pointer) back to the real symbol */\n";
        for (auto& n : crt)
            ex += "#define " + n + " __rm_crt_" + n + "\n#pragma comment(linker, \"/alternatename:__rm_crt_" + n + "=" + n +
                  "\")\n#pragma comment(linker, \"/alternatename:__imp___rm_crt_" + n + "=__imp_" + n + "\")\n";
    }
    if (msvc) {   // /GS: the cookie load and the check call /GS generates are references to these two symbols (vcruntime.h declares them)
        std::map<uint32_t, uint32_t> gs;   // cookie cell -> check function
        for (auto& [r, ff] : facts) if (ff.gsCell && !leftOut.count(r)) gs[ff.gsCell] = ff.gsCheck;
        for (auto& [cell, chk] : gs) {
            auto ob = objs.find(cell);
            bool haveCell = ob != objs.end() && ob->second.utype.empty(), haveChk = fnName.count(chk) != 0;
            ex += "/* /GS (manifest \"gs\"): the compiler's cookie load and check call reference __security_cookie (" + VA(base + cell) + ") and\n"
                  " * __security_check_cookie (" + VA(base + chk) + "); with no CRT cookie object linked they resolve to this tree's copies */\n";
            if (haveCell) ex += "#pragma comment(linker, \"/alternatename:__security_cookie=" + ob->second.name + "\")\n";
            if (haveChk) ex += "#pragma comment(linker, \"/alternatename:__security_check_cookie=" + fnName[chk] + "\")\n";
        }
    }
    if (msvc) ex += "__RM_BEGIN_C   /* C linkage in C++ (cl /TP): symbols keep their C names */\n";
    ex += imp;
    ex += "\n/* ---- data (address, section, size) */\n";
    // Every object sits in globals.S at its original section offset, and each section there starts on .balign 16,
    // so its address keeps the original RVA's phase mod 16. A declaration must not promise more alignment than that:
    // clang takes 16 for any _OWORD/__m128 object AND for every global array of 16+ bytes (x86-64 LargeArrayAlign),
    // so an inlined copy/compare/vector loop over an 8-aligned table gets movaps / a folded pxor -> #GP in the rebuilt
    // DLL (414 such rip-relative sites in haloreach before this). `aligned(N)` on a variable may lower its alignment
    // (only struct members are increase-only), so declare the true alignment where it is below 16.
    auto trueAlign = [&](uint32_t rva) -> std::string {
        if (msvc || (rva & 15) == 0) return std::string();
        return " __attribute__((aligned(" + std::to_string(rva & (0u - rva) & 15) + ")))";
    };
    bool needImageBase = false;
    // --target msvc: a plain data object is an lvalue at its offset in its globals.S block (DataBlockOf, EmitData.cpp: why);
    // globals.c (RM_GLOBALS_C, not part of the link recipe) keeps the separate declarations its definitions need
    std::string blockDecl, blockObjs, blockPlain;
    std::set<std::string> blocks;
    auto blockOf = [&](uint32_t r, const DataObj& ob, std::string& lab, uint32_t& off) {
        return msvc && ob.utype.empty() && !(r != 0 && r < pe.sizeOfHeaders) && DataBlockOf(*this, r, lab, off);
    };
    for (auto& [r, ob] : objs) {
        std::string t = ob.kind == DataObj::Bytes ? "_BYTE" : FormType(ob.form);
        if (linkFix && !msvc && ob.kind != DataObj::Bytes && ob.form == Form::Xmm && (r & 15)) t = "_UOWORD";   // --link: not 16-aligned in the image, so not for movaps
        // An object inside the PE header (e_lfanew, the signature ...) is read from the LIVE header: the code walks
        // the loaded image from it (`__ImageBase + e_lfanew`, then section/directory RVAs read there). globals.S
        // keeps a copy of the ORIGINAL header, whose layout the rebuilt one does not share (e_lfanew 0x168 vs lld's
        // 0x78 in haloreach), so a field read from the copy walks the rebuilt header at the wrong offsets.
        if (r != 0 && r < pe.sizeOfHeaders && ob.utype.empty()) {   // (msvc too: the delay-load helper names imports as `INT rva + &unk_180000002`)
            std::string at = "((char *)&__ImageBase + 0x" + HexOf(r) + ")";
            if (ob.kind == DataObj::Scalar) ex += "#define " + ob.name + " (*(" + t + " *)" + at + ")";
            else {
                uint32_t es = ob.kind == DataObj::Bytes ? 1 : FormSize(ob.form);
                ex += "#define " + ob.name + " (*(" + t + " (*)[" + std::to_string(ob.size / es) + "])" + at + ")";
            }
            ex += "  /* " + VA(base + r) + " PE header (live) " + std::to_string(ob.size) + " */\n";
            needImageBase = true;
            continue;
        }
        std::string lab; uint32_t off = 0;
        bool inBlock = blockOf(r, ob, lab, off);
        if (inBlock) {
            if (blocks.insert(lab).second) blockDecl += "extern _BYTE " + lab + "[];\n";
            std::string at = "(" + lab + " + 0x" + HexOf(off) + ")";
            if (ob.kind == DataObj::Scalar) blockObjs += "#define " + ob.name + " (*(" + t + " *)" + at + ")";
            else {
                uint32_t es = ob.kind == DataObj::Bytes ? 1 : FormSize(ob.form);
                blockObjs += "#define " + ob.name + " (*(" + t + " (*)[" + std::to_string(ob.size / es) + "])" + at + ")";
            }
            blockObjs += "  /* " + VA(base + r) + " " + ob.section + " " + std::to_string(ob.size) + " */\n";
        }
        std::string decl = "extern " + t + " " + ob.name;
        if (ob.kind == DataObj::Array) decl += "[" + std::to_string(ob.size / FormSize(ob.form)) + "]";
        else if (ob.kind == DataObj::Bytes) decl += "[" + std::to_string(ob.size) + "]";
        if (!ob.utype.empty()) {   // user-typed: the raw bytes and the user's view of them
            std::string raw = decl.substr(7 + t.size() + 1 + ob.name.size());
            // (msvc: a `void *` member is the byte pointer the tree uses for void * -- `g + 0x388` on a void * is C2036 in C++)
            std::string ut = msvc && ob.utype == "void *" ? std::string("_UNKNOWN *") : ob.utype;
            ex += "union rm_u_" + ob.name + " { " + t + " raw" + raw + "; " + ut + (ob.uptr ? "" : " ") + "v; };\n";
            ex += "extern union rm_u_" + ob.name + " " + ob.name + "_u" + trueAlign(r) + ";  /* " + VA(base + r) + " " + ob.section + " " + std::to_string(ob.size) +
                  " */\n#define " + ob.name + " (" + ob.name + "_u.v)\n";
            continue;
        }
        (inBlock ? blockPlain : ex) += decl + trueAlign(r) + ";  /* " + VA(base + r) + " " + ob.section + " " + std::to_string(ob.size) + " */\n";
    }
    if (!blocks.empty())
        ex += "#ifndef RM_GLOBALS_C   /* globals.S blocks: each object is an offset into one (EmitData.cpp DataBlockOf: indexed accesses alias) */\n" +
              blockDecl + blockObjs + "#else\n" + blockPlain + "#endif\n";
    else ex += blockPlain;
    if (needImageBase) ex += std::string(msvc ? "__RM_BEGIN_C " : "") + "extern char __ImageBase;" + (msvc ? " __RM_END_C" : "") + "  /* the linker's: the loaded image (PE header objects above read it live) */\n";
    if (msvc && (!tls.vars.empty() || !tls.structCells.empty())) {
        ex += "\n/* ---- thread-local variables: the engine's per-thread block is *(gs:[0x58] + tls_index * 8); a variable at block\n"
              " * offset N is `extern __declspec(thread) T v` (the linker assigns the offset: N in the name is the original's).\n"
              " * rm_tls_<index cell>_<N> is the variable at offset N, rm_tls_<index cell> (user TLS rule) the whole block.\n"
              " * C++ with a newer cl adds a thread-guard check to each access: /Zc:tlsGuards- turns it off. */\n";
        for (auto& [k, t] : tls.vars)
            ex += "extern __declspec(thread) " + t + (t.back() == '*' ? "" : " ") + "rm_tls_" + HexOf(k.first) + "_" + HexOf((uint64_t)k.second) +
                  ";  /* tls index " + VA(base + k.first) + ", block offset 0x" + HexOf((uint64_t)k.second) + " */\n";
        for (uint32_t cell : tls.structCells)
            ex += "extern __declspec(thread) " + tls.ruleType + " rm_tls_" + HexOf(cell) + ";  /* tls index " + VA(base + cell) + ": the block as the user's struct */\n";
    }
    ex += "\n/* ---- functions */\n";
    // a static helper must still have every C reference in its own file now that the grouping is final (a caller moved by a
    // later pass made sub_1809058B0 static in one file and called from another: an unresolved symbol at link)
    if (!staticFns.empty()) {
        std::map<uint32_t, std::set<std::string>> refGroups;   // static helper -> the files its C references are in
        for (auto& [r, f] : fns) for (uint32_t c : f.callees) if (c != r && staticFns.count(c)) refGroups[c].insert(group[r]);
        for (auto it = staticFns.begin(); it != staticFns.end();) {
            auto g = refGroups.find(*it);
            bool foreign = (g != refGroups.end() && (g->second.size() > 1 || *g->second.begin() != group[*it])) || bytesRefs.count(*it);   // (bytes.S calls it too)
            it = foreign ? staticFns.erase(it) : std::next(it);
        }
    }
    for (auto& [r, why] : excluded)
        ex += "/* not emitted: " + VA(base + r) + (fnName.count(r) ? " " + fnName[r] : std::string()) + " -- " + why + " */\n";
    for (auto& [r, why] : leftOut)
        ex += std::string("/* not emitted") + (msvc ? " (MSVC)" : "") + ": " + VA(base + r) + (fnName.count(r) ? " " + fnName[r] : std::string()) + " -- " + why + " */\n";
    // A function kept as original bytes is declared from ITS OWN decompiled text when the tree has it: its callers were
    // printed in the same decompile-all run, against the same summary. protoFor() asks the live summary cache, which any
    // later command (a `func`, a newer build) rewrites: the installed Reach build had 58 byte functions whose declaration
    // no longer matched their C callers (`int f()` called, `double f(...)` declared: the caller read xmm0 for eax).
    auto keptProto = [&](uint32_t r) { auto k = keptDecl.find(r); return k != keptDecl.end() && !k->second.empty() ? k->second : protoFor(r); };
    for (auto& [r, n] : fnName) {
        if (staticFns.count(r)) { ex += "/* " + n + ": static in " + group[r] + ".c (a file-local helper: callers keep registers across it) */\n"; continue; }
        // a left-out function keeps its prototype and address (`__chkstk` too): a harness that maps the
        // original's call targets through these comments must still find the stack probe (0.2.3 dropped
        // it, and every /Gs0 function's original then faulted in the probe)
        auto f = fns.find(r);
        std::string decl;
        if (f != fns.end()) { decl = f->second.decl; if (msvc) decl = MsvcDecl(decl); }
        else if (excluded.count(r))
            // not emitted (its body is the original machine code in bytes.S): dc's prototype can disagree with the
            // call sites on arity or return type, so declare it permissively (K&R, register-width return) -- the real
            // ABI is the machine code, and this only has to let callers compile.
        {
            // ...but the RETURN WIDTH is the callers' contract: dc wrote them against its summary, and a `char` result
            // (al) read through an `__int64` declaration tests the leftover bits above it. 0x38FB68 (kept for a
            // register contract) returns al = 0 with rax = 0xFFFFFF00; CheckAndUpdateCurrentMapIdentifier took the
            // `!= 0` branch and read through the NULL it had not filled -- a crash on map load.
            std::string rt = "__int64";
            std::string pf = keptProto(r);
            size_t at = pf.find(" __fastcall ");
            if (at != std::string::npos) {
                std::string t = pf.substr(0, at);
                static const char* const kNarrow[] = { "char", "unsigned char", "bool", "_BYTE", "__int8", "unsigned __int8",
                                                       "__int16", "unsigned __int16", "_WORD", "int", "unsigned int", "_DWORD" };
                for (const char* k : kNarrow) if (t == k) { rt = t; break; }
            }
            decl = rt + " __fastcall " + n + (msvc ? "(__RM_ANY);" : "();");
        }
        else { decl = protoFor(r); if (msvc) decl = MsvcDecl(decl); }
        // a whole-xmm-register ABI (dc: __vectorcall) must reach the callers even of preserved code -- K&R `f()` passes
        // an __m128 argument by reference -- and the symbol keeps its name (vectorcall decorates C names `name@@N`, even
        // under an asm label unless it starts with \001, LLVM's "no mangling" marker)
        // So must a float: K&R `f()` promotes a float argument to double (`movsd 2.0` where the original reads a float
        // from xmm0 -- haloreach Game_CalculateTickDuration(2.0) returned 0 and a modulo by it faulted) and takes a
        // float result from rax instead of xmm0.
        // (msvc too: `(...)` in C++ promotes the float just the same -- the MSVC rebuild's audio tick divided by the 0 that
        // Game_CalculateTickDuration made of 2.0's low half)
        // (only for a function dc decompiled: one left out of the C as uncompilable -- AVX ymm code printed as __asm, __int128 --
        // has no trustworthy prototype; its guessed `__m128 __vectorcall f(a1)` made the OpenSSL AVX dispatcher pass one argument
        // and the AVX code ran on garbage. The permissive `(...)` hands it the caller's arguments as they are.)
        if (excluded.count(r) && f == fns.end() && !leftOut.count(r)) {
            std::string d = keptProto(r);
            static const std::regex fl("(^|[(, ])(float|double|__m128[di]?)( |\\b)");
            if (d.find("__vectorcall") != std::string::npos || (d.find("();") == std::string::npos && d.find("(__RM_ANY)") == std::string::npos && std::regex_search(d, fl)))
                decl = msvc ? MsvcDecl(d) : d;
        }
        if (!msvc && decl.find("__vectorcall") != std::string::npos && !decl.empty() && decl.back() == ';')
            decl = decl.substr(0, decl.size() - 1) + " __asm__(\"\\001" + n + "\");";   // \001: the exact name -- a plain asm label still gets the @@N decoration
        ex += decl + "  /* " + VA(base + r) + " */\n";
    }
    for (auto& [r, why] : excluded)   // left out and called by nothing in C (`__chkstk`): still its address
        if (!fnName.count(r)) {
            std::string decl = "void __fastcall sub_" + VA(base + r).substr(2) + "(void);";
            ex += (msvc ? MsvcDecl(decl) : decl) + "  /* " + VA(base + r) + " */\n";
        }
    if (msvc) ex += "\n__RM_END_C\n";
    ex += "\n#endif\n";
    WriteFile(d + "/externs.h", ex);
    if (msvc) MsvcSetGlobalTypes(ex);

    // ---- build files: the flags the tree needs, so a plain `make` (or clangd) builds it
    const char* kTargetFlags = "-target x86_64-pc-windows-msvc -msse4.2 -mpopcnt";
    // -w suppresses warnings, but clang 15+ promotes int/pointer-conversion to default-ERRORS that -w does not
    // downgrade; dc types pointers as __int64 heuristically, so these conversions are expected and benign (the
    // machine code reinterprets freely) -- silence them explicitly so the tree builds on a modern clang.
    const char* kLangFlags = "-fms-extensions -std=gnu17 -flax-vector-conversions=all -fno-builtin -fwrapv -fno-strict-aliasing -fno-delete-null-pointer-checks -w -Wno-int-conversion -Wno-incompatible-pointer-types -Wno-incompatible-function-pointer-types";
    if (msvc) {
        MsvcBuildGuess g = GuessMsvcBuild(im ? im->path : std::string());
        msvcVer = g.ver == "14.3x" ? std::string() : g.ver; msvcOpt = g.opt; msvcGuess = g.why; msvcBuild = g;
        WriteFile(d + "/Makefile", msvcMakefile());
    }
    else WriteFile(d + "/Makefile", std::string(
        "# Generated by `reverseme emit`: every src/*.c and globals.c into obj/ with clang (`make -j`).\n"
        "# TARGET_FLAGS are required: the tree uses SSE4.1/4.2 and popcnt intrinsics (_mm_blend_ps, _mm_dp_ps,\n"
        "# _mm_mullo_epi32, __popcnt ...). MSVC (cl /TC /std:c11 /Zc:preprocessor, x64) needs no /arch flag for\n"
        "# them; for MSVC emit the tree with --target msvc and build it with `reverseme msvcbuild`.\n"
        "ifeq ($(origin CC),default)\nCC = clang\nendif\nTARGET_FLAGS = ") + kTargetFlags + "\nLANG_FLAGS = " + kLangFlags + "\n"
        "CFLAGS ?= -O2\nSRCS = $(wildcard src/*.c) globals.c\nOBJS = $(patsubst %.c,obj/%.o,$(SRCS))\n\n"
        "all: $(OBJS)\n\nobj/%.o: %.c externs.h prelude.h\n\t@mkdir -p $(dir $@)\n"
        "\t$(CC) $(TARGET_FLAGS) $(LANG_FLAGS) $(CFLAGS) -c $< -o $@\n\n.PHONY: all\n" + dllMakeRules());
    if (!msvc) {   // clangd / any tool that reads compile_flags.txt
        std::string cf, all = std::string(kTargetFlags) + " " + kLangFlags;
        for (size_t i = 0; i < all.size();) { size_t j = all.find(' ', i); if (j == std::string::npos) j = all.size(); cf += all.substr(i, j - i) + "\n"; i = j + 1; }
        WriteFile(d + "/compile_flags.txt", cf);
    }

    // ---- globals.c
    Syms syms(*this);
    size_t symbolicInits = 0;
    std::string g = "/* globals.c — data definitions with their initial bytes from the image.\n"
                    " * A scalar or array element that is a base-relocated pointer is the address of its target symbol\n"
                    " * (`(_QWORD)(&sub_X)`); bytes objects keep raw image VAs here: globals.S has the exact data image\n"
                    " * (every section in order, every pointer symbolic) and is what the link recipe uses. */\n#define RM_GLOBALS_C\n#include \"externs.h\"\n\n";
    for (auto& [r, ob] : objs) {
        std::string t = ob.kind == DataObj::Bytes ? "_BYTE" : FormType(ob.form);
        if (linkFix && !msvc && ob.kind != DataObj::Bytes && ob.form == Form::Xmm && (r & 15)) t = "_UOWORD";
        std::string head = t + " " + ob.name;
        uint32_t es = ob.kind == DataObj::Bytes ? 1 : FormSize(ob.form);
        if (ob.kind != DataObj::Scalar) head += "[" + std::to_string(ob.size / es) + "]";
        const dc::Section* s = im ? im->sectionOf(r) : nullptr;
        uint32_t fileEnd = s ? s->va + std::min(s->rawsize, std::max(s->vsize, s->rawsize)) : r;
        uint32_t n = ob.initialised ? std::min(ob.size, fileEnd > r ? fileEnd - r : 0) : 0;
        const uint8_t* p = im && n ? im->ptr(r) : nullptr;
        // trailing zero elements are left to zero-initialisation
        uint32_t used = 0;
        if (p) for (uint32_t i = 0; i + es <= n; i += es) for (uint32_t k = 0; k < es; ++k) if (p[i + k]) used = i + es;
        bool fl = ob.kind != DataObj::Bytes && (ob.form == Form::Flt || ob.form == Form::Dbl);
        auto lit = [&](const uint8_t* q) {
            if (es == 8 && !fl && p && isReloc(r + (uint32_t)(q - p))) {   // a pointer: the symbol, so a relink moves it
                std::string e = Syms::cExpr(syms.resolve(*(const uint64_t*)q));
                if (!e.empty()) { ++symbolicInits; return e; }
            }
            return fl ? FloatLit(q, es, msvc) : ElemLit(q, es, msvc); };
        if (!ob.utype.empty()) {   // a user-typed global: the union's first member (raw) holds the bytes
            std::string u = "union rm_u_" + ob.name + " " + ob.name + "_u";
            if (!used) { g += u + ";\n"; continue; }
            if (ob.kind == DataObj::Scalar) { g += u + " = { " + lit(p) + " };\n"; continue; }
            g += u + " = { {";
            for (uint32_t i = 0, k = 0; i < used; i += es, ++k) { if (k % 16 == 0) g += "\n  "; g += lit(p + i) + ","; }
            g += "\n} };\n";
            continue;
        }
        if (!used) { g += head + ";\n"; continue; }
        std::string str;
        if (ob.kind == DataObj::Bytes && s && !s->write() && im->asciiAt(r, str) && str.size() + 1 <= ob.size && str.size() + 1 >= used) {
            g += head + " = " + CString(str) + ";\n"; continue;
        }
        if (ob.kind == DataObj::Scalar) { g += head + " = " + lit(p) + ";\n"; continue; }
        g += head + " = {";
        for (uint32_t i = 0, k = 0; i < used; i += es, ++k) {
            if (k % 16 == 0) g += "\n  ";
            g += lit(p + i) + ",";
        }
        g += "\n};\n";
    }
    WriteFile(d + "/globals.c", g);
    {   // syms.tsv: C symbol -> RVA for every function, data object and import slot of the tree (tools/hybrid binds new code to the original image with it)
        std::string t = "# name\trva\tkind (func | data | import)\n";
        char b[32];
        for (auto& [r, n] : fnName) { snprintf(b, sizeof b, "0x%X", r); t += n + "\t" + b + "\tfunc\n"; }
        for (auto& [r, ob] : objs) { snprintf(b, sizeof b, "0x%X", r); t += ob.name + "\t" + b + "\tdata\n"; }
        for (auto& [n, r] : DataBlocks(*this)) { snprintf(b, sizeof b, "0x%X", r); t += n + "\t" + b + "\tdata\n"; }   // globals.S block labels
        for (auto& i : pe.imports) { snprintf(b, sizeof b, "0x%X", i.slot); t += "__imp_" + ImportCName(i) + "\t" + b + "\timport\n"; }
        if (msvc) {
            auto runtimeSymbol = [&](const char* name, uint32_t FnFacts::*field, const char* kind) {
                uint32_t target = 0;
                for (const auto& item : facts) {
                    uint32_t rva = item.second.*field;
                    if (!rva) continue;
                    if (target && target != rva) return;
                    target = rva;
                }
                if (target && t.find("\n" + std::string(name) + "\t") == std::string::npos) {
                    snprintf(b, sizeof b, "0x%X", target);
                    t += std::string(name) + "\t" + b + "\t" + kind + "\n";
                }
            };
            runtimeSymbol("__chkstk", &FnFacts::probeTarget, "func");
            runtimeSymbol("__security_cookie", &FnFacts::gsCell, "data");
            runtimeSymbol("__security_check_cookie", &FnFacts::gsCheck, "func");
        }
        WriteFile(d + "/syms.tsv", t);
    }
    { size_t ci = symbolicInits; writeDataImage(d); relocs.cInits = ci; }
    writeResources(d);   // resources.res: the .rsrc the linker does not rebuild on its own
    writeLink(o, [&] { std::vector<std::string> v; std::set<std::string> seen; for (auto& [r, f] : fns) if (seen.insert(group[r]).second) v.push_back(group[r]); return v; }());

    // ---- src/<group>.c
    std::unordered_set<std::string> owNames;   // msvc: 16-byte data objects (stores to them go through __RM_OW)
    for (auto& [r, ob] : objs) if (ob.kind != DataObj::Bytes && ob.form == Form::Xmm) owNames.insert(ob.name);
    std::map<std::string, MsvcProto> protos;   // msvc: callee prototypes with pointer parameters (C++ wants the casts)
    if (msvc) for (auto& [r, n] : fnName) {
        auto f = fns.find(r);
        std::string nm; MsvcProto p;
        if (ParseMsvcProto(MsvcDecl(f != fns.end() ? f->second.decl : keptDecl.count(r) && !keptDecl.at(r).empty() ? keptDecl.at(r) : protoFor(r)), nm, p)) protos[nm] = p;
    }
    // imports and undeclared helpers: no parameter types (`(__RM_ANY)`), only the result: a pointer one (`_recalloc`) stored
    // to an integer, or an integer one (`__acrt_iob_func`) compared with a pointer, gets its cast (MsvcPointerCasts)
    // the /Oi intrinsic forms keep MSVC's real prototypes (kMsvcIntrinsicCrt above): their pointer parameters get casts
    if (msvc) {
        static const std::map<std::string, MsvcProto> kReal = {
            { "memset", { "_UNKNOWN *", { "void *", "", "" }, false } }, { "memcpy", { "_UNKNOWN *", { "void *", "const void *", "" }, false } },
            { "memcmp", { "int", { "const void *", "const void *", "" }, false } }, { "strlen", { "unsigned __int64", { "const char *" }, false } },
            { "strcmp", { "int", { "const char *", "const char *" }, false } }, { "strcpy", { "char *", { "char *", "const char *" }, false } },
            { "strcat", { "char *", { "char *", "const char *" }, false } } };
        for (auto& [n, pr] : kReal) if (importRet.count(n)) protos[n] = pr;
    }
    for (auto& [n, d] : importProto) { std::string nm; MsvcProto p; if (!protos.count(n) && ParseMsvcProto(d, nm, p)) protos[n] = p; }
    if (msvc) for (auto& [n, rt] : importRet) if (!protos.count(n)) protos[n] = MsvcProto{ rt, {}, true };
    MkdirP(d + "/src");
    std::unordered_set<std::string> fnIds; for (auto& [r, n] : fnName) fnIds.insert(n);
    std::map<uint32_t, std::set<uint32_t>> pastedInto;   // helper -> the functions holding a copy of its body
    for (auto& [r, v] : inlined) if (fns.count(r)) for (auto& m : v) pastedInto[m.helper].insert(r);
    std::map<std::string, std::vector<uint32_t>> files;
    for (auto& [r, f] : fns) files[group[r]].push_back(r);
    handEdits = CaptureHandEdits(d, base);   // before anything in src/ is rewritten or removed
    { std::error_code ec; std::filesystem::create_directories(d + "/.rm/generated", ec); }
    {   // files from an earlier emit whose group no longer exists
        std::error_code ec;
        for (auto& e : std::filesystem::directory_iterator(d + "/src", ec)) {
            std::string fn = e.path().filename().string();
            if (fn.size() > 2 && fn.compare(fn.size() - 2, 2, ".c") == 0 && !files.count(fn.substr(0, fn.size() - 2)))
                std::filesystem::remove(e.path(), ec);
        }
    }
    // `<helper>__inl` in externs.h, from the helper's own text (its edit, if it has one), called where a copy stood
    std::map<uint32_t, SharedHelper> helpers; std::map<uint32_t, std::string> helperDef;
    auto helperOf = [&](uint32_t h) -> const SharedHelper& {
        auto it = helpers.find(h); if (it != helpers.end()) return it->second;
        SharedHelper& s = helpers[h];
        if (!fns.count(h) || leftOut.count(h) || staticFns.count(h) || byteFns.count(h)) return s;
        const std::string text = msvc ? MsvcText(msvcSrc.count(h) ? msvcSrc[h] : fns[h].text, owNames, protos, false) : fns[h].text;
        s = ParseHelper(text);
        for (auto& c : s.calls) if (fnIds.count(c) && ex.find(" " + c + "(") == std::string::npos) s.ok = false;   // known to its own file only
        if (!s.ok) return s;
        helperDef[h] = s.def;
        char hx[16]; snprintf(hx, sizeof hx, "%08X", h);
        std::string e; if (!ReadFile(d + "/edits/" + hx + ".c", e) || e.find_first_not_of(" \t\r\n") == std::string::npos) return s;
        e = WithoutInlineNotes(e); const size_t b = e.find("\n{\n");
        if (HeadOf(e) != HeadOf(text) || b == std::string::npos) s.ok = false;   // another signature: its copies stay as they are
        else helperDef[h] = s.def.substr(0, s.def.find('\n')) + e.substr(b) + (e.back() == '\n' ? "" : "\n");
        return s;
    };
    std::set<uint32_t> helpersUsed;
    auto share = [&](uint32_t r, std::string& gen) {
        auto it = inlined.find(r); if (!o.shareInlined || it == inlined.end()) return;
        std::string t = gen; int n = 0; std::set<uint32_t> tried, used;
        for (auto& m : it->second) if (m.helper != r && tried.insert(m.helper).second) { const SharedHelper& h = helperOf(m.helper); if (h.ok) if (int k = ShareHelper(t, h)) { n += k; used.insert(m.helper); } }
        if (!n) return;
        char hx[16]; snprintf(hx, sizeof hx, "%08X", r); std::string bs;
        if (ReadFile(d + "/edits/" + hx + ".base.c", bs) && WithoutInlineNotes(bs) != t) return;   // an edit begun on the text without calls
        gen = t; sharedCopies += n; ++sharedFns; helpersUsed.insert(used.begin(), used.end());
    };
    for (auto& [gname, rs] : files) {
        std::string s = "/* " + gname + ".c — " + std::to_string(rs.size()) + " function(s), recovered by `reverseme emit` */\n#include \"../externs.h\"\n";
        {   // this file's static helpers (staticFns): declared here, in C linkage so the symbol keeps its name
            std::string sd;
            for (uint32_t r : rs) if (staticFns.count(r)) {
                auto f = fns.find(r);
                std::string decl = f != fns.end() ? MsvcDecl(f->second.decl) : MsvcDecl(keptDecl.count(r) && !keptDecl.at(r).empty() ? keptDecl.at(r) : protoFor(r));
                sd += "static __declspec(noinline) " + decl + "  /* " + VA(base + r) + " */\n";
            }
            if (!sd.empty()) s += "__RM_BEGIN_C\n" + sd + "__RM_END_C\n";
        }
        const size_t declarationEnd = s.size();
        std::string homeDeclarations;
        // edits/<RVA>.c: the user's version of a function (the GUI writes it, with edits/<RVA>.base.c = what emit wrote when
        // the edit began). It replaces the generated text; a base that no longer matches means dc's output changed since.
        auto notes = [&](uint32_t r, const std::string& t) { auto it = inlined.find(r); return it == inlined.end() ? t : WithInlineNotes(fns[r].raw, t, it->second, fnName, base); };
        auto userEdit = [&](uint32_t r, const std::string& gen, std::string& out) {
            char hx[16]; snprintf(hx, sizeof hx, "%08X", r);
            std::string ed;
            if (!ReadFile(d + "/edits/" + hx + ".c", ed) || ed.find_first_not_of(" \t\r\n") == std::string::npos) return false;
            ed = WithoutInlineNotes(ed);
            std::string bs;
            const bool haveBase = ReadFile(d + "/edits/" + hx + ".base.c", bs); bs = WithoutInlineNotes(bs);
            bool stale = haveBase && bs != gen;
            if (stale && !(exactNow.count(r) && HeadOf(bs) == HeadOf(gen) && SameCallees(ed, gen))) {
                // dc prints something else now (a decompiler fix, a callee's new prototype): the edit moves onto it
                std::string merged;
                if (Merge3(bs, ed, gen, merged)) {
                    TakeOverAutoFix(d, base + r, ed, merged);
                    ed = merged; stale = false; ++editsMerged;
                    WriteFile(d + "/edits/" + hx + ".c", ed); WriteFile(d + "/edits/" + hx + ".base.c", gen);
                } else if (FromAutoFix(d, base + r, ed)) {
                    std::error_code ec;
                    (std::filesystem::rename)(d + "/edits/" + hx + ".c", d + "/edits/" + hx + ".old.c", ec);
                    std::filesystem::remove(d + "/edits/" + hx + ".base.c", ec);
                    editsRedo.push_back(r);
                    return false;
                } else editsStale.push_back(r);
            } else stale = false;
            ++editsUsed;
            out += std::string("/* RM:edited edits/") + hx + ".c" + (stale ? " -- STALE: dc's output changed since the edit began (edits/" + std::string(hx) + ".base.c is what it was)" : "") + " */\n";
            out += notes(r, ed);
            if (ed.back() != '\n') out += '\n';
            return true;
        };
        for (uint32_t r : rs) {
            s += "\n/* " + VA(base + r) + "  [" + groupHow[r] + "] */\n";
            if (auto it = pastedInto.find(r); it != pastedInto.end()) {
                s += "/* RM:pasted-into " + std::to_string(it->second.size()) + " function(s): ";
                size_t k = 0; for (uint32_t c : it->second) { if (k++ == 6) { s += ", ..."; break; } s += (k > 1 ? ", " : "") + fnName[c]; }
                s += " (a copy that is a call of <name>__inl follows a change made here when emit runs again, one labelled RM:inlined does not) */\n";
            }
            if (!msvc) { std::string gen = fns[r].text; share(r, gen); if (!userEdit(r, gen, s)) s += notes(r, gen); continue; }
            if (leftOut.count(r)) { s += std::string("/* not emitted") + (msvc ? " (MSVC)" : "") + ": " + leftOut[r] + " */\n"; continue; }
            const FnFacts& ff = facts[r];
            s += "/* RM:fn " + VA(base + r) + " */\n";   // the function's region starts here (tools/emit/bestof.py swaps regions between variant trees)
            // machine-readable annotations (docs/EMIT.md "Annotations"): comment lines for scripts, empty macros for the build
            if (ff.probe) s += "/* RM:probe " + VA(ff.probe) + " */\nRM_PROBE(" + VA(ff.probe) + ")\n";
            if (ff.eha) s += "/* RM:eha */\nRM_EHA\n";
            if (ff.gsCell) s += "/* RM:gs " + VA(base + ff.gsCell) + " " + VA(base + ff.gsCheck) + " */\nRM_GS(" + VA(base + ff.gsCell) + ", " + VA(base + ff.gsCheck) + ")\n";
            if (ff.probe)   // dc does not print the probe (`call __chkstk` is no C call): say so, for the builder
                s += "/* stack probe: `mov eax, " + VA(ff.probe) + "; call __chkstk; sub rsp, rax`" +
                     (ff.probe < 4096 ? " (a frame under 4 KB: only /Gs0 emits it)" : "") + " */\n";
            if (ff.eha)
                s += "/* /EHa: opens with `mov qword ptr [rsp|rbp + X], -2`, the unwind-state slot of a function with C++ cleanup or try blocks (manifest \"eha\") */\n";
            bool gsBuf = MsvcGsBuffer(fns[r].text);
            // no cookie in the original: safebuffers for ANY aggregate local, not only what MsvcGsBuffer predicts /GS protects
            // (an aligned `_QWORD v[4]` whose address is taken got a cookie: 707 such functions in the play build) -- where
            // nothing would get one it changes nothing
            if (!ff.gsCell && !gsBuf) {
                const std::string& t = fns[r].text;
                size_t e = t.find("\n\n"); std::string decl = t.substr(0, e == std::string::npos ? t.size() : e);
                size_t body = decl.find("\n{\n");
                if (body != std::string::npos) { decl = decl.substr(body); gsBuf = decl.find('[') != std::string::npos || decl.find("struct {") != std::string::npos || decl.find("_OWORD") != std::string::npos; }
            }
            if (!ff.gsCell && gsBuf)
                s += "/* no stack cookie in the original (manifest \"gs\": false) but the C has a buffer local: RM_NOGS (safebuffers) keeps /GS from adding one */\n";
            if (ff.gsCell)
                s += "/* /GS: stack cookie " + VA(base + ff.gsCell) + " checked by " + VA(base + ff.gsCheck) + " (manifest \"gs\"); " +
                     (gsBuf ? "the C has a buffer local, so /GS generates the cookie itself" :
                                                  "the C has no array / _OWORD local, so /GS will not generate it") + " */\n";
            // the original has a cookie but the C holds no buffer (a struct split into scalars, a local only its address is
            // passed of): strict_gs_check makes /GS protect any address-taken local (measured: `long long x; use(&x);` gets
            // one only under it)
            const bool strictGs = ff.gsCell && !gsBuf;
            if (strictGs) s += "RM_GS_STRICT_ON\n";
            // Favor size locally when the decoded function exhibits one of its instruction sequences.
            const bool sizeOpt = im && !dc::DcVariant("no-sizeopt") && (dc::DcVariant("sizeopt-all") || ff.sizeLeafSelect || ff.sizeConstantStore);
            if (sizeOpt) s += "/* RM:size-optimized (original instruction selection) */\n#pragma optimize(\"s\", on)\n";
            {
                std::string gen = (!ff.gsCell && gsBuf ? "RM_NOGS " : "") + MsvcText(msvcSrc.count(r) ? msvcSrc[r] : fns[r].text, owNames, protos, ff.calledRecursively);
                // a file-local helper (staticFns) whose body has no effect -- empty, or `return <constant>;` -- is one MSVC sees
                // through in its callers even under noinline: it deletes the call or folds the result (61 of reach's 1,279
                // behavecmp `differs`: sub_140BB97B0's empty body removed the call in simulation_priority_display_set_object_names).
                // The original kept the call. A compiler barrier is no code (the helper stays `ret 0`) but an effect the callers
                // must keep the call for -- while they still see its register use (the reason it is static)
                if (staticFns.count(r)) {
                    size_t ob = gen.find("\n{\n"), cb = gen.rfind("\n}");
                    if (ob != std::string::npos && cb != std::string::npos && cb > ob) {
                        // (an empty body `{\n}`: its "\n}" starts INSIDE the "\n{\n" match -- cb == ob + 2 -- and the old
                        // cb - ob - 3 wrapped to npos, swallowing the `}`: the rule never fired on exactly the empty helpers)
                        std::string body = cb >= ob + 3 ? gen.substr(ob + 3, cb - ob - 3) : std::string();
                        body.erase(std::remove_if(body.begin(), body.end(), [](char ch) { return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r'; }), body.end());
                        static const std::regex constRet(R"(^(return(\(?[-+]?(0x[0-9A-Fa-f]+|[0-9]+)[uUlLi0-9]*\)?)?;)?$)");
                        if (std::regex_match(body, constRet)) gen.insert(ob + 3, "  _ReadWriteBarrier();   /* RM: keeps the callers' call (an effect-free static helper) */\n");
                    }
                }
                // Synthesized bulk stores are standalone statements. When the C uses
                // the result, preserve the original CRT call and its returned pointer.
                static const std::regex usedCrt(R"((?:\breturn | = )[^;{}\n]*\b(memset|memcpy)\()");
                std::set<std::string> plainCrt;
                for (std::sregex_iterator it(gen.begin(), gen.end(), usedCrt), end; it != end; ++it)
                    plainCrt.insert((*it)[1].str());
                for (const auto& name : plainCrt) s += "#pragma function(" + name + ")\n";
                share(r, gen);
                gen = CaptureIncomingHome(gen, r, homeDeclarations);
                if (!userEdit(r, gen, s)) s += notes(r, gen);
                for (const auto& name : plainCrt) s += "#pragma intrinsic(" + name + ")\n";
            }
            if (strictGs) s += "RM_GS_STRICT_OFF\n";
            if (sizeOpt) s += "#pragma optimize(\"\", on)\n";
        }
        s.insert(declarationEnd, homeDeclarations);
        WriteFile(d + "/src/" + gname + ".c", s);
        WriteFile(d + "/.rm/generated/" + gname + ".c", s);   // what emit wrote: the next emit finds hand edits against it
    }
    if (!helpersUsed.empty()) {
        std::string t = "\n/* helpers the original's compiler or linker pasted into their callers: one definition for the copies. Made from the function of\n"
                        " * the same name in src/ each time emit runs: change it there, not here. */\n";
        for (uint32_t h : helpersUsed) t += helperDef[h] + "\n";
        ex.insert(ex.rfind("#endif"), t); sharedHelpers = helpersUsed.size();
        WriteFile(d + "/externs.h", ex);
    }
    // ---- groups.json
    std::map<std::string, std::map<std::string, int>> how;
    for (auto& [r, f] : fns) { std::string h = groupHow[r]; ++how[group[r]][h.substr(0, h.find(' '))]; }
    std::string j = "{\n  \"groups\": {";
    bool first = true;
    for (auto& [gname, rs] : files) {
        j += std::string(first ? "" : ",") + "\n    " + JsonStr(gname) + ": {\"functions\": " + std::to_string(rs.size()) + ", \"evidence\": {";
        bool f2 = true; for (auto& [h, n] : how[gname]) { j += std::string(f2 ? "" : ", ") + JsonStr(h) + ": " + std::to_string(n); f2 = false; }
        j += "}}"; first = false;
    }
    j += "\n  },\n  \"functions\": [";
    first = true;
    for (auto& [r, f] : fns) {
        j += std::string(first ? "" : ",") + "\n    {\"rva\": \"" + VA(r) + "\", \"name\": " + JsonStr(fnName[r]) + ", \"group\": " + JsonStr(group[r]) + ", \"how\": " + JsonStr(groupHow[r]) + "}";
        first = false;
    }
    j += "\n  ]\n}\n";
    WriteFile(d + "/groups.json", j);
    // names.json: the C identifier of every template function -> the C++ name it came from (absent when there are none)
    if (!tplName.empty()) {
        std::string t = "{\n  \"templates\": [";
        bool f1 = true;
        for (auto& [r, nm] : tplName) {
            auto it = fnName.find(r); if (it == fnName.end()) continue;
            t += std::string(f1 ? "" : ",") + "\n    {\"c\": " + JsonStr(it->second) + ", \"rva\": \"" + VA(r) + "\", \"name\": " + JsonStr(nm) + "}";
            f1 = false;
        }
        t += "\n  ]\n}\n";
        WriteFile(d + "/names.json", t);
    }
}

// tools/msvc/<module stem>_regions.csv next to the program (the repo's build/.. or a release's own folder), used only when
// its `# image: timestamp=0x.. size=0x..` line names this PE: the compile flags measured for that one build of the module.
namespace fs = std::filesystem;
static std::string FindRegionMap(const std::string& pe, const std::string& module) {
    std::string self;
#ifdef _WIN32
    self = rmwin::ExePath();
#else
    char b[4096]; ssize_t n = readlink("/proc/self/exe", b, sizeof b - 1);
    if (n > 0) self.assign(b, (size_t)n);
#endif
    if (self.empty()) return {};
    std::string stem = module.substr(0, module.rfind('.'));
    std::ifstream f(pe, std::ios::binary);
    char hdr[4096] = {};
    f.read(hdr, sizeof hdr);
    uint32_t e = 0, ts = 0, size = 0;
    memcpy(&e, hdr + 0x3C, 4);
    if ((uint64_t)e + 0x58 > sizeof hdr) return {};
    memcpy(&ts, hdr + e + 8, 4);
    memcpy(&size, hdr + e + 24 + 56, 4);
    fs::path dir = fs::path(self).parent_path();
    for (fs::path cand : { dir.parent_path() / "tools" / "msvc" / (stem + "_regions.csv"), dir / "tools" / "msvc" / (stem + "_regions.csv") }) {
        std::ifstream m(cand);
        std::string l;
        while (m && std::getline(m, l)) {
            size_t a = l.find("# image: timestamp=");
            if (a != 0) continue;
            unsigned long long t = strtoull(l.c_str() + 19, nullptr, 16);
            size_t z = l.find("size=");
            unsigned long long sz = z == std::string::npos ? 0 : strtoull(l.c_str() + z + 5, nullptr, 16);
            if (t == ts && sz == size) { fprintf(stderr, "emit: compile-flag regions from %s (calibrated for this build)\n", cand.string().c_str()); return cand.string(); }
            break;
        }
    }
    return {};
}

int Emit(const Ctx& c, int argc, char** argv) {
    Options o;
    if (!ParseOptions(argc, argv, o, false)) return 1;
    auto t0 = std::chrono::steady_clock::now();
    auto secs = [&] { return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(); };
    if (o.msvc && o.compile) { fprintf(stderr, "[ERROR] --compile/--fix check the clang tree; build an MSVC tree with its Makefile (or `reverseme msvcbuild`)\n"); return 1; }
    Model m;
    m.msvc = o.msvc;
    m.module = c.module;
    m.linkFix = o.link;
    m.base = c.base;
    if (o.msvc && o.flagsMap.empty()) o.flagsMap = FindRegionMap(c.pe, c.module);   // a calibrated map shipped for this exact build
    if (!o.flagsMap.empty() && !LoadFlagsMap(m, o.flagsMap)) return 1;
    m.load(c, o);
    if (m.fns.empty()) { fprintf(stderr, "[ERROR] no decompiled functions in %s/fn (run decompile-all first)\n", o.out.c_str()); return 2; }
    BytesPlan bytes; std::unique_ptr<EhScanner> ehScan;
    if ((o.bytesOn || (o.link && !o.noBytesPrimitives)) && !PrepareBytes(m, c, o, bytes, ehScan)) return 1;
   // --bytes*: functions kept as original machine code (EmitBytes.h)
    // warm summaries for prototypes of referenced-but-not-decompiled functions (sample runs)
    if (!m.fns.empty()) { std::string out, err; dcbridge::NameFn none = [](uint32_t) { return std::string(); };
      dcbridge::Decompile(c.pe, m.fns.begin()->first, false, none, none, out, err); }
    m.scan();
    if (bytes.on) { ExtendBytes(m, c, bytes, *ehScan); size_t h = HvaBytes(m, c, bytes, *ehScan); if (ContractBytes(m, c, bytes, *ehScan) || h) ExtendBytes(m, c, bytes, *ehScan); }
    {   // types.h (this run's DB, else the one decompile-all --types left) declares type names: reserve them
        std::string th;
        if (dcbridge::Types() && !dcbridge::Types()->userOnly) th = dcbridge::Types()->header(false);
        else { std::ifstream f(o.out + "/types.h", std::ios::binary); if (f) th.assign(std::istreambuf_iterator<char>(f), {}); }
        if (th.empty() && dcbridge::Types()) th = dcbridge::Types()->header(false);
        m.typeNames = TypeNamesOf(th);
    }
    m.buildNames(c);
    m.buildData(c);
    m.markUserGlobals();
    m.buildGroups(c, o);
    if (m.msvc) m.splitGroupsByRegion();
    if (m.msvc) m.isolateHiddenNoReturn();
    if (m.msvc) m.isolateTrivialCallees();
    m.rewrite();
    for (auto& [r, f] : m.fns) { std::string why = m.msvc ? MsvcLeftOut(f.raw) : UncompilableAnyTarget(f.raw); if (!why.empty()) m.leftOut[r] = why; }
    ComputeFacts(m, c);
    // what the original-machine-code side (bytes.S) names: never a `static` C function (the plan is complete here)
    for (uint32_t t : bytes.codeTargets) m.bytesRefs.insert(t);
    for (uint32_t t : bytes.funcEntries) m.bytesRefs.insert(t);
    for (auto& [r, pc] : bytes.pieces) for (const Fixup& f : pc.fix) m.bytesRefs.insert(f.target);
    m.write(o);
    WriteManifest(m, o);
    if (bytes.on) {
        bool ok = WriteBytes(m, c, o.out, bytes);
        WriteBytesRecord(m, c, o, bytes);
        PrintBytesReport(m, c, o, bytes, ok);
    }
    std::map<std::string, int> how; std::set<std::string> groups;
    for (auto& [r, h] : m.groupHow) { ++how[h.substr(0, h.find(' '))]; groups.insert(m.group[r]); }
    size_t kinds[3] = { 0, 0, 0 };
    for (auto& [r, ob] : m.objs) ++kinds[ob.kind];
    printf("emit %s: %zu functions -> %zu files in %s/src  (%.1f s)\n", c.module.c_str(), m.fns.size(), groups.size(), o.out.c_str(), secs());
    printf("  grouping:");
    for (auto& [h, n] : how) printf("  %s %d", h.c_str(), n);
    printf("\n  data objects: %zu (scalar %zu, array %zu, bytes %zu)   imports used: %zu   prototypes: %zu\n",
           m.objs.size(), kinds[0], kinds[1], kinds[2], m.usedImports.size(), m.fnName.size());
    {
        const RelocStats& r = m.relocs;
        printf("  relocations: %zu (%zu in code, %zu in data, %zu in linker tables, %zu padding): function %zu, function interior %zu, data object %zu,\n"
               "               data interior %zu, anchor %zu, import %zu, unresolved %zu; globals.c symbolic initialisers %zu\n",
               r.total, r.inCode, r.inData, r.owned, r.padding, r.func, r.funcInterior, r.data, r.dataInterior, r.anchor, r.import, r.unresolved, r.cInits);
        for (auto& [why, n] : r.unresolvedWhy) printf("               unresolved: %s: %zu\n", why.c_str(), n);
        printf("  link recipe: %s%s\n", m.linkInfo.c_str(), o.link ? (", --link rewrote " + std::to_string(m.linkFixed) + " functions").c_str() : "");
        printf("  globals.S: %zu sections, %zu labels, %zu bytes of data + %zu bss (%zu bytes of linker tables zeroed), %.1f MB\n",
               r.sections, r.objects, r.initBytes, r.bssBytes, r.skippedBytes, r.asmBytes / 1048576.0);
        if (m.haveResources) printf("  resources.res: %zu resource(s) from the image's .rsrc (added to link.rsp)\n", m.resourceCount);
    }
    {
        size_t probe = 0, regs = 0, tail = 0, opt = 0, eha = 0, gs = 0;
        for (auto& [r, ff] : m.facts) { probe += ff.probe != 0; regs += ff.calleeRegs != 0; tail += ff.tail != 0; opt += !ff.opt.empty(); eha += ff.eha; gs += ff.gsCell != 0; }
        printf("  manifest.jsonl: %zu functions, stack probe %zu, callee_regs %zu, tail jump %zu, opt hint %zu%s\n",
               m.facts.size(), probe, regs, tail, opt, m.regions.empty() ? " (no --flags-map)" : "");
        printf("                  /EHa frame %zu, /GS cookie %zu\n", eha, gs);
        if (m.msvc) printf("                  thread-local variables: %zu functions rewritten, %zu reads\n", m.tlsUse.size(), m.tlsSites);
        if (!m.leftOut.empty()) printf("  %s%zu functions left out (externs.h lists why)\n", m.msvc ? "target msvc: " : "", m.leftOut.size());
        if (m.msvc) printf("  target msvc: build with toolset %s, %s (%s)\n", m.msvcVer.empty() ? "(unknown: the wrapper default)" : m.msvcVer.c_str(), m.msvcOpt.c_str(), m.msvcGuess.empty() ? "no Rich header / unwind data" : m.msvcGuess.c_str());
    }
    if (m.handEdits) printf("  edits: %zu function(s) changed by hand in src/ since the last emit, kept in edits/<RVA>.c\n", m.handEdits);
    if (m.sharedCopies) printf("  shared: %zu pasted-in copies in %zu functions call one of %zu helpers (externs.h, <helper>__inl)\n", m.sharedCopies, m.sharedFns, m.sharedHelpers);
    if (m.editsUsed) {
        printf("  edits: %zu functions use your version (edits/<RVA>.c)", m.editsUsed);
        if (m.editsMerged) printf(", %zu merged with changed output", m.editsMerged);
        if (!m.editsRedo.empty()) printf(", %zu made by auto-fix replaced by new output (kept in edits/<RVA>.old.c; run auto-fix again)", m.editsRedo.size());
        if (!m.editsStale.empty()) {
            printf(", %zu STALE (dc's output changed since the edit began: edits/stale.txt)", m.editsStale.size());
            std::string st;
            for (uint32_t r : m.editsStale) { char b[32]; snprintf(b, sizeof b, "%08X\n", r); st += b; }
            WriteFile(o.out + "/edits/stale.txt", st);
        } else { std::error_code ec; std::filesystem::remove(o.out + "/edits/stale.txt", ec); }
        printf("\n");
    }
    if (m.msvc) {   // the same build as a Visual Studio solution (last: it reads the finished Makefile and link.rsp)
        std::string rep;
        if (WriteVsProject(o.out, rep)) printf("  project: %s\n", rep.c_str());
        else printf("  project: not written (%s)\n", rep.c_str());
    }
    if (o.compile) return CompileTree(m, o);
    return 0;
}

} // namespace emitall
