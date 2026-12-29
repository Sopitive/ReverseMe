// EmitModel.cpp — names, data objects, source-file groups and the text rewrite for `emit`.
#include "EmitLayout.h"
#include <regex>
#include "dc/Bridge.h"
#include "dc/Dc.h"
#include "types/Db.h"
#include "dc/EmitC.h"   // UserScalarText
#include <algorithm>
#include <unordered_map>

namespace emitall {

std::unordered_set<std::string> PreludeNamesForEmit();
std::string SanitizeName(const std::string& n);

static std::string HexU(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }

// ---- names ------------------------------------------------------------------------------------
// n, else n_<VA>, else n_<VA>_2, _3 ... : the first not in `used`
std::string UniqueName(const std::string& n, uint64_t va, const std::unordered_set<std::string>& used) {
    if (!used.count(n)) return n;
    std::string b = n + "_" + HexU(va);
    if (!used.count(b)) return b;
    for (int k = 2;; ++k) { std::string t = b + "_" + std::to_string(k); if (!used.count(t)) return t; }
}

// Identifiers a C header declares as types: `typedef ... NAME;` (the last identifier before the `;` at
// brace depth 0) and `struct/union/enum NAME`. A token scan: types.h is ~15 MB.
std::unordered_set<std::string> TypeNamesOf(const std::string& h) {
    std::unordered_set<std::string> out;
    std::string lastId;
    bool inTypedef = false, wantTag = false;
    int depth = 0;
    for (size_t i = 0; i < h.size();) {
        char c = h[i];
        if (isspace((unsigned char)c)) { ++i; continue; }
        if (c == '/' && i + 1 < h.size() && h[i + 1] == '*') { size_t e = h.find("*/", i + 2); i = e == std::string::npos ? h.size() : e + 2; continue; }
        if (c == '/' && i + 1 < h.size() && h[i + 1] == '/') { size_t e = h.find('\n', i); i = e == std::string::npos ? h.size() : e; continue; }
        if (c == '#') { size_t e = h.find('\n', i); i = e == std::string::npos ? h.size() : e; continue; }
        if (isalpha((unsigned char)c) || c == '_') {
            size_t j = i; while (j < h.size() && (isalnum((unsigned char)h[j]) || h[j] == '_')) ++j;
            std::string id = h.substr(i, j - i);
            if (wantTag) { out.insert(id); wantTag = false; }
            if (id == "struct" || id == "union" || id == "enum") wantTag = true;
            if (id == "typedef" && depth == 0) inTypedef = true;
            lastId = id; i = j; continue;
        }
        wantTag = false;
        if (c == '{') ++depth;
        else if (c == '}') --depth;
        else if (c == ';' && depth == 0 && inTypedef) { if (!lastId.empty()) out.insert(lastId); inTypedef = false; }
        ++i;
    }
    return out;
}
void Model::buildNames(const Ctx& c) {
    reserved = PreludeNamesForEmit();
    if (msvc) {   // the MSVC prelude's names (wrappers, helpers) and what MSVC declares itself are taken too
        for (auto& n : PreludeNamesOf(PreludeTextMsvc())) reserved.insert(n);
        for (auto& n : MsvcCrtNames()) reserved.insert(n);
    }
    std::unordered_set<std::string>& s = reserved;
    // C library names: a provider name like `free` must not define (or link as) the CRT function
    for (const char* k : { "free", "malloc", "calloc", "realloc", "memset", "memcpy", "memmove", "memcmp", "memchr",
                           "strlen", "strcmp", "strncmp", "strcpy", "strncpy", "strcat", "strchr", "strrchr", "strstr",
                           "sprintf", "snprintf", "printf", "fprintf", "vsprintf", "sscanf", "atoi", "atof", "strtol",
                           "strtoul", "qsort", "bsearch", "abs", "labs", "rand", "srand", "exit", "abort", "time",
                           "wcslen", "wcscmp", "wcscpy", "tolower", "toupper", "isdigit", "isspace", "isalpha" })
        s.insert(k);
    for (auto& [nm, cn] : importName) reserved.insert(cn);
    for (auto& t : typeNames) reserved.insert(t);   // a function named like a struct (`ROCKALL_FRONT_END`) breaks externs.h
    std::unordered_set<std::string> used(reserved.begin(), reserved.end());
    std::set<uint32_t> code(codeRefs);
    for (auto& [r, f] : fns) code.insert(r);
    // provider names first (address order), auto names for the rest; every clash (another function, an
    // import, a prelude name, a type, dc's own a1/v1/LABEL_1 locals) gets the address, then a counter
    for (uint32_t r : code) {
        auto it = c.names.find(r);
        if (it == c.names.end()) continue;
        std::string n = SanitizeName(it->second);
        if (it->second.find('<') != std::string::npos) tplName[r] = it->second;
        static const std::regex localRe("([av][0-9]+|LABEL_[0-9]+)");
        bool local = std::regex_match(n, localRe);
        if (n.rfind("sub_", 0) == 0 || n.rfind("nullsub", 0) == 0 || local) n += "_" + HexU(base + r);
        n = UniqueName(n, base + r, used);
        used.insert(n); fnName[r] = n;
    }
    for (uint32_t r : code) if (!fnName.count(r)) { std::string n = "sub_" + HexU(base + r); used.insert(n); fnName[r] = n; }
    reserved = used;   // data names must not collide with any of these
}

// ---- data objects -----------------------------------------------------------------------------
void Model::buildData(const Ctx& c) {
    std::unordered_set<std::string> used(reserved.begin(), reserved.end());
    // a global is a `#define NAME (*(T *)(block + off))` in externs.h: named like a member of a user struct, it would rewrite
    // every `.NAME` / `->NAME` (halo3.dll's `description` global turned `v1->m_metadata.description` into a syntax error) --
    // such a global takes its address too (UniqueName)
    if (const types::Db* db = dcbridge::Types(); db && db->hasUser())
        for (auto& S : db->user()->t.structs) for (auto& m : S.m) if (!m.name.empty()) used.insert(m.name);
    auto secOf = [&](uint32_t r) -> const dc::Section* { return im ? im->sectionOf(r) : nullptr; };
    struct Open { uint32_t start = 0, end = 0; std::vector<uint32_t> members; const dc::Section* sec = nullptr; };
    std::vector<Open> groups;
    std::map<uint32_t, uint32_t> userExt;   // a user-typed global is one object over its whole type
    if (const types::Db* db = dcbridge::Types(); db && db->hasUser())
        for (auto& [g, t] : db->user()->a.globals)
            if (const types::UTy* ut = db->userParse(t)) userExt[g] = ut->isStructVal() ? db->user()->t.structs[ut->sid].size : 8;
    // addresses only bytes.S names: the interior of an object the C text defines (a group start would turn that object
    // into a byte array and lose its type and alignment), an object of their own where no earlier object is in the section
    std::vector<uint32_t> interior;
    for (uint32_t w : weakData) {
        auto it = data.find(w);
        if (it == data.end() || it->second.forms || it->second.scalar || it->second.indexed) continue;
        const dc::Section* ws = secOf(w);
        bool covered = false;
        for (auto p = it; p != data.begin();) {
            --p;
            if (secOf(p->first) != ws) break;
            if (!weakData.count(p->first) || p->second.forms || p->second.scalar || p->second.indexed) { covered = true; break; }
        }
        if (covered) { interior.push_back(w); data.erase(it); }
    }
    for (auto& [r, d] : data) {
        uint32_t ext = std::max<uint32_t>(1, d.maxSize);
        if (auto ue = userExt.find(r); ue != userExt.end()) ext = std::max(ext, ue->second);
        const dc::Section* s = secOf(r);
        if (!groups.empty() && r < groups.back().end && groups.back().sec == s) {
            Open& g = groups.back(); g.members.push_back(r); g.end = std::max(g.end, r + ext);
        } else {
            Open g; g.start = r; g.end = r + ext; g.members.push_back(r); g.sec = s; groups.push_back(g);
        }
    }
    for (size_t i = 0; i < groups.size(); ++i) {
        Open& g = groups[i];
        DataObj o; o.rva = g.start;
        uint32_t secEnd = g.sec ? g.sec->va + std::max(g.sec->vsize, g.sec->rawsize) : g.end;
        uint32_t next = i + 1 < groups.size() && groups[i + 1].sec == g.sec ? groups[i + 1].start : secEnd;
        o.size = std::max(g.end - g.start, std::min(next, secEnd) - g.start);
        if (o.size > (64u << 20)) o.size = g.end - g.start;
        o.section = g.sec ? g.sec->name : "?";
        o.initialised = g.sec && g.start < g.sec->va + g.sec->rawsize;
        const DataRef& d0 = data[g.start];
        int sized = 0; Form f = Form::None;
        for (int k = (int)Form::Byte; k <= (int)Form::Dbl; ++k) if (d0.forms & (1u << k)) { ++sized; f = (Form)k; }
        if (g.members.size() == 1 && sized == 1 && !d0.bareAddr) {
            o.form = f;
            o.kind = d0.indexed ? DataObj::Array : DataObj::Scalar;
            uint32_t es = FormSize(f);
            if (o.kind == DataObj::Array) o.size = std::max(es, o.size / es * es);
        } else o.kind = DataObj::Bytes;
        // name: the provider's, else the IDA-style auto name
        std::string n;
        auto it = c.names.find(g.start);
        if (it != c.names.end()) {
            n = SanitizeName(it->second);
            static const std::regex localRe("([av][0-9]+|LABEL_[0-9]+)");
            if (std::regex_match(n, localRe)) n += "_" + HexU(base + g.start);
            n = UniqueName(n, base + g.start, used);
        }
        if (n.empty() || used.count(n)) {
            static const char* pre[] = { "", "", "byte_", "word_", "dword_", "qword_", "xmmword_", "flt_", "dbl_", "unk_", "unk_" };
            n = std::string(o.kind == DataObj::Bytes ? "unk_" : pre[(int)o.form]) + HexU(base + g.start);
        }
        used.insert(n); o.name = n;
        for (uint32_t m : g.members) refObj[m] = { g.start, m - g.start };
        objs[g.start] = o;
    }
    for (uint32_t w : interior) {
        auto o = objs.upper_bound(w);
        if (o == objs.begin()) continue;
        --o;
        if (w < o->first + o->second.size) refObj[w] = { o->first, w - o->first };
    }
}

// User-typed globals (`types <m> set-global`): an object that starts at the global and covers it is
// declared through a union of its raw bytes and the user type (EmitWrite.cpp); dc prints the typed
// view (`unk_X.member`, `qword_X->member`, `qword_X = p`), every other reference the raw bytes.
void Model::markUserGlobals() {
    const types::Db* db = dcbridge::Types();
    if (!db || !db->hasUser()) return;
    for (auto& [g, t] : db->user()->a.globals) {
        const types::UTy* ut = db->userParse(t);
        auto it = objs.find(g);
        if (!ut || it == objs.end()) continue;
        uint32_t need = ut->isStructVal() ? db->user()->t.structs[ut->sid].size : 8;
        if (it->second.size < need || (!ut->isStructVal() && !ut->isPtr())) continue;
        it->second.utype = db->userSpell(*ut); it->second.uptr = ut->isPtr();
    }
}

// Replacement for a data token. `out` holds the text before it (a unary '&' may be popped).
std::string Model::dataExpr(Form k, uint32_t r, bool amp, bool indexed, std::string& out, char next) {
    auto ro = refObj.find(r);
    if (ro == refObj.end()) return {};
    DataObj o = objs[ro->second.first];
    uint32_t off = ro->second.second;
    if (!o.utype.empty()) {   // the typed view (a macro over the union) or the raw bytes
        if (off == 0 && !amp && o.uptr && k == Form::Qword) return o.name;
        // `&g->m`: the `&` takes the member (`->` binds first), not g -- the typed pointer, the `&` left where it is
        // (as the raw bytes it became `((__int64)&g_u.raw)->m`, C2227 in halo3.dll's game globals)
        if (off == 0 && o.uptr && next == '-') return o.name;
        if (off == 0 && !o.uptr && k == Form::Unk && next == '.') return o.name;
        o.name += "_u.raw";
    }
    // dc's value model has no pointers: `&g` is an integer address that takes part in integer
    // arithmetic (`a1 - &unk_X`, `-(c != 0) & &byte_X`) and is passed as __int64. So an address
    // of a global becomes `(__int64)&obj` (byte-granular, like dc means it), not a C pointer.
    auto popAmp = [&]() { if (amp && !out.empty() && out.back() == '&') { out.pop_back(); return true; } return false; };
    bool addr = amp && !indexed;
    if (o.kind == DataObj::Scalar) {
        if (addr && popAmp()) return "((__int64)&" + o.name + ")";
        return o.name;
    }
    if (o.kind == DataObj::Array) {
        if (indexed) return o.name;
        if (addr && popAmp()) return "((__int64)" + o.name + ")";
        if (FormSize(k) == 0) return o.name;
        return o.name + "[0]";
    }
    std::string b = off ? "(" + o.name + " + " + std::to_string(off) + ")" : o.name;
    if (FormSize(k) == 0) { if (popAmp()) return "((__int64)" + b + ")"; return b; }   // &unk_X -> integer address; bare = odd-size load (printer issue)
    std::string t = FormType(k);
    if (indexed) return "((" + t + " *)" + b + ")";
    if (addr && popAmp()) return "((__int64)" + b + ")";
    return "(*(" + t + " *)" + b + ")";
}

// x.m128_f32[i] -> x[i] (x a declared __m128 variable) or __RM_PS(x)[i]; x.m128d_f64[i] -> __RM_PD(x)[i]
static std::string RewriteLanes(const std::string& s) {
    if (s.find(".m128") == std::string::npos) return s;
    std::set<std::string> m128;
    { size_t p = 0; while ((p = s.find("  __m128 ", p)) != std::string::npos) { p += 9; size_t e = s.find(';', p); if (e != std::string::npos) m128.insert(s.substr(p, e - p)); } }
    // one rewrite at a time, re-lexing in between: nested lane reads (`(x.m128_f32[0] * y).m128_f32[0]`)
    // move each other's positions
    std::string o = s;
    for (int guard = 0; guard < 100000; ++guard) {
        size_t dot = std::string::npos, mlen = 0;
        Lex(o, [&](const Tok& t) {
            if (dot != std::string::npos || t.prev != '.' || t.next != '[') return;
            if (o.compare(t.pos, t.len, "m128_f32") == 0 || o.compare(t.pos, t.len, "m128d_f64") == 0) {
                size_t d = t.pos; while (d > 0 && o[d - 1] != '.') --d;
                dot = d - 1; mlen = t.pos + t.len - dot;
            }
        });
        if (dot == std::string::npos) break;
        size_t st = PostfixStart(o, dot);
        std::string x = o.substr(st, dot - st);
        bool f64 = o.compare(dot + 1, 9, "m128d_f64") == 0;
        std::string rep = !f64 && m128.count(x) ? x : (f64 ? "__RM_PD(" : "__RM_PS(") + x + ")";
        o.replace(st, mlen + (dot - st), rep);
    }
    return o;
}

std::string Model::rewriteText(const Fn& f, const std::string& s0) {
    std::string s = RewriteLanes(s0);
    for (auto& [nm, cn] : importName) if (nm != cn && s.find(nm) != std::string::npos) {
        size_t p = 0; while ((p = s.find(nm + "(", p)) != std::string::npos) { s.replace(p, nm.size(), cn); p += cn.size(); usedImports.insert(nm); }
    }
    return Rewrite(s, [&](const Tok& t, const std::string& w, std::string& out) -> bool {
        if (t.member) return false;
        uint64_t va; Form k = ParseAuto(w, va);
        if (k == Form::Sub) { auto it = fnName.find(rvaOf(va)); if (it == fnName.end()) return false; out += it->second; return true; }
        if (k != Form::None) { std::string e = dataExpr(k, rvaOf(va), t.amp, t.next == '[', out, t.next); if (e.empty()) return false; out += e; return true; }
        // The C spelling of an ordinal or decorated import is sanitized. Its
        // prototype and thunk metadata are keyed by the name in the PE.
        auto imp = originalImport.find(w);
        if (imp != originalImport.end()) usedImports.insert(imp->second);
        return false;
    });
}

// --link: C text that is undefined behaviour and that clang then compiles to nothing. dc prints a 64-bit xgetbv value as
// `(char)hi << 0x20 | (char)lo` (a char shifted by 32: poison, and the rest of the function, __isa_available_init in the
// CRT startup, is dropped): the value is 64 bits wide.
// --link (clang): in C, dereferencing an `__m128 *` / `_OWORD *` asserts 16-byte alignment, so clang may emit movaps
// or fold the load into an SSE op (andnps/pxor [mem]) -- a #GP wherever the rebuilt image cannot keep the address
// 16-aligned (data at its original offset, a pointer computed from it). dc prints such pointer types from many
// paths (vector loads/stores, typed memory refs, intrinsic arguments, parameters), so rewrite them all here to the
// aligned(1) twins (clang's own __m128_u / __m128i_u / __m128d_u, the prelude's _UOWORD): movups/movdqu, no fold.
// Value types (locals, the compiler's own frame) are untouched and keep their alignment.
static std::string LinkFixAlignText(const std::string& s) {
    static const std::pair<const char*, const char*> kTy[] = {
        { "__m128 *", "__m128_u *" }, { "__m128i *", "__m128i_u *" }, { "__m128d *", "__m128d_u *" }, { "_OWORD *", "_UOWORD *" } };
    std::string out = s;
    for (auto& [from, to] : kTy) {
        size_t fl = strlen(from), tl = strlen(to);
        for (size_t p = out.find(from); p != std::string::npos; p = out.find(from, p)) {
            char prev = p ? out[p - 1] : ' ';
            if (isalnum((unsigned char)prev) || prev == '_') { p += fl; continue; }   // part of a longer name
            out.replace(p, fl, to);
            p += tl;
        }
    }
    return out;
}

static std::string LinkFixText(const std::string& s) {
    static const std::regex xg("\\(char\\)(_xgetbv_hi\\([^()]*\\)) << 0x20 \\| \\(char\\)(_xgetbv_lo\\([^()]*\\))");
    if (s.find("_xgetbv_hi(") == std::string::npos) return s;
    return std::regex_replace(s, xg, "(((unsigned long long)$1 << 0x20) | (unsigned long long)$2)");
}

// --link: an import thunk (`jmp [IAT slot]`) takes its arguments to the import untouched. When dc knows no prototype for the
// import it prints `return imp();` and the C compiler is free to clobber rcx..r9 before the call: the import then runs with
// garbage (_initialize_onexit_table(table) crashed the DLL at process exit). The thunk forwards four argument registers
// as an old-style (unprototyped) definition (`()` declarations only: a `(void)` one is a real prototype), so the callers, which already pass what the machine code set, compile as before.
static bool LinkFixThunk(std::string& text) {
    static const std::regex th("^([^\\n]*\\()\\)\\n\\{\\n  (return )?([A-Za-z_][A-Za-z_0-9]*)\\(\\);\\n\\}\\n?$");
    std::smatch m;
    if (!std::regex_match(text, m, th)) return false;
    bool nl = !text.empty() && text.back() == '\n';
    text = m[1].str() + "a1, a2, a3, a4)\n  __int64 a1, a2, a3, a4;\n{\n  " + m[2].str() + m[3].str() + "(a1, a2, a3, a4);\n}" + (nl ? "\n" : "");
    return true;
}

// --link: a bare negative literal passed to an import is an `int` to the unprototyped call, zero-extended into the register:
// CreateIoCompletionPort(-1, ...) got 0xFFFFFFFF instead of INVALID_HANDLE_VALUE and returned NULL. `-1LL` is the same to a
// 32-bit parameter and right for a 64-bit one.
static std::string LinkFixImportArgs(const std::string& s, const std::map<std::string, std::string>& imports) {
    if (s.find("-") == std::string::npos) return s;
    static const std::regex call("\\b([A-Za-z_][A-Za-z_0-9]*)\\(([^()]*)\\)");
    static const std::regex neg("^(\\s*)(-[0-9]+)(\\s*)$");
    std::string out;
    size_t last = 0;
    for (auto it = std::sregex_iterator(s.begin(), s.end(), call); it != std::sregex_iterator(); ++it) {
        const std::smatch& m = *it;
        auto imp = imports.find(m[1].str());
        if (imp == imports.end() || imp->second != m[1].str()) continue;
        std::string args = m[2].str(), na;
        bool changed = false;
        for (size_t a = 0; a <= args.size();) {
            size_t c = args.find(',', a);
            if (c == std::string::npos) c = args.size();
            std::string one = args.substr(a, c - a);
            std::smatch nm;
            if (std::regex_match(one, nm, neg)) { one = nm[1].str() + nm[2].str() + "LL" + nm[3].str(); changed = true; }
            na += one;
            if (c < args.size()) na += ',';
            a = c + 1;
        }
        if (!changed) continue;
        out.append(s, last, (size_t)m.position(2) - last);
        out += na;
        last = (size_t)m.position(2) + args.size();
    }
    if (last == 0) return s;
    out.append(s, last, std::string::npos);
    return out;
}

void Model::rewrite() {
    // functions moved to bytes.S / left out before this point keep the declaration their callers were decompiled against
    for (auto& [r, f] : keptFns) {
        if (f.raw.empty()) continue;
        std::string t = rewriteText(f, f.raw);
        keptDecl[r] = t.substr(0, t.find('\n')) + ";";
    }
    for (auto& [r, f] : fns) {
        f.text = rewriteText(f, f.raw);
        size_t e = f.text.find('\n');
        f.decl = f.text.substr(0, e) + ";";
        if (linkFix) {
            std::string t = LinkFixText(f.text);
            t = LinkFixImportArgs(t, importName);
            if (!msvc) {
                t = LinkFixAlignText(t);
                // the externs.h prototype must match the rewritten header (taken before LinkFixThunk, whose K&R
                // identifier-list header is not a valid prototype: that case keeps its `f()` declaration)
                f.decl = LinkFixAlignText(f.decl);
            }
            if (!msvc && im && im->u8(r) == 0xFF && im->u8(r + 1) == 0x25) LinkFixThunk(t);
            if (t != f.text) { f.text = std::move(t); ++linkFixed; }
        }
    }
}

// Prototype of a referenced function that was not decompiled (sample runs): from dc's summary.
std::string Model::protoFor(uint32_t r) {
    const std::string& n = fnName[r];
    const dc::Summary* s = nullptr;
    if (dec && im && im->isExec(r)) dc::OnBigStack([&] { s = dec->summary(r, dec->maxDepth); });
    if (!s || !s->known) return "__int64 __fastcall " + n + "();";
    auto ty = [](uint8_t size, bool fl) -> std::string {
        if (fl) return size == 4 ? "float" : size == 8 ? "double" : "__m128";
        return size == 1 ? "char" : size == 2 ? "__int16" : size == 4 ? "int" : size == 16 ? "__int128" : "__int64"; };
    std::string rt = s->retSize == 8 && !s->retFloat ? dec->ptrTypeName(dec->typedRet(r)) : "";
    const types::Db* db = dec->typeDb;
    if (db && db->hasUser() && s->retSize) { std::string ut = dc::UserScalarText(*db, db->userRet(r), s->retSize, s->retFloat); if (!ut.empty()) rt = ut; }
    const bool lite = !getenv("REVERSEME_DC_NOPTR");   // dc's scalar-pointer typing (PtrParams.cpp); next to user types it stays on, except where the user gave a scalar
    auto userScalar = [&](const types::UTy* u) { return u && !u->isPtr(); };
    if (rt.empty() && lite && s->retPtr && s->retSize == 8 && !s->retFloat && !(db && db->hasUser() && userScalar(db->userRet(r)))) rt = "void *";
    // dc's own header rules (src/dc/Emit.cpp): an HVA result / argument (`__rm_hvaN`) and a whole-register vector travel
    // in xmm registers only under __vectorcall. A function kept as original bytes is declared from here, and its C
    // callers were written against dc's header -- `__rm_hva4 hv = GetEntityHealthBlockOffset(..)` against an
    // `__m128 __fastcall` declaration did not compile (0x49DBEC, kept for a register contract).
    if (rt.empty() && s->retHva >= 2) rt = "__rm_hva" + std::to_string(s->retHva);
    bool vc = s->retHva >= 2;
    for (auto& q : s->params) if (q.hva >= 2) vc = true;
    if (!vc) {
        if (s->retFloat && s->retSize == 16) vc = true;
        for (auto& q : s->params) if (q.isFloat && q.size == 16) vc = true;
        for (size_t i = 4; i < s->params.size() && vc; ++i) if (s->params[i].isFloat) vc = false;
    }
    std::string p = (!rt.empty() ? rt : s->retSize ? ty(s->retSize, s->retFloat) : std::string("void")) + (vc ? " __vectorcall " : " __fastcall ") + n + "(";
    for (size_t i = 0; i < s->params.size(); ++i) {
        if (s->params[i].hva >= 2) { p += (i ? ", " : "") + std::string("__rm_hva") + std::to_string((int)s->params[i].hva) + " a" + std::to_string(i + 1); continue; }
        std::string pt = dec->ptrTypeName(dec->typedParam(r, i, s->params));   // the rule dc's own prototypes follow (--types)
        if (pt.empty() && lite && s->params[i].ptr && !s->params[i].isFloat && s->params[i].size == 8 && !(db && db->hasUser() && userScalar(db->userArg(r, (int)i)))) pt = dc::PtrElemName(s->params[i].ptr) + " *";
        if (db && db->hasUser()) { std::string ut = dc::UserScalarText(*db, db->userArg(r, (int)i), s->params[i].size ? s->params[i].size : 8, s->params[i].isFloat); if (!ut.empty()) pt = ut; }
        if (pt.empty() && !s->params[i].isFloat && s->params[i].size < 4 && s->params[i].size && s->params[i].ty == dc::Ty::UInt) pt = s->params[i].size == 1 ? "unsigned __int8" : "unsigned __int16";   // the entry's movzx (Calls.cpp)
        // Match the definition and its callers: a wide XMM slot in a non-vectorcall
        // signature is carried as a low-lane double, not a by-reference vector.
        if (!vc && !im->be && s->params[i].isFloat && s->params[i].size == 16 &&
            (pt.empty() || pt == "__m128" || pt == "__m128d" || pt == "__m128i")) pt = "double";
        p += (i ? ", " : "") + (!pt.empty() ? pt : ty(s->params[i].size ? s->params[i].size : 8, s->params[i].isFloat)) + " a" + std::to_string(i + 1);
    }
    if (s->variadic) p += s->params.empty() ? "..." : ", ...";
    else if (s->params.empty()) p += "void";
    return p + ");";
}

} // namespace emitall
