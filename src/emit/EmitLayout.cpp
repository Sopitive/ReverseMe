// EmitLayout.cpp — `emit`: a source tree from decompile-all output (docs/EMIT.md).
//
// Input: <dir>/fn/<RVA>.c (dc text with auto names) + status.jsonl.
// Output in <dir>: prelude.h, externs.h, globals.c, src/<group>.c, groups.json, names.json.
// The text is rewritten token by token (never inside literals/comments):
//   sub_X           -> the provider's function name (sanitised, unique) when it has one
//   qword_X etc.    -> the data object that holds X, typed by how the code accesses it
//   x.m128_f32[i]   -> x[i] / __RM_PS(x)[i] (vector lane access, see prelude.h)
//   A.dll_OrdN(...) -> A_dll_OrdN(...) (ordinal imports)
#include "EmitLayout.h"
#include "dc/Lift.h"
#include "dc/RetUse.h"
#include "EmitScan.h"
#include "EmitUtil.h"
#include "dc/Bridge.h"
#include "dc/Dc.h"
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace emitall {

#pragma clang diagnostic ignored "-Wc23-extensions"
static const char kPrelude[] = {
#embed "rm_prelude.h"
    , 0 };
static const char kPreludeSse[] = {
#embed "rm_prelude_sse.h"
    , 0 };

std::string PreludeText() {
    std::string p = kPrelude;
    size_t at = p.find("#include \"prelude_sse.h\"");
    if (at != std::string::npos) p.replace(at, strlen("#include \"prelude_sse.h\""), kPreludeSse);
    return p;
}

// identifiers the prelude defines (macros / inline functions): never declared again
std::unordered_set<std::string> PreludeNamesForEmit() {
    auto names = PreludeNamesOf(PreludeText());
    // Declared by the intrinsic headers included from the prelude. A separate
    // unprototyped declaration would turn a lifted instruction into an external call.
    names.insert({ "__lzcnt16", "__lzcnt", "__lzcnt64", "_tzcnt_u16", "_tzcnt_u32", "_tzcnt_u64",
                   "__popcnt16", "__popcnt", "__popcnt64" });
    return names;
}

std::unordered_set<std::string> PreludeNamesOf(const std::string& p) {
    std::unordered_set<std::string> s;
    size_t i = 0;
    while ((i = p.find("#define ", i)) != std::string::npos) {
        i += 8; size_t j = i;
        while (j < p.size() && (isalnum((unsigned char)p[j]) || p[j] == '_')) ++j;
        s.insert(p.substr(i, j - i));
    }
    for (const char* ty : { "float ", "double " }) {     // libm prototypes
        size_t q = 0, l = strlen(ty);
        while ((q = p.find(ty, q)) != std::string::npos) {
            q += l; size_t j = q;
            while (j < p.size() && (isalnum((unsigned char)p[j]) || p[j] == '_')) ++j;
            if (j < p.size() && p[j] == '(' && j > q) s.insert(p.substr(q, j - q));
        }
    }
    for (const char* k : { "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum", "extern",
                           "float", "for", "goto", "if", "inline", "int", "long", "register", "restrict", "return", "short", "signed",
                           "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void", "volatile", "while",
                           "_Bool", "bool", "main", "__int8", "__int16", "__int32", "__int64", "__int128", "__fastcall", "__cdecl", "__stdcall", "__declspec", "__asm", "__attribute__", "aligned", "_BYTE", "_WORD", "_DWORD", "_QWORD", "_OWORD", "__m128", "__m128i", "__m128d" })
        s.insert(k);
    return s;
}

std::string SanitizeName(const std::string& n) {
    std::string o;
    // a template name keeps what distinguishes `A<int*>` from `A<int>` (still `_`-joined, unique via UniqueName);
    // everything else is the plain one-character-one-underscore mapping
    bool tpl = n.find('<') != std::string::npos;
    for (char c : n) {
        if (tpl && c == '*') o += "_ptr";
        else if (tpl && c == '&') o += "_ref";
        else o += (isalnum((unsigned char)c) || c == '_') ? c : '_';
    }
    while (!o.empty() && o.back() == '_' && !n.empty() && n.back() == '?') o.pop_back();
    if (o.empty() || isdigit((unsigned char)o[0])) o = "_" + o;
    return o;
}


// ---- model ----------------------------------------------------------------------------------
void Model::load(const Ctx& c, const Options& o) {
    status = ReadStatus(o.out + "/status.jsonl");
    for (auto& [rva, st] : status) {
        if (st.status != "ok") continue;
        char nm[32]; snprintf(nm, sizeof nm, "/fn/%08X.c", rva);
        Fn f; f.rva = rva;
        if (!ReadFile(o.out + nm, f.raw)) continue;
        size_t e = f.raw.find('\n');
        f.proto = f.raw.substr(0, e);
        fns[rva] = std::move(f);
    }
    std::string err;
    dc::SetVoidUnreadReturns(!getenv("REVERSEME_EMIT_READABLE"));   // the prototypes decompile-all printed
    dec = dc::ForPath(c.pe, err);
    if (dec) { im = &dec->image(); dec->typeDb = dcbridge::Types(); }
    if (im) { pe = ReadPeInfo(*im); std::sort(pe.reloc64.begin(), pe.reloc64.end()); }
    base = c.base;
    // functions that are not C functions: never emitted as definitions (a C body would be wrong), listed
    // in externs.h with the reason; the toolchain supplies them
    if (im) for (auto it = fns.begin(); it != fns.end();) {
        std::string why = NonCFunction(*im, it->first);
        if (why.empty()) { ++it; continue; }
        excluded[it->first] = why;
        keptFns[it->first] = it->second;
        it = fns.erase(it);
    }
}

// `__chkstk` takes its size in rax and preserves every register; a delay-load `__tailMerge_X` takes the
// IAT slot in rax and saves/restores the argument registers around `__delayLoadHelper2`, and each
// per-import stub (`lea rax, [slot]; jmp __tailMerge_X`) only sets rax. None is expressible in C.
std::string NonCFunction(const dc::Image& im, uint32_t rva) {
    if (dc::IsChkstk(im, rva)) return dc::kChkstkWhy;
    auto tailMerge = [&](uint32_t r) {
        static const uint8_t pat[] = { 0x48, 0x89, 0x4C, 0x24, 0x08, 0x48, 0x89, 0x54, 0x24, 0x10, 0x4C, 0x89, 0x44, 0x24, 0x18,
                                       0x4C, 0x89, 0x4C, 0x24, 0x20, 0x48, 0x83, 0xEC };
        if (!im.valid(r, sizeof pat + 64) || memcmp(im.ptr(r), pat, sizeof pat) != 0) return false;   // spills rcx..r9
        for (uint32_t k = sizeof pat; k < sizeof pat + 64; ++k)   // ... then `mov rdx, rax`: the IAT slot
            if (im.u8(r + k) == 0x48 && im.u8(r + k + 1) == 0x8B && im.u8(r + k + 2) == 0xD0) return true;
        return false;
    };
    if (tailMerge(rva)) return "delay-load __tailMerge: takes the IAT slot in rax; the linker (/DELAYLOAD) generates it";
    if (im.valid(rva, 12) && im.u8(rva) == 0x48 && im.u8(rva + 1) == 0x8D && im.u8(rva + 2) == 0x05 && im.u8(rva + 7) == 0xE9 &&
        tailMerge(rva + 12 + (int32_t)im.u32(rva + 8)))
        return "delay-load import stub: passes the IAT slot in rax to __tailMerge; the linker (/DELAYLOAD) generates it";
    // `jmp qword ptr [__imp_X]` alone: the linker's thunk for a call to an import declared without dllimport. As C it was a
    // 15-35 byte wrapper (`return X(..);` with a frame and the arguments) -- 668 reach functions, none matching.
    // (also with a REX.W prefix, `48 FF 25`: MSVC's form for a variadic import such as iswprint's thunk)
    uint32_t px = im.valid(rva, 7) && im.u8(rva) == 0x48 ? 1 : 0;
    if (im.valid(rva, 6 + px) && im.u8(rva + px) == 0xFF && im.u8(rva + px + 1) == 0x25) {
        uint32_t slot = rva + px + 6 + (int32_t)im.u32(rva + px + 2);
        const dc::RuntimeFn* p = im.pdataAt(rva);
        if (im.iat.count(slot) && (!p || p->end - p->begin <= 8))
            return "import stub: `jmp [__imp_X]`, the linker's thunk for an import called without dllimport";
    }
    return {};
}

uint32_t Model::rvaOf(uint64_t va) const { return va >= base ? (uint32_t)(va - base) : (uint32_t)va; }

void Model::scan() {
    // imports: name as printed (dc strips __imp_) -> sanitised C name
    // dc's own spelling (DECOMPILER.md "Identifiers"): a leading run of non-identifier characters
    // goes, every other run becomes one '_' (`?_Xlength_error@std@@YAXPEBD@Z` -> `_Xlength_error_std_YAXPEBD_Z`)
    auto dcSpell = [](const std::string& n) { return dc::CIdent(n); };   // the printer's own spelling (PeInfo.h DcSpell)
    if (im) for (auto& [slot, nm] : im->iat) {
        std::string cn = dcSpell(nm);
        importName[nm] = cn;
        importName[cn] = cn;
        originalImport.emplace(cn, nm);
    }
    if (im) {   // how the original calls each import: through a thunk (a `jmp [slot]` that a call/jmp targets) or `call/jmp [slot]` directly
        std::unordered_set<uint32_t> targets;
        std::vector<std::pair<uint32_t, uint32_t>> viaSlot;   // (instruction rva, slot) of every FF 15 / FF 25 rip-relative to an IAT slot
        for (auto& sec : im->secs) {
            if (!sec.exec()) continue;
            uint32_t end = sec.va + std::max(sec.vsize, sec.rawsize);
            for (uint32_t r = sec.va; r + 6 <= end; ++r) {
                uint8_t b0 = im->u8(r), b1 = im->u8(r + 1);
                if (b0 == 0xE8 || b0 == 0xE9) targets.insert(r + 5 + im->u32(r + 1));
                if (b0 == 0xFF && (b1 == 0x15 || b1 == 0x25)) {
                    uint32_t slot = r + 6 + im->u32(r + 2);
                    if (im->iat.count(slot)) viaSlot.push_back({ r, slot });
                }
            }
        }
        std::map<uint32_t, std::pair<int, int>> use;   // slot -> (thunk uses, direct uses)
        for (auto& [r, slot] : viaSlot) {
            bool thunk = im->u8(r + 1) == 0x25 && targets.count(r);
            (thunk ? use[slot].first : use[slot].second)++;
        }
        for (auto& [slot, td] : use) if (td.first > 0 && td.second == 0) thunkOnlyImports.insert(im->iat.at(slot));
    }
    // import names that are not identifiers (`WS2_32.dll_Ord8`, `?_Xlength_error@std@@YAXPEBD@Z`)
    std::vector<std::pair<std::string, std::string>> oddImports;
    for (auto& [nm, cn] : importName) if (nm != cn) oddImports.push_back({ nm, cn });
    for (auto& [rva, f] : fns) {
        std::string text = f.raw;
        for (auto& [nm, cn] : oddImports) for (size_t p = 0; (p = text.find(nm + "(", p)) != std::string::npos; p += cn.size()) text.replace(p, nm.size(), cn);
        Lex(text, [&](const Tok& t) {
            std::string w = text.substr(t.pos, t.len);
            uint64_t va; Form k = ParseAuto(w, va);
            if (k == Form::Sub) { uint32_t r = rvaOf(va); f.callees.insert(r); codeRefs.insert(r); return; }
            if (k != Form::None) {
                uint32_t r = rvaOf(va);
                DataRef& d = data[r];
                d.forms |= 1u << (unsigned)k;
                if (t.next == '[') d.indexed = true; else if (FormSize(k)) d.scalar = true;
                if (k == Form::Unk || k == Form::Off) { if (!t.amp) d.bareAddr = true; }
                uint8_t sz = FormSize(k);
                if (sz > d.maxSize) d.maxSize = sz;
                return;
            }
            if (t.next == '(' && !t.member) f.calledIds.insert(w);
        }, [&](size_t pos, size_t len, bool comment) {
            // source-file evidence: "dir\\file.cpp" or "file.cpp:123" in literals and record comments
            std::string s = text.substr(pos, len);
            size_t q = 0;
            while ((q = s.find('"', q)) != std::string::npos) {
                size_t e = s.find('"', q + 1); if (e == std::string::npos) break;
                std::string v = s.substr(q + 1, e - q - 1); q = e + 1;
                std::string file = SourceFileOf(v);
                if (!file.empty()) f.files.push_back(file);
                if (!comment) break;
            }
        });
    }
}

// "d:\\p4\\...\\players.cpp" / "players.cpp:1260" -> "players"
std::string SourceFileOf(const std::string& v) {
    std::string s = v;
    size_t colon = s.rfind(':');
    if (colon != std::string::npos && colon + 1 < s.size() && isdigit((unsigned char)s[colon + 1])) s = s.substr(0, colon);
    size_t dot = s.rfind('.');
    if (dot == std::string::npos || s.size() > 260) return {};
    std::string ext = s.substr(dot + 1);
    if (ext != "cpp" && ext != "c" && ext != "cc" && ext != "cxx" && ext != "inl" && ext != "h" && ext != "hpp") return {};
    size_t sl = s.find_last_of("\\/");
    std::string b = s.substr(sl == std::string::npos ? 0 : sl + 1, dot - (sl == std::string::npos ? 0 : sl + 1));
    if (b.empty()) return {};
    for (char ch : b) if (!(isalnum((unsigned char)ch) || ch == '_' || ch == '-' || ch == '.')) return {};
    std::string o; for (char ch : b) o += (char)tolower((unsigned char)(ch == '-' || ch == '.' ? '_' : ch));
    // keep the extension for headers/inl so `foo.h` and `foo.cpp` stay apart
    if (ext == "h" || ext == "hpp" || ext == "inl") o += "_" + ext;
    return o;
}

} // namespace emitall
