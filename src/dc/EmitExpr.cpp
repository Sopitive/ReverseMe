// dc/EmitExpr.cpp — expressions to C text (Hex-Rays-like conventions:
// `*(_DWORD *)(a1 + 16)`, `qword_1412345678`, `sub_14...(a, b)`, LOBYTE-style
// helpers for partial values, COERCE_FLOAT for register-class moves).
#include "dc/RetUse.h"
#include "dc/EmitC.h"
#include "types/Db.h"
#include <cmath>
#include <cstring>

namespace dc {

enum { P_ASSIGN = 2, P_TERN = 3, P_LOR = 4, P_LAND = 5, P_BOR = 6, P_BXOR = 7, P_BAND = 8, P_EQ = 9, P_REL = 10,
       P_SHIFT = 11, P_ADD = 12, P_MUL = 13, P_UNARY = 14, P_POST = 15, P_PRIM = 16 };

static bool IsFloatish(const CPrinter& P, const EP& e) {
    if (!e) return false;
    if (e->ty == Ty::Float || e->ty == Ty::Vec || IsFloatOp(e->op)) return true;
    if (e->op == Op::Var) { auto w = P.web((int)e->k); return w && w->isFloat; }
    if (e->op == Op::Low || e->op == Op::Ite) return IsFloatish(P, e->a.back());
    return false;
}

namespace {
// A variable x86 shift consumes only the low 5 or 6 bits of CL. Arithmetic
// computing those bits can use unsigned int throughout, even when the IR
// distributed Low1 into its operands. Keep loads and non-modular operations
// (notably right shifts) at their original widths.
std::string ShiftCount(CPrinter& p, const EP& e, bool inArithmetic = false) {
    if (e->op == Op::Low && e->size == 1) {
        const EP& v = e->a[0];
        if (v->op != Op::Var || v->size > 8 || IsFloatish(p, v) || p.isWideVar(v) || p.isPtr(v)) return {};
        return (inArithmetic ? "(unsigned int)" : "") + p.expr(v, P_UNARY);
    }
    if (e->size != 1) return {};
    if (e->op == Op::Const) return std::to_string(e->k & 0xFF) + "U";
    if (e->op != Op::Add && e->op != Op::Sub && e->op != Op::Shl) return {};
    if (e->op == Op::Shl && (e->a[1]->op != Op::Const || e->a[1]->k >= 8)) return {};
    std::string left = ShiftCount(p, e->a[0], true), right = ShiftCount(p, e->a[1], true);
    if (left.empty() || right.empty()) return {};
    // `lea ecx, [r8+0FFh]; shl r12, cl`: the byte count minus one, as the source had it. As `n + 255` the count is always past the
    // width: undefined in C, and MSVC folds the shifted value to 0 (OpenSSL's BN_MONT window table: 8 bytes allocated for all of it)
    if (e->op == Op::Add && e->a[1]->op == Op::Const && (e->a[1]->k & 0xFF) >= 0x40) {
        const int c = (int)(int8_t)(uint8_t)e->a[1]->k;
        const unsigned m = (unsigned)(c < 0 ? -c : c) & 63u;   // (both shift widths divide 64)
        return m ? "(" + left + (c < 0 ? " - " : " + ") + std::to_string(m) + "U)" : left;
    }
    const char* op = e->op == Op::Shl ? " << " : e->op == Op::Sub ? " - " : " + ";
    return "(" + left + op + right + ")";
}

struct Proto { const char* ret; std::vector<const char*> params; };   // "" = integer
const Proto* KnownProto(const std::string& n) {
    static const std::map<std::string, Proto> t = {
        { "memset", { "void *", { "void *", "", "" } } }, { "memcpy", { "void *", { "void *", "const void *", "" } } },
        { "memmove", { "void *", { "void *", "const void *", "" } } }, { "memcmp", { "", { "const void *", "const void *", "" } } },
        { "memchr", { "void *", { "const void *", "", "" } } },
        { "strlen", { "", { "const char *" } } }, { "strcmp", { "", { "const char *", "const char *" } } },
        { "strncmp", { "", { "const char *", "const char *", "" } } }, { "_stricmp", { "", { "const char *", "const char *" } } },
        { "_strnicmp", { "", { "const char *", "const char *", "" } } }, { "strcpy", { "char *", { "char *", "const char *" } } },
        { "strncpy", { "char *", { "char *", "const char *", "" } } }, { "strcat", { "char *", { "char *", "const char *" } } },
        { "strchr", { "char *", { "const char *", "" } } }, { "strrchr", { "char *", { "const char *", "" } } },
        { "strstr", { "char *", { "const char *", "const char *" } } },
        { "wcslen", { "", { "const unsigned short *" } } }, { "wcscmp", { "", { "const unsigned short *", "const unsigned short *" } } },
        { "wcsncmp", { "", { "const unsigned short *", "const unsigned short *", "" } } },
        { "_wcsicmp", { "", { "const unsigned short *", "const unsigned short *" } } },
        { "_wcsnicmp", { "", { "const unsigned short *", "const unsigned short *", "" } } },
        { "wcschr", { "unsigned short *", { "const unsigned short *", "" } } }, { "wcsrchr", { "unsigned short *", { "const unsigned short *", "" } } },
        { "wcsstr", { "unsigned short *", { "const unsigned short *", "const unsigned short *" } } },
        { "wcscpy", { "unsigned short *", { "unsigned short *", "const unsigned short *" } } },
        { "wcsncpy", { "unsigned short *", { "unsigned short *", "const unsigned short *", "" } } },
        { "wcscat", { "unsigned short *", { "unsigned short *", "const unsigned short *" } } },
        { "free", { "", { "void *" } } }, { "malloc", { "void *", { "" } } }, { "calloc", { "void *", { "", "" } } },
        { "realloc", { "void *", { "void *", "" } } }, { "_aligned_malloc", { "void *", { "", "" } } },
        { "_aligned_free", { "", { "void *" } } },
        { "__stosb", { "", { "unsigned char *", "", "" } } }, { "__stosw", { "", { "unsigned short *", "", "" } } },
        { "__stosd", { "", { "unsigned long *", "", "" } } }, { "__stosq", { "", { "unsigned __int64 *", "", "" } } },
        { "__movsb", { "", { "unsigned char *", "const unsigned char *", "" } } },
        { "__movsw", { "", { "unsigned short *", "const unsigned short *", "" } } },
        { "__movsd", { "", { "unsigned long *", "const unsigned long *", "" } } },
        { "__movsq", { "", { "unsigned __int64 *", "const unsigned __int64 *", "" } } },
        { "_fxsave", { "", { "void *" } } }, { "_fxsave64", { "", { "void *" } } }, { "_fxrstor", { "", { "const void *" } } }, { "_fxrstor64", { "", { "const void *" } } },
    };
    auto it = t.find(n);
    if (it != t.end()) return &it->second;
    if (n.rfind("_Interlocked", 0) == 0) {   // _InterlockedOr / ...64 / ...16 / ...8: (volatile T *, ...)
        static std::map<std::string, Proto> il;
        auto j = il.find(n);
        if (j == il.end()) {
            const char* p = n.size() > 2 && n.compare(n.size() - 2, 2, "64") == 0 ? "volatile __int64 *"
                          : n.size() > 2 && n.compare(n.size() - 2, 2, "16") == 0 ? "volatile short *"
                          : n.back() == '8' ? "volatile char *" : "volatile long *";
            j = il.emplace(n, Proto{ "", { p, "", "" } }).first;
        }
        return &j->second;
    }
    return nullptr;
}
} // namespace

namespace { struct SseOp; const SseOp* SseLookup(const EP& e); }
bool CPrinter::floatish(const EP& e) const { return IsFloatish(*this, e); }

bool CPrinter::isUnsignedExpr(const EP& e) const {
    if (e->op == Op::Var) { auto w = web((int)e->k); return w && w->type.find("unsigned") != std::string::npos; }
    if (e->op == Op::ZExt) return true;
    if (e->op == Op::Low) return isUnsignedExpr(e->a[0]);
    if ((e->op == Op::Neg || e->op == Op::Not) && e->size >= 4 && e->a[0]->op != Op::ZExt) return isUnsignedExpr(e->a[0]);   // (a zero-extended comparison prints as a bare int)   // `-(unsigned int)x` is an unsigned int in C
    return false;
}

// The C type an extension's operand is computed in: `a - b - c` of three `_DWORD` fields is an unsigned int in C, so widening
// it (`cdqe` after the sub) must say `(int)` first; an expression of a signed-typed operand is signed.
static bool CUnsigned(const CPrinter& P, const EP& e) {
    if (e->size < 4) return false;
    switch (e->op) {
    case Op::Load: {
        if (P.tdb) { std::string ct = P.fieldLvType(e->a[0], e->size, false); if (ct == "int" || ct == "__int64" || ct == "long long") return false; }
        return true;
    }
    case Op::ZExt:
        // a char / short widened to int prints bare (`*(_WORD *)p`), and C PROMOTES it to a signed int: `(u16 + 0x18) * a2` is an int,
        // and its zero-extension to 64 bits needs `(unsigned int)` -- without it the sum sign-extended (Halo Wars 0x180085524:
        // `movzx; add eax, 18h; imul eax, esi; add rax, [rdi+20h]` -- the pointer was off by 4 GB for a product >= 2^31)
        if (e->size <= 4 && e->a[0]->size < 4) return false;
        return !IsCmpOp(e->a[0]->op) && e->a[0]->op != Op::LNot && e->a[0]->op != Op::LAnd && e->a[0]->op != Op::LOr;   // (a comparison prints bare, as an int)
    case Op::Var: case Op::Low: return P.isUnsignedExpr(e);
    case Op::Add: case Op::Sub: case Op::Mul: case Op::And: case Op::Or: case Op::Xor:
        return (e->a[0]->size == e->size && CUnsigned(P, e->a[0])) || (e->a[1]->size == e->size && CUnsigned(P, e->a[1]));
    case Op::Shl: case Op::Neg: case Op::Not: return e->a[0]->size == e->size && CUnsigned(P, e->a[0]);
    case Op::Shr: case Op::UDiv: case Op::URem: return true;
    default: return false;
    }
}

bool CPrinter::isPtr(const EP& e) const {
    if (tdb && !ptrCType(e).empty()) return true;
    switch (e->op) {
    case Op::Global: case Op::StackAddr: return true;
    case Op::Add: return isPtr(e->a[0]) != isPtr(e->a[1]);
    case Op::Sub: return isPtr(e->a[0]) && !isPtr(e->a[1]);
    case Op::Ite: return isPtr(e->a[1]) || isPtr(e->a[2]);
    case Op::Call: {
        std::string n = e->name;
        if (n.rfind("__imp_", 0) == 0) n = n.substr(6);
        if (n.empty() && e->a[0]->op == Op::Global) n = calleeName((uint32_t)e->a[0]->k);
        const Proto* p = KnownProto(CIdent(n));
        return p && *p->ret;
    }
    default: return false;
    }
}

bool CPrinter::isBytePtr(const EP& e) const {
    if (tdb) {   // a typed pointer (types DB): byte-granular only when it points at bytes
        std::string ct = ptrCType(e);
        // MSVC keeps the CRT's void * return type even when local untyped
        // pointers are emitted as _UNKNOWN *. Offset a call result in bytes.
        if (castArgs && e->op == Op::Call && ct == "void *") return false;
        if (!ct.empty()) return ct == "_BYTE *" || ct == "char *" || (ct == "void *" && !(tdb->hasUser() && !castArgs && e->op != Op::Add && e->op != Op::Sub));   // void *: GNU byte arithmetic (readable user-types output casts, as IDA does)
    }
    if (e->op == Op::Add || e->op == Op::Sub) return true;            // printed through a byte pointer already
    if (e->op == Op::Global) {
        uint32_t r = (uint32_t)e->k; std::string s;
        if (dec.image().isExec(r)) return false;
        if (dec.image().isReadOnlyData(r) && (dec.image().asciiAt(r, s))) return true;
        if (dec.image().isReadOnlyData(r) && dec.image().wideAt(r, s)) return false;   // L"..." steps by 2
        if (annotateRecords && !recordStrings(r).empty()) return false;   // printed as off_X
        return dataName(r, 0).rfind("unk_", 0) == 0;                    // `_UNKNOWN unk_X` is a byte
    }
    if (e->op == Op::StackAddr) {
        int64_t off = (int64_t)e->k;
        for (auto& s : stackVars) if (off >= s.lo && off < s.hi) return s.isVa || (s.hi - s.lo > 8 && !s.el) || off != s.lo || s.hi - s.lo == 1;
        for (auto& s : stackVars) if (off == s.hi && !s.isParam && !s.isVa) return true;   // one past a buffer: printed from its start
        return false;
    }
    return false;
}

// the bits of a float value used as an integer: COERCE_UNSIGNED_INT(x), lane 0 of a vector as _mm_cvtsi128_si32(v)
std::string CPrinter::bitsExpr(const EP& x) {
    if (x->op == Op::Low && (x->size == 4 || x->size == 8) && (isWideVar(x->a[0]) || x->a[0]->size == 16))
        return std::string(x->size == 8 ? "_mm_cvtsi128_si64(" : "_mm_cvtsi128_si32(") + vecExpr(x->a[0], 'i') + ")";
    if (isWideVar(x)) return "_mm_cvtsi128_si32(" + vecExpr(x, 'i') + ")";
    uint8_t sz = x->op == Op::Var && web((int)x->k) ? web((int)x->k)->width : x->size;
    return std::string(sz == 8 ? "COERCE_UNSIGNED_INT64(" : "COERCE_UNSIGNED_INT(") + expr(x, P_ASSIGN + 1, true) + ")";
}

// An address dc typed as a float: a stack argument or spill slot the code also reads with movsd (sapien.exe
// 0x140202010: `double a5` is a pointer the function stores through). C (and C++) cast no double to a pointer
// (`*(double *)a5` is an error): the address is the value's bits, `COERCE_UNSIGNED_INT64(a5)`, as dc prints it elsewhere.
std::string CPrinter::addrExpr(const EP& a, int minPrec) {
    if (a && a->size == 8 && IsFloatish(*this, a) && !isWideVar(a) && a->op != Op::Low) return bitsExpr(a);
    return expr(a, minPrec);
}

std::string CPrinter::intExpr(const EP& e, int minPrec) {
    if (!e || !isPtr(e)) return expr(e, minPrec);
    std::string s = "(__int64)" + expr(e, P_UNARY);
    return minPrec > P_UNARY ? "(" + s + ")" : s;
}

std::vector<std::string> CPrinter::recordStrings(uint32_t rva) const {
    std::vector<std::string> out;
    const Image& im = dec.image();
    // the image's pointer width: an Xbox 360 record holds 32-bit big-endian pointers, 4-aligned (the PPC asserts:
    // `assert_handle_slim_constant(&unk_82146C68)` is { "expr", "..\\scenario\\scenario.cpp", 742 } -- read as 8-byte
    // pointers at 8-aligned addresses only, it printed as a bare address with no text)
    const uint32_t ps = im.be ? 4 : 8;
    if (!im.isReadOnlyData(rva) || (rva & (ps - 1))) return out;
    if (HasRust(im)) if (std::string at = RustLocation(im, rva); !at.empty()) return { at };
    int fields = 0;   // pointer fields read (the empty ones included: where the line number follows)
    for (int i = 0; i < 4; ++i) {
        uint64_t p = ps == 4 ? im.u32(rva + ps * i) : im.u64(rva + ps * i);
        uint32_t t = im.vaToRva(p);
        std::string s;
        // an EMPTY string field (a dynamic assert's record: its message is built at run time, the expression is "") keeps the
        // scan going to the file and line after it -- stopping there, `assert_handle_slim_dynamic(&unk_82329964, ..)` showed
        // nothing of "tag_resource_cache_paging.cpp:1423"
        if (t != 0xFFFFFFFFu && im.isReadOnlyData(t) && im.valid(t, 1) && im.img[t] == 0 && i + 1 < 4) { ++fields; continue; }
        if (t == 0xFFFFFFFFu || !im.isReadOnlyData(t) || !im.asciiAt(t, s) || s.size() < 3) break;
        if (s.size() > 160) s = s.substr(0, 157) + "...";
        out.push_back(s); ++fields;
    }
    // a source path field shows as its file name, with the line number when an int field follows it
    if (!out.empty()) {
        std::string& last = out.back();
        size_t sl = last.find_last_of("\\/");
        if (sl != std::string::npos && last.find('.', sl) != std::string::npos) {
            last = last.substr(sl + 1);
            uint32_t line = im.u32(rva + ps * (uint32_t)fields);
            if (line > 0 && line < 1000000) last += ":" + std::to_string(line);
        }
    }
    return out;
}

uint32_t CPrinter::slotConstRecord(int64_t off) {
    if (!slotRecBuilt_) {
        slotRecBuilt_ = true;
        std::map<int64_t, int> n;   // stores per slot
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& s : B.st) {
                if (s.k != SK::Store || !s.addr || s.addr->op != Op::StackAddr || !s.val) continue;
                int64_t o = (int64_t)s.addr->k;
                ++n[o];
                EP v = s.val;
                while ((v->op == Op::Low || v->op == Op::ZExt) && v->a.size() == 1) v = v->a[0];
                if (v->op == Op::Global && !dec.image().isExec((uint32_t)v->k)) slotRec_[o] = (uint32_t)v->k; else slotRec_[o] = 0;
            }
        }
        for (auto& [o, c] : n) if (c != 1) slotRec_[o] = 0;
    }
    auto it = slotRec_.find(off);
    return it == slotRec_.end() ? 0 : it->second;
}

std::string CPrinter::stackAddr(int64_t off, int& prec) {
    // Offset zero is entry RSP itself, observable even after the compiler lays out a new frame.
    if (off == 0) { prec = P_POST; return "_AddressOfReturnAddress()"; }
    StackVar* r = nullptr;
    for (auto& s : stackVars) if (off >= s.lo && off < s.hi) { r = &s; break; }
    if (!r) for (auto& s : stackVars) if (s.isVa && off >= s.lo - 8 && off < s.lo) { r = &s; break; }   // `lea rdx, [va_start area]; add rdx, -8`: a pointer folded one slot back
    // A caller stack address immediately above the return slot remains relative to entry RSP.
    if (!r && off == 8) { prec = P_ADD; return "(char *)_AddressOfReturnAddress() + 8"; }
    if (!r) for (auto& s : stackVars) if (off == s.hi && !s.isParam && !s.isVa && s.rec.empty()) {   // the end of a buffer (`&buf[8]` where the /GS cookie was)
        s.used = true; prec = P_ADD; return "(char *)" + std::string(s.hi - s.lo > 8 ? "" : "&") + s.name + " + " + std::to_string(s.hi - s.lo);
    }
    // ...and of a frame object printed as a struct: a bitstream's end-of-buffer pointer (`v1.m8 = &v1 + size`, the stream
    // over v1.bD0). A new local invented there (`v1.m8 = &v4`) is placed anywhere by the compiler, so the stream's bound was
    // garbage and the game-variant round trip (encode, decode) failed: the engine reported "no game selected"
    if (!r) for (auto& s : stackVars) if (off == s.hi && !s.isParam && !s.isVa && !s.rec.empty()) {
        s.used = true; prec = P_ADD; return "(char *)&" + s.name + " + " + std::to_string(s.hi - s.lo);
    }
    if (!r) { StackVar s; s.lo = off; s.hi = off + 8; s.name = "v" + std::to_string(webs.size() + stackVars.size() + undefVars.size() + 1); stackVars.push_back(s); r = &stackVars.back(); }
    r->used = true;
    int64_t k = off - r->lo;
    if (!r->rec.empty()) {   // a struct of fields (planFrameRecords): the address of the member that starts here
        if (const RecField* f = recField(*r, off)) {
            if (f->arr) { prec = P_POST; return r->name + "." + f->name; }
            prec = P_UNARY; return "&" + r->name + "." + f->name;
        }
        prec = P_ADD; return "(char *)&" + r->name + " + " + std::to_string(k);
    }
    if (r->isVa) {   // a va_list (char *): byte arithmetic
        if (!k) { prec = P_PRIM; return r->name; }
        prec = P_ADD; return r->name + (k < 0 ? " - " : " + ") + std::to_string(k < 0 ? -k : k);
    }
    bool scalar = r->hi - r->lo <= 8;
    if (scalar) {
        if (!k) { prec = P_UNARY; return "&" + r->name; }
        prec = P_ADD; return "(char *)&" + r->name + " + " + std::to_string(k);
    }
    if (r->el) {   // an array of T: the address of an element, or byte arithmetic off the aligned start
        if (k % r->el) { prec = P_ADD; return "(char *)" + r->name + " + " + std::to_string(k); }
        if (!k) { prec = P_PRIM; return r->name; }
        prec = P_UNARY; return "&" + r->name + "[" + std::to_string(k / r->el) + "]";
    }
    if (!k) { prec = P_PRIM; return r->name; }
    prec = P_UNARY; return "&" + r->name + "[" + std::to_string(k) + "]";
}

// A cast in front of an operand that already prints with that very cast (`(char)a9` read as one byte, then compared as
// a signed char) is redundant: `(char)(char)a9` is `(char)a9`. `inner` is a unary-level expression, so a leading
// identical cast is the whole operand's cast.
static std::string CastOnce(const std::string& cast, const std::string& inner) {
    return inner.compare(0, cast.size(), cast) == 0 ? inner : cast + inner;
}

// *(T *)(addr), a global's name, or a frame variable
// unal: a 16-byte access the machine code makes without an alignment requirement (movups / movdqu):
// `_UOWORD` (an 8-byte-aligned __int128 in the prelude), never the 16-byte-aligned `_OWORD`
// sgnExplicit: the caller needs exactly this signedness (a widening, a compare, a shift); else only the bits
static std::string MemRef(CPrinter& P, const EP& addr, uint8_t size, bool fl, int& prec, bool sgn = false, bool unal = false, bool sgnExplicit = false) {
    const bool pl = P.ptrLoad; P.ptrLoad = false;   // convTo: this load becomes a `void *` value: `*(void **)addr`
    if (fl && size != 4 && size != 8 && size != 16) fl = false;   // a 1/2-byte load is an integer whatever the context (a bfloat16 `x << 16` reads a _WORD)
    if (P.tdb && P.tdb->hasUser() && !pl) { std::string f; if (P.userMemRef(addr, size, fl, sgn, f, prec, sgnExplicit)) return f; }   // user types (EmitUser.cpp); a load that becomes a `T *` value goes the scalar-pointer way
    { std::string f; if (P.voidPtrMem(addr, size, fl, sgn, f, prec)) return f; }   // *((T *)p + n) through a user `void *` (EmitSig.cpp)
    if (addr->op == Op::Global && !P.dec.image().isExec((uint32_t)addr->k)) {
        uint32_t r = (uint32_t)addr->k;
        // a float read of a named global: its declared type is the name provider's, so say float
        if (fl && (size == 4 || size == 8) && P.dec.dataName && !P.dec.dataName(r).empty()) {
            prec = P_UNARY; return std::string(size == 4 ? "*(float *)&" : "*(double *)&") + P.dataName(r, size);
        }
        if (sgn && sgnExplicit && !fl && (size == 1 || size == 2 || size == 4 || size == 8) && P.dataName(r, size).rfind("unk_", 0) != 0) {
            // a signed read (`movsxd rax, dword_X`) of a global declared with an unsigned type (`_DWORD`)
            prec = P_UNARY;
            return std::string(size == 1 ? "(char)" : size == 2 ? "(__int16)" : size == 4 ? "(int)" : "(__int64)") + P.dataName(r, size, fl);
        }
        prec = P_PRIM; return P.dataName(r, size, fl);
    }
    if (addr->op == Op::StackAddr && addr->k == 0 && size == 8 && !fl) { prec = P_UNARY; return "(__int64)_ReturnAddress()"; }   // [rsp] at entry
    if (addr->op == Op::StackAddr) {
        int64_t off = (int64_t)addr->k;
        for (auto& s : P.stackVars) if (off >= s.lo && off < s.hi) {
            if (off == s.lo && s.hi - s.lo == size && size <= 8 && !(fl && s.rec.empty() && (size == 4 || size == 8))) { s.used = true; prec = P_PRIM; return s.name; }
            if (s.el && size == s.el && fl == s.elFl && (off - s.lo) % s.el == 0 && !unal) {   // an element of a typed array
                s.used = true;
                std::string e = s.name + "[" + std::to_string((off - s.lo) / s.el) + "]";
                if (sgn && !fl) { prec = P_UNARY; return std::string(size == 1 ? "(char)" : size == 2 ? "(__int16)" : size == 4 ? "(int)" : "(__int64)") + e; }
                prec = P_POST; return e;
            }
            if (!s.rec.empty()) {   // a field of the frame struct, read as the type it was declared with
                const RecField* f = P.recField(s, off);
                if (f && !f->arr && f->size == size && f->fl == fl && !unal) {
                    s.used = true;
                    if (sgn && !fl) {   // a signed read of the (unsigned) member
                        prec = P_UNARY;
                        return std::string(size == 1 ? "(char)" : size == 2 ? "(__int16)" : size == 4 ? "(int)" : "(__int64)") + s.name + "." + f->name;
                    }
                    prec = P_POST; return s.name + "." + f->name;
                }
            }
            break;
        }
    }
    { std::string f; if (P.fieldMem(addr, size, fl, sgn, f, prec)) return f; }   // p->field (types DB)
    { std::string f; if (P.elemMem(addr, size, fl, sgn, f, prec, pl)) return f; }   // p[n] (scalar pointer)
    // global array element: *(T *)(&g + i * sizeof(T)) -> g[i]
    if (addr->op == Op::Add && addr->a[0]->op == Op::Global && !P.dec.image().isExec((uint32_t)addr->a[0]->k)) {
        const EP& ix = addr->a[1]; uint64_t k = 0;
        EP i;
        if (ix->op == Op::Mul && IsConst(ix->a[1], &k) && k == size) i = ix->a[0];
        else if (ix->op == Op::Shl && IsConst(ix->a[1], &k) && k < 4 && (1ull << k) == size) i = ix->a[0];
        else if (size == 1 && ix->op != Op::Const) i = ix;
        if (i) {
            uint32_t r = (uint32_t)addr->a[0]->k;
            // Keep the signed load when a table element feeds MOVSX/MOVSXD.
            std::string table = P.dataName(r, size, fl);
            if (P.dec.dataName && !P.dec.dataName(r).empty())
                table = "((" + P.memType(size, fl) + " *)&" + P.dataName(r, size) + ")";
            std::string element = table + "[" + P.intExpr(i, 0) + "]";
            if (sgn && !fl) {
                prec = P_UNARY;
                return "(" + P.typeName(size, false) + ")" + element;
            }
            prec = P_POST;
            return element;
        }
    }
    if (pl && size == 8 && !fl) { prec = P_UNARY; return "*(" + P.ptrLoadT + "*)" + P.addrExpr(addr, P_UNARY); }
    std::string t = P.memType(size, fl);
    if (sgn && !fl) t = size == 1 ? "char" : size == 2 ? "__int16" : size == 4 ? "int" : "__int64";
    if (unal && size == 16 && !fl) t = "_UOWORD";
    prec = P_UNARY;
    return "*(" + t + " *)" + P.addrExpr(addr, P_UNARY);
}

// `(T)(T)u` is `(T)u` for every scalar or pointer type T (a conversion to the type an operand already has changes nothing).
// Safety net for the casts the many printing sites add one after the other: collapses consecutive identical casts of a
// builtin type spelling at the start of s. Only a builtin spelling: `(f)(f)` could be a call through a pointer.
static bool BuiltinTypeText(const std::string& t) {
    static const char* const base[] = { "char", "short", "int", "long", "long long", "float", "double", "bool", "void", "__int8", "__int16",
        "__int32", "__int64", "_BYTE", "_WORD", "_DWORD", "_QWORD", "_OWORD" };
    std::string b = t;
    while (!b.empty() && (b.back() == '*' || b.back() == ' ')) b.pop_back();
    if (b.compare(0, 9, "unsigned ") == 0) b = b.substr(9);
    for (const char* k : base) if (b == k) return true;
    return false;
}
static void CollapseCasts(std::string& s) {
    if (s.find(")(") == std::string::npos) return;
    for (size_t k = 0; k < s.size(); ++k) {
        if (s[k] != '(' || (k && (isalnum((unsigned char)s[k - 1]) || s[k - 1] == '_' || s[k - 1] == ']'))) continue;   // a cast, not a call's argument list (a builtin type name cannot be called, so `)(int)` is a cast after a cast)
        size_t close = s.find(')', k);
        if (close == std::string::npos || !BuiltinTypeText(s.substr(k + 1, close - k - 1))) continue;
        size_t n = close + 1 - k;
        while (s.compare(k + n, n, s, k, n) == 0) s.erase(k + n, n);
    }
}

std::string CPrinter::expr(const EP& e, int minPrec, bool floatCtx) {
    int p = P_PRIM;
    std::string s = exprP(e, p, floatCtx);
    CollapseCasts(s);
    return p < minPrec ? "(" + s + ")" : s;
}

static const char* BinTok(Op o, int& prec) {
    switch (o) {
    case Op::Add: case Op::FAdd: prec = P_ADD; return " + ";
    case Op::Sub: case Op::FSub: prec = P_ADD; return " - ";
    case Op::Mul: case Op::FMul: prec = P_MUL; return " * ";
    case Op::UDiv: case Op::SDiv: case Op::FDiv: prec = P_MUL; return " / ";
    case Op::URem: case Op::SRem: prec = P_MUL; return " % ";
    case Op::And: prec = P_BAND; return " & "; case Op::Or: prec = P_BOR; return " | "; case Op::Xor: prec = P_BXOR; return " ^ ";
    case Op::Shl: prec = P_SHIFT; return " << "; case Op::Shr: case Op::Sar: prec = P_SHIFT; return " >> ";
    case Op::Eq: case Op::FEq: prec = P_EQ; return " == "; case Op::Ne: case Op::FNe: prec = P_EQ; return " != ";
    case Op::Ult: case Op::Slt: case Op::FLt: prec = P_REL; return " < ";
    case Op::Ule: case Op::Sle: case Op::FLe: prec = P_REL; return " <= ";
    case Op::Ugt: case Op::Sgt: case Op::FGt: prec = P_REL; return " > ";
    case Op::Uge: case Op::Sge: case Op::FGe: prec = P_REL; return " >= ";
    case Op::LAnd: prec = P_LAND; return " && "; case Op::LOr: prec = P_LOR; return " || ";
    default: return nullptr;
    }
}

// How a printed integer expression's C value relates to the IR value it stands for, at a compare
// of width W: CX_SIGNED = the C value is that W-bit value sign-extended, CX_UNSIGNED = zero-extended,
// CX_BOTH = both (a zero-extend from narrower), 0 = unknown (a wider C type may carry other high bits,
// or narrow C arithmetic did not wrap at W bits). `*(_WORD *)p != -1` is always true in C, so a
// compare must put both sides into one W-bit interpretation.
enum { CX_UNKNOWN = 0, CX_SIGNED = 1, CX_UNSIGNED = 2, CX_BOTH = 3 };
static int CmpExact(CPrinter& P, const EP& x, uint8_t W) {
    if (IsFloatish(P, x)) return CX_UNKNOWN;
    switch (x->op) {
    case Op::Var: {
        auto w = P.web((int)x->k);
        if (!w || w->isFloat || w->width != W) return CX_UNKNOWN;
        if (w->isBool) return CX_BOTH;
        return w->type.find("unsigned") != std::string::npos ? CX_UNSIGNED : CX_SIGNED;
    }
    case Op::Load: {
        if (x->size != W) return CX_UNKNOWN;
        if (P.tdb && P.tdb->hasUser()) { int us = P.userLoadSign(x); if (us) return us == 1 ? CX_SIGNED : CX_UNSIGNED; }   // user field type
        if (x->a[0]->op == Op::StackAddr) {   // a frame scalar prints by name with a signed type
            int64_t off = (int64_t)x->a[0]->k;
            for (auto& s : P.stackVars) if (off >= s.lo && off < s.hi) {
                if (off == s.lo && s.hi - s.lo == W && W <= 8) return CX_SIGNED;
                break;
            }
        }
        return CX_UNSIGNED;   // *(_BYTE *) .. *(_QWORD *)
    }
    case Op::Low:
        if (x->size != W) return CX_UNKNOWN;
        if (x->a[0]->op == Op::Var) { auto w = P.web((int)x->a[0]->k); if (w && w->width <= W) return w->width == W ? CmpExact(P, x->a[0], W) : CX_UNKNOWN; }
        if (x->a[0]->op == Op::Call) return CX_UNKNOWN;
        return P.isUnsignedExpr(x->a[0]) ? CX_UNSIGNED : CX_SIGNED;   // printed as a (W-wide type) cast
    case Op::ZExt:
        if (x->size != W) return CX_UNKNOWN;
        if (x->a[0]->size < W && x->a[0]->size < 8) return CX_BOTH;
        return CX_UNKNOWN;
    case Op::SExt:
        if (x->size != W) return CX_UNKNOWN;
        if (x->a[0]->size < W && x->a[0]->size < 8) return CX_SIGNED;
        return CX_UNKNOWN;
    case Op::Call: {
        if (x->size != W) return CX_UNKNOWN;
        if (W == 8) return CX_SIGNED;
        const EP& t = x->a[0];
        const Summary* sm = t->op == Op::Global ? P.dec.summary((uint32_t)t->k, 1) : nullptr;
        if (sm && sm->known && !sm->retFloat && sm->retSize == W) return CX_SIGNED;
        if (t->op != Op::Global && !x->name.empty()) {   // an import the prototype table declares with its result type
            const ImportProto* ip = LookupImportProto(x->name);
            if (ip && !ImportRetCType(x->name).empty() && ip->ret != 'f' && ip->ret != 'd' && ImportLetterSize(ip->ret) == W)
                return ip->ret == 'u' || ip->ret == 'k' || ip->ret == 'b' ? CX_UNSIGNED : CX_SIGNED;
        }
        return CX_UNKNOWN;
    }
    case Op::Add: case Op::Sub: case Op::Mul: case Op::Shl: case Op::Neg: case Op::Not:
    case Op::And: case Op::Or: case Op::Xor: {
        if (x->size != W) return CX_UNKNOWN;
        if (P.isPtr(x)) return CX_SIGNED;   // `a2 - v1` with a pointer a2 is a pointer in C and prints as (__int64)(a2 - v1), whatever v1's sign
        if (W == 8) {   // C's usual arithmetic conversions: one unsigned 64-bit operand (a `*(_QWORD *)p` load, an
            // unsigned variable, a hex literal above INT64_MAX) makes the whole expression unsigned
            for (auto& k : x->a) {
                if (k->op == Op::Const) {
                    // The printer spells negative bit masks as hex even when
                    // constant() alone would use a small signed literal.
                    bool mask = x->op == Op::And || x->op == Op::Or || x->op == Op::Xor;
                    if (SignExt(k->k, 8) < 0 && (mask || P.constant(k->k, 8)[0] != '-')) return CX_UNSIGNED;
                    continue;
                }
                if (CmpExact(P, k, W) == CX_UNSIGNED) return CX_UNSIGNED;
            }
            return CX_SIGNED;
        }
        bool bitwise = x->op == Op::And || x->op == Op::Or || x->op == Op::Xor;
        if (W < 4 && !bitwise) return CX_UNKNOWN;   // C arithmetic on promoted ints does not wrap at W bits
        bool uns = false, sgn = false, topConst = false;
        for (auto& k : x->a) {
            if (k->op == Op::Const) {
                if (k->k & (1ull << (8 * W - 1))) {
                    topConst = true;
                    // a 32-bit hex literal >= 0x80000000 is an `unsigned int` in C: `a2 & 0xFFFFFF80` is unsigned, and the signed
                    // test the machine made of it (`test edx, 0xFFFFFF80; cmovl`) printed as `(a2 & 0xFFFFFF80) < 0` -- always
                    // false to cl, which deleted the branch (msvcfuzz prog_1 arith_12). As the 64-bit rule above
                    // (the printer writes a bitwise op's negative constant in hex -- binary(): bitConst -- whatever constant() says)
                    bool subtractLiteral = x->op == Op::Add && k == x->a[1] && SignExt(k->k, 4) > INT32_MIN;
                    if (W == 4 && !subtractLiteral && (bitwise || P.constant(k->k, 4)[0] != '-')) uns = true;
                }
                continue;
            }
            int c = CmpExact(P, k, W);
            if (c == CX_UNKNOWN) return CX_UNKNOWN;
            if (c == CX_UNSIGNED) uns = true;
            if (c == CX_SIGNED) sgn = true;
        }
        if (W < 4) {
            // bitwise ops on promoted narrow values: zero-extended operands stay zero-extended; sign-extended
            // ones stay sign-extended unless a constant (a positive int in C) has the narrow sign bit set
            if (uns && sgn) return CX_UNKNOWN;
            if (sgn) return topConst ? CX_UNKNOWN : CX_SIGNED;
            return uns || topConst ? CX_UNSIGNED : CX_BOTH;
        }
        return uns ? CX_UNSIGNED : CX_SIGNED;
    }
    // a shift or division prints with its left operand cast to the type that makes it arithmetic / logical
    case Op::Sar: case Op::SDiv: return x->size == W && W >= 4 && x->a[0]->size == W ? CX_SIGNED : CX_UNKNOWN;
    case Op::Shr: case Op::UDiv: return x->size == W && W >= 4 && x->a[0]->size == W ? CX_UNSIGNED : CX_UNKNOWN;
    default: return CX_UNKNOWN;
    }
}

// A finite, normal float/double whose bits are the low 4/8 bytes of k, as a C literal that reads back
// to the same bits; empty otherwise.
static std::string FloatBitsLiteral(uint64_t k, int size) {
    char b[48];
    if (size == 4) {
        if (k >> 32) return "";
        uint32_t u = (uint32_t)k; float f; memcpy(&f, &u, 4);
        if (u != 0 && !std::isnormal(f)) return "";
        snprintf(b, sizeof b, "%.9g", f);
        std::string s = b; if (s.find_first_of(".en") == std::string::npos) s += ".0";
        float g = strtof(s.c_str(), nullptr); uint32_t v; memcpy(&v, &g, 4);
        return v == u ? s : "";
    }
    double d; memcpy(&d, &k, 8);
    if (k != 0 && !std::isnormal(d)) return "";
    snprintf(b, sizeof b, "%.17g", d);
    std::string s = b; if (s.find_first_of(".en") == std::string::npos) s += ".0";
    double g = strtod(s.c_str(), nullptr); uint64_t v; memcpy(&v, &g, 8);
    return v == k ? s : "";
}

// `undef & ~0xFF` (the upper bytes of a register the function never set, under `mov al, 1`): 0 in C.
// Kept in the IR, where the semantic gate treats it as "any value"; only the text folds it.
// (also through a Low / ZExt of the undefined value: `Low4(undef) & 0xFFFFFF00`). *lowOut: the low part's size kept.
// *wrapped: the undefined value sat under a Low / ZExt (a narrower slot read whole -- memory, as vs_cast_140671340), not a
// bare register (`mov al, 1; ret`: the rest of rax is whatever it held, and C has nothing to say about it).
static bool UndefHigh(const EP& e, uint8_t* lowOut = nullptr, bool* wrapped = nullptr) {
    if (e->op != Op::And || e->a.size() != 2 || e->a[1]->op != Op::Const) return false;
    EP u = e->a[0];
    if (wrapped) *wrapped = false;
    while ((u->op == Op::Low || u->op == Op::ZExt) && u->a.size() == 1) { u = u->a[0]; if (wrapped) *wrapped = true; }
    if (u->op != Op::Undef) return false;
    for (uint8_t n : { 1, 2, 4 }) if (n < e->size && e->a[1]->k == (~MaskOf(n) & MaskOf(e->size))) { if (lowOut) *lowOut = n; return true; }
    return false;
}

std::string CPrinter::exprP(const EP& e, int& prec, bool fl) {
    if (!e) return "__null_expr";
    char b[64];
    const auto& A = e->a;
    // A 16-bit SHL uses the low five count bits. MSVC can otherwise turn this
    // zero test into BT ax,cx, which wraps the index at 16 instead of 32.
    if (castArgs && !dec.image().be && (e->op == Op::Eq || e->op == Op::Ne) &&
        A[1]->op == Op::Const && A[1]->k == 0 && A[0]->op == Op::And && A[0]->size == 2) {
        const auto& terms = A[0]->a;
        const size_t i = terms[0]->op == Op::Shl ? 0 : 1;
        const EP& shift = terms[i];
        if (shift->op == Op::Shl && shift->size == 2 && shift->a[0]->op == Op::Const &&
            shift->a[0]->k == 1 && shift->a[1]->op != Op::Const) {
            prec = e->op == Op::Eq ? P_UNARY : P_POST;
            return std::string(e->op == Op::Eq ? "!" : "") + "__rm_test_shl16(" +
                   intExpr(terms[1 - i], P_ASSIGN + 1) + ", " + intExpr(shift->a[1], P_ASSIGN + 1) + ")";
        }
    }
    if (UndefHigh(e)) return "0";
    {   // `(undef & ~0xFF) | x`: the low part written into a value nothing else set. Readable: just the low part.
        // Compilable: __rm_m<low>_<width>(x) (the preludes) -- the C writes the low part of an uninitialised variable,
        // as the source did, so MSVC emits the same byte store + whole read (vs_cast_140671340)
        uint8_t lo = 0; bool wrapped = false;
        if (e->op == Op::Or && A.size() == 2 && UndefHigh(A[0], &lo, &wrapped)) {
            if (!castArgs || !wrapped || (e->size != 2 && e->size != 4 && e->size != 8) || lo * 8 >= e->size * 8) return exprP(A[1], prec, fl);
            char h[32]; snprintf(h, sizeof h, "__rm_m%d_%d(", lo * 8, e->size * 8);
            int p2 = P_ASSIGN; prec = P_POST;
            return std::string(h) + exprP(A[1], p2, false) + ")";
        }
    }
    switch (e->op) {
    case Op::Const:
        if (fl && e->k == 0) return castArgs && e->size == 4 ? "0.0f" : "0.0";   // a float zero stays single precision (`x + 0.0` promoted the sum to double)
        { std::string c = constant(e->k, e->size); if (c[0] == '-') prec = P_UNARY; return c; }
    case Op::FConst: {
        // a double needs 17 significant digits to read back to the same bits (6.36598737e-313 was a
        // different denormal); inf / NaN have no decimal literal: their bits
        if (!std::isfinite(e->f)) {
            uint64_t bits;
            if (e->size == 4) { float f = (float)e->f; uint32_t u; memcpy(&u, &f, 4); bits = u; } else memcpy(&bits, &e->f, 8);
            snprintf(b, sizeof b, e->size == 4 ? "COERCE_FLOAT(0x%llXu)" : "COERCE_DOUBLE(0x%llXull)", (unsigned long long)bits);
            prec = P_POST; return b;
        }
        snprintf(b, sizeof b, e->size == 8 ? "%.17g" : "%.9g", e->f);
        std::string s = b; if (s.find_first_of(".en") == std::string::npos) s += ".0";
        if (e->size == 8) {   // the shortest of %.9g .. %.17g that reads back exactly (keeps 0.5, 3.14159274 short)
            for (int p = 9; p < 17; ++p) {
                char t[64]; snprintf(t, sizeof t, "%.*g", p, e->f);
                if (strtod(t, nullptr) == e->f) { s = t; if (s.find_first_of(".en") == std::string::npos) s += ".0"; break; }
            }
        }
        // compilable output: a float constant is a float literal, so `(float)a2 + 0.49000001f` stays single
        // precision like the addss it came from (a double literal promotes the whole expression)
        if (castArgs && e->size == 4) s += "f";
        if (s[0] == '-') prec = P_UNARY;
        return s;
    }
    case Op::Var: {
        auto w = web((int)e->k);
        if (!w) return "v" + std::to_string(e->k);
        if (e->size < 8 && !IsPtrSize(e->size) && webStruct((int)e->k) >= 0) { prec = P_UNARY; return "(" + typeName(e->size, false) + ")" + w->name; }   // low bits of a pointer (on PPC a 4-byte read IS the whole pointer, not low bits)
        // a narrow read of a parameter the prototype widens to int (`movsx eax, word [rsp+50h]`): the caller left the upper bits undefined
        if (w->isParam && !w->isFloat && !fl && e->size < 4 && w->width > e->size && w->width <= 8) {
            prec = P_UNARY; return "(" + typeName(e->size, false, w->type.find("unsigned") != std::string::npos) + ")" + w->name;
        }
        // a vector variable where a float is read: its low lane
        // an integer variable read where a float is wanted (a store of the integer forwarded into a movss/cvttss2si load): its bits
        if (fl && !w->isFloat && (e->size == 4 || e->size == 8) && e->ty != Ty::Float && w->type != "float" && w->type != "double") {
            prec = P_POST; return std::string(e->size == 4 ? "COERCE_FLOAT(" : "COERCE_DOUBLE(") + w->name + ")"; }
        if (fl && w->isFloat && w->width == 16) { prec = P_POST; return std::string(w->vdom == 'd' ? "_mm_cvtsd_f64(" : "_mm_cvtss_f32(") + vecExpr(e, w->vdom == 'd' ? 'd' : 'p') + ")"; }
        return w->name;
    }
    // an undefined value (a non-argument register's entry value, a dead argument, the /GS cookie left in
    // rax): any value is what the machine code does, so C gets a defined one, never an uninitialised read
    case Op::Undef: return fl ? (castArgs && e->size == 4 ? "0.0f" : "0.0") : "0";   // vector contexts go through vecExpr: _mm_setzero_*
    case Op::Global: {
        uint32_t r = (uint32_t)e->k; std::string str;
        if (dec.image().isExec(r)) return fnName(r);
        if (dec.image().isReadOnlyData(r) && !noStrLit && !dec.go) {   // (Go text has no terminators: GoAbi.cpp NameSizedStrings)
            // Compilable output names the original object, never a literal: a literal is a COPY (another address,
            // another size), and bytes that merely read as text are often a table -- sub_18024F7C0 walked a table of
            // four dwords whose first bytes are `30 00`, emitted as `(_DWORD *)"0"`: the rebuild read past a 2-byte
            // string. The data image holds the real bytes at their own place; the text stays as a comment.
            auto note = [](std::string q) { for (size_t i; (i = q.find("*/")) != std::string::npos;) q.replace(i, 2, "*\\/"); return q; };
            if (castArgs && dec.image().asciiAt(r, str)) { prec = P_UNARY; return "(char *)&" + dataName(r, 0) + " /* " + note(QuoteC(str, false)) + " */"; }
            if (castArgs && dec.image().wideAt(r, str)) { prec = P_UNARY; return "(_WORD *)&" + dataName(r, 0) + " /* " + note(QuoteC(str, true)) + " */"; }
            if (!castArgs && HasRust(dec.image()) && RustTemplate(dec.image(), r, str)) return QuoteC(str, false);
            if (dec.image().asciiAt(r, str)) return QuoteC(str, false);
            if (dec.image().wideAt(r, str)) return QuoteC(str, true);
        }
        if (annotateRecords) {
            auto strs = recordStrings(r);
            if (!strs.empty()) {
                char nb[40]; snprintf(nb, sizeof nb, "off_%llX", (unsigned long long)(dec.image().base + r));
                std::string n = dataName(r, 0); if (n.rfind("unk_", 0) == 0) n = nb;
                std::string c = "&" + n + " /* ";
                for (size_t i = 0; i < strs.size(); ++i) c += (i ? ", " : "") + QuoteC(strs[i], false);
                prec = P_UNARY; return c + " */";
            }
        }
        if (tdb && tdb->hasUser()) { std::string f; if (userAddr(e, &f, &prec)) return f; }   // &g.member (user types)
        prec = P_UNARY; return "&" + dataName(r, 0);
    }
    case Op::StackAddr: return stackAddr((int64_t)e->k, prec);
    case Op::Load: {
        // read narrower than the original instruction made it (Simplify keeps that width in k): MSVC narrows a plain read itself
        // (`test byte ptr [g], 1`), so the original's full-width read (`mov eax, dword ptr [g]; test al, 1`) was a volatile one
        if (castArgs && !DcVariant("no-volatile") && e->k > e->size && (e->k == 2 || e->k == 4 || e->k == 8) && !fl && e->ty != Ty::Float && A[0]->op != Op::StackAddr) {
            int p2 = P_UNARY;
            std::string w = MemRef(*this, A[0], (uint8_t)e->k, false, p2, false, e->name == "u");
            std::string wt = typeName((uint8_t)e->k, false);
            if (w.compare(0, 3, "*((") == 0) w.insert(3, "volatile ");        // *((T *)p + n)
            else if (w.compare(0, 2, "*(") == 0) w.insert(2, "volatile ");   // *(T *)p
            else w = "*(volatile " + wt + " *)&" + w;
            prec = P_UNARY;
            // the narrow value as the plain read prints it: _BYTE / _WORD / _DWORD are UNSIGNED, and the surrounding code relies
            // on that (an outer zero-extension prints as nothing). typeName's `char` sign-extended it: Reach's flags shift
            // `and dword ptr [r10+7Ch], 0FFh` became `x = (char)x` and wrote 0xFFFFFF.. above a high byte (static_arrays.cpp:228)
            return "(" + memType(e->size, false) + ")" + w;
        }
        std::string m = MemRef(*this, A[0], e->size, fl || e->ty == Ty::Float, prec, false, e->name == "u");
        // a record pointer spilled to the frame ahead of its use (`v152[140] = &off_X` .. `assert_handle_slim_constant(v152[140])`):
        // the read shows the record's strings like the store does
        if (annotateRecords && !fl && A[0]->op == Op::StackAddr) {
            if (uint32_t r = slotConstRecord((int64_t)A[0]->k)) {
                auto strs = recordStrings(r);
                if (!strs.empty()) {
                    std::string c = m + " /* ";
                    for (size_t i = 0; i < strs.size(); ++i) c += (i ? ", " : "") + QuoteC(strs[i], false);
                    return c + " */";
                }
            }
        }
        return m;
    }
    case Op::Call: {
        std::string callee;
        const bool dropped = voidCall; voidCall = false;   // this call's result is discarded -- not that of a call inside its target (`f(x)->run(x);`)
        const EP& t = A[0];
        int devirtArity = -1;                                   // >=0: devirtualized vtable call, keep this many args (incl. `this`)
        bool vcCall = false;                                    // an indirect call taking a whole xmm register: a __vectorcall pointer
        bool noVc = false;                                      // ...unless a float sits past position 4 (another register there)
        bool ownProto = false;                                  // the call prints its own function-pointer prototype (below)
        if (!e->name.empty()) { callee = e->name; if (callee.rfind("__imp_", 0) == 0) callee = callee.substr(6); callee = CIdent(callee); }
        else if (t->op == Op::Global) callee = calleeName((uint32_t)t->k);
        else {
            // Devirtualize an indirect vtable call with PDB virtual-method info (EmitTypes.cpp devirtVCall):
            //   (*(*(this) + slot))(this, args...)  ->  Class::method(this, args...)
            // Also trims dc's guessed arg list to the method's real arity, dropping the spurious tail args.
            { std::string dn; int da = -1; if (devirtVCall(t, dn, da)) { callee = dn; devirtArity = da; } }
          if (callee.empty()) {
            // Hex-Rays style function-pointer cast: (*(RET (__fastcall **)(ARGS))addr)(...)
            ownProto = true;
            std::string proto = std::string(dropped ? "void" : e->ty == Ty::Float ? (e->size == 4 ? "float" : "double")
                              : e->size == 16 ? (e->ty == Ty::Vec ? "__m128" : "__int64") : typeName(e->size, false)) + (dec.image().be ? " (*" : " (__fastcall *");
            std::string at;
            for (size_t i = 1; i < A.size(); ++i) {
                if (i > 1) at += ", ";
                // an xmm register argument the value's own type does not show (`xorps xmm1, xmm1` is a 0; an xmm merge typed int):
                // the slot's class decides (Calls.cpp fregs), the value goes in by its bits (below)
                const bool fr = i <= 4 && (e->fregs >> (i - 1) & 1) && !IsFloatish(*this, A[i]) && A[i]->size <= 8;
                // a float variable passed whole (`movaps xmm1, xmm6` makes the slot 8 bytes wide): its own type, a `double` slot
                // would CONVERT it (the callee reads the float bits it was passed)
                uint8_t asz = A[i]->size;
                {
                    const EP* x = &A[i]; while ((*x)->op == Op::Low || (*x)->op == Op::ZExt) x = &(*x)->a[0];
                    if ((*x)->op == Op::Var && asz == 8) { auto w = web((int)(*x)->k); if (w && w->isFloat && (w->width == 4 || w->type == "float")) asz = 4; }
                }
                // an integer variable narrower than its register handed on as is (no movsxd / mov r32 before the call): the slot
                // was that narrow -- typed __int64, C widened `a2` / `a3` first (`mov edx, edx; movsxd r8, edi`, sub_140A85490)
                uint8_t isz = A[i]->size;
                if (A[i]->op == Op::Var && isz == 8) { auto w = web((int)A[i]->k); if (w && !w->isFloat && (w->width == 4 || w->width == 2 || w->width == 1)) isz = 4; }
                at += fr ? (A[i]->size == 8 ? "double" : "float")
                         : IsFloatish(*this, A[i]) ? (asz == 4 ? "float" : asz == 8 ? "double" : "__m128") : typeName(isz, false);
                if (castArgs && A[i]->size == 16 && IsFloatish(*this, A[i])) vcCall = true;   // a whole xmm register: __vectorcall (a by-value __m128 otherwise goes by reference)
                if (i > 4 && IsFloatish(*this, A[i])) noVc = true;   // position 5+: xmm4/5 under __vectorcall, the stack otherwise
            }
            if (at.empty()) at = "void";
            if (noVc) vcCall = false;
            if (vcCall) { size_t f = proto.find("__fastcall"); if (f != std::string::npos) proto.replace(f, 10, "__vectorcall"); }
            if (t->op == Op::Load) {
                // a slot that reads as a named field or global (`v1->serialize`, `qword_X`): cast its VALUE, Hex-Rays style --
                // ((RET (__fastcall *)(ARGS))v1->serialize)(..) -- not (*(RET (__fastcall **)(ARGS))&v1->serialize)(..).
                // Display only: the emitted C keeps the address form it has always compiled with.
                std::string slot;
                if (!castArgs && t->size == 8 && t->ty != Ty::Float) {
                    int p2 = P_UNARY; slot = expr(t, p2);
                    if (slot.empty() || slot[0] == '*' || slot[0] == '(' || slot.find("/*") != std::string::npos) slot.clear();
                }
                if (!slot.empty()) callee = "((" + proto + ")(" + at + "))" + slot + ")";
                else {
                    const bool ca = calleeAddr; calleeAddr = true;   // `(char *)a1 + 0x18`: the slot is a byte offset
                    callee = "(*(" + proto + "*)(" + at + "))" + expr(t->a[0], P_UNARY) + ")";
                    calleeAddr = ca;
                }
            }
            else callee = "((" + proto + ")(" + at + "))" + expr(t, P_UNARY) + ")";
          }
        }
        voidCall = false;
        if (t->op == Op::Global || !e->name.empty()) { std::string k = knownCall(callee, e, prec); if (!k.empty()) return k; }
        // a float parameter (callee summary) reads its argument as a float, e.g. a load: cosf(*(float *)p)
        // an indirect call's printed prototype and the function's own (a recursive call) take integers;
        // other callees are declared by the reader's externs (`__int64 f()`) unless --compilable
        bool castP = castArgs || (e->name.empty() && (t->op != Op::Global || (uint32_t)t->k == fn.rva));
        std::string rawImp = e->name; if (rawImp.rfind("__imp_", 0) == 0) rawImp = rawImp.substr(6);
        const Summary* sm = t->op == Op::Global ? dec.summary((uint32_t)t->k, 1) : !e->name.empty() ? ImportSummary(rawImp) : nullptr;
        const bool tableImp = t->op != Op::Global && sm && LookupImportProto(rawImp);   // ImportProtos.cpp prototype
        std::string s = callee + "(";
        // a negative 64-bit literal (`CreateIoCompletionPort(-1, ...)`, INVALID_HANDLE_VALUE) is 64-bit: a bare `-1` is an int,
        // and the unprototyped call passes ecx = 0xFFFFFFFF
        // ...and so is ANY literal for an 8-byte argument of an unprototyped callee: a bare `0` is an int, so only 32 bits
        // reach the 64-bit stack slot and the rest is stale stack -- WideCharToMultiByte's lpDefaultChar (`NULL`) arrived as
        // 0x6FFF00000000 and kernelbase faulted on it (ReadFile's lpOverlapped the same). A prototyped callee converts.
        // ...but not in the four REGISTER positions when the value fits in 32 bits unsigned: a 32-bit register write zeroes
        // the upper half, so the callee sees the same 64-bit value, and `0xFFFFFFFFLL` made MSVC write `mov r8d, 0FFFFFFFFh`
        // where the original has `or r8d, -1` (Halo Wars round trip: 146 functions)
        auto negLL = [&](const EP& x, std::string str, bool wide = false, int pos = -1) {
            if (!castArgs || x->op != Op::Const || (x->size != 8 && !wide) || str.empty()) return str;
            if (pos >= 0 && pos < 4 && (x->k >> 32) == 0) return str;
            bool lit = (str[0] == '-' || isdigit((unsigned char)str[0])) && str.find_first_of("LlUu.(") == std::string::npos;
            if (lit) str += "LL";
            return str;
        };
        // a devirtualized vtable call keeps only the method's real args (this + explicit params); dc's extra
        // tail args are an artifact of the indirect call looking variadic, so drop them.
        size_t argEnd = devirtArity >= 0 ? std::min(A.size(), (size_t)(1 + devirtArity)) : A.size();
        for (size_t i = 1; i < argEnd; ++i) {
            if (i > 1) s += ", ";
            const ParamInfo* pi = sm && i - 1 < sm->params.size() ? &sm->params[i - 1] : nullptr;
            if (fn.sysv && i <= 8 && (e->fregs >> (i - 1) & 1)) {      // a double among `...`: printed as one, or it would be passed as an integer
                const EP& v = A[i]->op == Op::Bitcast && IsFloatish(*this, A[i]->a[0]) ? A[i]->a[0] : A[i];
                if (IsFloatish(*this, v)) { s += expr(v, P_ASSIGN + 1); continue; }
                if (v->size == 8) { s += "COERCE_DOUBLE(" + intExpr(v, P_ASSIGN + 1) + ")"; continue; }
            }
            if (ownProto && !pi && i <= 4 && (e->fregs >> (i - 1) & 1) && !IsFloatish(*this, A[i]) && A[i]->size <= 8) {   // its xmm slot (prototype above)
                s += std::string(A[i]->size == 8 ? "COERCE_DOUBLE(" : "COERCE_FLOAT(") + intExpr(A[i], P_ASSIGN + 1) + ")"; continue;
            }
            // an integer constant passed to an enum-typed parameter prints as its enumerator (0xF -> cEventClassSave)
            if (!castArgs && tdb && tdb->hasUser() && t->op == Op::Global && A[i]->op == Op::Const) {
                std::string en = tdb->userEnumerator(tdb->userArgType((uint32_t)t->k, (int)i - 1), SignExt(A[i]->k, A[i]->size));
                if (!en.empty()) { s += en; continue; }
            }
            // an xmm parameter wider than a double (the callee is declared `double aN_x`, Emit.cpp), or a whole xmm
            // register handed to a callee with no summary: pass the low lane's BITS as a double -- a by-value __m128
            // would go by reference
            // an __m128 parameter (the callee is __vectorcall in compilable output, Emit.cpp): a scalar goes in lane 0
            // an integer value in a stack slot the callee reads as a double / float (sapien.exe sub_140B083C0's `double a5` is
            // passed `&v33[4]`): the slot holds the integer's BITS -- C would convert the value, and a pointer not at all
            if (castArgs && pi && pi->isFloat && (pi->size == 4 || pi->size == 8) && A[i]->size == pi->size && !IsFloatish(*this, A[i]) &&
                !isWideVar(A[i]) && (i > 4 || isPtr(A[i]))) {
                s += std::string(pi->size == 8 ? "COERCE_DOUBLE(" : "COERCE_FLOAT(") + intExpr(A[i], P_ASSIGN + 1) + ")"; continue;
            }
            if (pi && pi->hva >= 2) { s += expr(A[i], P_ASSIGN + 1); continue; }   // a __vectorcall HVA: the aggregate as built
            if (castArgs && pi && pi->isFloat && pi->size == 16 && sm) {   // the callee's convention, as its signature decides it (Emit.cpp)
                bool calleeVc = true;
                for (size_t k = 4; k < sm->params.size(); ++k) if (sm->params[k].isFloat) calleeVc = false;
                if (!calleeVc) { s += "_mm_cvtsd_f64(_mm_castps_pd(" + vecExpr(A[i], 'p') + "))"; continue; }   // its `double aN_x`
            }
            if ((pi && pi->isFloat && pi->size == 16) || (castArgs && !pi && vcCall && A[i]->size == 16 && IsFloatish(*this, A[i]))) { s += vecExpr(A[i], 'p'); continue; }
            // a float value in an integer parameter's register (`movss [rsp+30h], xmm0; mov edx, [rsp+30h]`):
            // its bits, never C's value conversion (-2.5f is 0xC0200000, not -2)
            if (pi && !pi->isFloat && A[i]->size <= 8 && IsFloatish(*this, A[i])) {
                std::string b = bitsExpr(A[i]);
                if (castArgs && A[i]->size == 8 && t->op == Op::Global && sm) {   // the bits become a pointer argument: C needs the conversion
                    std::string pc = dec.ptrTypeName(dec.typedParam((uint32_t)t->k, i - 1, sm->params));
                    if (pc.empty() && pi->ptr && !userScalarArg((uint32_t)t->k, i - 1)) pc = PtrElemName(pi->ptr) + " *";
                    if (!pc.empty()) b = "(" + pc + ")(" + b + ")";
                }
                s += b; continue;
            }
            // a variadic argument is never a float (C passes a double): 4 bytes out of an xmm register are an int's
            // (`movd [rsp+50h], xmm0` of an int[4] copied whole, then printed with %3d)
            if (castArgs && !pi && sm && sm->variadic && A[i]->size == 4 && IsFloatish(*this, A[i])) { s += bitsExpr(A[i]); continue; }
            bool f = IsFloatish(*this, A[i]) || (pi && pi->isFloat && A[i]->size == pi->size);
            if (tableImp && pi && !f && !pi->isFloat) {
                // a known import: a pointer parameter takes the pointer as it is, an integer one the value without the
                // register-width cast (the callee reads only its own part; the declaration is unprototyped)
                const EP* x = &A[i];
                while (pi->ty != Ty::Ptr && (*x)->op == Op::Low && (*x)->a[0]->size > (*x)->size && (*x)->a[0]->size <= 8 &&
                       !IsFloatish(*this, (*x)->a[0])) x = &(*x)->a[0];
                s += negLL(*x, pi->ty == Ty::Ptr ? expr(*x, P_ASSIGN + 1) : intExpr(*x, P_ASSIGN + 1), pi->ty == Ty::Ptr || pi->size == 8, (int)i - 1);
                continue;
            }
            if (tdb && castP && sm && t->op == Op::Global && !f) {   // a struct pointer parameter (types DB)
                std::string pc = dec.ptrTypeName(dec.typedParam((uint32_t)t->k, i - 1, sm->params));
                if (pc.empty() && lite && pi && pi->ptr && !pi->isFloat && pi->size == 8 && !userScalarArg((uint32_t)t->k, i - 1)) pc = PtrElemName(pi->ptr) + " *";
                if (!pc.empty()) { s += convTo(pc, A[i], P_ASSIGN + 1); continue; }
            }
            // an import is K&R in externs.h; a function's widened argument is spelled out too (`movsxd r8, r8d;
            // jmp f` is `f(a1, a2, (__int64)a3)`): a C environment with other declarations keeps the extension
            // (a prototyped callee converts the 32-bit value to its 64-bit parameter by the operand's own signedness)
            if (!f && castArgs) {
                const bool proto = sm && sm->known && t->op == Op::Global && pi && !tableImp;
                s += negLL(A[i], proto ? intExpr(A[i], P_ASSIGN + 1) : wideArg(A[i]), false, (int)i - 1);
                continue;
            }
            if (!castArgs && !f && tdb && tdb->hasUser() && t->op == Op::Global && A[i]->size == 8) {   // readable user-typed output: a struct pointer into an integer parameter, as Hex-Rays casts it
                std::string ct = ptrCType(A[i]);
                const types::UTy* ut = ct.empty() ? nullptr : tdb->userParse(ct);
                if (ut && ut->sid >= 0 && ut->ptr == 1 && !ut->fnptr && !(sm && dec.typedParam((uint32_t)t->k, i - 1, sm->params) >= 0)) {
                    s += "(__int64)" + expr(A[i], P_UNARY); continue;
                }
            }
            s += f ? expr(A[i], P_ASSIGN + 1, f) : castP ? intExpr(A[i], P_ASSIGN + 1) : expr(A[i], P_ASSIGN + 1);
        }
        prec = P_POST;
        // a __vectorcall HVA result used inside an expression (the call statement's own rows are dead): row 0 is xmm0
        if (castArgs && sm && sm->retHva >= 2 && e.get() != hvaWhole && t->op == Op::Global) {
            std::string r0 = s + ").r[0]";
            if (e->size <= 8) return std::string(e->size == 8 ? "_mm_cvtsd_f64(_mm_castps_pd(" : "_mm_cvtss_f32(") + r0 + (e->size == 8 ? "))" : ")");
            return r0;
        }
        // the callee hands back a whole __m128 (its prototype, Calls.cpp LaneBuiltReturn) but this call site's IR took a
        // scalar (its summary came from a shallower recursion level): the scalar is the low lane
        if (castArgs && sm && sm->retFloat && sm->retSize == 16 && e->size <= 8 && t->op == Op::Global)
            return std::string(e->size == 8 ? "_mm_cvtsd_f64(_mm_castps_pd(" : "_mm_cvtss_f32(") + s + ")" + (e->size == 8 ? "))" : ")");
        // a devirtualised virtual call (Devirt.cpp) whose target has no name of its own: say which method it is
        { std::string vn = vNote(e->ip, false);   // class-hierarchy result (sole implementation / candidates): one comment, no second label
          if (!vn.empty()) return s + ")" + vn; }
        if (annotateRecords && t->op == Op::Global && callee.rfind("sub_", 0) == 0) {
            auto dv = fn.devirt.find(e->ip);
            if (dv != fn.devirt.end() && !dv->second.empty()) return s + ") /* " + dv->second + " */";
        }
        return s + ")";
    }
    case Op::Intrin: {
        std::string n = e->name; if (!n.empty() && n[0] == '!') n = n.substr(1);
        if (n[0] == '"') { prec = P_POST; return n; }   // a Go string constant (GoAbi.cpp NameSizedStrings)
        // The bit-scan helpers accept 64 bits. Keep a word or dword operand
        // unsigned at its machine width before the helper widens it.
        if ((n == "__bsr" || n == "__bsf") && A.size() == 1 && (e->size == 2 || e->size == 4)) {
            prec = P_POST;
            return n + "(" + CastOnce("(" + typeName(e->size, false, true) + ")", intExpr(A[0], P_UNARY)) + ")";
        }
        if (castArgs && n == "__capture_home_addr") {
            prec = P_POST;
            return "__RM_CAPTURE_HOME(" + std::to_string(A[0]->k) + ")";
        }
        if (n == "__entry_home_addr" || n == "__capture_home_addr") {
            prec = P_ADD;
            return "(char *)_AddressOfReturnAddress() + " + std::to_string(A[0]->k);
        }
        if (SseLookup(e)) return sseCall(e, prec);
        // a run-time sized stack block (the lifter's extra operands are for the semantic checker)
        if (n == "_alloca" && !A.empty()) { prec = P_UNARY; return "(__int64)_alloca(" + intExpr(A[0], P_ASSIGN + 1) + ")"; }
        if (n.rfind("__rm_hva", 0) == 0) {   // a __vectorcall HVA argument built from the caller's xmm rows (Calls.cpp)
            std::string s = "RM_HVA_LIT(" + n + "){ { ";   // (C compound literal; a braced cast in C++: the prelude macro)
            for (size_t i = 0; i < A.size(); ++i) s += (i ? ", " : "") + vecExpr(A[i], 'p');
            prec = P_POST; return s + " } }";
        }
        { std::string k = knownCall(n, e, prec); if (!k.empty()) return k; }
        std::string s = n + "(";
        const bool masked = n.rfind("__rm_mask", 0) == 0;   // (pointer, mask, value): the last two are whole vectors
        for (size_t i = 0; i < A.size(); ++i) { if (i) s += ", "; s += masked && i ? vecExpr(A[i], 'p') : expr(A[i], P_ASSIGN + 1, IsFloatish(*this, A[i])); }
        prec = P_POST; return s + ")";
    }
    case Op::ZExt: case Op::SExt: {
        // C widens a value by ITS type's signedness: a zero-extend must print its operand with an
        // unsigned type and a sign-extend with a signed one (`movzx r8d, cx` is (unsigned __int16)a1,
        // never (__int16)a1)
        const EP& x = A[0];
        if (x->op == Op::Undef) return exprP(x, prec, fl);   // an undefined value widens to an undefined value: 0, not (unsigned int)0
        bool zx = e->op == Op::ZExt;
        // zero-extended `~` of a value's low byte / word: `~v & 0xFF` at the value's own width, as C writes it -- the casts
        // `(unsigned __int8)~(char)v` make MSVC complement the byte register (`not cl`) where the original complemented
        // the whole one (`not ecx`; Halo Wars Math::iClampToByte: `t = ~(t >> 31) & 0xFF`)
        if (zx && !fl && x->op == Op::Not && (x->size == 1 || x->size == 2) && x->a.size() == 1 && x->a[0]->op == Op::Low &&
            !x->a[0]->a.empty() && x->a[0]->a[0]->size == e->size && e->size >= 4 && !IsFloatish(*this, x->a[0]->a[0])) {
            prec = P_BAND;
            return "~" + expr(x->a[0]->a[0], P_UNARY) + " & " + (x->size == 1 ? "0xFF" : "0xFFFF");
        }
        if (x->op == Op::Var && !fl && x->size < 4 && x->size < e->size) {   // a narrow read of a widened parameter: cast by the extension
            auto xw = web((int)x->k);
            if (xw && xw->isParam && !xw->isFloat && xw->width > x->size && xw->width <= 8) {
                prec = P_UNARY; return "(" + typeName(x->size, false, zx) + ")" + xw->name;
            }
        }
        if (tdb && !fl && isPtr(x)) { prec = P_UNARY; return intExpr(x, P_UNARY); }   // a typed pointer widened: its integer value
        if (!fl && e->size <= 8 && IsFloatish(*this, x) && x->size < e->size) { prec = P_POST; return bitsExpr(x); }
        if (fl || IsFloatish(*this, x) || x->size >= e->size || x->size >= 8 || x->op == Op::Const ||
            IsCmpOp(x->op) || x->op == Op::LNot || x->op == Op::LAnd || x->op == Op::LOr || x->op == Op::FUnord || x->op == Op::FOrd)
            return exprP(x, prec, fl);
        bool xu = x->op == Op::Load ? true : isUnsignedExpr(x) || CUnsigned(*this, x);
        // a sign-extend of narrow arithmetic on unsigned operands (`_DWORD` loads): the sum is unsigned in C, `(__int64)` would zero-extend it
        if (!zx && !xu && x->size >= 4 && x->size < 8 && (x->op == Op::Add || x->op == Op::Sub || x->op == Op::Mul || x->op == Op::Neg ||
            x->op == Op::Not || x->op == Op::And || x->op == Op::Or || x->op == Op::Xor || x->op == Op::Shl) && CmpExact(*this, x, x->size) == CX_UNSIGNED) xu = true;

        int userSigned = 0;
        if (x->op == Op::Load && tdb && tdb->hasUser()) { int us = userLoadSign(x); if (us) { xu = us == 2; userSigned = us; } }   // a user field's own type
        // a load prints unsigned (`*(_DWORD *)p`) unless the types DB makes it a field of a signed C type:
        // `movzx`/`mov eax, [rbx+148h]` widening `a1->field_148` (an int) needs `(unsigned int)a1->field_148`
        if (zx && x->op == Op::Load && tdb && !userSigned) {
            std::string ct = fieldLvType(x->a[0], x->size, false);
            if (ct == "int" || ct == "char" || ct == "__int16" || ct == "short" || ct == "__int8" || ct == "signed char") {
                int p2 = P_PRIM; std::string f = MemRef(*this, x->a[0], x->size, false, p2, false);
                prec = P_UNARY; return "(" + typeName(x->size, false, true) + ")" + (p2 < P_UNARY ? "(" + f + ")" : f);
            }
        }
        // 1 / 2-byte ARITHMETIC widened: C computes `(short)a + (short)b` in int, without the 16-bit wrap the machine's `add cx, dx`
        // had -- the extension's own cast keeps it (Halo Wars JPEG fdct: MULTIPLY's `(int16)(tmp12 + tmp13)` printed as
        // `(v10 + v21) * -7373`, every coefficient that overflowed 16 bits came out wrong; equiv mem, all seeds)
        if (!fl && (x->size == 1 || x->size == 2) && (x->op == Op::Add || x->op == Op::Sub || x->op == Op::Mul || x->op == Op::Neg || x->op == Op::Shl ||
            x->op == Op::And || x->op == Op::Or || x->op == Op::Xor || x->op == Op::Not)) {
            prec = P_UNARY;
            return CastOnce("(" + typeName(x->size, false, zx) + ")", expr(x, P_UNARY));
        }
        // The conditional operator converts both arms to a common C type. A
        // DWORD load on either arm can make the result unsigned before MOVSXD.
        if (x->op == Op::Ite) {
            prec = P_UNARY;
            return CastOnce("(" + typeName(x->size, false, zx) + ")", expr(x, P_UNARY));
        }
        if (zx == xu) return exprP(x, prec, fl);
        if (x->op == Op::Load) return MemRef(*this, x->a[0], x->size, false, prec, !zx, false, true);
        prec = P_UNARY;
        if (x->op == Op::Low && !IsFloatish(*this, x->a[0])) return CastOnce("(" + typeName(x->size, false, zx) + ")", expr(x->a[0], P_UNARY));
        return CastOnce("(" + typeName(x->size, false, zx) + ")", expr(x, P_UNARY));
    }
    case Op::Low: {
        const EP& x = A[0];
        if (x->op == Op::Undef) return exprP(x, prec, fl);   // an unread argument: 0, not (int)0
        if (x->op == Op::Var) { auto w = web((int)x->k); if (w && w->width <= e->size) return w->name; }
        if (x->op == Op::Call && x->size <= e->size) return exprP(x, prec, fl);
        if (x->op == Op::Call && x->size == 16 && (e->size == 4 || e->size == 8)) return laneExpr(x, e->size, prec);
        if (IsFloatish(*this, x)) {
            bool wide = x->op == Op::Var ? (web((int)x->k) && web((int)x->k)->width == 16) : x->size == 16;
            // MOVSS from a register holding a double copies its low bits. Printing
            // the double directly would round it to float at the assignment.
            const auto* w = x->op == Op::Var ? web((int)x->k) : nullptr;
            if (e->size == 4 && (w ? w->width : x->size) == 8) {
                prec = P_POST;
                return "_mm_cvtss_f32(_mm_castpd_ps(_mm_set_sd(" + expr(x, P_ASSIGN + 1, true) + ")))";
            }
            if (!wide) return exprP(x, prec, true);
            if (e->size == 4 || e->size == 8) return laneExpr(x, e->size, prec);
        }
        // the low 1 / 2 bytes of a 16-byte vector (`movss [slot], xmm9; movzx ebx, byte [slot]`: the float's low byte): its
        // low dword's bits narrowed. A C cast of a vector to char is not C (clang: "invalid conversion between vector type")
        if ((e->size == 1 || e->size == 2) && (isWideVar(x) || (x->size == 16 && x->op != Op::Const))) {
            prec = P_UNARY;
            return "(" + typeName(e->size, false, true) + ")_mm_cvtsi128_si32(" + vecExpr(x, 'i') + ")";
        }
        prec = P_UNARY;
        return CastOnce("(" + typeName(e->size, false, isUnsignedExpr(x)) + ")", expr(x, P_UNARY));
    }
    case Op::High8: prec = P_POST; return "BYTE1(" + expr(A[0], P_ASSIGN + 1) + ")";
    case Op::Concat: prec = P_POST; return "__PAIR64__(" + expr(A[0], P_ASSIGN + 1) + ", " + expr(A[1], P_ASSIGN + 1) + ")";
    case Op::Rol: case Op::Ror:
        prec = P_POST; snprintf(b, sizeof b, "__RO%c%d__(", e->op == Op::Rol ? 'L' : 'R', e->size);
        return b + expr(A[0], P_ASSIGN + 1) + ", " + expr(A[1], P_ASSIGN + 1) + ")";
    case Op::UMulHi: case Op::SMulHi:
        if (e->size == 4) {   // the high half of a 32x32 multiply (division by a constant): __umulh is the 64-bit one
            bool u = e->op == Op::UMulHi;
            prec = P_POST;
            return std::string(u ? "(unsigned)(((unsigned __int64)(unsigned)" : "(int)(((__int64)(int)") + expr(A[0], P_UNARY) +
                   (u ? " * (unsigned)" : " * (int)") + expr(A[1], P_UNARY) + ") >> 32)";
        }
        prec = P_POST; return std::string(e->op == Op::UMulHi ? "__umulh(" : "__mulh(") + expr(A[0], P_ASSIGN + 1) + ", " + expr(A[1], P_ASSIGN + 1) + ")";
    case Op::Neg: case Op::FNeg: case Op::Not:
        prec = P_UNARY;
        if (e->op != Op::FNeg && e->size == 8 && !fl && (A[0]->op == Op::ZExt || A[0]->op == Op::SExt) && A[0]->a[0]->size <= 4 &&
            !IsFloatish(*this, A[0]->a[0]) && !isPtr(A[0]->a[0])) {   // `not r8` of a zero-extended 32-bit value flips the upper half too
            std::string op = e->op == Op::Neg ? "-" : "~";
            return op + (A[0]->op == Op::ZExt ? "(unsigned __int64)" : "(__int64)") + expr(A[0], P_UNARY);
        }
        if (e->op == Op::Not) return "~" + intExpr(A[0], P_UNARY);
        return "-" + (e->op == Op::Neg ? intExpr(A[0], P_UNARY) : expr(A[0], P_UNARY, true));
    case Op::LNot: prec = P_UNARY; return "!" + expr(A[0], P_UNARY);
    case Op::Ite: prec = P_TERN;
        if (!fl && isPtr(e)) return expr(A[0], P_TERN + 1) + " ? " + intExpr(A[1], P_TERN + 1) + " : " + intExpr(A[2], P_TERN);
        return expr(A[0], P_TERN + 1) + " ? " + expr(A[1], P_TERN + 1, fl) + " : " + expr(A[2], P_TERN, fl);
    case Op::FAbs: {
        prec = P_POST;
        const char* op = e->size == 4 ? "fabsf(" : "fabs(";
        if (castArgs) op = e->size == 4 ? "__RM_ABSF(" : "__RM_ABSD(";
        return std::string(op) + expr(A[0], P_ASSIGN + 1, true) + ")";
    }
    case Op::FSqrt: {
        prec = P_POST;
        const char* op = e->size == 4 ? "sqrtf(" : "sqrt(";
        if (castArgs && !dec.image().be) op = e->size == 4 ? "__RM_SQRTSS(" : "__RM_SQRTSD(";
        return std::string(op) + expr(A[0], P_ASSIGN + 1, true) + ")";
    }
    case Op::FMin: case Op::FMax: {
        // Scalar SSE selects the second operand for equal or unordered values.
        prec = P_POST;
        std::string suffix = e->size == 8 ? "_sd(" : "_ss(";
        std::string extract = e->size == 8 ? "_mm_cvtsd_f64(" : "_mm_cvtss_f32(";
        std::string operation = e->op == Op::FMax ? "_mm_max" : "_mm_min";
        return extract + operation + suffix + "_mm_set" + suffix + expr(A[0], P_ASSIGN + 1, true) +
               "), _mm_set" + suffix + expr(A[1], P_ASSIGN + 1, true) + ")))";
    }
    case Op::FEq: case Op::FNe: {
        if (!castArgs) break;
        bool invert = e->op == Op::FNe;
        const char* helper = A[0]->size == 8 ? "__rm_equal_d" : "__rm_equal_f";
        prec = invert ? P_UNARY : P_POST;
        return std::string(invert ? "!" : "") + helper + "(" + expr(A[0], P_ASSIGN + 1, true) + ", " + expr(A[1], P_ASSIGN + 1, true) + ")";
    }
    case Op::FUEq: case Op::FONe: {
        prec = e->op == Op::FUEq ? P_UNARY : P_POST;
        const char* helper = A[0]->size == 8 ? "__rm_lessgreater_d" : "__rm_lessgreater_f";
        if (!castArgs) helper = "islessgreater";
        return std::string(e->op == Op::FUEq ? "!" : "") + helper + "(" + expr(A[0], P_ASSIGN + 1, true) + ", " + expr(A[1], P_ASSIGN + 1, true) + ")";
    }
    case Op::FUnord: case Op::FOrd: prec = e->op == Op::FUnord ? P_POST : P_UNARY;
        return std::string(e->op == Op::FUnord ? "" : "!") + "__isunordered(" + expr(A[0], P_ASSIGN + 1, true) + ", " + expr(A[1], P_ASSIGN + 1, true) + ")";
    case Op::IToF: case Op::UToF: {
        // C's integer promotions can make the source expression unsigned, e.g.
        // a difference involving a _QWORD load used by signed CVTSI2SS.
        prec = P_UNARY;
        std::string sourceType = typeName(A[0]->size, false, e->op == Op::UToF);
        return std::string(e->size == 4 ? "(float)" : "(double)") +
               CastOnce("(" + sourceType + ")", intExpr(A[0], P_UNARY));
    }
    case Op::FConv: prec = P_UNARY;
        return std::string(e->size == 4 ? "(float)" : "(double)") + expr(A[0], P_UNARY, true);
    case Op::FToI: case Op::FToIRound: {
        if (e->op == Op::FToI && !castArgs) {
            prec = P_UNARY;
            return CastOnce("(" + typeName(e->size, false) + ")", expr(A[0], P_UNARY, true));
        }
        // A C cast is undefined for NaNs and out-of-range inputs. CVTT returns
        // the integer indefinite value when the invalid exception is masked.
        prec = P_POST;
        std::string op = e->op == Op::FToI ? "_mm_cvtt" : "_mm_cvt";
        op += A[0]->size == 8 ? "sd_si" : "ss_si";
        const char* vec = A[0]->size == 8 ? "_mm_set_sd(" : "_mm_set_ss(";
        return op + (e->size == 8 ? "64(" : "32(") + vec + expr(A[0], P_ASSIGN + 1, true) + "))";
    }
    case Op::Bitcast: {
        bool fromF = IsFloatish(*this, A[0]);
        if (!fl && !fromF) return exprP(A[0], prec, false);   // movd xmm, r used as an integer: the integer itself
        prec = P_POST;
        if (A[0]->op == Op::Low && (A[0]->size == 4 || A[0]->size == 8) && (isWideVar(A[0]->a[0]) || A[0]->a[0]->size == 16) && IsFloatish(*this, A[0]->a[0]))
            return std::string(A[0]->size == 8 ? "_mm_cvtsi128_si64(" : "_mm_cvtsi128_si32(") + vecExpr(A[0]->a[0], 'i') + ")";
        const char* m = fromF ? (e->size == 8 ? "COERCE_UNSIGNED_INT64(" : "COERCE_UNSIGNED_INT(") : (e->size == 8 ? "COERCE_DOUBLE(" : "COERCE_FLOAT(");
        return m + (fromF ? expr(A[0], P_ASSIGN + 1, true) : intExpr(A[0], P_ASSIGN + 1)) + ")";
    }
    case Op::Flags: prec = P_POST; return "__flags(" + expr(A[1], P_ASSIGN + 1) + ", " + expr(A[2], P_ASSIGN + 1) + ")";
    case Op::CC: prec = P_POST; snprintf(b, sizeof b, "__cc%d(", (int)e->k); return b + expr(A[0], P_ASSIGN + 1) + ")";
    default: break;
    }
    int bp = P_PRIM;
    const char* tok = BinTok(e->op, bp);
    if (tok && A.size() == 2) {
        bool fop = IsFloatOp(e->op) || (e->op >= Op::FEq && e->op <= Op::FGe);
        bool fa = fop || (fl && e->op != Op::LAnd && e->op != Op::LOr && !IsCmpOp(e->op));
        // a bitwise / shift operation is never a float operation: one wanted as a float (`v5 = (v1 & ~0xFFFFFFFF) | x` with v5 a
        // double) is the integer expression's bits, coerced once -- not `COERCE_DOUBLE(v1) & ...` (C2296: & on a double)
        if (fl && !fop && e->size <= 8 && (e->op == Op::And || e->op == Op::Or || e->op == Op::Xor || e->op == Op::Shl || e->op == Op::Shr || e->op == Op::Sar)) {
            prec = P_POST;
            return std::string(e->size == 4 ? "COERCE_FLOAT(" : "COERCE_DOUBLE(") + intExpr(e, P_ASSIGN + 1) + ")";
        }
        prec = bp;
        // UCOMIS sets both carry and zero on NaN. Use the ordered predicates for
        // JA/JAE and their complements for JBE/JB, even under fast math.
        if (castArgs && !dec.image().be && (e->op == Op::FLt || e->op == Op::FLe || e->op == Op::FGt || e->op == Op::FGe)) {
            bool invert = e->op == Op::FLt || e->op == Op::FLe;
            std::string helper = e->op == Op::FLt || e->op == Op::FGe ? "__rm_greaterequal" : "__rm_greater";
            prec = invert ? P_UNARY : P_POST;
            return (invert ? "!" : "") + helper + (A[0]->size == 8 ? "_d(" : "_f(") +
                   expr(A[0], P_ASSIGN + 1, true) + ", " + expr(A[1], P_ASSIGN + 1, true) + ")";
        }
        if ((e->op == Op::Add || e->op == Op::Sub) && tdb) { std::string fa; if (fieldAddr(e, &fa, &prec)) return fa; }   // &p->field
        // C computes in the operands' type: a zero/sign-extended 32-bit value would shift or multiply in 32
        // bits (`*(_DWORD *)p << 0x20` is undefined, `x * 0x10` wraps) unless the other operand is 64-bit
        auto narrowExt = [&](const EP& x) { return (x->op == Op::ZExt || x->op == Op::SExt) && x->a[0]->size <= 4 && !IsFloatish(*this, x->a[0]); };
        // a small literal next to such a value is written 64-bit (`v6 * 3LL`), as Hex-Rays does
        auto smallConst = [&](const EP& x) { return x->op == Op::Const && x->size == 8 && (x->k >> 32) == 0; };
        auto llConst = [&](const EP& x) { return smallConst(x) && (e->op == Op::Add || e->op == Op::Sub || e->op == Op::Mul); };
        std::function<bool(const EP&)> wide = [&](const EP& x) -> bool {
            if (isPtr(x)) return true;
            if (x->op == Op::Var) { auto w = web((int)x->k); return w && w->width == 8 && !w->isFloat; }
            if (x->op == Op::Load || x->op == Op::Call) return x->size == 8;
            if (x->op == Op::Const) { int64_t v = SignExt(x->k, 8); return (x->k >> 32) != 0 && !(v < 0 && v >= -0x10000); }   // printed as a 64-bit literal
            if ((x->op == Op::Add || x->op == Op::Sub || x->op == Op::Mul) && x->size == 8 && x->a.size() == 2 &&
                ((narrowExt(x->a[0]) && smallConst(x->a[1])) || (narrowExt(x->a[1]) && smallConst(x->a[0])))) return true;   // `v * 3LL`
            if ((x->op == Op::Add || x->op == Op::Sub || x->op == Op::Mul || x->op == Op::And || x->op == Op::Or || x->op == Op::Xor) && x->size == 8)
                return wide(x->a[0]) || wide(x->a[1]);
            if (x->op == Op::Shl || x->op == Op::Shr || x->op == Op::Sar || x->op == Op::Neg || x->op == Op::Not) return x->size == 8 && wide(x->a[0]);
            return false;
        };
        if (lite && !fa && (e->op == Op::Add || e->op == Op::Sub)) {   // p + 3 on a `float *`: C scales by the element size
            EP p, n; int64_t es = elemStep(e, p, n);
            if (es) {
                if (!castArgs) {   // readable: the byte offset from the base, not a disguised element index
                    int esz = ptrElemBytes(p);
                    if (esz > 0) {
                        std::string base = isBytePtr(p) ? expr(p, P_ADD) : "(char *)" + expr(p, P_UNARY);
                        prec = P_ADD; return base + ByteOffTail(es * (int64_t)esz);
                    }
                }
                std::string c = std::to_string(es < 0 ? -es : es);
                prec = P_ADD; return expr(p, P_ADD) + (es < 0 ? " - " : " + ") + c;
            }
        }
        // a + (-c) prints as a - c
        if (e->op == Op::Add && A[1]->op == Op::Const && SignExt(A[1]->k, A[1]->size) < 0 && SignExt(A[1]->k, A[1]->size) > -0x100000000ll) {
            std::string l = !isPtr(A[0]) || isBytePtr(A[0]) ? expr(A[0], bp, fa) : "(char *)" + expr(A[0], P_UNARY);
            std::string c = constant((uint64_t)-SignExt(A[1]->k, A[1]->size), A[1]->size);
            if (!fa && e->size == 8 && A[1]->size == 8 && narrowExt(A[0])) c += "LL";   // a widened int minus a literal: 64-bit
            // `(zext(x) & 1) - 1` in 64 bits is -1 for 0: the bitwise tree of extended 32-bit values computes (and wraps) in 32 bits in C
            std::function<int(const EP&)> bt = [&](const EP& x) -> int {   // 0 no, 1 zero-extended leaves, 2 sign-extended, 3 constant
                if (x->op == Op::Const) return 3;
                if (narrowExt(x)) return x->op == Op::ZExt ? 1 : 2;
                if (x->size == 8 && (x->op == Op::And || x->op == Op::Or || x->op == Op::Xor) && !wide(x)) {
                    int p = bt(x->a[0]), q = bt(x->a[1]);
                    return p && q && (p & q) ? (p & q) : 0;
                }
                return 0;
            };
            if (!fa && e->size == 8 && A[1]->size == 8 && !narrowExt(A[0]) && (bt(A[0]) == 1 || bt(A[0]) == 2)) {
                if (bp > P_UNARY) l = "(" + l + ")";
                l = "(__int64)" + l;
            }
            return l + " - " + c;
        }
        std::string l, r;
        bool pl = !fa && isPtr(A[0]), pr = !fa && isPtr(A[1]);
        if ((e->op == Op::Add && pl != pr) || (e->op == Op::Sub && pl && !pr)) {
            // pointer arithmetic: C scales by the pointee, dc's offsets are bytes
            // compilable text: `"\t" + i * 4` is a table that starts with a printable byte, not a string (the rebuilt literal is elsewhere)
            const bool tbl = castArgs && ((A[0]->op == Op::Global && A[1]->op != Op::Const) || (A[1]->op == Op::Global && A[0]->op != Op::Const));
            auto side = [&](const EP& x, bool ptr, int mp) {
                if (!ptr) return intExpr(x, mp);
                if (tbl && x->op == Op::Global) { noStrLit = true; std::string g = "(char *)" + expr(x, P_UNARY); noStrLit = false; return g; }
                if (isBytePtr(x)) return expr(x, mp);
                return "(char *)" + expr(x, P_UNARY);
            };
            l = side(A[0], pl, bp); r = side(A[1], pr, bp + 1);
            return l + tok + r;
        }
        // p == 0, p != q for two pointers of one C type (types DB): no integer casts
        if (tdb && !fa && (e->op == Op::Eq || e->op == Op::Ne) && pl) {
            uint64_t z = 1; std::string ct = ptrCType(A[0]);
            if ((IsConst(A[1], &z) && z == 0) || (!ct.empty() && ct == ptrCType(A[1])))
                return expr(A[0], bp) + tok + (z == 0 ? std::string("0") : expr(A[1], bp + 1));
        }
        // an integer operation on a float value works on its bits
        bool logic = e->op == Op::LAnd || e->op == Op::LOr;
        auto ival = [&](const EP& x, int mp) { return !logic && IsFloatish(*this, x) && x->size <= 8 ? bitsExpr(x) : intExpr(x, mp); };
        // shifts and divisions compute in their left operand's C type: `sar` needs a signed one, `shr` an
        // unsigned one (`v >> 3` of an __int64 v is arithmetic, so a logical shift prints `(unsigned __int64)v >> 3`).
        // Decided before printing the operand so it is printed once (nested shifts stay linear).
        std::string lFix, rFix;
        const bool shiftOp = e->op == Op::Shr || e->op == Op::Sar;
        const bool divOp = e->op == Op::UDiv || e->op == Op::SDiv || e->op == Op::URem || e->op == Op::SRem;
        if ((shiftOp || divOp) && !fa && A[0]->size <= 8 && A[0]->size == e->size) {
            const uint8_t W = e->size;
            const bool wantU = e->op == Op::Shr || e->op == Op::UDiv || e->op == Op::URem;
            const int want = wantU ? CX_UNSIGNED : CX_SIGNED;
            auto fix = [&](const EP& x, int mp) -> std::string {   // "" = prints as it is
                if (IsFloatish(*this, x) || isPtr(x)) return "";
                auto wrap = [&](const std::string& c) { return mp > P_UNARY ? "(" + c + ")" : c; };
                if (x->op == Op::Const) {
                    std::string asIs = constant(x->k, x->size);
                    int64_t sv = SignExt(x->k & MaskOf(W), W);
                    // a literal is non-negative in C unless printed with a minus sign
                    if (!wantU && W >= 4 && (sv < 0) != (asIs[0] == '-')) return wrap("(" + typeName(W, false) + ")" + asIs);
                    if (wantU && asIs[0] == '-') return wrap("(" + typeName(W, false, true) + ")" + asIs);
                    return "";
                }
                int xc = CmpExact(*this, x, W);
                if (xc == want || xc == CX_BOTH) return "";
                if (x->op == Op::Load) {
                    int pp; std::string m = MemRef(*this, x->a[0], W, false, pp, !wantU, false, true);
                    if (pp == P_PRIM && !wantU) return m;
                    if (pp != P_PRIM) return pp < mp ? "(" + m + ")" : m;
                }
                const EP& in = (x->op == Op::Low && !IsFloatish(*this, x->a[0])) ? x->a[0] : x;
                return wrap(CastOnce("(" + typeName(W, false, wantU) + ")", expr(in, P_UNARY)));
            };
            lFix = fix(A[0], bp);
            if (divOp && A[1]->size == W) rFix = fix(A[1], bp + 1);
        }
        // `(char)v & 0x40`: a mask inside the narrow width makes the truncation of its left side invisible
        if (!fa && e->op == Op::And && e->size < 8 && lFix.empty() && A[1]->op == Op::Const && A[0]->op == Op::Low && A[0]->size == e->size &&
            (A[1]->k & ~MaskOf(A[0]->size)) == 0 && A[1]->k <= 0x7FFFFFFF && A[0]->a[0]->size > A[0]->size && A[0]->a[0]->size <= 8 &&
            !IsFloatish(*this, A[0]->a[0]) && !isPtr(A[0]->a[0])) {
            lFix = ival(A[0]->a[0], bp);
            if (rFix.empty() && A[1]->size < 4) rFix = constant(A[1]->k, 4);   // a byte mask 0x80 is 128 against the wide left side, not the char -128
        }
        // a bitmask constant is conventionally unsigned hex (`x | 0x80`, `x & 0xFFFFFF00`), not the signed
        // decimal `constant()` gives a small negative (`| -128`). Only the constant operand of a bitwise op.
        bool bitw = e->op == Op::And || e->op == Op::Or || e->op == Op::Xor;
        auto bitConst = [&](const EP& x) -> std::string {
            if (!bitw || x->op != Op::Const) return "";
            int64_t s = SignExt(x->k, x->size);
            if (s >= 0 || s < -0x10000) return "";   // constant() already prints hex (or a plain non-small value)
            char nb[40]; snprintf(nb, sizeof nb, "0x%llX", (unsigned long long)(x->k & MaskOf(x->size))); return nb;
        };
        std::string lBit = bitConst(A[0]), rBit = bitConst(A[1]);
        l = !lFix.empty() ? lFix : !lBit.empty() ? lBit : fa ? expr(A[0], bp, fa) : ival(A[0], bp);
        r = !rFix.empty() ? rFix : !rBit.empty() ? rBit : fa ? expr(A[1], bp + 1, fa) : ival(A[1], bp + 1);
        // x86 masks a variable shift count to 5 (6 for 64-bit operands) bits; C leaves a larger count undefined, and clang
        // uses that (`x >> (64 - n)` for n = 0 in a bit reader): compilable text spells the hardware's mask as a prelude
        // macro, `(n & 63)` for clang (rm_prelude.h) and plain `(n)` for MSVC (rm_prelude_msvc.h), which keeps a literal
        // `& 0x3F` as an `and` before `shl r, cl` the original never had. A mask the code itself computes (an And
        // in the IR) prints as written.
        if (castArgs && !fa && (e->op == Op::Shl || e->op == Op::Shr || e->op == Op::Sar) && A[1]->op != Op::Const) {
            uint64_t mk = e->size == 8 ? 0x3F : 0x1F, mc = 0;
            if (!(A[1]->op == Op::And && IsConst(A[1]->a[1], &mc) && mc <= mk)) {
                std::string count = ShiftCount(*this, A[1]);
                r = (mk == 0x3F ? "__RM_SHC64(" : "__RM_SHC32(") + (count.empty() ? r : count) + ")";
            }
        }
        // a 64-bit right shift of an extended narrow value: in C `(unsigned int)x >> n` is a 32-bit shift (a count of 32+ is
        // undefined, MSVC masks it to 5 bits) -- the operand keeps the shift's width (Halo Wars bit reader 0x180030054:
        // `mov edx, eax; shr rdx, cl; shl rdx, cl` printed as 32-bit shifts, the 64-bit accumulator lost its high bits)
        if (!fa && e->size == 8 && (e->op == Op::Shr || e->op == Op::Sar) && narrowExt(A[0])) {
            std::string c = std::string(e->op == Op::Shr ? "(unsigned __int64)" : "(__int64)") + expr(A[0], P_UNARY);
            l = bp > P_UNARY ? "(" + c + ")" : c;
        }
        if (!fa && e->size == 8 && (e->op == Op::Add || e->op == Op::Sub || e->op == Op::Mul || e->op == Op::Shl)) {
            auto widen = [&](const EP& x, int mp) {
                // a signed 64-bit type either way: the value of a zero-extended narrow operand fits, and CmpExact
                // (division, right shifts, comparisons of the whole expression) reads such sums as signed
                std::string c = "(__int64)" + expr(x, P_UNARY);
                return mp > P_UNARY ? "(" + c + ")" : c;
            };
            bool w0 = wide(A[0]), w1 = e->op != Op::Shl && wide(A[1]);
            // `(v2 & 0xFFFF0000) << 16` of a zero-extended 32-bit v2 is a 64-bit result: the bitwise tree of extended
            // 32-bit values (one extension kind) computes in 32 bits in C, so its extension is spelled out
            std::function<int(const EP&)> bitTree = [&](const EP& x) -> int {   // 0 no, 1 zero-extended leaves, 2 sign-extended
                if (x->op == Op::Const) return 3;
                if (narrowExt(x)) return x->op == Op::ZExt ? 1 : 2;
                if (x->size == 8 && (x->op == Op::And || x->op == Op::Or || x->op == Op::Xor) && !wide(x)) {
                    int p = bitTree(x->a[0]), q = bitTree(x->a[1]);
                    return p && q && (p & q) ? (p & q) : 0;
                }
                return 0;
            };
            auto bitNarrow = [&](const EP& x) { int k = bitTree(x); return (k == 1 || k == 2) && !narrowExt(x); };
            uint64_t sh = 0;
            if (!w0 && e->op == Op::Shl && A[0]->op == Op::Const && !(IsConst(A[1], &sh) && sh < 31)) l += "LL";   // `1LL << n`: a 64-bit shift of a small literal
            else if (!w0 && !w1 && bitNarrow(A[0])) l = widen(A[0], bp);
            else if (!w0 && !w1 && e->op != Op::Shl && bitNarrow(A[1])) r = widen(A[1], bp + 1);
            else if (!w0 && !w1) {
                if (llConst(A[1]) && narrowExt(A[0]) && e->op != Op::Shl) r += "LL";
                else if (llConst(A[0]) && narrowExt(A[1]) && e->op != Op::Shl) l += "LL";
                else if (narrowExt(A[0])) l = widen(A[0], bp);
                else if (e->op != Op::Shl && narrowExt(A[1])) r = widen(A[1], bp + 1);
            }
        }
        bool uCmp = e->op == Op::Ult || e->op == Op::Ule || e->op == Op::Ugt || e->op == Op::Uge;
        bool sCmp = e->op == Op::Slt || e->op == Op::Sle || e->op == Op::Sgt || e->op == Op::Sge;
        bool eqCmp = e->op == Op::Eq || e->op == Op::Ne;
        if ((uCmp || sCmp || eqCmp) && !fa && A[0]->size == A[1]->size && A[0]->size <= 8) {
            // both sides in one W-bit interpretation (see CmpExact)
            const uint8_t W = A[0]->size;
            int x0 = A[0]->op == Op::Const ? -1 : CmpExact(*this, A[0], W);
            int x1 = A[1]->op == Op::Const ? -1 : CmpExact(*this, A[1], W);
            bool wantU;
            if (uCmp) wantU = true;
            else if (sCmp) wantU = false;
            else {   // equality: keep a side's own interpretation when one is known
                int k = (x0 == CX_SIGNED || x0 == CX_UNSIGNED) ? x0 : (x1 == CX_SIGNED || x1 == CX_UNSIGNED) ? x1 : CX_SIGNED;
                wantU = k == CX_UNSIGNED;
            }
            const int want = wantU ? CX_UNSIGNED : CX_SIGNED;
            auto side = [&](const EP& x, int xc, int oc, int mp, const std::string& asIs) -> std::string {
                if (IsFloatish(*this, x)) return asIs;   // printed as its bits already
                if (x->op == Op::Const) {
                    uint64_t v = x->k & MaskOf(W);
                    int64_t s = SignExt(v, W);
                    // unsigned: a negative literal only converts when the other side really has an unsigned W-bit type
                    if (wantU && (W < 4 || (s < 0 && oc != CX_UNSIGNED))) { char cb[24]; snprintf(cb, sizeof cb, v < 10 ? "%llu" : "0x%llX", (unsigned long long)v); return cb; }
                    if (!wantU && s < 0 && asIs[0] != '-') {   // a hex literal C would read as unsigned
                        if (W >= 4 && s > INT64_MIN) { std::string c = std::to_string((long long)s); return mp > P_UNARY ? "(" + c + ")" : c; }   // its negative value
                        std::string c = "(" + typeName(W, false) + ")" + asIs; return mp > P_UNARY ? "(" + c + ")" : c;
                    }
                    return asIs;
                }
                if (xc == want || xc == CX_BOTH) return asIs;
                if (W == 8 && eqCmp && xc == CX_UNKNOWN && !isPtr(x)) return asIs;   // 64-bit equality: exact already
                if (x->op == Op::Load && !IsFloatish(*this, x)) {
                    int pp; std::string m = MemRef(*this, x->a[0], W, false, pp, !wantU, false, true);
                    // a frame scalar printed by name keeps its declared (signed) type: cast it
                    if (pp == P_PRIM && !wantU) return m;
                    if (pp != P_PRIM) return pp < mp ? "(" + m + ")" : m;
                }
                const EP& in = (x->op == Op::Low && !IsFloatish(*this, x->a[0])) ? x->a[0] : x;
                std::string c = CastOnce("(" + typeName(W, false, wantU) + ")", expr(in, P_UNARY));
                return mp > P_UNARY ? "(" + c + ")" : c;
            };
            l = side(A[0], x0, x1, bp, l);
            r = side(A[1], x1, x0, bp + 1, r);
        }
        return l + tok + r;
    }
    snprintf(b, sizeof b, "__op%d", (int)e->op);
    std::string s = b; s += "(";
    for (size_t i = 0; i < A.size(); ++i) { if (i) s += ", "; s += expr(A[i], P_ASSIGN + 1); }
    prec = P_POST; return s + ")";
}

// ---- calls with real prototypes ------------------------------------------------------------
// CRT functions and compiler intrinsics have fixed prototypes in every C environment, so their
// pointer parameters get the cast C requires (`memset((void *)(a1 + 0x10), 0, 0x20)`, as
// Hex-Rays prints them) and a pointer they return is a pointer.

// An integer argument the machine code widened (`mov r8d, r8d` / `movsxd r8, r8d` before the call) to a
// callee C sees no prototype for (imports are K&R in externs.h): C would pass the 32-bit value with the
// upper half undefined, so the widening is spelled out.
std::string CPrinter::wideArg(const EP& x) {
    if (castArgs && (x->op == Op::ZExt || x->op == Op::SExt) && x->size == 8 && x->a[0]->size < 8 && x->a[0]->size >= 1 &&
        !IsFloatish(*this, x->a[0]) && !(tdb && isPtr(x->a[0])))
        return std::string(x->op == Op::ZExt ? "(unsigned __int64)" : "(__int64)") + expr(x, P_UNARY);
    if (castArgs && IsFloatish(*this, x) && (x->size == 4 || x->size == 8) && !isWideVar(x)) return bitsExpr(x);   // `rep stosd` of a float's bits
    return intExpr(x, P_ASSIGN + 1);
}

std::string CPrinter::knownCall(const std::string& callee, const EP& e, int& prec) {
    const Proto* pr = KnownProto(callee);
    if (!pr) return "";
    bool call = e->op == Op::Call;
    std::string s = callee + "(";
    for (size_t i = call ? 1 : 0, n = 0; i < e->a.size(); ++i, ++n) {
        if (n) s += ", ";
        const EP& x = e->a[i];
        const char* t = n < pr->params.size() ? pr->params[n] : "";
        // memcpy behind `mov r8d, r8d; jmp memcpy`: only the low half of the count gets there, and the text says so
        if (n == 2 && call && e->name.empty() && e->a[0]->op == Op::Global) {
            const Summary* w = memWrapper((uint32_t)e->a[0]->k);
            if (w && w->wrapExt) {
                const bool small = x->op == Op::Const && (x->k & 0xFFFFFFFFu) < 0x80000000u;
                s += small ? expr(Cst(x->k & 0xFFFFFFFFu, 4), P_ASSIGN + 1) : std::string(w->wrapExt == 1 ? "(unsigned int)" : "(int)") + intExpr(x, P_UNARY);
                continue;
            }
        }
        if (!*t) { s += wideArg(x); continue; }
        bool voidp = strstr(t, "void *") != nullptr;
        std::string lit;
        bool strLit = x->op == Op::Global && dec.image().isReadOnlyData((uint32_t)x->k) &&
                      (dec.image().asciiAt((uint32_t)x->k, lit) || dec.image().wideAt((uint32_t)x->k, lit));
        if (isPtr(x) && (voidp || strLit)) { s += expr(x, P_ASSIGN + 1); continue; }
        s += std::string("(") + t + ")" + (strchr(t, '*') ? addrExpr(x, P_UNARY) : expr(x, P_UNARY));   // (a float-typed pointer: its bits)
    }
    prec = P_POST;
    return s + ")";
}

// ---- SSE -----------------------------------------------------------------------------------
// The lifter names packed SSE operations `_mm_<mnemonic>` (the IR and the semantic gate key on
// those names). The printer maps them to the real <immintrin.h> intrinsics: each operand and the
// result has a domain (p = __m128, d = __m128d, i = __m128i, n = integer) and a value of another
// domain is converted with the cast intrinsics, so the text compiles against the real headers.

namespace {
struct SseOp { std::string c; char res; std::string args; };

const std::map<std::string, SseOp>& SseTable() {
    static const std::map<std::string, SseOp> t = [] {
        std::map<std::string, SseOp> m;
        auto fam = [&](const char* mn, const char* c, int nargs, bool pd = true, bool scalar = false) {
            m[std::string(mn) + "ps"] = { std::string("_mm_") + c + "_ps", 'p', std::string(nargs, 'p') };
            if (pd) m[std::string(mn) + "pd"] = { std::string("_mm_") + c + "_pd", 'd', std::string(nargs, 'd') };
            if (scalar) {
                m[std::string(mn) + "ss"] = { std::string("_mm_") + c + "_ss", 'p', std::string(nargs, 'p') };
                if (pd) m[std::string(mn) + "sd"] = { std::string("_mm_") + c + "_sd", 'd', std::string(nargs, 'd') };
            }
        };
        for (const char* o : { "add", "sub", "mul", "div", "min", "max" }) fam(o, o, 2, true, true);
        for (const char* o : { "and", "or", "xor", "hadd", "hsub", "addsub" }) fam(o, o, 2);
        fam("andn", "andnot", 2); fam("unpckl", "unpacklo", 2); fam("unpckh", "unpackhi", 2);
        for (const char* o : { "cmpeq", "cmplt", "cmple", "cmpneq", "cmpnlt", "cmpnle", "cmpord", "cmpunord" }) fam(o, o, 2, true, true);
        fam("sqrt", "sqrt", 1); fam("rsqrt", "rsqrt", 1, false); fam("rcp", "rcp", 1, false);
        m["rsqrtss"] = { "_mm_rsqrt_ss", 'p', "p" }; m["rcpss"] = { "_mm_rcp_ss", 'p', "p" };
        m["shufps"] = { "_mm_shuffle_ps", 'p', "ppn" }; m["shufpd"] = { "_mm_shuffle_pd", 'd', "ddn" };
        m["movss"] = { "_mm_move_ss", 'p', "pp" }; m["movsd"] = { "_mm_move_sd", 'd', "dd" };   // movss/movsd xmm, xmm (a lane-0 merge)
        m["movlpd"] = { "_mm_move_sd", 'd', "dd" }; m["movhpd"] = { "_mm_unpacklo_pd", 'd', "dd" };   // movlps/movhps xmm, m64
        m["movlhps"] = { "_mm_movelh_ps", 'p', "pp" }; m["movhlps"] = { "_mm_movehl_ps", 'p', "pp" };
        m["movmskps"] = { "_mm_movemask_ps", 'n', "p" }; m["movmskpd"] = { "_mm_movemask_pd", 'n', "d" };
        m["pmovmskb"] = { "_mm_movemask_epi8", 'n', "i" };
        m["blendps"] = { "_mm_blend_ps", 'p', "ppn" }; m["blendpd"] = { "_mm_blend_pd", 'd', "ddn" };
        m["dpps"] = { "_mm_dp_ps", 'p', "ppn" }; m["dppd"] = { "_mm_dp_pd", 'd', "ddn" };
        m["insertps"] = { "_mm_insert_ps", 'p', "ppn" }; m["extractps"] = { "_mm_extract_ps", 'n', "pn" };
        m["roundps"] = { "_mm_round_ps", 'p', "pn" }; m["roundpd"] = { "_mm_round_pd", 'd', "dn" };
        m["roundss"] = { "_mm_round_ss", 'p', "ppn" }; m["roundsd"] = { "_mm_round_sd", 'd', "ddn" };
        m["movshdup"] = { "_mm_movehdup_ps", 'p', "p" }; m["movsldup"] = { "_mm_moveldup_ps", 'p', "p" };
        m["movddup"] = { "_mm_movedup_pd", 'd', "d" };
        m["cvtdq2ps"] = { "_mm_cvtepi32_ps", 'p', "i" }; m["cvtps2dq"] = { "_mm_cvtps_epi32", 'i', "p" };
        m["cvttps2dq"] = { "_mm_cvttps_epi32", 'i', "p" }; m["cvtdq2pd"] = { "_mm_cvtepi32_pd", 'd', "i" };
        m["cvtpd2dq"] = { "_mm_cvtpd_epi32", 'i', "d" }; m["cvttpd2dq"] = { "_mm_cvttpd_epi32", 'i', "d" };
        m["cvtps2pd"] = { "_mm_cvtps_pd", 'd', "p" }; m["cvtpd2ps"] = { "_mm_cvtpd_ps", 'p', "d" };
        auto ii = [&](const char* mn, const char* c, const char* args = "ii", char res = 'i') { m[mn] = { std::string("_mm_") + c, res, args }; };
        const char* sz[] = { "b", "w", "d", "q" }; const char* ep[] = { "epi8", "epi16", "epi32", "epi64" };
        for (int k = 0; k < 4; ++k) {
            ii((std::string("padd") + sz[k]).c_str(), (std::string("add_") + ep[k]).c_str());
            ii((std::string("psub") + sz[k]).c_str(), (std::string("sub_") + ep[k]).c_str());
            ii((std::string("pcmpeq") + sz[k]).c_str(), (std::string("cmpeq_") + ep[k]).c_str());
            ii((std::string("pcmpgt") + sz[k]).c_str(), (std::string("cmpgt_") + ep[k]).c_str());
            ii((std::string("punpckl") + sz[k] + (k == 3 ? "dq" : k == 2 ? "q" : k == 1 ? "d" : "w")).c_str(), (std::string("unpacklo_") + ep[k]).c_str());
            ii((std::string("punpckh") + sz[k] + (k == 3 ? "dq" : k == 2 ? "q" : k == 1 ? "d" : "w")).c_str(), (std::string("unpackhi_") + ep[k]).c_str());
            if (k < 3) ii((std::string("pabs") + sz[k]).c_str(), (std::string("abs_") + ep[k]).c_str(), "i");
            if (k > 0) {   // shifts: immediate count, or a count in an xmm register ("#v")
                std::string e = std::string("_") + ep[k];
                ii((std::string("psll") + sz[k]).c_str(), ("slli" + e).c_str(), "in"); ii((std::string("psll") + sz[k] + "#v").c_str(), ("sll" + e).c_str());
                ii((std::string("psrl") + sz[k]).c_str(), ("srli" + e).c_str(), "in"); ii((std::string("psrl") + sz[k] + "#v").c_str(), ("srl" + e).c_str());
                if (k < 3) { ii((std::string("psra") + sz[k]).c_str(), ("srai" + e).c_str(), "in"); ii((std::string("psra") + sz[k] + "#v").c_str(), ("sra" + e).c_str()); }
            }
        }
        ii("pslldq", "slli_si128", "in"); ii("psrldq", "srli_si128", "in");
        ii("pand", "and_si128"); ii("pandn", "andnot_si128"); ii("por", "or_si128"); ii("pxor", "xor_si128");
        ii("paddsb", "adds_epi8"); ii("paddsw", "adds_epi16"); ii("paddusb", "adds_epu8"); ii("paddusw", "adds_epu16");
        ii("psubsb", "subs_epi8"); ii("psubsw", "subs_epi16"); ii("psubusb", "subs_epu8"); ii("psubusw", "subs_epu16");
        ii("pmullw", "mullo_epi16"); ii("pmulld", "mullo_epi32"); ii("pmulhw", "mulhi_epi16"); ii("pmulhuw", "mulhi_epu16");
        ii("pmuludq", "mul_epu32"); ii("pmuldq", "mul_epi32"); ii("pmaddwd", "madd_epi16");
        ii("pminsw", "min_epi16"); ii("pmaxsw", "max_epi16"); ii("pminub", "min_epu8"); ii("pmaxub", "max_epu8");
        ii("pminsb", "min_epi8"); ii("pmaxsb", "max_epi8"); ii("pminsd", "min_epi32"); ii("pmaxsd", "max_epi32");
        ii("pminud", "min_epu32"); ii("pmaxud", "max_epu32"); ii("pminuw", "min_epu16"); ii("pmaxuw", "max_epu16");
        ii("pavgb", "avg_epu8"); ii("pavgw", "avg_epu16"); ii("psadbw", "sad_epu8"); ii("pshufb", "shuffle_epi8");
        ii("packsswb", "packs_epi16"); ii("packssdw", "packs_epi32"); ii("packuswb", "packus_epi16"); ii("packusdw", "packus_epi32");
        ii("pshufd", "shuffle_epi32", "in"); ii("pshuflw", "shufflelo_epi16", "in"); ii("pshufhw", "shufflehi_epi16", "in");
        ii("palignr", "alignr_epi8", "iin"); ii("pblendw", "blend_epi16", "iin");
        ii("pextrb", "extract_epi8", "in", 'n'); ii("pextrw", "extract_epi16", "in", 'n');
        ii("pextrd", "extract_epi32", "in", 'n'); ii("pextrq", "extract_epi64", "in", 'n');
        ii("pinsrb", "insert_epi8", "inn"); ii("pinsrw", "insert_epi16", "inn"); ii("pinsrd", "insert_epi32", "inn"); ii("pinsrq", "insert_epi64", "inn");
        const char* zx[][2] = { { "bw", "8_epi16" }, { "bd", "8_epi32" }, { "bq", "8_epi64" }, { "wd", "16_epi32" }, { "wq", "16_epi64" }, { "dq", "32_epi64" } };
        for (auto& z : zx) {
            ii((std::string("pmovzx") + z[0]).c_str(), (std::string("cvtepu") + z[1]).c_str(), "i");
            ii((std::string("pmovsx") + z[0]).c_str(), (std::string("cvtepi") + z[1]).c_str(), "i");
        }
        return m;
    }();
    return t;
}

const SseOp* SseLookup(const EP& e) {
    if (e->op != Op::Intrin || e->name.rfind("_mm_", 0) != 0) return nullptr;
    std::string mn = e->name.substr(4);
    const auto& t = SseTable();
    // shifts by an xmm count use the non-immediate form
    if (!e->a.empty() && e->a.back()->op != Op::Const) { auto v = t.find(mn + "#v"); if (v != t.end()) return &v->second; }
    auto it = t.find(mn);
    if (it == t.end() || it->second.args.size() != e->a.size()) return nullptr;
    return &it->second;
}

const char* VecType(char d) { return d == 'd' ? "__m128d" : d == 'i' ? "__m128i" : "__m128"; }
const char* DomTag(char d) { return d == 'd' ? "pd" : d == 'i' ? "si128" : "ps"; }

// an integer scalar placed in the low lane: movd/movq xmm, r (Bitcast of an integer) or an integer value
EP ScalarInt(const CPrinter& P, const EP& e) {
    EP x = e;
    if (x->op == Op::ZExt && x->size == 16) x = x->a[0];
    if (x->op == Op::Bitcast && !IsFloatish(P, x->a[0])) return x->a[0];
    if (x->op == Op::Low && x->a[0]->op == Op::Bitcast && !IsFloatish(P, x->a[0]->a[0])) return x->a[0]->a[0];
    if (!IsFloatish(P, x) && x->size <= 8 && x->op != Op::Load) return x;
    return nullptr;
}
} // namespace

bool CPrinter::isWideVar(const EP& e) const {
    if (e->op != Op::Var) return false;
    auto w = web((int)e->k); return w && w->isFloat && w->width == 16;
}

const char* CPrinter::sseArgDomains(const EP& e) {
    const SseOp* op = SseLookup(e);
    return op ? op->args.c_str() : nullptr;
}

char CPrinter::vecDom(const EP& e) const {
    if (auto op = SseLookup(e)) return op->res == 'n' ? 0 : op->res;
    if (e->op == Op::Intrin && (e->name.rfind("_mm_", 0) == 0 || e->name.rfind("!__rm_maskload", 0) == 0) && e->size == 16) return 'p';
    if (isWideVar(e)) return web((int)e->k)->vdom;
    if ((e->op == Op::Load || e->op == Op::Const) && e->size == 16) return 'x';
    return 0;
}

std::string CPrinter::undefVar(const std::string& type) {
    auto it = undefVars.find(type);
    if (it != undefVars.end()) return it->second;
    std::string n = "v" + std::to_string(webs.size() + stackVars.size() + undefVars.size() + 1);
    undefVars[type] = n;
    return n;
}

std::string CPrinter::vecExpr(const EP& e, char want) {
    auto cast = [&](const std::string& v, char from) {
        if (from == want || from == 'x' || !from) return v;
        return std::string("_mm_cast") + DomTag(from) + "_" + DomTag(want) + "(" + v + ")";
    };
    if (auto op = SseLookup(e)) { if (op->res != 'n') { int p = P_PRIM; return cast(sseCall(e, p), op->res); } }
    if (isWideVar(e)) return cast(web((int)e->k)->name, web((int)e->k)->vdom);
    if (e->op == Op::Load && e->size == 16) {
        const EP& a = e->a[0];
        if (e->name == "u") {   // movups / movdqu: an unaligned load (`*(__m128 *)p` would assume 16-byte alignment)
            std::string p = a->op == Op::Global && !dec.image().isExec((uint32_t)a->k) ? "&" + dataName((uint32_t)a->k, 16) : addrExpr(a, P_UNARY);
            if (want == 'd') return "_mm_loadu_pd((const double *)" + p + ")";
            if (want == 'i') return "_mm_loadu_si128((const __m128i *)" + p + ")";
            return "_mm_loadu_ps((const float *)" + p + ")";
        }
        std::string t = std::string("*(") + VecType(want) + " *)";
        if (a->op == Op::Global && !dec.image().isExec((uint32_t)a->k)) {
            // A 16-byte load from a fixed global whose RVA is not 16-aligned: `*(__m128 *)` makes clang emit
            // movaps, which #GPs on the misaligned address (the rebuilt image preserves each section's layout,
            // so a non-16-aligned original RVA stays non-16-aligned). This shows up after image-base-relative
            // re-symbolization folds a register-computed address to a fixed non-aligned global. Use movups.
            std::string p = "&" + dataName((uint32_t)a->k, 16);
            if ((uint32_t)a->k & 15) {
                if (want == 'd') return "_mm_loadu_pd((const double *)" + p + ")";
                if (want == 'i') return "_mm_loadu_si128((const __m128i *)" + p + ")";
                return "_mm_loadu_ps((const float *)" + p + ")";
            }
            return t + p;
        }
        return t + addrExpr(a, P_UNARY);   // a computed pointer: emit --link rewrites `__m128 *` to `__m128_u *` (EmitModel.cpp LinkFixAlignText)
    }
    if (e->op == Op::Const && e->size == 16 && e->k == 0) return std::string("_mm_setzero_") + DomTag(want) + "()";
    if (e->op == Op::Const && e->size == 16) {   // a constant's BITS in the low lane (`0x3F000000` is 0.5f, not 1056964608.0f)
        std::string f = FloatBitsLiteral(e->k, want == 'd' ? 8 : 4);
        if (!f.empty() && want == 'd') return "_mm_set_sd(" + f + ")";
        if (!f.empty() && want == 'p') return "_mm_set_ss(" + f + ")";
        return cast(std::string("_mm_cvtsi64_si128(") + constant(e->k, 8) + ")", 'i');
    }
    if (e->op == Op::Undef) return std::string("_mm_setzero_") + DomTag(want == 'd' || want == 'i' ? want : 'p') + "()";
    if (e->size == 16 && e->op == Op::Intrin) return cast(expr(e, P_ASSIGN + 1), 'p');   // an unmapped _mm_ intrinsic
    if (e->size == 16 && e->op == Op::Call) return cast(expr(e, P_ASSIGN + 1), 'p');     // a callee returning the whole xmm0 (__m128: Calls.cpp LaneBuiltReturn)
    // a scalar placed in the low lane (movss/movsd/movd/movq zero the rest)
    EP x = e->op == Op::ZExt && e->size == 16 ? e->a[0] : e;
    if (x->op == Op::Low && x->size == 8 && (isWideVar(x->a[0]) || x->a[0]->size == 16))   // movq xmm, xmm
        return cast("_mm_move_epi64(" + vecExpr(x->a[0], 'i') + ")", 'i');
    if (EP i = ScalarInt(*this, x))
        return cast(std::string(i->size == 8 ? "_mm_cvtsi64_si128(" : "_mm_cvtsi32_si128(") + intExpr(i, P_ASSIGN + 1) + ")", 'i');
    if (x->size < 4 && e != x)   // a byte or word with zeros above it (vpbroadcastb/w from memory): its bits, not its value as a float
        return cast(std::string("_mm_cvtsi32_si128((") + (x->size == 1 ? "unsigned __int8)(" : "unsigned __int16)(") + expr(x, P_ASSIGN + 1) + "))", 'i');
    uint8_t sw = x->size;   // a 16-byte register whose variable is a scalar double (`v4`, width 8): its low lane is a double
    if (x->op == Op::Var && web((int)x->k) && web((int)x->k)->isFloat && !isWideVar(x)) sw = web((int)x->k)->width;
    if (sw == 8) return cast("_mm_set_sd(" + expr(x, P_ASSIGN + 1, true) + ")", 'd');
    return cast("_mm_set_ss(" + expr(x, P_ASSIGN + 1, true) + ")", 'p');
}

std::string CPrinter::sseCall(const EP& e, int& prec) {
    const SseOp* op = SseLookup(e);
    if (!op) return "";
    if (op->c == "_mm_shuffle_ps" && IsConst(e->a[2]) && (e->a[2]->k & 0xFF) == 0 && ExprEq(e->a[0], e->a[1]) &&
        e->a[0]->op == Op::Const && e->a[0]->size == 16) {   // shufps(c, c, 0) of a constant: its low float broadcast
        std::string f = FloatBitsLiteral(e->a[0]->k, 4);
        if (!f.empty()) { prec = P_POST; return "_mm_set1_ps(" + f + ")"; }
    }
    // shufps(s, s, 0) of a scalar s: a broadcast
    if (op->c == "_mm_shuffle_ps" && IsConst(e->a[2]) && (e->a[2]->k & 0xFF) == 0 && ExprEq(e->a[0], e->a[1]) && !vecDom(e->a[0])) {
        const EP& x = e->a[0]->op == Op::ZExt && e->a[0]->size == 16 ? e->a[0]->a[0] : e->a[0];
        if ((x->size == 4 || x->op == Op::Var) && IsFloatish(*this, x) && !isWideVar(x) && !(x->op == Op::Var && web((int)x->k)->width != 4)) { prec = P_POST; return "_mm_set1_ps(" + expr(x, P_ASSIGN + 1, true) + ")"; }
    }
    std::string s = op->c + "(";
    bool shuf = op->c.find("shuffle") != std::string::npos && op->c != "_mm_shuffle_pd" && op->c != "_mm_shuffle_epi8";
    for (size_t i = 0; i < e->a.size(); ++i) {
        if (i) s += ", ";
        char d = op->args[i];
        const EP& x = e->a[i];
        uint64_t k;
        if (d != 'n') s += vecExpr(x, d);
        else if (IsConst(x, &k)) {
            k &= shuf ? 0xFF : MaskOf(x->size);   // an imm8 is a byte; a value (`mov eax, 4338h; pinsrw xmm4, eax, 3`) keeps its width
            char b[48];
            if (shuf) snprintf(b, sizeof b, "_MM_SHUFFLE(%d, %d, %d, %d)", (int)(k >> 6) & 3, (int)(k >> 4) & 3, (int)(k >> 2) & 3, (int)k & 3);
            else snprintf(b, sizeof b, k < 10 ? "%llu" : "0x%llX", (unsigned long long)k);
            s += b;
        } else s += intExpr(x, P_ASSIGN + 1);
    }
    prec = P_POST;
    return s + ")";
}

std::string CPrinter::laneExpr(const EP& x, uint8_t size, int& prec) {
    // MOVSS from memory cleared the upper lanes. Reading its low 64 bits
    // must preserve the float payload even when the C return type is double.
    const EP& scalar = x->op == Op::Low && x->size == size ? x->a[0] : x;
    if (size == 8 && scalar->op == Op::Var) {
        const auto* w = web((int)scalar->k);
        if (w && w->isFloat && w->width == 4) {
            prec = P_POST;
            return "_mm_cvtsd_f64(_mm_castps_pd(_mm_set_ss(" + w->name + ")))";
        }
    }
    if (scalar->op == Op::Call && scalar->ty == Ty::Float && scalar->size != size &&
        (scalar->size == 4 || scalar->size == 8) && (size == 4 || size == 8)) {
        prec = P_POST;
        const char* extract = size == 8 ? "_mm_cvtsd_f64(_mm_castps_pd(_mm_set_ss(" : "_mm_cvtss_f32(_mm_castpd_ps(_mm_set_sd(";
        return extract + expr(scalar, P_ASSIGN + 1, true) + ")))";
    }
    // the low lane of a callee that hands back the whole xmm0 (__m128, Calls.cpp LaneBuiltReturn)
    if (x->op == Op::Call && x->size == 16 && (size == 4 || size == 8)) {
        prec = P_POST; return std::string(size == 4 ? "_mm_cvtss_f32(" : "_mm_cvtsd_f64(") + vecExpr(x, size == 4 ? 'p' : 'd') + ")";
    }
    if (const SseOp* op = SseLookup(x)) {
        // (float)(int)i: movd xmm, r32; cvtdq2ps -- and the double form
        if ((op->c == "_mm_cvtepi32_ps" && size == 4) || (op->c == "_mm_cvtepi32_pd" && size == 8))
            if (EP i = ScalarInt(*this, x->a[0])) {
                prec = P_UNARY;
                bool sInt = i->size == 4 && i->op == Op::Var && web((int)i->k) && web((int)i->k)->type == "int";
                std::string v = sInt ? expr(i, P_UNARY) : CastOnce("(int)", expr(i, P_UNARY));
                return std::string(size == 4 ? "(float)" : "(double)") + v;
            }
        // -x: xorps with a sign mask loaded by movss/movsd
        if ((op->c == "_mm_xor_ps" && size == 4) || (op->c == "_mm_xor_pd" && size == 8)) {
            const EP& m = x->a[1]->op == Op::ZExt ? x->a[1]->a[0] : x->a[1];
            if (m->op == Op::FConst && m->f == 0 && std::signbit(m->f) && m->size == size) {
                int p = P_PRIM; std::string v = laneExpr(x->a[0], size, p);
                prec = P_UNARY; return "-" + (p < P_UNARY ? "(" + v + ")" : v);
            }
        }
    }
    if (x->op == Op::Const && x->k == 0) return castArgs && size == 4 ? "0.0f" : "0.0";
    // not a vector at all: a scalar float as is, an integer's bits as a float
    bool vec = isWideVar(x) || (x->size == 16 && (x->op == Op::Intrin || x->op == Op::Load || x->op == Op::Const));
    if (!vec && !(x->op == Op::ZExt && x->size == 16)) {
        if (EP i = ScalarInt(*this, x)) {
            prec = P_POST;
            return std::string(size == 4 ? "COERCE_FLOAT(" : "COERCE_DOUBLE(") + intExpr(i, P_ASSIGN + 1) + ")";
        }
        return exprP(x, prec, true);
    }
    if (x->op == Op::Load && x->size == 16) return MemRef(*this, x->a[0], size, true, prec);
    // a scalar that was only zero-extended into the register
    if (x->op == Op::ZExt && x->size == 16 && x->a[0]->size == size && IsFloatish(*this, x->a[0])) return exprP(x->a[0], prec, true);
    prec = P_POST;
    return std::string(size == 4 ? "_mm_cvtss_f32(" : "_mm_cvtsd_f64(") + vecExpr(x, size == 4 ? 'p' : 'd') + ")";
}

} // namespace dc
