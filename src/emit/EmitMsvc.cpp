// EmitMsvc.cpp — `emit --target msvc` (docs/EMIT.md, "MSVC target"): the MSVC prelude and the
// changes MSVC needs in the text dc prints. tools/msvc/prep.py used to make these on a copy of a
// clang tree; the emitted tree now compiles with plain `cl /c /TP` (or `/TC /std:c11`) as written.
#include "EmitLayout.h"
#include "EmitScan.h"
#include "../PeFile.h"
#include <algorithm>
#include <cstring>
#include <map>
#include <regex>
#include <set>
#include <unordered_set>

namespace emitall {

#pragma clang diagnostic ignored "-Wc23-extensions"
static const char kPreludeMsvc[] = {
#embed "rm_prelude_msvc.h"
    , 0 };
static const char kPreludeMsvcWrap[] = {
#embed "rm_prelude_msvc_wrap.h"
    , 0 };

// prelude.h for MSVC: rm_prelude_msvc.h with the generated intrinsic wrappers inlined (one file)
std::string PreludeTextMsvc() {
    std::string p = kPreludeMsvc;
    const char* inc = "#include \"rm_prelude_msvc_wrap.h\"";
    size_t at = p.find(inc);
    if (at != std::string::npos) p.replace(at, strlen(inc), kPreludeMsvcWrap);
    return p;
}

// Functions MSVC's headers (pulled in by <intrin.h>, <stdarg.h>, <malloc.h>) or the compiler itself
// (intrinsic forms, /GS helpers) already declare with a real prototype. An import or helper of that
// name keeps emit's unprototyped declaration under another name (`#define free __rm_crt_free`) and
// `/alternatename` links it back to the real symbol. Taken from the preprocessed prelude of MSVC 14.29
// (C and C++), plus the intrinsic forms of `/Oi` and what the C++ compiler declares implicitly
// (thread-safe statics, EH). A function the tree defines under one of these names gets `_<VA>` instead.
static const char kCrtNames[] =
    "_Init_thread_header _Init_thread_footer _Init_thread_abort _Init_thread_wait _Init_thread_notify _CxxThrowException "
    // the EH helpers C++ cl predeclares itself ("predefined C++ types (compiler internal)"): vcruntime140.dll defines them,
    // and its tree's own declarations failed with C2733 (second C linkage of overloaded function)
    "__CxxRegisterExceptionObject __CxxUnregisterExceptionObject __CxxDetectRethrow __CxxExceptionFilter __CxxQueryExceptionSize "
    "__CxxCallUnwindDtor __CxxCallUnwindDelDtor __CxxCallUnwindStdDelDtor __CxxCallUnwindVecDtor "
    "__CxxFrameHandler3 __CxxFrameHandler4 __std_terminate __RTDynamicCast __RTtypeid __RTCastToVoid _purecall "
    "_AddressOfReturnAddress _BitScanForward _BitScanForward64 _BitScanReverse _BitScanReverse64 _InterlockedAnd _InterlockedAnd16 "
    "_InterlockedAnd16_np _InterlockedAnd64 _InterlockedAnd64_HLEAcquire _InterlockedAnd64_HLERelease _InterlockedAnd64_np _InterlockedAnd8 "
    "_InterlockedAnd8_np _InterlockedAnd_HLEAcquire _InterlockedAnd_HLERelease _InterlockedAnd_np _InterlockedCompareExchange "
    "_InterlockedCompareExchange128 _InterlockedCompareExchange128_np _InterlockedCompareExchange16 _InterlockedCompareExchange16_np "
    "_InterlockedCompareExchange64 _InterlockedCompareExchange64_HLEAcquire _InterlockedCompareExchange64_HLERelease "
    "_InterlockedCompareExchange64_np _InterlockedCompareExchange8 _InterlockedCompareExchangePointer "
    "_InterlockedCompareExchangePointer_HLEAcquire _InterlockedCompareExchangePointer_HLERelease _InterlockedCompareExchangePointer_np "
    "_InterlockedCompareExchange_HLEAcquire _InterlockedCompareExchange_HLERelease _InterlockedCompareExchange_np _InterlockedDecrement "
    "_InterlockedDecrement16 _InterlockedDecrement64 _InterlockedExchange _InterlockedExchange16 _InterlockedExchange64 "
    "_InterlockedExchange64_HLEAcquire _InterlockedExchange64_HLERelease _InterlockedExchange8 _InterlockedExchangeAdd _InterlockedExchangeAdd16 "
    "_InterlockedExchangeAdd64 _InterlockedExchangeAdd64_HLEAcquire _InterlockedExchangeAdd64_HLERelease _InterlockedExchangeAdd8 "
    "_InterlockedExchangeAdd_HLEAcquire _InterlockedExchangeAdd_HLERelease _InterlockedExchangePointer _InterlockedExchangePointer_HLEAcquire "
    "_InterlockedExchangePointer_HLERelease _InterlockedExchange_HLEAcquire _InterlockedExchange_HLERelease _InterlockedIncrement "
    "_InterlockedIncrement16 _InterlockedIncrement64 _InterlockedOr _InterlockedOr16 _InterlockedOr16_np _InterlockedOr64 "
    "_InterlockedOr64_HLEAcquire _InterlockedOr64_HLERelease _InterlockedOr64_np _InterlockedOr8 _InterlockedOr8_np _InterlockedOr_HLEAcquire "
    "_InterlockedOr_HLERelease _InterlockedOr_np _InterlockedXor _InterlockedXor16 _InterlockedXor16_np _InterlockedXor64 "
    "_InterlockedXor64_HLEAcquire _InterlockedXor64_HLERelease _InterlockedXor64_np _InterlockedXor8 _InterlockedXor8_np "
    "_InterlockedXor_HLEAcquire _InterlockedXor_HLERelease _InterlockedXor_np _MallocaComputeSize _MarkAllocaS _ReadBarrier _ReadWriteBarrier "
    "_ReturnAddress _Store64_HLERelease _StorePointer_HLERelease _Store_HLERelease _WriteBarrier __C_specific_handler __GSHandlerCheck "
    "__addgsbyte __addgsdword __addgsqword __addgsword __ceil __ceilf __chkstk __clts __code_seg __copysign __copysignf __cpuid __cpuidex "
    "__debugbreak __emul __emulu __fastfail __faststorefence __floor __floorf __getcallerseflags __halt __inbyte __inbytestring __incgsbyte "
    "__incgsdword __incgsqword __incgsword __indword __indwordstring __int2c __invlpg __inword __inwordstring __iso_volatile_load16 "
    "__iso_volatile_load32 __iso_volatile_load64 __iso_volatile_load8 __iso_volatile_store16 __iso_volatile_store32 __iso_volatile_store64 "
    "__iso_volatile_store8 __isunordered __lidt __ll_lshift __ll_rshift __llwpcb __lwpins32 __lwpins64 __lwpval32 __lwpval64 __lzcnt __lzcnt16 "
    "__lzcnt64 __movsb __movsd __movsq __movsw __mulh __nop __nvreg_restore_fence __nvreg_save_fence __outbyte __outbytestring __outdword "
    "__outdwordstring __outword __outwordstring __popcnt __popcnt16 __popcnt64 __psmash __pvalidate __rdtsc __rdtscp __readcr0 __readcr2 "
    "__readcr3 __readcr4 __readcr8 __readdr __readeflags __readgsbyte __readgsdword __readgsqword __readgsword __readmsr __readpmc "
    "__report_gsfailure __report_rangecheckfailure __report_securityfailure __round __roundf __security_check_cookie __security_init_cookie "
    "__segmentlimit __shiftleft128 __shiftright128 __sidt __signbitvalue __signbitvaluef __slwpcb __stosb __stosd __stosq __stosw __svm_clgi "
    "__svm_invlpga __svm_invlpgb __svm_skinit __svm_stgi __svm_tlbsync __svm_vmload __svm_vmrun __svm_vmsave __trunc __truncf __ud2 __ull_rshift "
    "__umulh __va_start __vmx_off __vmx_on __vmx_vmclear __vmx_vmlaunch __vmx_vmptrld __vmx_vmptrst __vmx_vmread __vmx_vmresume __vmx_vmwrite "
    "__wbinvd __writecr0 __writecr2 __writecr3 __writecr4 __writecr8 __writedr __writeeflags __writegsbyte __writegsdword __writegsqword "
    "__writegsword __writemsr _abs64 _addcarry_u16 _addcarry_u32 _addcarry_u64 _addcarry_u8 _addcarryx_u32 _addcarryx_u64 _aligned_free "
    "_aligned_malloc _aligned_msize _aligned_offset_malloc _aligned_offset_realloc _aligned_offset_recalloc _aligned_realloc _aligned_recalloc "
    "_alloca _andn_u32 _andn_u64 _bextr2_u32 _bextr2_u64 _bextr_u32 _bextr_u64 _bextri_u32 _bextri_u64 _bittest _bittest64 _bittestandcomplement "
    "_bittestandcomplement64 _bittestandreset _bittestandreset64 _bittestandset _bittestandset64 _blcfill_u32 _blcfill_u64 _blci_u32 _blci_u64 "
    "_blcic_u32 _blcic_u64 _blcmsk_u32 _blcmsk_u64 _blcs_u32 _blcs_u64 _blsfill_u32 _blsfill_u64 _blsi_u32 _blsi_u64 _blsic_u32 _blsic_u64 "
    "_blsmsk_u32 _blsmsk_u64 _blsr_u32 _blsr_u64 _byteswap_uint64 _byteswap_ulong _byteswap_ushort _bzhi_u32 _bzhi_u64 _callnewh _calloc_base "
    "_chkstk _clac _clrssbsy _clui _cvt_dtoi_sat _cvt_dtoi_sent _cvt_dtoll_sat _cvt_dtoll_sent _cvt_dtoui_sat _cvt_dtoui_sent _cvt_dtoull_sat "
    "_cvt_dtoull_sent _cvt_ftoi_sat _cvt_ftoi_sent _cvt_ftoll_sat _cvt_ftoll_sent _cvt_ftoui_sat _cvt_ftoui_sent _cvt_ftoull_sat "
    "_cvt_ftoull_sent _directstoreu_u32 _directstoreu_u64 _disable _div128 _div64 _enable _encls_u32 _enclu_u32 _enclv_u32 _enqcmd _enqcmds "
    "_expand _free_base _freea _fxrstor _fxrstor64 _fxsave _fxsave64 _get_heap_handle _heapchk _heapmin _heapwalk _hreset _incsspd _incsspq "
    "_interlockedadd _interlockedadd64 _interlockedand64 _interlockedbittestandreset _interlockedbittestandreset64 "
    "_interlockedbittestandreset64_HLEAcquire _interlockedbittestandreset64_HLERelease _interlockedbittestandreset_HLEAcquire "
    "_interlockedbittestandreset_HLERelease _interlockedbittestandset _interlockedbittestandset64 _interlockedbittestandset64_HLEAcquire "
    "_interlockedbittestandset64_HLERelease _interlockedbittestandset_HLEAcquire _interlockedbittestandset_HLERelease _interlockeddecrement64 "
    "_interlockedexchange64 _interlockedexchangeadd64 _interlockedincrement64 _interlockedor64 _interlockedxor64 _invalid_parameter_noinfo "
    "_invalid_parameter_noinfo_noreturn _invoke_watson _invpcid _lgdt _load_be_u16 _load_be_u32 _load_be_u64 _local_unwind _lrotl _lrotr "
    "_lzcnt_u32 _lzcnt_u64 _malloc_base _movdir64b _msize _msize_base _mul128 _mulx_u32 _mulx_u64 _onexit _pconfig_u32 _pdep_u32 _pdep_u64 "
    "_pext_u32 _pext_u64 _ptwrite32 _ptwrite64 _purecall _readfsbase_u32 _readfsbase_u64 _readgsbase_u32 _readgsbase_u64 _realloc_base _recalloc "
    "_recalloc_base _resetstkoflw _rorx_u32 _rorx_u64 _rotl _rotl16 _rotl64 _rotl8 _rotr _rotr16 _rotr64 _rotr8 _rsm _rstorssp _sarx_i32 "
    "_sarx_i64 _saveprevssp _senduipi _serialize _setjmp _setjmp3 _setjmpex _setssbsy _sgdt _shlx_u32 _shlx_u64 _shrx_u32 _shrx_u64 _stac "
    "_store_be_u16 _store_be_u32 _store_be_u64 _strset _stui _subborrow_u16 _subborrow_u32 _subborrow_u64 _subborrow_u8 _switchssp _t1mskc_u32 "
    "_t1mskc_u64 _testui _tpause _tzcnt_u16 _tzcnt_u32 _tzcnt_u64 _tzmsk_u32 _tzmsk_u64 _udiv128 _udiv64 _umonitor _umul128 _umwait _wbnoinvd _xabort "
    "_xbegin _xend _xgetbv _xresldtrk _xsetbv _xsusldtrk _xtest abs atexit calloc fabs fabsf free labs llabs longjmp malloc memchr memcmp memcpy "
    "memmove memset realloc setjmp sqrt sqrtf strcat strchr strcmp strcpy strlen strncmp strncpy strrchr strstr wcscat wcscmp wcscpy wcslen ";

const std::unordered_set<std::string>& MsvcCrtNames() {
    static const std::unordered_set<std::string> s = [] {
        std::unordered_set<std::string> r;
        const char* p = kCrtNames;
        while (*p) {
            while (*p == ' ') ++p;
            const char* b = p;
            while (*p && *p != ' ') ++p;
            if (p > b) r.insert(std::string(b, p));
        }
        return r;
    }();
    return s;
}
bool MsvcCrtName(const std::string& n) { return MsvcCrtNames().count(n) != 0; }

// Why no compiler can rebuild dc's text faithfully ("" = it can). `__asm { vmovups ymmword ptr [r10 + rcx*4], ymm1 }` /
// `__asm { fxsave [rsp + 0x80] }` name the ORIGINAL registers and frame offsets: clang assembles them, but in the rebuilt
// function nothing binds r10/rcx/ymm1 and rsp+0x80 is some other slot (Reach 0x1805A44A0 fxsave'd 512 bytes over its own
// frame and ldmxcsr'd a garbage MXCSR). Such a function is not C: --bytes keeps its machine code, otherwise it is a trap.
// dc's placeholder for a condition it could not resolve from the flags (`__cc3(__flags(0, 0))`) has no definition either
// (Halo Wars 0x180100000 group linked with undefined __cc3/__cc4/__cc5); __cc2 (the carry, defined by the prelude) stays.
std::string UncompilableAnyTarget(const std::string& raw) {
    std::string why;
    Lex(raw, [&](const Tok& t) {
        if (!why.empty()) return;
        if (raw.compare(t.pos, t.len, "__asm") == 0 && t.len == 5) why = "__asm: dc's inline assembly names the original registers and frame offsets, which the compiled function does not bind";
        else if (t.len == 5 && raw.compare(t.pos, 4, "__cc") == 0 && raw[t.pos + 4] >= '3' && raw[t.pos + 4] <= '9') why = "unresolved flags condition (" + raw.substr(t.pos, t.len) + "): the decompiler could not express this branch";
    });
    return why;
}

// Why a function cannot be compiled by MSVC x64 as dc printed it ("" = it can).
// `__int128 v8; v8 = *(_UOWORD *)(p); ... *(_UOWORD *)(q) = v8;`: a 16-byte value dc typed as an integer that is only ever
// copied (loaded whole, stored whole). x64 MSVC has no __int128, so such a variable becomes an __m128 moved with
// _mm_loadu_ps / _mm_storeu_ps (movups, how MSVC copies 16 bytes); any other use leaves the text as it was (MsvcLeftOut).
std::string MsvcInt128Copies(const std::string& s) {
    if (s.find("__int128") == std::string::npos) return s;
    static const std::regex decl(R"(\n(\s*)__int128 (v\d+);)");
    std::set<std::string> vars;
    for (std::sregex_iterator it(s.begin(), s.end(), decl), e; it != e; ++it) vars.insert((*it)[2]);
    if (vars.empty()) return s;
    std::string o = s;
    for (auto& v : vars) {
        // (the address: anything up to the statement's end -- `(p + 0x70)`, `p`, `&v3[48]`; _OWORD or _UOWORD alike)
        std::regex ld("\\b" + v + R"( = \*\(_U?OWORD \*\)([^;=]+);)");
        std::regex st(R"(\*\(_U?OWORD \*\)([^;=]+?) = )" + v + ";");
        std::string t = std::regex_replace(o, ld, v + " = _mm_loadu_ps((const float *)($1));");
        t = std::regex_replace(t, st, "_mm_storeu_ps((float *)($1), " + v + ");");
        // every remaining mention of v must be one of the rewritten forms (or its declaration)
        std::regex any("\\b" + v + "\\b");
        size_t uses = 0, ok = 0;
        for (std::sregex_iterator it(t.begin(), t.end(), any), e; it != e; ++it) ++uses;
        std::regex good("(__int128 " + v + ";|" + v + R"( = _mm_loadu_ps\(|, )" + v + R"(\);))");
        for (std::sregex_iterator it(t.begin(), t.end(), good), e; it != e; ++it) ++ok;
        if (uses != ok) continue;   // used otherwise: stays (and the function stays left out)
        o = std::regex_replace(t, std::regex("__int128 " + v + ";"), "__m128 " + v + ";");
    }
    return o;
}

std::string MsvcLeftOut(const std::string& raw0) {
    const std::string raw = MsvcInt128Copies(raw0);
    std::string why = UncompilableAnyTarget(raw);
    if (!why.empty()) return why;
    Lex(raw, [&](const Tok& t) {
        if (!why.empty()) return;
        if (raw.compare(t.pos, t.len, "__int128") == 0 && t.len == 8) why = "__int128: x64 MSVC has no 128-bit integer type (a 16-byte value dc typed as an integer)";
    });
    return why;
}

// An integer literal whose type depends on the compiler: past 32 bits (hex/octal) or past INT_MAX
// (decimal, which MSVC's C mode types `unsigned long` and clang `long long`) gets the suffix that
// spells the type clang gave it: LL up to INT64_MAX, ULL above. Literals with a suffix stay.
static std::string SuffixLiterals(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 64);
    size_t i = 0, n = s.size();
    while (i < n) {
        char c = s[i];
        if (c == '/' && i + 1 < n && (s[i + 1] == '/' || s[i + 1] == '*')) {
            size_t e = s[i + 1] == '/' ? s.find('\n', i) : s.find("*/", i + 2);
            e = e == std::string::npos ? n : (s[i + 1] == '/' ? e : e + 2);
            o.append(s, i, e - i); i = e; continue;
        }
        if (c == '"' || c == '\'') {
            size_t j = i + 1;
            while (j < n && s[j] != c) { if (s[j] == '\\') ++j; ++j; }
            if (j < n) ++j;
            o.append(s, i, j - i); i = j; continue;
        }
        if (isalpha((unsigned char)c) || c == '_') {
            size_t j = i + 1;
            while (j < n && (isalnum((unsigned char)s[j]) || s[j] == '_')) ++j;
            o.append(s, i, j - i); i = j; continue;
        }
        if (!isdigit((unsigned char)c) || (i > 0 && s[i - 1] == '.')) { o += c; ++i; continue; }
        size_t j = i;
        while (j < n && (isalnum((unsigned char)s[j]) || s[j] == '_' || s[j] == '.')) ++j;
        std::string tok = s.substr(i, j - i);
        o += tok; i = j;
        bool hex = tok.size() > 2 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X');
        size_t k = hex ? 2 : 0;
        while (k < tok.size() && (hex ? isxdigit((unsigned char)tok[k]) : isdigit((unsigned char)tok[k]))) ++k;
        if (k != tok.size() || k == (hex ? 2u : 0u)) continue;   // a suffix, a float, an exponent
        bool oct = !hex && tok.size() > 1 && tok[0] == '0';
        unsigned __int128 v = 0;
        bool big = false;
        for (size_t q = hex ? 2 : 0; q < tok.size(); ++q) {
            int d = isdigit((unsigned char)tok[q]) ? tok[q] - '0' : (tolower((unsigned char)tok[q]) - 'a' + 10);
            v = v * (hex ? 16 : oct ? 8 : 10) + (unsigned)d;
            if (v >> 64) { big = true; break; }
        }
        if (big) continue;   // no 64-bit type holds it: left for the compiler to report
        unsigned __int128 lim = hex || oct ? 0xFFFFFFFFull : 0x7FFFFFFFull;
        if (v > lim) o += v > 0x7FFFFFFFFFFFFFFFull ? "ULL" : "LL";
    }
    return o;
}

// Index just past the ')' that closes the '(' at `open` (npos when unbalanced); skips literals.
static size_t CloseParen(const std::string& s, size_t open, int* commas) {
    int depth = 0;
    if (commas) *commas = 0;
    for (size_t i = open; i < s.size(); ++i) {
        char c = s[i];
        if (c == '"' || c == '\'') { for (++i; i < s.size() && s[i] != c; ++i) if (s[i] == '\\') ++i; continue; }
        if (c == '(' || c == '[' || c == '{') ++depth;
        else if (c == ')' || c == ']' || c == '}') { if (--depth == 0) return i + 1; }
        else if (c == ',' && depth == 1 && commas) ++*commas;
    }
    return std::string::npos;
}

// dc's variadic pseudo-ops (`_mm_shufps(a, b, i)` and the AVX form `_mm_shufps(old, a, b, i)`)
// dispatch by argument count, which needs /Zc:preprocessor in a macro; name the form instead.
static std::string RenamePseudoOps(const std::string& s) {
    if (s.find("_mm_shufps") == std::string::npos && s.find("_mm_blendps") == std::string::npos &&
        s.find("_mm_dpps") == std::string::npos) return s;
    return Rewrite(s, [&](const Tok& t, const std::string& w, std::string& out) -> bool {
        if (t.member || t.next != '(' || (w != "_mm_shufps" && w != "_mm_blendps" && w != "_mm_dpps")) return false;
        size_t open = s.find('(', t.pos + t.len);
        int commas = 0;
        if (open == std::string::npos || CloseParen(s, open, &commas) == std::string::npos) return false;
        out += "__rm_" + w.substr(4) + std::to_string(commas + 1);
        return true;
    });
}

// Left-hand side or right-hand side that is already a 16-byte struct value
static bool IsOwordExpr(const std::string& e, const std::unordered_set<std::string>& ow) {
    for (const char* p : { "*(_OWORD *)", "*(_UOWORD *)", "(*(_OWORD *)", "(*(_UOWORD *)", "((_OWORD *)", "((_UOWORD *)" })
        if (e.compare(0, strlen(p), p) == 0) return true;
    size_t j = 0;
    while (j < e.size() && (isalnum((unsigned char)e[j]) || e[j] == '_')) ++j;
    return j > 0 && ow.count(e.substr(0, j)) && (j == e.size() || e[j] == '[');
}

// Statement fixes, one line at a time:
//  - `LABEL_n:` closing a block becomes `LABEL_n:;` (C before C23 and C++ want a statement after a label)
//  - a store to a 16-byte lvalue: `= 0` -> `= __RM_O0`, any other non-_OWORD value -> `= __RM_OW(...)`
//    (_OWORD is a struct under MSVC; clang's unsigned __int128 converted the value numerically)
static std::string FixLines(const std::string& s, const std::unordered_set<std::string>& ow0) {
    std::unordered_set<std::string> ow(ow0);
    static const std::regex decl("^\\s+_U?OWORD (\\w+);");
    static const std::regex label("^(\\s*LABEL_\\d+):$");
    std::string o;
    o.reserve(s.size() + 64);
    size_t a = 0;
    while (a < s.size()) {
        size_t e = s.find('\n', a);
        std::string l = s.substr(a, e == std::string::npos ? std::string::npos : e - a);
        a = e == std::string::npos ? s.size() : e + 1;
        std::smatch m;
        if (l.find("OWORD ") != std::string::npos && std::regex_search(l, m, decl)) ow.insert(m[1].str());
        if (l.find("LABEL_") != std::string::npos && l.back() == ':') l = std::regex_replace(l, label, "$1:;");
        else if (l.size() > 2 && l.back() == ';') {
            size_t ind = l.find_first_not_of(' ');
            size_t eq = std::string::npos;
            int depth = 0;
            for (size_t i = ind; i + 2 < l.size(); ++i) {
                char c = l[i];
                if (c == '(' || c == '[') ++depth; else if (c == ')' || c == ']') --depth;
                else if (depth == 0 && c == ' ' && l[i + 1] == '=' && l[i + 2] == ' ') { eq = i; break; }
                else if (c == '"' || c == '\'') break;
            }
            if (eq != std::string::npos && IsOwordExpr(l.substr(ind, eq - ind), ow)) {
                std::string rhs = l.substr(eq + 3, l.size() - eq - 4);
                if (rhs == "0") l = l.substr(0, eq + 3) + "__RM_O0;";
                else if (!IsOwordExpr(rhs, ow) && rhs.find(" = ") == std::string::npos) l = l.substr(0, eq + 3) + "__RM_OW(" + rhs + ");";
            }
        }
        o += l;
        if (e != std::string::npos) o += '\n';
    }
    return o;
}

// `void *` -> `_UNKNOWN *`: dc (and the types DB) do byte arithmetic on untyped pointers, a GNU
// extension (C2036 "unknown size" under MSVC); `_UNKNOWN` is a byte, so the arithmetic is the same.
std::string MsvcVoidPtr(const std::string& s) {
    if (s.find("void") == std::string::npos) return s;
    return Rewrite(s, [&](const Tok& t, const std::string& w, std::string& out) -> bool {
        if (w != "void" || t.next != '*') return false;
        out += "_UNKNOWN";
        return true;
    });
}

// `RET __fastcall NAME(T1 a1, T2 a2, ...)` (a prototype or a definition's first line) -> name, types
bool ParseMsvcProto(const std::string& lineIn, std::string& name, MsvcProto& p) {
    // leading attributes (`__declspec(noreturn) void __fastcall f(...)`): the first `(` would be the attribute's
    std::string line = lineIn;
    while (line.rfind("__declspec(", 0) == 0) {
        size_t c = line.find(')');
        if (c == std::string::npos) return false;
        line.erase(0, c + 1);
        while (!line.empty() && line[0] == ' ') line.erase(0, 1);
    }
    size_t open = line.find('(');
    if (open == std::string::npos) return false;
    size_t e = open;
    while (e > 0 && line[e - 1] == ' ') --e;
    size_t b = e;
    while (b > 0 && (isalnum((unsigned char)line[b - 1]) || line[b - 1] == '_')) --b;
    if (b == e) return false;
    name = line.substr(b, e - b);
    p.ret = line.substr(0, b);
    for (const char* cc : { "__fastcall ", "__cdecl ", "__stdcall ", "__vectorcall " })
        if (size_t q = p.ret.find(cc); q != std::string::npos) p.ret.erase(q, strlen(cc));
    while (!p.ret.empty() && p.ret.back() == ' ') p.ret.pop_back();
    size_t close = CloseParen(line, open, nullptr);
    if (close == std::string::npos) return false;
    std::string ps = line.substr(open + 1, close - open - 2);
    p.params.clear();
    int depth = 0;
    size_t a = 0;
    for (size_t i = 0; i <= ps.size(); ++i) {
        char c = i < ps.size() ? ps[i] : ',';
        if (c == '(') ++depth; else if (c == ')') --depth;
        if (c != ',' || depth) continue;
        std::string q = ps.substr(a, i - a);
        a = i + 1;
        q.erase(0, q.find_first_not_of(' '));
        if (q == "..." || q == "__RM_ANY") p.anyArgs = true;
        if (q == "..." || q == "void" || q == "__RM_ANY" || q.empty()) { p.params.push_back(""); continue; }
        if (q.find('(') != std::string::npos) { p.params.push_back(""); continue; }   // a function pointer: left alone
        size_t k = q.size();
        while (k > 0 && (isalnum((unsigned char)q[k - 1]) || q[k - 1] == '_')) --k;
        std::string t = q.substr(0, k);
        while (!t.empty() && t.back() == ' ') t.pop_back();
        p.params.push_back(t.find('*') != std::string::npos || t == "float" || t == "double" ? t : "");
    }
    return true;
}

static bool StartsWithCast(const std::string& e, const std::string& t) { return e.compare(0, t.size() + 2, "(" + t + ")") == 0; }

// A call site can carry raw XMM bits under a provisional type. Use the fixed
// parameter's lane width when the final declaration is available. An explicit
// numeric conversion in the argument is already part of the lifted program.
static std::string FloatCallArg(const std::string& arg, const std::string& type) {
    const bool single = type == "float";
    const std::string bits = single ? "COERCE_UNSIGNED_INT(" : "COERCE_UNSIGNED_INT64(";
    if (arg.compare(0, bits.size(), bits) == 0 && CloseParen(arg, bits.size() - 1, nullptr) == arg.size())
        return (single ? "COERCE_FLOAT(" : "COERCE_DOUBLE(") + arg + ")";
    static const std::string lane = "_mm_cvtsd_f64(_mm_castps_pd(";
    if (single && arg.compare(0, lane.size(), lane) == 0 &&
        CloseParen(arg, lane.size() - 1, nullptr) == arg.size() - 1 && arg.back() == ')')
        return "_mm_cvtss_f32(" + arg.substr(lane.size(), arg.size() - lane.size() - 2) + ")";
    return arg;
}

// Adjust direct-call arguments to their declared pointer or floating-point types.
// Calls are rewritten from the last to the first, so an inner call is done before the call around it.
static std::string CastCallArgs(std::string s, const std::map<std::string, MsvcProto>& protos) {
    std::vector<std::pair<size_t, const MsvcProto*>> calls;
    size_t head = s.find('\n');   // the function's own signature line is no call
    Lex(s, [&](const Tok& t) {
        if (t.member || t.next != '(' || t.pos < head) return;
        auto it = protos.find(s.substr(t.pos, t.len));
        if (it == protos.end()) return;
        for (auto& q : it->second.params) if (!q.empty()) { calls.push_back({ t.pos + t.len, &it->second }); return; }
    });
    for (size_t c = calls.size(); c-- > 0;) {
        size_t open = s.find('(', calls[c].first);
        size_t close = open == std::string::npos ? open : CloseParen(s, open, nullptr);
        if (close == std::string::npos) continue;
        const std::vector<std::string>& ps = calls[c].second->params;
        std::vector<std::pair<size_t, size_t>> args;   // [begin, end) of each argument
        int depth = 0;
        size_t b = open + 1;
        for (size_t i = open + 1; i < close; ++i) {
            char ch = s[i];
            if (ch == '"' || ch == '\'') { for (++i; i < close && s[i] != ch; ++i) if (s[i] == '\\') ++i; continue; }
            if (ch == '(' || ch == '[' || ch == '{') ++depth;
            else if (ch == ')' || ch == ']' || ch == '}') { if (depth-- == 0) { args.push_back({ b, i }); break; } }
            else if (ch == ',' && depth == 0) { args.push_back({ b, i }); b = i + 1; }
        }
        for (size_t k = std::min(args.size(), ps.size()); k-- > 0;) {
            if (ps[k].empty()) continue;
            size_t x = args[k].first, y = args[k].second;
            while (x < y && s[x] == ' ') ++x;
            std::string arg = s.substr(x, y - x);
            if (ps[k] == "float" || ps[k] == "double") {
                const std::string adjusted = FloatCallArg(arg, ps[k]);
                if (arg != adjusted) s.replace(x, y - x, adjusted);
                continue;
            }
            if (arg.empty() || arg == "0" || StartsWithCast(arg, ps[k])) continue;
            s.replace(x, y - x, "(" + ps[k] + ")(" + arg + ")");
        }
    }
    return s;
}

// A direct call with more arguments than the callee's prototype has parameters (dc's call site saw argument registers set
// that the callee's own signature does not read: sapien.exe sub_140106444(a1) called with 3): C and C++ reject it. The call
// goes through the callee cast to `RET (*)(__RM_ANY)` (C++ `...`, C `()`), which passes every argument in the same registers (no float among them).
static std::string CastArityCalls(std::string s, const std::map<std::string, MsvcProto>& protos) {
    std::vector<std::pair<size_t, const MsvcProto*>> calls;   // identifier start, prototype
    std::vector<size_t> lens;
    size_t head = s.find('\n');
    Lex(s, [&](const Tok& t) {
        if (t.member || t.next != '(' || t.pos < head || t.amp) return;
        auto it = protos.find(s.substr(t.pos, t.len));
        if (it == protos.end() || it->second.anyArgs) return;
        size_t open = s.find('(', t.pos + t.len);
        int commas = 0;
        size_t close = open == std::string::npos ? open : CloseParen(s, open, &commas);
        if (close == std::string::npos) return;
        size_t argc = s.find_first_not_of(' ', open + 1) == close - 1 ? 0 : (size_t)commas + 1;
        size_t np = it->second.params.size();
        if (argc > np) { calls.push_back({ t.pos, &it->second }); lens.push_back(t.len); }
    });
    for (size_t c = calls.size(); c-- > 0;) {
        const std::string ret = calls[c].second->ret.empty() ? std::string("__int64") : calls[c].second->ret;
        std::string n = s.substr(calls[c].first, lens[c]);
        s.replace(calls[c].first, lens[c], "((" + ret + " (*)(__RM_ANY))" + n + ")");
    }
    return s;
}

// struct member types from types.h (struct -> member -> C type), for `p->a = q->b;` between pointer fields
static std::map<std::string, std::map<std::string, std::string>> g_fieldTypes;
void MsvcSetFieldTypes(const std::string& header) {
    g_fieldTypes.clear();
    static const std::regex mem("^  ([A-Za-z_][\\w ]*\\*) ?(\\w+); // \\+0x");
    size_t a = 0; std::map<std::string, std::string>* cur = nullptr;
    while (a < header.size()) {
        size_t e = header.find('\n', a);
        std::string l = header.substr(a, e == std::string::npos ? std::string::npos : e - a);
        a = e == std::string::npos ? header.size() : e + 1;
        if (l.compare(0, 7, "struct ") == 0 && l.size() > 9 && l.compare(l.size() - 2, 2, " {") == 0) { cur = &g_fieldTypes[l.substr(7, l.size() - 9)]; continue; }
        if (!cur || l.compare(0, 2, "  ") != 0 || l.find('*') == std::string::npos) continue;
        std::smatch m;
        if (std::regex_search(l, m, mem)) { std::string t = m[1].str(); while (!t.empty() && t.back() == ' ') t.pop_back(); (*cur)[m[2].str()] = t; }
    }
}
// Whether `chain` (`a1->field_8->field_10`, base a typed pointer variable) names a pointer-typed member.
static bool MemberChainIsPtr(const std::string& chain, const std::map<std::string, std::string>& vars) {
    size_t p = 0;
    while (p < chain.size() && (isalnum((unsigned char)chain[p]) || chain[p] == '_')) ++p;
    auto v = vars.find(chain.substr(0, p));
    if (v == vars.end() || p == chain.size()) return false;
    std::string ty = v->second;
    while (p < chain.size()) {
        if (chain.compare(p, 2, "->") != 0) return false;
        p += 2; size_t b = p;
        while (p < chain.size() && (isalnum((unsigned char)chain[p]) || chain[p] == '_')) ++p;
        if (p == b) return false;
        while (!ty.empty() && (ty.back() == '*' || ty.back() == ' ')) ty.pop_back();
        auto st = g_fieldTypes.find(ty); if (st == g_fieldTypes.end()) return false;
        auto f = st->second.find(chain.substr(b, p - b)); if (f == st->second.end()) return false;
        ty = f->second;
    }
    return !ty.empty() && ty.back() == '*';
}

// `(v4 = f(..))` inside a condition or an argument: the assigned pointer variable gets the cast like a statement-level
// assignment (C++ converts no pointer to another pointer type implicitly).
static std::string CastEmbeddedAssign(const std::string& l, const std::map<std::string, std::string>& vars) {
    std::string o; size_t i = 0;
    while (i < l.size()) {
        if (l[i] != '(') { o += l[i++]; continue; }
        size_t b = i + 1, p = b;
        while (p < l.size() && (isalnum((unsigned char)l[p]) || l[p] == '_')) ++p;
        auto v = vars.find(l.substr(b, p - b));
        if (p == b || v == vars.end() || l.compare(p, 3, " = ") != 0) { o += l[i++]; continue; }
        size_t close = CloseParen(l, i, nullptr);   // matching ')' of the '(' at i (npos-safe)
        if (close == std::string::npos || close <= p + 3) { o += l[i++]; continue; }
        std::string rhs = l.substr(p + 3, close - 1 - (p + 3));
        if (rhs == "0" || rhs.find(" = ") != std::string::npos || StartsWithCast(rhs, v->second)) { o += l[i++]; continue; }
        o += "(" + l.substr(b, p - b) + " = (" + v->second + ")(" + rhs + "))";
        i = close;
    }
    return o;
}

// Whether `x` holds an assignment (` = ` outside string literals and comments: `f(.., "a = b") /* " = {" */` holds none).
static bool HasAssign(const std::string& x) {
    for (size_t i = 0; i < x.size(); ++i) {
        char c = x[i];
        if (c == '"' || c == '\'') { for (++i; i < x.size() && x[i] != c; ++i) if (x[i] == '\\') ++i; continue; }
        if (c == '/' && i + 1 < x.size() && x[i + 1] == '*') { size_t e = x.find("*/", i + 2); if (e == std::string::npos) return false; i = e + 1; continue; }
        if (c == ' ' && x.compare(i, 3, " = ") == 0) return true;
    }
    return false;
}
// The call `NAME(...)` that is all of `x` (a trailing comment allowed): its name, else "".
static std::string WholeCall(const std::string& x) {
    size_t k = 0;
    while (k < x.size() && (isalnum((unsigned char)x[k]) || x[k] == '_')) ++k;
    if (!k || k >= x.size() || x[k] != '(') return "";
    size_t c = CloseParen(x, k, nullptr);
    if (c == std::string::npos) return "";
    size_t r = x.find_first_not_of(' ', c);
    if (r != std::string::npos && x.compare(r, 2, "/*") != 0) return "";
    return x.substr(0, k);
}
static bool IsPtrType(const std::string& t) { return t.find('*') != std::string::npos; }

// C++ casts the statement-level fixes below leave: one line at a time, given the pointer and integer variables.
//  - `for ( v = p + n; ..; v = v - 1 )`: the assignments in a for header, like statement-level ones
//  - `p != &v5` / `p + 2 != &v5`, a pointer variable against a local's address of another type: the address cast
//  - `p != f(..)`, a pointer variable against a call whose prototype returns an integer: the call cast
//  - `switch ( p )` on a pointer variable: `switch ( (__int64)p )`
static std::string CastLineExtras(const std::string& l, const std::map<std::string, std::string>& vars,
                                  const std::map<std::string, MsvcProto>& protos) {
    std::string o = l;
    size_t ind = o.find_first_not_of(' ');
    if (ind == std::string::npos) return o;
    if (o.compare(ind, 6, "for ( ") == 0) {
        size_t open = o.find('(', ind), close = CloseParen(o, open, nullptr);
        if (close != std::string::npos) {
            std::vector<std::pair<size_t, size_t>> cl;   // the three clauses
            int depth = 0; size_t b = open + 1;
            for (size_t i = open + 1; i < close - 1; ++i) {
                char ch = o[i];
                if (ch == '"' || ch == '\'') { for (++i; i < close && o[i] != ch; ++i) if (o[i] == '\\') ++i; continue; }
                if (ch == '(' || ch == '[') ++depth; else if (ch == ')' || ch == ']') --depth;
                else if (ch == ';' && depth == 0) { cl.push_back({ b, i }); b = i + 1; }
            }
            cl.push_back({ b, close - 1 });
            if (cl.size() == 3) for (int k = 2; k >= 0; k -= 2) {
                size_t x = cl[k].first, y = cl[k].second;
                while (x < y && o[x] == ' ') ++x;
                while (y > x && o[y - 1] == ' ') --y;
                std::string c = o.substr(x, y - x);
                size_t j = 0;
                while (j < c.size() && (isalnum((unsigned char)c[j]) || c[j] == '_')) ++j;
                auto v = vars.find(c.substr(0, j));
                if (v == vars.end() || c.compare(j, 3, " = ") != 0) continue;
                std::string rhs = c.substr(j + 3);
                if (rhs == "0" || HasAssign(rhs) || StartsWithCast(rhs, v->second)) continue;
                o.replace(x, y - x, c.substr(0, j) + " = (" + v->second + ")(" + rhs + ")");
            }
        }
    }
    if (o.compare(ind, 9, "switch ( ") == 0) {
        size_t b = ind + 9, e = o.find(" )", b);
        if (e != std::string::npos && vars.count(o.substr(b, e - b))) o.insert(b, "(__int64)");
    }
    // comparisons: `LHS != RHS` / `==` with a pointer variable (optionally +/- a term) on the left
    for (const char* op : { " != ", " == " }) {
        for (size_t p = 0; (p = o.find(op, p)) != std::string::npos; p += 4) {
            size_t q = p;   // the left operand's base variable: `v`, or `v + n` / `v - n`
            size_t b = q;
            while (b > 0 && o[b - 1] != '(' && o[b - 1] != ' ') --b;
            std::string w = o.substr(b, q - b);
            if (w.find_first_of(")]") != std::string::npos) continue;   // `(v12 + 0x64) ==`: the operand is a parenthesised expression, not v12
            if (!vars.count(w) && b >= 3 && (o.compare(b - 3, 3, " + ") == 0 || o.compare(b - 3, 3, " - ") == 0)) {
                size_t b2 = b - 3;
                while (b2 > 0 && o[b2 - 1] != '(' && o[b2 - 1] != ' ') --b2;
                w = o.substr(b2, b - 3 - b2);
            }
            auto v = vars.find(w);
            if (v == vars.end()) continue;
            size_t r = p + 4;
            if (o[r] == '&' && r + 1 < o.size() && o[r + 1] == 'v') {   // &vN
                size_t e = r + 2;
                while (e < o.size() && isdigit((unsigned char)o[e])) ++e;
                if (e > r + 2 && !(e < o.size() && (o[e] == '[' || o[e] == '.'))) { o.insert(r, "(" + v->second + ")"); continue; }
            }
            size_t k = r;
            while (k < o.size() && (isalnum((unsigned char)o[k]) || o[k] == '_')) ++k;
            if (k == r || k >= o.size() || o[k] != '(') continue;
            auto pr = protos.find(o.substr(r, k - r));
            if (pr == protos.end() || IsPtrType(pr->second.ret) || pr->second.ret == "void") continue;
            size_t c = CloseParen(o, k, nullptr);
            if (c == std::string::npos) continue;
            o.insert(c, ")");
            o.insert(r, "(" + v->second + ")(");
        }
    }
    return o;
}

// C++ converts no pointer implicitly into another pointer type (C only warns): with typed prototypes
// (--types, user types) every pointer a call passes, a pointer variable is assigned and a pointer
// function returns gets an explicit cast to the declared type. A cast between pointers (or from an
// integer) compiles to nothing, so C output is unchanged in code.
// The C type of every global externs.h declares (MsvcSetGlobalTypes, from the written externs.h): an assignment to one gets
// the cast C++ wants, as one to a local does (`g_game_sound_deterministic_globals = v1;` from a byte pointer, halo3.dll)
static std::map<std::string, std::string> g_globalTypes;
void MsvcSetGlobalTypes(const std::string& externs) {
    g_globalTypes.clear();
    // (?:^|\n) emulates a line anchor without regex_constants::multiline, which the MSVC STL lacks.
    static const std::regex def(R"((?:^|\n)#define (\w+) \(\*\(([^()]+?) \*\)\()");
    static const std::regex uni(R"((?:^|\n)union rm_u_(\w+) \{ [^;]*; ([^;]*?) ?v; \};)");
    static const std::regex ext(R"((?:^|\n)extern ([A-Za-z_][^;()=]*?[\w*]) ?(\w+);)");
    for (std::sregex_iterator it(externs.begin(), externs.end(), def), e; it != e; ++it) g_globalTypes[(*it)[1]] = (*it)[2];
    for (std::sregex_iterator it(externs.begin(), externs.end(), uni), e; it != e; ++it) g_globalTypes[(*it)[1]] = (*it)[2];
    for (std::sregex_iterator it(externs.begin(), externs.end(), ext), e; it != e; ++it) {
        std::string t = (*it)[1];
        if (t.find("union ") == 0 || t.find("struct ") == 0 || t.find("__declspec") != std::string::npos) continue;
        g_globalTypes.emplace((*it)[2], t);
    }
}

std::string MsvcPointerCasts(const std::string& s, const std::map<std::string, MsvcProto>& protos) {
    std::string own;
    MsvcProto self;
    size_t nl = s.find('\n');
    if (!ParseMsvcProto(s.substr(0, nl), own, self)) return s;
    std::map<std::string, std::string> vars;   // pointer variables: name -> type
    std::set<std::string> fvars;                // float / vector variables
    std::map<std::string, std::string> ivars;   // integer variables: name -> type (a pointer a call returns needs the cast)
    {   // integer parameters: `__int64 a2`
        size_t open = s.find('('), close = open == std::string::npos ? open : CloseParen(s, open, nullptr);
        if (close != std::string::npos && close <= nl) {
            static const std::regex ip("(?:^|, )((?:unsigned )?(?:__int64|_QWORD|int|_DWORD|__int32|unsigned int)) (a\\d+)(?=,|$)");
            std::string ps = s.substr(open + 1, close - open - 2);
            for (std::sregex_iterator it(ps.begin(), ps.end(), ip), end; it != end; ++it) ivars[(*it)[2].str()] = (*it)[1].str();
        }
    }
    {   // float parameters: `float a4`
        size_t open = s.find('('), close = open == std::string::npos ? open : CloseParen(s, open, nullptr);
        if (close != std::string::npos && close <= nl) {
            static const std::regex fp("(?:^|, )(?:float|double|__m128) (a\\d+)(?=,|$)");
            std::string ps = s.substr(open + 1, close - open - 2);
            for (std::sregex_iterator it(ps.begin(), ps.end(), fp), end; it != end; ++it) fvars.insert((*it)[1].str());
        }
    }
    static const std::regex idecl("^  ((?:unsigned )?(?:__int64|_QWORD|int|_DWORD|__int32|unsigned int)) (\\w+);");
    for (size_t i = 0; i < self.params.size(); ++i) if (IsPtrType(self.params[i])) vars["a" + std::to_string(i + 1)] = self.params[i];
    static const std::regex decl("^  ([^;()\\[\\]=]*\\*) ?(\\w+);");
    std::string o;
    o.reserve(s.size() + 256);
    size_t a = 0;
    bool body = false;
    while (a < s.size()) {
        size_t e = s.find('\n', a);
        std::string l = s.substr(a, e == std::string::npos ? std::string::npos : e - a);
        a = e == std::string::npos ? s.size() : e + 1;
        std::smatch m;
        if (!body && l.empty()) body = true;   // the declarations end at the first blank line
        if (!body && l.find('*') == std::string::npos && (l.compare(0, 8, "  float ") == 0 || l.compare(0, 9, "  double ") == 0 || l.compare(0, 9, "  __m128 ") == 0 ||
                      l.compare(0, 10, "  __m128i ") == 0 || l.compare(0, 10, "  __m128d ") == 0)) {
            size_t q = l.find(' ', 2), r = l.find(';');
            if (r != std::string::npos && r > q) fvars.insert(l.substr(q + 1, r - q - 1));
        } else if (!body && l.find('*') == std::string::npos && std::regex_search(l, m, idecl)) {
            ivars[m[2].str()] = m[1].str();
        } else if (!body && l.find('*') != std::string::npos && std::regex_search(l, m, decl)) {
            std::string t = m[1].str();
            while (!t.empty() && t.back() == ' ') t.pop_back();
            vars[m[2].str()] = t;
        } else if (l.size() > 2 && l.back() == ';') {
            size_t ind = l.find_first_not_of(' ');
            size_t j = ind;
            while (j < l.size() && (isalnum((unsigned char)l[j]) || l[j] == '_')) ++j;
            std::string w = l.substr(ind, j - ind);
            std::string rest = l.substr(j, l.size() - j - 1);
            auto v = vars.find(w);
            // a global assigned (no local of that name): its declared type, as for a local -- a pointer global from any value
            if (v == vars.end() && !ivars.count(w) && !fvars.count(w) && !g_globalTypes.empty() && rest.compare(0, 3, " = ") == 0) {
                auto gt = g_globalTypes.find(w);
                if (gt != g_globalTypes.end() && IsPtrType(gt->second)) { vars[w] = gt->second; v = vars.find(w); }
            }
            size_t eq = l.find(" = ");
            std::string lhs = eq == std::string::npos ? "" : l.substr(ind, eq - ind);
            std::string rhs0 = eq == std::string::npos ? "" : l.substr(eq + 3, l.size() - eq - 4);
            bool member = !lhs.empty() && lhs[0] != '*' && (lhs.find("->") != std::string::npos || lhs.find('.') != std::string::npos);
            // a pointer value: a pointer variable (alone or in arithmetic) or a pointer cast; not a float expression
            bool ptrRhs = rhs0.size() > 3 && rhs0[0] == '(' && rhs0.find(" *)") != std::string::npos && rhs0.find(')') == rhs0.find(" *)") + 2 &&
                          rhs0.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_ *", 1) == rhs0.find(')');
            bool knownCall = false;
            {   // a call returning a pointer
                size_t k = 0;
                while (k < rhs0.size() && (isalnum((unsigned char)rhs0[k]) || rhs0[k] == '_')) ++k;
                auto pr = k && k < rhs0.size() && rhs0[k] == '(' ? protos.find(rhs0.substr(0, k)) : protos.end();
                if (pr != protos.end() && CloseParen(rhs0, k, nullptr) == rhs0.size()) {
                    knownCall = true;   // its arguments say nothing about the result's type
                    if (pr->second.ret.find('*') != std::string::npos) ptrRhs = true;
                }
            }
            if (member && !ptrRhs && rhs0.size() > 1 && rhs0.front() == '"' && rhs0.back() == '"' && rhs0.find('"', 1) == rhs0.size() - 1) ptrRhs = true;   // a string literal
            if (member && !ptrRhs && MemberChainIsPtr(rhs0, vars)) ptrRhs = true;                                  // p->a = q->b, both pointer members
            if (!ptrRhs && member && !knownCall && rhs0.find("float") == std::string::npos && rhs0.find("double") == std::string::npos &&
                rhs0.find("__m128") == std::string::npos)
            {
                bool fl = false;
                Lex(rhs0, [&](const Tok& t) {
                    std::string w2 = rhs0.substr(t.pos, t.len);
                    size_t after = rhs0.find_first_not_of(' ', t.pos + t.len);
                    bool through = after != std::string::npos && (rhs0.compare(after, 2, "->") == 0 || rhs0[after] == '.' || rhs0[after] == '[');
                    bool deref = t.pos > 0 && rhs0[t.pos - 1] == ')';   // `*(T *)v4`: a value read through it
                    // ... or `*a3` itself (a pointer right after `*` is dereferenced: C has no pointer product -- `a4 * *a3`)
                    { size_t q = t.pos; while (q > 0 && rhs0[q - 1] == ' ') --q; if (q > 0 && rhs0[q - 1] == '*') deref = true; }
                    if (!t.member && vars.count(w2) && !through && !deref) ptrRhs = true;
                    if (!t.member && fvars.count(w2)) fl = true;
                });
                {   // a call returning a float / double (`sqrtf(..)`) makes the value a float, never a pointer
                    size_t k = 0; while (k < rhs0.size() && (isalnum((unsigned char)rhs0[k]) || rhs0[k] == '_')) ++k;
                    auto pr = k && k < rhs0.size() && rhs0[k] == '(' ? protos.find(rhs0.substr(0, k)) : protos.end();
                    if (pr != protos.end() && (pr->second.ret == "float" || pr->second.ret == "double")) fl = true;
                    if (rhs0.rfind("__RM_ABSF(", 0) == 0 || rhs0.rfind("__RM_ABSD(", 0) == 0 ||
                        rhs0.rfind("__RM_SQRTSS(", 0) == 0 || rhs0.rfind("__RM_SQRTSD(", 0) == 0 ||
                        rhs0.compare(0, 6, "sqrtf(") == 0 || rhs0.compare(0, 5, "sqrt(") == 0 || rhs0.compare(0, 5, "fabs(") == 0) fl = true;
                }
                if (fl) ptrRhs = false;
            }
            const bool litRhs = rhs0.size() > 1 && rhs0.front() == '"' && rhs0.back() == '"' && rhs0.find('"', 1) == rhs0.size() - 1;
            if (member && ptrRhs && lhs.find(" = ") == std::string::npos && (litRhs || rhs0.find(" = ") == std::string::npos)) {
                // a pointer stored to a typed field: the field's type is in types.h, not here; __RM_PTR converts to it in C++
                l = l.substr(0, eq + 3) + "__RM_PTR(" + rhs0 + ");";
            } else if (v != vars.end() && rest.compare(0, 3, " = ") == 0) {
                std::string rhs = rest.substr(3);
                bool lit = rhs.size() > 1 && rhs.front() == '"' && rhs.back() == '"' && rhs.find('"', 1) == rhs.size() - 1;   // " = " inside a string is no assignment
                if (rhs != "0" && (lit || !HasAssign(rhs)) && !StartsWithCast(rhs, v->second))
                    l = l.substr(0, j) + " = (" + v->second + ")(" + rhs + ");";
            } else if (w == "return" && self.ret.find('*') != std::string::npos && rest.size() > 1) {
                std::string x = rest.substr(1);
                if (x != "0" && !StartsWithCast(x, self.ret)) l = l.substr(0, j) + " (" + self.ret + ")(" + x + ");";
            } else if (eq != std::string::npos && !lhs.empty() && (ptrRhs || vars.count(rhs0)) && [&] {
                           // `name[i] = p;` / `*name = p;` with name a T * variable: the element type T, when p is another pointer
                           std::smatch mm; static const std::regex ix(R"(^(\*)?([A-Za-z_]\w*)(\[[^\]]*\])?$)");
                           if (!std::regex_match(lhs, mm, ix) || (mm[1].length() == 0) == (mm[3].length() == 0)) return false;
                           auto vt = vars.find(mm[2].str()); if (vt == vars.end()) return false;
                           std::string tt = vt->second; while (!tt.empty() && tt.back() == ' ') tt.pop_back();
                           if (tt.empty() || tt.back() != '*') return false;
                           tt.pop_back(); while (!tt.empty() && tt.back() == ' ') tt.pop_back();
                           if (tt.empty() || tt == "void" || tt == "const void" || (vars.count(rhs0) && vars[rhs0] == tt + " *")) return false;
                           l = l.substr(0, eq + 3) + "(" + (tt.back() == '*' ? tt : tt + (IsPtrType(tt) ? "" : "")) + ")(" + rhs0 + ");";
                           return true; }()) {
                // (the element-typed store, done in the condition)
            } else if (eq != std::string::npos && lhs.compare(0, 11, "*(_QWORD *)") == 0 && (ptrRhs || vars.count(rhs0))) {
                l = l.substr(0, eq + 3) + "(_QWORD)(" + rhs0 + ");";   // a pointer stored as a raw 8-byte value
            } else if (eq != std::string::npos && lhs.size() > 1 && lhs[0] == '*' && vars.count(lhs.substr(1)) && vars.count(rhs0)) {
                // a store through a pointer to pointer: `*a1 = v5;` (char ** a1, _UNKNOWN * v5) -- the pointee's type
                std::string pt = vars[lhs.substr(1)];
                while (!pt.empty() && pt.back() == ' ') pt.pop_back();
                if (pt.size() > 2 && pt.compare(pt.size() - 2, 2, "**") == 0) {
                    std::string tt = pt.substr(0, pt.size() - 1);
                    while (!tt.empty() && tt.back() == ' ') tt.pop_back();
                    if (vars[rhs0] != tt) l = l.substr(0, eq + 3) + "(" + tt + ")(" + rhs0 + ");";
                }
            } else if (eq != std::string::npos && !ivars.count(lhs) && !vars.count(lhs) && vars.count(rhs0) && g_globalTypes.count(lhs) &&
                       !IsPtrType(g_globalTypes.at(lhs)) && g_globalTypes.at(lhs).find("float") == std::string::npos &&
                       g_globalTypes.at(lhs).find("double") == std::string::npos) {
                l = l.substr(0, eq + 3) + "(" + g_globalTypes.at(lhs) + ")(" + rhs0 + ");";   // an integer global from a pointer variable
            } else if (eq != std::string::npos && ivars.count(lhs) && vars.count(rhs0)) {
                l = l.substr(0, eq + 3) + "(" + ivars[lhs] + ")(" + rhs0 + ");";   // an integer local from a pointer variable (`v5 = a7;`)
            } else if (eq != std::string::npos && !HasAssign(rhs0)) {
                // a call returning a pointer (`_recalloc`, `bsearch`, `_strdup`) whose result dc keeps as an integer: an integer
                // variable, a store through `*(T *)`, or the integer this function returns (C converts it, C++ does not)
                std::string cn = WholeCall(rhs0);
                auto pr = cn.empty() ? protos.end() : protos.find(cn);
                if (pr != protos.end() && IsPtrType(pr->second.ret)) {
                    std::string t;
                    auto iv = ivars.find(lhs);
                    if (iv != ivars.end()) t = iv->second;
                    else if (lhs.compare(0, 2, "*(") == 0) {
                        size_t c = lhs.find(" *)");
                        if (c != std::string::npos && lhs.find(')') == c + 2) t = lhs.substr(2, c - 2);
                        if (IsPtrType(t) || t == "float" || t == "double") t.clear();
                    }
                    // ... or an integer global (`qword_145B8D850 = _strdup(a1);` once the temporary is gone: sub_140E93A20)
                    else if ((lhs.compare(0, 6, "qword_") == 0 || lhs.compare(0, 6, "dword_") == 0) && lhs.size() > 6 &&
                             !(g_globalTypes.count(lhs) && IsPtrType(g_globalTypes.at(lhs))) &&
                             lhs.find_first_not_of("0123456789ABCDEFabcdef", 6) == std::string::npos)
                        t = lhs[0] == 'q' ? "_QWORD" : "_DWORD)(__int64";
                    if (!t.empty()) l = l.substr(0, eq + 3) + "(" + t + ")(" + rhs0 + ");";
                }
            } else if (w == "return" && !self.ret.empty() && self.ret != "void" && !IsPtrType(self.ret) && self.ret != "float" && self.ret != "double" && rest.size() > 1) {
                std::string x = rest.substr(1);
                std::string cn = WholeCall(x);
                auto pr = cn.empty() ? protos.end() : protos.find(cn);
                if (pr != protos.end() && IsPtrType(pr->second.ret)) l = l.substr(0, j) + " (" + self.ret + ")(" + x + ");";
            }
        }
        if (body && l.find("(v") != std::string::npos) l = CastEmbeddedAssign(l, vars);
        if (body) l = CastLineExtras(l, vars, protos);
        o += l;
        if (e != std::string::npos) o += '\n';
    }
    return CastArityCalls(CastCallArgs(o, protos), protos);
}

// Whether /GS will generate a cookie for dc's text by itself: the declarations (up to the first blank
// line) hold a buffer the compiler protects: an array of 1/2/4-byte elements of 5 bytes or more (dc's
// `_BYTE v1[16];` stack blobs), or a 16-byte `_OWORD`. Arrays of 8-byte elements/pointers are not
// buffers to MSVC (measured with cl 14.29 /GS /O1: `_BYTE v[5]` yes, `[4]` no, `_QWORD v[2]` no).
bool MsvcGsBuffer(const std::string& text) {
    // anywhere in a declaration line: a plain local, a member of a frame struct (`struct { _BYTE b0[8]; .. } v20;` -- a struct
    // holding a buffer is one to /GS), with or without dc's alignment suffix
    static const std::regex arr("(?:^  |\\{ |; )((?:unsigned )?(?:_BYTE|char|_WORD|__int16|short|_DWORD|int|__int32|float|_BOOL1|_BOOL2|_BOOL4|bool)) \\w+\\[(\\d+)\\]");
    static const std::regex ow("^  _U?OWORD \\w+;");
    size_t a = text.find('\n');
    while (a != std::string::npos && a + 1 < text.size()) {
        size_t b = text.find('\n', a + 1);
        std::string l = text.substr(a + 1, b == std::string::npos ? std::string::npos : b - a - 1);
        if (l.empty()) break;
        std::smatch m;
        if (std::regex_search(l, m, ow)) return true;
        for (std::sregex_iterator it(l.begin(), l.end(), arr), end; it != end; ++it) {
            const std::smatch& m = *it;
            static const std::map<std::string, unsigned> kElem = { { "_BYTE", 1 }, { "char", 1 }, { "unsigned char", 1 }, { "_BOOL1", 1 }, { "bool", 1 },
                { "_WORD", 2 }, { "__int16", 2 }, { "short", 2 }, { "unsigned short", 2 }, { "_BOOL2", 2 },
                { "_DWORD", 4 }, { "int", 4 }, { "__int32", 4 }, { "unsigned int", 4 }, { "float", 4 }, { "_BOOL4", 4 } };
            unsigned es = kElem.at(m[1].str());
            if (std::stoull(m[2].str()) * es >= 5) return true;
            // a struct member: /GS protects the whole struct (measured: `struct { _DWORD m0; _BYTE b4[4]; _QWORD m8; }` gets a
            // cookie though the array alone is under 5 bytes)
            if (m.position(0) > 0 && l.find("struct {") != std::string::npos) return true;
        }
        a = b;
    }
    return false;
}


// ---- thread-local variables ------------------------------------------------------------------
// The engine reads its thread-local block as `*(_QWORD *)(gs:[0x58] + tls_index * 8)`, dc prints it
// `*(_QWORD *)(__readgsqword(0x58) + (unsigned __int64)dword_X * 8)`. A variable at section offset N of
// that block is `extern __declspec(thread) T v;` to MSVC, which compiles to the same sequence (mov r, N;
// mov rax, gs:[58h]; mov rax, [rax + 8 * tls_index]; ... [rax + r]). So `*(T *)(BLOCK + N)` is the
// variable `rm_tls_<index cell rva>_<N>`; with a user TLS rule (`types <m> set-tls-block`) the block is the
// struct variable `rm_tls_<index cell rva>` and `RM_TLS(idx)->f` is `rm_tls_<cell>.f`.
static std::string HexName(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }

static const char kRG[] = "__readgsqword(0x58) + ";   // then `(unsigned __int64)NAME * 8` or `NAME * 8LL`

// The index cell an index name stands for: a data object's name, else the VA in `dword_180C17B18` / `g_180C17B18`
// when it is the TLS cell already known (user rule, --tls-index-global).
static uint32_t TlsCellOf(const MsvcTlsCtx& c, const std::string& nm) {
    auto it = c.cell.find(nm);
    if (it != c.cell.end()) return it->second;
    size_t u = nm.rfind('_');
    if (c.ruleCell && u != std::string::npos && u + 1 < nm.size() && nm.find_first_not_of("0123456789ABCDEFabcdef", u + 1) == std::string::npos) {
        uint64_t v = strtoull(nm.c_str() + u + 1, nullptr, 16);
        if (c.base && v >= c.base) v -= c.base;
        if (v == c.ruleCell) return c.ruleCell;
    }
    return 0;
}

// `*(X **)(__readgsqword(0x58) + (unsigned __int64)NAME * 8)` at s[a]: the block pointer typed as a struct pointer
// (the inferred `t_tls *` of --types, or the user's block struct). Fills type X, the cell, and the end of the expression.
static bool TypedBlockAt(const std::string& s, size_t a, const MsvcTlsCtx& c, std::string& type, uint32_t& cell, size_t& end) {
    if (s.compare(a, 2, "*(") != 0) return false;
    size_t close = s.find(" **)(", a + 2);
    static const char kGs[] = "__readgsqword(0x58) + ", kCast[] = "(unsigned __int64)";
    if (close == std::string::npos || close - a > 48 || s.compare(close + 5, sizeof kGs - 1, kGs) != 0) return false;
    type = s.substr(a + 2, close - a - 2);
    if (type.empty() || type.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") != std::string::npos) return false;
    size_t p = close + 5 + sizeof kGs - 1;
    const bool cast = s.compare(p, sizeof kCast - 1, kCast) == 0;
    if (cast) p += sizeof kCast - 1;
    size_t b = p;
    while (p < s.size() && (isalnum((unsigned char)s[p]) || s[p] == '_')) ++p;
    const bool ll = s.compare(p, 7, " * 8LL)") == 0;   // `dword_X * 8LL`: the index widened by a 64-bit literal instead of a cast
    if (!ll && s.compare(p, 5, " * 8)") != 0) return false;
    std::string nm = s.substr(b, p - b);
    // a local that only ever holds the index global (`v2 = dword_180C17B18;`): the same cell
    if (cast || ll) cell = TlsCellOf(c, nm); else cell = c.locals.count(nm) ? c.ruleCell : 0;
    end = p + (ll ? 7 : 5);
    return cell != 0;
}

// Pre-pass: which struct type does the module's text give the TLS block, and through which index cell?
void MsvcTlsVotes(const std::string& s, const MsvcTlsCtx& c, std::map<std::pair<std::string, uint32_t>, int>& votes) {
    for (size_t k = s.find(kRG); k != std::string::npos; k = s.find(kRG, k + 1)) {
        size_t a = s.rfind("*(", k);
        std::string type; uint32_t cell = 0; size_t end = 0;
        if (a != std::string::npos && k - a < 60 && TypedBlockAt(s, a, c, type, cell, end)) ++votes[{ type, cell }];
    }
}

// Locals assigned exactly once, from the TLS index global: `  v2 = dword_180C17B18;`
static void TlsIndexLocals(const std::string& s, MsvcTlsCtx& c) {
    c.locals.clear();
    if (!c.ruleCell) return;
    std::map<std::string, int> assigns;
    for (size_t p = 0; (p = s.find(" = ", p)) != std::string::npos; p += 3) {
        size_t b = p; while (b > 0 && (isalnum((unsigned char)s[b - 1]) || s[b - 1] == '_')) --b;
        if (b == p || s[b] != 'v' || (b > 0 && s[b - 1] != ' ' && s[b - 1] != '\n')) continue;
        std::string var = s.substr(b, p - b);
        size_t e = s.find(';', p + 3), nl = s.find('\n', p + 3);
        ++assigns[var];
        if (e == std::string::npos || (nl != std::string::npos && nl < e)) continue;
        std::string rhs = s.substr(p + 3, e - p - 3);
        if (TlsCellOf(c, rhs) == c.ruleCell) c.locals.insert(var);
    }
    for (auto it = c.locals.begin(); it != c.locals.end();) { if (assigns[*it] != 1) it = c.locals.erase(it); else ++it; }
}

std::string MsvcTls(const std::string& s, MsvcTlsCtx& c) {
    TlsIndexLocals(s, c);
    static const std::string kHead = "*(_QWORD *)(__readgsqword(0x58) + (unsigned __int64)";
    static const std::string kHeadLL = "*(_QWORD *)(__readgsqword(0x58) + ";   // dword_X * 8LL: the index widened by a 64-bit literal
    if (s.find("__readgsqword(0x58)") == std::string::npos && s.find("RM_TLS(") == std::string::npos) return s;
    auto ident = [&](size_t& p) { size_t b = p; while (p < s.size() && (isalnum((unsigned char)s[p]) || s[p] == '_')) ++p; return s.substr(b, p - b); };
    std::string o;
    size_t i = 0;
    bool any = false;
    while (i < s.size()) {
        size_t a = s.find_first_of("*R", i);
        if (a == std::string::npos) { o.append(s, i, std::string::npos); break; }
        if (s.compare(a, 7, "RM_TLS(") == 0) {   // RM_TLS(NAME)->
            size_t p = a + 7;
            std::string nm = ident(p);
            auto cell = c.cell.find(nm);
            if (cell != c.cell.end() && cell->second == c.ruleCell && c.ruleCell && s.compare(p, 3, ")->") == 0 && (a == 0 || !(isalnum((unsigned char)s[a - 1]) || s[a - 1] == '_'))) {
                o.append(s, i, a - i);
                o += "rm_tls_" + HexName(cell->second) + ".";
                c.structCells.insert(cell->second); c.used.insert("rm_tls_" + HexName(cell->second)); ++c.sites; any = true;
                i = p + 3;
                continue;
            }
            o.append(s, i, a + 1 - i); i = a + 1;
            continue;
        }
        {   // the typed block pointer itself: the struct variable's address
            std::string bt; uint32_t bc = 0; size_t be = 0;
            if (c.ruleCell && !c.ruleType.empty() && s[a] == '*' && TypedBlockAt(s, a, c, bt, bc, be) && bc == c.ruleCell && bt == c.ruleType) {
                o.append(s, i, a - i);
                o += "(&rm_tls_" + HexName(bc) + ")";
                c.structCells.insert(bc); c.used.insert("rm_tls_" + HexName(bc)); ++c.sites; any = true;
                i = be;
                continue;
            }
        }
        // the ADDRESS of a variable: `(BLOCK + 0x6F8` -> `((__int64)&rm_tls_<cell>_6F8` (reach_tag_test: ~1,000 of the raw
        // gs:[58h] reads left were these; the original is `mov r8d, var@SECREL; mov rbx, [rax+rdx*8]; add rbx, r8`, which is
        // what cl makes of `&var`). Only right after `(`: a cast in front would bind to the block alone.
        if (s[a] == '*' && a > 0 && s[a - 1] == '(' && (s.compare(a, kHead.size(), kHead) == 0 || s.compare(a, kHeadLL.size(), kHeadLL) == 0)) {
            bool ll = s.compare(a, kHead.size(), kHead) != 0;
            size_t p2 = a + (ll ? kHeadLL.size() : kHead.size());
            std::string nm2 = ident(p2);
            uint32_t cl2 = nm2.empty() ? 0 : TlsCellOf(c, nm2);
            const char* tail = ll ? " * 8LL) + " : " * 8) + ";
            size_t tl = strlen(tail);
            if (cl2 && cl2 != c.ruleCell && s.compare(p2, tl, tail) == 0) {
                size_t d = p2 + tl; char* e = nullptr;
                unsigned long long v = strtoull(s.c_str() + d, &e, 0);
                size_t after = e ? (size_t)(e - s.c_str()) : d;
                bool endOk = after < s.size() && (s[after] == ')' || s[after] == ' ' || s[after] == ',');
                if (after > d && endOk && v < 0x10000000ull) {
                    int64_t off = (int64_t)v, vb = off;
                    if (!c.secrel.empty() && !c.secrel.count(off)) {
                        auto lb = c.secrel.lower_bound(off);
                        if (lb != c.secrel.begin() && off - *std::prev(lb) <= 0x400) vb = *std::prev(lb);
                    }
                    std::string var = "rm_tls_" + HexName(cl2) + "_" + HexName((uint64_t)vb);
                    c.vars.emplace(std::make_pair(cl2, vb), std::string("_BYTE"));
                    o.append(s, i, a - i);
                    o += vb == off ? "(__int64)&" + var : "((__int64)&" + var + " + 0x" + HexName((uint64_t)(off - vb)) + ")";
                    c.used.insert(var); ++c.sites; any = true;
                    i = after;
                    continue;
                }
            }
        }
        // an access `*(TYPE *)(` + BLOCK + ... at a, BLOCK = `*(_QWORD *)(__readgsqword(0x58) + (unsigned __int64)NAME * 8)`
        std::string type, nm;
        size_t p = 0, q = a, tailLen = 5;
        if (s[a] == '*' && a + 1 < s.size() && s[a + 1] == '(') {
            // `*(T *)(` or a pointer variable's `*(T **)(` (reach_tag_test: ~6,850 of those were left as raw gs:[58h] reads,
            // whose code differs from the original's `mov r8d, var@SECREL; mov rcx, [rcx + r8]`): TYPE is all but the last `*`
            size_t close = s.find("*)(", a + 2);
            size_t tEnd = close != std::string::npos && close > a + 2 && s[close - 1] == ' ' ? close - 1 : close;
            if (close != std::string::npos && close - a < 48 && s.compare(close + 3, kHead.size(), kHead) == 0) {
                type = s.substr(a + 2, tEnd - a - 2);
                p = close + 3 + kHead.size();
                nm = ident(p);
            } else if (close != std::string::npos && close - a < 48 && s.compare(close + 3, kHeadLL.size(), kHeadLL) == 0) {
                type = s.substr(a + 2, tEnd - a - 2);
                p = close + 3 + kHeadLL.size();
                nm = ident(p);
                tailLen = 7;
            }
        }
        std::pair<const std::string, uint32_t> cellv(nm, nm.empty() ? 0 : TlsCellOf(c, nm));
        auto cell = &cellv;
        if (nm.empty() || !cellv.second || s.compare(p, tailLen, tailLen == 5 ? " * 8)" : " * 8LL)") != 0) { o.append(s, i, a + 1 - i); i = a + 1; continue; }
        size_t blockEnd = p + tailLen;
        bool okType = !type.empty() && type.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_ *") == std::string::npos;
        int64_t off = 0;
        size_t end = std::string::npos;
        if (okType && blockEnd < s.size() && s[blockEnd] == ')') end = blockEnd + 1;
        else if (okType && s.compare(blockEnd, 3, " + ") == 0) {
            size_t d = blockEnd + 3;
            char* e = nullptr;
            unsigned long long v = strtoull(s.c_str() + d, &e, 0);
            size_t after = e ? (size_t)(e - s.c_str()) : d;
            if (after > d && after < s.size() && s[after] == ')' && v < 0x10000000ull) { off = (int64_t)v; end = after + 1; }
        }
        if (end == std::string::npos) { o.append(s, i, a + 1 - i); i = a + 1; continue; }
        o.append(s, i, q - i);
        std::string base = "rm_tls_" + HexName(cell->second);
        if (cell->second == c.ruleCell && c.ruleCell && !c.ruleType.empty()) {
            o += "(*(" + type + "*)((char *)&" + base + " + " + std::to_string(off) + "))";
            c.structCells.insert(cell->second); c.used.insert(base);
        } else {
            // the variable starts where the original's SECREL immediate points: an offset the function loads
            // itself, else the nearest one below (a member, reached through the displacement) -- else the offset itself
            int64_t vb = off;
            if (!c.secrel.empty() && !c.secrel.count(off)) {
                auto lb = c.secrel.lower_bound(off);
                if (lb != c.secrel.begin() && off - *std::prev(lb) <= 0x400) vb = *std::prev(lb);
            }
            std::string v = base + "_" + HexName((uint64_t)vb);
            if (vb != off) {
                c.vars.emplace(std::make_pair(cell->second, vb), type);
                o += "(*(" + type + "*)((char *)&" + v + " + 0x" + HexName((uint64_t)(off - vb)) + "))";
            } else {
                auto it = c.vars.emplace(std::make_pair(cell->second, off), type).first;
                o += it->second == type ? v : "(*(" + type + "*)&" + v + ")";
            }
            c.used.insert(v);
        }
        ++c.sites; any = true;
        i = end;
    }
    if (any) ++c.functions;
    return any ? o : s;
}

// A non-void function whose last statement is a call that never returns (`__debugbreak();`, `terminate();`,
// `_CxxThrowException(..);`): cl reports C4716 "must return a value"; `__assume(0);` says the end is not reachable
// (and, unlike a `return`, adds no instruction the original does not have).
static std::string NoReturnEnd(std::string s) {
    size_t nl = s.find('\n');
    if (nl == std::string::npos || s.compare(0, 5, "void ") == 0 || s.size() < 4 || s.compare(s.size() - 2, 2, "}\n") != 0) return s;
    size_t e = s.size() - 2;                                   // the closing brace
    size_t b = s.rfind('\n', e - 2);
    if (b == std::string::npos) return s;
    std::string last = s.substr(b + 1, e - b - 2);             // the last statement line (no newline)
    static const char* const kNoRet[] = { "__debugbreak();", "__std_terminate();", "terminate();", "abort();", "_CxxThrowException(", "exit(", "_exit(",
                                          "__fastfail(", "ExitProcess(", "longjmp(", "_invalid_parameter_noinfo_noreturn();", "__report_rangecheckfailure();" };
    size_t ind = last.find_first_not_of(' ');
    if (ind == std::string::npos || last.back() != ';') return s;
    for (const char* k : kNoRet)
        if (last.compare(ind, strlen(k), k) == 0) return s.substr(0, e) + "  __assume(0);\n}\n";
    return s;
}

// cl stops at 128 nested blocks (C1061) and an `if (c) { .. }` is two of them: a function indented deeper than
// 50 levels (dc's success-chain cascades, `if (v = f()) { if (v = g()) { ..`) turns each plain `if` without an
// else, from level 30 on, into `if (!(c)) goto rm_end_N; ... rm_end_N: ;`, which is the same control flow
// with one block less (all locals are declared at the top, no initializer is jumped over).
static std::string FlattenDeepBlocks(const std::string& s) {
    size_t deepest = 0;
    { size_t a = 0; while (a < s.size()) { size_t e = s.find('\n', a); if (e == std::string::npos) e = s.size();
        size_t ind = s.find_first_not_of(' ', a); if (ind != std::string::npos && ind < e) deepest = (std::max)(deepest, ind - a);
        a = e + 1; } }
    if (deepest < 100) return s;
    std::vector<std::string> L; { size_t a = 0; while (a <= s.size()) { size_t e = s.find('\n', a); if (e == std::string::npos) e = s.size(); L.push_back(s.substr(a, e - a)); a = e + 1; } }
    int n = 0;
    for (size_t i = 0; i + 2 < L.size(); ++i) {
        size_t ind = L[i].find_first_not_of(' ');
        if (ind == std::string::npos || ind < 60 || L[i].compare(ind, 5, "if ( ") != 0 || L[i].size() < ind + 7 || L[i].compare(L[i].size() - 2, 2, " )") != 0) continue;
        std::string pad(ind, ' ');
        if (L[i + 1] != pad + "{") continue;
        size_t j = i + 2; while (j < L.size() && L[j] != pad + "}") ++j;
        if (j >= L.size() || (j + 1 < L.size() && L[j + 1].compare(0, ind + 4, pad + "else") == 0)) continue;
        std::string cond = L[i].substr(ind + 5, L[i].size() - ind - 7), lab = "rm_end_" + std::to_string(++n);
        L[i] = pad + "if ( !(" + cond + ") )";
        L[i + 1] = pad + "  goto " + lab + ";";
        L[j] = pad + lab + ": ;";
    }
    std::string o; for (size_t i = 0; i < L.size(); ++i) { o += L[i]; if (i + 1 < L.size()) o += '\n'; }
    return o;
}

// cl counts `if .. else if .. else if ..` as nested blocks too (each `else if` is an `if` inside the previous `else`): a long
// chain is C1061 at modest indentation (halo4_tag_test.exe sub_1406D6690, a determinism-log comparer: ~116 `else if` under
// switch defaults; the chains nest -- a chain's final `else` holds a switch whose default holds the next chain -- so the depth
// is their sum: sub_1406D8E80 failed with ~60). In a function with more than 32 of them, each chain of 4 or more links becomes flat:
// `if ( A ) { X; goto rm_eic_N; } if ( B ) { Y; goto rm_eic_N; } { Z } rm_eic_N: ;` -- the same control flow, one block deep.
static std::string FlattenElseIfChainsOnce(const std::string& s, int& n) {
    size_t total = 0;
    for (size_t p = 0; (p = s.find("else if ( ", p)) != std::string::npos; p += 10) ++total;
    if (total <= 32) return s;
    std::vector<std::string> L; { size_t a = 0; while (a <= s.size()) { size_t e = s.find('\n', a); if (e == std::string::npos) e = s.size(); L.push_back(s.substr(a, e - a)); a = e + 1; } }
    auto indentOf = [&](size_t i) { size_t k = L[i].find_first_not_of(' '); return k == std::string::npos ? std::string::npos : k; };
    // the body after the condition line i: [b, e) lines (a `{ .. }` block at the same indentation, or deeper-indented lines)
    auto body = [&](size_t i, size_t ind, size_t& b, size_t& e, bool& braced) -> bool {
        b = i + 1; if (b >= L.size()) return false;
        std::string pad(ind, ' ');
        if (L[b] == pad + "{") {
            braced = true;
            size_t j = b + 1; while (j < L.size() && L[j] != pad + "}") ++j;
            if (j >= L.size()) return false;
            e = j + 1; return true;
        }
        braced = false;
        size_t j = b; while (j < L.size()) { size_t k = indentOf(j); if (k == std::string::npos || k <= ind) break; ++j; }
        if (j == b) return false;
        e = j; return true;
    };
    std::vector<std::string> O; O.reserve(L.size() + 64);
    for (size_t i = 0; i < L.size();) {
        size_t ind = indentOf(i);
        if (ind == std::string::npos || L[i].compare(ind, 5, "if ( ") != 0 || L[i].back() != ')') { O.push_back(L[i++]); continue; }
        std::string pad(ind, ' ');
        // collect the chain: [cond line, body b, body e, braced]
        struct Link { size_t c, b, e; bool braced; };
        std::vector<Link> links; size_t elseB = 0, elseE = 0; bool elseBraced = false, hasElse = false, ok = true;
        size_t c = i;
        while (true) {
            Link k{ c, 0, 0, false };
            if (!body(c, ind, k.b, k.e, k.braced)) { ok = false; break; }
            links.push_back(k);
            if (k.e < L.size() && L[k.e].compare(0, ind + 10, pad + "else if ( ") == 0 && L[k.e].back() == ')') { c = k.e; continue; }
            if (k.e < L.size() && L[k.e] == pad + "else") {
                if (!body(k.e, ind, elseB, elseE, elseBraced)) ok = false; else hasElse = true;
            }
            break;
        }
        if (!ok || links.size() < 4) { O.push_back(L[i++]); continue; }
        std::string lab = "rm_eic_" + std::to_string(++n);
        for (auto& k : links) {
            std::string cl = L[k.c]; size_t q = cl.find("if ( ", ind);
            O.push_back(pad + cl.substr(q));
            O.push_back(pad + "{");
            for (size_t j = k.braced ? k.b + 1 : k.b; j < (k.braced ? k.e - 1 : k.e); ++j) O.push_back(L[j]);
            O.push_back(pad + "  goto " + lab + ";");
            O.push_back(pad + "}");
        }
        size_t next = links.back().e;
        if (hasElse) {
            O.push_back(pad + "{");
            for (size_t j = elseBraced ? elseB + 1 : elseB; j < (elseBraced ? elseE - 1 : elseE); ++j) O.push_back(L[j]);
            O.push_back(pad + "}");
            next = elseE;
        }
        O.push_back(pad + lab + ": ;");
        i = next;
    }
    std::string o; for (size_t i = 0; i < O.size(); ++i) { o += O[i]; if (i + 1 < O.size()) o += '\n'; }
    return o;
}

// The bodies of a flattened chain are copied as they were: a chain nested in one (in its final `else`, under a switch
// default) is flattened by the next pass, until nothing changes. Labels are numbered across the passes.
static std::string FlattenElseIfChains(const std::string& s) {
    int n = 0;
    std::string cur = s;
    for (int pass = 0; pass < 64; ++pass) {
        int before = n;
        cur = FlattenElseIfChainsOnce(cur, n);
        if (n == before) break;
    }
    return cur;
}

// ---- what the original was built with -------------------------------------------------------------------------------
// Toolset from the Rich header: the C/C++ compiler (prodid 260/261, LTCG 264/265) build that made the most objects.
// VS 2017 15.x = builds 25017..27051 (toolset 14.1x; 15.9 = 14.16), VS 2019 = 27508..30159 (14.2x), VS 2022 = 30401+ (14.3x).
// Optimisation: measured on reach_tag_test / halo4_tag_test / sapien (built /O2: 17-21% of functions with a pop/ret epilogue
// repeat it) against haloreach.dll / halo4.dll (/O1: 8-9%); a 40-file reach build matched 283 functions at /O2, 192 at /O1.
MsvcBuildGuess GuessMsvcBuild(const std::string& pePath) {
    MsvcBuildGuess g;
    pefile::Pe pe; std::string err;
    if (!pefile::Load(pePath, pe, err) || !pe.pe32plus) return g;
    std::map<uint32_t, uint32_t> builds;   // compiler build -> objects
    for (auto& r : pefile::ParseRich(pe)) {
        if (r.prodid == 260 || r.prodid == 261 || r.prodid == 264 || r.prodid == 265) builds[r.build] += r.count;
        if (r.prodid == 264 || r.prodid == 265) g.ltcgObjs += r.count;
        if (r.prodid == 258) g.linkBuild = r.build;
    }
    uint32_t best = 0, n = 0;
    for (auto& [b, c] : builds) if (c > n) { n = c; best = b; }
    g.clBuild = best;
    {
        std::vector<std::pair<uint32_t, uint32_t>> v(builds.begin(), builds.end());
        std::sort(v.begin(), v.end(), [](auto& a, auto& b) { return a.second > b.second; });
        for (auto& [b, c] : v) g.mix += (g.mix.empty() ? "" : ", ") + std::to_string(b) + " x" + std::to_string(c);
    }
    // the debug directory: POGO (type 13) -- signature "GCTL" only when the link generated code (/LTCG; calibrated with
    // cl/link 14.16: a plain link writes 0) -- and VC_FEATURE (type 12): objects built by C/C++ 19.x, with /GS, /sdl, /guard
    {
        uint32_t dr = pe.dir[6][0], dn = pe.dir[6][1];
        for (uint32_t k = 0; k + 28 <= dn; k += 28) {
            const uint8_t* e = pe.at(dr + k, 28);
            if (!e) break;
            auto u32 = [](const uint8_t* q) { return (uint32_t)q[0] | q[1] << 8 | q[2] << 16 | (uint32_t)q[3] << 24; };
            uint32_t ty = u32(e + 12), sz = u32(e + 16), raw = u32(e + 24);
            if (raw + sz > pe.d.size() || sz < 4) continue;
            const uint8_t* b = &pe.d[raw];
            if (ty == 13 && !memcmp(b, "GCTL", 4)) g.ltcgLink = true;
            if (ty == 12 && sz >= 20) {
                char f[160];
                snprintf(f, sizeof f, "%u C/C++ objects, /GS in %u, /sdl in %u, /guard:cf in %u", u32(b + 4), u32(b + 8), u32(b + 12), u32(b + 16));
                g.features = f;
            }
        }
        for (auto& sc : pe.secs) if (!strcmp(sc.name, ".msvcjmc")) g.features += std::string(g.features.empty() ? "" : "; ") + "/JMC objects (.msvcjmc)";
    }
    char w[160];
    if (best) {
        g.ver = best >= 25000 && best < 27500 ? "14.16" : best >= 27500 && best < 30400 ? "14.29" : best >= 30400 ? "14.3x" : "";
        snprintf(w, sizeof w, "Rich header: cl build %u (%u objects)", best, n);
        g.why = w;
    }
    uint32_t pdRva = pe.dir[3][0], pdSize = pe.dir[3][1], multi = 0, any = 0;
    for (uint32_t k = 0; k + 12 <= pdSize; k += 12) {
        const uint8_t* e = pe.at(pdRva + k, 12);
        if (!e) break;
        uint32_t b = e[0] | e[1] << 8 | e[2] << 16 | (uint32_t)e[3] << 24, en = e[4] | e[5] << 8 | e[6] << 16 | (uint32_t)e[7] << 24;
        if (en <= b || en - b < 32 || en - b > 2048) continue;
        const uint8_t* c = pe.at(b, en - b);
        if (!c) continue;
        int eps = 0;
        for (uint32_t i = 1; i < en - b; ++i) {
            if (c[i] != 0xC3) continue;
            if (c[i - 1] >= 0x58 && c[i - 1] <= 0x5F) ++eps;   // pop r; ret (pop r8..r15 is 41 58..5F, the same last byte)
        }
        if (eps) { ++any; if (eps >= 2) ++multi; }
    }
    if (any >= 500) {
        double share = 100.0 * multi / any;
        g.opt = share >= 13.0 ? "/O2" : "/O1";
        snprintf(w, sizeof w, "%s%.0f%% of %u functions repeat their epilogue (/O2 at 13%%+)", g.why.empty() ? "" : "; ", share, any);
        g.why += w;
    }
    return g;
}

// A direct recursive CALL in the input created a fresh frame even when its result
// was immediately returned. A volatile scalar result keeps MSVC from looping
// back into the current frame on that path.
static void KeepRecursiveReturn(std::string& s) {
    std::string name;
    MsvcProto proto;
    if (!ParseMsvcProto(s.substr(0, s.find('\n')), name, proto)) return;
    static const std::regex scalar(R"((?:(?:unsigned|signed) )?(?:bool|char|short|int|long|__int(?:8|16|32|64)|float|double|_BYTE|_WORD|_DWORD|_QWORD))");
    if (!std::regex_match(proto.ret, scalar) && (proto.ret.empty() || proto.ret.back() != '*')) return;
    std::string result = "rm_recursive_result";
    while (s.find(result) != std::string::npos) result += "_";
    const std::string prefix = "return " + name + "(";
    for (size_t pos = 0; (pos = s.find(prefix, pos)) != std::string::npos;) {
        size_t start = pos;
        pos += prefix.size();
        size_t bol = s.rfind('\n', start);
        if (bol == std::string::npos || s.find_first_not_of(" \t", bol + 1) != start) continue;
        size_t end = CloseParen(s, pos - 1, nullptr);
        if (end == std::string::npos || end >= s.size() || s[end] != ';') continue;
        std::string indent = s.substr(bol + 1, start - bol - 1);
        std::string block = "{\n" + indent + "  " + proto.ret + " volatile " + result + " = " +
                            s.substr(start + 7, end - start - 7) + ";\n" + indent +
                            "  return " + result + ";\n" + indent + "}";
        s.replace(start, end + 1 - start, block);
        pos = start + block.size();
    }
}

std::string MsvcText(const std::string& s0, const std::unordered_set<std::string>& owordNames,
                     const std::map<std::string, MsvcProto>& protos, bool calledRecursively) {
    std::string s = MsvcInt128Copies(s0);   // (the same rewrite MsvcLeftOut judged the text by)
    // an imported type `unsigned __int128` spelled as an identifier (`unsigned___int128 *`): the 16-byte _OWORD, as MsvcDecl
    if (s.find("___int128") != std::string::npos) s = std::regex_replace(s, std::regex(R"(\bunsigned_+__int128\b)"), "_OWORD");
    // 0/0 computed at run time in the original (the default NaN): a constant division by zero is C2124 to MSVC
    for (auto [from, to] : { std::pair<const char*, const char*>{ "0.0 / 0.0", "RM_NAN_D" }, { "0.0f / 0.0f", "RM_NAN_F" } })
        for (size_t p = 0; (p = s.find(from, p)) != std::string::npos;) {
            size_t n = strlen(from);
            bool lit = (p == 0 || !(isalnum((unsigned char)s[p - 1]) || s[p - 1] == '.' || s[p - 1] == '_')) && (p + n >= s.size() || !(isalnum((unsigned char)s[p + n]) || s[p + n] == '.'));
            if (lit) s.replace(p, n, to);
            p += lit ? strlen(to) : n;
        }
    // a `char *` assigned to a local declared `_UNKNOWN *` (unsigned char * in the MSVC prelude): C++ does not convert it
    {
        std::set<std::string> unk;
        for (const char* decl : { "\n  _UNKNOWN *", "\n  void *" })   // (void * becomes _UNKNOWN * after this pass: MsvcVoidPtr)
            for (size_t p = 0; (p = s.find(decl, p)) != std::string::npos; p += 3) {
                size_t b = p + strlen(decl), e = s.find(';', b);
                if (e != std::string::npos && e - b < 16) unk.insert(s.substr(b, e - b));
            }
        for (auto& v : unk) {
            std::string pat = " " + v + " = (char *)";
            for (size_t p = 0; (p = s.find(pat, p)) != std::string::npos; p += pat.size()) s.replace(p + 4 + v.size(), 8, "(_UNKNOWN *)");
        }
    }
    // FLT_MAX printed %.9g is 3.40282347e+38, a hair over it as a decimal: MSVC 19.16 rejects it (C2177), later ones round it
    for (size_t p = 0; (p = s.find("3.40282347e+38f", p)) != std::string::npos;) {
        bool lit = p == 0 || !(isalnum((unsigned char)s[p - 1]) || s[p - 1] == '.' || s[p - 1] == '_');
        if (lit) s.replace(p, 15, "3.4028234663852886e+38f");
        p += lit ? 23 : 15;
    }
    // dc's over-aligned frame objects `T v __attribute__((aligned(16)));` (GNU syntax, after the declarator: MSVC rejects it,
    // C2146 -- ~6,900 functions dropped from every MSVC build) are `__declspec(align(16)) T v;` (spelled __RM_ALIGN_16)
    static const std::string kAl = std::string(" __attribute__") + "((aligned(";
    for (size_t p = 0; (p = s.find(kAl, p)) != std::string::npos;) {
        size_t q = p + kAl.size(), e = s.find(")))", q);
        size_t bol = s.rfind('\n', p); bol = bol == std::string::npos ? 0 : bol + 1;
        size_t ind = s.find_first_not_of(' ', bol);
        if (e == std::string::npos || ind == std::string::npos || ind > p || e - q > 4) { p = q; continue; }
        std::string n = s.substr(q, e - q);
        s.erase(p, e + 3 - p);
        s.insert(ind, "__RM_ALIGN_" + n + " ");   // rm_prelude_msvc.h: __declspec(align(n)) (a token: the later passes read `align(16)` as a call)
        p = ind;
    }
    // dc's `T f()` (parameters unknown) is `T f(__RM_ANY)` like its prototype: in C++ `()` would be
    // another function, an overload with C++ linkage
    size_t nl = s.find('\n');
    if (nl != std::string::npos && nl >= 2 && s.compare(nl - 2, 2, "()") == 0) s.replace(nl - 2, 2, "(__RM_ANY)");
    s = FlattenDeepBlocks(FlattenElseIfChains(NoReturnEnd(MsvcPointerCasts(FixLines(RenamePseudoOps(SuffixLiterals(MsvcVoidPtr(s))), owordNames), protos))));
    if (calledRecursively) KeepRecursiveReturn(s);
    return s;
}

} // namespace emitall
