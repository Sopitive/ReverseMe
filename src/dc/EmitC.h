#pragma once
// dc/EmitC.h — C printer state shared by EmitExpr.cpp (expressions) and
// Emit.cpp (declarations, statements, AST).
#include "dc/Dc.h"
#include "dc/Struct.h"
#include "types/User.h"
#include <map>
#include <set>
#include <unordered_map>
#include <string>
#include <vector>

namespace dc {

// A readable byte-offset tail: " + 0xNN" / " - 0xNN" (hex bytes). Surfaces a clean field offset
// (`*(T *)((char *)p + 0x60EF8)`, `(char *)p + 0x34240`) instead of a disguised element index,
// in the readable decompile path only (never compilable/emit output -- see CPrinter::castArgs).
inline std::string ByteOffTail(int64_t k) {
    unsigned long long a = (unsigned long long)(k < 0 ? -k : k);
    static const char* H = "0123456789ABCDEF";
    std::string h; do { h = std::string(1, H[a & 0xF]) + h; a >>= 4; } while (a);
    return (k < 0 ? " - 0x" : " + 0x") + h;
}

struct WebInfo {
    std::string name;
    std::string type;
    uint8_t width = 8;         // value width in bytes
    bool isFloat = false;
    bool isParam = false;
    bool isBool = false;
    int unsignedVotes = 0, signedVotes = 0;
    bool used = false;
    int order = 1 << 30;       // first appearance (for numbering)
    bool laneOnly = false;     // an xmm web read only through its low lane: 16-byte defs print as that lane
    int seq = 0;               // renamed local: its original vN number (declaration order)
    char vdom = 'p';           // 16-byte float webs: 'p' __m128, 'd' __m128d, 'i' __m128i
};

struct RecField { int64_t off = 0; int64_t size = 0; bool fl = false; bool arr = false; std::string name; };   // arr: a _BYTE gap array
struct StackVar { int64_t lo = 0, hi = 0; std::string name; bool used = false; bool isParam = false;
                  bool isVa = false;
                  std::vector<RecField> rec;   // planFrameRecords: the region as a struct of its accessed fields (empty: a _BYTE array)
                  uint8_t el = 0; bool elFl = false;   // planFrameRecords: no struct, but an array of T (el bytes; float / double when elFl) instead of _BYTE
                };   // isVa: the variadic arguments' area, a `va_list` set by va_start   // isParam: a stack parameter whose address escapes

class CPrinter {
public:
    CPrinter(Decompiler& d, Function& f) : dec(d), fn(f) {}
    Decompiler& dec;
    Function& fn;
    std::map<int, WebInfo> webs;            // web id -> info
    std::vector<StackVar> stackVars;        // escaped frame regions
    std::map<int64_t, int> homedParam;      // a register parameter's home slot printed as the parameter (EmitVars): offset -> its entry var
    std::vector<char> gotoT;
    bool voidCall = false;                  // the call being printed discards its result
    const Expr* hvaWhole = nullptr;         // an HVA call printed whole (Emit.cpp unpacks its rows): no `.r[0]`
    bool noStrLit = false;                  // printing the base of an indexed table: a global whose bytes read as a short string is still the table, not a literal
    bool calleeAddr = false;                // printing the address an indirect call loads its target from: byte offsets (the vtable slot), no element steps
    bool castArgs = false;                  // DecompileOptions::compilable
    bool annotateRecords = false;           // `&off_X /* "s1", "s2" */` for data records that point at strings

    void analyzeVars();                      // names + types (EmitExpr.cpp)
    void planFrameRecords();                 // escaped frame regions whose accesses are whole fields print as structs (EmitVars.cpp)
    const RecField* recField(const StackVar& sv, int64_t off) const;
    std::string expr(const EP& e, int minPrec = 0, bool floatCtx = false);
    std::string lvalue(int var);
    std::string typeName(uint8_t size, bool isFloat, bool isUnsigned = false, bool isBool = false) const;
    std::string memType(uint8_t size, bool isFloat) const;
    std::string fnName(uint32_t rva) const;
    const Summary* memWrapper(uint32_t rva) const;
    std::string calleeName(uint32_t rva) const;   // like fnName, but a pure import-thunk prints as the import it forwards to (memset/memcpy/...)
    std::string vNote(uint64_t ip, bool named) const;   // ` /* devirt: ... */` for a call site the class-hierarchy analysis resolved or narrowed (EmitVars.cpp)
    std::string dataName(uint32_t rva, uint8_t size, bool isFloat = false) const;   // isFloat: flt_/dbl_ auto names
    std::string constant(uint64_t v, uint8_t size) const;
    const WebInfo* web(int var) const;
    // C typing of printed values: dc's values are integers, but some atoms print as C pointers
    // (`&g`, `"str"`, `&v3`, an array, a function name). isPtr says an expression prints as one;
    // intExpr wraps such a value in `(__int64)` where C needs an integer (assignment to an
    // integer variable, a store, a return, bitwise/multiplicative operands).
    bool isPtr(const EP& e) const;
    bool isBytePtr(const EP& e) const;   // a pointer whose arithmetic is byte-granular
    std::string intExpr(const EP& e, int minPrec = 0);
    std::string bitsExpr(const EP& x);   // a float value's bits as an integer (COERCE_UNSIGNED_INT)
    std::string addrExpr(const EP& a, int minPrec);   // an address: a float-typed value is its bits (C casts no double to a pointer)
    // SSE (EmitExpr.cpp, "SSE"): dc's `_mm_<mnemonic>` intrinsics print as the real <immintrin.h>
    // intrinsics with their vector types; domain casts (`_mm_castsi128_ps`) where the code mixes.
    static const char* sseArgDomains(const EP& e);         // p/d/i for vector operands, n for an immediate
    char vecDom(const EP& e) const;                        // natural domain p/d/i, 'x' adapts (memory, zero), 0 not a vector
    std::string vecExpr(const EP& e, char want);           // e as a vector of domain `want`
    std::string laneExpr(const EP& x, uint8_t size, int& prec);   // low float/double lane of a vector
    std::string sseCall(const EP& e, int& prec);           // empty when the intrinsic isn't in the table
    std::string wideArg(const EP& x);   // a widened integer argument of a K&R callee, cast to 64 bits
    std::string knownCall(const std::string& callee, const EP& e, int& prec);   // CRT/compiler intrinsics with real prototypes
    bool isWideVar(const EP& e) const;
    bool floatish(const EP& e) const;                      // prints as a float/double/vector value                     // a 16-byte vector variable
    std::string undefVar(const std::string& type);         // an uninitialised local standing for an undefined value
    std::map<std::string, std::string> undefVars;          // type -> name
    bool isUnsignedExpr(const EP& e) const;
    // Strings a read-only record at rva points to (its leading pointer fields), e.g. an assert
    // record {expr, file, line}. Empty when the first field is not a pointer to a string.
    std::vector<std::string> recordStrings(uint32_t rva) const;
    // a frame slot the function stores exactly one constant data address to (a record pointer the compiler spilled ahead of its
    // use): that address's rva, 0 when there is none
    uint32_t slotConstRecord(int64_t off);
    std::map<int64_t, uint32_t> slotRec_; bool slotRecBuilt_ = false;

    // ---- the type DB (EmitTypes.cpp; inert when dec.typeDb is null) ----
    const types::Db* tdb = nullptr;
    std::map<int, int> webTy;                 // web -> struct type id its variable points to
    std::map<int, std::string> webCT;         // web -> C pointer type of the variable ("T *", "void *", "char *")
    std::string retC;                         // the function's pointer return type ("" = as dc says)
    std::string ptrLoadT;                     // ... as this pointer type
    bool ptrLoad = false;                     // convTo -> MemRef: print the next 8-byte load as `*(void **)addr`
    bool lite = false;                        // no type DB: scalar pointer typing only (PtrParams.cpp, typeVars)
    void typeVars();                          // after analyzeVars: param/return/field/copy propagation
    void nameUserVars();                      // apply user NAME overrides for locals/args (after typeUserVars)
    int webStruct(int var) const;             // struct type of a variable (-1)
    int structOf(const EP& e) const;          // struct type id the printed expression points to (-1)
    // e = base + idx * S + k with base a pointer to a folded table type of entry size S (types::Db::tableStride); idx may be
    // null (a constant offset). The entry is idx + floor(k / S), the field offset k mod S.
    bool tableIndex(const EP& e, EP& base, EP& idx, int64_t& k, int& bt) const;
    mutable int tableDepth_ = 0;   // tableIndex -> structOf -> (a load's base) -> tableIndex: bounded (haloreach --types: 1,374 stack overflows without)
    bool tableEntry(const EP& base, const EP& idx, int64_t k, int bt, std::string& entry, int64_t& in);   // "base[i + n]", in = k mod stride
    // Devirtualize an indirect vtable call for display: resolve the receiver's static class (type DB) and
    // vtable slot, name it `Class::method` from the PDB virtual-method map, and give the method's real arity
    // (this + explicit params) so the spurious tail args dc guesses can be dropped. EmitExpr.cpp.
    EP chaseVarDef(const EP& e) const;         // Op::Var -> its single SK::Assign value (sees through spill temporaries), else e
    bool devirtVCall(const EP& target, std::string& outName, int& outNargs) const;
    void buildVarDef() const;                  // populate varDef_ (var id -> single defining value)
    void buildDevirtDead() const;              // mark vars that only fed a devirtualized call's dropped target/args
    bool isDevirtDead(int var) const { buildDevirtDead(); return devirtDead_.count(var) != 0; }   // its assign + decl are suppressed
    mutable std::map<int, EP> varDef_;        // var id -> its single defining SK::Assign value (lazy)
    mutable bool varDefBuilt_ = false;
    mutable std::set<int> devirtDead_;        // vars whose every use was dropped by devirtualization (print-time DCE)
    mutable bool devirtDeadBuilt_ = false;
    std::string ptrCType(const EP& e) const;  // C pointer type of the printed expression ("" = not one)
    std::string ptrCTypeImpl(const EP& e) const;
    mutable std::unordered_map<const Expr*, std::pair<EP, std::string>> ctMemo;   // holds the node: no address reuse   // ptrCType of Add/Sub nodes (cleared when typing changes)
    // *(T *)(p + k) with p a struct pointer and a declared field of the access's kind/width at k:
    // `p->field` (sgn: `(int)p->field`). False = print the cast form. lvType: the field's C type.
    bool fieldMem(const EP& addr, uint8_t size, bool fl, bool sgn, std::string& out, int& prec, std::string* lvType = nullptr);
    bool elemMem(const EP& addr, uint8_t size, bool fl, bool sgn, std::string& out, int& prec, bool matchOnly = false);   // p[n] on a scalar pointer (lite)
    std::string fieldLvType(const EP& addr, uint8_t size, bool fl) const;   // "" unless a field lvalue
    bool fieldAddr(const EP& e, std::string* out, int* prec);               // p + k -> &p->field
    std::string convTo(const std::string& ctype, const EP& v, int minPrec); // v as a value of pointer type ctype
    int64_t elemStep(const EP& e, EP& p, EP& n, bool typeOnly = false) const;                      // p + k on a scalar pointer, k a multiple of the element size: the element count (0 = no)
    int ptrElemBytes(const EP& p) const;                                                           // size in bytes of the pointee C type of `p` (0 = unknown); for the readable byte-offset form
    std::string webCType(int var) const;      // "T *" for a typed variable, ""

    // ---- user-supplied types (EmitUser.cpp; inert unless tdb->hasUser()) ----
    struct UAcc {              // *(T *)addr or an address, resolved against the user's layouts
        int kind = 0;          // 1 base->path, 2 global.path, 3 *p / p[i] (scalar pointee), 4 the TLS block, 5 base[i].path,
                               // 6 base + n (an address n whole elements away)
        EP base, idx;          // root pointer / variable index (null = none)
        uint32_t global = 0;   // kind 2: the global's rva
        int64_t konst = 0;     // kind 3: constant element index
        std::string path;      // member path after the root ("" = the root object itself)
        types::UTy leaf;       // the lvalue's type (the addressed object's for an address)
        bool exact = true;     // false: a cast of the leaf at `inner`
        int64_t inner = 0;
    };
    bool uPtr(const EP& e, types::UTy& t) const;                  // e is a pointer of user type t (t.ptr >= 1)
    bool uResolve(const EP& addr, uint8_t size, bool fl, bool address, UAcc& a) const;
    std::string uText(const UAcc& a, int& prec);                  // the designator: p->a.b[i], g.x, *p, tls
    bool userMemRef(const EP& addr, uint8_t size, bool fl, bool sgn, std::string& out, int& prec, bool sgnExplicit = false);
    int userLoadSign(const EP& load) const;                       // a load printed as a user field: 1 signed, 2 unsigned, 0 other
    bool userAddr(const EP& e, std::string* out, int* prec);      // &p->member, &base[i], &g.member
    std::string userPtrCType(const EP& e) const;                  // "" = not a user-typed pointer
    void typeUserVars(std::set<int>& fixed);
    // ---- declared signatures and Hex-Rays-style names (EmitSig.cpp; readable output of a build with user prototypes) ----
    const types::UProto* uproto() const;                          // the function's user prototype (null: compilable output / none)
    bool userScalarArg(uint32_t callee, size_t idx) const;        // the user gave this parameter a non-pointer type: dc's pointer guess for it is off
    bool userScalarRet(uint32_t callee) const;                    // ... the return
    void typeParamsFromCalls();                                   // an untyped parameter passed to a user-typed callee parameter takes its type
    void observeFlow(std::map<std::pair<uint32_t, int>, std::map<std::string, int>>& obs);   // PropagateTypes: user pointer types passed to callees
    std::string userDisplay(const std::string& type) const;       // readable output: a sanitised user struct name back to the database's spelling (`C::s_entry`)
    void applyUserNames(bool nameLocals);                         // parameter names, locals named after members / callee parameters
    std::string userSignature();
    bool voidPtrMem(const EP& addr, uint8_t size, bool fl, bool sgn, std::string& out, int& prec);   // *((T *)p + n) through a `void *` variable                                  // "ret __fastcall name(params)" ("" = dc's own)                      // `types <m> set-local` overrides (typeVars)

private:
    std::string exprP(const EP& e, int& prec, bool floatCtx);
    std::string stackAddr(int64_t off, int& prec);
};

std::string QuoteC(const std::string& s, bool wide);
std::string UserScalarText(const types::Db& db, const types::UTy* t, uint8_t size, bool fl);   // Emit.cpp
std::string CIdent(const std::string& name);
void UserVoidFix(Decompiler& d, Function& fn);   // EmitSig.cpp: a declared `void` return; calls whose result nothing reads
void SetEmitAddr32(bool v);   // EmitTypes.cpp: 32-bit-address target (PPC) -> see through ZExt8(Low4(p)) address masking
EP UnwrapAddr32(const EP& e);  // EmitTypes.cpp: strip that masking off an address base (no-op unless SetEmitAddr32(true))
bool EmitAddr32();            // EmitTypes.cpp: true on a 32-bit-address (PPC) emit
// A value this wide can hold a pointer: 8 on x64, also 4 on a 32-bit-address image. Pointer typing stays
// EVIDENCE-gated (a pointer field / pointer-returning callee / pointer param), so a bare 4-byte int is
// never made a pointer; x64 (EmitAddr32()==false) is identical to the old `size == 8`.
inline bool IsPtrSize(uint8_t sz) { return sz == 8 || (sz == 4 && EmitAddr32()); }

} // namespace dc
