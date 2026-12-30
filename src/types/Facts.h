#pragma once
//
// types/Facts.h — per-function type facts (the input of the whole-program type DB).
//
// One FnFacts per function, extracted from dc's final SSA IR (Extract.cpp). The
// facts are written in function-local coordinates: a TERM is an abstract pointer
// value of the function (a parameter, a call's return, a global's address, a value
// loaded from a field of another term, a frame slot's address, an array element),
// and every fact says what the function does with a term:
//
//   Access   [term + off] is read/written with this size and kind
//   Arg      arg i of call site s is (term + delta)
//   Eq       the value loaded at term `a` is the pointer (term b + delta)  (a store of a
//            pointer into a field, a phi of two pointers, ...)
//   CStore   [term + off] = &global  (vtable installs; function-pointer tables)
//   Ret      the function returns (term + delta)
//
// Terms form a tree: Load/Elem point at a parent term with a smaller index, so a
// term never refers forward. The solver (Solve.cpp) maps terms to type variables.
//
#include <cstdint>
#include <string>
#include <vector>

namespace types {

enum class TK : uint8_t {
    Param = 0,     // a = parameter index (positional slot)
    CallRet = 1,   // a = call-site index (FnFacts::sites)
    Global = 2,    // a = rva of the global (the pointer is &global)
    Load = 3,      // a = parent term, b = offset: the 8-byte value read from [parent + b]
    Stack = 4,     // b = frame offset of a slot whose address is taken
    Elem = 5,      // a = parent term, b = offset of the array in the parent, c = stride
    Tls = 6,       // the module's TLS block (gs:[0x58][tls_index])
};

// value-kind bits (an access may carry several: conflicting evidence is kept)
enum : uint8_t { K_INT = 1, K_FLOAT = 2, K_PTR = 4, K_VEC = 8, K_SIGNED = 16, K_CODE = 32 };

// term use bits
enum : uint8_t { U_DEREF = 1, U_ARITH = 2, U_CMPK = 4, U_PASSED = 8, U_STORED = 16, U_RETURNED = 32, U_CALLED = 64 };

struct Term {
    TK k = TK::Param;
    uint8_t use = 0;       // U_* bits (how the function uses the value)
    uint32_t a = 0;
    int64_t b = 0;
    uint32_t c = 0;
    bool operator==(const Term& o) const { return k == o.k && a == o.a && b == o.b && c == o.c; }
};

struct Access { uint32_t term; int32_t off; uint8_t size; uint8_t kind; uint8_t write; };
struct Site {
    uint32_t target = 0;       // direct callee rva (0 = indirect / import)
    uint32_t ip = 0;           // call-site rva
    uint32_t import = 0;       // IAT slot rva (import calls), else 0
    int32_t vtTerm = -1;       // indirect call through [[vtTerm + vtOff] + slot]: the object term
    int32_t vtOff = 0;         // offset of the vtable pointer inside the object
    int32_t vslot = -1;        // byte offset of the slot in the vtable
    uint8_t nargs = 0;
};
struct Arg { uint32_t site; uint8_t idx; uint8_t kind; uint32_t term; int32_t delta; };
struct Eq { uint32_t a; uint32_t b; int32_t delta; };
struct CStore { uint32_t term; int32_t off; uint32_t value; };
struct Ret { uint32_t term; int32_t delta; };
struct CArg { uint32_t site; uint8_t idx; uint64_t value; };   // integer constant argument (first 4 slots)
struct ParamKind { uint8_t size = 8; uint8_t isFloat = 0; };

struct FnFacts {
    uint32_t rva = 0;
    uint8_t ok = 0;            // 1 = dc analysed it
    uint8_t retSize = 0, retFloat = 0, variadic = 0;
    uint32_t ninsns = 0;
    std::vector<ParamKind> params;
    std::vector<Term> terms;
    std::vector<Access> acc;
    std::vector<Site> sites;
    std::vector<Arg> args;
    std::vector<Eq> eqs;
    std::vector<CStore> cst;
    std::vector<Ret> rets;
    std::vector<CArg> cargs;
};

// ---- extraction (Extract.cpp) ----------------------------------------------------
}  // namespace types
namespace dc { class Decompiler; struct Summary; }
namespace types {
// Analyse one function with dc and extract its facts. Must run on dc::OnBigStack.
// `sum` (optional) receives the function's own dc summary (what callers need).
bool ExtractFacts(dc::Decompiler& d, uint32_t rva, FnFacts& out, std::string& err, dc::Summary* sum = nullptr);

// ---- (de)serialisation (FactCache.cpp) ---------------------------------------------
void PutFacts(std::vector<uint8_t>& b, const FnFacts& f);
bool GetFacts(const uint8_t*& p, const uint8_t* end, FnFacts& f);

// Whole-binary facts, cached on disk (<cache>/<sha16>.tyfacts; header = sha256 of the
// binary + identity of the tool build, as the index and the dc summary cache).
struct FactSet {
    std::vector<FnFacts> fns;            // sorted by rva
    double seconds = 0;                  // extraction wall time (0 = from cache)
    bool fromCache = false;
    const FnFacts* find(uint32_t rva) const;
};
struct ExtractOptions {
    int jobs = 0;                        // 0 = hardware threads (forked workers)
    bool noCache = false;
    bool anyBuild = false;               // accept a cache written by another tool build (solver-only work)
    bool verbose = false;
    uint32_t sample = 0;                 // >0: only every Nth function (debug)
    std::vector<uint32_t> only;          // non-empty: just these functions (no cache)
};
// Call-graph SCC levels (g[i] = callee indices): leaves 0, callers above their callees.
std::vector<int> SccLevels(const std::vector<std::vector<int>>& g);
bool LoadOrExtract(const std::string& pePath, const std::string& cacheDir, const ExtractOptions& o, FactSet& out, std::string& err);
// The cache file answers for this build and tool (header check only); stamp = "size:mtime:count".
bool FactsCached(const std::string& sha64, const std::string& cacheDir, bool anyBuild, std::string* stamp = nullptr);

} // namespace types
