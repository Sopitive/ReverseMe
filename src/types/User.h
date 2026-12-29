#pragma once
//
// types/User.h — user-supplied types (docs/TYPES.md "User-supplied types").
//
// A user imports a packed C header (or the equivalent JSON) for one build of a binary and
// applies its types to function arguments, returns, globals, locals and the TLS block. The
// set is stored per build (sha256) beside the annotation store and is never touched by the
// solver: the type DB overlays it after the solve (Db::attachUser), and the dc printer reads
// it (dc/EmitUser.cpp). With no user set imported nothing changes anywhere.
//
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace types {

struct UserTypes;

// A C type as written in the user's header: base type + pointer depth.
struct UTy {
    std::string base;          // "uint32_t", "float", "void", or a user struct name (no `struct `)
    int sid = -1;              // base is the user struct/union with this index (-1 = scalar / void)
    int ptr = 0;               // pointer depth
    uint8_t bsize = 0;         // scalar base size in bytes (0 = void or struct)
    bool bfloat = false, bsigned = false;
    bool fnptr = false;        // a function pointer (printed as `void *`)
    bool isPtr() const { return ptr > 0 || fnptr; }
    bool isStructVal() const { return !isPtr() && sid >= 0; }
};

struct UMember {
    std::string name;          // "" = anonymous struct/union member
    uint32_t off = 0;          // byte offset in the enclosing aggregate
    UTy ty;
    std::vector<uint32_t> dims;    // array dimensions (0, 1 or 2)
    int anon = -1;             // anonymous aggregate: index of its UStruct (members reached without a name)
    uint32_t elemSize = 0;     // one element's size
    uint32_t count() const { uint32_t n = 1; for (auto d : dims) n *= d; return n; }
    uint32_t total() const { return elemSize * count(); }
};

struct UStruct {
    std::string name;          // C identifier ("" never: anonymous ones get "<parent>::anon<N>")
    bool isUnion = false, anon = false, defined = false;
    uint32_t size = 0;
    std::vector<UMember> m;    // padding members are dropped (gaps stay gaps)
    std::string base;          // derived type: the first member is `struct <base> base;`
    std::string orig;          // the name the database spells it with when it is not a C identifier (`c_bitstream::s_entry`): readable output shows it
    int line = 0;
};

struct UTypedef { std::string name; UTy ty; std::vector<uint32_t> dims; };
struct UAssert { std::string type, field; uint64_t value = 0; int line = 0; bool offsetOf = false; };

struct UserTypes {
    std::vector<UStruct> structs;
    std::map<std::string, int> byName;
    std::map<std::string, UTypedef> typedefs;
    std::vector<UAssert> asserts;
    // Enumerations degraded to integer typedefs still keep their value->name map here, keyed by the C-safe
    // typedef name (what a parameter/field type resolves to), so a constant passed to an enum-typed slot can
    // print as its enumerator. First enumerator with a given value wins.
    std::map<std::string, std::map<int64_t, std::string>> enums;
    // Virtual methods recovered from the PDB, keyed by class C name -> vtable byte offset -> method. Lets the
    // decompiler turn an indirect vtable call `(*(this->vtbl + slot))(this, ...)` into `Class::method(this, ...)`
    // and trim the spurious extra arguments dc guesses down to the method's real arity (nargs, incl. `this`).
    struct UVMethod { std::string name, proto; int nargs = -1; };
    std::map<std::string, std::map<int64_t, UVMethod>> vmethods;
    std::string source;        // file the set was imported from

    // enumerator name for (C typedef name, value), or nullptr.
    const std::string* enumerator(const std::string& name, int64_t value) const {
        auto it = enums.find(name); if (it == enums.end()) return nullptr;
        auto jt = it->second.find(value); return jt == it->second.end() ? nullptr : &jt->second;
    }
    // virtual method at (class C name, vtable byte offset), or nullptr.
    const UVMethod* vmethod(const std::string& cls, int64_t slot) const {
        auto it = vmethods.find(cls); if (it == vmethods.end()) return nullptr;
        auto jt = it->second.find(slot); return jt == it->second.end() ? nullptr : &jt->second;
    }
    int find(const std::string& n) const { auto it = byName.find(n); return it == byName.end() ? -1 : it->second; }
    uint32_t sizeOf(const UTy& t) const;           // one value of t (pointer 8, struct its size)
    // "struct s_x *", "s_x**", "const uint32_t *", "float" against this set (typedefs, stdint, structs)
    bool parseType(const std::string& text, UTy& out, std::string& err) const;
    std::string spell(const UTy& t) const;         // C spelling: "s_x *", "uint32_t", "void *"
    bool empty() const { return structs.empty() && typedefs.empty(); }
};

// A prototype as the user (or an imported database) spells it: the names and the original type text,
// kept for the printed signature. The typing itself is `args` / `rets`. An empty text = as dc says.
struct UProto {
    std::string name;                       // the function's name as written ("c_bitstream::write", display only)
    std::string cc;                         // "__fastcall", "__cdecl" ... ("" = unknown)
    std::string ret, retC;                  // return type: as the database spells it / compilable spelling ("void")
    std::vector<std::string> pname;         // parameter names ("" = none)
    std::vector<std::string> ptext, pctext; // parameter types: as the database spells them / compilable spelling
    bool variadic = false, noret = false;   // noret: the database marks the function __noreturn
};

// What the user applied to the binary. Keys are rvas; arg indexes are 0-based.
struct UApplied {
    std::map<uint32_t, UProto> protos;
    std::map<std::pair<uint32_t, int>, std::string> args;
    std::map<uint32_t, std::string> rets, globals;
    std::map<std::pair<uint32_t, std::string>, std::string> locals;   // (fn, "v3") -> TYPE
    std::map<std::pair<uint32_t, std::string>, std::string> localNames;   // (fn, "v3"/"a1") -> user NAME override
    uint32_t tlsIndex = 0;     // rva of the TLS index cell (0 = no TLS rule)
    std::string tlsType;       // "s_tls *"
    size_t size() const { return args.size() + rets.size() + globals.size() + locals.size() + localNames.size() + protos.size() + (tlsIndex ? 1 : 0); }
};

// The whole per-build set.
struct UserStore {
    std::string sha256, module;
    UserTypes t;
    UApplied a;
    bool empty() const { return t.empty() && a.size() == 0; }
};

// ---- layout queries (UserResolve.cpp): what is at [struct + off]? -------------------------------
struct UHit {
    enum Kind { Exact, Inside, Gap, Past } k = Gap;
    std::string path;          // named member path: "objects[3].position.x" (anonymous members add nothing)
    UTy ty;                    // the leaf element's type (Exact / Inside)
    int64_t leafOff = 0;       // offset of the leaf element in the outer struct
    uint32_t leafSize = 0;     // the leaf element's size
    int64_t inner = 0;         // off - leafOff (Inside)
    bool isStruct = false;     // the leaf is a struct value (stopAtStruct, or an access wider than it)
};
// An access of `size` bytes (fl: floating point) at `off` of struct sid. stopAtStruct: an offset that
// starts a struct-valued member resolves to that member (for `&p->member`), not to its first field.
UHit UResolve(const UserTypes& u, int sid, int64_t off, uint32_t size, bool fl, bool stopAtStruct = false);
// An array member of sid whose element size is `stride`, reached at `off` (the array start, or inside
// its first element): path to the array ("quotas", "sub.items") and the offset inside one element.
bool UArrayAt(const UserTypes& u, int sid, int64_t off, uint32_t stride, std::string& path, UTy& elem, int64_t& inner);

// ---- C subset parser (UserParse*.cpp) ---------------------------------------------------
// Diagnostics are "line N: text". Returns false (with err) on a syntax error.
bool ParseUserHeader(const std::string& text, UserTypes& out, std::vector<std::string>& diags, std::string& err);
// Checks _Static_assert / HR_ASSERT_SIZE / offsetof asserts against the computed layout.
// Returns the number checked; mismatches are appended to `bad`.
size_t CheckUserAsserts(const UserTypes& u, std::vector<std::string>& bad);

// ---- JSON (UserJson.cpp) ------------------------------------------------------------------
bool ParseUserTypesJson(const std::string& text, UserTypes& out, std::vector<std::string>& diags, std::string& err);
std::string UserTypesJson(const UserTypes& u);
std::string UserAppliedJson(const UApplied& a);
bool ParseUserAppliedJson(const std::string& text, UApplied& a, std::string& err);

// ---- C output (UserHeader.cpp) --------------------------------------------------------------
// The user set as a packed C header that imports back to the same layout (`_pad_<hex>` gaps).
std::string UserHeaderText(const UserTypes& u, bool standalone, bool layoutAsserts = true);

// ---- derived argument types (UserFlow.cpp): `func --propagate-types` ------------------------------
// (callee rva, argument index) -> the user pointer type its callers pass, found by running the printer over the
// functions the user typed and everything their typed pointers reach. Stored beside the store as <sha16>.flow.json,
// stamped with the checksum of the types + applied files it was computed from (a stale file is ignored).
typedef std::map<std::pair<uint32_t, int>, std::string> FlowTable;
std::string UserFlowStamp(const std::string& dir, const std::string& sha256);                    // checksum of types.json + applied.json
bool LoadUserFlow(const std::string& dir, const std::string& sha256, FlowTable& out);           // false: none, or stale
bool SaveUserFlow(const std::string& dir, const std::string& sha256, const FlowTable& t, const std::string& note, std::string& err);

// ---- the store (UserStore.cpp): <dir>/<sha16>.types.json and <sha16>.applied.json ---------
bool LoadUserStore(const std::string& dir, const std::string& sha256, UserStore& out, std::string& err);
bool SaveUserTypes(const std::string& dir, const UserStore& s, std::string& err);
bool SaveUserApplied(const std::string& dir, const UserStore& s, std::string& err);

} // namespace types
