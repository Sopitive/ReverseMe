#pragma once
//
// types/Db.h — the whole-program type database: the stable API dc and the emit
// pipeline consume (docs/TYPES.md).
//
//   auto db = types::Db::Load(inputs, err);          // facts from the disk cache, solve (~seconds)
//   const types::Signature* s = db->signature(fnRva);
//   s->params[0].pointee        -> type id of the struct param 1 points to (-1 = not a struct pointer)
//   const types::Field* f = db->fieldAt(typeId, 0x10);
//   db->cName(typeId)           -> "t_Player_SetUnit_a1" / "c_http_stream" / "scenario_struct_definition"
//   db->header()                -> the whole types.h text
//
// Type ids are dense indices into types(); stable within one build of the DB (same
// binary + same facts + same seeds), NOT across binaries. Names are stable as long as
// the names they derive from (function names, RTTI, tagdefs) are.
//
#include "types/Facts.h"
#include "types/Inputs.h"
#include "types/User.h"
#include <memory>
#include <mutex>
#include <string>
#include <map>
#include <unordered_map>
#include <vector>

namespace types {

enum FieldFlags : uint8_t { F_CONFLICT = 1, F_SEED = 2, F_ARRAY = 4, F_BASE = 8 };

struct Field {
    int32_t off = 0;           // byte offset inside the type
    uint32_t size = 0;         // bytes (the dominant access width)
    uint8_t kind = 0;          // K_* bits seen (K_PTR = holds a pointer)
    uint8_t flags = 0;         // F_*
    int pointee = -1;          // K_PTR: type id the pointer targets (-1 = unknown / void*)
    int32_t pointeeDelta = 0;  // ... at this offset inside the pointee (interior pointer)
    uint8_t ptKind = 0, ptSize = 0;   // K_PTR with pointee -1: the scalar it points to (0 = void)
    uint32_t count = 1;        // inline array element count (F_ARRAY), 1 otherwise
    int embedded = -1;         // F_BASE: type id of an embedded base/sub-structure starting here
    uint32_t reads = 0, writes = 0;   // access sites
    std::string name;          // seeded name ("" = field_XX)
    std::string note;          // conflict evidence ("float x3 vs ptr x1", "also :2 at +0x12")
};

struct Type {
    int id = -1;
    std::string name;          // C identifier
    std::string origin;        // "rtti", "tag" (exact tagdefs layout), "tag-partial" (layout stops early), "inferred"
    std::string seed;          // RTTI class / tag struct name the type was anchored to
    uint32_t size = 0;         // extent (max field end, stride, seeded sizeof)
    bool sizeExact = false;    // seeded (tagdefs) or stride-confirmed
    uint32_t stride = 0;       // seen indexed as an array of this element size
    uint32_t tableCount = 0;   // a folded table (DbBuild FoldTable): the type is ONE entry (stride == size), seen this many entries deep
    std::vector<Field> fields; // sorted by offset; overlaps allowed (they print as unions)
    std::vector<std::pair<int, uint32_t>> bases;  // (type id, offset) from RTTI
    uint32_t vtable = 0;       // primary vtable rva (RTTI)
    uint32_t nfns = 0;         // functions that touch it
    std::vector<std::string> evidence;  // a few origins ("param 1 of Player_SetUnit", ...)
    std::vector<std::string> conflicts; // rejected unifications with why
};

// A value's type at a function boundary.
struct ValType {
    uint8_t kind = 0;          // K_INT / K_FLOAT / K_PTR / K_VEC, 0 = unknown/void
    uint8_t size = 8;
    int pointee = -1;          // K_PTR: type id (-1 = void*)
    int32_t delta = 0;         // interior pointer: points at this offset of the pointee
    uint8_t tKind = 0, tSize = 0;     // K_PTR with pointee -1: the scalar it points to ("int *"); 0 = void *
};
struct Signature {
    uint32_t rva = 0;
    ValType ret;               // kind 0 = void
    std::vector<ValType> params;
    bool variadic = false;
};
struct GlobalVar { uint32_t rva = 0; int type = -1; ValType scalar; std::string name; };

struct DbStats {
    size_t functions = 0, analysed = 0, types = 0, fields = 0, seededTypes = 0, conflicts = 0, rejected = 0;
    size_t params = 0, paramsTyped = 0, paramsPtr = 0, paramsStruct = 0, globals = 0;
    double factSeconds = 0, solveSeconds = 0;
};

class Db {
public:
    // Facts (cached) + solve. `fs` may be passed when the caller already holds the facts.
    static std::unique_ptr<Db> Build(const Inputs& in, const FactSet& fs, std::string& err);
    static std::unique_ptr<Db> Load(const Inputs& in, std::string& err, int jobs = 0);

    const std::vector<Type>& types() const { return types_; }
    const Type* type(int id) const { return id >= 0 && id < (int)types_.size() ? &types_[id] : nullptr; }
    const Type* typeByName(const std::string& n) const;
    const Signature* signature(uint32_t fnRva) const;
    const GlobalVar* global(uint32_t rva) const;
    const std::vector<GlobalVar>& globals() const { return globals_; }
    // The field covering [off, off+1) of type id (innermost; nullptr = none).
    const Field* fieldAt(int typeId, int32_t off) const;
    // What dc asks: param `idx` (0-based) of fn -> pointee type (-1 none); field at +off -> its type.
    int paramPointee(uint32_t fnRva, int idx, int32_t* delta = nullptr) const;
    std::string cName(int typeId) const;
    std::string cType(const ValType& v) const;           // "struct t_x *", "float", "__int64", "int *", "void *"
    std::string cFieldDecl(const Field& f) const;        // "float field_10" / "struct t_y *field_18"
    std::string header(bool layoutAsserts = true) const;   // types.h text (emit passes false: see UserHeader.cpp)
    // What types.h actually declares (dc's field syntax must name only these): the header prints
    // overlapping fields as comments, so the declared field covering `off` is the one C can name.
    const Field* declFieldAt(int typeId, int32_t off) const;   // nullptr = gap / outside / not declared
    uint32_t declSize(int typeId) const;                       // sizeof(T) in types.h
    // a folded table's entry size (pointers to it index: `a1[i].field_10`), 0 for every other type
    uint32_t tableStride(int typeId) const { return typeId >= 0 && typeId < (int)types_.size() && types_[typeId].tableCount ? types_[typeId].stride : 0; }
    // C type of one element of f as types.h declares it: "_DWORD", "float", "t_x *", "void *";
    // "" when the field is a byte blob (`_BYTE name[n]`).
    std::string fieldCType(const Field& f) const;
    std::string fieldName(const Field& f) const;               // seeded name or field_XX
    int tlsType() const { return tlsType_; }                   // the module's TLS block (-1 none)
    std::string signaturesText() const;                  // one prototype per line
    const DbStats& stats() const { return st_; }

    // internal (Solve.cpp fills these)
    std::vector<Type> types_;
    std::vector<Signature> sigs_;
    std::vector<GlobalVar> globals_;
    std::unordered_map<uint32_t, int> sigIdx_, globIdx_;
    std::unordered_map<std::string, int> byName_;
    DbStats st_;
    int tlsType_ = -1;
    std::vector<std::vector<int>> decl_;   // per type: indices of the declared (non-overlapping) fields
    std::vector<uint32_t> declSize_;
    void buildDecl();                      // Build calls it last

    // ---- user-supplied types (User.h; DbUser.cpp) -----------------------------------------------
    // attachUser appends the user structs as types of origin "user" (after the solve: the solver
    // never sees them) and keeps the applied types for the printer. Without it nothing changes.
    static constexpr int kUserCt = -1000;  // codes <= kUserCt: a user pointer type that is not `S *`
    void attachUser(std::shared_ptr<const UserStore> u);
    static std::unique_ptr<Db> UserOnly(std::shared_ptr<const UserStore> u);   // no inferred types
    bool hasUser() const { return user_ != nullptr; }
    const UserStore* user() const { return user_.get(); }
    int userSid(int t) const { return user_ && t >= 0 && t < (int)userSid_.size() ? userSid_[t] : -1; }
    int userTid(int sid) const { return user_ && sid >= 0 && sid < (int)userTid_.size() ? userTid_[sid] : -1; }
    const UTy* userParse(const std::string& ctype) const;      // a C type over the user set (cached; nullptr = not one)
    int userCode(const UTy& t) const;                          // the printer's pointer code (type id / kUserCt-i / -1)
    std::string userCType(int code) const;                     // kUserCt-i -> "uint32_t *"
    // applied types; *Text: the C spelling for prototypes (any type), *Code: pointer codes only
    const UTy* userArg(uint32_t fn, int idx) const;
    const UTy* userRet(uint32_t fn) const;
    const UProto* userProto(uint32_t fn) const;       // the prototype as the user/database spells it (names, original type text)
    const UTy* userLocal(uint32_t fn, const std::string& v) const;
    std::string userLocalName(uint32_t fn, const std::string& autoName) const;   // user NAME for a local/arg (vN/aN), or ""
    bool hasLocalNames() const;   // any local/arg has a user name (gates the decompiler rename pass)
    std::string userArgType(uint32_t fn, int idx) const;                             // raw stored arg type text ("" = none)
    std::string userEnumerator(const std::string& typeName, int64_t value) const;   // enum value -> enumerator name ("" = none)
    const UserTypes::UVMethod* userVMethod(const std::string& className, int64_t slot) const;   // class vtable slot -> method (devirt), or nullptr
    bool userHasVMethods() const;   // any class carries virtual-method info (gates the devirt scan)
    const UTy* userGlobal(uint32_t rva, uint32_t* start = nullptr) const;   // the typed global covering rva
    int userTls() const { return userTls_; }                   // Db id of the TLS block struct (-1)
    uint32_t userTlsIndex() const { return user_ ? user_->a.tlsIndex : 0; }
    std::string userSpell(const UTy& t) const { return user_ ? user_->t.spell(t) : ""; }

    // derived argument types of callees nobody typed (User.h FlowTable; `--propagate-types`)
    void setFlow(FlowTable t) { flow_ = std::move(t); flowParsed_.clear(); }
    const FlowTable& flow() const { return flow_; }
    const UTy* flowArg(uint32_t fn, int idx) const;
    std::vector<uint32_t> userSeeds() const;                   // functions with an applied argument type or a prototype
    FlowTable flow_;
    mutable std::map<std::string, const UTy*> flowParsed_;

    std::shared_ptr<const UserStore> user_;
    bool userOnly = false;                 // UserOnly(): no inferred types at all
    std::vector<int> userSid_, userTid_;
    int userTls_ = -1;
    mutable std::map<std::string, std::unique_ptr<UTy>> userParsed_;
    mutable std::vector<std::string> userCts_;
    mutable std::shared_ptr<std::mutex> userMu_ = std::make_shared<std::mutex>();   // the two caches above
};

int RunDbVerb(Inputs& in, const FactSet& fs, const std::string& sub, const std::vector<std::string>& pos,
              const std::string& outPath, bool json, size_t maxN, double tFacts);

} // namespace types
