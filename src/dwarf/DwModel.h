#pragma once
// dwarf/DwModel.h -- names, types, functions and variables out of the DWARF entries. Used by the `dwarf` command, the
// importer and the address lookup. Works unit by unit; what stays in memory for the whole file is one small record per
// distinct type name (to tell apart different types that share a name).
#include "dwarf/DwRead.h"
#include <list>
#include <unordered_set>

namespace rmdwarf {

// Spelling of a type: as the source has it, or in words the importer's type mapper knows, with the size in them
// (`long` is 8 bytes on Linux and 4 in the mapper's vocabulary).
enum class Style { Source, Import };

struct MemberInfo {
    std::string name; Ref type = kNone; int64_t off = 0; uint64_t size = 0;
    bool bit = false, base = false, dynamic = false /* place known only at run time (virtual base) */, flexible = false; int bitOff = 0, bitSize = 0;
    std::string when;                        // Rust enum: present when the discriminant has this value
};
struct MethodInfo { std::string name; int64_t slot = 0; Ref fn = kNone; };
struct TypeInfo {
    uint16_t tag = 0; std::string name; uint64_t size = 0; bool sized = false, declared = false;
    std::vector<MemberInfo> members; std::vector<MethodInfo> methods;
    std::vector<std::pair<std::string, int64_t>> values; Ref under = kNone; bool enumClass = false;
};
struct Place {                               // where a variable is
    enum Kind { None, Reg, Cfa, Base, Addr, Tls, Const, Other } k = None;
    int reg = -1; int64_t off = 0; uint64_t addr = 0; bool always = true; std::string text;
};
struct VarInfo { std::string name; Ref type = kNone, die = kNone; Place at; bool param = false; };
struct FuncInfo {
    std::string name, linkage, file; Ref die = kNone, ret = kNone; uint64_t lo = 0, hi = 0; std::vector<Range> parts; uint32_t line = 0;
    bool external = false, variadic = false, noReturn = false, changed = false /* DW_CC_nocall: not callable like its declaration */, method = false, prototyped = true, untyped = false /* -g1: parameters and types were not recorded */, rust = false, cxx = false;
    std::vector<VarInfo> params, locals;
};
struct GlobalInfo { std::string name, linkage; Ref type = kNone; uint64_t va = 0; bool external = false, tls = false, placed = false; };
struct Frame { std::string name, file; uint32_t line = 0; uint64_t offset = 0; bool inlined = false; };

class Model {
public:
    Dwarf& d; size_t conflicts = 0, tooDeep = 0;
    explicit Model(Dwarf& x) : d(x) {}

    struct Ent { uint32_t off, parent; uint16_t tag; };                // off from the unit's start; parent: index, ~0 = the unit
    struct Index { uint32_t space = 0; uint64_t at = 0; std::vector<Ent> v; std::unordered_map<uint32_t, std::string> scope; std::unordered_map<uint32_t, std::string> names; std::unordered_map<uint32_t, uint32_t> byTypedef; bool typedefs = false; std::unordered_set<std::string> tags; bool tagged = false, typed = false; LineHead line; int lineState = 0; };
    std::shared_ptr<Index> index(Unit& u);                             // types, functions, variables and namespaces of a unit

    std::string nameOf(Ref r);                                         // qualified; a second layout under one name gets `__2`
    std::string spell(Ref type, Style s = Style::Source, const std::string& inner = "");     // a declaration of `inner`; kNone = void
    uint64_t sizeOf(Ref type);
    Ref strip(Ref type);                                               // through typedefs and qualifiers
    bool type(Ref r, TypeInfo& t);                                     // struct, union, enum
    bool function(Unit& u, Die& e, FuncInfo& f, bool withLocals);      // false: no machine code here
    bool variable(Unit& u, Die& e, GlobalInfo& g);
    bool declaration(Ref fn, FuncInfo& f);                             // name, result and parameters only
    std::string prototype(const FuncInfo& f, Style s = Style::Source, bool names = true);
    // typedefs the Import style referred to or met, name -> target. Filled by spell().
    std::map<std::string, std::string> typedefs; std::unordered_set<std::string> typedefClash;
    std::unordered_set<Ref> unnamedUsed;                               // types without a name that Import spellings refer to

    // address -> the function and what is inlined there, innermost first
    std::vector<Frame> frames(uint64_t va, bool fullPath);
    std::string regName(int r) const;
    std::string importName(const std::string& n);                      // a type name the mapper's tokenizer keeps in one piece
private:
    std::unordered_map<const Unit*, std::pair<std::shared_ptr<Index>, std::list<const Unit*>::iterator>> cache_; std::list<const Unit*> lru_; size_t cached_ = 0;
    std::unordered_map<std::string, std::vector<uint64_t>> layouts_; std::unordered_map<std::string, std::string> safe_; std::unordered_set<std::string> safeUsed_;
    struct Span1 { uint64_t lo, hi; size_t unit; }; std::vector<Span1> where_; bool whereDone_ = false;
    struct Lines { std::vector<Row> rows; LineHead head; }; size_t lineUnit_ = (size_t)-1; Lines lines_; std::vector<size_t> noRange_;
    int find(Index& x, uint32_t off) const;
    std::string scopeOf(Unit& u, uint64_t off, int depth = 0);
    std::string plain(Unit& u, const Die& e, int depth = 0);           // the qualified name without the layout number
    uint64_t layoutHash(Unit& u, const Die& e);
    bool via(Unit& u, const Die& e, uint16_t at, Unit*& ou, Attr& a);  // also through abstract_origin / specification
    Place place(Unit& u, const Attr& a, uint64_t at, const Place* frame);
    Place expr(Unit& u, Cur c, const Place* frame);
    void spellInto(Ref r, Style s, std::string& inner, int depth, std::string& out);
    void body(Unit& u, const Die& e, FuncInfo& f, const Place& frame, int depth);
    std::string source(Unit& u, uint64_t file, bool full);
    bool inlineAt(Unit& u, const Die& e, uint64_t va, std::vector<Frame>& out, std::vector<std::pair<uint64_t, uint32_t>>& calls, int depth);
    std::string fnName(Unit& u, const Die& e);
    void members(Unit& u, const Die& e, TypeInfo& t, const std::string& when, int depth);
};

}  // namespace rmdwarf
