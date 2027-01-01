#pragma once
// il2cpp/Layout.h -- C structs for C# classes: the program's own field offsets where it has them, the runtime's rules
// (the whole parent first, then each field at its natural alignment) for generic classes with given types.
#include "Il2cpp.h"
#include <map>
#include <set>

namespace il2cpp {

struct Ty { Kind k = Void; int32_t cls = -1; bool ref = false; std::vector<Ty> a; };            // a type with every generic parameter filled in; a: arguments, or the element
struct CMember { std::string name, type, cs; uint32_t off = 0, size = 0, count = 0; };           // cs: the C# type; count: elements of an array
struct CStruct { std::string name, title; uint32_t size = 0, align = 1; bool ok = true; std::vector<CMember> members; };
struct CText { std::string text; uint32_t size = 0, align = 1; std::string needs; };             // size 0: not known; needs: a struct held by value

class Layouts {
public:
    explicit Layouts(const Program& q) : p(q) {}
    using Env = std::vector<Ty>;
    Ty resolve(const Type& t, int32_t cls, const Env* c, const Env* m, int32_t method = -1, int depth = 0) const;   // cls, method: whose generic parameters c and m fill
    Env list(uint64_t args) const;                                 // a generic argument list
    Ty of(int32_t cls) const { Ty t; t.cls = cls; auto& c = p.classes[cls]; t.k = c.isValue() ? ValueType : c.ns == "System" && c.outer < 0 && c.name == "Object" ? Object : c.ns == "System" && c.outer < 0 && c.name == "String" ? String : Class; return t; }
    CText text(const Ty& t);                                       // as a C field / argument; queues the structs it points to
    std::string name(const Ty& t);
    const CStruct& layout(const Ty& t);
    void want(const Ty& t);
    std::vector<const CStruct*> finish();                          // everything wanted, held-by-value structs before their holders
    std::string record(const Ty& t);                               // the runtime's record of a class: static fields, virtual methods; "" = nothing known in it
    bool natural(int32_t cls, std::vector<uint32_t>& offsets);     // offsets by the rules alone (to check them against the program's)
private:
    const Program& p; std::map<std::string, std::string> names; std::set<std::string> used; std::map<std::string, CStruct> done; std::vector<Ty> queue; std::set<std::string> queued, busy; std::vector<const CStruct*> order; std::set<std::string> placed;
    std::string key(const Ty& t) const;
    std::string plain(const Ty& t) const;
    std::string cs(const Ty& t) const;
    std::map<std::string, std::string> records; std::vector<Ty> pending;
    void build(const Ty& t, CStruct& s, bool rules);
    void describe(const Ty& t);
    void place(const CStruct& s);
};

} // namespace il2cpp
