#pragma once
// il2cpp/Il2cpp.h -- Unity IL2CPP programs: C# compiled to native code, with every class, method, field and text
// described in global-metadata.dat. The two tables that tie those to addresses are found in the program by what they
// contain (counts and names known from the metadata), not by a per-version layout. docs/release/IL2CPP.md
#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

namespace rmimport { struct Doc; }

namespace il2cpp {

struct Section { uint64_t va = 0, size = 0, raw = 0, rawSize = 0; bool exec = false, write = false; };

// A mapped PE image, 32 or 64 bits.
struct Image {
    std::vector<uint8_t> b; std::vector<Section> secs; uint64_t base = 0; int P = 8; uint16_t machine = 0;
    bool load(const std::string& path, std::string& err);
    const uint8_t* at(uint64_t va, uint64_t n) const;              // n readable bytes at va, or nullptr
    uint64_t word(uint64_t va) const { auto p = at(va, P); return p ? rd(p, P) : 0; }
    uint32_t u32(uint64_t va) const { auto p = at(va, 4); return p ? (uint32_t)rd(p, 4) : 0; }
    std::string str(uint64_t va, size_t max = 256) const;
    const Section* sec(uint64_t va) const;
    bool code(uint64_t va) const { auto s = sec(va); return s && s->exec; }
    static uint64_t rd(const uint8_t* p, int n) { uint64_t v = 0; for (int i = 0; i < n; ++i) v |= (uint64_t)p[i] << (8 * i); return v; }
};

enum Kind : uint8_t { Void = 1, Bool, Char, I1, U1, I2, U2, I4, U4, I8, U8, R4, R8, String, Ptr, ByRef, ValueType, Class, Var, Array, GenericInst, TypedByRef,
                      I = 0x18, U, FnPtr = 0x1b, Object, SzArray, MVar };

struct Type { uint64_t data = 0; uint16_t attrs = 0; Kind kind = Void; bool byref = false; };        // an Il2CppType record

struct Method { std::string name; int32_t cls = -1, ret = -1, params = -1, generic = -1, index = -1; uint32_t token = 0; uint16_t flags = 0, slot = 0xffff, nparams = 0; uint64_t va = 0;
                bool isStatic() const { return flags & 0x10; } bool isAbstract() const { return flags & 0x400; } };
struct Field { std::string name; int32_t type = -1, offset = -1; int32_t value = -1, valueType = -1; };   // value: where its constant is; offset of an instance field counts the object header
struct Param { std::string name; int32_t type = -1; };
struct Class_ {
    std::string ns, name; int32_t type = -1, outer = -1, parent = -1, element = -1, generic = -1, fields = -1, methods = -1, image = -1;
    uint32_t flags = 0, bits = 0; uint16_t nfields = 0, nmethods = 0; uint32_t size = 0, statics = 0;    // size: of an instance with its header
    bool isValue() const { return bits & 1; } bool isEnum() const { return bits & 2; } bool isInterface() const { return flags & 0x20; }
};
struct Generic { int32_t owner = -1, count = 0, start = -1; bool method = false; };
struct Module { std::string name; int32_t firstClass = 0, classes = 0; uint64_t pointers = 0, npointers = 0; };
struct Instance { int32_t method = -1; uint64_t cls = 0, args = 0, va = 0; };                          // a generic method for given types; cls, args: generic argument lists
enum SlotKind : uint8_t { SlotClass = 1, SlotType, SlotMethod, SlotField, SlotText, SlotInstance, SlotFieldData };
struct Slot { uint64_t va = 0; SlotKind kind = SlotClass; uint32_t index = 0; };                       // a global the code loads a class, a text, ... from

struct Program {
    Image img; std::string metadataPath, unity;                    // unity: the editor versions that write this format
    int version = 0; const char* layout = "";                      // the metadata's version number; what the program's side looks like
    std::vector<Module> modules; std::vector<Class_> classes; std::vector<Method> methods; std::vector<Field> fields; std::vector<Param> params;
    std::vector<Generic> generics; std::vector<std::string> genericParams; std::vector<std::string> texts; std::vector<uint64_t> types;   // types: address of each Il2CppType
    std::vector<std::pair<int32_t, int32_t>> fieldRefs; std::vector<Instance> instances; std::vector<Slot> slots;
    uint64_t codeModules = 0, metadataRegistration = 0;
    uint32_t staticsAt = 0, vtableAt = 0, readyAt = 0;             // in the runtime's record of a class: the address of its static fields, its virtual methods, whether its static constructor ran (0: not known)
    std::vector<std::pair<uint64_t, std::string>> helpers;         // the runtime's own functions behind null checks and the like
    std::vector<std::pair<uint64_t, int32_t>> flags;               // the byte a method sets on its first run (address, method)

    // metadata "" = look for it next to the program
    bool load(const std::string& program, const std::string& metadata, std::string& err);

    bool type(int32_t index, Type& t) const { return index >= 0 && (size_t)index < types.size() && typeAt(types[index], t); }
    bool typeAt(uint64_t va, Type& t) const;
    int32_t classOf(const Type& t) const;                          // the class behind a class / value type / generic instance / built-in, or -1
    std::string typeName(int32_t index, bool full = false) const { Type t; return type(index, t) ? typeName(t, full) : "?"; }
    std::string typeName(const Type& t, bool full = false, int depth = 0) const;
    std::string args(uint64_t list, bool full = false, int depth = 0) const;      // "<int, List<string>>" of a generic argument list
    std::string genericArgs(int32_t container) const;              // "<T, U>" of a declaration
    std::string className(int32_t c, const char* sep = ".", uint64_t list = 0) const;   // Namespace.Outer.Name<T>; list: the types in place of T
    std::string methodName(int32_t m, uint64_t clsArgs = 0, uint64_t args = 0) const;   // as stored: Namespace::Class<T>::Method<U>
    std::string declaration(int32_t m) const;                      // the C# declaration
    std::string constant(const Field& f) const;                    // the value of a const field / enum member, as C#
    bool integer(const Field& f, int64_t& v) const;
    std::string slotText(const Slot& s) const;                     // what the slot holds, readable
    std::string slotName(const Slot& s) const;                     // a name for it
    uint32_t header() const { return 2 * (uint32_t)img.P; }        // klass and monitor in front of every object

private:
    std::vector<uint8_t> m; bool newTypeBits = false; uint64_t constants = 0, constantsSize = 0; std::unordered_map<int32_t, int32_t> byToken;
    std::vector<Instance> specs;
    friend struct Loader;
    bool readConstant(const Field& f, Kind& k, int64_t& i, double& d, std::string& s) const;
};

std::string FindMetadata(const std::string& program);              // next to it, as Unity lays a game out; "" = not found
std::string Quote(const std::string& s, size_t max = 0);           // a C# / C string literal
void ToDoc(const Program& p, rmimport::Doc& d);                    // names, prototypes, layouts, typed globals for the importer (src/import)
std::string CHeader(const Program& p, const std::vector<int32_t>& classes);

} // namespace il2cpp
