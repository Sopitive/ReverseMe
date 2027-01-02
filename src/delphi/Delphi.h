#pragma once
// delphi/Delphi.h -- programs made with Delphi, C++Builder's VCL and Free Pascal / Lazarus: classes, their published (and, where
// extended RTTI exists, all) fields, methods and properties, virtual and message methods, interfaces, and the forms in the resources
// with the method behind each event. Everything is read from the tables the language's own runtime uses; no code is decoded.
//
// Which compiler laid the tables out is found from the data: a layout is used only when the class records it gives are consistent
// (a record that names itself, its parent, its type information and its tables, all agreeing). docs/release/DELPHI.md
#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

namespace rmimport { struct Doc; }

namespace delphi {

struct Section { uint64_t va = 0, size = 0, raw = 0, rawSize = 0; bool exec = false; };

// A program laid out as in memory: PE or ELF, 32 or 64 bits, little endian.
struct Image {
    std::vector<uint8_t> b; std::vector<Section> secs; uint64_t base = 0; int P = 8; uint16_t machine = 0; bool pe = true;
    uint32_t rsrc = 0, rsrcSize = 0; std::unordered_map<uint64_t, std::string> imports;      // import slot -> name
    bool load(const std::string& path, std::string& err);
    bool parse(std::string& err);                                  // b is filled
    const Section* sec(uint64_t va) const;                         // secs are sorted and do not overlap
    const uint8_t* at(uint64_t va, uint64_t n) const;              // n bytes of the file at va, or nullptr
    bool code(uint64_t va) const { auto s = sec(va); return s && s->exec; }
    uint64_t word(uint64_t va) const { auto p = at(va, P); return p ? rd(p, P) : 0; }
    uint64_t num(uint64_t va, int n) const { auto p = at(va, n); return p ? rd(p, n) : 0; }
    bool name(uint64_t va, std::string& s, uint64_t* end = nullptr) const;      // a length byte and that many characters of an identifier
    static uint64_t rd(const uint8_t* p, int n) { uint64_t v = 0; for (int i = 0; i < n; ++i) v |= (uint64_t)p[i] << (8 * i); return v; }
private:
    bool parsePe(std::string& err); bool parseElf(std::string& err); void readImports(uint32_t rva);
};

enum TypeKind : uint8_t { KUnknown, KInteger, KChar, KEnum, KFloat, KShortString, KSet, KClass, KMethod, KWChar, KAnsiString, KWideString, KVariant, KArray, KRecord,
                          KInterface, KInt64, KDynArray, KUnicodeString, KClassRef, KPointer, KProcedure, KBool, KObject, KHelper, KFile };
const char* KindName(TypeKind k);

struct Param { uint8_t flags = 0; std::string name, type; int ty = -1; };    // flags: 1 var, 2 const, 4 open array, 8 address, 16 reference, 32 out, 64 result

struct Type {                                                      // one type information record
    uint64_t va = 0; TypeKind kind = KUnknown; std::string name, unit; uint8_t ord = 0; uint32_t size = 0;     // size: bytes of a value, 0 = not known
    int parent = -1; uint8_t guid[16] = {}; bool hasGuid = false;  // interface
    uint64_t cls = 0, props = 0;                                   // class: its VMT; where the property table starts
    bool function = false, typed = false; int ret = -1; std::string retName; std::vector<Param> params;       // event types
};

enum Visibility : uint8_t { Private, Protected, Public, Published, VisUnknown };
enum MethodIs : uint8_t { IsUnknown, IsStatic, IsMethod, IsClassMethod, IsConstructor, IsDestructor };
enum Dispatch : uint8_t { Static, Virtual, Dynamic, ByMessage };

struct Method { std::string name; uint64_t va = 0; Visibility vis = Published; MethodIs is = IsUnknown; Dispatch how = Static; int slot = 0; bool abstract = false, linked = true;     // linked: false = described, but its code was left out of the program
                bool typed = false; int ret = -1; std::vector<Param> params; };     // typed: params and ret are the compiler's own record, Self included
enum FieldFrom : uint8_t { FromPublished, FromExtended, FromManaged, FromInterface };   // FromManaged: type and offset known, no name
struct Field { std::string name, type; int ty = -1; uint64_t cls = 0; uint32_t off = 0; Visibility vis = Published; FieldFrom from = FromPublished; };
enum Access : uint8_t { NoAccess, ByField, ByStatic, ByVirtual, ByConst };
struct Accessor { Access how = NoAccess; uint64_t v = 0; };        // field offset, address, or byte offset in the VMT
struct Property { std::string name, type; int ty = -1; Accessor get, set, stored; int32_t index = INT32_MIN, def = INT32_MIN; Visibility vis = Published; };
struct Slot { int index = 0; uint64_t va = 0; std::string name; bool own = false, shared = false, real = false, unsure = false; };   // own: defined here, not inherited; shared: one function in unrelated places (an abstract method); real: the name is the program's or the runtime's own, not made up; unsure: may as well be inherited
struct Message { int index = 0; uint64_t va = 0; std::string name; };    // index > 0: a window message; < 0: a dynamic method
struct Implements { uint8_t guid[16] = {}; bool hasGuid = false; std::string name; uint64_t vtable = 0; uint32_t off = 0; };

struct Class {
    std::string name, unit, parentName; uint64_t va = 0; int parent = -1, type = -1; uint32_t size = 0;
    std::vector<Field> fields; std::vector<Method> methods; std::vector<Property> props; std::vector<Slot> slots; std::vector<Message> messages; std::vector<Implements> ifaces;
};

struct Event { int component = -1; std::string property, handler, why; uint64_t va = 0; int cls = -1, method = -1, type = -1; bool proven = false; };   // cls, method: where the handler was found; proven: the component's class says the property is an event
struct Component { std::string name, cls; int parent = -1, ci = -1; bool frame = false, field = false; };     // frame: placed as a whole (`inline`); field: the form class has a field of that name and class
struct Form { std::string resource, name, cls, text, err; int ci = -1; std::vector<Component> components; std::vector<Event> events; };

struct Layout;                                                     // one compiler generation's class record

struct Program {
    Image img; const Layout* layout = nullptr; std::string compiler, family;     // compiler: its own version text, when the file has it
    bool extended = false, fpc = false;
    std::vector<Class> classes; std::vector<Type> types; std::vector<int> interfaces; std::vector<Form> forms;
    struct Unit { std::string name; bool main = false, listed = false; int classes = 0; }; std::vector<Unit> units;
    size_t rejected = 0, badTables = 0, tables = 0; std::vector<std::string> notes;            // what was left out, and why

    bool load(const std::string& path, std::string& err) { return img.load(path, err) && read(err); }
    bool read(std::string& err);
    int type(uint64_t va);                                         // the record at va, read once; -1 = not one
    int typeRef(uint64_t cell);                                    // through a pointer to it
    const Class* cls(int i) const { return i < 0 ? nullptr : &classes[i]; }
    int classAt(uint64_t va) const { auto f = byVa.find(va); return f == byVa.end() ? -1 : f->second; }
    std::string typeName(int t) const { return t < 0 ? "" : types[t].name; }
    std::string declaration(const Method& m) const;                // "procedure Name(A: Integer)" as far as it is known
    std::string signature(const Type& t) const;
    std::string full(const Class& c) const { return c.unit.empty() ? c.name : c.unit + "." + c.name; }

private:
    std::unordered_map<uint64_t, int> byVa, typeAt; std::unordered_map<std::string, std::vector<int>> byName;
    uint64_t unlinked = 0; size_t budget = 5000000; bool spend(uint64_t n) { if (n > budget) { budget = 0; return false; } budget -= (size_t)n; return true; }      // rows kept in all: a damaged file can point every class at one huge table
    bool findLayout(std::string& err); void readClass(Class& c); void readTypes(); void nameSlots(); void readUnits(); void readForms();
    bool readFields(Class& c, uint64_t at, uint64_t end, bool ext); bool readMethods(Class& c, uint64_t at, uint64_t end, bool ext); bool readTail(Method& m, uint64_t p, uint64_t end);
    void readProps(Class& c, const Type& t); void readInterfaces(Class& c, uint64_t at); void readManaged(Class& c, uint64_t at); void readMessages(Class& c, uint64_t at, uint64_t end);
    bool readProp(uint64_t& p, Property& x); int findClass(const std::string& name, const Form* f = nullptr) const; void bind(Form& f, std::vector<Event>& ev);
};

std::string Lower(std::string s);
std::string Hex(uint64_t v);
std::string Guid(const uint8_t* g);
std::string MessageName(int id);                                   // "WM_PAINT"; "" = not a well-known one

struct Options { bool units = false, classes = false, asC = false, interfaces = false, funcs = false, forms = false, events = false, json = false, apply = false, dry = false, force = false; std::string match, file; };
bool ParseArgs(const std::vector<std::string>& args, Options& o, std::string& err);       // what follows the command word
std::string Report(const Program& p, const std::string& path, const std::string& tok, const Options& o);

struct Function { uint64_t va = 0; std::string name, note, declaration; int cls = -1, method = -1, event = -1; bool real = true; };   // real: a name of the program; otherwise one made from what is known
std::vector<Function> Functions(const Program& p);                 // one row for each address
std::string CHeader(const Program& p, const std::string& match);
void ToDoc(const Program& p, rmimport::Doc& d);                    // for the importer (src/import)

} // namespace delphi
