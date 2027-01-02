#pragma once
// typediff/Td.h -- the declared types of two builds of a program, compared (`typediff`). The sources fill one plain model:
// Unreal reflection (TypeDiffVerb.h), IL2CPP, .NET metadata and the user's own types (TdSources.cpp). TdDiff.cpp compares,
// TdOut.cpp prints. Inferred types never get here: they change with the inference, not only with the program.
#include <cstdint>
#include <string>
#include <vector>

namespace il2cpp { struct Program; }
namespace wa { class Metadata; }
namespace types { struct UserTypes; }

namespace td {

struct Member { std::string name, type; int64_t off = -1; int bit = 0; int64_t size = -1; bool fixed = false; };     // type "" = not known; off -1 = not known; bit: a flag's mask in its byte; fixed: a static or constant, outside the object
struct Value { std::string name; int64_t v = 0; };
struct Method { std::string name, sig; int slot = -1; };                                                              // sig "" = not known; slot: in the virtual table
struct Type {
    std::string kind, name, scope, base; int64_t size = -1;      // kind: class struct union enum interface typedef; scope: package or assembly
    bool byValue = false;                                         // held inside other objects and arrays
    std::vector<Member> members; std::vector<Value> values; std::vector<Method> methods; std::vector<Value> consts;
};
struct Model { std::string source; bool managed = false; std::vector<Type> types; std::vector<std::string> notes; };   // managed: looked up by name when it runs (.NET), so a mismatch is an error, not wrong memory

enum class Grade { Silent, Breaks, Info };                       // old code goes on and uses the wrong thing; it fails; it does not care
enum class Kind { FieldMoved, SlotMoved, FieldType, SizeChanged, BaseChanged, Signature, ValueChanged, TypeRemoved, FieldRemoved, MethodRemoved, ValueRemoved, TypeRenamed, FieldRenamed, MethodRenamed, ValueRenamed,
                  TypeAdded, FieldAdded, MethodAdded, ValueAdded };
struct Change { Grade grade = Grade::Info; Kind kind = Kind::FieldMoved; std::string member, was, now, why, newName; bool guess = false; int64_t oldOff = -1, newOff = -1; };   // why: the evidence of a rename, or the reason; newName: of a renamed one
struct TypeDiff { std::string kind, name, newName, scope, cause; std::vector<Change> changes; };                       // cause: what moved everything in it
struct Result { std::string source; bool managed = false; size_t oldTypes = 0, newTypes = 0, compared = 0, same = 0; std::vector<TypeDiff> types; std::vector<std::string> notes; size_t count(Grade g) const; };

Result Diff(const Model& a, const Model& b);
const char* GradeName(Grade g); const char* KindName(Kind k);
std::string Text(const std::vector<Result>& r, const std::string& oldFile, const std::string& newFile, const std::string& match);
std::string Json(const std::vector<Result>& r, const std::string& oldFile, const std::string& newFile, const std::string& match);

Model FromIl2cpp(const il2cpp::Program& p);
Model FromNet(const wa::Metadata& md);
Model FromUser(const types::UserTypes& u);

} // namespace td
