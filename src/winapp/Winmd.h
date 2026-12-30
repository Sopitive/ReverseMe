#pragma once
// winapp/Winmd.h -- the decoded model of a .winmd / .NET assembly (WinmdBuild*.cpp fill it; WinmdOut.cpp prints it).
#include "winapp/MdMeta.h"

namespace wa {

struct WmParam { std::string name, type, dir; };                       // dir: in | out | ref | ""
struct WmMethod {
    std::string name, ret, sig, accessor; std::vector<WmParam> params;     // accessor: get/put/add/remove/fire/other of a property or event, or ""
    bool isStatic = false, isCtor = false, special = false, isAbstract = false, isVirtual = false;
    uint32_t rva = 0; int slot = -1; std::vector<std::string> attrs;     // slot: vtable slot of an interface method (IUnknown + IInspectable take 0..5)                  // attribute texts such as "DefaultOverload"
};
struct WmField { std::string name, type, value; bool isStatic = false; };
struct WmProp { std::string name, type, getter, setter; };
struct WmEvent { std::string name, type, add, remove; };
struct WmContract { std::string name; uint32_t version = 0; bool present = false; std::string text() const; };

struct WmType {
    std::string ns, name, display, kind, extends, iid, enumBase, exclusiveTo, defaultInterface; uint32_t flags = 0, version = 0, size = 0;
    bool isSealed = false, isAbstract = false, hasVersion = false; std::string threading, marshaling;
    WmContract contract; std::vector<WmContract> previous;
    std::vector<std::string> interfaces, statics, factories, composable, genericParams, attrs;   // factories: activation factories + the default ctor flag
    bool defaultActivatable = false;                                   // ActivatableAttribute(version) with no factory type: new()-able
    std::vector<WmMethod> methods; std::vector<WmField> fields; std::vector<WmProp> props; std::vector<WmEvent> events;
    std::string full() const { return ns.empty() ? name : ns + "." + name; }
};

struct WmModule {
    std::string path, assembly, runtimeVersion, version; bool winrt = false;
    std::vector<std::string> references; std::vector<WmType> types;
    std::vector<std::string> namespaces() const;
    const WmType* find(const std::string& fullOrShort) const;
};

bool LoadWinmd(const std::string& path, WmModule& out, std::string& err);       // WinmdBuild.cpp

} // namespace wa
