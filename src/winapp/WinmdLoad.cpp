// winapp/WinmdLoad.cpp -- LoadWinmd: whole-module lookup tables, then every TypeDef.
#include "winapp/WinmdBuild.h"

namespace wa {

bool LoadWinmd(const std::string& path, WmModule& out, std::string& err) {
    Metadata md; if (!md.load(path, err)) return false;
    out.path = path; out.runtimeVersion = md.runtimeVersion; out.winrt = md.runtimeVersion.compare(0, 13, "WindowsRuntime") == 0 || md.runtimeVersion.find("WindowsRuntime") != std::string::npos;
    if (md.rows(T_Assembly)) { out.assembly = md.str(md.cell(T_Assembly, 1, 7)); out.version = Fmt("%u.%u.%u.%u", md.cell(T_Assembly, 1, 1), md.cell(T_Assembly, 1, 2), md.cell(T_Assembly, 1, 3), md.cell(T_Assembly, 1, 4)); }
    else if (md.rows(T_Module)) out.assembly = md.str(md.cell(T_Module, 1, 1));
    for (uint32_t i = 1; i <= md.rows(T_AssemblyRef); ++i) out.references.push_back(md.str(md.cell(T_AssemblyRef, i, 6)));
    BuildCtx cx;
    for (uint32_t i = 1; i <= md.rows(T_GenericParam); ++i) { int tb; uint32_t r; md.decode(12, md.cell(T_GenericParam, i, 2), tb, r); if (tb == T_TypeDef) cx.genericParams[r].push_back(md.str(md.cell(T_GenericParam, i, 3))); }
    for (uint32_t i = 1; i <= md.rows(T_InterfaceImpl); ++i) cx.ifaces[md.cell(T_InterfaceImpl, i, 0)].push_back(i);
    for (uint32_t i = 1; i <= md.rows(T_Constant); ++i) { int tb; uint32_t r; md.decode(1, md.cell(T_Constant, i, 1), tb, r); if (tb == T_Field) cx.fieldConst[r] = i; }
    for (uint32_t i = 1; i <= md.rows(T_MethodSemantics); ++i) cx.semOwner[md.cell(T_MethodSemantics, i, 1)] = { (int)md.cell(T_MethodSemantics, i, 0), md.cell(T_MethodSemantics, i, 2) };
    for (uint32_t r = 1; r <= md.rows(T_TypeDef); ++r) {
        if (md.str(md.cell(T_TypeDef, r, 1)) == "<Module>") continue;
        WmType t; BuildType(md, r, cx, t);
        uint32_t top = r;                                              // nested types: "Outer.Inner" in the namespace of the outermost type
        for (int guard = 0; md.enclosingOf(top) && md.enclosingOf(top) != top && guard < 32; ++guard) top = md.enclosingOf(top);
        if (top != r) { t.name = md.typeName(T_TypeDef, r, false); t.ns = md.str(md.cell(T_TypeDef, top, 2)); size_t b = t.name.find('`'); t.display = b == std::string::npos ? t.name : t.name.substr(0, b); }
        out.types.push_back(std::move(t));
    }
    // a class is activatable through a factory interface whose ExclusiveTo names it: nothing to add, but resolve each class's IID from its default interface
    std::map<std::string, std::string> iid; for (auto& t : out.types) if (!t.iid.empty()) iid[t.full()] = t.iid;
    for (auto& t : out.types) if (t.kind == "class" && !t.defaultInterface.empty()) { auto it = iid.find(t.defaultInterface.substr(0, t.defaultInterface.find(' ') == std::string::npos ? std::string::npos : t.defaultInterface.find(' '))); if (it != iid.end()) t.iid = it->second; }
    return true;
}

} // namespace wa
