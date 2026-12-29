#pragma once
// winapp/WinmdBuild.h -- internals shared by WinmdBuild*.cpp.
#include "winapp/Winmd.h"

namespace wa {

struct BuildCtx {                                                       // lookup tables computed once per module
    std::map<uint32_t, std::vector<std::string>> genericParams;         // TypeDef row -> parameter names
    std::map<uint32_t, std::vector<uint32_t>> ifaces;                   // TypeDef row -> InterfaceImpl rows
    std::map<uint32_t, uint32_t> fieldConst;                            // Field row -> Constant row
    std::map<uint32_t, std::pair<int, uint32_t>> semOwner;              // MethodDef row -> (semantics flag, association coded)
};
std::string FormatGuid(const std::vector<std::string>& a);
void BuildType(const Metadata& md, uint32_t row, const BuildCtx& cx, WmType& t);          // WinmdBuild.cpp
void BuildMembers(const Metadata& md, uint32_t row, const BuildCtx& cx, WmType& t);       // WinmdMembers.cpp

} // namespace wa
