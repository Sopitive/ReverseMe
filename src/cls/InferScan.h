#pragma once
#include "cls/InferCtx.h"

namespace rmcls {

// A function that stores a class's vtable into [this+0]: a constructor, a destructor, or an inlined ctor.
struct CInfo {
    uint32_t fn = 0, vt = 0, site = 0;            // site: the final vtable store at [this+0]
    std::string cls; bool rtti = false;
    std::vector<std::string> inlBases;            // vtables of OTHER classes stored at [this+0] before the final one
    Role role = Role::Ctor;
};

// Stage 1 (InferScan.cpp): scan the functions the prefilter found; fill `ctors` and the inlined (non-this) stores.
void ScanCtors(Ctx& c, std::map<uint32_t, CInfo>& ctors);
// Stage 2 (InferCtor.cpp): dtor/ctor roles, base chains, discovered classes, members.
void ResolveCtors(Ctx& c, std::map<uint32_t, CInfo>& ctors);
// Stage 3 (InferObj.cpp): methods by object -- a function called with an object a known constructor built.
void PassObjects(Ctx& c, const std::map<uint32_t, CInfo>& ctors);

}  // namespace rmcls
