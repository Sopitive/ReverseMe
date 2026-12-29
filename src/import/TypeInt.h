#pragma once
// import/TypeInt.h -- private to import/Type*.cpp.
#include "import/TypeBuild.h"
#include <cstring>   // rm_json.h uses strlen
#include "rm_json.h"

namespace rmimport {

// the user-types JSON object of one struct; `bad` = member indexes forced to bytes, `defined` = C names of
// structs that may be embedded by value. rep == nullptr: build quietly (the first of two passes).
rmjson::Value StructJson(const StructRec& s, const std::string& cname, Mapper& mp, const std::set<int>& bad,
                         const std::set<std::string>& defined, TypeReport* rep);

struct BuildCtx {
    const Doc& d; types::UserStore& store; bool force, dry; TypeReport& rep; Mapper& mp;
    std::map<std::string, size_t>& structIdx; std::set<std::string>& defined;
    std::vector<const TypedefRec*>& tds; std::map<const TypedefRec*, Mapped>& tm;
    std::map<size_t, std::set<int>>& bad;
};
// TypeMerge.cpp: JSON for the structs / typedefs / enums, size checks, merge with the store, final parse
bool BuildMerge(BuildCtx& cx, std::string& err);

// TypeMerge2.cpp: the parsed import set N merged into cx.store.t (counts + the final parse)
bool MergeInto(BuildCtx& cx, const types::UserTypes& N, std::string& err);

// "enum X { A = 1, ... };" for the enums header
std::string EnumText(const EnumRec& e, const std::string& cname);

} // namespace rmimport
