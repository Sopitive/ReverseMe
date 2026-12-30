#pragma once
// import/DocParse.h -- private helpers shared by DocParse.cpp and DocParse2.cpp.
#include "import/Doc.h"
#include <cstring>   // rm_json.h uses strlen
#include "rm_json.h"

namespace rmimport {

int64_t I64(const rmjson::Value& v, int64_t d);       // a number, or a "0x.." / decimal / "-0x.." string
uint64_t U64(const rmjson::Value& v, uint64_t d);
uint32_t Rva32(const rmjson::Value& v);
bool ParseDocRest(const rmjson::Value& r, Doc& d, std::string& err);   // types, globals, comments, bookmarks, segments

} // namespace rmimport
