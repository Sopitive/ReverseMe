#pragma once
//
// import/TypeBuild.h -- database types (Doc::structs/typedefs/enums) -> the user types store (types/User.h).
//
// Structs and unions keep their members at ABSOLUTE offsets (gaps stay gaps). What the user-type subset
// cannot say is degraded, counted by reason and listed in the report, never fatal:
//   enum            -> an integer typedef (the enumerators go to <sha16>.import-enums.h)
//   bitfield group  -> one storage integer per unit (`_bits_<off>`)
//   function ptr    -> `void *`
//   unknown member  -> `uint8_t name[size]`
// An existing user type of the same name is kept unless --force; inferred types yield to user names.
//
#include "import/Doc.h"
#include "import/TypeMap.h"
#include "types/User.h"

namespace rmimport {

struct TypeReport {
    size_t structsSeen = 0, structsNew = 0, structsChanged = 0, structsSame = 0, structsKept = 0, forwardDecl = 0;
    size_t typedefsNew = 0, typedefsSame = 0, typedefsKept = 0, enums = 0, sizeFlags = 0;
    std::map<std::string, size_t> reasons;       // why something was degraded or skipped -> count
    std::vector<std::string> lines;              // every degraded / flagged item (the import-report.txt body)
    std::string enumsHeader;                     // C text of the enums, written next to the store
    void why(const std::string& r, const std::string& line) { ++reasons[r]; if (lines.size() < 200000) lines.push_back(r + ": " + line); }
};

// Merge the document's types into store.t. false (with err) only when the merged set does not parse.
// With dry, store.t is left untouched but the report is complete. `mapper` is filled for the callers
// that map prototype / global types afterwards (its typedefC / structC know the final names).
bool BuildUserTypes(const Doc& d, types::UserStore& store, bool force, bool dry, TypeReport& rep, Mapper& mapper, std::string& err);

} // namespace rmimport
