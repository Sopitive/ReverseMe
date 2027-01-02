#pragma once
// dwarf/DwAbi.h -- which register or stack slot each declared parameter arrives in (x86-64, System V and Windows).
#include "dwarf/DwModel.h"
#include "import/Doc.h"

namespace rmdwarf {
// The parameters in the order the decompiler lists them, types in Style::Import. False when that order cannot be known for
// certain; `why` says what stands in the way and nothing should be applied then.
bool PlaceParams(Model& m, const FuncInfo& f, bool windows, std::vector<rmimport::Param>& out, std::string& ret, std::string& why);
}
