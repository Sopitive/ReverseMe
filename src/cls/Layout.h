#pragma once
// cls/Layout.h -- which [this+off] fields a set of member functions read and write (`class --layout`).
#include "cls/Infer.h"

namespace rmcls {

struct FieldUse {
    int32_t off = 0; uint32_t size = 0, reads = 0, writes = 0, addr = 0; bool vptr = false;
    std::map<uint32_t, std::string> fns;      // member fn -> access kinds seen ("rw" etc.)
};
// Walk `fns` (rvas) of the PE and fold their [this+off] accesses into one row per offset. `ranges`: sorted function ranges.
bool LayoutFns(const std::string& pePath, const FnList& ranges, const std::vector<uint32_t>& fns, std::vector<FieldUse>& out, std::string& err);

}  // namespace rmcls
