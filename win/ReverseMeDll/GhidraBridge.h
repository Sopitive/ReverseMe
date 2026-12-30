#pragma once
#include <string>
#include <cstdint>

struct GhidraFunctionInfo {
    std::string name;
    uint64_t entry = 0;
    uint64_t size = 0;
    std::string decompiled;
};

bool Ghidra_QueryFunction(uint64_t runtimeVA, GhidraFunctionInfo& out);
