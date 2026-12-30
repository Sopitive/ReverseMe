#include "GhidraBridge.h"
#include "Util.h"

// Replace this later with:
//  - Named pipe to Ghidra
//  - Headless Ghidra JSON cache
//  - Socket bridge

bool Ghidra_QueryFunction(uint64_t runtimeVA, GhidraFunctionInfo& out) {
    // Convert runtime VA → module-relative
    std::string module;
    uint64_t imageOffset = 0;

    if (!Util::RuntimeVaToImageOffset(runtimeVA, module, imageOffset))
        return false;

    // Stub output (replace later)
    out.name = "FUN_" + module;
    out.entry = runtimeVA;
    out.size = 0x100;
    out.decompiled =
        "int FUN_stub()\n"
        "{\n"
        "    // Ghidra decompile output goes here\n"
        "}\n";

    return true;
}
