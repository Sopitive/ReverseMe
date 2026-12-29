#pragma once
#include <cstdint>

extern "C" uint64_t CallFunctionAsm(
    void* fn,
    uint64_t rcx,
    uint64_t rdx,
    uint64_t r8,
    uint64_t r9,
    double* outXmm0
);
