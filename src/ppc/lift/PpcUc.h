#pragma once
// ppc/lift/PpcUc.h -- the part of the Unicorn 2 C API the PowerPC checks use (dlopen'd at run time, like dc/SemEmu.cpp:
// ReverseMe neither links nor vendors Unicorn).  PPC64 needs an explicit CPU model: with the default one the first instruction faults.
// Measured on unicorn 2.1.4: the 970 models silently drop stores, the POWER7 model keeps them (used here); MSR cannot be set
// from outside (floating point and 64-bit "SF" mode are unavailable: compares and carries run in 32-bit mode, FP ops fault);
// XER.CA is only visible through a guest `mfxer`.
#include <cstddef>
#include <cstdint>
#include <string>

namespace ppc {
namespace uc {

struct Api {
    int (*open)(int, int, void**) = nullptr;
    int (*close)(void*) = nullptr;
    int (*mem_map)(void*, uint64_t, size_t, uint32_t) = nullptr;
    int (*mem_write)(void*, uint64_t, const void*, size_t) = nullptr;
    int (*mem_read)(void*, uint64_t, void*, size_t) = nullptr;
    int (*reg_write)(void*, int, const void*) = nullptr;
    int (*reg_read)(void*, int, void*) = nullptr;
    int (*emu_start)(void*, uint64_t, uint64_t, uint64_t, size_t) = nullptr;
    int (*ctl)(void*, int, ...) = nullptr;
    bool ok = false;
    std::string why;
};
const Api& GetApi();

// Unicorn constants (unicorn.h / ppc.h of unicorn 2.1)
enum : int { ARCH_PPC = 5, MODE_PPC64 = 8, MODE_BIG_ENDIAN = 1 << 30, PROT_ALL = 7, CPU_POWER7_V2_1 = 12 };
enum : int { R_PC = 1, R_R0 = 2, R_FPR0 = 42, R_LR = 74, R_XER = 75, R_MSR = 77, R_CR = 79, R_CTR = 76 };

// A PPC64 big-endian engine with the POWER7 model; null on failure (err filled).
void* NewEngine(std::string& err);

}  // namespace uc
}  // namespace ppc
