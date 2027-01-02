// elf/ElfPe.h -- an x86-64 ELF program as the flat PE image the rest of the engine reads.
//
// Linux programs hold the same things under other names. The image keeps the addresses (RVA = ELF address, minus the
// link address of a fixed-address program), applies the relocations, turns undefined symbols into imports whose IAT slots
// are the program's own GOT slots, and writes the function bounds of .eh_frame as .pdata. A mark in the DOS stub tells
// the decompiler that the code follows the System V calling convention.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace rmelf {
bool IsX64Elf(const uint8_t* p, size_t n);                                       // little-endian x86-64, executable or shared object
bool ToPe(const std::vector<uint8_t>& elf, std::vector<uint8_t>& pe, std::string& err);
constexpr uint32_t kMarkOffset = 0x40; constexpr char kMark[8] = { 'R', 'M', 'E', 'L', 'F', '6', '4', 0 };
inline const char* const kJumpPrefix = "j_";       // the PLT entry of a function of the same file: j_<its name>
inline bool IsMarked(const uint8_t* pe, size_t n) { for (size_t i = 0; i < 8; ++i) if (n < kMarkOffset + 8 || pe[kMarkOffset + i] != (uint8_t)kMark[i]) return false; return true; }
}  // namespace rmelf
