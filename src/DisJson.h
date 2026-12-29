#pragma once
// DisJson.h -- `func <m> <fn> --raw --json`: the instruction listing as JSON lines with the encoding facts byte patterns need.
#include <cstdint>
#include <string>
#include <vector>

namespace disjson {
// rawText: the finished `--raw` listing; pePath: the module file (read through the decompiler's mapped image).
// One JSON object per line: {"t":"fn",...}, {"t":"label",...}, {"t":"insn",...} (see docs/release/GUI.md, "Copy special").
std::string Jsonl(const std::string& rawText, const std::string& pePath, uint32_t fnRva, const std::string& module);
// DIR64 / HIGHLOW base-relocation field RVAs of the image, sorted (empty when there is no .reloc).
std::vector<uint32_t> Relocs(const std::vector<uint8_t>& img);
}
