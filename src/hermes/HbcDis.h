#pragma once
// hermes/HbcDis.h -- textual disassembly of instructions with operands resolved to strings / functions / literals.
#include "hermes/HbcIndex.h"

namespace hbc {

std::string InsnText(const Bundle& b, const Func& f, const Insn& in);          // "LoadConstString r3, \"x\""  (mnemonic + operands, no offset)
std::string InsnComment(const Bundle& b, const Func& f, const Insn& in);       // resolved extras: function names, literal contents, jump tables ("" if none)
std::string FuncDesc(const Bundle& b, const Index* ix, uint32_t id);           // "fn123 'name' [module #5]"
std::string EscShort(const std::string& s, size_t max = 100);                  // JSON-free, one-line escaped, truncated
bool ResolveFn(const Bundle& b, const std::string& tok, uint32_t& id, std::string& err);

} // namespace hbc
