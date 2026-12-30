#pragma once
// hermes/HbcBundle.h -- a loaded HBC file: header, tables, decoded strings, instruction decoder, literal buffers.
#include "hermes/Hbc.h"
#include "hermes/HbcOps.h"
#include <cstring>

namespace hbc {

struct Insn {
    uint32_t off = 0; uint8_t op = 0, len = 0; bool bad = false;
    uint32_t v[6] = {}; double dbl = 0;       // operand values as raw unsigned (sign via Signed()), Double in dbl
    int32_t Signed(int i) const;              // sign-extended operand i (Addr8/Addr32/Imm32)
    const OpInfo& Info() const { static const OpInfo bad = { "<bad>", "", "" }; return op < kOpCount ? kOps[op] : bad; }   // an unknown opcode byte has no operands
    int NumOps() const { return (int)strlen(Info().types); }
    int32_t Target() const { return (int32_t)off + Signed(0); }   // jump instructions: absolute offset within the function
};

struct Lit { enum Kind { Null, True, False, Num, Str, Int } kind = Null; double num = 0; int64_t ival = 0; uint32_t str = 0; };

class Bundle {
public:
    Header h; std::vector<Func> funcs; std::vector<StrEntry> strs; std::vector<std::string> strText;
    std::vector<RegExpEntry> regexps; std::vector<CjsEntry> cjs; std::vector<CjsEntry> fnSources;
    DebugInfo dbg; std::string path; uint64_t size = 0; double parseSeconds = 0;
    std::vector<uint8_t> data;

    bool Load(const std::string& file, std::string& err);
    const std::string& Str(uint32_t id) const { static const std::string none; return id < strText.size() ? strText[id] : none; }
    std::string FuncName(uint32_t id) const;                       // name or "fn<id>" when anonymous
    bool Cjs() const { return h.cjsModuleCount != 0; }
    const uint8_t* Code(const Func& f) const { return data.data() + f.offset; }
    bool Decode(const Func& f, uint32_t off, Insn& in) const;      // false past the end
    bool DecodeAt(const uint8_t* code, uint32_t size, uint32_t off, Insn& in) const;
    std::vector<Lit> ArrayLit(uint32_t off, uint32_t count) const; // array buffer, starting at byte offset
    std::vector<std::pair<Lit, Lit>> ObjLit(uint32_t keyOff, uint32_t valOff, uint32_t count) const;
    std::string LitText(const Lit& l) const;
    std::string RegExpText(uint32_t id) const;
    std::string KindName(uint32_t strId) const { return strId < strs.size() && strs[strId].ident ? "identifier" : "string"; }
    uint64_t arrayBufOff = 0, objKeyOff = 0, objValOff = 0;        // absolute file offsets of the literal buffers
private:
    bool Tables(std::string& err);
    bool Funcs(std::string& err);
    void Strings();
    void DebugTables();
    size_t Seg(size_t& pos, size_t bytes) const;
    uint64_t strStorageOff_ = 0, regStorageOff_ = 0, fhOff_ = 0, kindsOff_ = 0, identOff_ = 0, smallOff_ = 0, ovfOff_ = 0, bigTabOff_ = 0, regTabOff_ = 0, cjsOff_ = 0, fsrcOff_ = 0;
};

} // namespace hbc
