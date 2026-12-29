#pragma once
// rpc/TypeDec.h -- decoder of an NDR (NDR32 / DCE) type format string into MIDL-like text.
#include "rpc/Model.h"
#include "rpc/Fc.h"
#include <set>

namespace rpcx {

struct TypeOut {
    std::string text; std::vector<std::string> attrs; bool bad = false, arr = false; std::string why;   // arr: an array / string description (the pointer is implied)
};

class TypeDec {
public:
    TypeDec(const Img& m, uint32_t typeFmtRva, bool newCorr, std::vector<TypeDef>* defs) : m_(m), tf_(typeFmtRva), nc_(newCorr), defs_(defs) {}
    // paramStack: stack offset -> parameter label ("a2"), used to spell [size_is(a2)]
    std::map<uint32_t, std::string> paramStack;
    TypeOut decode(uint32_t off, int depth = 0);              // the type described at typeFmt + off
    TypeOut pointerTo(uint32_t at, int depth);                // a pointer description (kind, flags, ...) located at typeFmt + at
    std::string corr(uint32_t pos, size_t& len, bool& ok, size_t forceLen = 0);   // forceLen 0: guess from the flags   // a correlation descriptor at absolute RVA pos
    void begin(bool newCorr) { nc_ = newCorr; paramStack.clear(); }
    void setCorrLen(size_t n) { corrLen_ = n; }
    int undecoded = 0;
private:
    const Img& m_; uint32_t tf_; bool nc_; size_t corrLen_ = 16; std::vector<TypeDef>* defs_;
    std::set<uint32_t> busy_, done_;
    TypeOut record(uint32_t off, const char* kw, int depth);
    TypeOut arrayOf(uint32_t off, uint8_t fc, int depth);
    TypeOut stringOf(uint32_t off, uint8_t fc);
    TypeOut interfacePtr(uint32_t off);
    TypeOut unionOf(uint32_t off, uint8_t fc, int depth);
    std::string unionArms(uint32_t armsPos, int n, int depth, bool& bad);
    TypeOut elementOf(uint32_t pos, int depth);
    bool pickDescs(uint32_t pos, int n, size_t* lens);            // chooses each descriptor's length so that the element and FC_END follow
    uint32_t membersStart(uint32_t pos, uint8_t fc);
    std::string members(uint32_t pos, int depth, bool& bad);
    TypeOut bad(const std::string& why, uint8_t fc, uint32_t off);
    int16_t s16(uint32_t rva) const { return (int16_t)m_.u16(rva); }
};

} // namespace rpcx
