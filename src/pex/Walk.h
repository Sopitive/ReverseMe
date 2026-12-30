#pragma once
// pex/Walk.h -- a linear register/stack tracker over one function's instructions. It follows constants, addresses of image data
// or code (lea), the original arguments, loads from known argument fields and spills to [rsp+x] / [rbp+x]; it does NOT follow
// branches (instructions are visited in address order), which is enough for the straight-line setup code of drivers
// (DriverEntry stores, registration calls) and is deliberately conservative: every write it does not model makes the register unknown.
#include "pex/Disasm.h"
#include <map>

namespace pex {

struct Val {
    enum K : uint8_t { Unk, Const, Addr, Arg, ArgField, Stack, Global, GField } k = Unk;
    int64_t v = 0;          // Const: value;  Addr: rva;  Arg: argument number;  ArgField: displacement of the load;  Stack: displacement;  Global: rva whose contents were loaded;  GField: [Global v + arg] (a slot of a table whose base pointer is a global)
    int arg = 0;            // ArgField: which argument the field belongs to;  Stack: the base register (RSP / RBP);  GField: the displacement
    bool operator==(const Val& o) const { return k == o.k && v == o.v && arg == o.arg; }
};

class Walker {
public:
    explicit Walker(const CodeIdx& c) : ci(c) {}
    virtual ~Walker() {}
    const CodeIdx& ci; Val reg[16]; std::map<int64_t, Val> slot;       // slot key: base << 40 ^ (disp & mask)
    void Reset() { for (auto& r : reg) r = Val(); slot.clear(); }
    void SetArg(int regNo, int argNo) { reg[regNo].k = Val::Arg; reg[regNo].v = argNo; }
    // hooks (default: nothing)
    virtual void OnStore(const Ins&, const Val& base, int64_t disp, bool indexed, const Val& src) { (void)base; (void)disp; (void)indexed; (void)src; }
    virtual void OnCall(const Ins&) {}                                 // called BEFORE the volatile registers are cleared
    virtual void OnCmp(const Ins&) {}
    void Run(const std::vector<Ins>& code, size_t from = 0, size_t to = (size_t)-1);
    Val Get(const Op& o) const;                                        // value of a register / immediate operand
    static int64_t Key(int base, int64_t disp) { return ((int64_t)(base + 1) << 40) ^ (disp & 0xFFFFFFFFFFLL); }
private:
    void Step(const Ins& x);
};

inline Val Walker::Get(const Op& o) const {
    Val v;
    if (o.k == Op::R && o.reg >= 0 && o.reg < 16) return reg[o.reg];
    if (o.k == Op::Imm) { v.k = Val::Const; v.v = o.imm; }
    return v;
}

inline void Walker::Run(const std::vector<Ins>& code, size_t from, size_t to) {
    for (size_t i = from; i < code.size() && i < to; ++i) Step(code[i]);
}

} // namespace pex
