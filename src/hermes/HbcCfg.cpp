// hermes/HbcCfg.cpp -- instruction roles, basic blocks and register liveness for the pseudo-decompiler.
#include "hermes/HbcCfgInt.h"
#include <algorithm>
#include <cstring>
namespace hbc {

static bool Is(const Insn& in, const char* n) { return !strcmp(in.Info().name, n); }
static bool Starts(const Insn& in, const char* p) { return !strncmp(in.Info().name, p, strlen(p)); }
bool PureDrop(const Insn& in) {
    if (!WritesDst(in.Info()) || in.NumOps() == 0) return false;
    static const char* const pre[] = { "LoadConst", "LoadParam", "LoadThisNS", "GetGlobalObject", "GetNewTarget", "Mov", "GetById", "TryGetById", "GetByVal", "GetArguments", "LoadFromEnvironment",
        "GetEnvironment", "CreateEnvironment", "CreateInnerEnvironment", "NewObject", "NewArray", "CreateClosure", "CreateRegExp", "CreateThis", "SelectObject", "CoerceThisNS", "GetBuiltinClosure",
        "Negate", "Not", "BitNot", "TypeOf", "Inc", "Dec", "ToNumber", "ToNumeric", "ToInt32", "AddEmptyString", "Add", "Sub", "Mul", "Div", "Mod", "LShift", "RShift", "URshift", "BitAnd", "BitXor", "BitOr",
        "Eq", "StrictEq", "Neq", "StrictNeq", "Less", "Greater", "InstanceOf", "IsIn" };
    for (const char* p : pre) if (!strncmp(in.Info().name, p, strlen(p))) return true;
    return false;
}
bool IsSaveGen(const Insn& in) { return !strncmp(in.Info().name, "SaveGenerator", 13); }
bool IsUncondJump(const Insn& in) { return IsJump(in.Info()) && in.NumOps() == 1 && !IsSaveGen(in); }
bool IsCondJump(const Insn& in) { return IsJump(in.Info()) && in.NumOps() > 1; }
bool IsTerminator(const Insn& in) { return IsUncondJump(in) || Is(in, "Ret") || Is(in, "Throw") || Is(in, "SwitchImm"); }

static void FrameArgs(const Func& f, uint32_t argc, std::vector<uint32_t>& rd) {
    argc = std::min(argc, 65536u);      // (a damaged operand claims up to 4 billion)
    for (uint32_t i = 0; i < argc && f.frameSize >= 7 + i; ++i) rd.push_back(f.frameSize - 7 - i);
}

void Roles(const Func& f, const Insn& in, std::vector<uint32_t>& rd, std::vector<uint32_t>& wr) {
    const OpInfo& o = in.Info(); int n = in.NumOps();
    auto isReg = [&](int i) { return o.types[i] == 'R' || o.types[i] == 'r'; };
    if (Starts(in, "Call") || Starts(in, "Construct")) {
        wr.push_back(in.v[0]);
        if (InlineArgs(o) > 0) { for (int i = 1; i < n; ++i) rd.push_back(in.v[i]); }
        else if (Starts(in, "CallDirect")) FrameArgs(f, in.v[1], rd);
        else if (Starts(in, "CallBuiltin")) FrameArgs(f, in.v[2], rd);
        else { rd.push_back(in.v[1]); FrameArgs(f, in.v[2], rd); }
        return;
    }
    if (Is(in, "ResumeGenerator")) { wr = { in.v[0], in.v[1] }; return; }   // both operands are outputs: the sent value and the is-return flag
    if (Is(in, "CreateThis")) { wr = { in.v[0] }; return; }                  // the pre-made `this` of `new` is not printed
    if (Is(in, "SelectObject")) { wr = { in.v[0] }; rd = { in.v[2] }; return; }
    if (Is(in, "GetPNameList")) { wr = { in.v[0], in.v[2], in.v[3] }; rd = { in.v[1], in.v[2], in.v[3] }; return; }
    if (Is(in, "GetNextPName")) { wr = { in.v[0], in.v[3] }; rd = { in.v[1], in.v[2], in.v[3], in.v[4] }; return; }
    if (Is(in, "IteratorBegin")) { wr = { in.v[0], in.v[1] }; rd = { in.v[1] }; return; }
    if (Is(in, "IteratorNext")) { wr = { in.v[0], in.v[2] }; rd = { in.v[1], in.v[2] }; return; }
    bool w = WritesDst(o); if (w) wr.push_back(in.v[0]);
    bool clos = !strncmp(o.name, "CreateClosure", 13) || !strncmp(o.name, "CreateGenerator", 15) || !strncmp(o.name, "CreateAsyncClosure", 18);   // the environment operand is not printed: not a read
    for (int i = w ? 1 : 0; i < n; ++i) if (isReg(i) && !(clos && i == 1)) rd.push_back(in.v[i]);
}

std::vector<int> SwitchTargets(const Bundle& b, const Func& f, const Insn& in, int32_t* minV, int32_t* defTarget) {
    std::vector<int> r; if (strcmp(in.Info().name, "SwitchImm")) return r;
    int32_t lo = (int32_t)in.v[3], hi = (int32_t)in.v[4]; if (minV) *minV = lo;
    if (defTarget) *defTarget = (int32_t)in.off + (int32_t)in.v[2];
    uint64_t tab = ((uint64_t)f.offset + in.off + in.v[1] + 3) & ~(uint64_t)3;
    if (hi < lo || (int64_t)hi - lo > 4096) return r;
    for (int32_t k = 0; k <= hi - lo; ++k) {
        uint64_t p = tab + 4ull * k; if (p + 4 > b.data.size()) break;
        int32_t rel = (int32_t)(b.data[p] | (b.data[p + 1] << 8) | (b.data[p + 2] << 16) | ((uint32_t)b.data[p + 3] << 24));
        r.push_back((int32_t)in.off + rel);
    }
    return r;
}

} // namespace hbc
