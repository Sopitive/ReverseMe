#pragma once
// hermes/HbcEvalInt.h -- internal: the per-function expression evaluator of the pseudo-decompiler.
#include "hermes/HbcCfgInt.h"
#include <functional>

namespace hbc {

struct Expr {
    std::string text; int prec = 20; std::vector<uint32_t> strs;
    int lit = 0;                          // 1 object literal, 2 array literal (parts holds the elements)
    std::vector<std::string> parts;
    std::string hint;                     // module-import name (m412), param name, ...
    int64_t depModule = -1;               // dependencyMap[k] resolved to a module id
    int envLevel = -3;                    // -3 not an environment, -2 this function's own, >=0 outer depth
    std::string objText, member;          // set for property reads: text == objText.member (method-call detection)
    uint32_t objReg = 0xFFFFFFFFu;
    bool isStr = false, plain = false;    // string literal (raw holds its contents) / plain property read (may move across calls)
    std::string raw;
};

struct Stmt { std::string text; bool alive = true, effect = false; std::vector<uint32_t> strs; };

struct RegSt {
    bool has = false, constInline = false, mem = false; Expr e; int stmt = -1, reads = 0, defInsn = -1; uint64_t epoch = 0;
    std::vector<std::pair<uint32_t, uint64_t>> src;
};

struct FnCtx {
    Decompiler& D; const Bundle& b; const Index& ix; const Func& f; uint32_t fn; Body B;
    std::vector<RegSt> rs; std::vector<uint64_t> ver; uint64_t epoch = 0;
    std::vector<Stmt> st; std::vector<std::vector<int>> lines;           // statements per instruction
    std::vector<std::string> condTaken, condFall;                        // per jump instruction
    std::vector<std::vector<uint32_t>> condStrs;                         // strings folded into a jump condition
    bool Quiet(int stmt) const { for (size_t k = (size_t)stmt + 1; k < st.size(); ++k) if (st[k].alive && st[k].effect) return false; return true; }
    std::map<uint32_t, int> slotStores;                                  // stores per slot of the local environment (a slot written twice gets no name)
    std::map<uint32_t, std::string> slotsOut;                            // names this function gives its own environment
    std::vector<const std::map<uint32_t, std::string>*> chain;           // outer environments, innermost first
    std::vector<std::pair<uint32_t, uint64_t>> curSrc; int cur = 0;      // sources of the instruction being evaluated
    std::map<uint32_t, int> curCount; std::vector<std::string> notes;
    std::map<uint32_t, std::pair<Expr, uint32_t>> cdef; void NoteConst(uint32_t reg, const Expr& e);
    std::vector<char> needPrev, needNow;                                 // per instruction: this constant definition reaches a read of the register by name
    std::vector<std::vector<uint32_t>> wrOf; std::vector<std::vector<int>> predsOf;
    void MarkNeeded(uint32_t reg, int at);
    std::map<uint32_t, Expr> gconst; std::vector<int> defs; bool pass2 = false, noFacts = false;   // registers with one definition that is a constant: the same value everywhere

    FnCtx(Decompiler& d, uint32_t id);
    bool Run();                                                           // evaluate every block; false when the body cannot be decoded
    Expr Use(uint32_t reg, bool foldable = true, bool relax = false);
    void Def(uint32_t reg, Expr e, bool pure, bool mem = false, bool isConst = false);
    int Emit(const std::string& text, const std::vector<uint32_t>& strs, bool effect);
    void Eval(int i);
    void EvalCall(int i);
    bool EvalPut(int i);
    void EvalJump(int i);
    void EndBlock(int bl);
    std::function<bool(int, uint32_t, const std::string&)> entryHas;      // does block `bl` start with register `reg` known to hold this constant?
    std::string Name(uint32_t reg) const { return "r" + std::to_string(reg); }
};

std::string Quote(const std::string& s, size_t max = 0);
bool IsIdent(const std::string& s);
std::string Paren(const Expr& e, int need);
Expr Prop(const Expr& obj, const std::string& name, uint32_t strId);
Expr Txt(const std::string& text, uint32_t strId = 0xFFFFFFFFu);

} // namespace hbc

namespace hbc {
std::string BaseName(const char* opName);       // strips Long / LongIndex / Short / trailing-L width variants
bool BinOp(const std::string& base, const char** sym, int* prec);
std::string RenderLit(const Expr& e);           // text of an object/array literal from its parts
std::string LitKey(const Bundle& b, const Lit& k);
} // namespace hbc
