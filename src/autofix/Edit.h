#pragma once
// autofix/Edit.h -- what auto-fix's parts share: a function's C as lines, a piece of the instruction diff, one candidate edit.
#include "text/Text.h"
#include <set>
#include <unordered_map>

namespace autofix {

using namespace txt;

// A piece of the aligned instruction diff (recomp1 --lines): the C lines it came from and its listing.
struct Hunk { int lo = 0, hi = 0, edits = 0; Str listing; bool operator==(const Hunk&) const = default; };

// One candidate edit: its family, what it does in words, and the edit. It returns the text unchanged when it does not fit, may
// throw, or returns "" when it cannot be made.
struct Variant { Str family, what; std::function<Str(const Str&)> edit; };

// The prototypes a function's calls go by: externs.h of the tree, then the definitions in its own file.
using Protos = std::unordered_map<Str, Str>;
struct Externs {
    const Protos* all = nullptr; Protos own;
    const Str* find(const Str& n) const { if (auto i = own.find(n); i != own.end()) return &i->second; if (all) if (auto i = all->find(n); i != all->end()) return &i->second; return nullptr; }
    Lines called(const Str& text, const Str& self) const;   // of the functions the text calls, in order
};

int SigIndex(const Lines& l);                               // the signature's line (the one before `{`), -1: none
void Window(const Str& text, const Hunk& h, int& lo, int& hi);   // the lines (from 1) an edit for the piece may change
void Variants(const Str& text, const Hunk& h, const Externs& ext, const Str& self, std::vector<Variant>& out);
void WholeFunction(const Str& text, std::vector<Variant>& out);   // restructures judged on the whole function
void IfElse(const Str& text, int lo, int hi, std::vector<Variant>& out);
void LoopBound(const Str& text, const Str& window, std::vector<Variant>& out);
Str PreferSpeed(const Str& text);
Str PreferSize(const Str& text);
bool SetsOptimization(const Str& text);                     // it has a #pragma optimize of its own

}   // namespace autofix
