#pragma once
// cls/Infer.h -- automatic class inference (docs/CLASSES.md). Structural passes only read the image; the name pass reads names.
#include "cls/Merge2.h"
#include <functional>

namespace rmcls {

using FnList = std::vector<std::pair<uint32_t, uint32_t>>;          // sorted [begin,end) function ranges
using NameOf = std::function<std::string(uint32_t)>;                // real (non-auto) name or ""

struct InferOpts {
    bool useNames = true;       // method propagation skips callees that carry an unrelated real name (library helpers)
    bool methods = true;        // call-propagation pass (this-passing callees)
    bool verbose = false;
    std::vector<Rec> seedMembers;   // members another analysis proposes (the type database): placed before the field-based refinement, never over a function that has a class
    int minEvidence = 2;        // this graph: a function needs this many member links to a class to be placed there
};
inline int g_minEvidence = 2;   // `class infer --evidence N` (development / measuring)
struct InferStats {
    size_t rttiClasses = 0, discovered = 0, virtuals = 0, thunks = 0, ctors = 0, dtors = 0, delDtors = 0, inlined = 0, bases = 0, methods = 0, scanned = 0, sites = 0, skippedShared = 0;
    double secs = 0;
};
struct InferResult { std::vector<Rec> recs; InferStats st; };

// Structural inference over the PE at `pePath`. `fns`: the function ranges (NativeAnalyze). Records are by=infer.
bool Infer(const std::string& pePath, const FnList& fns, const NameOf& nameOf, const InferOpts& o, InferResult& out, std::string& err);

struct NameEntry { uint32_t rva = 0; std::string name; bool guess = false; };
// Name-derived records (`Class::method`, `Class_method` for known classes). `known`: class names the image/store already has.
void InferNames(const std::vector<NameEntry>& names, const std::set<std::string>& known, std::vector<Rec>& out, bool includeGuesses = false);
// "a::b<c::d>::e" -> {"a::b<c::d>", "e"} (top-level split); false when there is no top-level "::".
bool SplitQualified(const std::string& name, std::string& cls, std::string& leaf);

}  // namespace rmcls
