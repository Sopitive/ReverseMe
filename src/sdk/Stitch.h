#pragma once
// sdk/Stitch.h -- everything that gets stitched back together from the dumped SDK: class names and slot names for
// the vtables, names carried over from another binary that embeds the same SDK (--from), destructor pairs.
#include "Vtab3.h"

namespace sdkverb {

struct Stitched { std::vector<VTable> tables; StitchStats st; XOut x; bool haveX = false; size_t added = 0, addedLow = 0; std::map<std::string, std::string> parents;
                 std::vector<sdk::HkClass> classes; std::map<uint32_t, std::string> thisTypes; size_t enumFilled = 0, otherClasses = 0; };

// the matching rounds: anchors, match, align vtables, match again with the aligned slots as soft anchors
inline XRes AlignedMatch(const XSide& SA, const XSide& SB, const Ctx& CA, const Ctx& CB, std::vector<VTable>& ta, std::vector<VTable>& tb, const std::set<std::string>* hide, bool useStrings = true) {
    auto anchors = SlotAnchors(CA, CB, hide); std::vector<std::pair<size_t, size_t>> soft; XRes R;
    for (int round = 0; round < 3; ++round) { R = MatchSides(SA, CA.isMem, SB, CB.isMem, anchors, 0.6, &soft, useStrings); soft = AlignTables(ta, tb, R, SA, SB); }
    return MatchSides(SA, CA.isMem, SB, CB.isMem, anchors, 0.6, &soft, useStrings);
}

inline Stitched StitchAll(const Args& a, Ctx& C, const std::string& sdkName) {
    Stitched S; std::map<std::string, std::string> rttiParents; S.tables = FindVtables(C); LabelByReflection(C, S.tables);
    std::unique_ptr<Ctx> CA; XSide SA, SB; XRes R;
    if (!a.from.empty()) { CA.reset(new Ctx); Args b = a; b.from = ""; b.out = "";
        if (!Prepare(b, a.from, sdkName, *CA)) { std::cerr << "[ERROR] --from " << a.from << ": cannot analyse\n"; CA.reset(); }
        else if (BuildSide(SA, *CA, CA->isMem) && BuildSide(SB, C, C.isMem)) {
            std::vector<VTable> ta = FindVtables(*CA); LabelByReflection(*CA, ta); LabelByConsensus(*CA, ta);
            R = AlignedMatch(SA, SB, *CA, C, ta, S.tables, nullptr); S.x = NamesFromMatches(*CA, C, a.from, R); S.haveX = true; } }
    LabelByRtti(C, S.tables, rttiParents); LabelByConsensus(C, S.tables);
    S.parents = ParentMap(CA.get(), &C); for (auto& kv : rttiParents) S.parents.insert(kv); S.classes = C.classes;
    if (CA) { std::map<std::string, const sdk::HkClass*> ac; for (auto& k : CA->classes) ac[k.name] = &k;       // member details the other binary kept: enum links, class links
        for (auto& k : C.classes) { auto it = ac.find(k.name); if (it == ac.end() || it->second->size != k.size) continue;
            for (auto& m : k.mem) for (auto& am : it->second->mem) if (am.offset == m.offset && am.name == m.name && am.type == m.type) {
                if (m.enumName.empty() && !am.enumName.empty()) { m.enumName = am.enumName; ++S.enumFilled; } if (m.clsName.empty() && !am.clsName.empty()) m.clsName = am.clsName; } }
        S.classes = C.classes; std::set<std::string> have; for (auto& k : C.classes) have.insert(k.name);
        for (auto& k : CA->classes) if (!have.count(k.name)) { S.classes.push_back(k); S.classes.back().vtable = 0; S.classes.back().obj = 0; ++S.otherClasses; } }
    std::set<uint32_t> have; for (auto& n : C.names) have.insert(n.rva);
    auto add = [&](const sdk::NameRec& n) { if (have.count(n.rva)) return; have.insert(n.rva); C.names.push_back(n); ++S.added; if (n.conf == "low") ++S.addedLow; };
    if (S.haveX) for (auto& n : S.x.names) if (n.conf != "low") add(n);
    for (auto& n : StitchNames(C, S.tables, S.parents, S.st)) add(n);
    S.thisTypes = ThisTypes(C.L.in, S.tables, S.parents);
    return S;
}

inline void StitchInto(const Args& a, Ctx& C, const std::string& sdkName) {
    Stitched S = StitchAll(a, C, sdkName); C.stitched = std::make_shared<Stitched>(S);
    fprintf(stderr, "[sdk] vtables: %zu candidate(s), %zu labeled, %zu slot(s); %zu name(s) added (%zu low confidence)%s\n", S.st.tables, S.st.labeled, S.st.slots, S.added, S.addedLow,
            S.haveX ? (", " + std::to_string(S.x.R.m.size()) + " function(s) matched to " + a.from + ", " + std::to_string(S.x.names.size()) + " name(s) carried over").c_str() : "");
}

} // namespace sdkverb
