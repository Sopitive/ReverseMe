#pragma once
// sdk/Physics.h -- find the physics step: which function advances the world one frame, and the functions it delegates to
// (collide / integrate / solve). There is no symbol to look for, so candidates are ranked by what a world step looks like:
//   - its first argument is a pointer to a reflected "world" class, and it reads that class's `simulation` pointer
//   - it takes a float time step (xmm1 read before written)
//   - its callee tree reaches several subsystems (collision, dynamics, constraint solver, broadphase)
//   - it calls virtuals of the class the simulation member points to (a driver, FindDrivers) or of its own vtable (orchestrator)
//   - the program calls it from outside, from few places; strings and class names that say step / integrate / collide
// Reported with the reasons so the ranking can be argued with; when nothing scores, it says so.
#include "Digest.h"

namespace sdkverb {

struct StepCand { size_t f = 0; double score = 0; std::string kind; std::vector<std::string> why; std::set<std::string> subs; };

inline std::vector<StepCand> FindPhysicsStep(DigestCtx& D, const Stitched& S) {
    Ctx& C = *D.C; const sdk::Input& I = C.L.in; std::vector<StepCand> out;
    std::set<std::string> worlds; std::map<std::string, std::vector<int64_t>> simOff;                               // world-like classes and the offsets of their `simulation` member
    for (auto& c : S.classes) { std::string l = c.name; for (auto& ch : l) ch = (char)tolower((unsigned char)ch);
        if (l.find("world") == std::string::npos || l.find("cinfo") != std::string::npos) continue;
        for (auto& m : c.mem) { std::string ml = m.name; for (auto& ch : ml) ch = (char)tolower((unsigned char)ch); if (ml.find("simulation") != std::string::npos && m.type == 20 && ml.find("type") == std::string::npos) simOff[sdk::Ident(c.name)].push_back(m.offset); }
        worlds.insert(sdk::Ident(c.name)); }
    std::set<std::string> subKinds = { "collision", "dynamics", "constraint-solver", "broadphase" };
    for (size_t f = 0; f < I.n(); ++f) { if (!C.isMem[f] || I.size(f) < 120 || I.size(f) > 0x8000) continue;
        { auto nn = D.nm->find(I.fb[f]); if (nn != D.nm->end() && (nn->second.find("calcContentStatistics") != std::string::npos || nn->second.find("deletingDtor") != std::string::npos || nn->second.find("_dtor") != std::string::npos)) continue; }     // statistics walkers and destructors reach everything and mean nothing
        StepCand c; c.f = f; ArgUse u = ScanArgUse(D.h, D.im, I.fb[f], I.fe[f]); std::string wcls; int arg = 0;
        for (int a = 1; a <= 4; ++a) { auto ac = D.argCls.find({ I.fb[f], a - 1 }); if (ac != D.argCls.end() && worlds.count(ac->second)) { wcls = ac->second; arg = a; break; } }
        if (!wcls.empty()) { c.score += 2; c.why.push_back("argument " + std::to_string(arg) + " is a " + wcls + " *"); }
        if (!wcls.empty()) { for (int64_t so : simOff[wcls]) if (u.rd[arg].count(so)) { c.score += 2; c.why.push_back("reads " + wcls + ".simulation"); break; } }
        if (u.xmmArgs & 2u) { c.score += 1.5; c.why.push_back("takes a float argument (a time step?)"); }
        std::set<std::string> subs; std::set<size_t> seen; std::function<void(size_t, int)> walk = [&](size_t g, int d) { if (!seen.insert(g).second) return; if (!D.T->sub[g].empty() && subKinds.count(D.T->sub[g])) subs.insert(D.T->sub[g]);
            if (d >= 3) return; for (uint32_t t : I.out[g]) if (C.isMem[t] && !sdk::IsHub(I, t)) walk(t, d + 1); };
        walk(f, 0); c.subs = subs; if (subs.size() >= 3) { c.score += 2; c.why.push_back("its callees reach " + std::to_string(subs.size()) + " subsystems (" + [&] { std::string r; for (auto& s : subs) r += (r.empty() ? "" : ", ") + s; return r; }() + ")"); }
        else if (subs.size() == 2) { c.score += 1; c.why.push_back("its callees reach 2 subsystems"); }
        size_t outside = 0; for (uint32_t cl : I.in[f]) if (!C.isMem[cl]) ++outside; if (outside >= 1 && outside <= 4) { c.score += 1; c.why.push_back("called from " + std::to_string(outside) + " place(s) outside the SDK"); }
        size_t vc = 0; for (uint16_t v : I.vslot[f]) if (v % 8 == 0) ++vc; if (vc >= 4) { c.score += 1; c.why.push_back(std::to_string(vc) + " distinct virtual calls"); }
        for (uint32_t id : I.strs[f]) { std::string l = I.strText[id]; for (auto& ch : l) ch = (char)tolower((unsigned char)ch); if (l.find("step") != std::string::npos || l.find("simulat") != std::string::npos || l.find("integrate") != std::string::npos || l.find("collide") != std::string::npos) { c.score += 1; c.why.push_back("string \"" + sdk::Clip(I.strText[id], 50) + "\""); break; } }
        if (c.score < 3) continue;
        c.kind = subs.count("constraint-solver") && !subs.count("collision") ? "solve" : subs.count("collision") && !subs.count("dynamics") ? "collide" : u.xmmArgs & 2u ? "world step / integrate" : "driver"; out.push_back(c); }
    std::sort(out.begin(), out.end(), [](const StepCand& a, const StepCand& b) { return a.score != b.score ? a.score > b.score : a.f < b.f; }); if (out.size() > 12) out.resize(12);
    return out;
}

inline std::string PhysicsReport(DigestCtx& D, const std::vector<StepCand>& v) {
    const sdk::Input& I = D.C->L.in; std::ostringstream o;
    o << "\n## Physics step candidates\n\n";
    if (v.empty() || v[0].score < 5) o << "No function scores as a confident world step (best score " << (v.empty() ? 0.0 : v[0].score) << " of about 12): the SDK in this binary may keep the step behind virtual calls through classes that are not reflected, or only the broadphase/narrowphase pieces are linked. The ranked list below is what the heuristics saw.\n\n";
    if (v.empty()) return o.str();
    o << "| rank | function | score | role | reasons |\n|---:|---|---:|---|---|\n"; size_t r = 0;
    for (auto& c : v) { auto it = D.nm->find(I.fb[c.f]); char b[32]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(I.base + I.fb[c.f]));
        o << "| " << ++r << " | `" << (it != D.nm->end() ? it->second : std::string(b)) << "` " << Hex(I.fb[c.f]) << " (" << I.size(c.f) << " b) | " << c.score << " | " << c.kind << " | "; for (size_t i = 0; i < c.why.size(); ++i) o << (i ? "; " : "") << c.why[i]; o << " |\n"; }
    return o.str();
}

} // namespace sdkverb
