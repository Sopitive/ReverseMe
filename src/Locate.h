#pragma once
// Locate.h -- `reverseme locate <module> "<question>"`: a JEV-guided backtracking crawl of the
// call graph to narrow down which function is responsible for some behaviour, instead of an
// LLM/human manually walking from function to function.
//
// Reuses everything ask/classify already built rather than re-implementing any of it:
//   sqldb::Resolve/Ensure, sqlq::OpenReadOnly   the module's analysis database
//   jask::DigestBatch + jask::MakeState         the same per-function "state" classify/ask send
//   jask::CustomQuestion                        a dynamic closed-set "choice" question
//   jask::Job / jask::AskBatch / clf::Resolve (Classifier.h)        the actual network call
//
// Algorithm (one classifier request per frontier visit or re-ask, never more):
//   at a function (a "frontier"): ask one choice question whose options are SELF (stop here) plus
//   up to --max-options of its not-yet-eliminated callees. If SELF wins with confidence >=
//   --min-conf, record a hotspot. If a callee wins, recurse into it. If that subtree comes back
//   empty-handed, eliminate that callee HERE and re-ask the SAME frontier with it removed -- the
//   model simply cannot pick an option that isn't offered, which is exactly "do not choose the
//   one already ruled out." Seeds come from string_users_v (keyword match on the question).
#include "ask/AskVerb.h"

namespace jloc {

using jask::CustomQuestion;
using jask::DigestBatch;
using jask::ImportInfo;
using jask::Job;
using jask::LoadImports;
using jask::MakeState;
using jask::Question;
using jask::RunConfig;

struct LocateArgs {
    std::string module, question, model, classifier;
    std::vector<std::string> seedStrings;
    std::vector<std::string> seedFns;   // --from <fn|rva>[,...]: crawl DOWN from these exact functions,
                                        // bypassing keyword/string seeding -- for an anchor-less target
                                        // (no name, no strings) reached from a subsystem entry you know.
    std::vector<std::string> seedClasses;  // --from-class <pat>[,...]: seed from EVERY method of the
                                           // classes matching <pat> -- anchor the crawl in a whole class
                                           // cluster (ctors/vtable slots/methods), great with recovered
                                           // class names (reach_tag_test .i64, RTTI, named classes).
    std::string seedRegistrations;  // --seed-registrations <substr>: seed from the engine's own
                                     // name->handler registrar table (Halo builds) instead of/as well
                                     // as string_users_v -- a HaloScript-registered function's own
                                     // name is almost never referenced as a string FROM ITS OWN BODY
                                     // (it lives in the registrar's data table instead), so
                                     // string-based seeding alone is structurally blind to it.
    bool blind = false, dry = false, json = false, quiet = false, noVerify = false, noNear = false;
    int maxRequests = 30, maxDepth = 8, maxOptions = 8, retries = 4;
    double minConf = 0.70, evidenceMin = 0.5, verifyMin = 0.6;
};

inline bool ParseLocateArgs(int argc, char** argv, LocateArgs& A, std::string& err) {
    std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto nx = [&]() -> std::string { if (i + 1 >= argc) { err = a + " needs a value"; return std::string(); } return argv[++i]; };
        if (!err.empty()) return false;
        if (a == "--seed-strings") { std::string v = nx(); size_t p = 0; while (p <= v.size()) {
                size_t c = v.find(',', p); std::string t = v.substr(p, c == std::string::npos ? std::string::npos : c - p);
                if (!t.empty()) A.seedStrings.push_back(t); if (c == std::string::npos) break; p = c + 1; } }
        else if (a == "--seed-registrations") A.seedRegistrations = nx();
        else if (a == "--from-class" || a == "--seed-class") { std::string v = nx(); size_t p = 0; while (p <= v.size()) {
                size_t c = v.find(',', p); std::string t = v.substr(p, c == std::string::npos ? std::string::npos : c - p);
                if (!t.empty()) A.seedClasses.push_back(t); if (c == std::string::npos) break; p = c + 1; } }
        else if (a == "--from" || a == "--seed-fn") { std::string v = nx(); size_t p = 0; while (p <= v.size()) {
                size_t c = v.find(',', p); std::string t = v.substr(p, c == std::string::npos ? std::string::npos : c - p);
                if (!t.empty()) A.seedFns.push_back(t); if (c == std::string::npos) break; p = c + 1; } }
        else if (a == "--max-requests") A.maxRequests = atoi(nx().c_str());
        else if (a == "--max-depth") A.maxDepth = atoi(nx().c_str());
        else if (a == "--max-options") A.maxOptions = atoi(nx().c_str());
        else if (a == "--min-conf") A.minConf = atof(nx().c_str());
        else if (a == "--evidence-min") A.evidenceMin = atof(nx().c_str());
        else if (a == "--verify-min") A.verifyMin = atof(nx().c_str());
        else if (a == "--no-verify") A.noVerify = true;
        else if (a == "--no-near") A.noNear = true;
        else if (a == "--retries") A.retries = atoi(nx().c_str());
        else if (a == "--model") A.model = nx();
        else if (a == "--classifier") A.classifier = nx();
        else if (a == "--blind") A.blind = true;
        else if (a == "--dry-run" || a == "-n") A.dry = true;
        else if (a == "--json") A.json = true;
        else if (a == "--quiet" || a == "-q") A.quiet = true;
        else if (a.size() > 1 && a[0] == '-') { err = "unknown option " + a; return false; }
        else pos.push_back(a);
    }
    if (!err.empty()) return false;
    if (pos.size() < 2) { err = "usage: reverseme locate <module> \"<question>\" [--seed-strings a,b] [--blind] [--dry-run] [--json]"; return false; }
    A.module = pos[0];
    A.question = pos[1];
    for (size_t i = 2; i < pos.size(); ++i) A.question += " " + pos[i];
    if (A.maxRequests < 1) A.maxRequests = 1;
    if (A.maxDepth < 1) A.maxDepth = 1;
    if (A.maxOptions < 1) A.maxOptions = 1;
    return true;
}

} // namespace jloc
