#pragma once
// ---------------------------------------------------------------------------
// JevClassify.h  --  what we ASK Jev about a function, and what an answer means
//
// WHY THIS FILE IS SEPARATE
//   TypeSafe's own guidance is blunt about it: the questions and the thresholds
//   are the part a human has to review, and they should live in ONE file so a
//   reviewer never has to go spelunking for them. Everything below the
//   `kQuestions` block is mechanical. Everything inside it is a judgement call
//   and is meant to be edited.
//
// HOW A QUESTION BECOMES A TAG  (one rule, so a hand-written question set works
// with no extra configuration)
//   * a Choice answer  -> the CHOSEN OPTION becomes the tag, when its
//                         confidence clears --min-conf
//   * a Noul answer    -> the QUESTION ID becomes the tag, when the probability
//                         clears --noul-min
//   * a Score answer   -> never a tag. Scores are graded, and a graded judgement
//                         flattened into a tag is exactly the kind of lie the
//                         annotation store's confidence field exists to prevent.
//                         The score is recorded in `evidence` instead, and the
//                         one named `evidence` additionally GATES writing: a
//                         function the model says it cannot see enough of is not
//                         tagged at all, at any confidence.
//
// WHAT THIS DELIBERATELY DOES NOT DO
//   It does not name functions. A tag is a claim about a CATEGORY, drawn from a
//   closed set, and Jev returns a calibrated probability over that set. A NAME
//   is open-ended generation, which is the one thing a System One model does not
//   do -- and the thing this store would be worst served by guessing at.
// ---------------------------------------------------------------------------

#include "rm_json.h"
#include "JevClient.h"
#include <string>
#include <vector>
#include <map>
#include <set>

namespace jevc {

// ===========================================================================
// ==  THE QUESTIONS.  This is the part to review and edit.                 ==
// ===========================================================================
//
// Bump kQuestionSetVersion on ANY edit below. It is written into every
// annotation's `evidence`, so a store holding answers from two different
// question sets can always say which one produced a given record.
static const char* kQuestionSetVersion = "rm-fnclass-1";

inline rmjson::Value BuiltinQuestions() {
    using rmjson::Value; using rmjson::Object;

    // --- what subsystem is this? ------------------------------------------
    // Options are game-engine subsystems, not generic software categories: the
    // binaries this tool is pointed at are game engines, and "utility" would
    // absorb half the image. `other` and the evidence score below are what keep
    // a forced choice from becoming a confident wrong one.
    Object domain;
    domain["tag-system"]     = Value("Loading, resolving, caching, pruning or reporting on game TAGS / tag groups / tag blocks / tag fields -- the engine's asset database.");
    domain["rendering"]      = Value("Graphics: draw calls, shaders, lightmaps, textures, materials, cameras, render passes, D3D/GPU resources.");
    domain["networking"]     = Value("Sockets, packets, sessions, matchmaking, replication, peers, lobbies, bandwidth, join/leave.");
    domain["gameplay"]       = Value("Simulation of game entities: objects, bipeds, vehicles, weapons, projectiles, damage, physics, collision, AI.");
    domain["memory"]         = Value("Allocators, pools, arenas, heaps, data arrays, reference counting, defragmentation.");
    domain["io-file"]        = Value("File, cache-file and stream reading/writing, paths, directories, async IO, compression.");
    domain["string-text"]    = Value("String formatting, parsing, tokenizing, unicode conversion, localization, printf-style helpers.");
    domain["math"]           = Value("Vector, matrix, quaternion, plane, geometry or random-number routines; numeric transforms with no engine state.");
    domain["console-debug"]  = Value("Developer console commands, logging, asserts, profiling, statistics display, editor and debug-only reporting.");
    domain["input"]          = Value("Controller, keyboard or mouse input: polling devices, mapping buttons to player actions.");
    domain["audio"]          = Value("Sound playback, mixing, sound banks, 3D audio placement.");
    domain["scripting"]      = Value("HaloScript/Megalo-style script compilation, evaluation or the script VM, and gametype/variant rule data.");
    domain["ui-hud"]         = Value("Menus, widgets, screens, HUD elements and their layout or navigation.");
    domain["runtime-crt"]    = Value("Compiler, CRT or standard-library machinery: thunks, exception handling, RTTI, static initializers, container internals.");
    domain["other"]          = Value("None of the above, or the digest shows too little to tell.");

    // --- what SHAPE of routine is it? -------------------------------------
    // Orthogonal to the subsystem, and the more reliable of the two: it is
    // readable off the call/field structure alone, without engine knowledge.
    Object role;
    role["getter-setter"]          = Value("A trivial accessor: reads or writes one or two fields of its argument and returns, with no other work.");
    role["constructor-destructor"] = Value("Initializes or tears down an object, a vtable, or a table of function pointers / registry entries.");
    role["dispatcher"]             = Value("Routes to one of many handlers: a switch over a command or type id, a vtable call, or a table-driven jump.");
    role["worker"]                 = Value("Carries out the actual algorithm or transformation -- loops, computation, multiple distinct steps.");
    role["wrapper-thunk"]          = Value("Forwards almost directly to one other function, adding at most argument shuffling or a null check.");
    role["reporter"]               = Value("Formats and emits human-readable output: printing, logging, dumping a table or a summary.");
    role["validator"]              = Value("Checks a precondition or invariant and returns a verdict or fails, without doing the work itself.");
    role["other"]                  = Value("None of the above.");

    // --- can this be judged at all? ---------------------------------------
    // The gate. A digest with no strings, no distinctive callees and two fields
    // supports no claim, and this is how the model gets to say so instead of
    // being forced to pick a subsystem anyway.
    rmjson::Array evidence;
    evidence.push_back(Value("Almost none: generic code, no strings, no distinctive calls or fields. Any subsystem guess would be speculation."));
    evidence.push_back(Value("Some: suggestive callees, field patterns or argument shapes, but nothing decisive."));
    evidence.push_back(Value("Strong: distinctive strings, an unambiguous call pattern, or a clearly named callee pins what this does."));

    Object q;

    Object qDomain;
    qDomain["type"] = Value("choice");
    qDomain["instructions"] = Value(
        "The state is a STATIC ANALYSIS DIGEST of ONE function from a compiled game-engine binary: "
        "the string literals it references, the functions it calls, the struct fields it reads and writes, "
        "the arguments it passes at each call site, and its size. Function names shown as sub_<address> are "
        "placeholders carrying no information -- ignore them. Which engine subsystem does this function belong to?");
    qDomain["criteria"] = Value(domain);
    q["domain"] = Value(qDomain);

    Object qRole;
    qRole["type"] = Value("choice");
    qRole["instructions"] = Value(
        "Judging only by its structure -- how many fields it touches, how many calls it makes, whether it loops, "
        "whether it prints -- what KIND of routine is this?");
    qRole["criteria"] = Value(role);
    q["role"] = Value(qRole);

    Object qEvidence;
    qEvidence["type"] = Value("score");
    qEvidence["instructions"] = Value(
        "How much evidence does this digest actually contain for deciding what the function is for? "
        "Rate the EVIDENCE, not your confidence in any particular answer.");
    qEvidence["criteria"] = Value(evidence);
    q["evidence"] = Value(qEvidence);

    // --- boolean properties -----------------------------------------------
    // Each id is also its tag, so read these as the tag vocabulary they create.
    auto noul = [&](const char* instr, const char* t, const char* f) {
        Object n;
        n["type"] = Value("noul");
        n["instructions"] = Value(instr);
        Object c; c["true"] = Value(t); c["false"] = Value(f);
        n["criteria"] = Value(c);
        return Value(n);
    };

    q["dev-only"] = noul(
        "Is this developer-only or editor-only tooling rather than code that runs in a shipping game session?",
        "A console command, a debug dump, a statistics report, an assert handler, or editor/tool-build-only code.",
        "Code that runs as part of normal gameplay or engine startup in a shipped build.");

    q["mutates-global"] = noul(
        "Does this function mutate global or long-lived engine state, as opposed to only reading it or working on locals?",
        "Writes to globals, to fields of a long-lived object, or to a registry/table that outlives the call.",
        "Reads and computes only; any writes go to locals or to an output parameter the caller owns.");

    q["allocates"] = noul(
        "Does this function allocate, free or otherwise manage memory blocks?",
        "Calls an allocator, a pool, an arena, a free routine, or manages a block's lifetime itself.",
        "Does no memory management of its own.");

    q["error-path"] = noul(
        "Is this function primarily an error, failure or assertion path rather than the normal success path?",
        "Exists to report, log or handle a failure: assert bodies, error formatters, fatal handlers, retry-on-failure code.",
        "Implements the normal path, even if it contains ordinary error checks along the way.");

    q["parses-data"] = noul(
        "Does this function decode or serialize a structured external format -- a file, a packet, a tag block, a text format?",
        "Reads fields out of, or writes fields into, a buffer whose layout came from outside the program.",
        "Works only on in-memory structures the program itself built.");

    return Value(q);
}
// ===========================================================================
// ==  END OF THE PART TO REVIEW.                                           ==
// ===========================================================================

// --- thresholds (also reviewable; overridable on the command line) ---------
struct Thresholds {
    double minConf   = 0.70;   // a Choice below this does not become a tag
    double highConf  = 0.85;   // at or above this the record is confidence=high
    double noulMin   = 0.80;   // a Noul at or above this becomes a tag
    double evidenceMin = 0.75; // the `evidence` score, normalised 0..1, below which NOTHING is written
};

// --- one function's worth of answers ---------------------------------------
struct Answer {
    std::string id;
    std::string type;          // choice | score | noul
    std::string choice;        // choice only
    double      confidence = 0;// choice/score only
    double      score = 0;     // score only
    double      scoreMax = 0;  // score only: top level index, so score/scoreMax normalises
    double      noul = 0;      // noul only
    std::vector<std::pair<std::string, double>> topProbs;   // choice: best few, for `evidence`
};

struct Classification {
    uint32_t    rva = 0;
    std::string name;
    std::string model;                 // the versioned id that actually answered
    int         inputTokens = 0;
    double      seconds = 0;
    std::vector<Answer> answers;
    std::vector<std::string> tags;     // what ToTags decided
    std::string confidence;            // high | med | low
    std::string evidence;              // the one-line audit trail stored with the record
    std::string skipReason;            // non-empty => deliberately not tagged, and why
    std::string trimmed;               // non-empty => the digest was shortened to fit, and how
    std::string error;                 // non-empty => no usable answer at all

    const Answer* find(const std::string& id) const {
        for (auto& a : answers) if (a.id == id) return &a;
        return nullptr;
    }
};

// --- request ---------------------------------------------------------------
inline std::string BuildRequest(const rmjson::Value& state, const rmjson::Value& questions,
                                const std::string& model) {
    rmjson::Object req;
    req["model"]     = rmjson::Value(model);
    req["state"]     = state;
    req["questions"] = questions;
    return rmjson::Dump(rmjson::Value(req));
}

// --- response --------------------------------------------------------------
// Parses the documented answer shapes and NOTHING else. An answer whose `type`
// we do not recognise is kept with its type recorded rather than dropped, so a
// new primitive shows up as an unread answer instead of vanishing.
inline bool ParseAnswers(const std::string& body, Classification& c, std::string& err) {
    rmjson::Value root;
    if (!rmjson::Parse(body, root, err)) return false;
    if (!root.isObj()) { err = "response is not a JSON object"; return false; }

    c.model       = root["model"].str();
    c.inputTokens = (int)root["usage"]["input_tokens"].num();

    const rmjson::Value& ans = root["answers"];
    if (!ans.isObj()) { err = "response has no `answers` object"; return false; }

    for (auto& kv : ans.o) {
        Answer a;
        a.id   = kv.first;
        a.type = kv.second["type"].str();
        if (a.type == "choice") {
            a.choice     = kv.second["choice"].str();
            a.confidence = kv.second["confidence"].num();
            const rmjson::Value& pr = kv.second["probabilities"];
            if (pr.isObj())
                for (auto& p : pr.o)
                    if (p.second.num() >= 0.01) a.topProbs.push_back({ p.first, p.second.num() });
            std::sort(a.topProbs.begin(), a.topProbs.end(),
                      [](const std::pair<std::string,double>& x, const std::pair<std::string,double>& y) { return x.second > y.second; });
            if (a.topProbs.size() > 3) a.topProbs.resize(3);
        } else if (a.type == "score") {
            a.score      = kv.second["score"].num();
            a.confidence = kv.second["confidence"].num();
            // The legend keys are the level indices, so the largest key is the
            // top level -- which is what turns a raw score into a 0..1 fraction
            // without this file having to know how many levels a question has.
            const rmjson::Value& legend = kv.second["legend"];
            if (legend.isObj())
                for (auto& l : legend.o) {
                    double idx = atof(l.first.c_str());
                    if (idx > a.scoreMax) a.scoreMax = idx;
                }
        } else if (a.type == "noul") {
            a.noul = kv.second["noul"].num();
        }
        c.answers.push_back(std::move(a));
    }
    if (c.answers.empty()) { err = "response carried no answers"; return false; }
    return true;
}

// --- answers -> tags -------------------------------------------------------
inline void ToTags(Classification& c, const Thresholds& th, const std::string& by = "jev") {
    c.tags.clear();

    // The gate first. A digest the model says it cannot read supports no claim,
    // and writing a low-confidence guess anyway is how a store fills with noise
    // that later reads as evidence.
    if (const Answer* ev = c.find("evidence")) {
        double frac = ev->scoreMax > 0 ? ev->score / ev->scoreMax : 1.0;
        if (frac < th.evidenceMin) {
            char b[160];
            snprintf(b, sizeof b, "evidence score %.2f/%.0f (%.0f%%) is below the %.0f%% floor — nothing in the digest supports a claim",
                     ev->score, ev->scoreMax, frac * 100.0, th.evidenceMin * 100.0);
            c.skipReason = b;
            return;
        }
    }

    double lowestChoiceConf = 1.0;
    bool   anyChoice = false;

    for (auto& a : c.answers) {
        if (a.type == "choice") {
            if (a.confidence < th.minConf || a.choice.empty()) continue;
            // `other` is the model declining to place the function. Recording it
            // as a tag would turn a non-answer into a searchable claim.
            if (a.choice == "other") continue;
            c.tags.push_back(a.choice);
            anyChoice = true;
            if (a.confidence < lowestChoiceConf) lowestChoiceConf = a.confidence;
        } else if (a.type == "noul") {
            if (a.noul >= th.noulMin) c.tags.push_back(a.id);
        }
    }

    if (c.tags.empty()) {
        c.skipReason = "no answer cleared its threshold";
        return;
    }

    // The record's confidence is the WEAKEST choice that contributed to it. A
    // record is only as trustworthy as its shakiest claim, and averaging would
    // hide exactly the case worth seeing.
    c.confidence = !anyChoice ? "low"
                 : lowestChoiceConf >= th.highConf ? "high"
                 : "med";

    // `evidence` is the audit trail. It names the model, the question set and
    // the actual probability distribution, so six weeks later the record can be
    // re-judged without re-running anything.
    std::string e = by + " " + (c.model.empty() ? std::string("?") : c.model) + " / " + kQuestionSetVersion + ": ";
    bool first = true;
    for (auto& a : c.answers) {
        if (a.type == "choice") {
            char b[96]; snprintf(b, sizeof b, "%s=%s(p%.2f,c%.2f)", a.id.c_str(), a.choice.c_str(),
                                 a.topProbs.empty() ? 0.0 : a.topProbs[0].second, a.confidence);
            if (!first) e += " "; e += b; first = false;
        } else if (a.type == "noul") {
            char b[64]; snprintf(b, sizeof b, "%s=%.2f", a.id.c_str(), a.noul);
            if (!first) e += " "; e += b; first = false;
        } else if (a.type == "score") {
            char b[64]; snprintf(b, sizeof b, "%s=%.2f/%.0f", a.id.c_str(), a.score, a.scoreMax);
            if (!first) e += " "; e += b; first = false;
        }
    }
    c.evidence = e;
    std::sort(c.tags.begin(), c.tags.end());
}

// --- fitting the state into the model's budget -----------------------------
//
// Jev allows 32k tokens for the state plus the longest question. A digest of a
// 12kb function does not fit: measured on this binary, dense digest JSON runs
// at roughly 0.92 chars per token, and `directCallArgs` alone is 57-75% of the
// payload on the functions that overflow. Sending one anyway earns a
// `max_tokens_exceeded` 400, which loses the function entirely.
//
// So oversized states are TRIMMED rather than dropped, worst-offender first,
// and the trim is RECORDED IN THE STATE ITSELF (`_trimmed`) as well as reported
// to the caller. A model reasoning over a partial digest must be told it is
// partial -- silently truncating the evidence and then asking how much evidence
// there is would corrupt the very gate that keeps weak claims out of the store.
static const size_t kStateCharBudget = 26000;   // ~28k tokens, leaving room for the questions

inline std::string TrimState(rmjson::Value& state, size_t budget = kStateCharBudget) {
    const size_t before = rmjson::Dump(state).size();
    if (before <= budget) return "";
    const rmjson::Value original = state;

    // Each rung is a WHOLE configuration applied to a fresh copy of the original,
    // not a further cut of the previous rung's output. Cutting cumulatively made
    // the call cap bottom out at 4 on a function whose bulk was its 161 tracked
    // objects -- it kept cutting the thing that was not the problem. Trying whole
    // configurations lands on the most generous one that actually fits.
    struct Rung { size_t calls, fields, objs; };
    static const Rung kLadder[] = {
        { 400, 9999, 9999 }, { 240, 32, 9999 }, { 160, 24, 96 }, { 96, 16, 64 },
        {  48,   12,   32 }, {  24, 8,    16 }, {  12,  6, 10 }, {  6,  4, 6 },
    };

    // A call site that passes a string literal names what the callee is for; the
    // 90th call to the same memcpy does not. Keep those first, address order
    // preserved within each class.
    auto capCalls = [](rmjson::Value& st, size_t keep) {
        auto it = st.o.find("directCallArgs");
        if (it == st.o.end() || !it->second.isArr() || it->second.a.size() <= keep) return;
        rmjson::Array informative, plain, kept;
        for (auto& e : it->second.a) {
            bool hasStr = false;
            const rmjson::Value& args = e["args"];
            for (size_t k = 0; k < args.size(); ++k)
                if (args[k].str().find("&\"") != std::string::npos) { hasStr = true; break; }
            (hasStr ? informative : plain).push_back(e);
        }
        for (auto& e : informative) { if (kept.size() >= keep) break; kept.push_back(e); }
        for (auto& e : plain)       { if (kept.size() >= keep) break; kept.push_back(e); }
        it->second.a = kept;
    };
    // The digest emits objects most-accessed first and fields likewise, so a
    // plain prefix keeps the object the function is actually about.
    auto capObjects = [](rmjson::Value& st, size_t objs, size_t fields) {
        auto it = st.o.find("objects");
        if (it == st.o.end() || !it->second.isArr()) return;
        if (it->second.a.size() > objs) it->second.a.resize(objs);
        for (auto& ob : it->second.a) {
            auto fit = ob.o.find("fields");
            if (fit != ob.o.end() && fit->second.isArr() && fit->second.a.size() > fields)
                fit->second.a.resize(fields);
        }
    };

    auto countOf = [&](const char* k) {
        auto it = original.o.find(k);
        return (it != original.o.end() && it->second.isArr()) ? it->second.a.size() : 0;
    };
    const size_t nCalls = countOf("directCallArgs"), nObjs = countOf("objects");

    std::string report;
    for (size_t r = 0; r < sizeof(kLadder) / sizeof(kLadder[0]); ++r) {
        state = original;
        capCalls(state, kLadder[r].calls);
        capObjects(state, kLadder[r].objs, kLadder[r].fields);
        if (rmjson::Dump(state).size() > budget) continue;

        char b[256];
        std::string parts;
        if (nCalls > kLadder[r].calls) {
            snprintf(b, sizeof b, "kept %zu of %zu call sites (string-passing ones first)",
                     kLadder[r].calls, nCalls);
            parts = b;
        }
        if (nObjs > kLadder[r].objs) {
            snprintf(b, sizeof b, "%skept %zu of %zu tracked objects",
                     parts.empty() ? "" : "; ", kLadder[r].objs, nObjs);
            parts += b;
        }
        if (kLadder[r].fields < 9999) {
            snprintf(b, sizeof b, "%sfields capped at %zu per object",
                     parts.empty() ? "" : "; ", kLadder[r].fields);
            parts += b;
        }
        report = parts.empty() ? "shortened to fit" : parts;
        break;
    }

    // Nothing on the ladder fit. `strings` and `calls` are the highest-signal
    // evidence per byte, so they are the last thing standing rather than the
    // first thing cut.
    if (report.empty()) {
        state = original;
        state.o.erase("directCallArgs");
        state.o.erase("objects");
        report = "directCallArgs and objects dropped entirely — this digest cannot fit the state budget";
    }

    // Say so IN the state: the model is about to be asked how much evidence it
    // has, and it is entitled to know that some of it was removed.
    state.o["_trimmed"] = rmjson::Value(
        "This digest was shortened to fit the request budget (" + std::to_string(before) +
        " -> " + std::to_string(rmjson::Dump(state).size()) + " chars). " + report);
    return report;
}

// --- loading a replacement question set ------------------------------------
// The file is the `questions` map exactly as the HTTP API defines it, so it can
// be lifted straight out of a request that was tried by hand. It is NOT
// validated against the API schema here: a malformed question comes back as a
// 422 naming the offending field, which is a better error than anything this
// could invent.
inline bool LoadQuestions(const std::string& path, rmjson::Value& out, std::string& err) {
    std::ifstream f(path);
    if (!f) { err = "cannot open question set: " + path; return false; }
    std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    rmjson::Value v;
    if (!rmjson::Parse(text, v, err)) { err = path + ": " + err; return false; }
    // Accept both a bare questions map and a whole request object with the
    // questions nested inside it, since the latter is what gets pasted around.
    if (v.isObj() && v.has("questions")) v = v["questions"];
    if (!v.isObj() || v.o.empty()) { err = path + ": expected a non-empty object of questions"; return false; }
    out = v;
    return true;
}

} // namespace jevc
