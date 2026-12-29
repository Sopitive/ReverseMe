#pragma once
// Locate2.h -- the crawl itself: seeding, callee fetching/ranking, the per-frontier Jev question,
// the best-first priority-queue search with score propagation, hotspot verification, and the report.
//
// The crawl is a best-first search over the call graph, not a strict per-seed depth-first walk:
// every seed's frontier competes in ONE global open queue, ranked by its path score (the product of
// every hop's chosen probability along the way to it) -- so budget flows toward whichever lead is
// currently most promising, across ALL seeds, instead of being able to be exhausted by one weak
// seed's backtracking before a stronger seed ever gets a turn (a real failure mode seen in practice:
// a 30-request budget burned entirely on one seed while the actual answer's seed never got asked).
//
// Each frontier's prompt shows the FULL path taken so far WITH each hop's own prior confidence
// ("A(p=0.82) -> B(p=0.65) -> now at C"), and offers an explicit BACKTRACK option (once the path is
// non-empty) so the model can proactively abandon a branch it now judges to be a wrong turn in ONE
// request, instead of being forced to exhaust every sibling callee first before SELF can fail. A
// BACKTRACK (or an eventual exhaustion) propagates as "this callee is ruled out" one level up to the
// parent frontier, which is then re-asked with a shrunk candidate set -- cascading further up on its
// own if that parent also has nothing left, exactly like the single-seed version used to, just now
// driven by an explicit open-queue state machine instead of the C++ call stack.
//
// A SELF answer that clears --min-conf/--evidence-min is NOT reported on its own anymore: hotspot
// acceptance is also gated on a VERIFICATION request (VerifyHotspot, below) that shows Jev the
// candidate's actual DECOMPILED C (not just the digest) and asks, skeptically, whether the real code
// implements the question's behaviour or merely references a matching string -- confirmed in practice
// (twice, on two different stripped binaries) to be exactly how a data table of field names or a
// registration stub earns a spurious SELF confidence of 1.00: the digest alone can't tell "this
// string is what this code DOES" apart from "this string is just sitting in this code's own
// read-only data". --no-verify restores the old, unverified behaviour.
#include "Locate.h"
#include <functional>
#include <set>
#include <map>
#include <queue>
#include <cmath>
#include <cstring>
#include <tuple>
#include <filesystem>
#include <fstream>
#include <atomic>

namespace jloc {

static const char kSelfOption[] = "SELF";
static const char kBacktrackOption[] = "BACKTRACK";

struct FnRef { uint32_t rva = 0; std::string name; double score = 1.0; };   // score: seed relevance (0..1], used as the crawl's initial path score so the budget prefers relevant seeds

inline std::string DisplayName(const std::string& real, uint32_t rva, bool blind) {
    if (!blind) return real;
    char b[24]; snprintf(b, sizeof b, "sub_%X", rva); return b;
}

// Crude keyword derivation from a free-text question: drop short/stopword-ish tokens, lowercase.
inline std::vector<std::string> Keywords(const std::string& q) {
    static const std::set<std::string> stop = { "the", "a", "an", "is", "are", "of", "for", "to", "in",
        "where", "which", "what", "function", "responsible", "that", "handles", "handle", "this" };
    std::vector<std::string> out; std::string cur;
    auto flush = [&] { std::string t; for (char c : cur) t += (char)tolower((unsigned char)c);
        if (t.size() >= 3 && !stop.count(t)) out.push_back(t); cur.clear(); };
    for (char c : q) { if (isalnum((unsigned char)c)) cur += c; else flush(); }
    flush();
    return out;
}

// Seed functions: whatever references a string matching any keyword (string_users_v, confirmed
// in research to immediately surface e.g. player_spawn for "respawn" -- no network call).
inline std::set<uint32_t> SeedForKeyword(rmsql::Db& db, const std::string& kw, std::map<uint32_t, std::string>& names) {
    std::set<uint32_t> out; std::string err; rmsql::Stmt s;
    if (!s.prepare(db.get(), "SELECT DISTINCT func, func_name FROM string_users_v WHERE text LIKE ?1 ESCAPE '\\' AND func IS NOT NULL", err)) return out;
    s.t(1, "%" + kw + "%");
    while (s.step() == SQLITE_ROW) { uint32_t rva = (uint32_t)s.int64(0); out.insert(rva); if (!names.count(rva)) names[rva] = s.text(1); }
    return out;
}

// Functions whose own NAME contains the keyword (not just a string they reference). Catches a named
// target directly -- e.g. "biped" matches VariantCommand_DebugBipedTeleport even though its body
// references no "biped" string. Skips auto sub_<VA> names (no meaning to match).
inline std::set<uint32_t> SeedByName(rmsql::Db& db, const std::string& kw, std::map<uint32_t, std::string>& names) {
    std::set<uint32_t> out; std::string err; rmsql::Stmt s;
    if (!s.prepare(db.get(), "SELECT rva, name FROM functions WHERE name LIKE ?1 ESCAPE '\\' AND name IS NOT NULL AND name NOT LIKE 'sub\\_%' ESCAPE '\\'", err)) return out;
    s.t(1, "%" + kw + "%");
    while (s.step() == SQLITE_ROW) { uint32_t rva = (uint32_t)s.int64(0); out.insert(rva); if (!names.count(rva)) names[rva] = s.text(1); }
    return out;
}

// Methods of a class whose own NAME matches the keyword -- the whole semantic cluster (ctors, vtable
// slots, methods), which a string/name seed would scatter across. A keyword hitting class `c_biped`
// seeds every biped method at once. Skips auto cls_<VA> classes (not descriptive). `clsLike` may be a
// substring (default) or used by --from-class for an explicit class pattern.
inline std::set<uint32_t> SeedByClass(rmsql::Db& db, const std::string& pat, std::map<uint32_t, std::string>& names, bool descriptiveOnly = true) {
    std::set<uint32_t> out; std::string err; rmsql::Stmt s;
    // descriptiveOnly (auto keyword path): skip auto cls_<VA> names. Explicit --from-class allows them,
    // so you can seed the target's own class (e.g. cls_996C28) when `whichvt`/RTTI told you which it is.
    std::string sql = "SELECT DISTINCT m.func, m.class, f.display FROM class_members m LEFT JOIN functions f ON f.rva = m.func "
                      "WHERE m.class LIKE ?1 ESCAPE '\\' AND m.func IS NOT NULL";
    if (descriptiveOnly) sql += " AND m.class NOT LIKE 'cls\\_%' ESCAPE '\\'";
    if (!s.prepare(db.get(), sql, err)) return out;
    s.t(1, "%" + pat + "%");
    while (s.step() == SQLITE_ROW) { uint32_t r = (uint32_t)s.int64(0); out.insert(r);
        if (!names.count(r)) { std::string d = s.text(2); names[r] = d.empty() ? std::string(s.text(1)) : d; } }
    return out;
}

// Seeds RANKED by relevance, not a flat set. Each seed scores the sum over the keywords it matches of
// that keyword's SPECIFICITY weight (1/sqrt(total hits) -- a rare term like "respawn" counts far more
// than a generic "player"), with a NAME match worth double a referenced-string match. The score (0..1]
// becomes the crawl's initial path score, so the request budget is spent on the most relevant seeds
// and their subtrees first -- the old flat 1.0-for-every-seed spread it evenly across string-coincidence
// noise. (Replaces the earlier cheapest-keyword-only heuristic.)
inline std::vector<FnRef> SeedFunctions(rmsql::Db& db, const std::vector<std::string>& keywords, size_t cap = 40, bool useNames = true) {
    std::map<uint32_t, std::string> names;
    std::map<uint32_t, double> score;
    for (auto& kw : keywords) {
        std::set<uint32_t> strH = SeedForKeyword(db, kw, names);
        std::set<uint32_t> nameH = useNames ? SeedByName(db, kw, names) : std::set<uint32_t>{};   // --blind: no name-based seeding (would use the symbol table a blind run withholds)
        std::set<uint32_t> clsH = useNames ? SeedByClass(db, kw, names) : std::set<uint32_t>{};   // keyword matching a descriptive CLASS name seeds its whole method cluster
        size_t total = strH.size() + nameH.size() + clsH.size();
        if (total == 0) continue;
        double w = 1.0 / std::sqrt((double)total + 1.0);   // specificity: a keyword that matches less is worth more
        for (uint32_t r : strH) score[r] += w;
        for (uint32_t r : nameH) score[r] += 2.0 * w;      // a name match is a stronger signal than a referenced string
        for (uint32_t r : clsH) score[r] += 2.5 * w;       // a class-name match (the whole cluster) is the strongest
    }
    if (score.empty()) return {};
    double mx = 0; for (auto& kv : score) mx = std::max(mx, kv.second);
    std::vector<std::pair<double, uint32_t>> ranked; for (auto& kv : score) ranked.push_back({ kv.second, kv.first });
    std::sort(ranked.begin(), ranked.end(), [](auto& a, auto& b) { return a.first != b.first ? a.first > b.first : a.second < b.second; });
    std::vector<FnRef> out;
    for (size_t i = 0; i < ranked.size() && i < cap; ++i) {
        FnRef f; f.rva = ranked[i].second; f.name = names[f.rva]; f.score = mx > 0 ? ranked[i].first / mx : 1.0;
        out.push_back(f);
    }
    return out;
}

// Seed from the engine's own registrar table (Halo builds) instead of string_users_v: a
// HaloScript-registered function's own name almost never appears as a string referenced FROM ITS OWN
// BODY (it lives in the registrar's data table instead, read by the `registrations` verb's
// `lea name; lea handler; call` triple scan) -- so string-based seeding is structurally blind to it,
// confirmed in practice on three different stripped Halo binaries. Shells out to `registrations
// <module> --json` (a free, no-network query) rather than re-deriving that parsing here.
static std::atomic<int> g_locateTmpSeq{ 0 };
inline std::vector<FnRef> SeedFromRegistrations(const std::string& modName, const std::string& substr) {
    std::vector<FnRef> out;
    std::string exe = hybridverb::SelfExePath();
    if (exe.empty()) return out;
    std::string tmp = (std::filesystem::temp_directory_path() /
        ("rm_locate_regs_" + std::to_string(g_locateTmpSeq.fetch_add(1)) + ".json")).string();
    std::vector<std::string> args = { exe, "registrations", modName, "--min", "1", "--json" };
    hybridverb::RunCapturing(args, tmp);
    std::ifstream f(tmp, std::ios::binary);
    std::string js((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    f.close(); std::remove(tmp.c_str());
    if (js.empty()) return out;
    rmjson::Value doc; std::string pe;
    if (!rmjson::Parse(js, doc, pe)) return out;
    std::string lsub; for (char c : substr) lsub += (char)tolower((unsigned char)c);
    const rmjson::Value& regs = doc["registrars"];
    std::set<uint32_t> seen;
    for (size_t i = 0; i < regs.size(); ++i) {
        const rmjson::Value& list = regs[i]["registrations"];
        for (size_t j = 0; j < list.size(); ++j) {
            std::string nm = list[j]["name"].str("");
            std::string lname; for (char c : nm) lname += (char)tolower((unsigned char)c);
            if (!lsub.empty() && lname.find(lsub) == std::string::npos) continue;
            std::string h = list[j]["handler"].str("0");
            uint32_t rva = (uint32_t)strtoul(h.c_str() + (h.compare(0, 2, "0x") == 0 ? 2 : 0), nullptr, 16);
            if (rva && !seen.count(rva)) { seen.insert(rva); out.push_back({ rva, nm }); }
        }
    }
    return out;
}

// Direct callers of a function (callers_v), deduped -- for neighborhood seed expansion (go UP so the
// crawl can then descend into the seed's SIBLINGS, which a downward-only crawl from the seed misses).
inline std::vector<uint32_t> Callers(rmsql::Db& db, uint32_t rva) {
    std::set<uint32_t> found; std::string err; rmsql::Stmt s;
    if (s.prepare(db.get(), "SELECT DISTINCT caller FROM callers_v WHERE func = ?1 AND caller IS NOT NULL", err)) {
        s.i(1, (long long)rva);
        while (s.step() == SQLITE_ROW) found.insert((uint32_t)s.int64(0));
    }
    return std::vector<uint32_t>(found.begin(), found.end());
}

// One-hop callees (callees_v already resolves vtable/vcall/fnptr-table edges -- see schema), deduped.
inline std::vector<FnRef> Callees(rmsql::Db& db, uint32_t rva) {
    std::map<uint32_t, std::string> found; std::string err; rmsql::Stmt s;
    if (s.prepare(db.get(), "SELECT DISTINCT callee, callee_name FROM callees_v WHERE func = ?1 AND callee IS NOT NULL", err)) {
        s.i(1, (long long)rva);
        while (s.step() == SQLITE_ROW) { uint32_t c = (uint32_t)s.int64(0); if (!found.count(c)) found[c] = s.text(1); }
    }
    std::vector<FnRef> out; for (auto& kv : found) out.push_back({ kv.first, kv.second });
    return out;
}

// Cheap local ranking (no network call) when there are more candidates than --max-options:
// keyword overlap against the callee's own name and the strings it references. Not a Jev call --
// just picks which candidates are worth spending a real request on.
inline double KeywordScore(rmsql::Db& db, uint32_t rva, const std::string& name, const std::vector<std::string>& keywords) {
    double score = 0; std::string lname; for (char c : name) lname += (char)tolower((unsigned char)c);
    for (auto& kw : keywords) if (lname.find(kw) != std::string::npos) score += 2.0;
    std::string err; rmsql::Stmt s;
    if (s.prepare(db.get(), "SELECT text FROM string_users_v WHERE func = ?1 LIMIT 40", err)) {
        s.i(1, (long long)rva);
        while (s.step() == SQLITE_ROW) { std::string t = s.text(0); for (char& c : t) c = (char)tolower((unsigned char)c);
            for (auto& kw : keywords) if (t.find(kw) != std::string::npos) score += 1.0; }
    }
    return score;
}

inline void CapOptions(rmsql::Db& db, std::vector<FnRef>& opts, int maxOptions, const std::vector<std::string>& keywords) {
    if ((int)opts.size() <= maxOptions) return;
    std::vector<std::pair<double, FnRef>> scored;
    for (auto& o : opts) scored.push_back({ KeywordScore(db, o.rva, o.name, keywords), o });
    std::stable_sort(scored.begin(), scored.end(), [](auto& a, auto& b) { return a.first > b.first; });   // stable: when scores tie (a string-less cluster all at 0), the first/structural callees survive -- e.g. a ctor's own main call
    opts.clear(); for (int i = 0; i < maxOptions && i < (int)scored.size(); ++i) opts.push_back(scored[i].second);
}

// A compact, no-network "what this function does" line from its digest JSON, used to describe each
// callee OPTION so the crawl judges by behaviour instead of a bare sub_<rva> name. Leads with the
// shared ctor/constant fingerprint (jask::Fingerprint -- same signal the SELF state carries), then
// strings and calls. Strings are binary content (kept even in --blind); callee NAMES come from the
// analysis/symbol layer, so --blind shows only their count, never leaking the symbol table.
inline std::string GistOf(const rmjson::Value& d, bool blind) {
    std::string g = jask::Fingerprint(d);   // ctor/vtable-install + field-write count + distinctive stored constants
    const rmjson::Value& ss = d["strings"];
    if (ss.size()) {
        g += (g.empty() ? "" : "; ") + std::string("refs ");
        size_t n = ss.size() < 3 ? ss.size() : 3;
        for (size_t i = 0; i < n; ++i) { std::string s = ss[i].str(""); if (s.size() > 48) s = s.substr(0, 48) + "..."; g += (i ? ", " : "") + ("\"" + s + "\""); }
        if (ss.size() > 3) g += ", +" + std::to_string(ss.size() - 3) + " more";
    }
    const rmjson::Value& cc = d["calls"];
    if (cc.size()) {
        g += (g.empty() ? "" : "; ");
        if (blind) g += "calls " + std::to_string(cc.size()) + " fn(s)";
        else { g += "calls "; size_t n = cc.size() < 4 ? cc.size() : 4;
            for (size_t i = 0; i < n; ++i) g += (i ? ", " : "") + cc[i].str("");
            if (cc.size() > 4) g += ", +" + std::to_string(cc.size() - 4); }
    }
    if (g.empty()) g = "leaf: no strings or direct calls";
    return g;
}

struct PathStep { uint32_t rva; std::string name; double prob; };

struct Hotspot { uint32_t rva; std::string name; double prob; double verifyProb; std::vector<PathStep> path; };

// One function's state in the open-queue search: the path that reached it (if it has a parent), the
// callees discovered the first time it was expanded, and which of those have since been ruled out.
struct NodeState {
    bool initialized = false, hasParent = false;
    uint32_t parent = 0;
    double priorScore = 1.0;               // path score up to (and including) reaching this node
    std::vector<PathStep> path;            // ancestors, not including this node itself
    std::vector<FnRef> candidates;
    std::set<uint32_t> eliminated;
};

struct Ctx {
    rmsql::Db* db = nullptr;
    sqldb::Target* T = nullptr;
    RunConfig cfg;
    int requests = 0;
    std::set<uint32_t> everQueued;         // a function that has ever become a node -- never a second node for the same rva
    std::map<uint32_t, NodeState> nodeStates;
    std::map<uint32_t, std::string> nodeName;
    std::vector<Hotspot> hotspots;
    // Best "lead" per function: the highest confidence the crawl ever put on it, either as a SELF
    // candidate (p<bar) or as a navigation target it descended toward. Reported when NOTHING clears
    // the SELF bar, so a crawl that clearly converged (e.g. kept pointing at sub_X at 0.62) still
    // hands back its best guess instead of a bare "no hotspot found".
    std::map<uint32_t, std::pair<double, std::string>> leads;
    void lead(uint32_t rva, double p, const std::string& nm) { auto it = leads.find(rva); if (it == leads.end() || p > it->second.first) leads[rva] = { p, nm }; }
    bool quiet = false, blind = false;
    std::function<void(const std::string&)> log;
};

// One question = SELF + up to --max-options callees not yet eliminated. Returns false on a
// network/parse failure (the caller treats that frontier as exhausted, not as "SELF wins").
//
// `evidence` (0..1, from the SAME evidence-score mechanism ask/classify already send with every
// question -- AskModel.h's RequestQuestions adds it automatically) matters because confidence
// alone is not trustworthy here: confirmed twice, on two different binaries, that a tiny,
// content-free leaf function (no strings, no calls -- "almost none" of the state bears on the
// question) can get a spurious confidence of 1.00 for SELF, drowning out a genuinely relevant,
// content-rich candidate that scored lower on confidence alone. Explore() gates SELF acceptance
// on evidence, not just confidence, for exactly this reason.
struct AskOutcome { bool ok = false; std::string winner; double prob = 0; double evidence = 1.0; };

inline AskOutcome AskFrontier(Ctx& ctx, const LocateArgs& A, uint32_t rva, const std::string& name,
                              const std::vector<PathStep>& path, const std::vector<FnRef>& opts) {
    AskOutcome out;
    // Show each ancestor WITH the confidence it was chosen at, not just its name -- this is the
    // "rescoring" context: the model sees its own prior commitments along this exact chain and can
    // judge whether they still look sound now that it can see further, instead of only ever
    // reasoning about one isolated hop at a time.
    std::string trail;
    for (auto& s : path) {
        char pbuf[16]; snprintf(pbuf, sizeof pbuf, "(p=%.2f)", s.prob);
        trail += (trail.empty() ? "" : " -> ") + DisplayName(s.name, s.rva, A.blind) + pbuf;
    }
    trail += trail.empty() ? DisplayName(name, rva, A.blind) : (" -> " + DisplayName(name, rva, A.blind));

    std::string text = A.question +
        "\nYou are deciding, one call-graph hop at a time, whether THIS function is the answer or "
        "whether a specific callee is more likely to lead to it. Path so far, with this crawl's own "
        "prior confidence recorded at each hop: " + trail + ".\n"
        "Choose SELF if this function itself is (or directly implements) the answer.";
    if (!path.empty())
        text += " Choose " + std::string(kBacktrackOption) + " if, now that you can see this far, an "
        "earlier step in this path was likely a wrong turn and this whole branch is unlikely to reach "
        "the answer -- this abandons the branch immediately instead of exhausting every remaining "
        "callee here first.";
    text += " Otherwise choose the single callee most likely to lead toward it. Options not listed "
        "here have already been ruled out along this exact path and must not be chosen.";
    // Digest SELF and EVERY candidate callee in one no-network batch, so each callee option can carry a
    // gist of what it does (the strings it references, what it calls). Previously only SELF was digested
    // and callees were shown name-only, so the crawl picked the next hop by guessing from a sub_<rva>
    // label -- the core reason locate wandered. One `rm digest` subprocess covers the whole frontier.
    std::vector<uint32_t> batch = { rva }; for (auto& o : opts) batch.push_back(o.rva);
    std::map<uint32_t, rmjson::Value> dig; std::string err;
    if (!DigestBatch(ctx.T->modName, batch, dig, err) || !dig.count(rva)) { out.ok = false; return out; }

    std::vector<std::string> options = { kSelfOption };
    std::vector<std::string> critArgs;
    critArgs.push_back(std::string(kSelfOption) + "=This function itself is, or directly implements, the answer to: " + A.question);
    if (!path.empty()) {
        options.push_back(kBacktrackOption);
        critArgs.push_back(std::string(kBacktrackOption) + "=An earlier step in this path was likely wrong; this branch is unlikely to reach the answer, abandon it now.");
    }
    for (auto& o : opts) {
        std::string label = DisplayName(o.name, o.rva, A.blind);
        // option labels must be one word (AskModel.h's CustomQuestion/LoadQuestionsFile rule) --
        // function names/sub_<rva> already are.
        options.push_back(label);
        std::string crit = label + "=Going through this callee is the most likely next hop toward the answer.";
        if (dig.count(o.rva)) crit += "  [" + label + " does: " + GistOf(dig[o.rva], A.blind) + "]";
        critArgs.push_back(crit);
    }
    Question q = CustomQuestion(text, "locate", options, critArgs);

    ImportInfo imps; std::vector<uint32_t> selfBatch = { rva }; LoadImports(*ctx.db, selfBatch, imps);
    std::string trimmed;
    rmjson::Value state = MakeState(dig[rva], rva, imps, nullptr, 0, trimmed);

    Job j; j.rva = rva; j.name = DisplayName(name, rva, A.blind); j.state = state; j.qs = { &q }; j.trimmed = trimmed;
    std::vector<jask::AnswerRow> rows; jask::RunStats stats;
    std::vector<Job> jobs = { j };
    jask::AskBatch(ctx.cfg, jobs, rows, stats);
    if (rows.empty()) { out.ok = false; return out; }
    out.ok = true; out.winner = rows[0].choice;
    out.prob = rows[0].prob;       // the model's own confidence in its .choice
    out.evidence = rows[0].evidence; // how much of the digest actually bears on this question (0..1)
    return out;
}

// Second-opinion gate for a SELF answer that already cleared --min-conf/--evidence-min: shows Jev the
// candidate's actual DECOMPILED C (via a subprocess `func` call, not the digest machinery) and asks a
// skeptical yes/no question. This is the check that catches exactly what confidence+evidence alone
// did not: a data table of field names, a registration/registrar stub, or a constructor that merely
// references a matching string without any code of its own that performs the question's behaviour.
// Any infrastructure hiccup here (can't find our own exe, can't decompile, request failed) ACCEPTS the
// candidate rather than silently dropping a real hotspot over a verification-pipeline failure.
inline bool VerifyHotspot(Ctx& ctx, const LocateArgs& A, uint32_t rva, const std::string& name, double& verifyProb) {
    verifyProb = 1.0;
    if (A.noVerify) return true;
    if (ctx.requests >= A.maxRequests) return true;
    std::string exe = hybridverb::SelfExePath();
    if (exe.empty()) return true;

    char hexbuf[16]; snprintf(hexbuf, sizeof hexbuf, "0x%X", rva);
    static std::atomic<int> seq{ 0 };
    std::string tmp = (std::filesystem::temp_directory_path() /
        ("rm_locate_verify_" + std::to_string(rva) + "_" + std::to_string(seq.fetch_add(1)) + ".txt")).string();
    std::vector<std::string> args = { exe, "func", ctx.T->modName, hexbuf };
    hybridverb::RunCapturing(args, tmp);
    std::ifstream f(tmp, std::ios::binary);
    std::string code((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    f.close(); std::remove(tmp.c_str());
    if (code.empty()) return true;

    std::string text = "Based on the DECOMPILED C CODE shown below (not a summary of facts about it), does this "
        "function's ACTUAL LOGIC really implement: " + A.question + "? Answer NO if this is merely a data table, "
        "a struct of field names, a string-registration/registrar stub, or a constructor that happens to reference "
        "a matching string or name without itself performing the control flow or state mutation the question describes.";
    std::vector<std::string> options = { "YES", "NO" };
    std::vector<std::string> crit = {
        "YES=The decompiled code's own control flow and state changes genuinely implement the question's behaviour.",
        "NO=This is a data table, registrar/registration stub, name list, or otherwise does not itself perform the "
            "behaviour -- it only references a matching name or string." };
    Question q = CustomQuestion(text, "locate_verify", options, crit);

    ImportInfo imps; std::vector<uint32_t> batch = { rva }; LoadImports(*ctx.db, batch, imps);
    std::map<uint32_t, rmjson::Value> dig; std::string err;
    if (!DigestBatch(ctx.T->modName, batch, dig, err) || !dig.count(rva)) return true;
    std::string trimmed;
    rmjson::Value state = MakeState(dig[rva], rva, imps, &code, 6000, trimmed);

    Job j; j.rva = rva; j.name = DisplayName(name, rva, A.blind); j.state = state; j.qs = { &q }; j.trimmed = trimmed;
    std::vector<jask::AnswerRow> rows; jask::RunStats stats;
    std::vector<Job> jobs = { j };
    jask::AskBatch(ctx.cfg, jobs, rows, stats);
    ++ctx.requests;
    if (rows.empty()) return true;
    verifyProb = (rows[0].choice == "YES") ? rows[0].prob : (1.0 - rows[0].prob);
    if (ctx.log) ctx.log("  [verify] " + DisplayName(name, rva, A.blind) + ": " + rows[0].choice + " (p=" + std::to_string(rows[0].prob) + ")");
    return verifyProb >= A.verifyMin;
}

enum class Outcome { Hotspot, Descend, Exhausted, Failed };
struct ExpandResult { Outcome outcome; uint32_t childRva = 0; std::string childName; double childProb = 0, selfProb = 0; };

// One Jev question at a frontier: initializes its candidate list on first visit, asks SELF vs.
// BACKTRACK vs. not-yet-eliminated callees, and reports what happened -- the caller (the open-queue
// loop below) is the one that turns "Exhausted" into "eliminate me at my parent and re-ask it".
inline ExpandResult ExpandNode(Ctx& ctx, const LocateArgs& A, uint32_t rva, const std::string& name, NodeState& st) {
    ExpandResult r;
    if ((int)st.path.size() >= A.maxDepth) { r.outcome = Outcome::Exhausted; return r; }
    if (!st.initialized) {
        std::vector<FnRef> all = Callees(*ctx.db, rva);
        std::set<uint32_t> inPath; for (auto& s : st.path) inPath.insert(s.rva);
        for (auto& c : all) if (!inPath.count(c.rva) && c.rva != rva && !ctx.everQueued.count(c.rva)) st.candidates.push_back(c);
        st.initialized = true;
    }
    if (ctx.requests >= A.maxRequests) { r.outcome = Outcome::Failed; return r; }

    std::vector<FnRef> opts; for (auto& c : st.candidates) if (!st.eliminated.count(c.rva)) opts.push_back(c);
    auto kw = Keywords(A.question);
    CapOptions(*ctx.db, opts, A.maxOptions, kw);

    AskOutcome a = AskFrontier(ctx, A, rva, name, st.path, opts);
    ++ctx.requests;
    if (ctx.log) {
        std::string line = "[" + std::to_string(ctx.requests) + "/" + std::to_string(A.maxRequests) + "] " +
            DisplayName(name, rva, A.blind) + ": ";
        if (!a.ok) line += "request failed";
        else {
            bool belowBar = a.winner != kSelfOption && a.winner != kBacktrackOption && a.prob < A.minConf;
            line += a.winner + " (p=" + std::to_string(a.prob) + ")" + (belowBar ? "  [below --min-conf -- not acted on]" : "");
        }
        ctx.log(line);
    }
    if (!a.ok) { r.outcome = Outcome::Failed; return r; }

    if (a.winner == kSelfOption) {
        ctx.lead(rva, a.prob * (a.evidence >= A.evidenceMin ? 1.0 : 0.5), name);   // a SELF guess (even sub-bar) is a lead; discount it when evidence is thin
        if (a.prob >= A.minConf && a.evidence >= A.evidenceMin) { r.outcome = Outcome::Hotspot; r.selfProb = a.prob; return r; }
        if (ctx.log && a.prob >= A.minConf && a.evidence < A.evidenceMin)
            ctx.log("  (rejected: confident but evidence " + std::to_string(a.evidence) + " < " + std::to_string(A.evidenceMin) + " -- likely a content-free leaf, not a real answer)");
        r.outcome = Outcome::Exhausted; return r;
    }
    if (a.winner == kBacktrackOption) {
        if (ctx.log) ctx.log("  (backtrack: the crawler judged this branch unlikely to reach the answer)");
        r.outcome = Outcome::Exhausted; return r;
    }
    FnRef chosen{}; bool found = false;
    for (auto& o : opts) if (DisplayName(o.name, o.rva, A.blind) == a.winner) { chosen = o; found = true; break; }
    if (found) ctx.lead(chosen.rva, a.prob, chosen.name);   // the function the crawl pointed at is a lead, even when its prob was below the descent bar
    if (!found || a.prob < A.minConf) { r.outcome = Outcome::Exhausted; return r; }

    r.outcome = Outcome::Descend; r.childRva = chosen.rva; r.childName = chosen.name; r.childProb = a.prob;
    return r;
}

// Best-first crawl over ALL seeds at once: one open priority queue, ranked by path score (the
// product of every hop's chosen probability along the way to a node), so whichever lead currently
// looks most promising -- across every seed, not just the one that happened to run first -- is
// always what the next request is spent on.
inline void RunQueueCrawl(Ctx& ctx, const LocateArgs& A, const std::vector<FnRef>& seeds) {
    using QItem = std::tuple<double, long long, uint32_t>;   // (priorScore, insertion order, rva)
    std::priority_queue<QItem> open;
    long long seq = 0;
    for (auto& s : seeds) {
        if (ctx.everQueued.count(s.rva)) continue;
        ctx.everQueued.insert(s.rva);
        NodeState st; st.priorScore = s.score;   // relevance-ranked: the budget prefers the most relevant seeds and their subtrees
        ctx.nodeStates[s.rva] = st; ctx.nodeName[s.rva] = s.name;
        open.push({ s.score, seq++, s.rva });
    }
    std::set<uint32_t> resolved;   // Hotspot or (truly) Exhausted -- terminal, never re-enter

    while (!open.empty()) {
        if (ctx.requests >= A.maxRequests) { if (ctx.log) ctx.log("budget exhausted (--max-requests)"); break; }
        auto [score, ord, rva] = open.top(); open.pop();
        (void)ord;
        if (resolved.count(rva)) continue;   // stale queue entry from before a re-push
        NodeState& st = ctx.nodeStates[rva];
        std::string name = ctx.nodeName[rva];

        ExpandResult r = ExpandNode(ctx, A, rva, name, st);
        if (r.outcome == Outcome::Failed) { if (ctx.log) ctx.log("  (request failed -- treating this frontier as a dead end, not aborting the whole crawl)"); r.outcome = Outcome::Exhausted; }

        if (r.outcome == Outcome::Hotspot) {
            resolved.insert(rva);
            double verifyProb = 1.0;
            if (VerifyHotspot(ctx, A, rva, name, verifyProb)) {
                ctx.hotspots.push_back({ rva, name, r.selfProb, verifyProb, st.path });
            } else {
                if (ctx.log) ctx.log("  (verification rejected this SELF answer -- treating as a dead end here)");
                if (st.hasParent) { NodeState& pst = ctx.nodeStates[st.parent]; pst.eliminated.insert(rva); resolved.erase(st.parent); open.push({ pst.priorScore, seq++, st.parent }); }
            }
            continue;
        }
        if (r.outcome == Outcome::Exhausted) {
            resolved.insert(rva);
            if (st.hasParent) {
                NodeState& pst = ctx.nodeStates[st.parent];
                pst.eliminated.insert(rva);
                resolved.erase(st.parent);
                open.push({ pst.priorScore, seq++, st.parent });
            }
            continue;
        }
        // Descend: if this exact callee is already owned by another branch (a shared callee reached
        // first via a different path), this edge leads nowhere NEW -- rule it out here and re-ask.
        if (ctx.everQueued.count(r.childRva)) {
            st.eliminated.insert(r.childRva);
            open.push({ score, seq++, rva });
            continue;
        }
        ctx.everQueued.insert(r.childRva);
        NodeState cst; cst.hasParent = true; cst.parent = rva; cst.priorScore = st.priorScore * r.childProb;
        cst.path = st.path; cst.path.push_back({ rva, name, r.childProb });
        ctx.nodeStates[r.childRva] = cst; ctx.nodeName[r.childRva] = r.childName;
        open.push({ cst.priorScore, seq++, r.childRva });
        // `rva` itself is neither resolved nor re-queued: it is "awaiting" its one active child, and
        // will be re-pushed automatically if (and only if) that child eventually reports Exhausted.
    }
}

} // namespace jloc
