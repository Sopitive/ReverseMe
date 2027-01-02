#pragma once
// ai/AiVerb.h -- `reverseme ai`: explain and name functions, or ask about a binary, with the model the user chose:
// Claude with their own API key, or any OpenAI-compatible endpoint, local ones included (ModelApi.h).
//
//   reverseme ai enable | disable | status [--json]
//   reverseme ai use anthropic|openai [--model M] [--url URL] [--key-env NAME] [--price-in $ --price-out $]
//   reverseme ai key [--clear]            save the API key read from stdin
//   reverseme ai models [--json]
//   reverseme ai explain <module> <fn> [--model M] [--effort E] [--apply] [--dry-run] [--json]
//   reverseme ai name <module> [--limit N] [--min-size B] [--model M] [--jobs N] [--apply] [--yes] [--dry-run]
//   reverseme ai chat <module> [--model M] [--effort E] [--prompt TEXT] [--jsonl]
//
// OFF UNTIL TURNED ON (`ai enable`), and never available when an administrator's policy file says {"ai": false}
// (/etc/reverseme/policy.json, %ProgramData%\ReverseMe\policy.json, or $REVERSEME_POLICY_FILE),
// unless the model runs on this computer. What is sent: the function's decompiled C and its facts (explain / name), or, for chat, the user's
// messages and the output of the read-only analysis tools the model calls. --dry-run prints exactly what would be
// sent, with the cost estimate, and sends nothing.
//
// The client keeps each assistant turn's content verbatim (thinking blocks included) and sends all tool results of a
// turn in one message.
//
// Included INTO Cli.cpp after PoolVerb.h (uses rmmcp agent tools, annot::, rmnames::, ResolveFnArg).
#include "ModelApi.h"
#include "mcp/Mcp.h"
#include "Policy.h"
#include "TermSafe.h"
#include <atomic>
#include <thread>

namespace aiverb {

using rmjson::Value; using rmjson::Object; using rmjson::Array;

// ---- policy, model ---------------------------------------------------------------------------------------------------
using mdl::Settings; using mdl::Money;
using rmpolicy::PolicyPath; using rmpolicy::PolicyAllows;
inline bool Ready(const std::string& modelFlag, mdl::Api& api, std::string& why) {
    if (!Settings()["enabled"].boolean()) { why = "AI features are off. Turn them on with `reverseme ai enable` (they send the code you ask about to the model you choose)"; return false; }
    if (!mdl::Open(modelFlag, true, api, why)) return false;
    return api.local() || PolicyAllows("ai", why);
}
inline bool Send(const mdl::Api& api, const Object& body, Value& rep, std::string& why, int* status = nullptr) {
    mdl::Fail f; if (mdl::Chat(api, Value(body), rep, f)) return true;
    why = f.text; if (status) *status = f.status; return false;
}
inline double Estimate(const mdl::Api& a, size_t inChars, size_t outTok) { return a.priceKnown ? ((double)inChars / 3.5 * a.in + (double)outTok * a.out) / 1e6 : -1; }
inline std::string CostText(const mdl::Api& a, double usd) { return a.local() ? "free (a model on this computer)" : usd < 0 ? "cost unknown for this model" : "about " + Money(usd); }
inline std::string UsedText(const Value& rep) {
    const Value& u = rep["usage"]; double in = u["input"].num() + u["cache_write"].num() + u["cache_read"].num();
    char b[96]; snprintf(b, sizeof b, "%.0f tokens in, %.0f out", in, u["output"].num());
    return std::string(b) + (rep["usd"].isNum() && rep["usd"].num() > 0 ? ", " + Money(rep["usd"].num()) : "");
}
inline std::string TextOf(const Value& content) { std::string t; for (size_t i = 0; i < content.size(); ++i) if (content[i]["type"].str() == "text") t += content[i]["text"].str(); return t; }

// ---- context for one function --------------------------------------------------------------------------------------
struct FnContext { std::string name, facts, code; bool truncated = false; size_t fullChars = 0; };
inline bool Context(const std::string& mod, const std::string& fn, FnContext& c, size_t maxCode, std::string& why) {
    std::string args = "{\"module\":\"" + JsonEsc(mod) + "\",\"function\":\"" + JsonEsc(fn) + "\"}", t; bool isErr = false;
    rmmcp::RunAgentTool("decompile", args, t, isErr);
    if (isErr) { why = "decompile: " + t.substr(0, 300); return false; }
    c.fullChars = t.size();
    if (t.size() > maxCode) { c.code = t.substr(0, maxCode); c.truncated = true; } else c.code = t;
    rmmcp::RunAgentTool("explain", "{\"module\":\"" + JsonEsc(mod) + "\",\"target\":\"" + JsonEsc(fn) + "\"}", c.facts, isErr);
    if (isErr) c.facts.clear();
    if (c.facts.size() > 12000) c.facts = c.facts.substr(0, 12000) + "\n[facts cut at 12000 characters]";
    return true;
}

static const char* kExplainSystem =
    "You are an expert reverse engineer working inside ReverseMe, a decompiler for Windows x64 C and C++ programs. You are given one "
    "function: its decompiled C (names ending in '?' are guesses; sub_XXXX are unnamed functions) and facts about it (callers, callees, "
    "strings, fields). Work out what it does. Name it the way its original author probably did, in the style the binary's existing names use "
    "(for example Module_Verb, ClassName::Method or snake_case). Suggest clearer names for its local variables and parameters where the code "
    "makes their role clear. Be concrete and cite the evidence (strings, calls, constants). If the code does not show what something is, say "
    "so and set confidence to low rather than inventing.";

inline Value ExplainSchema(bool withVars) {
    std::string s = R"J({"type":"object","additionalProperties":false,"required":["summary","name","confidence","tags")J" + std::string(withVars ? ",\"variables\"" : "") +
        R"J(],"properties":{"summary":{"type":"string"},"name":{"type":"string"},"confidence":{"type":"string","enum":["high","medium","low"]},"tags":{"type":"array","items":{"type":"string"}})J" +
        (withVars ? R"J(,"variables":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["old","new"],"properties":{"old":{"type":"string"},"new":{"type":"string"},"why":{"type":"string"}}}})J" : "") + "}}";
    Value v; std::string e; rmjson::Parse(s, v, e); return v;
}

inline std::string UserPrompt(const std::string& mod, const std::string& fn, const FnContext& c) {
    std::string u = "Module: " + mod + "\nFunction: " + fn + "\n\n## Facts\n" + (c.facts.empty() ? "(none)" : c.facts) + "\n\n## Decompiled C\n```c\n" + c.code + "\n```\n";
    if (c.truncated) u += "\n(The decompiled C was " + std::to_string(c.fullChars) + " characters; only the first " + std::to_string(c.code.size()) + " are shown. Say what you could not see.)\n";
    return u;
}

// write an AI suggestion into the store: a guess (confidence low), by ai:<model>, never over a name a person gave
inline bool ApplyName(const std::string& sha, const std::string& mod, uint32_t rva, const std::string& name, const std::string& summary,
                      const std::vector<std::string>& tags, const std::string& model, bool force, std::string& why) {
    auto cur = annot::Load(sha); annot::Record r; auto it = cur.find(rva);
    if (it != cur.end()) r = it->second;
    if (!r.name.empty() && !force && r.by.compare(0, 3, "ai:") != 0) { why = "already named " + r.name + " (by " + r.by + "); --force replaces it"; return false; }
    r.rva = rva; r.module = mod; r.name = name; r.confidence = "low"; r.by = "ai:" + model; r.ts = annot::NowStamp();
    r.evidence = "AI suggestion (" + model + ")";
    if (!summary.empty() && r.note.find(summary) == std::string::npos) r.note = r.note.empty() ? "[ai] " + summary : r.note + "\n[ai] " + summary;
    auto add = [&](const std::string& t) { if (!t.empty() && !r.hasTag(t)) r.tags.push_back(t); };
    add("ai"); for (auto& t : tags) add(t);
    if (!annot::Append(sha, r, why)) return false;
    rmnames::Invalidate();
    return true;
}

// ---- verbs ----------------------------------------------------------------------------------------------------------
inline int Explain(const std::vector<std::string>& pos, const std::string& modelFlag, const std::string& effort, bool apply, bool dry, bool json, bool force) {
    if (pos.size() < 2) { std::cerr << "usage: reverseme ai explain <module> <fn> [--model M] [--apply] [--dry-run]\n"; return rmhelp::UsageHint("ai"); }
    std::string why; mdl::Api api;
    if (dry ? !mdl::Open(modelFlag, false, api, why) : !Ready(modelFlag, api, why)) { std::cerr << "[ERROR] " << why << "\n"; return 2; }
    std::string modName, path, sha; uint64_t base = 0;
    if (!cmtverb::Resolve(pos[0], "", modName, path, base, sha)) return 2;
    uint32_t rva = 0; if (!ResolveFnArg(modName, path, base, pos[1], rva)) return 1;
    char fnLabel[64]; snprintf(fnLabel, sizeof fnLabel, "0x%llX", (unsigned long long)(base + rva));
    FnContext c; if (!Context(modName, fnLabel, c, 60000, why)) { std::cerr << "[ERROR] " << why << "\n"; return 2; }
    std::string user = UserPrompt(modName, pos[1] + " @ " + fnLabel, c);
    double est = Estimate(api, strlen(kExplainSystem) + user.size(), 1500);
    if (dry) {
        printf("// ai explain --dry-run: nothing is sent. Model %s at %s, %s.\n// ---- system\n%s\n// ---- user\n%s", api.model.c_str(), api.where().c_str(), CostText(api, est).c_str(), kExplainSystem, user.c_str());
        return 0;
    }
    Object b; b["system"] = kExplainSystem; b["max_tokens"] = 16000.0; b["effort"] = effort.empty() ? "medium" : effort;
    Array msgs; { Object m; m["role"] = "user"; m["content"] = user; msgs.push_back(Value(m)); } b["messages"] = Value(msgs);
    b["response_schema"] = ExplainSchema(true);
    Value rep; if (!Send(api, b, rep, why)) { std::cerr << "[ERROR] ai: " << why << "\n"; return 2; }
    const Value& msg = rep["message"];
    if (msg["stop_reason"].str() == "refusal") { std::cerr << "[ERROR] the model declined this request" << (msg["stop_details"]["category"].isStr() ? " (" + msg["stop_details"]["category"].str() + ")" : std::string()) << "; try another model\n"; return 3; }
    Value a; std::string e; std::string text = TextOf(msg["content"]);
    if (!rmjson::Parse(text, a, e) || !a.isObj()) { std::cerr << "[ERROR] the model's answer was not the expected JSON" << (msg["stop_reason"].str() == "max_tokens" ? " (cut off at max_tokens)" : "") << ":\n" << text.substr(0, 2000) << "\n"; return 3; }
    if (json) { Object o; o["module"] = modName; o["function"] = fnLabel; o["model"] = msg["model"]; o["answer"] = a; o["usage"] = rep["usage"]; if (rep["usd"].isNum()) o["usd"] = rep["usd"]; printf("%s\n", rmjson::Dump(Value(o)).c_str()); }
    else {
        printf("// ai explain %s %s  (%s; %s)\n\n", modName.c_str(), fnLabel, msg["model"].str().c_str(), UsedText(rep).c_str());
        printf("name        %s   (confidence %s)\n\n%s\n", a["name"].str().c_str(), a["confidence"].str().c_str(), a["summary"].str().c_str());
        if (a["variables"].size()) { printf("\nvariables\n"); for (size_t i = 0; i < a["variables"].size(); ++i) { auto& v = a["variables"][i]; printf("  %-20s -> %-24s %s\n", v["old"].str().c_str(), v["new"].str().c_str(), v["why"].str().c_str()); } }
        if (a["tags"].size()) { printf("\ntags       "); for (size_t i = 0; i < a["tags"].size(); ++i) printf(" %s", a["tags"][i].str().c_str()); printf("\n"); }
        if (c.truncated) printf("\nnote: the function's C was %zu characters; the first %zu were sent.\n", c.fullChars, c.code.size());
    }
    if (apply) {
        std::vector<std::string> tags; for (size_t i = 0; i < a["tags"].size(); ++i) tags.push_back(a["tags"][i].str());
        if (!ApplyName(sha, modName, rva, a["name"].str(), a["summary"].str(), tags, msg["model"].str(), force, why)) { std::cerr << "[WARN] not applied: " << why << "\n"; return 0; }
        if (!json) printf("\napplied: %s (confidence low, by ai:%s; shown with `?`)\n", a["name"].str().c_str(), msg["model"].str().c_str());
    } else if (!json) printf("\n--apply stores the name as a guess (by ai:<model>); variable names: rename them in the app or with `localname`.\n");
    return 0;
}

inline int Name(const std::vector<std::string>& pos, const std::string& modelFlag, const std::string& effort, int limit, uint32_t minSize, int jobs,
                bool apply, bool yes, bool dry) {
    if (pos.empty()) { std::cerr << "usage: reverseme ai name <module> [--limit N] [--min-size B] [--apply] [--yes]\n"; return rmhelp::UsageHint("ai"); }
    std::string why; mdl::Api api;
    if (dry ? !mdl::Open(modelFlag, false, api, why) : !Ready(modelFlag, api, why)) { std::cerr << "[ERROR] " << why << "\n"; return 2; }
    std::string modName, path, sha; uint64_t base = 0;
    if (!cmtverb::Resolve(pos[0], "", modName, path, base, sha)) return 2;
    // candidates: functions with no name at all, largest first (they repay the cost; tiny stubs rarely do)
    bincache::View v; std::string s2; uint64_t b2 = 0;
    if (!OpenIndexFor(modName, path, v, s2, b2)) return 2;
    const rmnames::Provider& P = rmnames::For(modName, path, base);
    std::vector<std::pair<uint32_t, uint32_t>> cand;   // size, rva
    for (uint32_t i = 0; i < v.hdr->fnCount; ++i) { uint32_t b = v.fns[i].begin, sz = v.fns[i].end - b; if (sz >= minSize && sz <= 16384 && !P.find(b)) cand.push_back({ sz, b }); }
    std::sort(cand.rbegin(), cand.rend());
    if ((int)cand.size() > limit) cand.resize(limit);
    const std::string& model = api.model;
    size_t chars = 0; for (auto& c : cand) chars += (size_t)c.first * 9 + 3000;   // ~9 characters of C per code byte, plus the facts
    double est = Estimate(api, chars, cand.size() * 400);
    printf("// ai name %s: %zu unnamed function(s) of %u+ bytes (largest first, --limit %d); model %s; %s\n",
           modName.c_str(), cand.size(), minSize, limit, model.c_str(), CostText(api, est).c_str());
    if (dry || cand.empty()) { if (dry) printf("// --dry-run: nothing sent\n"); return 0; }
    if (est > 1.0 && !yes) { printf("// that is over $1: run again with --yes to go ahead (or lower --limit, or pick a cheaper --model)\n"); return 0; }
    if (est < 0 && cand.size() > 100 && !yes) { printf("// more than 100 requests at an unknown price: run again with --yes to go ahead\n"); return 0; }
    struct Row { uint32_t rva; std::string name, conf, summary, err; std::vector<std::string> tags; };
    std::vector<Row> rows(cand.size()); std::atomic<size_t> next{ 0 }; std::atomic<long long> spentMicro{ 0 }, tokens{ 0 };
    Value schema = ExplainSchema(false);
    auto work = [&]() {
        for (size_t i; (i = next++) < cand.size();) {
            Row& r = rows[i]; r.rva = cand[i].second;
            char lab[32]; snprintf(lab, sizeof lab, "0x%llX", (unsigned long long)(base + r.rva));
            FnContext c; std::string w;
            if (!Context(modName, lab, c, 24000, w)) { r.err = w; continue; }
            Object b; b["system"] = kExplainSystem; b["max_tokens"] = 8000.0; b["effort"] = effort.empty() ? "low" : effort;
            Array msgs; { Object m; m["role"] = "user"; m["content"] = UserPrompt(modName, lab, c) + "\nKeep the summary to one or two sentences."; msgs.push_back(Value(m)); } b["messages"] = Value(msgs);
            b["response_schema"] = schema;
            Value rep; int st = 0;
            if (!Send(api, b, rep, w, &st)) { r.err = w; if (st == 401 || st == 402 || st == 403) next = cand.size(); continue; }   // no key, no money: the rest would fail the same way
            spentMicro += (long long)std::llround(rep["usd"].num() * 1e6); tokens += (long long)(rep["usage"]["input"].num() + rep["usage"]["cache_write"].num() + rep["usage"]["cache_read"].num() + rep["usage"]["output"].num());
            Value a; std::string e; if (!rmjson::Parse(TextOf(rep["message"]["content"]), a, e)) { r.err = "unexpected answer"; continue; }
            r.name = a["name"].str(); r.conf = a["confidence"].str(); r.summary = a["summary"].str();
            for (size_t k = 0; k < a["tags"].size(); ++k) r.tags.push_back(a["tags"][k].str());
        }
    };
    std::vector<std::thread> th; for (int j = 0; j < std::max(1, std::min(jobs, 8)); ++j) th.emplace_back(work); for (auto& t : th) t.join();
    size_t ok = 0, applied = 0;
    for (auto& r : rows) {
        if (r.name.empty() && r.err.empty()) continue;   // never sent (the run stopped early)
        if (!r.err.empty()) { printf("  0x%llX  error: %s\n", (unsigned long long)(base + r.rva), r.err.substr(0, 160).c_str()); continue; }
        ++ok; printf("  0x%llX  %-40s %-6s %s\n", (unsigned long long)(base + r.rva), r.name.c_str(), r.conf.c_str(), r.summary.substr(0, 110).c_str());
        if (apply) { std::string w; if (ApplyName(sha, modName, r.rva, r.name, r.summary, r.tags, model, false, w)) ++applied; }
    }
    printf("// %zu named, %lld tokens%s%s\n", ok, (long long)tokens, spentMicro ? (", " + Money((double)spentMicro / 1e6)).c_str() : "", apply ? (", " + std::to_string(applied) + " applied as guesses (by ai:" + model + ")").c_str() : " (--apply stores them as guesses)");
    return 0;
}

// The agent: a manual tool loop over the read-only analysis tools.
static const char* kChatSystem =
    "You are an expert reverse engineer working inside ReverseMe on a Windows x64 binary. Answer the user's questions about the module named "
    "below by calling the analysis tools: decompile, disasm, callers, callees, xrefs, strings, sql, explain and the others. Do not guess what you "
    "can look up. Cite addresses (0x...) and function names for every claim. Names ending in '?' are guesses; sub_XXXX functions are unnamed. Keep "
    "tool output small: use the paging and filter arguments. When you are done, answer briefly and say what you are unsure of.";

inline int Chat(const std::vector<std::string>& pos, const std::string& modelFlag, const std::string& effort, const std::string& prompt, bool jsonl, const std::string& session) {
    if (pos.empty()) { std::cerr << "usage: reverseme ai chat <module> [--model M] [--prompt TEXT] [--jsonl]\n"; return rmhelp::UsageHint("ai"); }
    std::string why; mdl::Api api;
    auto emit = [&](const char* type, Object o) { o["type"] = type; printf("%s\n", rmjson::Dump(Value(o)).c_str()); fflush(stdout); };
    if (!Ready(modelFlag, api, why)) { if (jsonl) { Object o; o["error"] = why; emit("error", o); } std::cerr << "[ERROR] " << why << "\n"; return 2; }
    std::string modName, path, sha; uint64_t base = 0;
    if (!cmtverb::Resolve(pos[0], "", modName, path, base, sha)) return 2;
    const std::string& model = api.model;
    Array tools;
    for (auto& t : rmmcp::AgentTools()) {
        Value sch; std::string e; if (!rmjson::Parse(t.schemaJson, sch, e)) continue;
        Object o; o["name"] = t.name; o["description"] = t.description; o["input_schema"] = sch; tools.push_back(Value(o));
    }
    std::string system = std::string(kChatSystem) + "\n\nModule: " + modName + " (image base 0x" + [&] { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)base); return std::string(b); }() + ")";
    Array history; double total = 0;
    // --session FILE: the conversation persists between runs (the GUI runs one turn per process)
    if (!session.empty()) { std::ifstream f(session); std::stringstream ss; ss << f.rdbuf(); Value v; std::string e; if (rmjson::Parse(ss.str(), v, e) && v["messages"].isArr()) history = v["messages"].a; }
    auto save = [&]() { if (session.empty()) return; Object o; o["module"] = modName; o["model"] = model; o["messages"] = Value(history); std::ofstream f(session, std::ios::trunc); f << rmjson::Dump(Value(o)); };
    if (!jsonl) printf("// ai chat %s with %s. Tool results are sent to the model. Empty line or Ctrl+D ends.\n", modName.c_str(), model.c_str());
    auto readUser = [&](std::string& out) -> bool {
        if (!prompt.empty()) { static bool used = false; if (used) return false; used = true; out = prompt; return true; }
        std::string line;
        if (!jsonl) { printf("\n> "); fflush(stdout); }
        if (!std::getline(std::cin, line)) return false;
        if (jsonl) { Value v; std::string e; if (!rmjson::Parse(line, v, e)) return false; out = v["text"].str(); }
        else out = line;
        return !out.empty();
    };
    std::string user;
    while (readUser(user)) {
        { Object m; m["role"] = "user"; m["content"] = user; history.push_back(Value(m)); }
        for (int round = 0; round < 30; ++round) {
            Object b; b["system"] = system; b["max_tokens"] = 16000.0; b["effort"] = effort.empty() ? "high" : effort;
            b["messages"] = Value(history); b["tools"] = Value(tools); b["thinking_display"] = "summarized";
            Value rep;
            if (!Send(api, b, rep, why)) { if (jsonl) { Object o; o["error"] = why; emit("error", o); } else std::cerr << "[ERROR] ai: " << why << "\n"; history.pop_back(); break; }
            const Value& msg = rep["message"]; total += rep["usd"].num();
            const bool runTools = msg["stop_reason"].str() == "tool_use";
            // verbatim, thinking blocks included -- except a tool call that was cut off: it is not run, and the provider
            // refuses a later request in which a call has no result
            Array kept; for (size_t i = 0; i < msg["content"].size(); ++i) if (runTools || msg["content"][i]["type"].str() != "tool_use") kept.push_back(msg["content"][i]);
            if (!kept.empty()) { Object m; m["role"] = "assistant"; m["content"] = Value(kept); history.push_back(Value(m)); }
            const Value& content = msg["content"];
            Array results;
            for (size_t i = 0; i < content.size(); ++i) {
                const Value& blk = content[i]; std::string ty = blk["type"].str();
                if (ty == "thinking" && !blk["thinking"].str().empty()) { if (jsonl) { Object o; o["text"] = blk["thinking"].str(); emit("thinking", o); } else printf("%s(%s)%s\n", termsafe::Colour("\x1b[2m"), blk["thinking"].str().c_str(), termsafe::Colour("\x1b[0m")); }
                else if (ty == "text") { if (jsonl) { Object o; o["text"] = blk["text"].str(); emit("text", o); } else printf("%s\n", blk["text"].str().c_str()); }
                else if (ty == "tool_use") {
                    std::string args = rmjson::Dump(blk["input"]);
                    if (!runTools) continue;
                    if (jsonl) { Object o; o["name"] = blk["name"]; o["input"] = blk["input"]; emit("tool_call", o); } else printf("%s[%s %s]%s\n", termsafe::Colour("\x1b[36m"), blk["name"].str().c_str(), args.substr(0, 200).c_str(), termsafe::Colour("\x1b[0m"));
                    std::string text; bool isErr = false;
                    rmmcp::RunAgentTool(blk["name"].str(), args, text, isErr);
                    if (text.size() > 40000) text = text.substr(0, 40000) + "\n[output cut at 40000 characters: narrow the query (paging / filter arguments)]";
                    if (jsonl) { Object o; o["name"] = blk["name"]; o["is_error"] = isErr; o["text"] = text.substr(0, 4000); o["chars"] = (double)text.size(); emit("tool_result", o); }
                    Object tr; tr["type"] = "tool_result"; tr["tool_use_id"] = blk["id"]; tr["content"] = text; if (isErr) tr["is_error"] = true;
                    results.push_back(Value(tr));
                }
            }
            std::string stop = msg["stop_reason"].str();
            if (jsonl) { Object o; o["usage"] = rep["usage"]; if (rep["usd"].isNum()) o["usd"] = rep["usd"]; o["stop_reason"] = stop; o["model"] = msg["model"]; emit("usage", o); }
            if (stop == "refusal") { const char* t = "The model declined this request; try rephrasing or another model."; if (jsonl) { Object o; o["error"] = t; emit("error", o); } else printf("%s\n", t); break; }
            if (stop == "max_tokens") { const char* t = "The reply hit the length limit; ask it to continue or to be more concise."; if (jsonl) { Object o; o["error"] = t; emit("error", o); } else printf("%s\n", t); break; }
            if (results.empty() || stop != "tool_use") break;
            Object m; m["role"] = "user"; m["content"] = Value(results); history.push_back(Value(m));   // every result of the turn in one message
        }
        save();
        if (!jsonl) { if (total > 0) printf("%s// %s so far%s\n", termsafe::Colour("\x1b[2m"), Money(total).c_str(), termsafe::Colour("\x1b[0m")); }
        else { Object o; o["usd_total"] = total; emit("turn_done", o); }
        if (!prompt.empty()) break;
    }
    return 0;
}

inline int Run(int argc, char** argv) {
    std::vector<std::string> pos; std::string model, effort, prompt, session, url, keyEnv, priceIn, priceOut; bool clear = false, json = false, apply = false, dry = false, yes = false, jsonl = false, force = false;
    int limit = 50, jobs = 4; uint32_t minSize = 48;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        auto val = [&](std::string& d) { if (i + 1 < argc) d = argv[++i]; };
        if (a == "--json") json = true; else if (a == "--apply") apply = true; else if (a == "--dry-run" || a == "-n") dry = true; else if (a == "--yes") yes = true;
        else if (a == "--jsonl") jsonl = true; else if (a == "--force") force = true;
        else if (a == "--model") val(model); else if (a == "--effort") val(effort); else if (a == "--prompt") val(prompt); else if (a == "--session") val(session);
        else if (a == "--url") val(url); else if (a == "--key-env") val(keyEnv); else if (a == "--price-in") val(priceIn); else if (a == "--price-out") val(priceOut); else if (a == "--clear") clear = true;
        else if (a == "--limit" && i + 1 < argc) limit = std::max(1, atoi(argv[++i])); else if (a == "--jobs" && i + 1 < argc) jobs = std::max(1, atoi(argv[++i]));
        else if (a == "--min-size" && i + 1 < argc) minSize = (uint32_t)std::max(1, atoi(argv[++i]));
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] ai: unknown option " << a << "\n"; return rmhelp::UsageHint("ai"); }
        else pos.push_back(a); }
    if (!getenv("REVERSEME_JEV_TIMEOUT")) { static char t[] = "REVERSEME_JEV_TIMEOUT=600"; putenv(t); }   // agent turns can take minutes
    std::string sub = pos.empty() ? "status" : pos[0]; if (!pos.empty()) pos.erase(pos.begin());
    std::string why;
    if (sub == "enable" || sub == "disable") {
        Value s = Settings(); s.o["enabled"] = Value(sub == "enable");
        if (!model.empty()) s.o["model"] = Value(model);
        if (!mdl::SaveSettings(s)) { std::cerr << "[ERROR] cannot write " << mdl::SettingsPath() << "\n"; return 1; }
        printf("AI features %s.%s\n", sub == "enable" ? "on" : "off", sub == "enable" ? " They send the code you ask about (and, in chat, the analysis results the model requests) to the model you choose." : "");
        mdl::Api api; if (sub == "enable" && !mdl::Open("", true, api, why)) printf("next: %s\n", why.c_str());
        else if (sub == "enable" && !api.local() && !PolicyAllows("ai", why)) printf("note: they stay off on this computer: %s\n", why.c_str());
        return 0;
    }
    if (sub == "use") {
        std::string p = pos.empty() ? "" : pos[0]; if (p == "claude") p = "anthropic"; if (p == "local") p = "openai";
        if (p != "anthropic" && p != "openai") { std::cerr << "usage: reverseme ai use anthropic|openai [--model M] [--url URL] [--key-env NAME] [--price-in $ --price-out $]\n"; return rmhelp::UsageHint("ai"); }
        if (p == "openai" && (url.empty() || model.empty())) { std::cerr << "[ERROR] ai use openai: give --url and --model (for example --url http://127.0.0.1:11434/v1 --model qwen3-coder:30b for Ollama)\n"; return 2; }
        if (keyEnv.find_first_of(" =$") != std::string::npos) { std::cerr << "[ERROR] --key-env takes the NAME of an environment variable holding the key, not the key itself\n"; return 2; }
        Object o; o["enabled"] = Settings()["enabled"].boolean(); o["provider"] = p;
        if (!model.empty()) o["model"] = model; if (!url.empty()) o["url"] = url; if (!keyEnv.empty()) o["key_env"] = keyEnv;
        if (!priceIn.empty()) { o["price_in"] = atof(priceIn.c_str()); o["price_out"] = atof(priceOut.c_str()); }
        if (!mdl::SaveSettings(Value(o))) { std::cerr << "[ERROR] cannot write " << mdl::SettingsPath() << "\n"; return 1; }
        printf("saved %s\n", mdl::SettingsPath().c_str()); sub = "status";
    }
    if (sub == "key") {
        mdl::Api api; if (!mdl::Open(model, false, api, why)) { std::cerr << "[ERROR] " << why << "\n"; return 2; }
        Value keys = mdl::ReadObj(mdl::KeysPath());
        if (clear) keys.o.erase(api.keyId);
        else {
            std::cerr << "Paste the API key for " << api.where() << " and press Enter: ";
            std::string k; std::getline(std::cin, k); while (!k.empty() && isspace((unsigned char)k.back())) k.pop_back(); while (!k.empty() && isspace((unsigned char)k.front())) k.erase(k.begin());
            if (k.empty()) { std::cerr << "[ERROR] no key given\n"; return 2; }
            keys.o[api.keyId] = Value(k);
        }
        if (!mdl::WriteObj(mdl::KeysPath(), keys, true)) { std::cerr << "[ERROR] cannot write " << mdl::KeysPath() << "\n"; return 1; }
        printf("%s the key for %s (%s, readable only by you)\n", clear ? "removed" : "saved", api.keyId.c_str(), mdl::KeysPath().c_str());
        return 0;
    }
    if (sub == "status") {
        Value s = Settings(); mdl::Api api; std::string problem; bool set = mdl::Open(model, true, api, problem);
        bool pol = api.local() || PolicyAllows("ai", why);
        if (json) {
            Object o; o["enabled"] = s["enabled"].boolean(); o["policy_allows"] = pol; o["policy"] = pol ? "" : why; o["ready"] = set; o["problem"] = set ? "" : problem;
            o["provider"] = api.provider; o["model"] = api.model; o["endpoint"] = api.where(); o["local"] = api.local(); o["key_from"] = api.keySource; o["settings"] = mdl::SettingsPath();
            printf("%s\n", rmjson::Dump(Value(o)).c_str()); return 0;
        }
        printf("AI features   %s%s\nmodel         %s at %s\nkey           %s\nsettings      %s\npolicy        %s\n", s["enabled"].boolean() ? "on" : "off", pol ? "" : "  (BLOCKED by policy)",
               api.model.empty() ? "(none)" : api.model.c_str(), api.where().c_str(), api.hasKey() ? ("from " + api.keySource).c_str() : api.local() ? "none (not needed on this computer)" : "none",
               mdl::SettingsPath().c_str(), pol ? (PolicyPath() + " (no restriction)").c_str() : why.c_str());
        if (!set) printf("not ready     %s\n", problem.c_str());
        return 0;
    }
    if (sub == "models") {
        mdl::Api api; if (!mdl::Open(model, false, api, why)) { std::cerr << "[ERROR] " << why << "\n"; return 2; }
        Value m = mdl::ModelList(api);
        if (json) { printf("%s\n", rmjson::Dump(m).c_str()); return 0; }
        printf("// models at %s (US$ per million tokens). Default: %s. Any other model id the server knows works too.\n", api.where().c_str(), api.model.c_str());
        for (size_t i = 0; i < m["models"].size(); ++i) { auto& x = m["models"][i];
            if (x["usd_per_mtok_in"].isNum() && !api.local()) printf("  %-22s in $%-6.2f out $%-6.2f  %s\n", x["id"].str().c_str(), x["usd_per_mtok_in"].num(), x["usd_per_mtok_out"].num(), x["note"].str().c_str());
            else printf("  %s\n", x["id"].str().c_str()); }
        return 0;
    }
    if (sub == "explain") return Explain(pos, model, effort, apply, dry, json, force);
    if (sub == "name") return Name(pos, model, effort, limit, minSize, jobs, apply, yes, dry);
    if (sub == "chat") return Chat(pos, model, effort, prompt, jsonl, session);
    return rmhelp::UnknownSub("ai", sub, { "enable", "disable", "status", "use", "key", "models", "explain", "name", "chat" }, "reverseme ai explain|name|chat|models|use|key|enable");
}

} // namespace aiverb
