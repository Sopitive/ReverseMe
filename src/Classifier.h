#pragma once
// ---------------------------------------------------------------------------
// Classifier.h  --  the classifier model behind `ask`, `locate` and `classify`
//
// Those three verbs ask closed questions about one function at a time: pick one of these options (choice), rate the
// evidence on this scale (score), how likely is this statement (noul). The request and the answer use TypeSafe's
// System One shape (JevClassify.h); this file is what answers it. Backends:
//
//   jev        TypeSafe's Jev (api.typesafe.ai). Calibrated probabilities; your own TypeSafe key.
//   ai         the model set up for `reverseme ai` (ai/ModelApi.h): Claude with your own API key, or your endpoint.
//              Needs AI turned on (`reverseme ai enable`).
//   google     Google's Gemini Decisions API (gemini-decision-1, generativelanguage.googleapis.com/v1beta/decisions):
//              the same question shapes as System One with calibrated probabilities, billed per input token on your own
//              Gemini API key ($GEMINI_API_KEY). Free-tier requests may be used by Google to improve its products.
//   openai     any OpenAI-compatible chat endpoint: a local model (llama.cpp, Ollama, vLLM, LM Studio) or a hosted
//              one, with your own key. A loopback endpoint keeps the code on this computer.
//
// For the LLM backends the questions become one prompt with a JSON schema built from the question set (each choice
// an enum of its options), and the reply is converted back into System One answers, so everything downstream
// (ranking, tagging, the answer cache) is the same code for every backend. An LLM's stated confidence is NOT a
// calibrated probability the way Jev's is: the thresholds were tuned on Jev and are a starting point elsewhere.
//
// Which backend: --classifier, else $REVERSEME_CLASSIFIER, else <config>/classifier.json (`reverseme classifier
// use`), else Jev when a TypeSafe key is set up, else `ai`. An administrator's policy file with
// {"ai": false} turns off every backend that sends code off the computer (a loopback `openai` URL stays allowed).
// ---------------------------------------------------------------------------
#include "JevClient.h"
#include "rm_json.h"
#include "ai/ModelApi.h"
#include "Policy.h"
#include <fstream>
#include <sstream>
#include <filesystem>
#include <cmath>
#include <thread>
#include <chrono>

namespace clf {

using rmjson::Value; using rmjson::Object; using rmjson::Array;

static const char* kClaudeDefaultModel = "claude-haiku-5-5";   // closed questions, many of them: the cheapest is enough
static const char* kGoogleDefaultModel = "gemini-decision-1";
static const char* kGoogleDefaultUrl = "https://generativelanguage.googleapis.com/v1beta";

struct Backend {
    std::string kind;            // jev | ai | google | openai
    std::string model;           // the id sent with each request
    std::string from;            // where the choice came from (flag, $REVERSEME_CLASSIFIER, config, automatic)
    std::string apiKey, keySource;
    mdl::Api api;                // ai
    jev::Endpoint ep;            // jev (override) / openai
    std::string path = "/chat/completions";   // openai
    double usdInPerM = 0, usdOutPerM = 0; bool priceKnown = false;   // for estimates
    bool jsonObjectOnly = false;  // openai: the server rejects json_schema; ask for a JSON object instead
    // the annotation store's `by` prefix and the cache label for answers from this backend
    std::string byPrefix() const { return kind == "jev" ? "jev" : kind == "ai" ? "ai" : kind == "google" ? "google" : "llm"; }
    std::string label() const { return byPrefix() + ":" + model; }
    // a chat model whose stated confidence is not a calibrated probability (Jev and Google's decision model give real ones)
    bool isLlm() const { return kind == "ai" || kind == "openai"; }
    std::string describe() const {
        if (kind == "jev") return "Jev " + model + " (TypeSafe" + (ep.overridden ? ", " + ep.host + ":" + std::to_string(ep.port) : std::string()) + ")";
        if (kind == "ai") return model + " at " + api.where() + " (set up with `reverseme ai`)";
        if (kind == "google") return "Google " + model + " (Gemini Decisions API" + (ep.host != "generativelanguage.googleapis.com" ? ", " + ep.host + ":" + std::to_string(ep.port) : std::string()) + ")";
        return model + " at " + std::string(ep.tls ? "https://" : "http://") + ep.host + ":" + std::to_string(ep.port) + ep.prefix + (jev::IsLoopback(ep) ? " (this computer)" : "");
    }
};

// A by-field written by any classifier backend (a person's or a tool's verdict outranks these).
inline bool IsModelBy(const std::string& by) {
    return by.compare(0, 4, "jev:") == 0 || by.compare(0, 4, "llm:") == 0 || by.compare(0, 3, "ai:") == 0 || by.compare(0, 7, "google:") == 0 || by == "autotag";
}

inline std::string ConfigPath() { return rmpaths::ConfigDir() + "/classifier.json"; }
inline Value ReadJson(const std::string& path) {
    Value v; std::string e; std::ifstream f(path); std::stringstream ss; ss << f.rdbuf();
    if (!rmjson::Parse(ss.str(), v, e) || !v.isObj()) v = Value(Object{});
    return v;
}
inline Value Config() { return ReadJson(ConfigPath()); }
inline bool SaveConfig(const Value& v) {
    std::error_code ec; std::filesystem::create_directories(rmpaths::ConfigDir(), ec);
    std::ofstream f(ConfigPath(), std::ios::trunc); f << rmjson::Dump(v) << "\n"; return (bool)f;
}
inline bool AiEnabled() { return ReadJson(rmpaths::ConfigDir() + "/ai.json")["enabled"].boolean(); }

// Picks and checks the backend. needCreds=false (dry runs) still resolves the kind and model but does not insist on a
// key or the AI opt-in.
inline bool Resolve(const std::string& flag, const std::string& modelFlag, bool needCreds, Backend& b, std::string& err) {
    Value cfg = Config();
    std::string kind = flag, model = modelFlag;
    if (!kind.empty()) b.from = "--classifier";
    else if (const char* e = std::getenv("REVERSEME_CLASSIFIER"); e && e[0]) { kind = e; b.from = "$REVERSEME_CLASSIFIER"; }
    else if (!cfg["provider"].str().empty()) { kind = cfg["provider"].str(); b.from = ConfigPath(); }
    // provider:model in one word (`--classifier ai:claude-sonnet-5-6`)
    if (size_t c = kind.find(':'); c != std::string::npos) { if (model.empty()) model = kind.substr(c + 1); kind = kind.substr(0, c); }
    if (kind == "reverseme" || kind == "gateway" || kind == "claude" || kind == "anthropic") kind = "ai";
    if (kind == "llm" || kind == "local") kind = "openai";
    if (kind == "gemini") kind = "google";
    std::string ks; std::string jevKey = jev::LoadApiKey(ks);
    if (kind.empty()) { kind = jevKey.empty() ? "ai" : "jev"; b.from = jevKey.empty() ? "automatic: no TypeSafe key" : "automatic: TypeSafe key in " + ks; }
    if (kind != "jev" && kind != "ai" && kind != "google" && kind != "openai") { err = "unknown classifier '" + kind + "' (jev | ai | google | openai)"; return false; }
    b.kind = kind;
    // the configured model applies only to the configured provider
    if (model.empty() && cfg["provider"].str() == kind) model = cfg["model"].str();

    if (kind == "jev") {
        b.model = model.empty() ? jev::kDefaultModel : model;
        b.ep = jev::ResolveEndpoint(); if (!b.ep.err.empty()) { err = b.ep.err; return false; }
        b.apiKey = jevKey; b.keySource = ks;
        b.usdInPerM = 0.042; b.priceKnown = true;   // input-only billing (check your TypeSafe console)
        if (needCreds && b.apiKey.empty()) {
            err = "the Jev classifier needs a TypeSafe API key: set $TYPESAFE_API_KEY (or $JEV_API_KEY), or put `api_key=...` in ./.env or ~/.env "
                  "(keys: https://console.typesafe.ai/keys). Or use another classifier: `reverseme classifier use ai` (Claude with your API key) or "
                  "`reverseme classifier use openai --url ... --model ...` (your own or a local model)";
            return false;
        }
    } else if (kind == "ai") {
        if (needCreds && !AiEnabled()) {
            err = b.from.compare(0, 9, "automatic") == 0
                ? "no classifier is set up. Pick one: turn on AI (`reverseme ai enable`; Claude with your API key, or the model `reverseme ai use` names), set a TypeSafe "
                  "key for Jev ($TYPESAFE_API_KEY, or `api_key=...` in ./.env or ~/.env), or use your own or a local model (`reverseme classifier use openai "
                  "--url ... --model ...`); see `reverseme help classifier`"
                : "AI features are off: turn them on with `reverseme ai enable` (or pick another classifier: `reverseme classifier use jev|google|openai`)";
            return false;
        }
        std::string m = model; if (m.empty() && mdl::Settings()["provider"].str() != "openai") m = kClaudeDefaultModel;
        if (!mdl::Open(m, needCreds, b.api, err)) return false;
        b.model = b.api.model; b.ep = b.api.ep; b.keySource = b.api.keySource;
        b.usdInPerM = b.api.in; b.usdOutPerM = b.api.out; b.priceKnown = b.api.priceKnown;
    } else if (kind == "google") {
        b.model = model.empty() ? kGoogleDefaultModel : model;
        b.path = "/decisions";
        std::string url = cfg["provider"].str() == "google" ? cfg["url"].str() : "";
        if (const char* e = std::getenv("REVERSEME_CLASSIFIER_URL"); e && e[0]) url = e;
        if (url.empty()) url = kGoogleDefaultUrl;
        std::string keyEnv = cfg["provider"].str() == "google" ? cfg["key_env"].str() : "";
        std::string key;
        if (const char* e = std::getenv("REVERSEME_CLASSIFIER_KEY"); e && e[0]) { key = e; b.keySource = "$REVERSEME_CLASSIFIER_KEY"; }
        else if (!keyEnv.empty()) { if (const char* v = std::getenv(keyEnv.c_str()); v && v[0]) { key = v; b.keySource = "$" + keyEnv; } }
        else for (const char* n : { "GEMINI_API_KEY", "GOOGLE_API_KEY" }) if (const char* v = std::getenv(n); v && v[0]) { key = v; b.keySource = std::string("$") + n; break; }
        if (!key.empty()) b.apiKey = "x-goog-api-key: " + key;   // JevClient.h sends "Header: value" keys as that header
        b.ep = jev::ParseEndpoint(url, "the classifier URL", key.empty()); if (!b.ep.err.empty()) { err = b.ep.err; return false; }
        b.usdInPerM = 0.10; b.priceKnown = true;   // paid tier, input tokens only (the free tier costs nothing)
        if (cfg["provider"].str() == "google" && cfg["price_in"].isNum()) b.usdInPerM = cfg["price_in"].num();
        if (needCreds && key.empty()) {
            err = keyEnv.empty() ? "the Google classifier needs a Gemini API key: set $GEMINI_API_KEY (keys: https://aistudio.google.com/apikey), or "
                                   "`reverseme classifier use google --key-env NAME` to read it from another variable"
                                 : "$" + keyEnv + " (the Google classifier's key, from " + ConfigPath() + ") is not set";
            return false;
        }
    } else {
        std::string url = cfg["provider"].str() == "openai" ? cfg["url"].str() : "";
        if (const char* e = std::getenv("REVERSEME_CLASSIFIER_URL"); e && e[0]) url = e;
        if (url.empty()) { err = "the openai classifier needs an endpoint: `reverseme classifier use openai --url http://127.0.0.1:8080/v1 --model NAME` (or $REVERSEME_CLASSIFIER_URL)"; return false; }
        std::string keyEnv = cfg["key_env"].str();
        if (const char* e = std::getenv("REVERSEME_CLASSIFIER_KEY"); e && e[0]) { b.apiKey = e; b.keySource = "$REVERSEME_CLASSIFIER_KEY"; }
        else if (!keyEnv.empty()) { const char* v = std::getenv(keyEnv.c_str()); if (v && v[0]) { b.apiKey = v; b.keySource = "$" + keyEnv; } else if (needCreds) { err = "$" + keyEnv + " (the classifier's key, from " + ConfigPath() + ") is not set"; return false; } }
        b.ep = jev::ParseEndpoint(url, "the classifier URL", b.apiKey.empty()); if (!b.ep.err.empty()) { err = b.ep.err; return false; }
        b.model = model;
        if (b.model.empty()) { err = "the openai classifier needs a model name: --model NAME, or `reverseme classifier use openai --url ... --model NAME`"; return false; }
        if (cfg["provider"].str() == "openai") {
            if (cfg["price_in"].isNum()) { b.usdInPerM = cfg["price_in"].num(); b.usdOutPerM = cfg["price_out"].num(); b.priceKnown = true; }
            b.jsonObjectOnly = cfg["json"].str() == "object";
        }
        if (jev::IsLoopback(b.ep) && !b.priceKnown) { b.priceKnown = true; }   // a local model costs nothing per token
    }
    // the administrator's switch covers every backend that sends code off this computer
    if (!(kind == "openai" && jev::IsLoopback(b.ep)) && !(kind == "ai" && b.api.local())) {
        std::string why; if (!rmpolicy::PolicyAllows("ai", why)) { err = why + " (this also turns off the classifier, which sends function digests to a model; a model on this computer, `classifier use openai --url http://127.0.0.1:...`, stays allowed)"; return false; }
    }
    return true;
}

// ---- System One questions -> one prompt + a JSON schema, and the reply back -----------------------------------------
struct QInfo { std::string id, type; std::vector<std::string> options; size_t levels = 0; };

inline std::vector<QInfo> Questions(const Value& qs) {
    std::vector<QInfo> out;
    for (auto& kv : qs.o) {
        QInfo q; q.id = kv.first; q.type = kv.second["type"].str();
        const Value& c = kv.second["criteria"];
        if (q.type == "choice") for (auto& o : c.o) q.options.push_back(o.first);
        if (q.type == "score") q.levels = c.isArr() ? c.a.size() : c.o.size();
        out.push_back(std::move(q));
    }
    return out;
}

static const char* kSystem =
    "You are the classifier inside ReverseMe, a reverse-engineering tool for compiled Windows programs. You are given STATE, a "
    "static-analysis digest of ONE function (its string literals, the functions it calls, the struct fields it reads and writes, call "
    "arguments, sometimes its decompiled C), and QUESTIONS about it. Answer every question from the state alone. Names like sub_<hex> "
    "are placeholders and carry no information; names ending in '?' are guesses. Do not invent behaviour the state does not show: when "
    "the state does not settle a question, pick the option that says so (for example 'unclear' or 'other') or give a low confidence. "
    "Confidence and probability are numbers from 0 to 1 and should be honest: 0.9 means you would be wrong about one time in ten.";

inline std::string Prompt(const Value& state, const Value& qs) {
    std::string p = "STATE\n" + rmjson::Dump(state) + "\n\nQUESTIONS\n";
    for (auto& kv : qs.o) {
        const Value& q = kv.second; std::string t = q["type"].str();
        p += "\n[" + kv.first + "] " + q["instructions"].str() + "\n";
        const Value& c = q["criteria"];
        if (t == "choice") { p += "Choose exactly one option and give your confidence in it:\n"; for (auto& o : c.o) p += "  " + o.first + ": " + o.second.str() + "\n"; }
        else if (t == "score") {
            p += "Give the level (an integer) that fits best, and your confidence in it:\n";
            if (c.isArr()) for (size_t i = 0; i < c.a.size(); ++i) p += "  " + std::to_string(i) + ": " + c.a[i].str() + "\n";
            else { size_t i = 0; for (auto& o : c.o) p += "  " + std::to_string(i++) + ": " + o.second.str() + "\n"; }
        } else if (t == "noul") p += "Give the probability (0 to 1) that the first statement is true:\n  true: " + c["true"].str() + "\n  false: " + c["false"].str() + "\n";
    }
    p += "\nAnswer in the JSON format given, with one entry per question id.";
    return p;
}

inline Value Schema(const std::vector<QInfo>& qs) {
    auto num = [] { Object o; o["type"] = "number"; return Value(o); };
    Object props; Array req;
    for (auto& q : qs) {
        Object p, o; o["type"] = "object"; o["additionalProperties"] = Value(false); Array r;
        if (q.type == "choice") {
            Object ch; ch["type"] = "string"; Array en; for (auto& x : q.options) en.push_back(Value(x)); ch["enum"] = Value(en);
            p["choice"] = Value(ch); p["confidence"] = num(); r = { Value("choice"), Value("confidence") };
        } else if (q.type == "score") {
            Object lv; lv["type"] = "integer"; p["level"] = Value(lv); p["confidence"] = num(); r = { Value("level"), Value("confidence") };
        } else { p["probability"] = num(); r = { Value("probability") }; }
        o["properties"] = Value(p); o["required"] = Value(r);
        props[q.id] = Value(o); req.push_back(Value(q.id));
    }
    Object s; s["type"] = "object"; s["additionalProperties"] = Value(false); s["properties"] = Value(props); s["required"] = Value(req);
    return Value(s);
}

inline double Clamp01(double x) { return std::isfinite(x) ? std::max(0.0, std::min(1.0, x)) : 0.0; }

// The model's JSON -> a System One response body (what jevc::ParseAnswers reads).
inline bool ToSystemOne(const std::string& text, const std::vector<QInfo>& qs, const std::string& model, double inTok, double outTok,
                        std::string& body, std::string& err) {
    std::string t = text; size_t a = t.find('{'), z = t.rfind('}');
    if (a == std::string::npos || z == std::string::npos || z < a) { err = "the model's reply has no JSON object: " + text.substr(0, 200); return false; }
    Value v; if (!rmjson::Parse(t.substr(a, z - a + 1), v, err) || !v.isObj()) { err = "the model's reply is not valid JSON (" + err + ")"; return false; }
    if (v["answers"].isObj() && !v.has(qs.empty() ? "" : qs[0].id)) v = v["answers"];   // tolerate a wrapper
    Object ans; size_t got = 0;
    for (auto& q : qs) {
        const Value& x = v[q.id]; if (!x.isObj()) continue;
        Object o; o["type"] = Value(q.type);
        if (q.type == "choice") {
            std::string ch = x["choice"].str(); double c = Clamp01(x["confidence"].num());
            if (std::find(q.options.begin(), q.options.end(), ch) == q.options.end()) continue;   // not one of the options: no answer
            Object pr; double rest = q.options.size() > 1 ? (1.0 - c) / (double)(q.options.size() - 1) : 0.0;
            for (auto& op : q.options) pr[op] = Value(op == ch ? c : rest);
            o["choice"] = Value(ch); o["confidence"] = Value(c); o["probabilities"] = Value(pr);
        } else if (q.type == "score") {
            double lv = std::round(x["level"].num()); if (q.levels) lv = std::max(0.0, std::min((double)(q.levels - 1), lv));
            Object lg; for (size_t i = 0; i < std::max<size_t>(q.levels, 1); ++i) lg[std::to_string(i)] = Value(std::to_string(i));
            o["score"] = Value(lv); o["confidence"] = Value(Clamp01(x["confidence"].num())); o["legend"] = Value(lg);
        } else if (q.type == "noul") o["noul"] = Value(Clamp01(x["probability"].num()));
        else continue;
        ans[q.id] = Value(o); ++got;
    }
    if (!got) { err = "the model's reply answered none of the questions: " + text.substr(0, 200); return false; }
    Object u; u["input_tokens"] = Value(inTok); u["output_tokens"] = Value(outTok);
    Object root; root["model"] = Value(model); root["answers"] = Value(ans); root["usage"] = Value(u);
    body = rmjson::Dump(Value(root));
    return true;
}

// ---- Google's Decisions API ----------------------------------------------------------------------------------------
// The question shapes are System One's, with two renames: the record goes in `input` (text; the state is sent as its
// JSON), and a noul's criteria are {true_description, false_description}. The answers come back in the same shape
// (noul / choice+probabilities / score+legend); only usage differs (total_input_tokens).
inline Value ToGoogleQuestions(const Value& qs) {
    Object out;
    for (auto& kv : qs.o) {
        Object q = kv.second.isObj() ? kv.second.o : Object{};
        if (kv.second["type"].str() == "noul" && kv.second["criteria"].isObj()) {
            const Value& c = kv.second["criteria"];
            Object g;
            std::string t = c["true"].str(c["true_description"].str()), f = c["false"].str(c["false_description"].str());
            if (!t.empty()) g["true_description"] = Value(t);
            if (!f.empty()) g["false_description"] = Value(f);
            if (g.empty()) q.erase("criteria"); else q["criteria"] = Value(g);
        }
        out[kv.first] = Value(q);
    }
    return Value(out);
}
inline jev::Result AskGoogle(const Backend& b, const Value& state, const Value& questions, int attempts) {
    jev::Result r; auto t0 = std::chrono::steady_clock::now();
    Object q; q["model"] = Value(b.model); q["input"] = Value(state.isStr() ? state.str() : rmjson::Dump(state)); q["questions"] = ToGoogleQuestions(questions);
    std::string body = rmjson::Dump(Value(q));
    double backoff = 1.0;
    for (int attempt = 1; attempt <= std::max(1, attempts); ++attempt) {
        r = jev::DoPost(b.ep.host, b.ep.port, b.ep.prefix + b.path, b.apiKey, body, false, b.ep.tls);
        r.attempts = attempt;
        Value rep; std::string e; bool parsed = !r.body.empty() && rmjson::Parse(r.body, rep, e);
        std::string msg = parsed ? rep["error"]["message"].str() : "";
        bool retry = !r.err.empty() || r.status == 429 || r.status >= 500;
        if (r.status == 200) {
            if (!parsed || !rep["answers"].isObj()) { r.status = 502; r.body = "unreadable reply from the Decisions API"; break; }
            Object u; u["input_tokens"] = Value(rep["usage"]["total_input_tokens"].num(rep["usage"]["input_tokens"].num()));
            Object root; root["model"] = Value(rep["model"].str(b.model)); root["answers"] = rep["answers"]; root["usage"] = Value(u);
            r.body = rmjson::Dump(Value(root)); break;
        }
        if (r.status == 401 || r.status == 403) { r.body = "Google rejected the key (HTTP " + std::to_string(r.status) + ")" + (msg.empty() ? "" : ": " + msg); r.status = 401; break; }
        if (r.status == 400) {
            static const char* kSafety[] = { "safety", "prohibited_content", "blocklist", "image_safety", "content_blocked" };
            std::string code = parsed ? rep["error"]["code"].str() : "";
            for (const char* k : kSafety) if (code == k) { r.status = 422; r.body = "Google's safety filter blocked the request (" + code + ")"; break; }
            if (r.status == 400 && msg.find("API key") != std::string::npos) { r.status = 401; r.body = "Google rejected the key: " + msg; }
            else if (r.status == 400 && !msg.empty()) r.body = "the Decisions API refused the request: " + msg;
            break;
        }
        if (!retry || attempt == attempts) { if (r.status == 0 && r.err.empty()) r.status = 502; if (!msg.empty()) r.body = msg; break; }
        int ra = jev::retryAfterHint(); double w = ra > 0 ? ra : backoff * (0.5 + (double)(rand() % 1000) / 1000.0);
        std::this_thread::sleep_for(std::chrono::duration<double>(w)); backoff = std::min(backoff * 2.0, 30.0);
    }
    r.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return r;
}

// ---- one request ------------------------------------------------------------------------------------------------
// Returns a jev::Result whose body, on status 200, is a System One response for every backend. A
// rejected key comes back as 401, so callers stop the run instead of retrying.
inline jev::Result Ask(const Backend& b, const Value& state, const Value& questions, int attempts) {
    if (b.kind == "jev") {
        Object req; req["model"] = Value(b.model); req["state"] = state; req["questions"] = questions;
        return jev::PostRetry(jev::kEvalPath, b.apiKey, rmjson::Dump(Value(req)), attempts);
    }
    if (b.kind == "google") return AskGoogle(b, state, questions, attempts);
    jev::Result r; auto t0 = std::chrono::steady_clock::now();
    std::vector<QInfo> qi = Questions(questions);
    std::string user = Prompt(state, questions); Value schema = Schema(qi);
    int maxOut = 200 + 90 * (int)qi.size();
    double backoff = 1.0;
    for (int attempt = 1; attempt <= std::max(1, attempts); ++attempt) {
        r = jev::Result{}; r.attempts = attempt;
        std::string text, why, model = b.model; double inTok = 0, outTok = 0; bool retry = false;
        if (b.kind == "ai") {
            Object m; m["role"] = "user"; m["content"] = Value(user);
            Object q; q["system"] = Value(kSystem); q["effort"] = "low"; q["messages"] = Value(Array{ Value(m) }); q["response_schema"] = schema;
            q["max_tokens"] = Value((double)std::max(4096, maxOut));   // room to think: the answer itself is short
            Value rep; mdl::Fail f;
            if (!mdl::Chat(b.api, Value(q), rep, f, std::max(1, attempts))) { r.status = f.status == 403 ? 401 : f.status ? f.status : 503; r.body = f.text; break; }   // Chat did the retrying
            const Value& msg = rep["message"];
            if (msg["stop_reason"].str() == "refusal") { r.status = 422; r.body = "the model declined to answer (refusal)"; break; }
            for (size_t i = 0; i < msg["content"].size(); ++i) if (msg["content"][i]["type"].str() == "text") text += msg["content"][i]["text"].str();
            if (text.empty()) { r.status = 502; r.body = "the model gave no answer (" + msg["stop_reason"].str() + ")"; break; }
            model = msg["model"].str(b.model);
            inTok = rep["usage"]["input"].num() + rep["usage"]["cache_write"].num() + rep["usage"]["cache_read"].num(); outTok = rep["usage"]["output"].num();
            if (!inTok) inTok = (double)(strlen(kSystem) + user.size()) / 3.5;
        } else {   // openai-compatible
            Object sys; sys["role"] = "system"; sys["content"] = Value(kSystem);
            Object usr; usr["role"] = "user"; usr["content"] = Value(user);
            Object q; q["model"] = Value(b.model); q["messages"] = Value(Array{ Value(sys), Value(usr) }); q["temperature"] = Value(0.0);
            q["max_tokens"] = Value((double)std::max(512, maxOut));
            Object rf;
            if (b.jsonObjectOnly) rf["type"] = "json_object";
            else { Object js; js["name"] = "answers"; js["schema"] = schema; js["strict"] = Value(true); rf["type"] = "json_schema"; rf["json_schema"] = Value(js); }
            q["response_format"] = Value(rf);
            r = jev::DoPost(b.ep.host, b.ep.port, b.ep.prefix + b.path, b.apiKey, rmjson::Dump(Value(q)), false, b.ep.tls);
            r.attempts = attempt;
            if (!r.err.empty()) { retry = true; }
            else if (r.status == 401 || r.status == 403) { r.body = "the endpoint rejected the key (HTTP " + std::to_string(r.status) + "): " + r.body.substr(0, 200); r.status = 401; break; }
            else if (r.status == 429 || r.status >= 500) retry = true;
            else if (r.status == 200) {
                Value rep; std::string e;
                if (!rmjson::Parse(r.body, rep, e)) { r.status = 502; r.body = "unreadable reply from the endpoint"; }
                else {
                    const Value& c0 = rep["choices"][0];
                    text = c0["message"]["content"].str();
                    if (text.empty()) text = c0["message"]["reasoning_content"].str();
                    inTok = rep["usage"]["prompt_tokens"].num(); outTok = rep["usage"]["completion_tokens"].num();
                    if (!inTok) inTok = (double)(strlen(kSystem) + user.size()) / 3.5;
                    model = rep["model"].str(b.model);
                }
            }
        }
        if (!text.empty()) {
            std::string body, e;
            if (ToSystemOne(text, qi, model, inTok, outTok, body, e)) { r.status = 200; r.err.clear(); r.body = body; }
            else { r.status = 502; r.err.clear(); r.body = e; }
            break;
        }
        if (!retry || attempt == attempts) { if (r.status == 0 && r.err.empty()) r.status = 502; break; }
        double w = backoff * (0.5 + (double)(rand() % 1000) / 1000.0);
        std::this_thread::sleep_for(std::chrono::duration<double>(w)); backoff = std::min(backoff * 2.0, 30.0);
    }
    r.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return r;
}

// Estimated US$ for a run (input tokens plus about 25 output tokens per question for the LLM backends); <0 = unknown.
inline double EstimateUsd(const Backend& b, double inTokens, double requests, double questionsPerRequest) {
    if (!b.priceKnown) return -1;
    double out = b.isLlm() ? requests * (40.0 + 25.0 * questionsPerRequest) : 0.0;
    return (inTokens * b.usdInPerM + out * b.usdOutPerM) / 1e6;
}
} // namespace clf
