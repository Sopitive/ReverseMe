#pragma once
// ai/ModelApi.h -- the model behind `reverseme ai` (and the `ai` classifier): one request, sent straight from this
// computer to the provider the user chose, with the user's own key. There is no ReverseMe server in between.
//
//   anthropic   the Claude API (api.anthropic.com, or $ANTHROPIC_BASE_URL)
//   openai      any OpenAI-compatible /chat/completions endpoint: llama.cpp, Ollama, vLLM, LM Studio, or a hosted one
//
// Settings: <config>/ai.json {"enabled","provider","model","url","key_env","price_in","price_out"}. The key comes from
// the variable named by key_env, else (anthropic) $ANTHROPIC_API_KEY / $ANTHROPIC_AUTH_TOKEN, else <config>/ai-keys.json
// (mode 0600; keyed by provider or host, so a key saved for one server is never sent to another).
//
// Callers speak one shape, the Anthropic Messages one: {model, system, max_tokens, effort, messages, tools,
// response_schema, thinking_display}. A reply is {"message":{content,stop_reason,stop_details,model},
// "usage":{input,output,cache_write,cache_read}, "usd":cost when the price is known}. An assistant turn's content must
// be sent back unchanged (thinking blocks included).
#include "../JevClient.h"
#include "../Paths.h"
#include "../rm_json.h"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>
#include <vector>
#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace mdl {

using rmjson::Value; using rmjson::Object; using rmjson::Array;

struct Known { const char* id; const char* label; double in, out, cacheRead; bool fallbacks; const char* note; };
// US$ per million tokens (platform.claude.com/docs, December 2026). Any other model id works too; its price is unknown.
inline const std::vector<Known>& KnownModels() {
    static const std::vector<Known> v = {
        { "claude-opus-5-5",   "Claude Opus 5.5",   4.00, 20.00, 0.20, true,  "The default: explanations and the agent" },
        { "claude-opus-5-6",   "Claude Opus 5.6",   4.00, 20.00, 0.20, true,  "Newest Opus (needs 30-day data retention on the account)" },
        { "claude-sonnet-5-6", "Claude Sonnet 5.6", 2.00, 10.00, 0.10, true,  "Half the price of Opus; good for bulk naming" },
        { "claude-haiku-5-5",  "Claude Haiku 5.5",  0.10,  0.50, 0.01, false, "Cheapest; for large bulk runs (prompts over 100K tokens cost 5x)" },
    };
    return v;
}
static const char* kDefaultModel = "claude-opus-5-5";
static const char* kAnthropicUrl = "https://api.anthropic.com";
static const char* kAnthropicVersion = "2026-10-21";

// ---- settings and keys ----------------------------------------------------------------------------------------------
inline Value ReadObj(const std::string& path) {
    Value v; std::string e; std::ifstream f(path); std::stringstream ss; ss << f.rdbuf();
    if (!rmjson::Parse(ss.str(), v, e) || !v.isObj()) v = Value(Object{});
    return v;
}
inline bool WriteObj(const std::string& path, const Value& v, bool secret = false) {
    std::error_code ec; std::filesystem::create_directories(rmpaths::ConfigDir(), ec);
#ifndef _WIN32
    mode_t old = umask(secret ? 0077 : 0022);
#endif
    bool ok; { std::ofstream f(path, std::ios::trunc); f << rmjson::Dump(v) << "\n"; ok = (bool)f; }
#ifndef _WIN32
    umask(old); if (secret) chmod(path.c_str(), 0600);
#endif
    return ok;
}
inline std::string SettingsPath() { return rmpaths::ConfigDir() + "/ai.json"; }
inline std::string KeysPath() { return rmpaths::ConfigDir() + "/ai-keys.json"; }
inline Value Settings() { return ReadObj(SettingsPath()); }
inline bool SaveSettings(const Value& v) { return WriteObj(SettingsPath(), v); }

struct Api {
    std::string provider = "anthropic", model, keySource, keyId;
    std::string auth;             // the credential header(s) for JevClient's DoPost
    jev::Endpoint ep;
    double in = 0, out = 0, cacheRead = 0; bool priceKnown = false, fallbacks = false;
    bool hasKey() const { return !keySource.empty(); }
    bool local() const { return provider == "openai" && jev::IsLoopback(ep); }
    std::string where() const { return std::string(ep.tls ? "https://" : "http://") + ep.host + ((ep.tls ? ep.port == 443 : ep.port == 80) ? "" : ":" + std::to_string(ep.port)) + ep.prefix; }
};

inline void SetModel(Api& a, const Value& s, const std::string& model) {
    a.model = model; a.in = a.out = a.cacheRead = 0; a.priceKnown = a.fallbacks = false;
    if (a.provider == "anthropic") {
        for (auto& k : KnownModels()) if (model == k.id) { a.in = k.in; a.out = k.out; a.cacheRead = k.cacheRead; a.priceKnown = true; a.fallbacks = k.fallbacks; }
    } else if (a.local()) a.priceKnown = true;          // your own hardware
    if (s["price_in"].isNum()) { a.in = a.cacheRead = s["price_in"].num(); a.out = s["price_out"].num(); a.priceKnown = true; }
}

// Resolves provider, endpoint, model and key. needKey=false (status, dry runs) does not insist on a key.
inline bool Open(const std::string& modelFlag, bool needKey, Api& a, std::string& why) {
    Value s = Settings();
    std::string p = s["provider"].str(); a.provider = p.empty() ? "anthropic" : p;
    if (a.provider != "anthropic" && a.provider != "openai") { why = "unknown provider '" + a.provider + "' in " + SettingsPath() + " (reverseme ai use anthropic|openai)"; return false; }
    std::string key, url = s["url"].str(), keyEnv = s["key_env"].str(); bool bearer = a.provider == "openai";
    auto env = [&](const char* n) { const char* v = std::getenv(n); if (!key.empty() || !v || !*v) return false; key = v; a.keySource = std::string("$") + n; return true; };
    if (!keyEnv.empty()) env(keyEnv.c_str());
    if (a.provider == "anthropic") {
        if (keyEnv.empty()) { env("ANTHROPIC_API_KEY"); if (env("ANTHROPIC_AUTH_TOKEN")) bearer = true; }
        if (url.empty()) { const char* b = std::getenv("ANTHROPIC_BASE_URL"); url = b && *b ? b : kAnthropicUrl; }
    } else if (url.empty()) { why = "the openai provider needs an endpoint: reverseme ai use openai --url http://127.0.0.1:11434/v1 --model NAME"; return false; }
    // parsed keyless first: the host decides which saved key applies
    a.ep = jev::ParseEndpoint(url, "the AI endpoint", true); if (!a.ep.err.empty()) { why = a.ep.err; return false; }
    a.keyId = a.provider == "anthropic" && a.ep.host == "api.anthropic.com" ? "anthropic" : a.ep.host;
    if (key.empty()) { key = ReadObj(KeysPath())[a.keyId].str(); if (!key.empty()) a.keySource = KeysPath(); }
    if (!key.empty()) { a.ep = jev::ParseEndpoint(url, "the AI endpoint", false); if (!a.ep.err.empty()) { why = a.ep.err; return false; } }
    for (unsigned char c : key) if (c < 0x21 || c > 0x7E) { why = "the key from " + a.keySource + " contains a space or a control character"; return false; }
    if (a.provider == "anthropic") {
        a.auth = (key.empty() ? "" : (bearer ? "Authorization: Bearer " : "x-api-key: ") + key + "\r\n") + "anthropic-version: " + kAnthropicVersion;
    } else a.auth = key;
    std::string m = modelFlag.empty() ? s["model"].str() : modelFlag;
    if (m.empty() && a.provider == "anthropic") m = kDefaultModel;
    if (m.empty()) { why = "choose a model: --model NAME, or reverseme ai use openai --url URL --model NAME"; return false; }
    SetModel(a, s, m);
    if (needKey && a.provider == "anthropic" && !a.hasKey()) {
        why = !keyEnv.empty() ? "$" + keyEnv + " (the key for `reverseme ai`, from " + SettingsPath() + ") is not set"
            : "no Claude API key: set $ANTHROPIC_API_KEY or save one with `reverseme ai key` (create it at https://platform.claude.com), or use a model on this computer: "
              "reverseme ai use openai --url http://127.0.0.1:11434/v1 --model NAME";
        return false;
    }
    if (needKey && !keyEnv.empty() && !a.hasKey()) { why = "$" + keyEnv + " (the key for `reverseme ai`, from " + SettingsPath() + ") is not set"; return false; }
    return true;
}

// ---- the two wire formats -------------------------------------------------------------------------------------------
// Claude models before 4.6 take neither `effort` nor adaptive thinking
inline bool OldClaude(const std::string& m) {
    for (const char* p : { "claude-3", "claude-haiku-4", "claude-sonnet-4-5", "claude-sonnet-4-0", "claude-opus-4-0", "claude-opus-4-1", "claude-opus-4-5" }) if (m.compare(0, strlen(p), p) == 0) return true;
    return false;
}
inline Value ToAnthropic(const Api& a, const Value& q) {
    Object b; b["model"] = a.model; b["max_tokens"] = q["max_tokens"]; b["messages"] = q["messages"];
    Object cc; cc["type"] = "ephemeral"; b["cache_control"] = Value(cc);   // system + tools + history are a stable prefix in the agent loop
    if (!q["system"].str().empty()) b["system"] = q["system"];
    if (q["tools"].size()) b["tools"] = q["tools"];
    Object oc;
    if (!OldClaude(a.model)) {
        if (!q["effort"].str().empty()) oc["effort"] = q["effort"];
        if (!q["thinking_display"].str().empty()) { Object t; t["type"] = "adaptive"; t["display"] = q["thinking_display"]; b["thinking"] = Value(t); }
    }
    if (q["response_schema"].isObj()) { Object f; f["type"] = "json_schema"; f["schema"] = q["response_schema"]; oc["format"] = Value(f); }
    if (!oc.empty()) b["output_config"] = Value(oc);
    if (a.fallbacks && a.keyId == "anthropic") b["fallbacks"] = "default";   // a refused turn is retried on a fallback model
    return Value(b);
}
inline Value ToOpenAI(const Api& a, const Value& q) {
    Array msgs;
    auto push = [&](const char* role, const std::string& text) { Object m; m["role"] = role; m["content"] = text; msgs.push_back(Value(m)); };
    if (!q["system"].str().empty()) push("system", q["system"].str());
    for (size_t i = 0; i < q["messages"].size(); ++i) {
        const Value& m = q["messages"][i]; const Value& c = m["content"];
        if (c.isStr()) { push(m["role"].str().c_str(), c.str()); continue; }
        std::string text; Array calls;
        for (size_t k = 0; k < c.size(); ++k) {
            const Value& x = c[k]; std::string ty = x["type"].str();
            if (ty == "text") text += (text.empty() ? "" : "\n") + x["text"].str();
            else if (ty == "tool_use") { Object f, t; f["name"] = x["name"]; f["arguments"] = rmjson::Dump(x["input"]); t["id"] = x["id"]; t["type"] = "function"; t["function"] = Value(f); calls.push_back(Value(t)); }
            else if (ty == "tool_result") { Object t; t["role"] = "tool"; t["tool_call_id"] = x["tool_use_id"]; t["content"] = x["content"]; msgs.push_back(Value(t)); }
        }
        if (m["role"].str() == "assistant") { Object o; o["role"] = "assistant"; o["content"] = text; if (!calls.empty()) o["tool_calls"] = Value(calls); msgs.push_back(Value(o)); }
        else if (!text.empty()) push("user", text);
    }
    Object b; b["model"] = a.model; b["messages"] = Value(msgs); b["max_tokens"] = q["max_tokens"];
    if (q["tools"].size()) {
        Array ts; for (size_t i = 0; i < q["tools"].size(); ++i) { const Value& t = q["tools"][i]; Object f, o; f["name"] = t["name"]; f["description"] = t["description"]; f["parameters"] = t["input_schema"]; o["type"] = "function"; o["function"] = Value(f); ts.push_back(Value(o)); }
        b["tools"] = Value(ts);
    }
    if (q["response_schema"].isObj()) { Object js, rf; js["name"] = "answer"; js["schema"] = q["response_schema"]; js["strict"] = true; rf["type"] = "json_schema"; rf["json_schema"] = Value(js); b["response_format"] = Value(rf); }
    return Value(b);
}
inline Value FromOpenAI(const Api& a, const Value& r) {
    const Value& c = r["choices"][0]; const Value& m = c["message"]; Array content; bool calls = false;
    if (!m["content"].str().empty()) { Object t; t["type"] = "text"; t["text"] = m["content"]; content.push_back(Value(t)); }
    for (size_t i = 0; i < m["tool_calls"].size(); ++i) {
        const Value& t = m["tool_calls"][i]; Value in; std::string e;
        if (!rmjson::Parse(t["function"]["arguments"].str(), in, e) || !in.isObj()) in = Value(Object{});
        std::string id = t["id"].str(); if (id.empty()) id = "call_" + std::to_string(i);
        Object o; o["type"] = "tool_use"; o["id"] = id; o["name"] = t["function"]["name"]; o["input"] = in; content.push_back(Value(o)); calls = true;
    }
    std::string f = c["finish_reason"].str();
    Object msg; msg["content"] = Value(content); msg["model"] = r["model"].str(a.model);
    // some local servers say "stop" on a turn that calls tools
    msg["stop_reason"] = f == "length" ? "max_tokens" : f == "content_filter" ? "refusal" : calls ? "tool_use" : "end_turn";
    Object u; u["input"] = r["usage"]["prompt_tokens"].num(); u["output"] = r["usage"]["completion_tokens"].num(); u["cache_write"] = 0.0; u["cache_read"] = 0.0;
    Object o; o["message"] = Value(msg); o["usage"] = Value(u); return Value(o);
}
inline Value FromAnthropic(const Value& r) {
    Object msg; for (const char* k : { "content", "stop_reason", "stop_details", "model" }) msg[k] = r[k];
    const Value& x = r["usage"]; Object u; u["input"] = x["input_tokens"].num(); u["output"] = x["output_tokens"].num();
    u["cache_write"] = x["cache_creation_input_tokens"].num(); u["cache_read"] = x["cache_read_input_tokens"].num();
    Object o; o["message"] = Value(msg); o["usage"] = Value(u); return Value(o);
}

inline double Usd(const Api& a, const Value& u) {
    return (u["input"].num() * a.in + u["cache_write"].num() * a.in * 1.25 + u["cache_read"].num() * a.cacheRead + u["output"].num() * a.out) / 1e6;
}

struct Fail { int status = 0; std::string text; };   // status 0 = could not reach the server

// One request, with retries when the server is busy. q = the shape described at the top (its "model" is ignored: a.model).
inline bool Chat(const Api& a, const Value& q, Value& rep, Fail& f, int attempts = 4) {
    const bool claude = a.provider == "anthropic";
    std::string body = rmjson::Dump(claude ? ToAnthropic(a, q) : ToOpenAI(a, q));
    std::string auth = a.auth; if (claude && a.fallbacks && a.keyId == "anthropic") auth += "\r\nanthropic-beta: server-side-fallback-2026-07-01";
    std::string path = a.ep.prefix + (claude ? "/v1/messages" : "/chat/completions");
    double backoff = 1.0;
    for (int n = 1;; ++n) {
        jev::Result r = jev::DoPost(a.ep.host, a.ep.port, path, auth, body, false, a.ep.tls);
        Value v; std::string e; bool parsed = rmjson::Parse(r.body, v, e) && v.isObj();
        bool again = !r.err.empty() || r.status == 429 || r.status >= 500;
        if (r.err.empty() && r.status == 200 && parsed) {
            rep = claude ? FromAnthropic(v) : FromOpenAI(a, v);
            // the reply did not fit the schema: nothing in it is usable, and asking again can succeed
            if (rep["message"]["stop_reason"].str() == "schema_enforcement_failed") { f = { 502, "the model could not produce an answer in the expected format" }; if (n < attempts && n < 3) continue; return false; }
            Api served = a; std::string m = rep["message"]["model"].str();
            if (claude && m != a.model) for (auto& k : KnownModels()) if (m == k.id) { served.in = k.in; served.out = k.out; served.cacheRead = k.cacheRead; }
            if (a.priceKnown) rep.o["usd"] = Usd(served, rep["usage"]);
            return true;
        }
        std::string msg = parsed ? v["error"]["message"].str(v["error"].str()) : "";
        f.status = r.err.empty() ? r.status : 0;
        if (!r.err.empty()) f.text = "cannot reach " + a.where() + " (" + r.err + ")";
        else if (r.status == 200) { f.status = 502; f.text = "unreadable reply from " + a.where(); }
        else if (r.status == 401 || r.status == 403) f.text = a.where() + (a.hasKey() ? " rejected the key from " + a.keySource : " needs a key") + (msg.empty() ? "" : ": " + msg);
        else f.text = "HTTP " + std::to_string(r.status) + " from " + a.where() + (msg.empty() ? "" : ": " + msg);
        if (!again || n >= attempts) return false;
        int ra = jev::retryAfterHint(); double w = ra > 0 ? ra : backoff * (0.5 + (double)(rand() % 1000) / 1000.0);
        std::this_thread::sleep_for(std::chrono::duration<double>(std::min(w, 60.0))); backoff = std::min(backoff * 2.0, 30.0);
    }
}

// The models to choose from: the known Claude models, or what the endpoint lists at /models.
inline Value ModelList(const Api& a) {
    Array ms;
    auto add = [&](const std::string& id, const std::string& label, const std::string& note, bool price, double in, double out) {
        Object o; o["id"] = id; o["label"] = label; o["note"] = note; if (price) { o["usd_per_mtok_in"] = in; o["usd_per_mtok_out"] = out; } ms.push_back(Value(o)); };
    if (a.provider == "anthropic") { for (auto& k : KnownModels()) add(k.id, k.label, k.note, true, k.in, k.out); }
    else {
        jev::Result r = jev::DoPost(a.ep.host, a.ep.port, a.ep.prefix + "/models", a.auth, "", true, a.ep.tls); Value v; std::string e;
        if (r.status == 200 && rmjson::Parse(r.body, v, e)) for (size_t i = 0; i < v["data"].size(); ++i) add(v["data"][i]["id"].str(), v["data"][i]["id"].str(), "", a.priceKnown, a.in, a.out);
    }
    bool have = false; for (auto& m : ms) if (m["id"].str() == a.model) have = true;
    if (!have) add(a.model, a.model, "", a.priceKnown, a.in, a.out);
    Object o; o["provider"] = a.provider; o["endpoint"] = a.where(); o["default"] = a.model; o["models"] = Value(ms); return Value(o);
}

inline std::string Money(double usd) { char b[32]; snprintf(b, sizeof b, usd < 0.01 ? "$%.4f" : "$%.2f", usd); return b; }

} // namespace mdl
