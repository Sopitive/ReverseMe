// McpServer.cpp -- JSON-RPC 2.0 dispatch for the MCP server: initialize and
// version negotiation, tools/*, resources/*, prompts/*, ping, logging, and
// cancellation of running calls (notifications/cancelled).
//
// IN-PROCESS OR SUBPROCESS? Every tool call re-executes this binary with an argv.
// The CLI is built around one command per process: verbs keep module images,
// indexes and name tables in function-local statics and globals (g_decompAnnotate,
// the dll-record guard, the store anchor), print straight to stdout, call exit()
// / _exit() on some errors, and a fatal signal is handled by printing a marker
// and _exit(3). Running RunCli in-process would leak state between calls, could
// not be cancelled (no verb polls a flag) and would let one crashing decompile
// take the server down with it. A child per call costs a few milliseconds of
// process start plus loading the module's cached index (fast: the index and the
// decompile cache are on disk), and gives isolation, a hard timeout, and
// cancellation by killing the child. The live verbs are already one process per
// command talking to a persistent agent, so they behave the same here.
#include "mcp/McpInternal.h"
#include "rm_version.h"

#include <chrono>
#include <cstdio>
#include <thread>

namespace rmmcp {

namespace {


Value Response(const Value& id, const Value& result) {
    Object o; o["jsonrpc"] = Value("2.0"); o["id"] = id; o["result"] = result;
    return Value(o);
}
Value Error(const Value& id, int code, const std::string& msg) {
    Object e; e["code"] = Value(code); e["message"] = Value(msg);
    Object o; o["jsonrpc"] = Value("2.0"); o["id"] = id; o["error"] = Value(e);
    return Value(o);
}

int LevelRank(const std::string& l) {
    static const char* k[] = { "debug", "info", "notice", "warning", "error", "critical", "alert", "emergency" };
    for (int i = 0; i < 8; ++i) if (l == k[i]) return i;
    return -1;
}

const char* kInstructions =
    "ReverseMe: static reverse engineering of compiled programs (decompiler, xrefs, call graph, strings, "
    "struct-field access, SQL over the whole analysis). Decompiles Windows PE (x64, ARM64, ARMNT), ARM and AArch64 "
    "ELF, ARM64 Mach-O and Xbox 360 XEX. x86-64 ELF is only read and disassembled (run: elf). Also .NET, JVM, "
    "WebAssembly, Lua, Hermes, Go and Unity IL2CPP. Workflow: list_modules to "
    "see the binaries; functions to find one by name; decompile to read it; callers/callees/"
    "xrefs/calltree to move around; strings + xrefs to find code by the text it uses; explain for "
    "a quick summary of a function or global; fieldio for who reads/writes a struct field; sql for "
    "questions over everything at once. Addresses are RVAs (0x1A30), VAs (0x180001A30), names or "
    "sub_<VA>. Long results are paged: repeat the call with the offset the response names. The "
    "help and howto tools document every verb and common tasks; run executes any other verb.";

std::string Hhmmss() {
    auto t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    char b[16]; std::strftime(b, sizeof b, "%H:%M:%S", std::localtime(&t));
    return b;
}

} // namespace

const char* const kProtocolVersions[] = { "2025-06-18", "2025-03-26", nullptr };
Value RpcError(const Value& id, int code, const std::string& msg) { return Error(id, code, msg); }

Server::Server(const Options& opt) : opt_(opt) {}

void Server::Log(const std::string& level, const std::string& text) {
    std::function<void(const Value&)> n;
    { std::lock_guard<std::mutex> lk(mu_);
      if (!notifier_ || LevelRank(level) < LevelRank(logLevel_)) return;
      n = notifier_; }
    Object p; p["level"] = Value(level); p["logger"] = Value("reverseme"); p["data"] = Value(text);
    Object o; o["jsonrpc"] = Value("2.0"); o["method"] = Value("notifications/message"); o["params"] = Value(p);
    n(Value(o));
}

void Server::WaitIdle() {
    std::unique_lock<std::mutex> lk(mu_);
    cv_.wait(lk, [&] { return inflight_ == 0; });
}

void Server::StartCall(const Value& id, const std::string& key, const std::string& method,
                       const Value& params, Reply reply, bool replyOnCancel) {
    auto flag = std::make_shared<std::atomic<bool>>(false);
    { std::lock_guard<std::mutex> lk(mu_); running_[key] = Running{ flag }; ++inflight_; }
    std::thread([this, id, key, method, params, reply, replyOnCancel, flag] {
        const auto t0 = std::chrono::steady_clock::now();
        // High-priority requests (the GUI's foreground decompile -- the function the user is waiting on)
        // bypass the job-slot limit so they never queue behind background work (overview, warming).
        const bool hiPrio = params["arguments"]["priority"].boolean(false);
        bool acquired = false;
        { std::unique_lock<std::mutex> lk(mu_);   // a job slot: heavy verbs use many cores each
          cv_.wait(lk, [&] { return active_ < opt_.jobs || hiPrio || flag->load(); });
          if (!flag->load()) { ++active_; acquired = true; } }
        Value result; std::string perr; bool ok = true;
        const std::string what = method == "tools/call" ? params["name"].str() : params["uri"].str();
        if (acquired) {
            Log("debug", method + " " + what + " " + rmjson::Dump(params["arguments"]));
            if (method == "tools/call") ok = CallTool(opt_, what, params["arguments"], flag.get(), result, perr);
            else ok = ReadResource(opt_, what, flag.get(), result, perr);
            std::lock_guard<std::mutex> lk(mu_); --active_;
        }
        const bool cancelled = flag->load();
        const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        std::fprintf(stderr, "[mcp %s] %s %s: %s (%.1f s)\n", Hhmmss().c_str(), method.c_str(), what.c_str(),
                     cancelled ? "cancelled" : !ok ? "protocol error" :
                     result["isError"].boolean(false) ? "error result" : "ok", secs);
        { std::lock_guard<std::mutex> lk(mu_); running_.erase(key); }
        if (cancelled) { if (replyOnCancel) reply(Error(id, -32800, "Request cancelled")); }
        else if (!ok) reply(Error(id, method == "tools/call" ? -32602 : -32002, perr));
        else reply(Response(id, result));
        { std::lock_guard<std::mutex> lk(mu_); --inflight_; }
        cv_.notify_all();
    }).detach();
}

void Server::Handle(const Value& msg, const std::string& session, Reply reply, bool replyOnCancel) {
    if (!msg.isObj()) { reply(Error(Value(), -32600, "Invalid Request: expected a JSON-RPC object")); return; }
    if (!msg.has("method")) return;                            // a response to us: we send no requests
    const std::string method = msg["method"].str();
    const Value& params = msg["params"];
    if (!msg.has("id")) {                                      // notification
        if (method == "notifications/cancelled") {
            const std::string key = session + "\x1f" + rmjson::Dump(params["requestId"]);
            std::lock_guard<std::mutex> lk(mu_);
            auto it = running_.find(key);
            if (it != running_.end()) it->second.cancel->store(true);
            cv_.notify_all();
        }
        return;                                                // initialized, progress, roots/...: nothing to do
    }
    const Value id = msg["id"];
    if (msg["jsonrpc"].str() != "2.0" || method.empty() || !(id.isStr() || id.isNum())) {
        reply(Error(id.isStr() || id.isNum() ? id : Value(), -32600, "Invalid Request")); return; }
    if (!params.isNull() && !params.isObj()) { reply(Error(id, -32602, "params must be an object")); return; }

    if (method == "initialize") {
        std::string want = params["protocolVersion"].str();
        std::string v = kProtocolVersions[0];
        for (int i = 0; kProtocolVersions[i]; ++i) if (want == kProtocolVersions[i]) v = want;
        { std::lock_guard<std::mutex> lk(mu_); version_ = v; }
        Object caps, tools, res, prom;
        tools["listChanged"] = Value(false);
        res["listChanged"] = Value(false); res["subscribe"] = Value(false);
        prom["listChanged"] = Value(false);
        caps["tools"] = Value(tools); caps["resources"] = Value(res); caps["prompts"] = Value(prom);
        caps["logging"] = Value(Object{});
        Object info; info["name"] = Value("reverseme"); info["title"] = Value("ReverseMe");
        info["version"] = Value(RM_VERSION_STR);
        Object r; r["protocolVersion"] = Value(v); r["capabilities"] = Value(caps);
        r["serverInfo"] = Value(info); r["instructions"] = Value(kInstructions);
        std::fprintf(stderr, "[mcp %s] initialize: client %s %s, protocol %s\n", Hhmmss().c_str(),
                     params["clientInfo"]["name"].str("?").c_str(), params["clientInfo"]["version"].str("").c_str(), v.c_str());
        reply(Response(id, Value(r))); return;
    }
    if (method == "ping") { reply(Response(id, Value(Object{}))); return; }
    if (method == "logging/setLevel") {
        std::string l = params["level"].str();
        if (LevelRank(l) < 0) { reply(Error(id, -32602, "unknown log level: " + l)); return; }
        { std::lock_guard<std::mutex> lk(mu_); logLevel_ = l; }
        reply(Response(id, Value(Object{}))); return;
    }
    if (method == "tools/list") {
        Array list;
        for (const auto& t : AllTools()) {
            if (!ToolVisible(t, opt_)) continue;
            Value schema; std::string perr;
            if (!rmjson::Parse(t.schema, schema, perr)) {   // a bug in McpTools.cpp: say which tool
                std::fprintf(stderr, "[mcp] BUG: bad input schema for %s: %s\n", t.name, perr.c_str());
                continue;
            }
            // `run` writes only when the server lets it.
            const bool ro = std::strcmp(t.name, "run") == 0 ? !(opt_.allowWrite || opt_.allowLive) : t.readOnly;
            Object ann;
            ann["title"] = Value(t.title); ann["readOnlyHint"] = Value(ro);
            ann["destructiveHint"] = Value(ro ? false : t.destructive);
            ann["idempotentHint"] = Value(t.idempotent); ann["openWorldHint"] = Value(t.openWorld);
            Object o;
            o["name"] = Value(t.name); o["title"] = Value(t.title); o["description"] = Value(t.description);
            o["inputSchema"] = schema; o["annotations"] = Value(ann);
            list.push_back(Value(o));
        }
        Object r; r["tools"] = Value(list);
        reply(Response(id, Value(r))); return;
    }
    if (method == "tools/call" || method == "resources/read") {
        if (method == "tools/call" && !params["name"].isStr()) { reply(Error(id, -32602, "tools/call needs params.name")); return; }
        if (method == "resources/read" && !params["uri"].isStr()) { reply(Error(id, -32602, "resources/read needs params.uri")); return; }
        StartCall(id, session + "\x1f" + rmjson::Dump(id), method, params, reply, replyOnCancel);
        return;
    }
    if (method == "resources/list") {
        Object r; r["resources"] = ListResources(opt_);
        reply(Response(id, Value(r))); return;
    }
    if (method == "resources/templates/list") {
        Object r; r["resourceTemplates"] = ListResourceTemplates();
        reply(Response(id, Value(r))); return;
    }
    if (method == "prompts/list") {
        Object r; r["prompts"] = ListPrompts();
        reply(Response(id, Value(r))); return;
    }
    if (method == "prompts/get") {
        Value r; std::string perr;
        if (!GetPrompt(params["name"].str(), params["arguments"], r, perr)) { reply(Error(id, -32602, perr)); return; }
        reply(Response(id, r)); return;
    }
    if (method == "resources/subscribe" || method == "resources/unsubscribe") {
        reply(Error(id, -32601, "resource subscriptions are not supported")); return; }
    reply(Error(id, -32601, "Method not found: " + method));
}

} // namespace rmmcp
