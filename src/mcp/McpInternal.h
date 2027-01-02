#pragma once
// ---------------------------------------------------------------------------
// McpInternal.h -- shared declarations of the MCP server (`reverseme mcp`).
// Only src/mcp/*.cpp include this; the CLI sees src/mcp/Mcp.h alone.
//
// Shape: a transport (McpStdio.cpp / McpHttp.cpp) parses JSON-RPC messages and
// hands each one to Server::Handle (McpServer.cpp). Tool calls (McpTools*.cpp)
// and resource reads (McpResources.cpp) RE-EXECUTE this binary with an argv,
// one child per call -- see McpServer.cpp for why that, and not an in-process
// call into RunCli, is the right model here.
// ---------------------------------------------------------------------------
#include <atomic>
#include <condition_variable>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <cstring>     // rm_json.h uses strlen
#include "rm_json.h"
#include "mcp/McpPlatform.h"

namespace rmmcp {

using rmjson::Value;
using rmjson::Object;
using rmjson::Array;

struct Options {
    bool allowLive = false;      // --allow-live: list + run the live-process tools
    bool allowWrite = false;     // --allow-write: names_set, types_apply, store-writing verbs
    bool lean = false;           // --lean / REVERSEME_MCP_LEAN: hide niche/specialized tools (see
                                  // McpTools.cpp's kNicheTools) -- a small-context client still has
                                  // every one of them a single `run <verb> ...` call away
    std::string root;            // --root DIR: REVERSEME_ROOT and working directory
    std::string http;            // --http HOST:PORT ("" = stdio)
    std::string token;           // --token / REVERSEME_MCP_TOKEN: bearer token (HTTP)
    std::vector<std::string> allowOrigins;   // --allow-origin (HTTP, besides loopback ones)
    int timeoutSec = 300;        // default per-call deadline (--timeout, REVERSEME_MCP_TIMEOUT)
    int jobs = 2;                // concurrent tool calls (--jobs, REVERSEME_MCP_JOBS)
    std::string self;            // this executable
    const plat::Confine* confine = nullptr;  // what a command may touch, enforced by the kernel (a server that only reads; McpConfine.cpp)
};

// A UTF-8 string as a filesystem path (std::filesystem::u8path is deprecated in C++20).
inline std::filesystem::path FsPath(const std::string& s) { return std::filesystem::path(std::u8string(s.begin(), s.end())); }

// ---- running the CLI ------------------------------------------------------

// Runs `reverseme <args...>` as a child. timeoutSec <= 0 uses opt.timeoutSec.
plat::ProcResult RunSelf(const Options& opt, const std::vector<std::string>& args,
                         int timeoutSec, const std::atomic<bool>* cancel);

// Replaces invalid UTF-8 with U+FFFD (JSON text must be UTF-8; the CLI can print
// raw bytes from a binary's data).
std::string Utf8Clean(const std::string& s);

// stderr minus the per-run bookkeeping lines ([ReverseMe] store:/names:, progress
// lines with carriage returns), capped at `cap` bytes.
std::string CleanStderr(const std::string& err, size_t cap);

// ---- verb classification (the `run` tool and the allow flags) -------------
enum class Access { Read, Write, Live, Blocked };

// Classifies a whole command line (argv[0] = verb). `why` names the reason for
// anything that is not Read. Aliases are resolved through the help registry.
Access ClassifyCommand(const std::vector<std::string>& argv, std::string& why);
// The allow list behind it (McpReadOnly.cpp): false + why = not known to be read-only.
bool ReadOnlyCommand(const std::string& verb, const std::vector<std::string>& argv, std::string& why);
std::string OptionName(const std::string& arg);      // "--out=x" -> "--out"; anything else unchanged
void ConfineIfReadOnly(Options& opt, std::string& note);

// The canonical verb for a spelling ("" when the help registry does not know it).
std::string CanonicalVerb(const std::string& spelling);

// ---- tools ----------------------------------------------------------------
struct ToolDef {
    const char* name;
    const char* title;
    const char* description;
    const char* schema;          // inputSchema as JSON text
    Access access;               // Read tools are always listed; Write/Live need the flag
    bool readOnly;               // MCP tool annotations (hints for the client)
    bool idempotent;
    bool destructive;
    bool openWorld;
    const char* needsVerb;       // listed only when the build has this verb (nullptr = always)
};

const std::vector<ToolDef>& AllTools();
bool ToolVisible(const ToolDef& t, const Options& opt);

// tools/call. Returns false (and a JSON-RPC error message in protoErr) only for a
// protocol-level problem: an unknown or hidden tool. Every failure of the call
// itself comes back as a result with isError: true.
bool CallTool(const Options& opt, const std::string& name, const Value& args,
              const std::atomic<bool>* cancel, Value& result, std::string& protoErr);

// ---- resources and prompts ------------------------------------------------
Value ListResources(const Options& opt);
Value ListResourceTemplates();
bool ReadResource(const Options& opt, const std::string& uri, const std::atomic<bool>* cancel,
                  Value& result, std::string& err);
Value ListPrompts();
bool GetPrompt(const std::string& name, const Value& args, Value& result, std::string& err);

// ---- the server -------------------------------------------------------------
class Server {
public:
    using Reply = std::function<void(const Value&)>;
    explicit Server(const Options& opt);

    // Handles one parsed JSON-RPC message from `session` ("" on stdio). A request's
    // response is passed to `reply` exactly once, possibly from a worker thread; a
    // notification or response gets no reply. A cancelled request (notifications/
    // cancelled) gets no reply on stdio and an error reply on HTTP (`replyOnCancel`).
    void Handle(const Value& msg, const std::string& session, Reply reply, bool replyOnCancel);

    // Server-to-client notifications (notifications/message). stdio only.
    void SetNotifier(std::function<void(const Value&)> n) { notifier_ = std::move(n); }

    void WaitIdle();             // returns when no call is running

    const Options& options() const { return opt_; }

private:
    struct Running { std::shared_ptr<std::atomic<bool>> cancel; };
    void StartCall(const Value& id, const std::string& key, const std::string& method,
                   const Value& params, Reply reply, bool replyOnCancel);
    void Log(const std::string& level, const std::string& text);

    Options opt_;
    std::string version_ = "2025-06-18";
    std::string logLevel_ = "warning";
    std::function<void(const Value&)> notifier_;
    std::mutex mu_;
    std::map<std::string, Running> running_;   // session + id -> cancel flag
    int active_ = 0;                           // calls holding a job slot
    int inflight_ = 0;                         // calls started and not yet replied
    std::condition_variable cv_;
};

// A JSON-RPC error response (id may be null).
Value RpcError(const Value& id, int code, const std::string& msg);
extern const char* const kProtocolVersions[];   // supported, newest first, nullptr-terminated

int RunStdio(Server& s);
int RunHttp(Server& s);

} // namespace rmmcp
