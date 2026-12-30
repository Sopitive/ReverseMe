// McpStdio.cpp -- the stdio transport: newline-delimited JSON-RPC on stdin/stdout.
// stdout carries protocol messages ONLY (one JSON object per line, written whole
// under a lock, since replies come from worker threads); every log line goes to
// stderr. Tool calls run as child processes whose stdout is a pipe, so nothing a
// verb prints can reach this stream.
#include "mcp/McpInternal.h"

#include <cstdio>
#include <iostream>

namespace rmmcp {

int RunStdio(Server& s) {
    std::mutex outMu;
    auto write = [&outMu](const Value& v) {
        std::string line = rmjson::Dump(v);
        line += '\n';
        std::lock_guard<std::mutex> lk(outMu);
        plat::WriteStdout(line);
    };
    s.SetNotifier(write);
    std::string line;
    while (std::getline(std::cin, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
        if (line.empty()) continue;
        Value msg; std::string err;
        if (!rmjson::Parse(line, msg, err)) { write(RpcError(Value(), -32700, "Parse error: " + err)); continue; }
        if (msg.isArr()) { write(RpcError(Value(), -32600, "JSON-RPC batches are not supported (protocol 2025-06-18)")); continue; }
        s.Handle(msg, std::string(), write, /*replyOnCancel*/false);
    }
    // stdin closed. Calls already running still answer (a client that pipes a fixed script
    // in and closes stdin gets every reply); a client that wants out sooner sends SIGTERM,
    // as the spec's stdio shutdown describes, and the children die with the server
    // (PR_SET_PDEATHSIG on Linux, a kill-on-close job object on Windows).
    std::fprintf(stderr, "[mcp] stdin closed; finishing running calls\n");
    s.WaitIdle();
    return 0;
}

} // namespace rmmcp
