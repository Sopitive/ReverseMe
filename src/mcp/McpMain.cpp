// McpMain.cpp -- `reverseme mcp [--http HOST:PORT] [--allow-live] [--allow-write] [--root DIR] ...`:
// options, environment, then the stdio or HTTP transport.
#include "mcp/Mcp.h"
#include "mcp/McpInternal.h"
#include "help/Help.h"
#include "rm_version.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#ifndef _WIN32
#include <csignal>
#endif

namespace rmmcp {

static int EnvInt(const char* name, int def, int lo, int hi) {
    const char* v = std::getenv(name);
    if (!v || !*v) return def;
    int n = std::atoi(v);
    return n < lo ? lo : n > hi ? hi : n;
}

int RunMcp(int argc, char** argv) {
    Options opt;
    opt.timeoutSec = EnvInt("REVERSEME_MCP_TIMEOUT", 300, 1, 86400);
    opt.jobs = EnvInt("REVERSEME_MCP_JOBS", 2, 1, 64);
    if (const char* t = std::getenv("REVERSEME_MCP_TOKEN"); t && *t) opt.token = t;
    if (const char* l = std::getenv("REVERSEME_MCP_LEAN"); l && *l && std::string(l) != "0") opt.lean = true;
    bool haveHttp = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto val = [&](std::string& out) {
            if (i + 1 >= argc) return false;
            out = argv[++i]; return true; };
        std::string v;
        if (a == "--allow-live") opt.allowLive = true;
        else if (a == "--allow-write") opt.allowWrite = true;
        else if (a == "--lean") opt.lean = true;
        else if (a == "--http" && val(opt.http)) haveHttp = true;
        else if (a == "--root" && val(opt.root)) {}
        else if (a == "--token" && val(opt.token)) {}
        else if (a == "--allow-origin" && val(v)) opt.allowOrigins.push_back(v);
        else if (a == "--timeout" && val(v)) opt.timeoutSec = std::max(1, std::atoi(v.c_str()));
        else if (a == "--jobs" && val(v)) opt.jobs = std::min(64, std::max(1, std::atoi(v.c_str())));
        else {
            std::fprintf(stderr, "reverseme mcp: unknown or incomplete option '%s'\n", a.c_str());
            return rmhelp::UsageError("mcp");
        }
    }
    if (!opt.root.empty()) {
        std::error_code ec;
        auto abs = std::filesystem::absolute(FsPath(opt.root), ec);
        if (ec || !std::filesystem::is_directory(abs, ec)) {
            std::fprintf(stderr, "reverseme mcp: --root %s is not a directory\n", opt.root.c_str());
            return 2;
        }
        auto u = abs.u8string();
        opt.root.assign(u.begin(), u.end());
        plat::SetEnv("REVERSEME_ROOT", opt.root);       // the store anchor of every child
        plat::ChangeDir(opt.root);                      // relative paths in arguments
    }
    if (!opt.token.empty() && !haveHttp)
        std::fprintf(stderr, "[mcp] note: a token only applies to --http; stdio has no authentication layer\n");
    opt.self = plat::SelfExe();
    if (opt.self.empty()) { std::fprintf(stderr, "reverseme mcp: cannot find this executable's path\n"); return 2; }
    std::string note;
    ConfineIfReadOnly(opt, note);
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);                      // a closed client must not kill the server
#endif
    Server s(opt);
    int n = 0;
    for (const auto& t : AllTools()) n += ToolVisible(t, opt) ? 1 : 0;
    std::fprintf(stderr, "[mcp] reverseme %s MCP server (%s): %d tools; write %s, live %s; timeout %d s, jobs %d%s%s\n",
                 RM_VERSION_STR, haveHttp ? "http" : "stdio", n, opt.allowWrite ? "ON" : "off",
                 opt.allowLive ? "ON" : "off", opt.timeoutSec, opt.jobs,
                 opt.root.empty() ? "" : "; root ", opt.root.c_str());
    if (!note.empty()) std::fprintf(stderr, "[mcp] %s\n", note.c_str());
    return haveHttp ? RunHttp(s) : RunStdio(s);
}

} // namespace rmmcp
