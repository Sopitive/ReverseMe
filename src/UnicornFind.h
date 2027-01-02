#pragma once
// UnicornFind.h -- where libunicorn may be loaded from: REVERSEME_UNICORN, the system's library, or a place found from this
// program's own path. Never the current folder and never REVERSEME_ROOT (the desktop app and the MCP server set that to the
// folder the user opened): either one would let a folder somebody sent supply the code.
#include <cstdlib>
#include <string>
#include <vector>
#ifdef _WIN32
#include "compat/win/rm_win_extra.h"   // rmwin::ExePath
#else
#include <glob.h>
#include <unistd.h>
#endif

namespace rmunicorn {
inline std::vector<std::string> Candidates() {
    std::vector<std::string> v;
    if (const char* e = std::getenv("REVERSEME_UNICORN"); e && *e) v.push_back(e);
    auto up = [](const std::string& p) { size_t s = p.find_last_of("\\/"); return s == std::string::npos ? std::string() : p.substr(0, s); };
#ifdef _WIN32
    v.push_back("unicorn.dll");        // a bare name: beside the program, the system folder, PATH (rmwin_dlopen)
    const std::string top = up(up(rmwin::ExePath()));
    if (!top.empty()) v.push_back(top + "/tools/.uvenv/Lib/site-packages/unicorn/lib/unicorn.dll");
#else
    v.push_back("libunicorn.so.2"); v.push_back("libunicorn.so");
    char b[4096]; const ssize_t n = readlink("/proc/self/exe", b, sizeof b - 1);
    const std::string dir = n > 0 ? up(std::string(b, (size_t)n)) : std::string();
    if (dir.empty()) return v;
    v.push_back(dir + "/libunicorn.so.2"); v.push_back(dir + "/lib/libunicorn.so.2");
    // the repo root is any ancestor of the program (build/reverseme, a snapshot in build/snapN/, a packaged tree's bin/)
    int left = 6;
    for (std::string d = dir; !d.empty() && left--; d = up(d)) {
        glob_t g; const std::string pat = d + "/tools/.uvenv/lib/python3*/site-packages/unicorn/lib/libunicorn.so.2";
        if (glob(pat.c_str(), 0, nullptr, &g) == 0) for (size_t i = 0; i < g.gl_pathc; ++i) v.push_back(g.gl_pathv[i]);
        globfree(&g);
    }
#endif
    return v;
}
} // namespace rmunicorn
