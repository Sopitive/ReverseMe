#pragma once
// Paths.h -- the per-user configuration directory: $XDG_CONFIG_HOME/reverseme or ~/.config/reverseme, and
// %APPDATA%\ReverseMe on Windows. Settings only (ai.json, classifier.json, team.json); analysis data lives in the store.
#include <cstdlib>
#include <string>

namespace rmpaths {
inline std::string ConfigDir() {
#ifdef _WIN32
    const char* a = std::getenv("APPDATA");
    return std::string(a && *a ? a : ".") + "\\ReverseMe";
#else
    const char* x = std::getenv("XDG_CONFIG_HOME");
    if (x && *x) return std::string(x) + "/reverseme";
    const char* h = std::getenv("HOME");
    return std::string(h && *h ? h : ".") + "/.config/reverseme";
#endif
}
} // namespace rmpaths
