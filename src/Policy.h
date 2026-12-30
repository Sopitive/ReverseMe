#pragma once
// Policy.h -- an administrator's machine-wide policy for features that send data off the computer.
//   /etc/reverseme/policy.json, %ProgramData%\ReverseMe\policy.json, or $REVERSEME_POLICY_FILE:
//   {"ai": false}   (the key left out, or the file missing, means allowed)
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include "rm_json.h"

namespace rmpolicy {
inline std::string PolicyPath() {
    if (const char* p = getenv("REVERSEME_POLICY_FILE"); p && *p) return p;
#ifdef _WIN32
    const char* pd = getenv("ProgramData"); return std::string(pd ? pd : "C:\\ProgramData") + "\\ReverseMe\\policy.json";
#else
    return "/etc/reverseme/policy.json";
#endif
}
// an administrator's policy: {"ai": false} turns AI off for everyone on this computer
inline bool PolicyAllows(const char* feature, std::string& why) {
    std::ifstream f(PolicyPath()); if (!f) return true;
    std::stringstream ss; ss << f.rdbuf(); rmjson::Value v; std::string e;
    if (!rmjson::Parse(ss.str(), v, e) || !v.isObj()) return true;
    if (v.has(feature) && v[feature].type == rmjson::Type::Bool && !v[feature].boolean()) { why = std::string("turned off by your administrator's policy (") + PolicyPath() + ")"; return false; }
    return true;
}
} // namespace rmpolicy
