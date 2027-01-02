// types/UserFlow.cpp — the derived argument types of `func --propagate-types`, on disk beside the user types.
#include <unistd.h>   // getpid: two processes may write at once
#include "types/User.h"
#include <cstring>   // rm_json.h uses strlen
#include "rm_json.h"
#include <cstdio>
#include <fstream>
#include <sstream>
#include <filesystem>

namespace types {

using rmjson::Value; using rmjson::Object; using rmjson::Array;

static bool Slurp(const std::string& p, std::string& out) {
    std::ifstream f(p, std::ios::binary); if (!f) return false;
    std::ostringstream ss; ss << f.rdbuf(); out = ss.str(); return true;
}

std::string UserFlowStamp(const std::string& dir, const std::string& sha) {
    uint64_t h = 1469598103934665603ull;   // FNV-1a over both files
    for (const char* ext : { ".types.json", ".applied.json" }) {
        std::string t; Slurp(dir + "/" + sha.substr(0, 16) + ext, t);
        for (unsigned char c : t) { h ^= c; h *= 1099511628211ull; }
        h ^= 0xFF; h *= 1099511628211ull;
    }
    char b[24]; snprintf(b, sizeof b, "%016llx", (unsigned long long)h); return b;
}

bool LoadUserFlow(const std::string& dir, const std::string& sha, FlowTable& out) {
    std::string t, err; Value r;
    if (!Slurp(dir + "/" + sha.substr(0, 16) + ".flow.json", t) || !rmjson::Parse(t, r, err)) return false;
    if (r["sha256"].str() != sha || r["stamp"].str() != UserFlowStamp(dir, sha)) return false;
    out.clear();
    for (auto& o : r["args"].a) {
        uint32_t fn = o["fn"].isNum() ? (uint32_t)o["fn"].num() : (uint32_t)strtoul(o["fn"].str().c_str(), nullptr, 16);
        out[{ fn, (int)o["arg"].num() - 1 }] = o["type"].str();
    }
    return true;
}

bool SaveUserFlow(const std::string& dir, const std::string& sha, const FlowTable& t, const std::string& note, std::string& err) {
    Object r; r["format"] = "reverseme-userflow-1"; r["sha256"] = sha; r["stamp"] = UserFlowStamp(dir, sha); r["note"] = note;
    Array a;
    for (auto& [k, ty] : t) { Object o; char b[16]; snprintf(b, sizeof b, "0x%X", k.first); o["fn"] = std::string(b); o["arg"] = k.second + 1; o["type"] = ty; a.push_back(o); }
    r["args"] = a;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    std::string p = dir + "/" + sha.substr(0, 16) + ".flow.json", tmp = p + "." + std::to_string((long)::getpid()) + ".tmp";
    { std::ofstream f(tmp, std::ios::binary); f << rmjson::Dump(Value(r)) << "\n"; if (!f) { err = "can't write " + tmp; return false; } }
    (std::filesystem::rename)(tmp, p, ec);   // parenthesised: the Windows build #defines rename(a, b)
    if (ec) { err = "can't replace " + p + ": " + ec.message(); return false; }
    return true;
}

} // namespace types
