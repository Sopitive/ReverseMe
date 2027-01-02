#pragma once
// `reverseme team`: share a binary's annotation store with a team through the self-hosted `team-server`
// (src/team/TeamServer.cpp).
//
// Included INTO Cli.cpp after CommentsVerb.h (uses cmtverb::Resolve for <module> -> sha).
//
// SYNC. Every per-binary store file (`<sha16>.jsonl`, `<sub>/<sha16>.jsonl`: names, comments, number formats, ...) is
// append-only JSONL where the last record for a key wins. The server keeps one log per binary in arrival order. A
// sync pushes the lines this computer added since the last sync, then pulls every record after the last one it has
// and REWRITES each file as: the part that matched the server at the last sync + the new server records in order.
// So every member's files hold the same lines in the same order and the same name wins everywhere. State per binary
// in <annotations>/.team/<sha16>.json: {"last": <server seq>, "files": {"<rel path>": <synced line count>}}.
#include "Paths.h"
#include "rm_json.h"
#include "JevClient.h"
#include "SafePath.h"
#include <filesystem>
#include <set>
#include <map>

namespace teamverb {

struct Conn { std::string server, user, token; };

inline std::string ConfPath() { return rmpaths::ConfigDir() + "/team.json"; }
inline std::string Slurp(const std::string& p) { std::ifstream f(p, std::ios::binary); std::stringstream ss; ss << f.rdbuf(); return ss.str(); }
inline bool Spit(const std::string& p, const std::string& s, bool secret = false) {
    std::error_code ec; std::filesystem::create_directories(std::filesystem::path(p).parent_path(), ec);
    std::string tmp = p + ".team-tmp";
    std::filesystem::remove(tmp, ec);
    { std::ofstream f(tmp, std::ios::binary | std::ios::trunc); if (!f) return false;
      if (secret) std::filesystem::permissions(tmp, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, ec);   // before the token is in it
      f << s; }
    (std::filesystem::rename)(tmp, p, ec);   // parenthesised: compat/win defines a rename() macro
    return !ec;
}
inline bool LoadConn(Conn& c) {
    rmjson::Value v; std::string e;
    if (!rmjson::Parse(Slurp(ConfPath()), v, e)) return false;
    c.server = v["server"].str(); c.user = v["user"].str(); c.token = v["token"].str();
    return !c.server.empty() && !c.token.empty();
}

// POST to the team server: the reply, or false + why
inline bool Post(const Conn& c, const std::string& path, const rmjson::Object& body, rmjson::Value& rep, std::string& why) {
    std::string url = c.server, host, prefix; int port; bool tls = true;
    size_t sch = url.find("://");
    if (sch != std::string::npos) { tls = url.compare(0, sch, "http") != 0; url = url.substr(sch + 3); }
    size_t sl = url.find('/'); if (sl != std::string::npos) { prefix = url.substr(sl); url = url.substr(0, sl); }
    while (!prefix.empty() && prefix.back() == '/') prefix.pop_back();
    size_t co = url.find(':'); host = url;
    if (co != std::string::npos) { host = url.substr(0, co); port = atoi(url.c_str() + co + 1); } else port = tls ? 443 : 80;
    jev::Result r = jev::DoPost(host, port, prefix + path, c.token, rmjson::Dump(rmjson::Value(body)), false, tls);
    if (!r.err.empty()) { why = "cannot reach the team server " + c.server + " (" + r.err + ")"; return false; }
    std::string e;
    if (!rmjson::Parse(r.body, rep, e) || !rep.isObj()) { why = "unexpected reply from the team server (HTTP " + std::to_string(r.status) + ")"; return false; }
    if (!rep["ok"].boolean()) { why = rep["error"].str("the team server refused (HTTP " + std::to_string(r.status) + ")"); return false; }
    return true;
}

inline std::vector<std::string> Lines(const std::string& text) {
    std::vector<std::string> v; std::string cur;
    for (char ch : text) { if (ch == '\n') { while (!cur.empty() && cur.back() == '\r') cur.pop_back(); if (!cur.empty()) v.push_back(cur); cur.clear(); } else cur.push_back(ch); }
    if (!cur.empty()) v.push_back(cur);
    return v;
}

// every per-binary store file of sha16, as paths relative to the store root ("<sha16>.jsonl", "comments/<sha16>.jsonl")
inline std::vector<std::string> StoreFiles(const std::string& root, const std::string& sha16) {
    std::vector<std::string> out;
    std::error_code ec;
    if (std::filesystem::exists(root + "/" + sha16 + ".jsonl")) out.push_back(sha16 + ".jsonl");
    for (auto& d : std::filesystem::directory_iterator(root, ec)) {
        if (!d.is_directory() || d.path().filename().string()[0] == '.') continue;
        std::string sub = d.path().filename().string();
        if (std::filesystem::exists(d.path() / (sha16 + ".jsonl"))) out.push_back(sub + "/" + sha16 + ".jsonl");
    }
    return out;
}

struct SyncResult { long long pushed = 0, pulled = 0, files = 0, last = 0; std::map<std::string, int> fromOthers; bool viewer = false; };

inline bool Sync(const Conn& c, const std::string& module, const std::string& sha16, SyncResult& res, std::string& why) {
    const std::string root = annot::StoreRoot(), statePath = root + "/.team/" + sha16 + ".json";
    rmjson::Value st; std::string e;
    if (!rmjson::Parse(Slurp(statePath), st, e) || !st.isObj()) st = rmjson::Value(rmjson::Object{});
    long long last = (long long)st["last"].num();
    std::map<std::string, std::vector<std::string>> cur;      // file -> its lines now
    std::map<std::string, size_t> synced;                     // file -> lines that matched the server at the last sync
    rmjson::Array push;
    for (auto& f : StoreFiles(root, sha16)) {
        cur[f] = Lines(Slurp(root + "/" + f));
        size_t n = (size_t)st["files"][f].num();
        if (n > cur[f].size()) n = 0;                          // rewritten by hand since: send it all again
        synced[f] = n;
        for (size_t i = n; i < cur[f].size(); ++i) { rmjson::Object r; r["file"] = f; r["line"] = cur[f][i]; push.push_back(r); }
    }
    rmjson::Value rep;
    if (!push.empty()) {
        rmjson::Object b; b["sha"] = sha16; b["module"] = module; b["records"] = push;
        if (!Post(c, "/push", b, rep, why)) {
            if (why.find("viewers") == std::string::npos) return false;
            res.viewer = true; why.clear();                   // read-only member: keep local lines local, still pull
        } else res.pushed = (long long)rep["accepted"].num();
    }
    rmjson::Object b; b["sha"] = sha16; b["since"] = (double)last;
    if (!Post(c, "/pull", b, rep, why)) return false;
    std::map<std::string, std::vector<std::string>> add;
    for (size_t i = 0; i < rep["records"].size(); ++i) {
        const auto& r = rep["records"][i];
        std::string f = r["file"].str();
        if (!safepath::IsStoreFile(f, sha16) || r["line"].str().find('\n') != std::string::npos) continue;               // the server names the file: only this build's store files
        add[f].push_back(r["line"].str());
        if (r["author"].str() != c.user) { res.fromOthers[r["author"].str()]++; ++res.pulled; }
    }
    rmjson::Object files = st["files"].isObj() ? st["files"].o : rmjson::Object{};
    std::set<std::string> touched;
    for (auto& [f, l] : add) touched.insert(f);
    for (auto& [f, l] : cur) if (synced[f] < l.size()) touched.insert(f);
    for (auto& f : touched) {
        std::vector<std::string> out(cur[f].begin(), cur[f].begin() + (long)std::min(synced[f], cur[f].size()));
        for (auto& l : add[f]) out.push_back(l);
        size_t serverPart = out.size();
        if (res.viewer) for (size_t i = synced[f]; i < cur[f].size(); ++i) out.push_back(cur[f][i]);
        std::string text; for (auto& l : out) { text += l; text += '\n'; }
        if (!Spit(root + "/" + f, text)) { why = "cannot write " + root + "/" + f; return false; }
        files[f] = (double)serverPart; ++res.files;
    }
    res.last = (long long)rep["last"].num();
    rmjson::Object ns; ns["last"] = (double)res.last; ns["files"] = files; ns["server"] = c.server;
    Spit(statePath, rmjson::Dump(rmjson::Value(ns)) + "\n");
    return true;
}

inline int Run(int argc, char** argv) {
    std::vector<std::string> pos; std::string dll, server, user, token, rvaArg; bool json = false; int limit = 30;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--json") json = true;
        else if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--server" && i + 1 < argc) server = argv[++i];
        else if (a == "--user" && i + 1 < argc) user = argv[++i];
        else if (a == "--token" && i + 1 < argc) token = argv[++i];
        else if (a == "--rva" && i + 1 < argc) rvaArg = argv[++i];
        else if (a == "--limit" && i + 1 < argc) limit = atoi(argv[++i]);
        else pos.push_back(a);
    }
    if (pos.empty()) { std::fprintf(stderr, "usage: reverseme team connect --server URL --user NAME --token T | team status | team <module> sync|who|log\n"); return 2; }
    if (pos[0] == "connect") {
        if (server.empty() || token.empty()) { std::fprintf(stderr, "usage: reverseme team connect --server http://HOST:PORT --user NAME --token rmt_...\n"); return 2; }
        if (server.find("://") == std::string::npos) server = "http://" + server;
        Conn c{ server, user, token }; rmjson::Value rep; std::string why;
        if (!Post(c, "/me", {}, rep, why)) { std::fprintf(stderr, "[ReverseMe] team: %s\n", why.c_str()); return 1; }
        c.user = rep["user"].str();
        rmjson::Object o; o["server"] = c.server; o["user"] = c.user; o["token"] = c.token;
        Spit(ConfPath(), rmjson::Dump(rmjson::Value(o)) + "\n", true);
        std::printf("Connected to %s as %s (%s).\n", c.server.c_str(), c.user.c_str(), rep["role"].str().c_str());
        return 0;
    }
    Conn c;
    if (!LoadConn(c)) { std::fprintf(stderr, "[ReverseMe] team: not connected (reverseme team connect --server URL --user NAME --token T)\n"); return 2; }
    if (pos[0] == "status") {
        rmjson::Value rep; std::string why; bool ok = Post(c, "/me", {}, rep, why);
        if (json) { rmjson::Object o; o["server"] = c.server; o["user"] = c.user; o["reachable"] = ok; o["role"] = ok ? rep["role"].str() : ""; o["error"] = why; std::printf("%s\n", rmjson::Dump(rmjson::Value(o)).c_str()); return ok ? 0 : 1; }
        if (ok) std::printf("%s as %s (%s): reachable\n", c.server.c_str(), c.user.c_str(), rep["role"].str().c_str());
        else std::printf("%s as %s: %s\n", c.server.c_str(), c.user.c_str(), why.c_str());
        return ok ? 0 : 1;
    }
    if (pos.size() < 2) { std::fprintf(stderr, "usage: reverseme team <module> sync|who|log\n"); return 2; }
    std::string modName, path, sha; uint64_t base = 0;
    if (!cmtverb::Resolve(pos[0], dll, modName, path, base, sha)) return 2;
    std::string sha16 = sha.substr(0, 16), sub = pos[1];
    if (sub == "sync") {
        SyncResult r; std::string why;
        if (!Sync(c, modName, sha16, r, why)) { std::fprintf(stderr, "[ReverseMe] team sync: %s\n", why.c_str()); return 1; }
        if (json) {
            rmjson::Object o; o["module"] = modName; o["sha16"] = sha16; o["pushed"] = (double)r.pushed; o["pulled"] = (double)r.pulled;
            o["files"] = (double)r.files; o["last"] = (double)r.last; o["viewer"] = r.viewer;
            rmjson::Object from; for (auto& [a, n] : r.fromOthers) from[a] = n; o["from"] = from;
            std::printf("%s\n", rmjson::Dump(rmjson::Value(o)).c_str());
        } else {
            std::string from; for (auto& [a, n] : r.fromOthers) from += (from.empty() ? "" : ", ") + a + " " + std::to_string(n);
            std::printf("// team sync %s: sent %lld, received %lld%s%s%s; %lld store file(s) updated\n", modName.c_str(), r.pushed, r.pulled,
                        from.empty() ? "" : " (", from.c_str(), from.empty() ? "" : ")", r.files);
            if (r.viewer) std::printf("// you are a viewer here: your own changes stay on this computer\n");
        }
        return 0;
    }
    if (sub == "who") {
        rmjson::Object b; b["sha"] = sha16; rmjson::Value rep; std::string why;
        if (!Post(c, "/who", b, rep, why)) { std::fprintf(stderr, "[ReverseMe] team: %s\n", why.c_str()); return 1; }
        if (json) { std::printf("%s\n", rmjson::Dump(rep).c_str()); return 0; }
        for (size_t i = 0; i < rep["online"].size(); ++i) std::printf("  %s\n", rep["online"][i]["user"].str().c_str());
        std::printf("// %zu member(s) active on %s in the last 10 minutes\n", rep["online"].size(), modName.c_str());
        return 0;
    }
    if (sub == "log") {
        rmjson::Object b; b["sha"] = sha16; b["since"] = 0.0; rmjson::Value rep; std::string why;
        if (!Post(c, "/pull", b, rep, why)) { std::fprintf(stderr, "[ReverseMe] team: %s\n", why.c_str()); return 1; }
        long long want = -1;
        if (!rvaArg.empty()) want = (long long)strtoull(rvaArg.c_str(), nullptr, 0);
        std::vector<const rmjson::Value*> hits;
        for (size_t i = 0; i < rep["records"].size(); ++i) {
            const auto& r = rep["records"][i];
            if (want >= 0) {
                rmjson::Value l; std::string e;
                if (!rmjson::Parse(r["line"].str(), l, e)) continue;
                long long rv = l["rva"].isStr() ? (long long)strtoull(l["rva"].str().c_str(), nullptr, 0) : (long long)l["rva"].num();
                if (rv != want) continue;
            }
            hits.push_back(&r);
        }
        size_t from = hits.size() > (size_t)limit ? hits.size() - (size_t)limit : 0;
        if (json) { rmjson::Array a; for (size_t i = from; i < hits.size(); ++i) a.push_back(*hits[i]); std::printf("%s\n", rmjson::Dump(rmjson::Value(a)).c_str()); return 0; }
        for (size_t i = from; i < hits.size(); ++i) {
            const auto& r = *hits[i]; time_t t = (time_t)r["ts"].num(); char d[32]; struct tm g;
#ifdef _WIN32
            gmtime_s(&g, &t);
#else
            gmtime_r(&t, &g);
#endif
            strftime(d, sizeof d, "%Y-%m-%d %H:%M", &g);
            std::printf("#%-6lld %s  %-12s %-28s %s\n", (long long)r["seq"].num(), d, r["author"].str().c_str(), r["file"].str().c_str(), r["line"].str().substr(0, 140).c_str());
        }
        std::printf("// %zu change(s)%s\n", hits.size() - from, want >= 0 ? " to that address" : "");
        return 0;
    }
    std::fprintf(stderr, "usage: reverseme team <module> sync|who|log [--rva ADDR] [--limit N] [--json]\n");
    return 2;
}

}  // namespace teamverb
