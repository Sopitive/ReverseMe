// `reverseme team-server`: the self-hosted collaboration server.
//
// A team shares one annotation store per binary through it: names, comments, number formats -- every per-binary
// file of the store (`<sha16>.jsonl` and `<sub>/<sha16>.jsonl`), which are all append-only JSONL where the last record
// for a key wins. The server keeps, per binary, one append-only log of those lines with a sequence number, the author
// and the time. Clients push the lines they wrote and pull everything after the last sequence number they have; each
// client rewrites its files in the server's order, so every member ends up with the same names (src/TeamVerb.h).
// The server never sees a binary, only the annotation lines; it runs on the customer's own network.
//
// Data directory:
//   users.json                          {"alice": {"role": "admin|editor|viewer", "token_sha256": "..."}}
//   projects/<sha16>/log.jsonl          {"seq","ts","author","file","line"} per record
//   projects/<sha16>/meta.json          {"module": "<name>"}
//   audit.csv                           ts,user,action,sha16,count
#include "../mcp/McpPlatform.h"
#include <cstring>
#include <algorithm>
#include "../rm_json.h"
#include "../sha256.h"
#include "../Paths.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <map>
#include <filesystem>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <sys/stat.h>
#ifdef _WIN32
#include <direct.h>
#endif

namespace rmteam {

static std::string ReadAll(const std::string& p) { std::ifstream f(p, std::ios::binary); std::stringstream ss; ss << f.rdbuf(); return ss.str(); }
static void Mkdir(const std::string& d) {
    std::string cur;
    for (size_t i = 0; i <= d.size(); ++i) {
        if (i == d.size() || d[i] == '/' || d[i] == '\\') {
            if (!cur.empty())
#ifdef _WIN32
                _mkdir(cur.c_str());
#else
                mkdir(cur.c_str(), 0700);
#endif
        }
        if (i < d.size()) cur.push_back(d[i]);
    }
}
static bool WriteAll(const std::string& p, const std::string& s) {
    std::string tmp = p + ".tmp";
    { std::ofstream f(tmp, std::ios::binary | std::ios::trunc); if (!f) return false; f << s; }
    std::remove(p.c_str());
    return std::rename(tmp.c_str(), p.c_str()) == 0;
}
static bool IsSha16(const std::string& s) {
    if (s.size() != 16) return false;
    for (char c : s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}
// a store file this server accepts: "<sha16>.jsonl" or "<sub>/<sha16>.jsonl" for the project's sha
static bool GoodFile(const std::string& f, const std::string& sha) {
    if (f == sha + ".jsonl") return true;
    size_t sl = f.find('/');
    if (sl == std::string::npos || f.find('/', sl + 1) != std::string::npos || f.substr(sl + 1) != sha + ".jsonl") return false;
    for (size_t i = 0; i < sl; ++i) { char c = f[i]; if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) return false; }
    return sl > 0;
}

struct Rec { long long seq, ts; std::string author, file, line; };
struct Project { std::string module; std::vector<Rec> log; bool loaded = false; std::map<std::string, long long> seen; };

struct Server {
    std::string dir;
    bool statusPage = false;   // GET / overview (module names, record counts, contributors): off unless --status-page
    std::mutex mu;
    rmjson::Value users;
    std::map<std::string, Project> projects;
    std::string P(const std::string& f) const { return dir + "/" + f; }
};

static void Audit(Server& s, const std::string& user, const char* action, const std::string& sha, long long n) {
    if (std::FILE* f = std::fopen(s.P("audit.csv").c_str(), "a")) { std::fprintf(f, "%lld,%s,%s,%s,%lld\n", (long long)time(nullptr), user.c_str(), action, sha.c_str(), n); std::fclose(f); }
}
static void LoadUsers(Server& s) { std::string e; if (!rmjson::Parse(ReadAll(s.P("users.json")), s.users, e) || !s.users.isObj()) s.users = rmjson::Value(rmjson::Object{}); }
static bool SaveUsers(Server& s) { return WriteAll(s.P("users.json"), rmjson::Dump(s.users) + "\n"); }

static Project& Proj(Server& s, const std::string& sha) {
    Project& p = s.projects[sha];
    if (p.loaded) return p;
    p.loaded = true;
    std::ifstream f(s.P("projects/" + sha + "/log.jsonl"));
    std::string l;
    while (std::getline(f, l)) {
        rmjson::Value v; std::string e;
        if (!rmjson::Parse(l, v, e)) continue;
        p.log.push_back(Rec{ (long long)v["seq"].num(), (long long)v["ts"].num(), v["author"].str(), v["file"].str(), v["line"].str() });
    }
    rmjson::Value m; std::string e;
    if (rmjson::Parse(ReadAll(s.P("projects/" + sha + "/meta.json")), m, e)) p.module = m["module"].str();
    return p;
}

// the user a bearer token belongs to ("" = none) and their role
static std::string Who(Server& s, const std::string& token, std::string& role) {
    if (token.empty()) return "";
    std::string h = rm_sha256_hex(token.data(), token.size());
    for (auto& [name, u] : s.users.o) if (u["token_sha256"].str() == h) { role = u["role"].str("editor"); return name; }
    return "";
}

static std::string Reply(int code, const std::string& body, const char* type = "application/json") {
    const char* w = code == 200 ? "OK" : code == 400 ? "Bad Request" : code == 401 ? "Unauthorized" : code == 403 ? "Forbidden" : code == 404 ? "Not Found" : "Error";
    return "HTTP/1.1 " + std::to_string(code) + " " + w + "\r\nContent-Type: " + type + "\r\nContent-Length: " + std::to_string(body.size()) +
           "\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n" + body;
}
static std::string Fail(int code, const std::string& err) { rmjson::Object o; o["ok"] = false; o["error"] = err; return Reply(code, rmjson::Dump(rmjson::Value(o))); }
static std::string Ok(rmjson::Object o) { o["ok"] = true; return Reply(200, rmjson::Dump(rmjson::Value(o))); }
static std::string Esc(const std::string& x) { std::string o; for (char c : x) { if (c == '<') o += "&lt;"; else if (c == '>') o += "&gt;"; else if (c == '&') o += "&amp;"; else o += c; } return o; }
static std::string Day(long long t) { char b[32]; time_t tt = (time_t)t; struct tm g;
#ifdef _WIN32
    gmtime_s(&g, &tt);
#else
    gmtime_r(&tt, &g);
#endif
    strftime(b, sizeof b, "%Y-%m-%d %H:%M", &g); return b; }

static std::string Handle(Server& s, const std::string& method, const std::string& path, const std::string& auth, const std::string& body) {
    std::lock_guard<std::mutex> lk(s.mu);
    long long now = (long long)time(nullptr);
    std::string role, user = Who(s, auth, role);
    if (method == "GET" && path == "/" && s.statusPage) {
        // overview page: needs no token, shows no annotation content (project names, counts, who)
        std::string rows;
        std::vector<std::string> shas;
        {   // every project on disk, loaded or not
            for (auto& [sha, p] : s.projects) shas.push_back(sha);
            std::ifstream idx(s.P("projects/index.txt")); std::string l;
            while (std::getline(idx, l)) if (IsSha16(l) && !s.projects.count(l)) shas.push_back(l);
        }
        for (auto& sha : shas) {
            Project& p = Proj(s, sha);
            std::map<std::string, int> by; for (auto& r : p.log) by[r.author]++;
            std::string who; for (auto& [a, n] : by) who += (who.empty() ? "" : ", ") + Esc(a) + " (" + std::to_string(n) + ")";
            rows += "<tr><td>" + Esc(p.module) + "</td><td><code>" + sha + "</code></td><td>" + std::to_string(p.log.size()) + "</td><td>" +
                    (p.log.empty() ? "-" : Day(p.log.back().ts)) + "</td><td>" + who + "</td></tr>";
        }
        return Reply(200, "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>Team</title>"
            "<style>body{font:15px system-ui,sans-serif;margin:32px;color:#1b1d22;background:#fff}td,th{padding:6px 12px;text-align:left;border-bottom:1px solid #ddd}"
            "@media(prefers-color-scheme:dark){body{background:#15171b;color:#e6e8ec}td,th{border-color:#333}}</style>"
            "<h2>ReverseMe team server</h2><p>" + std::to_string(s.users.size()) + " member(s)</p>"
            "<table><tr><th>Module</th><th>Build</th><th>Records</th><th>Last change (UTC)</th><th>Contributors</th></tr>" + rows + "</table>",
            "text/html; charset=utf-8");
    }
    if (method != "POST") return Fail(404, "not found");
    if (user.empty()) return Fail(401, "unknown or missing token (ask the team server's administrator for one)");
    rmjson::Value req; std::string perr;
    if (!rmjson::Parse(body, req, perr) || !req.isObj()) return Fail(400, "JSON body expected");
    if (path == "/me") { rmjson::Object o; o["user"] = user; o["role"] = role; return Ok(o); }
    if (path == "/projects") {
        rmjson::Array a;
        std::ifstream idx(s.P("projects/index.txt")); std::string l;
        while (std::getline(idx, l)) if (IsSha16(l)) {
            Project& p = Proj(s, l);
            rmjson::Object e; e["sha"] = l; e["module"] = p.module; e["records"] = (double)p.log.size(); e["last"] = (double)(p.log.empty() ? 0 : p.log.back().ts);
            a.push_back(e);
        }
        rmjson::Object o; o["projects"] = a; return Ok(o);
    }
    // the team's private name pool (`reverseme pool <m> push|pull --team`): pool files in <data>/pool/, never public
    if (path == "/pool/list" || path == "/pool/get" || path == "/pool/put") {
        auto goodPoolFile = [](const std::string& f) {
            if (f.size() < 8 || f.size() > 200 || f.compare(f.size() - 7, 7, ".rmpool") || f[0] == '.') return false;
            for (char c : f) if (!isalnum((unsigned char)c) && c != '.' && c != '-' && c != '_') return false;
            return true; };
        Mkdir(s.P("pool"));
        if (path == "/pool/list") {
            rmjson::Array a; std::error_code ec;
            for (auto& de : std::filesystem::directory_iterator(s.P("pool"), ec)) {
                std::string n = de.path().filename().string(); if (!goodPoolFile(n)) continue;
                rmjson::Object e; e["file"] = n; e["size"] = (double)de.file_size(ec); a.push_back(e);
            }
            rmjson::Object o; o["files"] = a; return Ok(o);
        }
        std::string file = req["file"].str();
        if (!goodPoolFile(file)) return Fail(400, "bad pool file name");
        if (path == "/pool/get") { rmjson::Object o; o["text"] = ReadAll(s.P("pool/" + file)); return Ok(o); }
        if (role == "viewer") return Fail(403, "viewers can pull the team's names but not add to them");
        std::string text = req["text"].str();
        if (text.compare(0, 10, "{\"rmpool\":") != 0) return Fail(400, "not a pool file");
        if (!WriteAll(s.P("pool/" + file), text)) return Fail(500, "cannot write the pool file");
        Audit(s, user, "pool-put", file, (long long)text.size());
        rmjson::Object o; o["file"] = file; return Ok(o);
    }
    std::string sha = req["sha"].str();
    if (!IsSha16(sha)) return Fail(400, "bad sha (the first 16 hex digits of the binary's SHA-256)");
    bool fresh = !s.projects.count(sha) && !std::ifstream(s.P("projects/" + sha + "/log.jsonl")).good();
    Project& p = Proj(s, sha);
    p.seen[user] = now;
    if (path == "/push") {
        if (role == "viewer") return Fail(403, "viewers can read the team's names but not change them");
        Mkdir(s.P("projects/" + sha));
        if (fresh) { if (std::FILE* f = std::fopen(s.P("projects/index.txt").c_str(), "a")) { std::fprintf(f, "%s\n", sha.c_str()); std::fclose(f); } }
        if (p.module.empty() && !req["module"].str().empty()) {
            p.module = req["module"].str();
            rmjson::Object m; m["module"] = p.module; WriteAll(s.P("projects/" + sha + "/meta.json"), rmjson::Dump(rmjson::Value(m)) + "\n");
        }
        std::ofstream f(s.P("projects/" + sha + "/log.jsonl"), std::ios::app | std::ios::binary);
        long long n = 0;
        for (size_t i = 0; i < req["records"].size(); ++i) {
            const auto& r = req["records"][i];
            std::string file = r["file"].str(), line = r["line"].str();
            if (!GoodFile(file, sha) || line.empty() || line.size() > 65536 || line.find('\n') != std::string::npos) continue;
            Rec rec{ (long long)p.log.size() + 1, now, user, file, line };
            rmjson::Object o; o["seq"] = (double)rec.seq; o["ts"] = (double)rec.ts; o["author"] = rec.author; o["file"] = rec.file; o["line"] = rec.line;
            f << rmjson::Dump(rmjson::Value(o)) << "\n";
            p.log.push_back(rec); ++n;
        }
        f.flush();
        Audit(s, user, "push", sha, n);
        rmjson::Object o; o["accepted"] = (double)n; o["last"] = (double)p.log.size(); return Ok(o);
    }
    if (path == "/pull") {
        long long since = (long long)req["since"].num();
        rmjson::Array a;
        for (size_t i = (size_t)std::max(0LL, since); i < p.log.size(); ++i) {
            const Rec& r = p.log[i];
            rmjson::Object e; e["seq"] = (double)r.seq; e["ts"] = (double)r.ts; e["author"] = r.author; e["file"] = r.file; e["line"] = r.line;
            a.push_back(e);
        }
        rmjson::Object o; o["records"] = a; o["last"] = (double)p.log.size(); o["module"] = p.module; return Ok(o);
    }
    if (path == "/who") {
        rmjson::Array a;
        for (auto& [u, t] : p.seen) if (now - t < 600) { rmjson::Object e; e["user"] = u; e["seen"] = (double)t; a.push_back(e); }
        rmjson::Object o; o["online"] = a; return Ok(o);
    }
    return Fail(404, "not found");
}

static int Users(Server& s, int argc, char** argv, int i) {
    LoadUsers(s);
    std::string cmd = argv[i];
    if (cmd == "add-user" && i + 1 < argc) {
        std::string name = argv[i + 1], role = "editor";
        for (int k = i + 2; k + 1 < argc; ++k) if (!std::strcmp(argv[k], "--role")) role = argv[k + 1];
        if (role != "admin" && role != "editor" && role != "viewer") { std::fprintf(stderr, "--role is admin, editor or viewer\n"); return 2; }
        std::string token = "rmt_" + rmmcp::plat::RandomHex(24);
        rmjson::Object u; u["role"] = role; u["token_sha256"] = rm_sha256_hex(token.data(), token.size()); u["added"] = (double)time(nullptr);
        s.users.o[name] = rmjson::Value(u);
        if (!SaveUsers(s)) { std::fprintf(stderr, "cannot write %s\n", s.P("users.json").c_str()); return 1; }
        std::printf("%s (%s) token: %s\n  give it to them once; they run: reverseme team connect --server http://<this host>:<port> --user %s --token %s\n",
                    name.c_str(), role.c_str(), token.c_str(), name.c_str(), token.c_str());
        return 0;
    }
    if (cmd == "remove-user" && i + 1 < argc) { s.users.o.erase(argv[i + 1]); SaveUsers(s); std::printf("removed %s\n", argv[i + 1]); return 0; }
    if (cmd == "list-users") { for (auto& [n, u] : s.users.o) std::printf("%-20s %s\n", n.c_str(), u["role"].str().c_str()); return 0; }
    std::fprintf(stderr, "usage: reverseme team-server [--data DIR] add-user NAME [--role admin|editor|viewer] | remove-user NAME | list-users\n");
    return 2;
}

int ServerMain(int argc, char** argv) {
    Server s;
    s.dir = rmpaths::ConfigDir() + "/team-server";
    std::string listen = "0.0.0.0:7778";
    int i = 2;
    for (; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--data" && i + 1 < argc) s.dir = argv[++i];
        else if (a == "--listen" && i + 1 < argc) listen = argv[++i];
        else if (a == "--status-page") s.statusPage = true;
        else break;
    }
    Mkdir(s.dir); Mkdir(s.P("projects"));
    if (i < argc) return Users(s, argc, argv, i);
    LoadUsers(s);
    if (s.users.size() == 0) std::fprintf(stderr, "[ReverseMe] no members yet: reverseme team-server --data %s add-user <name> [--role admin|editor|viewer]\n", s.dir.c_str());
    size_t c = listen.rfind(':');
    std::string host = c == std::string::npos ? "0.0.0.0" : listen.substr(0, c);
    int port = atoi(c == std::string::npos ? listen.c_str() : listen.c_str() + c + 1), bound = 0;
    std::string err;
    rmmcp::plat::Sock L = rmmcp::plat::Listen(host, port, &bound, err);
    if (L == rmmcp::plat::kBadSock) { std::fprintf(stderr, "[ReverseMe] team-server: cannot listen on %s: %s\n", listen.c_str(), err.c_str()); return 1; }
    std::fprintf(stderr, "[ReverseMe] team server: %zu member(s), data in %s\n[ReverseMe] listening on http://%s:%d  (members: reverseme team connect --server http://<this host>:%d ...)\n"
                         "[ReverseMe] put it behind a TLS reverse proxy to use it outside a trusted network\n",
                 s.users.size(), s.dir.c_str(), host.c_str(), bound, bound);
    for (;;) {
        rmmcp::plat::Sock cs = rmmcp::plat::Accept(L);
        if (cs == rmmcp::plat::kBadSock) continue;
        std::thread([&s, cs] {
            rmmcp::plat::SetRecvTimeout(cs, 15000);
            std::string req; char buf[16384]; size_t hdr = std::string::npos, need = 0;
            while (req.size() < (64u << 20)) {
                long n = rmmcp::plat::Recv(cs, buf, sizeof buf);
                if (n <= 0) break;
                req.append(buf, (size_t)n);
                if (hdr == std::string::npos && (hdr = req.find("\r\n\r\n")) != std::string::npos) {
                    std::string h = req.substr(0, hdr); for (auto& ch : h) ch = (char)tolower((unsigned char)ch);
                    size_t cl = h.find("content-length:"); need = cl == std::string::npos ? 0 : (size_t)atol(h.c_str() + cl + 15);
                }
                if (hdr != std::string::npos && req.size() >= hdr + 4 + need) break;
            }
            std::string out;
            if (hdr == std::string::npos) out = Fail(400, "bad request");
            else {
                size_t sp1 = req.find(' '), sp2 = req.find(' ', sp1 + 1);
                std::string method = req.substr(0, sp1), path = req.substr(sp1 + 1, sp2 - sp1 - 1), auth;
                std::string head = req.substr(0, hdr), lower = head; for (auto& ch : lower) ch = (char)tolower((unsigned char)ch);
                size_t a = lower.find("\r\nauthorization: bearer ");
                if (a != std::string::npos) { size_t e = head.find("\r\n", a + 2); auth = head.substr(a + 24, e - a - 24); while (!auth.empty() && auth.back() == ' ') auth.pop_back(); }
                out = Handle(s, method, path, auth, req.substr(hdr + 4, need));
            }
            rmmcp::plat::SendAll(cs, out);
            rmmcp::plat::CloseSock(cs);
        }).detach();
    }
}

}  // namespace rmteam
