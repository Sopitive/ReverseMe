// McpHttp.cpp -- the Streamable HTTP transport (MCP 2025-06-18 / 2025-03-26).
//
// One endpoint (/mcp; / is accepted too). POST carries one JSON-RPC message: a
// request is answered with a single application/json response (the spec lets a
// server choose JSON over an SSE stream), a notification or response with 202.
// GET (a server-to-client SSE stream) is not offered: 405, as the spec allows.
// DELETE ends a session.
//
// Security, in order: the Host header must be a loopback name when the listener
// is on loopback (DNS rebinding), an Origin header must be a loopback origin or
// one given with --allow-origin, and with a token every request needs
// `Authorization: Bearer <token>`. A non-loopback bind without a token is refused
// at startup.
#include "mcp/McpInternal.h"

#include <cctype>
#include <cstdio>
#include <future>
#include <set>
#include <sstream>
#include <thread>

namespace rmmcp {

namespace {

struct Request {
    std::string method, path;
    std::map<std::string, std::string> headers;   // lower-cased names
    std::string body;
};

std::string Lower(std::string s) { for (auto& c : s) c = (char)std::tolower((unsigned char)c); return s; }
std::string Trim(const std::string& s) {
    size_t b = s.find_first_not_of(" \t"), e = s.find_last_not_of(" \t\r");
    return b == std::string::npos ? std::string() : s.substr(b, e - b + 1);
}

// 0 = ok; otherwise the HTTP status to answer with.
int ReadRequest(plat::Sock c, Request& rq) {
    std::string buf;
    char tmp[16384];
    size_t hdrEnd;
    while ((hdrEnd = buf.find("\r\n\r\n")) == std::string::npos) {
        if (buf.size() > 65536) return 431;
        long n = plat::Recv(c, tmp, sizeof tmp);
        if (n <= 0) return -1;                       // closed / timed out: no answer
        buf.append(tmp, (size_t)n);
    }
    std::istringstream hs(buf.substr(0, hdrEnd));
    std::string line;
    if (!std::getline(hs, line)) return 400;
    std::istringstream rl(Trim(line));
    std::string ver;
    if (!(rl >> rq.method >> rq.path >> ver) || ver.rfind("HTTP/1.", 0) != 0) return 400;
    while (std::getline(hs, line)) {
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        rq.headers[Lower(Trim(line.substr(0, colon)))] = Trim(line.substr(colon + 1));
    }
    if (rq.headers.count("transfer-encoding")) return 501;     // chunked request bodies: not supported
    size_t len = 0;
    if (rq.headers.count("content-length")) {
        const std::string& v = rq.headers["content-length"];
        if (v.empty() || v.find_first_not_of("0123456789") != std::string::npos || v.size() > 9) return 400;
        len = (size_t)std::stoul(v);
    }
    if (len > (8u << 20)) return 413;
    rq.body = buf.substr(hdrEnd + 4);
    while (rq.body.size() < len) {
        long n = plat::Recv(c, tmp, sizeof tmp);
        if (n <= 0) return -1;
        rq.body.append(tmp, (size_t)n);
    }
    rq.body.resize(len);
    size_t q = rq.path.find('?');
    if (q != std::string::npos) rq.path.resize(q);
    return 0;
}

const char* Reason(int code) {
    switch (code) {
        case 200: return "OK"; case 202: return "Accepted"; case 400: return "Bad Request";
        case 401: return "Unauthorized"; case 403: return "Forbidden"; case 404: return "Not Found";
        case 405: return "Method Not Allowed"; case 413: return "Payload Too Large";
        case 431: return "Request Header Fields Too Large"; case 501: return "Not Implemented";
        case 503: return "Service Unavailable"; default: return "Error";
    }
}

void Send(plat::Sock c, int code, const std::string& body, const std::string& ctype,
          const std::vector<std::string>& extra = {}) {
    std::string r = "HTTP/1.1 " + std::to_string(code) + " " + Reason(code) + "\r\n";
    if (!body.empty()) r += "Content-Type: " + ctype + "\r\n";
    r += "Content-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\nCache-Control: no-store\r\n";
    for (auto& h : extra) r += h + "\r\n";
    r += "\r\n" + body;
    plat::SendAll(c, r);
}
void SendText(plat::Sock c, int code, const std::string& msg, const std::vector<std::string>& extra = {}) {
    Send(c, code, msg + "\n", "text/plain; charset=utf-8", extra);
}
void SendRpcError(plat::Sock c, int http, int code, const std::string& msg) {
    Send(c, http, rmjson::Dump(RpcError(Value(), code, msg)), "application/json");
}

// The host part of "host:port", "[v6]:port" or a bare host.
std::string HostOnly(const std::string& hp) {
    if (!hp.empty() && hp[0] == '[') { size_t e = hp.find(']'); return hp.substr(0, e == std::string::npos ? hp.size() : e + 1); }
    size_t c = hp.rfind(':');
    return Lower(c == std::string::npos ? hp : hp.substr(0, c));
}

// An Origin header is allowed when it is a loopback origin or listed with --allow-origin.
bool OriginAllowed(const std::string& origin, const Options& opt) {
    for (auto& o : opt.allowOrigins) if (o == origin || o == "*") return true;
    std::string o = Lower(origin);
    size_t p = o.find("://");
    if (p == std::string::npos) return false;
    std::string scheme = o.substr(0, p), rest = o.substr(p + 3);
    if (scheme != "http" && scheme != "https") return false;
    size_t slash = rest.find('/');
    if (slash != std::string::npos) rest.resize(slash);
    return plat::IsLoopbackHost(HostOnly(rest));
}

// Constant-time comparison (the token check must not leak a prefix match through timing).
bool SameSecret(const std::string& a, const std::string& b) {
    unsigned char d = (unsigned char)(a.size() != b.size());
    for (size_t i = 0; i < a.size(); ++i) d |= (unsigned char)(a[i] ^ b[i % (b.empty() ? 1 : b.size())]);
    return d == 0 && !b.empty();
}

std::mutex g_sessMu;
std::set<std::string> g_sessions;
std::atomic<int> g_conns{ 0 };

void HandleConn(Server& s, plat::Sock c, bool loopbackBind) {
    const Options& opt = s.options();
    plat::SetRecvTimeout(c, 30000);
    Request rq;
    int st = ReadRequest(c, rq);
    if (st < 0) return;
    if (st) { SendText(c, st, Reason(st)); return; }
    if (rq.path != "/mcp" && rq.path != "/mcp/" && rq.path != "/") { SendText(c, 404, "not found: the MCP endpoint is /mcp"); return; }
    if (loopbackBind && !plat::IsLoopbackHost(HostOnly(rq.headers["host"]))) {
        SendText(c, 403, "forbidden: Host must be a loopback name (127.0.0.1, localhost, [::1])"); return; }
    if (rq.headers.count("origin") && !OriginAllowed(rq.headers["origin"], opt)) {
        SendText(c, 403, "forbidden: Origin " + rq.headers["origin"] + " is not allowed (see --allow-origin)"); return; }
    if (!opt.token.empty()) {
        const std::string& auth = rq.headers["authorization"];
        if (Lower(auth.substr(0, 7)) != "bearer " || !SameSecret(Trim(auth.substr(auth.size() < 7 ? auth.size() : 7)), opt.token)) {
            SendText(c, 401, "unauthorized: send Authorization: Bearer <token>", { "WWW-Authenticate: Bearer realm=\"reverseme\"" });
            return; }
    }
    if (rq.headers.count("mcp-protocol-version")) {
        const std::string& v = rq.headers["mcp-protocol-version"];
        bool ok = v == "2024-11-05";                     // older clients send no header; accept that one too
        for (int i = 0; kProtocolVersions[i]; ++i) ok = ok || v == kProtocolVersions[i];
        if (!ok) { SendRpcError(c, 400, -32600, "unsupported MCP-Protocol-Version: " + v); return; }
    }
    const std::string sid = rq.headers.count("mcp-session-id") ? rq.headers["mcp-session-id"] : std::string();
    if (!sid.empty()) {
        std::lock_guard<std::mutex> lk(g_sessMu);
        if (!g_sessions.count(sid)) { SendText(c, 404, "unknown or expired session; initialize again"); return; }
    }
    if (rq.method == "DELETE") {
        if (sid.empty()) { SendText(c, 400, "DELETE needs an Mcp-Session-Id header"); return; }
        { std::lock_guard<std::mutex> lk(g_sessMu); g_sessions.erase(sid); }
        Send(c, 200, "", ""); return;
    }
    if (rq.method == "GET") { SendText(c, 405, "this server does not offer an SSE stream; POST requests to /mcp", { "Allow: POST, DELETE" }); return; }
    if (rq.method != "POST") { SendText(c, 405, "method not allowed", { "Allow: POST, DELETE" }); return; }

    Value msg; std::string perr;
    if (!rmjson::Parse(rq.body, msg, perr)) { SendRpcError(c, 400, -32700, "Parse error: " + perr); return; }
    if (msg.isArr()) { SendRpcError(c, 400, -32600, "JSON-RPC batches are not supported"); return; }
    const bool isRequest = msg.isObj() && msg.has("method") && msg.has("id");
    if (!isRequest) {                                    // notification or response: 202, no body
        s.Handle(msg, sid, [](const Value&) {}, true);
        Send(c, 202, "", ""); return;
    }
    auto prom = std::make_shared<std::promise<Value>>();
    auto once = std::make_shared<std::atomic<bool>>(false);
    s.Handle(msg, sid, [prom, once](const Value& v) { if (!once->exchange(true)) prom->set_value(v); }, true);
    Value resp = prom->get_future().get();
    std::vector<std::string> extra;
    if (msg["method"].str() == "initialize" && resp.has("result")) {
        std::string nsid = plat::RandomHex(16);
        if (!nsid.empty()) {
            std::lock_guard<std::mutex> lk(g_sessMu);
            g_sessions.insert(nsid);
            extra.push_back("Mcp-Session-Id: " + nsid);
        }
    }
    Send(c, 200, rmjson::Dump(resp), "application/json", extra);
}

} // namespace

int RunHttp(Server& s) {
    const Options& opt = s.options();
    std::string host = "127.0.0.1", spec = opt.http;
    int port = 0;
    size_t colon = spec.rfind(':');
    std::string portStr = colon == std::string::npos ? spec : spec.substr(colon + 1);
    if (colon != std::string::npos && colon > 0) host = spec.substr(0, colon);
    if (portStr.empty() || portStr.find_first_not_of("0123456789") != std::string::npos || portStr.size() > 5 ||
        std::stoi(portStr) > 65535) {
        std::fprintf(stderr, "reverseme mcp: --http wants [HOST:]PORT, e.g. 127.0.0.1:8765 (got '%s')\n", spec.c_str());
        return 2;
    }
    port = std::stoi(portStr);
    const bool loopback = plat::IsLoopbackHost(host);
    if (!loopback && opt.token.empty()) {
        std::fprintf(stderr, "reverseme mcp: refusing to listen on %s (not loopback) without a token. Set "
                             "REVERSEME_MCP_TOKEN (or --token) and send `Authorization: Bearer <token>`.\n", host.c_str());
        return 2;
    }
    std::string err;
    int bound = 0;
    plat::Sock l = plat::Listen(host, port, &bound, err);
    if (l == plat::kBadSock) { std::fprintf(stderr, "reverseme mcp: %s\n", err.c_str()); return 2; }
    std::fprintf(stderr, "[mcp] listening on http://%s:%d/mcp%s\n", host.c_str(), bound,
                 opt.token.empty() ? "" : " (bearer token required)");
    std::fflush(stderr);
    for (;;) {
        plat::Sock c = plat::Accept(l);
        if (c == plat::kBadSock) break;
        if (g_conns.load() >= 64) { SendText(c, 503, "too many connections"); plat::CloseSock(c); continue; }
        ++g_conns;
        std::thread([&s, c, loopback] {
            HandleConn(s, c, loopback);
            plat::CloseSock(c);
            --g_conns;
        }).detach();
    }
    plat::CloseSock(l);
    return 0;
}

} // namespace rmmcp
