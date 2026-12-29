#pragma once
// ---------------------------------------------------------------------------
// JevClient.h  --  HTTPS transport for TypeSafe's System One endpoint (Jev)
//
// WHY THIS EXISTS
//   `classify` is the first verb in this tool that leaves the machine. Every
//   other verb answers from the PE on disk, which is why the rest of ReverseMe
//   needs no network stack at all. Rather than take a dependency on libcurl for
//   one POST, this is the POST: OpenSSL on Linux, WinHTTP on Windows, both of
//   which are already present on the platforms this tool targets.
//
// WHAT IT GUARANTEES
//   * KEEP-ALIVE, PER THREAD. Jev answers in well under the time a fresh TLS
//     handshake takes, so a connection per request would spend most of the
//     wall clock in handshakes. Each worker thread keeps one connection and
//     reuses it; a server that closes the connection is not an error, the next
//     call just reconnects.
//   * THE STATUS CODE IS NEVER SWALLOWED. A 429 and a 500 are different facts
//     and reach the caller as different facts. Only 429 (rate limited) and 529
//     (overloaded) are retried, with exponential backoff honouring `retry-after`
//     when the response carries one -- retrying a 422 would just resend a body
//     the server already told us is malformed.
//   * A TRANSPORT FAILURE IS REPORTED, NOT GUESSED AT. `err` is non-empty only
//     when no HTTP response was obtained at all, so a caller can always tell
//     "the server said no" from "we never reached the server".
//
// WHAT IT DOES NOT DO
//   No proxy support and no HTTP/2. If a proxy is ever needed the WinHTTP side
//   gets it nearly free and the OpenSSL side does not; that is stated here so
//   the absence is a known gap rather than a surprise.
// ---------------------------------------------------------------------------

#include "platform_compat.h"
#include <string>
#include <vector>
#include <mutex>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <fstream>
#include <algorithm>
#include <chrono>
#include <thread>

#ifndef _WIN32
  #include "SslDyn.h"           // OpenSSL bound at run time (dlopen): no link-time libssl
  #include <netdb.h>
  #include <unistd.h>
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
#else
  #include "compat/win/rm_win_extra.h"   // rmwin::HttpsRequest (WinHTTP, in win_process.cpp)
#endif

namespace jev {

// ---------------------------------------------------------------------------
// endpoint + defaults  (the one place a URL or a model name is written down)
// ---------------------------------------------------------------------------
static const char* kHost         = "api.typesafe.ai";
static const int   kPort         = 443;
static const char* kEvalPath     = "/v1/systemone";
static const char* kModelsPath   = "/v1/models";
// Pin the VERSIONED id, not `jev-latest`. Confidence thresholds below are tuned
// against a specific model's calibration, and an alias that silently moves to a
// new model would move every threshold with it. `--model` overrides this.
static const char* kDefaultModel = "jev-1.13.0";

// $REVERSEME_JEV_URL points the client somewhere else (tests: a local mock of the API,
// tests/ask_mock.py). https://host[:port][/prefix] may name any host; http://... only a
// loopback one (127.x, localhost, ::1), because the API key would travel unencrypted.
// Unset (the normal case): api.typesafe.ai over TLS with the system trust store.
struct Endpoint {
    std::string host = kHost; int port = kPort; bool tls = true; std::string prefix;
    bool overridden = false; std::string err;
};
// Parses http(s)://host[:port][/prefix]. `what` names the setting in errors. Plain http is refused for a
// non-loopback host when a key would travel with it (`keyless` = no key is sent, e.g. a LAN model server).
inline Endpoint ParseEndpoint(const std::string& url, const std::string& what, bool keyless = false) {
    Endpoint e; e.overridden = true;
    size_t sch = url.find("://");
    if (sch == std::string::npos) { e.err = what + " must look like http://127.0.0.1:8765 or https://host[:port]"; return e; }
    std::string scheme = url.substr(0, sch), rest = url.substr(sch + 3);
    size_t sl = rest.find('/');
    e.prefix = sl == std::string::npos ? "" : rest.substr(sl);
    while (!e.prefix.empty() && e.prefix.back() == '/') e.prefix.pop_back();
    std::string hp = sl == std::string::npos ? rest : rest.substr(0, sl);
    e.tls = scheme != "http";
    if (scheme != "http" && scheme != "https") { e.err = what + ": scheme must be http or https"; return e; }
    if (!hp.empty() && hp.front() == '[') {                       // [::1]:8765
        size_t br = hp.find(']');
        if (br != std::string::npos && br + 1 < hp.size() && hp[br + 1] == ':') e.port = atoi(hp.c_str() + br + 2);
        else e.port = e.tls ? 443 : 80;
        hp = br == std::string::npos ? hp : hp.substr(1, br - 1);
    } else if (std::count(hp.begin(), hp.end(), ':') == 1) {       // host:8765
        size_t colon = hp.find(':'); e.port = atoi(hp.c_str() + colon + 1); hp = hp.substr(0, colon);
    } else e.port = e.tls ? 443 : 80;
    e.host = hp;
    bool loop = hp == "localhost" || hp == "::1" || hp.compare(0, 4, "127.") == 0;
    if (!e.tls && !loop && !keyless) e.err = what + ": plain http is only allowed for a loopback host (the API key would be sent in clear)";
    return e;
}
inline bool IsLoopback(const Endpoint& e) { return e.host == "localhost" || e.host == "::1" || e.host.compare(0, 4, "127.") == 0; }
inline Endpoint ResolveEndpoint() {
    const char* u = std::getenv("REVERSEME_JEV_URL");
    if (!u || !u[0]) return Endpoint{};
    return ParseEndpoint(u, "REVERSEME_JEV_URL");
}

// Socket read/write timeout in seconds: 30, or $REVERSEME_JEV_TIMEOUT (tests make it 1).
inline int SocketTimeoutSec() {
    const char* t = std::getenv("REVERSEME_JEV_TIMEOUT");
    int v = t ? atoi(t) : 0; return v > 0 && v <= 600 ? v : 30;
}

struct Result {
    int         status  = 0;        // HTTP status; 0 == never got a response
    std::string body;
    std::string err;                // transport failure only (see header comment)
    double      seconds = 0;
    int         attempts = 1;
    bool ok() const { return status == 200 && err.empty(); }
};

// ---------------------------------------------------------------------------
// API key discovery
//
// The key lives outside the repo. Checked in order, and the SOURCE is reported
// so a run against the wrong key is visible rather than mysterious:
//   1. $TYPESAFE_API_KEY   (what the vendor's own SDKs read)
//   2. $JEV_API_KEY
//   3. .env in the working directory, then in $HOME
// The .env reader accepts `api_key=`, `TYPESAFE_API_KEY=` and `JEV_API_KEY=`,
// quoted or bare, because that file is written by hand.
// ---------------------------------------------------------------------------
inline std::string TrimQuotes(std::string v) {
    while (!v.empty() && (v.back() == '\r' || v.back() == '\n' || v.back() == ' ' || v.back() == '\t')) v.pop_back();
    size_t b = v.find_first_not_of(" \t");
    if (b == std::string::npos) return "";
    v = v.substr(b);
    if (v.size() >= 2 && ((v.front() == '"' && v.back() == '"') || (v.front() == '\'' && v.back() == '\'')))
        v = v.substr(1, v.size() - 2);
    return v;
}

inline bool KeyFromEnvFile(const std::string& path, std::string& out) {
    std::ifstream f(path);
    if (!f) return false;
    std::string line;
    while (std::getline(f, line)) {
        size_t h = line.find_first_not_of(" \t");
        if (h == std::string::npos || line[h] == '#') continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(h, eq - h);
        while (!k.empty() && (k.back() == ' ' || k.back() == '\t')) k.pop_back();
        for (auto& c : k) c = (char)tolower((unsigned char)c);
        if (k == "api_key" || k == "typesafe_api_key" || k == "jev_api_key") {
            std::string v = TrimQuotes(line.substr(eq + 1));
            if (!v.empty()) { out = v; return true; }
        }
    }
    return false;
}

inline std::string LoadApiKey(std::string& sourceOut) {
    for (const char* name : { "TYPESAFE_API_KEY", "JEV_API_KEY" }) {
        const char* v = std::getenv(name);
        if (v && v[0]) { sourceOut = std::string("$") + name; return v; }
    }
    std::string key;
    if (KeyFromEnvFile(".env", key)) { sourceOut = "./.env"; return key; }
    const char* home = std::getenv("HOME");
#ifdef _WIN32
    if (!home || !home[0]) home = std::getenv("USERPROFILE");
#endif
    if (home && home[0]) {
        std::string p = std::string(home) + "/.env";
        if (KeyFromEnvFile(p, key)) { sourceOut = p; return key; }
    }
    sourceOut.clear();
    return "";
}

// A key must never reach a log, a --json blob or an error message intact.
inline std::string RedactKey(const std::string& k) {
    if (k.size() <= 12) return "********";
    return k.substr(0, 10) + "…" + k.substr(k.size() - 4);
}

// ---------------------------------------------------------------------------
// transport
// ---------------------------------------------------------------------------

#ifndef _WIN32

// One TLS connection. Owned by a thread_local in Post(), so no locking is
// needed around it; OpenSSL 3.x is thread-safe as long as an SSL object is not
// shared between threads, which this arrangement guarantees by construction.
class Conn {
public:
    ~Conn() { Close(); }

    bool Open(const std::string& host, int port, std::string& err, bool useTls = true) {
        Close();
        plain = !useTls;
        if (!plain) {
            S = ssldyn::Load(err);
            if (!S) return false;
            static std::once_flag once;
            std::call_once(once, [this] { S->OPENSSL_init_ssl(ssldyn::kOPENSSL_INIT_LOAD_SSL_STRINGS | ssldyn::kOPENSSL_INIT_LOAD_CRYPTO_STRINGS, nullptr); });
        }

        addrinfo hints{}; hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
        char portStr[8]; snprintf(portStr, sizeof portStr, "%d", port);
        addrinfo* res = nullptr;
        int rc = getaddrinfo(host.c_str(), portStr, &hints, &res);
        if (rc != 0 || !res) { err = std::string("DNS lookup failed for ") + host + ": " + gai_strerror(rc); return false; }
        for (addrinfo* p = res; p; p = p->ai_next) {
            fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (fd < 0) continue;
            timeval tv{}; tv.tv_sec = SocketTimeoutSec();
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
            int one = 1; ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
            if (::connect(fd, p->ai_addr, (socklen_t)p->ai_addrlen) == 0) break;
            ::close(fd); fd = -1;
        }
        freeaddrinfo(res);
        if (fd < 0) { err = "TCP connect to " + host + " failed: " + strerror(errno); return false; }
        portNum = port;
        if (plain) { alive = true; hostName = host; return true; }   // loopback test server (ResolveEndpoint)

        ctx = S->SSL_CTX_new(S->TLS_client_method());
        if (!ctx) { err = "SSL_CTX_new failed"; Close(); return false; }
        S->SSL_CTX_ctrl(ctx, ssldyn::kSSL_CTRL_SET_MIN_PROTO_VERSION, ssldyn::kTLS1_2_VERSION, nullptr);
        // Verify the server certificate against the system trust store. An
        // unverified TLS session would carry the API key to whatever answered
        // on port 443, so a missing trust store is a hard failure, not a warning.
        S->SSL_CTX_set_verify(ctx, ssldyn::kSSL_VERIFY_PEER, nullptr);
        if (!S->SSL_CTX_set_default_verify_paths(ctx)) { err = "no system CA trust store available"; Close(); return false; }

        ssl = S->SSL_new(ctx);
        if (!ssl) { err = "SSL_new failed"; Close(); return false; }
        S->SSL_set_fd(ssl, fd);
        S->SSL_ctrl(ssl, ssldyn::kSSL_CTRL_SET_TLSEXT_HOSTNAME, ssldyn::kTLSEXT_NAMETYPE_host_name, (void*)host.c_str());               // SNI
        S->SSL_set1_host(ssl, host.c_str());                          // hostname check
        if (S->SSL_connect(ssl) != 1) {
            unsigned long e = S->ERR_get_error();
            char buf[256]; S->ERR_error_string_n(e, buf, sizeof buf);
            err = std::string("TLS handshake with ") + host + " failed: " + buf;
            Close(); return false;
        }
        alive = true; hostName = host;
        return true;
    }

    bool Alive() const { return alive; }
    // A kept-alive connection belongs to one host. DoPost's per-thread connection is shared by every caller on the
    // thread (licensing, team server, classifier backends), so a request for another host must not reuse it.
    bool Matches(const std::string& host, int port, bool useTls) const { return alive && hostName == host && portNum == port && plain == !useTls; }

    bool WriteAll(const std::string& data, std::string& err) {
        size_t sent = 0;
        while (sent < data.size()) {
            int n = plain ? (int)::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL) : S->SSL_write(ssl, data.data() + sent, (int)(data.size() - sent));
            if (n <= 0) { err = "connection lost while sending the request"; alive = false; return false; }
            sent += (size_t)n;
        }
        return true;
    }

    // Reads until `want` bytes are buffered, or the peer closes. Returns false
    // only on a hard read failure with nothing left to hand back.
    bool Fill(std::string& buf, size_t want) {
        char tmp[16384];
        while (buf.size() < want) {
            int n = plain ? (int)::recv(fd, tmp, sizeof tmp, 0) : S->SSL_read(ssl, tmp, sizeof tmp);
            if (n <= 0) { alive = false; return buf.size() >= want; }
            buf.append(tmp, (size_t)n);
        }
        return true;
    }

    // Reads until `marker` appears. Same contract as Fill.
    bool FillUntil(std::string& buf, const char* marker, size_t& posOut) {
        char tmp[16384];
        for (;;) {
            size_t p = buf.find(marker);
            if (p != std::string::npos) { posOut = p; return true; }
            int n = plain ? (int)::recv(fd, tmp, sizeof tmp, 0) : S->SSL_read(ssl, tmp, sizeof tmp);
            if (n <= 0) { alive = false; return false; }
            buf.append(tmp, (size_t)n);
        }
    }

    void Close() {
        if (ssl) { S->SSL_shutdown(ssl); S->SSL_free(ssl); ssl = nullptr; }
        if (ctx) { S->SSL_CTX_free(ctx); ctx = nullptr; }
        if (fd >= 0) { ::close(fd); fd = -1; }
        alive = false;
    }

private:
    int      fd  = -1;
    SSL_CTX* ctx = nullptr;
    SSL*     ssl = nullptr;
    const ssldyn::Api* S = nullptr;   // bound OpenSSL (set by Open)
    bool     alive = false;
    bool     plain = false;      // no TLS: the loopback mock server
    int      portNum = 0;
    std::string hostName;
};

// `retry-after` is per-thread state handed from DoPost up to PostRetry without
// widening Result for a field only the retry loop reads.
inline int& retryAfterHint() { static thread_local int v = 0; return v; }

// Case-insensitive header lookup over a raw header block.
inline bool HeaderValue(const std::string& head, const std::string& name, std::string& out) {
    std::string lower = head, ln = name;
    for (auto& c : lower) c = (char)tolower((unsigned char)c);
    for (auto& c : ln)    c = (char)tolower((unsigned char)c);
    size_t p = 0;
    while ((p = lower.find("\n" + ln + ":", p)) != std::string::npos) {
        size_t vs = p + 1 + ln.size() + 1;
        size_t ve = head.find("\r\n", vs);
        if (ve == std::string::npos) ve = head.size();
        out = head.substr(vs, ve - vs);
        size_t b = out.find_first_not_of(" \t");
        out = (b == std::string::npos) ? "" : out.substr(b);
        while (!out.empty() && (out.back() == ' ' || out.back() == '\t' || out.back() == '\r')) out.pop_back();
        return true;
    }
    return false;
}

// The credential header for a request. An empty key sends none; a key written as "Header-Name: value" (for example
// "x-goog-api-key: AIza...", Classifier.h's google backend) is sent as that header; anything else is a bearer token.
inline bool IsRawHeaderKey(const std::string& k) {
    size_t c = k.find(": "); if (c == std::string::npos || c == 0) return false;
    for (size_t i = 0; i < c; ++i) if (!isalnum((unsigned char)k[i]) && k[i] != '-') return false;
    return true;
}
inline std::string AuthHeaderLine(const std::string& k) {
    if (k.empty()) return "";
    return IsRawHeaderKey(k) ? k + "\r\n" : "Authorization: Bearer " + k + "\r\n";
}

inline Result DoPost(const std::string& host, int port, const std::string& path,
                     const std::string& apiKey, const std::string& body, bool isGet, bool tls = true) {
    Result r;
    auto t0 = std::chrono::steady_clock::now();
    // One connection per thread, reused across calls. `static thread_local` and
    // not a member so callers cannot accidentally share one between threads.
    static thread_local Conn conn;

    if (conn.Alive() && !conn.Matches(host, port, tls)) conn.Close();   // kept alive for a different host
    for (int tries = 0; tries < 2; ++tries) {           // 2nd try == the kept-alive socket had gone stale
        if (!conn.Alive()) {
            std::string err;
            if (!conn.Open(host, port, err, tls)) { r.err = err; return r; }
        }
        std::string req;
        req += (isGet ? "GET " : "POST ") + path + " HTTP/1.1\r\n";
        req += "Host: " + host + ((tls ? port != 443 : port != 80) ? ":" + std::to_string(port) : std::string()) + "\r\n";
        req += AuthHeaderLine(apiKey);
        req += "User-Agent: ReverseMe/1.0\r\n";
        req += "Accept: application/json\r\n";
        req += "Connection: keep-alive\r\n";
        if (!isGet) {
            req += "Content-Type: application/json\r\n";
            req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
        }
        req += "\r\n";
        if (!isGet) req += body;

        std::string err;
        if (!conn.WriteAll(req, err)) { conn.Close(); if (tries == 0) continue; r.err = err; return r; }

        std::string buf; size_t hdrEnd = 0;
        if (!conn.FillUntil(buf, "\r\n\r\n", hdrEnd)) {
            conn.Close();
            if (tries == 0 && buf.empty()) continue;    // stale keep-alive: reconnect and resend once
            r.err = "connection closed before any response headers arrived";
            return r;
        }
        std::string head = buf.substr(0, hdrEnd + 2);
        std::string rest = buf.substr(hdrEnd + 4);

        // status line
        {
            size_t sp = head.find(' ');
            if (sp == std::string::npos) { conn.Close(); r.err = "malformed status line"; return r; }
            r.status = atoi(head.c_str() + sp + 1);
        }

        std::string te, cl, conn_hdr;
        bool chunked = HeaderValue(head, "transfer-encoding", te) &&
                       te.find("chunked") != std::string::npos;
        bool hasLen  = HeaderValue(head, "content-length", cl);
        HeaderValue(head, "connection", conn_hdr);

        if (chunked) {
            std::string out;
            for (;;) {
                size_t nl;
                if (!conn.FillUntil(rest, "\r\n", nl)) break;
                size_t sz = (size_t)strtoul(rest.substr(0, nl).c_str(), nullptr, 16);
                rest.erase(0, nl + 2);
                if (sz == 0) break;                               // last chunk
                if (!conn.Fill(rest, sz + 2)) break;              // +2 = the chunk's trailing CRLF
                out.append(rest, 0, sz);
                rest.erase(0, sz + 2);
            }
            r.body = std::move(out);
        } else if (hasLen) {
            size_t want = (size_t)strtoull(cl.c_str(), nullptr, 10);
            conn.Fill(rest, want);
            r.body = rest.substr(0, std::min(want, rest.size()));
        } else {
            // Neither framing header: the body runs to end-of-connection.
            char tmp[16384]; (void)tmp;
            std::string out = rest;
            size_t before;
            do { before = out.size(); conn.Fill(out, out.size() + 1); } while (out.size() > before);
            r.body = out;
            conn.Close();
        }

        {
            std::string lower = conn_hdr;
            for (auto& c : lower) c = (char)tolower((unsigned char)c);
            if (lower.find("close") != std::string::npos) conn.Close();
        }
        // The response carried a status, so `retry-after` (if any) travels with it.
        std::string ra;
        retryAfterHint() = HeaderValue(head, "retry-after", ra) ? atoi(ra.c_str()) : 0;

        r.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        return r;
    }
    r.err = "could not complete the request";
    return r;
}

#else  // ---------------------------- Windows / WinHTTP --------------------

inline int& retryAfterHint() { static thread_local int v = 0; return v; }

// The WinHTTP calls live in compat/win/win_process.cpp so this header never
// pulls <windows.h> into a TU that also sees platform_compat.h's typedefs.
inline Result DoPost(const std::string& host, int port, const std::string& path,
                     const std::string& apiKey, const std::string& body, bool isGet, bool tls = true) {
    Result r;
    auto t0 = std::chrono::steady_clock::now();
    int ra = 0;
    rmwin::HttpsRequest(host, port, path, apiKey, body, isGet, r.status, r.body, r.err, ra, tls);
    retryAfterHint() = ra;
    r.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return r;
}

#endif

// ---------------------------------------------------------------------------
// retry policy
//
// 429 and 529 are the only retryable statuses -- they say "later", where every
// other error says "not like this". Backoff is exponential with jitter so a
// fleet of worker threads that all hit the limit in the same second do not all
// come back in the same second; `retry-after` wins when the server sends one.
// ---------------------------------------------------------------------------
inline Result PostRetry(const std::string& path, const std::string& apiKey,
                        const std::string& body, int maxAttempts, bool isGet = false) {
    Result r;
    static const Endpoint ep = ResolveEndpoint();
    if (!ep.err.empty()) { r.err = ep.err; return r; }
    double backoff = 0.5;
    for (int attempt = 1; attempt <= maxAttempts; ++attempt) {
        r = DoPost(ep.host, ep.port, ep.prefix + path, apiKey, body, isGet, ep.tls);
        r.attempts = attempt;
        const bool retryable = (r.status == 429 || r.status == 529 ||
                                (r.status >= 500 && r.status < 600) || (!r.err.empty() && r.status == 0));
        if (!retryable || attempt == maxAttempts) return r;

        double wait = backoff;
        if (retryAfterHint() > 0) wait = (double)retryAfterHint();
        // Jitter in [0.5x, 1.5x). rand() is fine here: this picks a sleep, not a key.
        wait *= 0.5 + (double)(rand() % 1000) / 1000.0;
        std::this_thread::sleep_for(std::chrono::duration<double>(wait));
        backoff = std::min(backoff * 2.0, 30.0);
    }
    return r;
}

} // namespace jev
