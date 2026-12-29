// McpNet.cpp -- McpPlatform.h, network half: a blocking IPv4 TCP listener for the
// MCP Streamable HTTP transport (McpHttp.cpp), plus RandomHex for session ids.
// Winsock on Windows (compiled without the rm_win_posix.h force-include), BSD
// sockets elsewhere. IPv4 only: the transport binds loopback by default, and a
// non-loopback bind is a deliberate, token-protected choice (docs/MCP.md).
#include "mcp/McpPlatform.h"

#include <cstdio>
#include <cstring>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <fcntl.h>
#include <cerrno>
#endif

namespace rmmcp {
namespace plat {

#ifdef _WIN32
using RawSock = SOCKET;
static bool NetStarted() {
    static bool ok = [] { WSADATA d; return WSAStartup(MAKEWORD(2, 2), &d) == 0; }();
    return ok;
}
static void CloseRaw(RawSock s) { closesocket(s); }
#else
using RawSock = int;
static bool NetStarted() { return true; }
static void CloseRaw(RawSock s) { ::close(s); }
#endif

bool IsLoopbackHost(const std::string& host) {
    if (host == "localhost" || host == "::1" || host == "[::1]") return true;
    return host.compare(0, 4, "127.") == 0;
}

Sock Listen(const std::string& host, int port, int* boundPort, std::string& err) {
    if (!NetStarted()) { err = "network init failed"; return kBadSock; }
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    const std::string h = host == "localhost" ? "127.0.0.1" : host;
    if (inet_pton(AF_INET, h.c_str(), &a.sin_addr) != 1) {
        err = "not an IPv4 address: " + host + " (use 127.0.0.1, 0.0.0.0 or a dotted quad)";
        return kBadSock;
    }
    RawSock s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
#ifdef _WIN32
    if (s == INVALID_SOCKET) { err = "socket() failed"; return kBadSock; }
    BOOL excl = TRUE;   // no other process may bind the same port underneath us
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&excl, sizeof excl);
#else
    if (s < 0) { err = "socket() failed"; return kBadSock; }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    ::fcntl(s, F_SETFD, FD_CLOEXEC);
#endif
    if (::bind(s, (sockaddr*)&a, sizeof a) != 0) {
        err = "cannot bind " + host + ":" + std::to_string(port) + " (in use?)";
        CloseRaw(s); return kBadSock;
    }
    if (::listen(s, 16) != 0) { err = "listen() failed"; CloseRaw(s); return kBadSock; }
    sockaddr_in got{}; socklen_t gl = sizeof got;
    if (boundPort) *boundPort = ::getsockname(s, (sockaddr*)&got, &gl) == 0 ? ntohs(got.sin_port) : port;
    return (Sock)s;
}

Sock Accept(Sock listener) {
    for (;;) {
        RawSock c = ::accept((RawSock)listener, nullptr, nullptr);
#ifdef _WIN32
        if (c == INVALID_SOCKET) return kBadSock;
#else
        if (c < 0) { if (errno == EINTR) continue; return kBadSock; }
        ::fcntl(c, F_SETFD, FD_CLOEXEC);
#endif
        return (Sock)c;
    }
}

long Recv(Sock s, char* buf, size_t n) {
    return (long)::recv((RawSock)s, buf, (int)n, 0);
}

bool SendAll(Sock s, const std::string& data) {
    size_t off = 0;
    while (off < data.size()) {
        size_t chunk = data.size() - off; if (chunk > (1u << 20)) chunk = 1u << 20;
#ifdef _WIN32
        int n = ::send((RawSock)s, data.data() + off, (int)chunk, 0);
#else
        ssize_t n = ::send(s, data.data() + off, chunk, MSG_NOSIGNAL);
#endif
        if (n <= 0) return false;
        off += (size_t)n;
    }
    return true;
}

void SetRecvTimeout(Sock s, int ms) {
#ifdef _WIN32
    DWORD t = (DWORD)ms;
    setsockopt((RawSock)s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&t, sizeof t);
#else
    timeval t{ ms / 1000, (ms % 1000) * 1000 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
#endif
}

void CloseSock(Sock s) { if (s != kBadSock) CloseRaw((RawSock)s); }

#ifdef _WIN32
extern "C" BOOLEAN NTAPI SystemFunction036(PVOID buf, ULONG len);   // RtlGenRandom (advapi32)
#endif

std::string RandomHex(size_t nBytes) {
    std::vector<unsigned char> b(nBytes);
    bool ok = false;
#ifdef _WIN32
    ok = SystemFunction036(b.data(), (ULONG)nBytes) != 0;
#else
    if (FILE* f = std::fopen("/dev/urandom", "rb")) { ok = std::fread(b.data(), 1, nBytes, f) == nBytes; std::fclose(f); }
#endif
    if (!ok) return std::string();
    static const char* hx = "0123456789abcdef";
    std::string s;
    for (unsigned char c : b) { s += hx[c >> 4]; s += hx[c & 15]; }
    return s;
}

} // namespace plat
} // namespace rmmcp
