// sdk/RefBuildIo.cpp -- download / extract / glob / run for `sdk refbuild` (see RefBuildIo.h).
#include "sdk/RefBuildIo.h"
#include "SafePath.h"
#include "winapp/AppxZip.h"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#ifdef _WIN32
  #include "compat/win/rm_win_extra.h"
#else
  #include "JevClient.h"          // jev::Conn: socket + TLS (OpenSSL via dlopen)
  #include <fcntl.h>
  #include <poll.h>
  #include <sys/stat.h>
  #include <sys/wait.h>
  #include <unistd.h>
  #include <utime.h>
  extern char** environ;
#endif

namespace fs = std::filesystem;

namespace refbuild {

// --- download -----------------------------------------------------------------------------------

#ifndef _WIN32
namespace {
struct Url { bool tls = true; std::string host; int port = 443; std::string path = "/"; };

bool ParseUrl(const std::string& u, Url& o, std::string& err) {
    size_t p = u.find("://");
    if (p == std::string::npos) { err = "unknown url type: " + u; return false; }
    std::string sch = u.substr(0, p); for (auto& c : sch) c = (char)tolower((unsigned char)c);
    if (sch == "https") { o.tls = true; o.port = 443; } else if (sch == "http") { o.tls = false; o.port = 80; }
    else { err = "unsupported url scheme " + sch; return false; }
    size_t hs = p + 3, he = u.find_first_of("/?#", hs);
    std::string hp = u.substr(hs, he == std::string::npos ? std::string::npos : he - hs);
    size_t at = hp.rfind('@'); if (at != std::string::npos) hp = hp.substr(at + 1);
    size_t colon = hp.rfind(':');
    if (colon != std::string::npos && hp.find(']') == std::string::npos) { o.port = atoi(hp.c_str() + colon + 1); hp = hp.substr(0, colon); }
    o.host = hp;
    o.path = he == std::string::npos ? "/" : u.substr(he);
    size_t hash = o.path.find('#'); if (hash != std::string::npos) o.path.resize(hash);
    if (o.path.empty() || o.path[0] != '/') o.path = "/" + o.path;
    if (o.host.empty()) { err = "no host in " + u; return false; }
    return true;
}

// One GET. status/location/body out; false only when no HTTP response was obtained.
bool GetOnce(const Url& u, const GetOpts& o, int& status, std::string& location, std::string& body, std::string& err) {
    auto over = [&](uint64_t n) { if (!o.maxBytes || n <= o.maxBytes) return false; err = "the file is larger than the limit of " + std::to_string(o.maxBytes >> 20) + " MB"; return true; };
    jev::Conn conn;
    if (!conn.Open(u.host, u.port, err, u.tls)) return false;
    std::string req = "GET " + u.path + " HTTP/1.1\r\nHost: " + u.host +
                      ((u.tls ? u.port != 443 : u.port != 80) ? ":" + std::to_string(u.port) : std::string()) +
                      "\r\nUser-Agent: " + std::string(o.agent) + "\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n";
    if (!conn.WriteAll(req, err)) return false;
    std::string buf; size_t hdrEnd = 0;
    if (!conn.FillUntil(buf, "\r\n\r\n", hdrEnd)) { err = "connection closed before any response headers arrived"; return false; }
    std::string head = buf.substr(0, hdrEnd + 2), rest = buf.substr(hdrEnd + 4);
    size_t sp = head.find(' ');
    if (sp == std::string::npos) { err = "malformed status line"; return false; }
    status = atoi(head.c_str() + sp + 1);
    location.clear(); jev::HeaderValue(head, "location", location);
    if (status >= 300 && status < 400) return true;
    std::string te, cl;
    bool chunked = jev::HeaderValue(head, "transfer-encoding", te) && te.find("chunked") != std::string::npos;
    if (chunked) {
        body.clear();
        for (;;) {
            size_t nl;
            if (!conn.FillUntil(rest, "\r\n", nl)) { err = "truncated chunked body"; return false; }
            size_t sz = (size_t)strtoull(rest.substr(0, nl).c_str(), nullptr, 16);
            rest.erase(0, nl + 2);
            if (sz == 0) break;
            if (over(sz) || over(body.size() + sz)) return false;
            if (!conn.Fill(rest, sz + 2)) { err = "truncated chunked body"; return false; }
            body.append(rest, 0, sz); rest.erase(0, sz + 2);
        }
    } else if (jev::HeaderValue(head, "content-length", cl)) {
        size_t want = (size_t)strtoull(cl.c_str(), nullptr, 10);
        if (over(want)) return false;
        conn.Fill(rest, want);
        if (rest.size() < want) { err = "truncated body (" + std::to_string(rest.size()) + " of " + cl + " bytes)"; return false; }
        body = rest.substr(0, want);
    } else {
        size_t before;
        do { before = rest.size(); if (over(before)) return false; conn.Fill(rest, rest.size() + 1); } while (rest.size() > before);
        body = std::move(rest);
    }
    return true;
}
} // namespace
#endif

bool Download(const std::string& url, const std::string& dest, std::string& err, const GetOpts& o) {
    std::error_code ec; fs::create_directories(fs::path(dest).parent_path(), ec);
    std::string body;
#ifdef _WIN32
    if (!rmwin::HttpGet(url, o.agent, body, err)) return false;
    if (o.maxBytes && body.size() > o.maxBytes) { err = "the file is larger than the limit"; return false; }
#else
    std::string cur = url;
    for (int hop = 0;; ++hop) {
        Url u; if (!ParseUrl(cur, u, err)) return false;
        if (o.keepTls && hop && !u.tls && url.compare(0, 6, "https:") == 0) { err = "the server sends the request on to an unencrypted address"; return false; }
        int status = 0; std::string loc;
        if (!GetOnce(u, o, status, loc, body, err)) return false;
        if (status >= 300 && status < 400 && !loc.empty()) {
            if (hop >= 10) { err = "too many redirects"; return false; }
            if (loc.find("://") != std::string::npos) cur = loc;
            else if (loc.compare(0, 2, "//") == 0) cur = (u.tls ? "https:" : "http:") + loc;
            else if (!loc.empty() && loc[0] == '/') cur = (u.tls ? "https://" : "http://") + u.host + ":" + std::to_string(u.port) + loc;
            else { std::string base = u.path.substr(0, u.path.rfind('/') + 1); cur = (u.tls ? "https://" : "http://") + u.host + ":" + std::to_string(u.port) + base + loc; }
            continue;
        }
        if (status != 200) { err = "HTTP Error " + std::to_string(status); return false; }
        break;
    }
#endif
    std::string tmp = dest + ".part";
    { std::ofstream f(tmp, std::ios::binary | std::ios::trunc); f.write(body.data(), (std::streamsize)body.size()); if (!f) { err = "cannot write " + tmp; return false; } }
    (fs::rename)(tmp, dest, ec);                 // parenthesised: rm_win_posix.h defines a rename() macro
    if (ec) { err = "cannot rename " + tmp + ": " + ec.message(); return false; }
    return true;
}

// --- extraction ---------------------------------------------------------------------------------

namespace {
bool ReadAll(const std::string& p, std::vector<uint8_t>& d) {
    std::ifstream f(p, std::ios::binary); if (!f) return false;
    d.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()); return true;
}
bool WriteFile(const fs::path& p, const uint8_t* d, size_t n, std::string& err) {
    std::error_code ec; fs::create_directories(p.parent_path(), ec);
    std::ofstream o(p, std::ios::binary | std::ios::trunc);
    if (n) o.write((const char*)d, (std::streamsize)n);
    if (!o) { err = "cannot write " + p.string(); return false; }
    return true;
}
// gzip member -> raw bytes (RFC 1952 header, then RFC 1951 data via wa::Inflate)
bool Gunzip(const std::vector<uint8_t>& in, std::vector<uint8_t>& out, std::string& err) {
    if (in.size() < 18 || in[0] != 0x1f || in[1] != 0x8b || in[2] != 8) { err = "not a gzip file"; return false; }
    uint8_t fl = in[3]; size_t p = 10;
    if (fl & 4) { if (p + 2 > in.size()) { err = "bad gzip header"; return false; } p += 2 + (in[p] | (in[p + 1] << 8)); }
    if (fl & 8) { while (p < in.size() && in[p]) ++p; ++p; }
    if (fl & 16) { while (p < in.size() && in[p]) ++p; ++p; }
    if (fl & 2) p += 2;
    if (p >= in.size()) { err = "bad gzip header"; return false; }
    if (!wa::Inflate(in.data() + p, in.size() - p, out, (size_t)4 << 30, err)) { err = "gzip: " + err; return false; }
    return true;
}
std::string Nts(const uint8_t* p, size_t n) { size_t k = 0; while (k < n && p[k]) ++k; return std::string((const char*)p, k); }
uint64_t Nti(const uint8_t* p, size_t n) {
    if (p[0] & 0x80) { uint64_t v = 0; for (size_t i = 1; i < n; ++i) v = (v << 8) | p[i]; return v; }
    std::string s = Nts(p, n); return strtoull(s.c_str(), nullptr, 8);
}
void ParsePax(const uint8_t* d, size_t n, std::map<std::string, std::string>& kv) {
    size_t p = 0;
    while (p < n) {
        size_t sp = p; while (sp < n && d[sp] != ' ') ++sp;
        size_t len = (size_t)strtoull(std::string((const char*)d + p, sp - p).c_str(), nullptr, 10);
        if (!len || p + len > n || sp >= p + len) break;
        std::string rec((const char*)d + sp + 1, p + len - sp - 1);
        if (!rec.empty() && rec.back() == '\n') rec.pop_back();
        size_t eq = rec.find('='); if (eq != std::string::npos) kv[rec.substr(0, eq)] = rec.substr(eq + 1);
        p += len;
    }
}
std::vector<std::string> SplitPath(const std::string& s) {
    std::vector<std::string> v; size_t a = 0;
    for (;;) { size_t b = s.find('/', a); v.push_back(s.substr(a, b == std::string::npos ? std::string::npos : b - a)); if (b == std::string::npos) break; a = b + 1; }
    return v;
}
// On Windows a part such as "C:", "a\\..\\b", "x:stream" or "nul" leaves the folder or names no file.
bool PartOk(const std::string& s) {
#ifdef _WIN32
    return safepath::IsPlainName(s);
#else
    return s.find('\0') == std::string::npos;
#endif
}
} // namespace

bool ExtractTar(const std::string& archive, const std::string& root, int strip, std::string& err) {
    std::vector<uint8_t> raw, tar;
    if (!ReadAll(archive, raw)) { err = "cannot read " + archive; return false; }
    if (raw.size() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b) { if (!Gunzip(raw, tar, err)) return false; }
    else if (raw.size() >= 3 && raw[0] == 'B' && raw[1] == 'Z' && raw[2] == 'h') { err = "bzip2 archives are not supported (repack it as .tar.gz or pass --src DIR)"; return false; }
    else if (raw.size() >= 6 && raw[0] == 0xFD && raw[1] == '7' && raw[2] == 'z') { err = "xz archives are not supported (repack it as .tar.gz or pass --src DIR)"; return false; }
    else tar.swap(raw);
    std::map<std::string, std::string> gpax, pax; bool havePax = false; std::string longName;
    size_t p = 0;
    while (p + 512 <= tar.size()) {
        const uint8_t* h = &tar[p];
        bool zero = true; for (int i = 0; i < 512 && zero; ++i) zero = h[i] == 0;
        if (zero) break;
        char type = (char)h[156];
        uint64_t size = Nti(h + 124, 12);
        std::string name = Nts(h, 100), prefix = Nts(h + 345, 155);
        if (!prefix.empty() && type != 'L' && type != 'K' && type != 'S') name = prefix + "/" + name;
        size_t data = p + 512;
        if (size > tar.size() - data && type != '5') { err = "truncated tar member " + name; return false; }
        if (type == 'x' || type == 'g') {
            std::map<std::string, std::string> kv; ParsePax(&tar[data], (size_t)size, kv);
            if (type == 'g') for (auto& e : kv) gpax[e.first] = e.second;
            else { pax = kv; havePax = true; }
            p = data + ((size + 511) & ~(uint64_t)511); continue;
        }
        if (type == 'L') { longName = Nts(&tar[data], (size_t)size); p = data + ((size + 511) & ~(uint64_t)511); continue; }
        if (type == 'K') { p = data + ((size + 511) & ~(uint64_t)511); continue; }
        if (!longName.empty()) { name = longName; longName.clear(); }
        std::map<std::string, std::string> eff = gpax; if (havePax) for (auto& e : pax) eff[e.first] = e.second;
        pax.clear(); havePax = false;
        if (eff.count("path")) name = eff["path"];
        if (eff.count("size")) size = strtoull(eff["size"].c_str(), nullptr, 10);
        if (size > tar.size() - data && type != '5') { err = "truncated tar member " + name; return false; }
        if (type == '5') size = 0;
        if ((type == '0' || type == 0) && !name.empty() && name.back() == '/') type = '5';
        uint64_t next = data + ((size + 511) & ~(uint64_t)511);
        uint32_t mode = (uint32_t)Nti(h + 100, 8); uint64_t mtime = Nti(h + 136, 12);
        p = next;
        std::vector<std::string> parts = SplitPath(name), keep;
        if ((int)parts.size() <= strip) continue;
        parts.erase(parts.begin(), parts.begin() + strip);
        bool dotdot = false;
        for (auto& s : parts) { if (s == ".." || (!s.empty() && s != "." && !PartOk(s))) dotdot = true; if (!s.empty() && s != ".") keep.push_back(s); }
        if (keep.empty() || dotdot || type == '1' || type == '2') continue;
        fs::path out = fs::path(root); for (auto& s : keep) out /= s;
        std::error_code ec;
        if (type == '5') { fs::create_directories(out, ec); continue; }
        if (type != '0' && type != 0 && type != '7') continue;          // devices / fifos / sparse: not source
        if (fs::is_symlink(out, ec)) fs::remove(out, ec);
        if (!WriteFile(out, &tar[data], (size_t)size, err)) return false;
#ifndef _WIN32
        uint32_t m = mode & 0755; if (!(m & 0100)) m &= ~0111u; m |= 0600;   // tarfile's 'data' filter
        chmod(out.c_str(), m);
        struct utimbuf ut; ut.actime = ut.modtime = (time_t)mtime; utime(out.c_str(), &ut);
#else
        (void)mode; (void)mtime;
#endif
    }
    return true;
}

bool ExtractZip(const std::string& archive, const std::string& root, std::string& err) {
    wa::Zip z;
    if (!z.open(archive, err)) return false;
    for (auto& e : z.entries) {
        std::string n = e.name; std::vector<std::string> keep;
        for (auto& s : SplitPath(n)) if (!s.empty() && s != "." && s != "..") keep.push_back(s);
        if (keep.empty() || !std::all_of(keep.begin(), keep.end(), PartOk)) continue;
        fs::path out = fs::path(root); for (auto& s : keep) out /= s;
        std::error_code ec;
        if (n.back() == '/') { fs::create_directories(out, ec); continue; }
        std::vector<uint8_t> d;
        if (!z.read(e, d, err, (size_t)4 << 30)) return false;
        if (!WriteFile(out, d.data(), d.size(), err)) return false;
    }
    return true;
}

// --- glob -----------------------------------------------------------------------------------------

bool FnMatch(const std::string& pat, const std::string& s) {
    size_t pi = 0, si = 0, starP = std::string::npos, starS = 0;
    auto set = [&](size_t& p, char c, bool& ok) -> bool {           // p at '['; false = no closing ']' (a literal '[')
        size_t j = p + 1; bool neg = false;
        if (j < pat.size() && pat[j] == '!') { neg = true; ++j; }
        size_t b = j;
        if (j < pat.size() && pat[j] == ']') ++j;
        while (j < pat.size() && pat[j] != ']') ++j;
        if (j >= pat.size()) return false;
        std::string in = pat.substr(b, j - b); bool hit = false;
        for (size_t k = 0; k < in.size();) {
            if (k + 2 < in.size() && in[k + 1] == '-') { if (in[k] <= c && c <= in[k + 2]) hit = true; k += 3; }
            else { if (in[k] == c) hit = true; ++k; }
        }
        ok = hit != neg; p = j + 1; return true;
    };
    while (si < s.size()) {
        if (pi < pat.size() && pat[pi] == '*') { starP = pi++; starS = si; continue; }
        if (pi < pat.size() && pat[pi] == '?') { ++pi; ++si; continue; }
        if (pi < pat.size() && pat[pi] == '[') {
            size_t q = pi; bool ok = false;
            if (set(q, s[si], ok)) { if (ok) { pi = q; ++si; continue; } }
            else if (s[si] == '[') { ++pi; ++si; continue; }
        } else if (pi < pat.size() && pat[pi] == s[si]) { ++pi; ++si; continue; }
        if (starP == std::string::npos) return false;
        pi = starP + 1; si = ++starS;
    }
    while (pi < pat.size() && pat[pi] == '*') ++pi;
    return pi == pat.size();
}

namespace {
bool HasMagic(const std::string& s) { return s.find_first_of("*?[") != std::string::npos; }
std::vector<std::string> ListDir(const fs::path& d) {
    std::vector<std::string> v; std::error_code ec;
    for (fs::directory_iterator it(d, ec), end; !ec && it != end; it.increment(ec)) v.push_back(it->path().filename().string());
    return v;
}
void Descend(const fs::path& root, const std::string& rel, bool files, std::vector<std::string>& out) {
    for (auto& n : ListDir(rel.empty() ? root : root / rel)) {
        if (n[0] == '.') continue;
        std::string r = rel.empty() ? n : rel + "/" + n; std::error_code ec;
        bool dir = fs::is_directory(root / r, ec);
        if (dir || files) out.push_back(r);
        if (dir && !fs::is_symlink(root / r, ec)) Descend(root, r, files, out);
    }
}
} // namespace

std::vector<std::string> Glob(const std::string& rootS, const std::string& pattern) {
    fs::path root(rootS);
    std::vector<std::string> comps = SplitPath(pattern), cur = { "" };
    for (size_t i = 0; i < comps.size(); ++i) {
        const std::string& c = comps[i]; bool last = i + 1 == comps.size();
        if (c.empty()) continue;
        std::vector<std::string> next;
        for (auto& p : cur) {
            fs::path base = p.empty() ? root : root / p; std::error_code ec;
            auto join = [&](const std::string& n) { return p.empty() ? n : p + "/" + n; };
            if (c == "**") {
                next.push_back(p);
                std::vector<std::string> sub; Descend(root, p, last, sub);
                for (auto& s : sub) next.push_back(s);
            } else if (HasMagic(c)) {
                for (auto& n : ListDir(base)) {
                    if (n[0] == '.' && c[0] != '.') continue;
                    if (!FnMatch(c, n)) continue;
                    if (last || fs::is_directory(base / n, ec)) next.push_back(join(n));
                }
            } else if (last ? (fs::exists(fs::symlink_status(base / c, ec))) : fs::is_directory(base / c, ec)) next.push_back(join(c));
        }
        cur.swap(next);
    }
    std::vector<std::string> out;
    for (auto& r : cur) if (!r.empty()) out.push_back(r);
    std::sort(out.begin(), out.end()); out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

// --- running a tool -------------------------------------------------------------------------------

int RunCapture(const std::vector<std::string>& argv, const std::string& cwd,
               const std::vector<std::pair<std::string, std::string>>& env, std::string& out, std::string& err) {
#ifdef _WIN32
    return rmwin::RunCapture(argv, cwd, env, out, err);
#else
    out.clear(); err.clear();
    if (argv.empty()) { err = "empty command"; return -1; }
    // the child's environment, built before fork (nothing that allocates runs in the child)
    std::vector<std::string> envs;
    for (char** e = environ; e && *e; ++e) {
        std::string kv = *e; bool over = false;
        for (auto& x : env) if (kv.compare(0, x.first.size() + 1, x.first + "=") == 0) { over = true; break; }
        if (!over) envs.push_back(kv);
    }
    for (auto& x : env) envs.push_back(x.first + "=" + x.second);
    std::vector<char*> envp; for (auto& s : envs) envp.push_back(const_cast<char*>(s.c_str())); envp.push_back(nullptr);
    std::vector<char*> av; for (auto& a : argv) av.push_back(const_cast<char*>(a.c_str())); av.push_back(nullptr);
    int po[2], pe[2], px[2];
    if (pipe2(po, O_CLOEXEC) || pipe2(pe, O_CLOEXEC) || pipe2(px, O_CLOEXEC)) { err = "pipe failed"; return -1; }
    fflush(stdout); fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) { for (int f : { po[0], po[1], pe[0], pe[1], px[0], px[1] }) close(f); err = "fork failed"; return -1; }
    if (pid == 0) {
        int dn = open("/dev/null", O_RDONLY); if (dn >= 0) dup2(dn, 0);
        dup2(po[1], 1); dup2(pe[1], 2);
        int e = 0;
        if (!cwd.empty() && chdir(cwd.c_str()) != 0) e = errno;
        else { environ = envp.data(); execvp(av[0], av.data()); e = errno; }
        ssize_t w = write(px[1], &e, sizeof e); (void)w;
        _exit(127);
    }
    close(po[1]); close(pe[1]); close(px[1]);
    pollfd fds[2] = { { po[0], POLLIN, 0 }, { pe[0], POLLIN, 0 } };
    int open_ = 2; char buf[65536];
    while (open_ > 0) {
        if (poll(fds, 2, -1) < 0) { if (errno == EINTR) continue; break; }
        for (int i = 0; i < 2; ++i) {
            if (fds[i].fd < 0 || !(fds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            ssize_t n = read(fds[i].fd, buf, sizeof buf);
            if (n > 0) (i ? err : out).append(buf, (size_t)n);
            else if (n == 0 || errno != EINTR) { close(fds[i].fd); fds[i].fd = -1; --open_; }
        }
    }
    int e = 0; ssize_t got = read(px[0], &e, sizeof e); close(px[0]);
    int st = 0; while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    if (got == (ssize_t)sizeof e) { err = "cannot run " + argv[0] + ": " + strerror(e); return -1; }
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
#endif
}

} // namespace refbuild
