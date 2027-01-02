#pragma once
// TermSafe.h -- what an analysed file says must not control the user's terminal. Names, strings, resources and manifests are
// printed everywhere, so the filter sits in one place: under stdout and stderr, and only while they are a terminal. Files, pipes,
// --json into another program and the pager get every byte unchanged.
//   kept:   text, tab, newline, the colours this tool prints itself, \r before \n, and \r as the end of a progress line on stderr
//   shown:  every other control character, C1 control and text-direction override, as \xNN or \u{NNNN}
#include <cstdio>
#include <cstring>
#include <iostream>
#include <mutex>
#include <streambuf>
#include <string>
#ifdef _WIN32
void rm_win_console_ignore_escapes();      // win/OsWin.cpp
#else
#include <cerrno>
#include <unistd.h>
#endif

namespace termsafe {

// A colour of this tool's own; none on Windows, where the console is told not to obey escape sequences (Install). A new colour
// must also go in the list in Filter::feed.
inline const char* Colour(const char* seq) {
#ifdef _WIN32
    (void)seq; return "";
#else
    return seq;
#endif
}

// Filters a stream of pieces; an unfinished UTF-8 sequence waits for the next piece.
class Filter {
public:
    explicit Filter(bool progress) : progress_(progress) {}
    std::string feed(const char* p, size_t n) {
        std::string in; in.swap(held_); in.append(p, n);
        std::string out; out.reserve(in.size() + 16);
        for (size_t i = 0; i < in.size();) {
            const unsigned char c = (unsigned char)in[i];
            if (c >= 0x20 && c < 0x7F) { out += (char)c; ++i; continue; }
            if (c == '\n' || c == '\t') { out += (char)c; ++i; continue; }
            if (c == '\r' && (i + 1 < in.size() ? in[i + 1] == '\n' : progress_)) { out += '\r'; ++i; continue; }
            if (c == '\r' && i + 1 == in.size()) { held_ = "\r"; break; }            // the \n may come with the next piece
            if (c == 0x1B) {
                size_t own = 0; bool part = false; const size_t left = in.size() - i;
                for (const char* s : { "\x1b[0m", "\x1b[2m", "\x1b[36m", "\x1b[1;33m" }) {
                    const size_t l = strlen(s);
                    if (left >= l ? !in.compare(i, l, s) : !in.compare(i, left, s, left)) { if (left >= l) own = l; else part = true; }
                }
                if (own) { out.append(in, i, own); i += own; continue; }
                if (part) { held_ = in.substr(i); break; }
            }
            if (c < 0x80) { hex(out, c); ++i; continue; }
            const int len = c >= 0xC2 && c < 0xE0 ? 2 : c >= 0xE0 && c < 0xF0 ? 3 : c >= 0xF0 && c < 0xF5 ? 4 : 0;
            if (!len) { hex(out, c); ++i; continue; }
            unsigned cp = c & (0x7F >> len); int k = 1;
            while (k < len && i + k < in.size() && ((unsigned char)in[i + k] & 0xC0) == 0x80) cp = cp << 6 | ((unsigned char)in[i + k++] & 0x3F);
            if (k < len) { if (i + k == in.size()) { held_ = in.substr(i); break; } hex(out, c); ++i; continue; }
            if (cp < 0xA0 || cp == 0x61C || cp == 0x200E || cp == 0x200F || (cp >= 0x2028 && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069)) {
                char b[16]; snprintf(b, sizeof b, "\\u{%04X}", cp); out += b;
            } else out.append(in, i, len);
            i += len;
        }
        return out;
    }
private:
    static void hex(std::string& o, unsigned char c) { char b[8]; snprintf(b, sizeof b, "\\x%02X", c); o += b; }
    std::string held_; bool progress_;
};

// std::cout / std::cerr follow whatever stdout / stderr are now.
class StdioBuf : public std::streambuf {
public:
    explicit StdioBuf(bool err) : err_(err) {}
protected:
    int overflow(int c) override { return c == EOF ? 0 : fputc(c, f()); }
    std::streamsize xsputn(const char* s, std::streamsize n) override { return (std::streamsize)fwrite(s, 1, (size_t)n, f()); }
    int sync() override { return fflush(f()); }
private:
    FILE* f() const { return err_ ? stderr : stdout; }
    bool err_;
};

#if defined(__GLIBC__)
struct Sink { int fd; Filter filter; };
inline ssize_t SinkWrite(void* cookie, const char* p, size_t n) {
    Sink& s = *(Sink*)cookie;
    auto all = [&](const char* q, size_t left) {
        while (left) { const ssize_t w = write(s.fd, q, left); if (w < 0) { if (errno == EINTR) continue; return false; } q += w; left -= (size_t)w; }
        return true;
    };
    if (!isatty(s.fd)) return all(p, n) ? (ssize_t)n : 0;      // (dup2 may have pointed it at a file meanwhile)
    const std::string o = s.filter.feed(p, n);
    return all(o.data(), o.size()) ? (ssize_t)n : 0;
}
inline FILE* Open(int fd, bool err) {
    static Sink* sinks[2]; Sink*& s = sinks[err]; s = new Sink{ fd, Filter(err) };      // (used until the very end of the process)
    FILE* f = fopencookie(s, "w", cookie_io_functions_t{ nullptr, SinkWrite, nullptr, nullptr });
    if (!f) return nullptr;
    setvbuf(f, nullptr, err ? _IONBF : _IOLBF, err ? 0 : 1 << 14);
    return f;
}
#endif

inline void Install() {
#ifdef _WIN32
    rm_win_console_ignore_escapes();
#elif defined(__GLIBC__)
    static StdioBuf &out = *new StdioBuf(false), &err = *new StdioBuf(true);      // never destroyed: cout is flushed after static objects are gone
    if (isatty(1)) if (FILE* f = Open(1, false)) { fflush(stdout); std::cout.flush(); stdout = f; std::cout.rdbuf(&out); }
    if (isatty(2)) if (FILE* f = Open(2, true)) { fflush(stderr); stderr = f; std::cerr.rdbuf(&err); std::clog.rdbuf(&err); }
#endif
}

} // namespace termsafe
