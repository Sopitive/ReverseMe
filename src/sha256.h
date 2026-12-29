/* sha256.h — vendored public-domain SHA-256 (see sha256.c).
 *
 * This file is released into the PUBLIC DOMAIN. No warranty is implied.
 *
 * Provides:
 *   C core   : rm_sha256_ctx / rm_sha256_init / rm_sha256_update / rm_sha256_final
 *   C++ sugar: std::string rm_sha256_hex(const void* data, size_t len)
 *              std::string rm_sha256_hex_file(const char* path)
 *
 * The C core lives in sha256.c so it can be compiled by a C compiler; the C++
 * helpers are header-only (inline) so any .cpp that includes this header gets
 * them without a separate translation unit.
 */
#ifndef RM_SHA256_H
#define RM_SHA256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct rm_sha256_ctx {
    uint32_t state[8];   /* intermediate hash H0..H7           */
    uint64_t bitlen;     /* total message length in bits       */
    uint8_t  buf[64];    /* partial 512-bit block               */
    size_t   buflen;     /* bytes currently buffered (0..63)    */
} rm_sha256_ctx;

void rm_sha256_init(rm_sha256_ctx* c);
void rm_sha256_update(rm_sha256_ctx* c, const void* data, size_t len);
/* Writes the 32-byte big-endian digest to out[32]; ctx is consumed. */
void rm_sha256_final(rm_sha256_ctx* c, uint8_t out[32]);

#ifdef __cplusplus
} /* extern "C" */

#include <string>
#include <cstdio>
#include <cstring>

/* Lowercase-hex SHA-256 of an in-memory buffer. */
inline std::string rm_sha256_hex(const void* data, size_t len) {
    rm_sha256_ctx c;
    rm_sha256_init(&c);
    rm_sha256_update(&c, data, len);
    uint8_t dig[32];
    rm_sha256_final(&c, dig);
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (int i = 0; i < 32; ++i) { out += hex[dig[i] >> 4]; out += hex[dig[i] & 15]; }
    return out;
}

/* Lowercase-hex SHA-256 of a file's full contents, streamed in 1 MiB chunks.
 * Returns "" if the file cannot be opened. */
inline std::string rm_sha256_hex_file_raw(const char* path) {
    if (!path) return std::string();
    std::FILE* f = std::fopen(path, "rb");
    if (!f) return std::string();
    rm_sha256_ctx c;
    rm_sha256_init(&c);
    std::string buf;
    buf.resize(1u << 20);
    for (;;) {
        size_t got = std::fread(&buf[0], 1, buf.size(), f);
        if (got) rm_sha256_update(&c, buf.data(), got);
        if (got < buf.size()) break;   /* EOF or error */
    }
    bool ok = (std::ferror(f) == 0);
    std::fclose(f);
    if (!ok) return std::string();
    uint8_t dig[32];
    rm_sha256_final(&c, dig);
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (int i = 0; i < 32; ++i) { out += hex[dig[i] >> 4]; out += hex[dig[i] & 15]; }
    return out;
}

#if !defined(_WIN32)
#include <fcntl.h>
#include <map>
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>

/* Set by the program once the cache directory is known (main.cpp): where the digest memo lives; unset: no file memo. */
inline std::string (*rm_sha256_memo_dir)() = nullptr;

/* rm_sha256_hex_file with a memo. A game binary is hashed by almost every command (the cache files are named by it) and the
 * hash of a 60 MB file takes about 0.15 s; the same file is also hashed several times by one command. The memo is keyed by the
 * path and validated against the file's size, mtime, ctime and inode -- ctime cannot be set, so a file changed in place never
 * matches, whatever its mtime says. In-process always; across processes in <cache dir>/shamemo.tsv when rm_sha256_memo_dir is set. */
inline std::string rm_sha256_hex_file(const char* path) {
    if (!path) return std::string();
    struct stat st;
    if (::stat(path, &st) != 0 || !S_ISREG(st.st_mode)) return rm_sha256_hex_file_raw(path);
    char key[160];
    std::snprintf(key, sizeof key, "%lld\t%lld.%09lld\t%lld.%09lld\t%llu", (long long)st.st_size, (long long)st.st_mtim.tv_sec, (long long)st.st_mtim.tv_nsec,
                  (long long)st.st_ctim.tv_sec, (long long)st.st_ctim.tv_nsec, (unsigned long long)st.st_ino);
    static std::mutex mu; static std::map<std::string, std::pair<std::string, std::string>> memo; static bool loaded = false;   // path -> (key, hex)
    std::lock_guard<std::mutex> lk(mu);
    std::string file;
    if (rm_sha256_memo_dir && !std::strpbrk(path, "\t\n")) { std::string d = rm_sha256_memo_dir(); if (!d.empty()) file = d + "/shamemo.tsv"; }
    if (!loaded && !file.empty()) {
        loaded = true;
        if (std::FILE* f = std::fopen(file.c_str(), "rb")) {
            std::string all; char b[4096]; size_t n;
            while ((n = std::fread(b, 1, sizeof b, f)) > 0) all.append(b, n);
            std::fclose(f);
            size_t a = 0, e;
            while ((e = all.find('\n', a)) != std::string::npos) {   // path \t size \t mtime \t ctime \t ino \t hex
                std::string l = all.substr(a, e - a); a = e + 1;
                size_t p0 = l.find('\t'); size_t pl = l.rfind('\t');
                if (p0 == std::string::npos || pl == p0 || l.size() - pl - 1 != 64) continue;
                memo[l.substr(0, p0)] = { l.substr(p0 + 1, pl - p0 - 1), l.substr(pl + 1) };
            }
        }
    }
    auto it = memo.find(path);
    if (it != memo.end() && it->second.first == key) return it->second.second;
    std::string hex = rm_sha256_hex_file_raw(path);
    if (hex.size() != 64) return hex;
    memo[path] = { key, hex };
    if (!file.empty()) {
        int fd = ::open(file.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd >= 0) { std::string l = std::string(path) + "\t" + key + "\t" + hex + "\n"; ssize_t w = ::write(fd, l.data(), l.size()); (void)w; ::close(fd); }
    }
    return hex;
}
#else
inline std::string rm_sha256_hex_file(const char* path) { return rm_sha256_hex_file_raw(path); }
#endif
#endif /* __cplusplus */

#endif /* RM_SHA256_H */
