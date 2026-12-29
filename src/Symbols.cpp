// Symbols.cpp
// ReverseMe.exe `symbols` verb — query the pre-analyzed Halo symbol corpora
// (E:\HaloSourceCorpora\*.jsonl, one JSON record per function per line).
//
// WHY: those corpora carry REAL SYMBOL NAMES for builds whose RVAs differ from
// whatever binary we happen to be reversing, but whose names / strings /
// assertion text / call graph transfer directly. Before this verb the only way
// to query them was hand-rolled PowerShell + ConvertFrom-Json on a 437 MB file
// per invocation. This makes it a first-class, indexed, sub-second query.
//
// Design notes:
//   * Files are up to 437 MB, so NOTHING loads the whole file. Everything is a
//     buffered streaming line scan, and name/addr queries answer straight out
//     of an on-disk index (<corpus>.rmidx) without touching the .jsonl at all
//     except for a seek+read of the matching lines.
//   * JSON is parsed ONLY for records that already matched a cheap substring
//     test, using a small hand-rolled parser (no new dependency; records are
//     single-line, which makes this trivial).
//   * Malformed lines are skipped, never fatal.

// Linux port (F3): this TU carried no dbghelp/UnDecorateSymbolName use and no
// Windows fixed-width types — the only Windows dependencies were <windows.h>
// itself and the MSVC-only _dupenv_s. windows.h is dropped; _dupenv_s is
// replaced by the portable rm_dupenv() helper below. rm_demangle.h is included
// so the `symbols` verb links against the same rm_undecorate() the rest of the
// port uses (Symbols.cpp itself does not currently call it).
#include "Cli.h"
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
#include "rm_config.h"
#include "rm_demangle.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>   // getenv, malloc, free (portable replacement for _dupenv_s)
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <regex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace fs = std::filesystem;

// memmem is not in the MSVC CRT; the trivial equivalent lives at the bottom.
static const void* memmem_compat(const void* hay, size_t hayLen, const void* needle, size_t needleLen);

// Portable stand-in for MSVC's _dupenv_s: returns a malloc'd copy of the named
// environment variable (freed by the caller with free()), or nullptr if unset.
// Semantics match the way the old code used _dupenv_s: success => non-null.
static char* rm_dupenv(const char* name) {
    const char* v = std::getenv(name);
    if (!v) return nullptr;
    size_t n = std::strlen(v) + 1;
    char* out = (char*)std::malloc(n);
    if (out) std::memcpy(out, v, n);
    return out;
}

namespace {

// ---------------------------------------------------------------------------
// tiny helpers
// ---------------------------------------------------------------------------

std::string ToLower(std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

// Case-insensitive substring search over a raw buffer, no allocation.
// Used as the hot-path prefilter over 400 MB of text.
bool CiContains(const char* hay, size_t hayLen, const std::string& needleLower) {
    const size_t n = needleLower.size();
    if (n == 0) return true;
    if (hayLen < n) return false;
    const char first = needleLower[0];
    const size_t last = hayLen - n;
    for (size_t i = 0; i <= last; ++i) {
        if ((char)std::tolower((unsigned char)hay[i]) != first) continue;
        size_t j = 1;
        for (; j < n; ++j)
            if ((char)std::tolower((unsigned char)hay[i + j]) != needleLower[j]) break;
        if (j == n) return true;
    }
    return false;
}

bool CiContains(const std::string& hay, const std::string& needleLower) {
    return CiContains(hay.data(), hay.size(), needleLower);
}

// Normalize an address token ("0x140CA0520", "140ca0520") to canonical lowercase
// hex with no leading zeros, so index lookups are representation-independent.
std::string NormAddr(const std::string& in) {
    std::string s = ToLower(in);
    if (s.size() > 2 && s[0] == '0' && s[1] == 'x') s = s.substr(2);
    size_t i = 0;
    while (i + 1 < s.size() && s[i] == '0') ++i;
    return s.substr(i);
}

bool LooksLikeAddr(const std::string& s) {
    if (s.size() < 3) return false;
    size_t i = (s.size() > 2 && (s[0] == '0') && (s[1] == 'x' || s[1] == 'X')) ? 2 : 0;
    if (i == 0) return false;   // require an explicit 0x so real names never collide
    if (i >= s.size()) return false;
    for (; i < s.size(); ++i)
        if (!std::isxdigit((unsigned char)s[i])) return false;
    return true;
}

std::string HumanSize(uint64_t bytes) {
    char b[64];
    if (bytes >= (1ull << 30)) snprintf(b, sizeof b, "%.1f GB", bytes / 1073741824.0);
    else if (bytes >= (1ull << 20)) snprintf(b, sizeof b, "%.0f MB", bytes / 1048576.0);
    else if (bytes >= (1ull << 10)) snprintf(b, sizeof b, "%.0f KB", bytes / 1024.0);
    else snprintf(b, sizeof b, "%llu B", (unsigned long long)bytes);
    return b;
}

// ---------------------------------------------------------------------------
// minimal single-line JSON value parser
// ---------------------------------------------------------------------------

struct JVal {
    enum class T { Null, Bool, Num, Str, Arr, Obj } t = T::Null;
    bool b = false;
    double num = 0;
    std::string str;
    std::vector<JVal> arr;
    std::vector<std::pair<std::string, JVal>> obj;

    // JVal is self-referential (obj holds pair<string,JVal>). Under libstdc++'s
    // stricter C++20 headers the implicitly-generated destructor would be
    // synthesized here, while JVal is still incomplete, and instantiate
    // is_trivially_destructible<pair<string,JVal>> on an incomplete type (hard
    // error on clang++/gcc 16). Declaring these special members and defaulting
    // them out-of-line (below, where JVal is complete) defers that synthesis.
    // The default constructor must also be user-declared: clang otherwise
    // evaluates std::pair's conditional-explicit specifier via
    // __is_implicitly_default_constructible<JVal> on the incomplete type.
    JVal();
    ~JVal();
    JVal(const JVal&);
    JVal(JVal&&) noexcept;
    JVal& operator=(const JVal&);
    JVal& operator=(JVal&&) noexcept;

    const JVal* get(const char* key) const {
        if (t != T::Obj) return nullptr;
        for (auto& kv : obj) if (kv.first == key) return &kv.second;
        return nullptr;
    }
    std::string s(const char* key) const {
        const JVal* v = get(key);
        if (!v) return {};
        if (v->t == T::Str) return v->str;
        if (v->t == T::Num) {
            char b2[32]; snprintf(b2, sizeof b2, "%lld", (long long)v->num); return b2;
        }
        if (v->t == T::Bool) return v->b ? "true" : "false";
        return {};
    }
    long long i(const char* key) const {
        const JVal* v = get(key);
        if (!v) return 0;
        if (v->t == T::Num) return (long long)v->num;
        if (v->t == T::Str) { try { return std::stoll(v->str); } catch (...) { return 0; } }
        return 0;
    }
    // Flatten an array field to strings: string elements verbatim, object
    // elements via `objKey` (e.g. calls[] -> .target_name).
    std::vector<std::string> strArray(const char* key, const char* objKey = nullptr) const {
        std::vector<std::string> out;
        const JVal* v = get(key);
        if (!v || v->t != T::Arr) return out;
        for (auto& e : v->arr) {
            if (e.t == T::Str) out.push_back(e.str);
            else if (e.t == T::Obj && objKey) { const JVal* k = e.get(objKey); if (k && k->t == T::Str) out.push_back(k->str); }
        }
        return out;
    }
};

// Defaulted here, where JVal is a complete type (see the special-member
// declarations above), so no member trait is instantiated on an incomplete JVal.
inline JVal::JVal() = default;
inline JVal::~JVal() = default;
inline JVal::JVal(const JVal&) = default;
inline JVal::JVal(JVal&&) noexcept = default;
inline JVal& JVal::operator=(const JVal&) = default;
inline JVal& JVal::operator=(JVal&&) noexcept = default;

class JParser {
public:
    JParser(const char* p, size_t n) : p_(p), e_(p + n) {}
    bool parse(JVal& out) { ws(); return value(out) && true; }
private:
    const char* p_; const char* e_;
    void ws() { while (p_ < e_ && (*p_ == ' ' || *p_ == '\t' || *p_ == '\r' || *p_ == '\n')) ++p_; }
    bool lit(const char* s) { size_t n = strlen(s); if ((size_t)(e_ - p_) < n || memcmp(p_, s, n)) return false; p_ += n; return true; }

    bool str(std::string& out) {
        if (p_ >= e_ || *p_ != '"') return false;
        ++p_;
        while (p_ < e_) {
            char c = *p_++;
            if (c == '"') return true;
            if (c != '\\') { out.push_back(c); continue; }
            if (p_ >= e_) return false;
            char esc = *p_++;
            switch (esc) {
                case 'n': out.push_back('\n'); break;
                case 't': out.push_back('\t'); break;
                case 'r': out.push_back('\r'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'u': {
                    if ((size_t)(e_ - p_) < 4) return false;
                    unsigned cp = 0;
                    for (int k = 0; k < 4; ++k) {
                        char h = *p_++; cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= (unsigned)(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= (unsigned)(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= (unsigned)(h - 'A' + 10);
                        else return false;
                    }
                    // UTF-8 encode (surrogate pairs are passed through as-is; the
                    // corpora are effectively ASCII so this never matters in practice).
                    if (cp < 0x80) out.push_back((char)cp);
                    else if (cp < 0x800) { out.push_back((char)(0xC0 | (cp >> 6))); out.push_back((char)(0x80 | (cp & 0x3F))); }
                    else { out.push_back((char)(0xE0 | (cp >> 12))); out.push_back((char)(0x80 | ((cp >> 6) & 0x3F))); out.push_back((char)(0x80 | (cp & 0x3F))); }
                    break;
                }
                default: out.push_back(esc); break;
            }
        }
        return false;
    }

    bool value(JVal& out) {
        ws();
        if (p_ >= e_) return false;
        char c = *p_;
        if (c == '"') { out.t = JVal::T::Str; return str(out.str); }
        if (c == '{') {
            ++p_; out.t = JVal::T::Obj; ws();
            if (p_ < e_ && *p_ == '}') { ++p_; return true; }
            while (p_ < e_) {
                ws(); std::string k;
                if (!str(k)) return false;
                ws(); if (p_ >= e_ || *p_ != ':') return false; ++p_;
                JVal v; if (!value(v)) return false;
                out.obj.emplace_back(std::move(k), std::move(v));
                ws(); if (p_ >= e_) return false;
                if (*p_ == ',') { ++p_; continue; }
                if (*p_ == '}') { ++p_; return true; }
                return false;
            }
            return false;
        }
        if (c == '[') {
            ++p_; out.t = JVal::T::Arr; ws();
            if (p_ < e_ && *p_ == ']') { ++p_; return true; }
            while (p_ < e_) {
                JVal v; if (!value(v)) return false;
                out.arr.push_back(std::move(v));
                ws(); if (p_ >= e_) return false;
                if (*p_ == ',') { ++p_; continue; }
                if (*p_ == ']') { ++p_; return true; }
                return false;
            }
            return false;
        }
        if (c == 't') { if (!lit("true")) return false;  out.t = JVal::T::Bool; out.b = true;  return true; }
        if (c == 'f') { if (!lit("false")) return false; out.t = JVal::T::Bool; out.b = false; return true; }
        if (c == 'n') { if (!lit("null")) return false;  out.t = JVal::T::Null; return true; }
        {
            const char* start = p_;
            if (p_ < e_ && (*p_ == '-' || *p_ == '+')) ++p_;
            while (p_ < e_ && (std::isdigit((unsigned char)*p_) || *p_ == '.' || *p_ == 'e' || *p_ == 'E' || *p_ == '+' || *p_ == '-')) ++p_;
            if (p_ == start) return false;
            out.t = JVal::T::Num;
            out.num = strtod(std::string(start, p_ - start).c_str(), nullptr);
            return true;
        }
    }
};

bool ParseRecord(const char* line, size_t len, JVal& out) {
    JParser p(line, len);
    JVal v;
    if (!p.parse(v) || v.t != JVal::T::Obj) return false;
    out = std::move(v);
    return true;
}

// Cheap extraction of  "key":"value"  from a raw line without a full parse.
// Returns false if the key isn't present as a top-level-looking string field.
bool RawField(const char* line, size_t len, const char* key, std::string& out) {
    std::string pat = std::string("\"") + key + "\":\"";
    const char* hit = (const char*)memmem_compat(line, len, pat.data(), pat.size());
    if (!hit) return false;
    const char* p = hit + pat.size();
    const char* e = line + len;
    out.clear();
    while (p < e && *p != '"') {
        if (*p == '\\' && p + 1 < e) { out.push_back(p[1]); p += 2; continue; }
        out.push_back(*p++);
    }
    return p < e;
}

// ---------------------------------------------------------------------------
// buffered line scanner over a huge file
// ---------------------------------------------------------------------------

class LineScanner {
public:
    explicit LineScanner(const fs::path& path) : f_(path, std::ios::binary) {}
    bool ok() const { return (bool)f_; }

    // cb(line, len, offset) -> false to stop early
    template <typename F>
    void each(F&& cb) {
        std::vector<char> buf(1 << 22);   // 4 MB reads
        std::string carry;
        uint64_t base = 0;                // file offset of buf[0]
        uint64_t carryOff = 0;
        while (f_) {
            f_.read(buf.data(), (std::streamsize)buf.size());
            std::streamsize got = f_.gcount();
            if (got <= 0) break;
            size_t start = 0;
            for (size_t i = 0; i < (size_t)got; ++i) {
                if (buf[i] != '\n') continue;
                size_t lineLen = i - start;
                if (!carry.empty()) {
                    carry.append(buf.data() + start, lineLen);
                    while (!carry.empty() && (carry.back() == '\r')) carry.pop_back();
                    if (!cb(carry.data(), carry.size(), carryOff)) return;
                    carry.clear();
                } else {
                    while (lineLen && buf[start + lineLen - 1] == '\r') --lineLen;
                    if (!cb(buf.data() + start, lineLen, base + start)) return;
                }
                start = i + 1;
            }
            if (start < (size_t)got) {
                if (carry.empty()) carryOff = base + start;
                carry.append(buf.data() + start, (size_t)got - start);
            }
            base += (uint64_t)got;
        }
        if (!carry.empty()) {
            while (!carry.empty() && carry.back() == '\r') carry.pop_back();
            cb(carry.data(), carry.size(), carryOff);
        }
    }

private:
    std::ifstream f_;
};

// Read exactly one line starting at `off`.
bool ReadLineAt(const fs::path& path, uint64_t off, std::string& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg((std::streamoff)off);
    if (!std::getline(f, out)) return false;
    while (!out.empty() && out.back() == '\r') out.pop_back();
    return true;
}

// ---------------------------------------------------------------------------
// corpus resolution
// ---------------------------------------------------------------------------

std::vector<fs::path> SearchDirs() {
    std::vector<fs::path> dirs;
    char* env = rm_dupenv("REVERSEME_SYMBOL_DIRS");
    if (env) {
        std::string s(env); free(env);
        size_t start = 0;
        while (start <= s.size()) {
            size_t sep = s.find(';', start);
            std::string one = s.substr(start, sep == std::string::npos ? std::string::npos : sep - start);
            if (!one.empty()) dirs.emplace_back(one);
            if (sep == std::string::npos) break;
            start = sep + 1;
        }
    }
    if (dirs.empty()) {
        // Default: the per-user data dir -- $XDG_DATA_HOME/ReverseMe/symbols, else
        // ~/.local/share/ReverseMe/symbols (Windows: %LOCALAPPDATA%\ReverseMe\symbols,
        // via the XDG mapping in compat/win). Point REVERSEME_SYMBOL_DIRS at an
        // existing corpus instead of relying on this default.
        std::string data;
        if (const char* x = getenv("XDG_DATA_HOME"); x && *x) data = x;
        else if (const char* h = getenv("HOME"); h && *h) data = std::string(h) + "/.local/share";
        dirs.emplace_back(data.empty() ? fs::path("symbols") : fs::path(data) / "ReverseMe" / "symbols");
    }
    return dirs;
}

struct CorpusFile { std::string stem; fs::path path; uint64_t size = 0; };

std::vector<CorpusFile> DiscoverCorpora() {
    std::vector<CorpusFile> out;
    for (auto& d : SearchDirs()) {
        std::error_code ec;
        if (!fs::is_directory(d, ec)) continue;
        for (auto& e : fs::directory_iterator(d, ec)) {
            if (ec) break;
            if (!e.is_regular_file(ec)) continue;
            if (ToLower(e.path().extension().string()) != ".jsonl") continue;
            // Only the analysis corpora — the dir also holds training-row dumps.
            std::string stem = e.path().stem().string();
            if (ToLower(stem).find("_components") == std::string::npos) continue;
            out.push_back({ stem, e.path(), (uint64_t)e.file_size(ec) });
        }
    }
    std::sort(out.begin(), out.end(), [](const CorpusFile& a, const CorpusFile& b) { return a.stem < b.stem; });
    return out;
}

// <corpus> is either a full path to a .jsonl or a bare tag ("reach", "mcc", ...).
// Tag matching prefers an exact stem match, then "<tag>_components", then any
// stem containing the tag.
bool ResolveCorpus(const std::string& spec, fs::path& out, std::string& err) {
    std::error_code ec;
    if (spec.find('\\') != std::string::npos || spec.find('/') != std::string::npos ||
        ToLower(fs::path(spec).extension().string()) == ".jsonl") {
        fs::path p(spec);
        if (fs::is_regular_file(p, ec)) { out = p; return true; }
        err = "no such corpus file: " + spec;
        return false;
    }

    const std::string tag = ToLower(spec);
    auto all = DiscoverCorpora();
    if (all.empty()) { err = "no *_components.jsonl corpora found (set REVERSEME_SYMBOL_DIRS)"; return false; }

    const CorpusFile* best = nullptr;
    int bestScore = -1;
    for (auto& c : all) {
        const std::string s = ToLower(c.stem);
        int score = -1;
        if (s == tag) score = 100;
        else if (s == tag + "_components") score = 90;
        else if (s.rfind(tag + "_", 0) == 0) score = 80 - (int)std::min<size_t>(s.size(), 60);
        else if (s.find(tag) != std::string::npos) score = 40 - (int)std::min<size_t>(s.size(), 30);
        if (score > bestScore) { bestScore = score; best = &c; }
    }
    if (!best || bestScore < 0) { err = "no corpus matching tag '" + spec + "'"; return false; }
    out = best->path;
    return true;
}

// ---------------------------------------------------------------------------
// on-disk index:  name -> file offset,  addr -> file offset
// ---------------------------------------------------------------------------

constexpr char kIdxMagic[8] = { 'R','M','S','Y','M','I','D','X' };
constexpr uint32_t kIdxVersion = 1;

struct IdxHeader {
    char     magic[8];
    uint32_t version;
    uint32_t reserved;
    uint64_t srcSize;
    uint64_t srcMtime;
    uint64_t recordCount;
};

struct Index {
    std::vector<std::string> names;    // parallel arrays, record order
    std::vector<std::string> addrs;    // normalized
    std::vector<uint64_t>    offsets;
    std::unordered_map<std::string, size_t> byName;      // lowercase name -> slot
    std::unordered_map<std::string, size_t> byAddr;      // normalized addr -> slot
    void buildMaps() {
        byName.reserve(names.size() * 2);
        byAddr.reserve(addrs.size() * 2);
        for (size_t i = 0; i < names.size(); ++i) {
            byName.emplace(ToLower(names[i]), i);
            byAddr.emplace(addrs[i], i);
        }
    }
};

uint64_t MtimeOf(const fs::path& p) {
    std::error_code ec;
    auto t = fs::last_write_time(p, ec);
    if (ec) return 0;
    return (uint64_t)t.time_since_epoch().count();
}

fs::path IndexPathFor(const fs::path& corpus) {
    fs::path side = corpus;
    side += ".rmidx";
    // Prefer next to the corpus; fall back to LOCALAPPDATA when that dir is
    // read-only (network share / mounted image).
    {
        std::error_code ec;
        if (fs::exists(side, ec)) return side;
        std::ofstream probe(side, std::ios::binary | std::ios::app);
        if (probe) { probe.close(); return side; }
    }
    char* env = rm_dupenv("LOCALAPPDATA");
    fs::path dir = ".";
    if (env) { dir = env; free(env); }
    dir /= "ReverseMe"; dir /= "symidx";
    std::error_code ec; fs::create_directories(dir, ec);
    return dir / (corpus.stem().string() + ".rmidx");
}

void WriteStr(std::ofstream& f, const std::string& s) {
    uint32_t n = (uint32_t)s.size();
    f.write((const char*)&n, sizeof n);
    f.write(s.data(), (std::streamsize)n);
}
bool ReadStr(std::ifstream& f, std::string& s) {
    uint32_t n = 0;
    if (!f.read((char*)&n, sizeof n)) return false;
    if (n > (1u << 20)) return false;
    s.assign(n, '\0');
    return n == 0 || (bool)f.read(&s[0], n);
}

bool LoadIndex(const fs::path& idxPath, const fs::path& corpus, Index& out) {
    std::ifstream f(idxPath, std::ios::binary);
    if (!f) return false;
    IdxHeader h{};
    if (!f.read((char*)&h, sizeof h)) return false;
    if (memcmp(h.magic, kIdxMagic, 8) != 0 || h.version != kIdxVersion) return false;
    std::error_code ec;
    if (h.srcSize != (uint64_t)fs::file_size(corpus, ec) || h.srcMtime != MtimeOf(corpus)) return false;
    out.names.resize((size_t)h.recordCount);
    out.addrs.resize((size_t)h.recordCount);
    out.offsets.resize((size_t)h.recordCount);
    for (uint64_t i = 0; i < h.recordCount; ++i) {
        if (!ReadStr(f, out.names[(size_t)i]) || !ReadStr(f, out.addrs[(size_t)i])) return false;
        if (!f.read((char*)&out.offsets[(size_t)i], sizeof(uint64_t))) return false;
    }
    return true;
}

bool BuildIndex(const fs::path& corpus, const fs::path& idxPath, Index& out) {
    std::fprintf(stderr, "[symbols] building index for %s ...\n", corpus.filename().string().c_str());
    LineScanner sc(corpus);
    if (!sc.ok()) return false;
    std::string name, addr;
    sc.each([&](const char* line, size_t len, uint64_t off) {
        if (len < 8) return true;
        if (!RawField(line, len, "name", name)) return true;
        RawField(line, len, "addr", addr);
        out.names.push_back(name);
        out.addrs.push_back(NormAddr(addr));
        out.offsets.push_back(off);
        addr.clear();
        return true;
    });

    std::error_code ec;
    IdxHeader h{};
    memcpy(h.magic, kIdxMagic, 8);
    h.version = kIdxVersion;
    h.srcSize = (uint64_t)fs::file_size(corpus, ec);
    h.srcMtime = MtimeOf(corpus);
    h.recordCount = out.names.size();
    std::ofstream f(idxPath, std::ios::binary | std::ios::trunc);
    if (f) {
        f.write((const char*)&h, sizeof h);
        for (size_t i = 0; i < out.names.size(); ++i) {
            WriteStr(f, out.names[i]);
            WriteStr(f, out.addrs[i]);
            f.write((const char*)&out.offsets[i], sizeof(uint64_t));
        }
        if (!f) std::fprintf(stderr, "[symbols] warning: index write failed (%s)\n", idxPath.string().c_str());
    } else {
        std::fprintf(stderr, "[symbols] warning: could not open index for write (%s)\n", idxPath.string().c_str());
    }
    std::fprintf(stderr, "[symbols] indexed %llu records\n", (unsigned long long)out.names.size());
    return true;
}

bool GetIndex(const fs::path& corpus, Index& out) {
    fs::path idxPath = IndexPathFor(corpus);
    if (LoadIndex(idxPath, corpus, out)) { out.buildMaps(); return true; }
    out = Index{};
    if (!BuildIndex(corpus, idxPath, out)) return false;
    out.buildMaps();
    return true;
}

// ---------------------------------------------------------------------------
// record formatting
// ---------------------------------------------------------------------------

const char* kCallNoise[] = { "__security_check_cookie", "_alloca_probe", "memset", "memcpy", "memcmp" };

bool IsNoiseCall(const std::string& n) {
    for (const char* c : kCallNoise) if (n == c) return true;
    return false;
}

bool IsPlaceholderString(const std::string& s) {
    return s == "UNKNOWN" || s == "EMPTY" || s.empty();
}

// "PTR_s_session->is_host()_1419cd0f8" -> "session->is_host()"
std::vector<std::string> DecodeAsserts(const std::vector<std::string>& labels) {
    static const std::regex re(R"(^PTR_s_(.+?)_1[0-9a-f]{6,}$)", std::regex::ECMAScript);
    std::vector<std::string> out;
    for (auto& l : labels) {
        std::smatch m;
        if (std::regex_match(l, m, re)) out.push_back(m[1].str());
    }
    return out;
}

std::string JsonEscape(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if ((unsigned char)c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
                else o.push_back(c);
        }
    }
    return o;
}

struct ShowOpts { bool allStrings = false; bool mem = false; };

void PrintRecord(const JVal& r, const ShowOpts& o) {
    const std::string name = r.s("name");
    const std::string addr = r.s("addr");
    printf("### %s  %s  [%lld insns, %lld bbs, %lld params]\n",
           name.c_str(), addr.c_str(), r.i("insn_count"), r.i("bb_count"), r.i("param_count"));

    const std::string cls = r.s("class_name");
    if (!cls.empty())
        printf("   CLASS:  %s (size %lld)\n", cls.c_str(), r.i("class_size"));

    for (auto& s : r.strArray("strings")) {
        if (!o.allStrings && IsPlaceholderString(s)) continue;
        printf("   STR:    %s\n", s.c_str());
    }

    for (auto& a : DecodeAsserts(r.strArray("global_labels")))
        printf("   ASSERT: %s\n", a.c_str());

    {
        std::vector<std::string> seen;
        for (auto& t : r.strArray("calls", "target_name")) {
            if (IsNoiseCall(t)) continue;
            if (std::find(seen.begin(), seen.end(), t) != seen.end()) continue;
            seen.push_back(t);
        }
        if (!seen.empty()) {
            printf("   CALLS:  ");
            for (size_t i = 0; i < seen.size(); ++i) printf("%s%s", i ? ", " : "", seen[i].c_str());
            printf("\n");
        }
        const JVal* vc = r.get("vcalls");
        if (vc && vc->t == JVal::T::Arr && !vc->arr.empty())
            printf("   VCALLS: %zu virtual call site(s)\n", vc->arr.size());
    }

    {
        auto callers = r.strArray("callers_named");
        if (!callers.empty()) {
            printf("   CALLERS: ");
            for (size_t i = 0; i < callers.size(); ++i) printf("%s%s", i ? ", " : "", callers[i].c_str());
            printf("   (caller_count %lld)\n", r.i("caller_count"));
        }
    }

    {
        auto imm = r.strArray("imm_consts");
        if (!imm.empty()) {
            printf("   IMM:    ");
            for (size_t i = 0; i < imm.size(); ++i) printf("%s%s", i ? " " : "", imm[i].c_str());
            printf("\n");
        }
    }

    if (o.mem) {
        auto dumpMem = [&](const char* key, const char* label) {
            const JVal* v = r.get(key);
            if (!v || v->t != JVal::T::Arr || v->arr.empty()) return;
            printf("   %s: ", label);
            size_t n = 0;
            for (auto& e : v->arr) {
                if (e.t != JVal::T::Obj) continue;
                printf("%s%s+%s", n++ ? " " : "", e.s("base").c_str(), e.s("disp").c_str());
            }
            printf("\n");
        };
        dumpMem("reads", "READS ");
        dumpMem("writes", "WRITES");
    }
}

// ---------------------------------------------------------------------------
// scanning primitives shared by the subcommands
// ---------------------------------------------------------------------------

struct Matcher {
    bool useRegex = false;
    bool exact = false;
    std::string patLower;
    std::string pat;
    std::regex re;

    bool init(const std::string& p, bool regexMode, bool exactMode, std::string& err) {
        pat = p; patLower = ToLower(p); useRegex = regexMode; exact = exactMode;
        if (useRegex) {
            try { re = std::regex(p, std::regex::ECMAScript | std::regex::icase); }
            catch (const std::exception& e) { err = std::string("bad regex: ") + e.what(); return false; }
        }
        return true;
    }
    bool match(const std::string& s) const {
        if (useRegex) return std::regex_search(s, re);
        if (exact) return ToLower(s) == patLower;
        return CiContains(s, patLower);
    }
    // Cheap whole-line prefilter (avoids parsing 400 MB of JSON).
    bool prefilter(const char* line, size_t len) const {
        if (useRegex) return true;   // can't cheaply prefilter; regex runs on the line below
        return CiContains(line, len, patLower);
    }
};

bool FetchByKey(const fs::path& corpus, const Index& idx, const std::string& key, JVal& out, std::string& raw) {
    size_t slot = SIZE_MAX;
    if (LooksLikeAddr(key)) {
        auto it = idx.byAddr.find(NormAddr(key));
        if (it != idx.byAddr.end()) slot = it->second;
    }
    if (slot == SIZE_MAX) {
        auto it = idx.byName.find(ToLower(key));
        if (it != idx.byName.end()) slot = it->second;
    }
    if (slot == SIZE_MAX) return false;
    if (!ReadLineAt(corpus, idx.offsets[slot], raw)) return false;
    return ParseRecord(raw.data(), raw.size(), out);
}

// ---------------------------------------------------------------------------
// subcommands
// ---------------------------------------------------------------------------

struct Flags {
    bool regex = false;
    bool exact = false;
    bool json = false;
    bool allStrings = false;
    bool mem = false;
    bool inbound = false;      // tree --in
    int  max = 200;
    int  depth = 3;
    std::string in = "all";    // grep --in
};

int CmdList(const Flags& fl) {
    auto all = DiscoverCorpora();
    if (fl.json) {
        printf("[\n");
        for (size_t i = 0; i < all.size(); ++i)
            printf("  {\"name\":\"%s\",\"path\":\"%s\",\"size_bytes\":%llu}%s\n",
                   JsonEscape(all[i].stem).c_str(), JsonEscape(all[i].path.string()).c_str(),
                   (unsigned long long)all[i].size, i + 1 < all.size() ? "," : "");
        printf("]\n");
        return 0;
    }
    printf("// symbol corpora  (override dir with REVERSEME_SYMBOL_DIRS)\n");
    if (all.empty()) { printf("   (none found)\n"); return 1; }
    printf("%-34s %10s %10s  %s\n", "CORPUS", "SIZE", "RECORDS", "PATH");
    for (auto& c : all) {
        // Record count is only reported when an index already exists — counting
        // lines in a 437 MB file just to render `list` would defeat the point.
        std::string recs = "-";
        fs::path ip = c.path; ip += ".rmidx";
        std::error_code ec;
        if (!fs::exists(ip, ec)) {
            char* env = rm_dupenv("LOCALAPPDATA");
            if (env) {
                ip = fs::path(env) / "ReverseMe" / "symidx" / (c.path.stem().string() + ".rmidx");
                free(env);
            }
        }
        if (fs::exists(ip, ec)) {
            std::ifstream f(ip, std::ios::binary);
            IdxHeader h{};
            if (f.read((char*)&h, sizeof h) && memcmp(h.magic, kIdxMagic, 8) == 0 &&
                h.srcSize == c.size && h.srcMtime == MtimeOf(c.path))
                recs = std::to_string(h.recordCount);
        }
        // Show the short tag so users know what to type.
        std::string tag = c.stem;
        size_t cut = tag.find("_components");
        if (cut != std::string::npos) tag = tag.substr(0, cut);
        printf("%-34s %10s %10s  %s\n", tag.c_str(), HumanSize(c.size).c_str(), recs.c_str(), c.path.string().c_str());
    }
    return 0;
}

int CmdFind(const fs::path& corpus, const std::string& pattern, const Flags& fl) {
    Index idx;
    if (!GetIndex(corpus, idx)) { std::fprintf(stderr, "[symbols] cannot read corpus\n"); return 2; }
    Matcher m; std::string err;
    if (!m.init(pattern, fl.regex, fl.exact, err)) { std::fprintf(stderr, "[symbols] %s\n", err.c_str()); return 2; }

    std::vector<size_t> hits;
    for (size_t i = 0; i < idx.names.size() && (int)hits.size() < fl.max; ++i)
        if (m.match(idx.names[i])) hits.push_back(i);

    if (fl.json) {
        printf("[\n");
        for (size_t k = 0; k < hits.size(); ++k) {
            std::string raw; JVal r;
            if (!ReadLineAt(corpus, idx.offsets[hits[k]], raw) || !ParseRecord(raw.data(), raw.size(), r)) continue;
            printf("  {\"name\":\"%s\",\"addr\":\"%s\",\"insn_count\":%lld,\"bb_count\":%lld}%s\n",
                   JsonEscape(r.s("name")).c_str(), JsonEscape(r.s("addr")).c_str(),
                   r.i("insn_count"), r.i("bb_count"), k + 1 < hits.size() ? "," : "");
        }
        printf("]\n");
        return hits.empty() ? 1 : 0;
    }

    printf("// symbols find  %s  \"%s\"  -> %zu match(es)\n", corpus.stem().string().c_str(), pattern.c_str(), hits.size());
    printf("%-64s %-13s %8s %6s\n", "NAME", "ADDR", "INSNS", "BBS");
    for (size_t slot : hits) {
        std::string raw; JVal r;
        long long insns = 0, bbs = 0;
        if (ReadLineAt(corpus, idx.offsets[slot], raw) && ParseRecord(raw.data(), raw.size(), r)) {
            insns = r.i("insn_count"); bbs = r.i("bb_count");
        }
        printf("%-64s 0x%-11s %8lld %6lld\n", idx.names[slot].c_str(), ToLower(idx.addrs[slot]).c_str(), insns, bbs);
    }
    if ((int)hits.size() >= fl.max) printf("   ... capped at --max %d\n", fl.max);
    return hits.empty() ? 1 : 0;
}

int CmdShow(const fs::path& corpus, const std::vector<std::string>& keys, const Flags& fl) {
    Index idx;
    if (!GetIndex(corpus, idx)) { std::fprintf(stderr, "[symbols] cannot read corpus\n"); return 2; }
    ShowOpts o; o.allStrings = fl.allStrings; o.mem = fl.mem;
    int found = 0;
    if (fl.json) printf("[\n");
    for (size_t i = 0; i < keys.size(); ++i) {
        JVal r; std::string raw;
        if (!FetchByKey(corpus, idx, keys[i], r, raw)) {
            std::fprintf(stderr, "[symbols] not found in %s: %s\n", corpus.stem().string().c_str(), keys[i].c_str());
            continue;
        }
        ++found;
        if (fl.json) printf("  %s%s\n", raw.c_str(), i + 1 < keys.size() ? "," : "");
        else { if (found > 1) printf("\n"); PrintRecord(r, o); }
    }
    if (fl.json) printf("]\n");
    return found ? 0 : 1;
}

int CmdGrep(const fs::path& corpus, const std::string& pattern, const Flags& fl) {
    Matcher m; std::string err;
    if (!m.init(pattern, fl.regex, false, err)) { std::fprintf(stderr, "[symbols] %s\n", err.c_str()); return 2; }

    const bool wantStrings = (fl.in == "all" || fl.in == "strings");
    const bool wantLabels  = (fl.in == "all" || fl.in == "labels");
    const bool wantName    = (fl.in == "all" || fl.in == "name");
    if (!wantStrings && !wantLabels && !wantName) {
        std::fprintf(stderr, "[symbols] --in must be strings|labels|name|all\n");
        return 2;
    }

    LineScanner sc(corpus);
    if (!sc.ok()) { std::fprintf(stderr, "[symbols] cannot open %s\n", corpus.string().c_str()); return 2; }

    int hits = 0;
    bool firstJson = true;
    if (fl.json) printf("[\n");
    if (!fl.json)
        printf("// symbols grep  %s  \"%s\"  (--in %s)\n", corpus.stem().string().c_str(), pattern.c_str(), fl.in.c_str());

    sc.each([&](const char* line, size_t len, uint64_t) {
        if (hits >= fl.max) return false;
        if (!m.prefilter(line, len)) return true;
        JVal r;
        if (!ParseRecord(line, len, r)) return true;   // malformed line: skip silently

        std::vector<std::pair<std::string, std::string>> matched;   // (kind, text)
        if (wantName) { const std::string n = r.s("name"); if (m.match(n)) matched.emplace_back("NAME", n); }
        if (wantStrings) for (auto& s : r.strArray("strings")) { if (!fl.allStrings && IsPlaceholderString(s)) continue; if (m.match(s)) matched.emplace_back("STR", s); }
        if (wantLabels)  for (auto& l : r.strArray("global_labels")) if (m.match(l)) matched.emplace_back("LABEL", l);
        if (matched.empty()) return true;

        ++hits;
        if (fl.json) {
            printf("%s  {\"name\":\"%s\",\"addr\":\"%s\",\"matches\":[", firstJson ? "" : ",\n",
                   JsonEscape(r.s("name")).c_str(), JsonEscape(r.s("addr")).c_str());
            for (size_t i = 0; i < matched.size(); ++i)
                printf("%s{\"in\":\"%s\",\"text\":\"%s\"}", i ? "," : "",
                       matched[i].first.c_str(), JsonEscape(matched[i].second).c_str());
            printf("]}");
            firstJson = false;
        } else {
            printf("\n### %s  %s  [%lld insns, %lld bbs]\n", r.s("name").c_str(), r.s("addr").c_str(),
                   r.i("insn_count"), r.i("bb_count"));
            for (auto& mm : matched) printf("   %-6s %s\n", (mm.first + ":").c_str(), mm.second.c_str());
        }
        return true;
    });

    if (fl.json) printf("%s]\n", firstJson ? "" : "\n");
    else {
        printf("\n// %d match(es)%s\n", hits, hits >= fl.max ? " (capped at --max)" : "");
    }
    return hits ? 0 : 1;
}

// Does ANY record in this corpus carry a non-empty `callers_named`? Answers the only
// question that separates "this symbol has no callers" from "this corpus has no inbound
// edges at all". Bounded scan: the answer is yes as soon as one is seen, so the cost is
// paid only by corpora that genuinely lack the index.
bool CorpusHasAnyCallers(const fs::path& corpus) {
    std::ifstream f(corpus, std::ios::binary);
    if (!f) return false;
    std::string buf(1u << 20, '\0');
    std::string carry;
    const std::string needle = "\"callers_named\":[";
    while (f) {
        f.read(&buf[0], (std::streamsize)buf.size());
        std::streamsize got = f.gcount();
        if (got <= 0) break;
        std::string chunk = carry + buf.substr(0, (size_t)got);
        size_t p = 0;
        while ((p = chunk.find(needle, p)) != std::string::npos) {
            size_t q = p + needle.size();
            while (q < chunk.size() && (chunk[q] == ' ' || chunk[q] == '\n' || chunk[q] == '\r')) ++q;
            if (q < chunk.size() && chunk[q] != ']') return true;   // a populated array
            p = q;
        }
        carry = chunk.size() > needle.size() ? chunk.substr(chunk.size() - needle.size()) : chunk;
    }
    return false;
}

int CmdEdges(const fs::path& corpus, const std::string& name, bool callersMode, const Flags& fl) {
    Index idx;
    if (!GetIndex(corpus, idx)) { std::fprintf(stderr, "[symbols] cannot read corpus\n"); return 2; }
    JVal r; std::string raw;
    if (!FetchByKey(corpus, idx, name, r, raw)) {
        std::fprintf(stderr, "[symbols] not found in %s: %s\n", corpus.stem().string().c_str(), name.c_str());
        return 1;
    }
    std::vector<std::string> list;
    if (callersMode) list = r.strArray("callers_named");
    else {
        for (auto& t : r.strArray("calls", "target_name")) {
            if (IsNoiseCall(t)) continue;
            if (std::find(list.begin(), list.end(), t) == list.end()) list.push_back(t);
        }
    }
    if ((int)list.size() > fl.max) list.resize((size_t)fl.max);

    if (fl.json) {
        printf("{\"name\":\"%s\",\"addr\":\"%s\",\"%s\":[", JsonEscape(r.s("name")).c_str(),
               JsonEscape(r.s("addr")).c_str(), callersMode ? "callers" : "callees");
        for (size_t i = 0; i < list.size(); ++i) printf("%s\"%s\"", i ? "," : "", JsonEscape(list[i]).c_str());
        printf("]}\n");
        return list.empty() ? 1 : 0;
    }
    printf("// symbols %s  %s  %s  -> %zu\n", callersMode ? "callers" : "callees",
           corpus.stem().string().c_str(), r.s("name").c_str(), list.size());
    for (auto& n : list) {
        auto it = idx.byName.find(ToLower(n));
        if (it != idx.byName.end()) printf("   %-60s 0x%s\n", n.c_str(), ToLower(idx.addrs[it->second]).c_str());
        else printf("   %s\n", n.c_str());
    }
    // An empty `callers` answer has TWO very different causes and they must not print the
    // same thing: (a) this corpus carries no inverted call index at all, so the answer is
    // UNKNOWN; (b) it does, and this symbol genuinely has no recorded callers. Printing
    // "-> 0" for (a) is the tool asserting "nothing calls this", which is not something it
    // knows. `symbols callers` was reported as "nearly always empty" for exactly this reason.
    if (callersMode && list.empty()) {
        const bool recordHasKey = raw.find("\"callers_named\"") != std::string::npos;
        bool corpusHasAny = false;
        if (!recordHasKey) {
            printf("//   UNKNOWN, not \"none\": this record carries no `callers_named` field, so the corpus\n"
                   "//   was exported WITHOUT an inverted call index. Nothing was searched.\n");
        } else {
            corpusHasAny = CorpusHasAnyCallers(corpus);
            if (corpusHasAny)
                printf("//   (the corpus does carry inbound edges for other symbols, so this is a real \"no recorded caller\")\n");
            else
                printf("//   UNKNOWN, not \"none\": NO record in this corpus has a non-empty `callers_named`, so the\n"
                       "//   inverted call index is empty for the whole corpus. Nothing was searched.\n");
        }
        if (!recordHasKey || !corpusHasAny)
            printf("//   Use a native reverse lookup instead: `ripxref <module> <addr>` or `xref`.\n");
        return 3;   // distinct from 1 ("looked, found none")
    }
    return list.empty() ? 1 : 0;
}

void TreeWalk(const fs::path& corpus, const Index& idx, const std::string& key,
              int depth, int maxDepth, bool inbound, std::unordered_set<std::string>& seen,
              int& emitted, int maxNodes) {
    if (depth > maxDepth || emitted >= maxNodes) return;
    JVal r; std::string raw;
    const std::string lk = ToLower(key);
    bool have = FetchByKey(corpus, idx, key, r, raw);

    std::string indent((size_t)depth * 3, ' ');
    std::string annot;
    if (have) {
        // Annotate with the node's first couple of strings so the tree reads
        // like a narrative instead of a name dump.
        int n = 0;
        for (auto& s : r.strArray("strings")) {
            if (IsPlaceholderString(s)) continue;
            annot += (n ? std::string(" | ") : std::string("   \"")) + s;
            if (++n >= 2) break;
        }
        if (n) annot += "\"";
    }
    printf("%s%s%s%s\n", indent.c_str(), key.c_str(),
           have ? "" : "   (not in corpus)", annot.c_str());
    ++emitted;

    if (!have) return;
    if (seen.count(lk)) { printf("%s   ... (cycle)\n", indent.c_str()); return; }
    seen.insert(lk);
    if (depth == maxDepth) return;

    std::vector<std::string> next;
    if (inbound) next = r.strArray("callers_named");
    else for (auto& t : r.strArray("calls", "target_name")) {
        if (IsNoiseCall(t)) continue;
        if (std::find(next.begin(), next.end(), t) == next.end()) next.push_back(t);
    }
    for (auto& n : next) {
        if (emitted >= maxNodes) { printf("%s   ... (capped at --max)\n", indent.c_str()); return; }
        TreeWalk(corpus, idx, n, depth + 1, maxDepth, inbound, seen, emitted, maxNodes);
    }
}

int CmdTree(const fs::path& corpus, const std::string& name, const Flags& fl) {
    Index idx;
    if (!GetIndex(corpus, idx)) { std::fprintf(stderr, "[symbols] cannot read corpus\n"); return 2; }
    JVal probe; std::string raw;
    if (!FetchByKey(corpus, idx, name, probe, raw)) {
        std::fprintf(stderr, "[symbols] not found in %s: %s\n", corpus.stem().string().c_str(), name.c_str());
        return 1;
    }
    printf("// symbols tree  %s  %s  (depth %d, %s)\n", corpus.stem().string().c_str(),
           probe.s("name").c_str(), fl.depth, fl.inbound ? "in/callers" : "out/callees");
    std::unordered_set<std::string> seen;
    int emitted = 0;
    TreeWalk(corpus, idx, probe.s("name"), 0, fl.depth, fl.inbound, seen, emitted, fl.max);
    return 0;
}

void SymbolsUsage() {
    std::cout <<
        "reverseme symbols <sub> ...  — query pre-analyzed Halo symbol corpora (*.jsonl)\n"
        "\n"
        "  symbols list\n"
        "  symbols find    <corpus> <pattern>            match FUNCTION NAMES\n"
        "  symbols show    <corpus> <name|0xaddr>...     full record(s), human/LLM readable\n"
        "  symbols grep    <corpus> <pattern>            search strings[]/global_labels[]/name\n"
        "  symbols callers <corpus> <name>\n"
        "  symbols callees <corpus> <name>\n"
        "  symbols tree    <corpus> <name> [--depth N] [--out|--in]\n"
        "\n"
        "  <corpus>: bare tag (reach, mcc, halo1, halo2, halo2a, halo3, halo4, haloreach,\n"
        "            sapien, groundhog) or a full path to a .jsonl.\n"
        "  flags:    --regex --exact --max N (200) --json --all-strings --mem\n"
        "            --in strings|labels|name|all (grep)  --depth N (tree)\n"
        "  dirs:     REVERSEME_SYMBOL_DIRS (semicolon-separated; default ~/.local/share/ReverseMe/symbols,\n"
        "            %LOCALAPPDATA%\\ReverseMe\\symbols on Windows)\n";
}

}  // namespace

// memmem is not in the MSVC CRT; this is the trivial equivalent used by RawField.
static const void* memmem_compat(const void* hay, size_t hayLen, const void* needle, size_t needleLen) {
    if (needleLen == 0 || hayLen < needleLen) return nullptr;
    const char* h = (const char*)hay;
    const char* n = (const char*)needle;
    const char* end = h + (hayLen - needleLen);
    for (const char* p = h; p <= end; ++p) {
        p = (const char*)memchr(p, n[0], (size_t)(end - p) + 1);
        if (!p) return nullptr;
        if (memcmp(p, n, needleLen) == 0) return p;
    }
    return nullptr;
}

int RunSymbols(int argc, char** argv) {
    // argv[1] == "symbols"
    if (argc < 3) { SymbolsUsage(); return rmhelp::UsageHint("symbols"); }

    Flags fl;
    std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--regex") { fl.regex = true; continue; }
        if (a == "--exact") { fl.exact = true; continue; }
        if (a == "--json") { fl.json = true; continue; }
        if (a == "--all-strings" || a == "--allstrings") { fl.allStrings = true; continue; }
        if (a == "--mem") { fl.mem = true; continue; }
        if (a == "--in" && i + 1 < argc) {
            // `--in` is overloaded: a bare `--in` (tree direction) vs `--in <scope>` (grep).
            std::string v = ToLower(argv[i + 1]);
            if (v == "strings" || v == "labels" || v == "name" || v == "all") { fl.in = v; ++i; continue; }
            fl.inbound = true; continue;
        }
        if (a == "--in") { fl.inbound = true; continue; }
        if (a == "--out" || a == "--down") { fl.inbound = false; continue; }   // tree direction (symbols owns --out; main leaves it here)
        if ((a == "--max" || a == "-n") && i + 1 < argc) { fl.max = std::max(1, atoi(argv[++i])); continue; }
        if (a == "--depth" && i + 1 < argc) { fl.depth = std::max(0, atoi(argv[++i])); continue; }
        if (a == "-h" || a == "--help") { SymbolsUsage(); return 0; }
        if (!a.empty() && a[0] == '-' && a.size() > 1 && !std::isdigit((unsigned char)a[1])) {
            std::fprintf(stderr, "[symbols] unknown flag: %s\n", a.c_str());
            return 2;
        }
        pos.push_back(a);
    }

    if (pos.empty()) { SymbolsUsage(); return rmhelp::UsageHint("symbols"); }
    const std::string sub = ToLower(pos[0]);

    if (sub == "list" || sub == "corpora") return CmdList(fl);

    {   static const std::vector<std::string> kSubs = { "list", "corpora", "find", "show", "grep", "callers", "callees", "tree" };
        if (std::find(kSubs.begin(), kSubs.end(), sub) == kSubs.end())
            return rmhelp::UnknownSub("symbols", pos[0], kSubs, "reverseme symbols list | symbols find|show|grep|callers|callees|tree <corpus> <query>");
    }
    if (pos.size() < 2) { SymbolsUsage(); return rmhelp::UsageHint("symbols"); }
    fs::path corpus; std::string err;
    if (!ResolveCorpus(pos[1], corpus, err)) { std::fprintf(stderr, "[symbols] %s\n", err.c_str()); return 2; }

    if (sub == "find") {
        if (pos.size() < 3) { SymbolsUsage(); return rmhelp::UsageHint("symbols"); }
        return CmdFind(corpus, pos[2], fl);
    }
    if (sub == "show") {
        if (pos.size() < 3) { SymbolsUsage(); return rmhelp::UsageHint("symbols"); }
        return CmdShow(corpus, std::vector<std::string>(pos.begin() + 2, pos.end()), fl);
    }
    if (sub == "grep") {
        if (pos.size() < 3) { SymbolsUsage(); return rmhelp::UsageHint("symbols"); }
        return CmdGrep(corpus, pos[2], fl);
    }
    if (sub == "callers" || sub == "callees") {
        if (pos.size() < 3) { SymbolsUsage(); return rmhelp::UsageHint("symbols"); }
        return CmdEdges(corpus, pos[2], sub == "callers", fl);
    }
    if (sub == "tree") {
        if (pos.size() < 3) { SymbolsUsage(); return rmhelp::UsageHint("symbols"); }
        return CmdTree(corpus, pos[2], fl);
    }

    return rmhelp::UnknownSub("symbols", pos[0], { "list", "corpora", "find", "show", "grep", "callers", "callees", "tree" },
                              "reverseme symbols list | symbols find|show|grep|callers|callees|tree <corpus> <query>");
}
