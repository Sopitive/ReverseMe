#pragma once
#include "platform_compat.h"
// ---------------------------------------------------------------------------
// Annotations.h  --  `tag` / `untag` / `tags` / `find` / `show`
//
// WHY THIS EXISTS
//   Nothing an investigation learns is written anywhere the TOOL can use. Every
//   session re-derives that 0x51C6C0 is the per-component send loop. Renaming a
//   function helps a human READ output; it does not help anyone FIND it later,
//   and it cannot express "this function is ALSO a gate, and ALSO per-peer".
//
//   So this stores tags, not just names. A function called
//   SessionParams_SendLoop_PerComponent is findable six weeks later by
//   `find --tag send --tag per-peer` without knowing its name or address.
//
// HONESTY RULES (this project has produced several confident-but-wrong claims,
// and a store that cannot say "I believe X based on Y" will accumulate lies):
//
//   * Every record carries `confidence` (high|med|low) and `evidence` (what you
//     actually looked at). They are first-class fields, not free-text notes.
//   * `by` distinguishes a human/agent claim from a derived one. Auto-derived
//     tags are written with by=autotag and can be regenerated wholesale; they
//     must never masquerade as verified facts.
//   * The store is keyed by the BUILD HASH (sha256 of the file on disk), not by
//     module name. We have a live case of two builds of the same DLL whose RVAs
//     drifted. Applying one build's annotations to another would silently point
//     every finding at the wrong code, so it is REFUSED, not guessed -- and when
//     annotations exist for a different build of the same module, that fact is
//     reported rather than hidden.
//
// STORAGE
//   .reverseme/annotations/<sha256-prefix>.jsonl   (one JSON object per line)
//   Append-only with last-write-wins on read, so two agents writing at once can
//   never corrupt each other's records -- the worst case is a stale field, and
//   the full history stays on disk for auditing.
// ---------------------------------------------------------------------------

#include <string>
#include <vector>
#include <map>
#include "StoreAnchor.h"
#include <set>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <ctime>
#include <dirent.h>     // opendir/readdir (replaces FindFirstFileA/FindNextFileA)
#include "sha256.h"     // rm_sha256_hex_file (replaces bcrypt.h / BCrypt*)

namespace annot {

// ---------------------------------------------------------------------------
// build identity
// ---------------------------------------------------------------------------

// Build identity = SHA-256 of the file on disk. On Windows this used CNG/BCrypt;
// on Linux we stream the file through the portable rm_sha256 implementation
// (sha256.c / sha256.h, F2). The path is a narrow UTF-8 std::string — an
// std::ifstream(std::wstring) is an MSVC-only extension libstdc++ does not
// provide, and rm_sha256_hex_file streams in 1 MiB chunks exactly as the old
// BCrypt loop did. Returns "" if the file cannot be opened, matching the old
// contract (the store keys on this, so a bad read must NOT masquerade as a hash).
inline std::string Sha256File(const std::string& path) {
    return rm_sha256_hex_file(path.c_str());
}

// ---------------------------------------------------------------------------
// records
// ---------------------------------------------------------------------------

struct Record {
    uint32_t rva = 0;
    std::string name;
    std::vector<std::string> tags;
    std::string note;
    std::string confidence;    // high | med | low   ("" = unstated, reported as such)
    std::string evidence;
    std::string by;
    std::string ts;
    std::string module;
    bool hasTag(const std::string& t) const {
        for (auto& x : tags) if (x == t) return true; return false; }
};

// --- minimal JSON emit/parse (flat objects with string + string-array values) ---

inline std::string Esc(const std::string& s) {
    std::string o; o.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n";  break;
            case '\r': o += "\\r";  break;
            case '\t': o += "\\t";  break;
            default:
                if ((unsigned char)c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04X", c); o += b; }
                else o += c;
        }
    }
    return o;
}

inline std::string Emit(const Record& r) {
    std::string o = "{";
    char b[32]; snprintf(b, sizeof b, "0x%X", r.rva);
    o += "\"rva\":\"" + std::string(b) + "\"";
    o += ",\"name\":\"" + Esc(r.name) + "\"";
    o += ",\"tags\":[";
    for (size_t i = 0; i < r.tags.size(); ++i) { if (i) o += ","; o += "\"" + Esc(r.tags[i]) + "\""; }
    o += "]";
    o += ",\"note\":\"" + Esc(r.note) + "\"";
    o += ",\"confidence\":\"" + Esc(r.confidence) + "\"";
    o += ",\"evidence\":\"" + Esc(r.evidence) + "\"";
    o += ",\"by\":\"" + Esc(r.by) + "\"";
    o += ",\"ts\":\"" + Esc(r.ts) + "\"";
    o += ",\"module\":\"" + Esc(r.module) + "\"";
    return o + "}";
}

inline std::string Unesc(const std::string& s) {
    std::string o; o.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '\\' || i + 1 >= s.size()) { o += s[i]; continue; }
        char c = s[++i];
        switch (c) {
            case 'n': o += '\n'; break; case 'r': o += '\r'; break; case 't': o += '\t'; break;
            case 'u': if (i + 4 < s.size()) { o += (char)strtol(s.substr(i + 1, 4).c_str(), nullptr, 16); i += 4; } break;
            default: o += c;
        }
    }
    return o;
}

// Pull "key":"value" out of a flat object. Returns false when absent, so a
// missing field stays distinguishable from an empty one.
inline bool GetStr(const std::string& line, const std::string& key, std::string& out) {
    std::string pat = "\"" + key + "\":\"";
    size_t p = line.find(pat); if (p == std::string::npos) return false;
    p += pat.size(); std::string raw;
    for (size_t i = p; i < line.size(); ++i) {
        if (line[i] == '\\') { if (i + 1 < line.size()) { raw += line[i]; raw += line[i + 1]; ++i; } continue; }
        if (line[i] == '"') break;
        raw += line[i];
    }
    out = Unesc(raw); return true;
}

inline bool GetArr(const std::string& line, const std::string& key, std::vector<std::string>& out) {
    std::string pat = "\"" + key + "\":[";
    size_t p = line.find(pat); if (p == std::string::npos) return false;
    p += pat.size(); size_t e = line.find(']', p); if (e == std::string::npos) return false;
    std::string body = line.substr(p, e - p); out.clear();
    size_t i = 0;
    while (i < body.size()) {
        size_t q = body.find('"', i); if (q == std::string::npos) break;
        std::string raw; size_t k = q + 1;
        for (; k < body.size(); ++k) {
            if (body[k] == '\\') { if (k + 1 < body.size()) { raw += body[k]; raw += body[k + 1]; ++k; } continue; }
            if (body[k] == '"') break;
            raw += body[k];
        }
        out.push_back(Unesc(raw)); i = k + 1;
    }
    return true;
}

inline bool Parse(const std::string& line, Record& r) {
    std::string v;
    if (!GetStr(line, "rva", v)) return false;
    r.rva = (uint32_t)strtoull(v.c_str(), nullptr, 16);
    GetStr(line, "name", r.name);
    GetArr(line, "tags", r.tags);
    GetStr(line, "note", r.note);
    GetStr(line, "confidence", r.confidence);
    GetStr(line, "evidence", r.evidence);
    GetStr(line, "by", r.by);
    GetStr(line, "ts", r.ts);
    GetStr(line, "module", r.module);
    return true;
}

// ---------------------------------------------------------------------------
// the store
// ---------------------------------------------------------------------------

inline std::string StoreRoot() {
    const char* env = std::getenv("REVERSEME_ANNOT_DIR");   // was GetEnvironmentVariableA
    if (env && env[0]) { rmstore::AnnounceOnce(env, "REVERSEME_ANNOT_DIR"); return env; }
    std::string r = rmstore::SubDir("annotations");
    rmstore::AnnounceOnce(r);
    return r;
}

inline void EnsureDir(const std::string& d) {
    std::string cur;
    for (size_t i = 0; i <= d.size(); ++i) {
        if (i == d.size() || d[i] == '\\' || d[i] == '/') {
            if (!cur.empty()) ::mkdir(cur.c_str(), 0755);   // was CreateDirectoryA; sys/stat.h via platform_compat.h
            if (i < d.size()) cur += '/';                   // was '\\'
        }
        else cur += d[i];
    }
}

inline std::string PathForBuild(const std::string& sha) {
    return StoreRoot() + "/" + sha.substr(0, 16) + ".jsonl";   // was "\\"
}

inline std::string NowStamp() {
    time_t t = time(nullptr); struct tm g; gmtime_s(&g, &t);
    char b[32]; strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", &g); return b;
}

// Read every record for this build, applying last-write-wins per RVA. `lines`
// (raw history) is kept so `show` can report how many times a record was revised.
inline std::map<uint32_t, Record> Load(const std::string& sha, size_t* rawLines = nullptr) {
    std::map<uint32_t, Record> out;
    std::ifstream f(PathForBuild(sha));
    size_t n = 0;
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] != '{') continue;
        Record r; if (!Parse(line, r)) continue;
        ++n;
        // A record with no name, no tags and no note is a deletion tombstone.
        if (r.name.empty() && r.tags.empty() && r.note.empty()) out.erase(r.rva);
        else out[r.rva] = r;
    }
    if (rawLines) *rawLines = n;
    return out;
}

inline bool Append(const std::string& sha, const Record& r, std::string& err) {
    EnsureDir(StoreRoot());
    std::ofstream f(PathForBuild(sha), std::ios::app | std::ios::binary);
    if (!f) { err = "cannot open annotation store for write: " + PathForBuild(sha); return false; }
    // One write call for the whole line: several agents append to this file
    // concurrently, and a record split across two writes could interleave with
    // another agent's record and corrupt both.
    std::string line = Emit(r) + "\n";
    f.write(line.data(), (std::streamsize)line.size());
    return (bool)f;
}

// Which OTHER builds does the store hold annotations for? Used to say "N records
// exist for a different build" instead of silently showing nothing.
struct OtherBuild { std::string sha16; size_t records = 0; std::string module; };
inline std::vector<OtherBuild> OtherBuilds(const std::string& sha) {
    std::vector<OtherBuild> out;
    // Was FindFirstFileA(StoreRoot()+"\\*.jsonl") -> POSIX opendir/readdir + a
    // manual "*.jsonl" suffix test (readdir has no glob). d_name is the bare
    // filename, matching the old fd.cFileName.
    std::string root = StoreRoot();
    DIR* dir = ::opendir(root.c_str());
    if (!dir) return out;
    for (struct dirent* de; (de = ::readdir(dir)) != nullptr; ) {
        std::string fn = de->d_name;
        const std::string ext = ".jsonl";
        if (fn.size() <= ext.size() || fn.compare(fn.size() - ext.size(), ext.size(), ext) != 0) continue;
        std::string s16 = fn.substr(0, fn.size() - ext.size());
        if (s16 == sha.substr(0, 16)) continue;
        OtherBuild ob; ob.sha16 = s16;
        std::ifstream f(root + "/" + fn); std::string line;
        std::set<uint32_t> seen;
        while (std::getline(f, line)) { Record r; if (Parse(line, r)) { seen.insert(r.rva); if (ob.module.empty()) ob.module = r.module; } }
        ob.records = seen.size();
        if (ob.records) out.push_back(ob);
    }
    ::closedir(dir);
    return out;
}

} // namespace annot
