#pragma once
// SafePath.h -- rules for names and paths that come out of an analysed file, or from a server, before they reach the disk.
#include <cctype>
#include <cstring>
#include <string>

namespace safepath {

// A Windows device name ("con", "NUL.txt", "com1"): opening one never opens a file.
inline bool IsDevice(const std::string& part) {
    std::string s; for (char c : part.substr(0, part.find('.'))) s += (char)tolower((unsigned char)c);
    while (!s.empty() && s.back() == ' ') s.pop_back();
    return s == "con" || s == "prn" || s == "aux" || s == "nul" || s == "conin$" || s == "conout$" ||
           (s.size() == 4 && (!s.compare(0, 3, "com") || !s.compare(0, 3, "lpt")) && isdigit((unsigned char)s[3]));
}

// One plain file name that means the same file on every system: no folder, drive, alternate stream, device or control character.
inline bool IsPlainName(const std::string& s) {
    if (s.empty() || s.size() > 200 || s == "." || s == ".." || s.back() == '.' || s.back() == ' ') return false;
    for (unsigned char c : s) if (c < 0x20 || c == 0x7F || strchr("/\\:*?\"<>|", c)) return false;
    return !IsDevice(s);
}

// Opening such a path makes Windows contact the named computer and log on to it (\\host\share, in any slash spelling, also as
// \\?\UNC\host or \??\UNC\host), or opens a device (\\.\). A path recorded in an analysed file must never do either.
inline bool IsRemote(const std::string& p) {
    auto sl = [&](size_t i) { return i < p.size() && (p[i] == '/' || p[i] == '\\'); };
    return sl(0) && (sl(1) || p.compare(1, 2, "??") == 0);
}
// A path recorded in an analysed file, as far as it may be looked at on this computer ("" = not at all).
inline std::string Recorded(const std::string& p) { return IsRemote(p) || p.find('\0') != std::string::npos ? std::string() : p; }

// A store file of one binary, as a team server names it: "<sha16>.jsonl" or "<folder>/<sha16>.jsonl".
inline bool IsStoreFile(const std::string& f, const std::string& sha16) {
    const std::string leaf = sha16 + ".jsonl"; if (f == leaf) return true;
    if (f.size() < leaf.size() + 2 || f.compare(f.size() - leaf.size(), leaf.size(), leaf) != 0 || f[f.size() - leaf.size() - 1] != '/') return false;
    const std::string dir = f.substr(0, f.size() - leaf.size() - 1); if (IsDevice(dir)) return false;
    for (unsigned char c : dir) if (!(islower(c) || isdigit(c) || c == '_' || c == '-')) return false;
    return true;
}

// Text that goes inside a C comment: it cannot end the comment or start a new line.
inline std::string Comment(std::string s) {
    for (size_t i = 0; i < s.size(); ++i) { if ((unsigned char)s[i] < 0x20 || s[i] == 0x7F) s[i] = ' '; if (s[i] == '/' && i && s[i - 1] == '*') s[i] = '_'; }
    return s;
}

} // namespace safepath
