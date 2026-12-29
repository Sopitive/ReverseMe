#include "JsonLite.h"
#include "Util.h"
#include <fstream>
#include <sstream>
#include <cctype>

static std::string ReadAll(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

static void SkipWs(const std::string& s, size_t& i) {
    while (i < s.size() && std::isspace((unsigned char)s[i])) i++;
}

static bool Consume(const std::string& s, size_t& i, char c) {
    SkipWs(s, i);
    if (i < s.size() && s[i] == c) { i++; return true; }
    return false;
}

static bool ParseString(const std::string& s, size_t& i, std::string& out) {
    SkipWs(s, i);
    if (i >= s.size() || s[i] != '"') return false;
    i++;
    std::string r;
    while (i < s.size()) {
        char ch = s[i++];
        if (ch == '"') { out = r; return true; }
        if (ch == '\\') {
            if (i >= s.size()) return false;
            char esc = s[i++];
            if (esc == '"' || esc == '\\' || esc == '/') r.push_back(esc);
            else if (esc == 'n') r.push_back('\n');
            else if (esc == 'r') r.push_back('\r');
            else if (esc == 't') r.push_back('\t');
            else return false;
        }
        else {
            r.push_back(ch);
        }
    }
    return false;
}

static bool ParseBareNumberToken(const std::string& s, size_t& i, std::string& tok) {
    SkipWs(s, i);
    size_t start = i;
    if (i < s.size() && (s[i] == '-' || s[i] == '+')) i++;
    if (i + 1 < s.size() && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
        i += 2;
        while (i < s.size() && std::isxdigit((unsigned char)s[i])) i++;
    }
    else {
        while (i < s.size() && std::isdigit((unsigned char)s[i])) i++;
    }
    if (i == start) return false;
    tok = s.substr(start, i - start);
    return true;
}

static std::vector<uint8_t> HexToBytes(const std::string& hex) {
    std::vector<uint8_t> bytes;
    for (size_t i = 0; i + 1 < hex.length(); i += 2) {
        if (isspace((unsigned char)hex[i])) { i--; continue; }
        std::string byteString = hex.substr(i, 2);
        uint8_t b = (uint8_t)strtol(byteString.c_str(), nullptr, 16);
        bytes.push_back(b);
    }
    return bytes;
}

static bool ParseValueAsU64(const std::string& s, size_t& i, uint64_t& out, std::string& err) {
    SkipWs(s, i);
    if (i >= s.size()) { err = "ERR unexpected EOF\n"; return false; }

    if (s[i] == '"') {
        std::string str;
        if (!ParseString(s, i, str)) { err = "ERR malformed string\n"; return false; }
        void* addr = nullptr;
        if (Util::TryParseAddressExpr(str, addr)) {
            out = (uint64_t)(uintptr_t)addr;
            return true;
        }
        char* endp = nullptr;
        unsigned long long v = strtoull(str.c_str(), &endp, 0);
        if (!endp || *endp != '\0') {
            err = "ERR invalid string value: " + str + "\n";
            return false;
        }
        out = (uint64_t)v;
        return true;
    }

    std::string tok;
    if (!ParseBareNumberToken(s, i, tok)) {
        err = "ERR expected number or string at " + std::to_string(i) + "\n";
        return false;
    }
    char* endp = nullptr;
    unsigned long long v = strtoull(tok.c_str(), &endp, 0);
    if (!endp || *endp != '\0') {
        err = "ERR invalid numeric token: " + tok + "\n";
        return false;
    }
    out = (uint64_t)v;
    return true;
}

static bool SkipValue(const std::string& s, size_t& i);

static bool SkipObject(const std::string& s, size_t& i) {
    if (!Consume(s, i, '{')) return false;
    SkipWs(s, i);
    if (Consume(s, i, '}')) return true;
    for (;;) {
        std::string key;
        if (!ParseString(s, i, key)) return false;
        if (!Consume(s, i, ':')) return false;
        if (!SkipValue(s, i)) return false;
        SkipWs(s, i);
        if (Consume(s, i, '}')) return true;
        if (!Consume(s, i, ',')) return false;
    }
}

static bool SkipArray(const std::string& s, size_t& i) {
    if (!Consume(s, i, '[')) return false;
    SkipWs(s, i);
    if (Consume(s, i, ']')) return true;
    for (;;) {
        if (!SkipValue(s, i)) return false;
        SkipWs(s, i);
        if (Consume(s, i, ']')) return true;
        if (!Consume(s, i, ',')) return false;
    }
}

static bool SkipValue(const std::string& s, size_t& i) {
    SkipWs(s, i);
    if (i >= s.size()) return false;
    char c = s[i];
    if (c == '{') return SkipObject(s, i);
    if (c == '[') return SkipArray(s, i);
    if (c == '"') { std::string tmp; return ParseString(s, i, tmp); }
    if (std::isdigit((unsigned char)c) || c == '-' || c == '+') {
        std::string tok; return ParseBareNumberToken(s, i, tok);
    }
    if (s.compare(i, 4, "true") == 0) { i += 4; return true; }
    if (s.compare(i, 5, "false") == 0) { i += 5; return true; }
    if (s.compare(i, 4, "null") == 0) { i += 4; return true; }
    return false;
}

bool ParseCallSpecFile_LiteJson(const std::string& path, JsonCallSpec& out, std::string& err) {
    const std::string s = ReadAll(path);
    if (s.empty()) { err = "ERR empty/unreadable file\n"; return false; }

    size_t i = 0;
    if (!Consume(s, i, '{')) { err = "ERR expected '{'\n"; return false; }
    SkipWs(s, i);
    if (Consume(s, i, '}')) return true;

    for (;;) {
        std::string key;
        if (!ParseString(s, i, key)) { err = "ERR expected key string\n"; return false; }
        if (!Consume(s, i, ':')) { err = "ERR expected ':'\n"; return false; }

        if (key == "signature") {
            if (!ParseString(s, i, out.signature)) { err = "ERR signature must be string\n"; return false; }
        }
        else if (key == "target") {
            if (!ParseString(s, i, out.target)) { err = "ERR target must be string\n"; return false; }
        }
        else if (key == "args") {
            if (!Consume(s, i, '[')) { err = "ERR args must be array\n"; return false; }
            SkipWs(s, i);
            if (!Consume(s, i, ']')) {
                for (;;) {
                    if (!Consume(s, i, '{')) { err = "ERR each arg must be an object\n"; return false; }
                    ArgSpec arg{};
                    for (;;) {
                        std::string ak;
                        if (!ParseString(s, i, ak)) break;
                        if (!Consume(s, i, ':')) break;
                        if (ak == "type") {
                            std::string t; ParseString(s, i, t);
                            if (t == "ptr" || t == "pointer") arg.type = ArgType::Pointer;
                            else if (t == "buf" || t == "buffer") arg.type = ArgType::Buffer;
                            else arg.type = ArgType::Value;
                        }
                        else if (ak == "val" || ak == "value") {
                            if (arg.type == ArgType::Buffer) {
                                std::string hex; ParseString(s, i, hex);
                                arg.buffer = HexToBytes(hex);
                            } else {
                                ParseValueAsU64(s, i, arg.value, err);
                            }
                        } else { SkipValue(s, i); }
                        SkipWs(s, i);
                        if (Consume(s, i, '}')) goto arg_done;
                        if (!Consume(s, i, ',')) break;
                    }
                    arg_done:
                    out.args.push_back(arg);
                    SkipWs(s, i);
                    if (Consume(s, i, ']')) break;
                    if (!Consume(s, i, ',')) { err = "ERR expected ',' in args array\n"; return false; }
                }
            }
        }
        else { SkipValue(s, i); }

        SkipWs(s, i);
        if (Consume(s, i, '}')) break;
        if (!Consume(s, i, ',')) { err = "ERR expected ','\n"; return false; }
    }

    if (out.signature.empty()) out.signature = "u64";
    return true;
}
