#pragma once
// ---------------------------------------------------------------------------
// rm_json.h  --  a small, complete JSON reader/writer
//
// WHY THIS EXISTS
//   Annotations.h already carries a JSON *scraper* (GetStr/GetArr), and it is
//   correct for what it does: flat one-line records whose shape we control. It
//   cannot read a NESTED document, because it finds a key by substring search
//   and has no idea which object that key belongs to.
//
//   `classify` has to read two nested documents it does NOT control:
//     * `digest --json`, to lift ONE function object out of the `functions[]`
//       array and hand it over as the model's state, and
//     * the TypeSafe response, whose answers are objects inside an object, with
//       a probability map inside each of those.
//
//   Scraping either of those with substring search would silently read the
//   wrong function's strings, or one question's confidence into another's, and
//   nothing downstream could tell. So this is a real parser: it tracks nesting,
//   it reports the byte offset of a syntax error, and a value that is not there
//   comes back as Null rather than as an empty string that reads like a fact.
//
// SCOPE
//   Full JSON text per RFC 8259 minus two things we never send or receive:
//   there is no \u surrogate-pair recombination (lone escapes decode to their
//   UTF-8 form, pairs are passed through as the two code points), and numbers
//   are all parsed as double. Both are stated here rather than discovered.
// ---------------------------------------------------------------------------

#include <string>
#include <vector>
#include <map>
#include <memory>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cmath>
#include <cstring>
#include <sstream>

namespace rmjson {

enum class Type { Null, Bool, Num, Str, Arr, Obj };

struct Value;
using Array  = std::vector<Value>;
// std::map, not unordered_map: emitting an object in a stable order makes two
// requests built from the same facts byte-identical, which is what lets a
// response cache key on the request body.
using Object = std::map<std::string, Value>;

struct Value {
    Type type = Type::Null;
    bool        b = false;
    double      n = 0;
    std::string s;
    Array       a;
    Object      o;

    Value() = default;
    Value(bool v)               : type(Type::Bool), b(v) {}
    Value(double v)             : type(Type::Num),  n(v) {}
    Value(int v)                : type(Type::Num),  n(v) {}
    Value(long long v)          : type(Type::Num),  n((double)v) {}
    Value(const char* v)        : type(Type::Str),  s(v ? v : "") {}
    Value(const std::string& v) : type(Type::Str),  s(v) {}
    Value(const Array& v)       : type(Type::Arr),  a(v) {}
    Value(const Object& v)      : type(Type::Obj),  o(v) {}

    bool isNull() const { return type == Type::Null; }
    bool isObj()  const { return type == Type::Obj;  }
    bool isArr()  const { return type == Type::Arr;  }
    bool isStr()  const { return type == Type::Str;  }
    bool isNum()  const { return type == Type::Num;  }

    // Lookup returns a reference to a shared Null for a missing key, so a caller
    // can chain `v["answers"]["domain"]["choice"]` over a response that is
    // missing a level without crashing -- and get Null, not "".
    static const Value& Null() { static const Value nv; return nv; }
    const Value& operator[](const std::string& k) const {
        if (type != Type::Obj) return Null();
        auto it = o.find(k); return it == o.end() ? Null() : it->second;
    }
    const Value& operator[](size_t i) const {
        if (type != Type::Arr || i >= a.size()) return Null();
        return a[i];
    }
    size_t size() const { return type == Type::Arr ? a.size() : type == Type::Obj ? o.size() : 0; }
    bool has(const std::string& k) const { return type == Type::Obj && o.count(k) != 0; }

    // Typed reads with an explicit default. A wrong-typed value returns the
    // default rather than a coerced one: a string "0.9" where a number belongs
    // is a protocol change we want to notice, not silently absorb.
    std::string str(const std::string& d = "") const { return type == Type::Str ? s : d; }
    double      num(double d = 0)              const { return type == Type::Num ? n : d; }
    bool        boolean(bool d = false)        const { return type == Type::Bool ? b : d; }
};

// --- writing ---------------------------------------------------------------

inline void EscTo(std::string& o, const std::string& s) {
    for (unsigned char c : s) {
        switch (c) {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n";  break;
            case '\r': o += "\\r";  break;
            case '\t': o += "\\t";  break;
            case '\b': o += "\\b";  break;
            case '\f': o += "\\f";  break;
            default:
                if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04X", c); o += b; }
                else o += (char)c;
        }
    }
}

inline std::string Esc(const std::string& s) { std::string o; EscTo(o, s); return o; }

inline void DumpTo(std::string& out, const Value& v) {
    switch (v.type) {
        case Type::Null: out += "null"; break;
        case Type::Bool: out += v.b ? "true" : "false"; break;
        case Type::Num: {
            // %.17g round-trips a double exactly; the integer case is printed as
            // an integer so a count reads as 3 and not 3.0000000000000000.
            char b[40];
            if (v.n == (double)(long long)v.n && std::fabs(v.n) < 9.0e15)
                snprintf(b, sizeof b, "%lld", (long long)v.n);
            else snprintf(b, sizeof b, "%.17g", v.n);
            out += b; break; }
        case Type::Str: out += '"'; EscTo(out, v.s); out += '"'; break;
        case Type::Arr: {
            out += '[';
            for (size_t i = 0; i < v.a.size(); ++i) { if (i) out += ','; DumpTo(out, v.a[i]); }
            out += ']'; break; }
        case Type::Obj: {
            out += '{'; bool first = true;
            for (auto& kv : v.o) {
                if (!first) out += ','; first = false;
                out += '"'; EscTo(out, kv.first); out += "\":"; DumpTo(out, kv.second);
            }
            out += '}'; break; }
    }
}

inline std::string Dump(const Value& v) { std::string o; DumpTo(o, v); return o; }

// --- reading ---------------------------------------------------------------

class Parser {
public:
    Parser(const std::string& text) : t(text) {}

    bool Parse(Value& out, std::string& err) {
        i = 0; depth = 0; e.clear();
        ws();
        if (!value(out)) { err = e.empty() ? "unexpected end of input" : e; return false; }
        ws();
        if (i != t.size()) { err = at("trailing data after the top-level value"); return false; }
        return true;
    }

private:
    const std::string& t;
    size_t i = 0;
    std::string e;

    std::string at(const std::string& m) {
        char b[48]; snprintf(b, sizeof b, " at byte %zu", i);
        return m + b;
    }
    void ws() { while (i < t.size() && (t[i]==' '||t[i]=='\t'||t[i]=='\n'||t[i]=='\r')) ++i; }
    bool lit(const char* s) {
        size_t n = strlen(s);
        if (t.compare(i, n, s) != 0) return false;
        i += n; return true;
    }

    // A reader that calls itself needs a limit: a few hundred KB of '[' would use up the stack.
    static constexpr int kMaxDepth = 1000;
    int depth = 0;
    struct Level { int& d; explicit Level(int& x) : d(x) { ++d; } ~Level() { --d; } };

    bool value(Value& v) {
        Level level(depth);
        if (depth > kMaxDepth) { e = at("nested too deeply"); return false; }
        if (i >= t.size()) { e = at("expected a value"); return false; }
        switch (t[i]) {
            case '{': return object(v);
            case '[': return array(v);
            case '"': { std::string s; if (!string(s)) return false; v = Value(s); return true; }
            case 't': if (lit("true"))  { v = Value(true);  return true; } e = at("bad literal"); return false;
            case 'f': if (lit("false")) { v = Value(false); return true; } e = at("bad literal"); return false;
            case 'n': if (lit("null"))  { v = Value();      return true; } e = at("bad literal"); return false;
            default:  return number(v);
        }
    }

    bool object(Value& v) {
        v = Value(Object{});
        ++i; ws();                                   // past '{'
        if (i < t.size() && t[i] == '}') { ++i; return true; }
        for (;;) {
            ws();
            std::string k;
            if (i >= t.size() || t[i] != '"') { e = at("expected a string key"); return false; }
            if (!string(k)) return false;
            ws();
            if (i >= t.size() || t[i] != ':') { e = at("expected ':' after a key"); return false; }
            ++i; ws();
            Value child;
            if (!value(child)) return false;
            // Last-wins on a duplicate key, matching every mainstream parser.
            v.o[k] = std::move(child);
            ws();
            if (i < t.size() && t[i] == ',') { ++i; continue; }
            if (i < t.size() && t[i] == '}') { ++i; return true; }
            e = at("expected ',' or '}' in an object"); return false;
        }
    }

    bool array(Value& v) {
        v = Value(Array{});
        ++i; ws();                                   // past '['
        if (i < t.size() && t[i] == ']') { ++i; return true; }
        for (;;) {
            ws();
            Value child;
            if (!value(child)) return false;
            v.a.push_back(std::move(child));
            ws();
            if (i < t.size() && t[i] == ',') { ++i; continue; }
            if (i < t.size() && t[i] == ']') { ++i; return true; }
            e = at("expected ',' or ']' in an array"); return false;
        }
    }

    // Encode one code point as UTF-8. \u escapes arrive as UTF-16 code units;
    // a surrogate PAIR is recombined so emoji and CJK outside the BMP survive a
    // round trip. A LONE surrogate is not valid UTF-8 and cannot be represented,
    // so it is replaced with U+FFFD rather than emitted as invalid bytes.
    static void Utf8(std::string& o, uint32_t cp) {
        if (cp < 0x80) o += (char)cp;
        else if (cp < 0x800) { o += (char)(0xC0 | (cp >> 6)); o += (char)(0x80 | (cp & 0x3F)); }
        else if (cp < 0x10000) { o += (char)(0xE0 | (cp >> 12)); o += (char)(0x80 | ((cp >> 6) & 0x3F)); o += (char)(0x80 | (cp & 0x3F)); }
        else { o += (char)(0xF0 | (cp >> 18)); o += (char)(0x80 | ((cp >> 12) & 0x3F));
               o += (char)(0x80 | ((cp >> 6) & 0x3F)); o += (char)(0x80 | (cp & 0x3F)); }
    }

    bool hex4(uint32_t& out) {
        if (i + 4 > t.size()) return false;
        out = 0;
        for (int k = 0; k < 4; ++k) {
            char c = t[i + k]; uint32_t d;
            if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
            else if (c >= 'a' && c <= 'f') d = (uint32_t)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') d = (uint32_t)(c - 'A' + 10);
            else return false;
            out = (out << 4) | d;
        }
        i += 4; return true;
    }

    bool string(std::string& out) {
        out.clear();
        ++i;                                         // past the opening quote
        for (;;) {
            if (i >= t.size()) { e = at("unterminated string"); return false; }
            char c = t[i];
            if (c == '"') { ++i; return true; }
            if (c != '\\') { out += c; ++i; continue; }
            ++i;
            if (i >= t.size()) { e = at("unterminated escape"); return false; }
            char x = t[i++];
            switch (x) {
                case '"':  out += '"';  break;
                case '\\': out += '\\'; break;
                case '/':  out += '/';  break;
                case 'b':  out += '\b'; break;
                case 'f':  out += '\f'; break;
                case 'n':  out += '\n'; break;
                case 'r':  out += '\r'; break;
                case 't':  out += '\t'; break;
                case 'u': {
                    uint32_t u = 0;
                    if (!hex4(u)) { e = at("bad \\u escape"); return false; }
                    if (u >= 0xD800 && u <= 0xDBFF) {          // high surrogate
                        if (i + 1 < t.size() && t[i] == '\\' && t[i + 1] == 'u') {
                            size_t save = i; i += 2; uint32_t lo = 0;
                            if (hex4(lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                                Utf8(out, 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00));
                                break;
                            }
                            i = save;
                        }
                        Utf8(out, 0xFFFD); break;              // lone high surrogate
                    }
                    if (u >= 0xDC00 && u <= 0xDFFF) { Utf8(out, 0xFFFD); break; }  // lone low
                    Utf8(out, u); break; }
                default: e = at("unknown escape"); return false;
            }
        }
    }

    bool number(Value& v) {
        size_t start = i;
        if (i < t.size() && (t[i] == '-' || t[i] == '+')) ++i;
        bool any = false;
        while (i < t.size() && isdigit((unsigned char)t[i])) { ++i; any = true; }
        if (i < t.size() && t[i] == '.') { ++i; while (i < t.size() && isdigit((unsigned char)t[i])) { ++i; any = true; } }
        if (any && i < t.size() && (t[i] == 'e' || t[i] == 'E')) {
            ++i; if (i < t.size() && (t[i] == '-' || t[i] == '+')) ++i;
            while (i < t.size() && isdigit((unsigned char)t[i])) ++i;
        }
        if (!any) { e = at("expected a number"); return false; }
        v = Value(strtod(t.substr(start, i - start).c_str(), nullptr));
        return true;
    }
};

inline bool Parse(const std::string& text, Value& out, std::string& err) {
    Parser p(text); return p.Parse(out, err);
}

} // namespace rmjson
