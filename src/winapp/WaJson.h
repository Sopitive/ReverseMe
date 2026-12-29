#pragma once
// winapp/WaJson.h -- a tiny streaming JSON writer (objects/arrays with comma handling) and a CSV cell quoter.
#include "winapp/Wa.h"

namespace wa {

inline std::string JEsc(const std::string& s) {
    std::string o; o.reserve(s.size() + 2);
    for (unsigned char c : s) {
        if (c == '"') o += "\\\""; else if (c == '\\') o += "\\\\"; else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t";
        else if (c < 0x20) o += Fmt("\\u%04x", c); else o += (char)c;
    }
    return o;
}
inline std::string CsvCell(const std::string& s) {
    if (s.find_first_of(",\"\n\r") == std::string::npos) return s;
    std::string o = "\""; for (char c : s) { if (c == '"') o += '"'; o += c; } return o + "\"";
}

// W w; w.obj(); w.kv("a", 1); w.key("list"); w.arr(); w.val("x"); w.end(); w.end();  -> {"a":1,"list":["x"]}
class W {
public:
    std::string s;
    W& obj() { sep(); s += '{'; st.push_back({'}', true}); return *this; }
    W& arr() { sep(); s += '['; st.push_back({']', true}); return *this; }
    W& end() { s += st.back().close; st.pop_back(); return *this; }
    W& key(const std::string& k) { sep(); s += "\"" + JEsc(k) + "\":"; afterKey = true; return *this; }
    W& val(const std::string& v) { sep(); s += "\"" + JEsc(v) + "\""; return *this; }
    W& val(const char* v) { return val(std::string(v ? v : "")); }
    W& val(long long v) { sep(); s += std::to_string(v); return *this; }
    W& val(int v) { return val((long long)v); }
    W& val(unsigned v) { return val((long long)v); }
    W& val(size_t v) { return val((long long)v); }
    W& val(bool v) { sep(); s += v ? "true" : "false"; return *this; }
    W& nul() { sep(); s += "null"; return *this; }
    template <class T> W& kv(const std::string& k, const T& v) { key(k); return val(v); }
    W& kvOpt(const std::string& k, const std::string& v) { key(k); if (v.empty()) return nul(); return val(v); }
private:
    struct Lvl { char close; bool first; };
    std::vector<Lvl> st; bool afterKey = false;
    void sep() { if (afterKey) { afterKey = false; return; } if (!st.empty()) { if (!st.back().first) s += ','; st.back().first = false; } }
};

} // namespace wa
