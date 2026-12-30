#pragma once
// code/CodeScan.h -- the lightweight multi-language scanner behind `reverseme code`
// (docs/release/SQL.md "Searching code"): language by extension, symbols (functions, types,
// macros, headings, ...), identifier references and the chunks the full-text index is built over.
//
// Deliberately a ctags-class scanner, not a parser: it blanks comments / strings, tracks braces
// (C family, Rust, Go, JS) or indentation (Python), and recognises declarations by shape. It
// finds the definitions a reader would look for; it is not a compiler front end and says so in
// the docs. Pure functions over text, no I/O, so the tests can feed it fixtures.
#include <cctype>
#include <cstdint>
#include <cstring>
#include <set>
#include <string>
#include <vector>

namespace rmcode {

// Bump when the scanner's output changes: `code index` then re-indexes every file once.
static const int kScannerVersion = 1;

struct Sym { int line = 0; std::string kind, name, scope; };

// ---- language by file name ----------------------------------------------------------------------
inline std::string Lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }

// "" = not a text file this tool indexes by default. `anyText` (--all-text) maps the rest to "text".
inline std::string LangOfName(const std::string& path, bool anyText = false) {
    size_t sl = path.find_last_of("/\\");
    std::string base = Lower(sl == std::string::npos ? path : path.substr(sl + 1));
    size_t dot = base.rfind('.');
    std::string ext = dot == std::string::npos ? std::string() : base.substr(dot + 1);
    struct M { const char* ext; const char* lang; };
    static const M kExt[] = {
        {"c","c"},{"h","c"},{"cc","cpp"},{"cpp","cpp"},{"cxx","cpp"},{"c++","cpp"},{"hpp","cpp"},{"hh","cpp"},{"hxx","cpp"},
        {"inl","cpp"},{"ipp","cpp"},{"tpp","cpp"},{"cs","csharp"},{"rs","rust"},{"py","python"},{"pyw","python"},
        {"js","js"},{"mjs","js"},{"cjs","js"},{"jsx","js"},{"ts","ts"},{"tsx","ts"},{"java","java"},{"kt","java"},
        {"go","go"},{"sh","shell"},{"bash","shell"},{"zsh","shell"},{"fish","shell"},{"md","md"},{"markdown","md"},
        {"txt","text"},{"rst","text"},{"json","json"},{"jsonl","json"},{"yaml","yaml"},{"yml","yaml"},{"toml","toml"},
        {"cmake","cmake"},{"mk","make"},{"sql","sql"},{"ps1","powershell"},{"bat","batch"},{"cmd","batch"},
        {"html","html"},{"htm","html"},{"css","css"},{"xml","xml"},{"ini","ini"},{"cfg","ini"},{"lua","lua"},{"rb","ruby"},
        {"php","php"},{"swift","swift"},{"asm","asm"},{"s","asm"},{"inc","asm"},{"def","text"},{"vcxproj","xml"},
        {"filters","xml"},{"csv","text"},{"tsv","text"},{"log","text"},{"tex","text"},{"proto","c"},{"idl","c"},
        {"hlsl","c"},{"glsl","c"},{"wgsl","rust"},{"vert","c"},{"frag","c"},{"m","c"},{"mm","cpp"},{nullptr,nullptr} };
    if (base == "cmakelists.txt") return "cmake";
    for (int i = 0; kExt[i].ext; ++i) if (ext == kExt[i].ext) return kExt[i].lang;
    if (base == "makefile" || base == "gnumakefile") return "make";
    if (base == "dockerfile") return "shell";
    if (base == "license" || base == "readme" || base == "changelog" || base == "authors") return "text";
    return anyText ? "text" : "";
}

// ---- helpers ------------------------------------------------------------------------------------
inline bool IsIdStart(char c) { return isalpha((unsigned char)c) || c == '_' || c == '$'; }
inline bool IsIdChar(char c) { return isalnum((unsigned char)c) || c == '_' || c == '$'; }

inline std::string Trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n"); if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n"); return s.substr(a, b - a + 1);
}

// Comment / string / char-literal blanking, one line at a time, carrying block-comment state.
// Blanked characters become spaces so columns and braces keep their meaning.
struct Blanker {
    bool inBlock = false; bool pyTriple = false; char pyQ = 0;
    bool hash = false;          // '#' starts a comment (python, shell, make, ...)
    bool slash = true;          // // and /* */ comments
    bool backtick = false;      // js template / go raw strings
    bool rawStr = false;        // rust r"..." not handled; apostrophe is a lifetime in rust
    bool aposIsChar = true;
    std::string operator()(const std::string& in) {
        std::string o = in; size_t n = o.size();
        for (size_t i = 0; i < n; ++i) {
            if (pyTriple) {
                if (o[i] == pyQ && i + 2 < n + 0 && o[i + 1] == pyQ && o[i + 2] == pyQ) { o[i] = o[i + 1] = o[i + 2] = ' '; i += 2; pyTriple = false; }
                else o[i] = ' ';
                continue;
            }
            if (inBlock) {
                if (o[i] == '*' && i + 1 < n && o[i + 1] == '/') { o[i] = o[i + 1] = ' '; ++i; inBlock = false; }
                else o[i] = ' ';
                continue;
            }
            char c = o[i];
            if (slash && c == '/' && i + 1 < n && o[i + 1] == '/') { for (size_t k = i; k < n; ++k) o[k] = ' '; break; }
            if (slash && c == '/' && i + 1 < n && o[i + 1] == '*') { o[i] = o[i + 1] = ' '; ++i; inBlock = true; continue; }
            if (hash && c == '#') { for (size_t k = i; k < n; ++k) o[k] = ' '; break; }
            if (hash && (c == '"' || c == '\'') && i + 2 < n && o[i + 1] == c && o[i + 2] == c) {
                pyTriple = true; pyQ = c; o[i] = o[i + 1] = o[i + 2] = ' '; i += 2; continue; }
            if (c == '"' || (c == '\'' && aposIsChar) || (c == '`' && backtick)) {
                size_t j = i + 1;
                while (j < n && o[j] != c) { if (o[j] == '\\' && j + 1 < n) ++j; ++j; }
                // an unterminated ' is an apostrophe in prose or a rust lifetime: leave it
                if (j >= n && c == '\'') continue;
                for (size_t k = i + 1; k < (j < n ? j : n); ++k) o[k] = ' ';
                i = j; continue;
            }
        }
        return o;
    }
};

// ---- C family (c, cpp, csharp, java) ------------------------------------------------------------
namespace detail {

inline bool IsKw(const std::string& w) {
    static const std::set<std::string> k = { "if","for","while","switch","return","catch","sizeof","defined","else","do",
        "throw","new","delete","typeof","decltype","alignof","static_assert","using","case","foreach","lock","fixed",
        "unless","try","finally","synchronized","assert","goto","typedef","operator_","nameof","checked","unchecked",
        "await","yield","when","with","where","select","from","in","is","as","extern","union_","static_cast",
        "reinterpret_cast","const_cast","dynamic_cast","_Alignof","__declspec","__attribute__","alignas","noexcept",
        "requires","__asm","asm","__try","__except","__finally","BOOST_STATIC_ASSERT" };
    return k.count(w) != 0;
}

// the stmt text with `template<...>` / [[...]] / [Attr] groups and attribute macros removed
inline std::string StripDecor(const std::string& s) {
    std::string o; size_t n = s.size();
    for (size_t i = 0; i < n; ++i) {
        if (s.compare(i, 8, "template") == 0 && (i == 0 || !IsIdChar(s[i - 1])) && (i + 8 >= n || !IsIdChar(s[i + 8]))) {
            size_t j = i + 8; while (j < n && s[j] == ' ') ++j;
            if (j < n && s[j] == '<') { int d = 0; for (; j < n; ++j) { if (s[j] == '<') ++d; else if (s[j] == '>' && --d == 0) { ++j; break; } }
                i = j - 1; o += ' '; continue; }
        }
        if (s[i] == '[' && i + 1 < n && s[i + 1] == '[') { size_t e = s.find("]]", i); if (e != std::string::npos) { i = e + 1; o += ' '; continue; } }
        for (const char* m : { "__declspec", "__attribute__", "alignas", "ALIGN", "DECLSPEC_ALIGN", "_Alignas" }) {
            size_t l = strlen(m);
            if (s.compare(i, l, m) == 0 && (i == 0 || !IsIdChar(s[i - 1]))) {
                size_t j = i + l; while (j < n && s[j] == ' ') ++j;
                if (j < n && s[j] == '(') { int d = 0; for (; j < n; ++j) { if (s[j] == '(') ++d; else if (s[j] == ')' && --d == 0) { ++j; break; } }
                    i = j - 1; o += ' '; goto next; }
            }
        }
        o += s[i];
        next:;
    }
    return o;
}

struct Scope { char kind; std::string name; };   // n namespace, c type body, f function / other body

struct CScan {
    std::string lang;
    std::vector<Sym>& out;
    std::vector<Scope> st;
    std::string stmt; std::vector<int> lineOf;     // statement text and a line number per character
    bool anonTypedef = false;                      // `typedef struct { ... } Name;` waiting for Name
    CScan(const std::string& l, std::vector<Sym>& o) : lang(l), out(o) {}

    std::string scopeName() const { std::string s; for (auto& e : st) if (e.kind != 'f' && !e.name.empty()) s += (s.empty() ? "" : "::") + e.name; return s; }
    char top() const { return st.empty() ? 'n' : st.back().kind; }
    bool declCtx() const { return top() != 'f'; }
    int lineAt(size_t pos) const { return pos < lineOf.size() ? lineOf[pos] : (lineOf.empty() ? 1 : lineOf.back()); }
    void add(int line, const char* kind, const std::string& name, const std::string& scope) {
        if (name.empty()) return; out.push_back({ line, kind, name, scope }); }

    // identifier chain ending at `end` (exclusive), e.g. "A::B::name" or "~Name"; returns start
    size_t QualStart(const std::string& s, size_t end) const {
        size_t i = end;
        for (;;) {
            size_t j = i; while (j > 0 && IsIdChar(s[j - 1])) --j;
            if (j > 0 && s[j - 1] == '~') --j;
            if (j == i) return i;
            i = j;
            size_t k = i; while (k > 0 && s[k - 1] == ' ') --k;
            if (k >= 2 && s[k - 1] == ':' && s[k - 2] == ':') { i = k - 2; while (i > 0 && s[i - 1] == ' ') --i; continue; }
            if (lang == "csharp" || lang == "java") { if (k >= 1 && s[k - 1] == '.') { i = k - 1; continue; } }
            return i;
        }
    }
    // line of the first whole-word occurrence of w in the pending statement (its first line if absent)
    int lineOfWord(const std::string& w) const {
        size_t p = 0;
        while ((p = stmt.find(w, p)) != std::string::npos) {
            bool lb = p == 0 || !IsIdChar(stmt[p - 1]), rb = p + w.size() >= stmt.size() || !IsIdChar(stmt[p + w.size()]);
            if (lb && rb) return lineAt(p);
            p += w.size();
        }
        return lineAt(stmt.find_first_not_of(" \t\n"));
    }

    void classifyBrace() {
        std::string raw = Trim(stmt);
        // `public:` / `private:` labels glue onto the next member
        for (const char* lab : { "public:", "private:", "protected:" }) { size_t p; while ((p = raw.find(lab)) != std::string::npos && (p == 0 || raw[p-1] == ' ' || raw[p-1] == ';')) raw.erase(p, strlen(lab)); }
        std::string s = Trim(StripDecor(raw));
        int ln = lineAt(stmt.find_first_not_of(" \t\n"));
        if (s.empty()) { st.push_back({ 'f', "" }); return; }
        auto word = [&](const char* w, size_t from = 0) -> size_t {
            size_t l = strlen(w), p = from;
            while ((p = s.find(w, p)) != std::string::npos) {
                bool lb = p == 0 || !IsIdChar(s[p - 1]); bool rb = p + l >= s.size() || !IsIdChar(s[p + l]);
                if (lb && rb) return p; p += l; }
            return std::string::npos; };
        size_t paren = s.find('(');
        // namespace
        size_t pn = word("namespace");
        if (pn != std::string::npos && (paren == std::string::npos || paren > pn)) {
            std::string nm; size_t i = pn + 9;
            while (i < s.size() && (s[i] == ' ' || IsIdChar(s[i]) || s[i] == ':' || s[i] == '.')) nm += s[i++];
            nm = Trim(nm); add(ln, "namespace", nm, scopeName()); st.push_back({ 'n', nm });
            return;
        }
        if (s.compare(0, 6, "extern") == 0 && paren == std::string::npos) { st.push_back({ 'n', "" }); return; }
        // type
        size_t kwPos = std::string::npos; const char* kwName = nullptr;
        for (const char* kw : { "struct", "class", "union", "enum", "interface", "record", "trait" }) {
            if ((lang == "c" || lang == "cpp") && (!strcmp(kw, "interface") || !strcmp(kw, "record") || !strcmp(kw, "trait"))) continue;
            if (lang == "java" && !strcmp(kw, "struct")) continue;
            size_t p = word(kw); if (p != std::string::npos && (kwPos == std::string::npos || p < kwPos)) { kwPos = p; kwName = kw; } }
        if (kwPos != std::string::npos && (paren == std::string::npos || paren > kwPos + 40)) {
            size_t i = kwPos + strlen(kwName); std::string name;
            // collect identifiers until a base-clause / template / final marker
            std::string cur; std::vector<std::string> ids;
            auto flush = [&] { if (!cur.empty()) { ids.push_back(cur); cur.clear(); } };
            for (; i < s.size(); ++i) {
                char c = s[i];
                if (IsIdChar(c) || (c == ':' && i + 1 < s.size() && s[i + 1] == ':') || (c == ':' && !cur.empty() && i > 0 && s[i - 1] == ':')) cur += c;
                else { flush(); if (c == ':' || c == '<' || c == '(' || c == '=') break; }
            }
            flush();
            while (!ids.empty() && (ids.back() == "final" || ids.back() == "sealed" || ids.back() == "extends" || ids.back() == "implements" || ids.back() == "where")) ids.pop_back();
            for (auto& id : ids) if (id != "class" && id != "struct") name = id;   // last identifier: skips API macros
            const char* kind = !strcmp(kwName, "interface") || !strcmp(kwName, "trait") ? "interface" : kwName;
            bool isTypedef = s.compare(0, 7, "typedef") == 0;
            if (name.empty() || name == "typedef") { if (isTypedef) anonTypedef = true; st.push_back({ 'c', "" }); return; }
            add(lineOfWord(name), kind, name, scopeName());
            st.push_back({ 'c', name });
            return;
        }
        // function: first '(' that follows a plausible name
        size_t from = 0;
        while ((paren = s.find('(', from)) != std::string::npos) {
            size_t e = paren; while (e > 0 && s[e - 1] == ' ') --e;
            size_t b = QualStart(s, e);
            std::string qn = s.substr(b, e - b);
            // operator overloads: operator==, operator()
            size_t op = s.rfind("operator", paren);
            if (op != std::string::npos && op + 8 <= paren && s.find_first_of("){};", op + 8) >= paren) {
                std::string tail = Trim(s.substr(op + 8, paren - op - 8));
                if (tail.size() <= 3 && !tail.empty() && !IsIdChar(tail[0])) { qn = "operator" + tail; b = op; }
                else if (tail == "()" ) { qn = "operator()"; b = op; }
            }
            if (qn.empty() || (b > 0 && s[b - 1] == '@')) { from = paren + 1; continue; }
            std::string last = qn; size_t cc = qn.rfind("::"); if (cc != std::string::npos) last = qn.substr(cc + 2);
            size_t dd = last.rfind('.'); if (dd != std::string::npos) last = last.substr(dd + 1);
            if (IsKw(last) || !(IsIdStart(last[0]) || last[0] == '~' || last.compare(0, 8, "operator") == 0)) { from = paren + 1; continue; }
            bool hasPrefix = !Trim(s.substr(0, b)).empty();
            bool inClass = top() == 'c';
            if (!hasPrefix && !inClass && cc == std::string::npos && lang != "c" && lang != "cpp" && lang != "csharp" && lang != "java") { from = paren + 1; continue; }
            // an `=` before the name means an initializer expression, not a definition
            std::string pre = s.substr(0, b); int pd = 0; bool eq = false;
            for (char c : pre) { if (c == '(') ++pd; else if (c == ')') --pd; else if (c == '=' && pd == 0) eq = true; }
            if (eq) break;
            std::string scope = scopeName();
            if (cc != std::string::npos) { std::string q = qn.substr(0, cc); scope = scope.empty() ? q : scope + "::" + q; }
            add(lineOfWord(last), (inClass || cc != std::string::npos) ? "method" : "function", last, scope);
            st.push_back({ 'f', "" });
            return;
        }
        st.push_back({ 'f', "" });
    }

    void classifyDecl() {
        std::string s = Trim(StripDecor(stmt));
        if (s.empty()) return;
        int ln = lineAt(stmt.find_first_not_of(" \t\n"));
        if (anonTypedef) {
            anonTypedef = false;
            size_t i = 0; while (i < s.size() && !IsIdStart(s[i])) ++i;
            size_t j = i; while (j < s.size() && IsIdChar(s[j])) ++j;
            if (j > i) add(ln, "typedef", s.substr(i, j - i), scopeName());
            return;
        }
        if (s.compare(0, 7, "typedef") == 0) {
            size_t pf = s.find("(*"); std::string name;
            if (pf != std::string::npos) { size_t i = pf + 2; while (i < s.size() && s[i] == ' ') ++i; size_t j = i; while (j < s.size() && IsIdChar(s[j])) ++j; name = s.substr(i, j - i); }
            else { size_t e = s.size(); while (e > 0 && !IsIdChar(s[e - 1])) --e; size_t b = e; while (b > 0 && IsIdChar(s[b - 1])) --b; name = s.substr(b, e - b); }
            add(ln, "typedef", name, scopeName());
            return;
        }
        if (s.compare(0, 5, "using") == 0 && (lang == "cpp")) {
            size_t eq = s.find('=');
            if (eq != std::string::npos) { std::string nm = Trim(s.substr(5, eq - 5)); add(ln, "alias", nm, scopeName()); }
            return;
        }
        // variable / constant with an initializer at namespace or class level
        if (top() != 'f') {
            size_t eq = s.find('='); size_t par = s.find('(');
            if (eq != std::string::npos && (par == std::string::npos || par > eq) && !(eq + 1 < s.size() && s[eq + 1] == '=')) {
                size_t e = eq; while (e > 0 && !IsIdChar(s[e - 1]) && s[e - 1] != ']') --e;
                if (e > 0 && s[e - 1] == ']') { while (e > 0 && s[e - 1] != '[') --e; while (e > 0 && !IsIdChar(s[e - 1])) --e; }
                size_t b = e; while (b > 0 && IsIdChar(s[b - 1])) --b;
                std::string nm = s.substr(b, e - b);
                if (!nm.empty() && IsIdStart(nm[0]) && !IsKw(nm) && b > 0) add(ln, top() == 'c' ? "field" : "variable", nm, scopeName());
            }
        }
    }

    void feed(const std::string& code, int lineNo) {
        for (size_t i = 0; i < code.size(); ++i) {
            char c = code[i];
            if (!declCtx()) {
                if (c == '{') st.push_back({ 'f', "" });
                else if (c == '}') { if (!st.empty()) st.pop_back(); }
                continue;
            }
            if (c == '{') {
                // `= { ... }` initializers and lambdas are bodies we skip
                classifyBrace(); stmt.clear(); lineOf.clear();
            } else if (c == '}') {
                bool wasAnon = false;
                if (!st.empty()) { if (st.back().kind == 'c' && st.back().name.empty()) wasAnon = true; st.pop_back(); }
                (void)wasAnon;
                stmt.clear(); lineOf.clear();
            } else if (c == ';') { classifyDecl(); stmt.clear(); lineOf.clear(); }
            else { stmt += c; lineOf.push_back(lineNo); if (stmt.size() > 3000) { stmt.clear(); lineOf.clear(); } }
        }
        if (declCtx()) { stmt += ' '; lineOf.push_back(lineNo); }
    }
};

} // namespace detail

inline void ScanC(const std::string& lang, const std::vector<std::string>& lines, std::vector<Sym>& out) {
    Blanker bl; bl.aposIsChar = true;
    detail::CScan sc(lang, out);
    bool cont = false;   // inside a preprocessor directive continued with a backslash
    for (size_t li = 0; li < lines.size(); ++li) {
        const std::string& raw = lines[li];
        std::string code = bl(raw);
        size_t a = code.find_first_not_of(" \t");
        bool pp = cont || (a != std::string::npos && code[a] == '#' && (lang == "c" || lang == "cpp"));
        if (pp) {
            if (!cont && a != std::string::npos) {
                size_t p = a + 1; while (p < raw.size() && (raw[p] == ' ' || raw[p] == '\t')) ++p;
                if (raw.compare(p, 6, "define") == 0) {
                    p += 6; while (p < raw.size() && (raw[p] == ' ' || raw[p] == '\t')) ++p;
                    size_t q = p; while (q < raw.size() && IsIdChar(raw[q])) ++q;
                    if (q > p) sc.add((int)li + 1, "macro", raw.substr(p, q - p), "");
                }
            }
            cont = !raw.empty() && raw.back() == '\\';
            continue;
        }
        sc.feed(code, (int)li + 1);
    }
}

// ---- brace languages with simple line shapes (rust, go, js/ts) ------------------------------------
inline std::string FirstId(const std::string& s, size_t from) {
    size_t i = from; while (i < s.size() && !IsIdStart(s[i])) ++i;
    size_t j = i; while (j < s.size() && IsIdChar(s[j])) ++j; return s.substr(i, j - i);
}
inline bool StartsWord(const std::string& s, size_t pos, const char* w) {
    size_t l = strlen(w); return s.compare(pos, l, w) == 0 && (pos + l >= s.size() || !IsIdChar(s[pos + l]));
}

inline void ScanRust(const std::vector<std::string>& lines, std::vector<Sym>& out) {
    Blanker bl; bl.aposIsChar = false;
    int depth = 0; std::vector<std::pair<int, std::string>> impls;   // depth at which an impl/trait/mod opened
    for (size_t li = 0; li < lines.size(); ++li) {
        std::string s = bl(lines[li]);
        size_t a = s.find_first_not_of(" \t"); int ln = (int)li + 1;
        if (a != std::string::npos) {
            size_t p = a;
            static const char* mods[] = { "pub", "async", "unsafe", "const", "extern", "default" };
            for (bool again = true; again;) { again = false;
                if (s.compare(p, 4, "pub(") == 0) { size_t e = s.find(')', p); if (e != std::string::npos) { p = e + 1; while (p < s.size() && s[p] == ' ') ++p; again = true; continue; } }
                for (const char* m : mods) if (StartsWord(s, p, m) && !StartsWord(s, p, "const") ) { p += strlen(m); while (p < s.size() && s[p] == ' ') ++p; again = true; }
                if (StartsWord(s, p, "const") && !StartsWord(s, p + 6, "fn") && s.compare(p + 6, 2, "fn") != 0) break;
                if (StartsWord(s, p, "const") && s.find("fn ", p) != std::string::npos) { p += 6; while (p < s.size() && s[p] == ' ') ++p; again = true; } }
            std::string scope; for (auto& im : impls) scope += (scope.empty() ? "" : "::") + im.second;
            if (StartsWord(s, p, "fn")) { std::string n = FirstId(s, p + 2); out.push_back({ ln, scope.empty() ? "function" : "method", n, scope }); }
            else if (StartsWord(s, p, "struct")) out.push_back({ ln, "struct", FirstId(s, p + 6), scope });
            else if (StartsWord(s, p, "enum")) out.push_back({ ln, "enum", FirstId(s, p + 4), scope });
            else if (StartsWord(s, p, "union")) out.push_back({ ln, "union", FirstId(s, p + 5), scope });
            else if (StartsWord(s, p, "type")) out.push_back({ ln, "typedef", FirstId(s, p + 4), scope });
            else if (StartsWord(s, p, "static") || (StartsWord(s, p, "const") && !StartsWord(s, p, "const fn"))) { size_t q = p + (s[p+1] == 't' ? 6 : 5); out.push_back({ ln, "variable", FirstId(s, q + (StartsWord(s, q + 1, "mut") ? 4 : 0)), scope }); }
            else if (StartsWord(s, p, "macro_rules")) out.push_back({ ln, "macro", FirstId(s, p + 11), scope });
            else if (StartsWord(s, p, "trait")) { std::string n = FirstId(s, p + 5); out.push_back({ ln, "interface", n, scope }); if (s.find('{') != std::string::npos) impls.push_back({ depth, n }); }
            else if (StartsWord(s, p, "mod")) { std::string n = FirstId(s, p + 3); out.push_back({ ln, "namespace", n, scope }); if (s.find('{') != std::string::npos) impls.push_back({ depth, n }); }
            else if (StartsWord(s, p, "impl")) {
                size_t fo = s.find(" for ", p); std::string t = fo != std::string::npos ? Trim(s.substr(fo + 5)) : Trim(s.substr(p + 4));
                size_t ge = t.find_first_of("<{ ("); if (ge == 0 && t[0] == '<') { int d = 0; size_t k = 0; for (; k < t.size(); ++k) { if (t[k] == '<') ++d; else if (t[k] == '>' && --d == 0) { ++k; break; } } t = Trim(t.substr(k)); ge = t.find_first_of("<{ ("); }
                t = t.substr(0, ge); if (!t.empty() && s.find('{') != std::string::npos) impls.push_back({ depth, t });
            }
        }
        for (char c : s) { if (c == '{') ++depth; else if (c == '}') { --depth; while (!impls.empty() && impls.back().first >= depth) impls.pop_back(); } }
    }
}

inline void ScanGo(const std::vector<std::string>& lines, std::vector<Sym>& out) {
    Blanker bl; bl.backtick = true;
    for (size_t li = 0; li < lines.size(); ++li) {
        std::string s = bl(lines[li]); int ln = (int)li + 1;
        if (s.compare(0, 5, "func ") == 0) {
            size_t p = 5; std::string scope;
            if (s[p] == '(') { size_t e = s.find(')', p); std::string r = s.substr(p + 1, e == std::string::npos ? std::string::npos : e - p - 1);
                size_t sp = r.find_last_of(" *"); scope = sp == std::string::npos ? r : r.substr(sp + 1); p = e == std::string::npos ? s.size() : e + 1; }
            std::string n = FirstId(s, p); out.push_back({ ln, scope.empty() ? "function" : "method", n, scope });
        } else if (s.compare(0, 5, "type ") == 0) {
            std::string n = FirstId(s, 5);
            out.push_back({ ln, s.find(" interface") != std::string::npos ? "interface" : s.find(" struct") != std::string::npos ? "struct" : "typedef", n, "" });
        }
    }
}

inline void ScanJs(const std::string& lang, const std::vector<std::string>& lines, std::vector<Sym>& out) {
    Blanker bl; bl.backtick = true; int depth = 0; std::vector<std::pair<int, std::string>> classes;
    for (size_t li = 0; li < lines.size(); ++li) {
        std::string s = bl(lines[li]); int ln = (int)li + 1;
        size_t a = s.find_first_not_of(" \t");
        if (a != std::string::npos) {
            size_t p = a;
            for (bool again = true; again;) { again = false;
                for (const char* m : { "export", "default", "declare", "abstract", "async" }) if (StartsWord(s, p, m)) { p += strlen(m); while (p < s.size() && s[p] == ' ') ++p; again = true; } }
            std::string scope = classes.empty() ? std::string() : classes.back().second;
            if (StartsWord(s, p, "function")) { size_t q = p + 8; while (q < s.size() && (s[q] == ' ' || s[q] == '*')) ++q; out.push_back({ ln, "function", FirstId(s, q), scope }); }
            else if (StartsWord(s, p, "class")) { std::string n = FirstId(s, p + 5); out.push_back({ ln, "class", n, "" }); if (s.find('{') != std::string::npos) classes.push_back({ depth, n }); }
            else if (lang == "ts" && StartsWord(s, p, "interface")) out.push_back({ ln, "interface", FirstId(s, p + 9), "" });
            else if (lang == "ts" && StartsWord(s, p, "type")) out.push_back({ ln, "typedef", FirstId(s, p + 4), "" });
            else if (lang == "ts" && StartsWord(s, p, "enum")) out.push_back({ ln, "enum", FirstId(s, p + 4), "" });
            else if (StartsWord(s, p, "const") || StartsWord(s, p, "let") || StartsWord(s, p, "var")) {
                size_t q = p + (StartsWord(s, p, "const") ? 5 : 3); std::string n = FirstId(s, q);
                size_t eq = s.find('=', q);
                if (eq != std::string::npos && depth == 0) {
                    std::string rest = Trim(s.substr(eq + 1));
                    bool fn = rest.compare(0, 8, "function") == 0 || rest.compare(0, 5, "async") == 0 || rest.find("=>") != std::string::npos;
                    out.push_back({ ln, fn ? "function" : "variable", n, "" }); }
            } else if (!classes.empty() && depth == classes.back().first + 1) {
                size_t q = p; for (bool again = true; again;) { again = false;
                    for (const char* m : { "static", "public", "private", "protected", "readonly", "get", "set", "async" }) if (StartsWord(s, q, m) && q + strlen(m) < s.size() && s[q + strlen(m)] == ' ') { q += strlen(m); while (q < s.size() && s[q] == ' ') ++q; again = true; } }
                std::string n = FirstId(s, q);
                size_t pe = q + n.size();
                while (pe < s.size() && s[pe] == ' ') ++pe;
                static const std::set<std::string> kw = { "if","for","while","switch","catch","function","return","else","do","try","new","super","this" };
                if (!n.empty() && IsIdStart(s[q]) && pe < s.size() && s[pe] == '(' && !kw.count(n)) out.push_back({ ln, "method", n, scope });
            }
        }
        for (char c : s) { if (c == '{') ++depth; else if (c == '}') { --depth; while (!classes.empty() && classes.back().first >= depth) classes.pop_back(); } }
    }
}

inline void ScanPython(const std::vector<std::string>& lines, std::vector<Sym>& out) {
    Blanker bl; bl.slash = false; bl.hash = true;
    std::vector<std::pair<int, std::string>> cls;   // indent, class name
    for (size_t li = 0; li < lines.size(); ++li) {
        std::string s = bl(lines[li]); int ln = (int)li + 1;
        size_t a = s.find_first_not_of(" \t"); if (a == std::string::npos) continue;
        int ind = (int)a;
        while (!cls.empty() && cls.back().first >= ind) cls.pop_back();
        size_t p = a; if (StartsWord(s, p, "async")) { p += 5; while (p < s.size() && s[p] == ' ') ++p; }
        std::string scope; for (auto& c : cls) scope += (scope.empty() ? "" : ".") + c.second;
        if (StartsWord(s, p, "def")) out.push_back({ ln, scope.empty() ? "function" : "method", FirstId(s, p + 3), scope });
        else if (StartsWord(s, p, "class")) { std::string n = FirstId(s, p + 5); out.push_back({ ln, "class", n, scope }); cls.push_back({ ind, n }); }
        else if (ind == 0) {
            size_t q = 0; while (q < s.size() && IsIdChar(s[q])) ++q;
            size_t e = q; while (e < s.size() && s[e] == ' ') ++e;
            if (q > 0 && e < s.size() && s[e] == '=' && (e + 1 >= s.size() || s[e + 1] != '=')) {
                std::string n = s.substr(0, q); bool up = true; for (char c : n) if (islower((unsigned char)c)) up = false;
                if (up) out.push_back({ ln, "variable", n, "" }); }
        }
    }
}

inline void ScanShell(const std::vector<std::string>& lines, std::vector<Sym>& out) {
    Blanker bl; bl.slash = false; bl.hash = true; bl.aposIsChar = true;
    for (size_t li = 0; li < lines.size(); ++li) {
        const std::string& raw = lines[li]; int ln = (int)li + 1;
        size_t a = raw.find_first_not_of(" \t"); if (a == std::string::npos || raw[a] == '#') continue;
        if (StartsWord(raw, a, "function")) { std::string n = FirstId(raw, a + 8); if (!n.empty()) out.push_back({ ln, "function", n, "" }); continue; }
        size_t q = a; while (q < raw.size() && (IsIdChar(raw[q]) || raw[q] == '-' || raw[q] == ':')) ++q;
        size_t e = q; while (e < raw.size() && raw[e] == ' ') ++e;
        if (q > a && e + 1 < raw.size() && raw[e] == '(' && raw[e + 1] == ')') out.push_back({ ln, "function", raw.substr(a, q - a), "" });
    }
}

inline void ScanMarkdown(const std::vector<std::string>& lines, std::vector<Sym>& out) {
    bool fence = false; std::vector<std::pair<int, std::string>> hs;
    for (size_t li = 0; li < lines.size(); ++li) {
        const std::string& s = lines[li];
        if (s.compare(0, 3, "```") == 0 || s.compare(0, 3, "~~~") == 0) { fence = !fence; continue; }
        if (fence || s.empty() || s[0] != '#') continue;
        size_t n = 0; while (n < s.size() && s[n] == '#') ++n;
        if (n > 6 || n >= s.size() || s[n] != ' ') continue;
        std::string t = Trim(s.substr(n)); while (!t.empty() && t.back() == '#') t.pop_back(); t = Trim(t);
        while (!hs.empty() && hs.back().first >= (int)n) hs.pop_back();
        out.push_back({ (int)li + 1, "heading", t, hs.empty() ? std::string() : hs.back().second });
        hs.push_back({ (int)n, t });
    }
}

inline void ScanCmake(const std::vector<std::string>& lines, std::vector<Sym>& out) {
    static const char* kw[] = { "function", "macro", "add_executable", "add_library", "project", "add_custom_target", nullptr };
    for (size_t li = 0; li < lines.size(); ++li) {
        std::string s = Trim(lines[li]); std::string l = Lower(s);
        for (int i = 0; kw[i]; ++i) { size_t k = strlen(kw[i]);
            if (l.compare(0, k, kw[i]) == 0) { size_t p = k; while (p < s.size() && s[p] == ' ') ++p;
                if (p < s.size() && s[p] == '(') { out.push_back({ (int)li + 1, i < 2 ? "function" : "target", FirstId(s, p + 1), "" }); break; } } }
    }
}

// Symbols of a text. `lang` is a LangOfName result.
inline void ScanSymbols(const std::string& lang, const std::vector<std::string>& lines, std::vector<Sym>& out) {
    if (lang == "c" || lang == "cpp" || lang == "csharp" || lang == "java") ScanC(lang, lines, out);
    else if (lang == "rust") ScanRust(lines, out);
    else if (lang == "go") ScanGo(lines, out);
    else if (lang == "js" || lang == "ts") ScanJs(lang, lines, out);
    else if (lang == "python") ScanPython(lines, out);
    else if (lang == "shell") ScanShell(lines, out);
    else if (lang == "md") ScanMarkdown(lines, out);
    else if (lang == "cmake") ScanCmake(lines, out);
}

// a .h file is C++ when it says so (namespace / class / template / :: / std)
inline std::string SniffHeaderLang(const std::string& text) {
    size_t n = std::min<size_t>(text.size(), 60000);
    std::string h = text.substr(0, n);
    for (const char* k : { "namespace ", "class ", "template", "std::", "::", "constexpr", "nullptr" })
        if (h.find(k) != std::string::npos) return "cpp";
    return "c";
}

inline bool HasSymbols(const std::string& lang) {
    return lang == "c" || lang == "cpp" || lang == "csharp" || lang == "java" || lang == "rust" || lang == "go" || lang == "js" ||
           lang == "ts" || lang == "python" || lang == "shell" || lang == "md" || lang == "cmake";
}

// ---- identifier references ------------------------------------------------------------------------
inline const std::set<std::string>& Stoplist() {
    static const std::set<std::string> k = { "the","and","for","not","with","this","that","from","are","was","int","char","void","const",
        "static","struct","class","return","else","while","break","continue","switch","case","default","sizeof","typedef","unsigned",
        "signed","long","short","double","float","bool","true","false","null","nullptr","new","delete","try","catch","throw","auto",
        "using","namespace","template","typename","public","private","protected","virtual","inline","extern","volatile","enum","union",
        "include","define","ifdef","ifndef","endif","pragma","elif","def","import","pass","self","None","True","False","lambda",
        "async","await","let","var","function","fn","pub","mut","impl","use","mod","func","type","package","string","uint8_t",
        "uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t","size_t","std","nullptr_t","operator","final","override" };
    return k;
}

// Calls f(name) once per distinct identifier (>= 3 characters, not a keyword) of a line.
template <class F> inline void ForEachIdent(const std::string& line, F f) {
    std::vector<std::string> seen;
    size_t n = line.size();
    for (size_t i = 0; i < n;) {
        if (!IsIdStart(line[i])) { ++i; continue; }
        size_t j = i; while (j < n && IsIdChar(line[j])) ++j;
        if (j - i >= 3 && !(i > 0 && isdigit((unsigned char)line[i - 1]))) {
            std::string w = line.substr(i, j - i);
            if (!Stoplist().count(w) && std::find(seen.begin(), seen.end(), w) == seen.end()) { seen.push_back(w); f(w); }
        }
        i = j;
    }
}

// ---- chunks for the full-text index -----------------------------------------------------------------
struct Chunk { int from = 0, to = 0; };   // 1-based inclusive line range

// Blocks of ~12-48 lines: a chunk closes at a blank line once it holds 20 lines, at 48 lines
// regardless, and before a function / type / heading symbol line once it holds 8 lines.
inline std::vector<Chunk> MakeChunks(const std::vector<std::string>& lines, const std::vector<Sym>& syms) {
    std::set<int> starts; for (auto& s : syms) if (s.kind != "variable" && s.kind != "macro") starts.insert(s.line);
    std::vector<Chunk> out; int from = 1; int n = (int)lines.size();
    for (int i = 1; i <= n; ++i) {
        int len = i - from + 1; bool blank = Trim(lines[i - 1]).empty();
        bool closeHere = (blank && len >= 20) || len >= 48 || i == n;
        bool closeBefore = i < n && starts.count(i + 1) && len >= 8;
        if (closeHere || closeBefore) {
            bool allBlank = true; for (int k = from; k <= i && allBlank; ++k) if (!Trim(lines[k - 1]).empty()) allBlank = false;
            if (!allBlank) out.push_back({ from, i });
            from = i + 1;
        }
    }
    return out;
}

} // namespace rmcode
