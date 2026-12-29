#pragma once
// hybrid/AsmParse.h -- parse clang -S output (AT&T, x86_64-pc-windows-msvc) into functions of basic
// blocks plus the leftover (non-.text) data. A direct port of tools/hybrid/rmh/asmparse.py.
//
// Each `.seh_proc NAME .. .seh_endproc` region is one function; its body is split into basic blocks at
// labels and after control-flow terminators. `.seh_*` directives are kept inline (build.py keys chunk
// boundaries and the prologue off them); a few forms (handlers, chained, pushframe) mark the function
// un-takeable (Func::refuse). Non-.text sections are collected verbatim as `rest`, with debug / xdata /
// pdata / drectve dropped (the engine re-derives those).
#include <string>
#include <vector>
#include <set>
#include <regex>
#include <cctype>

namespace hybrid {

struct AsmItem { std::string kind; std::string text; };   // kind: "ins" | "seh"

struct Block {
    std::vector<std::string> labels;
    std::vector<AsmItem> items;
    std::string term = "fall";     // fall | jcc | jmp | ret | stop
    std::string target;            // branch target label ("" = none/indirect)
    bool hasTarget = false;
    bool terminal() const { return term == "jmp" || term == "ret" || term == "stop"; }
};

struct Func {
    std::string name;
    std::vector<Block> blocks;
    std::vector<std::string> refuse;    // reasons this function can't be taken over (seh handlers, short branch, ...)
    bool globl = true;
    long entry_off = 0;                 // filled by EmitAsm::probe_sizes
};

namespace asmdetail {

inline std::string strip(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace((unsigned char)s[a])) ++a;
    while (b > a && std::isspace((unsigned char)s[b - 1])) --b;
    return s.substr(a, b - a);
}
inline std::string lower(std::string s) { for (auto& c : s) c = (char)std::tolower((unsigned char)c); return s; }
inline bool startsWith(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }

// first whitespace-separated token
inline std::string mnemonic(const std::string& ins) {
    size_t i = 0; while (i < ins.size() && !std::isspace((unsigned char)ins[i])) ++i;
    return lower(ins.substr(0, i));
}
inline std::string argOf(const std::string& ins) {
    size_t i = 0; while (i < ins.size() && !std::isspace((unsigned char)ins[i])) ++i;
    while (i < ins.size() && std::isspace((unsigned char)ins[i])) ++i;
    return strip(ins.substr(i));
}

inline const std::set<std::string>& jccSet() {
    static const std::set<std::string> s = {"ja","jae","jb","jbe","jc","je","jz","jg","jge","jl","jle","jna",
        "jnae","jnb","jnbe","jnc","jne","jng","jnge","jnl","jnle","jno","jnp","jns","jnz","jo","jp","jpe","jpo","js"};
    return s;
}
inline const std::set<std::string>& shortOnlySet() {
    static const std::set<std::string> s = {"jecxz","jrcxz","loop","loope","loopne","loopnz","loopz","jcxz"};
    return s;
}

// term kind + target; term is "" when not a control-flow end.
inline void termOf(const std::string& ins, std::string& term, std::string& tgt, bool& hasTgt) {
    term.clear(); tgt.clear(); hasTgt = false;
    std::string m = mnemonic(ins), arg = argOf(ins);
    if (m == "ret" || m == "retq" || m == "retw") { term = "ret"; return; }
    if (m == "ud2" || m == "int3" || m == "hlt")  { term = "stop"; return; }
    if (m == "jmp" || m == "jmpq") { term = "jmp"; if (!arg.empty() && arg[0] != '*') { tgt = arg; hasTgt = true; } return; }
    if (jccSet().count(m))       { term = "jcc";   tgt = arg; hasTgt = true; return; }
    if (shortOnlySet().count(m)) { term = "short"; tgt = arg; hasTgt = true; return; }
}

inline std::string sanitizeLabel(const std::string& name) {
    std::string o; for (char c : name) o += (std::isalnum((unsigned char)c) || c == '_') ? c : '_'; return o;
}

inline Func parse_func(const std::string& name, const std::vector<std::string>& body) {
    static const std::regex LABEL(R"(^([.A-Za-z_$@?][\w$.@?]*):\s*(#.*)?$)");
    Func f; f.name = name;
    Block cur;
    for (const std::string& raw : body) {
        std::string s = strip(raw);
        if (s.empty() || s[0] == '#') continue;
        std::smatch mm;
        if (std::regex_match(s, mm, LABEL)) {
            if (!cur.items.empty()) { f.blocks.push_back(std::move(cur)); cur = Block(); }
            cur.labels.push_back(mm[1].str());
            continue;
        }
        if (s[0] == '.') {
            std::string d = s.substr(0, s.find_first_of(" \t"));
            if (startsWith(d, ".seh_")) {
                if (d == ".seh_startepilogue" || d == "seh_startepilogue" || d == ".seh_endepilogue") continue;
                if (d == ".seh_handler" || d == ".seh_handlerdata" || d == ".seh_pushframe" ||
                    d == ".seh_startchained" || d == ".seh_endchained") f.refuse.push_back(d.substr(1));
                cur.items.push_back({"seh", s});
            }
            continue;   // .p2align and friends dropped
        }
        // strip a trailing `# comment`
        size_t h = s.find('#');
        if (h != std::string::npos) { size_t e = h; while (e > 0 && std::isspace((unsigned char)s[e-1])) --e; s = s.substr(0, e); }
        std::string t, tgt; bool hasTgt;
        termOf(s, t, tgt, hasTgt);
        if (t == "short") f.refuse.push_back("short-only-branch:" + mnemonic(s));
        cur.items.push_back({"ins", s});
        if (!t.empty()) {
            cur.term = (t == "stop") ? "stop" : (t == "short") ? "jcc" : t;
            cur.target = tgt; cur.hasTarget = hasTgt;
            f.blocks.push_back(std::move(cur)); cur = Block();
        }
    }
    if (!cur.items.empty() || !cur.labels.empty()) f.blocks.push_back(std::move(cur));
    for (size_t i = 0; i < f.blocks.size(); ++i)
        if (f.blocks[i].labels.empty())
            f.blocks[i].labels.push_back(".Lrm_" + sanitizeLabel(name) + "_" + std::to_string(i));
    return f;
}

inline bool is_text_sec(const std::string& line) {
    std::string s = strip(line);
    if (s == ".text") return true;
    static const std::regex re(R"(\.section\s+\.text)");
    return startsWith(s, ".section") && std::regex_search(s, re);
}
inline bool is_sec_switch(const std::string& s) {
    return s == ".text" || s == ".data" || s == ".bss" || startsWith(s, ".section");
}

// a function body can switch sections (LLVM puts a switch jump table inside .seh_proc..endproc)
inline void split_body(const std::vector<std::string>& lines, std::vector<std::string>& body, std::vector<std::string>& data) {
    bool in_text = true;
    for (const std::string& ln : lines) {
        std::string s = strip(ln);
        if (is_sec_switch(s)) { in_text = is_text_sec(ln); if (!in_text) data.push_back(ln); continue; }
        (in_text ? body : data).push_back(ln);
    }
}

inline std::vector<std::string> drop_debug(const std::vector<std::string>& rest) {
    static const std::regex dbg(R"(\.section\s+(\.debug|\.drectve|\.llvm_addrsig|\.xdata|\.pdata))");
    std::vector<std::string> out; bool skip = false;
    for (const std::string& ln : rest) {
        std::string s = strip(ln);
        if (startsWith(s, ".section")) skip = std::regex_search(s, dbg);
        if (!skip) out.push_back(ln);
    }
    return out;
}

}  // namespace asmdetail

// parse clang -S text -> (funcs, rest). rest holds every non-text section line in order.
inline void parse_asm(const std::string& text, std::vector<Func>& funcs, std::vector<std::string>& rest) {
    using namespace asmdetail;
    std::vector<std::string> lines;
    { size_t p = 0; while (p <= text.size()) { size_t nl = text.find('\n', p);
        if (nl == std::string::npos) { if (p < text.size()) lines.push_back(text.substr(p)); break; }
        lines.push_back(text.substr(p, nl - p)); p = nl + 1; } }
    static const std::set<std::string> skipDir = {".globl",".p2align",".def",".scl",".type",".endef",".addrsig",
        ".addrsig_sym",".att_syntax",".file",".weak",".linkonce"};
    static const std::regex sehProc(R"(^\.seh_proc\s+(\S+))");
    bool in_text = false; size_t i = 0, n = lines.size();
    while (i < n) {
        std::string s = strip(lines[i]);
        if (is_sec_switch(s)) { in_text = is_text_sec(lines[i]); if (!in_text) rest.push_back(lines[i]); ++i; continue; }
        if (in_text) {
            std::smatch mm;
            if (std::regex_search(s, mm, sehProc)) {
                size_t j = i + 1;
                while (j < n && !startsWith(strip(lines[j]), ".seh_endproc")) ++j;
                std::vector<std::string> region(lines.begin() + i + 1, lines.begin() + std::min(j, n));
                std::vector<std::string> body, data; split_body(region, body, data);
                funcs.push_back(parse_func(mm[1].str(), body));
                for (auto& d : data) rest.push_back(d);
                i = j + 1; continue;
            }
            ++i; continue;
        }
        std::string tok0 = s.substr(0, s.find_first_of(" \t"));
        if (!tok0.empty() && skipDir.count(tok0) && rest.empty()) { ++i; continue; }
        if (startsWith(s, "@feat.00") || startsWith(s, ".globl\t@feat") || startsWith(s, ".globl @feat")) { ++i; continue; }
        rest.push_back(lines[i]); ++i;
    }
    rest = drop_debug(rest);
}

}  // namespace hybrid
