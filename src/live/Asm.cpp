// live/Asm.cpp -- see Asm.h.
#include "live/Asm.h"
#include "live/Expr.h"
#include <asmjit/x86.h>
#include <asmtk/asmtk.h>
#include <cctype>
#include <cstring>
#include <algorithm>
#include <set>

namespace liveasm {
static thread_local SymFn g_first;
void SetFirstNames(SymFn f) { g_first = std::move(f); }
namespace {

std::string Lower(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }
std::string Trim(const std::string& s) { size_t a = s.find_first_not_of(" \t\r"), b = s.find_last_not_of(" \t\r"); return a == std::string::npos ? "" : s.substr(a, b - a + 1); }
std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

bool IsReg(const std::string& t0) {
    std::string t = Lower(t0);
    static const char* fixed[] = { "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","eax","ebx","ecx","edx","esi","edi","ebp","esp","ax","bx","cx","dx","si","di","bp","sp",
        "al","bl","cl","dl","ah","bh","ch","dh","sil","dil","bpl","spl","rip","eip","cs","ds","es","fs","gs","ss" };
    for (auto f : fixed) if (t == f) return true;
    auto num = [&](size_t from) { if (from >= t.size()) return false; for (size_t i = from; i < t.size(); ++i) if (!isdigit((unsigned char)t[i])) return false; return true; };
    if (t.size() >= 2 && t[0] == 'r' && isdigit((unsigned char)t[1])) {   // r8..r15, r8d/w/b
        std::string n = t.substr(1); char last = n.back();
        if (last == 'd' || last == 'w' || last == 'b') n.pop_back();
        return !n.empty() && std::all_of(n.begin(), n.end(), [](char c) { return isdigit((unsigned char)c); });
    }
    for (const char* p : { "xmm", "ymm", "zmm", "mm", "cr", "dr" }) { size_t n = strlen(p); if (t.compare(0, n, p) == 0 && num(n)) return true; }
    if (t.size() == 2 && t[0] == 'k' && isdigit((unsigned char)t[1])) return true;
    if (t.compare(0, 2, "st") == 0) return true;
    return false;
}

// Value of a constant expression in CE / x64dbg form: hex numbers, #dec, (float)x, names.
bool Const(const std::string& e0, const SymFn& sym, uint64_t& v, std::string& err) {
    std::string e = Trim(e0);
    if (Lower(e).compare(0, 7, "(float)") == 0) { float f = (float)atof(e.c_str() + 7); uint32_t u; memcpy(&u, &f, 4); v = u; return true; }
    if (Lower(e).compare(0, 8, "(double)") == 0) { double d = atof(e.c_str() + 8); memcpy(&v, &d, 8); return true; }
    std::string x; for (size_t i = 0; i < e.size(); ++i) x += (e[i] == '#') ? '.' : e[i];   // #123 -> .123 (decimal)
    liveexpr::Env env;
    env.name = sym;
    env.first = g_first;
    return liveexpr::Eval(x, env, v, err);
}

// Split operands at top-level commas.
std::vector<std::string> Operands(const std::string& s) {
    std::vector<std::string> v; std::string cur; int depth = 0; bool q = false;
    for (char c : s) {
        if (c == '\'' || c == '"') q = !q;
        if (!q && c == '[') ++depth; if (!q && c == ']') --depth;
        if (c == ',' && depth == 0 && !q) { v.push_back(Trim(cur)); cur.clear(); } else cur += c;
    }
    if (!Trim(cur).empty()) v.push_back(Trim(cur));
    return v;
}

// [base + index*scale + constants] -> registers kept, every constant term evaluated and summed. abs: no register.
bool Memory(const std::string& in, const SymFn& sym, std::string& regs, uint64_t& disp, bool& abs, std::string& err) {
    regs.clear(); disp = 0; abs = true;
    size_t i = 0; int sign = 1;
    while (i < in.size()) {
        while (i < in.size() && isspace((unsigned char)in[i])) ++i;
        if (i >= in.size()) break;
        if (in[i] == '+') { sign = 1; ++i; continue; }
        if (in[i] == '-') { sign = -1; ++i; continue; }
        size_t j = i; int par = 0;
        while (j < in.size() && (par > 0 || (in[j] != '+' && in[j] != '-'))) { if (in[j] == '(') ++par; if (in[j] == ')') --par; ++j; }
        std::string term = Trim(in.substr(i, j - i)); i = j;
        std::string head = term.substr(0, term.find('*'));
        if (IsReg(Trim(head))) {
            if (sign < 0) { err = "a register cannot be subtracted: " + term; return false; }
            regs += (regs.empty() ? "" : " + ") + term; abs = false; continue;
        }
        uint64_t v = 0;
        if (!Const(term, sym, v, err)) return false;
        disp += sign > 0 ? v : (uint64_t)(-(int64_t)v);
        sign = 1;
    }
    return true;
}

bool Encode(const std::string& line, uint64_t addr, std::vector<uint8_t>& out, std::string& err) {
    using namespace asmjit;
    Environment env(Arch::kX64);
    CodeHolder code;
    if (code.init(env, addr) != Error::kOk) { err = "assembler init"; return false; }
    x86::Assembler a(&code);
    asmtk::AsmParser p(&a);
    Error e = p.parse(line.c_str());
    if (e != Error::kOk) { err = DebugUtils::error_as_string(e); return false; }
    code.flatten(); code.resolve_cross_section_fixups(); code.relocate_to_base(addr);
    CodeBuffer& b = code.text_section()->buffer();
    out.assign(b.data(), b.data() + b.size());
    return true;
}

bool Data(const std::string& op, const std::vector<std::string>& args, const SymFn& sym, std::vector<uint8_t>& out, std::string& err) {
    int w = op == "db" ? 1 : op == "dw" ? 2 : op == "dd" ? 4 : 8;
    for (auto& a0 : args) {
        // db also takes space-separated bytes (CE: db 90 90 90) mixed with quoted text: split on spaces outside quotes
        std::vector<std::string> parts;
        { std::string cur; char q = 0;
          for (char c : a0) {
              if (q) { cur += c; if (c == q) q = 0; continue; }
              if (c == '\'' || c == '"') { q = c; cur += c; continue; }
              if (isspace((unsigned char)c) && w == 1) { if (!cur.empty()) { parts.push_back(cur); cur.clear(); } continue; }
              cur += c;
          }
          if (!cur.empty()) parts.push_back(cur); }
        for (auto& a : parts) {
            if (a.size() >= 2 && (a[0] == '\'' || a[0] == '"') && a.back() == a[0]) { for (size_t i = 1; i + 1 < a.size(); ++i) { out.push_back((uint8_t)a[i]); for (int k = 1; k < w; ++k) out.push_back(0); } continue; }
            uint64_t v = 0; if (!Const(a, sym, v, err)) return false;
            for (int k = 0; k < w; ++k) out.push_back((uint8_t)(v >> (8 * k)));
        }
    }
    return true;
}

} // namespace

bool AssembleLine(const std::string& line0, uint64_t addr, const SymFn& sym, std::vector<uint8_t>& out, std::string& err) {
    out.clear();
    std::string line = Trim(line0);
    if (line.empty()) return true;
    // mnemonic (with prefixes) and operands
    std::string head, rest; size_t i = 0;
    for (;;) {
        size_t j = line.find_first_of(" \t", i);
        std::string w = Lower(line.substr(i, j == std::string::npos ? std::string::npos : j - i));
        head += (head.empty() ? "" : " ") + w;
        if (j == std::string::npos) { rest.clear(); break; }
        i = line.find_first_not_of(" \t", j);
        if (w == "rep" || w == "repe" || w == "repz" || w == "repne" || w == "repnz" || w == "lock") continue;
        rest = line.substr(i); break;
    }
    auto args = Operands(rest);
    if (head == "db" || head == "dw" || head == "dd" || head == "dq") return Data(head, args, sym, out, err);
    if (head == "nop" && args.size() == 1 && !IsReg(args[0]) && args[0].find('[') == std::string::npos) {   // CE: nop N
        uint64_t n = 0; if (!Const(args[0], sym, n, err)) return false;
        if (n > 4096) { err = "nop count too large"; return false; }
        out.assign((size_t)n, 0x90); return true;
    }
    bool branch = head == "jmp" || head == "call" || (head.size() >= 2 && head[0] == 'j') || head == "loop" || head == "jrcxz";
    std::vector<std::string> ops; std::string ripTarget; int ripIdx = -1; uint64_t ripAbs = 0;
    bool haveConst = false; uint64_t lastConst = 0;
    for (size_t k = 0; k < args.size(); ++k) {
        std::string o = args[k];
        size_t lb = o.find('[');
        if (lb != std::string::npos) {
            size_t rb = o.rfind(']');
            if (rb == std::string::npos || rb < lb) { err = "missing ] in " + o; return false; }
            std::string prefix = o.substr(0, lb), inner = o.substr(lb + 1, rb - lb - 1);
            std::string seg; size_t colon = inner.find(':');
            if (colon != std::string::npos && IsReg(Trim(inner.substr(0, colon)))) { seg = Trim(inner.substr(0, colon)) + ":"; inner = inner.substr(colon + 1); }
            std::string regs; uint64_t disp = 0; bool abs = true;
            if (!Memory(inner, sym, regs, disp, abs, err)) return false;
            if (abs && (disp > 0x7FFFFFFFull) && seg.empty()) { ripIdx = (int)ops.size(); ripAbs = disp; ripTarget = prefix; ops.push_back(""); continue; }
            std::string m = prefix + "[" + seg;
            if (!regs.empty()) m += regs;
            if (disp || regs.empty()) { int64_t sd = (int64_t)disp; m += regs.empty() ? Hex(disp) : (sd < 0 ? " - " + Hex((uint64_t)(-sd)) : " + " + Hex(disp)); }
            ops.push_back(m + "]");
            continue;
        }
        std::string lo = Lower(o);
        if (IsReg(o) || lo.find(" ptr") != std::string::npos) { ops.push_back(o); continue; }
        uint64_t v = 0;
        if (!Const(o, sym, v, err)) { err = "operand '" + o + "': " + err; return false; }
        ops.push_back(Hex(v));
        haveConst = true; lastConst = v;
    }
    // A jump / call more than 2 GB away (memory allocated far from the code, as under Wine): the absolute forms
    if (branch && args.size() == 1 && haveConst && ops.size() == 1) {
        int64_t d = (int64_t)(lastConst - (addr + 5));
        if (d > 0x7FFFFFFFLL || d < -0x80000000LL) {
            auto q = [&](uint64_t v) { for (int k = 0; k < 8; ++k) out.push_back((uint8_t)(v >> (8 * k))); };
            if (head == "jmp") { out = { 0xFF, 0x25, 0, 0, 0, 0 }; q(lastConst); return true; }                       // jmp [rip+0]; dq target
            if (head == "call") { out = { 0xFF, 0x15, 2, 0, 0, 0, 0xEB, 0x08 }; q(lastConst); return true; }         // call [rip+2]; jmp +8; dq target
            err = "a conditional jump cannot reach " + Hex(lastConst) + " (more than 2 GB away): jump to a label next to it that does a jmp";
            return false;
        }
    }
    auto build = [&](int64_t ripDisp) {
        std::string s = head;
        for (size_t k = 0; k < ops.size(); ++k) {
            s += k ? ", " : " ";
            if ((int)k == ripIdx) { char b[48]; snprintf(b, sizeof b, "[rip %c 0x%llX]", ripDisp < 0 ? '-' : '+', (unsigned long long)(ripDisp < 0 ? -ripDisp : ripDisp)); s += ripTarget + b; }
            else s += ops[k];
        }
        return s;
    };
    if (ripIdx < 0) return Encode(build(0), addr, out, err);
    // RIP-relative: the displacement depends on the instruction's length, which does not depend on the displacement
    // (always disp32): assemble once to learn the length, then for real.
    if (!Encode(build(0x10000000), addr, out, err)) return false;
    int64_t d = (int64_t)(ripAbs - (addr + out.size()));
    if (d <= 0x7FFFFFFFLL && d >= -0x80000000LL) return Encode(build(d), addr, out, err);
    // More than 2 GB away (code in far memory reading the program's data): through a scratch register the
    // instruction does not use -- push it, load the address, the instruction on [reg], pop it (no flag changes).
    auto far = [&](const std::string& why) { err = "the address " + Hex(ripAbs) + " is more than 2 GB from here and " + why; return false; };
    if (head == "lea" && ripIdx == 1 && ops.size() == 2) return Encode("mov " + ops[0] + ", " + Hex(ripAbs), addr, out, err);
    if (branch || head == "push" || head == "pop" || head.find("ret") != std::string::npos) return far(head + " cannot take it through a register");
    std::set<std::string> words;
    { std::string w; for (char c : Lower(line) + " ") { if (isalnum((unsigned char)c)) w += c; else { if (!w.empty()) words.insert(w); w.clear(); } } }
    for (const char* sp : { "rsp", "esp", "sp", "spl" }) if (words.count(sp)) return far("the instruction uses the stack pointer");
    static const std::vector<std::vector<std::string>> scratch = {
        { "rbx", "ebx", "bx", "bl", "bh" }, { "rsi", "esi", "si", "sil" }, { "rdi", "edi", "di", "dil" },
        { "r11", "r11d", "r11w", "r11b" }, { "r10", "r10d", "r10w", "r10b" }, { "rax", "eax", "ax", "al", "ah" }, { "rcx", "ecx", "cx", "cl", "ch" } };
    for (auto& reg : scratch) {
        if (std::any_of(reg.begin(), reg.end(), [&](const std::string& n) { return words.count(n) > 0; })) continue;
        std::string s = head;
        for (size_t k = 0; k < ops.size(); ++k) { s += k ? ", " : " "; s += (int)k == ripIdx ? ripTarget + "[" + reg[0] + "]" : ops[k]; }
        std::vector<uint8_t> a, b, c, e2;
        if (!Encode("push " + reg[0], addr, a, err) || !Encode("mov " + reg[0] + ", " + Hex(ripAbs), addr, b, err)) return false;
        if (!Encode(s, addr, c, err) || !Encode("pop " + reg[0], addr, e2, err)) return false;
        out = a; out.insert(out.end(), b.begin(), b.end()); out.insert(out.end(), c.begin(), c.end()); out.insert(out.end(), e2.begin(), e2.end());
        return true;
    }
    return far("no scratch register is free");
}

bool Assemble(const std::string& text, uint64_t addr, const SymFn& sym, Result& r) {
    r = Result{};
    // lines: newlines, and ';' outside quotes (CE / x64dbg one-liners); "//" starts a comment
    std::vector<std::string> lines; std::string cur; bool q = false;
    for (size_t i = 0; i < text.size(); ++i) {
        char c = text[i];
        if (c == '\'' || c == '"') q = !q;
        if (!q && c == '/' && i + 1 < text.size() && text[i + 1] == '/') { while (i < text.size() && text[i] != '\n') ++i; lines.push_back(cur); cur.clear(); continue; }
        if (!q && (c == '\n' || c == ';')) { lines.push_back(cur); cur.clear(); continue; }
        cur += c;
    }
    lines.push_back(cur);
    uint64_t at = addr; int n = 0;
    for (auto& l : lines) {
        ++n;
        if (Trim(l).empty()) continue;
        Line out; out.line = n; out.addr = at; out.text = Trim(l);
        std::string err;
        if (!AssembleLine(l, at, sym, out.bytes, err)) { r.error = err; r.errLine = n; return false; }
        r.bytes.insert(r.bytes.end(), out.bytes.begin(), out.bytes.end());
        at += out.bytes.size();
        r.lines.push_back(std::move(out));
    }
    return true;
}

} // namespace liveasm
