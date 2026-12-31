// dc/MangledProto.cpp — the prototype an MSVC-mangled function name carries (`??6?$basic_ostream@...@@QEAAAEAV01@M@Z` is
// a member taking one float and returning a reference), in ImportProtos.cpp's letters. x64 __cdecl functions only; a
// name with anything this does not know gives nothing, never a guess.
#include "dc/Passes.h"
#include <cctype>
#include <vector>

namespace dc {
namespace {

struct MangledReader {
    const std::string& s;
    size_t i = 0;
    bool ok = true;
    std::vector<char> args;   // argument back references: the letters of the first ten types spelled with more than one character
    int names = 0;            // name back references seen so far (only their number is checked)

    explicit MangledReader(const std::string& t) : s(t) {}
    char peek(size_t k = 0) const { return i + k < s.size() ? s[i + k] : 0; }
    bool take(char c) { if (peek() != c) return false; ++i; return true; }
    char fail() { ok = false; return 0; }

    void identifier() {
        size_t e = s.find('@', i);
        if (e == std::string::npos || e == i) { ok = false; return; }
        for (size_t k = i; k < e; ++k) if (!isalnum((unsigned char)s[k]) && s[k] != '_' && s[k] != '$' && s[k] != '<' && s[k] != '>' && s[k] != '-') { ok = false; return; }
        i = e + 1; ++names;
    }
    void number() {   // 0-9 is 1-10, otherwise A-P digits up to '@'
        take('?');
        if (isdigit((unsigned char)peek())) { ++i; return; }
        while (peek() >= 'A' && peek() <= 'P') ++i;
        if (!take('@')) ok = false;
    }
    void templateName(bool op) {   // after `?$`: its own back references
        int outerNames = names; std::vector<char> outerArgs; outerArgs.swap(args); names = 0;
        if (op) operatorName(); else identifier();
        while (ok && !take('@')) {
            if (!peek()) { ok = false; break; }
            if (s.compare(i, 3, "$$V") == 0 || s.compare(i, 3, "$$Z") == 0) { i += 3; continue; }
            if (s.compare(i, 2, "$0") == 0) { i += 2; number(); continue; }
            argument();
        }
        names = outerNames + 1; args.swap(outerArgs);
    }
    char operatorName() {   // after `??`: the operator's code
        char c = peek();
        if (c == '_') { ++i; if (!isalnum((unsigned char)peek())) return fail(); ++i; return '_'; }
        if (!isalnum((unsigned char)c)) return fail();
        ++i; return c;
    }
    void scope() {   // enclosing names up to the closing '@'
        while (ok && !take('@')) {
            if (isdigit((unsigned char)peek())) { if (peek() - '0' >= names) ok = false; ++i; }
            else if (take('?')) {
                if (take('$')) templateName(false);
                else if (take('A')) { while (peek() && peek() != '@') ++i; if (!take('@')) ok = false; ++names; }
                else ok = false;   // a function's local scope
            }
            else identifier();
        }
    }
    void typeName() {   // a class / enum name in a type
        if (isdigit((unsigned char)peek())) { if (peek() - '0' >= names) ok = false; ++i; }
        else if (peek() == '?' && peek(1) == '$') { i += 2; templateName(false); }
        else identifier();
        scope();
    }
    void pointee() {
        if (peek() == '6') { ++i; function(nullptr); return; }
        while (peek() == 'E' || peek() == 'F' || peek() == 'I') ++i;
        if (peek() < 'A' || peek() > 'D') { ok = false; return; }   // members' pointers are not handled
        ++i;
        if (peek() == 'Y') {   // an array: its dimensions
            ++i;
            if (!isdigit((unsigned char)peek())) { ok = false; return; }
            int n = peek() - '0' + 1; ++i;
            while (ok && n-- > 0) number();
        }
        type();
    }
    char type() {
        if (!ok) return 0;
        char c = peek(); ++i;
        switch (c) {
        case 'X': return 'v';
        case 'C': case 'D': return 'c';
        case 'E': return 'b';
        case 'F': return 'h';
        case 'G': return 'k';
        case 'H': case 'J': return 'i';
        case 'I': case 'K': return 'u';
        case 'M': return 'f';
        case 'N': case 'O': return 'd';
        case '_':
            c = peek(); ++i;
            switch (c) {
            case 'J': return 'l';
            case 'K': return 'z';
            case 'N': case 'Q': return 'b';
            case 'W': case 'S': return 'k';
            case 'U': return 'u';
            default: return fail();
            }
        case 'A': case 'B': case 'P': case 'Q': case 'R': case 'S': pointee(); return 'p';
        case 'T': case 'U': case 'V': typeName(); return 'o';   // by value
        case 'W': if (!take('4')) return fail(); typeName(); return 'i';
        case '?': if (peek() < 'A' || peek() > 'D') return fail(); ++i; return type();   // a result with qualifiers
        case '$':
            if (!take('$')) return fail();
            c = peek(); ++i;
            if (c == 'Q' || c == 'R') { pointee(); return 'p'; }
            if (c == 'T') return 'p';
            if (c == 'A' && take('6')) { function(nullptr); return 'o'; }
            if (c == 'C') { if (peek() < 'A' || peek() > 'D') return fail(); ++i; return type(); }
            return fail();
        default: return fail();
        }
    }
    char argument() {
        if (isdigit((unsigned char)peek())) {
            size_t k = (size_t)(peek() - '0'); ++i;
            return k < args.size() ? args[k] : fail();
        }
        size_t at = i;
        char t = type();
        if (ok && i - at > 1 && args.size() < 10) args.push_back(t);
        return t;
    }
    // calling convention, result, arguments, exception specification
    void function(ImportProto* out) {
        if (!take('A')) { ok = false; return; }
        char ret = take('@') ? '@' : type();
        ImportProto p; p.ret = ret;
        if (!take('X')) {
            while (ok) {
                if (take('@')) break;
                if (take('Z')) { p.variadic = true; break; }
                if (!peek()) { ok = false; break; }
                char a = argument();
                p.params.push_back(a == 'o' ? 'l' : a);   // a class by value: its bits or its address, one 8-byte slot either way
            }
        }
        if (!take('Z')) ok = false;
        if (out) *out = p;
    }
};

} // namespace

bool MangledProto(const std::string& name, ImportProto& out) {
    if (name.size() < 4 || name[0] != '?') return false;
    MangledReader r(name);
    r.i = 1;
    char op = 0;
    if (r.take('?')) {
        if (r.take('$')) r.templateName(false);
        else if (r.take('?')) return false;
        else op = r.operatorName();
    }
    else if (r.take('$')) r.templateName(false);
    else r.identifier();
    r.scope();
    if (!r.ok) return false;
    char acc = r.peek(); ++r.i;
    bool member = false;
    if (acc == 'A' || acc == 'E' || acc == 'I' || acc == 'M' || acc == 'Q' || acc == 'U') {
        member = true;
        while (r.peek() == 'E' || r.peek() == 'F' || r.peek() == 'I' || r.peek() == 'G' || r.peek() == 'H') ++r.i;
        if (r.peek() < 'A' || r.peek() > 'D') return false;
        ++r.i;
    }
    else if (acc != 'C' && acc != 'K' && acc != 'S' && acc != 'Y') return false;   // data, thunks
    ImportProto p;
    r.function(&p);
    if (!r.ok || r.i != name.size()) return false;
    // a constructor of a class with virtual bases takes one more argument (does it build them?) that its name does not tell
    if (op == '0') return false;
    if (p.ret == '@') p.ret = 'v';
    else if (p.ret == 'o') {
        if (!member) return false;   // a free function returns a small plain struct in rax and any other through a pointer
        p.params.insert(p.params.begin(), 'p'); p.ret = 'p';
    }
    if (member) p.params.insert(p.params.begin(), 'p');
    if (p.params.find('v') != std::string::npos) return false;
    out = p;
    return true;
}

} // namespace dc
