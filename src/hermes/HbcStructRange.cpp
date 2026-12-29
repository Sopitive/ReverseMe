// hermes/HbcStructRange.cpp -- the recursive range walker of the structurer, and label clean-up.
#include "hermes/HbcStructInt.h"
#include <algorithm>
#include <cstring>
#include <set>
namespace hbc {

void Structurer::Range(int lo, int hi, int skipHead) {
    const Body& B = c.B;
    for (int i = lo; i < hi;) {
        if (B.targets.count(i)) Line("@L" + std::to_string(Off(i)) + ":", i);
        for (const Handler& h : c.f.handlers) {
            auto s = B.at.find(h.start), e = B.at.find(h.end), t = B.at.find(h.target);
            if (s != B.at.end() && s->second == i) Line("// try {   (handler at L" + std::to_string(h.target) + ")", i);
            if (e != B.at.end() && e->second == i) Line("// } end of try range", i);
            if (t != B.at.end() && t->second == i) Line("// catch handler", i);
        }
        if (i != skipHead && i < (int)B.backFrom.size() && !B.backFrom[i].empty()) {
            int j = -1; for (int s : B.backFrom[i]) if (s < hi && s >= i && s > j) j = s;
            if (j >= 0 && Closed(i, j + 1, true)) {
                bool condBack = IsCondJump(B.ins[j]);
                Line(condBack ? "do {" : "while (true) {", i); ++indent; loops.push_back({ i, j + 1 });
                Range(i, j, i); Stmts(j); loops.pop_back(); --indent;
                Line(condBack ? "} while (" + c.condTaken[j] + ");" : "}", j); i = j + 1; continue;
            }
        }
        Stmts(i); const Insn& x = B.ins[i];
        if (IsCondJump(x)) {
            int t = B.Target(i);
            if (t > i + 1 && t <= hi && Closed(i + 1, t, false)) {
                int last = t - 1, e = -1;
                if (last > i && IsUncondJump(B.ins[last])) { int E = B.Target(last); if (E > t && E <= hi && Closed(t, E, true)) e = E; }
                Line("if (" + c.condFall[i] + ") {", i); ++indent;
                if (e >= 0) { Range(i + 1, last); Stmts(last); --indent; Line("} else {", last); ++indent; Range(t, e); --indent; Line("}", e - 1); i = e; }
                else { Range(i + 1, t); --indent; Line("}", t - 1); i = t; }
                continue;
            }
            Line("if (" + c.condTaken[i] + ") " + Goto(i, t), i, c.condStrs[i]);
        } else if (IsUncondJump(x)) {
            int t = B.Target(i);
            if (t != i + 1) Line(Goto(i, t), i);
        }
        ++i;
    }
}

void Structurer::Fix() {
    std::set<std::string> used;
    for (const char* key : { "goto L", "resumes at L" }) for (const PLine& l : out) for (size_t p = l.text.find(key); p != std::string::npos; p = l.text.find(key, p + 1)) {
        size_t q = p + strlen(key), e = q; while (e < l.text.size() && isdigit((unsigned char)l.text[e])) ++e; used.insert("L" + l.text.substr(q, e - q));
    }
    std::vector<PLine> r;
    for (PLine& l : out) {
        if (l.text.size() > 2 && l.text[0] == '@') { std::string lab = l.text.substr(1, l.text.size() - 2); if (!used.count(lab)) continue; l.text = lab + ":"; l.indent = std::max(0, l.indent - 1); }
        r.push_back(l);
    }
    out.swap(r);
}

} // namespace hbc
