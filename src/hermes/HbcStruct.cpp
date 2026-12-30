// hermes/HbcStruct.cpp -- structure the linear statements: if / if-else / do-while loops when the jumps nest cleanly,
// labelled gotos (and break / continue) otherwise.  Precision beats coverage: anything doubtful stays a goto.
#include "hermes/HbcStructInt.h"
#include <algorithm>
namespace hbc {

void Structurer::Line(const std::string& t, int insn, const std::vector<uint32_t>& strs) {
    PLine l; l.indent = indent; l.text = t; l.off = insn >= 0 ? c.B.ins[insn].off : 0; l.strs = strs; out.push_back(l);
}

void Structurer::Stmts(int i) {
    for (int s : c.lines[i]) if (c.st[s].alive && !c.st[s].text.empty()) Line(c.st[s].text, i, c.st[s].strs);
}

bool Structurer::Closed(int lo, int hi, bool allowLo) {
    for (auto& e : edges) if ((e.first < lo || e.first >= hi) && e.second >= lo + (allowLo ? 1 : 0) && e.second < hi) return false;
    return true;
}

std::string Structurer::Goto(int from, int t) {
    if (!loops.empty()) {                                  // only the innermost loop can be continued / broken out of
        if (t == loops.back().head) return "continue;";
        if (t == loops.back().exit) return "break;";
    }
    (void)from; return "goto L" + std::to_string(Off(t)) + ";";
}

void Structurer::Run() {
    const Body& B = c.B; int n = (int)B.ins.size();
    for (int i = 0; i < n; ++i) {
        const Insn& x = B.ins[i];
        if (IsJump(x.Info()) && !IsSaveGen(x)) { int t = B.Target(i); if (t >= 0) edges.push_back({ i, t }); }
        else if (IsSaveGen(x)) { int t = B.Target(i); if (t >= 0) edges.push_back({ -1, t }); }
        else if (!strcmp(x.Info().name, "SwitchImm")) { int32_t mn, def; for (int32_t t : SwitchTargets(c.b, c.f, x, &mn, &def)) { auto it = B.at.find((uint32_t)t); if (it != B.at.end()) edges.push_back({ i, it->second }); } auto it = B.at.find((uint32_t)def); if (it != B.at.end()) edges.push_back({ i, it->second }); }
    }
    for (const Handler& h : c.f.handlers) { auto it = B.at.find(h.target); if (it != B.at.end()) edges.push_back({ -1, it->second }); }
    Range(0, n); Fix();
}

} // namespace hbc
