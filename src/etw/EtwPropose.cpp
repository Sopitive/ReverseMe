// etw/EtwPropose.cpp -- name / note proposals for the functions that register providers and emit events (by=etw).
//
// A function is NAMED when it is a thin emitter (exactly one event, calls an EventWrite import itself, at most 0x400 bytes: Etw_<Event>, med)
// or, with low confidence, when it is at most 0x2000 bytes and emits exactly one distinct event (<Event>_emitter). A big function that merely
// logs on the way gets a note and the tags etw / etw-emit, never a name.
#include "etw/Propose.h"
#include <map>

namespace etw {

static std::string Ident(const std::string& s) {
    std::string o; bool us = false;
    for (unsigned char c : s) { if (isalnum(c)) { o += (char)c; us = false; } else if (!us && !o.empty()) { o += '_'; us = true; } }
    while (!o.empty() && o.back() == '_') o.pop_back();
    return o;
}
static std::string Short(const std::string& provider) {
    std::string s = Ident(provider);
    for (const char* pre : { "Microsoft_Windows_", "Microsoft_" }) { std::string p = pre; if (s.compare(0, p.size(), p) == 0 && s.size() > p.size()) return s.substr(p.size()); }
    return s;
}
static std::string Clip(std::string s, size_t n) { for (auto& c : s) if (c == '\n' || c == '\r') c = ' '; return s.size() > n ? s.substr(0, n) + "..." : s; }
static bool Small(const ModuleEtw& m, uint32_t fn, uint32_t lim) { auto it = m.fnSize.find(fn); return it != m.fnSize.end() && it->second <= lim; }

std::vector<pex::Proposal> BuildProposals(const ModuleEtw& m) {
    std::map<uint32_t, pex::Proposal> by; std::map<uint32_t, std::vector<std::pair<std::string, bool>>> emits;   // fn -> (candidate name, calls write)
    auto get = [&](uint32_t fn) -> pex::Proposal& { pex::Proposal& p = by[fn]; p.rva = fn; p.evidence = "etw: " + m.module; return p; };
    for (auto& e : m.tl.events) for (auto& s : e.sites) {
        std::string pn = e.provider >= 0 && e.provider < (int)m.tl.providers.size() ? m.tl.providers[e.provider].name : "";
        std::string fl; for (size_t i = 0; i < e.fields.size() && i < 8; ++i) fl += (i ? ", " : "") + FieldText(e.fields[i]);
        pex::Proposal& p = get(s.fn); p.tags = { "etw", "etw-emit" };
        p.note += (p.note.empty() ? "" : "\n") + std::string("etw: emits TraceLogging event ") + (pn.empty() ? "" : pn + "/") + e.name + (fl.empty() ? "" : " (" + fl + ")");
        emits[s.fn].push_back({ "Etw_" + Ident(e.name), s.callsWrite });
    }
    for (auto& s : m.msites) {
        const Provider& p = m.providers[s.provider]; const Event& v = p.events[s.event];
        std::string fl; if (const Template* t = p.tmplAt(v.tmplOff)) for (size_t i = 0; i < t->fields.size() && i < 8; ++i) fl += (i ? ", " : "") + t->fields[i].name + ":" + InTypeName(t->fields[i].inType);
        pex::Proposal& q = get(s.fn); q.tags = { "etw", "etw-emit" };
        q.note += (q.note.empty() ? "" : "\n") + std::string("etw: writes ") + p.name + " event " + std::to_string(v.id) + (v.version ? " v" + std::to_string(v.version) : "") +
                  (v.message.empty() ? "" : " \"" + Clip(v.message, 100) + "\"") + (fl.empty() ? "" : " (" + fl + ")");
        emits[s.fn].push_back({ "Etw_" + Short(p.name) + "_" + std::to_string(v.id) + (v.version ? "v" + std::to_string(v.version) : ""), s.callsWrite });
    }
    std::map<uint32_t, std::vector<int>> regs; for (auto& r : m.mregs) regs[r.fn].push_back(r.provider);
    for (auto& kv : regs) { pex::Proposal& q = get(kv.first); q.tags.push_back("etw"); q.tags.push_back("etw-register");
        for (int p : kv.second) q.note += (q.note.empty() ? "" : "\n") + std::string("etw: registers provider ") + m.providers[p].name + " {" + m.providers[p].guid + "}"; }
    for (auto& p : m.tl.providers) for (uint32_t r : p.registerFns) { pex::Proposal& q = get(r); q.tags.push_back("etw"); q.tags.push_back("etw-register");
        q.note += (q.note.empty() ? "" : "\n") + std::string("etw: registers TraceLogging provider ") + p.name + " {" + p.guid + "}"; }
    for (auto& kv : emits) if (kv.second.size() == 1 && kv.second[0].second && Small(m, kv.first, 0x400)) by[kv.first].name = kv.second[0].first;
    // Any other function of moderate size that emits exactly one event (a distinct event, however often it writes it, and whether it calls
    // EventWrite itself or hands the event to a helper) is probably that event's emitter: a low-confidence <Event>_emitter label.
    for (auto& kv : emits) {
        if (!by[kv.first].name.empty() || !Small(m, kv.first, 0x2000)) continue;
        std::map<std::string, int> names; for (auto& c : kv.second) ++names[c.first];
        if (names.size() != 1) continue;
        std::string n = names.begin()->first; if (n.compare(0, 4, "Etw_") == 0) n = n.substr(4);
        by[kv.first].name = n + "_emitter"; by[kv.first].confidence = "low";
    }
    if (m.mregs.size()) for (auto& kv : regs) if (kv.second.size() == 1 && Small(m, kv.first, 0x300) && !by[kv.first].name.size() && !emits.count(kv.first))
        by[kv.first].name = "EtwRegister_" + Short(m.providers[kv.second[0]].name);
    std::vector<pex::Proposal> out; for (auto& kv : by) { auto& t = kv.second.tags;
        std::vector<std::string> u; for (auto& x : t) { bool d = false; for (auto& y : u) d |= x == y; if (!d) u.push_back(x); } t = u; out.push_back(kv.second); }
    return out;
}

} // namespace etw
